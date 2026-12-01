// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The skill catalog names exactly the skills an execution would not refuse.
//!
//! `GET /v1/proxy/skills/catalog` listed every skill assigned to the caller's
//! groups. `POST /v1/proxy/skills/execute` then refuses, for the same caller:
//! a skill an agent's grants do not allow, a skill a key's `allowed_skill_ids`
//! leaves out, and every skill of a group whose execution mode is disabled.
//! Besides, the catalog took a group's inherited skills from any group whose
//! path merely starts with the same characters ("/Eng" for "/Engineering"),
//! where an execution inherits from ancestors only; the Agent Skills server,
//! which lists and loads by the same rule, did the same.
//!
//! The rule held here: the catalog is the set of skills whose execution, by
//! the same credential, is not refused (403), no fewer and not one more.

use std::collections::BTreeSet;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use super::workload_identity as wl;
use crate::common;

const T: &str = "tenant-scm";
/// Holds every skill of [`SKILLS`].
const RG: &str = "rg-scm";
/// Holds [`SKILLS`]; its execution mode is disabled.
const RG_DISABLED: &str = "rg-scm-disabled";
/// Path `/Eng`; holds `scm-eng`.
const ENG: &str = "rg-scm-eng";
/// Path `/Engineering`, inherits from its parent (it has none named Eng):
/// holds `scm-engineering`.
const ENGINEERING: &str = "rg-scm-engineering";
const SKILLS: [&str; 2] = ["scm-a", "scm-b"];
const ALL: [&str; 4] = ["scm-a", "scm-b", "scm-eng", "scm-engineering"];
/// Default-deny, member of [`RG`], granted `scm-a` only.
const AGENT: &str = "agent-scm";
const SUB: &str = "spiffe://scm.example/agent";
const ISSUER: &str = "https://idp.scm.example/";
const KID: &str = "kid-scm";

async fn seed(pool: &PgPool) -> wiremock::MockServer {
    common::seed_tenant(pool, T).await;
    for group in [RG, RG_DISABLED, ENG, ENGINEERING] {
        common::seed_resource_group(pool, group, T).await;
    }
    for (group, path) in [(ENG, "/Eng"), (ENGINEERING, "/Engineering")] {
        sqlx::query(
            "UPDATE resource_groups SET hierarchy_path = $2, inherit_from_parent = true \
             WHERE id = $1",
        )
        .bind(group)
        .bind(path)
        .execute(pool)
        .await
        .expect("path");
    }
    sqlx::query(
        "UPDATE resource_groups SET skill_global_governance = \
         '{\"execution_mode\": \"disabled\"}'::json WHERE id = $1",
    )
    .bind(RG_DISABLED)
    .execute(pool)
    .await
    .expect("disable execution");
    for skill in ALL {
        common::seed_agent_skill(pool, skill, T, skill, "# skill", skill).await;
    }
    for skill in SKILLS {
        common::bind_skill_to_rg(pool, skill, RG).await;
        common::bind_skill_to_rg(pool, skill, RG_DISABLED).await;
    }
    common::bind_skill_to_rg(pool, "scm-eng", ENG).await;
    common::bind_skill_to_rg(pool, "scm-engineering", ENGINEERING).await;

    let jwks = wl::mock_jwks(KID).await;
    wl::seed_idp(pool, "idp-scm", T, ISSUER, &format!("{}/jwks", jwks.uri())).await;
    wl::seed_agent_with_idp(pool, AGENT, T, "idp-scm", SUB).await;
    sqlx::query(
        "INSERT INTO resource_group_agent_members (tenant_id, agent_id, group_id, joined_at) \
         VALUES ($1, $2, $3, clock_timestamp())",
    )
    .bind(T)
    .bind(AGENT)
    .bind(RG)
    .execute(pool)
    .await
    .expect("membership");
    sqlx::query(
        "INSERT INTO agent_grants (id, tenant_id, agent_id, action_type, target, effect, enabled) \
         VALUES ('g-scm', $1, $2, 'skill_exec', 'scm-a', 'allow', true)",
    )
    .bind(T)
    .bind(AGENT)
    .execute(pool)
    .await
    .expect("grant");
    jwks
}

async fn send(app: &Router, req: Request<Body>) -> (StatusCode, Value) {
    let resp = app.clone().oneshot(req).await.expect("router");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    (
        status,
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned())),
    )
}

async fn catalog(app: &Router, bearer: &str) -> BTreeSet<String> {
    let (status, body) = send(
        app,
        common::build_get_request("/v1/proxy/skills/catalog", Some(bearer), Some(T)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body["skills"]
        .as_array()
        .unwrap_or_else(|| panic!("no skills in {body}"))
        .iter()
        .map(|s| s["name"].as_str().expect("a name").to_string())
        .collect()
}

/// The skills whose execution is not refused (403). What happens after the
/// gates (the runner) is not the question.
async fn executable(app: &Router, bearer: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for skill in ALL {
        let (status, _) = send(
            app,
            common::build_post_request(
                "/v1/proxy/skills/execute",
                json!({"skill_id": skill, "input_params": {}}),
                Some(bearer),
                Some(T),
            ),
        )
        .await;
        if status != StatusCode::FORBIDDEN {
            out.insert(skill.to_string());
        }
    }
    out
}

fn set(skills: &[&str]) -> BTreeSet<String> {
    skills.iter().map(|s| s.to_string()).collect()
}

async fn holds(app: &Router, label: &str, bearer: &str, expected: &[&str]) {
    let listed = catalog(app, bearer).await;
    assert_eq!(
        listed,
        executable(app, bearer).await,
        "{label}: the catalog names exactly the skills whose execution is not refused"
    );
    assert_eq!(listed, set(expected), "{label}: the skills");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_group_key_lists_its_groups_skills(pool: PgPool) {
    let _jwks = seed(&pool).await;
    let key = common::seed_api_key(&pool, T, RG, None, "key-scm").await;
    holds(
        &common::edition_app(pool.clone()),
        "group key",
        &key,
        &SKILLS,
    )
    .await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_agent_lists_the_skills_its_grants_allow(pool: PgPool) {
    let _jwks = seed(&pool).await;
    let token = wl::mint_token(
        ISSUER,
        SUB,
        KID,
        (common::db_now().unix_seconds() + 3600) as usize,
    );
    holds(
        &common::edition_app(pool.clone()),
        "workload token",
        &token,
        &["scm-a"],
    )
    .await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_key_lists_only_the_skills_it_may_execute(pool: PgPool) {
    let _jwks = seed(&pool).await;
    let key = common::seed_api_key(&pool, T, RG, None, "key-scm-allowed").await;
    sqlx::query("UPDATE api_keys SET allowed_skill_ids = $1 WHERE name = 'key-scm-allowed'")
        .bind(sqlx::types::Json(json!(["scm-b"])))
        .execute(&pool)
        .await
        .expect("restrict the key");
    holds(
        &common::edition_app(pool.clone()),
        "key with allowed skills",
        &key,
        &["scm-b"],
    )
    .await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_group_whose_execution_is_disabled_lists_none(pool: PgPool) {
    let _jwks = seed(&pool).await;
    let key = common::seed_api_key(&pool, T, RG_DISABLED, None, "key-scm-disabled").await;
    holds(
        &common::edition_app(pool.clone()),
        "execution disabled",
        &key,
        &[],
    )
    .await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_group_inherits_from_its_ancestors_not_from_a_name_that_starts_alike(pool: PgPool) {
    let _jwks = seed(&pool).await;
    let key = common::seed_api_key(&pool, T, ENGINEERING, None, "key-scm-engineering").await;
    let app = common::edition_app(pool.clone());
    holds(&app, "Engineering", &key, &["scm-engineering"]).await;

    // The Agent Skills server lists and loads by the same rule.
    let auth = brutor_gateway_core::services::auth::authenticate_request(
        &{
            let mut h = axum::http::HeaderMap::new();
            h.insert(
                "authorization",
                format!("Bearer {key}").parse().expect("key"),
            );
            h
        },
        T,
        &pool,
        &brutor_gateway_core::services::credential_verifier::CredentialVerifiers::community(
            brutor_gateway_core::services::credential_verifier::RefuseUnregistered,
        )
        .with_session_keys(common::session_keys::session_keys()),
        &crate::common::caller(None),
        true,
    )
    .await
    .expect("the key authenticates");
    let groups =
        brutor_gateway_core::services::system_server::resolve_scoping_group_ids(&pool, &auth)
            .await
            .expect("scope");
    let allowed = brutor_gateway_core::services::system_server::allowed_skill_names_for_groups(
        &pool, T, &groups,
    )
    .await
    .expect("allowed");
    assert_eq!(
        allowed.into_iter().collect::<BTreeSet<_>>(),
        set(&["scm-engineering"])
    );
}

/// A suspended AI System executes no skill (running one is side-effecting
/// by definition), so its catalog lists none.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_suspended_ai_system_lists_none(pool: PgPool) {
    let _jwks = seed(&pool).await;
    sqlx::query("UPDATE resource_groups SET autonomy_level = 'suspended' WHERE id = $1")
        .bind(RG)
        .execute(&pool)
        .await
        .expect("suspend");
    let key = common::seed_api_key(&pool, T, RG, None, "key-scm-suspended").await;
    holds(
        &common::edition_app(pool.clone()),
        "suspended system",
        &key,
        &[],
    )
    .await;
}

/// A person in [`RG`] and [`ENG`], whose primary group is `primary`.
async fn person(pool: &PgPool, primary: Option<&str>) -> String {
    const USER: i32 = 7901;
    common::seed_end_user(pool, USER, T).await;
    for group in [RG, ENG] {
        common::add_direct_membership(pool, USER, group, T).await;
    }
    sqlx::query("UPDATE end_users SET primary_group_id = $2 WHERE id = $1")
        .bind(USER)
        .bind(primary)
        .execute(pool)
        .await
        .expect("primary group");
    common::make_portal_jwt(USER, "scm-person", T)
}

/// [`holds`] for a person's session working in `group` (`X-Resource-Group`),
/// or naming none.
async fn person_holds(
    app: &Router,
    label: &str,
    jwt: &str,
    group: Option<&str>,
    expected: &[&str],
) {
    let with_group = |mut req: Request<Body>| {
        if let Some(g) = group {
            req.headers_mut()
                .insert("x-resource-group", g.parse().expect("group"));
        }
        req
    };
    let (status, body) = send(
        app,
        with_group(common::build_get_request(
            "/v1/proxy/skills/catalog",
            Some(jwt),
            Some(T),
        )),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{label}: {body}");
    let listed: BTreeSet<String> = body["skills"]
        .as_array()
        .unwrap_or_else(|| panic!("{label}: no skills in {body}"))
        .iter()
        .map(|s| s["name"].as_str().expect("a name").to_string())
        .collect();
    let mut executed = BTreeSet::new();
    for skill in ALL {
        let (status, _) = send(
            app,
            with_group(common::build_post_request(
                "/v1/proxy/skills/execute",
                json!({"skill_id": skill, "input_params": {}}),
                Some(jwt),
                Some(T),
            )),
        )
        .await;
        if status != StatusCode::FORBIDDEN {
            executed.insert(skill.to_string());
        }
    }
    assert_eq!(
        listed, executed,
        "{label}: the catalog names exactly the skills whose execution is not refused"
    );
    assert_eq!(listed, set(expected), "{label}: the skills");
}

/// A person who names no group is offered what an execution naming no group
/// runs: the primary group's skills, not the union of every membership.
/// Naming a group they are a member of offers that group's; naming one they
/// are not a member of widens nothing.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_person_lists_what_an_execution_in_the_same_group_runs(pool: PgPool) {
    let _jwks = seed(&pool).await;
    let jwt = person(&pool, Some(ENG)).await;
    let app = common::edition_app(pool.clone());
    if !common::edition_composes("portal") {
        // A Community gateway serves no person's session.
        let (status, _) = send(
            &app,
            common::build_get_request("/v1/proxy/skills/catalog", Some(&jwt), Some(T)),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        return;
    }
    person_holds(&app, "no group named", &jwt, None, &["scm-eng"]).await;
    person_holds(&app, "a member's group named", &jwt, Some(RG), &SKILLS).await;
    person_holds(
        &app,
        "the primary group named",
        &jwt,
        Some(ENG),
        &["scm-eng"],
    )
    .await;
    person_holds(
        &app,
        "a group named they are not a member of",
        &jwt,
        Some(ENGINEERING),
        &["scm-eng"],
    )
    .await;
}

/// With no primary group, a person who names no group runs in the group
/// `usage::user_groups_ordered` puts first (the deepest, then by id), and is
/// offered exactly that group's skills.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_person_without_a_primary_group_lists_one_groups_skills(pool: PgPool) {
    let _jwks = seed(&pool).await;
    let jwt = person(&pool, None).await;
    if !common::edition_composes("portal") {
        return;
    }
    let app = common::edition_app(pool.clone());
    // Both groups are at the same level: the lower id comes first.
    let first = [RG, ENG].into_iter().min().expect("a group");
    let expected: &[&str] = if first == RG { &SKILLS } else { &["scm-eng"] };
    person_holds(&app, "no primary group", &jwt, None, expected).await;
}

/// A caller with no bound group that is no person (the platform service key)
/// is offered no skill and executes none: neither the REST catalog nor the
/// Agent Skills server's list and load exposes every published skill.
#[sqlx::test(migrations = "./tests/migrations")]
async fn the_platform_service_key_lists_and_loads_no_skill(pool: PgPool) {
    let _jwks = seed(&pool).await;
    let key = common::seed_key(&pool, T, None, true, "key-scm-platform").await;
    holds(
        &common::edition_app(pool.clone()),
        "platform service key",
        &key,
        &[],
    )
    .await;

    let auth = brutor_gateway_core::services::auth::authenticate_request(
        &{
            let mut h = axum::http::HeaderMap::new();
            h.insert(
                "authorization",
                format!("Bearer {key}").parse().expect("key"),
            );
            h
        },
        T,
        &pool,
        &brutor_gateway_core::services::credential_verifier::CredentialVerifiers::community(
            brutor_gateway_core::services::credential_verifier::RefuseUnregistered,
        )
        .with_session_keys(common::session_keys::session_keys()),
        &crate::common::caller(None),
        true,
    )
    .await
    .expect("the key authenticates");
    assert_eq!(
        brutor_gateway_core::services::system_server::resolve_scoping_group_ids(&pool, &auth)
            .await
            .expect("scope"),
        Vec::<String>::new(),
        "scoped to no group"
    );
    assert!(
        brutor_gateway_core::services::system_server::skill_tools_for_caller(&pool, &auth)
            .await
            .expect("tools")
            .iter()
            .all(|tool| {
                let name = tool["name"].as_str().unwrap_or("");
                brutor_gateway_core::constants::system_server::agent_skill::skill_name_from_tool(
                    name,
                )
                .is_none()
            }),
        "no skill's tool is offered"
    );
}
