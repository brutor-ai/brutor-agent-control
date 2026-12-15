// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The skill catalog (`GET /v1/proxy/skills/catalog`, the portal's Skills tab)
//! lists exactly what the Agent Skills server lets the caller load.
//!
//! Regression (portal): a user whose primary workspace was a new
//! top-level AI System saw its model and MCP server in the portal but an
//! empty Skills tab. The catalog resolved its own group, the user's DEEPEST
//! membership, and ignored the active workspace the portal sends
//! (`x-resource-group`); a deeper team group with no skills won. The skills
//! server (`system_server::resolve_scoping_group_ids`) already honoured the
//! workspace, so the two disagreed. The class guard below compares the
//! catalog with the skills server's allowed set directly.

use std::collections::BTreeSet;

use brutor_gateway_core::models::auth::{AuthContext, AuthType};
use brutor_gateway_core::services::{skill_orchestrator, system_server};
use sqlx::PgPool;

use crate::common;

const T: &str = "t-skill-catalog";
const USER: i32 = 7001;

/// A portal user (gateway JWT) whose portal sent `active` as the workspace.
fn portal_user(active: Option<&str>) -> AuthContext {
    AuthContext {
        credential_kind: brutor_gateway_core::models::auth::CredentialKind::HumanSession,
        credential_assurance: None,
        credential_ref: None,
        credential_detail: Default::default(),
        identity_verdict: None,
        auth_type: AuthType::GatewayJwt,
        tenant_id: T.to_string(),
        gateway_user_id: Some(USER.to_string()),
        gateway_username: Some(format!("user-{USER}")),
        gateway_tenant_id: Some(T.to_string()),
        idp_user_id: None,
        idp_username: None,
        idp_email: None,
        api_key_id: None,
        api_key_name: None,
        api_key_scope: None,
        api_key_group_id: None,
        api_key_is_platform: false,
        api_key_user_id: None,
        allowed_skill_ids: None,
        session_key: None,
        client_ip: None,
        resolved_group_id: active.map(String::from),
        actor_agent_id: None,
        session_token_type: None,
        agent_impl: Default::default(),
        admission_hold: None,
        fallback_admission: None,
    }
}

async fn set_root_path(pool: &PgPool, id: &str) {
    sqlx::query(
        "UPDATE resource_groups SET hierarchy_path = $1, hierarchy_level = 0 WHERE id = $1",
    )
    .bind(id)
    .execute(pool)
    .await
    .expect("set_root_path");
}

/// The bug's shape: the user belongs to a top-level AI System (its primary
/// workspace, with one skill) AND to a team two levels down (no skills).
async fn seed(pool: &PgPool) {
    common::seed_tenant(pool, T).await;
    common::seed_end_user(pool, USER, T).await;

    common::seed_resource_group(pool, "assistant", T).await;
    set_root_path(pool, "assistant").await;
    common::seed_agent_skill(
        pool,
        "sk-draft",
        T,
        "draft-reply",
        "# draft",
        "Drafts a reply",
    )
    .await;
    common::bind_skill_to_rg(pool, "sk-draft", "assistant").await;

    common::seed_resource_group(pool, "org", T).await;
    set_root_path(pool, "org").await;
    common::seed_resource_group(pool, "dept", T).await;
    common::seed_resource_group(pool, "team", T).await;
    common::set_group_parent(pool, "dept", "org", "org/dept", 1).await;
    common::set_group_parent(pool, "team", "dept", "org/dept/team", 2).await;

    common::add_direct_membership(pool, USER, "assistant", T).await;
    common::add_direct_membership(pool, USER, "team", T).await;
}

async fn catalog_names(pool: &PgPool, auth: &AuthContext) -> BTreeSet<String> {
    skill_orchestrator::get_catalog(pool, auth, T, None, None, 0)
        .await
        .expect("catalog")
        .skills
        .iter()
        .filter_map(|s| s.get("name").and_then(|v| v.as_str()).map(String::from))
        .collect()
}

/// What the Agent Skills server would let this caller load.
async fn loadable_names(pool: &PgPool, auth: &AuthContext) -> BTreeSet<String> {
    let groups = system_server::resolve_scoping_group_ids(pool, auth)
        .await
        .unwrap();
    system_server::allowed_skill_names_for_groups(pool, T, &groups)
        .await
        .unwrap()
        .into_iter()
        .collect()
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_active_workspace_scopes_the_catalog(pool: PgPool) {
    seed(&pool).await;
    let auth = portal_user(Some("assistant"));
    let names = catalog_names(&pool, &auth).await;
    assert_eq!(names, BTreeSet::from(["draft-reply".to_string()]));

    let catalog = skill_orchestrator::get_catalog(&pool, &auth, T, None, None, 0)
        .await
        .unwrap();
    assert_eq!(catalog.group_id.as_deref(), Some("assistant"));
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_catalog_lists_what_the_skills_server_lets_you_load(pool: PgPool) {
    seed(&pool).await;
    // Inherited too: a skill on the org reaches the team that inherits.
    common::seed_agent_skill(&pool, "sk-org", T, "org-policy", "# org", "Org policy").await;
    common::bind_skill_to_rg(&pool, "sk-org", "org").await;

    for active in [Some("assistant"), Some("team"), None] {
        let auth = portal_user(active);
        assert_eq!(
            catalog_names(&pool, &auth).await,
            loadable_names(&pool, &auth).await,
            "catalog and skills server disagree for workspace {active:?}"
        );
    }
    assert!(
        catalog_names(&pool, &portal_user(Some("team")))
            .await
            .contains("org-policy")
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_workspace_the_user_is_not_in_does_not_widen_the_catalog(pool: PgPool) {
    seed(&pool).await;
    common::seed_resource_group(&pool, "elsewhere", T).await;
    set_root_path(&pool, "elsewhere").await;
    common::seed_agent_skill(&pool, "sk-x", T, "not-yours", "# x", "Not yours").await;
    common::bind_skill_to_rg(&pool, "sk-x", "elsewhere").await;

    let names = catalog_names(&pool, &portal_user(Some("elsewhere"))).await;
    assert!(
        !names.contains("not-yours"),
        "a spoofed workspace header widened the catalog: {names:?}"
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn discovery_closed_on_the_active_workspace_closes_its_catalog(pool: PgPool) {
    seed(&pool).await;
    common::set_rg_skill_governance(
        &pool,
        "assistant",
        serde_json::json!({"discovery_enabled": false}),
    )
    .await;
    let res =
        skill_orchestrator::get_catalog(&pool, &portal_user(Some("assistant")), T, None, None, 0)
            .await;
    assert!(
        res.is_err(),
        "discovery off on the workspace must close the catalog"
    );
}

// ---------------------------------------------------------------------------
// D-SEC-1: the Agent Skills server authorises the ROW it serves
// ---------------------------------------------------------------------------
//
// `skills__load`, `skills__read_resource`, `skills__render_template` and
// `skills__run_script` name a skill. They used to authorise the NAME (any
// assigned row of it, a draft too) and then serve the newest published row
// of that name, which may be assigned to another group only. The row served
// must be the one the caller's group may access (the check an execution
// makes), and a skill the caller may not reach answers exactly as one that
// does not exist.

mod row_scope {
    use axum::Router;
    use http_body_util::BodyExt;
    use serde_json::{Value, json};
    use sqlx::PgPool;
    use tower::ServiceExt;

    use brutor_gateway_core::constants::system_server::agent_skill as ask;

    use crate::common;

    const T: &str = "t-skill-rows";
    const RG: &str = "rg-mine";
    const FIN: &str = "rg-finance";
    const SERVER: &str = "system-agent-skill-server-t-skill-rows";
    const URI: &str = "/v1/proxy/mcp/system-agent-skill-server-t-skill-rows";

    /// One seeded version of a skill.
    struct Version<'a> {
        /// The row id.
        id: &'a str,
        /// The skill's name.
        name: &'a str,
        /// Its version.
        version: &'a str,
        /// Its SKILL.md body.
        body: &'a str,
        /// Created this many days ago.
        age_days: i32,
        /// Left a draft when true; published otherwise.
        draft: bool,
        /// The group it is assigned to.
        group: &'a str,
    }

    /// Seeds `v`: the row, one reference resource, its publication (unless a
    /// draft) and its group assignment.
    async fn version(pool: &PgPool, v: Version<'_>) {
        let Version {
            id,
            name,
            version,
            body,
            age_days,
            draft,
            group,
        } = v;
        sqlx::query(
            "INSERT INTO agent_skills \
             (id, tenant_id, name, description, skill_md_content, skill_md, skill_sidecar, \
              skill_md_hash, version, status, disclosure_mode, enabled, distribution_enabled, \
              execution_count, created_at, updated_at) \
             VALUES ($1, $2, $3, $4, $5, $8, $9, 'deadbeef', $6, 'DRAFT'::skillstatus, \
                     'PROGRESSIVE'::skilldisclosuremode, true, false, 0, \
                     now() - make_interval(days => $7), now())",
        )
        .bind(id)
        .bind(T)
        .bind(name)
        .bind(format!("{name} {version}"))
        .bind(body)
        .bind(version)
        .bind(age_days)
        // The canonical SKILL.md and brutor.skill.yaml the control plane
        // renders on every write: the database serves no version without them.
        .bind(format!(
            "---\nname: \"{name}\"\ndescription: \"{name} {version}\"\n---\n{body}"
        ))
        .bind(common::seeded_skill_sidecar(version, "progressive", false))
        .execute(pool)
        .await
        .expect("seed a version");
        sqlx::query(
            "INSERT INTO agent_skill_resources \
             (id, tenant_id, skill_id, resource_type, filename, content, content_hash, \
              mime_type, size_bytes, created_at, updated_at) \
             VALUES (concat('res-', $1), $2, $1, 'REFERENCE'::skillresourcetype, \
                     'references/notes.md', $3, $4, 'text/markdown', length($3), now(), now())",
        )
        .bind(id)
        .bind(T)
        .bind(format!("notes of {body}"))
        .bind(format!("{:0>64}", id.len()))
        .execute(pool)
        .await
        .expect("seed resource");
        if !draft {
            common::publish_seeded_skill(pool, id).await;
        }
        common::bind_skill_to_rg(pool, id, group).await;
    }

    async fn world(pool: &PgPool) -> (Router, String) {
        common::seed_tenant(pool, T).await;
        common::seed_resource_group(pool, RG, T).await;
        common::seed_resource_group(pool, FIN, T).await;
        common::seed_end_user(pool, 9811, T).await;
        common::add_direct_membership(pool, 9811, RG, T).await;
        let key = common::seed_api_key(pool, T, RG, Some(9811), "k-skill-rows").await;
        common::seed_mcp_server_with_base_url(pool, SERVER, T, "skills", ask::BASE_URL).await;
        common::seed_server_config(pool, "sc-skill-rows", T, SERVER).await;
        common::bind_server_config_to_rg(pool, "sc-skill-rows", RG).await;
        (
            common::build_mcp_app(common::build_test_state(pool.clone())),
            key,
        )
    }

    async fn call(app: &Router, key: &str, tool: &str, arguments: Value) -> String {
        let req = common::build_post_request(
            URI,
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                   "params": {"name": tool, "arguments": arguments}}),
            Some(key),
            Some(T),
        );
        let resp = app.clone().oneshot(req).await.unwrap();
        let b = resp.into_body().collect().await.unwrap().to_bytes();
        String::from_utf8_lossy(&b).to_string()
    }

    /// Each by-name tool's call on `name`.
    fn by_name(name: &str) -> Vec<(&'static str, Value)> {
        vec![
            (ask::TOOL_LOAD, json!({"skill_name": name})),
            (
                ask::TOOL_READ_RESOURCE,
                json!({"skill_name": name, "path": "references/notes.md"}),
            ),
            (
                ask::TOOL_RENDER_TEMPLATE,
                json!({"skill_name": name, "template": "references/notes.md", "vars": {}}),
            ),
            (
                ask::TOOL_RUN_SCRIPT,
                json!({"skill_name": name, "script": "scripts/run.py"}),
            ),
        ]
    }

    #[sqlx::test(migrations = "./tests/migrations")]
    async fn a_draft_in_your_group_does_not_reach_another_groups_published_version(pool: PgPool) {
        let (app, key) = world(&pool).await;
        // Finance's published v1.0.0, and anyone's draft v1.1.0 of the same
        // name assigned to the caller's group (a zip import's default).
        version(
            &pool,
            Version {
                id: "sk-fin-1",
                name: "report",
                version: "1.0.0",
                body: "FINANCE-ONLY",
                age_days: 2,
                draft: false,
                group: FIN,
            },
        )
        .await;
        version(
            &pool,
            Version {
                id: "sk-draft-11",
                name: "report",
                version: "1.1.0",
                body: "DRAFT-BODY",
                age_days: 1,
                draft: true,
                group: RG,
            },
        )
        .await;

        for ((tool, args), (_, missing)) in by_name("report").into_iter().zip(by_name("nosuch")) {
            let got = call(&app, &key, tool, args).await;
            assert!(
                !got.contains("FINANCE-ONLY"),
                "{tool} served Finance's version: {got}"
            );
            assert!(!got.contains("DRAFT-BODY"), "{tool} served a draft: {got}");
            let absent = call(&app, &key, tool, missing).await;
            assert_eq!(
                got.replace("report", "<name>"),
                absent.replace("nosuch", "<name>"),
                "{tool}: a skill you may not reach answers differently from one that does not exist"
            );
        }
        let listed = call(&app, &key, ask::TOOL_LIST, json!({})).await;
        assert!(!listed.contains("report"), "listed: {listed}");
    }

    #[sqlx::test(migrations = "./tests/migrations")]
    async fn the_version_assigned_to_your_group_is_the_one_served(pool: PgPool) {
        let (app, key) = world(&pool).await;
        // Yours is v1.0.0; a newer v2.0.0 is published for Finance only.
        version(
            &pool,
            Version {
                id: "sk-mine-1",
                name: "report",
                version: "1.0.0",
                body: "MY-VERSION",
                age_days: 3,
                draft: false,
                group: RG,
            },
        )
        .await;
        version(
            &pool,
            Version {
                id: "sk-fin-2",
                name: "report",
                version: "2.0.0",
                body: "FINANCE-V2",
                age_days: 1,
                draft: false,
                group: FIN,
            },
        )
        .await;

        let loaded = call(&app, &key, ask::TOOL_LOAD, json!({"skill_name": "report"})).await;
        assert!(loaded.contains("MY-VERSION"), "{loaded}");
        assert!(!loaded.contains("FINANCE-V2"), "{loaded}");
        assert!(loaded.contains(r#"\"version\": \"1.0.0\""#), "{loaded}");
        let read = call(
            &app,
            &key,
            ask::TOOL_READ_RESOURCE,
            json!({"skill_name": "report", "path": "references/notes.md"}),
        )
        .await;
        assert!(read.contains("notes of MY-VERSION"), "{read}");
        assert!(!read.contains("FINANCE-V2"), "{read}");
        let rendered = call(
            &app,
            &key,
            ask::TOOL_RENDER_TEMPLATE,
            json!({"skill_name": "report", "template": "references/notes.md", "vars": {}}),
        )
        .await;
        assert!(!rendered.contains("FINANCE-V2"), "{rendered}");
        let listed = call(&app, &key, ask::TOOL_LIST, json!({})).await;
        assert!(listed.contains("report 1.0.0"), "{listed}");
        assert!(!listed.contains("report 2.0.0"), "{listed}");
    }
}
