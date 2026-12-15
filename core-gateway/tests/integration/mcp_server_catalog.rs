// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! `GET /v1/proxy/mcp` lists exactly the servers whose route serves the
//! caller, with the counts the route's own lists answer.
//!
//! | case | listed |
//! |---|---|
//! | a server the key's group is granted | yes, with its URL and counts |
//! | a server no group of the caller's is granted | no |
//! | a disabled server, or one whose configuration is disabled | no |
//! | a tool the group's filter disables | not counted |
//! | a user in two groups, one disabling a tool, the other allowing it | counted (allow-wins) |
//! | the two groups granted the server through two configurations | each group's own filter |
//! | a virtual server the group is granted | yes, on `/v1/proxy/vmcp/{id}` |
//! | no credential | 401 |
//!
//! The answer has no member its declared schema lacks, and pages by the
//! shared offset contract.

use axum::Router;
use axum::http::StatusCode;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use brutor_gateway_core::models::auth::{
    AuthContext, AuthType, CredentialAssurance, CredentialKind,
};
use brutor_gateway_core::services::mcp_catalog;

use crate::common;

use super::runtime_list_answers::openapi_declared;

const T: &str = "t-mcpcat";
const RG: &str = "rg-mcpcat";
const RG_B: &str = "rg-mcpcat-b";
const SERVER: &str = "ms-mcpcat";
const UNGRANTED: &str = "ms-mcpcat-ungranted";
const DISABLED: &str = "ms-mcpcat-disabled";
const CFG: &str = "cfg-mcpcat";
const CFG_B: &str = "cfg-mcpcat-b";
const PATH: &str = "/v1/proxy/mcp";

async fn set_capabilities(pool: &PgPool, server: &str, caps: Value) {
    sqlx::query("UPDATE mcp_servers SET capabilities = $2 WHERE id = $1")
        .bind(server)
        .bind(caps)
        .execute(pool)
        .await
        .expect("capabilities");
}

fn tools() -> Value {
    json!({
        "tools": [{"name": "read"}, {"name": "write"}, {"name": "admin"}],
        "resources": [{"uri": "file:///a"}],
        "prompts": [],
        "resource_templates": [{"uriTemplate": "file:///{p}"}]
    })
}

/// The tenant, [`RG`] granted [`SERVER`] (through [`CFG`]), an ungranted
/// and a disabled server, and a key bound to [`RG`].
async fn seed(pool: &PgPool) -> String {
    common::seed_tenant(pool, T).await;
    common::seed_resource_group(pool, RG, T).await;
    for s in [SERVER, UNGRANTED, DISABLED] {
        common::seed_mcp_server(pool, s, T, s).await;
        set_capabilities(pool, s, tools()).await;
    }
    common::seed_server_config(pool, CFG, T, SERVER).await;
    common::bind_server_config_to_rg(pool, CFG, RG).await;
    common::seed_server_config(pool, "cfg-mcpcat-ungranted", T, UNGRANTED).await;
    common::seed_server_config(pool, "cfg-mcpcat-disabled", T, DISABLED).await;
    common::bind_server_config_to_rg(pool, "cfg-mcpcat-disabled", RG).await;
    sqlx::query("UPDATE mcp_servers SET enabled = false WHERE id = $1")
        .bind(DISABLED)
        .execute(pool)
        .await
        .unwrap();
    common::seed_api_key(pool, T, RG, None, "key-mcpcat").await
}

async fn get(app: &Router, key: Option<&str>, uri: &str) -> (StatusCode, Value) {
    let resp = app
        .clone()
        .oneshot(common::build_get_request(uri, key, Some(T)))
        .await
        .expect("router");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

fn declared(served: &Value) {
    let document =
        brutor_gateway_core::builder::GatewayBuilder::openapi_document(&[]).expect("document");
    let schema = openapi_declared::answer_schema(&document, PATH, "get", "200").expect("schema");
    let gaps = openapi_declared::gaps(&document, schema, served);
    assert!(gaps.is_empty(), "{gaps:?} in {served}");
}

fn ids(body: &Value) -> Vec<String> {
    body["servers"]
        .as_array()
        .expect("servers")
        .iter()
        .map(|s| s["id"].as_str().unwrap().to_string())
        .collect()
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_key_is_listed_exactly_the_servers_its_group_is_granted(pool: PgPool) {
    let key = seed(&pool).await;
    let app = common::edition_app(pool.clone());
    let (status, body) = get(&app, Some(&key), PATH).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    declared(&body);
    assert_eq!(ids(&body), vec![SERVER.to_string()], "{body}");
    let s = &body["servers"][0];
    assert!(
        s["url"]
            .as_str()
            .unwrap()
            .ends_with("/v1/proxy/mcp/ms-mcpcat"),
        "{s}"
    );
    assert_eq!(s["kind"], "mcp");
    assert_eq!(s["transport"], "streamable_http");
    assert_eq!(s["auth"]["header"], "Authorization");
    assert_eq!(s["auth"]["user_oauth"], false);
    assert_eq!(
        s["capabilities"],
        json!({"tools": 3, "resources": 1, "prompts": 0, "resource_templates": 1})
    );
    assert_eq!(s["skills_extension"], false);
    assert_eq!(body["total"], 1);
    assert_eq!(body["limit"], 1000);
    assert_eq!(body["offset"], 0);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_disabled_configuration_lists_nothing(pool: PgPool) {
    let key = seed(&pool).await;
    sqlx::query("UPDATE server_configs SET enabled = false WHERE id = $1")
        .bind(CFG)
        .execute(&pool)
        .await
        .unwrap();
    let app = common::edition_app(pool.clone());
    let (status, body) = get(&app, Some(&key), PATH).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(ids(&body).is_empty(), "{body}");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_tool_the_filter_disables_is_not_counted(pool: PgPool) {
    let key = seed(&pool).await;
    // A group's filter lists its tools (an unlisted one is denied once any
    // is listed, `usage::GroupCapabilityRules`).
    filter(
        &pool,
        RG,
        CFG,
        &[
            ("read", "enabled"),
            ("write", "enabled"),
            ("admin", "disabled"),
        ],
    )
    .await;
    let app = common::edition_app(pool.clone());
    let (_, body) = get(&app, Some(&key), PATH).await;
    assert_eq!(body["servers"][0]["capabilities"]["tools"], 2, "{body}");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn no_credential_is_refused(pool: PgPool) {
    seed(&pool).await;
    let app = common::edition_app(pool.clone());
    let (status, _) = get(&app, None, PATH).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn pages_concatenate_to_the_whole_list(pool: PgPool) {
    let key = seed(&pool).await;
    for i in 0..4 {
        let id = format!("ms-mcpcat-page-{i}");
        let cfg = format!("cfg-mcpcat-page-{i}");
        common::seed_mcp_server(&pool, &id, T, &id).await;
        common::seed_server_config(&pool, &cfg, T, &id).await;
        common::bind_server_config_to_rg(&pool, &cfg, RG).await;
    }
    let app = common::edition_app(pool.clone());
    let (_, whole) = get(&app, Some(&key), PATH).await;
    let whole = ids(&whole);
    assert_eq!(whole.len(), 5);
    let mut sorted = whole.clone();
    sorted.sort();
    assert_eq!(whole, sorted, "name order (names are the ids here)");
    let mut seen = Vec::new();
    for offset in (0..5).step_by(2) {
        let (status, body) =
            get(&app, Some(&key), &format!("{PATH}?limit=2&offset={offset}")).await;
        assert_eq!(status, StatusCode::OK);
        declared(&body);
        assert_eq!(body["total"], 5);
        seen.extend(ids(&body));
    }
    assert_eq!(seen, whole);
    for bad in ["limit=1001", "limit=0", "offset=-1"] {
        let (status, _) = get(&app, Some(&key), &format!("{PATH}?{bad}")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");
    }
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_granted_virtual_server_is_listed_on_its_route(pool: PgPool) {
    let key = seed(&pool).await;
    sqlx::query(
        "INSERT INTO virtual_servers (id, tenant_id, name, capabilities, owner, enabled) \
         VALUES ('vs-mcpcat', $1, 'vs-mcpcat', '{}'::json, 'tenant', true)",
    )
    .bind(T)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO server_configs \
         (id, tenant_id, name, priority, is_default, enabled, usage_count, virtual_server_id) \
         VALUES ('cfg-mcpcat-vs', $1, 'cfg-mcpcat-vs', 0, false, true, 0, 'vs-mcpcat')",
    )
    .bind(T)
    .execute(&pool)
    .await
    .unwrap();
    common::bind_server_config_to_rg(&pool, "cfg-mcpcat-vs", RG).await;
    let app = common::edition_app(pool.clone());
    let (_, body) = get(&app, Some(&key), PATH).await;
    declared(&body);
    let vs = body["servers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["id"] == "vs-mcpcat")
        .unwrap_or_else(|| panic!("the virtual server is listed: {body}"));
    assert_eq!(vs["kind"], "virtual");
    assert!(
        vs["url"]
            .as_str()
            .unwrap()
            .ends_with("/v1/proxy/vmcp/vs-mcpcat")
    );
}

fn user(user_id: i32) -> AuthContext {
    AuthContext {
        credential_kind: CredentialKind::HumanSession,
        credential_assurance: None::<CredentialAssurance>,
        credential_ref: None,
        credential_detail: Default::default(),
        identity_verdict: None,
        auth_type: AuthType::GatewayJwt,
        tenant_id: T.to_string(),
        gateway_user_id: Some(user_id.to_string()),
        gateway_username: None,
        gateway_tenant_id: None,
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
        resolved_group_id: None,
        actor_agent_id: None,
        session_token_type: None,
        agent_impl: Default::default(),
        admission_hold: None,
        fallback_admission: None,
    }
}

/// `group`'s tool filter on `config`, one row per tool.
async fn filter(pool: &PgPool, group: &str, config: &str, tools: &[(&str, &str)]) {
    for (tool, access) in tools {
        common::set_mcp_capability_filter(pool, T, group, config, "tool", tool, access).await;
    }
}

/// A person in two groups that grant the server, each through a
/// configuration of its own (the filter of a group is stored against the
/// configuration it is granted the server through): one disables `admin`,
/// the other allows it. Allow-wins: `admin` is served, so it is counted; the
/// tool both disable is not.
#[sqlx::test(migrations = "./tests/migrations")]
async fn several_groups_are_weighed_allow_wins(pool: PgPool) {
    seed(&pool).await;
    common::seed_resource_group(&pool, RG_B, T).await;
    common::seed_server_config(&pool, CFG_B, T, SERVER).await;
    common::bind_server_config_to_rg(&pool, CFG_B, RG_B).await;
    common::seed_end_user(&pool, 1, T).await;
    common::add_direct_membership(&pool, 1, RG, T).await;
    common::add_direct_membership(&pool, 1, RG_B, T).await;
    filter(
        &pool,
        RG,
        CFG,
        &[
            ("read", "enabled"),
            ("write", "disabled"),
            ("admin", "disabled"),
        ],
    )
    .await;
    filter(
        &pool,
        RG_B,
        CFG_B,
        &[
            ("read", "enabled"),
            ("write", "disabled"),
            ("admin", "enabled"),
        ],
    )
    .await;
    let state = common::build_test_state(pool.clone());
    let listed = mcp_catalog::available(&state, &user(1), T, 0)
        .await
        .expect("list");
    let s = listed.iter().find(|s| s.id == SERVER).expect("listed");
    assert_eq!(
        s.counts.tools, 2,
        "read and admin are served, write is not: {s:?}"
    );
    assert!(listed.iter().all(|s| s.id != UNGRANTED && s.id != DISABLED));
}

/// A person in no group that grants anything is listed nothing (default deny).
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_person_in_no_granting_group_is_listed_nothing(pool: PgPool) {
    seed(&pool).await;
    common::seed_end_user(&pool, 2, T).await;
    let state = common::build_test_state(pool.clone());
    let listed = mcp_catalog::available(&state, &user(2), T, 0)
        .await
        .expect("list");
    assert!(listed.is_empty(), "{listed:?}");
}
