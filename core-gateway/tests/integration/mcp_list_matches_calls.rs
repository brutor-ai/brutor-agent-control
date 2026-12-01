// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! An MCP list names exactly the capabilities whose call would be served.
//!
//! `tools/list` (and the other lists) on `/v1/proxy/mcp/{server}` were
//! filtered by the capability filter rows alone, with "no row means allow
//! all": a group's default that refuses its tools, the AI System's
//! suspension, and an agent's own grants did not reach the list, so the
//! caller was offered tools every call of which is refused. A Virtual MCP
//! server listed, besides, the tools of upstream servers the caller cannot
//! reach at all.
//!
//! The rule held here: the list is the set of tools whose `tools/call`, on
//! the same route with the same credential, is served (at once, or after the
//! approval it asks for), no fewer and not one more. A Virtual MCP server
//! lists what the upstream route lists, since it delegates every call there.

use std::collections::BTreeSet;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use wiremock::matchers::{body_partial_json, method};
use wiremock::{Mock, MockServer, ResponseTemplate};

use super::workload_identity as wl;
use crate::common;

const T: &str = "tenant-mlm";
/// Holds [`SERVER`]; no filter, no default: every tool of it is open.
const RG: &str = "rg-mlm";
/// Holds [`SERVER`]; its group-wide default disables tools.
const RG_CLOSED: &str = "rg-mlm-closed";
/// Holds [`SERVER`]; its AI System is suspended.
const RG_SUSPENDED: &str = "rg-mlm-suspended";
/// Holds [`OTHER_SERVER`] only.
const RG_OTHER: &str = "rg-mlm-other";
const SERVER: &str = "ms-mlm";
const OTHER_SERVER: &str = "ms-mlm-other";
const VSERVER: &str = "vs-mlm";
const TOOLS: [&str; 3] = ["mlm_read", "mlm_write", "mlm_admin"];
const OTHER_TOOL: &str = "mlm_elsewhere";
/// Default-deny, member of [`RG`], granted `mlm_read` only.
const AGENT: &str = "agent-mlm";
const SUB: &str = "spiffe://mlm.example/agent";
const ISSUER: &str = "https://idp.mlm.example/";
const KID: &str = "kid-mlm";

struct World {
    _mcp: MockServer,
    _jwks: MockServer,
}

async fn upstream(tools: &[&str]) -> MockServer {
    let mock = MockServer::start().await;
    let listed: Vec<Value> = tools
        .iter()
        .map(|t| json!({"name": t, "description": t, "inputSchema": {"type": "object"}}))
        .collect();
    Mock::given(method("POST"))
        .and(body_partial_json(json!({"method": "tools/list"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0", "id": 1, "result": {"tools": listed}
        })))
        .mount(&mock)
        .await;
    Mock::given(method("POST"))
        .and(body_partial_json(json!({"method": "tools/call"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0", "id": 1,
            "result": {"content": [{"type": "text", "text": "done"}]}
        })))
        .mount(&mock)
        .await;
    mock
}

async fn seed(pool: &PgPool) -> World {
    let mcp = upstream(&TOOLS).await;
    let other = upstream(&[OTHER_TOOL]).await;
    common::seed_tenant(pool, T).await;
    for group in [RG, RG_CLOSED, RG_SUSPENDED, RG_OTHER] {
        common::seed_resource_group(pool, group, T).await;
    }
    sqlx::query(
        "UPDATE resource_groups SET mcp_global_governance = \
         '{\"default_tool_access\": \"disabled\"}'::json WHERE id = $1",
    )
    .bind(RG_CLOSED)
    .execute(pool)
    .await
    .expect("close the group's tools");
    sqlx::query("UPDATE resource_groups SET autonomy_level = 'suspended' WHERE id = $1")
        .bind(RG_SUSPENDED)
        .execute(pool)
        .await
        .expect("suspend");
    for (server, uri) in [(SERVER, mcp.uri()), (OTHER_SERVER, other.uri())] {
        common::seed_mcp_server_with_base_url(pool, server, T, server, &uri).await;
        common::seed_server_config(pool, &format!("sc-{server}"), T, server).await;
    }
    for group in [RG, RG_CLOSED, RG_SUSPENDED] {
        common::bind_server_config_to_rg(pool, &format!("sc-{SERVER}"), group).await;
    }
    common::bind_server_config_to_rg(pool, &format!("sc-{OTHER_SERVER}"), RG_OTHER).await;

    // A virtual server over both upstreams, as the control plane's
    // normalizer writes its capabilities.
    let entries: Vec<Value> = TOOLS
        .iter()
        .map(|t| (SERVER, *t))
        .chain([(OTHER_SERVER, OTHER_TOOL)])
        .map(|(server, tool)| {
            json!({"server_id": server, "capability_name": tool, "exposed_name": tool,
                   "tool_def": {"name": tool, "inputSchema": {"type": "object"}}})
        })
        .collect();
    sqlx::query(
        "INSERT INTO virtual_servers (id, tenant_id, name, capabilities, owner, enabled) \
         VALUES ($1, $2, $1, $3, 'tenant', true)",
    )
    .bind(VSERVER)
    .bind(T)
    .bind(sqlx::types::Json(json!({"tools": entries})))
    .execute(pool)
    .await
    .expect("the virtual server");
    // Granted to the groups of [`SERVER`], not to [`RG_OTHER`].
    sqlx::query(
        "INSERT INTO server_configs (id, tenant_id, name, priority, is_default, enabled, \
         usage_count, virtual_server_id) VALUES ($1, $2, $1, 0, false, true, 0, $3)",
    )
    .bind(format!("sc-{VSERVER}"))
    .bind(T)
    .bind(VSERVER)
    .execute(pool)
    .await
    .expect("the virtual server's configuration");
    for group in [RG, RG_CLOSED, RG_SUSPENDED] {
        common::bind_server_config_to_rg(pool, &format!("sc-{VSERVER}"), group).await;
    }

    let jwks = wl::mock_jwks(KID).await;
    wl::seed_idp(pool, "idp-mlm", T, ISSUER, &format!("{}/jwks", jwks.uri())).await;
    wl::seed_agent_with_idp(pool, AGENT, T, "idp-mlm", SUB).await;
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
         VALUES ('g-mlm', $1, $2, 'mcp_tool', 'ms-mlm/mlm_read', 'allow', true)",
    )
    .bind(T)
    .bind(AGENT)
    .execute(pool)
    .await
    .expect("grant");
    World {
        _mcp: mcp,
        _jwks: jwks,
    }
}

fn rpc(path: &str, bearer: &str, body: Value) -> Request<Body> {
    let mut req = common::build_post_request(path, body, Some(bearer), Some(T));
    req.headers_mut()
        .insert("accept", "application/json".parse().expect("accept"));
    req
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

fn names(body: &Value) -> BTreeSet<String> {
    body["result"]["tools"]
        .as_array()
        .unwrap_or_else(|| panic!("no tools in {body}"))
        .iter()
        .map(|t| t["name"].as_str().expect("a name").to_string())
        .collect()
}

async fn listed(app: &Router, path: &str, bearer: &str) -> BTreeSet<String> {
    let (status, body) = send(
        app,
        rpc(
            path,
            bearer,
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{path}: {body}");
    names(&body)
}

/// The tools of `server` whose call is served: a 200 with a result, or the
/// approval the call asks for (428 / 202).
async fn callable(app: &Router, server: &str, bearer: &str, tools: &[&str]) -> BTreeSet<String> {
    let mut served = BTreeSet::new();
    for tool in tools {
        let (status, body) = send(
            app,
            rpc(
                &format!("/v1/proxy/mcp/{server}"),
                bearer,
                json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                       "params": {"name": tool, "arguments": {}}}),
            ),
        )
        .await;
        let served_now = status == StatusCode::OK && body.get("result").is_some();
        if served_now
            || status == StatusCode::PRECONDITION_REQUIRED
            || status == StatusCode::ACCEPTED
        {
            served.insert(tool.to_string());
        }
    }
    served
}

fn set(tools: &[&str]) -> BTreeSet<String> {
    tools.iter().map(|t| t.to_string()).collect()
}

/// The route's list, the upstream calls, and the virtual server's list agree.
async fn holds(app: &Router, label: &str, bearer: &str, expected: &[&str]) {
    let direct = listed(app, &format!("/v1/proxy/mcp/{SERVER}"), bearer).await;
    let calls = callable(app, SERVER, bearer, &TOOLS).await;
    assert_eq!(
        direct, calls,
        "{label}: the list names exactly the tools served"
    );
    assert_eq!(direct, set(expected), "{label}: the tools");
    let virtual_list = listed(app, &format!("/v1/proxy/vmcp/{VSERVER}"), bearer).await;
    assert_eq!(
        virtual_list, direct,
        "{label}: the virtual server lists what the upstream route lists, \
         and nothing of a server the caller cannot reach"
    );
}

fn agent_token() -> String {
    wl::mint_token(
        ISSUER,
        SUB,
        KID,
        (common::db_now().unix_seconds() + 3600) as usize,
    )
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_group_key_lists_every_open_tool(pool: PgPool) {
    let _world = seed(&pool).await;
    let key = common::seed_api_key(&pool, T, RG, None, "key-mlm").await;
    holds(
        &common::edition_app(pool.clone()),
        "group key",
        &key,
        &TOOLS,
    )
    .await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_groups_default_that_disables_tools_lists_none(pool: PgPool) {
    let _world = seed(&pool).await;
    let key = common::seed_api_key(&pool, T, RG_CLOSED, None, "key-mlm-closed").await;
    holds(
        &common::edition_app(pool.clone()),
        "closed group",
        &key,
        &[],
    )
    .await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_suspended_ai_systems_key_lists_none(pool: PgPool) {
    let _world = seed(&pool).await;
    let key = common::seed_api_key(&pool, T, RG_SUSPENDED, None, "key-mlm-suspended").await;
    holds(&common::edition_app(pool.clone()), "suspended", &key, &[]).await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_agent_lists_the_tools_its_grants_allow(pool: PgPool) {
    let _world = seed(&pool).await;
    holds(
        &common::edition_app(pool.clone()),
        "workload token",
        &agent_token(),
        &["mlm_read"],
    )
    .await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_key_bound_to_an_agent_lists_the_tools_its_grants_allow(pool: PgPool) {
    let _world = seed(&pool).await;
    let key = common::seed_api_key(&pool, T, RG, None, "key-mlm-agent").await;
    sqlx::query("UPDATE api_keys SET agent_id = $1 WHERE name = 'key-mlm-agent'")
        .bind(AGENT)
        .execute(&pool)
        .await
        .expect("bind the key to the agent");
    holds(
        &common::edition_app(pool.clone()),
        "key bound to an agent",
        &key,
        &["mlm_read"],
    )
    .await;
}

/// A virtual server is granted to groups as an MCP server is: a caller in no
/// group that grants it is refused it (every method), and so learns nothing
/// of what it is made of.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_virtual_server_is_refused_to_a_group_it_is_not_granted_to(pool: PgPool) {
    let _world = seed(&pool).await;
    let app = common::edition_app(pool.clone());
    let key = common::seed_api_key(&pool, T, RG_OTHER, None, "key-mlm-other").await;
    for method in ["initialize", "tools/list", "resources/list", "prompts/list"] {
        let (status, body) = send(
            &app,
            rpc(
                &format!("/v1/proxy/vmcp/{VSERVER}"),
                &key,
                json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": {}}),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method}: {body}");
    }
    let (status, body) = send(
        &app,
        rpc(
            &format!("/v1/proxy/vmcp/{VSERVER}"),
            &key,
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                   "params": {"name": OTHER_TOOL, "arguments": {}}}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "tools/call: {body}");
    // Granted, the same key's group is served it.
    common::bind_server_config_to_rg(&pool, &format!("sc-{VSERVER}"), RG_OTHER).await;
    let listed = listed(&app, &format!("/v1/proxy/vmcp/{VSERVER}"), &key).await;
    assert_eq!(listed, set(&[OTHER_TOOL]));
}
