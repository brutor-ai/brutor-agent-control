// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! A call through a virtual MCP server joins its run as the caller's own
//! request did (`services::carried_continuity`), over a real loopback, for
//! every kind of caller:
//! - a run handle issued for one AI System, presented through the virtual
//!   server by a credential acting for another, is refused as another AI
//!   System's handle (`ai_system_mismatch`), as it is on a direct call;
//! - a caller authenticated by an MCP access token issued for the virtual
//!   server (its delegation to the member) or by a Portal session (held in
//!   the Enterprise suite, which reads the session cookie) keeps its
//!   continuity on the member's route: the principal the carried value is
//!   bound to is the same on both sides, so the member's row reads what the
//!   caller presented and never `sig_failed`.

use std::time::Duration;

use reqwest::StatusCode;
use serde_json::{Value, json};
use sqlx::PgPool;
use wiremock::matchers::{body_partial_json, method};
use wiremock::{Mock, MockServer, ResponseTemplate};

use super::mcp_oauth_token as mot;
use crate::common;

// ---------------------------------------------------------------------------
// A handle of another AI System
// ---------------------------------------------------------------------------

const T: &str = "tenant-vmc";
/// The AI System the handle is issued for.
const SYS_X: &str = "sys-vmc-x";
/// The AI System the call acts for, which grants the servers.
const SYS_Y: &str = "sys-vmc-y";
const SRV: &str = "ms-vmc";
const VS: &str = "vs-vmc";
const TOOL: &str = "lookup";
/// One agent, a key of it in each AI System: one principal
/// (`agent:<id>`), so the handle is the caller's own and only its AI System
/// differs.
const AGENT: &str = "agent-vmc";

struct World {
    base: String,
    /// The agent's key in [`SYS_X`].
    key_x: String,
    /// The agent's key in [`SYS_Y`].
    key_y: String,
    upstream: MockServer,
    state: brutor_gateway_core::services::SharedState,
}

async fn upstream() -> MockServer {
    let mock = MockServer::start().await;
    Mock::given(method("POST"))
        .and(body_partial_json(json!({"method": "tools/call"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0", "id": 1,
            "result": {"content": [{"type": "text", "text": "served"}]}
        })))
        .mount(&mock)
        .await;
    mock
}

async fn seed_system(pool: &PgPool, id: &str) {
    common::seed_resource_group(pool, id, T).await;
    sqlx::query(
        "UPDATE resource_groups SET group_type = 'AI_SYSTEM', system_kind = 'agent', \
         run_continuity = 'optional' WHERE id = $1",
    )
    .bind(id)
    .execute(pool)
    .await
    .expect("the AI System");
}

/// An agent key bound to `group`.
async fn agent_key(pool: &PgPool, group: &str, name: &str) -> String {
    let key = common::seed_api_key(pool, T, group, None, name).await;
    sqlx::query("UPDATE api_keys SET agent_id = $1 WHERE tenant_id = $2 AND name = $3")
        .bind(AGENT)
        .bind(T)
        .bind(name)
        .execute(pool)
        .await
        .expect("bind the key to the agent");
    key
}

async fn world(pool: &PgPool) -> World {
    let upstream = upstream().await;
    common::seed_tenant(pool, T).await;
    seed_system(pool, SYS_X).await;
    seed_system(pool, SYS_Y).await;
    sqlx::query(
        "INSERT INTO agent_identities (id, tenant_id, name, source, enabled, status, default_deny) \
         VALUES ($1, $2, $1, 'manual', true, 'active', false)",
    )
    .bind(AGENT)
    .bind(T)
    .execute(pool)
    .await
    .expect("the agent");
    let key_x = agent_key(pool, SYS_X, "vmc-key-x").await;
    let key_y = agent_key(pool, SYS_Y, "vmc-key-y").await;

    common::seed_mcp_server_with_base_url(pool, SRV, T, SRV, &upstream.uri()).await;
    common::seed_server_config(pool, "sc-vmc", T, SRV).await;
    common::bind_server_config_to_rg(pool, "sc-vmc", SYS_Y).await;
    let capabilities = json!({
        "tools": [{"server_id": SRV, "capability_name": TOOL, "exposed_name": TOOL,
                   "tool_def": {"name": TOOL, "inputSchema": {"type": "object"}}}],
        "resources": [],
        "prompts": [],
        "mappings": {"tools": {TOOL: {"server_id": SRV, "capability_name": TOOL}},
                     "resources": {}, "prompts": {}},
    });
    sqlx::query(
        "INSERT INTO virtual_servers (id, tenant_id, name, capabilities, owner, enabled) \
         VALUES ($1, $2, $1, $3, 'tenant', true)",
    )
    .bind(VS)
    .bind(T)
    .bind(sqlx::types::Json(capabilities))
    .execute(pool)
    .await
    .expect("the virtual server");
    sqlx::query(
        "INSERT INTO server_configs (id, tenant_id, name, priority, is_default, enabled, \
         usage_count, virtual_server_id) VALUES ($1, $2, $1, 0, false, true, 0, $3)",
    )
    .bind("sc-vmc-vs")
    .bind(T)
    .bind(VS)
    .execute(pool)
    .await
    .expect("the virtual server's configuration");
    common::bind_server_config_to_rg(pool, "sc-vmc-vs", SYS_Y).await;

    // The virtual server delegates over the loopback to the port the gateway
    // listens on: serve the composition on a real one.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("a port");
    let addr = listener.local_addr().expect("the port");
    let mut state = common::new_state(pool.clone());
    state.config.listen_addr = addr.to_string();
    let gateway = common::compose(state, crate::composition::extensions());
    let app = gateway.app;
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await
        .expect("serve");
    });
    World {
        base: format!("http://{addr}"),
        key_x,
        key_y,
        upstream,
        state: gateway.state,
    }
}

/// A run opened by `key`: its handle.
async fn open_run(w: &World, key: &str) -> String {
    let resp = reqwest::Client::new()
        .post(format!("{}/v1/runs", w.base))
        .header("authorization", format!("Bearer {key}"))
        .header("x-tenant-id", T)
        .send()
        .await
        .expect("open a run");
    assert_eq!(resp.status(), StatusCode::CREATED);
    resp.headers()["x-brutor-run-id"]
        .to_str()
        .expect("the handle")
        .to_owned()
}

/// `tools/call` of [`TOOL`] by `key` presenting `handle`, on the virtual
/// server's route or on the member's own.
async fn call(w: &World, key: &str, handle: &str, through_vs: bool) -> (StatusCode, Value) {
    let url = if through_vs {
        format!("{}/v1/proxy/vmcp/{VS}", w.base)
    } else {
        format!("{}/v1/proxy/mcp/{SRV}", w.base)
    };
    let resp = reqwest::Client::new()
        .post(url)
        .header("authorization", format!("Bearer {key}"))
        .header("x-tenant-id", T)
        .header("accept", "application/json")
        .header("x-brutor-run-id", handle)
        .json(&json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                      "params": {"name": TOOL, "arguments": {}}}))
        .send()
        .await
        .expect("the gateway answers");
    let status = resp.status();
    let text = resp.text().await.expect("a body");
    (
        status,
        serde_json::from_str(&text).unwrap_or(Value::String(text)),
    )
}

async fn calls_received(mock: &MockServer) -> usize {
    mock.received_requests()
        .await
        .unwrap_or_default()
        .iter()
        .filter(|r| {
            serde_json::from_slice::<Value>(&r.body).is_ok_and(|b| b["method"] == "tools/call")
        })
        .count()
}

/// Refused as a handle of another AI System: `403 RUN_PRINCIPAL_MISMATCH`,
/// reason `ai_system_mismatch`, presented `handle`.
fn refused_as_another_systems(answer: &(StatusCode, Value)) {
    let (status, body) = answer;
    assert_eq!(*status, StatusCode::FORBIDDEN, "{body}");
    let text = body.to_string();
    assert!(text.contains("RUN_PRINCIPAL_MISMATCH"), "{body}");
    assert!(text.contains("\"reason\":\"ai_system_mismatch\""), "{body}");
    assert!(text.contains("\"presented\":\"handle\""), "{body}");
    assert!(body.get("result").is_none(), "{body}");
}

/// A handle issued for [`SYS_X`] and presented by the same agent's key of
/// [`SYS_Y`] is another AI System's handle: refused on the member's own
/// route, and refused the same way through the virtual server, which never
/// turns it into a chain the member accepts. The upstream is never called;
/// a handle of [`SYS_Y`] itself is served both ways.
#[sqlx::test(migrations = "./tests/migrations")]
async fn another_ai_systems_handle_is_refused_through_the_virtual_server(pool: PgPool) {
    let w = world(&pool).await;
    common::install_issuing_keyring(&w.state).await;
    let of_x = open_run(&w, &w.key_x).await;

    refused_as_another_systems(&call(&w, &w.key_y, &of_x, false).await);
    refused_as_another_systems(&call(&w, &w.key_y, &of_x, true).await);
    assert_eq!(calls_received(&w.upstream).await, 0, "the upstream ran");

    let of_y = open_run(&w, &w.key_y).await;
    for through_vs in [false, true] {
        let (status, body) = call(&w, &w.key_y, &of_y, through_vs).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(body.get("result").is_some(), "{body}");
    }
    assert_eq!(calls_received(&w.upstream).await, 2);
}

// ---------------------------------------------------------------------------
// Delegated and Portal callers keep their continuity on the member
// ---------------------------------------------------------------------------

/// `(trace_continuity, root_task_id)` of every `tools/call` row of `server`
/// in the OAuth world's tenant, once `expected` were written.
async fn member_rows(pool: &PgPool, server: &str, expected: usize) -> Vec<(String, String)> {
    for _ in 0..100 {
        let rows: Vec<(Option<String>, Option<String>)> = sqlx::query_as(
            "SELECT trace_continuity, root_task_id FROM proxy_logs \
              WHERE tenant_id = $1 AND server_id = $2 AND mcp_capability_name IS NOT NULL \
              ORDER BY timestamp",
        )
        .bind(super::oauth_routes::T)
        .bind(server)
        .fetch_all(pool)
        .await
        .unwrap();
        if rows.len() >= expected {
            return rows
                .into_iter()
                .map(|(c, r)| (c.unwrap_or_default(), r.unwrap_or_default()))
                .collect();
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("the member's rows were not written");
}

/// Through the virtual server with the caller's `credential` headers: a
/// call that presents no run, then one that asserts a run id of its own.
/// Each is served by the plain member, whose rows read the caller's
/// continuity (`minted`, then `client_asserted` on the asserted run), never
/// `sig_failed`: the carried value verified on the member's route for the
/// same principal.
pub(crate) async fn the_member_reads_the_callers_continuity(
    pool: &PgPool,
    base: &str,
    credential: &[(&str, String)],
) {
    let send = |run: Option<String>| async move {
        let mut req = reqwest::Client::new()
            .post(format!("{base}/v1/proxy/vmcp/{}", mot::VS))
            .header("x-tenant-id", super::oauth_routes::T)
            .header("accept", "application/json")
            .json(&mot::call("echo"));
        for (name, value) in credential {
            req = req.header(*name, value);
        }
        if let Some(run) = run {
            req = req.header("x-brutor-run-id", run);
        }
        let resp = req.send().await.expect("the gateway answers");
        let status = resp.status();
        (status, resp.json::<Value>().await.unwrap_or(Value::Null))
    };
    for run in [None, Some(ulid::Ulid::new().to_string())] {
        let (status, body) = send(run).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(body.get("error").is_none(), "{body}");
    }

    let rows = member_rows(pool, mot::PLAIN, 2).await;
    let continuities: Vec<&str> = rows.iter().map(|(c, _)| c.as_str()).collect();
    assert_eq!(
        continuities,
        vec!["minted", "client_asserted"],
        "the member's rows: {rows:?}"
    );
    assert_ne!(rows[1].1, rows[0].1, "the asserted run is its own");
}

/// A caller authenticated by an MCP access token issued for the virtual
/// server, delegated to the member with its proof. (A Portal session, a
/// browser cookie only the Enterprise gateway reads, is held the same in
/// the Enterprise suite's `vmcp_portal_continuity`.)
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_delegated_access_tokens_continuity_reaches_the_member(pool: PgPool) {
    let (w, _plain, base) = mot::vmcp_world(&pool).await;
    let state = &w.state;
    let audience = brutor_gateway_core::services::mcp_access_token::resource(
        &mot::public(state),
        "vmcp",
        mot::VS,
    );
    let token = mot::token_with(
        state,
        state.oauth_token_manager.mcp_token_keys(),
        super::oauth_routes::T,
        super::oauth_routes::SRV,
        &audience,
        mot::now(),
    )
    .await;
    the_member_reads_the_callers_continuity(
        &pool,
        &base,
        &[("authorization", format!("Bearer {token}"))],
    )
    .await;
}
