// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! A grant that denies tool risk refuses a tool whose risk is not known.
//!
//! The MCP route read a tool's risk classes from its server's discovered
//! capabilities; a tool that was not there (never discovered, discovered
//! before the tool appeared, or whose annotations could not be read) got an
//! empty set, and an empty set intersects no deny list: a grant with
//! `deny_tool_risk: ["destructive"]` let a destructive tool through as long
//! as discovery had not seen it.
//!
//! Now a tool's risk is known only from a definition of it: the server's
//! discovered capabilities (re-read from the database when the cached copy
//! lacks the tool), the last `tools/list` this gateway relayed for the
//! server, or the control plane's latest capability snapshot. Otherwise it
//! is unknown, and a grant that carries `deny_tool_risk` refuses the call
//! (`tool_risk_unknown`), on the live call and on its replay. A grant with
//! no risk constraint is not affected.

use axum::body::Body;
use axum::http::Request;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use brutor_gateway_core::services::SharedState;
use brutor_gateway_core::services::replay::executor::{self, ActionVerdict};

use super::replay_parity::{add_member, mint_from_live};
use super::run_actions;
use super::run_controls_parity::{self as rc, Caller, Surface, T};
use crate::common;

const SYSTEM: &str = "rg-tru";

async fn grant(pool: &PgPool, constraints: Value) {
    sqlx::query(
        "INSERT INTO agent_grants (id, tenant_id, agent_id, action_type, target, effect, enabled, constraints) \
         VALUES ('g-tru', $1, $2, 'mcp_tool', '*/*', 'allow', true, $3)",
    )
    .bind(T)
    .bind(crate::run_controls_parity::agent())
    .bind(constraints)
    .execute(pool)
    .await
    .expect("seed grant");
}

async fn capabilities(pool: &PgPool, caps: Option<Value>) {
    sqlx::query("UPDATE mcp_servers SET capabilities = $2 WHERE id = $1")
        .bind("ms-rcpar")
        .bind(caps)
        .execute(pool)
        .await
        .expect("capabilities");
}

fn deny_destructive() -> Value {
    json!({"deny_tool_risk": ["destructive"]})
}

async fn world(pool: &PgPool) -> (SharedState, String) {
    let up = Box::leak(Box::new(run_actions::upstream(0).await));
    let key = run_actions::world(pool, up, Caller::Agent, SYSTEM).await;
    add_member(pool, crate::run_controls_parity::agent(), SYSTEM).await;
    (common::build_test_state(pool.clone()), key)
}

async fn send(state: &SharedState, key: &str, body: Value) -> (u16, String) {
    let mut req: Request<Body> = rc::request(Surface::Mcp, key);
    *req.body_mut() = Body::from(body.to_string());
    let resp = rc::app(state, Surface::Mcp).oneshot(req).await.unwrap();
    let status = resp.status().as_u16();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&bytes).to_string())
}

async fn call(state: &SharedState, key: &str) -> (u16, String) {
    send(
        state,
        key,
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
               "params": {"name": "do_thing", "arguments": {}}}),
    )
    .await
}

/// The live call is refused for the unknown risk, its audit row says so, and
/// the replay of that row reaches the same refusal.
async fn refused_unknown(pool: &PgPool, state: &SharedState, key: &str) {
    let (status, body) = call(state, key).await;
    assert_eq!(status, 403, "{body}");
    assert!(body.contains("tool_risk_unknown"), "{body}");
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    let roots: Vec<(String,)> = sqlx::query_as(
        "SELECT root_task_id FROM proxy_logs WHERE tenant_id = $1 AND actor_agent_id = $2 \
           AND error_message LIKE '%tool_risk_unknown%'",
    )
    .bind(T)
    .bind(crate::run_controls_parity::agent())
    .fetch_all(pool)
    .await
    .unwrap();
    assert_eq!(roots.len(), 1, "the refusal is recorded");
    let steps = executor::load_actions(pool, T, &roots[0].0).await.unwrap();
    let contract = mint_from_live(pool, SYSTEM, 1).await;
    let verdict = executor::evaluate_action(&contract, &steps[0]).await;
    match verdict {
        ActionVerdict::Denied(reason) => assert!(reason.contains("tool_risk_unknown"), "{reason}"),
        other => panic!("the replay must refuse as the live call did: {other:?}"),
    }
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_tool_discovery_never_saw_is_refused_by_a_risk_constraint(pool: PgPool) {
    let (state, key) = world(&pool).await;
    capabilities(
        &pool,
        Some(json!({"tools": [{"name": "other_tool", "annotations": {"readOnlyHint": true}}]})),
    )
    .await;
    grant(&pool, deny_destructive()).await;
    refused_unknown(&pool, &state, &key).await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_server_never_discovered_is_refused_by_a_risk_constraint(pool: PgPool) {
    let (state, key) = world(&pool).await;
    capabilities(&pool, None).await;
    grant(&pool, deny_destructive()).await;
    refused_unknown(&pool, &state, &key).await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn unreadable_annotations_are_refused_by_a_risk_constraint(pool: PgPool) {
    let (state, key) = world(&pool).await;
    capabilities(
        &pool,
        Some(json!({"tools": [{"name": "do_thing", "annotations": "read-only"}]})),
    )
    .await;
    grant(&pool, deny_destructive()).await;
    refused_unknown(&pool, &state, &key).await;
}

/// Unknown risk refuses only a grant that constrains risk.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_grant_without_a_risk_constraint_is_not_affected(pool: PgPool) {
    let (state, key) = world(&pool).await;
    capabilities(&pool, None).await;
    grant(&pool, json!(null)).await;
    let (status, body) = call(&state, &key).await;
    assert_eq!(status, 200, "{body}");
}

/// The tool appeared after the gateway cached the server: a miss re-reads
/// the server's discovered capabilities, and a newly discovered read-only
/// tool is served.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_tool_discovered_after_the_server_was_cached_is_known(pool: PgPool) {
    let (state, key) = world(&pool).await;
    capabilities(&pool, Some(json!({"tools": []}))).await;
    grant(&pool, deny_destructive()).await;
    // Caches the server without the tool.
    let (status, _) = call(&state, &key).await;
    assert_eq!(status, 403);
    capabilities(
        &pool,
        Some(json!({"tools": [{"name": "do_thing", "annotations": {"readOnlyHint": true}}]})),
    )
    .await;
    // The negative answer is kept briefly; a later call sees the discovery.
    brutor_gateway_core::services::tool_risk::forget_for_tests();
    let (status, body) = call(&state, &key).await;
    assert_eq!(status, 200, "{body}");
}

/// The tool appeared after discovery and the upstream lists it through this
/// gateway: its listed annotations make its risk known.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_tool_the_gateway_saw_listed_is_known(pool: PgPool) {
    let up = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::body_partial_json(
        json!({"method": "tools/list"}),
    ))
    .respond_with(wiremock::ResponseTemplate::new(200).set_body_json(json!({
        "jsonrpc": "2.0", "id": 1,
        "result": {"tools": [{"name": "do_thing", "annotations": {"readOnlyHint": true}}]}
    })))
    .mount(&up)
    .await;
    wiremock::Mock::given(wiremock::matchers::method("POST"))
        .respond_with(wiremock::ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0", "id": 1, "result": {"content": [{"type": "text", "text": "done"}]}
        })))
        .mount(&up)
        .await;
    let up = Box::leak(Box::new(up));
    let key = run_actions::world(&pool, up, Caller::Agent, SYSTEM).await;
    let state = common::build_test_state(pool.clone());
    capabilities(&pool, Some(json!({"tools": []}))).await;
    grant(&pool, deny_destructive()).await;
    brutor_gateway_core::services::tool_risk::forget_for_tests();
    let (status, _) = call(&state, &key).await;
    assert_eq!(status, 403, "unknown before the listing");
    let (status, body) = send(
        &state,
        &key,
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    brutor_gateway_core::services::tool_risk::forget_for_tests();
    let (status, body) = call(&state, &key).await;
    assert_eq!(status, 200, "known from the relayed listing: {body}");
}
