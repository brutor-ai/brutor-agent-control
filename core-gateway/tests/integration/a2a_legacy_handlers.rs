// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! A legacy (A2A 0.3) inbound call to a capability no handler runs is
//! refused as an A2A v1 message is: `UNSUPPORTED_OPERATION`, in the legacy
//! route's envelope, and nothing is created.
//!
//! `POST /v1/proxy/a2a/inbound` answered a capability bound to `noop` (or
//! to nothing) with `200` and an acknowledgement, as if the call had been
//! served, and a handler type the gateway does not run with `501`. A
//! caller could not tell a served call from one nothing ran. Every such
//! call is now refused with `400`, `error.code` `UNSUPPORTED_OPERATION`,
//! naming the card; the built-in demonstration handler is not run on this
//! route, enabled or not (it is an A2A v1 dialog).

use axum::http::StatusCode;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use brutor_gateway_core::services::SharedState;
use brutor_gateway_core::{middleware, routes};

use super::a2a_v1_handlers::{tasks, topology};
use crate::common;

fn legacy_app(state: &SharedState) -> axum::Router {
    axum::Router::new()
        .nest("/v1/proxy/a2a", routes::a2a::router())
        .layer(middleware::tenant::TenantLayer::new(state.clone()))
        .layer(middleware::run_end::RunEndLayer::new(
            state.mcp_sessions.clone(),
        ))
        .with_state(state.clone())
}

async fn inbound(state: &SharedState, n: i32, t: &str, key: &str) -> (StatusCode, Value) {
    let req = common::build_post_request(
        "/v1/proxy/a2a/inbound",
        json!({"target_card_id": format!("card-v1handlers-{n}"), "capability": "echo",
               "message": {"text": "hi"}}),
        Some(key),
        Some(t),
    );
    let resp = legacy_app(state).oneshot(req).await.expect("router");
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .expect("body");
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

fn assert_unsupported(label: &str, n: i32, status: StatusCode, body: &Value) {
    assert_eq!(status, StatusCode::BAD_REQUEST, "{label}: {body}");
    let error = &body["error"];
    assert_eq!(error["code"], "UNSUPPORTED_OPERATION", "{label}: {body}");
    assert_eq!(error["type"], "invalid_request_error", "{label}: {body}");
    assert_eq!(
        error["card_id"],
        format!("card-v1handlers-{n}"),
        "{label}: names the card: {body}"
    );
    let message = error["message"].as_str().unwrap_or_default();
    assert!(
        message.starts_with("UNSUPPORTED_OPERATION: "),
        "{label}: {body}"
    );
    assert!(
        body.get("handler").is_none() && body.get("received_message").is_none(),
        "{label}: no acknowledgement: {body}"
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_legacy_call_no_handler_runs_is_refused_with_unsupported_operation(pool: PgPool) {
    for (n, label, handler) in [
        (11, "noop handler", Some("noop")),
        (
            12,
            "handler type this gateway does not run",
            Some("webhook"),
        ),
        (13, "no handler type", Some("")),
    ] {
        let (t, key) = topology(&pool, n, handler).await;
        let (status, body) = inbound(&common::build_test_state(pool.clone()), n, &t, &key).await;
        assert_unsupported(label, n, status, &body);
        assert_eq!(tasks(&pool, &t).await, 0, "{label}: no task was created");
    }
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_demonstration_handler_does_not_run_on_the_legacy_route(pool: PgPool) {
    let (t, key) = topology(&pool, 14, Some("multi_turn_demo")).await;
    for enabled in [false, true] {
        let state = common::build_test_state_with(pool.clone(), |c| {
            c.a2a_demo_handlers_enabled = enabled;
        });
        let (status, body) = inbound(&state, 14, &t, &key).await;
        assert_unsupported(&format!("demo enabled={enabled}"), 14, status, &body);
    }
    assert_eq!(tasks(&pool, &t).await, 0);
}

/// The refusal comes before anything is counted: a card that allows one
/// call an hour refuses every unrunnable call as unsupported, never as over
/// its rate.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_refused_unrunnable_call_spends_no_rate_allowance(pool: PgPool) {
    let (t, key) = topology(&pool, 15, Some("noop")).await;
    sqlx::query("UPDATE agent_cards SET tenant_limits = $2 WHERE id = $1")
        .bind("card-v1handlers-15")
        .bind(json!({"frequency": {"max_calls_per_hour": 1}}))
        .execute(&pool)
        .await
        .expect("card limits");
    let state = common::build_test_state(pool.clone());
    for i in 0..3 {
        let (status, body) = inbound(&state, 15, &t, &key).await;
        assert_unsupported(&format!("call {i}"), 15, status, &body);
    }
}
