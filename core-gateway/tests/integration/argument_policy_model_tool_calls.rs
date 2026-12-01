// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Argument policies on the tool calls a model asks for: every tool call of
//! the answer and every policy on each are judged, and the strictest effect
//! decides. A `warn` whose policy sorts first, or a `warn` on an earlier
//! tool call, never lets a refused tool call through.

use axum::http::StatusCode;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use wiremock::matchers::{body_string_contains, method, path as wm_path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use crate::common;

const T: &str = "tenant-argpol-model";
const RG: &str = "rg-argpol-model";

async fn topology(pool: &PgPool, mock_uri: &str) -> String {
    let key = topology_without_governance(pool, mock_uri).await;
    common::set_rg_llm_governance(pool, RG, json!({})).await;
    key
}

/// The group states no LLM governance of its own.
async fn topology_without_governance(pool: &PgPool, mock_uri: &str) -> String {
    common::seed_tenant(pool, T).await;
    common::seed_resource_group(pool, RG, T).await;
    common::seed_end_user(pool, 9861, T).await;
    common::add_direct_membership(pool, 9861, RG, T).await;
    common::seed_llm_provider(pool, "prov-apm", T, "openai").await;
    common::seed_llm_model_with_api_url(pool, "m-apm", T, "prov-apm", "test-gpt", mock_uri).await;
    common::bind_llm_model_to_rg(pool, "m-apm", RG).await;
    common::seed_api_key(pool, T, RG, Some(9861), "apm-key").await
}

/// A policy on the model-output surface for `target`, tripping when
/// `amount` exceeds `value`.
async fn seed_policy(pool: &PgPool, id: &str, target: &str, value: i64, severity: &str) {
    sqlx::query(
        "INSERT INTO argument_policies \
         (id, tenant_id, name, surface, target, argument_key, analyzer, \
          analyzer_config, rules, enabled, severity, created_at, updated_at) \
         VALUES ($1, $2, $1, 'llm_output_tool_calls', $3, '*', 'json', NULL, $4::jsonb, \
                 true, $5, now(), now())",
    )
    .bind(id)
    .bind(T)
    .bind(target)
    .bind(json!([{"deny_if": "field_gt", "field": "amount", "value": value}]).to_string())
    .bind(severity)
    .execute(pool)
    .await
    .expect("seed policy");
    sqlx::query(
        "INSERT INTO resource_group_argument_policies (resource_group_id, argument_policy_id) \
         VALUES ($1, $2)",
    )
    .bind(RG)
    .bind(id)
    .execute(pool)
    .await
    .expect("bind policy");
}

/// A chat answer asking for `calls` (tool name, amount), in order.
fn answer(calls: &[(&str, i64)]) -> Value {
    let tool_calls: Vec<Value> = calls
        .iter()
        .enumerate()
        .map(|(i, (name, amount))| {
            json!({"id": format!("call_{i}"), "type": "function", "function": {
                "name": name, "arguments": format!("{{\"amount\":{amount}}}")}})
        })
        .collect();
    json!({
        "id": "chatcmpl-apm", "object": "chat.completion", "created": 1, "model": "test-gpt",
        "choices": [{"index": 0, "finish_reason": "tool_calls", "message": {
            "role": "assistant", "content": null, "tool_calls": tool_calls}}],
        "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15}
    })
}

/// The upstream answers the prompt `case` with `calls`.
async fn mount(mock: &MockServer, case: &str, calls: &[(&str, i64)]) {
    Mock::given(method("POST"))
        .and(wm_path("/chat/completions"))
        .and(body_string_contains(format!("case {case}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(answer(calls)))
        .mount(mock)
        .await;
}

async fn ask(pool: &PgPool, key: &str, case: &str) -> (StatusCode, String) {
    let app = common::build_llm_app(common::build_test_state(pool.clone()));
    let req = common::build_post_request(
        "/v1/proxy/llm/chat/completions",
        json!({"model_id": "m-apm", "messages": [{"role": "user", "content": format!("case {case}")}]}),
        Some(key),
        Some(T),
    );
    let resp = app.oneshot(req).await.expect("router call");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_warn_that_sorts_first_does_not_mask_a_deny_on_a_model_tool_call(pool: PgPool) {
    let mock = MockServer::start().await;
    mount(&mock, "big", &[("transfer_funds", 50_000)]).await;
    mount(&mock, "small", &[("transfer_funds", 500)]).await;
    let key = topology(&pool, &mock.uri()).await;
    seed_policy(&pool, "a-model-warn", "transfer_funds", 0, "warn").await;
    seed_policy(&pool, "z-model-deny", "transfer_funds", 10_000, "deny").await;

    let (status, body) = ask(&pool, &key, "big").await;
    assert_eq!(status, StatusCode::FORBIDDEN, "the deny decides: {body}");
    assert!(
        body.contains("z-model-deny"),
        "the decisive policy is named: {body}"
    );
    assert!(
        !body.contains("\"tool_calls\""),
        "the tool call never reaches the agent: {body}"
    );

    let (status, body) = ask(&pool, &key, "small").await;
    assert_eq!(status, StatusCode::OK, "a warning alone passes: {body}");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_warn_that_sorts_first_does_not_mask_a_hold_on_a_model_tool_call(pool: PgPool) {
    // No approval exists for raw inference: the hold refuses.
    let mock = MockServer::start().await;
    mount(&mock, "mid", &[("transfer_funds", 5_000)]).await;
    let key = topology(&pool, &mock.uri()).await;
    seed_policy(&pool, "a-model-warn", "transfer_funds", 0, "warn").await;
    seed_policy(
        &pool,
        "m-model-hold",
        "transfer_funds",
        1_000,
        "approval_required",
    )
    .await;

    let (status, body) = ask(&pool, &key, "mid").await;
    assert_eq!(status, StatusCode::FORBIDDEN, "the hold decides: {body}");
    assert!(body.contains("m-model-hold"), "{body}");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_warn_on_an_earlier_tool_call_does_not_mask_a_deny_on_a_later_one(pool: PgPool) {
    let mock = MockServer::start().await;
    mount(
        &mock,
        "two",
        &[("notify_customer", 50_000), ("transfer_funds", 50_000)],
    )
    .await;
    let key = topology(&pool, &mock.uri()).await;
    seed_policy(&pool, "a-notify-warn", "notify_customer", 0, "warn").await;
    seed_policy(&pool, "b-transfer-deny", "transfer_funds", 10_000, "deny").await;

    let (status, body) = ask(&pool, &key, "two").await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "the later deny decides: {body}"
    );
    assert!(body.contains("b-transfer-deny"), "{body}");
}

/// Argument policies are the AI System's own control: they judge a model's
/// tool calls whether or not the group states any LLM governance.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_model_tool_call_is_judged_without_any_llm_governance(pool: PgPool) {
    let mock = MockServer::start().await;
    mount(&mock, "big", &[("transfer_funds", 50_000)]).await;
    let key = topology_without_governance(&pool, &mock.uri()).await;
    seed_policy(&pool, "z-model-deny", "transfer_funds", 10_000, "deny").await;

    let (status, body) = ask(&pool, &key, "big").await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(body.contains("z-model-deny"), "{body}");
}
