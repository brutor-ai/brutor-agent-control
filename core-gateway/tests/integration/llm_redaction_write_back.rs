// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! An input guardrail's redaction reaches the model in every LLM request
//! shape, a multi-line message included.
//!
//! The splices split the redacted text on every newline and wanted one piece
//! per text slot, and the routes ignored their answer: a user message
//! spanning two lines made the counts differ and the original prompt, PII
//! and all, went upstream. The redaction is now written inside
//! `apply_guardrails_with_redaction` (`RedactableInput`), as the exact
//! inverse of the extraction, and one that cannot be written refuses.

use axum::http::StatusCode;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use wiremock::matchers::method;
use wiremock::{Mock, MockServer, ResponseTemplate};

use crate::common;

const T: &str = "tenant-rwb";
const EMAIL: &str = "jane.doe@example.com";

async fn upstream() -> MockServer {
    let mock = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "chatcmpl-rwb",
            "object": "chat.completion",
            "created": 1_700_000_000,
            "model": "test-gpt",
            "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"},
                         "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}
        })))
        .mount(&mock)
        .await;
    mock
}

/// Tenant, group, model at `mock`, a redacting PII guardrail on chat and
/// embeddings input; returns the key.
async fn topology(pool: &PgPool, mock: &MockServer) -> String {
    common::seed_tenant(pool, T).await;
    common::seed_resource_group(pool, "rg-rwb", T).await;
    common::seed_end_user(pool, 9101, T).await;
    common::add_direct_membership(pool, 9101, "rg-rwb", T).await;
    common::seed_llm_provider(pool, "prov-rwb", T, "openai").await;
    common::seed_llm_model_with_api_url(pool, "m-rwb", T, "prov-rwb", "test-gpt", &mock.uri())
        .await;
    common::bind_llm_model_to_rg(pool, "m-rwb", "rg-rwb").await;
    common::seed_llm_pii_guardrail(pool, "gr-rwb", T, "redact", true, false).await;
    common::bind_guardrail_to_rg(pool, "gr-rwb", "rg-rwb").await;
    common::seed_api_key(pool, T, "rg-rwb", Some(9101), "k-rwb").await
}

/// What the model was sent, one body per call.
async fn sent(mock: &MockServer) -> Vec<String> {
    mock.received_requests()
        .await
        .expect("recorded")
        .iter()
        .map(|r| String::from_utf8_lossy(&r.body).to_string())
        .collect()
}

async fn call(app: axum::Router, path: &str, key: &str, body: Value) -> (StatusCode, String) {
    let req = common::build_post_request(path, body, Some(key), Some(T));
    let resp = app.oneshot(req).await.expect("router");
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .expect("body");
    (status, String::from_utf8_lossy(&bytes).to_string())
}

fn assert_redacted(status: StatusCode, body: &str, upstream: &[String]) {
    assert!(status.is_success(), "{status}: {body}");
    assert_eq!(upstream.len(), 1, "{upstream:?}");
    assert!(
        !upstream[0].contains(EMAIL),
        "the model received the original: {}",
        upstream[0]
    );
    assert!(upstream[0].contains("[REDACTED-EMAIL:"), "{}", upstream[0]);
    assert!(upstream[0].contains("line one"), "{}", upstream[0]);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_multi_line_chat_message_is_redacted_for_the_model(pool: PgPool) {
    let mock = upstream().await;
    let key = topology(&pool, &mock).await;
    let app = common::build_llm_app(common::build_test_state(pool.clone()));
    let (status, body) = call(
        app,
        "/v1/proxy/llm/chat/completions",
        &key,
        json!({"model_id": "m-rwb", "messages": [
            {"role": "user", "content": "hello"},
            {"role": "user", "content": format!("line one\nmail {EMAIL}")},
        ]}),
    )
    .await;
    assert_redacted(status, &body, &sent(&mock).await);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_multi_line_anthropic_message_is_redacted_for_the_model(pool: PgPool) {
    let mock = upstream().await;
    let key = topology(&pool, &mock).await;
    let app = common::build_anthropic_app(common::build_test_state(pool.clone()));
    let (status, body) = call(
        app,
        "/v1/messages",
        &key,
        json!({"model": "m-rwb", "max_tokens": 100, "messages": [
            {"role": "user", "content": [{"type": "text", "text": format!("line one\nmail {EMAIL}")}]},
        ]}),
    )
    .await;
    assert_redacted(status, &body, &sent(&mock).await);
}
