// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! An answer's tool-call arguments are judged by the output guardrails,
//! streamed or not, alike.
//!
//! The streamed chat answer held each tool call, checked its arguments whole
//! and released them checked; the non-streamed answers (chat completions,
//! Responses, `/v1/messages` translated and native, Gemini `generateContent`)
//! checked the answer text and returned the tool calls unjudged, so an email
//! a PII policy blocks or redacts in the text reached the client as a tool's
//! input. Each test drives the real route and proves the answer is handled
//! as the streamed one is, down to the audit row.

use std::time::Duration;

use axum::Router;
use axum::http::StatusCode;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use wiremock::matchers::{method, path as wm_path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use crate::common;
use crate::llm_block_attribution::{RUN, assert_on_run, enable_evidence, run_root, sse};

const EMAIL: &str = "hank@example.com";

fn args() -> String {
    json!({"to": EMAIL, "subject": "the report"}).to_string()
}

/// Tenant, group, user, a model at `upstream` on `provider`, a PII output
/// policy acting by `action`, and an API key.
async fn topology(
    pool: &PgPool,
    t: &str,
    user: i32,
    upstream: &str,
    provider: &str,
    model_name: &str,
    action: &str,
) -> String {
    let rg = format!("rg-{t}");
    common::seed_tenant(pool, t).await;
    common::seed_resource_group(pool, &rg, t).await;
    common::seed_end_user(pool, user, t).await;
    common::add_direct_membership(pool, user, &rg, t).await;
    let prov = format!("prov-{t}");
    let model = format!("m-{t}");
    common::seed_llm_provider(pool, &prov, t, provider).await;
    common::seed_llm_model_with_api_url(pool, &model, t, &prov, model_name, upstream).await;
    common::set_model_api_key(pool, &model, "sk-test").await;
    common::bind_llm_model_to_rg(pool, &model, &rg).await;
    let gr = format!("gr-{t}");
    common::seed_llm_pii_guardrail(pool, &gr, t, action, false, true).await;
    common::bind_guardrail_to_rg(pool, &gr, &rg).await;
    common::seed_api_key(pool, t, &rg, Some(user), &format!("key-{t}")).await
}

async fn upstream(path: &str, response: ResponseTemplate) -> MockServer {
    let mock = MockServer::start().await;
    Mock::given(method("POST"))
        .and(wm_path(path))
        .respond_with(response)
        .mount(&mock)
        .await;
    mock
}

fn json_upstream(body: Value) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(body)
}

/// POST `body` to `path` inside the asserted run.
async fn post(app: Router, t: &str, key: &str, path: &str, body: Value) -> (StatusCode, String) {
    let mut req = common::build_post_request(path, body, Some(key), Some(t));
    req.headers_mut().insert(
        "x-brutor-run-id",
        common::process_run(RUN).parse().expect("run header"),
    );
    let resp = app.oneshot(req).await.expect("router call");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

/// What the tenant's one LLM row records about the guardrail.
#[derive(Debug, PartialEq, sqlx::FromRow)]
struct GuardrailRow {
    blocked: bool,
    check: Option<String>,
    config_id: Option<String>,
    pii_detected: bool,
    status: Option<i32>,
    preview: Option<String>,
}

async fn the_row(pool: &PgPool, t: &str) -> GuardrailRow {
    for _ in 0..160 {
        let row: Option<GuardrailRow> = sqlx::query_as(
            "SELECT guardrail_blocked AS blocked, guardrail_check AS \"check\", \
                    guardrail_config_id AS config_id, pii_detected, \
                    http_status_code AS status, response_body_preview AS preview \
               FROM proxy_logs WHERE tenant_id = $1 AND proxy_type = 'llm' \
              ORDER BY timestamp DESC LIMIT 1",
        )
        .bind(t)
        .fetch_optional(pool)
        .await
        .expect("proxy_logs query");
        if let Some(row) = row {
            return row;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("no llm proxy_logs row for {t}");
}

fn chat_tool_call() -> Value {
    json!({
        "id": "chatcmpl-tool", "object": "chat.completion", "created": 1, "model": "test-gpt",
        "choices": [{"index": 0, "finish_reason": "tool_calls", "message": {
            "role": "assistant", "content": null,
            "tool_calls": [{"id": "call_1", "type": "function",
                            "function": {"name": "send_email", "arguments": args()}}]}}],
        "usage": {"prompt_tokens": 3, "completion_tokens": 3, "total_tokens": 6}
    })
}

fn chat_tool_call_stream() -> String {
    let call = json!({"id": "c", "object": "chat.completion.chunk", "model": "test-gpt",
        "choices": [{"index": 0, "delta": {"role": "assistant", "tool_calls": [
            {"index": 0, "id": "call_1", "type": "function",
             "function": {"name": "send_email", "arguments": args()}}]},
            "finish_reason": null}]});
    let finish = json!({"id": "c", "object": "chat.completion.chunk", "model": "test-gpt",
        "choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}]});
    format!("{}{}data: [DONE]\n\n", sse(&call), sse(&finish))
}

fn chat_request(t: &str, stream: bool) -> Value {
    json!({"model_id": format!("m-{t}"), "stream": stream,
           "messages": [{"role": "user", "content": "mail the report"}]})
}

/// The streamed and the non-streamed chat answer, under one policy action:
/// `(status, body, row)` of each.
async fn chat_both_ways(
    pool: &PgPool,
    t: &str,
    user: i32,
    action: &str,
) -> (
    (StatusCode, String, GuardrailRow),
    (StatusCode, String, GuardrailRow),
    String,
) {
    let mut out = Vec::new();
    for (stream, suffix) in [(false, "a"), (true, "b")] {
        let tenant = format!("{t}-{suffix}");
        let response = if stream {
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_string(chat_tool_call_stream())
        } else {
            json_upstream(chat_tool_call())
        };
        let mock = upstream("/chat/completions", response).await;
        let key = topology(
            pool,
            &tenant,
            user + i32::from(stream),
            &mock.uri(),
            "openai",
            "test-gpt",
            action,
        )
        .await;
        let state = common::build_test_state(pool.clone());
        let (status, body) = post(
            common::build_llm_app(state),
            &tenant,
            &key,
            "/v1/proxy/llm/chat/completions",
            chat_request(&tenant, stream),
        )
        .await;
        out.push((status, body, the_row(pool, &tenant).await, key));
    }
    let (sb, bb, rb, _) = out.pop().unwrap();
    let (sa, ba, ra, key) = out.pop().unwrap();
    ((sa, ba, ra), (sb, bb, rb), key)
}

/// The row facts a streamed and a non-streamed block share (the config id
/// names the tenant's own config, so it is compared by suffix).
fn shared(row: &GuardrailRow, t: &str) -> (bool, Option<String>, bool, Option<String>) {
    (
        row.blocked,
        row.check.clone(),
        row.pii_detected,
        row.config_id
            .as_deref()
            .map(|c| c.trim_start_matches(&format!("gr-{t}")).to_string()),
    )
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_blocked_tool_call_is_refused_streamed_or_not_with_the_same_row(pool: PgPool) {
    enable_evidence();
    let t = "t-args-blk";
    let ((status, body, row), (s_status, s_body, s_row), key) =
        chat_both_ways(&pool, t, 9881, "block").await;

    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(!body.contains(EMAIL), "the arguments must not leak: {body}");
    assert_eq!(s_status, StatusCode::OK, "a stream has started");
    assert!(s_body.contains("guardrail_block"), "{s_body}");
    assert!(!s_body.contains(EMAIL), "{s_body}");

    assert!(row.blocked, "{row:?}");
    assert_eq!(row.check.as_deref(), Some("pii"));
    assert_eq!(row.config_id.as_deref(), Some(format!("gr-{t}-a").as_str()));
    assert_eq!(
        shared(&row, &format!("{t}-a")),
        shared(&s_row, &format!("{t}-b")),
        "the non-streamed block row records what the streamed one does"
    );
    // The block row is the only row, lands on the run and is sealed.
    let state = common::build_test_state(pool.clone());
    let tenant = format!("{t}-a");
    let root = run_root(&state, &tenant, &key).await;
    assert_on_run(&pool, &tenant, "guardrail_blocked", &root, "blocked").await;
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(common::count_proxy_logs(&pool, &tenant).await, 1);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_redacted_tool_call_is_released_redacted_streamed_or_not(pool: PgPool) {
    let t = "t-args-red";
    let ((status, body, row), (s_status, s_body, s_row), _) =
        chat_both_ways(&pool, t, 9883, "redact").await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(s_status, StatusCode::OK, "{s_body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    let released = v["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"]
        .as_str()
        .unwrap();
    assert!(!released.contains(EMAIL), "{released}");
    let parsed: Value = serde_json::from_str(released).expect("still valid JSON");
    assert_eq!(parsed["subject"], "the report");
    assert!(!s_body.contains(EMAIL), "{s_body}");
    // The streamed call is released as the same checked arguments. The two
    // cases run under two tenants, and a placeholder is keyed per tenant
    // (its key id and MAC differ): it is compared by its category.
    let by_category = |text: &str| {
        let mut out = String::new();
        let mut rest = text;
        while let Some(at) = rest.find("[REDACTED-") {
            out.push_str(&rest[..at]);
            let tail = &rest[at..];
            let end = tail.find(']').map_or(tail.len(), |e| e + 1);
            let category = tail["[REDACTED-".len()..end]
                .split(':')
                .next()
                .unwrap_or("");
            out.push_str(&format!("[REDACTED-{}]", category.trim_end_matches(']')));
            rest = &tail[end..];
        }
        out.push_str(rest);
        out
    };
    assert!(released.contains("[REDACTED-EMAIL:"), "{released}");
    let escaped = serde_json::to_string(&by_category(released)).unwrap();
    assert!(
        by_category(&s_body).contains(escaped.trim_matches('"')),
        "streamed {s_body} vs complete {released}"
    );

    for (row, what) in [(&row, "non-streamed"), (&s_row, "streamed")] {
        assert!(!row.blocked, "{what}: {row:?}");
        assert!(row.pii_detected, "{what}: a PII redaction stamps the row");
        assert!(
            !row.preview.as_deref().unwrap_or("").contains(EMAIL),
            "{what}: the logged body mirrors the wire: {row:?}"
        );
    }
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_warn_only_policy_lets_the_tool_call_through_streamed_or_not(pool: PgPool) {
    let t = "t-args-warn";
    let ((status, body, row), (s_status, _, s_row), _) =
        chat_both_ways(&pool, t, 9885, "warn").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(s_status, StatusCode::OK);
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        v["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"],
        args()
    );
    assert!(!row.blocked && !s_row.blocked, "{row:?} {s_row:?}");
    assert_eq!(row.status, Some(200));
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn responses_function_call_arguments_are_judged(pool: PgPool) {
    let t = "t-args-resp";
    let answer = json!({
        "id": "resp_1", "object": "response", "status": "completed", "model": "test-gpt",
        "output": [{"type": "function_call", "id": "fc_1", "call_id": "call_1",
                    "name": "send_email", "arguments": args(), "status": "completed"}],
        "usage": {"input_tokens": 3, "output_tokens": 3, "total_tokens": 6}
    });
    let mock = upstream("/responses", json_upstream(answer)).await;
    let key = topology(&pool, t, 9887, &mock.uri(), "openai", "test-gpt", "block").await;
    let state = common::build_test_state(pool.clone());
    let (status, body) = post(
        common::build_llm_app(state),
        t,
        &key,
        "/v1/proxy/llm/responses",
        json!({"model_id": format!("m-{t}"), "input": "mail the report"}),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(!body.contains(EMAIL), "{body}");
    let row = the_row(&pool, t).await;
    assert!(
        row.blocked && row.check.as_deref() == Some("pii"),
        "{row:?}"
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn translated_messages_tool_use_input_is_judged(pool: PgPool) {
    // An OpenAI-compatible model behind `/v1/messages`: the tool call becomes
    // a `tool_use` block, judged before the translation.
    let t = "t-args-msg";
    let mock = upstream("/chat/completions", json_upstream(chat_tool_call())).await;
    let key = topology(&pool, t, 9888, &mock.uri(), "openai", "test-gpt", "block").await;
    let state = common::build_test_state(pool.clone());
    let (status, body) = post(
        common::build_anthropic_app(state),
        t,
        &key,
        "/v1/messages",
        json!({"model": format!("m-{t}"), "max_tokens": 100,
               "messages": [{"role": "user", "content": "mail the report"}]}),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(!body.contains(EMAIL), "{body}");
    let v: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
    assert_eq!(v["type"], "error", "the Anthropic error envelope: {body}");
    assert!(the_row(&pool, t).await.blocked);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn native_messages_tool_use_input_is_redacted(pool: PgPool) {
    let t = "t-args-native";
    let answer = json!({
        "id": "msg_1", "type": "message", "role": "assistant", "model": "claude-test",
        "content": [
            {"type": "text", "text": "sending it"},
            {"type": "tool_use", "id": "toolu_1", "name": "send_email",
             "input": {"to": EMAIL, "subject": "the report"}}
        ],
        "stop_reason": "tool_use",
        "usage": {"input_tokens": 10, "output_tokens": 5}
    });
    let mock = upstream("/messages", json_upstream(answer)).await;
    let key = topology(
        &pool,
        t,
        9889,
        &mock.uri(),
        "anthropic",
        "claude-test",
        "redact",
    )
    .await;
    let state = common::build_test_state(pool.clone());
    let (status, body) = post(
        common::build_anthropic_app(state),
        t,
        &key,
        "/v1/messages",
        json!({"model": format!("m-{t}"), "max_tokens": 100,
               "messages": [{"role": "user", "content": "mail the report"}]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(!body.contains(EMAIL), "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    let input = &v["content"][1]["input"];
    assert!(input.is_object(), "the input stays an object: {body}");
    assert_eq!(input["subject"], "the report");
    let row = the_row(&pool, t).await;
    assert!(row.pii_detected && !row.blocked, "{row:?}");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn gemini_function_call_args_are_judged(pool: PgPool) {
    let t = "t-args-gem";
    let answer = json!({
        "candidates": [{"content": {"role": "model", "parts": [
            {"functionCall": {"name": "send_email", "args": {"to": EMAIL}}}]},
            "finishReason": "STOP"}],
        "usageMetadata": {"promptTokenCount": 1, "candidatesTokenCount": 3, "totalTokenCount": 4}
    });
    let mock = upstream(
        "/v1beta/models/test-gem:generateContent",
        json_upstream(answer),
    )
    .await;
    let key = topology(&pool, t, 9890, &mock.uri(), "gemini", "test-gem", "block").await;
    let state = common::build_test_state(pool.clone());
    let (status, body) = post(
        common::build_gemini_app(state),
        t,
        &key,
        &format!("/v1beta/models/m-{t}:generateContent"),
        json!({"contents": [{"role": "user", "parts": [{"text": "mail the report"}]}]}),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(!body.contains(EMAIL), "{body}");
    let v: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
    assert_eq!(
        v.pointer("/error/code").and_then(Value::as_u64),
        Some(403),
        "{body}"
    );
    assert!(the_row(&pool, t).await.blocked);
}
