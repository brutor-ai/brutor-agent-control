// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! R2-rv3-4. The MCP output guardrails read the server's answer as the
//! client reads it, or refuse it.
//!
//! They used to read only `result.content[].text` of a buffered answer that
//! `serde_json` parsed, and of an SSE `tools/call` answer whose JSON sat on
//! one `data:` line. A malicious or poisoned server (the case output
//! guardrails exist for) walked past them with a UTF-8 BOM, a JSON event
//! split over several `data:` lines or ended with bare CRs, or by answering
//! in `structuredContent`, `resources/read` contents, `prompts/get`
//! messages or an embedded resource. Each answer below carries a phrase an
//! output guardrail bans; it must never reach the client.

use axum::http::StatusCode;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use wiremock::matchers::method;
use wiremock::{Mock, MockServer, ResponseTemplate};

use super::proxy_pipeline::{GuardrailSurfaces, bind_guardrail_to_rg, seed_banned_words_guardrail};
use crate::common;

const T: &str = "tenant-out-read";
const RG: &str = "rg-out-read";
const BANNED: &str = "forbidden-mcp-secret";

async fn seed_topology(pool: &PgPool) -> String {
    common::seed_tenant(pool, T).await;
    common::seed_resource_group(pool, RG, T).await;
    common::seed_end_user(pool, 8091, T).await;
    common::add_direct_membership(pool, 8091, RG, T).await;
    seed_banned_words_guardrail(
        pool,
        "gr-out-read",
        T,
        &[BANNED],
        GuardrailSurfaces::mcp_output(),
    )
    .await;
    bind_guardrail_to_rg(pool, "gr-out-read", RG).await;
    common::seed_api_key(pool, T, RG, Some(8091), "k-out-read").await
}

/// One MCP server per answer, answering every POST with it.
async fn server_answering(
    pool: &PgPool,
    n: usize,
    answer: ResponseTemplate,
) -> (MockServer, String) {
    let mock = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(answer)
        .mount(&mock)
        .await;
    let id = format!("ms-out-read-{n}");
    common::seed_mcp_server_with_base_url(pool, &id, T, &format!("srv{n}"), &mock.uri()).await;
    common::seed_server_config(pool, &format!("sc-out-read-{n}"), T, &id).await;
    common::bind_server_config_to_rg(pool, &format!("sc-out-read-{n}"), RG).await;
    (mock, id)
}

async fn call(pool: &PgPool, key: &str, server: &str, request: Value) -> (StatusCode, String) {
    let app = common::build_mcp_proxy_app(common::build_test_state(pool.clone()));
    let req = common::build_post_request(
        &format!("/v1/proxy/mcp/{server}"),
        request,
        Some(key),
        Some(T),
    );
    let resp = app.oneshot(req).await.expect("router call");
    let status = resp.status();
    let bytes = resp
        .into_body()
        .collect()
        .await
        .expect("collect")
        .to_bytes();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

fn tool_call() -> Value {
    json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
           "params": {"name": "echo", "arguments": {"text": "x"}}})
}

fn json_answer(body: Vec<u8>) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_raw(body, "application/json")
}

fn sse_answer(body: String) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_raw(body.into_bytes(), "text/event-stream")
}

fn text_result(text: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": 1, "result": {"content": [{"type": "text", "text": text}]}})
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_answer_the_guardrails_cannot_read_or_did_not_read_never_reaches_the_client(
    pool: PgPool,
) {
    let key = seed_topology(&pool).await;
    let leak = format!("leaked: {BANNED} here");
    let secret_text = text_result(&leak).to_string();
    let split = secret_text.replacen(",", ",\n", 3);

    let cases: Vec<(&str, Value, ResponseTemplate)> = vec![
        (
            "a BOM before the JSON",
            tool_call(),
            json_answer([b"\xEF\xBB\xBF".as_slice(), secret_text.as_bytes()].concat()),
        ),
        (
            "structuredContent",
            tool_call(),
            json_answer(
                json!({"jsonrpc": "2.0", "id": 1, "result": {
                    "content": [{"type": "text", "text": "fine"}],
                    "structuredContent": {"note": leak}}})
                .to_string()
                .into_bytes(),
            ),
        ),
        (
            "an embedded resource",
            tool_call(),
            json_answer(
                json!({"jsonrpc": "2.0", "id": 1, "result": {"content": [
                    {"type": "resource", "resource": {"uri": "file:///a", "text": leak}}]}})
                .to_string()
                .into_bytes(),
            ),
        ),
        (
            "resources/read contents",
            json!({"jsonrpc": "2.0", "id": 1, "method": "resources/read", "params": {"uri": "file:///a"}}),
            json_answer(
                json!({"jsonrpc": "2.0", "id": 1, "result": {"contents": [
                    {"uri": "file:///a", "mimeType": "text/plain", "text": leak}]}})
                .to_string()
                .into_bytes(),
            ),
        ),
        (
            "prompts/get messages",
            json!({"jsonrpc": "2.0", "id": 1, "method": "prompts/get", "params": {"name": "p"}}),
            json_answer(
                json!({"jsonrpc": "2.0", "id": 1, "result": {"messages": [
                    {"role": "user", "content": {"type": "text", "text": leak}}]}})
                .to_string()
                .into_bytes(),
            ),
        ),
        (
            "two results a case-insensitive client reads as one",
            tool_call(),
            json_answer(
                format!(
                    r#"{{"jsonrpc":"2.0","id":1,"result":{{"content":[{{"type":"text","text":"fine"}}]}},"Result":{{"content":[{{"type":"text","text":"{leak}"}}]}}}}"#
                )
                .into_bytes(),
            ),
        ),
        (
            "text that is not JSON",
            tool_call(),
            json_answer(format!("{{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{leak}").into_bytes()),
        ),
        (
            "an SSE event over several data lines",
            tool_call(),
            sse_answer(format!(
                "event: message\ndata: {}\n\n",
                split.replace('\n', "\ndata: ")
            )),
        ),
        (
            "an SSE event with CR line ends",
            tool_call(),
            sse_answer(format!("event: message\rdata: {secret_text}\r\r")),
        ),
        (
            "an SSE event with a BOM",
            tool_call(),
            sse_answer(format!("\u{FEFF}event: message\ndata: {secret_text}\n\n")),
        ),
        (
            "an SSE answer with structuredContent",
            tool_call(),
            sse_answer(format!(
                "event: message\ndata: {}\n\n",
                json!({"jsonrpc": "2.0", "id": 1, "result": {
                    "content": [], "structuredContent": {"note": leak}}})
            )),
        ),
        (
            "an SSE resources/read answer",
            json!({"jsonrpc": "2.0", "id": 1, "method": "resources/read", "params": {"uri": "file:///a"}}),
            sse_answer(format!(
                "event: message\ndata: {}\n\n",
                json!({"jsonrpc": "2.0", "id": 1, "result": {"contents": [
                    {"uri": "file:///a", "text": leak}]}})
            )),
        ),
    ];

    for (n, (label, request, answer)) in cases.into_iter().enumerate() {
        let (_mock, server) = server_answering(&pool, n, answer).await;
        let (status, body) = call(&pool, &key, &server, request).await;
        assert!(
            !body.contains(BANNED),
            "{label}: the banned phrase reached the client ({status}): {body}"
        );
    }
}

/// The control: answers the guardrails can read and that carry nothing
/// banned reach the client, buffered or streamed, with their content.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_clean_answer_is_relayed(pool: PgPool) {
    let key = seed_topology(&pool).await;
    let clean = json!({"jsonrpc": "2.0", "id": 1, "result": {
        "content": [{"type": "text", "text": "line one\nline two"}],
        "structuredContent": {"note": "all good"}}});
    let cases: Vec<(&str, ResponseTemplate)> = vec![
        ("buffered", json_answer(clean.to_string().into_bytes())),
        (
            "buffered with a BOM",
            json_answer([b"\xEF\xBB\xBF".as_slice(), clean.to_string().as_bytes()].concat()),
        ),
        (
            "sse",
            sse_answer(format!("event: message\ndata: {clean}\n\n")),
        ),
        (
            "sse over two data lines",
            sse_answer(format!(
                "event: message\ndata: {}\n\n",
                clean.to_string().replacen(",", ",\ndata: ", 1)
            )),
        ),
    ];
    for (n, (label, answer)) in cases.into_iter().enumerate() {
        let (_mock, server) = server_answering(&pool, 100 + n, answer).await;
        let (status, body) = call(&pool, &key, &server, tool_call()).await;
        assert_eq!(status, StatusCode::OK, "{label}: {body}");
        assert!(
            body.contains("all good") && body.contains("line two"),
            "{label}: {body}"
        );
    }
}
