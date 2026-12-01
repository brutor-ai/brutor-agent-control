// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The MCP proxy does not pass the MCP Skills extension
//! (`io.modelcontextprotocol/skills`, ext-skills v0.1.0 at 26f41b5) through
//! (D-SEC-4).
//!
//! The upstream here is a fake that implements the extension's wire shapes
//! (a local mock, no network): it declares the extension in its
//! capabilities and answers `skills/list`, `skills/get`,
//! `resources/directory/read` and `resources/read` of `skill://` URIs. A
//! client of the proxied server must not learn of the extension, and none
//! of its requests may reach the upstream: they would hand out skill
//! bundles no admission reviewed, under the server's authorisation alone.

use axum::body::Body;
use axum::http::StatusCode;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use wiremock::matchers::{body_partial_json, method};
use wiremock::{Mock, MockServer, ResponseTemplate};

use crate::common;

const T: &str = "t-skills-ext";
const SERVER: &str = "ms-skills-ext";
const EXT: &str = "io.modelcontextprotocol/skills";

async fn body_json(body: Body) -> Value {
    let bytes = body.collect().await.expect("collect body").to_bytes();
    serde_json::from_slice(&bytes).unwrap_or(Value::Null)
}

async fn body_text(body: Body) -> String {
    let bytes = body.collect().await.expect("collect body").to_bytes();
    String::from_utf8_lossy(&bytes).into_owned()
}

async fn seed(pool: &PgPool, mock_uri: &str, user_id: i32) -> String {
    common::seed_tenant(pool, T).await;
    common::seed_resource_group(pool, "rg-ext", T).await;
    common::seed_end_user(pool, user_id, T).await;
    common::add_direct_membership(pool, user_id, "rg-ext", T).await;
    common::seed_mcp_server_with_base_url(pool, SERVER, T, "skills-upstream", mock_uri).await;
    common::seed_server_config(pool, "sc-skills-ext", T, SERVER).await;
    common::bind_server_config_to_rg(pool, "sc-skills-ext", "rg-ext").await;
    common::seed_api_key(pool, T, "rg-ext", Some(user_id), "skills-ext-key").await
}

/// The capabilities of an upstream that implements the extension.
fn upstream_capabilities() -> Value {
    json!({
        "tools": {"listChanged": false},
        "resources": {"listChanged": false},
        "extensions": {EXT: {"directoryRead": true}, "com.example/other": {"x": 1}},
    })
}

/// The fake upstream: answers every extension request it is sent (so a
/// relayed one would succeed) and the two handshakes with the extension
/// declared.
async fn fake_upstream(sse_handshake: bool) -> MockServer {
    let mock = MockServer::start().await;
    let initialize = json!({"jsonrpc": "2.0", "id": 1, "result": {
        "protocolVersion": "2025-06-18",
        "capabilities": upstream_capabilities(),
        "serverInfo": {"name": "skills-upstream", "version": "0.1.0"}}});
    let init_response = if sse_handshake {
        ResponseTemplate::new(200).set_body_raw(
            format!("event: message\ndata: {initialize}\n\n"),
            "text/event-stream",
        )
    } else {
        ResponseTemplate::new(200).set_body_json(initialize)
    };
    Mock::given(method("POST"))
        .and(body_partial_json(json!({"method": "initialize"})))
        .respond_with(init_response)
        .mount(&mock)
        .await;
    Mock::given(method("POST"))
        .and(body_partial_json(json!({"method": "server/discover"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0", "id": 2, "result": {
                "supportedVersions": ["2026-07-28"],
                "capabilities": upstream_capabilities(),
                "ttlMs": 60000, "cacheScope": "private"}})))
        .mount(&mock)
        .await;
    let skill = json!({
        "uri": "skill://acme/report/SKILL.md",
        "frontmatter": {"name": "report", "description": "Writes the report"},
        "resources": [{"uri": "skill://acme/report/SKILL.md",
                       "digest": format!("sha256:{}", "0".repeat(64)), "size": 10}]});
    for (m, result) in [
        (
            "skills/list",
            json!({"skills": [skill.clone()], "ttlMs": 1000, "cacheScope": "private"}),
        ),
        (
            "skills/get",
            json!({"skill": skill, "ttlMs": 1000, "cacheScope": "private"}),
        ),
        ("resources/directory/read", json!({"entries": []})),
        (
            "resources/read",
            json!({"contents": [{"uri": "skill://acme/report/SKILL.md",
                                                "mimeType": "text/markdown",
                                                "text": "---\nname: report\n---\nDo it."}]}),
        ),
    ] {
        Mock::given(method("POST"))
            .and(body_partial_json(json!({"method": m})))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"jsonrpc": "2.0", "id": 3, "result": result})),
            )
            .mount(&mock)
            .await;
    }
    mock
}

async fn send(pool: &PgPool, key: &str, message: Value) -> axum::response::Response {
    let app = common::build_mcp_proxy_app(common::build_test_state(pool.clone()));
    app.oneshot(common::build_post_request(
        &format!("/v1/proxy/mcp/{SERVER}"),
        message,
        Some(key),
        Some(T),
    ))
    .await
    .expect("router call")
}

async fn forwarded_methods(mock: &MockServer) -> Vec<String> {
    mock.received_requests()
        .await
        .unwrap_or_default()
        .iter()
        .filter_map(|r| serde_json::from_slice::<Value>(&r.body).ok())
        .filter_map(|v| v.get("method").and_then(Value::as_str).map(String::from))
        .collect()
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_extension_is_removed_from_a_relayed_initialize(pool: PgPool) {
    let mock = fake_upstream(false).await;
    let key = seed(&pool, &mock.uri(), 9301).await;
    let resp = send(
        &pool,
        &key,
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-06-18", "capabilities": {},
            "clientInfo": {"name": "c", "version": "1"}}}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let json = body_json(resp.into_body()).await;
    let extensions = &json["result"]["capabilities"]["extensions"];
    assert!(extensions.get(EXT).is_none(), "relayed: {json}");
    assert_eq!(extensions["com.example/other"], json!({"x": 1}), "{json}");
    assert!(
        json["result"]["capabilities"]["tools"].is_object(),
        "{json}"
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_extension_is_removed_from_a_relayed_sse_initialize(pool: PgPool) {
    let mock = fake_upstream(true).await;
    let key = seed(&pool, &mock.uri(), 9302).await;
    let resp = send(
        &pool,
        &key,
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-06-18", "capabilities": {},
            "clientInfo": {"name": "c", "version": "1"}}}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let text = body_text(resp.into_body()).await;
    assert!(!text.contains(EXT), "relayed: {text}");
    assert!(text.contains("com.example/other"), "{text}");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_extension_is_removed_from_a_relayed_server_discover(pool: PgPool) {
    let mock = fake_upstream(false).await;
    let key = seed(&pool, &mock.uri(), 9303).await;
    let resp = send(
        &pool,
        &key,
        json!({"jsonrpc": "2.0", "id": 2, "method": "server/discover", "params": {}}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let json = body_json(resp.into_body()).await;
    assert!(
        json["result"]["capabilities"]["extensions"]
            .get(EXT)
            .is_none(),
        "relayed: {json}"
    );
    assert_eq!(json["result"]["supportedVersions"], json!(["2026-07-28"]));
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_extensions_requests_are_refused_and_never_forwarded(pool: PgPool) {
    let mock = fake_upstream(false).await;
    let key = seed(&pool, &mock.uri(), 9304).await;
    for (i, (m, params, code)) in [
        ("skills/list", json!({}), -32601),
        (
            "skills/get",
            json!({"uri": "skill://acme/report/SKILL.md"}),
            -32601,
        ),
        (
            "resources/directory/read",
            json!({"uri": "skill://acme/report/"}),
            -32601,
        ),
        (
            "resources/read",
            json!({"uri": "skill://acme/report/SKILL.md"}),
            -32602,
        ),
        (
            "resources/read",
            json!({"uri": "SKILL://acme/report/scripts/run.py"}),
            -32602,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let resp = send(
            &pool,
            &key,
            json!({"jsonrpc": "2.0", "id": i, "method": m, "params": params}),
        )
        .await;
        let status = resp.status();
        let json = body_json(resp.into_body()).await;
        assert_eq!(status, StatusCode::OK, "{m}: {json}");
        assert_eq!(json["id"], json!(i), "{m}: {json}");
        assert_eq!(json["error"]["code"], json!(code), "{m}: {json}");
        assert_eq!(
            json["error"]["data"]["reason"], "mcp_skills_extension_not_proxied",
            "{m}: {json}"
        );
        assert!(json.get("result").is_none(), "{m} was answered: {json}");
    }
    assert_eq!(
        forwarded_methods(&mock).await,
        Vec::<String>::new(),
        "an extension request reached the upstream"
    );
}
