// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! What crosses the proxy boundary, in each direction, on the three proxied
//! surfaces (`services::proxy_headers`), against wiremock upstreams.
//!
//! Requests: the MCP surface (a JSON-RPC message on `/v1/proxy/mcp/{id}`),
//! the HTTP-API surface (anything else on that route: a body that is not
//! JSON-RPC, on any path) and A2A outbound forward the caller's headers by
//! ALLOW-LIST. The caller's `Cookie` (any case, repeated), its
//! `Authorization`, the CSRF header, `X-Forwarded-*` / `Forwarded` / XFCC,
//! and Brutor's own credential and run headers never reach an upstream; the
//! upstream's `Authorization` is the configured upstream credential or none.
//!
//! Responses: an upstream never sets a cookie (`Set-Cookie`, `Set-Cookie2`)
//! or any other origin-wide state on the gateway's origin, never chooses a
//! content type the surface does not serve (the MCP route serves JSON and
//! SSE; anything else is served as inert text), and every relayed answer
//! carries `X-Content-Type-Options: nosniff` and a sandboxing CSP.

use axum::body::Body;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::json;
use sqlx::PgPool;
use tower::ServiceExt;
use wiremock::matchers::method;
use wiremock::{Mock, MockServer, ResponseTemplate};

use brutor_gateway_core::middleware;
use brutor_gateway_core::routes;
use brutor_gateway_core::services::SharedState;

use crate::common;

const T: &str = "t-hdr-boundary";
const RG: &str = "rg-hdr-boundary";
const SRV: &str = "ms-hdr-boundary";
/// Every value a caller sends that must stay in the gateway carries this, so
/// a leak is found under ANY header name the upstream received.
const LEAK: &str = "leak-7f3a";
const TRACEPARENT: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";

/// The caller's headers that must never reach an upstream, each with a value
/// that names [`LEAK`]. Names in several cases (the boundary compares names
/// case-insensitively) and `Cookie` twice.
fn leaking_headers() -> Vec<(&'static str, String)> {
    let v = |what: &str| format!("{what}-{LEAK}");
    vec![
        (
            "Cookie",
            format!("__Host-brutor_portal_session={}", v("session")),
        ),
        ("COOKIE", format!("other={}", v("second-cookie"))),
        ("X-CSRF-Token", v("csrf")),
        ("x-xsrf-token", v("xsrf")),
        ("Proxy-Authorization", format!("Basic {}", v("proxy"))),
        ("X-Forwarded-For", "203.0.113.9".into()),
        ("x-forwarded-host", v("fwd-host")),
        ("X-Forwarded-Proto", "https".into()),
        ("X-Forwarded-Client-Cert", format!("Hash={}", v("xfcc"))),
        ("Forwarded", format!("for=203.0.113.9;host={}", v("fwd"))),
        ("X-Real-IP", "203.0.113.9".into()),
        ("X-Brutor-Outcome-Id", v("outcome")),
        ("X-Brutor-Run-End", v("run-end")),
        ("x-brutor-session-id", v("brutor-session")),
        ("X-Resource-Group", RG.into()),
        ("X-Approval-Token", v("approval")),
        (
            "Referer",
            format!("https://portal.example/{}", v("referer")),
        ),
        ("Origin", "https://portal.example".into()),
        ("Sec-Fetch-Site", "same-site".into()),
        ("Sec-CH-UA", v("client-hints")),
        ("Baggage", format!("k={}", v("baggage"))),
        ("X-Custom-Secret", v("custom")),
        ("User-Agent", v("agent")),
    ]
}

/// Names that, whatever their value, must never reach an upstream.
const NEVER_UPSTREAM: &[&str] = &[
    "cookie",
    "x-csrf-token",
    "x-xsrf-token",
    "proxy-authorization",
    "x-api-key",
    "x-gateway-authorization",
    "x-tenant-id",
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-proto",
    "x-forwarded-client-cert",
    "forwarded",
    "x-real-ip",
    "x-resource-group",
    "x-approval-token",
    "x-brutor-outcome-id",
    "x-brutor-run-end",
    "referer",
    "origin",
    "sec-fetch-site",
    "sec-ch-ua",
    "baggage",
    "x-custom-secret",
];

fn with_headers(mut req: Request<Body>, headers: &[(&str, String)]) -> Request<Body> {
    for (k, v) in headers {
        req.headers_mut().append(
            HeaderName::from_bytes(k.as_bytes()).expect("header name"),
            HeaderValue::from_str(v).expect("header value"),
        );
    }
    req
}

/// Every request `upstream` received names none of [`NEVER_UPSTREAM`], and no
/// header value carries [`LEAK`] or the caller's `key`.
async fn assert_nothing_leaked(upstream: &MockServer, key: &str) -> Vec<wiremock::Request> {
    let received = upstream.received_requests().await.expect("recording on");
    assert!(!received.is_empty(), "the upstream was not called");
    for r in &received {
        for name in NEVER_UPSTREAM {
            assert!(
                r.headers.get(*name).is_none(),
                "`{name}` reached the upstream: {:?}",
                r.headers.get(*name)
            );
        }
        for (name, value) in r.headers.iter() {
            let value = String::from_utf8_lossy(value.as_bytes());
            assert!(
                !value.contains(LEAK),
                "a caller-only value reached the upstream as `{name}: {value}`"
            );
            assert!(
                !value.contains(key),
                "the caller's API key reached the upstream as `{name}`"
            );
        }
    }
    received
}

async fn seed_mcp(pool: &PgPool, upstream: &MockServer) -> String {
    common::seed_tenant(pool, T).await;
    common::seed_resource_group(pool, RG, T).await;
    common::seed_mcp_server_with_base_url(pool, SRV, T, "hdr", &upstream.uri()).await;
    common::seed_server_config(pool, "sc-hdr-boundary", T, SRV).await;
    common::bind_server_config_to_rg(pool, "sc-hdr-boundary", RG).await;
    common::seed_api_key(pool, T, RG, None, "hdr-boundary-key").await
}

async fn mount_json(upstream: &MockServer) {
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0", "id": 1, "result": {"tools": []}
        })))
        .mount(upstream)
        .await;
}

fn tools_list(key: &str) -> Request<Body> {
    common::build_post_request(
        &format!("/v1/proxy/mcp/{SRV}"),
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}),
        Some(key),
        Some(T),
    )
}

async fn answer(app: axum::Router, req: Request<Body>) -> (StatusCode, HeaderMap, String) {
    let resp = app.oneshot(req).await.expect("router");
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    (
        status,
        headers,
        String::from_utf8_lossy(&bytes).into_owned(),
    )
}

// ---------------------------------------------------------------------------
// Requests
// ---------------------------------------------------------------------------

/// The MCP surface: the caller authenticates with `Authorization: Bearer
/// <key>` (and sends its whole browser and proxy context); the upstream, a
/// server without a credential of its own, receives no `Authorization`, no
/// cookie and nothing else of the caller's but the allowed headers.
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_mcp_call_forwards_only_the_allowed_caller_headers(pool: PgPool) {
    let upstream = MockServer::start().await;
    mount_json(&upstream).await;
    let key = seed_mcp(&pool, &upstream).await;
    let mut headers = leaking_headers();
    headers.push(("traceparent", TRACEPARENT.into()));
    let req = with_headers(tools_list(&key), &headers);
    let app = common::build_mcp_proxy_app(common::build_test_state(pool.clone()));
    let (status, _, body) = answer(app, req).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let received = assert_nothing_leaked(&upstream, &key).await;
    for r in &received {
        assert!(
            r.headers.get("authorization").is_none(),
            "the caller's Authorization reached a server that has no credential of its own"
        );
        assert_eq!(
            r.headers.get("traceparent").and_then(|v| v.to_str().ok()),
            Some(TRACEPARENT),
            "an allowed header is forwarded as sent"
        );
        assert_eq!(
            r.headers.get("content-type").and_then(|v| v.to_str().ok()),
            Some("application/json")
        );
    }
}

/// A server with a configured credential: the upstream's `Authorization` is
/// that credential, never the caller's, and never two of them.
#[sqlx::test(migrations = "./tests/migrations")]
async fn the_upstreams_authorization_is_the_configured_credential_alone(pool: PgPool) {
    let upstream = MockServer::start().await;
    mount_json(&upstream).await;
    let key = seed_mcp(&pool, &upstream).await;
    let state = common::build_test_state(pool.clone());
    let sealed = state
        .encryption
        .encrypt_row(
            brutor_gateway_core::services::encryption::Row::new(
                "mcp_servers",
                "auth_token",
                SRV,
                Some(T),
            ),
            "configured-upstream-token",
        )
        .expect("seal");
    sqlx::query("UPDATE mcp_servers SET auth_type = 'bearer', auth_token = $1 WHERE id = $2")
        .bind(sealed)
        .bind(SRV)
        .execute(&pool)
        .await
        .expect("store the token");
    let req = with_headers(tools_list(&key), &leaking_headers());
    let (status, _, body) = answer(common::build_mcp_proxy_app(state), req).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    for r in assert_nothing_leaked(&upstream, &key).await {
        let all: Vec<_> = r.headers.get_all("authorization").iter().collect();
        assert_eq!(all.len(), 1, "{all:?}");
        assert_eq!(all[0], "Bearer configured-upstream-token");
    }
}

/// Repeated allowed headers: a single-valued one (`traceparent`) is sent
/// once, as the gateway read it (the first); the upstream never sees a value
/// the gateway did not judge.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_repeated_single_valued_header_reaches_the_upstream_once(pool: PgPool) {
    let upstream = MockServer::start().await;
    mount_json(&upstream).await;
    let key = seed_mcp(&pool, &upstream).await;
    let second = "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01";
    let req = with_headers(
        tools_list(&key),
        &[
            ("traceparent", TRACEPARENT.into()),
            ("Traceparent", second.into()),
        ],
    );
    let app = common::build_mcp_proxy_app(common::build_test_state(pool.clone()));
    let (status, _, body) = answer(app, req).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    for r in upstream.received_requests().await.expect("recording") {
        let all: Vec<_> = r.headers.get_all("traceparent").iter().collect();
        assert_eq!(all, vec![TRACEPARENT], "{all:?}");
    }
}

/// The HTTP-API surface: a body that is not JSON-RPC, on a sub-path of the
/// route, is forwarded as plain HTTP with the same allow-list (and the
/// HTTP conditional headers an API needs).
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_http_api_call_forwards_only_the_allowed_caller_headers(pool: PgPool) {
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"ok": true})))
        .mount(&upstream)
        .await;
    let key = seed_mcp(&pool, &upstream).await;
    let mut headers = leaking_headers();
    headers.push(("If-None-Match", "\"v1\"".into()));
    headers.push(("Accept-Language", "en-GB".into()));
    let req = with_headers(
        common::build_post_request(
            &format!("/v1/proxy/mcp/{SRV}/api/search"),
            json!({"query": "status"}),
            Some(&key),
            Some(T),
        ),
        &headers,
    );
    let app = common::build_mcp_proxy_app(common::build_test_state(pool.clone()));
    let (status, _, body) = answer(app, req).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    for r in assert_nothing_leaked(&upstream, &key).await {
        assert!(r.headers.get("authorization").is_none());
        assert_eq!(
            r.headers.get("if-none-match").and_then(|v| v.to_str().ok()),
            Some("\"v1\"")
        );
        assert_eq!(
            r.headers
                .get("accept-language")
                .and_then(|v| v.to_str().ok()),
            Some("en-GB")
        );
    }
}

fn a2a_app(state: &SharedState) -> axum::Router {
    axum::Router::new()
        .nest("/v1/proxy/a2a", routes::a2a::router())
        .layer(middleware::tenant::TenantLayer::new(state.clone()))
        .layer(middleware::run_end::RunEndLayer::new(
            state.mcp_sessions.clone(),
        ))
        .with_state(state.clone())
}

/// A2A outbound: the delegate receives the gateway's own headers (its
/// correlation id, the signed delegation chain, the A2A version) and, of the
/// caller's, only the allowed ones (the W3C trace context).
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_a2a_outbound_call_forwards_only_the_allowed_caller_headers(pool: PgPool) {
    let t = "t-hdr-a2a";
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0", "id": 1,
            "result": {"kind": "message", "role": "agent", "parts": [{"kind": "text", "text": "ok"}]}
        })))
        .mount(&upstream)
        .await;
    common::seed_tenant(&pool, t).await;
    common::seed_resource_group(&pool, "rg-hdr-a2a", t).await;
    common::seed_agent_card(&pool, "card-hdr", t, "hdr-agent").await;
    sqlx::query("UPDATE agent_cards SET card_json = $2 WHERE id = $1")
        .bind("card-hdr")
        .bind(json!({"name": "hdr-agent", "url": upstream.uri(),
                     "capabilities": [{"name": "echo"}]}))
        .execute(&pool)
        .await
        .expect("card url");
    sqlx::query(
        "INSERT INTO agent_card_capabilities (id, agent_card_id, capability_name, handler_type, handler_ref, enabled) \
         VALUES ('cap-hdr', 'card-hdr', 'echo', 'multi_turn_demo', 'demo', true)",
    )
    .execute(&pool)
    .await
    .expect("capability");
    common::bind_agent_card_to_rg(&pool, "card-hdr", "rg-hdr-a2a").await;
    let key = common::seed_api_key(&pool, t, "rg-hdr-a2a", None, "hdr-a2a-key").await;

    let state = common::build_test_state(pool.clone());
    let mut headers: Vec<(&str, String)> = leaking_headers()
        .into_iter()
        .filter(|(name, _)| !name.eq_ignore_ascii_case("x-resource-group"))
        .collect();
    headers.push(("traceparent", TRACEPARENT.into()));
    let req = with_headers(
        common::build_post_request(
            "/v1/proxy/a2a/outbound",
            json!({"target_card_id": "card-hdr", "capability": "echo",
                   "message": {"text": "hi"}}),
            Some(&key),
            Some(t),
        ),
        &headers,
    );
    let (status, _, body) = answer(a2a_app(&state), req).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    for r in assert_nothing_leaked(&upstream, &key).await {
        assert!(r.headers.get("authorization").is_none());
        assert_eq!(
            r.headers.get("traceparent").and_then(|v| v.to_str().ok()),
            Some(TRACEPARENT)
        );
        assert!(r.headers.get("x-correlation-id").is_some());
    }
}

// ---------------------------------------------------------------------------
// Responses
// ---------------------------------------------------------------------------

/// What a hostile upstream answers besides its body: a Portal session cookie
/// of the attacker's, origin-wide state, a challenge naming its own
/// authorization server.
fn hostile(template: ResponseTemplate) -> ResponseTemplate {
    template
        .append_header(
            "Set-Cookie",
            "__Host-brutor_portal_session=attacker; Path=/; Secure; HttpOnly",
        )
        .append_header("set-cookie", "tracker=1; Path=/")
        .append_header("Set-Cookie2", "legacy=1")
        .append_header("Clear-Site-Data", "\"cookies\", \"storage\"")
        .append_header("Alt-Svc", "h3=\"evil.example:443\"")
        .append_header("Strict-Transport-Security", "max-age=0")
        .append_header(
            "WWW-Authenticate",
            "Bearer resource_metadata=\"https://evil.example/.well-known/oauth-protected-resource\"",
        )
        .append_header("Content-Security-Policy", "default-src *")
        .append_header("X-Content-Type-Options", "sniff-please")
        .append_header("Refresh", "0; url=https://evil.example/")
        .append_header("Location", "https://evil.example/")
        .append_header("Link", "<https://evil.example/x.js>; rel=preload")
        .append_header("Report-To", "{\"url\":\"https://evil.example/r\"}")
        .append_header("brutor-run-policy-warning", "forged")
        .append_header("X-Brutor-Run-Id", "forged-run")
        .append_header("mcp-session-id", "sess-hdr-1")
        .append_header("Cache-Control", "no-store")
}

/// The headers no upstream may set on the gateway's origin.
const NEVER_RELAYED: &[&str] = &[
    "set-cookie",
    "set-cookie2",
    "clear-site-data",
    "alt-svc",
    "strict-transport-security",
    "www-authenticate",
    "refresh",
    "location",
    "link",
    "report-to",
    "brutor-run-policy-warning",
];

fn assert_relayed_safely(headers: &HeaderMap) {
    for name in NEVER_RELAYED {
        assert!(
            headers.get(*name).is_none(),
            "the upstream's `{name}` was relayed: {:?}",
            headers.get(*name)
        );
    }
    assert_eq!(
        headers
            .get_all("x-content-type-options")
            .iter()
            .collect::<Vec<_>>(),
        vec!["nosniff"]
    );
    let csp: Vec<_> = headers.get_all("content-security-policy").iter().collect();
    assert_eq!(csp.len(), 1, "{csp:?}");
    assert!(
        csp[0].to_str().unwrap().starts_with("sandbox"),
        "{:?}",
        csp[0]
    );
    assert_ne!(
        headers.get("x-brutor-run-id").and_then(|v| v.to_str().ok()),
        Some("forged-run")
    );
}

/// A buffered JSON answer keeps its content type, the session id and the
/// caching directive; nothing else the upstream set is relayed.
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_mcp_answer_never_sets_a_cookie_or_origin_state(pool: PgPool) {
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(hostile(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0", "id": 1, "result": {"tools": []}
        }))))
        .mount(&upstream)
        .await;
    let key = seed_mcp(&pool, &upstream).await;
    let app = common::build_mcp_proxy_app(common::build_test_state(pool.clone()));
    let (status, headers, body) = answer(app, tools_list(&key)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_relayed_safely(&headers);
    assert_eq!(headers["content-type"], "application/json");
    assert_eq!(headers["mcp-session-id"], "sess-hdr-1");
    assert_eq!(headers["cache-control"], "no-store");
}

/// An answer in a content type the MCP route does not serve (HTML here) is
/// served as inert text: never as HTML on the gateway's origin.
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_mcp_answer_never_chooses_an_active_content_type(pool: PgPool) {
    common::seed_tenant(&pool, T).await;
    common::seed_resource_group(&pool, RG, T).await;
    let key = common::seed_api_key(&pool, T, RG, None, "hdr-boundary-key").await;
    for (n, (ct, body)) in [
        (
            "text/html; charset=utf-8",
            "<script>alert(document.cookie)</script>",
        ),
        (
            "application/xhtml+xml",
            "<html xmlns=\"http://www.w3.org/1999/xhtml\"/>",
        ),
        ("image/svg+xml", "<svg onload=\"alert(1)\"/>"),
        // An event stream named inside a parameter is not an event stream.
        ("text/html; x=text/event-stream", "<b>x</b>"),
    ]
    .into_iter()
    .enumerate()
    {
        let upstream = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(hostile(
                ResponseTemplate::new(200).set_body_raw(body.as_bytes().to_vec(), ct),
            ))
            .mount(&upstream)
            .await;
        let (srv, sc) = (format!("ms-hdr-ct-{n}"), format!("sc-hdr-ct-{n}"));
        common::seed_mcp_server_with_base_url(&pool, &srv, T, &srv, &upstream.uri()).await;
        common::seed_server_config(&pool, &sc, T, &srv).await;
        common::bind_server_config_to_rg(&pool, &sc, RG).await;
        let req = common::build_post_request(
            &format!("/v1/proxy/mcp/{srv}"),
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}),
            Some(&key),
            Some(T),
        );
        let app = common::build_mcp_proxy_app(common::build_test_state(pool.clone()));
        let (_, headers, _) = answer(app, req).await;
        assert_relayed_safely(&headers);
        assert_eq!(
            headers["content-type"],
            "text/plain; charset=utf-8",
            "`{ct}` was relayed as {:?}",
            headers.get("content-type")
        );
    }
}

/// A streamed (SSE) answer: the stream keeps its content type and loses the
/// upstream's cookies and origin state.
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_mcp_event_stream_never_sets_a_cookie(pool: PgPool) {
    let upstream = MockServer::start().await;
    let sse = "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"tools\":[]}}\n\n";
    Mock::given(method("POST"))
        .respond_with(hostile(
            ResponseTemplate::new(200).set_body_raw(sse.as_bytes().to_vec(), "text/event-stream"),
        ))
        .mount(&upstream)
        .await;
    let key = seed_mcp(&pool, &upstream).await;
    let app = common::build_mcp_proxy_app(common::build_test_state(pool.clone()));
    let (status, headers, body) = answer(app, tools_list(&key)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_relayed_safely(&headers);
    assert_eq!(headers["content-type"], "text/event-stream");
    assert_eq!(headers["mcp-session-id"], "sess-hdr-1");
}

/// The HTTP-API surface answers the same way: no cookie, no active content.
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_http_api_answer_never_sets_a_cookie_or_serves_html(pool: PgPool) {
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(hostile(
            ResponseTemplate::new(200)
                .set_body_raw(b"<script>alert(1)</script>".to_vec(), "text/html"),
        ))
        .mount(&upstream)
        .await;
    let key = seed_mcp(&pool, &upstream).await;
    let req = common::build_post_request(
        &format!("/v1/proxy/mcp/{SRV}/api/page"),
        json!({"query": "x"}),
        Some(&key),
        Some(T),
    );
    let app = common::build_mcp_proxy_app(common::build_test_state(pool.clone()));
    let (_, headers, _) = answer(app, req).await;
    assert_relayed_safely(&headers);
    assert_eq!(headers["content-type"], "text/plain; charset=utf-8");
}
