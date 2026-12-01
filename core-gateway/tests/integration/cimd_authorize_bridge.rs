// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! CIMD authorize-bridge route tests.
//!
//! These exercise the DB-dependent decision logic of the new inbound
//! OAuth `…/authorize` route and the rewritten discovery metadata:
//!
//!   (every other client is bridged too: `facade_authorize_bridge.rs`);
//!   * a **CIMD** (https URL) client_id needs Redis for bridge state —
//!     without it the route fails closed (503) rather than silently
//!     dropping the flow;
//!   * malformed CIMD authorize requests are rejected at the gateway
//!     (missing PKCE / redirect_uri / wrong response_type) *before* any
//!     document is fetched;
//!   * discovery metadata advertises the gateway authorize endpoint and
//!     gates `client_id_metadata_document_supported` on the IdP having a
//!     registration endpoint (the bridge needs DCR upstream).
//!
//! The full happy-path bridge (document fetch → upstream DCR → callback
//! → token) needs Redis + a live IdP + an HTTP document host and is
//! covered by the `services::cimd` unit tests plus manual/e2e runs; the
//! security-critical fetch/validate/PKCE logic is unit-tested there.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use tower::ServiceExt;

use crate::common::{build_oauth_app, build_test_state, seed_idp, seed_mcp_server, seed_tenant};

const TENANT: &str = "t-cimd";
const MCP: &str = "mcp-cimd";
const IDP: &str = "idp-cimd";
const IDP_AUTHORIZE: &str = "https://idp.test.local/authorize";

async fn get(app: &axum::Router, uri: &str) -> (StatusCode, Option<String>, String) {
    let req = Request::builder()
        .method("GET")
        .uri(uri)
        .header("X-Tenant-ID", TENANT)
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let location = resp
        .headers()
        .get("location")
        .and_then(|v| v.to_str().ok())
        .map(String::from);
    let body = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .map(|b| String::from_utf8_lossy(&b).to_string())
        .unwrap_or_default();
    (status, location, body)
}

fn authorize_uri(query: &str) -> String {
    format!("/v1/proxy/oauth/{MCP}/{IDP}/authorize?{query}")
}

#[sqlx::test(migrations = "tests/migrations")]
async fn cimd_client_requires_redis(pool: sqlx::PgPool) {
    seed_tenant(&pool, TENANT).await;
    seed_mcp_server(&pool, MCP, TENANT, "CIMD test").await;
    seed_idp(
        &pool,
        IDP,
        TENANT,
        Some(IDP_AUTHORIZE),
        Some("https://idp.test.local/register"),
    )
    .await;
    // build_test_state wires redis: None — the CIMD path must fail closed.
    let app = build_oauth_app(build_test_state(pool));

    let (status, _, body) = get(
        &app,
        &authorize_uri(
            "response_type=code\
             &client_id=https%3A%2F%2Fcli.example.com%2Fclient.json\
             &redirect_uri=http%3A%2F%2F127.0.0.1%3A1%2Fcb\
             &code_challenge=abc&code_challenge_method=S256",
        ),
    )
    .await;

    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(body.contains("Redis"), "{body}");
}

#[sqlx::test(migrations = "tests/migrations")]
async fn cimd_authorize_validates_params_before_fetch(pool: sqlx::PgPool) {
    seed_tenant(&pool, TENANT).await;
    seed_mcp_server(&pool, MCP, TENANT, "CIMD test").await;
    seed_idp(
        &pool,
        IDP,
        TENANT,
        Some(IDP_AUTHORIZE),
        Some("https://idp.test.local/register"),
    )
    .await;
    let app = build_oauth_app(build_test_state(pool));

    let cimd = "client_id=https%3A%2F%2Fcli.example.com%2Fclient.json";

    // wrong response_type
    let (s, _, _) = get(
        &app,
        &authorize_uri(&format!(
            "response_type=token&{cimd}\
        &redirect_uri=http%3A%2F%2F127.0.0.1%3A1%2Fcb&code_challenge=a&code_challenge_method=S256"
        )),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "response_type must be code");

    // missing PKCE challenge
    let (s, _, _) = get(
        &app,
        &authorize_uri(&format!(
            "response_type=code&{cimd}\
        &redirect_uri=http%3A%2F%2F127.0.0.1%3A1%2Fcb"
        )),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "PKCE challenge required");

    // non-S256 PKCE method
    let (s, _, _) = get(
        &app,
        &authorize_uri(&format!(
            "response_type=code&{cimd}\
        &redirect_uri=http%3A%2F%2F127.0.0.1%3A1%2Fcb&code_challenge=a&code_challenge_method=plain"
        )),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "S256 required");

    // missing redirect_uri
    let (s, _, _) = get(
        &app,
        &authorize_uri(&format!(
            "response_type=code&{cimd}\
        &code_challenge=a&code_challenge_method=S256"
        )),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "redirect_uri required");
}

#[sqlx::test(migrations = "tests/migrations")]
async fn metadata_advertises_bridge_when_idp_supports_dcr(pool: sqlx::PgPool) {
    seed_tenant(&pool, TENANT).await;
    seed_mcp_server(&pool, MCP, TENANT, "CIMD test").await;
    seed_idp(
        &pool,
        IDP,
        TENANT,
        Some(IDP_AUTHORIZE),
        Some("https://idp.test.local/register"),
    )
    .await;
    let app = build_oauth_app(build_test_state(pool));

    let (status, _, body) = get(
        &app,
        &format!("/v1/proxy/oauth/{MCP}/{IDP}/.well-known/openid-configuration"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let cfg: serde_json::Value = serde_json::from_str(&body).unwrap();

    // authorization_endpoint is now the gateway facade, not the raw IdP.
    let ae = cfg["authorization_endpoint"].as_str().unwrap();
    assert!(
        ae.ends_with(&format!("/v1/proxy/oauth/{MCP}/{IDP}/authorize")),
        "{ae}"
    );
    assert_eq!(
        cfg["client_id_metadata_document_supported"],
        serde_json::json!(true)
    );
    // Every authorization response is sent by the facade, naming it.
    assert_eq!(
        cfg["authorization_response_iss_parameter_supported"],
        serde_json::json!(true)
    );
}

#[sqlx::test(migrations = "tests/migrations")]
async fn metadata_disables_cimd_without_idp_dcr(pool: sqlx::PgPool) {
    seed_tenant(&pool, TENANT).await;
    seed_mcp_server(&pool, MCP, TENANT, "CIMD test").await;
    // No registration endpoint → the bridge can't mint its upstream client.
    seed_idp(&pool, IDP, TENANT, Some(IDP_AUTHORIZE), None).await;
    let app = build_oauth_app(build_test_state(pool));

    let (status, _, body) = get(
        &app,
        &format!("/v1/proxy/oauth/{MCP}/{IDP}/.well-known/openid-configuration"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let cfg: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        cfg["client_id_metadata_document_supported"],
        serde_json::json!(false)
    );
}

/// The CIMD document fetch runs on the unauthenticated authorize endpoint
/// for a URL anyone names (R2-rv1-3): each fetch is counted per client
/// address (and per document URL and tenant) before it is made, a refused
/// destination is never fetched, and why a fetch failed is logged, never
/// answered (no port or status oracle).
#[sqlx::test(migrations = "tests/migrations")]
async fn a_cimd_fetch_is_rate_limited_and_answers_a_fixed_error(pool: sqlx::PgPool) {
    seed_tenant(&pool, TENANT).await;
    seed_mcp_server(&pool, MCP, TENANT, "CIMD test").await;
    seed_idp(
        &pool,
        IDP,
        TENANT,
        Some(IDP_AUTHORIZE),
        Some("https://idp.test.local/register"),
    )
    .await;
    let app = build_oauth_app(crate::common::build_test_state_with_redis(pool).await);
    const PEER: &str = "198.51.100.23";
    // A document URL the outbound policy refuses (NAT64 of 10.0.0.5), unique
    // per run so the per-document window starts empty.
    let doc = format!(
        "https://[64:ff9b::a00:5]:{}/client.json",
        std::process::id() % 60000 + 1
    );
    let mut r = crate::common::test_redis_manager().await;
    let now = crate::common::db_now().unix_seconds();
    for key in
        brutor_gateway_core::routes::oauth::cimd_fetch_limit_keys(TENANT, Some(PEER), &doc, now)
    {
        let _: () = redis::cmd("DEL")
            .arg(&key)
            .query_async(&mut r)
            .await
            .unwrap();
    }
    let uri = authorize_uri(&format!(
        "response_type=code&client_id={}\
         &redirect_uri=http%3A%2F%2F127.0.0.1%3A1%2Fcb&code_challenge=abc&code_challenge_method=S256",
        url::form_urlencoded::byte_serialize(doc.as_bytes()).collect::<String>()
    ));
    let send = || {
        let mut req = Request::builder()
            .method("GET")
            .uri(&uri)
            .header("X-Tenant-ID", TENANT)
            .body(Body::empty())
            .unwrap();
        let peer: std::net::SocketAddr = format!("{PEER}:40000").parse().unwrap();
        req.extensions_mut()
            .insert(axum::extract::ConnectInfo(peer));
        let app = app.clone();
        async move {
            let resp = app.oneshot(req).await.unwrap();
            let status = resp.status();
            let retry = resp.headers().get("retry-after").is_some();
            let body = axum::body::to_bytes(resp.into_body(), 1 << 20)
                .await
                .unwrap();
            (status, retry, String::from_utf8_lossy(&body).to_string())
        }
    };
    for _ in 0..30 {
        let (status, _, body) = send().await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(
            body.contains("could not be fetched")
                && !body.contains("refused by policy")
                && !body.contains("10.0.0.5")
                && !body.contains("a00:5"),
            "a fixed text, no reason: {body}"
        );
    }
    let (status, retry, body) = send().await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
    assert!(retry, "a 429 says when to retry");
}
