// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! A media call's audit rows carry its request headers and user agent, as
//! every chat row does.
//!
//! The outcome row of an image, speech, transcription or video call had the
//! user agent but no request headers, and the row of a call the resilience
//! gate refused (an unhealthy model, an open circuit) had neither: it was
//! written from an empty header map. Both now carry what the caller sent,
//! with its credentials redacted.

use std::sync::Arc;

use axum::http::StatusCode;
use base64::Engine;
use serde_json::json;
use sqlx::PgPool;
use tower::ServiceExt;
use wiremock::matchers::{method, path as wm_path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use crate::common;

const T: &str = "t-media-hdr";
const RG: &str = "rg-media-hdr";
const MODEL: &str = "m-media-hdr";
const AGENT: &str = "media-audit-test/7.1";

async fn provider() -> MockServer {
    let png = base64::engine::general_purpose::STANDARD.encode(b"\x89PNG\r\n\x1a\nnot-an-image");
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(wm_path("/v1/images/generations"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "created": 1_700_000_000, "data": [{"b64_json": png}]
        })))
        .mount(&server)
        .await;
    server
}

async fn seed(pool: &PgPool, upstream: &str) -> String {
    common::seed_tenant(pool, T).await;
    common::seed_resource_group(pool, RG, T).await;
    common::seed_llm_provider(pool, "prov-media-hdr", T, "openai").await;
    common::seed_llm_model_with_api_url(pool, MODEL, T, "prov-media-hdr", "img-1", upstream).await;
    common::set_model_mode(pool, MODEL, "image_generation").await;
    common::set_model_api_key(pool, MODEL, "sk-test").await;
    sqlx::query(
        "UPDATE llm_model SET max_images_per_request = 4, cost_per_image = 0.01 WHERE id = $1",
    )
    .bind(MODEL)
    .execute(pool)
    .await
    .expect("model");
    common::bind_llm_model_to_rg(pool, MODEL, RG).await;
    common::seed_api_key(pool, T, RG, None, "k-media-hdr").await
}

async fn generate(app: &axum::Router, key: &str) -> StatusCode {
    let mut req = common::build_post_request(
        "/v1/proxy/llm/images/generations",
        json!({"model": MODEL, "prompt": "a red apple", "n": 1, "response_format": "b64_json"}),
        Some(key),
        Some(T),
    );
    req.headers_mut()
        .insert("user-agent", AGENT.parse().expect("agent"));
    req.headers_mut()
        .insert("x-trace-note", "media-hdr".parse().expect("note"));
    app.clone()
        .oneshot(req)
        .await
        .expect("router call")
        .status()
}

/// `(user agent, request headers)` of the newest row whose endpoint is
/// `endpoint`, once it is written.
async fn row(pool: &PgPool, endpoint: &str) -> (Option<String>, Option<String>) {
    for _ in 0..100 {
        let r: Option<(Option<String>, Option<String>)> = sqlx::query_as(
            "SELECT user_agent, request_headers FROM proxy_logs \
             WHERE tenant_id = $1 AND endpoint = $2 ORDER BY timestamp DESC LIMIT 1",
        )
        .bind(T)
        .bind(endpoint)
        .fetch_optional(pool)
        .await
        .expect("proxy_logs");
        if let Some(r) = r {
            return r;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let all: Vec<(Option<String>,)> =
        sqlx::query_as("SELECT endpoint FROM proxy_logs WHERE tenant_id = $1")
            .bind(T)
            .fetch_all(pool)
            .await
            .expect("proxy_logs");
    panic!("no `{endpoint}` row; the tenant's rows: {all:?}");
}

fn assert_carries_the_request(
    label: &str,
    key: &str,
    (agent, headers): (Option<String>, Option<String>),
) {
    assert_eq!(agent.as_deref(), Some(AGENT), "{label}: the user agent");
    let headers = headers.unwrap_or_else(|| panic!("{label}: no request headers"));
    assert!(headers.contains("media-hdr"), "{label}: {headers}");
    assert!(headers.contains(AGENT), "{label}: {headers}");
    assert!(
        !headers.contains(key),
        "{label}: the credential must be redacted: {headers}"
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_image_calls_outcome_row_carries_its_request_headers(pool: PgPool) {
    let upstream = provider().await;
    let key = seed(&pool, &upstream.uri()).await;
    let app = common::build_multimodal_app(common::build_test_state(pool.clone()));
    assert_eq!(generate(&app, &key).await, StatusCode::OK);
    assert_carries_the_request(
        "outcome",
        &key,
        row(&pool, "/v1/proxy/llm/images/generations").await,
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_call_the_resilience_gate_refuses_carries_its_request_headers(pool: PgPool) {
    let upstream = provider().await;
    let key = seed(&pool, &upstream.uri()).await;
    sqlx::query("UPDATE llm_model SET health_status = 'unhealthy' WHERE id = $1")
        .bind(MODEL)
        .execute(&pool)
        .await
        .expect("unhealthy");
    let state = common::build_test_state(pool.clone());
    let app = common::build_multimodal_app(Arc::clone(&state));
    // An unhealthy model lets one probe through, then refuses.
    let _probe = generate(&app, &key).await;
    assert_eq!(generate(&app, &key).await, StatusCode::SERVICE_UNAVAILABLE);
    assert_carries_the_request("gate refusal", &key, row(&pool, "gate_unhealthy").await);
}
