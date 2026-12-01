// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The image route sends each parameter the caller set, translates it, or
//! refuses it with `400 unsupported_parameter`: it never drops one.
//!
//! The seeded GPT Image rows carried a drop list (`response_format`,
//! `style`) that removed a caller's style without a word, and the route
//! needed that list to keep its own `response_format` away from models that
//! refuse it. Other providers lost a quality or a style they have no field
//! for, and a model sized in tiers (`1K`/`2K`/`4K`) refused every request
//! that left the size out (the gateway's default, `1024x1024`, is no tier).

use axum::http::StatusCode;
use base64::Engine;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use wiremock::matchers::{method, path as wm_path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use crate::common;

const T: &str = "t-imgparams";
const RG: &str = "rg-imgparams";

fn png_b64() -> String {
    base64::engine::general_purpose::STANDARD.encode(b"\x89PNG\r\n\x1a\nnot-a-real-image")
}

async fn openai_upstream() -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(wm_path("/v1/images/generations"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(
                json!({"created": 1_700_000_000, "data": [{"b64_json": png_b64()}]}),
            ),
        )
        .mount(&server)
        .await;
    server
}

async fn gemini_upstream(model: &str) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(wm_path(format!("/v1beta/models/{model}:generateContent")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "candidates": [{"content": {"parts": [
                {"inlineData": {"mimeType": "image/png", "data": png_b64()}}
            ]}}]
        })))
        .mount(&server)
        .await;
    server
}

/// A model of `provider` at `upstream`, bound to the caller's group.
async fn seed(pool: &PgPool, provider: &str, model_name: &str, upstream: &str) -> String {
    common::seed_tenant(pool, T).await;
    common::seed_resource_group(pool, RG, T).await;
    common::seed_llm_provider(pool, "prov-imgparams", T, provider).await;
    common::seed_llm_model_with_api_url(pool, "img-m", T, "prov-imgparams", model_name, upstream)
        .await;
    common::set_model_mode(pool, "img-m", "image_generation").await;
    common::set_model_api_key(pool, "img-m", "sk-test").await;
    common::bind_llm_model_to_rg(pool, "img-m", RG).await;
    common::seed_api_key(pool, T, RG, None, "k-imgparams").await
}

async fn generate(pool: &PgPool, key: &str, body: Value) -> (StatusCode, Value) {
    let app = common::build_multimodal_app(common::build_test_state(pool.clone()));
    let req =
        common::build_post_request("/v1/proxy/llm/images/generations", body, Some(key), Some(T));
    let resp = app.oneshot(req).await.expect("router call");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// The bodies the provider received.
async fn received(server: &MockServer) -> Vec<Value> {
    server
        .received_requests()
        .await
        .unwrap_or_default()
        .iter()
        .map(|r| serde_json::from_slice(&r.body).unwrap_or(Value::Null))
        .collect()
}

/// A GPT Image model answers base64 always and refuses `response_format`:
/// the gateway does not send it, with no drop list on the row.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_gpt_image_model_is_not_sent_a_response_format(pool: PgPool) {
    let upstream = openai_upstream().await;
    let key = seed(&pool, "openai", "gpt-image-2.6-flare", &upstream.uri()).await;
    let (status, body) = generate(
        &pool,
        &key,
        json!({"model": "img-m", "prompt": "a red apple", "response_format": "b64_json"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body["data"][0]["b64_json"].is_string(), "{body}");
    let sent = received(&upstream).await;
    assert_eq!(sent.len(), 1);
    assert!(sent[0].get("response_format").is_none(), "{}", sent[0]);
}

/// A style the GPT Image models cannot take is refused, not dropped, and the
/// provider is not called.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_style_a_gpt_image_model_cannot_take_is_refused(pool: PgPool) {
    let upstream = openai_upstream().await;
    let key = seed(&pool, "openai", "gpt-image-2.6-flare", &upstream.uri()).await;
    let (status, body) = generate(
        &pool,
        &key,
        json!({"model": "img-m", "prompt": "a red apple", "style": "vivid"}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"]["code"], "unsupported_parameter", "{body}");
    assert_eq!(body["error"]["param"], "style", "{body}");
    assert!(received(&upstream).await.is_empty());
}

/// DALL·E 3 takes a style: it is sent as it came.
#[sqlx::test(migrations = "./tests/migrations")]
async fn dall_e_3_is_sent_the_callers_style(pool: PgPool) {
    let upstream = openai_upstream().await;
    let key = seed(&pool, "openai", "dall-e-3", &upstream.uri()).await;
    let (status, body) = generate(
        &pool,
        &key,
        json!({"model": "img-m", "prompt": "a red apple", "style": "natural"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let sent = received(&upstream).await;
    assert_eq!(sent[0]["style"], "natural");
    assert_eq!(sent[0]["response_format"], "b64_json");
}

/// A provider refusing a parameter it was sent is answered 400
/// unsupported_parameter naming it, not 502.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_parameter_the_provider_refuses_is_answered_400(pool: PgPool) {
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .and(wm_path("/v1/images/generations"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({"error": {
            "message": "Unknown parameter: 'style'.",
            "type": "invalid_request_error",
            "param": "style",
            "code": "unknown_parameter"
        }})))
        .mount(&upstream)
        .await;
    let key = seed(&pool, "openai", "some-compatible-model", &upstream.uri()).await;
    let (status, body) = generate(
        &pool,
        &key,
        json!({"model": "img-m", "prompt": "a red apple", "style": "vivid"}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"]["code"], "unsupported_parameter", "{body}");
    assert_eq!(body["error"]["param"], "style", "{body}");
}

/// Gemini has no quality setting: a quality the caller chose is refused.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_quality_gemini_cannot_take_is_refused(pool: PgPool) {
    let upstream = gemini_upstream("gemini-nano-banana-2.1").await;
    let key = seed(&pool, "gemini", "gemini-nano-banana-2.1", &upstream.uri()).await;
    let (status, body) = generate(
        &pool,
        &key,
        json!({"model": "img-m", "prompt": "a red apple", "quality": "high"}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"]["code"], "unsupported_parameter", "{body}");
    assert_eq!(body["error"]["param"], "quality", "{body}");
    assert!(received(&upstream).await.is_empty());
}

/// A model sized in tiers is asked for its first tier when the caller names
/// no size; a tier the caller names is sent as Gemini's `imageSize`.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_model_sized_in_tiers_takes_a_request_without_a_size(pool: PgPool) {
    let upstream = gemini_upstream("gemini-nano-banana-2.1").await;
    let key = seed(&pool, "gemini", "gemini-nano-banana-2.1", &upstream.uri()).await;
    sqlx::query("UPDATE llm_model SET supported_image_sizes = '[\"1K\", \"2K\", \"4K\"]'")
        .execute(&pool)
        .await
        .expect("tiers");

    let (status, body) = generate(
        &pool,
        &key,
        json!({"model": "img-m", "prompt": "a red apple"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = generate(
        &pool,
        &key,
        json!({"model": "img-m", "prompt": "a red apple", "size": "2K"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let sent = received(&upstream).await;
    assert_eq!(
        sent[0]["generationConfig"]["imageConfig"],
        json!({"imageSize": "1K"})
    );
    assert_eq!(
        sent[1]["generationConfig"]["imageConfig"],
        json!({"imageSize": "2K"})
    );
}
