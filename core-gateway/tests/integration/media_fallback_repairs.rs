// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The model-level fallback walk of the non-chat routes (embeddings, images,
//! speech, transcription) follows the chat walk's rules:
//!
//! * a provider refusal (content policy, permission, authentication) and a
//!   billing stop never fall over, from the requested model or from a
//!   fallback;
//! * no candidate is asked twice, the requested model included, and the
//!   walk has one attempt budget;
//! * a fallback candidate passes the requested model's checks before it is
//!   sent: cooldown, residency, its own admission.
//!
//! Each test wires `wiremock` upstreams and drives the real route.

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode};
use brutor_gateway_core::services::SharedState;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use wiremock::matchers::{method, path as wm_path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use crate::common;
use crate::model_fallback::{body_to_json, seed_topology};

const T: &str = "t1";
const IMAGES: &str = "/v1/images/generations";
const EMBEDDINGS: &str = "/embeddings";
const SPEECH: &str = "/v1/audio/speech";
const TRANSCRIPTIONS: &str = "/v1/audio/transcriptions";

/// An upstream answering every POST to `path` with `status` and `body`.
async fn upstream(path: &str, status: u16, body: Value) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(wm_path(path))
        .respond_with(ResponseTemplate::new(status).set_body_json(body))
        .mount(&server)
        .await;
    server
}

/// An upstream that answers anything 200: what a candidate that must never
/// be sent points at, whatever its provider asks for.
async fn any_upstream() -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .mount(&server)
        .await;
    server
}

async fn hits(server: &MockServer) -> usize {
    server.received_requests().await.unwrap_or_default().len()
}

fn image_answer() -> Value {
    json!({"created": 1_700_000_000, "data": [{"b64_json": "iVBORw0KGgo="}]})
}

fn embedding_answer(first: f64) -> Value {
    json!({
        "object": "list",
        "data": [{"object": "embedding", "index": 0, "embedding": [first, 0.2, 0.3]}],
        "model": "embed",
        "usage": {"prompt_tokens": 4, "total_tokens": 4}
    })
}

fn down() -> Value {
    json!({"error": {"message": "down", "type": "server_error"}})
}

/// A model of `mode` on provider `provider_id`, calling `uri`, with a key.
async fn model(pool: &PgPool, id: &str, provider_id: &str, uri: &str, mode: &str) {
    common::seed_llm_model_with_api_url(pool, id, T, provider_id, &format!("{id}-name"), uri).await;
    common::set_model_mode(pool, id, mode).await;
    common::set_model_api_key(pool, id, "sk-test").await;
}

/// The requested model `primary` in the caller's group, with `chain` as its
/// `fallback_models`.
async fn requested(pool: &PgPool, primary: &str, chain: &[&str]) {
    common::bind_llm_model_to_rg(pool, primary, "rg1").await;
    common::set_model_fallback_models(pool, primary, chain).await;
}

async fn generate_image(state: SharedState, key: &str) -> (StatusCode, Value) {
    let app = common::build_multimodal_app(state);
    let req = common::build_post_request(
        "/v1/proxy/llm/images/generations",
        json!({"model": "img-primary-name", "prompt": "a cat", "response_format": "b64_json"}),
        Some(key),
        Some(T),
    );
    let resp = app.oneshot(req).await.expect("router call");
    let status = resp.status();
    (status, body_to_json(resp.into_body()).await)
}

async fn embed(state: SharedState, key: &str) -> (StatusCode, Value) {
    let app = common::build_llm_app(state);
    let req = common::build_post_request(
        "/v1/proxy/llm/embeddings",
        json!({"model_id": "e-primary", "input": "hello"}),
        Some(key),
        Some(T),
    );
    let resp = app.oneshot(req).await.expect("router call");
    let status = resp.status();
    (status, body_to_json(resp.into_body()).await)
}

async fn speak(state: SharedState, key: &str) -> StatusCode {
    let app = common::build_multimodal_app(state);
    let req = common::build_post_request(
        "/v1/proxy/llm/audio/speech",
        json!({"model": "tts-primary-name", "voice": "nova", "input": "hello"}),
        Some(key),
        Some(T),
    );
    app.oneshot(req).await.expect("router call").status()
}

async fn transcribe(state: SharedState, key: &str) -> StatusCode {
    let b = "----brutorfb";
    let body = format!(
        "--{b}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.mp3\"\r\n\
         Content-Type: audio/mpeg\r\n\r\n\x00\r\n\
         --{b}\r\nContent-Disposition: form-data; name=\"model\"\r\n\r\nstt-primary-name\r\n--{b}--\r\n"
    );
    let mut req = Request::builder()
        .method("POST")
        .uri("/v1/proxy/llm/audio/transcriptions")
        .header("content-type", format!("multipart/form-data; boundary={b}"))
        .header("X-Tenant-ID", T)
        .header("authorization", format!("Bearer {key}"))
        .body(Body::from(body))
        .expect("multipart request");
    req.extensions_mut().insert(ConnectInfo(
        "127.0.0.1:55555".parse::<std::net::SocketAddr>().unwrap(),
    ));
    let resp = common::build_multimodal_app(state)
        .oneshot(req)
        .await
        .expect("router call");
    let status = resp.status();
    let _ = resp.into_body().collect().await;
    status
}

/// A key of the caller's group with no end user (a media caller).
async fn media_key(pool: &PgPool) -> String {
    seed_topology(pool).await;
    common::seed_api_key(pool, T, "rg1", None, "k-media").await
}

fn content_policy() -> Value {
    json!({"error": {"message": "Your request was rejected as a result of our safety system.", "type": "invalid_request_error", "code": "content_policy_violation"}})
}

fn authentication() -> Value {
    json!({"error": {"message": "Incorrect API key provided", "type": "invalid_request_error", "code": "invalid_api_key"}})
}

fn billing_stop() -> Value {
    json!({"error": {"message": "You exceeded your current quota", "type": "insufficient_quota", "code": "insufficient_quota"}})
}

// ---------------------------------------------------------------------------
// Images
// ---------------------------------------------------------------------------

/// The requested image model refuses with `(status, body)`; its fallback
/// works and is never asked.
async fn assert_image_refusal_never_falls_over(pool: PgPool, status: u16, body: Value) {
    let primary = upstream(IMAGES, status, body).await;
    let fallback = upstream(IMAGES, 200, image_answer()).await;
    let key = media_key(&pool).await;
    model(
        &pool,
        "img-primary",
        "prov-openai",
        &primary.uri(),
        "image_generation",
    )
    .await;
    model(
        &pool,
        "img-fb",
        "prov-openai",
        &fallback.uri(),
        "image_generation",
    )
    .await;
    requested(&pool, "img-primary", &["img-fb"]).await;

    let (got, answer) = generate_image(common::build_test_state(pool), &key).await;
    assert!(
        !got.is_success(),
        "the refusal reaches the caller: {answer}"
    );
    assert_eq!(hits(&primary).await, 1);
    assert_eq!(hits(&fallback).await, 0, "a refusal never falls over");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_image_content_policy_refusal_never_falls_over(pool: PgPool) {
    assert_image_refusal_never_falls_over(pool, 400, content_policy()).await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_image_authentication_refusal_never_falls_over(pool: PgPool) {
    assert_image_refusal_never_falls_over(pool, 401, authentication()).await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_image_billing_stop_never_falls_over(pool: PgPool) {
    assert_image_refusal_never_falls_over(pool, 429, billing_stop()).await;
}

/// A fallback's refusal ends the walk: the candidate after it is not asked.
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_image_fallbacks_refusal_ends_the_walk(pool: PgPool) {
    let primary = upstream(IMAGES, 503, down()).await;
    let refusing = upstream(
        IMAGES,
        403,
        json!({"error": {"message": "not allowed", "type": "permission_error"}}),
    )
    .await;
    let next = upstream(IMAGES, 200, image_answer()).await;
    let key = media_key(&pool).await;
    model(
        &pool,
        "img-primary",
        "prov-openai",
        &primary.uri(),
        "image_generation",
    )
    .await;
    model(
        &pool,
        "img-refusing",
        "prov-openai",
        &refusing.uri(),
        "image_generation",
    )
    .await;
    model(
        &pool,
        "img-next",
        "prov-openai",
        &next.uri(),
        "image_generation",
    )
    .await;
    requested(&pool, "img-primary", &["img-refusing", "img-next"]).await;

    let (got, answer) = generate_image(common::build_test_state(pool), &key).await;
    assert!(!got.is_success(), "{answer}");
    assert_eq!(hits(&refusing).await, 1);
    assert_eq!(
        hits(&next).await,
        0,
        "a fallback's refusal never falls over"
    );
}

/// The requested model listed in its own chain, and a candidate listed
/// twice: each is asked once.
#[sqlx::test(migrations = "./tests/migrations")]
async fn the_image_walk_never_repeats_a_candidate(pool: PgPool) {
    let primary = upstream(IMAGES, 500, down()).await;
    let other = upstream(IMAGES, 500, down()).await;
    let key = media_key(&pool).await;
    model(
        &pool,
        "img-primary",
        "prov-openai",
        &primary.uri(),
        "image_generation",
    )
    .await;
    model(
        &pool,
        "img-other",
        "prov-openai",
        &other.uri(),
        "image_generation",
    )
    .await;
    requested(
        &pool,
        "img-primary",
        &["img-primary", "img-other", "img-other"],
    )
    .await;

    let (got, answer) = generate_image(common::build_test_state(pool), &key).await;
    assert!(!got.is_success(), "{answer}");
    assert_eq!(
        hits(&primary).await,
        1,
        "the requested model is never asked again as its own fallback"
    );
    assert_eq!(
        hits(&other).await,
        1,
        "a candidate listed twice is asked once"
    );
}

/// The walk has one attempt budget (five, with no routing group to state
/// another): a chain of six failing candidates is asked five times.
#[sqlx::test(migrations = "./tests/migrations")]
async fn the_image_walk_spends_one_attempt_budget(pool: PgPool) {
    let primary = upstream(IMAGES, 500, down()).await;
    let key = media_key(&pool).await;
    model(
        &pool,
        "img-primary",
        "prov-openai",
        &primary.uri(),
        "image_generation",
    )
    .await;
    let mut downs = Vec::new();
    let mut ids = Vec::new();
    for i in 0..6 {
        let d = upstream(IMAGES, 500, down()).await;
        let id = format!("img-d{i}");
        model(&pool, &id, "prov-openai", &d.uri(), "image_generation").await;
        downs.push(d);
        ids.push(id);
    }
    let chain: Vec<&str> = ids.iter().map(String::as_str).collect();
    requested(&pool, "img-primary", &chain).await;

    let (got, answer) = generate_image(common::build_test_state(pool), &key).await;
    assert!(!got.is_success(), "{answer}");
    let mut asked = 0;
    for d in &downs {
        asked += hits(d).await;
    }
    assert_eq!(asked, 5, "five fallback attempts, the default budget");
}

/// A cooling candidate is skipped without an attempt; the next serves.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_cooling_image_fallback_is_skipped(pool: PgPool) {
    let primary = upstream(IMAGES, 500, down()).await;
    let cooling = upstream(IMAGES, 200, image_answer()).await;
    let next = upstream(IMAGES, 200, image_answer()).await;
    let key = media_key(&pool).await;
    model(
        &pool,
        "img-primary",
        "prov-openai",
        &primary.uri(),
        "image_generation",
    )
    .await;
    model(
        &pool,
        "img-cooling",
        "prov-openai",
        &cooling.uri(),
        "image_generation",
    )
    .await;
    model(
        &pool,
        "img-next",
        "prov-openai",
        &next.uri(),
        "image_generation",
    )
    .await;
    requested(&pool, "img-primary", &["img-cooling", "img-next"]).await;

    let state = common::build_test_state(pool);
    state
        .router_state
        .record_failure("img-cooling", 503, 600, "test: cooling down");
    let (got, answer) = generate_image(state, &key).await;
    assert_eq!(got, StatusCode::OK, "{answer}");
    assert_eq!(answer["brutor_model_id"], "img-next");
    assert_eq!(hits(&cooling).await, 0);
}

/// A candidate whose provider's region the tenant's residency profile
/// forbids is never sent.
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_image_fallback_outside_the_residency_profile_is_not_sent(pool: PgPool) {
    let primary = upstream(IMAGES, 500, down()).await;
    let abroad = any_upstream().await;
    let key = media_key(&pool).await;
    common::seed_llm_provider(&pool, "prov-us", T, "fal").await;
    common::set_llm_provider_region(&pool, "prov-openai", "eu-west-1").await;
    common::set_llm_provider_region(&pool, "prov-us", "us-east-1").await;
    common::set_tenant_residency(
        &pool,
        T,
        json!({"allowed_regions": ["eu-west-1"], "block_global": true}),
    )
    .await;
    model(
        &pool,
        "img-primary",
        "prov-openai",
        &primary.uri(),
        "image_generation",
    )
    .await;
    model(
        &pool,
        "img-abroad",
        "prov-us",
        &abroad.uri(),
        "image_generation",
    )
    .await;
    requested(&pool, "img-primary", &["img-abroad"]).await;

    let (got, _) = generate_image(common::build_test_state(pool), &key).await;
    assert!(!got.is_success());
    assert_eq!(
        hits(&abroad).await,
        0,
        "a residency-blocked fallback is never sent"
    );
}

/// A candidate is admitted against its own limits: once its own per-minute
/// cap is spent it is skipped, and the next candidate serves.
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_image_fallback_whose_own_rpm_is_spent_is_skipped(pool: PgPool) {
    let primary = upstream(IMAGES, 500, down()).await;
    let capped = upstream(IMAGES, 200, image_answer()).await;
    let next = upstream(IMAGES, 200, image_answer()).await;
    let key = media_key(&pool).await;
    model(
        &pool,
        "img-primary",
        "prov-openai",
        &primary.uri(),
        "image_generation",
    )
    .await;
    model(
        &pool,
        "img-capped",
        "prov-openai",
        &capped.uri(),
        "image_generation",
    )
    .await;
    model(
        &pool,
        "img-next",
        "prov-openai",
        &next.uri(),
        "image_generation",
    )
    .await;
    sqlx::query("UPDATE llm_model SET rate_limit_rpm = 1 WHERE id = 'img-capped'")
        .execute(&pool)
        .await
        .expect("cap");
    requested(&pool, "img-primary", &["img-capped", "img-next"]).await;

    let state = common::build_test_state(pool);
    let (got, first) = generate_image(state.clone(), &key).await;
    assert_eq!(got, StatusCode::OK, "{first}");
    assert_eq!(first["brutor_model_id"], "img-capped");
    let (got, second) = generate_image(state, &key).await;
    assert_eq!(got, StatusCode::OK, "{second}");
    assert_eq!(
        second["brutor_model_id"], "img-next",
        "the capped candidate's own RPM is spent: it is not sent again"
    );
    assert_eq!(hits(&capped).await, 1);
}

// ---------------------------------------------------------------------------
// Embeddings
// ---------------------------------------------------------------------------

async fn assert_embedding_refusal_never_falls_over(pool: PgPool, status: u16, body: Value) {
    let primary = upstream(EMBEDDINGS, status, body).await;
    let fallback = upstream(EMBEDDINGS, 200, embedding_answer(0.11)).await;
    let key = seed_topology(&pool).await;
    model(
        &pool,
        "e-primary",
        "prov-openai",
        &primary.uri(),
        "embedding",
    )
    .await;
    model(&pool, "e-fb", "prov-openai", &fallback.uri(), "embedding").await;
    requested(&pool, "e-primary", &["e-fb"]).await;

    let (got, answer) = embed(common::build_test_state(pool), &key).await;
    assert_eq!(
        got.as_u16(),
        status,
        "the refusal reaches the caller: {answer}"
    );
    assert_eq!(hits(&primary).await, 1);
    assert_eq!(hits(&fallback).await, 0, "a refusal never falls over");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_embedding_authentication_refusal_never_falls_over(pool: PgPool) {
    assert_embedding_refusal_never_falls_over(pool, 401, authentication()).await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_embedding_billing_stop_never_falls_over(pool: PgPool) {
    assert_embedding_refusal_never_falls_over(pool, 429, billing_stop()).await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_embedding_fallbacks_refusal_ends_the_walk(pool: PgPool) {
    let primary = upstream(EMBEDDINGS, 503, down()).await;
    let refusing = upstream(
        EMBEDDINGS,
        403,
        json!({"error": {"message": "not allowed", "type": "permission_error"}}),
    )
    .await;
    let next = upstream(EMBEDDINGS, 200, embedding_answer(0.11)).await;
    let key = seed_topology(&pool).await;
    model(
        &pool,
        "e-primary",
        "prov-openai",
        &primary.uri(),
        "embedding",
    )
    .await;
    model(
        &pool,
        "e-refusing",
        "prov-openai",
        &refusing.uri(),
        "embedding",
    )
    .await;
    model(&pool, "e-next", "prov-openai", &next.uri(), "embedding").await;
    requested(&pool, "e-primary", &["e-refusing", "e-next"]).await;

    let (got, answer) = embed(common::build_test_state(pool), &key).await;
    assert_eq!(got, StatusCode::FORBIDDEN, "{answer}");
    assert_eq!(
        hits(&next).await,
        0,
        "a fallback's refusal never falls over"
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_embedding_walk_never_repeats_a_candidate(pool: PgPool) {
    let primary = upstream(EMBEDDINGS, 500, down()).await;
    let other = upstream(EMBEDDINGS, 500, down()).await;
    let key = seed_topology(&pool).await;
    model(
        &pool,
        "e-primary",
        "prov-openai",
        &primary.uri(),
        "embedding",
    )
    .await;
    model(&pool, "e-other", "prov-openai", &other.uri(), "embedding").await;
    requested(&pool, "e-primary", &["e-primary", "e-other", "e-other"]).await;

    let (got, answer) = embed(common::build_test_state(pool), &key).await;
    assert!(!got.is_success(), "{answer}");
    assert_eq!(
        hits(&primary).await,
        1,
        "the requested model is never asked again as its own fallback"
    );
    assert_eq!(
        hits(&other).await,
        1,
        "a candidate listed twice is asked once"
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_embedding_walk_spends_one_attempt_budget(pool: PgPool) {
    let primary = upstream(EMBEDDINGS, 500, down()).await;
    let key = seed_topology(&pool).await;
    model(
        &pool,
        "e-primary",
        "prov-openai",
        &primary.uri(),
        "embedding",
    )
    .await;
    let mut downs = Vec::new();
    let mut ids = Vec::new();
    for i in 0..6 {
        let d = upstream(EMBEDDINGS, 500, down()).await;
        let id = format!("e-d{i}");
        model(&pool, &id, "prov-openai", &d.uri(), "embedding").await;
        downs.push(d);
        ids.push(id);
    }
    let chain: Vec<&str> = ids.iter().map(String::as_str).collect();
    requested(&pool, "e-primary", &chain).await;

    let (got, answer) = embed(common::build_test_state(pool), &key).await;
    assert!(!got.is_success(), "{answer}");
    let mut asked = 0;
    for d in &downs {
        asked += hits(d).await;
    }
    assert_eq!(asked, 5, "five fallback attempts, the default budget");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_cooling_embedding_fallback_is_skipped(pool: PgPool) {
    let primary = upstream(EMBEDDINGS, 500, down()).await;
    let cooling = upstream(EMBEDDINGS, 200, embedding_answer(0.5)).await;
    let next = upstream(EMBEDDINGS, 200, embedding_answer(0.11)).await;
    let key = seed_topology(&pool).await;
    model(
        &pool,
        "e-primary",
        "prov-openai",
        &primary.uri(),
        "embedding",
    )
    .await;
    model(
        &pool,
        "e-cooling",
        "prov-openai",
        &cooling.uri(),
        "embedding",
    )
    .await;
    model(&pool, "e-next", "prov-openai", &next.uri(), "embedding").await;
    requested(&pool, "e-primary", &["e-cooling", "e-next"]).await;

    let state = common::build_test_state(pool);
    state
        .router_state
        .record_failure("e-cooling", 503, 600, "test: cooling down");
    let (got, answer) = embed(state, &key).await;
    assert_eq!(got, StatusCode::OK, "{answer}");
    assert_eq!(answer["data"][0]["embedding"][0], 0.11);
    assert_eq!(hits(&cooling).await, 0);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_embedding_fallback_outside_the_residency_profile_is_not_sent(pool: PgPool) {
    let primary = upstream(EMBEDDINGS, 500, down()).await;
    let abroad = upstream(EMBEDDINGS, 200, embedding_answer(0.11)).await;
    let key = seed_topology(&pool).await;
    common::seed_llm_provider(&pool, "prov-us", T, "groq").await;
    common::set_llm_provider_region(&pool, "prov-openai", "eu-west-1").await;
    common::set_llm_provider_region(&pool, "prov-us", "us-east-1").await;
    common::set_tenant_residency(
        &pool,
        T,
        json!({"allowed_regions": ["eu-west-1"], "block_global": true}),
    )
    .await;
    model(
        &pool,
        "e-primary",
        "prov-openai",
        &primary.uri(),
        "embedding",
    )
    .await;
    model(&pool, "e-abroad", "prov-us", &abroad.uri(), "embedding").await;
    requested(&pool, "e-primary", &["e-abroad"]).await;

    let (got, _) = embed(common::build_test_state(pool), &key).await;
    assert!(!got.is_success());
    assert_eq!(
        hits(&abroad).await,
        0,
        "a residency-blocked fallback is never sent"
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_embedding_fallback_whose_own_rpm_is_spent_is_skipped(pool: PgPool) {
    let primary = upstream(EMBEDDINGS, 500, down()).await;
    let capped = upstream(EMBEDDINGS, 200, embedding_answer(0.5)).await;
    let next = upstream(EMBEDDINGS, 200, embedding_answer(0.11)).await;
    let key = seed_topology(&pool).await;
    model(
        &pool,
        "e-primary",
        "prov-openai",
        &primary.uri(),
        "embedding",
    )
    .await;
    model(&pool, "e-capped", "prov-openai", &capped.uri(), "embedding").await;
    model(&pool, "e-next", "prov-openai", &next.uri(), "embedding").await;
    sqlx::query("UPDATE llm_model SET rate_limit_rpm = 1 WHERE id = 'e-capped'")
        .execute(&pool)
        .await
        .expect("cap");
    requested(&pool, "e-primary", &["e-capped", "e-next"]).await;

    let state = common::build_test_state(pool);
    let (got, first) = embed(state.clone(), &key).await;
    assert_eq!(got, StatusCode::OK, "{first}");
    assert_eq!(first["data"][0]["embedding"][0], 0.5);
    let (got, second) = embed(state, &key).await;
    assert_eq!(got, StatusCode::OK, "{second}");
    assert_eq!(
        second["data"][0]["embedding"][0], 0.11,
        "the capped candidate's own RPM is spent: it is not sent again"
    );
    assert_eq!(hits(&capped).await, 1);
}

// ---------------------------------------------------------------------------
// Speech and transcription
// ---------------------------------------------------------------------------

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_speech_authentication_refusal_never_falls_over(pool: PgPool) {
    let primary = upstream(SPEECH, 401, authentication()).await;
    let fallback = any_upstream().await;
    let key = media_key(&pool).await;
    model(
        &pool,
        "tts-primary",
        "prov-openai",
        &primary.uri(),
        "audio_speech",
    )
    .await;
    model(
        &pool,
        "tts-fb",
        "prov-openai",
        &fallback.uri(),
        "audio_speech",
    )
    .await;
    requested(&pool, "tts-primary", &["tts-fb"]).await;

    let got = speak(common::build_test_state(pool), &key).await;
    assert!(!got.is_success());
    assert_eq!(hits(&primary).await, 1);
    assert_eq!(hits(&fallback).await, 0, "a refusal never falls over");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_speech_walk_never_repeats_a_candidate(pool: PgPool) {
    let primary = upstream(SPEECH, 500, down()).await;
    let other = upstream(SPEECH, 500, down()).await;
    let key = media_key(&pool).await;
    model(
        &pool,
        "tts-primary",
        "prov-openai",
        &primary.uri(),
        "audio_speech",
    )
    .await;
    model(
        &pool,
        "tts-other",
        "prov-openai",
        &other.uri(),
        "audio_speech",
    )
    .await;
    requested(
        &pool,
        "tts-primary",
        &["tts-primary", "tts-other", "tts-other"],
    )
    .await;

    let got = speak(common::build_test_state(pool), &key).await;
    assert!(!got.is_success());
    assert_eq!(hits(&primary).await, 1);
    assert_eq!(hits(&other).await, 1);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_transcription_billing_stop_never_falls_over(pool: PgPool) {
    let primary = upstream(TRANSCRIPTIONS, 429, billing_stop()).await;
    let fallback = any_upstream().await;
    let key = media_key(&pool).await;
    model(
        &pool,
        "stt-primary",
        "prov-openai",
        &primary.uri(),
        "audio_transcription",
    )
    .await;
    model(
        &pool,
        "stt-fb",
        "prov-openai",
        &fallback.uri(),
        "audio_transcription",
    )
    .await;
    requested(&pool, "stt-primary", &["stt-fb"]).await;

    let got = transcribe(common::build_test_state(pool), &key).await;
    assert!(!got.is_success());
    assert_eq!(hits(&primary).await, 1);
    assert_eq!(hits(&fallback).await, 0, "a billing stop never falls over");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_cooling_transcription_fallback_is_skipped(pool: PgPool) {
    let primary = upstream(TRANSCRIPTIONS, 500, down()).await;
    let cooling = any_upstream().await;
    let next = upstream(TRANSCRIPTIONS, 200, json!({"text": "hello"})).await;
    let key = media_key(&pool).await;
    model(
        &pool,
        "stt-primary",
        "prov-openai",
        &primary.uri(),
        "audio_transcription",
    )
    .await;
    model(
        &pool,
        "stt-cooling",
        "prov-openai",
        &cooling.uri(),
        "audio_transcription",
    )
    .await;
    model(
        &pool,
        "stt-next",
        "prov-openai",
        &next.uri(),
        "audio_transcription",
    )
    .await;
    requested(&pool, "stt-primary", &["stt-cooling", "stt-next"]).await;

    let state = common::build_test_state(pool);
    state
        .router_state
        .record_failure("stt-cooling", 503, 600, "test: cooling down");
    let got = transcribe(state, &key).await;
    assert_eq!(got, StatusCode::OK);
    assert_eq!(hits(&cooling).await, 0);
    assert_eq!(hits(&next).await, 1);
}
