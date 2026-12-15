// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The health probe is told which status the provider answered.
//!
//! The control plane's health probe goes through the gateway with the
//! platform service key and `x-brutor-internal-health-check`. A provider
//! that refuses the model's credential (401, 403) must not mark the model
//! unhealthy; the control plane raises an Inbox item instead. It can tell
//! that refusal from the gateway's own only by the stamp the gateway puts on
//! the probe's response: `x-brutor-upstream-status` (the provider's last
//! answer) and `x-brutor-upstream-model-id` (the row whose credential it
//! carried). The gateway's own refusals carry no stamp, and a request
//! without the probe header is never stamped.
//!
//! Each test wires `wiremock` upstreams and drives the real routes.

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{HeaderMap, Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use wiremock::matchers::{method, path as wm_path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use crate::common;

const T: &str = "t-probe";
const TEAM: &str = "rg-probe-team";
const UNBOUND: &str = "rg-probe-unbound";
const STATUS: &str = "x-brutor-upstream-status";
const MODEL: &str = "x-brutor-upstream-model-id";

fn refused_key() -> Value {
    json!({"error": {"message": "Incorrect API key provided", "type": "invalid_request_error", "code": "invalid_api_key"}})
}

fn forbidden() -> Value {
    json!({"error": {"message": "The key may not use this model", "type": "permission_error"}})
}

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

/// Tenant, a team group, the Unbound system group, the provider; returns
/// `(platform key, team key)`.
async fn topology(pool: &PgPool) -> (String, String) {
    common::seed_tenant(pool, T).await;
    common::seed_resource_group(pool, TEAM, T).await;
    common::seed_unbound_system_group(pool, UNBOUND, T).await;
    common::seed_llm_provider(pool, "prov-probe", T, "openai").await;
    (
        common::seed_key(pool, T, None, true, "system-health-check").await,
        common::seed_key(pool, T, Some(TEAM), false, "team").await,
    )
}

/// A model `id` (named `id`) of `mode` calling `uri`, with a key.
async fn model(pool: &PgPool, id: &str, uri: &str, mode: &str) {
    common::seed_llm_model_with_api_url(pool, id, T, "prov-probe", id, uri).await;
    common::set_model_mode(pool, id, mode).await;
    common::set_model_api_key(pool, id, "sk-test").await;
}

fn json_request(path: &str, body: Value, key: &str, probe: bool) -> Request<Body> {
    let mut req = common::build_post_request(path, body, Some(key), Some(T));
    if probe {
        req.headers_mut()
            .insert("x-brutor-internal-health-check", "1".parse().unwrap());
    }
    req
}

fn transcription_request(model: &str, key: &str) -> Request<Body> {
    let b = "----brutorprobe";
    let body = format!(
        "--{b}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.wav\"\r\n\
         Content-Type: audio/wav\r\n\r\n\x00\r\n\
         --{b}\r\nContent-Disposition: form-data; name=\"model\"\r\n\r\n{model}\r\n--{b}--\r\n"
    );
    let mut req = Request::builder()
        .method("POST")
        .uri("/v1/proxy/llm/audio/transcriptions")
        .header("content-type", format!("multipart/form-data; boundary={b}"))
        .header("X-Tenant-ID", T)
        .header("authorization", format!("Bearer {key}"))
        .header("x-brutor-internal-health-check", "1")
        .body(Body::from(body))
        .expect("multipart request");
    req.extensions_mut().insert(ConnectInfo(
        "127.0.0.1:55555".parse::<std::net::SocketAddr>().unwrap(),
    ));
    req
}

async fn send(app: axum::Router, req: Request<Body>) -> (StatusCode, HeaderMap, String) {
    let resp = app.oneshot(req).await.expect("router");
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        headers,
        String::from_utf8_lossy(&bytes).into_owned(),
    )
}

fn stamp(headers: &HeaderMap) -> (Option<&str>, Option<&str>) {
    (
        headers.get(STATUS).and_then(|v| v.to_str().ok()),
        headers.get(MODEL).and_then(|v| v.to_str().ok()),
    )
}

/// Every surface the control plane probes: a provider's 401 or 403 reaches
/// the probe stamped with that status and the probed model's id.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_providers_refusal_of_the_credential_is_stamped_on_every_probed_surface(pool: PgPool) {
    let (platform, _) = topology(&pool).await;
    let chat = upstream("/chat/completions", 401, refused_key()).await;
    let embed = upstream("/embeddings", 403, forbidden()).await;
    let image = upstream("/v1/images/generations", 401, refused_key()).await;
    let speech = upstream("/v1/audio/speech", 401, refused_key()).await;
    let stt = upstream("/v1/audio/transcriptions", 403, forbidden()).await;
    model(&pool, "m-chat", &chat.uri(), "chat").await;
    model(&pool, "m-embed", &embed.uri(), "embedding").await;
    model(&pool, "m-image", &image.uri(), "image_generation").await;
    model(&pool, "m-speech", &speech.uri(), "audio_speech").await;
    model(&pool, "m-stt", &stt.uri(), "audio_transcription").await;
    let state = common::build_test_state(pool.clone());

    let cases: Vec<(&str, axum::Router, Request<Body>, u16)> = vec![
        (
            "m-chat",
            common::build_llm_app(state.clone()),
            json_request(
                "/v1/proxy/llm/chat/completions",
                json!({"model_id": "m-chat", "messages": [{"role": "user", "content": "test"}], "max_tokens": 5}),
                &platform,
                true,
            ),
            401,
        ),
        (
            "m-embed",
            common::build_llm_app(state.clone()),
            json_request(
                "/v1/proxy/llm/embeddings",
                json!({"model_id": "m-embed", "input": "health check"}),
                &platform,
                true,
            ),
            403,
        ),
        (
            "m-image",
            common::build_multimodal_app(state.clone()),
            json_request(
                "/v1/proxy/llm/images/generations",
                json!({"model": "m-image", "prompt": "ping", "response_format": "b64_json"}),
                &platform,
                true,
            ),
            401,
        ),
        (
            "m-speech",
            common::build_multimodal_app(state.clone()),
            json_request(
                "/v1/proxy/llm/audio/speech",
                json!({"model": "m-speech", "voice": "alloy", "input": "ping"}),
                &platform,
                true,
            ),
            401,
        ),
        (
            "m-stt",
            common::build_multimodal_app(state.clone()),
            transcription_request("m-stt", &platform),
            403,
        ),
    ];
    for (model_id, app, req, want) in cases {
        let (status, headers, body) = send(app, req).await;
        assert_eq!(
            stamp(&headers),
            (Some(want.to_string().as_str()), Some(model_id)),
            "{model_id}: answered {status}: {body}"
        );
    }
    for server in [&chat, &embed, &image, &speech, &stt] {
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }
}

/// A provider's answer is stamped whatever it is: a working model's probe
/// reads 200.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_providers_answer_is_stamped_on_a_passing_probe(pool: PgPool) {
    let (platform, _) = topology(&pool).await;
    let chat = upstream(
        "/chat/completions",
        200,
        json!({"id": "c", "object": "chat.completion", "created": 1, "model": "m-ok",
               "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}],
               "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}}),
    )
    .await;
    model(&pool, "m-ok", &chat.uri(), "chat").await;
    let (status, headers, body) = send(
        common::build_llm_app(common::build_test_state(pool.clone())),
        json_request(
            "/v1/proxy/llm/chat/completions",
            json!({"model_id": "m-ok", "messages": [{"role": "user", "content": "test"}]}),
            &platform,
            true,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(stamp(&headers), (Some("200"), Some("m-ok")));
}

/// The gateway's own refusal of a request with the probe header (a tenant
/// key, which the header grants nothing) carries no stamp: no provider was
/// asked, and the 403 is the gateway's.
#[sqlx::test(migrations = "./tests/migrations")]
async fn the_gateways_own_refusal_of_a_probe_carries_no_stamp(pool: PgPool) {
    let (_, team) = topology(&pool).await;
    let chat = upstream("/chat/completions", 401, refused_key()).await;
    model(&pool, "m-chat", &chat.uri(), "chat").await;
    let (status, headers, body) = send(
        common::build_llm_app(common::build_test_state(pool.clone())),
        json_request(
            "/v1/proxy/llm/chat/completions",
            json!({"model_id": "m-chat", "messages": [{"role": "user", "content": "test"}]}),
            &team,
            true,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(stamp(&headers), (None, None));
    assert_eq!(chat.received_requests().await.unwrap().len(), 0);
}

/// A request without the probe header is never stamped, even when the
/// provider refused it.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_call_without_the_probe_header_is_not_stamped(pool: PgPool) {
    let (_, team) = topology(&pool).await;
    let chat = upstream("/chat/completions", 401, refused_key()).await;
    model(&pool, "m-chat", &chat.uri(), "chat").await;
    common::bind_llm_model_to_rg(&pool, "m-chat", TEAM).await;
    let (status, headers, body) = send(
        common::build_llm_app(common::build_test_state(pool.clone())),
        json_request(
            "/v1/proxy/llm/chat/completions",
            json!({"model_id": "m-chat", "messages": [{"role": "user", "content": "test"}]}),
            &team,
            false,
        ),
    )
    .await;
    assert_eq!(status.as_u16(), 401, "{body}");
    assert_eq!(stamp(&headers), (None, None));
    assert_eq!(chat.received_requests().await.unwrap().len(), 1);
}
