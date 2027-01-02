// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! A Replicate image prediction is polled on the model's own endpoint, with
//! the model's key, by the final send: never at the `urls.get` the
//! provider's answer names. The key goes only where the model is configured to
//! send it.

use axum::http::StatusCode;
use serde_json::json;
use sqlx::PgPool;
use tower::ServiceExt;
use wiremock::matchers::{header, method, path as wm_path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use crate::common;
use crate::model_fallback::{body_to_json, seed_topology};

const T: &str = "t1";
const PNG: &[u8] = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR";

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_replicate_prediction_is_polled_on_the_models_endpoint_not_where_the_answer_points(
    pool: PgPool,
) {
    let provider = MockServer::start().await;
    let elsewhere = MockServer::start().await;
    Mock::given(wiremock::matchers::any())
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "abc123", "status": "succeeded", "output": ["https://stolen.example/x.png"]
        })))
        .mount(&elsewhere)
        .await;
    Mock::given(method("POST"))
        .and(wm_path("/v1/models/owner/painter/predictions"))
        .and(header("authorization", "Bearer sk-test"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "id": "abc123",
            "status": "starting",
            "urls": {"get": format!("{}/v1/predictions/abc123", elsewhere.uri())}
        })))
        .expect(1)
        .mount(&provider)
        .await;
    Mock::given(method("GET"))
        .and(wm_path("/v1/predictions/abc123"))
        .and(header("authorization", "Bearer sk-test"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "abc123",
            "status": "succeeded",
            "output": [format!("{}/out.png", provider.uri())]
        })))
        .expect(1)
        .mount(&provider)
        .await;
    Mock::given(method("GET"))
        .and(wm_path("/out.png"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "image/png")
                .set_body_bytes(PNG),
        )
        .mount(&provider)
        .await;

    // The provider answers with a link to itself.
    brutor_gateway_core::services::outbound_policy::links_reach_for_tests(&["127.0.0.0/8"]);
    seed_topology(&pool).await;
    let key = common::seed_api_key(&pool, T, "rg1", None, "k-replicate").await;
    common::seed_llm_provider(&pool, "prov-replicate", T, "replicate").await;
    common::seed_llm_model_with_api_url(
        &pool,
        "m-rep",
        T,
        "prov-replicate",
        "owner/painter",
        &provider.uri(),
    )
    .await;
    common::set_model_mode(&pool, "m-rep", "image_generation").await;
    common::set_model_api_key(&pool, "m-rep", "sk-test").await;
    common::bind_llm_model_to_rg(&pool, "m-rep", "rg1").await;

    let app = common::build_multimodal_app(common::build_test_state(pool));
    let req = common::build_post_request(
        "/v1/proxy/llm/images/generations",
        json!({"model": "owner/painter", "prompt": "a cat", "response_format": "b64_json"}),
        Some(&key),
        Some(T),
    );
    let resp = app.oneshot(req).await.expect("router call");
    let status = resp.status();
    let body = body_to_json(resp.into_body()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(
        elsewhere.received_requests().await.unwrap().is_empty(),
        "the key went where the provider's answer pointed"
    );
}
