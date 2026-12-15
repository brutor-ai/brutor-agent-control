// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! A media call's estimated cost is reserved on its group's dollar budget in
//! the call's one admission, and settled to what it cost: a burst of image
//! generations on two gateway states sharing one REAL Redis never spends
//! past the group's daily budget. Before, a media call was admitted at $0 on
//! the budget and charged after the provider answered, so every call of a
//! burst passed a budget that only the next burst saw spent.
//!
//! Needs `TEST_REDIS_URL`.

use axum::http::StatusCode;
use base64::Engine;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use wiremock::matchers::{method, path as wm_path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use brutor_gateway_core::services::SharedState;
use brutor_gateway_core::services::cache::usage_state::{QuotaWindow, UsageState};

use crate::common;

async fn replica(pool: &PgPool) -> SharedState {
    let client = redis::Client::open(common::test_redis_url().as_str()).expect("redis url");
    let conn = redis::aio::ConnectionManager::new(client)
        .await
        .expect("connect to the test Redis (set TEST_REDIS_URL)");
    std::sync::Arc::new(brutor_gateway_core::services::AppState::new(
        brutor_gateway_core::config::AppConfig::for_test(
            "postgresql://placeholder/replaced".to_string(),
        ),
        pool.clone(),
        Some(conn),
        reqwest::Client::new(),
        brutor_gateway_core::services::upstream_send::ProviderClient::for_local_upstreams()
            .expect("a provider client"),
        brutor_gateway_core::services::telemetry::TelemetryState {
            prometheus_handle: None,
        },
    ))
}

/// An image provider slow enough that a burst is judged before any answer.
async fn provider() -> MockServer {
    let png = base64::engine::general_purpose::STANDARD.encode(b"\x89PNG\r\n\x1a\nimg");
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(wm_path("/v1/images/generations"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"created": 1_700_000_000, "data": [{"b64_json": png}]}))
                .set_delay(std::time::Duration::from_millis(400)),
        )
        .mount(&server)
        .await;
    server
}

/// Ten $0.04 images, five on each of two replicas, under a group's $0.10
/// daily budget: exactly two are generated, eight refused `429` at the
/// budget, and the group's day counter settles at $0.08.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_burst_of_images_never_spends_past_the_daily_budget(pool: PgPool) {
    let up = provider().await;
    let id = uuid::Uuid::new_v4().simple().to_string();
    let (t, rg, model) = (
        format!("t-msa-{id}"),
        format!("rg-msa-{id}"),
        format!("img-{id}"),
    );
    common::seed_tenant(&pool, &t).await;
    common::seed_resource_group(&pool, &rg, &t).await;
    common::seed_llm_provider(&pool, &format!("prov-{id}"), &t, "openai").await;
    common::seed_llm_model_with_api_url(
        &pool,
        &model,
        &t,
        &format!("prov-{id}"),
        "dall-e-3",
        &up.uri(),
    )
    .await;
    common::set_model_mode(&pool, &model, "image_generation").await;
    common::set_model_api_key(&pool, &model, "sk-test").await;
    sqlx::query(
        "UPDATE llm_model SET max_images_per_request = 10, cost_per_image = 0.04 WHERE id = $1",
    )
    .bind(&model)
    .execute(&pool)
    .await
    .unwrap();
    common::bind_llm_model_to_rg(&pool, &model, &rg).await;
    sqlx::query("UPDATE resource_groups SET llm_global_limits = $2 WHERE id = $1")
        .bind(&rg)
        .bind(json!({"budget": {"daily_limit_usd": 0.10}}))
        .execute(&pool)
        .await
        .unwrap();
    let key = common::seed_api_key(&pool, &t, &rg, None, &format!("k-{id}")).await;
    let (a, b) = (replica(&pool).await, replica(&pool).await);

    let tasks: Vec<_> = (0..10)
        .map(|i| {
            let state = if i % 2 == 0 { a.clone() } else { b.clone() };
            let (t, key, model) = (t.clone(), key.clone(), model.clone());
            tokio::spawn(async move {
                let req = common::build_post_request(
                    "/v1/proxy/llm/images/generations",
                    json!({"model": model, "prompt": "a red apple", "n": 1,
                           "response_format": "b64_json"}),
                    Some(&key),
                    Some(&t),
                );
                let resp = common::build_multimodal_app(state)
                    .oneshot(req)
                    .await
                    .expect("router call");
                let status = resp.status();
                let bytes = resp.into_body().collect().await.unwrap().to_bytes();
                (
                    status,
                    serde_json::from_slice::<Value>(&bytes).unwrap_or(Value::Null),
                )
            })
        })
        .collect();
    let (mut ok, mut refused) = (0, 0);
    for task in tasks {
        let (status, body) = task.await.unwrap();
        match status {
            StatusCode::OK => ok += 1,
            StatusCode::TOO_MANY_REQUESTS => {
                assert!(body.to_string().contains("daily_budget"), "{body}");
                refused += 1;
            }
            other => panic!("unexpected {other}: {body}"),
        }
    }
    assert_eq!((ok, refused), (2, 8), "$0.10 at $0.04 an image is two");
    let key = UsageState::usage_key(&format!("cost:grp:{rg}"), QuotaWindow::Day);
    let mut spent = 0;
    for _ in 0..60 {
        spent = a.usage_state.counter_value(&key).await.unwrap();
        if spent == 80_000 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(spent, 80_000, "settled at what the two images cost");
}
