// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! A video job is sent to the provider once, however many gateway replicas
//! run the video pipeline. Each tick claims the rows it works on (a claim
//! that expires, taken with `FOR UPDATE SKIP LOCKED`); a row another tick
//! holds is not taken. Two ticks run at the same time here, as two replicas
//! do, against one job whose submit the provider answers slowly.

use std::time::Duration;

use axum::extract::ConnectInfo;
use axum::http::StatusCode;
use http_body_util::BodyExt;
use serde_json::json;
use sqlx::PgPool;
use tower::ServiceExt;
use wiremock::matchers::{method, path as wm_path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use crate::common;

const T: &str = "tenant-vclaim";
const RG: &str = "rg-vclaim";
const MODEL: &str = "m-vclaim";

async fn submit_job(
    pool: &PgPool,
    mock: &MockServer,
) -> brutor_gateway_core::services::SharedState {
    common::seed_tenant(pool, T).await;
    common::seed_resource_group(pool, RG, T).await;
    common::seed_llm_provider(pool, "prov-vclaim", T, "fal_ai").await;
    let api_url = format!("{}/gw", mock.uri());
    common::seed_llm_model_with_api_url(pool, MODEL, T, "prov-vclaim", MODEL, &api_url).await;
    common::set_model_mode(pool, MODEL, "video_generation").await;
    common::set_model_api_key(pool, MODEL, "fal-test").await;
    common::bind_llm_model_to_rg(pool, MODEL, RG).await;
    let key = common::seed_api_key(pool, T, RG, None, "vclaim-key").await;
    let state = common::build_test_state(pool.clone());
    let mut req = common::build_post_request(
        "/v1/proxy/llm/video/generations",
        json!({"model": MODEL, "prompt": "a red apple", "duration_seconds": 5}),
        Some(&key),
        Some(T),
    );
    req.extensions_mut().insert(ConnectInfo(
        "127.0.0.1:55555".parse::<std::net::SocketAddr>().unwrap(),
    ));
    let resp = common::build_multimodal_app(state.clone())
        .oneshot(req)
        .await
        .expect("router");
    let status = resp.status();
    let body = resp.into_body().collect().await.expect("body").to_bytes();
    assert_eq!(
        status,
        StatusCode::ACCEPTED,
        "{}",
        String::from_utf8_lossy(&body)
    );
    state
}

async fn tick(state: &brutor_gateway_core::services::SharedState, pool: &PgPool) {
    brutor_gateway_core::services::video_pipeline::run_once(
        pool,
        state.tenant_gate.as_ref(),
        state.media_storage.clone(),
        &state.provider_client,
        &state.encryption,
    )
    .await;
}

async fn submits(mock: &MockServer) -> usize {
    mock.received_requests()
        .await
        .unwrap_or_default()
        .iter()
        .filter(|r| r.method.as_str() == "POST")
        .count()
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn two_replicas_ticking_at_once_send_a_job_once(pool: PgPool) {
    let mock = MockServer::start().await;
    // The provider takes its time: both ticks are inside the submit at once
    // when nothing stops the second.
    Mock::given(method("POST"))
        .and(wm_path(format!("/gw/{MODEL}")))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_millis(800))
                .set_body_json(json!({"request_id": "rq-once"})),
        )
        .mount(&mock)
        .await;
    Mock::given(method("GET"))
        .and(wm_path(format!("/gw/{MODEL}/requests/rq-once/status")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"status": "IN_QUEUE"})))
        .mount(&mock)
        .await;
    let state = submit_job(&pool, &mock).await;

    // Two replicas: their own pools on the one database.
    let other_pool = PgPool::connect_with((*pool.connect_options()).clone())
        .await
        .expect("a second pool");
    tokio::join!(tick(&state, &pool), tick(&state, &other_pool));
    assert_eq!(submits(&mock).await, 1, "the job was sent once");

    let (status, claimed): (String, Option<String>) =
        sqlx::query_as("SELECT status, claimed_by FROM video_generation_jobs WHERE model_id = $1")
            .bind(MODEL)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(status, "submitted");
    assert!(claimed.is_none(), "the claim is let go after the tick");

    // The next ticks poll it; nothing sends it again.
    tokio::join!(tick(&state, &pool), tick(&state, &other_pool));
    assert_eq!(submits(&mock).await, 1);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_claim_another_replica_holds_is_not_taken_until_it_expires(pool: PgPool) {
    let mock = MockServer::start().await;
    Mock::given(method("POST"))
        .and(wm_path(format!("/gw/{MODEL}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"request_id": "rq-held"})))
        .mount(&mock)
        .await;
    let state = submit_job(&pool, &mock).await;

    // A replica claimed the job and stopped before it sent it.
    sqlx::query(
        "UPDATE video_generation_jobs SET claimed_by = 'a-replica-that-stopped', \
         claim_expires_at = NOW() + INTERVAL '10 minutes' WHERE model_id = $1",
    )
    .bind(MODEL)
    .execute(&pool)
    .await
    .unwrap();
    tick(&state, &pool).await;
    assert_eq!(submits(&mock).await, 0, "a held claim is respected");

    // Its claim expired: the job is taken and sent.
    sqlx::query(
        "UPDATE video_generation_jobs SET claim_expires_at = NOW() - INTERVAL '1 second' \
         WHERE model_id = $1",
    )
    .bind(MODEL)
    .execute(&pool)
    .await
    .unwrap();
    tick(&state, &pool).await;
    assert_eq!(submits(&mock).await, 1);
}

/// A job queued before its tenant was suspended (deactivated, paused) is not
/// sent while that lasts, and goes on after it. One the provider may already
/// have is still followed.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_queued_video_waits_while_its_tenant_may_not_work(pool: PgPool) {
    let mock = MockServer::start().await;
    Mock::given(method("POST"))
        .and(wm_path(format!("/gw/{MODEL}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"request_id": "rq-held"})))
        .mount(&mock)
        .await;
    Mock::given(method("GET"))
        .and(wm_path(format!("/gw/{MODEL}/requests/rq-held/status")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"status": "IN_QUEUE"})))
        .mount(&mock)
        .await;
    let state = submit_job(&pool, &mock).await;
    let set = async |change: &str| {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE tenants SET {change} WHERE id = $1"
        )))
        .bind(T)
        .execute(&pool)
        .await
        .unwrap();
    };
    let status = async || -> String {
        sqlx::query_scalar("SELECT status FROM video_generation_jobs WHERE model_id = $1")
            .bind(MODEL)
            .fetch_one(&pool)
            .await
            .unwrap()
    };
    for (hold, release) in [
        ("suspended = true", "suspended = false"),
        ("is_active = false", "is_active = true"),
        ("maintenance_mode = 'paused'", "maintenance_mode = 'drain'"),
    ] {
        set(hold).await;
        tick(&state, &pool).await;
        assert_eq!(submits(&mock).await, 0, "{hold}: nothing is sent");
        assert_eq!(status().await, "pending", "{hold}: the job waits");
        set(release).await;
    }
    tick(&state, &pool).await;
    assert_eq!(submits(&mock).await, 1, "it goes on afterwards");
    assert_eq!(status().await, "submitted");

    // The provider has it: it is polled, suspended or not.
    set("suspended = true").await;
    let polls = async || mock.received_requests().await.unwrap_or_default().len();
    let before = polls().await;
    tick(&state, &pool).await;
    assert!(polls().await > before);
}

/// A job that was accepted in a group the tenant's plan holds back since is
/// not sent; it waits, and goes when the group does.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_job_waits_while_its_group_is_held_back(pool: PgPool) {
    let mock = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"request_id": "rq-1"})))
        .mount(&mock)
        .await;
    let state = submit_job(&pool, &mock).await;
    let group: Option<String> =
        sqlx::query_scalar("SELECT resource_group_id FROM video_generation_jobs")
            .fetch_one(&pool)
            .await
            .expect("the job");
    assert_eq!(group.as_deref(), Some(RG), "the job names its group");
    let pause = async |value: &str| {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE resource_groups SET paused_by_plan = {value} WHERE id = '{RG}'"
        )))
        .execute(&pool)
        .await
        .expect("the mark");
    };
    pause("true").await;
    tick(&state, &pool).await;
    assert_eq!(submits(&mock).await, 0);
    let status: String = sqlx::query_scalar("SELECT status FROM video_generation_jobs")
        .fetch_one(&pool)
        .await
        .expect("the job");
    assert_eq!(status, "pending");
    pause("NULL").await;
    tick(&state, &pool).await;
    assert_eq!(submits(&mock).await, 1);
}
