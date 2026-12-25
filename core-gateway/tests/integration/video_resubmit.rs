// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! A video job the provider may have accepted is never sent to it again.
//!
//! A replica that stopped after fal accepted a job, but before it recorded
//! fal's request id, left the job `pending`: once its claim expired another
//! replica sent it again, and fal made (and billed) the clip twice. fal's
//! queue takes no idempotency key, so the gateway records the submission
//! (when, and the body) before it calls fal. A job with a recorded
//! submission and no request id is looked up in fal's list of requests for
//! the model (`GET /v1/models/requests/by-endpoint`): found, its request id
//! is recorded and the job goes on from there; not found within the window
//! in which an accepted request is listed, the job fails without a second
//! send. The same holds for a submit whose answer was lost (no readable
//! answer, a server error).

use axum::extract::ConnectInfo;
use axum::http::StatusCode;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use wiremock::matchers::{method, path as wm_path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

use crate::common;

const T: &str = "tenant-vresub";
const RG: &str = "rg-vresub";
const MODEL: &str = "m-vresub";
const LIST: &str = "/gw/v1/models/requests/by-endpoint";

async fn submit_job(
    pool: &PgPool,
    mock: &MockServer,
    prompt: &str,
) -> brutor_gateway_core::services::SharedState {
    common::seed_tenant(pool, T).await;
    common::seed_resource_group(pool, RG, T).await;
    common::seed_llm_provider(pool, "prov-vresub", T, "fal_ai").await;
    let api_url = format!("{}/gw", mock.uri());
    common::seed_llm_model_with_api_url(pool, MODEL, T, "prov-vresub", MODEL, &api_url).await;
    common::set_model_mode(pool, MODEL, "video_generation").await;
    common::set_model_api_key(pool, MODEL, "fal-test").await;
    common::bind_llm_model_to_rg(pool, MODEL, RG).await;
    let key = common::seed_api_key(pool, T, RG, None, "vresub-key").await;
    let state = common::build_test_state(pool.clone());
    create(&state, &key, prompt).await;
    state
}

async fn create(state: &brutor_gateway_core::services::SharedState, key: &str, prompt: &str) {
    let mut req = common::build_post_request(
        "/v1/proxy/llm/video/generations",
        json!({"model": MODEL, "prompt": prompt, "duration_seconds": 5}),
        Some(key),
        Some(T),
    );
    req.extensions_mut().insert(ConnectInfo(
        "127.0.0.1:55556".parse::<std::net::SocketAddr>().unwrap(),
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

/// The bodies of the submits fal received.
async fn submits(mock: &MockServer) -> Vec<Value> {
    mock.received_requests()
        .await
        .unwrap_or_default()
        .iter()
        .filter(|r| r.method.as_str() == "POST")
        .map(|r| serde_json::from_slice(&r.body).unwrap_or(Value::Null))
        .collect()
}

async fn lists(mock: &MockServer) -> usize {
    mock.received_requests()
        .await
        .unwrap_or_default()
        .iter()
        .filter(|r| r.url.path() == LIST)
        .count()
}

/// fal's list of the model's requests: `(request id, input)`.
async fn listing(mock: &MockServer, items: &[(&str, Value)]) {
    let items: Vec<Value> = items
        .iter()
        .map(|(id, input)| {
            json!({
                "request_id": id,
                "endpoint_id": MODEL,
                "started_at": crate::common::db_now().to_rfc3339(),
                "sent_at": crate::common::db_now().to_rfc3339(),
                "ended_at": null,
                "status_code": null,
                "duration": null,
                "json_input": input,
                "json_output": null
            })
        })
        .collect();
    Mock::given(method("GET"))
        .and(wm_path(LIST))
        .and(query_param("endpoint_id", MODEL))
        .and(query_param("expand", "payloads"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"items": items, "has_more": false, "next_cursor": null})),
        )
        .mount(mock)
        .await;
}

/// fal accepts the job, and the answer is lost (here: one that cannot be
/// read, as when the connection drops mid-answer).
async fn accepts_and_the_answer_is_lost(mock: &MockServer) {
    Mock::given(method("POST"))
        .and(wm_path(format!("/gw/{MODEL}")))
        .respond_with(ResponseTemplate::new(200).set_body_string("{\"request_id\": \"rq-lo"))
        .mount(mock)
        .await;
}

async fn job(pool: &PgPool, prompt: &str) -> (String, Option<String>, Option<String>) {
    sqlx::query_as(
        "SELECT status, provider_request_id, error FROM video_generation_jobs \
         WHERE model_id = $1 AND prompt = $2",
    )
    .bind(MODEL)
    .bind(prompt)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// The claim of the replica that stopped expired.
async fn claim_expired(pool: &PgPool) {
    sqlx::query(
        "UPDATE video_generation_jobs SET claimed_by = NULL, claim_expires_at = NULL \
         WHERE model_id = $1",
    )
    .bind(MODEL)
    .execute(pool)
    .await
    .unwrap();
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_submission_is_recorded_before_the_job_is_sent(pool: PgPool) {
    let mock = MockServer::start().await;
    accepts_and_the_answer_is_lost(&mock).await;
    let state = submit_job(&pool, &mock, "a red apple").await;
    tick(&state, &pool).await;
    let (started, input): (Option<brutor_time::UtcDateTime>, Option<Value>) = sqlx::query_as(
        "SELECT submit_started_at, submit_input FROM video_generation_jobs WHERE model_id = $1",
    )
    .bind(MODEL)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(started.is_some(), "the submission is recorded");
    let sent = submits(&mock).await;
    assert_eq!(sent.len(), 1);
    assert_eq!(
        input.as_ref(),
        Some(&sent[0]),
        "the recorded body is the one sent"
    );
    // The answer was lost: the job is not failed (fal may have it) and not
    // sent again.
    let (status, id, _) = job(&pool, "a red apple").await;
    assert_eq!((status.as_str(), id), ("pending", None));
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_job_fal_accepted_is_found_in_its_list_not_sent_again(pool: PgPool) {
    let mock = MockServer::start().await;
    accepts_and_the_answer_is_lost(&mock).await;
    let state = submit_job(&pool, &mock, "a red apple").await;
    tick(&state, &pool).await;
    let sent = submits(&mock).await;
    assert_eq!(sent.len(), 1);

    // fal lists the request it accepted.
    listing(&mock, &[("rq-accepted", sent[0].clone())]).await;
    claim_expired(&pool).await;
    tick(&state, &pool).await;

    assert_eq!(submits(&mock).await.len(), 1, "the job was not sent again");
    assert!(lists(&mock).await >= 1, "fal's list was read");
    let (status, id, _) = job(&pool, "a red apple").await;
    assert_eq!(status, "submitted");
    assert_eq!(id.as_deref(), Some("rq-accepted"));
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_replica_that_stopped_after_fal_accepted_leaves_a_job_that_is_found(pool: PgPool) {
    let mock = MockServer::start().await;
    accepts_and_the_answer_is_lost(&mock).await;
    let state = submit_job(&pool, &mock, "a blue pear").await;
    // A replica recorded the submission, sent the job, and stopped before it
    // recorded fal's id; its claim then expired.
    let input = json!({"prompt": "a blue pear", "duration": 5});
    sqlx::query(
        "UPDATE video_generation_jobs SET submit_started_at = NOW() - INTERVAL '31 minutes', \
         submit_input = $2 WHERE model_id = $1",
    )
    .bind(MODEL)
    .bind(&input)
    .execute(&pool)
    .await
    .unwrap();
    listing(&mock, &[("rq-before-the-stop", input)]).await;
    tick(&state, &pool).await;
    assert!(submits(&mock).await.is_empty(), "not sent again");
    let (status, id, _) = job(&pool, "a blue pear").await;
    assert_eq!(status, "submitted");
    assert_eq!(id.as_deref(), Some("rq-before-the-stop"));
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_request_another_job_has_is_not_taken(pool: PgPool) {
    let mock = MockServer::start().await;
    accepts_and_the_answer_is_lost(&mock).await;
    let state = submit_job(&pool, &mock, "a red apple").await;
    tick(&state, &pool).await;
    let sent = submits(&mock).await;
    // Another job with the same body already holds fal's first request.
    sqlx::query(
        "INSERT INTO video_generation_jobs (id, tenant_id, model_id, prompt, status, \
         provider_request_id, created_at, updated_at) \
         SELECT 'vj-twin', tenant_id, model_id, prompt, 'submitted', \
         'https://queue.fal.run/m-vresub/requests/rq-twin', NOW(), NOW() \
         FROM video_generation_jobs WHERE model_id = $1",
    )
    .bind(MODEL)
    .execute(&pool)
    .await
    .unwrap();
    listing(
        &mock,
        &[("rq-twin", sent[0].clone()), ("rq-mine", sent[0].clone())],
    )
    .await;
    claim_expired(&pool).await;
    tick(&state, &pool).await;
    let id: Option<String> = sqlx::query_scalar(
        "SELECT provider_request_id FROM video_generation_jobs WHERE model_id = $1 AND id <> 'vj-twin'",
    )
    .bind(MODEL)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(id.as_deref(), Some("rq-mine"));
    assert_eq!(submits(&mock).await.len(), 1);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_job_fal_does_not_list_is_failed_after_the_window_never_sent_again(pool: PgPool) {
    let mock = MockServer::start().await;
    accepts_and_the_answer_is_lost(&mock).await;
    let state = submit_job(&pool, &mock, "a red apple").await;
    tick(&state, &pool).await;
    listing(&mock, &[]).await;

    // Within the window: not listed yet, so left for the next tick.
    claim_expired(&pool).await;
    tick(&state, &pool).await;
    let (status, _, _) = job(&pool, "a red apple").await;
    assert_eq!(status, "pending");

    // Past it: failed, and still sent once.
    sqlx::query(
        "UPDATE video_generation_jobs SET submit_started_at = NOW() - INTERVAL '2 hours' \
         WHERE model_id = $1",
    )
    .bind(MODEL)
    .execute(&pool)
    .await
    .unwrap();
    claim_expired(&pool).await;
    tick(&state, &pool).await;
    let (status, _, error) = job(&pool, "a red apple").await;
    assert_eq!(status, "failed");
    assert!(
        error
            .as_deref()
            .unwrap_or_default()
            .contains("not sent again"),
        "{error:?}"
    );
    assert_eq!(submits(&mock).await.len(), 1);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_refused_submit_fails_the_job_at_once(pool: PgPool) {
    let mock = MockServer::start().await;
    Mock::given(method("POST"))
        .and(wm_path(format!("/gw/{MODEL}")))
        .respond_with(ResponseTemplate::new(422).set_body_json(json!({"detail": "bad duration"})))
        .mount(&mock)
        .await;
    let state = submit_job(&pool, &mock, "a red apple").await;
    tick(&state, &pool).await;
    let (status, _, _) = job(&pool, "a red apple").await;
    assert_eq!(status, "failed");
    assert_eq!(lists(&mock).await, 0);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_cancel_of_a_job_fal_may_have_is_sent_to_fal(pool: PgPool) {
    let mock = MockServer::start().await;
    accepts_and_the_answer_is_lost(&mock).await;
    let state = submit_job(&pool, &mock, "a red apple").await;
    tick(&state, &pool).await;
    let sent = submits(&mock).await;

    // Cancelled while its submission is unsettled: fal may have it.
    let sql = format!(
        "UPDATE video_generation_jobs SET {} WHERE model_id = $1",
        brutor_gateway_core::services::video_pipeline::CANCEL_SET_SQL
    );
    // The test's own SQL text.
    sqlx::query(sqlx::AssertSqlSafe(&*sql))
        .bind(MODEL)
        .execute(&pool)
        .await
        .unwrap();
    let (status, _, _) = job(&pool, "a red apple").await;
    assert_eq!(status, "cancelling");

    listing(&mock, &[("rq-cancel-me", sent[0].clone())]).await;
    Mock::given(method("PUT"))
        .and(wm_path(format!("/gw/{MODEL}/requests/rq-cancel-me/cancel")))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"status": "CANCELLATION_REQUESTED"})),
        )
        .mount(&mock)
        .await;
    claim_expired(&pool).await;
    tick(&state, &pool).await;
    let cancels = mock
        .received_requests()
        .await
        .unwrap_or_default()
        .iter()
        .filter(|r| r.method.as_str() == "PUT")
        .count();
    assert_eq!(cancels, 1, "the cancel reached fal");
    let (status, id, _) = job(&pool, "a red apple").await;
    assert_eq!(status, "cancelled");
    assert_eq!(id.as_deref(), Some("rq-cancel-me"));
    assert_eq!(submits(&mock).await.len(), 1);
}
