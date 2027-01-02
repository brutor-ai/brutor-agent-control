// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The routing repairs:
//!
//! * a provider refusal (content policy, permission, authentication, a bad
//!   request) and a billing stop never fall over, through any list;
//! * a prompt too long for the model reaches only the context-window list;
//! * the fallback walk never repeats a candidate (the primary included) and
//!   spends one attempt budget across every list;
//! * a fallback candidate passes the primary's checks: cooldown and
//!   residency, streamed or not;
//! * a stream a fallback served is logged as the model that served it.
//!
//! Each test wires `wiremock` upstreams and drives the real router through
//! the chat route.

use axum::http::StatusCode;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use wiremock::matchers::{method, path as wm_path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use crate::common;
use crate::model_fallback::{body_to_json, chat_fixture, seed_topology};

const T: &str = "t1";

async fn upstream(status: u16, body: Value) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(wm_path("/chat/completions"))
        .respond_with(ResponseTemplate::new(status).set_body_json(body))
        .mount(&server)
        .await;
    server
}

async fn sse_upstream() -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(wm_path("/chat/completions"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_string(
                    "data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\n\
                     data: {\"choices\":[],\"usage\":{\"prompt_tokens\":3,\"completion_tokens\":1,\"total_tokens\":4}}\n\n\
                     data: [DONE]\n\n",
                ),
        )
        .mount(&server)
        .await;
    server
}

async fn hits(server: &MockServer) -> usize {
    server.received_requests().await.unwrap_or_default().len()
}

async fn model(pool: &PgPool, id: &str, provider: &str, uri: &str) {
    common::seed_llm_model_with_api_url(pool, id, T, provider, &format!("{id}-name"), uri).await;
}

/// A routing group `grp` with `m-primary` as its member and the given
/// fallback lists (JSON arrays of model ids, or NULL).
async fn group(
    pool: &PgPool,
    fallback_models: Option<Value>,
    default_fallbacks: Option<Value>,
    context_window_fallbacks: Option<Value>,
    max_fallbacks: Option<i32>,
) {
    common::seed_routing_group(pool, "grp", T, "prov-openai", "chat").await;
    sqlx::query(
        "UPDATE llm_routing_group SET fallback_models = $1, default_fallbacks = $2, \
         context_window_fallbacks = $3, max_fallbacks = $4, num_retries = 0 WHERE id = 'grp'",
    )
    .bind(fallback_models)
    .bind(default_fallbacks)
    .bind(context_window_fallbacks)
    .bind(max_fallbacks)
    .execute(pool)
    .await
    .expect("group fallbacks");
    sqlx::query("UPDATE llm_model SET routing_group_id = 'grp' WHERE id = 'm-primary'")
        .execute(pool)
        .await
        .expect("member");
}

async fn chat(
    state: brutor_gateway_core::services::SharedState,
    key: &str,
    stream: bool,
) -> (StatusCode, Value) {
    let app = common::build_llm_app(state);
    let req = common::build_post_request(
        "/v1/proxy/llm/chat/completions",
        json!({"model_id": "m-primary", "stream": stream, "messages": [{"role": "user", "content": "hi"}]}),
        Some(key),
        Some(T),
    );
    let resp = app.oneshot(req).await.expect("router call");
    let status = resp.status();
    (status, body_to_json(resp.into_body()).await)
}

/// The primary refuses with `(status, body)`; every list names a working
/// fallback. Nothing falls over: the fallback is never asked, and the
/// caller gets the provider's refusal.
async fn assert_never_falls_over(pool: PgPool, status: u16, body: Value) {
    let primary = upstream(status, body).await;
    let fallback = upstream(200, chat_fixture("from the fallback")).await;
    let key = seed_topology(&pool).await;
    model(&pool, "m-primary", "prov-openai", &primary.uri()).await;
    model(&pool, "m-fb", "prov-openai", &fallback.uri()).await;
    common::bind_llm_model_to_rg(&pool, "m-primary", "rg1").await;
    common::set_model_fallback_models(&pool, "m-primary", &["m-fb"]).await;
    group(
        &pool,
        Some(json!(["m-fb"])),
        Some(json!(["m-fb"])),
        Some(json!(["m-fb"])),
        None,
    )
    .await;

    let (got, answer) = chat(common::build_test_state(pool), &key, false).await;
    assert_eq!(
        got.as_u16(),
        status,
        "the refusal reaches the caller: {answer}"
    );
    assert_eq!(hits(&primary).await, 1, "a refusal is not retried");
    assert_eq!(hits(&fallback).await, 0, "a refusal never falls over");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_content_policy_refusal_never_falls_over(pool: PgPool) {
    assert_never_falls_over(
        pool,
        400,
        json!({"error": {"message": "rejected", "type": "invalid_request_error", "code": "content_policy_violation"}}),
    )
    .await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_bad_request_never_falls_over_through_the_group_lists(pool: PgPool) {
    assert_never_falls_over(
        pool,
        400,
        json!({"error": {"message": "messages must not be empty", "type": "invalid_request_error"}}),
    )
    .await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_permission_refusal_never_falls_over(pool: PgPool) {
    assert_never_falls_over(
        pool,
        403,
        json!({"error": {"message": "not allowed", "type": "permission_error"}}),
    )
    .await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_authentication_refusal_never_falls_over(pool: PgPool) {
    assert_never_falls_over(
        pool,
        401,
        json!({"error": {"message": "bad key", "type": "authentication_error"}}),
    )
    .await;
}

/// A revoked or invalid key (401) does not fail over, streamed or not, and
/// it does not gate the model for the next call either: with a breaker that
/// opens on one failure and a cooldown, every call still reaches the model
/// and gets its 401, the fallback is never asked, and the model is not
/// marked (a model whose upstream is down is, as the control shows).
/// Another model's credential is not a way round a refused key.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_revoked_key_never_falls_over_streamed_or_not_and_never_gates_the_model(pool: PgPool) {
    let primary = upstream(
        401,
        json!({"error": {"message": "Incorrect API key provided", "type": "invalid_request_error", "code": "invalid_api_key"}}),
    )
    .await;
    let fallback = sse_upstream().await;
    let down = upstream(
        500,
        json!({"error": {"message": "down", "type": "server_error"}}),
    )
    .await;
    let key = seed_topology(&pool).await;
    model(&pool, "m-primary", "prov-openai", &primary.uri()).await;
    model(&pool, "m-fb", "prov-openai", &fallback.uri()).await;
    model(&pool, "m-down", "prov-openai", &down.uri()).await;
    for id in ["m-primary", "m-down"] {
        common::bind_llm_model_to_rg(&pool, id, "rg1").await;
    }
    common::set_model_fallback_models(&pool, "m-primary", &["m-fb"]).await;
    sqlx::query(
        "UPDATE llm_model SET allowed_fails = 1, cooldown_time = 600 \
         WHERE id IN ('m-primary', 'm-down')",
    )
    .execute(&pool)
    .await
    .expect("breaker settings");

    let state = common::build_test_state(pool.clone());
    for (i, stream) in [false, true, false, true].into_iter().enumerate() {
        let (got, answer) = chat(state.clone(), &key, stream).await;
        assert_eq!(got.as_u16(), 401, "call {i} (stream {stream}): {answer}");
        assert_eq!(hits(&primary).await, i + 1, "call {i} reached the model");
    }
    assert_eq!(hits(&fallback).await, 0, "a revoked key never falls over");

    // The control: a model whose upstream is down is marked.
    let app = common::build_llm_app(state.clone());
    let req = common::build_post_request(
        "/v1/proxy/llm/chat/completions",
        json!({"model_id": "m-down", "messages": [{"role": "user", "content": "hi"}]}),
        Some(&key),
        Some(T),
    );
    let resp = app.oneshot(req).await.expect("router call");
    assert!(!resp.status().is_success());
    let mut marked = false;
    for _ in 0..100 {
        let failures: Option<i32> = sqlx::query_scalar(
            "SELECT consecutive_health_failures FROM llm_model WHERE id = 'm-down'",
        )
        .fetch_one(&pool)
        .await
        .expect("m-down");
        if failures.unwrap_or(0) > 0 {
            marked = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(marked, "the control model is marked by its 500");
    let (failures, error): (Option<i32>, Option<String>) = sqlx::query_as(
        "SELECT consecutive_health_failures, health_check_error FROM llm_model \
         WHERE id = 'm-primary'",
    )
    .fetch_one(&pool)
    .await
    .expect("m-primary");
    assert_eq!(
        (failures.unwrap_or(0), error),
        (0, None),
        "a revoked key does not mark the model"
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_billing_stop_never_falls_over(pool: PgPool) {
    assert_never_falls_over(
        pool,
        429,
        json!({"error": {"message": "You exceeded your current quota", "type": "insufficient_quota", "code": "insufficient_quota"}}),
    )
    .await;
}

/// A prompt too long for the primary goes to the context-window list and
/// nowhere else.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_context_window_error_reaches_only_the_context_window_list(pool: PgPool) {
    let primary = upstream(
        400,
        json!({"error": {"message": "too long", "code": "context_length_exceeded"}}),
    )
    .await;
    let general = upstream(200, chat_fixture("general")).await;
    let big = upstream(200, chat_fixture("from the big model")).await;
    let key = seed_topology(&pool).await;
    model(&pool, "m-primary", "prov-openai", &primary.uri()).await;
    model(&pool, "m-general", "prov-openai", &general.uri()).await;
    model(&pool, "m-big", "prov-openai", &big.uri()).await;
    common::bind_llm_model_to_rg(&pool, "m-primary", "rg1").await;
    common::set_model_fallback_models(&pool, "m-primary", &["m-general"]).await;
    group(
        &pool,
        Some(json!(["m-general"])),
        Some(json!(["m-general"])),
        Some(json!(["m-big"])),
        None,
    )
    .await;

    let (status, answer) = chat(common::build_test_state(pool), &key, false).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(
        answer["choices"][0]["message"]["content"],
        "from the big model"
    );
    assert_eq!(hits(&general).await, 0);
    assert_eq!(hits(&big).await, 1);
}

/// The primary listed among its own fallbacks, and one candidate listed in
/// three lists: each upstream is asked once.
#[sqlx::test(migrations = "./tests/migrations")]
async fn the_fallback_walk_never_repeats_a_candidate(pool: PgPool) {
    let primary = upstream(500, json!({"error": "down"})).await;
    let other = upstream(500, json!({"error": "down"})).await;
    let key = seed_topology(&pool).await;
    model(&pool, "m-primary", "prov-openai", &primary.uri()).await;
    model(&pool, "m-other", "prov-openai", &other.uri()).await;
    common::bind_llm_model_to_rg(&pool, "m-primary", "rg1").await;
    common::set_model_fallback_models(&pool, "m-primary", &["m-primary", "m-other", "m-other"])
        .await;
    group(
        &pool,
        Some(json!(["m-other", "m-primary"])),
        Some(json!(["m-other"])),
        None,
        None,
    )
    .await;

    let (status, answer) = chat(common::build_test_state(pool), &key, false).await;
    assert!(!status.is_success(), "{answer}");
    assert_eq!(
        hits(&primary).await,
        1,
        "the primary is never retried as its own fallback"
    );
    assert_eq!(
        hits(&other).await,
        1,
        "a candidate in three lists is asked once"
    );
}

/// `max_fallbacks` is one budget for the request, across every list.
#[sqlx::test(migrations = "./tests/migrations")]
async fn one_attempt_budget_across_every_list(pool: PgPool) {
    let primary = upstream(500, json!({"error": "down"})).await;
    let mut downs = Vec::new();
    for _ in 0..4 {
        downs.push(upstream(500, json!({"error": "down"})).await);
    }
    let key = seed_topology(&pool).await;
    model(&pool, "m-primary", "prov-openai", &primary.uri()).await;
    for (i, d) in downs.iter().enumerate() {
        model(&pool, &format!("m-d{i}"), "prov-openai", &d.uri()).await;
    }
    common::bind_llm_model_to_rg(&pool, "m-primary", "rg1").await;
    common::set_model_fallback_models(&pool, "m-primary", &["m-d0", "m-d1"]).await;
    group(
        &pool,
        Some(json!(["m-d2"])),
        Some(json!(["m-d3"])),
        None,
        Some(2),
    )
    .await;

    let (status, answer) = chat(common::build_test_state(pool), &key, false).await;
    assert!(!status.is_success(), "{answer}");
    let mut asked = 0;
    for d in &downs {
        asked += hits(d).await;
    }
    assert_eq!(asked, 2, "two fallback attempts in all, not two per list");
}

/// A fallback candidate cooling down is skipped, as a cooling member of a
/// group is, without using an attempt; the next candidate serves.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_cooling_fallback_candidate_is_skipped(pool: PgPool) {
    let primary = upstream(500, json!({"error": "down"})).await;
    let cooling = upstream(200, chat_fixture("from the cooling model")).await;
    let next = upstream(200, chat_fixture("from the next model")).await;
    let key = seed_topology(&pool).await;
    model(&pool, "m-primary", "prov-openai", &primary.uri()).await;
    model(&pool, "m-cooling", "prov-openai", &cooling.uri()).await;
    model(&pool, "m-next", "prov-openai", &next.uri()).await;
    common::bind_llm_model_to_rg(&pool, "m-primary", "rg1").await;
    common::set_model_fallback_models(&pool, "m-primary", &["m-cooling", "m-next"]).await;
    group(&pool, None, None, None, Some(1)).await;

    let state = common::build_test_state(pool);
    state
        .router_state
        .record_failure("m-cooling", 503, 600, "test: cooling down");
    let (status, answer) = chat(state, &key, false).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(
        answer["choices"][0]["message"]["content"],
        "from the next model"
    );
    assert_eq!(hits(&cooling).await, 0);
}

/// A streamed call's fallback is held to the tenant's residency profile.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_streaming_fallback_outside_the_residency_profile_is_not_sent(pool: PgPool) {
    let primary = upstream(500, json!({"error": "down"})).await;
    let abroad = sse_upstream().await;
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
    model(&pool, "m-primary", "prov-openai", &primary.uri()).await;
    model(&pool, "m-abroad", "prov-us", &abroad.uri()).await;
    common::bind_llm_model_to_rg(&pool, "m-primary", "rg1").await;
    common::set_model_fallback_models(&pool, "m-primary", &["m-abroad"]).await;

    let (status, _) = chat(common::build_test_state(pool), &key, true).await;
    assert!(!status.is_success());
    assert_eq!(
        hits(&abroad).await,
        0,
        "a residency-blocked fallback is never sent"
    );
}

/// A stream a fallback served is logged as the fallback, with the fallback
/// flag set.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_stream_served_by_a_fallback_is_logged_as_the_fallback(pool: PgPool) {
    let primary = upstream(500, json!({"error": "down"})).await;
    let fallback = sse_upstream().await;
    let key = seed_topology(&pool).await;
    model(&pool, "m-primary", "prov-openai", &primary.uri()).await;
    model(&pool, "m-fb", "prov-openai", &fallback.uri()).await;
    common::bind_llm_model_to_rg(&pool, "m-primary", "rg1").await;
    common::set_model_fallback_models(&pool, "m-primary", &["m-fb"]).await;

    let app = common::build_llm_app(common::build_test_state(pool.clone()));
    let req = common::build_post_request(
        "/v1/proxy/llm/chat/completions",
        json!({"model_id": "m-primary", "stream": true, "messages": [{"role": "user", "content": "hi"}]}),
        Some(&key),
        Some(T),
    );
    let resp = app.oneshot(req).await.expect("router call");
    assert_eq!(resp.status(), StatusCode::OK);
    // Drain the stream so the route writes its row.
    let _ = http_body_util::BodyExt::collect(resp.into_body()).await;

    let mut row: Option<(Option<String>, Option<bool>, Option<String>)> = None;
    for _ in 0..80 {
        row = sqlx::query_as(
            "SELECT llm_model_used, llm_used_fallback, server_id FROM proxy_logs \
             WHERE tenant_id = $1 AND llm_streaming = true",
        )
        .bind(T)
        .fetch_optional(&pool)
        .await
        .expect("proxy_logs");
        if row.is_some() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let (used, used_fallback, server) = row.expect("the stream's row");
    assert_eq!(used.as_deref(), Some("m-fb-name"));
    assert_eq!(used_fallback, Some(true));
    assert_eq!(server.as_deref(), Some("m-fb"));
}

/// A fallback candidate is admitted against its own limits before it is
/// sent: once its own per-minute cap is spent, it is skipped and the next
/// candidate serves.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_fallback_candidate_is_admitted_against_its_own_limits(pool: PgPool) {
    let primary = upstream(500, json!({"error": "down"})).await;
    let capped = upstream(200, chat_fixture("from the capped model")).await;
    let next = upstream(200, chat_fixture("from the next model")).await;
    let key = seed_topology(&pool).await;
    model(&pool, "m-primary", "prov-openai", &primary.uri()).await;
    model(&pool, "m-capped", "prov-openai", &capped.uri()).await;
    model(&pool, "m-next", "prov-openai", &next.uri()).await;
    sqlx::query("UPDATE llm_model SET rate_limit_rpm = 1 WHERE id = 'm-capped'")
        .execute(&pool)
        .await
        .expect("cap");
    common::bind_llm_model_to_rg(&pool, "m-primary", "rg1").await;
    common::set_model_fallback_models(&pool, "m-primary", &["m-capped", "m-next"]).await;

    let state = common::build_test_state(pool);
    let (status, first) = chat(state.clone(), &key, false).await;
    assert_eq!(status, StatusCode::OK, "{first}");
    assert_eq!(
        first["choices"][0]["message"]["content"],
        "from the capped model"
    );
    let (status, second) = chat(state, &key, false).await;
    assert_eq!(status, StatusCode::OK, "{second}");
    assert_eq!(
        second["choices"][0]["message"]["content"], "from the next model",
        "the capped candidate's own RPM is spent: it is not sent again"
    );
    assert_eq!(hits(&capped).await, 1);
}

/// The same on the shared counters, across two gateway replicas: the
/// candidate's own cap spent through one replica is spent for the other.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_fallback_candidates_own_limit_holds_across_replicas(pool: PgPool) {
    // Real Redis is shared and never flushed: names of this run's own.
    let run = ulid::Ulid::new().to_string().to_lowercase();
    let capped_id = format!("m-capped-{run}");
    let next_id = format!("m-next-{run}");
    let primary = upstream(500, json!({"error": "down"})).await;
    let capped = upstream(200, chat_fixture("from the capped model")).await;
    let next = upstream(200, chat_fixture("from the next model")).await;
    let key = seed_topology(&pool).await;
    model(&pool, "m-primary", "prov-openai", &primary.uri()).await;
    model(&pool, &capped_id, "prov-openai", &capped.uri()).await;
    model(&pool, &next_id, "prov-openai", &next.uri()).await;
    sqlx::query("UPDATE llm_model SET rate_limit_rpm = 1 WHERE id = $1")
        .bind(&capped_id)
        .execute(&pool)
        .await
        .expect("cap");
    common::bind_llm_model_to_rg(&pool, "m-primary", "rg1").await;
    common::set_model_fallback_models(&pool, "m-primary", &[&capped_id, &next_id]).await;

    let a = common::build_test_state_with_redis(pool.clone()).await;
    let b = common::build_test_state_with_redis(pool).await;
    let (status, first) = chat(a, &key, false).await;
    assert_eq!(status, StatusCode::OK, "{first}");
    assert_eq!(
        first["choices"][0]["message"]["content"],
        "from the capped model"
    );
    let (status, second) = chat(b, &key, false).await;
    assert_eq!(status, StatusCode::OK, "{second}");
    assert_eq!(
        second["choices"][0]["message"]["content"],
        "from the next model"
    );
    assert_eq!(hits(&capped).await, 1);
}

/// A candidate's admission that cannot reach the counters refuses the
/// candidate (fail closed): it is never sent unadmitted.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_fallback_admission_without_its_counters_refuses_the_candidate(pool: PgPool) {
    use brutor_gateway_core::models::db::{LlmModel, ResourceGroup};
    use brutor_gateway_core::services::cache::usage_state::{Dim, Measure, Shape};
    use brutor_gateway_core::services::limits::{self, DimRefusal, HoldId, LimitDim};
    use brutor_gateway_core::services::usage::{CandidateAdmission, admit_fallback_candidate};

    let run = ulid::Ulid::new().to_string().to_lowercase();
    let capped_id = format!("m-capped-{run}");
    seed_topology(&pool).await;
    model(&pool, "m-primary", "prov-openai", "http://127.0.0.1:9").await;
    model(&pool, &capped_id, "prov-openai", "http://127.0.0.1:9").await;
    sqlx::query("UPDATE llm_model SET rate_limit_rpm = 5 WHERE id = $1")
        .bind(&capped_id)
        .execute(&pool)
        .await
        .expect("cap");
    let load = |id: String| {
        let pool = pool.clone();
        async move {
            sqlx::query_as::<_, LlmModel>("SELECT * FROM llm_model WHERE id = $1")
                .bind(id)
                .fetch_one(&pool)
                .await
                .expect("model")
        }
    };
    let admitted = load("m-primary".into()).await;
    let candidate = load(capped_id.clone()).await;
    let group: ResourceGroup = sqlx::query_as("SELECT * FROM resource_groups WHERE id = 'rg1'")
        .fetch_one(&pool)
        .await
        .expect("group");

    let proxy = common::RedisProxy::start().await;
    let state = common::build_test_state_with_redis_at(pool.clone(), &proxy.url).await;
    // The call's own admission, with its shape, as the preflight leaves it.
    let hold = HoldId::new("t1", "llm");
    let dims = vec![LimitDim {
        dim: Dim::counter(format!("req:test:{run}"), Some(1_000), 60, Measure::One),
        refusal: DimRefusal::Accounting,
    }];
    let admitted_now = limits::admit(&state.usage_state, Some(&hold), dims, Shape::count())
        .await
        .expect("store")
        .expect("admitted");
    let _guard = admitted_now.hold.map(|h| state.usage_state.adopt_hold(h));
    state
        .usage_state
        .set_hold_shape(hold.as_str(), Shape::count());

    proxy.set_cut(true);
    let decided = admit_fallback_candidate(
        &state.usage_state,
        &state.db,
        &group,
        hold.as_str(),
        &admitted,
        &candidate,
    )
    .await;
    proxy.set_cut(false);
    assert!(
        matches!(decided, CandidateAdmission::Refused(_)),
        "a candidate whose admission cannot be decided is refused"
    );
}

/// A fallback of a call routed through a group that requires a capability
/// must declare it too: one that does not is skipped without an attempt.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_fallback_lacking_the_groups_required_capability_is_skipped(pool: PgPool) {
    let primary = upstream(500, json!({"error": "down"})).await;
    let blind = upstream(200, chat_fixture("from the blind model")).await;
    let seeing = upstream(200, chat_fixture("from the seeing model")).await;
    let key = seed_topology(&pool).await;
    model(&pool, "m-primary", "prov-openai", &primary.uri()).await;
    model(&pool, "m-blind", "prov-openai", &blind.uri()).await;
    model(&pool, "m-seeing", "prov-openai", &seeing.uri()).await;
    sqlx::query(
        "UPDATE llm_model SET supports_vision = (id <> 'm-blind') \
         WHERE id IN ('m-primary', 'm-blind', 'm-seeing')",
    )
    .execute(&pool)
    .await
    .expect("capabilities");
    common::bind_llm_model_to_rg(&pool, "m-primary", "rg1").await;
    common::set_model_fallback_models(&pool, "m-primary", &["m-blind", "m-seeing"]).await;
    group(&pool, None, None, None, Some(1)).await;
    sqlx::query(
        "UPDATE llm_routing_group SET required_capabilities = '[\"vision\"]' WHERE id = 'grp'",
    )
    .execute(&pool)
    .await
    .expect("required");

    let (status, answer) = chat(common::build_test_state(pool), &key, false).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(
        answer["choices"][0]["message"]["content"],
        "from the seeing model"
    );
    assert_eq!(hits(&blind).await, 0);
}

/// The customer types a routing group's id, so two can have the same one.
/// Each reaches its own members, and the calls of one are not counted against
/// the other's limits: per minute, nor at the same time.
#[sqlx::test(migrations = "./tests/migrations")]
async fn two_tenants_with_a_routing_group_of_one_id_each_have_their_own(pool: PgPool) {
    let run = ulid::Ulid::new().to_string().to_lowercase();
    let shared = format!("support-{run}");
    let mut tenants = Vec::new();
    for side in ["a", "b"] {
        let tenant = format!("t-{side}-{run}");
        let (provider, member) = (format!("p-{side}-{run}"), format!("m-{side}-{run}"));
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(wm_path("/chat/completions"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(chat_fixture(&format!("from {side}")))
                    .set_delay(std::time::Duration::from_millis(400)),
            )
            .mount(&server)
            .await;
        common::seed_tenant(&pool, &tenant).await;
        let rg = format!("rg-{side}-{run}");
        common::seed_resource_group(&pool, &rg, &tenant).await;
        common::seed_llm_provider(&pool, &provider, &tenant, "openai").await;
        common::seed_llm_model_with_api_url(
            &pool,
            &member,
            &tenant,
            &provider,
            &format!("{member}-name"),
            &server.uri(),
        )
        .await;
        // The virtual model's id is one across all tenants.
        sqlx::query(
            "INSERT INTO llm_routing_group (id, tenant_id, name, mode, enabled, rpm_limit, max_parallel_requests, num_retries) \
             VALUES ($1, $2, $1, 'chat', true, 2, 1, 0)",
        )
        .bind(&shared)
        .bind(&tenant)
        .execute(&pool)
        .await
        .expect("the id is free at the second tenant");
        let virtual_id = format!("v-{side}-{run}");
        sqlx::query(
            "INSERT INTO llm_model (id, tenant_id, name, provider_id, model_name, mode, routing_group_id, \
              api_url_auto_discovered, thinking_enabled, enabled, health_status) \
             VALUES ($1, $2, $3, $4, $3, 'routing', $3, false, false, true, 'healthy')",
        )
        .bind(&virtual_id)
        .bind(&tenant)
        .bind(&shared)
        .bind(&provider)
        .execute(&pool)
        .await
        .expect("virtual model");
        sqlx::query("UPDATE llm_model SET routing_group_id = $1 WHERE id = $2")
            .bind(&shared)
            .bind(&member)
            .execute(&pool)
            .await
            .expect("member");
        common::bind_llm_model_to_rg(&pool, &virtual_id, &rg).await;
        common::bind_llm_model_to_rg(&pool, &member, &rg).await;
        let key = common::seed_api_key(&pool, &tenant, &rg, None, &format!("k-{side}-{run}")).await;
        tenants.push((tenant, key, server, format!("from {side}")));
    }
    let state = common::build_test_state_with_redis(pool.clone()).await;
    let ask = |i: usize| {
        let (tenant, key, _, _) = &tenants[i];
        let req = common::build_post_request(
            "/v1/proxy/llm/chat/completions",
            // A question of its own each time: the Enterprise gateway answers
            // the same one from its cache.
            json!({"model": shared, "messages": [{"role": "user", "content": ulid::Ulid::new().to_string()}]}),
            Some(key),
            Some(tenant),
        );
        let app = common::build_llm_app(state.clone());
        async move {
            let resp = app.oneshot(req).await.expect("router call");
            let status = resp.status();
            (status, body_to_json(resp.into_body()).await)
        }
    };
    // At the same time, each at its cap of one call in flight.
    let (first, second) = tokio::join!(ask(0), ask(1));
    for ((status, body), (_, _, _, text)) in [first, second].iter().zip(&tenants) {
        assert_eq!(*status, StatusCode::OK, "{body}");
        assert_eq!(body["choices"][0]["message"]["content"], text.as_str());
    }
    // The first spends its two calls a minute; the second still has one.
    assert_eq!(ask(0).await.0, StatusCode::OK);
    assert_eq!(ask(0).await.0, StatusCode::TOO_MANY_REQUESTS);
    let (status, body) = ask(1).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        (hits(&tenants[0].2).await, hits(&tenants[1].2).await),
        (2, 2)
    );
}
