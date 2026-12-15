// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The limits store goes away while the gateway serves.
//!
//! The REAL test Redis, behind a relay the test pauses (`frozen_redis`):
//! sockets stay open and nothing answers, as with a paused container.
//!
//! * by default a call whose limits must be admitted is refused with `503`
//!   (`limits_unavailable`) within the store's deadline (it used to wait for
//!   an answer that never came), nothing reaches the upstream, readiness
//!   answers `503` and names the store, and the watch raises a critical
//!   alert, resolved when Redis answers again;
//! * with `BRUTOR_LIMITS_WITHOUT_REDIS=divide_by_replicas`, each replica
//!   admits its share of the headroom it last saw (here 2 replicas: half),
//!   readiness answers `200` `degraded`, and the call's audit row carries
//!   `pre_action_state.limits_store`;
//! * either way the shared counters are used again at Redis's first answer.

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use brutor_gateway_core::services::SharedState;
use brutor_gateway_core::services::cache::usage_state::store::WithoutRedis;

use super::frozen_redis::{FrozenRedis, frozen_redis};
use super::limits_http::{chat_request, slow_upstream, topology};
use crate::common;

/// A replica whose limits live in the test Redis, through `relay`.
async fn replica_via(pool: &PgPool, relay: &FrozenRedis, mode: WithoutRedis) -> SharedState {
    let mut config = brutor_gateway_core::config::AppConfig::for_test(
        "postgresql://placeholder/replaced".to_string(),
    );
    config.limits_without_redis = mode;
    let state = Arc::new(brutor_gateway_core::services::AppState::new(
        config,
        pool.clone(),
        Some(relay.manager().await),
        reqwest::Client::new(),
        brutor_gateway_core::services::upstream_send::ProviderClient::for_local_upstreams()
            .expect("a provider client"),
        brutor_gateway_core::services::telemetry::TelemetryState {
            prometheus_handle: None,
        },
    ));
    // The eviction policy is the real Redis's: noeviction.
    state
        .redis_policy
        .check(&mut relay.manager().await, pool)
        .await;
    state
}

/// What `/health` answers the platform: the detail.
async fn health_detail_of(state: &SharedState) -> (StatusCode, Value) {
    let app = brutor_gateway_core::app::router(state.clone()).expect("router");
    common::health_detail(state, &app, "/health").await
}

async fn get(state: &SharedState, path: &str) -> (StatusCode, Value) {
    let app = brutor_gateway_core::app::router(state.clone()).expect("router");
    let resp = app
        .oneshot(Request::get(path).body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn call(state: &SharedState, key: &str, tenant: &str) -> (StatusCode, String) {
    let resp = tokio::time::timeout(
        Duration::from_secs(15),
        common::build_llm_app(state.clone()).oneshot(chat_request(
            key,
            tenant,
            json!({"max_tokens": 10}),
            None,
        )),
    )
    .await
    .expect("the call is answered while Redis is paused; it does not wait for it")
    .unwrap();
    let status = resp.status();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&body).to_string())
}

async fn active_alerts(pool: &PgPool) -> Vec<(String, String, Value)> {
    sqlx::query_as(
        "SELECT severity, status, COALESCE(context, '{}'::jsonb) FROM system_alerts \
          WHERE error_code = 'limits_store_unavailable' ORDER BY first_seen_at",
    )
    .fetch_all(pool)
    .await
    .unwrap()
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_paused_redis_refuses_the_call_with_503_and_readiness_says_why(pool: PgPool) {
    let mock = slow_upstream(20, 5).await;
    let t = "t-store-refuse";
    let (rg, key) = topology(&pool, t, &mock).await;
    common::set_llm_global_limits(
        &pool,
        &rg,
        json!({"throughput": {"max_requests_per_day": 50}}),
    )
    .await;
    let relay = frozen_redis().await;
    let state = replica_via(&pool, &relay, WithoutRedis::Refuse).await;

    let (status, body) = call(&state, &key, t).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(get(&state, "/ready").await.0, StatusCode::OK);
    let served = mock.received_requests().await.unwrap().len();

    relay.freeze();
    let started = std::time::Instant::now();
    let (status, body) = call(&state, &key, t).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    // The first limit the call meets that cannot be checked refuses it:
    // the run's ceilings here, the group's limits otherwise.
    assert!(
        body.contains("run_usage_unavailable") || body.contains("limits_unavailable"),
        "{body}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "refused within the store's deadline, not after the client gave up: {:?}",
        started.elapsed()
    );
    assert_eq!(
        mock.received_requests().await.unwrap().len(),
        served,
        "nothing is admitted on a count no replica can see"
    );

    let (status, ready) = get(&state, "/ready").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{ready}");
    assert_eq!(ready["status"], "not_ready");
    assert_eq!(ready["limits"]["store"], "unreachable");
    assert_eq!(ready["limits"]["mode"], "refuse");
    assert_eq!(ready["limits"]["degraded"], false);
    assert!(
        ready["reason"].as_str().unwrap().contains("REDIS_URL"),
        "{ready}"
    );
    let (_, health) = health_detail_of(&state).await;
    assert_eq!(health["status"], "degraded");
    assert_eq!(health["components"]["redis"], "down");
    assert_eq!(health["components"]["limits_store"]["store"], "unreachable");

    // The watch raises the critical alert while it lasts, once.
    assert!(!state.usage_state.watch_store(&pool).await);
    assert!(!state.usage_state.watch_store(&pool).await);
    let alerts = active_alerts(&pool).await;
    assert_eq!(alerts.len(), 1, "deduplicated: {alerts:?}");
    assert_eq!(
        (alerts[0].0.as_str(), alerts[0].1.as_str()),
        ("critical", "active")
    );
    assert_eq!(alerts[0].2["mode"], "refuse");

    // Redis answers again: ready, the alert resolved, calls admitted on the
    // shared counters.
    relay.thaw();
    assert!(state.usage_state.watch_store(&pool).await);
    let (status, ready) = get(&state, "/ready").await;
    assert_eq!(status, StatusCode::OK, "{ready}");
    assert_eq!(ready["limits"]["store"], "reachable");
    let alerts = active_alerts(&pool).await;
    assert_eq!(alerts[0].1, "resolved", "{alerts:?}");
    let (status, body) = call(&state, &key, t).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// An outage that is over before the watch looks is alerted all the same:
/// calls were refused in it.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_short_outage_is_alerted_and_resolved(pool: PgPool) {
    let mock = slow_upstream(20, 5).await;
    let t = "t-store-blip";
    let (rg, key) = topology(&pool, t, &mock).await;
    common::set_llm_global_limits(
        &pool,
        &rg,
        json!({"throughput": {"max_requests_per_day": 50}}),
    )
    .await;
    let relay = frozen_redis().await;
    let state = replica_via(&pool, &relay, WithoutRedis::Refuse).await;
    relay.freeze();
    assert_eq!(
        call(&state, &key, t).await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    relay.thaw();
    assert!(state.usage_state.watch_store(&pool).await);
    let alerts = active_alerts(&pool).await;
    assert_eq!(alerts.len(), 1, "{alerts:?}");
    assert_eq!(alerts[0].1, "resolved");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn divide_mode_admits_each_replicas_share_and_marks_the_rows(pool: PgPool) {
    let mock = slow_upstream(20, 5).await;
    let t = "t-store-divide";
    let (rg, key) = topology(&pool, t, &mock).await;
    common::set_llm_global_limits(
        &pool,
        &rg,
        json!({"throughput": {"max_requests_per_day": 11}}),
    )
    .await;
    let relay = frozen_redis().await;
    let state = replica_via(&pool, &relay, WithoutRedis::DivideByReplicas).await;
    // Two live replicas.
    state.usage_state.record_replica_census(2);

    // One call on the shared counters: this replica sees 1 of 11 used.
    assert_eq!(call(&state, &key, t).await.0, StatusCode::OK);

    relay.freeze();
    // 10 left as last seen, 5 for each of two replicas.
    let mut statuses = Vec::new();
    for _ in 0..8 {
        statuses.push(call(&state, &key, t).await.0);
    }
    let served = statuses.iter().filter(|s| **s == StatusCode::OK).count();
    assert_eq!(served, 5, "its share and no more: {statuses:?}");
    assert!(
        statuses
            .iter()
            .all(|s| *s == StatusCode::OK || *s == StatusCode::TOO_MANY_REQUESTS),
        "{statuses:?}"
    );

    let (status, ready) = get(&state, "/ready").await;
    assert_eq!(status, StatusCode::OK, "{ready}");
    assert_eq!(ready["status"], "degraded");
    assert_eq!(ready["limits"]["degraded"], true);
    assert_eq!(ready["limits"]["replicas"], 2);
    assert_eq!(ready["limits"]["mode"], "divide_by_replicas");

    // The rows of the calls admitted so are marked.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let marked = loop {
        let rows: Vec<(Option<Value>,)> = sqlx::query_as(
            "SELECT pre_action_state FROM proxy_logs \
              WHERE tenant_id = $1 AND http_status_code = 200 ORDER BY timestamp",
        )
        .bind(t)
        .fetch_all(&pool)
        .await
        .unwrap();
        if rows.len() > served || tokio::time::Instant::now() > deadline {
            break rows;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    let marks: Vec<&Value> = marked
        .iter()
        .filter_map(|(d,)| d.as_ref())
        .filter_map(|d| d.get("limits_store"))
        .collect();
    assert_eq!(
        marks.len(),
        served,
        "every degraded row is marked: {marked:?}"
    );
    assert_eq!(
        marks[0],
        &json!({"mode": "divide_by_replicas", "replicas": 2})
    );

    // Redis answers: the shared counters again, not degraded.
    relay.thaw();
    assert!(state.usage_state.watch_store(&pool).await);
    let (_, ready) = get(&state, "/ready").await;
    assert_eq!(ready["status"], "ready", "{ready}");
}

/// Degraded mode with no count of the live replicas has no share to give.
#[sqlx::test(migrations = "./tests/migrations")]
async fn divide_mode_without_a_census_refuses(pool: PgPool) {
    let mock = slow_upstream(20, 5).await;
    let t = "t-store-nocensus";
    let (rg, key) = topology(&pool, t, &mock).await;
    common::set_llm_global_limits(
        &pool,
        &rg,
        json!({"throughput": {"max_requests_per_day": 11}}),
    )
    .await;
    let relay = frozen_redis().await;
    let state = replica_via(&pool, &relay, WithoutRedis::DivideByReplicas).await;
    assert_eq!(call(&state, &key, t).await.0, StatusCode::OK);
    relay.freeze();
    assert_eq!(
        call(&state, &key, t).await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
}

/// A replica that never saw a quota counter starts it from the durable
/// ledger in degraded mode, and refuses it only while no ledger read knows
/// it.
///
/// The counter of a group's daily request quota was refused as "no headroom
/// known" on every replica that had not admitted on it before Redis went
/// away: in practice, every call of every group after a restart. The
/// replica now reads `usage_logs` while it admits on its own store, and each
/// quota counter starts from the ledger's value: here 6 of 11 used, so 5
/// left and 2 for each of two replicas.
#[sqlx::test(migrations = "./tests/migrations")]
async fn divide_mode_starts_a_counter_it_never_saw_from_the_ledger(pool: PgPool) {
    let mock = slow_upstream(20, 5).await;
    let t = "t-store-ledger";
    let (rg, key) = topology(&pool, t, &mock).await;
    common::set_llm_global_limits(&pool, &rg, json!({"requests": {"daily_limit": 11}})).await;
    let path: Option<String> =
        sqlx::query_scalar("SELECT hierarchy_path FROM resource_groups WHERE id = $1")
            .bind(&rg)
            .fetch_one(&pool)
            .await
            .unwrap();
    for _ in 0..6 {
        common::insert_usage_log(
            &pool,
            t,
            &rg,
            path.as_deref(),
            "llm",
            "m-lim",
            10,
            0.0,
            common::db_now(),
        )
        .await;
    }
    let relay = frozen_redis().await;
    let state = replica_via(&pool, &relay, WithoutRedis::DivideByReplicas).await;
    state.usage_state.record_replica_census(2);

    // Redis goes away before this replica admitted anything: no counter was
    // ever seen here, and no ledger read was made yet. The quota's read of the
    // counter is under the store's deadline too: the call is answered.
    relay.freeze();
    assert_eq!(
        call(&state, &key, t).await.0,
        StatusCode::SERVICE_UNAVAILABLE,
        "no base is known: refused, never guessed"
    );
    assert!(state.usage_state.store().is_degraded());

    // The watch's read of the ledger.
    brutor_gateway_core::services::usage::read_ledger_for_degraded_admission(
        &pool,
        &state.usage_state,
    )
    .await;
    let mut statuses = Vec::new();
    for _ in 0..5 {
        statuses.push(call(&state, &key, t).await.0);
    }
    assert_eq!(
        statuses,
        vec![
            StatusCode::OK,
            StatusCode::OK,
            StatusCode::TOO_MANY_REQUESTS,
            StatusCode::TOO_MANY_REQUESTS,
            StatusCode::TOO_MANY_REQUESTS,
        ],
        "floor((11 - 6) / 2) = 2 from the ledger's 6, then the quota"
    );

    // Redis answers: the ledger bases of the outage are dropped with it.
    relay.thaw();
    assert!(state.usage_state.watch_store(&pool).await);
    assert!(!state.usage_state.store().is_degraded());
}

/// A call of the run `run_id` (an asserted run id: every call is the same
/// run).
async fn call_in_run(state: &SharedState, key: &str, tenant: &str, run_id: &str) -> StatusCode {
    let mut req = chat_request(key, tenant, json!({"max_tokens": 10}), None);
    req.headers_mut()
        .insert("x-brutor-run-id", run_id.parse().unwrap());
    let resp = tokio::time::timeout(
        Duration::from_secs(15),
        common::build_llm_app(state.clone()).oneshot(req),
    )
    .await
    .expect("answered while Redis is paused")
    .unwrap();
    let status = resp.status();
    if status == StatusCode::SERVICE_UNAVAILABLE {
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        eprintln!("503: {}", String::from_utf8_lossy(&body));
    }
    status
}

/// The model-call rows of `tenant` that have landed (an asserted run id is
/// bound to its caller: the row carries the root derived from it).
async fn model_rows(pool: &PgPool, tenant: &str, want: usize) -> usize {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let n: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM proxy_logs WHERE tenant_id = $1 AND proxy_type = 'llm' \
               AND root_task_id IS NOT NULL",
        )
        .bind(tenant)
        .fetch_one(pool)
        .await
        .unwrap();
        if n as usize >= want || tokio::time::Instant::now() > deadline {
            return n as usize;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// A run's ceiling under `divide_by_replicas`, adversarially: the run took 6
/// of its 10 model calls on the shared counters; then Redis goes away and the
/// run's next calls are split across two replicas, one of them restarted
/// (a new process that never saw the run). Each starts the run from its
/// durable usage (the audit rows, read at once by the first call that needs
/// them), not from 0, and takes floor((10 - 6) / 2)
/// = 2: the run takes 4 more, never more than its ceiling, and a fresh run
/// of the same caller still gets its share.
#[sqlx::test(migrations = "./tests/migrations")]
async fn divide_mode_holds_a_run_split_across_replicas_to_its_ceiling(pool: PgPool) {
    let mock = slow_upstream(20, 5).await;
    let t = "t-store-run";
    let (rg, key) = topology(&pool, t, &mock).await;
    common::set_rg_operating_envelope(&pool, &rg, json!({"max_llm_calls_per_run": 10})).await;
    let relay = frozen_redis().await;
    let before = replica_via(&pool, &relay, WithoutRedis::DivideByReplicas).await;
    let run = ulid::Ulid::new().to_string();
    for _ in 0..6 {
        assert_eq!(call_in_run(&before, &key, t, &run).await, StatusCode::OK);
    }
    assert_eq!(model_rows(&pool, t, 6).await, 6, "the run's steps landed");
    let ledger = brutor_gateway_core::services::degraded_run_ledger::read_run_ledger(
        &pool,
        common::db_now(),
    )
    .await
    .expect("the run ledger reads");
    let named: Vec<_> = ledger
        .runs
        .iter()
        .filter(|(k, _)| k.starts_with(&format!("brutor:run:{t}:")))
        .map(|(_, v)| v.calls)
        .collect();
    assert_eq!(named, vec![6], "the run, at its 6 model calls");
    drop(before);

    // Replica A restarted: nothing of the run seen. Replica B never served it.
    let a = replica_via(&pool, &relay, WithoutRedis::DivideByReplicas).await;
    let b = replica_via(&pool, &relay, WithoutRedis::DivideByReplicas).await;
    relay.freeze();
    for r in [&a, &b] {
        // Each replica's watch finds the store gone (its census of the
        // live replicas is the test's: two).
        assert!(!r.usage_state.watch_store(&pool).await);
        r.usage_state.record_replica_census(2);
        assert!(r.usage_state.store().is_degraded());
    }
    // B's watch reads the ledger first. It reads before any degraded call,
    // so its base is the run's 6 calls: a later read would also count the
    // audit row of A's first call (written after A answers, so whether it is
    // in a later read is a race) and give B a smaller, still safe, share.
    brutor_gateway_core::services::usage::read_ledger_for_degraded_admission(&pool, &b.usage_state)
        .await;
    assert!(
        b.usage_state.store().run_ledger().is_some(),
        "a complete read"
    );
    // The first call on A that needs the run's state reads the durable run
    // ledger at once (its principal's delegated floor cannot be known
    // otherwise), and is admitted on A's share: the run's 6 calls are its base.
    assert!(a.usage_state.store().run_ledger().is_none());
    let mut statuses = vec![call_in_run(&a, &key, t, &run).await];
    assert!(
        a.usage_state.store().run_ledger().is_some(),
        "read by the call: {statuses:?}"
    );

    for i in 1..10 {
        let r = if i % 2 == 0 { &a } else { &b };
        statuses.push(call_in_run(r, &key, t, &run).await);
    }
    let served = statuses.iter().filter(|s| **s == StatusCode::OK).count();
    assert_eq!(
        served, 4,
        "6 + 4 = the ceiling of 10, never more: {statuses:?}"
    );
    assert!(
        statuses
            .iter()
            .all(|s| *s == StatusCode::OK || *s == StatusCode::TOO_MANY_REQUESTS),
        "refused as the run's ceiling: {statuses:?}"
    );
    assert_eq!(
        mock.received_requests().await.unwrap().len(),
        10,
        "the upstream saw 6 + 4 calls"
    );

    // A later read (that also finds what this outage admitted) gives no
    // replica a share again.
    for r in [&a, &b] {
        brutor_gateway_core::services::usage::read_ledger_for_degraded_admission(
            &pool,
            &r.usage_state,
        )
        .await;
        assert_eq!(
            call_in_run(r, &key, t, &run).await,
            StatusCode::TOO_MANY_REQUESTS
        );
    }

    // A new run of the same caller took nothing: half of its 10 here.
    let fresh = ulid::Ulid::new().to_string();
    let mut fresh_ok = 0;
    for _ in 0..7 {
        if call_in_run(&a, &key, t, &fresh).await == StatusCode::OK {
            fresh_ok += 1;
        }
    }
    assert_eq!(
        fresh_ok, 5,
        "floor(10 / 2) for a run no step of which was taken"
    );

    relay.thaw();
    assert!(a.usage_state.watch_store(&pool).await);
    assert!(
        a.usage_state.store().run_ledger().is_none(),
        "the ledger ends with the outage"
    );
}
