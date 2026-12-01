// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Ending a run accounts for every step accepted before the end.
//!
//! A step's audit row is handed to the background writer when the step is
//! done, and written to Postgres in a later batch. `POST /v1/runs/{h}/end`
//! used to finalise from what Postgres held at that moment, so a step the
//! client had its answer for but the writer had not yet written was left
//! out: the run's cost was under-reported until the idle sweep reopened it
//! (`reopened_count` 1, `finalized_by` idle).
//!
//! The end now waits, bounded, until no gateway replica holds a step of the
//! run that is not in Postgres (in its queue, its held batch or its spill),
//! and no step of it waits on the shared Redis spool. When that does not
//! happen within the wait it refuses with 503 and finalises nothing.
//!
//! Real Postgres (the writer's through a fault proxy) and, for the replica
//! and spool cases, the real Redis.

use std::sync::atomic::Ordering;
use std::time::Duration;

use axum::http::StatusCode;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use brutor_gateway_core::middleware;
use brutor_gateway_core::models::db::ProxyLogInsert;
use brutor_gateway_core::routes;
use brutor_gateway_core::services::SharedState;
use brutor_gateway_core::services::background_writer::BackgroundWriter;
use brutor_gateway_core::services::cache::usage_state::store::StoreConn;

use crate::audit_durable::{FaultProxy, SERIAL, landed, pg_addr, pool_through, row, until};
use crate::common;

const SYS: &str = "sys-runend";
const STEP_COST: f64 = 0.25;

fn runs_app(state: &SharedState) -> axum::Router {
    axum::Router::new()
        .nest("/v1/runs", routes::runs::router())
        .layer(middleware::tenant::TenantLayer::new(state.clone()))
        .layer(middleware::run_end::RunEndLayer::new(
            state.mcp_sessions.clone(),
        ))
        .with_state(state.clone())
}

async fn seed(pool: &PgPool, tenant: &str) -> String {
    common::seed_tenant(pool, tenant).await;
    sqlx::query(
        "INSERT INTO resource_groups (id, tenant_id, hierarchy_level, inherit_from_parent, \
         name, is_active, is_system, group_type, system_kind) \
         VALUES ($1, $2, 0, true, $1, true, false, 'AI_SYSTEM', 'agent') \
         ON CONFLICT (id) DO NOTHING",
    )
    .bind(SYS)
    .bind(tenant)
    .execute(pool)
    .await
    .expect("seed system");
    common::seed_api_key(pool, tenant, SYS, None, &format!("k-{tenant}")).await
}

/// A priced model call of run `root`.
fn step(tenant: &str, root: &str) -> ProxyLogInsert {
    let mut r = row(tenant);
    r.root_task_id = Some(root.to_string());
    r.resource_group_id = Some(SYS.to_string());
    r.llm_estimated_cost_usd = Some(STEP_COST);
    r
}

/// A state whose writer is `writer`.
fn state_with(pool: &PgPool, writer: BackgroundWriter) -> SharedState {
    let mut state = common::new_state(pool.clone());
    state.background_writer = writer;
    common::compose(state, crate::composition::extensions()).state
}

async fn end(state: &SharedState, key: &str, tenant: &str, root: &str) -> (StatusCode, Value) {
    let resp = runs_app(state)
        .oneshot(common::build_post_request(
            &format!("/v1/runs/{root}/end"),
            json!({"state": "completed"}),
            Some(key),
            Some(tenant),
        ))
        .await
        .unwrap();
    let status = resp.status();
    let retry_after = resp
        .headers()
        .get(axum::http::header::RETRY_AFTER)
        .map(|v| v.to_str().unwrap().to_string());
    let mut body: Value = serde_json::from_slice(
        &axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap(),
    )
    .unwrap_or(Value::Null);
    if let Some(r) = retry_after {
        body["retry_after"] = json!(r);
    }
    (status, body)
}

/// `(reopened_count, finalized_by, total_cost_usd, action_count)` of the run.
async fn stored(pool: &PgPool, tenant: &str, root: &str) -> Option<(i32, String, f64, i32)> {
    sqlx::query_as(
        "SELECT reopened_count, finalized_by, total_cost_usd::float8, action_count \
           FROM ai_system_runs WHERE tenant_id = $1 AND root_task_id = $2",
    )
    .bind(tenant)
    .bind(root)
    .fetch_optional(pool)
    .await
    .unwrap()
}

fn assert_cost(actual: &Value, steps: usize, what: &str) {
    let got = actual.as_f64().unwrap_or(f64::NAN);
    let want = STEP_COST * steps as f64;
    assert!(
        (got - want).abs() < 1e-9,
        "{what}: total_cost_usd {got}, expected {want} ({steps} steps)"
    );
}

async fn redis_store() -> StoreConn {
    StoreConn::standalone(common::test_redis_manager().await)
}

fn redis_client() -> redis::Client {
    redis::Client::open(common::test_redis_url().as_str()).expect("redis url")
}

/// A replica's writer on the shared Redis, under the test's namespace, with
/// its run barrier answering.
async fn replica(ns: &str, wait: Duration) -> BackgroundWriter {
    let w = BackgroundWriter::new()
        .with_shadow_redis(Some(redis_store().await))
        .with_spool_namespace(ns)
        .with_run_end_wait(wait);
    w.spawn_run_barrier(redis_client());
    until("the replica answers run barriers", 30, async || {
        w.run_barrier_ready()
    })
    .await;
    w
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn steps_accepted_right_before_end_are_in_the_finalised_totals(pool: PgPool) {
    let _serial = SERIAL.lock().await;
    let t = "t-runend-local";
    let root = "r-runend-local";
    let key = seed(&pool, t).await;
    let pg = FaultProxy::start(pg_addr(&pool)).await;
    let writer_pool = pool_through(&pool, &pg).await;
    let writer = BackgroundWriter::new();
    writer.start_for_test(&writer_pool);
    let state = state_with(&pool, writer);

    // One step is in Postgres; three more were accepted (the client has
    // their answers) and wait in the writer, whose database is stalled.
    state
        .background_writer
        .write_proxy_log(writer_pool.clone(), step(t, root));
    until("the first step lands", 30, async || {
        stored_steps(&pool, t, root).await == 1
    })
    .await;
    pg.pause();
    let late: Vec<_> = (0..3).map(|_| step(t, root)).collect();
    let late_ids: Vec<String> = late.iter().map(|r| r.id.clone()).collect();
    for r in late {
        state
            .background_writer
            .write_proxy_log(writer_pool.clone(), r);
    }
    let resumer = {
        let pg = std::sync::Arc::new(pg);
        let p = pg.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(1500)).await;
            p.resume();
            pg
        })
    };

    let (status, body) = end(&state, &key, t, root).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        landed(&pool, &late_ids).await,
        3,
        "the end answered only once the steps it accounts for were written"
    );
    assert_cost(&body["total_cost_usd"], 4, "the end's answer");
    assert_eq!(body["reopened"], json!(false), "{body}");
    let (reopened, by, cost, _) = stored(&pool, t, root).await.expect("finalised");
    assert_eq!(reopened, 0, "no late step reopens the run");
    assert_eq!(by, "explicit");
    assert_cost(&json!(cost), 4, "the stored run");

    // Nothing reopens it afterwards: every step was in it.
    let _ = resumer.await.unwrap();
    brutor_gateway_core::services::run_ledger::sweep_idle_runs(&pool, 500, None).await;
    let (reopened, by, _, _) = stored(&pool, t, root).await.unwrap();
    assert_eq!((reopened, by.as_str()), (0, "explicit"));
}

async fn stored_steps(pool: &PgPool, tenant: &str, root: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM proxy_logs WHERE tenant_id = $1 AND root_task_id = $2")
        .bind(tenant)
        .bind(root)
        .fetch_one(pool)
        .await
        .unwrap()
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_end_refuses_while_accepted_steps_cannot_be_written(pool: PgPool) {
    let _serial = SERIAL.lock().await;
    let t = "t-runend-refuse";
    let root = "r-runend-refuse";
    let key = seed(&pool, t).await;
    let pg = FaultProxy::start(pg_addr(&pool)).await;
    let writer_pool = pool_through(&pool, &pg).await;
    let writer = BackgroundWriter::new().with_run_end_wait(Duration::from_millis(700));
    writer.start_for_test(&writer_pool);
    let state = state_with(&pool, writer);
    state
        .background_writer
        .write_proxy_log(writer_pool.clone(), step(t, root));
    until("the first step lands", 30, async || {
        stored_steps(&pool, t, root).await == 1
    })
    .await;
    pg.pause();
    state
        .background_writer
        .write_proxy_log(writer_pool.clone(), step(t, root));

    let (status, body) = end(&state, &key, t, root).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["error"]["code"], "run_steps_not_written", "{body}");
    assert!(body["retry_after"].is_string(), "a Retry-After: {body}");
    assert!(
        stored(&pool, t, root).await.is_none(),
        "a refused end finalises nothing"
    );

    // An end that does not touch this run is not held by it.
    let other = "r-runend-other";
    sqlx::query(
        "INSERT INTO proxy_logs (id, tenant_id, timestamp, proxy_type, end_user_session_id, \
         http_method, endpoint, success, root_task_id, resource_group_id, \
         llm_estimated_cost_usd, is_auth_event) \
         VALUES ($1, $2, now(), 'llm', 's', 'POST', '/x', true, $3, $4, $5, false)",
    )
    .bind(format!("pl-{}", ulid::Ulid::new()))
    .bind(t)
    .bind(other)
    .bind(SYS)
    .bind(STEP_COST)
    .execute(&pool)
    .await
    .unwrap();
    let (status, body) = end(&state, &key, t, other).await;
    assert_eq!(status, StatusCode::OK, "another run's end: {body}");

    pg.resume();
    // The writer places the held step when the database takes writes again
    // (on its retry interval, which a loaded machine stretches past the end's
    // wait); the end that follows finalises both steps.
    until("the held step lands", 30, async || {
        stored_steps(&pool, t, root).await == 2
    })
    .await;
    let (status, body) = end(&state, &key, t, root).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_cost(&body["total_cost_usd"], 2, "once written");
    let (reopened, by, _, _) = stored(&pool, t, root).await.unwrap();
    assert_eq!((reopened, by.as_str()), (0, "explicit"));
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_end_waits_for_the_steps_another_replica_holds(pool: PgPool) {
    let _serial = SERIAL.lock().await;
    let t = "t-runend-replicas";
    let root = "r-runend-replicas";
    let key = seed(&pool, t).await;
    let ns = common::test_redis_namespace();

    // Replica A serves the end; replica B accepted the run's last steps and
    // its database connection is stalled.
    let a = replica(&ns, Duration::from_secs(20)).await;
    a.start_for_test(&pool);
    let b = replica(&ns, Duration::from_secs(20)).await;
    let pg = FaultProxy::start(pg_addr(&pool)).await;
    let b_pool = pool_through(&pool, &pg).await;
    b.start_for_test(&b_pool);
    let state = state_with(&pool, a);

    state
        .background_writer
        .write_proxy_log(pool.clone(), step(t, root));
    until("A's step lands", 30, async || {
        stored_steps(&pool, t, root).await == 1
    })
    .await;
    pg.pause();
    let late: Vec<_> = (0..2).map(|_| step(t, root)).collect();
    let late_ids: Vec<String> = late.iter().map(|r| r.id.clone()).collect();
    for r in late {
        b.write_proxy_log(b_pool.clone(), r);
    }
    let pg = std::sync::Arc::new(pg);
    let resumer = {
        let p = pg.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(1500)).await;
            p.resume();
        })
    };

    let (status, body) = end(&state, &key, t, root).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(landed(&pool, &late_ids).await, 2);
    assert_cost(&body["total_cost_usd"], 3, "B's steps are in A's end");
    let (reopened, by, _, _) = stored(&pool, t, root).await.unwrap();
    assert_eq!((reopened, by.as_str()), (0, "explicit"));
    resumer.await.unwrap();

    // A replica that stopped leaves the barrier: no end waits for it.
    b.drain(Duration::from_secs(10)).await;
    let root2 = "r-runend-after-drain";
    state
        .background_writer
        .write_proxy_log(pool.clone(), step(t, root2));
    until("the step lands", 30, async || {
        stored_steps(&pool, t, root2).await == 1
    })
    .await;
    let started = std::time::Instant::now();
    let (status, body) = end(&state, &key, t, root2).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "a drained replica is not waited for ({:?})",
        started.elapsed()
    );
    state.background_writer.drain(Duration::from_secs(10)).await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_end_waits_for_the_steps_on_the_shared_spool(pool: PgPool) {
    let _serial = SERIAL.lock().await;
    let t = "t-runend-spool";
    let root = "r-runend-spool";
    let key = seed(&pool, t).await;
    let ns = common::test_redis_namespace();

    // Replica B's database refuses its batch: B parks it on the shared spool
    // and no longer holds it. Replica A, whose database is up, replays it.
    let b = replica(&ns, Duration::from_secs(30)).await;
    let pg = FaultProxy::start(pg_addr(&pool)).await;
    let b_pool = pool_through(&pool, &pg).await;
    b.start_for_test(&b_pool);
    let first = step(t, root);
    let first_id = first.id.clone();
    sqlx::query(
        "INSERT INTO proxy_logs (id, tenant_id, timestamp, proxy_type, end_user_session_id, \
         http_method, endpoint, success, root_task_id, resource_group_id, \
         llm_estimated_cost_usd, is_auth_event) \
         VALUES ($1, $2, now(), 'llm', 's', 'POST', '/x', true, $3, $4, $5, false)",
    )
    .bind(&first_id)
    .bind(t)
    .bind(root)
    .bind(SYS)
    .bind(STEP_COST)
    .execute(&pool)
    .await
    .unwrap();
    pg.down();
    let late: Vec<_> = (0..2).map(|_| step(t, root)).collect();
    let late_ids: Vec<String> = late.iter().map(|r| r.id.clone()).collect();
    for r in late {
        b.write_proxy_log(b_pool.clone(), r);
    }
    until("the steps are on the shared spool", 60, async || {
        b.stats().audit_spooled.load(Ordering::Relaxed) >= 2
    })
    .await;
    until("B no longer holds them", 10, async || {
        b.watermark_tracker().pending() == 0
    })
    .await;

    let a = replica(&ns, Duration::from_secs(30)).await;
    a.start_for_test(&pool);
    let state = state_with(&pool, a);
    let (status, body) = end(&state, &key, t, root).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        landed(&pool, &late_ids).await,
        2,
        "the end waited for the spooled steps to be replayed"
    );
    assert_cost(
        &body["total_cost_usd"],
        3,
        "the spooled steps are in the end",
    );
    let (reopened, by, _, _) = stored(&pool, t, root).await.unwrap();
    assert_eq!((reopened, by.as_str()), (0, "explicit"));
    b.abandon_for_test();
    state.background_writer.drain(Duration::from_secs(10)).await;
}
