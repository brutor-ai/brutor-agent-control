// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The A2A pending timeout against a real Redis and Postgres: a parked
//! step's deadline is its AI System's timeout as set when the sweep looks,
//! so changing the setting moves parked deadlines both ways; a terminal
//! message and the sweep never both finish one event; a sweep that stops
//! mid-finish leaves its claim to the next one.

use brutor_gateway_core::services::run_facts::Relayed;
use brutor_gateway_core::services::run_history::{
    self, Answer, AppendPlan, Appended, Decision, HistoryStore, PARK_CLAIM_LEASE_MS, Phase,
    ReadOutcome, ReadPlan, Reply, RunRef, State, StepEvent, Surface,
};
use serde_json::json;
use sqlx::PgPool;

use crate::run_policies::{decided, new_run, redis_conn, seed_system, store};

const AGENT: &str = "a2a:partner-agent";

fn state(
    pool: &PgPool,
    redis: redis::aio::ConnectionManager,
) -> brutor_gateway_core::services::SharedState {
    crate::oauth_routes::state_with_redis(pool, redis)
}

async fn set_timeout(pool: &PgPool, tenant: &str, sys: &str, secs: Option<i32>) {
    sqlx::query(
        "UPDATE resource_groups SET a2a_pending_timeout_seconds = $3 WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant)
    .bind(sys)
    .bind(secs)
    .execute(pool)
    .await
    .expect("set the A2A pending timeout");
}

/// A dispatched A2A step of `sys` decided at `requested_ms`, appended to
/// `run`'s history.
async fn dispatched(store: &HistoryStore, run: &RunRef, sys: &str, requested_ms: i64) -> StepEvent {
    let mut e = decided(AGENT, sys, Decision::Allowed, Default::default());
    e.requested_at_ms = requested_ms;
    let plan = AppendPlan {
        events: vec![e],
        read_set: Default::default(),
        epoch: None,
        policy_applies: false,
    };
    let epoch_key = brutor_gateway_core::services::run_policy::epoch_key(&run.tenant_id, sys);
    match store.append(run, &epoch_key, &plan).await.expect("append") {
        Appended::Stored { first_seq, .. } => plan.stored(run, first_seq, false).remove(0),
        other => panic!("append: {other:?}"),
    }
}

/// Park `step` under `task` (its reply said the task is still working).
async fn park(state: &brutor_gateway_core::services::SharedState, step: StepEvent, task: &str) {
    let working = json!({"result": {"id": task, "status": {"state": "working"}}});
    let record = run_history::complete(
        state,
        step,
        Answer {
            surface: Surface::A2a,
            replies: &[Reply::A2aMessage(&working)],
            source: None,
            result: Relayed::Json(&working),
            task_id: Some(task),
        },
    )
    .await;
    assert_eq!(
        record.phase, "request",
        "a working task's step stays pending"
    );
}

/// The run's one event as the hot copy holds it.
async fn hot_event(store: &HistoryStore, run: &RunRef, sys: &str) -> run_history::RunEvent {
    let plan = ReadPlan {
        actions: vec![AGENT.to_owned()],
        clauses: Vec::new(),
    };
    let epoch_key = brutor_gateway_core::services::run_policy::epoch_key(&run.tenant_id, sys);
    match store.read(run, &epoch_key, &plan).await.expect("read") {
        ReadOutcome::Ready(h) => h.hot.last().cloned().expect("the event"),
        other => panic!("read: {other:?}"),
    }
}

async fn durable_row(
    pool: &PgPool,
    run: &RunRef,
) -> Option<(String, Option<String>, Option<brutor_time::UtcDateTime>)> {
    sqlx::query_as(
        "SELECT phase, final_reason, occurred_at FROM run_event_facts WHERE tenant_id = $1 AND root_task_id = $2",
    )
    .bind(&run.tenant_id)
    .bind(&run.root_task_id)
    .fetch_optional(pool)
    .await
    .expect("durable row")
}

async fn world(
    pool: &PgPool,
) -> (
    brutor_gateway_core::services::SharedState,
    HistoryStore,
    RunRef,
    String,
) {
    let run = new_run();
    let sys = format!("sys-{}", uuid::Uuid::new_v4().simple());
    seed_system(pool, &run.tenant_id, &sys).await;
    (state(pool, redis_conn().await), store().await, run, sys)
}

#[sqlx::test(migrations = "tests/migrations")]
async fn a_shortened_timeout_expires_a_step_parked_under_the_longer_one(pool: PgPool) {
    let (state, store, run, sys) = world(&pool).await;
    let t0 = 1_900_000_000_000_i64;
    park(
        &state,
        dispatched(&store, &run, &sys, t0).await,
        "task-short",
    )
    .await;
    // Parked under the default hour: 61 s later it still waits.
    assert_eq!(
        run_history::sweep_parked_system(&state, &run.tenant_id, &sys, t0 + 61_000).await,
        0
    );
    assert!(hot_event(&store, &run, &sys).await.is_pending());
    // Shortened to a minute: the same instant is now past its deadline.
    set_timeout(&pool, &run.tenant_id, &sys, Some(60)).await;
    assert_eq!(
        run_history::sweep_parked_system(&state, &run.tenant_id, &sys, t0 + 61_000).await,
        1
    );
    let e = hot_event(&store, &run, &sys).await;
    assert_eq!((e.state, e.phase), (State::Final, Phase::Error));
    assert_eq!(
        e.completed_at_ms,
        Some(t0 + 60_000),
        "completed at the deadline, not when noticed"
    );
    // The reason is the durable row's (the hot encoding carries none).
    let (phase, reason, _) = durable_row(&pool, &run).await.expect("its durable row");
    assert_eq!(
        (phase.as_str(), reason.as_deref()),
        ("error", Some("a2a_pending_timeout"))
    );
    // Finished once: a terminal message now finds nothing parked.
    let done = json!({"result": {"id": "task-short", "status": {"state": "completed"}}});
    assert!(
        run_history::resume_parked(&state, &run.tenant_id, "task-short", &done, None)
            .await
            .is_none()
    );
}

#[sqlx::test(migrations = "tests/migrations")]
async fn a_lengthened_timeout_keeps_a_step_parked_under_its_task(pool: PgPool) {
    let (state, store, run, sys) = world(&pool).await;
    set_timeout(&pool, &run.tenant_id, &sys, Some(60)).await;
    let t0 = 1_900_000_000_000_i64;
    park(
        &state,
        dispatched(&store, &run, &sys, t0).await,
        "task-long",
    )
    .await;
    // Lengthened to two hours before the minute passed.
    set_timeout(&pool, &run.tenant_id, &sys, Some(7_200)).await;
    assert_eq!(
        run_history::sweep_parked_system(&state, &run.tenant_id, &sys, t0 + 3_600_000).await,
        0
    );
    assert!(hot_event(&store, &run, &sys).await.is_pending());
    // Its task's terminal message still finds it, under the task.
    let done = json!({"result": {"id": "task-long", "status": {"state": "completed"}}});
    let record = run_history::resume_parked(&state, &run.tenant_id, "task-long", &done, None)
        .await
        .expect("the parked step completes with its task");
    assert_eq!(record.phase, "response");
    let e = hot_event(&store, &run, &sys).await;
    assert_eq!((e.state, e.phase), (State::Final, Phase::Response));
    // And no later sweep touches it.
    assert_eq!(
        run_history::sweep_parked_system(&state, &run.tenant_id, &sys, t0 + 8_000_000).await,
        0
    );
    assert_eq!(hot_event(&store, &run, &sys).await.phase, Phase::Response);
}

#[sqlx::test(migrations = "tests/migrations")]
async fn a_terminal_message_after_the_sweep_claimed_the_step_finds_it_taken(pool: PgPool) {
    let (state, store, run, sys) = world(&pool).await;
    set_timeout(&pool, &run.tenant_id, &sys, Some(60)).await;
    let t0 = 1_900_000_000_000_i64;
    park(
        &state,
        dispatched(&store, &run, &sys, t0).await,
        "task-race",
    )
    .await;
    // Many sweeps and a terminal message at once: the event is finished
    // exactly once, by one of them.
    let done = json!({"result": {"id": "task-race", "status": {"state": "completed"}}});
    let sweeps =
        (0..8).map(|_| run_history::sweep_parked_system(&state, &run.tenant_id, &sys, t0 + 61_000));
    let (swept, resumed) = tokio::join!(
        futures::future::join_all(sweeps),
        run_history::resume_parked(&state, &run.tenant_id, "task-race", &done, None)
    );
    let swept: usize = swept.into_iter().sum();
    assert_eq!(swept + usize::from(resumed.is_some()), 1, "one finisher");
    if let Some(record) = resumed {
        // The record rides the relaying step's row: the writer upserts it.
        brutor_gateway_core::services::run_history_durable::upsert_async(&pool, &record)
            .await
            .expect("the writer's upsert");
    }
    let e = hot_event(&store, &run, &sys).await;
    assert_eq!(e.state, State::Final);
    let (phase, _, _) = durable_row(&pool, &run).await.expect("its durable row");
    let hot_phase = if e.phase == Phase::Response {
        "response"
    } else {
        "error"
    };
    assert_eq!(phase, hot_phase, "the hot copy and the durable row agree");
}

#[sqlx::test(migrations = "tests/migrations")]
async fn a_claim_left_by_a_stopped_sweep_is_finished_by_the_next(pool: PgPool) {
    let (state, store, run, sys) = world(&pool).await;
    set_timeout(&pool, &run.tenant_id, &sys, Some(60)).await;
    let t0 = 1_900_000_000_000_i64;
    park(
        &state,
        dispatched(&store, &run, &sys, t0).await,
        "task-lapsed",
    )
    .await;
    // A sweep that claimed the step and stopped before finishing it.
    let mut redis = redis_conn().await;
    let member = format!("{}\ntask-lapsed", run.tenant_id);
    let _: i64 = redis::cmd("ZADD")
        .arg("brutor:runhist:park:inflight")
        .arg(t0 + 61_000 + PARK_CLAIM_LEASE_MS)
        .arg(&member)
        .query_async(&mut redis)
        .await
        .unwrap();
    let _: i64 = redis::cmd("ZREM")
        .arg(format!("brutor:runhist:park:q:{{{}}}:{sys}", run.tenant_id))
        .arg("task-lapsed")
        .query_async(&mut redis)
        .await
        .unwrap();
    // While the claim holds, a terminal message finds the step taken.
    let done = json!({"result": {"id": "task-lapsed", "status": {"state": "completed"}}});
    assert!(
        run_history::resume_parked(&state, &run.tenant_id, "task-lapsed", &done, None)
            .await
            .is_none()
    );
    assert!(hot_event(&store, &run, &sys).await.is_pending());
    // Once it lapses, the next sweep finishes it at its deadline.
    let lapsed_at = t0 + 61_000 + PARK_CLAIM_LEASE_MS + 1;
    assert!(run_history::sweep_parked(&state, lapsed_at).await >= 1);
    let e = hot_event(&store, &run, &sys).await;
    assert_eq!(
        (e.state, e.phase, e.completed_at_ms),
        (State::Final, Phase::Error, Some(t0 + 60_000))
    );
    let score: Option<f64> = redis::cmd("ZSCORE")
        .arg("brutor:runhist:park:inflight")
        .arg(&member)
        .query_async(&mut redis)
        .await
        .unwrap();
    assert_eq!(score, None, "the claim is released");
}
