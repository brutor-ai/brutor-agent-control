// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The run history's tiers, its durable record and its rebuild, on a real
//! Postgres and a real Redis:
//!
//! * a named step's row is committed before it acts, visible to another
//!   connection, `sync`, and never lowered or turned back to pending by the
//!   asynchronous writer; a row is only ever updated by its own step;
//! * a Postgres that cannot commit refuses the synchronous append within
//!   its deadline;
//! * compaction folds the oldest final events into the summaries and the
//!   judgement over the tiers equals the judgement over the whole history;
//!   a clause added after a compaction is backfilled from the durable rows;
//! * a lost hot copy is rebuilt from the durable rows with the same
//!   verdicts, without waiting when no pattern was named recently; a gap
//!   that may hold a recently named event waits, and one older than the
//!   abandon time marks the run incomplete;
//! * the published limits (lowered for the test) and the hard hot bound.

use std::collections::BTreeMap;

use brutor_gateway_core::services::run_history::{
    self, AppendPlan, Appended, Decision, FactsState, HistoryError, HistoryStore, Limit, Limits,
    NamedPattern, Phase, Provenance, ReadOutcome, RunEvent, RunHistory, RunRef, Scalar, State,
};
use brutor_gateway_core::services::run_history_durable::{
    self as durable, ASYNC, RunEventRecord, SYNC, UPSERT_SQL,
};
use brutor_gateway_core::services::run_policy::{self, CompiledPolicy, HistoryState, StepCtx};
use serde_json::json;
use sqlx::PgPool;

use super::run_policies::{
    REPORT, VERIFY, at_most_rule, compile, keys, kyc_rule, new_run, now_ms, plan_for, redis_conn,
    verified_facts,
};

fn ev(seq: u32, action: &str, decision: Decision, state: State, phase: Phase, t: i64) -> RunEvent {
    RunEvent {
        seq,
        action: action.into(),
        ai_system_id: "sys-loans".into(),
        decision,
        phase,
        state,
        provenance: Provenance::GatewayObserved,
        requested_at_ms: t,
        completed_at_ms: (decision == Decision::Allowed && state == State::Final)
            .then_some(t + 100),
        inputs: BTreeMap::new(),
        facts: BTreeMap::new(),
        facts_state: FactsState::None,
        proxy_log_id: format!("log-{seq}"),
        inputs_hmac_kid: None,
        facts_hmac_kid: None,
        final_reason: None,
        activation_ids: Vec::new(),
    }
}

pub async fn small_store(window: u32, hard: u32, max_events: u32) -> HistoryStore {
    HistoryStore::with_limits(
        brutor_gateway_core::services::cache::usage_state::store::StoreConn::standalone(
            redis_conn().await,
        ),
        Limits {
            max_events,
            window_events: window,
            hard_events: hard,
            ..Limits::published()
        },
    )
}

/// Append final events as they are (the history of a run so far), and
/// write their durable rows.
pub async fn record(store: &HistoryStore, pool: &PgPool, run: &RunRef, events: &mut [RunEvent]) {
    let epoch_key = run_policy::epoch_key(&run.tenant_id, "sys-loans");
    for e in events.iter_mut() {
        let plan = AppendPlan {
            events: vec![e.clone()],
            read_set: BTreeMap::new(),
            epoch: None,
            policy_applies: false,
        };
        match store.append(run, &epoch_key, &plan).await.unwrap() {
            Appended::Stored { first_seq, .. } => e.seq = first_seq,
            other => panic!("append {other:?}"),
        }
        e.proxy_log_id = format!("log-{}", e.seq);
        // The key version of the keyed hashes the row holds.
        let k = crate::run_policies::keys();
        e.inputs_hmac_kid = brutor_gateway_core::services::run_facts::hmac_kid(&e.inputs, &k);
        e.facts_hmac_kid = brutor_gateway_core::services::run_facts::hmac_kid(&e.facts, &k);
    }
    let rows: Vec<RunEventRecord> = events
        .iter()
        .map(|e| RunEventRecord::of(&run.tenant_id, &run.root_task_id, e, SYNC))
        .collect();
    seed_rows(pool, &rows).await;
}

/// Write the durable rows of a history recorded over time, in bulk: the
/// upsert both writers use ([`UPSERT_SQL`], `sync`), 500 rows to a
/// transaction. Not [`durable::append_sync`]: that is one step's commit
/// (its row, or the named calls of one response) under the per-step
/// deadline, [`durable::DURABLE_APPEND_TIMEOUT_MS`]. Measured with the full
/// core suite at 12 threads alongside, a one-row append's p99 is 29 ms and
/// a 16-row one's 73 ms, far inside it; 500 rows in one transaction are
/// 505 ms at p50 and 983 ms at p99 there, and went past the 2 s deadline on
/// busier machines: a seed of hundreds of steps is not one step.
pub async fn seed_rows(pool: &PgPool, rows: &[RunEventRecord]) {
    for chunk in rows.chunks(500) {
        let mut tx = pool.begin().await.expect("seed transaction");
        for r in chunk {
            durable::bind_upsert(sqlx::query(UPSERT_SQL), r, SYNC)
                .execute(&mut *tx)
                .await
                .expect("seed row");
        }
        tx.commit().await.expect("seed commit");
    }
}

/// A long history: verifications of A and B (some failing), reports.
pub fn long_history(n: u32) -> Vec<RunEvent> {
    let start = now_ms() - i64::from(n) * 1000;
    (1..=n)
        .map(|i| {
            let t = start + i64::from(i) * 1000;
            let who = if i % 3 == 0 { "B" } else { "A" };
            if i % 4 == 0 {
                let mut e = ev(
                    i,
                    VERIFY,
                    Decision::Allowed,
                    State::Final,
                    Phase::Response,
                    t,
                );
                e.facts = verified_facts(who, i % 8 != 0);
                e.facts_state = FactsState::Extracted;
                // The durable row names the key version of its hashes.
                e.facts_hmac_kid =
                    brutor_gateway_core::services::run_facts::hmac_kid(&e.facts, &keys());
                e
            } else {
                let mut e = ev(
                    i,
                    REPORT,
                    Decision::Allowed,
                    State::Final,
                    Phase::Request,
                    t,
                );
                e.inputs
                    .insert("/applicant_id".into(), Scalar::Str(who.into()));
                e
            }
        })
        .collect()
}

pub fn judge(
    policies: &[&CompiledPolicy],
    history: &RunHistory,
    who: &str,
) -> run_policy::RunVerdict {
    let k = keys();
    let args = json!({"applicant_id": who});
    let ctx = StepCtx {
        action: REPORT,
        ai_system_id: "sys-loans",
        args: Some(&args),
        now_ms: now_ms(),
        keys: &k,
        records: brutor_gateway_core::services::run_policy::RecordKeys {
            keys: &brutor_gateway_core::services::record_id::UnavailableRecordIdKeys,
            tenant_id: "default",
        },
        live: &[],
    };
    run_policy::judge_step(&ctx, history, policies, HistoryState::Ok)
}

pub async fn read(
    store: &HistoryStore,
    run: &RunRef,
    policies: &[&CompiledPolicy],
    who: &str,
) -> ReadOutcome {
    let plan = plan_for(
        policies,
        REPORT,
        &json!({"applicant_id": who}),
        crate::run_policies::NO_RECORD_KEYS,
    );
    store
        .read(
            run,
            &run_policy::epoch_key(&run.tenant_id, "sys-loans"),
            &plan,
        )
        .await
        .unwrap()
}

pub fn whole(events: &[RunEvent]) -> RunHistory {
    RunHistory {
        hot: events.to_vec(),
        ..RunHistory::default()
    }
}

pub fn comparable(
    v: &run_policy::RunVerdict,
) -> Vec<(String, &'static str, Option<&'static str>, Option<String>)> {
    v.per_policy
        .iter()
        .map(|p| {
            (
                p.policy_id.clone(),
                p.verdict.as_str(),
                p.reason.map(|r| r.as_str()),
                p.correlation_ref.clone(),
            )
        })
        .collect()
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_named_steps_row_is_durable_sync_and_never_regresses(pool: PgPool) {
    let pending = ev(
        1,
        REPORT,
        Decision::Allowed,
        State::Pending,
        Phase::Request,
        now_ms(),
    );
    let row = RunEventRecord::of("t", "r", &pending, SYNC);
    durable::append_sync(&pool, std::slice::from_ref(&row))
        .await
        .unwrap();
    // Visible to another connection once the append returned.
    let mut other = pool.acquire().await.unwrap();
    let (durability, phase): (String, String) = sqlx::query_as(
        "SELECT durability, phase FROM run_event_facts WHERE tenant_id = 't' AND seq = 1",
    )
    .fetch_one(&mut *other)
    .await
    .unwrap();
    assert_eq!((durability.as_str(), phase.as_str()), ("sync", "request"));
    // The outcome, synchronously.
    let mut done = pending.clone();
    done.state = State::Final;
    done.phase = Phase::Response;
    done.completed_at_ms = Some(now_ms());
    durable::complete_sync(&pool, &[RunEventRecord::of("t", "r", &done, SYNC)])
        .await
        .unwrap();
    // The asynchronous writer lands late with the pending decision: the row
    // stays final and sync.
    let late = RunEventRecord::of("t", "r", &pending, ASYNC);
    bind_upsert(&late).execute(&pool).await.unwrap();
    let back = durable::load_rows(&pool, "t", "r", None, 0, 10)
        .await
        .unwrap();
    assert_eq!(back.len(), 1);
    assert_eq!(
        (back[0].durability.as_str(), back[0].phase.as_str()),
        ("sync", "response")
    );
    assert_eq!(back[0].to_event().unwrap().state, State::Final);
    // Another step's row with the same seq changes nothing.
    let mut stranger = done.clone();
    stranger.proxy_log_id = "log-other".into();
    stranger.phase = Phase::Error;
    let r = bind_upsert(&RunEventRecord::of("t", "r", &stranger, ASYNC))
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(r.rows_affected(), 0);
    let back = durable::load_rows(&pool, "t", "r", None, 0, 10)
        .await
        .unwrap();
    assert_eq!(back[0].phase, "response");
    // Found by its log id (the repair of a long-pending event).
    let found = durable::rows_by_log_id(&pool, "t", "r", &pending.proxy_log_id)
        .await
        .unwrap();
    assert_eq!(found.iter().map(|r| r.seq).collect::<Vec<_>>(), [1]);
    // Of its run only.
    assert!(
        durable::rows_by_log_id(&pool, "t", "another-run", &pending.proxy_log_id)
            .await
            .unwrap()
            .is_empty()
    );
}

fn bind_upsert(
    r: &RunEventRecord,
) -> sqlx::query::Query<'_, sqlx::Postgres, sqlx::postgres::PgArguments> {
    durable::bind_upsert(sqlx::query(UPSERT_SQL), r, &r.durability)
}

#[tokio::test]
async fn a_postgres_that_cannot_commit_refuses_the_synchronous_append_in_time() {
    // Nothing listens there: the decision write fails, so the step is not
    // dispatched.
    let pool = sqlx::postgres::PgPoolOptions::new()
        .acquire_timeout(std::time::Duration::from_secs(30))
        .connect_lazy("postgresql://nobody:nothing@127.0.0.1:9/none")
        .unwrap();
    let row = RunEventRecord::of(
        "t",
        "r",
        &ev(
            1,
            REPORT,
            Decision::Allowed,
            State::Pending,
            Phase::Request,
            now_ms(),
        ),
        SYNC,
    );
    let started = std::time::Instant::now();
    let r = durable::append_sync(&pool, &[row]).await;
    assert!(r.is_err());
    assert!(
        started.elapsed()
            < std::time::Duration::from_millis(durable::DURABLE_APPEND_TIMEOUT_MS + 1000),
        "the deadline bounds the wait"
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn compaction_folds_old_events_and_the_tiers_judge_as_the_whole_history(pool: PgPool) {
    let store = small_store(64, 4096, 100_000).await;
    let run = new_run();
    let mut day = kyc_rule();
    day["within"] = json!("PT24H");
    let kyc = compile(&day, "sys-loans");
    let three = compile(&at_most_rule(3), "sys-loans");
    let pols = [&kyc, &three];
    let mut events = long_history(600);
    record(&store, &pool, &run, &mut events).await;
    let mut folded = 0;
    loop {
        let n = store
            .compact(&run, &pols, crate::common::db_now().unix_millis())
            .await
            .unwrap();
        if n == 0 {
            break;
        }
        folded += n;
    }
    assert_eq!(
        folded,
        600 - 64,
        "every final event beyond the window is folded"
    );
    for who in ["A", "B", "C"] {
        let ReadOutcome::Ready(h) = read(&store, &run, &pols, who).await else {
            panic!("ready")
        };
        assert!(h.compacted_through > 0);
        assert!(h.hot.len() <= 64);
        assert_eq!(
            comparable(&judge(&pols, &h, who)),
            comparable(&judge(&pols, &whole(&events), who)),
            "{who}"
        );
    }
    // A clause added after the compaction is behind: backfilled from the
    // durable rows, then judged as over the whole history.
    let forbids = compile(
        &json!({"id": "no-repeat", "kind": "forbids_after", "applies_to": {"action": REPORT},
        "event": {"action": REPORT, "phase": "request"},
        "correlate": {"event_input": "/applicant_id", "action_arg": "/applicant_id"},
        "within": "PT24H", "effect": "deny", "mode": "enforce"}),
        "sys-loans",
    );
    let pols3 = [&kyc, &three, &forbids];
    let ReadOutcome::Behind(behind) = read(&store, &run, &pols3, "A").await else {
        panic!("behind")
    };
    assert_eq!(behind, vec![forbids.cfp.clone()]);
    store
        .backfill(&pool, &run, &pols3, &behind, &[], now_ms())
        .await
        .unwrap();
    let ReadOutcome::Ready(h) = read(&store, &run, &pols3, "A").await else {
        panic!("ready after backfill")
    };
    assert_eq!(
        comparable(&judge(&pols3, &h, "A")),
        comparable(&judge(&pols3, &whole(&events), "A"))
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_lost_hot_copy_is_rebuilt_with_the_same_verdicts_and_no_wait(pool: PgPool) {
    let store = small_store(64, 4096, 100_000).await;
    let run = new_run();
    let kyc = compile(&kyc_rule(), "sys-loans");
    let three = compile(&at_most_rule(3), "sys-loans");
    let pols = [&kyc, &three];
    let mut events = long_history(300);
    // One step still in flight: it must stay pending after the rebuild.
    events.push(ev(
        0,
        VERIFY,
        Decision::Allowed,
        State::Pending,
        Phase::Request,
        now_ms(),
    ));
    record(&store, &pool, &run, &mut events).await;
    let mut before = Vec::new();
    for w in ["A", "B"] {
        let ReadOutcome::Ready(h) = read(&store, &run, &pols, w).await else {
            panic!("ready")
        };
        before.push(comparable(&judge(&pols, &h, w)));
    }
    // Redis loses the run.
    let mut r = redis_conn().await;
    let keys: Vec<String> = redis::cmd("KEYS")
        .arg(format!("{}*", run.prefix()))
        .query_async(&mut r)
        .await
        .unwrap();
    let _: () = redis::cmd("DEL")
        .arg(keys)
        .query_async(&mut r)
        .await
        .unwrap();
    assert!(matches!(
        read(&store, &run, &pols, "A").await,
        ReadOutcome::Absent(_)
    ));
    // Named long ago: no wait.
    let named = vec![
        NamedPattern {
            pattern: REPORT.into(),
            named_at_ms: now_ms() - 3_600_000,
        },
        NamedPattern {
            pattern: VERIFY.into(),
            named_at_ms: now_ms() - 3_600_000,
        },
    ];
    store
        .rebuild(&pool, &run, &pols, &named, now_ms())
        .await
        .unwrap();
    for (i, w) in ["A", "B"].iter().enumerate() {
        let ReadOutcome::Ready(h) = read(&store, &run, &pols, w).await else {
            panic!("ready")
        };
        assert_eq!(comparable(&judge(&pols, &h, w)), before[i], "{w}");
        assert!(
            h.hot.iter().any(|e| e.is_pending()),
            "the in-flight step stays pending"
        );
    }
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_gap_that_may_hold_a_recently_named_event_waits_then_marks_the_run_incomplete(
    pool: PgPool,
) {
    let store = small_store(64, 4096, 100_000).await;
    let run = new_run();
    let kyc = compile(&kyc_rule(), "sys-loans");
    let pols = [&kyc];
    let t0 = now_ms() - 60_000;
    // Rows 1 and 3 are durable; row 2 is still in another replica's spool.
    for (seq, t) in [(1u32, t0), (3, t0 + 20_000)] {
        let e = ev(
            seq,
            REPORT,
            Decision::Refused,
            State::Final,
            Phase::Error,
            t,
        );
        durable::append_sync(
            &pool,
            &[RunEventRecord::of(
                &run.tenant_id,
                &run.root_task_id,
                &e,
                SYNC,
            )],
        )
        .await
        .unwrap();
    }
    // The verification pattern was named 10 s before row 1: the missing row
    // may be a verification written asynchronously.
    let named = vec![NamedPattern {
        pattern: VERIFY.into(),
        named_at_ms: t0 - 10_000,
    }];
    let r = store.rebuild(&pool, &run, &pols, &named, now_ms()).await;
    assert_eq!(r, Err(HistoryError::Rebuilding { lost_row: true }));
    // Named long before: harmless, no wait.
    let old = vec![NamedPattern {
        pattern: VERIFY.into(),
        named_at_ms: t0 - 3_600_000,
    }];
    store
        .rebuild(&pool, &run, &pols, &old, now_ms())
        .await
        .unwrap();
    // Long after the abandon time the row is lost: the run is incomplete.
    let mut redis = redis_conn().await;
    let _: () = redis::cmd("DEL")
        .arg(run.meta_key())
        .query_async(&mut redis)
        .await
        .unwrap();
    let later = now_ms() + (run_history::GAP_ABANDON_SECS + 60) * 1000;
    let r = store.rebuild(&pool, &run, &pols, &named, later).await;
    assert_eq!(r, Err(HistoryError::Incomplete));
    let ReadOutcome::Ready(h) = read(&store, &run, &pols, "A").await else {
        panic!("ready")
    };
    assert!(h.incomplete);
    // A run with no durable row at all and a pattern named a moment ago: a
    // row of it may still be on its way, so the rebuild waits.
    let empty = new_run();
    let fresh = vec![NamedPattern {
        pattern: VERIFY.into(),
        named_at_ms: now_ms() - 5_000,
    }];
    assert_eq!(
        store.rebuild(&pool, &empty, &pols, &fresh, now_ms()).await,
        Err(HistoryError::Rebuilding { lost_row: true })
    );
    store
        .rebuild(&pool, &empty, &pols, &old, now_ms())
        .await
        .unwrap();
}

#[tokio::test]
async fn the_published_limits_and_the_hard_bound() {
    let store = small_store(1024, 4096, 50).await;
    let run = new_run();
    let epoch_key = run_policy::epoch_key(&run.tenant_id, "sys-loans");
    let mut raised = Vec::new();
    for i in 1..=50u32 {
        let plan = AppendPlan {
            events: vec![ev(
                0,
                REPORT,
                Decision::Refused,
                State::Final,
                Phase::Error,
                now_ms(),
            )],
            read_set: BTreeMap::new(),
            epoch: None,
            policy_applies: true,
        };
        match store.append(&run, &epoch_key, &plan).await.unwrap() {
            Appended::Stored {
                first_seq, raise, ..
            } => {
                assert_eq!(first_seq, i);
                raised.extend(raise.map(|r| (i, r)));
            }
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(
        raised,
        vec![(40, 80)],
        "80 % of 50 events raises the alert once"
    );
    let plan = AppendPlan {
        events: vec![ev(
            0,
            REPORT,
            Decision::Refused,
            State::Final,
            Phase::Error,
            now_ms(),
        )],
        read_set: BTreeMap::new(),
        epoch: None,
        policy_applies: true,
    };
    assert_eq!(
        store.append(&run, &epoch_key, &plan).await.unwrap(),
        Appended::Limit {
            limit: Limit::Events,
            raise: Some(100)
        }
    );
    assert_eq!(
        store.append(&run, &epoch_key, &plan).await.unwrap(),
        Appended::Limit {
            limit: Limit::Events,
            raise: None
        },
        "raised once"
    );
    // The hard hot bound while compaction is behind.
    let store = small_store(4, 8, 100_000).await;
    let run = new_run();
    for _ in 0..8 {
        assert!(matches!(
            store.append(&run, &epoch_key, &plan).await.unwrap(),
            Appended::Stored { .. }
        ));
    }
    assert_eq!(
        store.append(&run, &epoch_key, &plan).await.unwrap(),
        Appended::Backlog
    );
    let kyc = compile(&kyc_rule(), "sys-loans");
    assert!(
        store
            .compact(&run, &[&kyc], crate::common::db_now().unix_millis())
            .await
            .unwrap()
            > 0
    );
    assert!(matches!(
        store.append(&run, &epoch_key, &plan).await.unwrap(),
        Appended::Stored { .. }
    ));
}

#[tokio::test]
async fn a_list_shorter_than_its_count_is_not_read_as_a_history() {
    let store = small_store(1024, 4096, 100_000).await;
    let run = new_run();
    let epoch_key = run_policy::epoch_key(&run.tenant_id, "sys-loans");
    let three = compile(&at_most_rule(1), "sys-loans");
    let plan = AppendPlan {
        events: vec![ev(
            0,
            REPORT,
            Decision::Allowed,
            State::Pending,
            Phase::Request,
            now_ms(),
        )],
        read_set: BTreeMap::new(),
        epoch: None,
        policy_applies: true,
    };
    assert!(matches!(
        store.append(&run, &epoch_key, &plan).await.unwrap(),
        Appended::Stored { .. }
    ));
    // An evicted list: the run still has its meta, the list is gone.
    let mut r = redis_conn().await;
    let _: () = redis::cmd("DEL")
        .arg(format!(
            "{}a:{}",
            run.prefix(),
            run_history::action_key(REPORT)
        ))
        .query_async(&mut r)
        .await
        .unwrap();
    assert!(
        matches!(
            read(&store, &run, &[&three], "A").await,
            ReadOutcome::Absent(_)
        ),
        "rebuilt, never judged as empty"
    );
}

/// A rebuild's one read of a run's rows (`load_events`: the maps as text,
/// read straight into scalars) is the rows' events as `load_rows` and
/// `to_event` read them: every state, decision, provenance, map and kid.
#[sqlx::test(migrations = "tests/migrations")]
async fn the_rebuild_read_is_the_rows_events_as_each_row_reads(pool: PgPool) {
    let run = new_run();
    crate::common::seed_tenant(&pool, &run.tenant_id).await;
    let k = keys();
    let t = crate::common::db_now().unix_millis();
    let mut events = [
        ev(
            1,
            VERIFY,
            Decision::Allowed,
            State::Final,
            Phase::Response,
            t,
        ),
        ev(
            2,
            REPORT,
            Decision::Allowed,
            State::Pending,
            Phase::Request,
            t + 1,
        ),
        ev(
            3,
            REPORT,
            Decision::Refused,
            State::Final,
            Phase::Error,
            t + 2,
        ),
        ev(
            4,
            "model:transfer",
            Decision::Allowed,
            State::Final,
            Phase::Request,
            t + 3,
        ),
        ev(
            5,
            VERIFY,
            Decision::Held,
            State::Final,
            Phase::Request,
            t + 4,
        ),
        ev(
            6,
            "a2a:partner",
            Decision::Allowed,
            State::Final,
            Phase::Error,
            t + 5,
        ),
    ];
    events[0].facts = verified_facts("ada", true);
    events[0].facts_state = FactsState::Extracted;
    events[0].facts_hmac_kid =
        brutor_gateway_core::services::run_facts::hmac_kid(&events[0].facts, &k);
    let mut inputs = BTreeMap::new();
    inputs.insert(
        "/who".to_string(),
        k.seal(&Scalar::Str("ada".into())).unwrap(),
    );
    inputs.insert("/n".to_string(), Scalar::Int(7));
    inputs.insert("/x".to_string(), Scalar::Num(1.5));
    inputs.insert("/ok".to_string(), Scalar::Bool(true));
    inputs.insert("/at".to_string(), Scalar::Time(t));
    inputs.insert("/s".to_string(), Scalar::Str("é \"q\" \n".into()));
    events[1].inputs_hmac_kid = brutor_gateway_core::services::run_facts::hmac_kid(&inputs, &k);
    events[1].inputs = inputs;
    events[5].final_reason =
        Some(brutor_gateway_core::services::run_history::FinalReason::A2aPendingTimeout);
    let rows: Vec<RunEventRecord> = events
        .iter()
        .map(|e| RunEventRecord::of(&run.tenant_id, &run.root_task_id, e, SYNC))
        .collect();
    durable::append_sync(&pool, &rows).await.expect("the rows");
    let by_rows: Vec<RunEvent> = durable::load_rows(
        &pool,
        &run.tenant_id,
        &run.root_task_id,
        None,
        0,
        u32::MAX >> 1,
    )
    .await
    .unwrap()
    .iter()
    .map(|r| r.to_event().unwrap())
    .collect();
    let by_events = durable::load_events(&pool, &run.tenant_id, &run.root_task_id)
        .await
        .unwrap();
    assert_eq!(by_events.len(), 6);
    for ((seq, decided_ms, e), r) in by_events.iter().zip(&by_rows) {
        assert_eq!(e, r, "seq {seq}");
        assert_eq!(*seq as u32, r.seq);
        assert_eq!(*decided_ms, r.requested_at_ms);
    }
}
