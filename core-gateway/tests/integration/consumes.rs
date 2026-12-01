// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! A delegate's outcome as a run event, against a real Redis (two
//! replicas) and a real Postgres: an outbound delegation appends its step
//! and its delegate event in one script (seqs `s` and `s + 1`), the outcome
//! finalises both in one script before the reply, and a `consumes` policy
//! judges the commit that relies on it.
//!
//! * a consuming call 1 ms after the reply, on the other replica, passes;
//! * while the delegation is in flight, the consumption refuses
//!   (`no_outcome`: "has not been recorded yet");
//! * when `complete` fails, the reply still returns and both events stay
//!   pending: the consumption refuses until the pending repair reads both
//!   durable rows of the step's log id and completes both; a row never
//!   written keeps it refused (fail closed);
//! * the delegate event's durable row maps back to the same event (the
//!   sealed records included).

use std::collections::BTreeMap;
use std::sync::Arc;

use brutor_gateway_core::services::record_id::{
    FixedRecordIdKeys, RecordIdKey, RecordIdKeys, seal_record,
};
use brutor_gateway_core::services::run_history::{
    AppendPlan, Appended, CompleteOutcome, Decision, DelegateOutcome, FactsState, HistoryStore,
    Outcome, Phase, Provenance, ReadOutcome, RunEvent, RunHistory, RunRef, State,
};
use brutor_gateway_core::services::run_history_durable::{self as durable, RunEventRecord};
use brutor_gateway_core::services::run_policy::{
    self, Acting, CompiledPolicy, HistoryState, Reason, RecordKeys, RunVerdict, StepCtx,
    StoredPolicy,
};
use serde_json::{Value, json};
use sqlx::PgPool;

use crate::run_policies::{Call, keys, new_run, now_ms, plan_for, step_with, store};

const SYS: &str = "sys-loans";
const CARD: &str = "brutor-demo-fraud-screener";
const DELEGATE: &str = "a2a:brutor-demo-fraud-screener";
const COMMIT: &str = "mcp:brutor-demo-applications/applications_set_recommendation";
const TENANT: &str = "default";

/// The tenant's record-id keyring: one version.
const KID: &str = "kr-000000000001";
static KEYRING: std::sync::LazyLock<FixedRecordIdKeys> = std::sync::LazyLock::new(|| {
    FixedRecordIdKeys::new(vec![RecordIdKey::new(KID, [11u8; 32]).unwrap()], KID)
});

fn records() -> RecordKeys<'static> {
    RecordKeys {
        keys: &*KEYRING,
        tenant_id: TENANT,
    }
}

fn policy() -> CompiledPolicy {
    let rule = json!({
        "id": "recommend-on-fresh-screening", "kind": "consumes",
        "applies_to": {"action": COMMIT},
        "outcome": {"dependency": "dep-loans-to-screener", "id": "screening_completed"},
        "match": {"record": {"kind": "application", "action_arg": "/application_id",
                             "version_arg": "/application_version"},
                  "ruleset": ["fc-rules@2026.11.*"]},
        "max_age_seconds": 600, "effect": "deny", "mode": "enforce",
        "message": "Screen the application again: a recommendation needs a fresh screening of this version."
    });
    let cards: BTreeMap<String, String> =
        [("dep-loans-to-screener".to_owned(), CARD.to_owned())].into();
    run_policy::compile(
        &StoredPolicy::from_rule(&rule, 1, true),
        &[],
        &[],
        SYS,
        &keys(),
        &cards,
    )
    .expect("the consumes policy compiles")
}

fn rfc3339(ms: i64) -> String {
    brutor_time::UtcDateTime::from_unix_millis(ms)
        .unwrap()
        .to_rfc3339_opts(brutor_time::SecondsFormat::Micros, true)
}

/// The sealed basis of a clear screening of `application` v14, as the
/// outbound row stores it: the record as its keyed hash only.
fn basis(application: &str, at: i64) -> Value {
    let k = KEYRING.key(TENANT, KID).unwrap();
    json!({
        "carrier": "header", "received_at": rfc3339(at),
        "records": [{"kind": "application",
                     "id_hmac": seal_record(&k, TENANT, "application", application).as_str(),
                     "version": "14"}],
        "as_of": rfc3339(at - 1_000), "ruleset": "fc-rules@2026.11.3",
        "expires_effective": rfc3339(at + 900_000)
    })
}

fn screened(basis: &Value) -> DelegateOutcome<'_> {
    DelegateOutcome {
        outcome_id: Some("screening_completed.clear"),
        outcome_conformance: "declared",
        basis_conformance: Some("ok"),
        basis: Some(basis),
        dependency_id: "dep-loans-to-screener",
        delegate_system_id: "sys-fraud-screener",
    }
}

/// The outbound step of a delegation, decided at `at`.
fn delegation_step(at: i64) -> RunEvent {
    RunEvent {
        seq: 0,
        action: DELEGATE.into(),
        ai_system_id: SYS.into(),
        decision: Decision::Allowed,
        phase: Phase::Request,
        state: State::Pending,
        provenance: Provenance::GatewayObserved,
        requested_at_ms: at,
        completed_at_ms: None,
        inputs: BTreeMap::new(),
        facts: BTreeMap::new(),
        facts_state: FactsState::None,
        inputs_hmac_kid: None,
        facts_hmac_kid: None,
        final_reason: None,
        proxy_log_id: format!("log-{}", uuid::Uuid::new_v4().simple()),
        activation_ids: Vec::new(),
    }
}

/// Append a delegation's step and its delegate event in one script; their
/// handles, step first.
async fn delegate(
    store: &HistoryStore,
    run: &RunRef,
    at: i64,
) -> (
    brutor_gateway_core::services::run_history::StepEvent,
    brutor_gateway_core::services::run_history::StepEvent,
) {
    let plan = AppendPlan::outbound(delegation_step(at), BTreeMap::new(), None, true);
    let epoch = run_policy::epoch_key(&run.tenant_id, SYS);
    let first = match store.append(run, &epoch, &plan).await.unwrap() {
        Appended::Stored { first_seq, .. } => first_seq,
        other => panic!("append: {other:?}"),
    };
    let mut handles = plan.stored(run, first, false);
    let placeholder = handles.pop().unwrap();
    let step = handles.pop().unwrap();
    assert_eq!(
        placeholder.event().seq,
        step.event().seq + 1,
        "seqs s and s + 1"
    );
    (step, placeholder)
}

fn args(application: &str) -> Value {
    json!({"application_id": application, "application_version": "14", "recommendation": "approve"})
}

/// The judgement of a commit of `application` against the hot copy of
/// `store`, at `now`.
async fn judge(store: &HistoryStore, run: &RunRef, application: &str, now: i64) -> RunVerdict {
    let pol = policy();
    let a = args(application);
    let plan = plan_for(&[&pol], COMMIT, &a, records());
    let epoch = run_policy::epoch_key(&run.tenant_id, SYS);
    let history = match store.read(run, &epoch, &plan).await.unwrap() {
        ReadOutcome::Ready(h) | ReadOutcome::Absent(h) => h,
        other => panic!("read: {other:?}"),
    };
    let k = keys();
    let ctx = StepCtx {
        action: COMMIT,
        ai_system_id: SYS,
        args: Some(&a),
        now_ms: now,
        keys: &k,
        records: records(),
        live: &[],
    };
    run_policy::judge_step(&ctx, &history, &[&pol], HistoryState::Ok)
}

fn reason(v: &RunVerdict) -> Option<Reason> {
    v.per_policy[0].reason
}

fn response() -> Outcome {
    crate::run_policies::response()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_consuming_call_1_ms_after_the_reply_on_the_other_replica_passes() {
    let replicas = [Arc::new(store().await), Arc::new(store().await)];
    for i in 0..10 {
        let run = new_run();
        let application = format!("APP-{i}");
        let at = now_ms();
        let (step, placeholder) = delegate(&replicas[0], &run, at).await;
        // In flight: the consumption on the other replica refuses.
        let v = judge(&replicas[1], &run, &application, now_ms()).await;
        assert_eq!(reason(&v), Some(Reason::NoOutcome));
        assert!(
            v.per_policy[0]
                .clause
                .as_deref()
                .is_some_and(|c| c.contains("has not been recorded yet")),
            "{:?}",
            v.per_policy[0].clause
        );
        // The outcome: both events finalised in one script, before the reply.
        let b = basis(&application, at);
        let done = now_ms();
        let finished_step = step.finished(&response(), none_extracted(), None, done);
        let finished = placeholder
            .delegate_outcome(&screened(&b), done)
            .expect("the placeholder's handle");
        assert_eq!(
            replicas[0]
                .complete_all(vec![(step, finished_step), (placeholder, finished)])
                .await
                .unwrap(),
            [CompleteOutcome::Completed, CompleteOutcome::Completed]
        );
        // The caller has the reply; 1 ms later, on the other replica.
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        let (acting, _) = step_with(
            &replicas[1],
            &run,
            &[&policy()],
            SYS,
            Call {
                action: COMMIT,
                args: args(&application),
                outcome: None,
            },
            records(),
        )
        .await;
        assert_eq!(acting, Acting::Pass, "the outcome is seen on every replica");
        // Another record is not this outcome's.
        let other = judge(&replicas[1], &run, "APP-OTHER", now_ms()).await;
        assert_eq!(reason(&other), Some(Reason::RecordMismatch));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_later_delegation_still_in_flight_invalidates_an_earlier_outcome() {
    let store = store().await;
    let run = new_run();
    let at = now_ms();
    let (step, placeholder) = delegate(&store, &run, at).await;
    let b = basis("APP-1", at);
    let done = now_ms();
    let fs = step.finished(&response(), none_extracted(), None, done);
    let fp = placeholder.delegate_outcome(&screened(&b), done).unwrap();
    store
        .complete_all(vec![(step, fs), (placeholder, fp)])
        .await
        .unwrap();
    assert_eq!(reason(&judge(&store, &run, "APP-1", now_ms()).await), None);
    // A re-screening goes out: latest wins, and it is not recorded yet.
    let (again, again_placeholder) = delegate(&store, &run, now_ms()).await;
    assert_eq!(
        reason(&judge(&store, &run, "APP-1", now_ms()).await),
        Some(Reason::NoOutcome)
    );
    let _ = again.park();
    let _ = again_placeholder.park();
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_schema_refuses_a_records_fact_on_any_other_event(pool: PgPool) {
    let run = new_run();
    let b = basis("APP-1", now_ms());
    let (facts, _) = screened(&b).facts();
    let mut observed = delegation_step(now_ms());
    observed.seq = 1;
    observed.state = State::Final;
    observed.phase = Phase::Response;
    observed.completed_at_ms = Some(now_ms());
    observed.facts = facts;
    observed.facts_state = FactsState::Extracted;
    // A gateway-observed step with a records list: refused.
    assert!(
        durable::append_sync(
            &pool,
            &[RunEventRecord::of(
                &run.tenant_id,
                &run.root_task_id,
                &observed,
                "sync"
            )]
        )
        .await
        .is_err()
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_failed_complete_leaves_both_pending_until_the_repair_reads_both_rows(pool: PgPool) {
    let store = store().await;
    let run = new_run();
    let at = now_ms();
    let (step, placeholder) = delegate(&store, &run, at).await;
    let b = basis("APP-9", at);
    let done = now_ms();
    let fs = step.finished(&response(), none_extracted(), None, done);
    let fp = placeholder.delegate_outcome(&screened(&b), done).unwrap();
    // The background writer wrote both rows of the step's log id (final);
    // the hot copy's `complete` failed: both events are still pending there.
    durable::append_sync(
        &pool,
        &[
            RunEventRecord::of(&run.tenant_id, &run.root_task_id, &fs, "async"),
            RunEventRecord::of(&run.tenant_id, &run.root_task_id, &fp, "async"),
        ],
    )
    .await
    .unwrap();
    let rows = durable::rows_by_log_id(&pool, &run.tenant_id, &run.root_task_id, &fs.proxy_log_id)
        .await
        .unwrap();
    assert_eq!(rows.len(), 2, "every row of the log id");
    // The durable delegate event is the event itself, sealed records included.
    assert_eq!(rows[1].to_event().unwrap(), fp);
    let v = judge(&store, &run, "APP-9", now_ms()).await;
    assert_eq!(
        reason(&v),
        Some(Reason::NoOutcome),
        "refused until repaired"
    );
    // Not yet due: nothing is repaired.
    let mut history = RunHistory {
        hot: vec![step.event().clone(), placeholder.event().clone()],
        ..Default::default()
    };
    assert_eq!(
        store
            .repair_pending(&pool, &run, &mut history, now_ms())
            .await,
        0
    );
    // Due (120 s after the decision): both completed from their rows.
    let later = at + run_history_repair_after();
    assert_eq!(
        store.repair_pending(&pool, &run, &mut history, later).await,
        2
    );
    assert_eq!(reason(&judge(&store, &run, "APP-9", now_ms()).await), None);
    // Repairing again changes nothing.
    assert_eq!(
        store.repair_pending(&pool, &run, &mut history, later).await,
        0
    );
    let _ = step.park();
    let _ = placeholder.park();
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_delegation_whose_rows_were_never_written_stays_refused(pool: PgPool) {
    let store = store().await;
    let run = new_run();
    let at = now_ms();
    let (step, placeholder) = delegate(&store, &run, at).await;
    let mut history = RunHistory {
        hot: vec![step.event().clone(), placeholder.event().clone()],
        ..Default::default()
    };
    assert_eq!(
        store
            .repair_pending(&pool, &run, &mut history, at + run_history_repair_after())
            .await,
        0
    );
    assert_eq!(
        reason(&judge(&store, &run, "APP-1", now_ms()).await),
        Some(Reason::NoOutcome),
        "fail closed: the caller never received an outcome"
    );
    let _ = step.park();
    let _ = placeholder.park();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unreported_delegation_is_final_and_matches_no_consumption() {
    let store = store().await;
    let run = new_run();
    let at = now_ms();
    let (step, placeholder) = delegate(&store, &run, at).await;
    let nothing = DelegateOutcome {
        outcome_id: None,
        outcome_conformance: "unreported",
        basis_conformance: None,
        basis: None,
        dependency_id: "dep-loans-to-screener",
        delegate_system_id: "sys-fraud-screener",
    };
    let done = now_ms();
    let fs = step.finished(&response(), none_extracted(), None, done);
    let fp = placeholder.delegate_outcome(&nothing, done).unwrap();
    assert_eq!(fp.state, State::Final);
    assert_eq!(fp.phase, Phase::Response);
    assert_eq!(fp.facts_state, FactsState::None);
    store
        .complete_all(vec![(step, fs), (placeholder, fp)])
        .await
        .unwrap();
    let v = judge(&store, &run, "APP-1", now_ms()).await;
    assert_eq!(reason(&v), Some(Reason::NoOutcome));
    assert!(
        v.per_policy[0]
            .clause
            .as_deref()
            .is_some_and(|c| c.starts_with("no screening_completed from")),
        "{:?}",
        v.per_policy[0].clause
    );
}

#[tokio::test]
async fn an_outcome_is_written_only_for_its_own_event() {
    let store = store().await;
    let run = new_run();
    let (step, placeholder) = delegate(&store, &run, now_ms()).await;
    let b = basis("APP-1", now_ms());
    // The step's own handle gives no delegate event.
    assert!(step.delegate_outcome(&screened(&b), now_ms()).is_none());
    // The placeholder's outcome given for the step is refused.
    let fp = placeholder
        .delegate_outcome(&screened(&b), now_ms())
        .unwrap();
    assert!(store.complete_all(vec![(step, fp)]).await.is_err());
    let _ = placeholder.park();
}

/// When a pending event is due for repair, in ms after its decision.
fn run_history_repair_after() -> i64 {
    brutor_gateway_core::services::run_history::PENDING_REPAIR_SECS * 1000
}

/// No facts extracted (a delegation that reported nothing).
fn none_extracted() -> brutor_gateway_core::services::run_facts::Extracted {
    brutor_gateway_core::services::run_facts::Extracted {
        facts: BTreeMap::new(),
        state: FactsState::None,
    }
}

/// What `tracing` writes while a test's subscriber is set.
#[derive(Clone, Default)]
struct Logs(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Logs {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("log buffer").extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Logs {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().expect("log buffer")).into_owned()
    }
}

/// A sent step, armed as the outbound route arms it.
fn armed(
    step: brutor_gateway_core::services::run_history::StepEvent,
    state: &brutor_gateway_core::services::SharedState,
) -> brutor_gateway_core::services::run_history::StepEvent {
    use brutor_gateway_core::services::run_history::OutcomeCtx;
    use brutor_gateway_core::services::run_policy::CompiledSet;
    let k = keys();
    let set = CompiledSet::compile(
        "default",
        SYS,
        &[],
        Vec::new(),
        Vec::new(),
        &[],
        &k,
        &BTreeMap::new(),
        0,
    );
    let mut step = step.with_ctx(
        OutcomeCtx {
            set: Arc::new(set),
            keys: k,
        },
        state,
    );
    step.mark_sent();
    step
}

/// An outbound delegation's step and its delegate event, completed in one
/// script, are answered: the step is not reported as left without its
/// outcome (warned "it stays pending" and counted unanswered) once its
/// outcome is written. A sent step dropped unanswered still is.
#[tokio::test(flavor = "current_thread")]
async fn a_step_completed_with_its_delegate_event_is_not_reported_unanswered() {
    const UNANSWERED: &str = "a dispatched step's event was left without its outcome";
    let logs = Logs::default();
    let writer = logs.clone();
    let _guard = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish(),
    );
    let state: brutor_gateway_core::services::SharedState =
        Arc::new(brutor_gateway_core::services::cache::invalidation_rig::bare_state());
    let store = store().await;

    // The plant: a sent step dropped without its outcome is reported.
    let run = new_run();
    let (step, _placeholder) = delegate(&store, &run, now_ms()).await;
    drop(armed(step, &state));
    assert!(logs.text().contains(UNANSWERED), "{}", logs.text());

    let logs = Logs::default();
    let writer = logs.clone();
    let _guard = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish(),
    );
    let run = new_run();
    let at = now_ms();
    let (step, placeholder) = delegate(&store, &run, at).await;
    let step = armed(step, &state);
    let b = basis("APP-1", at);
    let done = now_ms();
    let fs = step.finished(&response(), none_extracted(), None, done);
    let fp = placeholder.delegate_outcome(&screened(&b), done).unwrap();
    assert_eq!(
        store
            .complete_all(vec![(step, fs), (placeholder, fp)])
            .await
            .unwrap(),
        [CompleteOutcome::Completed, CompleteOutcome::Completed]
    );
    assert!(!logs.text().contains(UNANSWERED), "{}", logs.text());
}
