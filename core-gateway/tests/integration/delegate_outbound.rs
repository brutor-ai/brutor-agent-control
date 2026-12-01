// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! A delegate's outcome as a run event, through the real outbound A2A route,
//! a real Postgres, a real Redis and a mock delegate.
//!
//! * The outbound step of a history-keeping caller whose card resolves
//!   through a declared `shared_service` dependency appends two events in
//!   its one admission (the step, seq `s`, and its delegate event, `s + 1`)
//!   and completes both in one script before the reply: a `consumes` commit
//!   judged on ANOTHER replica right after the caller has the reply passes.
//! * A card no dependency names carries no delegate event.
//! * When the outcome write fails, the reply is still returned, both events
//!   stay pending (the commit is refused, fail closed), the writer still
//!   lands both durable rows, and the pending repair completes both from
//!   them.
//! * Every delegate case of the shared fixture survives the hot copy, the
//!   durable writer and a cold rebuild unchanged.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use serde_json::{Value, json};
use sqlx::PgPool;
use wiremock::{Mock, MockServer, Request as MockRequest, Respond, ResponseTemplate};

use brutor_gateway_core::services::SharedState;
use brutor_gateway_core::services::run_controls::{self, PolicyAsk};
use brutor_gateway_core::services::run_history::{
    self, AppendPlan, Appended, Decision, DelegateOutcome, FactsState, Phase, Provenance,
    ReadOutcome, RunEvent, RunHistory, RunRef, Scalar, State,
};
use brutor_gateway_core::services::run_history_durable::{self as durable, RunEventRecord};
use brutor_gateway_core::services::run_policy::{self, Acting, Reason, Verdict};

use crate::common;
use crate::outcome_basis::{APP, CARD_NAME, FRAUD, SYS, T, app, outbound, reply_naming, topology};
use crate::run_policies::{insert_policy, scope_of};

const COMMIT: &str = "mcp:srv-apps/applications_set_recommendation";

/// Commit a recommendation only on a fresh screening of this version of the
/// application by the fraud screener the caller declared.
fn consumes_rule() -> Value {
    json!({
        "id": "recommend-on-fresh-screening", "kind": "consumes",
        "applies_to": {"action": COMMIT},
        "outcome": {"dependency": "dep-fraud", "id": "screening_completed"},
        "match": {"record": {"kind": "application", "action_arg": "/application_id",
                             "version_arg": "/application_version"},
                  "ruleset": ["fc-rules@2026.11.*"]},
        "max_age_seconds": 600, "effect": "deny", "mode": "enforce",
        "message": "Screen the application again."
    })
}

/// The caller keeps a history (a `consumes` rule) and delegates through
/// `upstream`; with `declared`, its card resolves through dependency
/// `dep-fraud` to the screener's AI System. The caller's API key.
async fn caller(pool: &PgPool, upstream: &MockServer, declared: bool) -> String {
    let key = topology(pool, &upstream.uri(), declared).await;
    insert_policy(pool, T, SYS, &consumes_rule(), true).await;
    key
}

/// The run the last delegation went out on, as the delegate received it.
async fn root_of(upstream: &MockServer) -> String {
    let reqs = upstream.received_requests().await.unwrap_or_default();
    reqs.last()
        .and_then(|r| r.headers.get("x-brutor-delegation-root"))
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
        .expect("the delegation names its run's root")
}

/// The commit of the screened application, judged on `state` (any replica).
async fn commit(state: &SharedState, root: &str) -> run_controls::PolicyJudged {
    let args =
        json!({"application_id": APP, "application_version": "14", "recommendation": "approve"});
    let scope = scope_of(root, false);
    run_controls::judge_step(
        state,
        &PolicyAsk {
            tenant_id: T,
            ai_system_id: Some(SYS),
            run: &scope,
            action: COMMIT,
            args: Some(&args),
            principal: None,
            chain: None,
            delegates: None,
            provenance: brutor_gateway_core::services::run_history::Provenance::GatewayObserved,
            scopes: &[],
        },
    )
    .await
    .unwrap_or_else(|r| panic!("judged: {:?}", r.refusal))
    .expect("the caller keeps a history")
}

fn passes(j: &run_controls::PolicyJudged) -> bool {
    j.verdict.acting == Acting::Pass
        && j.verdict
            .per_policy
            .iter()
            .all(|v| v.verdict == Verdict::Pass)
}

fn refused_for(j: &run_controls::PolicyJudged) -> Option<Reason> {
    match &j.verdict.acting {
        Acting::Deny(_) => j.verdict.per_policy.first().and_then(|v| v.reason),
        _ => None,
    }
}

/// The run's events in the hot copy, as a step of the caller reads them.
async fn hot_events(root: &str) -> Vec<RunEvent> {
    let store = crate::run_policies::store().await;
    let run = RunRef::new(T, root);
    let pol = run_policy::compile(
        &run_policy::StoredPolicy::from_rule(&consumes_rule(), 1, true),
        &[],
        &[],
        SYS,
        &crate::run_policies::keys(),
        // The dependency resolves to the card's name, as the gateway loads it.
        &[("dep-fraud".to_owned(), CARD_NAME.to_owned())].into(),
    )
    .expect("the rule compiles");
    let a = json!({"application_id": APP, "application_version": "14"});
    let plan =
        crate::run_policies::plan_for(&[&pol], COMMIT, &a, crate::run_policies::NO_RECORD_KEYS);
    match store
        .read(&run, &run_policy::epoch_key(T, SYS), &plan)
        .await
        .unwrap()
    {
        ReadOutcome::Ready(h) => h.hot,
        other => panic!("the hot copy: {other:?}"),
    }
}

/// The run's durable rows once `n` have the given phase.
async fn rows(pool: &PgPool, root: &str, n: usize, phase: &str) -> Vec<RunEventRecord> {
    for _ in 0..200 {
        let all = durable::load_rows(pool, T, root, None, 0, 100)
            .await
            .unwrap();
        if all.len() >= n && all.iter().all(|r| r.phase == phase) {
            return all;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("{n} durable {phase} rows of run {root}")
}

async fn reply(state: &SharedState, upstream: &MockServer, key: &str, with: ResponseTemplate) {
    let (status, _, _) = crate::outcome_basis::delegate_once(state, upstream, key, with).await;
    assert_eq!(status, axum::http::StatusCode::OK, "the reply is returned");
}

fn delegate_of(events: &[RunEvent]) -> &RunEvent {
    events
        .iter()
        .find(|e| e.provenance == Provenance::DelegateReported)
        .expect("a delegate event")
}

/// One delegation, two replicas: the commit judged on replica B right after
/// replica A relayed the reply (nothing awaited in between) sees the
/// delegate's outcome. The hot copy holds the step at seq `s` and its
/// delegate event at `s + 1`, of one log id, both final; the durable rows
/// land both; no clear record id is stored anywhere.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_commit_1_ms_after_the_reply_on_another_replica_sees_the_delegates_outcome(pool: PgPool) {
    let upstream = MockServer::start().await;
    let key = caller(&pool, &upstream, true).await;
    let a = common::build_test_state_with_redis(pool.clone()).await;
    let b = common::build_test_state_with_redis(pool.clone()).await;
    reply(&a, &upstream, &key, reply_naming(APP).0).await;
    let root = root_of(&upstream).await;
    let judged = commit(&b, &root).await;
    assert!(
        passes(&judged),
        "replica B, right after the reply: {:?}",
        judged.verdict
    );

    let hot = hot_events(&root).await;
    let step = hot
        .iter()
        .find(|e| {
            e.provenance == Provenance::GatewayObserved && e.action == format!("a2a:{CARD_NAME}")
        })
        .expect("the outbound step");
    let delegate = delegate_of(&hot);
    assert_eq!(delegate.seq, step.seq + 1, "seqs s and s + 1");
    assert_eq!(delegate.proxy_log_id, step.proxy_log_id, "one log id");
    assert_eq!(delegate.action, step.action);
    assert_eq!(
        delegate.ai_system_id, SYS,
        "attributed to the caller's AI System"
    );
    assert_eq!(
        (delegate.state, delegate.phase),
        (State::Final, Phase::Response)
    );
    assert_eq!(delegate.facts_state, FactsState::Extracted);
    assert_eq!(
        delegate.facts["dependency_id"],
        Scalar::Str("dep-fraud".into())
    );
    assert_eq!(
        delegate.facts["delegate_system_id"],
        Scalar::Str(FRAUD.into())
    );
    assert_eq!(
        delegate.facts["outcome_conformance"],
        Scalar::Str("declared".into())
    );
    let records = run_history::records_of(delegate);
    assert_eq!(records.len(), 1);
    assert_eq!(
        (records[0].kind.as_str(), records[0].version.as_str()),
        ("application", "14")
    );
    assert!(
        !records[0].id_hmac.contains(APP),
        "a keyed hash, never the clear id"
    );

    let durable_rows = rows(&pool, &root, 2, "response").await;
    let back: Vec<RunEvent> = durable_rows.iter().map(|r| r.to_event().unwrap()).collect();
    assert_eq!(
        back.iter().find(|e| e.seq == delegate.seq),
        Some(delegate),
        "the durable delegate event is the event"
    );
    let (n,): (i64,) = sqlx::query_as(
        "SELECT count(*) FROM run_event_facts WHERE tenant_id = $1 AND facts::text LIKE '%' || $2 || '%'",
    )
    .bind(T)
    .bind(APP)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(n, 0, "no clear record id in the durable history");
}

/// A card the caller declared no dependency through is no delegation: the
/// step carries no delegate event, and the commit stays refused.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_card_no_dependency_names_carries_no_delegate_event(pool: PgPool) {
    let upstream = MockServer::start().await;
    let key = caller(&pool, &upstream, false).await;
    let a = common::build_test_state_with_redis(pool.clone()).await;
    reply(&a, &upstream, &key, reply_naming(APP).0).await;
    let root = root_of(&upstream).await;
    let hot = hot_events(&root).await;
    assert!(
        hot.iter()
            .all(|e| e.provenance != Provenance::DelegateReported),
        "{hot:?}"
    );
    assert_eq!(
        refused_for(&commit(&a, &root).await),
        Some(Reason::NoOutcome)
    );
}

/// A delegate that reported nothing leaves a final delegate event with only
/// how its card resolved: it matches no consumption.
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_unreported_delegation_is_final_with_only_its_delegation(pool: PgPool) {
    let upstream = MockServer::start().await;
    let key = caller(&pool, &upstream, true).await;
    let a = common::build_test_state_with_redis(pool.clone()).await;
    reply(
        &a,
        &upstream,
        &key,
        ResponseTemplate::new(200).set_body_json(crate::outcome_basis::task()),
    )
    .await;
    let root = root_of(&upstream).await;
    let hot = hot_events(&root).await;
    let d = delegate_of(&hot);
    assert_eq!(
        (d.state, d.phase, d.facts_state),
        (State::Final, Phase::Response, FactsState::None)
    );
    assert_eq!(
        d.facts.keys().map(String::as_str).collect::<Vec<_>>(),
        ["delegate_system_id", "dependency_id"]
    );
    assert_eq!(
        refused_for(&commit(&a, &root).await),
        Some(Reason::NoOutcome)
    );
}

// ---------------------------------------------------------------------------
// The outcome write fails
// ---------------------------------------------------------------------------

use crate::common::RedisProxy;

/// The delegate's answer, given after the proxy is cut: the gateway's
/// outcome write that follows cannot reach the shared store.
struct CutThenAnswer {
    proxy_cut: Arc<AtomicBool>,
    cutting: Arc<tokio::sync::Notify>,
    answer: ResponseTemplate,
}

impl Respond for CutThenAnswer {
    fn respond(&self, _: &MockRequest) -> ResponseTemplate {
        self.proxy_cut.store(true, Ordering::SeqCst);
        self.cutting.notify_waiters();
        self.answer.clone()
    }
}

/// The outcome write fails after the delegate answered: the reply is still
/// returned; both events stay pending in the hot copy, so the commit is
/// refused (`no_outcome`, fail closed); the writer lands both durable rows
/// final; the pending repair, once due, completes both from them, and the
/// commit passes.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_failed_outcome_write_is_repaired_from_both_durable_rows(pool: PgPool) {
    let upstream = MockServer::start().await;
    let key = caller(&pool, &upstream, true).await;
    let proxy = RedisProxy::start().await;
    let a = common::build_test_state_with_redis_at(pool.clone(), &proxy.url).await;
    let b = common::build_test_state_with_redis(pool.clone()).await;
    upstream.reset().await;
    Mock::given(wiremock::matchers::method("POST"))
        .respond_with(CutThenAnswer {
            proxy_cut: proxy.cut.clone(),
            cutting: proxy.cutting.clone(),
            answer: reply_naming(APP).0,
        })
        .mount(&upstream)
        .await;
    // Bounded: a store that does not answer never holds the reply.
    let resp = tokio::time::timeout(
        Duration::from_secs(30),
        tower::ServiceExt::oneshot(app(&a), outbound(&key)),
    )
    .await
    .expect("the reply within 30 s while the shared store is cut")
    .unwrap();
    assert_eq!(
        resp.status(),
        axum::http::StatusCode::OK,
        "an outcome never fails the call"
    );
    proxy.set_cut(false);
    let root = root_of(&upstream).await;

    let hot = hot_events(&root).await;
    let pending: Vec<&RunEvent> = hot.iter().filter(|e| e.is_pending()).collect();
    assert_eq!(
        pending.len(),
        2,
        "the step and its delegate event stay pending: {hot:?}"
    );
    assert_eq!(
        refused_for(&commit(&b, &root).await),
        Some(Reason::NoOutcome),
        "fail closed"
    );

    // The writer lands both rows, final, from the reply's row.
    let durable_rows = rows(&pool, &root, 2, "response").await;
    assert!(
        durable_rows
            .iter()
            .any(|r| r.provenance == "delegate_reported")
    );

    // Not due yet: nothing repaired. Due: both completed from their rows.
    let store = crate::run_policies::store().await;
    let run = RunRef::new(T, &root);
    let mut history = RunHistory {
        hot: hot.clone(),
        ..Default::default()
    };
    let now = crate::common::db_now().unix_millis();
    assert_eq!(
        store.repair_pending(&pool, &run, &mut history, now).await,
        0
    );
    let due = now + (run_history::PENDING_REPAIR_SECS + 1) * 1000;
    assert_eq!(
        store.repair_pending(&pool, &run, &mut history, due).await,
        2
    );
    assert!(history.hot.iter().all(|e| !e.is_pending()));
    assert!(
        passes(&commit(&b, &root).await),
        "repaired, the commit passes"
    );
}

// ---------------------------------------------------------------------------
// The fixture's delegate cases, end to end
// ---------------------------------------------------------------------------

fn fixture() -> Value {
    serde_json::from_str(include_str!("../fixtures/run_policy_complete_cases.json")).unwrap()
}

fn scalars(m: &Value) -> BTreeMap<String, Scalar> {
    m.as_object()
        .map(|o| {
            o.iter()
                .map(|(k, v)| (k.clone(), Scalar::from_json(v).expect("a fact")))
                .collect()
        })
        .unwrap_or_default()
}

/// Every delegate case of the shared fixture, through the real stores: the
/// outbound append (the step and its placeholder in one script), the
/// outcome of both in one script, the durable rows through the background
/// writer (the reply's row carries both), and a cold rebuild of the run from
/// those rows: the delegate event is the case's event at every stage.
#[sqlx::test(migrations = "./tests/migrations")]
async fn every_delegate_case_survives_the_hot_copy_the_writer_and_a_rebuild(pool: PgPool) {
    common::seed_tenant(&pool, "default").await;
    let state = common::build_test_state_with_redis(pool.clone()).await;
    let store = crate::run_policies::store().await;
    let f = fixture();
    for c in f["delegate_event_cases"].as_array().unwrap() {
        let name = c["name"].as_str().unwrap();
        let expected_at = &c["expect"]["event"];
        let run = RunRef::new("default", format!("r-{}", uuid::Uuid::new_v4().simple()));
        let log_id = format!("log-{}", uuid::Uuid::new_v4().simple());
        let step = RunEvent {
            seq: 0,
            action: expected_at["action"].as_str().unwrap().into(),
            ai_system_id: expected_at["ai_system_id"].as_str().unwrap().into(),
            decision: Decision::Allowed,
            phase: Phase::Request,
            state: State::Pending,
            provenance: Provenance::GatewayObserved,
            requested_at_ms: expected_at["requested_at_ms"].as_i64().unwrap(),
            completed_at_ms: None,
            inputs: BTreeMap::new(),
            facts: BTreeMap::new(),
            facts_state: FactsState::None,
            inputs_hmac_kid: None,
            facts_hmac_kid: None,
            final_reason: None,
            proxy_log_id: log_id.clone(),
            activation_ids: Vec::new(),
        };
        let plan = AppendPlan::outbound(step, BTreeMap::new(), None, true);
        let epoch = run_policy::epoch_key("default", expected_at["ai_system_id"].as_str().unwrap());
        let first = match store.append(&run, &epoch, &plan).await.unwrap() {
            Appended::Stored { first_seq, .. } => first_seq,
            other => panic!("{name}: append {other:?}"),
        };
        let mut handles = plan.stored(&run, first, false).into_iter();
        let (s, placeholder) = (handles.next().unwrap(), handles.next().unwrap());
        let r = &c["reply"];
        let outcome = DelegateOutcome {
            outcome_id: r["outcome_id"].as_str(),
            outcome_conformance: r["outcome_conformance"].as_str().unwrap(),
            basis_conformance: r["basis_conformance"].as_str(),
            basis: r.get("outcome_basis").filter(|b| !b.is_null()),
            dependency_id: r["dependency_id"].as_str().unwrap(),
            delegate_system_id: r["delegate_system_id"].as_str().unwrap(),
        };
        let completed = expected_at["completed_at_ms"].as_i64().unwrap();
        let mut step_done = s.event().clone();
        step_done.state = State::Final;
        step_done.phase = Phase::Response;
        step_done.completed_at_ms = Some(completed);
        let delegate_done = placeholder.delegate_outcome(&outcome, completed).unwrap();
        let mut expected = delegate_done.clone();
        expected.facts = scalars(&c["expect"]["facts"]);
        expected.facts_state =
            FactsState::parse(expected_at["facts_state"].as_str().unwrap()).unwrap();
        assert_eq!(delegate_done, expected, "{name}: the final event");
        store
            .complete_all(vec![
                (s, step_done.clone()),
                (placeholder, delegate_done.clone()),
            ])
            .await
            .unwrap_or_else(|e| panic!("{name}: complete {e}"));

        // The reply's row carries both events; the writer lands them.
        let mut log = brutor_gateway_core::services::proxy_logger::build_proxy_log(
            "a2a",
            &crate::background_writer_chain::test_auth("default"),
            "POST",
            "/v1/proxy/a2a/outbound",
            None,
            None,
            200,
            1.0,
            true,
            None,
            "corr",
        );
        log.id = log_id.clone();
        log.root_task_id = Some(run.root_task_id.clone());
        log.run_events = vec![RunEventRecord::of(
            &run.tenant_id,
            &run.root_task_id,
            &step_done,
            durable::ASYNC,
        )];
        log.delegate_event = Some(RunEventRecord::of(
            &run.tenant_id,
            &run.root_task_id,
            &delegate_done,
            durable::ASYNC,
        ));
        state
            .background_writer
            .write_proxy_log(state.db.clone(), log);
        let mut landed = Vec::new();
        for _ in 0..200 {
            landed = durable::rows_by_log_id(&pool, &run.tenant_id, &run.root_task_id, &log_id)
                .await
                .unwrap();
            if landed.len() == 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert_eq!(
            landed.len(),
            2,
            "{name}: the step's row and its delegate event's"
        );
        let back = landed[1]
            .to_event()
            .unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_eq!(
            back, delegate_done,
            "{name}: the durable row maps back to the event"
        );
        assert_eq!(landed[1].provenance, "delegate_reported", "{name}");

        // A cold rebuild of the run from its rows: the same event.
        drop_hot_copy(&run).await;
        let empty = run_history::ReadPlan {
            actions: vec![delegate_done.action.clone()],
            clauses: Vec::new(),
        };
        assert!(
            matches!(
                store.read(&run, &epoch, &empty).await.unwrap(),
                ReadOutcome::Absent(_)
            ),
            "{name}"
        );
        store
            .rebuild(&pool, &run, &[], &[], completed)
            .await
            .unwrap();
        let rebuilt = match store.read(&run, &epoch, &empty).await.unwrap() {
            ReadOutcome::Ready(h) => h.hot,
            other => panic!("{name}: after the rebuild {other:?}"),
        };
        assert_eq!(
            rebuilt.iter().find(|e| e.seq == delegate_done.seq),
            Some(&delegate_done),
            "{name}: rebuilt"
        );
    }
}

/// Lose a run's hot copy (an evicted or failed-over Redis).
async fn drop_hot_copy(run: &RunRef) {
    let mut conn = crate::run_policies::redis_conn().await;
    let keys: Vec<String> = redis::cmd("KEYS")
        .arg(format!("{}*", run.prefix()))
        .query_async(&mut conn)
        .await
        .unwrap();
    if !keys.is_empty() {
        let _: () = redis::cmd("DEL")
            .arg(&keys)
            .query_async(&mut conn)
            .await
            .unwrap();
    }
}
