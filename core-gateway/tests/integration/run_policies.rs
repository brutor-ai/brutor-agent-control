// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Run policies against a real Postgres and a real Redis: the policy set
//! loaded from the database and cached under its epoch, a stored policy the
//! gateway cannot read, and the history's read, append and completion
//! scripts as one step uses them.

use std::collections::BTreeMap;

use brutor_gateway_core::services::run_facts::{Extractor, FactsKey, FactsKeys};
use brutor_gateway_core::services::run_history::{
    AppendPlan, Appended, CompleteOutcome, Decision, FactsState, HistoryStore, Outcome, Phase,
    Provenance, ReadOutcome, ReadPlan, RunEvent, RunRef, Scalar, State,
};
use brutor_gateway_core::services::run_policy::{
    self, Acting, CompiledPolicy, CompiledSet, HistoryState, RecordKeys, SetCache, StepCtx,
};
use serde_json::{Value, json};
use sqlx::PgPool;

pub const VERIFY: &str = "mcp:brutor-demo-credit-bureau/bureau_verify_identity";
pub const REPORT: &str = "mcp:brutor-demo-credit-bureau/bureau_get_report";

/// The tenant and the AI System (its resource group) a stored policy or
/// extractor belongs to.
pub async fn seed_system(pool: &PgPool, tenant: &str, sys: &str) {
    crate::common::seed_tenant(pool, tenant).await;
    crate::common::seed_resource_group(pool, sys, tenant).await;
}

pub fn keys() -> FactsKeys {
    FactsKeys::single(FactsKey::from_bytes("test", [42u8; 32]))
}

pub fn extractors() -> Vec<Extractor> {
    vec![Extractor::from_json(&json!({
        "action": VERIFY, "phase": "response",
        "facts": [
            {"name": "verified", "path": "/structuredContent/verified", "type": "boolean"},
            {"name": "applicant_id", "path": "/structuredContent/applicant_id", "type": "string", "sensitive": true}
        ]
    }))
    .unwrap()]
}

/// The demo rule: a credit report only after a verification of the same
/// applicant in this run.
pub fn kyc_rule() -> Value {
    json!({
        "id": "credit-report-after-kyc", "kind": "requires",
        "applies_to": {"action": REPORT},
        "event": {"action": VERIFY, "phase": "response", "where": {"fact": "verified", "eq": true}},
        "correlate": {"event_fact": "applicant_id", "action_arg": "/applicant_id"},
        "within": "PT30M",
        "invalidated_by": {"action": VERIFY, "phase": "response", "where": {"fact": "verified", "eq": false},
            "correlate": {"event_fact": "applicant_id", "action_arg": "/applicant_id"}},
        "effect": "deny", "mode": "enforce",
        "message": "Verify the applicant's identity in this run before requesting a credit report."
    })
}

/// At most `n` reports per applicant in a run.
pub fn at_most_rule(n: u32) -> Value {
    json!({
        "id": "one-report", "kind": "at_most", "applies_to": {"action": REPORT},
        "event": {"action": REPORT, "phase": "request"}, "n": n,
        "correlate": {"event_input": "/applicant_id", "action_arg": "/applicant_id"},
        "effect": "deny", "mode": "enforce"
    })
}

pub fn compile(rule: &Value, sys: &str) -> CompiledPolicy {
    let stored = run_policy::StoredPolicy::from_rule(rule, 1, true);
    run_policy::compile(
        &stored,
        &extractors(),
        &[],
        sys,
        &keys(),
        &Default::default(),
    )
    .unwrap()
}

pub async fn store() -> HistoryStore {
    let url = crate::common::test_redis_url();
    let client = redis::Client::open(url.as_str()).expect("redis url");
    let conn = redis::aio::ConnectionManager::new(client)
        .await
        .unwrap_or_else(|e| panic!("connect to the test Redis at {url} (set TEST_REDIS_URL): {e}"));
    HistoryStore::new(
        brutor_gateway_core::services::cache::usage_state::store::StoreConn::standalone(conn),
    )
}

pub async fn redis_conn() -> redis::aio::ConnectionManager {
    let client = redis::Client::open(crate::common::test_redis_url().as_str()).unwrap();
    redis::aio::ConnectionManager::new(client).await.unwrap()
}

pub fn new_run() -> RunRef {
    RunRef::new(
        format!("t-{}", uuid::Uuid::new_v4().simple()),
        format!("r-{}", uuid::Uuid::new_v4().simple()),
    )
}

pub fn now_ms() -> i64 {
    crate::common::db_now().unix_millis()
}

/// A decided event of `action` (pending when allowed).
pub fn decided(
    action: &str,
    sys: &str,
    decision: Decision,
    inputs: BTreeMap<String, Scalar>,
) -> RunEvent {
    let pending = decision == Decision::Allowed && !action.starts_with("model:");
    RunEvent {
        seq: 0,
        action: action.into(),
        ai_system_id: sys.into(),
        decision,
        phase: if decision == Decision::Refused {
            Phase::Error
        } else {
            Phase::Request
        },
        state: if pending {
            State::Pending
        } else {
            State::Final
        },
        provenance: Provenance::GatewayObserved,
        requested_at_ms: now_ms(),
        completed_at_ms: None,
        inputs,
        facts: BTreeMap::new(),
        facts_state: FactsState::None,
        proxy_log_id: format!("log-{}", uuid::Uuid::new_v4().simple()),
        inputs_hmac_kid: None,
        facts_hmac_kid: None,
        final_reason: None,
        activation_ids: Vec::new(),
    }
}

/// The facts of a verification of `who`.
pub fn verified_facts(who: &str, ok: bool) -> BTreeMap<String, Scalar> {
    BTreeMap::from([
        ("verified".to_owned(), Scalar::Bool(ok)),
        (
            "applicant_id".to_owned(),
            keys().seal(&Scalar::Str(who.into())).unwrap(),
        ),
    ])
}

/// What the step of `action` reads under `policies`.
pub fn plan_for(
    policies: &[&CompiledPolicy],
    action: &str,
    args: &Value,
    records: RecordKeys<'_>,
) -> ReadPlan {
    let k = keys();
    let ctx = StepCtx {
        action,
        ai_system_id: "",
        args: Some(args),
        now_ms: 0,
        keys: &k,
        records,
        live: &[],
    };
    let app: Vec<&CompiledPolicy> = policies
        .iter()
        .copied()
        .filter(|p| p.applies(action))
        .collect();
    ReadPlan {
        actions: CompiledSet::referenced_actions(&app),
        clauses: app
            .iter()
            .map(|p| (p.cfp.clone(), p.kind, run_policy::step_ckeys(p, &ctx)))
            .collect(),
    }
}

/// The step's tenant has no record-id key (no `consumes` policy reads one).
pub const NO_RECORD_KEYS: RecordKeys<'static> = RecordKeys {
    keys: &brutor_gateway_core::services::record_id::UnavailableRecordIdKeys,
    tenant_id: "default",
};

/// One whole step against the hot copy: read, judge, append (judging again
/// on what moved), complete with `outcome`. Returns the acting verdict and
/// the appended seq.
pub async fn step(
    store: &HistoryStore,
    run: &RunRef,
    policies: &[&CompiledPolicy],
    sys: &str,
    action: &str,
    args: Value,
    outcome: Option<(Outcome, BTreeMap<String, Scalar>)>,
) -> (Acting, Option<u32>) {
    let call = Call {
        action,
        args,
        outcome,
    };
    step_with(store, run, policies, sys, call, NO_RECORD_KEYS).await
}

/// The call a test step makes: the action, its arguments, and the outcome
/// it completes with when allowed.
pub struct Call<'a> {
    pub action: &'a str,
    pub args: Value,
    pub outcome: Option<(Outcome, BTreeMap<String, Scalar>)>,
}

/// [`step`] with the tenant's record-id keys.
pub async fn step_with(
    store: &HistoryStore,
    run: &RunRef,
    policies: &[&CompiledPolicy],
    sys: &str,
    call: Call<'_>,
    records: RecordKeys<'_>,
) -> (Acting, Option<u32>) {
    let Call {
        action,
        args,
        outcome,
    } = call;
    let k = keys();
    let plan = plan_for(policies, action, &args, records);
    let epoch_key = run_policy::epoch_key(&run.tenant_id, sys);
    let mut history = match store.read(run, &epoch_key, &plan).await.unwrap() {
        ReadOutcome::Ready(h) => h,
        ReadOutcome::Absent(empty) => empty,
        other => panic!("read: {other:?}"),
    };
    for _ in 0..100 {
        let ctx = StepCtx {
            action,
            ai_system_id: sys,
            args: Some(&args),
            now_ms: now_ms(),
            keys: &k,
            records,
            live: &[],
        };
        let verdict = run_policy::judge_step(&ctx, &history, policies, HistoryState::Ok);
        let decision = match verdict.acting {
            Acting::Deny(_) => Decision::Refused,
            Acting::Hold(_) => Decision::Held,
            _ => Decision::Allowed,
        };
        let pointers = run_policy::input_pointers(policies, action);
        let inputs =
            brutor_gateway_core::services::run_facts::record_inputs(&pointers, Some(&args), &k);
        let append = AppendPlan {
            events: vec![decided(action, sys, decision, inputs)],
            read_set: history.read_set.clone(),
            epoch: None,
            policy_applies: !verdict.per_policy.is_empty(),
        };
        match store.append(run, &epoch_key, &append).await.unwrap() {
            Appended::Stored { first_seq, .. } => {
                let mut events = append.stored(run, first_seq, false);
                let ev = events.remove(0);
                if decision == Decision::Allowed {
                    if let Some((o, facts)) = outcome {
                        let finished = ev.finished(
                            &o,
                            brutor_gateway_core::services::run_facts::Extracted {
                                facts,
                                state: FactsState::Extracted,
                            },
                            None,
                            now_ms(),
                        );
                        assert_eq!(
                            store.complete(ev, &finished).await.unwrap(),
                            CompleteOutcome::Completed
                        );
                    } else {
                        let _parked = ev.park();
                    }
                } else {
                    let _final = ev.park();
                }
                return (verdict.acting, Some(first_seq));
            }
            Appended::Moved {
                events,
                versions,
                reread,
            } => {
                if reread {
                    history = match store.read(run, &epoch_key, &plan).await.unwrap() {
                        ReadOutcome::Ready(h) => h,
                        other => panic!("reread: {other:?}"),
                    };
                } else {
                    history.absorb(events, versions);
                }
            }
            other => panic!("append: {other:?}"),
        }
    }
    panic!("a step that never settles");
}

pub fn response() -> Outcome {
    Outcome {
        state: State::Final,
        phase: Phase::Response,
        task_state: None,
    }
}

pub async fn insert_policy(pool: &PgPool, tenant: &str, sys: &str, rule: &Value, enabled: bool) {
    let stored = run_policy::StoredPolicy::from_rule(rule, 1, enabled);
    sqlx::query(
        "INSERT INTO run_policies (tenant_id, group_id, id, kind, definition, effect, mode, version, enabled) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, 1, $8)",
    )
    .bind(tenant)
    .bind(sys)
    .bind(&stored.id)
    .bind(&stored.kind)
    .bind(&stored.definition)
    .bind(&stored.effect)
    .bind(&stored.mode)
    .bind(enabled)
    .execute(pool)
    .await
    .unwrap();
}

async fn insert_extractor(pool: &PgPool, tenant: &str, sys: &str) {
    let ex = json!([
        {"name": "verified", "path": "/structuredContent/verified", "type": "boolean"},
        {"name": "applicant_id", "path": "/structuredContent/applicant_id", "type": "string", "sensitive": true}
    ]);
    sqlx::query(
        "INSERT INTO run_fact_extractors (id, tenant_id, group_id, action, phase, facts) VALUES ($1, $2, $3, $4, 'response', $5)",
    )
    .bind(format!("rfx_{}", uuid::Uuid::new_v4().simple()))
    .bind(tenant)
    .bind(sys)
    .bind(VERIFY)
    .bind(ex)
    .execute(pool)
    .await
    .unwrap();
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_set_is_loaded_cached_and_reloaded_when_its_epoch_moves(pool: PgPool) {
    let tenant = format!("t-{}", uuid::Uuid::new_v4().simple());
    let sys = "sys-loans";
    seed_system(&pool, &tenant, sys).await;
    insert_extractor(&pool, &tenant, sys).await;
    insert_policy(&pool, &tenant, sys, &kyc_rule(), true).await;
    let mut redis = redis_conn().await;
    let cache = SetCache::new();
    let set = cache
        .get(
            &pool,
            &mut brutor_gateway_core::services::cache::usage_state::store::StoreConn::standalone(
                redis.clone(),
            ),
            &tenant,
            sys,
            &[],
            &keys(),
        )
        .await
        .unwrap();
    assert_eq!(set.policies.len(), 1);
    assert!(set.unreadable.is_empty());
    assert_eq!(set.applicable(REPORT).unwrap().len(), 1);
    assert!(set.applicable(VERIFY).unwrap().is_empty());
    assert!(
        set.records(),
        "every governed system keeps its run's history"
    );

    // A second policy written: without the epoch the cache would serve the
    // old set for up to 30 s; with it, the next use reloads.
    insert_policy(&pool, &tenant, sys, &at_most_rule(1), true).await;
    let again = cache
        .get(
            &pool,
            &mut brutor_gateway_core::services::cache::usage_state::store::StoreConn::standalone(
                redis.clone(),
            ),
            &tenant,
            sys,
            &[],
            &keys(),
        )
        .await
        .unwrap();
    assert_eq!(
        again.policies.len(),
        1,
        "the epoch did not move: the cached set"
    );
    let _: i64 = redis::cmd("INCR")
        .arg(run_policy::epoch_key(&tenant, sys))
        .query_async(&mut redis)
        .await
        .unwrap();
    let moved = cache
        .get(
            &pool,
            &mut brutor_gateway_core::services::cache::usage_state::store::StoreConn::standalone(
                redis.clone(),
            ),
            &tenant,
            sys,
            &[],
            &keys(),
        )
        .await
        .unwrap();
    assert_eq!(moved.policies.len(), 2, "the epoch moved: reloaded at once");
    assert_eq!(moved.epoch, 1);

    // Dropped by the invalidation as well.
    sqlx::query("UPDATE run_policies SET enabled = false WHERE id = 'one-report'")
        .execute(&pool)
        .await
        .unwrap();
    cache.invalidate(&tenant, Some(sys)).await;
    let dropped = cache
        .get(
            &pool,
            &mut brutor_gateway_core::services::cache::usage_state::store::StoreConn::standalone(
                redis.clone(),
            ),
            &tenant,
            sys,
            &[],
            &keys(),
        )
        .await
        .unwrap();
    assert_eq!(dropped.policies.len(), 1);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_policy_the_gateway_cannot_read_refuses_its_steps_never_none(pool: PgPool) {
    let tenant = format!("t-{}", uuid::Uuid::new_v4().simple());
    let sys = "sys-loans";
    seed_system(&pool, &tenant, sys).await;
    // No extractor declares the facts the rule names: it cannot be compiled.
    insert_policy(&pool, &tenant, sys, &kyc_rule(), true).await;
    let redis = redis_conn().await;
    let set = SetCache::new()
        .get(
            &pool,
            &mut brutor_gateway_core::services::cache::usage_state::store::StoreConn::standalone(
                redis.clone(),
            ),
            &tenant,
            sys,
            &[],
            &keys(),
        )
        .await
        .unwrap();
    assert!(set.policies.is_empty());
    let refused = set.applicable(REPORT).unwrap_err();
    assert_eq!(refused.policy_id, "credit-report-after-kyc");
    // A step the policy cannot apply to is unaffected.
    assert!(set.applicable(VERIFY).unwrap().is_empty());
    // A definition whose applies_to cannot be read refuses every step.
    sqlx::query("UPDATE run_policies SET definition = '{\"applies_to\": 7}'::jsonb")
        .execute(&pool)
        .await
        .unwrap();
    let set = SetCache::new()
        .get(
            &pool,
            &mut brutor_gateway_core::services::cache::usage_state::store::StoreConn::standalone(
                redis.clone(),
            ),
            &tenant,
            sys,
            &[],
            &keys(),
        )
        .await
        .unwrap();
    assert!(set.applicable(VERIFY).is_err());
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_database_that_cannot_be_read_is_an_error_never_an_empty_set(pool: PgPool) {
    // The policy table cannot be read: the load fails, and nothing is
    // cached.
    sqlx::query("ALTER TABLE run_policies RENAME TO run_policies_unreadable")
        .execute(&pool)
        .await
        .unwrap();
    let redis = redis_conn().await;
    let cache = SetCache::new();
    let r = cache
        .get(
            &pool,
            &mut brutor_gateway_core::services::cache::usage_state::store::StoreConn::standalone(
                redis.clone(),
            ),
            "t",
            "sys",
            &[],
            &keys(),
        )
        .await;
    assert!(r.is_err(), "a failed load is an error, not an empty set");
    sqlx::query("ALTER TABLE run_policies_unreadable RENAME TO run_policies")
        .execute(&pool)
        .await
        .unwrap();
    assert!(
        cache
            .get(&pool, &mut brutor_gateway_core::services::cache::usage_state::store::StoreConn::standalone(redis.clone()), "t", "sys", &[], &keys())
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn the_demo_rule_on_the_hot_copy() {
    let store = store().await;
    let run = new_run();
    let pol = compile(&kyc_rule(), "sys-loans");
    let pols = [&pol];
    // Scene 2: skip KYC.
    let (acting, _) = step(
        &store,
        &run,
        &pols,
        "sys-loans",
        REPORT,
        json!({"applicant_id": "A"}),
        Some((response(), BTreeMap::new())),
    )
    .await;
    assert_eq!(acting, Acting::Deny("credit-report-after-kyc".into()));
    // Scene 1: verify A, then report A.
    step(
        &store,
        &run,
        &pols,
        "sys-loans",
        VERIFY,
        json!({}),
        Some((response(), verified_facts("A", true))),
    )
    .await;
    let (acting, _) = step(
        &store,
        &run,
        &pols,
        "sys-loans",
        REPORT,
        json!({"applicant_id": "A"}),
        Some((response(), BTreeMap::new())),
    )
    .await;
    assert_eq!(acting, Acting::Pass);
    // Scene 3: KYC for A does not unlock B.
    let (acting, _) = step(
        &store,
        &run,
        &pols,
        "sys-loans",
        REPORT,
        json!({"applicant_id": "B"}),
        Some((response(), BTreeMap::new())),
    )
    .await;
    assert_eq!(acting, Acting::Deny("credit-report-after-kyc".into()));
    // Scene 4: a failed verification of A invalidates the earlier one.
    step(
        &store,
        &run,
        &pols,
        "sys-loans",
        VERIFY,
        json!({}),
        Some((response(), verified_facts("A", false))),
    )
    .await;
    let (acting, _) = step(
        &store,
        &run,
        &pols,
        "sys-loans",
        REPORT,
        json!({"applicant_id": "A"}),
        Some((response(), BTreeMap::new())),
    )
    .await;
    assert_eq!(acting, Acting::Deny("credit-report-after-kyc".into()));
}

#[tokio::test]
async fn a_verification_still_in_flight_satisfies_nothing() {
    let store = store().await;
    let run = new_run();
    let pol = compile(&kyc_rule(), "sys-loans");
    let pols = [&pol];
    // The verification is dispatched; its outcome has not come back.
    step(&store, &run, &pols, "sys-loans", VERIFY, json!({}), None).await;
    let (acting, _) = step(
        &store,
        &run,
        &pols,
        "sys-loans",
        REPORT,
        json!({"applicant_id": "A"}),
        None,
    )
    .await;
    assert_eq!(acting, Acting::Deny("credit-report-after-kyc".into()));
}

#[tokio::test]
async fn another_systems_verification_does_not_count() {
    let store = store().await;
    let run = new_run();
    let pol = compile(&kyc_rule(), "sys-loans");
    let pols = [&pol];
    step(
        &store,
        &run,
        &pols,
        "sys-delegate",
        VERIFY,
        json!({}),
        Some((response(), verified_facts("A", true))),
    )
    .await;
    let (acting, _) = step(
        &store,
        &run,
        &pols,
        "sys-loans",
        REPORT,
        json!({"applicant_id": "A"}),
        None,
    )
    .await;
    assert_eq!(acting, Acting::Deny("credit-report-after-kyc".into()));
}

#[tokio::test]
async fn a_completion_is_written_once_and_after_a_loss_is_not_hot() {
    let store = store().await;
    let run = new_run();
    let epoch_key = run_policy::epoch_key(&run.tenant_id, "sys");
    let plan = AppendPlan {
        events: vec![decided(VERIFY, "sys", Decision::Allowed, BTreeMap::new())],
        read_set: BTreeMap::new(),
        epoch: None,
        policy_applies: false,
    };
    let Appended::Stored { first_seq, .. } = store.append(&run, &epoch_key, &plan).await.unwrap()
    else {
        panic!("stored")
    };
    let ev = plan.stored(&run, first_seq, false).remove(0);
    let finished = ev.finished(
        &response(),
        brutor_gateway_core::services::run_facts::Extracted {
            facts: verified_facts("A", true),
            state: FactsState::Extracted,
        },
        None,
        now_ms(),
    );
    let again = finished.clone();
    assert_eq!(
        store.complete(ev, &finished).await.unwrap(),
        CompleteOutcome::Completed
    );
    // The same outcome again (a retried reply path) changes nothing.
    let parked = plan.stored(&run, first_seq, false).remove(0);
    assert_eq!(
        store.complete(parked, &again).await.unwrap(),
        CompleteOutcome::AlreadyFinal
    );
    // The hot copy is lost: the outcome is the durable record's.
    let mut r = redis_conn().await;
    let _: () = redis::cmd("DEL")
        .arg(run.meta_key())
        .query_async(&mut r)
        .await
        .unwrap();
    let lost = plan.stored(&run, first_seq, false).remove(0);
    assert_eq!(
        store.complete(lost, &again).await.unwrap(),
        CompleteOutcome::NotHot
    );
}

#[tokio::test]
async fn a_moved_policy_set_sends_the_step_back_to_its_judgement() {
    let store = store().await;
    let run = new_run();
    let epoch_key = run_policy::epoch_key(&run.tenant_id, "sys");
    let mut r = redis_conn().await;
    let _: i64 = redis::cmd("INCR")
        .arg(&epoch_key)
        .query_async(&mut r)
        .await
        .unwrap();
    let plan = AppendPlan {
        events: vec![decided(REPORT, "sys", Decision::Allowed, BTreeMap::new())],
        read_set: BTreeMap::new(),
        epoch: Some(0),
        policy_applies: true,
    };
    assert_eq!(
        store.append(&run, &epoch_key, &plan).await.unwrap(),
        Appended::EpochMoved { epoch: 1 }
    );
    let ok = AppendPlan {
        epoch: Some(1),
        ..plan
    };
    assert!(matches!(
        store.append(&run, &epoch_key, &ok).await.unwrap(),
        Appended::Stored { .. }
    ));
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_sealed_decisions_pass_the_columns_check(pool: PgPool) {
    // The sealed column's CHECK (the audit chain's row form) as the schema
    // defines it on `proxy_logs`, on a probe with that one column: every
    // record the engine seals passes it, and the shapes it refuses are
    // refused.
    let (check,): (String,) = sqlx::query_as(
        "SELECT pg_get_constraintdef(oid) FROM pg_constraint \
         WHERE conrelid = 'proxy_logs'::regclass \
           AND conname = 'ck_proxy_logs_run_policy_decisions_sealed_form'",
    )
    .fetch_one(&pool)
    .await
    .expect("the sealed-form CHECK is on proxy_logs");
    // The test's own SQL text.
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "CREATE TABLE sealed_probe (run_policy_decisions JSONB, CONSTRAINT ck {check})"
    )))
    .execute(&pool)
    .await
    .unwrap();
    let insert = |v: Option<Value>| {
        let pool = pool.clone();
        async move {
            sqlx::query("INSERT INTO sealed_probe (run_policy_decisions) VALUES ($1)")
                .bind(v)
                .execute(&pool)
                .await
        }
    };
    // Real verdicts of the engine: a pass, a refusal with every member, a
    // record-only reason on a pass, the longest correlation reference.
    let pol = compile(&kyc_rule(), "sys-loans");
    let three = compile(&at_most_rule(3), "sys-loans");
    let k = keys();
    let mut records = Vec::new();
    for (i, who) in ["A", &"x".repeat(600)].iter().enumerate() {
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
        let h = Default::default();
        for state in [
            HistoryState::Ok,
            HistoryState::Unavailable,
            HistoryState::LimitReached(brutor_gateway_core::services::run_history::Limit::Events),
        ] {
            let v = run_policy::judge_step(&ctx, &h, &[&pol, &three], state);
            for p in &v.per_policy {
                records.push(run_policy::DecisionRecord::of(
                    i as u32 + 1,
                    "sys-loans",
                    now_ms(),
                    p,
                ));
            }
        }
    }
    assert!(records.iter().any(|r| r.reason.is_none()));
    assert!(records.iter().any(|r| {
        r.correlation_ref
            .as_deref()
            .is_some_and(|c| c.starts_with("sha256:"))
    }));
    let sealed = run_policy::sealed_decisions(&records);
    insert(sealed)
        .await
        .expect("the engine's sealed decisions pass the CHECK");
    insert(None).await.expect("NULL when no policy applied");
    // What the CHECK refuses.
    let mut bad = serde_json::to_value(&records[0]).unwrap();
    bad["epoch"] = json!(1);
    assert!(
        insert(Some(json!([bad]))).await.is_err(),
        "an unknown member"
    );
    let mut bad = serde_json::to_value(&records[0]).unwrap();
    bad["decided_at"] = json!("2026-12-01T12:00:00.123Z");
    assert!(
        insert(Some(json!([bad]))).await.is_err(),
        "milliseconds only"
    );
    assert!(insert(Some(json!([]))).await.is_err(), "an empty array");
}

// ---------------------------------------------------------------------------
// The run-policy step and the step's record (run_controls)
// ---------------------------------------------------------------------------

pub fn scope_of(
    run: &str,
    starts_run: bool,
) -> brutor_gateway_core::services::run_controls::RunScope {
    brutor_gateway_core::services::run_controls::RunScope {
        run_id: run.to_owned(),
        parent_task_id: None,
        root_kind: None,
        depth: 0,
        depth_source: brutor_gateway_core::services::run_identity::DepthSource::Root,
        principal_ref: Some("agent:a1".into()),
        starts_run,
        continuity: brutor_gateway_core::services::run_identity::Continuity::Minted,
        handle_ai_system_id: None,
        caller: brutor_gateway_core::services::run_continuity::CallerClass::Principal,
        opened_by: "first_call".into(),
        depth_binding: None,
    }
}

/// Two steps judged on the same history: the first one's append moves it,
/// so the second is judged again on the history with the first in it and
/// refused (`at_most n = 1`). "Judge, then append" is one decision.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_step_judged_on_a_moved_history_is_judged_again(pool: PgPool) {
    use brutor_gateway_core::services::run_controls::{self, PolicyAsk};
    let tenant = format!("t-{}", uuid::Uuid::new_v4().simple());
    let sys = "sys-loans";
    seed_system(&pool, &tenant, sys).await;
    let once = json!({
        "id": "one-report", "kind": "at_most", "applies_to": {"action": REPORT},
        "event": {"action": REPORT, "phase": "request"}, "n": 1,
        "effect": "deny", "mode": "enforce", "message": "One report per run."
    });
    insert_policy(&pool, &tenant, sys, &once, true).await;
    let state = crate::common::build_test_state_with_redis(pool.clone()).await;
    let run = format!("r-{}", uuid::Uuid::new_v4().simple());
    let scope = scope_of(&run, true);
    let ask = PolicyAsk {
        tenant_id: &tenant,
        ai_system_id: Some(sys),
        run: &scope,
        action: REPORT,
        args: None,
        principal: None,
        chain: None,
        delegates: None,
        provenance: brutor_gateway_core::services::run_history::Provenance::GatewayObserved,
        scopes: &[],
    };
    let mut first = run_controls::judge_step(&state, &ask)
        .await
        .unwrap()
        .expect("a history-keeping system");
    let mut second = run_controls::judge_step(&state, &ask)
        .await
        .unwrap()
        .expect("a history-keeping system");
    assert_eq!(first.acting(), &Acting::Pass);
    assert_eq!(second.acting(), &Acting::Pass);
    // Each step's append is its admission's history dimension (one
    // script): the first is stored, the second finds the history it was
    // judged on moved and is judged again.
    let step = |kind| brutor_gateway_core::services::run_controls::Step {
        price: brutor_gateway_core::services::tool_pricing::StepPrice::NotPriceable,
        tenant_id: &tenant,
        group_id: None,
        run: &scope,
        kind,
        surface: None,
        action: None,
        named_action: None,
        data_scope_name: None,
        call_kind: brutor_gateway_core::services::autonomy::CallKind::ReadOnly,
    };
    let checked = run_controls::check(&state, step(run_controls::StepKind::ModelCall))
        .await
        .expect("checked");
    let run_controls::StepAdmission::Admitted(admitted) = run_controls::admit_step(
        &state,
        &checked,
        &step(run_controls::StepKind::ModelCall),
        Some(&mut first),
    )
    .await
    .expect("admitted") else {
        panic!("the first step is recorded");
    };
    let record = admitted.record.expect("a judged step's record");
    let event = admitted.event.expect("the dispatched step's event");
    assert_eq!(event.event().seq, 1);
    assert_eq!(
        record.log_id.as_deref(),
        Some(event.event().proxy_log_id.as_str())
    );
    assert_eq!(record.decisions.len(), 1);
    assert_eq!(record.decisions[0].verdict, "pass");
    let _ = event.park();
    assert!(matches!(
        run_controls::admit_step(
            &state,
            &checked,
            &step(run_controls::StepKind::ModelCall),
            Some(&mut second),
        )
        .await
        .expect("admission answered"),
        run_controls::StepAdmission::Rejudge
    ));
    run_controls::rejudge(&state, &mut second).await.unwrap();
    assert_eq!(second.acting(), &Acting::Deny("one-report".into()));
    let refusal = second.denial("one-report");
    assert_eq!(refusal.status, 403);
    assert_eq!(refusal.member["reason"], "limit_reached");
}

/// A refused step is in the history before its answer, final, with the
/// decisions of the policies that judged it (seq-numbered); a system with
/// no policy and no extractor keeps no history and is never judged.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_refused_step_is_recorded_and_a_plain_system_is_skipped(pool: PgPool) {
    use brutor_gateway_core::services::run_controls::{self, PolicyAsk};
    let tenant = format!("t-{}", uuid::Uuid::new_v4().simple());
    let sys = "sys-loans";
    seed_system(&pool, &tenant, sys).await;
    insert_extractor(&pool, &tenant, sys).await;
    insert_policy(&pool, &tenant, sys, &kyc_rule(), true).await;
    let state = crate::common::build_test_state_with_redis(pool.clone()).await;
    let run = format!("r-{}", uuid::Uuid::new_v4().simple());
    let scope = scope_of(&run, true);
    let args = json!({"applicant_id": "A-1"});
    let ask = PolicyAsk {
        tenant_id: &tenant,
        ai_system_id: Some(sys),
        run: &scope,
        action: REPORT,
        args: Some(&args),
        principal: None,
        chain: None,
        delegates: None,
        provenance: brutor_gateway_core::services::run_history::Provenance::GatewayObserved,
        scopes: &[],
    };
    let judged = run_controls::judge_step(&state, &ask)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        judged.acting(),
        &Acting::Deny("credit-report-after-kyc".into())
    );
    let record = run_controls::record_stopped(
        &state,
        &judged,
        brutor_gateway_core::services::run_history::Decision::Refused,
    )
    .await;
    assert_eq!(record.decisions.len(), 1);
    assert_eq!(record.decisions[0].seq, 1);
    assert_eq!(record.decisions[0].reason.as_deref(), Some("no_event"));
    let store = store().await;
    let plan = ReadPlan {
        actions: vec![REPORT.to_owned()],
        clauses: Vec::new(),
    };
    let ReadOutcome::Ready(h) = store
        .read(
            &RunRef::new(tenant.as_str(), run.as_str()),
            &run_policy::epoch_key(&tenant, sys),
            &plan,
        )
        .await
        .unwrap()
    else {
        panic!("the run's history is in the hot copy");
    };
    assert_eq!(h.hot.len(), 1);
    assert_eq!(h.hot[0].decision, Decision::Refused);
    assert_eq!(h.hot[0].state, State::Final);
    // The sensitive input is recorded keyed, never in plain.
    assert!(
        h.hot[0].inputs.values().all(|v| v.is_hmac()),
        "{:?}",
        h.hot[0].inputs
    );

    // Another AI System of the tenant, with nothing declared: skipped.
    crate::common::seed_resource_group(&pool, "sys-plain", &tenant).await;
    let plain = PolicyAsk {
        ai_system_id: Some("sys-plain"),
        ..ask
    };
    assert!(
        run_controls::judge_step(&state, &plain)
            .await
            .unwrap()
            .is_none()
    );
}

/// A stored policy the gateway cannot read refuses the steps it may apply
/// to `503 policy_unreadable` from the run-policy step itself.
#[sqlx::test(migrations = "./tests/migrations")]
async fn the_run_policy_step_refuses_an_unreadable_policy(pool: PgPool) {
    use brutor_gateway_core::services::run_controls::{self, PolicyAsk};
    let tenant = format!("t-{}", uuid::Uuid::new_v4().simple());
    let sys = "sys-loans";
    seed_system(&pool, &tenant, sys).await;
    // The rule names facts no extractor declares: it cannot be compiled.
    insert_policy(&pool, &tenant, sys, &kyc_rule(), true).await;
    let state = crate::common::build_test_state_with_redis(pool.clone()).await;
    let scope = scope_of("r-unreadable", true);
    let ask = PolicyAsk {
        tenant_id: &tenant,
        ai_system_id: Some(sys),
        run: &scope,
        action: REPORT,
        args: None,
        principal: None,
        chain: None,
        delegates: None,
        provenance: brutor_gateway_core::services::run_history::Provenance::GatewayObserved,
        scopes: &[],
    };
    let Err(refused) = run_controls::judge_step(&state, &ask).await else {
        panic!("never judged as no policies");
    };
    assert_eq!(refused.refusal.status, 503);
    assert_eq!(refused.refusal.code, "RUN_HISTORY_UNAVAILABLE");
    assert_eq!(refused.refusal.member["reason"], "policy_unreadable");
    assert_eq!(refused.refusal.retry_after, Some(1));
}

/// A rule condition and an event condition nested as deep as the source
/// cap allows, written straight into the database past the control plane's
/// compile: the policy loads, each condition is refused before the parser
/// sees it and resolves to the stricter value (the rule applies, so the
/// report without a verification is refused), and the process lives. The
/// same rule with a shallow condition that does not hold lets the step
/// through: the refusal is the stored condition's doing.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_stored_condition_nested_past_the_limit_fails_closed_for_its_policy(pool: PgPool) {
    use brutor_gateway_core::services::run_controls::{self, PolicyAsk};
    use brutor_gateway_core::services::run_policy::Condition;
    let deep = format!(
        "{}action.args.amount > 1000000{}",
        "(".repeat(2000),
        ")".repeat(2000)
    );
    let deep_event = format!("{}event.inputs.verified", "!".repeat(4000));
    assert!(deep.len() <= 4096 && deep_event.len() <= 4096);
    let args = json!({"applicant_id": "A-1", "amount": 5});
    for (condition, refused) in [
        (deep.as_str(), true),
        ("action.args.amount > 1000000", false),
    ] {
        let tenant = format!("t-{}", uuid::Uuid::new_v4().simple());
        let sys = "sys-loans";
        seed_system(&pool, &tenant, sys).await;
        insert_extractor(&pool, &tenant, sys).await;
        let mut rule = kyc_rule();
        rule["condition"] = json!(condition);
        if refused {
            rule["invalidated_by"]["condition"] = json!(deep_event);
        }
        insert_policy(&pool, &tenant, sys, &rule, true).await;
        let redis = redis_conn().await;
        let set = SetCache::new()
            .get(
                &pool,
                &mut brutor_gateway_core::services::cache::usage_state::store::StoreConn::standalone(
                    redis.clone(),
                ),
                &tenant,
                sys,
                &[],
                &keys(),
            )
            .await
            .unwrap();
        assert_eq!(set.policies.len(), 1, "the policy loads");
        assert!(set.unreadable.is_empty());
        let p = &set.policies[0];
        assert_eq!(
            matches!(p.condition, Some(Condition::Broken { .. })),
            refused,
            "{condition:.40}"
        );
        if refused {
            assert!(
                p.invalidated_by
                    .as_ref()
                    .is_some_and(|m| matches!(m.condition, Some(Condition::Broken { .. }))),
                "the event condition is refused too"
            );
        }
        let state = crate::common::build_test_state_with_redis(pool.clone()).await;
        let run = format!("r-{}", uuid::Uuid::new_v4().simple());
        let scope = scope_of(&run, true);
        let ask = PolicyAsk {
            tenant_id: &tenant,
            ai_system_id: Some(sys),
            run: &scope,
            action: REPORT,
            args: Some(&args),
            principal: None,
            chain: None,
            delegates: None,
            provenance: brutor_gateway_core::services::run_history::Provenance::GatewayObserved,
            scopes: &[],
        };
        let judged = run_controls::judge_step(&state, &ask)
            .await
            .unwrap()
            .unwrap();
        if refused {
            assert_eq!(
                judged.acting(),
                &Acting::Deny("credit-report-after-kyc".into())
            );
        } else {
            assert_eq!(judged.acting(), &Acting::Pass);
        }
    }
}
