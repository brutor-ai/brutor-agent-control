// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The capped kinds cannot be raced past, on one replica or on two: a step's
//! append carries the versions of the action lists its judgement read and
//! appends only when none moved, atomically on the real Redis. A step whose
//! read moved is judged again on the events that moved it, so parallel steps
//! of one run are decided as if they came one after another:
//!
//! * `sum_at_most`: twenty parallel transfers of 2 000 under a total of
//!   25 000 dispatch exactly twelve (an in-flight transfer counts);
//! * `exclusive`: parallel approvals and declines of one loan dispatch
//!   exactly one, of one side;
//! * `once_per`: parallel wires on one approval dispatch exactly one.

use std::collections::BTreeMap;
use std::sync::Arc;

use brutor_gateway_core::services::run_history::{
    Decision, FactsState, HistoryStore, Phase, Provenance, RunEvent, RunRef, Scalar, State,
};
use brutor_gateway_core::services::run_policy::{Acting, CompiledPolicy};
use serde_json::{Value, json};

use crate::run_policies::{compile, new_run, now_ms, step, store};

const SYS: &str = "sys-payments";
const TRANSFER: &str = "mcp:payments/transfer_funds";
const APPROVE_LOAN: &str = "mcp:lending/approve_loan";
const DECLINE_LOAN: &str = "mcp:lending/decline_loan";
const APPROVE: &str = "mcp:underwriter/approve";
const WIRE: &str = "mcp:bank/wire";

fn sum_rule() -> Value {
    json!({
        "id": "transfer-total-run", "kind": "sum_at_most",
        "applies_to": {"action": TRANSFER},
        "event": {"action": TRANSFER, "phase": "request"}, "sum": "/amount", "max": "25000",
        "correlate": {"event_input": "/account_id", "action_arg": "/account_id"},
        "effect": "deny", "mode": "enforce",
        "message": "Transfers in this run may total at most 25,000 per account."
    })
}

fn exclusive_rule() -> Value {
    json!({
        "id": "approve-or-decline", "kind": "exclusive",
        "sides": [{"action": APPROVE_LOAN, "phase": "request"},
                  {"action": DECLINE_LOAN, "phase": "request"}],
        "correlate": {"event_input": "/loan_id", "action_arg": "/loan_id"},
        "effect": "deny", "mode": "enforce",
        "message": "A loan is approved or declined, never both."
    })
}

fn once_per_rule() -> Value {
    json!({
        "id": "one-wire-per-approval", "kind": "once_per",
        "applies_to": {"action": WIRE},
        "per": {"action": APPROVE, "phase": "request"},
        "correlate": {"event_input": "/case_id", "action_arg": "/case_id"},
        "within": "PT1H", "effect": "deny", "mode": "enforce",
        "message": "One wire per approval."
    })
}

/// Two replicas: two stores, each with its own connection to the one Redis.
async fn replicas() -> [Arc<HistoryStore>; 2] {
    [Arc::new(store().await), Arc::new(store().await)]
}

/// Run `n` steps of `action(i)` in parallel across the two replicas; the
/// acting verdict of each, in task order.
async fn parallel(
    stores: &[Arc<HistoryStore>; 2],
    run: &Arc<RunRef>,
    pols: &Arc<Vec<CompiledPolicy>>,
    n: usize,
    action: impl Fn(usize) -> (&'static str, Value),
) -> Vec<(&'static str, Acting)> {
    let mut tasks = Vec::new();
    for i in 0..n {
        let store = stores[i % 2].clone();
        let run = run.clone();
        let pols = pols.clone();
        let (a, args) = action(i);
        tasks.push(tokio::spawn(async move {
            let refs: Vec<&CompiledPolicy> = pols.iter().collect();
            // Dispatched and still in flight when the others are judged.
            (a, step(&store, &run, &refs, SYS, a, args, None).await.0)
        }));
    }
    let mut out = Vec::new();
    for t in tasks {
        out.push(t.await.unwrap());
    }
    out
}

fn passed(v: &[(&str, Acting)]) -> usize {
    v.iter().filter(|(_, a)| *a == Acting::Pass).count()
}

fn all_pass_or_denied_by(v: &[(&str, Acting)], id: &str) {
    for (a, acting) in v {
        match acting {
            Acting::Pass => {}
            Acting::Deny(p) => assert_eq!(p, id, "{a}"),
            other => panic!("{a}: {other:?}"),
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn twenty_parallel_transfers_of_2000_under_25000_dispatch_exactly_twelve_across_two_replicas()
{
    let stores = replicas().await;
    let run = Arc::new(new_run());
    let pols = Arc::new(vec![compile(&sum_rule(), SYS)]);
    let out = parallel(&stores, &run, &pols, 20, |_| {
        (TRANSFER, json!({"account_id": "ACC-1", "amount": 2000}))
    })
    .await;
    all_pass_or_denied_by(&out, "transfer-total-run");
    assert_eq!(
        passed(&out),
        12,
        "12 x 2 000 = 24 000; a 13th would be 26 000"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn parallel_transfers_of_different_accounts_are_capped_each_on_its_own() {
    let stores = replicas().await;
    let run = Arc::new(new_run());
    let pols = Arc::new(vec![compile(&sum_rule(), SYS)]);
    let out = parallel(&stores, &run, &pols, 30, |i| {
        let account = if i % 2 == 0 { "ACC-1" } else { "ACC-2" };
        (TRANSFER, json!({"account_id": account, "amount": 5000}))
    })
    .await;
    all_pass_or_denied_by(&out, "transfer-total-run");
    // Five of 5 000 per account fit 25 000.
    assert_eq!(passed(&out), 10);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn parallel_approvals_and_declines_of_one_loan_dispatch_exactly_one_across_two_replicas() {
    let stores = replicas().await;
    let run = Arc::new(new_run());
    let pols = Arc::new(vec![compile(&exclusive_rule(), SYS)]);
    let out = parallel(&stores, &run, &pols, 16, |i| {
        let a = if i % 2 == 0 {
            APPROVE_LOAN
        } else {
            DECLINE_LOAN
        };
        (a, json!({"loan_id": "L-7"}))
    })
    .await;
    all_pass_or_denied_by(&out, "approve-or-decline");
    let sides: Vec<&str> = out
        .iter()
        .filter(|(_, a)| *a == Acting::Pass)
        .map(|(a, _)| *a)
        .collect();
    // The same side again is no conflict: every step of the side that went
    // first passes, and none of the other side.
    assert!(!sides.is_empty());
    assert!(
        sides.iter().all(|s| *s == sides[0]),
        "both sides were dispatched: {sides:?}"
    );
    assert_eq!(sides.len(), 8, "every step of the first side passes");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn one_approve_and_one_decline_in_parallel_dispatch_exactly_one() {
    // Many runs, each racing one approval against one decline: never both.
    let stores = replicas().await;
    let pols = Arc::new(vec![compile(&exclusive_rule(), SYS)]);
    for _ in 0..25 {
        let run = Arc::new(new_run());
        let out = parallel(&stores, &run, &pols, 2, |i| {
            let a = if i == 0 { APPROVE_LOAN } else { DECLINE_LOAN };
            (a, json!({"loan_id": "L-1"}))
        })
        .await;
        all_pass_or_denied_by(&out, "approve-or-decline");
        assert_eq!(passed(&out), 1, "{out:?}");
    }
}

/// An approval of `case` already recorded and final in `run`.
async fn approved(store: &HistoryStore, run: &RunRef, pols: &[&CompiledPolicy], case: &str) {
    let (acting, seq) = step(
        store,
        run,
        pols,
        SYS,
        APPROVE,
        json!({"case_id": case}),
        Some((crate::run_policies::response(), BTreeMap::new())),
    )
    .await;
    assert_eq!(acting, Acting::Pass);
    assert!(seq.is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn two_parallel_wires_on_one_approval_dispatch_exactly_one_across_two_replicas() {
    let stores = replicas().await;
    let pols = Arc::new(vec![compile(&once_per_rule(), SYS)]);
    for _ in 0..25 {
        let run = Arc::new(new_run());
        let refs: Vec<&CompiledPolicy> = pols.iter().collect();
        approved(&stores[0], &run, &refs, "C-9").await;
        let out = parallel(&stores, &run, &pols, 2, |_| {
            (WIRE, json!({"case_id": "C-9"}))
        })
        .await;
        all_pass_or_denied_by(&out, "one-wire-per-approval");
        assert_eq!(passed(&out), 1, "{out:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn ten_parallel_wires_on_two_approvals_dispatch_exactly_one() {
    // A newer approval re-enables a wire only after it: two approvals made
    // before the wires enable one wire, the newest.
    let stores = replicas().await;
    let pols = Arc::new(vec![compile(&once_per_rule(), SYS)]);
    let run = Arc::new(new_run());
    let refs: Vec<&CompiledPolicy> = pols.iter().collect();
    approved(&stores[0], &run, &refs, "C-1").await;
    approved(&stores[1], &run, &refs, "C-1").await;
    let out = parallel(&stores, &run, &pols, 10, |_| {
        (WIRE, json!({"case_id": "C-1"}))
    })
    .await;
    all_pass_or_denied_by(&out, "one-wire-per-approval");
    assert_eq!(passed(&out), 1, "{out:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_refused_transfer_counts_nothing_toward_the_total() {
    let store = store().await;
    let run = new_run();
    let pols = [compile(&sum_rule(), SYS)];
    let refs: Vec<&CompiledPolicy> = pols.iter().collect();
    let t = |amount| json!({"account_id": "ACC-1", "amount": amount});
    assert_eq!(
        step(&store, &run, &refs, SYS, TRANSFER, t(20000), None)
            .await
            .0,
        Acting::Pass
    );
    // Over: refused, and a refused step is not a request match.
    assert!(matches!(
        step(&store, &run, &refs, SYS, TRANSFER, t(6000), None)
            .await
            .0,
        Acting::Deny(_)
    ));
    assert_eq!(
        step(&store, &run, &refs, SYS, TRANSFER, t(5000), None)
            .await
            .0,
        Acting::Pass,
        "20 000 + 5 000 = 25 000 fits exactly"
    );
}

// An event the history holds is decoded back to the same event (the list
// fact included): the race tests above judge what the store returns.
#[test]
fn a_delegate_event_round_trips_with_its_records() {
    use brutor_gateway_core::services::run_history::{SealedElement, decode_event, encode_event};
    let e = RunEvent {
        seq: 8,
        action: "a2a:screener".into(),
        ai_system_id: SYS.into(),
        decision: Decision::Allowed,
        phase: Phase::Response,
        state: State::Final,
        provenance: Provenance::DelegateReported,
        requested_at_ms: now_ms(),
        completed_at_ms: Some(now_ms()),
        inputs: BTreeMap::new(),
        facts: BTreeMap::from([(
            "records".to_owned(),
            Scalar::List(vec![SealedElement {
                kind: "application".into(),
                id_hmac: format!("rid1:kr-000000000001:{}", "a".repeat(64)),
                version: "14".into(),
            }]),
        )]),
        facts_state: FactsState::Extracted,
        inputs_hmac_kid: None,
        facts_hmac_kid: None,
        final_reason: None,
        proxy_log_id: "log-1".into(),
        activation_ids: Vec::new(),
    };
    assert_eq!(decode_event(&encode_event(&e)).unwrap(), e);
}
