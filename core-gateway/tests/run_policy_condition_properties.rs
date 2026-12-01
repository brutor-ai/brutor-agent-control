// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Properties of run policies with conditions, over random histories and
//! conditions drawn from the shared cases' expressions: the verdict is
//! deterministic and independent of the order of the policies and the
//! events; a condition only ever tightens (adding a rule, with or without a
//! condition, never loosens a verdict); and a rule whose condition can
//! never decide gives that rule's strictest verdict.

use std::collections::BTreeMap;

use brutor_gateway_core::services::run_facts::{Extractor, FactsKey, FactsKeys};
use brutor_gateway_core::services::run_history::{
    Decision, FactsState, Phase, Provenance, RunEvent, RunHistory, Scalar, State,
};
use brutor_gateway_core::services::run_policy::{
    self, Acting, CompiledPolicy, HistoryState, StepCtx, StoredPolicy,
};
use proptest::prelude::*;
use serde_json::{Value, json};

const TRANSFER: &str = "mcp:payments/transfer_funds";
const LIMIT: &str = "mcp:risk/credit_limit";
const SYS: &str = "sys-payments";
const NOW_MS: i64 = 1_796_126_400_000;

fn keys() -> FactsKeys {
    FactsKeys::single(FactsKey::from_bytes("prop", [7u8; 32]))
}

fn extractors() -> Vec<Extractor> {
    vec![
        Extractor::from_json(&json!({"action": LIMIT, "phase": "response", "facts": [
            {"name": "status", "path": "/structuredContent/status", "type": "string"},
            {"name": "customer_id", "path": "/structuredContent/customer_id", "type": "string"},
            {"name": "limit_eur", "path": "/structuredContent/limit_eur", "type": "number"}]}))
        .unwrap(),
    ]
}

const RULE_CONDITIONS: &[Option<&str>] = &[
    None,
    Some("has(action.args.amount) && action.args.amount > 10000"),
    Some("action.args.amount > 10000"),
    Some("action.args.nothing > 1"),
];
const EVENT_CONDITIONS: &[Option<&str>] = &[
    None,
    Some("event.facts.limit_eur >= action.args.amount"),
    Some("event.facts.limit_eur >= 25000"),
    Some("event.facts.nothing > 1"),
];

fn rule(id: &str, cond: Option<&str>, ev_cond: Option<&str>, kind: &str) -> CompiledPolicy {
    let mut event = json!({"action": LIMIT, "phase": "response",
        "where": {"fact": "status", "eq": "approved"}});
    if let Some(c) = ev_cond {
        event["condition"] = Value::from(c);
    }
    let mut r = json!({"id": id, "kind": kind, "applies_to": {"action": TRANSFER}, "event": event,
        "correlate": {"event_fact": "customer_id", "action_arg": "/customer_id"},
        "within": "PT1H", "effect": "deny", "mode": "enforce"});
    if let Some(c) = cond {
        r["condition"] = Value::from(c);
    }
    run_policy::compile(
        &StoredPolicy::from_rule(&r, 1, true),
        &extractors(),
        &[],
        SYS,
        &keys(),
        &Default::default(),
    )
    .unwrap()
}

fn limit_event(seq: u32, limit: Option<i64>, ago_s: i64) -> RunEvent {
    let mut facts = BTreeMap::new();
    facts.insert("status".to_string(), Scalar::Str("approved".into()));
    facts.insert("customer_id".to_string(), Scalar::Str("c-1".into()));
    if let Some(l) = limit {
        facts.insert("limit_eur".to_string(), Scalar::Int(l));
    }
    let t = NOW_MS - ago_s * 1000;
    RunEvent {
        seq,
        action: LIMIT.into(),
        ai_system_id: SYS.into(),
        decision: Decision::Allowed,
        phase: Phase::Response,
        state: State::Final,
        provenance: Provenance::GatewayObserved,
        requested_at_ms: t - 1000,
        completed_at_ms: Some(t),
        inputs: BTreeMap::new(),
        facts,
        facts_state: FactsState::Extracted,
        inputs_hmac_kid: None,
        facts_hmac_kid: None,
        final_reason: None,
        proxy_log_id: format!("log-{seq}"),
        activation_ids: Vec::new(),
    }
}

fn judge(
    pols: &[&CompiledPolicy],
    hist: &[RunEvent],
    amount: Option<i64>,
) -> run_policy::RunVerdict {
    let k = keys();
    let args = match amount {
        Some(a) => json!({"customer_id": "c-1", "amount": a}),
        None => json!({"customer_id": "c-1"}),
    };
    let ctx = StepCtx {
        action: TRANSFER,
        ai_system_id: SYS,
        args: Some(&args),
        now_ms: NOW_MS,
        keys: &k,
        records: brutor_gateway_core::services::run_policy::RecordKeys {
            keys: &brutor_gateway_core::services::record_id::UnavailableRecordIdKeys,
            tenant_id: "default",
        },
        live: &[],
    };
    let h = RunHistory {
        hot: hist.to_vec(),
        ..RunHistory::default()
    };
    run_policy::judge_step(&ctx, &h, pols, HistoryState::Ok)
}

fn rank(a: &Acting) -> u8 {
    match a {
        Acting::Pass => 0,
        Acting::Warn(_) => 1,
        Acting::Hold(_) => 2,
        Acting::Deny(_) | Acting::Unavailable { .. } => 3,
    }
}

fn history() -> impl Strategy<Value = Vec<RunEvent>> {
    prop::collection::vec((prop::option::of(0i64..40_000), 0i64..5_000), 0..12).prop_map(|v| {
        v.into_iter()
            .enumerate()
            .map(|(i, (l, ago))| limit_event(i as u32 + 1, l, ago))
            .collect()
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn verdicts_are_deterministic_and_order_independent(
        hist in history(),
        amount in prop::option::of(0i64..30_000),
        a in 0..RULE_CONDITIONS.len(), b in 0..EVENT_CONDITIONS.len(),
        c in 0..RULE_CONDITIONS.len(), d in 0..EVENT_CONDITIONS.len(),
    ) {
        let p1 = rule("rp-a", RULE_CONDITIONS[a], EVENT_CONDITIONS[b], "requires");
        let p2 = rule("rp-b", RULE_CONDITIONS[c], EVENT_CONDITIONS[d], "forbids_after");
        let one = judge(&[&p1, &p2], &hist, amount);
        prop_assert_eq!(&one, &judge(&[&p1, &p2], &hist, amount));
        let mut rev = hist.clone();
        rev.reverse();
        prop_assert_eq!(&one, &judge(&[&p2, &p1], &rev, amount));
    }

    #[test]
    fn adding_a_rule_never_loosens(
        hist in history(),
        amount in prop::option::of(0i64..30_000),
        a in 0..RULE_CONDITIONS.len(), b in 0..EVENT_CONDITIONS.len(),
        c in 0..RULE_CONDITIONS.len(), d in 0..EVENT_CONDITIONS.len(),
    ) {
        let base = rule("rp-a", RULE_CONDITIONS[a], EVENT_CONDITIONS[b], "requires");
        let extra = rule("rp-b", RULE_CONDITIONS[c], EVENT_CONDITIONS[d], "requires");
        let alone = judge(&[&base], &hist, amount);
        let both = judge(&[&base, &extra], &hist, amount);
        prop_assert!(rank(&both.acting) >= rank(&alone.acting), "{:?} then {:?}", alone, both);
    }

    #[test]
    fn a_condition_that_never_decides_gives_the_strictest_verdict(
        hist in history(),
        amount in prop::option::of(0i64..30_000),
    ) {
        // Its rule condition cannot decide: the rule applies. Its event
        // condition cannot decide: no event satisfies. Deny, always.
        let p = rule("rp-x", Some("action.args.nothing > 1"), Some("event.facts.nothing > 1"), "requires");
        let v = judge(&[&p], &hist, amount);
        prop_assert_eq!(&v.acting, &Acting::Deny("rp-x".into()));
        // And a condition is never looser than its rule without one.
        let plain = rule("rp-x", None, None, "requires");
        let with_ev = rule("rp-x", None, Some("event.facts.limit_eur >= 25000"), "requires");
        prop_assert!(rank(&judge(&[&with_ev], &hist, amount).acting) >= rank(&judge(&[&plain], &hist, amount).acting));
    }
}
