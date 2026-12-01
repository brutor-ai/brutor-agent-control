// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Conditions on the capped kinds (`sum_at_most`, `exclusive`, `once_per`)
//! and on `consumes`, as the gateway enforces them (OWNER-QUEUE 44).
//!
//! * An event condition on a capped matcher narrows what the rule counts:
//!   an event it is `false` for is not counted (`sum_at_most`, `exclusive`)
//!   or does not enable (`once_per`); one it cannot decide resolves to the
//!   stricter value (counted; does not enable). `sum_at_most`'s condition
//!   is charge-time (over the event alone), so its summary folds exactly;
//!   the decision-time ones cannot be judged over a folded event, which
//!   resolves strictly too.
//! * A rule condition on any of these kinds decides whether the rule
//!   applies to the step, as on every other kind.
//! * The clause fingerprint does not depend on the written order of a
//!   `where ... in` list, and names each matcher's condition.

use brutor_gateway_core::services::run_facts::{Extractor, FactsKey, FactsKeys};
use brutor_gateway_core::services::run_history::{
    self, ClauseRead, ClauseSummary, Decision, FactsState, Phase, Provenance, RunEvent, RunHistory,
    Scalar, State,
};
use brutor_gateway_core::services::run_policy::kinds::Capped;
use brutor_gateway_core::services::run_policy::{
    self, CompiledPolicy, Condition, HistoryState, RecordKeys, RuleCtx, StepCtx, StoredPolicy,
    Verdict,
};
use serde_json::{Value, json};

const SYS: &str = "sys-capped";
const NOW_MS: i64 = 1_796_126_400_000;
const TRANSFER: &str = "mcp:payments/transfer_funds";
const APPROVE: &str = "mcp:lending/approve_loan";
const DECLINE: &str = "mcp:lending/decline_loan";
const UNDERWRITE: &str = "mcp:underwriter/approve";
const WIRE: &str = "mcp:bank/wire_out";

fn keys() -> FactsKeys {
    FactsKeys::single(FactsKey::from_bytes("capped", [9u8; 32]))
}

fn extractors() -> Vec<Extractor> {
    vec![
        Extractor::from_json(
            &json!({"action": UNDERWRITE, "phase": "response", "facts": [
            {"name": "decision", "path": "/structuredContent/decision", "type": "string"},
            {"name": "case_id", "path": "/structuredContent/case_id", "type": "string"},
            {"name": "limit", "path": "/structuredContent/limit", "type": "number"}]}),
        )
        .unwrap(),
    ]
}

fn compile(rule: &Value) -> CompiledPolicy {
    run_policy::compile(
        &StoredPolicy::from_rule(rule, 1, true),
        &extractors(),
        &[],
        SYS,
        &keys(),
        &Default::default(),
    )
    .unwrap_or_else(|u| panic!("{} does not compile: {u:?}", rule["id"]))
}

fn event(
    seq: u32,
    action: &str,
    phase: Phase,
    inputs: &[(&str, Scalar)],
    facts: &[(&str, Scalar)],
) -> RunEvent {
    let t = NOW_MS - i64::from(100 - seq) * 1000;
    RunEvent {
        seq,
        action: action.into(),
        ai_system_id: SYS.into(),
        decision: Decision::Allowed,
        phase,
        state: State::Final,
        provenance: Provenance::GatewayObserved,
        requested_at_ms: t - 500,
        completed_at_ms: Some(t),
        inputs: inputs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), v.clone()))
            .collect(),
        facts: facts
            .iter()
            .map(|(k, v)| ((*k).to_owned(), v.clone()))
            .collect(),
        facts_state: if facts.is_empty() {
            FactsState::None
        } else {
            FactsState::Extracted
        },
        inputs_hmac_kid: None,
        facts_hmac_kid: None,
        final_reason: None,
        proxy_log_id: format!("log-{seq}"),
        activation_ids: Vec::new(),
    }
}

fn s(v: &str) -> Scalar {
    Scalar::Str(v.into())
}

fn ctx<'a>(action: &'a str, args: &'a Value, k: &'a FactsKeys) -> StepCtx<'a> {
    StepCtx {
        action,
        ai_system_id: SYS,
        args: Some(args),
        now_ms: NOW_MS,
        keys: k,
        records: RecordKeys {
            keys: &brutor_gateway_core::services::record_id::UnavailableRecordIdKeys,
            tenant_id: "default",
        },
        live: &[],
    }
}

/// The policy's verdict on a step over `hist`, all hot, and with the events
/// up to `fold_through` folded into the clause's summary.
fn judge_tiers(
    p: &CompiledPolicy,
    action: &str,
    args: Value,
    hist: &[RunEvent],
    fold_through: u32,
) -> (Verdict, Option<String>) {
    let k = keys();
    let c = ctx(action, &args, &k);
    let (folded, hot): (Vec<&RunEvent>, Vec<&RunEvent>) =
        hist.iter().partition(|e| e.seq <= fold_through);
    let mut history = RunHistory {
        hot: hot.into_iter().cloned().collect(),
        ..RunHistory::default()
    };
    if fold_through > 0 {
        let mut sum = ClauseSummary::empty(p.kind);
        run_history::fold(p, SYS, &mut sum, folded.iter().copied(), NOW_MS).unwrap();
        let ck: Vec<String> = run_policy::step_ckeys(p, &c);
        history
            .summaries
            .insert(p.cfp.clone(), ClauseRead::of(&sum, &ck));
        history.compacted_through = sum.through.max(fold_through);
    }
    let v = run_policy::judge_step(&c, &history, &[p], HistoryState::Ok);
    match v.per_policy.first() {
        None => (Verdict::Pass, None),
        Some(pv) => (pv.verdict, pv.reason.map(|r| r.as_str().to_owned())),
    }
}

fn judge(
    p: &CompiledPolicy,
    action: &str,
    args: Value,
    hist: &[RunEvent],
) -> (Verdict, Option<String>) {
    judge_tiers(p, action, args, hist, 0)
}

fn compiled_cond(c: &Option<Condition>) -> bool {
    matches!(c, Some(Condition::Compiled(_)))
}

// ---------------------------------------------------------------------------
// sum_at_most
// ---------------------------------------------------------------------------

fn sum_rule(event_cond: Option<&str>, rule_cond: Option<&str>) -> Value {
    let mut ev = json!({"action": TRANSFER, "phase": "request"});
    if let Some(c) = event_cond {
        ev["condition"] = json!(c);
    }
    let mut r = json!({"id": "transfer-total", "kind": "sum_at_most",
        "applies_to": {"action": TRANSFER}, "event": ev, "sum": "/amount", "max": "25000",
        "correlate": {"event_input": "/account_id", "action_arg": "/account_id"},
        "effect": "deny", "mode": "enforce"});
    if let Some(c) = rule_cond {
        r["condition"] = json!(c);
    }
    r
}

fn transfer(seq: u32, amount: i64, currency: Option<&str>) -> RunEvent {
    let mut inputs = vec![
        ("/account_id", s("ACC-1")),
        ("/amount", Scalar::Int(amount)),
    ];
    if let Some(c) = currency {
        inputs.push(("/currency", s(c)));
    }
    event(seq, TRANSFER, Phase::Request, &inputs, &[])
}

fn transfer_args(amount: i64) -> Value {
    json!({"account_id": "ACC-1", "amount": amount, "currency": "EUR"})
}

#[test]
fn sum_at_most_compiles_its_event_condition() {
    let p = compile(&sum_rule(Some("event.inputs.currency == \"EUR\""), None));
    let Some(Capped::SumAtMost(sm)) = &p.capped else {
        panic!("not a sum_at_most")
    };
    assert!(
        compiled_cond(&sm.event.condition),
        "the event condition was dropped"
    );
}

#[test]
fn sum_at_most_does_not_count_an_event_its_condition_excludes() {
    let p = compile(&sum_rule(Some("event.inputs.currency == \"EUR\""), None));
    let hist = [
        transfer(1, 20_000, Some("USD")),
        transfer(2, 20_000, Some("EUR")),
    ];
    for through in [0, 1, 2] {
        assert_eq!(
            judge_tiers(&p, TRANSFER, transfer_args(1_000), &hist, through),
            (Verdict::Pass, None),
            "folded through {through}: the USD transfer is not counted"
        );
    }
}

#[test]
fn sum_at_most_counts_an_event_its_condition_includes() {
    let p = compile(&sum_rule(Some("event.inputs.currency == \"EUR\""), None));
    let hist = [
        transfer(1, 20_000, Some("EUR")),
        transfer(2, 4_500, Some("EUR")),
    ];
    for through in [0, 1, 2] {
        assert_eq!(
            judge_tiers(&p, TRANSFER, transfer_args(1_000), &hist, through),
            (Verdict::Deny, Some("limit_reached".into())),
            "folded through {through}"
        );
    }
}

#[test]
fn sum_at_most_counts_an_event_its_condition_cannot_decide() {
    // No recorded currency: the condition errors, and the event counts.
    let p = compile(&sum_rule(Some("event.inputs.currency == \"EUR\""), None));
    let hist = [transfer(1, 20_000, None), transfer(2, 4_500, Some("EUR"))];
    for through in [0, 1, 2] {
        assert_eq!(
            judge_tiers(&p, TRANSFER, transfer_args(1_000), &hist, through).0,
            Verdict::Deny,
            "folded through {through}"
        );
    }
}

#[test]
fn sum_at_most_records_what_its_event_condition_reads() {
    let p = compile(&sum_rule(Some("event.inputs.currency == \"EUR\""), None));
    let ptrs = run_policy::input_pointers(&[&p], TRANSFER);
    assert!(ptrs.contains_key("/currency"), "{ptrs:?}");
}

#[test]
fn a_changed_event_condition_is_a_new_clause() {
    let a = compile(&sum_rule(Some("event.inputs.currency == \"EUR\""), None));
    let b = compile(&sum_rule(Some("event.inputs.currency == \"USD\""), None));
    let none = compile(&sum_rule(None, None));
    assert_ne!(a.cfp, b.cfp);
    assert_ne!(a.cfp, none.cfp);
}

// ---------------------------------------------------------------------------
// exclusive
// ---------------------------------------------------------------------------

fn exclusive_rule(decline_cond: Option<&str>) -> Value {
    let mut decline = json!({"action": DECLINE, "phase": "request"});
    if let Some(c) = decline_cond {
        decline["condition"] = json!(c);
    }
    json!({"id": "approve-or-decline", "kind": "exclusive",
        "sides": [{"action": APPROVE, "phase": "request"}, decline],
        "correlate": {"event_input": "/application_id", "action_arg": "/application_id"},
        "effect": "deny", "mode": "enforce"})
}

fn decline(seq: u32, reason: Option<&str>) -> RunEvent {
    let mut inputs = vec![("/application_id", s("APP-1"))];
    if let Some(r) = reason {
        inputs.push(("/reason", s(r)));
    }
    event(seq, DECLINE, Phase::Request, &inputs, &[])
}

const NOT_DUPLICATE: &str = "event.inputs.reason != \"duplicate\"";

#[test]
fn exclusive_compiles_each_sides_condition() {
    let p = compile(&exclusive_rule(Some(NOT_DUPLICATE)));
    let Some(Capped::Exclusive(x)) = &p.capped else {
        panic!("not an exclusive")
    };
    assert!(x.sides[0].condition.is_none());
    assert!(
        compiled_cond(&x.sides[1].condition),
        "the side condition was dropped"
    );
    let ptrs = run_policy::input_pointers(&[&p], DECLINE);
    assert!(ptrs.contains_key("/reason"), "{ptrs:?}");
}

#[test]
fn exclusive_does_not_count_an_event_its_condition_excludes() {
    let p = compile(&exclusive_rule(Some(NOT_DUPLICATE)));
    let hist = [decline(1, Some("duplicate"))];
    assert_eq!(
        judge(&p, APPROVE, json!({"application_id": "APP-1"}), &hist),
        (Verdict::Pass, None)
    );
}

#[test]
fn exclusive_counts_an_event_its_condition_includes() {
    let p = compile(&exclusive_rule(Some(NOT_DUPLICATE)));
    let hist = [decline(1, Some("duplicate")), decline(2, Some("risk"))];
    assert_eq!(
        judge(&p, APPROVE, json!({"application_id": "APP-1"}), &hist),
        (Verdict::Deny, Some("other_side_taken".into()))
    );
}

#[test]
fn exclusive_counts_an_event_its_condition_cannot_decide() {
    let p = compile(&exclusive_rule(Some(NOT_DUPLICATE)));
    let hist = [decline(1, None)];
    assert_eq!(
        judge(&p, APPROVE, json!({"application_id": "APP-1"}), &hist),
        (Verdict::Deny, Some("condition_error".into()))
    );
}

#[test]
fn exclusive_condition_reads_the_pending_step() {
    // A decision-time side: the condition may read the step being decided.
    let p = compile(&exclusive_rule(Some(
        "event.inputs.reason != action.args.waiver",
    )));
    let hist = [decline(1, Some("duplicate"))];
    let approve = |w: &str| json!({"application_id": "APP-1", "waiver": w});
    assert_eq!(
        judge(&p, APPROVE, approve("duplicate"), &hist),
        (Verdict::Pass, None)
    );
    assert_eq!(
        judge(&p, APPROVE, approve("other"), &hist),
        (Verdict::Deny, Some("other_side_taken".into()))
    );
}

#[test]
fn exclusive_counts_a_folded_event_its_condition_cannot_be_judged_on() {
    // Folded, the event's condition cannot be judged against the step: it
    // counts (the stricter value), and the refusal says why.
    let p = compile(&exclusive_rule(Some(NOT_DUPLICATE)));
    let hist = [decline(1, Some("duplicate"))];
    assert_eq!(
        judge_tiers(&p, APPROVE, json!({"application_id": "APP-1"}), &hist, 1),
        (Verdict::Deny, Some("condition_budget".into()))
    );
    // Unconditioned, the folded side is simply taken.
    let plain = compile(&exclusive_rule(None));
    assert_eq!(
        judge_tiers(
            &plain,
            APPROVE,
            json!({"application_id": "APP-1"}),
            &hist,
            1
        ),
        (Verdict::Deny, Some("other_side_taken".into()))
    );
}

// ---------------------------------------------------------------------------
// once_per
// ---------------------------------------------------------------------------

const COVERS: &str = "event.facts.limit >= action.args.amount";

fn once_rule(per_cond: Option<&str>) -> Value {
    let mut per = json!({"action": UNDERWRITE, "phase": "response",
        "where": {"fact": "decision", "eq": "approved"}});
    if let Some(c) = per_cond {
        per["condition"] = json!(c);
    }
    json!({"id": "one-wire-per-approval", "kind": "once_per", "applies_to": {"action": WIRE},
        "per": per, "correlate": {"event_fact": "case_id", "action_arg": "/case_id"},
        "effect": "deny", "mode": "enforce"})
}

fn approval(seq: u32, limit: Option<i64>) -> RunEvent {
    let mut facts = vec![("decision", s("approved")), ("case_id", s("C-1"))];
    if let Some(l) = limit {
        facts.push(("limit", Scalar::Int(l)));
    }
    event(seq, UNDERWRITE, Phase::Response, &[], &facts)
}

fn wire(amount: i64) -> Value {
    json!({"case_id": "C-1", "amount": amount})
}

#[test]
fn once_per_compiles_its_enabling_condition() {
    let p = compile(&once_rule(Some(COVERS)));
    let Some(Capped::OncePer(o)) = &p.capped else {
        panic!("not a once_per")
    };
    assert!(
        compiled_cond(&o.per.condition),
        "the per condition was dropped"
    );
}

#[test]
fn once_per_is_not_enabled_by_an_event_its_condition_excludes() {
    let p = compile(&once_rule(Some(COVERS)));
    let hist = [approval(1, Some(1_000))];
    assert_eq!(
        judge(&p, WIRE, wire(5_000), &hist),
        (Verdict::Deny, Some("no_enabling_event".into()))
    );
}

#[test]
fn once_per_is_enabled_by_an_event_its_condition_includes() {
    let p = compile(&once_rule(Some(COVERS)));
    let hist = [approval(1, Some(10_000)), approval(2, Some(1_000))];
    // The newer approval does not cover 5,000; the older one does.
    assert_eq!(judge(&p, WIRE, wire(5_000), &hist), (Verdict::Pass, None));
    assert_eq!(judge(&p, WIRE, wire(500), &hist), (Verdict::Pass, None));
}

#[test]
fn once_per_is_not_enabled_by_an_event_its_condition_cannot_decide() {
    let p = compile(&once_rule(Some(COVERS)));
    let hist = [approval(1, None)];
    assert_eq!(
        judge(&p, WIRE, wire(500), &hist),
        (Verdict::Deny, Some("condition_error".into()))
    );
}

#[test]
fn once_per_is_not_enabled_by_a_folded_event_its_condition_cannot_be_judged_on() {
    let p = compile(&once_rule(Some(COVERS)));
    let hist = [approval(1, Some(10_000))];
    assert_eq!(
        judge_tiers(&p, WIRE, wire(500), &hist, 0),
        (Verdict::Pass, None)
    );
    assert_eq!(judge_tiers(&p, WIRE, wire(500), &hist, 1).0, Verdict::Deny);
    // Unconditioned, the folded approval enables.
    let plain = compile(&once_rule(None));
    assert_eq!(
        judge_tiers(&plain, WIRE, wire(500), &hist, 1),
        (Verdict::Pass, None)
    );
}

// ---------------------------------------------------------------------------
// Rule conditions on the capped kinds and `consumes`
// ---------------------------------------------------------------------------

fn core_validates(rule: &Value) -> bool {
    let exs = extractors();
    let ctx = RuleCtx {
        extractors: &exs,
        provenances: &[],
        path_id: None,
        policy_count: 0,
    };
    run_policy::validate_rule(rule, &ctx).is_ok()
}

#[test]
fn every_capped_kind_and_consumes_takes_a_rule_condition() {
    let cond = "has(action.args.amount) && action.args.amount > 100";
    let mut rules = vec![
        sum_rule(None, Some(cond)),
        exclusive_rule(None),
        once_rule(None),
    ];
    rules[1]["condition"] = json!(cond);
    rules[2]["condition"] = json!(cond);
    for r in &rules {
        assert!(core_validates(r), "{} refused", r["kind"]);
        let p = compile(r);
        assert!(
            compiled_cond(&p.condition),
            "{}: the rule condition was dropped",
            r["kind"]
        );
    }
    let consumes = json!({"id": "recommend-on-fresh-screening", "kind": "consumes",
        "applies_to": {"action": "mcp:brutor-demo-applications/applications_set_recommendation"},
        "condition": cond,
        "outcome": {"dependency": "dep-loans-to-screener", "id": "screening_completed"},
        "match": {"record": {"kind": "application", "action_arg": "/application_id"}},
        "effect": "deny", "mode": "enforce"});
    assert!(core_validates(&consumes), "consumes refused");
    let p = compile(&consumes);
    assert!(
        compiled_cond(&p.condition),
        "consumes: the rule condition was dropped"
    );
}

#[test]
fn a_rule_condition_decides_whether_a_capped_rule_applies() {
    let p = compile(&sum_rule(None, Some("action.args.amount > 100")));
    let hist = [transfer(1, 25_000, Some("EUR"))];
    // 50 is not over 100: the cap does not apply to the step.
    assert_eq!(
        judge(&p, TRANSFER, transfer_args(50), &hist),
        (Verdict::Pass, None)
    );
    assert_eq!(
        judge(&p, TRANSFER, transfer_args(500), &hist),
        (Verdict::Deny, Some("limit_reached".into()))
    );
    // What the rule condition reads is recorded on the step.
    let ptrs = run_policy::input_pointers(&[&p], TRANSFER);
    assert!(ptrs.contains_key("/amount"), "{ptrs:?}");
}

#[test]
fn a_confines_takes_no_condition() {
    let r = json!({"id": "only-reads", "kind": "confines", "applies_to": {"action": "*"},
        "during": {"skill": "research"}, "allow": ["mcp:docs/*"], "condition": "true",
        "effect": "deny", "mode": "enforce"});
    assert!(!core_validates(&r));
}

// ---------------------------------------------------------------------------
// The clause fingerprint and the order of an `in` list
// ---------------------------------------------------------------------------

fn with_in(mut r: Value, at: &str, list: Value) -> Value {
    r.pointer_mut(at).unwrap()["where"] = json!({"fact": "decision", "in": list});
    r
}

#[test]
fn the_written_order_of_an_in_list_is_not_part_of_the_clause() {
    let ab = json!(["approved", "conditional", "referred"]);
    let ba = json!(["referred", "approved", "conditional"]);
    let changed = json!(["approved", "conditional"]);
    let at_most = json!({"id": "few-approvals", "kind": "at_most", "applies_to": {"action": WIRE},
        "event": {"action": UNDERWRITE, "phase": "response"}, "n": 2,
        "effect": "deny", "mode": "enforce"});
    let requires = json!({"id": "approved-first", "kind": "requires", "applies_to": {"action": WIRE},
        "event": {"action": UNDERWRITE, "phase": "response"},
        "invalidated_by": {"action": UNDERWRITE, "phase": "response"},
        "effect": "deny", "mode": "enforce"});
    let cases = [
        (at_most.clone(), "/event"),
        (requires.clone(), "/event"),
        (requires, "/invalidated_by"),
        (once_rule(None), "/per"),
    ];
    for (rule, at) in cases {
        let a = compile(&with_in(rule.clone(), at, ab.clone()));
        let b = compile(&with_in(rule.clone(), at, ba.clone()));
        let c = compile(&with_in(rule.clone(), at, changed.clone()));
        assert_eq!(a.cfp, b.cfp, "{} {at}: a reordered in list", rule["kind"]);
        assert_eq!(
            a, b,
            "{} {at}: a reordered in list compiles alike",
            rule["kind"]
        );
        assert_ne!(a.cfp, c.cfp, "{} {at}: a changed in list", rule["kind"]);
    }
}
