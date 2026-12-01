// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Properties of the complete run-policy engine over random histories
//! (deterministic seeds):
//!
//! * **tier equivalence** for `sum_at_most`, `exclusive`, `once_per` and
//!   `consumes`, with windows and freshness members: the verdict and reason
//!   over the hot events plus the summary folded from the rest equal those
//!   over the whole history, at every split point;
//! * **batch independence**: folding in batches of 1, 7 and 256 gives the
//!   same summary as one pass;
//! * **`consumes` agreement**: the compiled rule fails exactly when the
//!   diagnosis names a reason, under rotated and unavailable keys;
//! * **`requires`, `forbids_after` and `at_most` with freshness** judge the same over the tiers as over
//!   the whole history (their summaries keep each event's deadline);
//! * **the engine end to end**: every kind compiled by the gateway's
//!   compile, folded by the run history's fold and judged by its one
//!   judgement, the same over the tiers as over the whole history.

use std::collections::BTreeMap;

use brutor_gateway_core::services::record_id::{self, FixedRecordIdKeys, RecordIdKey};
use brutor_gateway_core::services::run_facts::{Extractor, FactsKey, FactsKeys};
use brutor_gateway_core::services::run_history::{
    self, ClauseRead, Decision, FactsState, Phase, Provenance, RunEvent, RunHistory, Scalar,
    SealedElement, State,
};
use brutor_gateway_core::services::run_policy::consumes::{
    self, Consumes, ConsumesSummary, Correlator,
};
use brutor_gateway_core::services::run_policy::kinds::{self, Capped, CappedSummary, Folded};
use brutor_gateway_core::services::run_policy::{
    self, CompiledPolicy, HistoryState, RecordKeys, StepCtx, StoredPolicy,
};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use serde_json::{Value, json};

const NOW: i64 = 1_796_126_400_000;
const HISTORIES: u64 = 300;

fn fk() -> FactsKeys {
    FactsKeys::single(FactsKey::from_bytes("prop", [7u8; 32]))
}

fn extractors() -> Vec<Extractor> {
    let ex = json!({"action": "mcp:u/approve", "phase": "response", "facts": [
        {"name": "case_id", "path": "/structuredContent/case_id", "type": "string"},
        {"name": "valid_until", "path": "/structuredContent/valid_until", "type": "timestamp"},
        {"name": "approved_at", "path": "/structuredContent/approved_at", "type": "timestamp"}]});
    vec![Extractor::from_json(&ex).unwrap()]
}

fn capped_rules() -> Vec<Value> {
    let cor = json!({"event_input": "/a", "action_arg": "/a"});
    let fcor = json!({"event_fact": "case_id", "action_arg": "/a"});
    vec![
        json!({"id": "sum-run", "kind": "sum_at_most", "applies_to": {"action": "mcp:p/transfer"},
            "event": {"action": "mcp:p/transfer", "phase": "request"}, "sum": "/amount",
            "max": "250", "correlate": cor, "effect": "deny", "mode": "enforce"}),
        json!({"id": "sum-window", "kind": "sum_at_most", "applies_to": {"action": "mcp:p/transfer"},
            "event": {"action": "mcp:p/transfer", "phase": "response"}, "sum": "/amount",
            "max": "90.5", "correlate": cor, "within": "PT1H", "effect": "deny", "mode": "enforce"}),
        json!({"id": "approve-or-decline", "kind": "exclusive", "sides": [
            {"action": "mcp:l/approve_loan", "phase": "request"},
            {"action": "mcp:l/decline_loan", "phase": "response"}], "correlate": cor,
            "effect": "deny", "mode": "enforce"}),
        json!({"id": "fresh-sides", "kind": "exclusive", "sides": [
            {"action": "mcp:u/approve", "phase": "response", "fresh_until": {"fact": "valid_until"}},
            {"action": "mcp:l/decline_loan", "phase": "request"}], "correlate": cor,
            "effect": "deny", "mode": "enforce"}),
        json!({"id": "wire-once", "kind": "once_per", "applies_to": {"action": "mcp:b/wire"},
            "per": {"action": "mcp:u/approve", "phase": "response"}, "correlate": fcor,
            "within": "PT1H", "effect": "deny", "mode": "enforce"}),
        json!({"id": "wire-fresh", "kind": "once_per", "applies_to": {"action": "mcp:b/wire"},
            "per": {"action": "mcp:u/approve", "phase": "response",
                    "max_age": {"from_fact": "approved_at", "seconds": 900}},
            "correlate": fcor, "effect": "deny", "mode": "enforce"}),
    ]
}

fn ev(rng: &mut StdRng, seq: u32, t: i64) -> RunEvent {
    let action = [
        "mcp:p/transfer",
        "mcp:l/approve_loan",
        "mcp:l/decline_loan",
        "mcp:u/approve",
        "mcp:b/wire",
    ][rng.random_range(0..5)];
    let pending = rng.random_bool(0.08);
    let decision = match rng.random_range(0..20) {
        0 => Decision::Held,
        1 => Decision::Refused,
        _ => Decision::Allowed,
    };
    let phase = if pending || action.ends_with("approve_loan") || action.ends_with("wire") {
        Phase::Request
    } else if rng.random_bool(0.85) {
        Phase::Response
    } else {
        Phase::Error
    };
    let key = format!("A-{}", rng.random_range(0..3));
    let mut inputs = BTreeMap::new();
    if rng.random_bool(0.95) {
        inputs.insert("/a".into(), Scalar::Str(key.clone()));
    }
    let amount = match rng.random_range(0..10) {
        0 => Scalar::Str("12.0000005".into()),
        1 => Scalar::Num(0.1),
        2 => Scalar::Int(-5),
        3 => Scalar::Str("x".into()),
        _ => Scalar::Int(rng.random_range(0..60)),
    };
    inputs.insert("/amount".into(), amount);
    let mut facts = BTreeMap::new();
    if !pending && action == "mcp:u/approve" && phase == Phase::Response {
        facts.insert("case_id".into(), Scalar::Str(key));
        if rng.random_bool(0.9) {
            facts.insert(
                "valid_until".into(),
                Scalar::Time(t + rng.random_range(-600_000..3_600_000)),
            );
        }
        if rng.random_bool(0.9) {
            facts.insert(
                "approved_at".into(),
                Scalar::Time(t - rng.random_range(-60_000..1_200_000)),
            );
        }
    }
    RunEvent {
        seq,
        action: action.into(),
        ai_system_id: if rng.random_bool(0.05) {
            "other"
        } else {
            "sys"
        }
        .into(),
        decision,
        phase,
        state: if pending && decision == Decision::Allowed {
            State::Pending
        } else {
            State::Final
        },
        provenance: Provenance::GatewayObserved,
        requested_at_ms: t,
        completed_at_ms: (!pending).then_some(t + 500),
        inputs,
        facts,
        facts_state: FactsState::Extracted,
        inputs_hmac_kid: None,
        facts_hmac_kid: None,
        final_reason: None,
        proxy_log_id: format!("log-{seq}"),
        activation_ids: Vec::new(),
    }
}

fn history(rng: &mut StdRng, n: u32) -> Vec<RunEvent> {
    let mut t = NOW - 2 * 3_600_000;
    (1..=n)
        .map(|s| {
            t += rng.random_range(0..240_000);
            ev(rng, s, t)
        })
        .collect()
}

fn step(rng: &mut StdRng) -> (&'static str, Value, i64) {
    let action = [
        "mcp:p/transfer",
        "mcp:l/approve_loan",
        "mcp:l/decline_loan",
        "mcp:b/wire",
    ][rng.random_range(0..4)];
    let args =
        json!({"a": format!("A-{}", rng.random_range(0..3)), "amount": rng.random_range(0..40)});
    (action, args, NOW + rng.random_range(-3_600_000..600_000))
}

#[test]
fn capped_kinds_judge_the_same_over_the_tiers_at_every_split() {
    let k = fk();
    let exs = extractors();
    let rules: Vec<Capped> = capped_rules()
        .iter()
        .map(|r| {
            kinds::validate(
                r.as_object().unwrap(),
                &run_policy::RuleCtx {
                    extractors: &exs,
                    ..Default::default()
                },
            )
            .unwrap_or_else(|e| panic!("{}: {:?}", r["id"], e.problems));
            Capped::compile(r, &exs, &k).unwrap()
        })
        .collect();
    let mut checked = 0u64;
    for seed in 0..HISTORIES {
        let mut rng = StdRng::seed_from_u64(seed);
        let n = rng.random_range(0..90);
        let all = history(&mut rng, n);
        let (action, args, now) = step(&mut rng);
        let st = kinds::Step {
            action,
            args: Some(&args),
            now_ms: now,
            keys: &k,
        };
        // The fold runs at a gateway time no later than the step's.
        let fold_now = now - rng.random_range(0..1_800_000);
        let mine: Vec<&RunEvent> = all
            .iter()
            .filter(|e| e.ai_system_id == "sys" && e.decision != Decision::Held)
            .collect();
        for r in &rules {
            if !r.applies(
                match r {
                    Capped::OncePer(o) => &o.action,
                    Capped::SumAtMost(s) => &s.event.action,
                    Capped::Exclusive(_) => "",
                },
                action,
            ) {
                continue;
            }
            let whole = kinds::judge(r, &mine, &Folded::None, &st);
            for split in 0..=n {
                let (folded, hot): (Vec<&RunEvent>, Vec<&RunEvent>) = all
                    .iter()
                    .partition(|e| e.seq <= split && e.state == State::Final);
                let mut s = CappedSummary::empty(r);
                s.fold(r, "sys", folded.iter().copied(), fold_now).unwrap();
                let hot_mine: Vec<&RunEvent> = hot
                    .iter()
                    .copied()
                    .filter(|e| e.ai_system_id == "sys" && e.decision != Decision::Held)
                    .collect();
                let tiered = kinds::judge(r, &hot_mine, &s.read(r, &st), &st);
                assert_eq!(
                    (tiered.reason, &tiered.clause, &tiered.correlation_ref),
                    (whole.reason, &whole.clause, &whole.correlation_ref),
                    "seed {seed} split {split} rule {}",
                    r.kind()
                );
                // Batches of 1, 7 and 256 fold to the same summary.
                for b in [1, 7, 256] {
                    let mut sb = CappedSummary::empty(r);
                    for chunk in folded.chunks(b) {
                        sb.fold(r, "sys", chunk.iter().copied(), fold_now).unwrap();
                    }
                    assert_eq!(sb, s, "seed {seed} split {split} batch {b}");
                }
                checked += 1;
            }
        }
    }
    assert!(checked > 1000, "only {checked} judgements compared");
}

/// The record-id key of version `v` of this test's keyring.
fn key_of(v: u8) -> RecordIdKey {
    RecordIdKey::new(&format!("kr-00000000000{v}"), [v; 32]).unwrap()
}

/// A keyring holding versions `vs`; the last seals.
fn key_ring(vs: Vec<u8>) -> FixedRecordIdKeys {
    let current = format!("kr-00000000000{}", vs.last().copied().unwrap_or(1));
    FixedRecordIdKeys::new(vs.into_iter().map(key_of).collect(), &current)
}

fn outcome(rng: &mut StdRng, seq: u32, t: i64) -> RunEvent {
    let pending = rng.random_bool(0.1);
    let mut facts = BTreeMap::new();
    let mut records = Vec::new();
    if !pending && rng.random_bool(0.9) {
        let id = [
            "screening_completed.clear",
            "screening_completed.review",
            "other.done",
        ][rng.random_range(0..3)];
        facts.insert("outcome_id".into(), Scalar::Str(id.into()));
        let declared = rng.random_bool(0.9);
        facts.insert(
            "outcome_conformance".into(),
            Scalar::Str(if declared { "declared" } else { "undeclared" }.into()),
        );
        if declared {
            facts.insert(
                "basis_conformance".into(),
                Scalar::Str(["ok", "capped", "missing"][rng.random_range(0..3)].into()),
            );
        }
        if rng.random_bool(0.9) {
            facts.insert(
                "ruleset".into(),
                Scalar::Str(["fc-rules@2026.11.3", "old@1"][rng.random_range(0..2)].into()),
            );
        }
        if rng.random_bool(0.95) {
            facts.insert(
                "expires".into(),
                Scalar::Time(t + rng.random_range(-600_000..1_800_000)),
            );
        }
        if rng.random_bool(0.9) {
            facts.insert(
                "as_of".into(),
                Scalar::Time(t - rng.random_range(0..1_200_000)),
            );
        }
        let kv: u8 = rng.random_range(1..=3);
        let key = key_of(kv);
        for _ in 0..rng.random_range(1..3) {
            let rid = format!("APP-{}", rng.random_range(0..3));
            let kind = if rng.random_bool(0.9) {
                "application"
            } else {
                "case"
            };
            records.push(SealedElement {
                kind: kind.into(),
                id_hmac: record_id::seal_record(&key, "default", kind, &rid)
                    .as_str()
                    .to_owned(),
                version: ["14", "15"][rng.random_range(0..2)].into(),
            });
        }
    }
    let delegate = rng.random_bool(0.9);
    if delegate && !records.is_empty() {
        facts.insert(run_history::RECORDS_FACT.into(), Scalar::List(records));
    }
    RunEvent {
        seq,
        action: "a2a:screener".into(),
        ai_system_id: "sys".into(),
        decision: Decision::Allowed,
        phase: if pending {
            Phase::Request
        } else {
            Phase::Response
        },
        state: if pending {
            State::Pending
        } else {
            State::Final
        },
        provenance: if delegate {
            Provenance::DelegateReported
        } else {
            Provenance::GatewayObserved
        },
        requested_at_ms: t,
        completed_at_ms: (!pending).then_some(t + 100),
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

#[test]
fn consumes_compiled_rule_fails_exactly_when_a_reason_applies_and_tiers_agree() {
    let cards: BTreeMap<String, String> = [("dep".to_owned(), "screener".to_owned())].into();
    let defs = [
        json!({"id": "c-full", "kind": "consumes", "applies_to": {"action": "mcp:a/commit"},
            "outcome": {"dependency": "dep", "id": "screening_completed"},
            "match": {"record": {"kind": "application", "action_arg": "/id", "version_arg": "/v"},
                      "ruleset": ["fc-rules@2026.11.*"]}, "max_age_seconds": 600,
            "effect": "deny", "mode": "enforce"}),
        json!({"id": "c-variant", "kind": "consumes", "applies_to": {"action": "mcp:a/commit"},
            "outcome": {"dependency": "dep", "id": "screening_completed.clear"},
            "match": {"record": {"kind": "application", "action_arg": "/id"}},
            "effect": "deny", "mode": "enforce"}),
    ];
    let pols: Vec<Consumes> = defs
        .iter()
        .map(|d| Consumes::compile(d, &cards).unwrap())
        .collect();
    let mut checked = 0u64;
    for seed in 0..(HISTORIES * 10) {
        let mut rng = StdRng::seed_from_u64(10_000 + seed);
        // Keys: rotated (1 → 2 → 3), sometimes one unavailable.
        let keys = match rng.random_range(0..4) {
            0 => key_ring(vec![1, 3]),
            1 => key_ring(vec![2, 3]),
            _ => key_ring(vec![1, 2, 3]),
        };
        let n = rng.random_range(0..14);
        let mut t = NOW - 1_800_000;
        let all: Vec<RunEvent> = (1..=n)
            .map(|s| {
                t += rng.random_range(0..200_000);
                outcome(&mut rng, s, t)
            })
            .collect();
        let version =
            [json!("14"), json!(14), json!(15), json!(true)][rng.random_range(0..4)].clone();
        let args = json!({"id": format!("APP-{}", rng.random_range(0..3)), "v": version});
        let now = NOW + rng.random_range(-600_000..900_000);
        let refs: Vec<&RunEvent> = all.iter().collect();
        for c in &pols {
            let cor = Correlator::new(&keys, "default");
            let passes = consumes::compiled_passes(c, &refs, Some(&args), now, &cor);
            let reason = consumes::diagnose_events(c, &refs, Some(&args), now, &cor);
            assert_eq!(
                passes.is_none(),
                reason.is_some(),
                "seed {seed}: compiled {passes:?} but diagnose {reason:?}"
            );
            let whole = consumes::judge(c, &refs, None, Some(&args), now, &cor);
            for split in 0..=n {
                let (folded, hot): (Vec<&RunEvent>, Vec<&RunEvent>) = all
                    .iter()
                    .partition(|e| e.seq <= split && e.state == State::Final);
                let mut s = ConsumesSummary::default();
                s.fold(c, "sys", folded.iter().copied()).unwrap();
                let tcor = Correlator::new(&keys, "default");
                let tiered = consumes::judge(c, &hot, Some(&s), Some(&args), now, &tcor);
                assert_eq!(
                    tiered.refusal.as_ref().map(|r| r.0),
                    whole.refusal.as_ref().map(|r| r.0),
                    "seed {seed} split {split} policy {}",
                    c.outcome_id
                );
                checked += 1;
            }
        }
    }
    assert!(checked > 10_000, "only {checked} compared");
}

/// `requires`, `forbids_after` and `at_most` with freshness members on the event and on
/// `invalidated_by`, with and without a window.
fn fresh_p9_rules() -> Vec<Value> {
    let fcor = json!({"event_fact": "case_id", "action_arg": "/a"});
    vec![
        json!({"id": "needs-fresh", "kind": "requires", "applies_to": {"action": "mcp:b/wire"},
            "event": {"action": "mcp:u/approve", "phase": "response",
                      "fresh_until": {"fact": "valid_until"}},
            "correlate": fcor, "effect": "deny", "mode": "enforce"}),
        json!({"id": "needs-recent", "kind": "requires", "applies_to": {"action": "mcp:b/wire"},
            "event": {"action": "mcp:u/approve", "phase": "response",
                      "max_age": {"from_fact": "approved_at", "seconds": 900}},
            "correlate": fcor, "within": "PT45M",
            "invalidated_by": {"action": "mcp:u/approve", "phase": "response",
                "fresh_until": {"fact": "valid_until"},
                "correlate": fcor},
            "effect": "deny", "mode": "enforce"}),
        json!({"id": "plain-event-fresh-invalidation", "kind": "requires",
            "applies_to": {"action": "mcp:b/wire"},
            "event": {"action": "mcp:u/approve", "phase": "response"},
            "correlate": fcor,
            "invalidated_by": {"action": "mcp:u/approve", "phase": "response",
                "max_age": {"from_fact": "approved_at", "seconds": 300}, "correlate": fcor},
            "effect": "deny", "mode": "enforce"}),
        json!({"id": "no-fresh-approval", "kind": "forbids_after", "applies_to": {"action": "mcp:b/wire"},
            "event": {"action": "mcp:u/approve", "phase": "response",
                      "max_age": {"from_fact": "approved_at", "seconds": 600}},
            "correlate": fcor, "effect": "deny", "mode": "enforce"}),
        json!({"id": "no-fresh-approval-window", "kind": "forbids_after",
            "applies_to": {"action": "mcp:b/wire"},
            "event": {"action": "mcp:u/approve", "phase": "response",
                      "fresh_until": {"fact": "valid_until"}},
            "correlate": fcor, "within": "PT30M", "effect": "deny", "mode": "enforce"}),
        json!({"id": "two-fresh-approvals", "kind": "at_most", "applies_to": {"action": "mcp:b/wire"},
            "event": {"action": "mcp:u/approve", "phase": "response",
                      "fresh_until": {"fact": "valid_until"}},
            "n": 2, "correlate": fcor, "effect": "deny", "mode": "enforce"}),
        json!({"id": "two-recent-approvals", "kind": "at_most", "applies_to": {"action": "mcp:b/wire"},
            "event": {"action": "mcp:u/approve", "phase": "response",
                      "max_age": {"from_fact": "approved_at", "seconds": 1200}},
            "n": 2, "correlate": fcor, "within": "PT1H", "effect": "deny", "mode": "enforce"}),
    ]
}

fn compiled(rules: &[Value], k: &FactsKeys) -> Vec<CompiledPolicy> {
    let exs = extractors();
    let cards: BTreeMap<String, String> = [("dep".to_owned(), "screener".to_owned())].into();
    rules
        .iter()
        .map(|r| {
            run_policy::compile(
                &StoredPolicy::from_rule(r, 1, true),
                &exs,
                &[],
                "sys",
                k,
                &cards,
            )
            .unwrap_or_else(|u| panic!("{} does not compile: {u:?}", r["id"]))
        })
        .collect()
}

/// The history a step reads at `split`: the hot tier and each clause's
/// summary, folded at `fold_now`, at the step's keys.
fn tiered_at(
    pols: &[&CompiledPolicy],
    all: &[RunEvent],
    split: u32,
    fold_now: i64,
    ctx: &StepCtx<'_>,
) -> RunHistory {
    let clauses: Vec<(&CompiledPolicy, &str)> = pols.iter().map(|p| (*p, "sys")).collect();
    let t = run_history::tiers(all, split, &clauses, fold_now).unwrap();
    RunHistory {
        hot: t.hot.clone(),
        summaries: pols
            .iter()
            .map(|p| {
                let ck: Vec<String> = run_policy::step_ckeys(p, ctx)
                    .into_iter()
                    .filter(|k| k != run_history::RID_KV_FIELD)
                    .collect();
                (p.cfp.clone(), ClauseRead::of(&t.summaries[&p.cfp], &ck))
            })
            .collect(),
        compacted_through: t.compacted_through,
        ..Default::default()
    }
}

/// What the tier equivalence holds equal: per policy, the verdict, the
/// reason, what is missing, the correlation reference and the clause.
fn decided(v: &run_policy::RunVerdict) -> Vec<Value> {
    v.per_policy
        .iter()
        .map(|p| {
            json!([
                p.policy_id,
                p.verdict.as_str(),
                p.reason.map(|r| r.as_str()),
                p.missing,
                p.correlation_ref,
                p.clause
            ])
        })
        .collect()
}

#[test]
fn fresh_p9_kinds_judge_the_same_over_the_tiers_at_every_split() {
    let k = fk();
    let pols = compiled(&fresh_p9_rules(), &k);
    let mut checked = 0u64;
    for seed in 0..HISTORIES {
        let mut rng = StdRng::seed_from_u64(50_000 + seed);
        let n = rng.random_range(0..70);
        let all = history(&mut rng, n);
        let args = json!({"a": format!("A-{}", rng.random_range(0..3))});
        let now = NOW + rng.random_range(-3_600_000..600_000);
        // The fold runs at a gateway time no later than the step's.
        let fold_now = now - rng.random_range(0..1_800_000);
        let ctx = StepCtx {
            action: "mcp:b/wire",
            ai_system_id: "sys",
            args: Some(&args),
            now_ms: now,
            keys: &k,
            records: RecordKeys {
                keys: &record_id::UnavailableRecordIdKeys,
                tenant_id: "default",
            },
            live: &[],
        };
        for p in &pols {
            let whole = run_policy::judge_step(
                &ctx,
                &RunHistory {
                    hot: all.clone(),
                    ..Default::default()
                },
                &[p],
                HistoryState::Ok,
            );
            for split in 0..=n {
                let h = tiered_at(&[p], &all, split, fold_now, &ctx);
                let tiered = run_policy::judge_step(&ctx, &h, &[p], HistoryState::Ok);
                assert_eq!(
                    decided(&tiered),
                    decided(&whole),
                    "seed {seed} split {split} {}",
                    p.id
                );
                // relied_on from the tiers names only events the whole
                // history relies on (never a folded event no longer fresh).
                for (t, w) in tiered.per_policy.iter().zip(&whole.per_policy) {
                    if w.relied_on.len() < run_policy::RELIED_ON_MAX {
                        assert!(
                            t.relied_on.iter().all(|s| w.relied_on.contains(s)),
                            "seed {seed} split {split} {}: {:?} not within {:?}",
                            p.id,
                            t.relied_on,
                            w.relied_on
                        );
                    }
                }
                if split == 0 {
                    assert_eq!(tiered.per_policy, whole.per_policy, "seed {seed}");
                }
                checked += 1;
            }
        }
    }
    assert!(checked > 10_000, "only {checked} judgements compared");
}

#[test]
fn every_kind_judges_the_same_over_the_tiers_through_the_engine() {
    let k = fk();
    let mut rules = capped_rules();
    rules.extend(fresh_p9_rules());
    rules.push(
        json!({"id": "c-full", "kind": "consumes", "applies_to": {"action": "mcp:b/wire"},
        "outcome": {"dependency": "dep", "id": "screening_completed"},
        "match": {"record": {"kind": "application", "action_arg": "/id", "version_arg": "/v"},
                  "ruleset": ["fc-rules@2026.11.*"]}, "max_age_seconds": 600,
        "effect": "deny", "mode": "enforce"}),
    );
    let pols = compiled(&rules, &k);
    let refs: Vec<&CompiledPolicy> = pols.iter().collect();
    let mut checked = 0u64;
    for seed in 0..(HISTORIES / 2) {
        let mut rng = StdRng::seed_from_u64(70_000 + seed);
        let keys = match rng.random_range(0..3) {
            0 => key_ring(vec![2, 3]),
            _ => key_ring(vec![1, 2, 3]),
        };
        let n = rng.random_range(0..60);
        let mut t = NOW - 2 * 3_600_000;
        let all: Vec<RunEvent> = (1..=n)
            .map(|s| {
                t += rng.random_range(0..240_000);
                if rng.random_bool(0.3) {
                    outcome(&mut rng, s, t)
                } else {
                    ev(&mut rng, s, t)
                }
            })
            .collect();
        let (action, mut args, now) = step(&mut rng);
        args["id"] = json!(format!("APP-{}", rng.random_range(0..3)));
        args["v"] = json!(["14", "15"][rng.random_range(0..2)]);
        let fold_now = now - rng.random_range(0..1_800_000);
        let ctx = StepCtx {
            action,
            ai_system_id: "sys",
            args: Some(&args),
            now_ms: now,
            keys: &k,
            records: RecordKeys {
                keys: &keys,
                tenant_id: "default",
            },
            live: &[],
        };
        let whole = run_policy::judge_step(
            &ctx,
            &RunHistory {
                hot: all.clone(),
                ..Default::default()
            },
            &refs,
            HistoryState::Ok,
        );
        for split in 0..=n {
            let h = tiered_at(&refs, &all, split, fold_now, &ctx);
            let tiered = run_policy::judge_step(&ctx, &h, &refs, HistoryState::Ok);
            assert_eq!(
                decided(&tiered),
                decided(&whole),
                "seed {seed} split {split} step {action}"
            );
            assert_eq!(tiered.acting, whole.acting, "seed {seed} split {split}");
            checked += 1;
        }
    }
    assert!(checked > 2_000, "only {checked} judgements compared");
}
