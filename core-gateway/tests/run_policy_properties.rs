// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Properties of the run-policy judgement and the run history's tiers,
//! over random histories:
//!
//! * **tier equivalence**: judging the newest `h` events plus the summaries
//!   folded from the rest gives the verdict, reason, `missing` and
//!   correlation reference judging the whole history gives, for every split
//!   `h ∈ {0, 1, 63, 64, 1024, all}`, with `relied_on` a subset of the
//!   whole history's (the satisfying event of a pass the same); the one
//!   exception is a pending invalidation left below the fold, where the
//!   tiers are stricter, never looser;
//! * **batch independence**: folding in one pass or in batches of any size
//!   gives byte-identical summaries;
//! * **order independence**: the judgement does not depend on the order of
//!   the policies or of the events.
//!
//! The policies are the shared fixture's long-run rule set (every kind,
//! correlated plainly and through HMACs, windows and invalidations).

use std::collections::BTreeMap;

use brutor_gateway_core::services::run_facts::{Extractor, FactsKey, FactsKeys};
use brutor_gateway_core::services::run_history::{
    self, ClauseRead, ClauseSummary, Decision, FactsState, Phase, Provenance, RunEvent, RunHistory,
    Scalar, State,
};
use brutor_gateway_core::services::run_policy::{
    self, CompiledPolicy, HistoryState, Kind, RunVerdict, StepCtx, StoredPolicy, Verdict,
};
use proptest::prelude::*;
use serde_json::{Value, json};

const FIXTURE: &str = include_str!("fixtures/run_policy_cases.json");

const VERIFY: &str = "mcp:brutor-demo-credit-bureau/bureau_verify_identity";
const REPORT: &str = "mcp:brutor-demo-credit-bureau/bureau_get_report";
const UPDATE: &str = "mcp:crm/update_applicant";
const SCORE: &str = "skill:credit-score";
const EXPORT: &str = "mcp:crm/export_applicants";
const NOW: i64 = 1_796_126_400_000;
const WHO: [&str; 3] = ["APP-A-1001", "APP-B-2002", "APP-C-3003"];

struct World {
    keys: FactsKeys,
    policies: Vec<CompiledPolicy>,
}

fn world() -> World {
    let f: Value = serde_json::from_str(FIXTURE).unwrap();
    let mut k = [0u8; 32];
    hex::decode_to_slice(f["constants"]["facts_key_hex"].as_str().unwrap(), &mut k).unwrap();
    let keys = FactsKeys::single(FactsKey::from_bytes("fixture", k));
    let exs: Vec<Extractor> = f["judge_cases"][0]["extractors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| Extractor::from_json(e).unwrap())
        .collect();
    let set = f["summary_cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "long_run_split_0")
        .unwrap()["policies"]
        .clone();
    let policies = set
        .as_array()
        .unwrap()
        .iter()
        .map(|p| {
            let mut r = p.clone();
            let o = r.as_object_mut().unwrap();
            o.remove("version");
            o.remove("enabled");
            o.retain(|_, v| !v.is_null());
            run_policy::compile(
                &StoredPolicy::from_rule(&r, 1, true),
                &exs,
                &[],
                "sys-loans",
                &keys,
                &Default::default(),
            )
            .unwrap()
        })
        .collect();
    World { keys, policies }
}

/// One random event's shape.
#[derive(Debug, Clone)]
struct Shape {
    action: u8,
    who: u8,
    ok: bool,
    decision: u8,
    pending: bool,
    error: bool,
    other_system: bool,
    gap_ms: i64,
}

fn shape() -> impl Strategy<Value = Shape> {
    (
        0u8..5,
        0u8..3,
        any::<bool>(),
        0u8..10,
        prop::bool::weighted(0.05),
        prop::bool::weighted(0.1),
        prop::bool::weighted(0.05),
        1i64..60_000,
    )
        .prop_map(
            |(action, who, ok, decision, pending, error, other_system, gap_ms)| Shape {
                action,
                who,
                ok,
                decision,
                pending,
                error,
                other_system,
                gap_ms,
            },
        )
}

fn build(shapes: &[Shape], keys: &FactsKeys) -> Vec<RunEvent> {
    let total: i64 = shapes.iter().map(|s| s.gap_ms).sum();
    let mut t = NOW - total - 1000;
    let h = |v: &str| keys.seal(&Scalar::Str(v.into())).unwrap();
    shapes
        .iter()
        .enumerate()
        .map(|(i, s)| {
            t += s.gap_ms;
            let who = WHO[s.who as usize];
            let action = [VERIFY, REPORT, UPDATE, SCORE, EXPORT][s.action as usize];
            let decision = match s.decision {
                0 => Decision::Refused,
                1 => Decision::Held,
                _ => Decision::Allowed,
            };
            let pending = decision == Decision::Allowed && s.pending;
            let state = if pending {
                State::Pending
            } else {
                State::Final
            };
            let phase = match (decision, pending, s.error) {
                (Decision::Refused, _, _) => Phase::Error,
                (Decision::Held, _, _) | (_, true, _) => Phase::Request,
                (_, _, true) => Phase::Error,
                _ if action == REPORT || action == EXPORT => Phase::Request,
                _ => Phase::Response,
            };
            let final_ok =
                state == State::Final && decision == Decision::Allowed && phase == Phase::Response;
            let mut facts = BTreeMap::new();
            let mut inputs = BTreeMap::new();
            match action {
                VERIFY if final_ok => {
                    facts.insert("verified".into(), Scalar::Bool(s.ok));
                    facts.insert("applicant_id".into(), h(who));
                    facts.insert("checked_at".into(), Scalar::Time(t));
                }
                REPORT | EXPORT => {
                    inputs.insert("/applicant_id".into(), Scalar::Str(who.into()));
                }
                UPDATE => {
                    inputs.insert("/applicant_id".into(), h(who));
                    if final_ok {
                        facts.insert("applicant_id".into(), Scalar::Str(who.into()));
                        facts.insert("changed".into(), Scalar::Bool(s.ok));
                    }
                }
                _ if final_ok => {
                    facts.insert("score".into(), Scalar::Int(600 + i as i64));
                    facts.insert(
                        "band".into(),
                        Scalar::Str(if s.ok { "A" } else { "B" }.into()),
                    );
                    facts.insert("applicant".into(), Scalar::Str(who.into()));
                }
                _ => {}
            }
            let dispatched = decision == Decision::Allowed && state == State::Final;
            RunEvent {
                seq: i as u32 + 1,
                action: action.into(),
                ai_system_id: if s.other_system {
                    "sys-other"
                } else {
                    "sys-loans"
                }
                .into(),
                decision,
                phase,
                state,
                provenance: Provenance::GatewayObserved,
                requested_at_ms: t,
                completed_at_ms: dispatched.then_some(t + 500),
                facts_state: if facts.is_empty() {
                    FactsState::None
                } else {
                    FactsState::Extracted
                },
                inputs,
                facts,
                proxy_log_id: format!("log-{i}"),
                inputs_hmac_kid: None,
                facts_hmac_kid: None,
                final_reason: None,
                activation_ids: Vec::new(),
            }
        })
        .collect()
}

fn steps() -> Vec<(&'static str, Value)> {
    vec![
        (REPORT, json!({"applicant_id": WHO[0]})),
        (REPORT, json!({"applicant_id": WHO[1]})),
        (REPORT, json!({"applicant_id": "APP-X-9999"})),
        (REPORT, json!({})),
        (EXPORT, json!({"applicant_id": WHO[2]})),
    ]
}

fn whole(events: &[RunEvent]) -> RunHistory {
    RunHistory {
        hot: events.to_vec(),
        ..RunHistory::default()
    }
}

fn tiered(w: &World, events: &[RunEvent], split: u32, args: &Value) -> RunHistory {
    let clauses: Vec<(&CompiledPolicy, &str)> =
        w.policies.iter().map(|p| (p, "sys-loans")).collect();
    let t = run_history::tiers(events, split, &clauses, NOW).unwrap();
    RunHistory {
        hot: t.hot,
        summaries: w
            .policies
            .iter()
            .map(|p| {
                let ck = run_policy::step_ckeys(
                    p,
                    &brutor_gateway_core::services::run_policy::StepCtx {
                        action: &p.applies_to,
                        ai_system_id: &p.ai_system_id,
                        args: Some(args),
                        now_ms: 0,
                        keys: &w.keys,
                        records: brutor_gateway_core::services::run_policy::RecordKeys {
                            keys:
                                &brutor_gateway_core::services::record_id::UnavailableRecordIdKeys,
                            tenant_id: "default",
                        },
                        live: &[],
                    },
                );
                (p.cfp.clone(), ClauseRead::of(&t.summaries[&p.cfp], &ck))
            })
            .collect(),
        compacted_through: t.compacted_through,
        ..RunHistory::default()
    }
}

fn rank(v: Verdict) -> u8 {
    match v {
        Verdict::Pass => 0,
        Verdict::Warn => 1,
        Verdict::ApprovalRequired => 2,
        Verdict::Deny => 3,
    }
}

/// A pending event of a policy's invalidation left below the fold.
fn pending_invalidator_below(w: &World, events: &[RunEvent], split: u32) -> bool {
    events.iter().any(|e| {
        e.seq <= split
            && e.is_pending()
            && w.policies.iter().any(|p| {
                p.invalidated_by
                    .as_ref()
                    .is_some_and(|ib| ib.action == e.action)
            })
    })
}

fn check_equivalent(w: &World, events: &[RunEvent]) {
    let n = events.len() as u32;
    let refs: Vec<&CompiledPolicy> = w.policies.iter().collect();
    for (action, args) in steps() {
        let ctx = StepCtx {
            action,
            ai_system_id: "sys-loans",
            args: Some(&args),
            now_ms: NOW,
            keys: &w.keys,
            records: brutor_gateway_core::services::run_policy::RecordKeys {
                keys: &brutor_gateway_core::services::record_id::UnavailableRecordIdKeys,
                tenant_id: "default",
            },
            live: &[],
        };
        let full = run_policy::judge_step(&ctx, &whole(events), &refs, HistoryState::Ok);
        for h in [0u32, 1, 63, 64, 1024, n] {
            let split = n.saturating_sub(h);
            let tier = run_policy::judge_step(
                &ctx,
                &tiered(w, events, split, &args),
                &refs,
                HistoryState::Ok,
            );
            compare(w, events, split, &full, &tier);
        }
    }
}

fn compare(w: &World, events: &[RunEvent], split: u32, full: &RunVerdict, tier: &RunVerdict) {
    assert_eq!(full.per_policy.len(), tier.per_policy.len());
    let stricter_ok = pending_invalidator_below(w, events, split);
    for (a, b) in full.per_policy.iter().zip(&tier.per_policy) {
        assert_eq!(a.policy_id, b.policy_id);
        let same = a.verdict == b.verdict
            && a.reason == b.reason
            && a.missing == b.missing
            && a.correlation_ref == b.correlation_ref;
        if !same {
            assert!(
                stricter_ok && rank(b.verdict) >= rank(a.verdict),
                "split {split}: {} whole {:?}/{:?} tiers {:?}/{:?}",
                a.policy_id,
                a.verdict,
                a.reason,
                b.verdict,
                b.reason
            );
            continue;
        }
        assert!(
            stricter_ok
                || b.relied_on
                    .iter()
                    .all(|s| a.relied_on.contains(s)
                        || a.relied_on.len() == run_policy::RELIED_ON_MAX),
            "split {split}: {} relied_on {:?} not within {:?}",
            a.policy_id,
            b.relied_on,
            a.relied_on
        );
        if a.verdict == Verdict::Pass && a.kind == Kind::Requires {
            assert_eq!(
                a.relied_on, b.relied_on,
                "split {split}: {} satisfying event",
                a.policy_id
            );
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 48, .. ProptestConfig::default() })]

    #[test]
    fn tiers_judge_as_the_whole_history(shapes in prop::collection::vec(shape(), 0..400)) {
        let w = world();
        let events = build(&shapes, &w.keys);
        check_equivalent(&w, &events);
    }

    /// Without a pending event below the fold there is no exception: the
    /// tiers judge exactly as the whole history, `relied_on` a subset.
    #[test]
    fn tiers_judge_exactly_without_a_pending_event_below_the_fold(
        shapes in prop::collection::vec(shape(), 0..400),
    ) {
        let w = world();
        let shapes: Vec<Shape> = shapes.into_iter().map(|s| Shape { pending: false, ..s }).collect();
        let events = build(&shapes, &w.keys);
        check_equivalent(&w, &events);
    }

    #[test]
    fn folding_in_batches_is_folding_in_one_pass(
        shapes in prop::collection::vec(shape(), 0..300),
        cuts in prop::collection::vec(1usize..40, 1..20),
    ) {
        let w = world();
        let events: Vec<RunEvent> = build(&shapes, &w.keys).into_iter().filter(|e| e.state == State::Final).collect();
        for p in &w.policies {
            let mut one = ClauseSummary::empty(p.kind);
            run_history::fold(p, "sys-loans", &mut one, &events, NOW).unwrap();
            let mut batched = ClauseSummary::empty(p.kind);
            let mut rest: &[RunEvent] = &events;
            let mut i = 0;
            while !rest.is_empty() {
                let k = cuts[i % cuts.len()].min(rest.len());
                run_history::fold(p, "sys-loans", &mut batched, &rest[..k], NOW).unwrap();
                rest = &rest[k..];
                i += 1;
            }
            prop_assert_eq!(one.fields(), batched.fields());
        }
    }

    #[test]
    fn the_judgement_is_independent_of_order(
        shapes in prop::collection::vec(shape(), 0..200),
        seed in any::<u64>(),
    ) {
        let w = world();
        let events = build(&shapes, &w.keys);
        let mut shuffled = events.clone();
        // A deterministic shuffle from the seed.
        let mut s = seed | 1;
        for i in (1..shuffled.len()).rev() {
            s ^= s << 13; s ^= s >> 7; s ^= s << 17;
            shuffled.swap(i, (s % (i as u64 + 1)) as usize);
        }
        let mut refs: Vec<&CompiledPolicy> = w.policies.iter().collect();
        let ordered = refs.clone();
        refs.reverse();
        for (action, args) in steps() {
            let ctx = StepCtx { action, ai_system_id: "sys-loans", args: Some(&args), now_ms: NOW, keys: &w.keys, records: brutor_gateway_core::services::run_policy::RecordKeys { keys: &brutor_gateway_core::services::record_id::UnavailableRecordIdKeys, tenant_id: "default" }, live: &[] };
            let a = run_policy::judge_step(&ctx, &whole(&events), &ordered, HistoryState::Ok);
            let b = run_policy::judge_step(&ctx, &whole(&shuffled), &refs, HistoryState::Ok);
            prop_assert_eq!(a, b);
        }
    }
}

/// A 5 000-event history, every split.
#[test]
fn tiers_judge_as_the_whole_history_at_5000_events() {
    let w = world();
    let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let shapes: Vec<Shape> = (0..5000)
        .map(|_| {
            let r = next();
            Shape {
                action: (r % 5) as u8,
                who: ((r >> 8) % 3) as u8,
                ok: (r >> 16) % 4 != 0,
                decision: ((r >> 20) % 10) as u8,
                pending: (r >> 28) % 50 == 0,
                error: (r >> 34) % 10 == 0,
                other_system: (r >> 40) % 30 == 0,
                gap_ms: ((r >> 44) % 30_000) as i64 + 1,
            }
        })
        .collect();
    let events = build(&shapes, &w.keys);
    check_equivalent(&w, &events);
}

/// The same judgement whether the summaries were folded in one pass or by
/// compactions of 256 events (the hot path's batches).
#[test]
fn compaction_batches_match_the_cold_fold() {
    let w = world();
    let shapes: Vec<Shape> = (0..3000u32)
        .map(|i| Shape {
            action: (i % 5) as u8,
            who: (i % 3) as u8,
            ok: i % 4 != 0,
            decision: (i % 10) as u8,
            pending: false,
            error: i % 11 == 0,
            other_system: false,
            gap_ms: 1000,
        })
        .collect();
    let events = build(&shapes, &w.keys);
    for p in &w.policies {
        let mut cold = ClauseSummary::empty(p.kind);
        run_history::fold(p, "sys-loans", &mut cold, &events, NOW).unwrap();
        let mut hot = ClauseSummary::empty(p.kind);
        for chunk in events.chunks(run_history::COMPACT_BATCH) {
            run_history::fold(p, "sys-loans", &mut hot, chunk, NOW).unwrap();
        }
        assert_eq!(cold.fields(), hot.fields(), "{}", p.id);
    }
}
