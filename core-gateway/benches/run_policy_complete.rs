// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The complete run-policy engine's judgement, pure (no datastore):
//!
//! * `judge_complete_1024`: one step judged by 50 policies of all seven
//!   kinds (`requires` and `forbids_after` with freshness, `at_most`,
//!   `sum_at_most`, `exclusive`, `once_per`, `consumes`) over a full hot
//!   window (1 024 events) plus each clause's summary of 2 048 folded
//!   events; budget 1 ms at p99;
//! * `consumes_8_key_versions`: a `consumes` judgement whose run cites 8
//!   record-id key versions (8 hashes of the step's record, one summary
//!   read).
//!
//! The p99 over single calls is printed on stderr.

use std::collections::BTreeMap;
use std::time::Duration;

use criterion::{Criterion, criterion_group, criterion_main};
use serde_json::{Value, json};

use brutor_gateway_core::services::record_id::{self, FixedRecordIdKeys, RecordIdKey};
use brutor_gateway_core::services::run_facts::{Extractor, FactsKey, FactsKeys};
use brutor_gateway_core::services::run_history::{
    self, ClauseRead, Decision, FactsState, Phase, Provenance, RunEvent, RunHistory, Scalar,
    SealedElement, State,
};
use brutor_gateway_core::services::run_policy::{
    self, CompiledPolicy, HistoryState, RecordKeys, StepCtx, StoredPolicy,
};

const NOW: i64 = 1_796_126_400_000;
const TENANT: &str = "default";

fn keys() -> FactsKeys {
    FactsKeys::single(FactsKey::from_bytes("bench", [9u8; 32]))
}

/// Record-id key version `v` of the bench keyring.
fn key_of(v: u32) -> RecordIdKey {
    RecordIdKey::new(&format!("kr-{v:012}"), [v as u8; 32]).unwrap()
}

/// The bench keyring: eight versions, the eighth seals.
static KEYS: std::sync::LazyLock<FixedRecordIdKeys> = std::sync::LazyLock::new(|| {
    FixedRecordIdKeys::new((1..=8).map(key_of).collect(), &format!("kr-{:012}", 8))
});

fn extractors() -> Vec<Extractor> {
    let ex = json!({"action": "mcp:bench/approve", "phase": "response", "facts": [
        {"name": "case_id", "path": "/structuredContent/case_id", "type": "string"},
        {"name": "valid_until", "path": "/structuredContent/valid_until", "type": "timestamp"}]});
    vec![Extractor::from_json(&ex).expect("an extractor")]
}

fn ev(seq: u32, action: &str, phase: Phase, i: u32) -> RunEvent {
    let mut inputs = BTreeMap::new();
    inputs.insert("/a".into(), Scalar::Str(format!("A-{}", i % 7)));
    inputs.insert("/amount".into(), Scalar::Int(i64::from(i % 100)));
    let mut facts = BTreeMap::new();
    if phase == Phase::Response {
        facts.insert("case_id".into(), Scalar::Str(format!("A-{}", i % 7)));
        facts.insert("valid_until".into(), Scalar::Time(NOW + 3_600_000));
    }
    RunEvent {
        seq,
        action: action.into(),
        ai_system_id: "sys".into(),
        decision: Decision::Allowed,
        phase,
        state: State::Final,
        provenance: Provenance::GatewayObserved,
        requested_at_ms: NOW - 3_000_000 + i64::from(seq),
        completed_at_ms: Some(NOW - 3_000_000 + i64::from(seq) + 1),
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

/// 3 072 events over the actions the policies read: the oldest 2 048 are
/// folded, the newest 1 024 hot.
fn events() -> Vec<RunEvent> {
    (1..=3072u32)
        .map(|s| match s % 4 {
            0 => ev(s, "mcp:bench/approve", Phase::Response, s),
            1 => ev(s, "mcp:bench/transfer", Phase::Request, s),
            2 => ev(s, "mcp:bench/approve_loan", Phase::Request, s),
            _ => ev(s, "mcp:bench/wire", Phase::Request, s),
        })
        .collect()
}

fn rule(i: usize) -> Value {
    let id = format!("policy-{i:02}");
    let cor = json!({"event_input": "/a", "action_arg": "/a"});
    let base = json!({"id": id, "effect": "deny", "mode": "enforce"});
    let mut r = match i % 7 {
        0 => json!({"kind": "requires", "applies_to": {"action": "mcp:bench/step"},
            "event": {"action": "mcp:bench/approve", "phase": "response",
                      "fresh_until": {"fact": "valid_until"}},
            "correlate": {"event_fact": "case_id", "action_arg": "/a"}}),
        1 => json!({"kind": "forbids_after", "applies_to": {"action": "mcp:bench/step"},
            "event": {"action": "mcp:bench/approve", "phase": "response",
                      "max_age": {"from_fact": "valid_until", "seconds": 3600}},
            "correlate": {"event_fact": "case_id", "action_arg": "/a"}, "within": "PT1H"}),
        2 => json!({"kind": "at_most", "applies_to": {"action": "mcp:bench/step"},
            "event": {"action": "mcp:bench/transfer", "phase": "request"}, "n": 10000,
            "correlate": cor, "within": "PT24H"}),
        3 => json!({"kind": "sum_at_most", "applies_to": {"action": "mcp:bench/transfer"},
            "event": {"action": "mcp:bench/transfer", "phase": "request"}, "sum": "/amount",
            "max": "1000000000", "correlate": cor, "within": "PT24H"}),
        4 => json!({"kind": "exclusive", "sides": [
            {"action": "mcp:bench/approve_loan", "phase": "request"},
            {"action": format!("mcp:bench/decline_{i}"), "phase": "request"}], "correlate": cor}),
        5 => json!({"kind": "once_per", "applies_to": {"action": "mcp:bench/wire"},
            "per": {"action": "mcp:bench/approve", "phase": "response"},
            "correlate": {"event_fact": "case_id", "action_arg": "/a"}, "within": "PT1H"}),
        _ => json!({"kind": "consumes", "applies_to": {"action": "mcp:bench/step"},
            "outcome": {"dependency": "dep", "id": "screening_completed"},
            "match": {"record": {"kind": "application", "action_arg": "/a",
                                 "version_arg": "/v"}, "ruleset": ["fc-rules@*"]},
            "max_age_seconds": 600}),
    };
    for (k, v) in base.as_object().unwrap() {
        r[k] = v.clone();
    }
    r
}

fn delegate(seq: u32, kv: u32) -> RunEvent {
    let k = key_of(kv);
    let mut facts = BTreeMap::new();
    facts.insert(
        "outcome_id".into(),
        Scalar::Str("screening_completed.clear".into()),
    );
    facts.insert("outcome_conformance".into(), Scalar::Str("declared".into()));
    facts.insert("basis_conformance".into(), Scalar::Str("ok".into()));
    facts.insert("ruleset".into(), Scalar::Str("fc-rules@2026.11.3".into()));
    facts.insert("expires".into(), Scalar::Time(NOW + 60_000));
    facts.insert("as_of".into(), Scalar::Time(NOW - 60_000));
    facts.insert(
        run_history::RECORDS_FACT.into(),
        Scalar::List(vec![SealedElement {
            kind: "application".into(),
            id_hmac: record_id::seal_record(&k, TENANT, "application", "A-1")
                .as_str()
                .to_owned(),
            version: "14".into(),
        }]),
    );
    RunEvent {
        action: "a2a:screener".into(),
        provenance: Provenance::DelegateReported,
        phase: Phase::Response,
        facts,
        ..ev(seq, "a2a:screener", Phase::Response, seq)
    }
}

/// `judge_step` over 50 policies of all seven kinds, compiled by the
/// gateway's compile, at a full hot window (1 024 events) plus every
/// clause's summary of the 2 048 folded before it, the run citing eight
/// record-id key versions.
fn pure(c: &mut Criterion) {
    let k = keys();
    let exs = extractors();
    let mut all = events();
    // Outcomes under eight key versions, folded, the run citing all eight.
    for (i, kv) in (1..=8).enumerate() {
        let seq = 100 + i as u32 * 4;
        all[seq as usize - 1] = delegate(seq, kv);
    }
    let cards: BTreeMap<String, String> = [("dep".to_owned(), "screener".to_owned())].into();
    let pols: Vec<CompiledPolicy> = (0..50)
        .map(|i| {
            run_policy::compile(
                &StoredPolicy::from_rule(&rule(i), 1, true),
                &exs,
                &[],
                "sys",
                &k,
                &cards,
            )
            .expect("compiles")
        })
        .collect();
    let refs: Vec<&CompiledPolicy> = pols.iter().collect();
    let clauses: Vec<(&CompiledPolicy, &str)> = refs.iter().map(|p| (*p, "sys")).collect();
    let t = run_history::tiers(&all, 2048, &clauses, NOW).expect("tiers");
    let args = json!({"a": "A-1", "amount": 5, "v": "14"});
    let ctx_of = |action: &'static str| StepCtx {
        action,
        ai_system_id: "sys",
        args: Some(&args),
        now_ms: NOW,
        keys: &k,
        records: RecordKeys {
            keys: &*KEYS,
            tenant_id: TENANT,
        },
        live: &[],
    };
    let history_for = |ctx: &StepCtx<'_>| RunHistory {
        hot: t.hot.clone(),
        summaries: refs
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
        ..RunHistory::default()
    };
    let steps: Vec<(StepCtx<'_>, RunHistory)> = ["mcp:bench/step", "mcp:bench/transfer"]
        .into_iter()
        .map(|a| {
            let ctx = ctx_of(a);
            let h = history_for(&ctx);
            (ctx, h)
        })
        .collect();
    let consumes = refs
        .iter()
        .find(|p| p.kind == run_policy::Kind::Consumes)
        .expect("a consumes policy");
    assert_eq!(t.summaries[&consumes.cfp].rid_kv.len(), 8);
    let judge = |i: usize| {
        let (ctx, h) = &steps[i];
        run_policy::judge_step(ctx, h, &refs, HistoryState::Ok)
            .per_policy
            .len()
    };
    c.bench_function("judge_complete_1024", |b| {
        b.iter(|| std::hint::black_box(judge(0)))
    });
    let mut samples: Vec<Duration> = (0..2000)
        .map(|_| {
            let s = std::time::Instant::now();
            std::hint::black_box(judge(0));
            std::hint::black_box(judge(1));
            s.elapsed()
        })
        .collect();
    samples.sort();
    eprintln!(
        "judge_complete_1024 p99: {:?} (budget 1 ms)",
        samples[samples.len() * 99 / 100]
    );
    // One `consumes` judgement reading the step's record under 8 key versions.
    let (ctx, h) = &steps[0];
    let mut samples: Vec<Duration> = (0..2000)
        .map(|_| {
            let s = std::time::Instant::now();
            std::hint::black_box(run_policy::judge_step(
                ctx,
                h,
                &[consumes],
                HistoryState::Ok,
            ));
            s.elapsed()
        })
        .collect();
    samples.sort();
    eprintln!(
        "consumes_8_key_versions p99: {:?}",
        samples[samples.len() * 99 / 100]
    );
}

criterion_group!(benches, pure);
criterion_main!(benches);
