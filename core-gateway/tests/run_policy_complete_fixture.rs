// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The complete run-policy engine held to the shared cases in
//! `tests/fixtures/run_policy_complete_cases.json`: freshness on every
//! matcher, the capped kinds (`sum_at_most`, `exclusive`, `once_per`), the
//! envelope's per-action and per-surface call ceilings, `consumes` (its
//! compiled form, its judgement and reasons on the keyed record hash), the
//! core part of validation, and the summaries of the new kinds (every
//! verdict over the tiers equal to the verdict over the whole history). The
//! control plane reads the same file.

use std::collections::BTreeMap;

use brutor_gateway_core::services::record_id::{FixedRecordIdKeys, RecordIdKey};
use brutor_gateway_core::services::run_budget::{self, CallCaps};
use brutor_gateway_core::services::run_facts::{Extractor, ExtractorPhase, FactsKey, FactsKeys};
use brutor_gateway_core::services::run_history::{
    self, ClauseRead, ClauseSummary, Decision, FactsState, Phase, Provenance, RunEvent, RunHistory,
    Scalar, State,
};
use brutor_gateway_core::services::run_policy::consumes;
use brutor_gateway_core::services::run_policy::kinds;
use brutor_gateway_core::services::run_policy::{
    self, Acting, CompiledPolicy, HistoryState, PolicyVerdict, RecordKeys, RefusalCtx, RuleCtx,
    RunPolicyRefusal, StepCtx, StoredPolicy,
};
use serde_json::{Value, json};

const FIXTURE: &str = include_str!("fixtures/run_policy_complete_cases.json");

fn fixture() -> Value {
    let f: Value = serde_json::from_str(FIXTURE).expect("the fixture is JSON");
    assert_eq!(f["schema"], "brutor/run-policy-complete-cases/1");
    f
}

fn cases<'a>(f: &'a Value, name: &str) -> &'a Vec<Value> {
    let c = f[name].as_array().expect("a list of cases");
    assert!(!c.is_empty(), "{name} is empty");
    c
}

fn facts_keys(f: &Value) -> FactsKeys {
    let mut k = [0u8; 32];
    hex::decode_to_slice(f["constants"]["facts_key_hex"].as_str().unwrap(), &mut k).unwrap();
    FactsKeys::single(FactsKey::from_bytes("fixture", k))
}

/// The fixture's record-id keyring: the versions the case says are
/// available (`kr-000000000001` and `kr-000000000002` unless stated); the
/// newest seals.
fn record_keys(f: &Value, c: &Value) -> FixedRecordIdKeys {
    let all = &f["constants"]["record_id_keys"]["versions"];
    let avail: Vec<String> = c
        .get("record_id_keys_available")
        .filter(|v| !v.is_null())
        .unwrap_or(&f["constants"]["record_id_keys"]["available_unless_stated"])
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect();
    let keys = avail
        .iter()
        .map(|kid| {
            let mut k = [0u8; 32];
            hex::decode_to_slice(all[kid.as_str()].as_str().unwrap(), &mut k).unwrap();
            RecordIdKey::new(kid, k).unwrap()
        })
        .collect();
    FixedRecordIdKeys::new(keys, avail.last().map_or("", String::as_str))
}

fn extractors(v: &Value) -> Vec<Extractor> {
    v.as_array()
        .map(|l| {
            l.iter()
                .map(|e| {
                    Extractor::from_json(e).unwrap_or_else(|| Extractor {
                        action: e["action"].as_str().unwrap().into(),
                        phase: ExtractorPhase::parse(e["phase"].as_str().unwrap()).unwrap(),
                        facts: Vec::new(),
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

fn scalars(m: &Value) -> BTreeMap<String, Scalar> {
    m.as_object()
        .map(|o| {
            o.iter()
                .map(|(k, v)| (k.clone(), Scalar::from_json(v).expect("a recorded value")))
                .collect()
        })
        .unwrap_or_default()
}

/// An event as the cases write it; a delegate's `records` fact is the list
/// of sealed records.
fn event(v: &Value) -> RunEvent {
    RunEvent {
        seq: v["seq"].as_u64().unwrap() as u32,
        action: v["action"].as_str().unwrap().into(),
        ai_system_id: v["ai_system_id"].as_str().unwrap().into(),
        decision: Decision::parse(v["decision"].as_str().unwrap()).unwrap(),
        phase: Phase::parse(v["phase"].as_str().unwrap()).unwrap(),
        state: State::parse(v["state"].as_str().unwrap()).unwrap(),
        provenance: Provenance::parse(v["provenance"].as_str().unwrap()).unwrap(),
        requested_at_ms: v["requested_at_ms"].as_i64().unwrap(),
        completed_at_ms: v["completed_at_ms"].as_i64(),
        inputs: scalars(&v["inputs"]),
        facts: scalars(&v["facts"]),
        facts_state: FactsState::parse(v["facts_state"].as_str().unwrap()).unwrap(),
        inputs_hmac_kid: None,
        facts_hmac_kid: None,
        final_reason: None,
        proxy_log_id: v["proxy_log_id"].as_str().unwrap().into(),
        activation_ids: Vec::new(),
    }
}

fn history(v: &Value) -> Vec<RunEvent> {
    v.as_array()
        .map(|l| l.iter().map(event).collect())
        .unwrap_or_default()
}

/// A rule as stored: the cases write an absent member as null.
fn rule_of(p: &Value) -> Value {
    let mut rule = p.clone();
    let obj = rule.as_object_mut().unwrap();
    obj.remove("version");
    obj.remove("enabled");
    obj.retain(|_, v| !v.is_null());
    rule
}

// ---------------------------------------------------------------------------
// The engine, end to end: every policy compiled by the gateway's compile,
// judged by its one judgement over the history and its summaries
// ---------------------------------------------------------------------------

fn compile(
    p: &Value,
    exs: &[Extractor],
    sys: &str,
    fk: &FactsKeys,
    cards: &BTreeMap<String, String>,
) -> CompiledPolicy {
    let rule = rule_of(p);
    let version = p["version"].as_i64().unwrap_or(1) as i32;
    let enabled = p["enabled"].as_bool().unwrap_or(true);
    let stored = StoredPolicy::from_rule(&rule, version, enabled);
    run_policy::compile(&stored, exs, &[], sys, fk, cards)
        .unwrap_or_else(|u| panic!("policy {} does not compile: {u:?}", p["id"]))
}

fn verdict_json(v: &PolicyVerdict) -> Value {
    json!({"policy_id": v.policy_id, "policy_version": v.policy_version, "kind": v.kind.as_str(),
        "mode": v.mode.as_str(), "verdict": v.verdict.as_str(), "reason": v.reason.map(|r| r.as_str()),
        "relied_on": v.relied_on, "correlation_ref": v.correlation_ref, "missing": v.missing,
        "clause": v.clause})
}

fn acting_json(a: &Acting) -> Value {
    match a {
        Acting::Pass => json!({"kind": "pass"}),
        Acting::Warn(ids) => json!({"kind": "warn", "policy_ids": ids}),
        Acting::Hold(id) => json!({"kind": "hold", "policy_id": id}),
        Acting::Deny(id) => json!({"kind": "deny", "policy_id": id}),
        Acting::Unavailable { policy_id, reason } => {
            json!({"kind": "unavailable", "policy_id": policy_id, "reason": reason.as_str()})
        }
    }
}

/// The step a case judges.
fn step_ctx<'a>(
    f: &'a Value,
    st: &'a Value,
    fk: &'a FactsKeys,
    rk: &'a FixedRecordIdKeys,
) -> StepCtx<'a> {
    StepCtx {
        action: st["action"].as_str().unwrap(),
        ai_system_id: st["ai_system_id"].as_str().unwrap(),
        args: st.get("args").filter(|a| !a.is_null()),
        now_ms: st["now_ms"].as_i64().unwrap(),
        keys: fk,
        records: RecordKeys {
            keys: rk,
            tenant_id: f["constants"]["tenant"].as_str().unwrap(),
        },
        live: &[],
    }
}

/// Judge one step over `history` (the whole history, or the hot tier and
/// the summaries).
fn judge(pols: &[CompiledPolicy], history: &RunHistory, ctx: &StepCtx<'_>) -> Value {
    let refs: Vec<&CompiledPolicy> = pols.iter().collect();
    let v = run_policy::judge_step(ctx, history, &refs, HistoryState::Ok);
    json!({"acting": acting_json(&v.acting),
        "per_policy": v.per_policy.iter().map(verdict_json).collect::<Vec<_>>(),
        "alerts": v.alerts})
}

fn whole(all: &[RunEvent]) -> RunHistory {
    RunHistory {
        hot: all.to_vec(),
        ..RunHistory::default()
    }
}

fn cards_of(c: &Value) -> BTreeMap<String, String> {
    c.get("cards")
        .and_then(Value::as_object)
        .map(|o| {
            o.iter()
                .map(|(k, v)| (k.clone(), v.as_str().unwrap().to_owned()))
                .collect()
        })
        .unwrap_or_default()
}

fn standard_extractors(f: &Value) -> Vec<Extractor> {
    extractors(&cases(f, "kind_cases")[0]["extractors"])
}

fn judge_section(section: &str) {
    let f = fixture();
    let fk = facts_keys(&f);
    for c in cases(&f, section) {
        let st = &c["step"];
        let sys = st["ai_system_id"].as_str().unwrap();
        let exs = extractors(&c["extractors"]);
        let cards = cards_of(c);
        let pols: Vec<CompiledPolicy> = c["policies"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| compile(p, &exs, sys, &fk, &cards))
            .collect();
        let rk = record_keys(&f, c);
        let ctx = step_ctx(&f, st, &fk, &rk);
        let got = judge(&pols, &whole(&history(&c["history"])), &ctx);
        let e = &c["expect"];
        for k in ["acting", "per_policy", "alerts"] {
            assert_eq!(got[k], e[k], "{}: {k}", c["name"]);
        }
        if let Some(refusals) = e.get("refusals") {
            let got: Vec<Value> = got["per_policy"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|v| v["verdict"] != "pass")
                .map(|v| {
                    let p = pols.iter().find(|p| p.id == v["policy_id"]).unwrap();
                    refusal_of(p, v)
                })
                .collect();
            assert_eq!(&Value::from(got), refusals, "{} refusals", c["name"]);
        }
    }
}

/// The 403 sentence, `run_requirement` and header of a refused verdict, as
/// the gateway renders them.
fn refusal_of(p: &CompiledPolicy, v: &Value) -> Value {
    let r = RunPolicyRefusal::render(&RefusalCtx {
        policy_id: p.id.clone(),
        policy_version: p.version,
        kind: p.kind,
        reason: run_policy::Reason::parse(v["reason"].as_str().unwrap()).unwrap(),
        message: p.message.clone(),
        missing_action: v["missing"].as_str().map(str::to_owned),
        clause: v["clause"].as_str().map(str::to_owned),
        limit: None,
        lost_row: false,
    });
    json!({"status": r.status, "sentence": r.message(), "run_requirement": r.member,
        "headers": {"Brutor-Run-Requirement": r.requirement_header}})
}

// ---------------------------------------------------------------------------
// Sections
// ---------------------------------------------------------------------------

#[test]
fn constants_match_the_gateway() {
    let f = fixture();
    let c = &f["constants"];
    assert_eq!(c["micro_scale"], kinds::MICRO_SCALE);
    assert_eq!(c["max_bound"], "1000000000000");
    assert_eq!(kinds::MAX_BOUND_MICRO, 1_000_000_000_000 * 1_000_000);
    assert_eq!(c["max_age_seconds_range"], json!([1, 86400]));
    assert_eq!(
        c["ruleset_patterns"],
        json!([1, consumes::RULESET_PATTERNS_MAX])
    );
    assert_eq!(c["rid_kv_max"], consumes::RID_KV_MAX);
    assert_eq!(c["envelope_map_max"], run_budget::CALL_MAP_MAX_ENTRIES);
    assert_eq!(
        c["envelope_value_range"],
        json!([
            run_budget::CALL_MAP_VALUE_MIN,
            run_budget::CALL_MAP_VALUE_MAX
        ])
    );
    assert_eq!(c["envelope_surfaces"], json!(run_budget::CALL_MAP_SURFACES));
    assert_eq!(c["new_kinds"], json!(kinds::NEW_KINDS));
    assert_eq!(c["reasons"]["consumes"], json!(consumes::reasons::ALL));
    assert_eq!(c["basis_consumable"], json!(consumes::BASIS_CONSUMABLE));
    assert_eq!(c["consumes_docs_base"], consumes::DOCS_BASE);
    assert_eq!(c["unresolved_clause"], consumes::UNRESOLVED_CLAUSE);
    assert_eq!(c["problems"]["kind"], kinds::problems::KIND);
    assert_eq!(c["problems"]["capped_phase"], kinds::problems::CAPPED_PHASE);
    assert_eq!(
        c["problems"]["ruleset_count"],
        kinds::problems::RULESET_COUNT
    );
}

#[test]
fn freshness_cases() {
    judge_section("freshness_cases");
}

#[test]
fn kind_cases() {
    judge_section("kind_cases");
}

#[test]
fn consumes_cases() {
    judge_section("consumes_cases");
}

#[test]
fn consumes_compile_cases() {
    let f = fixture();
    for c in cases(&f, "consumes_compile_cases") {
        let got = consumes::compile_form(&c["definition"], c["card"].as_str());
        assert_eq!(got, c["expect"], "{}", c["name"]);
    }
}

#[test]
fn envelope_cases() {
    let f = fixture();
    for c in cases(&f, "envelope_cases") {
        let e = &c["expect"];
        if c["kind"] == "validate" {
            let paths = run_budget::validate_call_map(c["term"].as_str().unwrap(), &c["value"]);
            assert_eq!(json!(paths), e["problem_paths"], "{}", c["name"]);
            assert_eq!(json!(paths.is_empty()), e["valid"], "{}", c["name"]);
            continue;
        }
        let chain: Vec<Option<&Value>> = c["chain"].as_array().unwrap().iter().map(Some).collect();
        let eff = CallCaps::effective(&chain);
        assert_eq!(
            json!({"max_calls_per_action_per_run": eff.per_action,
                "max_calls_per_surface_per_run": eff.per_surface}),
            e["effective"],
            "{} effective",
            c["name"]
        );
        // What the run's counters hold: every admitted step, pending or
        // final, whatever AI System took it; a delegate's reported outcome
        // is not a step.
        let action = c["action"].as_str().unwrap();
        let surface = |a: &str| {
            run_budget::CALL_MAP_SURFACES
                .iter()
                .find(|s| a.starts_with(&format!("{s}:")))
                .copied()
        };
        let booked: Vec<RunEvent> = history(&c["history"])
            .into_iter()
            .filter(|e| {
                e.decision == Decision::Allowed && e.provenance == Provenance::GatewayObserved
            })
            .collect();
        let a_count = booked.iter().filter(|e| e.action == action).count() as i64;
        let s_count = booked
            .iter()
            .filter(|e| surface(&e.action) == surface(action))
            .count() as i64;
        let got =
            match run_budget::call_cap_verdict(&eff, action, surface(action), a_count, s_count) {
                None => json!({"admitted": true}),
                Some(r) => {
                    let decision = c["history_keeping"].as_bool().unwrap().then(|| {
                        json!({"policy_id": format!("envelope:{}", r.term),
                        "policy_version": c["contract_version"], "kind": "at_most",
                        "reason": "limit_reached"})
                    });
                    json!({"admitted": false, "status": 429, "subtype": "run_cap_reached",
                    "message": r.message(), "decision": decision})
                }
            };
        assert_eq!(got, e["verdict"], "{} verdict", c["name"]);
        // The same verdict as an `at_most` of that shape over the run's steps.
        for (term, n, count) in [
            (
                run_budget::TERM_MAX_CALLS_PER_ACTION_PER_RUN,
                eff.per_action.get(action).copied(),
                a_count,
            ),
            (
                run_budget::TERM_MAX_CALLS_PER_SURFACE_PER_RUN,
                surface(action).and_then(|s| eff.per_surface.get(s).copied()),
                s_count,
            ),
        ] {
            let Some(want) = e["at_most"][term].as_str() else {
                continue;
            };
            let at_most = match n {
                Some(n) if count >= n => "deny",
                _ => "pass",
            };
            assert_eq!(at_most, want, "{} at_most {term}", c["name"]);
        }
    }
}

/// The problems the control plane alone decides (it holds the dependency,
/// the delegate's catalogue and the tool's input schema).
fn control_only(problem: &str) -> bool {
    [
        "dependency_not_shared_service",
        "outcome_not_expected",
        "outcome_not_declared",
        "self_consumption",
    ]
    .contains(&problem)
        || problem.starts_with("basis_not_required:")
        || problem.starts_with("argument_not_in_schema:")
}

#[test]
fn validation_cases_core_part() {
    let f = fixture();
    let mut decided = 0;
    for c in cases(&f, "validation_cases") {
        let e = &c["expect"];
        let probs = e["problems"].as_array().cloned().unwrap_or_default();
        if probs
            .iter()
            .any(|p| control_only(p["problem"].as_str().unwrap()))
            || c["context"]["sensitive_inputs"]
                .as_object()
                .is_some_and(|o| !o.is_empty())
        {
            continue;
        }
        let exs = extractors(&c["context"]["extractors"]);
        let provs: Vec<String> = c["context"]["provenances"]
            .as_array()
            .map(|l| l.iter().map(|v| v.as_str().unwrap().to_owned()).collect())
            .unwrap_or_default();
        let ctx = RuleCtx {
            extractors: &exs,
            provenances: &provs,
            path_id: c["context"]["path_id"].as_str(),
            policy_count: c["context"]["policy_count"].as_u64().unwrap_or(0) as usize,
        };
        // One validation for every kind, the gateway's.
        let res = run_policy::validate_rule(&c["rule"], &ctx);
        let got = match res {
            Ok(mode) => json!({"ok": true, "mode": mode.as_str()}),
            Err(r) => json!({"ok": false, "status": r.status, "code": r.code,
                "problems": r.problems.iter().map(|p| json!({"path": p.path, "problem": p.problem})).collect::<Vec<_>>()}),
        };
        let mut want = e.clone();
        if let Some(o) = want.as_object_mut() {
            o.remove("warnings");
        }
        assert_eq!(got, want, "{}", c["name"]);
        decided += 1;
    }
    assert!(
        decided >= 40,
        "only {decided} validation cases are decided by the core"
    );
}

fn split(all: &[RunEvent], at: u32) -> (Vec<&RunEvent>, Vec<RunEvent>) {
    let (folded, hot): (Vec<&RunEvent>, Vec<&RunEvent>) = all
        .iter()
        .partition(|e| e.seq <= at && e.state == State::Final);
    (folded, hot.into_iter().cloned().collect())
}

/// Every clause's summary, folded by the run history's fold at `now`.
fn tiers_of(
    pols: &[CompiledPolicy],
    folded: &[&RunEvent],
    sys: &str,
    now: i64,
) -> BTreeMap<String, ClauseSummary> {
    let mut out = BTreeMap::new();
    for p in pols {
        let mut s = ClauseSummary::empty(p.kind);
        run_history::fold(p, sys, &mut s, folded.iter().copied(), now).unwrap();
        // Folding in batches of one gives the same summary.
        let mut one = ClauseSummary::empty(p.kind);
        for e in folded {
            run_history::fold(p, sys, &mut one, [*e], now).unwrap();
        }
        assert_eq!(one.fields(), s.fields(), "{}: batching", p.id);
        out.insert(p.cfp.clone(), s);
    }
    out
}

/// A summary as the fixture writes it: `_through`, `_any`, the entries by
/// key and (`consumes`) `rid_kv`.
fn summary_json(s: &ClauseSummary) -> Value {
    let mut entries = serde_json::Map::new();
    let mut rid_kv = Value::Null;
    let mut any = Value::Null;
    let mut through = Value::Null;
    for (k, v) in s.fields() {
        match k.as_str() {
            "_through" => through = json!(v.parse::<u64>().unwrap()),
            "_any" => any = json!(v),
            run_history::RID_KV_FIELD => rid_kv = serde_json::from_str(&v).unwrap(),
            _ => {
                entries.insert(k, json!(v));
            }
        }
    }
    let mut o = json!({"_through": through, "_any": any, "entries": entries});
    if s.kind == run_policy::Kind::Consumes {
        o["rid_kv"] = rid_kv;
    }
    o
}

/// The tiered history a step reads: the hot tier and, per clause, its
/// summary at the step's keys.
fn tiered(
    pols: &[CompiledPolicy],
    hot: &[RunEvent],
    t: &BTreeMap<String, ClauseSummary>,
    ctx: &StepCtx<'_>,
) -> RunHistory {
    RunHistory {
        hot: hot.to_vec(),
        summaries: pols
            .iter()
            .map(|p| {
                let ck: Vec<String> = run_policy::step_ckeys(p, ctx)
                    .into_iter()
                    .filter(|k| k != run_history::RID_KV_FIELD)
                    .collect();
                (p.cfp.clone(), ClauseRead::of(&t[&p.cfp], &ck))
            })
            .collect(),
        compacted_through: t.values().map(|s| s.through).max().unwrap_or(0),
        ..RunHistory::default()
    }
}

#[test]
fn summary_encoding() {
    let f = fixture();
    let fk = facts_keys(&f);
    let exs = standard_extractors(&f);
    for c in cases(&f, "summary_encoding") {
        // The fixture's dependency, as the summary cases name it.
        let p = compile(
            &c["policy"],
            &exs,
            "sys-loans",
            &fk,
            &cards_of(&cases(&f, "summary_cases")[0]),
        );
        assert_eq!(p.cfp, c["cfp"], "{} cfp", c["name"]);
        let all = history(&c["history"]);
        let folded: Vec<&RunEvent> = all.iter().collect();
        let t = tiers_of(
            std::slice::from_ref(&p),
            &folded,
            "sys-loans",
            c["fold_now_ms"].as_i64().unwrap(),
        );
        let mut want = c["expect"]["encoded"].clone();
        let mut got = summary_json(&t[&p.cfp]);
        for v in [&mut want, &mut got] {
            if c["expect"]["encoded"].get("rid_kv").is_none()
                && let Some(o) = v.as_object_mut()
            {
                o.remove("rid_kv");
            }
        }
        assert_eq!(got, want, "{}", c["name"]);
        // Each entry decodes back to itself.
        for (k, enc) in t[&p.cfp].fields() {
            if k.starts_with('_') {
                continue;
            }
            let back = run_history::Entry::decode(p.kind, &enc).unwrap().encode();
            assert_eq!(back, enc, "{} round trip", c["name"]);
        }
    }
}

#[test]
fn summary_cases() {
    let f = fixture();
    let fk = facts_keys(&f);
    let exs = standard_extractors(&f);
    for c in cases(&f, "summary_cases") {
        let name = c["name"].as_str().unwrap();
        let cards = cards_of(c);
        let pols: Vec<CompiledPolicy> = c["policies"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| compile(p, &exs, "sys-loans", &fk, &cards))
            .collect();
        let all = history(&c["history"]);
        let (folded, hot) = split(&all, c["split"].as_u64().unwrap() as u32);
        let t = tiers_of(
            &pols,
            &folded,
            "sys-loans",
            c["fold_now_ms"].as_i64().unwrap(),
        );
        let rk = record_keys(&f, c);
        for clause in c["expect"]["clauses"].as_array().unwrap() {
            let cfp = clause["cfp"].as_str().unwrap();
            assert!(
                pols.iter().any(|p| p.cfp == cfp),
                "{name}: no policy with cfp {cfp}"
            );
            let mut want = clause["summary"].clone();
            let mut got = summary_json(&t[cfp]);
            for v in [&mut want, &mut got] {
                if clause["summary"].get("rid_kv").is_none()
                    && let Some(o) = v.as_object_mut()
                {
                    o.remove("rid_kv");
                }
            }
            assert_eq!(got, want, "{name} clause {cfp}");
        }
        for step in c["expect"]["steps"].as_array().unwrap() {
            let ctx = step_ctx(&f, &step["step"], &fk, &rk);
            let w = judge(&pols, &whole(&all), &ctx);
            assert_eq!(w, step["whole"], "{name} whole");
            let tiered_v = judge(&pols, &tiered(&pols, &hot, &t, &ctx), &ctx);
            assert_eq!(tiered_v, step["tiers"], "{name} tiers");
            if step["equal"] == true {
                assert_eq!(w["acting"], tiered_v["acting"], "{name} equal");
            }
        }
    }
}

/// An outbound delegation's step and its delegate event, as the outbound
/// route appends them (the fixture's delegation: the step is seq 7).
fn delegation() -> (RunEvent, i64) {
    let step = RunEvent {
        seq: 7,
        action: "a2a:brutor-demo-fraud-screener".into(),
        ai_system_id: "sys-loans".into(),
        decision: Decision::Allowed,
        phase: Phase::Request,
        state: State::Pending,
        provenance: Provenance::GatewayObserved,
        requested_at_ms: 1_794_996_130_500,
        completed_at_ms: None,
        inputs: BTreeMap::new(),
        facts: BTreeMap::new(),
        facts_state: FactsState::None,
        inputs_hmac_kid: None,
        facts_hmac_kid: None,
        final_reason: None,
        proxy_log_id: "log-00007".into(),
        activation_ids: Vec::new(),
    };
    (step, 1_794_996_132_000)
}

#[test]
fn delegate_event_cases() {
    use brutor_gateway_core::services::run_history::{
        AppendPlan, DelegateOutcome, RunRef, decode_event, encode_event,
    };
    use brutor_gateway_core::services::run_history_durable::RunEventRecord;
    let f = fixture();
    for c in cases(&f, "delegate_event_cases") {
        let name = c["name"].as_str().unwrap();
        let r = &c["reply"];
        let outcome = DelegateOutcome {
            outcome_id: r["outcome_id"].as_str(),
            outcome_conformance: r["outcome_conformance"].as_str().unwrap(),
            basis_conformance: r["basis_conformance"].as_str(),
            basis: r.get("outcome_basis").filter(|b| !b.is_null()),
            dependency_id: r["dependency_id"].as_str().unwrap(),
            delegate_system_id: r["delegate_system_id"].as_str().unwrap(),
        };
        let (step, done_at) = delegation();
        // The step and its delegate event in one append, seqs s and s + 1.
        let plan = AppendPlan::outbound(step.clone(), BTreeMap::new(), None, true);
        let run = RunRef::new("default", "run-1");
        let mut handles = plan.stored(&run, 7, false);
        let placeholder = handles.pop().unwrap();
        let own = handles.pop().unwrap();
        assert_eq!(own.event().seq, 7, "{name}");
        assert_eq!(placeholder.event().seq, 8, "{name}");
        assert!(
            placeholder.event().is_pending(),
            "{name}: pending until the outcome"
        );
        assert!(
            placeholder.event().facts.is_empty(),
            "{name}: no facts before it"
        );
        assert_eq!(
            placeholder.event().provenance,
            Provenance::DelegateReported,
            "{name}"
        );
        // The step's own handle gives no delegate event.
        assert!(own.delegate_outcome(&outcome, done_at).is_none(), "{name}");
        let e = placeholder.delegate_outcome(&outcome, done_at).unwrap();
        let want = event(&c["expect"]["event"]);
        assert_eq!(e, want, "{name} event");
        let facts: serde_json::Map<String, Value> = e
            .facts
            .iter()
            .map(|(k, v)| (k.clone(), v.to_json()))
            .collect();
        assert_eq!(Value::Object(facts), c["expect"]["facts"], "{name} facts");
        assert_eq!(encode_event(&e), c["expect"]["encoded"], "{name} encoded");
        assert_eq!(
            decode_event(&encode_event(&e)).unwrap(),
            e,
            "{name} decoded"
        );
        // The durable row maps back to the same event (the rebuild's), the
        // records list included.
        let row = RunEventRecord::of("default", "run-1", &e, "async");
        assert_eq!(row.to_event().unwrap(), e, "{name} durable");
        // No fact holds a clear record id: only keyed hashes.
        if let Some(recs) = r["outcome_basis"]["records"].as_array() {
            for rec in recs {
                assert!(
                    rec["id_hmac"].as_str().unwrap().starts_with("rid1:"),
                    "{name}"
                );
            }
        }
        let _ = own.park();
        let _ = placeholder.park();
    }
}

#[test]
fn every_core_section_is_decided_here() {
    let f = fixture();
    let decided = [
        "constants",
        "freshness_cases",
        "kind_cases",
        "envelope_cases",
        "consumes_compile_cases",
        "consumes_cases",
        "delegate_event_cases",
        "summary_encoding",
        "summary_cases",
        "validation_cases",
        "closure_cases",
    ];
    // The sections other streams decide: backtest, replay, propose, the
    // gate's evaluation, and the control plane's.
    let elsewhere = [
        "schema",
        "backtest_cases",
        "replay_cases",
        "propose_cases",
        "widening_cases_complete",
        "evaluate_cases",
    ];
    for k in f.as_object().unwrap().keys() {
        assert!(
            decided.contains(&k.as_str()) || elsewhere.contains(&k.as_str()),
            "section {k} is decided nowhere"
        );
    }
    let _ = Acting::Pass;
}

// ---------------------------------------------------------------------------
// The contract closure: one digest in both languages, and every member the
// gateway compiles carried in it
// ---------------------------------------------------------------------------

/// The cross-language digest vectors: the control plane mints an AI
/// System's contract over each run policy's closure entry
/// (`ai_system_closure.py::run_policy_entry`); here the gateway's own JCS
/// (RFC 8785) of the same entry is the fixture's `hash_input` byte for
/// byte, and its SHA-256 the fixture's digest.
#[test]
fn closure_cases_digest_alike_in_both_languages() {
    use sha2::{Digest, Sha256};

    let f = fixture();
    for c in cases(&f, "closure_cases") {
        let name = c["name"].as_str().unwrap();
        let Some(entry) = c["expect"].get("entry") else {
            continue;
        };
        let text = brutor_gateway_core::services::jcs::canonicalize(entry);
        assert_eq!(
            text,
            c["expect"]["hash_input"].as_str().unwrap(),
            "{name}: hash input"
        );
        assert_eq!(
            hex::encode(Sha256::digest(text.as_bytes())),
            c["expect"]["sha256"].as_str().unwrap(),
            "{name}: digest"
        );
        // Absent members are omitted, never written as null.
        assert!(!text.contains(":null"), "{name}: a null in the normal form");
    }
}

/// The two sets of a rule: a `where` condition's `in` list and a
/// `confines`' `allow` list. The normal form sorts each (by its members'
/// JCS bytes, which for strings is their bytes' order); the gateway judges
/// membership in either in any order. The written rule is compared with
/// its sets in that order.
fn sort_in_sets(v: &mut Value) {
    match v {
        Value::Object(o) => {
            for set in ["in", "allow"] {
                if let Some(Value::Array(set)) = o.get_mut(set) {
                    set.sort_by_key(brutor_gateway_core::services::jcs::canonicalize);
                }
            }
            o.values_mut().for_each(sort_in_sets);
        }
        Value::Array(l) => l.iter_mut().for_each(sort_in_sets),
        _ => {}
    }
}

/// A contract covers what the gateway enforces: a closure entry, read the
/// way a replay and a backtest read a contract's run policies
/// (`backtest::closure_policies`), compiles to exactly the policy the rule
/// as written compiles to. A member the closure left out (a `confines`'
/// allow-list, the `during` selector, a rule or event condition) makes the
/// two differ, or the entry unreadable.
#[test]
fn a_closure_entry_compiles_to_the_rule_it_was_minted_from() {
    let f = fixture();
    let fk = facts_keys(&f);
    let exs = standard_extractors(&f);
    let cards = BTreeMap::new();
    let mut seen = std::collections::BTreeSet::new();
    for c in cases(&f, "closure_cases") {
        let name = c["name"].as_str().unwrap();
        let Some(entry) = c["expect"].get("entry") else {
            continue;
        };
        let mut rule = rule_of(&c["rule"]);
        sort_in_sets(&mut rule);
        let enabled = c["rule"]["enabled"].as_bool().unwrap_or(true);
        let written = StoredPolicy::from_rule(&rule, 1, enabled);
        let mut read = run_policy::backtest::closure_policies(Some(&json!([entry])));
        assert_eq!(read.len(), 1, "{name}");
        let closed = read.pop().unwrap();
        let sys = "sys-closure";
        let refused = |u| {
            let ctx = RuleCtx {
                extractors: &exs,
                provenances: &[],
                path_id: None,
                policy_count: 0,
            };
            let why = run_policy::validate_rule(&written.rule(), &ctx).err();
            panic!("{name}: the rule does not compile: {u:?} {why:?}")
        };
        let want =
            run_policy::compile(&written, &exs, &[], sys, &fk, &cards).unwrap_or_else(refused);
        let got = run_policy::compile(&closed, &exs, &[], sys, &fk, &cards)
            .unwrap_or_else(|u| panic!("{name}: the closure entry does not compile: {u:?}"));
        assert_eq!(
            got, want,
            "{name}: the closure entry compiles to another policy"
        );
        let def = &entry["definition"];
        seen.insert(entry["kind"].as_str().unwrap().to_owned());
        for member in ["allow", "during", "condition"] {
            if def.get(member).is_some() {
                seen.insert(member.to_owned());
            }
        }
        for m in [
            &def["event"],
            &def["per"],
            &def["sides"][0],
            &def["sides"][1],
        ] {
            if m.get("condition").is_some() {
                seen.insert("matcher condition".to_owned());
            }
        }
    }
    // The vectors cover every kind the closure normalises and each member
    // the digest must move with.
    for want in [
        "sum_at_most",
        "exclusive",
        "once_per",
        "consumes",
        "confines",
        "allow",
        "during",
        "condition",
        "matcher condition",
    ] {
        assert!(seen.contains(want), "no closure case carries {want}");
    }
}

/// A sealed record's JSON form always states its version: one without a
/// version, a null one or a clear id is no sealed record.
#[test]
fn a_sealed_record_always_states_its_version() {
    let id = format!("rid1:kr-000000000001:{}", "a".repeat(64));
    let el = run_history::SealedElement::from_json(
        &json!({"kind": "application", "id_hmac": id, "version": "14"}),
    )
    .unwrap();
    assert_eq!(
        el.to_json(),
        json!({"kind": "application", "id_hmac": id, "version": "14"})
    );
    for bad in [
        json!({"kind": "application", "id_hmac": id}),
        json!({"kind": "application", "id_hmac": id, "version": null}),
        json!({"kind": "application", "id_hmac": id, "version": 14}),
        json!({"kind": "application", "id_hmac": "APP-1", "version": "14"}),
        json!({"kind": "application", "id_hmac": format!("rid1:k1:{}", "a".repeat(64)), "version": "14"}),
        json!({"kind": "application", "id_hmac": id, "version": "14", "clear": "APP-1"}),
    ] {
        assert!(
            run_history::SealedElement::from_json(&bad).is_none(),
            "{bad}"
        );
    }
}
