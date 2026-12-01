// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Run policies and run history held to the shared cases in
//! `tests/fixtures/run_policy_cases.json`: every section the gateway
//! decides (validation, extraction, matching, judgement over the whole
//! history and over the tiers, model-emitted calls, correlation, refusals,
//! protection, encodings, summaries, named actions, the lost-row check, the
//! published limits, outcomes). The control plane reads the same file, so
//! both planes decide every case the same way.

use std::collections::BTreeMap;

use brutor_gateway_core::services::refusal_envelope;
use brutor_gateway_core::services::run_facts::{
    self, Extractor, ExtractorPhase, FactsKey, FactsKeys, Relayed, TrustedSource,
};
use brutor_gateway_core::services::run_history::{
    self, ClauseRead, ClauseSummary, Decision, Entry, FactsState, Limit, Meta, NamedPattern, Phase,
    Provenance, Reply, RowAt, RunEvent, RunHistory, Scalar, State, Surface,
};
use brutor_gateway_core::services::run_policy::{
    self, Acting, CompiledPolicy, ExtractorCtx, HistoryState, Kind, ModelCall, PolicyVerdict,
    ProtectRule, Reason, RefusalCtx, RuleCtx, RunPolicyRefusal, StepCtx, StoredPolicy,
};
use serde_json::{Value, json};

const FIXTURE: &str = include_str!("fixtures/run_policy_cases.json");

fn fixture() -> Value {
    let f: Value = serde_json::from_str(FIXTURE).expect("the fixture is JSON");
    assert_eq!(f["schema"], "brutor/run-policy-cases/1");
    f
}

fn cases<'a>(f: &'a Value, name: &str) -> &'a Vec<Value> {
    let c = f[name].as_array().expect("a list of cases");
    assert!(!c.is_empty(), "{name} is empty");
    c
}

fn keys(f: &Value) -> FactsKeys {
    let mut k = [0u8; 32];
    hex::decode_to_slice(f["constants"]["facts_key_hex"].as_str().unwrap(), &mut k).unwrap();
    FactsKeys::single(FactsKey::from_bytes("fixture", k))
}

/// The fixture's key is the reference derivation of the master key, the
/// domain and the tenant.
#[test]
fn the_fixture_key_is_the_documented_derivation() {
    use hmac::{Hmac, Mac};
    let f = fixture();
    let c = &f["constants"];
    let mut m =
        Hmac::<sha2::Sha256>::new_from_slice(c["master_key"].as_str().unwrap().as_bytes()).unwrap();
    m.update(&run_facts::facts_key_context(c["tenant"].as_str().unwrap()));
    assert_eq!(hex::encode(m.finalize().into_bytes()), c["facts_key_hex"]);
    assert_eq!(c["facts_key_domain"], run_facts::FACTS_KEY_DOMAIN);
    assert_eq!(
        c["hmac_prefix"].as_str().unwrap().as_bytes(),
        run_facts::HMAC_PREFIX
    );
}

#[test]
fn constants_match_the_gateway() {
    let f = fixture();
    let c = &f["constants"];
    let u = |k: &str| c[k].as_u64().unwrap_or_else(|| panic!("{k}"));
    assert_eq!(
        u("hot_window_events"),
        u64::from(run_history::HOT_WINDOW_EVENTS)
    );
    assert_eq!(u("hot_window_bytes"), run_history::HOT_WINDOW_BYTES);
    assert_eq!(
        u("hot_hard_events"),
        u64::from(run_history::HOT_HARD_EVENTS)
    );
    assert_eq!(u("hot_hard_bytes"), run_history::HOT_HARD_BYTES);
    assert_eq!(
        c["a2a_pending_timeout_default_secs"].as_i64(),
        Some(run_history::A2A_PENDING_TIMEOUT_DEFAULT_SECS)
    );
    assert_eq!(
        c["a2a_pending_timeout_range_secs"],
        json!([
            run_history::A2A_PENDING_TIMEOUT_RANGE_SECS.0,
            run_history::A2A_PENDING_TIMEOUT_RANGE_SECS.1
        ])
    );
    assert_eq!(
        c["final_reasons"],
        json!(
            run_history::FinalReason::ALL
                .iter()
                .map(|r| r.as_str())
                .collect::<Vec<_>>()
        )
    );
    assert_eq!(u("run_ttl_secs"), run_history::RUN_TTL_SECS);
    assert_eq!(
        u("run_history_max_events"),
        u64::from(run_history::RUN_HISTORY_MAX_EVENTS)
    );
    assert_eq!(
        u("run_history_max_bytes"),
        run_history::RUN_HISTORY_MAX_BYTES
    );
    assert_eq!(
        u("run_summary_max_bytes"),
        run_history::RUN_SUMMARY_MAX_BYTES
    );
    assert_eq!(u("alert_percent"), run_history::ALERT_PERCENT);
    assert_eq!(
        u("pending_repair_secs") as i64,
        run_history::PENDING_REPAIR_SECS
    );
    assert_eq!(u("naming_lag_secs") as i64, run_history::NAMING_LAG_SECS);
    assert_eq!(u("gap_abandon_secs") as i64, run_history::GAP_ABANDON_SECS);
    assert_eq!(
        u("durable_append_timeout_ms"),
        brutor_gateway_core::services::run_history_durable::DURABLE_APPEND_TIMEOUT_MS
    );
    assert_eq!(u("compact_batch") as usize, run_history::COMPACT_BATCH);
    assert_eq!(u("set_cache_secs"), run_policy::SET_CACHE_SECS);
    assert_eq!(
        u("summary_retained") as usize,
        run_history::SUMMARY_RETAINED
    );
    assert_eq!(u("relied_on_max") as usize, run_policy::RELIED_ON_MAX);
    assert_eq!(
        u("correlation_ref_max") as usize,
        run_policy::CORRELATION_REF_MAX
    );
    assert_eq!(
        u("policies_per_system") as usize,
        run_policy::POLICIES_PER_SYSTEM
    );
    assert_eq!(
        u("extractors_per_system") as usize,
        run_policy::EXTRACTORS_PER_SYSTEM
    );
    assert_eq!(
        u("fact_value_max_bytes") as usize,
        run_facts::FACT_VALUE_MAX_BYTES
    );
    assert_eq!(
        u("text_json_max_bytes") as usize,
        run_facts::TEXT_JSON_MAX_BYTES
    );
    assert_eq!(
        u("input_pointers_per_action") as usize,
        run_facts::INPUT_POINTERS_PER_ACTION
    );
    for (k, limit) in [
        ("events", Limit::Events),
        ("bytes", Limit::Bytes),
        ("summary", Limit::Summary),
    ] {
        assert_eq!(c["limit_text"][k], limit.text());
    }
    let kinds: Vec<&str> = Kind::ALL.iter().map(|k| k.as_str()).collect();
    assert_eq!(c["kinds"], json!(kinds));
    let a2a: Vec<&str> = run_history::A2A_TERMINAL.to_vec();
    assert_eq!(c["a2a_terminal"], json!(a2a));
    let mut reasons: Vec<&str> = Reason::ALL.iter().map(|r| r.as_str()).collect();
    reasons.sort_unstable();
    let mut listed: Vec<&str> = ["reasons_403", "reasons_503", "reasons_record_only"]
        .iter()
        .flat_map(|k| {
            c[*k]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap())
        })
        .collect();
    listed.sort_unstable();
    assert_eq!(reasons, listed, "the closed list of reasons");
}

/// A context's extractors, as stored. A context may hold placeholder
/// extractors with no facts (to reach the per-system limit), which no save
/// would accept: they are built as they are, not validated.
/// A case's extractors: read as a gateway whose composition registers
/// `provenances` reads its stored ones (a host tool's only where the host
/// source is registered).
fn extractors_for(v: &Value, provenances: &[String]) -> Vec<Extractor> {
    let registered = run_policy::registered_sources(provenances);
    v.as_array()
        .map(|l| {
            l.iter()
                .map(|e| {
                    Extractor::from_json_registered(e, &registered).unwrap_or_else(|| Extractor {
                        action: e["action"].as_str().unwrap().into(),
                        phase: ExtractorPhase::parse(e["phase"].as_str().unwrap()).unwrap(),
                        facts: Vec::new(),
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

fn extractors(v: &Value) -> Vec<Extractor> {
    extractors_for(v, &[])
}

/// The provenances an extension registers, as a case names them
/// (`provenances`; none: the Community Edition).
fn provenances_of(v: &Value) -> Vec<String> {
    v.as_array()
        .map(|l| l.iter().map(|p| p.as_str().unwrap().to_owned()).collect())
        .unwrap_or_default()
}

fn refusal_json(r: &run_policy::ValidationRefusal) -> Value {
    json!({"ok": false, "status": r.status, "code": r.code,
        "problems": r.problems.iter().map(|p| json!({"path": p.path, "problem": p.problem})).collect::<Vec<_>>()})
}

#[test]
fn validation_cases() {
    let f = fixture();
    for c in cases(&f, "validation_cases") {
        let ctx = &c["context"];
        let exs = extractors(&ctx["extractors"]);
        let provs: Vec<String> = ctx["provenances"]
            .as_array()
            .map(|l| l.iter().map(|v| v.as_str().unwrap().to_owned()).collect())
            .unwrap_or_default();
        let rc = RuleCtx {
            extractors: &exs,
            provenances: &provs,
            path_id: ctx["path_id"].as_str(),
            policy_count: ctx["policy_count"].as_u64().unwrap_or(0) as usize,
        };
        let got = match run_policy::validate_rule(&c["rule"], &rc) {
            Ok(mode) => json!({"ok": true, "mode": mode.as_str()}),
            Err(r) => refusal_json(&r),
        };
        assert_eq!(got, c["expect"], "{}", c["name"]);
    }
}

#[test]
fn extractor_validation_cases() {
    let f = fixture();
    for c in cases(&f, "extractor_validation_cases") {
        let exs = extractors(&c["context"]["extractors"]);
        // The sources an extension registers (`host:` where the runtime
        // hooks receive host reports); none in the Community Edition.
        let registered: Vec<&str> = c["context"]["registered_sources"]
            .as_array()
            .map(|l| l.iter().map(|v| v.as_str().unwrap()).collect())
            .unwrap_or_default();
        let got = match run_policy::validate_extractor(
            &c["extractor"],
            &ExtractorCtx {
                extractors: &exs,
                registered_sources: &registered,
            },
        ) {
            Ok(()) => json!({"ok": true}),
            Err(r) => refusal_json(&r),
        };
        assert_eq!(got, c["expect"], "{}", c["name"]);
    }
}

fn scalars_json(m: &BTreeMap<String, Scalar>) -> Value {
    Value::Object(m.iter().map(|(k, v)| (k.clone(), v.to_json())).collect())
}

#[test]
fn extraction_cases() {
    let f = fixture();
    let k = keys(&f);
    for c in cases(&f, "extraction_cases") {
        let flag = c["trust"]["flag"].as_bool().unwrap_or(false);
        let tool = c["trust"]["tool_override"].as_bool();
        let (trust, registered) = match c["source_kind"].as_str().unwrap() {
            "mcp" => (TrustedSource::from_mcp(flag, tool), vec![]),
            "skill" => (TrustedSource::from_skill(flag), vec![]),
            "a2a" => (TrustedSource::from_card(flag), vec![]),
            // A host tool, by its AI System's declaration (the extension
            // that receives host reports registers the source).
            "host" => (
                TrustedSource::from_host(flag),
                vec![run_policy::HOST_FACT_SOURCE],
            ),
            other => panic!("unknown source kind {other}"),
        };
        let ex = Extractor::from_json_registered(&c["extractor"], &registered);
        let phase = ExtractorPhase::parse(c["phase"].as_str().unwrap()).unwrap();
        let result = &c["result"];
        let relayed = if result
            .as_object()
            .is_some_and(|o| o.len() == 1 && o.contains_key("$raw"))
        {
            Relayed::NotJson
        } else {
            Relayed::Json(result)
        };
        let out = run_facts::extract_for(trust.as_ref(), ex.as_ref(), phase, relayed, &k);
        let facts = if out.facts.is_empty() {
            Value::Null
        } else {
            scalars_json(&out.facts)
        };
        assert_eq!(
            json!({"facts": facts, "facts_state": out.state.as_str()}),
            c["expect"],
            "{}",
            c["name"]
        );
    }
}

fn event(v: &Value) -> RunEvent {
    let scalars = |m: &Value| -> BTreeMap<String, Scalar> {
        m.as_object()
            .map(|o| {
                o.iter()
                    .map(|(k, v)| (k.clone(), Scalar::from_json(v).expect("a scalar")))
                    .collect()
            })
            .unwrap_or_default()
    };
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
        proxy_log_id: v["proxy_log_id"].as_str().unwrap().into(),
        inputs_hmac_kid: None,
        facts_hmac_kid: None,
        final_reason: None,
        activation_ids: Vec::new(),
    }
}

fn history(v: &Value) -> Vec<RunEvent> {
    v.as_array()
        .map(|l| l.iter().map(event).collect())
        .unwrap_or_default()
}

#[test]
fn match_cases() {
    let f = fixture();
    for c in cases(&f, "match_cases") {
        let e = RunEvent {
            seq: 1,
            action: "mcp:s/t".into(),
            ai_system_id: "sys".into(),
            decision: Decision::parse(c["event"]["decision"].as_str().unwrap()).unwrap(),
            phase: Phase::parse(c["event"]["phase"].as_str().unwrap()).unwrap(),
            state: State::parse(c["event"]["state"].as_str().unwrap()).unwrap(),
            provenance: Provenance::GatewayObserved,
            requested_at_ms: 0,
            completed_at_ms: None,
            inputs: BTreeMap::new(),
            facts: BTreeMap::new(),
            facts_state: FactsState::None,
            proxy_log_id: "l".into(),
            inputs_hmac_kid: None,
            facts_hmac_kid: None,
            final_reason: None,
            activation_ids: Vec::new(),
        };
        let rp = Phase::parse(c["rule_phase"].as_str().unwrap()).unwrap();
        assert_eq!(
            json!({"matches": e.phase_matches(rp), "satisfies_requires": e.satisfies(rp),
                "counts_for_negative": e.counts_for_negative(rp)}),
            c["expect"],
            "{}",
            c["name"]
        );
    }
}

fn compile_all(
    policies: &Value,
    exs: &[Extractor],
    sys: &str,
    k: &FactsKeys,
) -> Vec<CompiledPolicy> {
    compile_all_with(policies, exs, &[], sys, k)
}

fn compile_all_with(
    policies: &Value,
    exs: &[Extractor],
    provenances: &[String],
    sys: &str,
    k: &FactsKeys,
) -> Vec<CompiledPolicy> {
    policies
        .as_array()
        .unwrap()
        .iter()
        .map(|p| {
            let version = p["version"].as_i64().unwrap_or(1) as i32;
            let enabled = p["enabled"].as_bool().unwrap_or(true);
            // The cases write an absent member as null; a stored rule omits it.
            let mut rule = p.clone();
            let obj = rule.as_object_mut().unwrap();
            obj.remove("version");
            obj.remove("enabled");
            obj.retain(|_, v| !v.is_null());
            let stored = StoredPolicy::from_rule(&rule, version, enabled);
            run_policy::compile(&stored, exs, provenances, sys, k, &Default::default())
                .unwrap_or_else(|u| panic!("policy {} does not compile: {u:?}", p["id"]))
        })
        .collect()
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

fn verdict_json(v: &PolicyVerdict) -> Value {
    json!({"policy_id": v.policy_id, "policy_version": v.policy_version, "kind": v.kind.as_str(),
        "mode": v.mode.as_str(), "verdict": v.verdict.as_str(), "reason": v.reason.map(|r| r.as_str()),
        "relied_on": v.relied_on, "correlation_ref": v.correlation_ref, "missing": v.missing})
}

fn judgement_json(v: &run_policy::RunVerdict) -> Value {
    json!({"acting": acting_json(&v.acting),
        "per_policy": v.per_policy.iter().map(verdict_json).collect::<Vec<_>>()})
}

/// The standard extractors of the fixture's AI System.
fn standard_extractors(f: &Value) -> Vec<Extractor> {
    extractors(&cases(f, "judge_cases")[0]["extractors"])
}

fn state_of(c: &Value) -> HistoryState {
    match c["history_state"].as_str().unwrap_or("ok") {
        "ok" => HistoryState::Ok,
        "limit_reached" => HistoryState::LimitReached(Limit::Events),
        "incomplete" => HistoryState::Incomplete,
        "unavailable" => HistoryState::Unavailable,
        other => panic!("history_state {other}"),
    }
}

fn whole(events: Vec<RunEvent>) -> RunHistory {
    RunHistory {
        hot: events,
        ..RunHistory::default()
    }
}

#[test]
fn judge_cases() {
    let f = fixture();
    let k = keys(&f);
    for c in cases(&f, "judge_cases") {
        let st = &c["step"];
        let sys = st["ai_system_id"].as_str().unwrap();
        // Compiled as a gateway whose composition registers the case's
        // provenances (host_reported: the runtime hooks).
        let provs = provenances_of(&c["provenances"]);
        let exs = extractors_for(&c["extractors"], &provs);
        let pols = compile_all_with(&c["policies"], &exs, &provs, sys, &k);
        let refs: Vec<&CompiledPolicy> = pols.iter().collect();
        let ctx = StepCtx {
            action: st["action"].as_str().unwrap(),
            ai_system_id: sys,
            args: st.get("args").filter(|a| !a.is_null()),
            now_ms: st["now_ms"].as_i64().unwrap(),
            keys: &k,
            records: brutor_gateway_core::services::run_policy::RecordKeys {
                keys: &brutor_gateway_core::services::record_id::UnavailableRecordIdKeys,
                tenant_id: "default",
            },
            live: &[],
        };
        let got = run_policy::judge_step(&ctx, &whole(history(&c["history"])), &refs, state_of(c));
        assert_eq!(judgement_json(&got), c["expect"], "{}", c["name"]);
        // Order independence: the policies and the events in reverse.
        let rev_refs: Vec<&CompiledPolicy> = pols.iter().rev().collect();
        let mut rev_hist = history(&c["history"]);
        rev_hist.reverse();
        let again = run_policy::judge_step(&ctx, &whole(rev_hist), &rev_refs, state_of(c));
        assert_eq!(again, got, "{} is order dependent", c["name"]);
    }
}

#[test]
fn model_call_cases() {
    let f = fixture();
    let k = keys(&f);
    let exs = standard_extractors(&f);
    for c in cases(&f, "model_call_cases") {
        let sys = c["ai_system_id"].as_str().unwrap();
        let pols = compile_all(&c["policies"], &exs, sys, &k);
        let refs: Vec<&CompiledPolicy> = pols.iter().collect();
        let hist = history(&c["history"]);
        let first = hist.iter().map(|e| e.seq).max().unwrap_or(0) + 1;
        let calls: Vec<ModelCall> = c["calls"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| ModelCall {
                function: x["function"].as_str().unwrap().into(),
                args: x.get("args").cloned(),
            })
            .collect();
        let out = run_policy::judge_model_calls(
            &refs,
            &whole(hist),
            run_policy::HistoryState::Ok,
            sys,
            &calls,
            c["now_ms"].as_i64().unwrap(),
            &k,
            brutor_gateway_core::services::run_policy::RecordKeys {
                keys: &brutor_gateway_core::services::record_id::UnavailableRecordIdKeys,
                tenant_id: "default",
            },
            &[],
            first,
            "log-model",
        );
        let got = json!({
            "calls": out.calls.iter().map(|m| json!({
                "action": m.action, "seq": m.event.seq, "decision": m.event.decision.as_str(),
                "acting": acting_json(&m.verdict.acting),
                "per_policy": m.verdict.per_policy.iter().map(verdict_json).collect::<Vec<_>>(),
            })).collect::<Vec<_>>(),
            "response": {"refused": out.refused_by.is_some(), "acting_policy_id": out.refused_by,
                "warning_header": (!out.warnings.is_empty()).then(|| run_policy::warning_header(&out.warnings))},
        });
        assert_eq!(got, c["expect"], "{}", c["name"]);
    }
}

fn helper_policy(event_action: &str, correlate: &Value) -> Value {
    json!({"id": "cor-case", "kind": "requires",
        "applies_to": {"action": "mcp:brutor-demo-credit-bureau/bureau_get_report"},
        "event": {"action": event_action, "phase": "response"}, "correlate": correlate, "effect": "deny"})
}

#[test]
fn correlation_cases() {
    let f = fixture();
    let k = keys(&f);
    let exs = standard_extractors(&f);
    let compile = |rule: &Value| {
        run_policy::compile(
            &StoredPolicy::from_rule(rule, 1, true),
            &exs,
            &[],
            "sys-loans",
            &k,
            &Default::default(),
        )
        .unwrap_or_else(|u| panic!("{u:?}"))
    };
    for c in cases(&f, "correlation_cases") {
        let args = c.get("args").filter(|a| !a.is_null());
        match c["op"].as_str().unwrap() {
            "pair" => {
                let pol = compile(&helper_policy(
                    c["event_action"].as_str().unwrap(),
                    &c["pair"],
                ));
                let pair = &pol.event.pairs[0];
                let mut e = event(
                    &json!({"seq": 1, "action": c["event_action"], "ai_system_id": "sys-loans",
                    "decision": "allowed", "phase": "response", "state": "final", "provenance": "gateway_observed",
                    "requested_at_ms": 0, "completed_at_ms": 1, "inputs": {}, "facts": {}, "facts_state": "extracted",
                    "proxy_log_id": "l"}),
                );
                let scal = |m: &Value| -> BTreeMap<String, Scalar> {
                    m.as_object()
                        .map(|o| {
                            o.iter()
                                .map(|(k, v)| (k.clone(), Scalar::from_json(v).unwrap()))
                                .collect()
                        })
                        .unwrap_or_default()
                };
                e.facts = scal(&c["event"]["facts"]);
                e.inputs = scal(&c["event"]["inputs"]);
                let side = run_policy::action_side_value(pair, args, &k);
                let got = json!({
                    "action_side": side.map(|s| s.to_json()),
                    "sensitive": pair.sensitive,
                    "holds": run_policy::pair_holds_for(pair, &e, args, &k),
                });
                assert_eq!(got, c["expect"], "{}", c["name"]);
            }
            "ref" => {
                let pol = compile(&helper_policy("mcp:crm/update_applicant", &c["correlate"]));
                let ck = run_policy::step_ckeys(
                    &pol,
                    &brutor_gateway_core::services::run_policy::StepCtx {
                        action: &pol.applies_to,
                        ai_system_id: &pol.ai_system_id,
                        args,
                        now_ms: 0,
                        keys: &k,
                        records: brutor_gateway_core::services::run_policy::RecordKeys {
                            keys:
                                &brutor_gateway_core::services::record_id::UnavailableRecordIdKeys,
                            tenant_id: "default",
                        },
                        live: &[],
                    },
                )
                .into_iter()
                .next();
                let got = json!({"correlation_ref": run_policy::correlation_ref(&pol, args, &k), "ckey": ck});
                assert_eq!(got, c["expect"], "{}", c["name"]);
            }
            "inputs" => {
                let pols = compile_all(&c["policies"], &exs, "sys-loans", &k);
                let refs: Vec<&CompiledPolicy> = pols.iter().collect();
                let action = c["action"].as_str().unwrap();
                let ptrs = run_policy::input_pointers(&refs, action);
                let inputs = run_facts::record_inputs(&ptrs, args, &k);
                let got = json!({"pointers": ptrs, "inputs": scalars_json(&inputs)});
                assert_eq!(got, c["expect"], "{}", c["name"]);
            }
            other => panic!("op {other}"),
        }
    }
}

fn family_bodies(r: &RunPolicyRefusal) -> Value {
    let refusal = r.to_refusal();
    let msg = r.message();
    let mut openai = json!({"error": {"message": msg}});
    refusal_envelope::attach(&mut openai, &refusal);
    let mut anthropic = json!({"type": "error", "error": {"type": "error", "message": msg}});
    refusal_envelope::attach(&mut anthropic, &refusal);
    let mut google = json!({"error": {"code": 0, "status": "", "message": msg}});
    refusal_envelope::attach(&mut google, &refusal);
    let mut skills = json!({"error": msg});
    refusal_envelope::attach(&mut skills, &refusal);
    let mcp = match r.mcp_tool_result(&json!(7)) {
        Some(body) => json!({"status": 200, "logged_status": 403, "body": body}),
        None => {
            json!({"status": r.status, "logged_status": r.status, "body": "canonical_envelope"})
        }
    };
    json!({
        "openai": {"status": r.status, "body": openai},
        "anthropic": {"status": r.status, "body": anthropic},
        "google_rpc": {"status": r.status, "body": google},
        "skills": {"status": r.status, "body": skills},
        "mcp": mcp,
    })
}

#[test]
fn refusal_cases() {
    let f = fixture();
    for c in cases(&f, "refusal_cases") {
        let ctx = &c["context"];
        let e = &c["expect"];
        if let Some(acting) = ctx.get("acting") {
            match acting["kind"].as_str().unwrap() {
                "warn" => {
                    let ids: Vec<String> = acting["policy_ids"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|v| v.as_str().unwrap().into())
                        .collect();
                    assert_eq!(
                        json!({"status": null, "headers": {"Brutor-Run-Policy-Warning": run_policy::warning_header(&ids)}}),
                        *e,
                        "{}",
                        c["name"]
                    );
                }
                "hold" => {
                    let ids: Vec<String> = ctx["holding"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|v| v.as_str().unwrap().into())
                        .collect();
                    assert_eq!(e["status"], 202);
                    assert_eq!(
                        run_policy::hold_metadata(&ids),
                        e["hold_metadata"],
                        "{}",
                        c["name"]
                    );
                }
                other => panic!("acting {other}"),
            }
            continue;
        }
        let rc = RefusalCtx {
            policy_id: ctx["policy_id"].as_str().unwrap().into(),
            policy_version: ctx["policy_version"].as_i64().unwrap() as i32,
            kind: Kind::parse(ctx["kind"].as_str().unwrap()).unwrap(),
            reason: Reason::parse(ctx["reason"].as_str().unwrap()).unwrap(),
            message: ctx["message"].as_str().unwrap_or("").into(),
            missing_action: ctx["missing_action"].as_str().map(str::to_owned),
            clause: None,
            limit: ctx["limit"].as_str().and_then(Limit::parse),
            lost_row: ctx["lost_row"].as_bool().unwrap_or(false),
        };
        let r = RunPolicyRefusal::render(&rc);
        let mut headers = json!({"Brutor-Run-Requirement": r.requirement_header});
        if let Some(ra) = r.retry_after {
            headers["Retry-After"] = json!(ra.to_string());
        }
        let got = json!({
            "status": r.status, "code": r.code, "sentence": r.message(), "headers": headers,
            "run_requirement": r.member, "families": family_bodies(&r),
            "row": {"status": r.status, "success": false, "proxy_subtype": "access_denied",
                "error_type": r.row_error_type(), "error_message": r.message()},
        });
        assert_eq!(got, *e, "{}", c["name"]);
    }
}

#[test]
fn protected_cases_run_policy() {
    let f = fixture();
    for c in cases(&f, "protected_cases_run_policy") {
        let rules: Vec<(String, run_policy::Effect, run_policy::Mode, bool)> = c["run_policies"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| {
                (
                    r["applies_to"]["action"].as_str().unwrap().to_owned(),
                    run_policy::Effect::parse(r["effect"].as_str().unwrap()).unwrap(),
                    run_policy::Mode::parse(r["mode"].as_str().unwrap_or("audit")).unwrap(),
                    r["enabled"].as_bool().unwrap_or(true),
                )
            })
            .collect();
        let pr: Vec<ProtectRule<'_>> = rules
            .iter()
            .map(|(a, e, m, en)| ProtectRule {
                applies_to: a,
                effect: *e,
                mode: *m,
                enabled: *en,
            })
            .collect();
        let model_call = c["kind"] == "model_call";
        assert_eq!(
            run_policy::has_enforce_rule(&pr),
            c["expect"]["has_enforce_rule"],
            "{}",
            c["name"]
        );
        let protected =
            run_policy::run_policy_protects(&pr, model_call, c["action"].as_str().unwrap());
        assert_eq!(protected, c["expect"]["protected"], "{}", c["name"]);
        // The run continuity code on what the engine passes: the lifecycle
        // default of a system whose enforce rule is a run policy, and the
        // refusal of the step.
        use brutor_gateway_core::services::run_continuity::{
            self, CallerClass, ContinuityNode, RunContinuity,
        };
        use brutor_gateway_core::services::run_identity::Continuity;
        let node = ContinuityNode {
            id: "sys-1",
            is_ai_system: true,
            stage: c["stage"].as_str(),
            stored: RunContinuity::parse(c["stored"].as_str().unwrap()),
            has_enforce_rule: run_policy::has_enforce_rule(&pr),
        };
        let effective = run_continuity::effective(&[node]).value;
        assert_eq!(
            effective.as_str(),
            c["expect"]["effective"],
            "{}",
            c["name"]
        );
        let caller = if c["principal_ref"].is_null() {
            CallerClass::PlatformService
        } else {
            CallerClass::Principal
        };
        let presented = match c["continuity"].as_str() {
            Some("handle") => Continuity::Handle,
            Some("chain") => Continuity::Chain,
            Some("asserted") => Continuity::Asserted,
            _ => Continuity::Minted,
        };
        let refuse = run_continuity::judge(effective, caller, protected, presented)
            .map(|r| r.as_str().to_owned());
        assert_eq!(
            refuse.as_deref(),
            c["expect"]["refuse"].as_str(),
            "{}",
            c["name"]
        );
    }
}

#[test]
fn event_encoding() {
    let f = fixture();
    for c in cases(&f, "event_encoding") {
        let e = event(&c["event"]);
        let enc = run_history::encode_event(&e);
        assert_eq!(enc, c["expect"]["encoded"], "{}", c["name"]);
        assert_eq!(
            enc.len() as u64,
            c["expect"]["bytes"].as_u64().unwrap(),
            "{}",
            c["name"]
        );
        assert_eq!(
            run_history::action_key(&e.action),
            c["expect"]["action_key"],
            "{}",
            c["name"]
        );
        assert_eq!(
            run_history::decode_event(&enc).unwrap(),
            e,
            "{} round trip",
            c["name"]
        );
    }
}

fn summary_json(s: &ClauseSummary) -> Value {
    let entries: serde_json::Map<String, Value> = s
        .entries
        .iter()
        .map(|(k, e)| (k.clone(), Value::String(e.encode())))
        .collect();
    json!({"_through": s.through, "_any": s.encode_any(), "entries": entries})
}

/// Every policy the summary sections use, by clause fingerprint.
fn clauses_by_cfp(f: &Value, k: &FactsKeys) -> BTreeMap<String, CompiledPolicy> {
    let exs = standard_extractors(f);
    let mut out = BTreeMap::new();
    for c in cases(f, "summary_cases") {
        if c["policies"].is_array() {
            for p in compile_all(&c["policies"], &exs, "sys-loans", k) {
                out.insert(p.cfp.clone(), p);
            }
        }
    }
    for c in cases(f, "judge_cases") {
        let provs = provenances_of(&c["provenances"]);
        for p in compile_all_with(
            &c["policies"],
            &extractors_for(&c["extractors"], &provs),
            &provs,
            "sys-loans",
            k,
        ) {
            out.insert(p.cfp.clone(), p);
        }
    }
    out
}

#[test]
fn summary_encoding() {
    let f = fixture();
    let k = keys(&f);
    let by_cfp = clauses_by_cfp(&f, &k);
    for c in cases(&f, "summary_encoding") {
        let pol = by_cfp
            .get(c["cfp"].as_str().unwrap())
            .unwrap_or_else(|| panic!("{}: no policy with cfp {}", c["name"], c["cfp"]));
        assert_eq!(pol.kind.as_str(), c["kind"]);
        let mut s = ClauseSummary::empty(pol.kind);
        run_history::fold(pol, "sys-loans", &mut s, &history(&c["history"]), i64::MIN).unwrap();
        let encoded = summary_json(&s);
        assert_eq!(encoded, c["expect"]["encoded"], "{}", c["name"]);
        // The structured form: each entry decodes back to itself.
        for (key, e) in &s.entries {
            assert_eq!(&Entry::decode(pol.kind, &e.encode()).unwrap(), e);
            let want = &c["expect"]["summary"]["entries"][key];
            assert_eq!(
                serde_json::from_str::<Value>(&e.encode()).unwrap(),
                *want,
                "{}",
                c["name"]
            );
        }
        assert_eq!(
            ClauseSummary::decode_any(pol.kind, &s.encode_any()).unwrap(),
            s.any
        );
    }
}

#[test]
fn summary_cases() {
    let f = fixture();
    let k = keys(&f);
    let exs = standard_extractors(&f);
    let base = {
        let demo = &cases(&f, "judge_cases")[0]["policies"][0];
        compile_all(&json!([demo]), &exs, "sys-loans", &k).remove(0)
    };
    for c in cases(&f, "summary_cases") {
        let name = c["name"].as_str().unwrap();
        let e = &c["expect"];
        if let Some(values) = c.get("values") {
            let vals: Vec<Scalar> = values
                .as_array()
                .unwrap()
                .iter()
                .map(|v| Scalar::from_json(v).unwrap())
                .collect();
            assert_eq!(run_history::ckey_of(&vals), e["ckey"], "{name}");
            continue;
        }
        if c["policies"].is_array() {
            let pols = compile_all(&c["policies"], &exs, "sys-loans", &k);
            let all = history(&c["history"]);
            let split = c["split"].as_u64().unwrap() as u32;
            for step in e["steps"].as_array().unwrap() {
                let st = &step["step"];
                let sys = st["ai_system_id"].as_str().unwrap();
                let ctx = StepCtx {
                    action: st["action"].as_str().unwrap(),
                    ai_system_id: sys,
                    args: st.get("args").filter(|a| !a.is_null()),
                    now_ms: st["now_ms"].as_i64().unwrap(),
                    keys: &k,
                    records: brutor_gateway_core::services::run_policy::RecordKeys {
                        keys: &brutor_gateway_core::services::record_id::UnavailableRecordIdKeys,
                        tenant_id: "default",
                    },
                    live: &[],
                };
                let refs: Vec<&CompiledPolicy> = pols.iter().collect();
                let whole_v =
                    run_policy::judge_step(&ctx, &whole(all.clone()), &refs, HistoryState::Ok);
                assert_eq!(judgement_json(&whole_v), step["whole"], "{name} whole");
                let clauses: Vec<(&CompiledPolicy, &str)> = pols.iter().map(|p| (p, sys)).collect();
                let t = run_history::tiers(&all, split, &clauses, ctx.now_ms).unwrap();
                let tiered = RunHistory {
                    hot: t.hot.clone(),
                    summaries: pols
                        .iter()
                        .map(|p| {
                            let ck = run_policy::step_ckeys(p, &brutor_gateway_core::services::run_policy::StepCtx { action: &p.applies_to, ai_system_id: &p.ai_system_id, args: ctx.args, now_ms: 0, keys: &k, records: brutor_gateway_core::services::run_policy::RecordKeys { keys: &brutor_gateway_core::services::record_id::UnavailableRecordIdKeys, tenant_id: "default" }, live: &[] });
                            (p.cfp.clone(), ClauseRead::of(&t.summaries[&p.cfp], &ck))
                        })
                        .collect(),
                    compacted_through: t.compacted_through,
                    ..RunHistory::default()
                };
                let tier_v = run_policy::judge_step(&ctx, &tiered, &refs, HistoryState::Ok);
                assert_eq!(judgement_json(&tier_v), step["tiers"], "{name} tiers");
                for clause in e["clauses"].as_array().unwrap() {
                    let s = &t.summaries[clause["cfp"].as_str().unwrap()];
                    assert_eq!(
                        summary_json(s),
                        clause["summary"],
                        "{name} clause {}",
                        clause["cfp"]
                    );
                }
            }
            continue;
        }
        let rule = &c["policy"];
        let sys = c["ai_system_id"].as_str().unwrap_or("sys-loans");
        let pol = run_policy::compile(
            &StoredPolicy::from_rule(rule, 1, true),
            &exs,
            &[],
            sys,
            &k,
            &Default::default(),
        )
        .unwrap_or_else(|u| panic!("{name}: {u:?}"));
        if let Some(clause) = e.get("clause") {
            let obj = run_policy::clause_obj(&pol);
            assert_eq!(obj, *clause, "{name}");
            assert_eq!(
                brutor_gateway_core::services::jcs::canonicalize(&obj),
                e["jcs"],
                "{name}"
            );
            assert_eq!(pol.cfp, e["cfp"], "{name}");
            continue;
        }
        // The policy the case compares with: DEMO, unless it names its own.
        let own;
        let base = match c.get("base_policy") {
            Some(b) => {
                own = compile_all(&json!([b]), &exs, sys, &k).remove(0);
                &own
            }
            None => &base,
        };
        assert_eq!(pol.cfp, e["cfp"], "{name}");
        assert_eq!(base.cfp, e["base_cfp"], "{name}");
        assert_eq!(pol.cfp == base.cfp, e["same"], "{name}");
        assert_eq!(pol.cfp != base.cfp, e["backfill"], "{name}");
    }
}

#[test]
fn named_cases() {
    let f = fixture();
    for c in cases(&f, "named_cases") {
        let before: Vec<NamedPattern> = c["before"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| NamedPattern {
                pattern: r["pattern"].as_str().unwrap().into(),
                named_at_ms: r["named_at_ms"].as_i64().unwrap(),
            })
            .collect();
        let rules = c["policies"].as_array().unwrap().clone();
        let (rows, inserted, deleted) =
            run_policy::named_rows(&before, &rules, c["now_ms"].as_i64().unwrap());
        let actions: Vec<Value> = c["actions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| {
                let named = run_policy::is_named(&rows, a.as_str().unwrap());
                json!({"action": a, "named": named, "durability": if named { "sync" } else { "async" }})
            })
            .collect();
        let got = json!({
            "rows": rows.iter().map(|r| json!({"pattern": r.pattern, "named_at_ms": r.named_at_ms})).collect::<Vec<_>>(),
            "inserted": inserted, "deleted": deleted, "actions": actions,
        });
        assert_eq!(got, c["expect"], "{}", c["name"]);
    }
}

#[test]
fn gap_cases() {
    let f = fixture();
    for c in cases(&f, "gap_cases") {
        let rows: Vec<RowAt> = c["rows"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| RowAt {
                seq: r["seq"].as_u64().unwrap() as u32,
                decided_at_ms: r["decided_at_ms"].as_i64().unwrap(),
            })
            .collect();
        let named: Vec<NamedPattern> = c["named"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| NamedPattern {
                pattern: r["pattern"].as_str().unwrap().into(),
                named_at_ms: r["named_at_ms"].as_i64().unwrap(),
            })
            .collect();
        let reads: Vec<&str> = c["reads"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        let range = c["range"]
            .as_array()
            .map(|r| (r[0].as_u64().unwrap() as u32, r[1].as_u64().unwrap() as u32));
        let (gaps, result) =
            run_history::gap_check(&rows, &named, &reads, c["now_ms"].as_i64().unwrap(), range);
        let got = json!({
            "gaps": gaps.iter().map(|g| json!({"from": g.from, "to": g.to, "kind": g.kind, "result": g.result.as_str()})).collect::<Vec<_>>(),
            "result": result.as_str(),
        });
        assert_eq!(got, c["expect"], "{}", c["name"]);
    }
}

#[test]
fn history_limit_cases() {
    let f = fixture();
    for c in cases(&f, "history_limit_cases") {
        let m = &c["meta"];
        let meta = Meta {
            seq: m["seq"].as_u64().unwrap() as u32,
            total_bytes: m["total_bytes"].as_u64().unwrap(),
            hot: m["hot"].as_u64().unwrap() as u32,
            hot_bytes: m["hot_bytes"].as_u64().unwrap(),
            level: m["level"].as_u64().unwrap() as u8,
        };
        let a = run_history::append_check(
            meta,
            c["event_bytes"].as_u64().unwrap(),
            c["summary_bytes"].as_u64().unwrap(),
            c["policy_applies"].as_bool().unwrap(),
        );
        let got = json!({"stored": a.stored, "level": a.level, "raise": a.raise,
            "limit": a.limit.map(|l| l.as_str()), "refused": a.refused, "compact_due": a.compact_due});
        assert_eq!(got, c["expect"], "{}", c["name"]);
    }
}

#[test]
fn outcome_phase_cases() {
    let f = fixture();
    for c in cases(&f, "outcome_phase_cases") {
        let surface = Surface::parse(c["surface"].as_str().unwrap()).unwrap();
        let replies: Vec<Reply<'_>> = c["replies"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| match surface {
                Surface::Skill => Reply::SkillStatus(r["status"].as_str().unwrap()),
                Surface::A2a => Reply::A2aMessage(r),
                _ if r["upstream"] != "ok" => Reply::Failed,
                _ => Reply::Body {
                    body: &r["body"],
                    result_frame: r["result_frame"].as_bool().unwrap_or(true),
                },
            })
            .collect();
        let o = run_history::outcome(surface, &replies);
        let mut got = json!({"state": o.state.as_str(), "phase": o.phase.as_str()});
        if c["expect"].get("task_state").is_some() {
            got["task_state"] = json!(o.task_state);
        }
        assert_eq!(got, c["expect"], "{}", c["name"]);
    }
}

#[test]
fn a2a_pending_timeout_cases() {
    let f = fixture();
    for c in cases(&f, "a2a_pending_timeout_cases") {
        let e = event(&c["event"]);
        let got = match run_history::a2a_pending_expiry(
            &e,
            c["timeout_secs"].as_i64(),
            c["now_ms"].as_i64().unwrap(),
        ) {
            run_history::A2aExpiry::Untouched => json!({
                "state": e.state.as_str(), "phase": e.phase.as_str(),
                "completed_at_ms": e.completed_at_ms, "final_reason": null, "expires_at_ms": null,
            }),
            run_history::A2aExpiry::Pending { due_ms } => json!({
                "state": e.state.as_str(), "phase": e.phase.as_str(),
                "completed_at_ms": e.completed_at_ms, "final_reason": null, "expires_at_ms": due_ms,
            }),
            run_history::A2aExpiry::Expired(done) => json!({
                "state": done.state.as_str(), "phase": done.phase.as_str(),
                "completed_at_ms": done.completed_at_ms,
                "final_reason": done.final_reason.map(|r| r.as_str()),
                "expires_at_ms": null,
            }),
        };
        assert_eq!(got, c["expect"], "{}", c["name"]);
    }
}

/// The fixture covers every section the gateway decides; a new section is
/// added here or named as the control plane's.
#[test]
fn every_section_is_decided_somewhere() {
    let f = fixture();
    let core = [
        "constants",
        "validation_cases",
        "extractor_validation_cases",
        "extraction_cases",
        "match_cases",
        "judge_cases",
        "model_call_cases",
        "correlation_cases",
        "refusal_cases",
        "protected_cases_run_policy",
        "event_encoding",
        "summary_encoding",
        "summary_cases",
        "named_cases",
        "gap_cases",
        "history_limit_cases",
        "outcome_phase_cases",
        "a2a_pending_timeout_cases",
    ];
    let control_only = ["widening_cases"];
    for k in f.as_object().unwrap().keys() {
        assert!(
            k == "schema" || core.contains(&k.as_str()) || control_only.contains(&k.as_str()),
            "section {k} is decided nowhere"
        );
    }
}
