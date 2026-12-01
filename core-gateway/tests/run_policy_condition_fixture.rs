// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Run-policy conditions held to the shared cases in
//! `tests/fixtures/run_policy_condition_cases.json`: the published limits,
//! the compile codes and warnings (through the same function the
//! `/v1/assurance/conditions/compile` route answers with), evaluation,
//! restrictive resolution and the cost model. The control plane reads the
//! same file from this repository.
//!
//! Every section is accounted for: run here, or listed in [`PENDING`] with
//! the code that runs it. The list only shrinks.

use brutor_gateway_core::routes::assurance_checks::condition_compile_response;
use brutor_gateway_core::services::cel_profile::{
    self, CompileInput, EvalError, EventInput, FactDecl, Matcher, MatcherRole, PrincipalInput,
    Resolution, Site, StepInput, StepScope,
};
use serde_json::Value;
use sha2::Digest as _;

const FIXTURE: &str = include_str!("fixtures/run_policy_condition_cases.json");

/// The recorded hash of the shared file: a copy that drifted from the
/// normative one fails here.
const FIXTURE_SHA256: &str = "93450526c5052cb1e489c84de5c59604cd858c9a81554f753f230d5d6a5c6cd7";

/// Sections the core does not run yet, and what runs them.
const PENDING: &[(&str, &str)] = &[
    (
        "judge_cases",
        "the run-policy judge, once conditions are wired into it",
    ),
    (
        "widening_cases",
        "the control plane's run-policy comparator",
    ),
    (
        "dogwood_pattern_cases",
        "the mapping document's executable examples",
    ),
];

fn fixture() -> Value {
    serde_json::from_str(FIXTURE).expect("the fixture parses")
}

#[test]
fn the_fixture_is_the_recorded_one_and_every_section_is_accounted_for() {
    let hash = hex(&sha2::Sha256::digest(FIXTURE.as_bytes()));
    assert_eq!(
        hash, FIXTURE_SHA256,
        "the core copy drifted from the shared file"
    );
    let doc = fixture();
    assert_eq!(doc["schema"], "brutor/run-policy-condition-cases/1");
    let run_here = [
        "schema",
        "constants",
        "compile_cases",
        "evaluation_cases",
        "resolution_cases",
        "cost_cases",
        "judge_cases",
        "dogwood_pattern_cases",
    ];
    for (k, _) in doc.as_object().unwrap() {
        assert!(
            run_here.contains(&k.as_str()) || PENDING.iter().any(|(p, _)| p == k),
            "section {k} is neither run nor pending"
        );
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn the_published_limits_are_the_profiles() {
    let c = &fixture()["constants"];
    let pairs: &[(&str, u64)] = &[
        (
            "max_expression_bytes",
            cel_profile::MAX_EXPRESSION_BYTES as u64,
        ),
        ("max_depth", cel_profile::MAX_DEPTH as u64),
        ("ledger_max_depth", cel_profile::LEDGER_MAX_DEPTH as u64),
        (
            "max_condition_arg_paths",
            cel_profile::MAX_CONDITION_ARG_PATHS as u64,
        ),
        ("max_pattern_bytes", cel_profile::MAX_PATTERN_BYTES as u64),
        (
            "max_event_condition_rules",
            cel_profile::MAX_EVENT_CONDITION_RULES as u64,
        ),
        (
            "decision_event_cost_budget",
            cel_profile::DECISION_EVENT_COST_BUDGET,
        ),
        ("matcher_cost_budget", cel_profile::MATCHER_COST_BUDGET),
        (
            "max_rule_condition_cost_per_system",
            cel_profile::MAX_RULE_CONDITION_COST_PER_SYSTEM,
        ),
        (
            "max_rule_condition_cost",
            cel_profile::MAX_RULE_CONDITION_COST,
        ),
        (
            "max_event_condition_cost",
            cel_profile::MAX_EVENT_CONDITION_COST,
        ),
        ("eval_overhead", cel_profile::EVAL_OVERHEAD),
        ("candidate_overhead", cel_profile::CANDIDATE_OVERHEAD),
        (
            "min_event_condition_evals",
            cel_profile::MIN_EVENT_CONDITION_EVALS,
        ),
        ("max_value_bytes", cel_profile::MAX_VALUE_BYTES as u64),
        ("max_range", cel_profile::MAX_RANGE),
        ("max_split_range", cel_profile::MAX_SPLIT_RANGE),
        (
            "profile_version",
            u64::from(cel_profile::RUN_POLICY_PROFILE_VERSION),
        ),
        ("clock_unix", cel_profile::SAMPLE_UNIX as u64),
    ];
    for (k, v) in pairs {
        assert_eq!(c[*k].as_u64(), Some(*v), "{k}");
    }
    // The schema route publishes the same limits.
    let schema = cel_profile::schema();
    for (k, v) in pairs.iter() {
        if matches!(
            *k,
            "ledger_max_depth" | "max_range" | "max_split_range" | "profile_version" | "clock_unix"
        ) {
            continue;
        }
        assert_eq!(schema["limits"][*k].as_u64(), Some(*v), "schema {k}");
    }
}

fn profile(name: &str) -> &'static cel_profile::Profile {
    match name {
        "ledger" => &cel_profile::LEDGER,
        other => cel_profile::run_policy_profile(other).expect("a known profile"),
    }
}

fn codes(v: &Value) -> Vec<String> {
    v.as_array()
        .map(|a| {
            a.iter()
                .map(|e| e["code"].as_str().unwrap_or_default().to_string())
                .collect()
        })
        .unwrap_or_default()
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array()
        .map(|a| a.iter().map(|s| s.as_str().unwrap().to_string()).collect())
        .unwrap_or_default()
}

#[test]
fn compile_cases() {
    let doc = fixture();
    let cases = doc["compile_cases"].as_array().unwrap();
    assert!(cases.len() > 60, "{}", cases.len());
    let mut failures = Vec::new();
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let p = profile(case["profile"].as_str().unwrap());
        let matcher: Option<Matcher> = serde_json::from_value(case["matcher"].clone()).unwrap();
        let facts: Option<Vec<FactDecl>> = serde_json::from_value(case["facts"].clone()).unwrap();
        let sensitive = strings(&case["sensitive_args"]);
        let schema = case["arg_schema"]
            .as_object()
            .map(|_| case["arg_schema"].clone());
        let expr = case["expression"].as_str().unwrap();
        let input = CompileInput {
            matcher,
            facts: facts.as_deref(),
            sensitive_args: &sensitive,
        };
        let got = if p.name == "ledger" {
            // The ledger profile answers through its own route; its codes
            // are the profile's.
            match cel_profile::compile(p, expr) {
                Ok(_) => serde_json::json!({"ok": true, "errors": [], "warnings": []}),
                Err(e) => serde_json::json!({"ok": false, "errors": e, "warnings": []}),
            }
        } else {
            condition_compile_response(
                p,
                expr,
                &input,
                facts.as_deref().unwrap_or(&[]),
                schema.as_ref(),
            )
        };
        let want = &case["expect"];
        if got["ok"] != want["ok"] {
            failures.push(format!(
                "{name}: ok {} (want {}): {got}",
                got["ok"], want["ok"]
            ));
            continue;
        }
        if want.get("errors").is_some() {
            let mut g = codes(&got["errors"]);
            g.sort();
            g.dedup();
            let mut w = strings(&want["errors"]);
            w.sort();
            if g != w {
                failures.push(format!("{name}: errors {g:?} (want {w:?})"));
            }
        }
        if want.get("warnings").is_some() {
            let mut g = codes(&got["warnings"]);
            g.sort();
            let mut w = strings(&want["warnings"]);
            w.sort();
            if g != w {
                failures.push(format!("{name}: warnings {g:?} (want {w:?})"));
            }
        }
        if let Some(r) = want.get("references")
            && &got["references"] != r
        {
            failures.push(format!(
                "{name}: references {} (want {r})",
                got["references"]
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn evaluation_cases() {
    let doc = fixture();
    let mut failures = Vec::new();
    for case in doc["evaluation_cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let p = profile(case["profile"].as_str().unwrap());
        let ctx = &case["context"];
        let input = CompileInput {
            matcher: (p.name == "run_policy_event").then_some(Matcher {
                role: MatcherRole::Requires,
                timing: cel_profile::Timing::Decision,
            }),
            ..Default::default()
        };
        let compiled = cel_profile::compile_with(p, case["expression"].as_str().unwrap(), &input)
            .unwrap_or_else(|e| panic!("{name}: {e:?}"));
        let principal = ctx["principal"].as_object().map(|m| PrincipalInput {
            kind: m["kind"].as_str().unwrap().into(),
            principal_ref: m["ref"].as_str().unwrap().into(),
            agent_id: m["agent_id"].as_str().map(Into::into),
            credential_kind: m["credential_kind"].as_str().map(Into::into),
            credential_assurance: m["credential_assurance"].as_str().map(Into::into),
        });
        let step = StepInput {
            action: ctx["action"]["name"].as_str().unwrap(),
            surface: ctx["action"]["surface"].as_str().unwrap(),
            args: Some(&ctx["action"]["args"]),
            principal: principal.as_ref(),
            chain: Some((
                ctx["chain"]["depth"].as_i64().unwrap(),
                ctx["chain"]["continuity"].as_str().unwrap(),
            )),
            unix: ctx["time_unix"].as_i64().unwrap(),
        };
        let scope = StepScope::new(&step, &compiled.refs);
        let got = if ctx["event"].is_object() {
            let e = &ctx["event"];
            let event = EventInput {
                seq: e["seq"].as_u64().unwrap(),
                action: e["action"].as_str().unwrap(),
                phase: e["phase"].as_str().unwrap(),
                decision: e["decision"].as_str().unwrap(),
                provenance: e["provenance"].as_str().unwrap(),
                ts: e["ts_unix"].as_i64().unwrap(),
                facts: e["facts"].as_object(),
                inputs: Some(&e["inputs"]),
            };
            cel_profile::evaluate_bool(&compiled, &scope.with_event(&event))
        } else {
            cel_profile::evaluate_bool(&compiled, scope.context())
        };
        let got = match got {
            Ok(b) => Value::Bool(b),
            Err(EvalError::Error(_)) => Value::from("error"),
            Err(EvalError::NotBoolean(_)) => Value::from("not_boolean"),
        };
        if got != case["expect"] {
            failures.push(format!("{name}: {got} (want {})", case["expect"]));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn resolution_cases() {
    let doc = fixture();
    for case in doc["resolution_cases"].as_array().unwrap() {
        let site = match case["site"].as_str().unwrap() {
            "rule" => Site::Rule,
            role => Site::Matcher(serde_json::from_value(Value::from(role)).unwrap()),
        };
        let want: Resolution = serde_json::from_value(case["expect"].clone()).unwrap();
        // Every outcome that cannot decide (error, non-boolean, budget)
        // resolves the same way at a site.
        assert_eq!(cel_profile::restrictive(site), want, "{case}");
    }
}

#[test]
fn cost_cases() {
    let doc = fixture();
    for case in doc["cost_cases"].as_array().unwrap() {
        let p = profile(case["profile"].as_str().unwrap());
        let c = cel_profile::compile(p, case["expression"].as_str().unwrap()).unwrap();
        assert_eq!(Some(c.cost), case["cost"].as_u64(), "{case}");
        assert_eq!(
            Some(c.evaluations_per_matcher()),
            case["evaluations_per_matcher"].as_u64(),
            "{case}"
        );
        assert_eq!(
            Some(c.evaluations_at_the_limits()),
            case["evaluations_at_the_limits"].as_u64(),
            "{case}"
        );
    }
}

// --- the judge, with conditions --------------------------------------------

mod judge {
    use std::collections::BTreeMap;

    use brutor_gateway_core::services::run_facts::{
        Extractor, ExtractorPhase, FactsKey, FactsKeys,
    };
    use brutor_gateway_core::services::run_history::{
        Decision, FactsState, Phase, Provenance, RunEvent, RunHistory, Scalar, State,
    };
    use brutor_gateway_core::services::run_policy::{
        self, Acting, CompiledPolicy, HistoryState, PolicyVerdict, StepCtx, StoredPolicy,
    };
    use serde_json::{Value, json};

    pub fn keys(f: &Value) -> FactsKeys {
        let mut k = [0u8; 32];
        hex::decode_to_slice(f["constants"]["facts_key_hex"].as_str().unwrap(), &mut k).unwrap();
        FactsKeys::single(FactsKey::from_bytes("fixture", k))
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
            inputs_hmac_kid: None,
            facts_hmac_kid: None,
            final_reason: None,
            proxy_log_id: v["proxy_log_id"].as_str().unwrap().into(),
            activation_ids: Vec::new(),
        }
    }

    fn compile_all(
        policies: &Value,
        exs: &[Extractor],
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
                let mut rule = p.clone();
                let obj = rule.as_object_mut().unwrap();
                obj.remove("version");
                obj.remove("enabled");
                obj.retain(|_, v| !v.is_null());
                let stored = StoredPolicy::from_rule(&rule, version, enabled);
                run_policy::compile(&stored, exs, &[], sys, k, &Default::default())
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

    /// Judge one case (`policies_key` names its rules: `policies`, or the
    /// Dogwood cases' `rules`) and compare; also in reverse order.
    pub fn run(c: &Value, policies_key: &str, k: &FactsKeys) -> Result<(), String> {
        let st = &c["step"];
        let sys = st["ai_system_id"].as_str().unwrap();
        let exs = extractors(&c["extractors"]);
        let pols = compile_all(&c[policies_key], &exs, sys, k);
        let refs: Vec<&CompiledPolicy> = pols.iter().collect();
        let ctx = StepCtx {
            action: st["action"].as_str().unwrap(),
            ai_system_id: sys,
            args: st.get("args").filter(|a| !a.is_null()),
            now_ms: st["now_ms"].as_i64().unwrap(),
            keys: k,
            records: brutor_gateway_core::services::run_policy::RecordKeys {
                keys: &brutor_gateway_core::services::record_id::UnavailableRecordIdKeys,
                tenant_id: "default",
            },
            live: &[],
        };
        let hist: Vec<RunEvent> = c["history"].as_array().unwrap().iter().map(event).collect();
        let whole = |hot: Vec<RunEvent>| RunHistory {
            hot,
            ..RunHistory::default()
        };
        let got = run_policy::judge_step(&ctx, &whole(hist.clone()), &refs, HistoryState::Ok);
        let got_json = json!({"acting": acting_json(&got.acting),
            "per_policy": got.per_policy.iter().map(verdict_json).collect::<Vec<_>>()});
        if got_json != c["expect"] {
            return Err(format!(
                "{}: got {got_json}\n want {}",
                c["name"], c["expect"]
            ));
        }
        let rev: Vec<&CompiledPolicy> = pols.iter().rev().collect();
        let mut rh = hist;
        rh.reverse();
        let again = run_policy::judge_step(&ctx, &whole(rh), &rev, HistoryState::Ok);
        if again != got {
            return Err(format!("{} is order dependent", c["name"]));
        }
        Ok(())
    }
}

#[test]
fn judge_cases() {
    let doc = fixture();
    let k = judge::keys(&doc);
    let cases = doc["judge_cases"].as_array().unwrap();
    assert!(cases.len() >= 14);
    let failures: Vec<String> = cases
        .iter()
        .filter_map(|c| judge::run(c, "policies", &k).err())
        .collect();
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// The Dogwood mapping's examples, as far as the kinds this gateway judges
/// go: `requires`, `forbids_after` and `at_most` rules (the kinds a later
/// release adds are judged there).
#[test]
fn dogwood_pattern_cases() {
    let doc = fixture();
    let k = judge::keys(&doc);
    let cases = doc["dogwood_pattern_cases"].as_array().unwrap();
    assert_eq!(cases.len(), 56);
    let judged = ["requires", "forbids_after", "at_most"];
    let mut ran = 0;
    let mut failures = Vec::new();
    for c in cases {
        let rules = c["rules"].as_array().unwrap();
        if !rules
            .iter()
            .all(|r| judged.contains(&r["kind"].as_str().unwrap()))
        {
            continue;
        }
        ran += 1;
        if let Err(e) = judge::run(c, "rules", &k) {
            failures.push(e);
        }
    }
    assert!(ran > 20, "{ran}");
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
