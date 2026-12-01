// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The rules the Control Plane saves are the rules the gateway compiles
//! (OWNER-QUEUE 44), held to `tests/fixtures/run_policy_acceptance_cases.json`
//! (a shared fixture copied byte for byte, never edited here: every case is
//! a valid or invalid rule with the outcome a reference reading of the
//! run-policy rules decides for it; the control plane reads the same file in
//! `tests/test_run_policy_acceptance_fixture.py`). A rule the control plane
//! accepts and the gateway refuses would be saved and then refuse every step
//! it may apply to (`policy_unreadable`).
//!
//! Here: the gateway's validation decides every case exactly (mode, or
//! status, code and sorted problems), and every accepted rule compiles with
//! each condition it carries (none dropped).

use brutor_gateway_core::services::run_facts::{Extractor, FactsKey, FactsKeys};
use brutor_gateway_core::services::run_policy::kinds::Capped;
use brutor_gateway_core::services::run_policy::{
    self, CompiledPolicy, Condition, DependencyCards, RuleCtx, StoredPolicy,
};
use serde_json::{Value, json};

const FIXTURE: &str = include_str!("fixtures/run_policy_acceptance_cases.json");

fn fixture() -> Value {
    let f: Value = serde_json::from_str(FIXTURE).expect("the fixture is JSON");
    assert_eq!(f["schema"], "brutor/run-policy-acceptance-cases/1");
    f
}

fn extractors(f: &Value) -> Vec<Extractor> {
    f["context"]["extractors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| Extractor::from_json(e).expect("an extractor"))
        .collect()
}

/// Every condition a compiled policy carries, by its path in the rule.
fn conditions(p: &CompiledPolicy) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    if p.condition.is_some() {
        out.push("/condition".into());
    }
    let mut m = |path: &str, c: &Option<Condition>| {
        if c.is_some() {
            out.push(format!("{path}/condition"));
        }
    };
    match &p.capped {
        Some(Capped::SumAtMost(s)) => m("/event", &s.event.condition),
        Some(Capped::Exclusive(x)) => {
            m("/sides/0", &x.sides[0].condition);
            m("/sides/1", &x.sides[1].condition);
        }
        Some(Capped::OncePer(o)) => m("/per", &o.per.condition),
        None if p.consumes.is_none() => {
            m("/event", &p.event.condition);
            if let Some(ib) = &p.invalidated_by {
                m("/invalidated_by", &ib.condition);
            }
        }
        None => {}
    }
    out
}

/// The conditions a rule as written carries, by path.
fn written_conditions(rule: &Value) -> Vec<String> {
    let mut out = Vec::new();
    if rule.get("condition").is_some() {
        out.push("/condition".to_owned());
    }
    for path in ["/event", "/invalidated_by", "/sides/0", "/sides/1", "/per"] {
        if rule
            .pointer(path)
            .and_then(|m| m.get("condition"))
            .is_some()
        {
            out.push(format!("{path}/condition"));
        }
    }
    out
}

#[test]
fn the_gateway_accepts_exactly_the_rules_the_control_plane_saves() {
    let f = fixture();
    let exs = extractors(&f);
    let provs: Vec<String> = Vec::new();
    let ctx = RuleCtx {
        extractors: &exs,
        provenances: &provs,
        path_id: None,
        policy_count: 0,
    };
    let cases = f["cases"].as_array().expect("cases");
    assert!(cases.len() >= 80, "only {} cases", cases.len());
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let got = match run_policy::validate_rule(&c["rule"], &ctx) {
            Ok(mode) => json!({"ok": true, "mode": mode.as_str()}),
            Err(r) => json!({"ok": false, "status": r.status, "code": r.code,
                "problems": r.problems.iter()
                    .map(|p| json!({"path": p.path, "problem": p.problem}))
                    .collect::<Vec<_>>()}),
        };
        assert_eq!(got, c["expect"], "{name}");
    }
}

#[test]
fn an_accepted_rule_compiles_with_every_condition_it_carries() {
    let f = fixture();
    let exs = extractors(&f);
    let keys = FactsKeys::single(FactsKey::from_bytes("acceptance", [3u8; 32]));
    // The fixture's dependency, as the gateway resolves it.
    let mut cards = DependencyCards::new();
    for d in f["context"]["dependencies"].as_array().unwrap() {
        cards.insert(
            d["id"].as_str().unwrap().to_owned(),
            d["card"].as_str().unwrap().to_owned(),
        );
    }
    let mut compiled = 0;
    let mut with_conditions = 0;
    for c in f["cases"].as_array().unwrap() {
        if c["expect"]["ok"] != true {
            continue;
        }
        let name = c["name"].as_str().unwrap();
        let stored = StoredPolicy::from_rule(&c["rule"], 1, true);
        let p = run_policy::compile(&stored, &exs, &[], "sys-acceptance", &keys, &cards)
            .unwrap_or_else(|u| {
                panic!("{name}: accepted, but the gateway does not compile it: {u:?}")
            });
        let mut got = conditions(&p);
        got.sort();
        let mut want = written_conditions(&c["rule"]);
        want.sort();
        assert_eq!(
            got, want,
            "{name}: a condition the gateway does not enforce"
        );
        with_conditions += usize::from(!want.is_empty());
        compiled += 1;
    }
    assert!(compiled >= 25, "only {compiled} accepted cases");
    assert!(
        with_conditions >= 15,
        "only {with_conditions} with conditions"
    );
}
