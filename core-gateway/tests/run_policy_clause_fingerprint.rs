// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The clause fingerprint names each matcher's event condition, on every
//! kind with a summary.
//!
//! A clause with an event condition keeps its newest candidate events whole
//! and folds differently from one without, so two rules that differ only in
//! that condition are two clauses (two fingerprints), and a changed
//! condition is a new clause that is backfilled from the recorded events.
//! Two rules with the same condition share one fingerprint. The rule
//! condition is judged on the step and is no part of the clause.

use brutor_gateway_core::services::run_facts::{Extractor, FactsKey, FactsKeys};
use brutor_gateway_core::services::run_policy::{self, CompiledPolicy, StoredPolicy};
use serde_json::{Value, json};

const SYS: &str = "sys-cfp";
const VERIFY: &str = "mcp:bureau/verify_identity";
const REPORT: &str = "mcp:bureau/get_report";

fn keys() -> FactsKeys {
    FactsKeys::single(FactsKey::from_bytes("cfp", [7u8; 32]))
}

fn extractors() -> Vec<Extractor> {
    vec![
        Extractor::from_json(&json!({"action": VERIFY, "phase": "response", "facts": [
            {"name": "verified", "path": "/structuredContent/verified", "type": "boolean"},
            {"name": "applicant_id", "path": "/structuredContent/applicant_id", "type": "string"},
            {"name": "score", "path": "/structuredContent/score", "type": "number"}]}))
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

const HIGH: &str = "event.facts.score >= 700";
const HIGHER: &str = "event.facts.score >= 750";

/// A `requires` rule; `cond` on its event, `inv_cond` on its `invalidated_by`.
fn requires(cond: Option<&str>, inv_cond: Option<&str>) -> Value {
    let mut ev =
        json!({"action": VERIFY, "phase": "response", "where": {"fact": "verified", "eq": true}});
    if let Some(c) = cond {
        ev["condition"] = json!(c);
    }
    let mut inv = json!({"action": VERIFY, "phase": "response", "where": {"fact": "verified", "eq": false},
        "correlate": {"event_fact": "applicant_id", "action_arg": "/applicant_id"}});
    if let Some(c) = inv_cond {
        inv["condition"] = json!(c);
    }
    json!({"id": "report-after-kyc", "kind": "requires", "applies_to": {"action": REPORT},
        "event": ev, "correlate": {"event_fact": "applicant_id", "action_arg": "/applicant_id"},
        "invalidated_by": inv, "effect": "deny", "mode": "enforce"})
}

/// An `at_most` rule; `cond` on its event.
fn at_most(cond: Option<&str>) -> Value {
    let mut ev = json!({"action": VERIFY, "phase": "response"});
    if let Some(c) = cond {
        ev["condition"] = json!(c);
    }
    json!({"id": "few-verifications", "kind": "at_most", "applies_to": {"action": VERIFY},
        "event": ev, "n": 3, "correlate": {"event_fact": "applicant_id", "action_arg": "/applicant_id"},
        "effect": "deny", "mode": "enforce"})
}

/// A `forbids_after` rule; `cond` on its event.
fn forbids_after(cond: Option<&str>) -> Value {
    let mut ev = json!({"action": VERIFY, "phase": "response"});
    if let Some(c) = cond {
        ev["condition"] = json!(c);
    }
    json!({"id": "no-report-after-verify", "kind": "forbids_after", "applies_to": {"action": REPORT},
        "event": ev, "effect": "deny", "mode": "enforce"})
}

#[test]
fn requires_event_condition_is_part_of_the_clause() {
    let none = compile(&requires(None, None));
    let high = compile(&requires(Some(HIGH), None));
    assert!(high.event.condition.is_some());
    assert_ne!(none.cfp, high.cfp, "a condition makes another clause");
}

#[test]
fn requires_changed_event_condition_is_a_new_clause() {
    let high = compile(&requires(Some(HIGH), None));
    let higher = compile(&requires(Some(HIGHER), None));
    assert_ne!(high.cfp, higher.cfp);
}

#[test]
fn requires_same_event_condition_shares_the_clause() {
    let a = compile(&requires(Some(HIGH), None));
    let mut r = requires(Some(HIGH), None);
    // Judge-time members are no part of the clause.
    r["message"] = json!("Verify first.");
    r["mode"] = json!("audit");
    let b = compile(&r);
    assert_eq!(a.cfp, b.cfp);
}

#[test]
fn requires_condition_on_the_event_is_not_one_on_invalidated_by() {
    let on_event = compile(&requires(Some(HIGH), None));
    let on_inv = compile(&requires(None, Some(HIGH)));
    let none = compile(&requires(None, None));
    assert_ne!(on_event.cfp, on_inv.cfp);
    assert_ne!(on_inv.cfp, none.cfp);
}

#[test]
fn rule_condition_is_no_part_of_the_clause() {
    let none = compile(&requires(Some(HIGH), None));
    let mut r = requires(Some(HIGH), None);
    r["condition"] = json!("step.args.applicant_id != \"\"");
    assert_eq!(compile(&r).cfp, none.cfp);
}

#[test]
fn clause_object_names_the_event_condition_by_its_source_sha256() {
    let high = compile(&requires(Some(HIGH), None));
    let o = run_policy::clause_obj(&high);
    let sha = brutor_gateway_core::services::cel_profile::source_sha256(HIGH);
    assert_eq!(o["condition"], json!(sha));
    assert_eq!(
        run_policy::clause_obj(&compile(&requires(None, None)))["condition"],
        Value::Null
    );
}

#[test]
fn at_most_event_condition_is_part_of_the_clause() {
    let none = compile(&at_most(None));
    let high = compile(&at_most(Some(HIGH)));
    let higher = compile(&at_most(Some(HIGHER)));
    let high2 = compile(&at_most(Some(HIGH)));
    assert_ne!(none.cfp, high.cfp);
    assert_ne!(high.cfp, higher.cfp);
    assert_eq!(high.cfp, high2.cfp);
}

#[test]
fn forbids_after_event_condition_is_part_of_the_clause() {
    let none = compile(&forbids_after(None));
    let high = compile(&forbids_after(Some(HIGH)));
    let higher = compile(&forbids_after(Some(HIGHER)));
    assert_ne!(none.cfp, high.cfp);
    assert_ne!(high.cfp, higher.cfp);
}
