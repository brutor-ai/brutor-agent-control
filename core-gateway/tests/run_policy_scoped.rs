// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Skill-scoped run policies (BEH-02): `during` and `confines` through the
//! one engine (`run_policy::judge_step`), and the intersection rule.

use std::collections::BTreeMap;

use brutor_gateway_core::services::run_facts::{FactsKey, FactsKeys};
use brutor_gateway_core::services::run_history::{
    Decision, FactsState, Phase, Provenance, RunEvent, RunHistory, State,
};
use brutor_gateway_core::services::run_policy::scoped::ScopeActivation;
use brutor_gateway_core::services::run_policy::{
    self, Acting, CompiledPolicy, HistoryState, Reason, RecordKeys, StepCtx, StoredPolicy,
    ValidationRefusal,
};
use serde_json::{Value, json};

const SYS: &str = "sys-1";

fn keys() -> FactsKeys {
    FactsKeys::single(FactsKey::from_bytes("k1", [7u8; 32]))
}

fn compile(rule: &Value) -> CompiledPolicy {
    run_policy::compile(
        &StoredPolicy::from_rule(rule, 1, true),
        &[],
        &[],
        SYS,
        &keys(),
        &Default::default(),
    )
    .unwrap_or_else(|u| panic!("{rule}: {u:?}"))
}

fn validate(rule: &Value) -> Result<run_policy::Mode, ValidationRefusal> {
    run_policy::validate_rule(
        rule,
        &run_policy::RuleCtx {
            extractors: &[],
            provenances: &[],
            path_id: None,
            policy_count: 0,
        },
    )
}

fn act(id: &str, skill: &str) -> ScopeActivation {
    ScopeActivation {
        id: id.into(),
        skill_name: skill.into(),
        content_hash: Some("a".repeat(64)),
        issued_seq: 0,
    }
}

fn confines(id: &str, skill: &str, allow: &[&str]) -> Value {
    json!({"id": id, "kind": "confines", "applies_to": {"action": "*"},
           "during": {"skill": skill}, "allow": allow,
           "effect": "deny", "mode": "enforce"})
}

fn at_most(id: &str, during: Option<&str>, action: &str, n: u32) -> Value {
    let mut r = json!({"id": id, "kind": "at_most", "applies_to": {"action": action},
                       "event": {"action": action, "phase": "request"}, "n": n,
                       "effect": "deny", "mode": "enforce"});
    if let Some(s) = during {
        r["during"] = json!({"skill": s});
    }
    r
}

fn event(seq: u32, action: &str, acts: &[&str]) -> RunEvent {
    RunEvent {
        seq,
        action: action.into(),
        ai_system_id: SYS.into(),
        decision: Decision::Allowed,
        phase: Phase::Response,
        state: State::Final,
        provenance: Provenance::GatewayObserved,
        requested_at_ms: 1_000 + i64::from(seq),
        completed_at_ms: Some(1_000 + i64::from(seq)),
        inputs: BTreeMap::new(),
        facts: BTreeMap::new(),
        facts_state: FactsState::None,
        proxy_log_id: format!("log-{seq}"),
        inputs_hmac_kid: None,
        facts_hmac_kid: None,
        final_reason: None,
        activation_ids: acts.iter().map(|a| (*a).to_owned()).collect(),
    }
}

fn history(hot: Vec<RunEvent>, compacted_through: u32) -> RunHistory {
    RunHistory {
        hot,
        compacted_through,
        ..RunHistory::default()
    }
}

fn judge(
    policies: &[CompiledPolicy],
    action: &str,
    live: &[ScopeActivation],
    h: &RunHistory,
) -> Acting {
    let k = keys();
    let ctx = StepCtx {
        action,
        ai_system_id: SYS,
        args: None,
        now_ms: 10_000,
        keys: &k,
        records: RecordKeys {
            keys: &brutor_gateway_core::services::record_id::UnavailableRecordIdKeys,
            tenant_id: "default",
        },
        live,
    };
    let refs: Vec<&CompiledPolicy> = policies.iter().collect();
    run_policy::judge_step(&ctx, h, &refs, HistoryState::Ok).acting
}

fn denied_by(a: &Acting) -> Option<&str> {
    match a {
        Acting::Deny(id) => Some(id.as_str()),
        _ => None,
    }
}

#[test]
fn a_confines_needs_its_selector_and_a_list_of_actions() {
    let v = validate(&confines("crm-confines", "crm-*", &["mcp:crm/read_*"]));
    assert!(v.is_ok(), "{v:?}");
    let mut no_during = confines("crm-confines", "crm", &["mcp:crm/read"]);
    no_during.as_object_mut().unwrap().remove("during");
    assert!(validate(&no_during).is_err());
    assert!(validate(&confines("crm-confines", "crm", &[])).is_err());
    assert!(validate(&confines("crm-confines", "crm", &["Bash"])).is_err());
    assert!(validate(&confines("crm-confines", "CRM", &["mcp:crm/read"])).is_err());
    // `during` on every existing kind, validated the same way.
    assert!(validate(&at_most("a-one", Some("crm"), "mcp:crm/write", 2)).is_ok());
    let mut bad = at_most("a-one", Some("crm"), "mcp:crm/write", 2);
    bad["during"]["content_hash"] = json!("sha256:abc");
    assert!(validate(&bad).is_err());
    bad["during"] = json!({"skill": "crm", "extra": 1});
    assert!(validate(&bad).is_err());
}

#[test]
fn a_scoped_policy_applies_only_while_its_skill_is_active() {
    let p = [compile(&confines("crm-confines", "crm", &["mcp:crm/read"]))];
    let h = history(Vec::new(), 0);
    // No scope: the confines does not apply.
    assert_eq!(judge(&p, "mcp:hr/delete", &[], &h), Acting::Pass);
    // Another skill's scope: it does not apply either.
    assert_eq!(
        judge(&p, "mcp:hr/delete", &[act("x", "hr")], &h),
        Acting::Pass
    );
    // Its skill's scope: only the allow-list passes; closing always does.
    let live = [act("a", "crm")];
    assert_eq!(
        denied_by(&judge(&p, "mcp:hr/delete", &live, &h)),
        Some("crm-confines")
    );
    assert_eq!(judge(&p, "mcp:crm/read", &live, &h), Acting::Pass);
    assert_eq!(judge(&p, "system:skills__close", &live, &h), Acting::Pass);
}

/// Worked example 1 (parallel): A allows {x, y}, B allows {y, z}; only y.
#[test]
fn parallel_allow_lists_intersect() {
    let p = [
        compile(&confines("a-confines", "skill-a", &["mcp:s/x", "mcp:s/y"])),
        compile(&confines("b-confines", "skill-b", &["mcp:s/y", "mcp:s/z"])),
    ];
    let live = [act("a", "skill-a"), act("b", "skill-b")];
    let h = history(Vec::new(), 0);
    assert_eq!(
        denied_by(&judge(&p, "mcp:s/x", &live, &h)),
        Some("b-confines")
    );
    assert_eq!(judge(&p, "mcp:s/y", &live, &h), Acting::Pass);
    assert_eq!(
        denied_by(&judge(&p, "mcp:s/z", &live, &h)),
        Some("a-confines")
    );
}

/// Worked example 2 (nesting): the parent stays in the live set, so a child
/// cannot widen it.
#[test]
fn a_child_cannot_widen_its_parent() {
    let p = [
        compile(&confines("parent", "outer", &["mcp:s/read"])),
        compile(&confines("child", "inner", &["mcp:s/read", "mcp:s/write"])),
    ];
    let live = [act("p", "outer"), act("c", "inner")];
    let h = history(Vec::new(), 0);
    assert_eq!(
        denied_by(&judge(&p, "mcp:s/write", &live, &h)),
        Some("parent")
    );
}

/// Worked example 3 (numeric limits): two `at_most` give the smaller, and a
/// scoped count counts only its activation's events.
#[test]
fn numeric_limits_take_the_minimum_and_count_per_activation() {
    let w = "mcp:crm/write";
    let p = [
        compile(&at_most("baseline-5", None, w, 5)),
        compile(&at_most("crm-2", Some("crm"), w, 2)),
    ];
    let live = [act("a1", "crm")];
    // Two writes under a1: the scoped limit of 2 is reached.
    let h = history(vec![event(1, w, &["a1"]), event(2, w, &["a1"])], 0);
    assert_eq!(denied_by(&judge(&p, w, &live, &h)), Some("crm-2"));
    // Two writes before the skill was active do not count against it.
    let h = history(vec![event(1, w, &[]), event(2, w, &[])], 0);
    assert_eq!(judge(&p, w, &live, &h), Acting::Pass);
    // A second activation of the same skill has its own budget.
    let live2 = [act("a1", "crm"), act("a2", "crm")];
    let h = history(vec![event(1, w, &["a1"]), event(2, w, &["a1"])], 0);
    assert_eq!(denied_by(&judge(&p, w, &live2, &h)), Some("crm-2"));
    let h = history(vec![event(1, w, &["a2"])], 0);
    assert_eq!(judge(&p, w, &live2, &h), Acting::Pass);
    // The baseline still counts every write of the run.
    let five: Vec<RunEvent> = (1..=5).map(|i| event(i, w, &[])).collect();
    assert_eq!(
        denied_by(&judge(&p, w, &[], &history(five, 0))),
        Some("baseline-5")
    );
}

/// A scoped policy never passes what a baseline refuses.
#[test]
fn a_scope_cannot_lift_a_baseline() {
    let p = [
        compile(&json!({"id": "never-delete", "kind": "forbids_after",
            "applies_to": {"action": "mcp:s/delete"},
            "event": {"action": "mcp:s/export", "phase": "request"},
            "effect": "deny", "mode": "enforce"})),
        compile(&confines(
            "crm-confines",
            "crm",
            &["mcp:s/delete", "mcp:s/export"],
        )),
    ];
    let live = [act("a", "crm")];
    let h = history(vec![event(1, "mcp:s/export", &["a"])], 0);
    assert_eq!(
        denied_by(&judge(&p, "mcp:s/delete", &live, &h)),
        Some("never-delete")
    );
}

/// A scoped count whose activation's events were folded out of the hot
/// window cannot be judged exactly: an enforced one refuses (fail closed),
/// never undercounts.
#[test]
fn a_scoped_count_past_the_window_refuses() {
    let w = "mcp:crm/write";
    let p = [compile(&at_most("crm-2", Some("crm"), w, 2))];
    let mut a = act("a1", "crm");
    a.issued_seq = 3;
    // Nothing after the issue was folded: judged exactly.
    let h = history(vec![event(4, w, &["a1"])], 3);
    assert_eq!(judge(&p, w, std::slice::from_ref(&a), &h), Acting::Pass);
    // Events after the issue were folded: unavailable, refused.
    let h = history(vec![event(9, w, &["a1"])], 8);
    assert!(matches!(
        judge(&p, w, std::slice::from_ref(&a), &h),
        Acting::Unavailable { .. }
    ));
}

#[test]
fn a_confines_reads_no_history() {
    let p = compile(&confines("crm-confines", "crm", &["mcp:crm/read"]));
    assert!(p.reads().is_empty());
    assert!(!p.kind.reads_history());
    // Whatever the history's state, it is judged on the step alone.
    let k = keys();
    let live = [act("a", "crm")];
    let ctx = StepCtx {
        action: "mcp:hr/delete",
        ai_system_id: SYS,
        args: None,
        now_ms: 0,
        keys: &k,
        records: RecordKeys {
            keys: &brutor_gateway_core::services::record_id::UnavailableRecordIdKeys,
            tenant_id: "default",
        },
        live: &live,
    };
    let v = run_policy::judge_step(
        &ctx,
        &RunHistory::default(),
        &[&p],
        HistoryState::Unavailable,
    );
    assert_eq!(v.acting, Acting::Deny("crm-confines".into()));
    assert_eq!(v.per_policy[0].reason, Some(Reason::OutsideConfines));
}
