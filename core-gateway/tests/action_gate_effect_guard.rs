// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Guard: an evaluation of a call acts on nothing, and every Community
//! surface enforces.
//!
//! The action gate decides a call under one of two effects
//! (`action_gate::GateEffect`): `Enforce` acts on what it decides (it
//! admits the run step, charges a grant's rate, records the data-scope
//! accesses, raises the hold or redeems the approval token) and `Evaluate`
//! decides the same call on the same state and writes nothing. The bug class:
//! an effect reachable from the evaluation path, so that asking what a call
//! would get changes what the next call gets (a rate charged, a token
//! redeemed, an access recorded); and a surface that evaluates where it must
//! enforce, so a governed call is let through unenforced.
//!
//! The guard pins, in `src/services/action_gate.rs`:
//!
//! 1. Every acting call (`ACTS`) is made only inside a function listed in
//!    `ENFORCE_ONLY`, and every function listed there takes the proof of
//!    enforcement (`_: Enforcing`), which only `GateInput::enforcing` makes,
//!    and only for `GateEffect::Enforce`. No function outside the list takes
//!    the proof.
//! 2. Every other function of the gate (the evaluation path) calls into the
//!    platform's services only through the reads listed in `PURE`, and calls
//!    no method of the usage state.
//!
//! and, in every other Community source file:
//!
//! 3. Every `action_gate::decide(` call names `GateEffect::Enforce` and the
//!    provenance `Provenance::GatewayObserved` in its question, and no
//!    Community file names `GateEffect::Evaluate` (only an extension
//!    evaluates, and only an extension reports a step it did not observe).
//!
//! Proven against two plants (`logs/` of the stream): the approval queue
//! asked from the evaluation path, and the MCP route evaluating.

#[path = "support/roots.rs"]
mod roots;

use std::fs;
use std::path::{Path, PathBuf};

const GATE: &str = "src/services/action_gate.rs";

/// The calls that act: write a counter, a record or a hold, or redeem.
const ACTS: [&str; 21] = [
    "governed_calls::admit(",
    "require_or_enqueue(",
    "gate_recording(",
    "admit_step(",
    "run_controls::check(",
    "judge_step(",
    "rejudge(",
    "record_stopped(",
    "append_sync(",
    "run_history::complete(",
    "fail_delegated(",
    "Counters::Live(",
    "limits::admit(",
    "record_block(",
    "release_open_run(",
    "rebuild(",
    "backfill(",
    ".append(",
    ".complete(",
    "ReadMode::Repair",
    "take_rate_credit(",
];

/// `(function, what it does)`: the only functions of the gate that act, each
/// taking `_: Enforcing`.
const ENFORCE_ONLY: [(&str, &str); 13] = [
    (
        "count_call",
        "the call counted for the tenant's plan, or refused for its month (`governed_calls::admit`)",
    ),
    (
        "check_run",
        "the run step's verdicts, recording what the step brings to its run (`run_controls::check`)",
    ),
    (
        "admit_and_record",
        "the step's one admission (`run_controls::admit_step`) and its event in the run's history \
         (`run_controls::record_allowed`), or a model call's plan",
    ),
    (
        "judge_policies",
        "the run policies' judgement on a history repaired when it must be \
         (`run_controls::judge_step`, `rejudge`)",
    ),
    (
        "judge_unreached",
        "the policy set of a step refused before the run-policy step (`run_controls::judge_step`)",
    ),
    (
        "record_refused",
        "a refused or held step recorded in its run's history (`run_controls::record_stopped`)",
    ),
    (
        "enforced",
        "the answer of an enforced call a step stopped, with its record",
    ),
    (
        "durable_decision",
        "a named step's decision appended durably before it acts, its event completed when \
         that fails (`run_history::fail_delegated`, with an outbound delegation's delegate event)",
    ),
    (
        "model_plan",
        "a model call's plan: the run's dimensions and the history dimension its own admission \
         appends (`run_controls::principal_dims`, `history_dim`)",
    ),
    (
        "model_recorded",
        "a model call recorded in its run's history from its admission's answer \
         (`run_controls::model_call_recorded`)",
    ),
    (
        "live_counters",
        "a grant's rate admitted on the shared counters, the decision recorded",
    ),
    (
        "record_data_scope",
        "the data scope's verdict with the accesses it records",
    ),
    (
        "raise_hold",
        "the one hold of the call, or the redemption of its approval token",
    ),
];

/// The services modules whose functions the evaluation path may call only
/// through `PURE`.
const SERVICES: [&str; 18] = [
    "crate",
    "a2a_governance",
    "agent_approval",
    "agent_authz",
    "argument_policy",
    "autonomy",
    "data_scope",
    "identity_policy",
    "limits",
    "policy_attachments",
    "run_budget",
    "run_controls",
    "run_history",
    "run_identity",
    "run_intervention",
    "run_policy",
    "usage",
    "usage_state",
];

/// `(call, why it writes nothing)`: what the evaluation path may call.
const PURE: [(&str, &str); 13] = [
    (
        "crate::services::run_continuity::subject(",
        "reads the AI System of the governing group",
    ),
    (
        "run_controls::peek(",
        "the run step's verdicts on the state as it stands, nothing admitted or recorded",
    ),
    (
        "agent_authz::decide_for_agent(",
        "acts only with `Counters::Live`, which only `live_counters` makes",
    ),
    (
        "autonomy::enforce_for_group(",
        "reads the AI System's autonomy",
    ),
    (
        "crate::services::usage::check_mcp_capability_access_with_hold_window(",
        "reads the capability filter",
    ),
    (
        "a2a_governance::hold_metadata(",
        "builds what the person who answers is told",
    ),
    (
        "argument_policy::enforce_view(",
        "judges the arguments against the cached policies",
    ),
    (
        "data_scope::judge(",
        "the data scope's verdict, recording nothing",
    ),
    (
        "agent_authz::decide_for_agent_with(",
        "decide_for_agent with the grant requirement stated: acts only with `Counters::Live`",
    ),
    (
        "autonomy::enforce_for_groups(",
        "reads the autonomy of every AI System that judges the caller",
    ),
    (
        "run_controls::evaluate_step(",
        "the run policies' verdict on the hot copy as it stands (`ReadMode::HotOnly`), nothing \
         appended or recorded",
    ),
    (
        "crate::services::run_policy::hold_metadata(",
        "builds what the person who answers is told",
    ),
    (
        "agent_authz::mcp_target(",
        "builds the <server>/<capability> target string; no state read or written",
    ),
];

/// The production part of a source file, without line comments.
fn production(src: &str) -> String {
    let mut out = String::new();
    let lines: Vec<&str> = src.lines().collect();
    for (i, line) in lines.iter().enumerate() {
        if line.starts_with("#[cfg(test)]")
            && lines
                .get(i + 1)
                .is_some_and(|n| n.trim_start().starts_with("mod "))
        {
            break;
        }
        if line.trim_start().starts_with("//") {
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

/// `(name, text)` of every function of `code`, at any indentation (methods
/// of an `impl` too): its signature and body, up to the next function.
fn functions(code: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for line in code.lines() {
        let t = line.trim_start();
        let rest = t
            .trim_start_matches("pub(crate) ")
            .trim_start_matches("pub ")
            .trim_start_matches("const ")
            .trim_start_matches("async ");
        if let Some(sig) = rest.strip_prefix("fn ") {
            let name: String = sig
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            out.push((name, format!("{line}\n")));
            continue;
        }
        if let Some((_, body)) = out.last_mut() {
            body.push_str(line);
            body.push('\n');
        }
    }
    out
}

/// The text of a function up to its body's first `{`: its parameters.
fn signature(text: &str) -> &str {
    let end = text
        .find(") ->")
        .or_else(|| text.find(") {"))
        .unwrap_or(text.len());
    &text[..end]
}

fn takes_the_proof(text: &str) -> bool {
    let sig = signature(text);
    sig.contains(": Enforcing,") || sig.contains(": Enforcing\n") || sig.ends_with(": Enforcing")
}

/// Rule 1: acting calls only in the listed functions, which take the proof;
/// the proof made only by `enforcing`.
fn rule_1_violations(gate: &str) -> Vec<String> {
    let code = production(gate);
    let mut out = Vec::new();
    let fns = functions(&code);
    for (name, why) in ENFORCE_ONLY {
        match fns.iter().find(|(n, _)| n == name) {
            None => out.push(format!(
                "{name} ({why}) is listed in ENFORCE_ONLY and not defined"
            )),
            Some((_, text)) if !takes_the_proof(text) => out.push(format!(
                "{name} acts ({why}) and does not take `_: Enforcing`"
            )),
            Some(_) => {}
        }
    }
    for (name, text) in &fns {
        let listed = ENFORCE_ONLY.iter().any(|(n, _)| n == name);
        if !listed && takes_the_proof(text) {
            out.push(format!(
                "{name} takes `Enforcing` and is not listed in ENFORCE_ONLY"
            ));
        }
        if listed {
            continue;
        }
        for needle in ACTS {
            let n = text.matches(needle).count();
            if n > 0 {
                out.push(format!(
                    "{name} calls {needle} ({n}x) outside ENFORCE_ONLY: an evaluation could act"
                ));
            }
        }
        let made = text
            .lines()
            .filter(|l| !l.trim_start().starts_with("pub struct Enforcing"))
            .filter(|l| l.contains("Enforcing(())"))
            .count();
        if made > 0 && name != "enforcing" {
            out.push(format!(
                "{name} makes the proof of enforcement; only GateInput::enforcing does"
            ));
        }
    }
    out
}

/// The `module::function(` calls of `text` whose first segment is a
/// services module, a lowercase function name, not a macro.
fn service_calls(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = text.as_bytes();
    let is_ident = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    let mut i = 0;
    while i < bytes.len() {
        // The start of a path: an identifier not preceded by one, `.` or `::`.
        let starts = is_ident(bytes[i])
            && (i == 0
                || !(is_ident(bytes[i - 1]) || bytes[i - 1] == b'.' || bytes[i - 1] == b':'));
        if !starts {
            i += 1;
            continue;
        }
        let mut j = i;
        let mut segments = Vec::new();
        loop {
            let s = j;
            while j < bytes.len() && is_ident(bytes[j]) {
                j += 1;
            }
            segments.push(&text[s..j]);
            if text[j..].starts_with("::") && bytes.get(j + 2).is_some_and(|c| is_ident(*c)) {
                j += 2;
                continue;
            }
            break;
        }
        let called = bytes.get(j) == Some(&b'(');
        let lowercase = |s: &str| {
            s.chars()
                .next()
                .is_some_and(|c| c.is_ascii_lowercase() || c == '_')
        };
        if called
            && segments.len() >= 2
            && SERVICES.contains(&segments[0])
            && segments.iter().all(|s| lowercase(s))
        {
            out.push(format!("{}(", segments.join("::")));
        }
        i = j.max(i + 1);
    }
    out
}

/// Rule 2: the evaluation path calls services only through `PURE`, and no
/// method of the usage state.
fn rule_2_violations(gate: &str) -> Vec<String> {
    let code = production(gate);
    let mut out = Vec::new();
    for (name, text) in functions(&code) {
        if ENFORCE_ONLY.iter().any(|(n, _)| *n == name) {
            continue;
        }
        for call in service_calls(&text) {
            if !PURE.iter().any(|(p, _)| *p == call) {
                out.push(format!(
                    "{name} calls {call}: not a read listed in PURE (an evaluation could act)"
                ));
            }
        }
        for (at, _) in text.match_indices("usage_state.") {
            let rest = &text[at + "usage_state.".len()..];
            let method: String = rest
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            if rest[method.len()..].starts_with('(') {
                out.push(format!(
                    "{name} calls usage_state.{method}( outside ENFORCE_ONLY"
                ));
            }
        }
    }
    out
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() {
            rust_files(&p, out);
        } else if p.extension().and_then(|s| s.to_str()) == Some("rs") {
            out.push(p);
        }
    }
}

/// The question of each `action_gate::decide(` call: the struct literal it
/// is given.
fn decide_questions(code: &str) -> Vec<&str> {
    let mut out = Vec::new();
    for (at, _) in code.match_indices("action_gate::decide(") {
        let Some(open) = code[at..].find('{').map(|o| at + o) else {
            continue;
        };
        let mut depth = 0usize;
        let mut end = open;
        for (k, c) in code[open..].char_indices() {
            match c {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        end = open + k;
                        break;
                    }
                }
                _ => {}
            }
        }
        out.push(&code[open..=end]);
    }
    out
}

/// Rule 3 for one file.
fn rule_3_violations(file: &str, src: &str) -> Vec<String> {
    let code = production(src);
    let mut out = Vec::new();
    for (i, q) in decide_questions(&code).into_iter().enumerate() {
        let enforces = q.contains("effect: action_gate::GateEffect::Enforce")
            || q.contains("effect: GateEffect::Enforce");
        if !enforces {
            out.push(format!(
                "{file}: action_gate::decide call #{} does not name `effect: GateEffect::Enforce`",
                i + 1
            ));
        }
        if !q.contains("Provenance::GatewayObserved,") {
            out.push(format!(
                "{file}: action_gate::decide call #{} does not name \
                 `provenance: Provenance::GatewayObserved`",
                i + 1
            ));
        }
    }
    if code.contains("GateEffect::Evaluate") {
        out.push(format!(
            "{file}: a Community surface names GateEffect::Evaluate; only an extension evaluates"
        ));
    }
    out
}

#[test]
fn an_evaluation_acts_on_nothing() {
    let community = roots::tree("community").expect("the Community tree");
    let gate = fs::read_to_string(community.join(GATE)).unwrap();
    let mut found = rule_1_violations(&gate);
    found.extend(rule_2_violations(&gate));
    assert!(found.is_empty(), "{GATE}:\n{}", found.join("\n"));
}

#[test]
fn every_community_surface_enforces() {
    let community = roots::tree("community").expect("the Community tree");
    let mut files = Vec::new();
    rust_files(&community.join("src"), &mut files);
    let mut found = Vec::new();
    let mut calls = 0;
    for f in files {
        let rel = f
            .strip_prefix(&community)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        if rel == GATE {
            continue;
        }
        let src = fs::read_to_string(&f).unwrap();
        calls += decide_questions(&production(&src)).len();
        found.extend(rule_3_violations(&rel, &src));
    }
    assert!(found.is_empty(), "{}", found.join("\n"));
    // The gate's own order guard pins how many surfaces ask; at least one
    // does, so this rule is not vacuous.
    assert!(calls >= 6, "only {calls} action_gate::decide call(s) found");
}

// --- The rules catch the shapes they forbid ---------------------------------

const GATE_SHAPE: &str = r#"
impl GateInput<'_> {
    pub fn enforcing(&self) -> Option<Enforcing> {
        match self.effect {
            GateEffect::Enforce => Some(Enforcing(())),
            GateEffect::Evaluate => None,
        }
    }
}

async fn approval_step(input: &GateInput<'_>, progress: &mut Progress) -> StepResult {
    let Some(proof) = input.enforcing() else {
        return Err(Stop::WouldBeHeld(hold_reasons(progress)));
    };
    raise_hold(input, progress, proof).await
}

async fn raise_hold(
    input: &GateInput<'_>,
    progress: &mut Progress,
    _: Enforcing,
) -> StepResult {
    match agent_approval::require_or_enqueue(&ctx).await {}
}

async fn check_run(state: &SharedState, step: Step<'_>, _: Enforcing) -> R {
    run_controls::check(state, step).await
}

async fn count_call(input: &GateInput<'_>, _: Enforcing) -> R {
    governed_calls::admit(input.state, input.auth).await
}

async fn admit_and_record(input: &GateInput<'_>, progress: &mut Progress, _: Enforcing) -> R {
    run_controls::admit_step(input.state, checked, &step).await
}

async fn judge_policies(input: &GateInput<'_>, progress: &mut Progress, _: Enforcing) -> R {
    run_controls::judge_step(input.state, &ask).await
}

async fn judge_unreached(input: &GateInput<'_>, progress: &Progress, _: Enforcing) -> R {
    run_controls::judge_step(input.state, &ask).await
}

async fn record_refused(state: &SharedState, judged: &PolicyJudged, _: Enforcing) -> R {
    run_controls::record_stopped(state, judged, decision).await
}

async fn enforced(input: &GateInput<'_>, progress: &mut Progress, _: Enforcing) -> R {
    record_refused(input.state, judged, proof).await
}

fn live_counters<'a>(input: &GateInput<'a>, _: Enforcing) -> agent_authz::Counters<'a> {
    agent_authz::Counters::Live(&input.state.usage_state, Some(input.approvals))
}

async fn durable_decision(input: &GateInput<'_>, progress: &mut Progress, _: Enforcing) -> R {
    crate::services::run_history::complete(input.state, ev, answer).await
}

fn model_plan(input: &GateInput<'_>, progress: &mut Progress, run: &RunScope, _: Enforcing) -> R {
    run_controls::history_dim(input.state, judged)
}

async fn model_recorded(input: &GateInput<'_>, progress: &mut Progress, proof: Enforcing) -> R {
    run_controls::model_call_recorded(input.state, judged, &plan, admitted, &answer).await
}

async fn record_data_scope(input: &GateInput<'_>, call: Call<'_>, _: Enforcing) -> R {
    data_scope::gate_recording(&input.state.db, call, record).await
}

async fn data_scope_step(input: &GateInput<'_>) -> StepResult {
    data_scope::judge(&input.state.db, call).await
}

async fn run_policy_step(input: &GateInput<'_>, progress: &mut Progress) -> StepResult {
    let Some(proof) = input.enforcing() else {
        return run_controls::evaluate_step(input.state, &ask).await;
    };
    judge_policies(input, progress, proof).await
}
"#;

#[test]
fn the_shape_the_gate_has_passes() {
    assert_eq!(rule_1_violations(GATE_SHAPE), Vec::<String>::new());
    assert_eq!(rule_2_violations(GATE_SHAPE), Vec::<String>::new());
}

#[test]
fn rule_1_catches_an_effect_on_the_evaluation_path() {
    let planted = GATE_SHAPE.replace(
        "        return Err(Stop::WouldBeHeld(hold_reasons(progress)));",
        "        agent_approval::require_or_enqueue(&ctx).await;\n        return Err(Stop::WouldBeHeld(hold_reasons(progress)));",
    );
    let found = rule_1_violations(&planted);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].starts_with("approval_step calls require_or_enqueue("));
}

#[test]
fn rule_1_catches_a_repairing_judgement_on_the_evaluation_path() {
    let planted = GATE_SHAPE.replace(
        "        return run_controls::evaluate_step(input.state, &ask).await;",
        "        return run_controls::judge_step(input.state, &ask).await;",
    );
    let found = rule_1_violations(&planted);
    assert!(
        found
            .iter()
            .any(|f| f.starts_with("run_policy_step calls judge_step(")),
        "{found:?}"
    );
    let planted = GATE_SHAPE.replace(
        "async fn admit_and_record(input: &GateInput<'_>, progress: &mut Progress, _: Enforcing) -> R {",
        "async fn admit_and_record(input: &GateInput<'_>, progress: &mut Progress) -> R {",
    );
    let found = rule_1_violations(&planted);
    assert!(
        found.iter().any(|f| f.starts_with("admit_and_record acts")),
        "{found:?}"
    );
}

#[test]
fn rule_1_catches_an_acting_function_without_the_proof() {
    let planted = GATE_SHAPE.replace(
        "async fn check_run(state: &SharedState, step: Step<'_>, _: Enforcing) -> R {",
        "async fn check_run(state: &SharedState, step: Step<'_>) -> R {",
    );
    let found = rule_1_violations(&planted);
    assert!(
        found.iter().any(|f| f.starts_with("check_run acts")),
        "{found:?}"
    );
}

#[test]
fn rule_1_catches_a_proof_made_elsewhere() {
    let planted = GATE_SHAPE.replace(
        "    let Some(proof) = input.enforcing() else {",
        "    let proof = Enforcing(());\n    let Some(_) = input.enforcing() else {",
    );
    let found = rule_1_violations(&planted);
    assert!(
        found
            .iter()
            .any(|f| f.starts_with("approval_step makes the proof")),
        "{found:?}"
    );
}

#[test]
fn rule_2_catches_a_service_call_not_listed() {
    let planted = GATE_SHAPE.replace(
        "    data_scope::judge(&input.state.db, call).await",
        "    data_scope::gate(&input.state.db, call).await",
    );
    let found = rule_2_violations(&planted);
    assert_eq!(
        found,
        vec![
            "data_scope_step calls data_scope::gate(: not a read listed in PURE (an evaluation could act)"
        ]
    );
    let planted = GATE_SHAPE.replace(
        "    data_scope::judge(&input.state.db, call).await",
        "    input.state.usage_state.run_commit(t, r, 1, 0.0).await",
    );
    assert_eq!(
        rule_2_violations(&planted),
        vec!["data_scope_step calls usage_state.run_commit( outside ENFORCE_ONLY"]
    );
}

#[test]
fn rule_2_lists_only_the_exact_mcp_target() {
    // The pure target builder passes; a writer beside it in the same module,
    // and the same name in another services module, are still reported.
    let planted = GATE_SHAPE.replace(
        "    data_scope::judge(&input.state.db, call).await",
        "    let target = agent_authz::mcp_target(server_id, capability);\n    \
         agent_authz::record_grant_use(&input.state.db, &target).await;\n    \
         data_scope::mcp_target(server_id, capability);\n    \
         data_scope::judge(&input.state.db, call).await",
    );
    assert_eq!(
        rule_2_violations(&planted),
        vec![
            "data_scope_step calls agent_authz::record_grant_use(: not a read listed in PURE (an evaluation could act)",
            "data_scope_step calls data_scope::mcp_target(: not a read listed in PURE (an evaluation could act)",
        ]
    );
}

#[test]
fn rule_3_catches_a_surface_that_evaluates_or_names_no_effect() {
    let enforcing = r#"
        let outcome = action_gate::decide(GateInput {
            state: &state,
            access: Access::McpCapability { server_id: &id },
            provenance: crate::services::run_history::Provenance::GatewayObserved,
            effect: action_gate::GateEffect::Enforce,
        })
        .await;
    "#;
    assert_eq!(
        rule_3_violations("src/routes/mcp.rs", enforcing),
        Vec::<String>::new()
    );
    let evaluating = enforcing.replace("GateEffect::Enforce", "GateEffect::Evaluate");
    let found = rule_3_violations("src/routes/mcp.rs", &evaluating);
    assert_eq!(found.len(), 2, "{found:?}");
    let unnamed = enforcing.replace(
        "            effect: action_gate::GateEffect::Enforce,\n",
        "",
    );
    assert_eq!(rule_3_violations("src/routes/mcp.rs", &unnamed).len(), 1);
    let reported = enforcing.replace("GatewayObserved", "HostReported");
    let found = rule_3_violations("src/routes/mcp.rs", &reported);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].contains("does not name `provenance"), "{found:?}");
}
