// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Guard: one function orders the governance steps of a tool, skill or
//! agent call, and every surface asks it.
//!
//! The bug class: each surface composed the per-call steps itself (the run
//! controls, the agent's grants or autonomy, the argument policy, the data
//! scope, the approval), each in an order of its own, so the same call was
//! refused for a different reason on each surface, a data-scope access was
//! recorded for a call the grants then refused, and a new surface could leave
//! a step out without anyone noticing. `services::action_gate::decide` now
//! composes them, in `ORDER`.
//!
//! The guard pins:
//!
//! 1. The walk (`walk`, which `decide` starts from the first step and
//!    `model_call_admitted` resumes at dispatch) walks `ORDER`
//!    (`for step in ORDER`), with one arm per step of `GateStep`, each arm
//!    calling that step's own function; `ORDER` names every step once, in
//!    the order the docs state; no step function is called anywhere but in
//!    the walk. A later step (or a later member of the question) is added
//!    in this one file: one variant, its place in `ORDER`, its arm.
//! 2. No production code outside the gate calls a step function of the
//!    moved surfaces (`STEP_CALLS`) except the residual calls listed in
//!    `RESIDUAL`, each with its reason: their own definitions' internal
//!    calls, and the model surfaces' judgements of a response's tool calls.
//! 3. Every moved surface asks the gate, as often as `SURFACES` says.
//! 4. The model surfaces ask it from their preflight: `run_preflight` calls
//!    `action_gate::decide(` once and none of the steps itself (the run's
//!    controls, the agent's grants, the autonomy of other callers), and
//!    `enforce_actor_planes` (the routes' later planes) judges none of them.
//! 5. A model call's attachments are judged in the same gate decision as its
//!    run's steps: `LlmAsk::input` asks the `PreModelCall` attachment (one
//!    that can be transformed), the response side is scoped after the gate
//!    decided, and only the gate's `attachments_step` judges a request
//!    (`ask_attachments`); nothing else judges a model call's attachments.
//! 6. A model call's hold shows the person its messages and is bound to the
//!    exact request (`call_arguments`, `binding`), so its one-time token
//!    admits that request in that run and no other.
//!
//! Proven against plants (`logs/` of the stream): a route that calls the
//! grant check itself; the step moved after `Run`; a preflight that checks
//! its run itself; a model call asked without its attachment; a model
//! call's hold bound to the model alone.
#[path = "support/roots.rs"]
mod roots;

#[path = "support/fn_scan.rs"]
mod fns;

use std::fs;
use std::path::{Path, PathBuf};

const GATE: &str = "src/services/action_gate.rs";

/// The gate's steps, in order, with the function that runs each.
const STEPS: [(&str, &str); 9] = [
    ("Identity", "identity_step"),
    ("PolicyAttachments", "attachments_step"),
    ("Run", "run_step"),
    ("AutonomyAndGrants", "autonomy_and_grants_step"),
    ("ArgumentPolicy", "argument_policy_step"),
    ("DataScope", "data_scope_step"),
    ("RunPolicy", "run_policy_step"),
    ("Approval", "approval_step"),
    ("Dispatch", "dispatch_step"),
];

/// The step functions a surface would call to compose the steps itself.
const STEP_CALLS: [&str; 13] = [
    "decide_for_agent(",
    "decide_for_agent_with(",
    "decide_for_agent_targets(",
    "argument_policy::enforce(",
    "enforce_view(",
    "data_scope::gate(",
    "gate_recording(",
    "require_or_enqueue(",
    "run_controls::check(",
    "enforce_for_group(",
    "run_controls::admit_step(",
    "run_controls::judge_step(",
    "run_controls::record_allowed(",
];

/// `(file, call, how many, why)`: the calls of a step function outside the
/// gate that are not a surface composing the steps itself.
const RESIDUAL: [(&str, &str, usize, &str); 11] = [
    (
        "src/services/agent_authz.rs",
        "decide_for_agent_with(",
        1,
        "decide_for_agent is decide_for_agent_with with a grant required",
    ),
    (
        "src/services/agent_authz.rs",
        "decide_for_agent_targets(",
        1,
        "decide_for_agent_with is decide_for_agent_targets for one target",
    ),
    (
        "src/services/argument_policy/enforce.rs",
        "enforce_view(",
        1,
        "argument_policy::enforce is enforce_view on one value",
    ),
    (
        "src/services/data_scope.rs",
        "gate_recording(",
        2,
        "data_scope::gate is gate_recording that records every access, and data_scope::judge \
         is gate_recording that records nothing (an evaluation's)",
    ),
    (
        "src/services/autonomy.rs",
        "enforce_for_group(",
        1,
        "enforce_for_groups is enforce_for_group over each group",
    ),
    (
        "src/services/llm_preflight.rs",
        "decide_for_agent_targets(",
        1,
        "the model list: which models the agent's llm_call grants reach (no call is made)",
    ),
    (
        "src/services/llm_preflight.rs",
        "argument_policy::enforce(",
        1,
        "the argument policy on a model's tool call, judged on the response",
    ),
    (
        "src/services/llm_preflight.rs",
        "data_scope::gate(",
        1,
        "the data scope of a model's tool call, judged on the response",
    ),
    (
        "enterprise/src/batch/submitter.rs",
        "enforce_for_group(",
        1,
        "a batch job is a set of model calls: its autonomy at submission, as the model \
         surfaces judge theirs",
    ),
    (
        "enterprise/src/runtime_hooks/points.rs",
        "decide_for_agent(",
        1,
        "a model call a host makes itself (pre_model_call): the agent's model grant and its \
         autonomy, as a preview, as the model surfaces judge theirs; a host's tool call asks \
         the gate",
    ),
    (
        "enterprise/src/runtime_hooks/points.rs",
        "argument_policy::enforce(",
        1,
        "the tool calls a host's model asks for (post_model_call), on the model-output \
         surface, as the model surfaces judge them on a response",
    ),
];

/// The model surfaces' autonomy over every group of a caller: the same
/// step under another name, listed so every residual is in one place.
const RESIDUAL_OTHER: [(&str, &str, usize, &str); 2] = [
    (
        "src/services/llm_preflight.rs",
        "enforce_for_groups(",
        1,
        "the model list: whether the caller's AI Systems' autonomy lets it call models at all",
    ),
    (
        "enterprise/src/runtime_hooks/points.rs",
        "enforce_for_groups(",
        1,
        "a host's model call by a caller that is no agent (pre_model_call): its autonomy over \
         the acting group and its AI System, as the model surfaces judge theirs",
    ),
];

/// `(file, how many calls of the gate)`: every moved surface.
const SURFACES: [(&str, usize, &str); 6] = [
    (
        "src/routes/mcp.rs",
        2,
        "an MCP capability call to an external server, and a system server's tool",
    ),
    (
        "src/routes/a2a.rs",
        2,
        "an outbound hop, and an inbound task",
    ),
    (
        "src/routes/a2a_v1.rs",
        1,
        "every v1.0 verb, resolved in one place",
    ),
    (
        "src/services/skill_orchestrator.rs",
        1,
        "every skill execution and its preview",
    ),
    (
        "src/services/llm_preflight.rs",
        1,
        "every model call, from its preflight (chat, responses, completions, messages, Gemini, \
         embeddings, media, batch)",
    ),
    (
        "enterprise/src/runtime_hooks/points.rs",
        2,
        "a host's tool call through the extension surface runtime_hooks: enforced \
         (pre_tool_call), and evaluated with no effect in observe (pre_tool_call_observed)",
    ),
];

const DECIDE: &str = "action_gate::decide(";

/// A listed file is expected where this tree holds it: the files of
/// `enterprise/` only where that tree is (a Community tree alone has none).
fn present(file: &str) -> bool {
    !file.starts_with("enterprise/") || roots::tree("enterprise").is_some()
}

/// `RESIDUAL`, `RESIDUAL_OTHER` and `SURFACES` as this tree holds them.
fn residual() -> Vec<(&'static str, &'static str, usize, &'static str)> {
    RESIDUAL.iter().filter(|r| present(r.0)).copied().collect()
}

fn residual_other() -> Vec<(&'static str, &'static str, usize, &'static str)> {
    RESIDUAL_OTHER
        .iter()
        .filter(|r| present(r.0))
        .copied()
        .collect()
}

fn surfaces() -> Vec<(&'static str, usize, &'static str)> {
    SURFACES.iter().filter(|r| present(r.0)).copied().collect()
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

/// The production code of a file: before its first test module, without
/// comment lines.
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
        let t = line.trim_start();
        if t.starts_with("//") {
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

/// `(path relative to its root, production code)` of every source file of
/// both editions.
fn sources() -> Vec<(String, String)> {
    let mut out = Vec::new();
    let community = roots::tree("community").expect("the Community tree");
    let mut files = Vec::new();
    rust_files(&community.join("src"), &mut files);
    if let Some(enterprise) = roots::tree("enterprise") {
        rust_files(&enterprise.join("src"), &mut files);
    }
    for f in files {
        let text = fs::read_to_string(&f).unwrap();
        let rel = f
            .strip_prefix(&community)
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .unwrap_or_else(|_| {
                let e = roots::tree("enterprise").unwrap();
                format!(
                    "enterprise/{}",
                    f.strip_prefix(&e)
                        .unwrap()
                        .to_string_lossy()
                        .replace('\\', "/")
                )
            });
        out.push((rel, production(&text)));
    }
    out
}

/// Calls of `needle` in `code` that are not its own definition.
fn calls(code: &str, needle: &str) -> usize {
    code.lines()
        .filter(|l| l.contains(needle))
        .map(|l| {
            let name = needle.trim_end_matches('(');
            let name = name.rsplit("::").next().unwrap_or(name);
            let defines = l.contains(&format!("fn {name}(")) || l.contains(&format!("fn {name}<"));
            if defines {
                0
            } else {
                l.matches(needle).count()
            }
        })
        .sum()
}

/// The text of `decide` in the gate.
fn fn_body(code: &str, name: &str) -> String {
    fns::functions(code)
        .into_iter()
        .find(|(n, _)| n == name)
        .map(|(_, text)| text)
        .unwrap_or_default()
}

/// The walk: the one function that runs the steps.
fn decide_body(gate: &str) -> String {
    fn_body(gate, "walk")
}

/// Rule 1 on a gate's source: what is wrong with how `decide` walks `ORDER`.
fn rule_1_violations(gate: &str) -> Vec<String> {
    let mut out = Vec::new();
    let code = production(gate);
    let body = decide_body(&code);
    if !body.contains("for step in ORDER") {
        out.push("the walk does not walk ORDER (`for step in ORDER`)".to_string());
    }
    // `decide` walks from the first step; the model call's record resumes
    // at dispatch; nothing else walks.
    if !fn_body(&code, "decide").contains("walk(&input, Progress::default(), 0)") {
        out.push("decide does not walk ORDER from its first step".to_string());
    }
    if !fn_body(&code, "model_call_admitted")
        .contains("walk(&input, progress, position(GateStep::Dispatch))")
    {
        out.push("model_call_admitted does not resume the walk at dispatch".to_string());
    }
    if code.matches("walk(&input").count() != 2 {
        out.push(
            "the walk is started somewhere other than decide and model_call_admitted".to_string(),
        );
    }
    // ORDER names every step once, in this order.
    let order_at = code
        .find("pub const ORDER: [GateStep; ")
        .expect("ORDER is declared once, public");
    if code.matches("const ORDER").count() != 1 {
        out.push("ORDER is declared more than once".to_string());
    }
    let order = &code[order_at..order_at + code[order_at..].find("];").unwrap()];
    let listed: Vec<&str> = order
        .split("GateStep::")
        .skip(1)
        .map(|s| s.split(|c: char| !c.is_alphanumeric()).next().unwrap())
        .collect();
    let expected: Vec<&str> = STEPS.iter().map(|(v, _)| *v).collect();
    if listed != expected {
        out.push(format!(
            "ORDER is {listed:?}, the guard states {expected:?}"
        ));
    }
    // The enum has exactly these variants.
    let enum_at = code.find("pub enum GateStep {").expect("GateStep");
    let variants: Vec<&str> = code[enum_at + "pub enum GateStep {".len()..]
        .split('}')
        .next()
        .unwrap()
        .split(',')
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .collect();
    if variants != expected {
        out.push(format!(
            "GateStep is {variants:?}, the guard states {expected:?}"
        ));
    }
    // One arm per step, calling its function, in `decide` only.
    for (variant, function) in STEPS {
        let arm = format!("GateStep::{variant} => {function}(");
        if body.matches(&arm).count() != 1 {
            out.push(format!("decide has no single arm `{arm}`"));
        }
        let called = code.matches(&format!("{function}(")).count();
        // Its definition and its one arm.
        if called != 2 {
            out.push(format!(
                "{function} is called {} time(s) outside decide",
                called.saturating_sub(2)
            ));
        }
    }
    // The question is declared once, so a new member goes in one place.
    if code.matches("pub struct GateInput<'a> {").count() != 1 {
        out.push("GateInput is not declared exactly once".to_string());
    }
    out
}

#[test]
fn decide_walks_order_and_nothing_else_runs_a_step() {
    let community = roots::tree("community").expect("the Community tree");
    let gate = fs::read_to_string(community.join(GATE)).unwrap();
    let found = rule_1_violations(&gate);
    assert!(found.is_empty(), "{GATE}:\n{}", found.join("\n"));
}

/// The step calls outside the gate, as `(file, call) -> count`.
fn step_calls_outside_the_gate() -> Vec<(String, &'static str, usize)> {
    let mut out = Vec::new();
    for (file, code) in sources() {
        if file == GATE {
            continue;
        }
        for needle in STEP_CALLS {
            let n = calls(&code, needle);
            if n > 0 {
                out.push((file.clone(), needle, n));
            }
        }
    }
    out
}

/// Rule 2 on `(file, call, count)` triples: what is not a listed residual.
fn rule_2_violations(found: &[(String, &'static str, usize)]) -> Vec<String> {
    let mut out = Vec::new();
    for (file, needle, n) in found {
        match residual()
            .iter()
            .find(|(f, c, _, _)| f == file && c == needle)
        {
            Some((_, _, expected, _)) if expected == n => {}
            Some((_, _, expected, why)) => out.push(format!(
                "{file}: {n} call(s) of {needle}, {expected} listed ({why})"
            )),
            None => out.push(format!(
                "{file}: {n} call(s) of {needle}: a surface composes the governance steps \
                 itself; ask action_gate::decide"
            )),
        }
    }
    for (file, needle, expected, _) in residual() {
        if !found.iter().any(|(f, c, _)| f == file && *c == needle) {
            out.push(format!(
                "{file}: the residual {needle} ({expected}) is gone; remove it from RESIDUAL"
            ));
        }
    }
    out
}

#[test]
fn no_surface_composes_the_steps_itself() {
    let found = rule_2_violations(&step_calls_outside_the_gate());
    assert!(found.is_empty(), "{}", found.join("\n"));
}

#[test]
fn the_other_residuals_are_where_they_are_listed() {
    let sources = sources();
    let mut found = Vec::new();
    for (file, needle, expected, why) in residual_other() {
        let n = sources
            .iter()
            .find(|(f, _)| f == file)
            .map_or(0, |(_, code)| calls(code, needle));
        if n != expected {
            found.push(format!(
                "{file}: {n} call(s) of {needle}, {expected} listed ({why})"
            ));
        }
    }
    // Nowhere else.
    let needle = "enforce_for_groups(";
    for (file, code) in &sources {
        let listed = residual_other()
            .iter()
            .any(|(f, c, _, _)| f == file && *c == needle);
        if !listed && file != GATE && calls(code, needle) > 0 {
            found.push(format!("{file}: a call of {needle} outside the gate"));
        }
    }
    assert!(found.is_empty(), "{}", found.join("\n"));
}

#[test]
fn every_moved_surface_asks_the_gate() {
    let sources = sources();
    let mut found = Vec::new();
    for (file, expected, why) in surfaces() {
        let n = sources
            .iter()
            .find(|(f, _)| f == file)
            .map_or(0, |(_, code)| calls(code, DECIDE));
        if n != expected {
            found.push(format!(
                "{file}: {n} call(s) of {DECIDE}, {expected} listed ({why})"
            ));
        }
    }
    for (file, code) in &sources {
        if calls(code, DECIDE) > 0 && !surfaces().iter().any(|(f, _, _)| f == file) {
            found.push(format!(
                "{file}: asks the gate and is not listed in SURFACES"
            ));
        }
    }
    assert!(found.is_empty(), "{}", found.join("\n"));
}

const PREFLIGHT: &str = "src/services/llm_preflight.rs";

/// Rules 5 and 6 on the preflight's and the gate's code.
fn rule_5_violations(preflight: &str, gate: &str, others: &[(String, String)]) -> Vec<String> {
    let mut out = Vec::new();
    let pre = fns::functions(preflight);
    let body_of = |name: &str| pre.iter().find(|(n, _)| n == name).map(|(_, b)| b.as_str());
    let Some(run) = body_of("run_preflight") else {
        return vec![format!("{PREFLIGHT}: no run_preflight")];
    };
    // `LlmAsk::input`: a method, so its text is read from its `impl`.
    let Some(input) = preflight
        .split("\nimpl LlmAsk {\n")
        .nth(1)
        .and_then(|rest| rest.split("\n}\n").next())
        .and_then(|imp| imp.split("fn input<").nth(1))
    else {
        return vec![format!("{PREFLIGHT}: no LlmAsk::input")];
    };
    // 5. The model call's question carries its attachment: judged by the
    //    gate's attachments step, with the run's steps, in one decision.
    for needle in [
        "attachment: Some(",
        "AttachmentPoint::PreModelCall",
        "can_transform: true",
    ] {
        if calls(input, needle) != 1 {
            out.push(format!(
                "{PREFLIGHT}: LlmAsk::input does not ask the attachments ({needle})"
            ));
        }
    }
    // The response side is scoped on what the gate let through.
    match (run.find("action_gate::decide("), run.find("StepScope::of(")) {
        (Some(d), Some(s)) if d < s => {}
        _ => out.push(format!(
            "{PREFLIGHT}: run_preflight scopes the response side before the gate decides"
        )),
    }
    // Nothing outside the gate's attachments step judges a request.
    for (file, code) in others.iter().chain(
        [
            (PREFLIGHT.to_owned(), preflight.to_owned()),
            (GATE.to_owned(), gate.to_owned()),
        ]
        .iter(),
    ) {
        if calls(code, "judge_model_call(") > 0 {
            out.push(format!(
                "{file}: judges a model call's attachments outside the gate"
            ));
        }
        if file != GATE && calls(code, "ask_attachments(") > 0 {
            out.push(format!("{file}: judges the attachments outside the gate"));
        }
    }
    let gate_fns = fns::functions(gate);
    let asking: Vec<&str> = gate_fns
        .iter()
        .filter(|(n, b)| n != "ask_attachments" && calls(b, "ask_attachments(") > 0)
        .map(|(n, _)| n.as_str())
        .collect();
    if asking != ["attachments_step"] {
        out.push(format!(
            "{GATE}: the attachments are judged by {asking:?}, not by attachments_step alone"
        ));
    }
    // 6. A model call's hold shows the person its messages and is bound to
    //    the exact request (`approval_binding`), never to the model alone.
    for needle in ["call_arguments: Some(", "binding: Some("] {
        if calls(input, needle) != 1 {
            out.push(format!(
                "{PREFLIGHT}: a model call's hold is not bound to its request ({needle})"
            ));
        }
    }
    out
}

#[test]
fn the_model_surfaces_ask_the_attachments_in_the_gate_and_bind_their_holds() {
    let sources = sources();
    let get = |f: &str| {
        sources
            .iter()
            .find(|(r, _)| r == f)
            .map(|(_, c)| c.clone())
            .unwrap()
    };
    let found = rule_5_violations(&get(PREFLIGHT), &get(GATE), &sources);
    assert!(found.is_empty(), "{}", found.join("\n"));
}

#[test]
fn rules_5_and_6_catch_what_they_forbid() {
    let community = roots::tree("community").expect("the Community tree");
    let preflight = production(&fs::read_to_string(community.join(PREFLIGHT)).unwrap());
    let gate = production(&fs::read_to_string(community.join(GATE)).unwrap());
    assert!(rule_5_violations(&preflight, &gate, &[]).is_empty());
    // The attachment left out of the model call's question.
    let unasked = preflight.replacen("attachment: Some(", "attachment: None.or(", 1);
    assert!(!rule_5_violations(&unasked, &gate, &[]).is_empty());
    // A model call's attachments judged beside the gate.
    let stray = vec![(
        "src/routes/llm.rs".to_owned(),
        "judge_model_call(a);\n".to_owned(),
    )];
    assert!(!rule_5_violations(&preflight, &gate, &stray).is_empty());
    // A hold bound to the model alone.
    let unbound = preflight.replacen("binding: Some(", "binding: None.or(", 1);
    assert!(!rule_5_violations(&unbound, &gate, &[]).is_empty());
}

/// The guard catches the shapes it forbids, on samples (the real plant is in
/// the stream's logs).
#[test]
fn the_rules_catch_what_they_forbid() {
    let community = roots::tree("community").expect("the Community tree");
    let gate = fs::read_to_string(community.join(GATE)).unwrap();
    // A step run twice, or out of the walk.
    let twice = gate.replacen(
        "GateStep::Approval => approval_step(input, &mut progress).await,",
        "GateStep::Approval => approval_step(input, &mut progress).await,\n                \
         GateStep::Dispatch if false => approval_step(input, &mut progress).await,",
        1,
    );
    assert_ne!(twice, gate, "the sample edit applies");
    assert!(!rule_1_violations(&twice).is_empty());
    let unwalked = gate.replacen("for step in ORDER", "for step in [GateStep::Run]", 1);
    assert!(!rule_1_violations(&unwalked).is_empty());
    // A decide that starts the walk past the run step.
    let skipped = gate.replacen(
        "walk(&input, Progress::default(), 0)",
        "walk(&input, Progress::default(), 2)",
        1,
    );
    assert_ne!(skipped, gate, "the sample edit applies");
    assert!(!rule_1_violations(&skipped).is_empty());
    let reordered = gate.replacen(
        "    GateStep::ArgumentPolicy,\n    GateStep::DataScope,",
        "    GateStep::DataScope,\n    GateStep::ArgumentPolicy,",
        1,
    );
    assert_ne!(reordered, gate, "the sample edit applies");
    assert!(!rule_1_violations(&reordered).is_empty());
    // A route calling the grant check itself.
    let mut found = step_calls_outside_the_gate();
    found.push(("src/routes/mcp.rs".to_string(), "decide_for_agent(", 1));
    assert!(!rule_2_violations(&found).is_empty());
}

/// The step's one admission is made at dispatch: `run_controls::admit_step`
/// is called in the gate's enforced dispatch (`admit_and_record`, which takes
/// the proof of enforcement and which only `dispatch_step` calls) and
/// nowhere else (the run step before it is read-only), so nothing is
/// admitted for a step a later gate refuses.
fn admission_violations(gate: &str, sources: &[(String, String)]) -> Vec<String> {
    const ADMIT: &str = "run_controls::admit_step(";
    let mut out = Vec::new();
    for (file, code) in sources {
        if file != GATE && calls(code, ADMIT) > 0 {
            out.push(format!("{file} admits a step itself ({ADMIT})"));
        }
    }
    let code = production(gate);
    for (name, text) in fns::functions(&code) {
        let n = calls(&text, ADMIT);
        match (name.as_str(), n) {
            // The dispatch step's enforced half (it takes the proof).
            ("admit_and_record", 1) => {}
            ("admit_and_record", n) => {
                out.push(format!("admit_and_record calls {ADMIT} {n} times"))
            }
            (_, 0) => {}
            (other, _) => out.push(format!(
                "{other} admits the step; only the dispatch step (admit_and_record) may"
            )),
        }
        let dispatches = calls(&text, "admit_and_record(");
        match (name.as_str(), dispatches) {
            ("dispatch_step", 1) | ("admit_and_record", _) | (_, 0) => {}
            ("dispatch_step", n) => {
                out.push(format!("dispatch_step calls admit_and_record {n} times"))
            }
            (other, _) => out.push(format!(
                "{other} dispatches the step; only dispatch_step may"
            )),
        }
    }
    if calls(&code, ADMIT) == 0 {
        out.push("the gate never admits the step".to_string());
    }
    out
}

#[test]
fn the_step_is_admitted_at_dispatch_only() {
    let community = roots::tree("community").expect("the Community tree");
    let gate = fs::read_to_string(community.join(GATE)).unwrap();
    let v = admission_violations(&gate, &sources());
    assert!(v.is_empty(), "{}", v.join("\n"));
}

#[test]
fn the_admission_rule_catches_an_admission_before_dispatch() {
    let community = roots::tree("community").expect("the Community tree");
    let gate = fs::read_to_string(community.join(GATE)).unwrap();
    let early = gate.replacen(
        "        Ok(checked) => {\n            progress.checked = Some(checked);",
        "        Ok(checked) => {\n            let _ = run_controls::admit_step(input.state, checked, todo!()).await;",
        1,
    );
    assert_ne!(early, gate, "the plant applies");
    assert!(!admission_violations(&early, &sources()).is_empty());
    let mut routed = sources();
    routed.push((
        "src/routes/mcp.rs".to_string(),
        "fn f() { run_controls::admit_step(state, checked, &step).await; }".to_string(),
    ));
    assert!(!admission_violations(&gate, &routed).is_empty());
}

/// Rule 4 on the model surfaces' preflight: `run_preflight` asks the gate
/// once and runs none of its steps itself; `enforce_actor_planes` runs none.
fn preflight_violations(preflight: &str) -> Vec<String> {
    const SELF_JUDGED: [&str; 5] = [
        "run_controls::check(",
        "decide_for_agent(",
        "decide_for_agent_with(",
        "enforce_for_groups(",
        "enforce_for_group(",
    ];
    let code = production(preflight);
    let mut out = Vec::new();
    let run = fn_body(&code, "run_preflight");
    if run.is_empty() {
        out.push("llm_preflight::run_preflight is gone".to_string());
    }
    if calls(&run, DECIDE) != 1 {
        out.push(format!("run_preflight does not ask {DECIDE} once"));
    }
    if calls(&run, "enforce_actor_planes(") > 0 {
        out.push("run_preflight runs the routes' actor planes itself".to_string());
    }
    for (name, body) in [
        ("run_preflight", run.clone()),
        (
            "enforce_actor_planes",
            fn_body(&code, "enforce_actor_planes"),
        ),
    ] {
        for needle in SELF_JUDGED {
            if calls(&body, needle) > 0 {
                out.push(format!(
                    "{name} calls {needle}: a model call's steps are the gate's"
                ));
            }
        }
    }
    out
}

#[test]
fn the_model_surfaces_ask_the_gate_from_their_preflight() {
    let community = roots::tree("community").expect("the Community tree");
    let preflight = fs::read_to_string(community.join(PREFLIGHT)).unwrap();
    let v = preflight_violations(&preflight);
    assert!(v.is_empty(), "{}", v.join("\n"));
}

/// The plant: a preflight that checks its run's controls itself, and one
/// that judges the agent's grant again in the routes' planes.
#[test]
fn the_preflight_rule_catches_a_preflight_judging_its_own_steps() {
    let community = roots::tree("community").expect("the Community tree");
    let preflight = fs::read_to_string(community.join(PREFLIGHT)).unwrap();
    let checked = preflight.replacen(
        "    let run_scope = run.run_scope(None);\n",
        "    let run_scope = run.run_scope(None);\n    let _ = crate::services::run_controls::check(state, todo!()).await;\n",
        1,
    );
    assert_ne!(checked, preflight, "the plant applies");
    assert!(
        preflight_violations(&checked)
            .iter()
            .any(|v| v.contains("run_preflight calls run_controls::check(")),
        "{:?}",
        preflight_violations(&checked)
    );
    let planes = preflight.replacen(
        "    // ── Plane 3: Semantic Governance Policy on the input ────────────────\n",
        "    let _ = crate::services::agent_authz::decide_for_agent_with(todo!());\n    // ── Plane 3: Semantic Governance Policy on the input ────────────────\n",
        1,
    );
    assert_ne!(planes, preflight, "the plant applies");
    assert!(
        preflight_violations(&planes)
            .iter()
            .any(|v| v.contains("enforce_actor_planes calls decide_for_agent_with(")),
        "{:?}",
        preflight_violations(&planes)
    );
    // And the walk-level rule sees the same call outside the gate.
    let mut found = step_calls_outside_the_gate();
    found.push((PREFLIGHT.to_string(), "run_controls::check(", 1));
    assert!(!rule_2_violations(&found).is_empty());
}
