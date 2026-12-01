// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Guard: every governed step reaches the run policies through the action
//! gate, and only there.
//!
//! The bug class: a surface that judges a step's run controls itself, or
//! dispatches without the gate, lets a run take a step its run policies
//! were never asked about ("verify the applicant before a credit report"
//! enforced on MCP but not on a skill). Or the opposite shape: the policy
//! engine called from a second place, judging a step twice or on another
//! history.
//!
//! The rules, over the production code of both editions:
//!
//! 1. `run_controls::check(` (the run's read-only controls) is called only
//!    by the action gate, and by the residuals listed in `CHECK_RESIDUAL`
//!    with their reason (none: the model surfaces ask the gate too).
//! 2. The run-policy machinery has one caller each: `admit_step(`,
//!    `run_controls::judge_step(`, `rejudge(`, `record_allowed(` and
//!    `record_stopped(` are called by the action gate only;
//!    `run_policy::judge_step_with(` by the run controls only;
//!    `judge_model_calls(` only from `apply_response_governance`, which
//!    calls it (a model's tool calls are judged on every response the
//!    response governance sees).
//! 3. Every surface function in `SURFACES` asks `action_gate::decide(` and
//!    hands the dispatched step's event on (`proceed.event`), so the event
//!    is completed with the call's outcome and never silently dropped.
//!    A function in `EVALUATION_ONLY` asks `action_gate::decide(` once with
//!    `GateEffect::Evaluate` only: the gate dispatches nothing, so there is
//!    no event to hand on, and the function itself records, enqueues and
//!    completes nothing (no `GateEffect::Enforce`, no `proceed.event`, no
//!    run-history or run-controls write, no writer queue).
//!
//! `StepEvent` itself (`#[must_use]`, not `Clone`, no public constructor) is
//! pinned by `tests/run_history_guard.rs`.
#[path = "support/roots.rs"]
mod roots;

#[path = "support/fn_scan.rs"]
mod fns;

use std::fs;
use std::path::{Path, PathBuf};

const GATE: &str = "src/services/action_gate.rs";
const CONTROLS: &str = "src/services/run_controls.rs";
const CHECK: &str = "run_controls::check(";

/// `(file, calls, why)`: the calls of `run_controls::check(` outside the gate.
const CHECK_RESIDUAL: [(&str, usize, &str); 0] = [];

/// `(needle, the one file allowed to call it, why)`.
const ONE_CALLER: [(&str, &str, &str); 5] = [
    (
        "run_controls::admit_step(",
        GATE,
        "the step's one admission is the gate's dispatch step",
    ),
    (
        "run_controls::judge_step(",
        GATE,
        "the run-policy step is the gate's",
    ),
    (
        "run_controls::rejudge(",
        GATE,
        "a moved history sends the step back to the gate's run-policy step",
    ),
    (
        "run_controls::record_stopped(",
        GATE,
        "a refused or held step is recorded by the gate before its answer",
    ),
    (
        "run_policy::judge_step_with(",
        CONTROLS,
        "policies are judged inside the run controls",
    ),
];

/// `(file, function)`: every surface that asks the gate about a step.
const SURFACES: [(&str, &str); 8] = [
    ("src/routes/mcp.rs", "proxy_request"),
    ("src/routes/mcp.rs", "handle_system_server"),
    ("src/routes/a2a.rs", "outbound"),
    ("src/routes/a2a.rs", "inbound"),
    ("src/routes/a2a_v1.rs", "resolve_request"),
    ("src/services/skill_orchestrator.rs", "gate_execution"),
    ("src/services/llm_preflight.rs", "run_preflight"),
    // The Enterprise Decision API: a host's tool call, enforced (held to
    // the rule where this repository carries the workspace).
    ("enterprise/src/runtime_hooks/points.rs", "pre_tool_call"),
];

/// `(file, function)`: every surface that asks the gate to evaluate a step
/// only (`GateEffect::Evaluate`): nothing is dispatched, so no event exists
/// to hand on. Held to asking with Evaluate only and to writing nothing
/// ([`EVALUATION_WRITES`]).
const EVALUATION_ONLY: [(&str, &str); 1] = [
    // The Decision API's `observe` mode: what `enforce` would have answered,
    // as warnings, with no effect.
    (
        "enterprise/src/runtime_hooks/points.rs",
        "pre_tool_call_observed",
    ),
];

const EVALUATE: &str = "GateEffect::Evaluate";

/// What an evaluation-only surface never names: an enforcing ask, a
/// dispatched step's event, or a write of the step to the run's history,
/// its controls or a writer queue.
const EVALUATION_WRITES: [&str; 10] = [
    "GateEffect::Enforce",
    "GateInput::enforcing",
    "proceed.event",
    "run_history::",
    "run_controls::",
    "record_allowed(",
    "record_stopped(",
    "background_writer",
    "enqueue",
    ".try_send(",
];

const DECIDE: &str = "action_gate::decide(";
const HANDED_ON: &str = "proceed.event";

/// Where each surface's dispatched event is completed with its outcome,
/// before the reply: `(file, top-level function, the completion it calls)`.
/// The completions themselves end in `run_history::complete(` (or
/// `run_history::complete_a2a(`, which ends there; an outbound delegation's
/// `run_history::complete_a2a_delegated(` and `run_history::fail_delegated(`,
/// which complete the step and its delegate event in one script),
/// [`COMPLETERS`].
const COMPLETIONS: [(&str, &str, &str); 12] = [
    ("src/routes/mcp.rs", "proxy_request", "complete_mcp_step("),
    (
        "src/routes/mcp.rs",
        "handle_sse_stream",
        "complete_mcp_step(",
    ),
    (
        "src/routes/mcp.rs",
        "handle_system_server",
        "run_history::complete(",
    ),
    (
        "src/routes/a2a.rs",
        "outbound",
        "run_history::complete_a2a_delegated(",
    ),
    ("src/routes/a2a.rs", "outbound", "fail_a2a_step("),
    ("src/routes/a2a.rs", "inbound", "run_history::complete_a2a("),
    ("src/routes/a2a_v1.rs", "send_message", "ctx.complete_step("),
    (
        "src/routes/a2a_v1.rs",
        "send_streaming_message",
        "complete_streamed_step(",
    ),
    (
        "src/services/skill_orchestrator.rs",
        "run_and_settle",
        "complete_run_event(",
    ),
    (
        "src/services/skill_orchestrator.rs",
        "settle_unrun",
        "complete_run_event(",
    ), // The model call: at the request's end (a stream before its last
    // chunk, `CompletingBody`).
    (
        "src/middleware/run_end.rs",
        "finish_model_step",
        "step.complete(",
    ),
    // A host's tool call: in the later request that reports its outcome,
    // by its place in the run.
    (
        "enterprise/src/runtime_hooks/points.rs",
        "complete_reported_step",
        "run_history::complete_host_reported(",
    ),
];

/// The completions, each ending in the history's `complete` (a host's
/// report: in its completion by place, `complete_reported`).
const COMPLETERS: [(&str, &str, &str); 7] = [
    (
        "src/routes/mcp.rs",
        "complete_mcp_step",
        "run_history::complete(",
    ),
    (
        "src/routes/a2a.rs",
        "fail_a2a_step",
        "run_history::fail_delegated(",
    ),
    (
        "src/routes/a2a_v1.rs",
        "complete_streamed_step",
        "run_history::complete_a2a(",
    ),
    (
        "src/services/skill_orchestrator.rs",
        "complete_run_event",
        "run_history::complete(",
    ),
    (
        "src/services/system_server.rs",
        "handle_run_script",
        "complete_run_event(",
    ),
    (
        "src/services/run_controls.rs",
        "complete_model_step",
        "run_history::complete(",
    ),
    (
        "src/services/run_history.rs",
        "complete_host_reported",
        ".complete_reported(",
    ),
];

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

/// Production code: before the first test module, without comment lines.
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

/// `(path, production code)` of every source file of both editions.
/// Is `file` one this run has? A file of the Enterprise workspace is not, in
/// a Community tree alone (`tests/support/roots.rs`); what this guard holds
/// about it is held where the workspace is.
fn here(file: &str) -> bool {
    !file.starts_with("enterprise/") || roots::tree("enterprise").is_some()
}

fn sources() -> Vec<(String, String)> {
    let mut out = Vec::new();
    let community = roots::tree("community").expect("the Community tree");
    let mut roots_and_prefixes = vec![(community, String::new())];
    if let Some(e) = roots::tree("enterprise") {
        roots_and_prefixes.push((e, "enterprise/".to_string()));
    }
    for (root, prefix) in roots_and_prefixes {
        let mut files = Vec::new();
        rust_files(&root.join("src"), &mut files);
        files.sort();
        for f in files {
            let rel = f
                .strip_prefix(&root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            out.push((
                format!("{prefix}{rel}"),
                production(&fs::read_to_string(&f).unwrap()),
            ));
        }
    }
    out
}

/// Calls of `needle` in `code`, its definition not counted.
fn calls(code: &str, needle: &str) -> usize {
    let name = needle.trim_end_matches('(');
    let name = name.rsplit("::").next().unwrap_or(name);
    code.lines()
        .filter(|l| !l.contains(&format!("fn {name}(")) && !l.contains(&format!("fn {name}<")))
        .map(|l| l.matches(needle).count())
        .sum()
}

fn rule_1(sources: &[(String, String)]) -> Vec<String> {
    let mut out = Vec::new();
    for (file, code) in sources {
        let n = calls(code, CHECK);
        if n == 0 || file == GATE {
            continue;
        }
        match CHECK_RESIDUAL.iter().find(|(f, _, _)| f == file) {
            Some((_, expected, _)) if *expected == n => {}
            Some((_, expected, why)) => out.push(format!(
                "{file}: {n} call(s) of {CHECK}, {expected} listed ({why})"
            )),
            None => out.push(format!(
                "{file} judges a step's run controls itself ({CHECK}): ask action_gate::decide"
            )),
        }
    }
    for (file, expected, _) in CHECK_RESIDUAL {
        let n = sources
            .iter()
            .find(|(f, _)| f == file)
            .map_or(0, |(_, c)| calls(c, CHECK));
        if n != expected {
            out.push(format!("{file}: listed with {expected} call(s), found {n}"));
        }
    }
    let gate = sources.iter().find(|(f, _)| f == GATE).map(|(_, c)| c);
    if gate.is_none_or(|c| calls(c, CHECK) != 1) {
        out.push(format!("the gate's run step calls {CHECK} once"));
    }
    out
}

fn rule_2(sources: &[(String, String)]) -> Vec<String> {
    let mut out = Vec::new();
    for (needle, owner, why) in ONE_CALLER {
        for (file, code) in sources {
            if file != owner && calls(code, needle) > 0 {
                out.push(format!("{file} calls {needle}: only {owner} may ({why})"));
            }
        }
        let n = sources
            .iter()
            .find(|(f, _)| f == owner)
            .map_or(0, |(_, c)| calls(c, needle));
        if n == 0 {
            out.push(format!("{owner} never calls {needle} ({why})"));
        }
    }
    // The model's tool calls are judged in the response governance, and
    // there.
    let governance = sources
        .iter()
        .find(|(f, _)| f == "src/services/llm_preflight.rs")
        .and_then(|(_, code)| {
            fns::functions(code)
                .into_iter()
                .find(|(n, _)| n == "apply_response_governance")
        });
    match governance {
        Some((_, text)) if calls(&text, "judge_model_calls(") == 1 => {}
        Some(_) => out.push(
            "apply_response_governance does not judge the response's tool calls \
             (judge_model_calls( once)"
                .to_string(),
        ),
        None => out.push("llm_preflight::apply_response_governance is gone".to_string()),
    }
    // The model's tool calls are judged in the response governance only.
    for (file, code) in sources {
        for (name, text) in fns::functions(code) {
            if name != "judge_model_calls"
                && name != "apply_response_governance"
                && calls(&text, "judge_model_calls(") > 0
            {
                out.push(format!(
                    "{file}::{name} judges a model's tool calls outside apply_response_governance"
                ));
            }
        }
    }
    out
}

fn rule_3(sources: &[(String, String)]) -> Vec<String> {
    let mut out = Vec::new();
    for (file, function) in SURFACES.into_iter().filter(|(f, _)| here(f)) {
        let Some((_, code)) = sources.iter().find(|(f, _)| f == file) else {
            out.push(format!("{file} is gone"));
            continue;
        };
        let Some((_, text)) = fns::functions(code)
            .into_iter()
            .find(|(n, _)| n == function)
        else {
            out.push(format!("{file}::{function} is gone"));
            continue;
        };
        if calls(&text, DECIDE) != 1 {
            out.push(format!("{file}::{function} does not ask {DECIDE} once"));
        }
        if !text.contains(HANDED_ON) {
            out.push(format!(
                "{file}::{function} drops the dispatched step's event (`{HANDED_ON}`): its \
                 outcome would never complete it"
            ));
        }
    }
    for (file, function) in EVALUATION_ONLY.into_iter().filter(|(f, _)| here(f)) {
        let Some((_, code)) = sources.iter().find(|(f, _)| f == file) else {
            out.push(format!("{file} is gone"));
            continue;
        };
        let Some((_, text)) = fns::functions(code)
            .into_iter()
            .find(|(n, _)| n == function)
        else {
            out.push(format!("{file}::{function} is gone"));
            continue;
        };
        if SURFACES.contains(&(file, function)) {
            out.push(format!(
                "{file}::{function} is both a surface and evaluation-only"
            ));
        }
        if calls(&text, DECIDE) != 1 {
            out.push(format!("{file}::{function} does not ask {DECIDE} once"));
        }
        // Every effect it names is Evaluate (and it names one).
        let effects: Vec<&str> = text
            .match_indices("effect:")
            .map(|(at, _)| text[at + "effect:".len()..].trim_start())
            .collect();
        if effects.is_empty()
            || effects.iter().any(|e| {
                !e.trim_start_matches("action_gate::")
                    .trim_start_matches("crate::services::action_gate::")
                    .trim_start_matches("brutor_gateway_core::services::action_gate::")
                    .starts_with(EVALUATE)
            })
        {
            out.push(format!(
                "{file}::{function} is evaluation-only and asks the gate with an effect other \
                 than {EVALUATE}"
            ));
        }
        for write in EVALUATION_WRITES {
            if text.contains(write) {
                out.push(format!(
                    "{file}::{function} is evaluation-only and records or enqueues (`{write}`): \
                     ask with {EVALUATE} only, or make it a surface that hands its event on"
                ));
            }
        }
    }
    // The event reaches its outcome on the response path.
    for (file, function, needle) in COMPLETIONS
        .iter()
        .chain(COMPLETERS.iter())
        .filter(|(f, _, _)| here(f))
    {
        let text = sources
            .iter()
            .find(|(f, _)| f == file)
            .and_then(|(_, code)| {
                fns::functions(code)
                    .into_iter()
                    .find(|(n, _)| n == function)
            })
            .map(|(_, t)| t);
        match text {
            None => out.push(format!("{file}::{function} is gone")),
            Some(t) if calls(&t, needle) == 0 => out.push(format!(
                "{file}::{function} drops the dispatched step's event: it never calls {needle}"
            )),
            Some(_) => {}
        }
    }
    for (file, code) in sources {
        if file == GATE {
            continue;
        }
        for (name, text) in fns::functions(code) {
            let at = (file.as_str(), name.as_str());
            if calls(&text, DECIDE) > 0 && !SURFACES.contains(&at) && !EVALUATION_ONLY.contains(&at)
            {
                out.push(format!(
                    "{file}::{name} asks the gate and is not in SURFACES or EVALUATION_ONLY"
                ));
            }
        }
    }
    out
}

#[test]
fn only_the_gate_judges_a_steps_run_controls() {
    let v = rule_1(&sources());
    assert!(v.is_empty(), "{}", v.join("\n"));
}

#[test]
fn the_run_policy_machinery_has_one_caller_each() {
    let v = rule_2(&sources());
    assert!(v.is_empty(), "{}", v.join("\n"));
}

#[test]
fn every_surface_asks_the_gate_and_hands_its_event_on() {
    let v = rule_3(&sources());
    assert!(v.is_empty(), "{}", v.join("\n"));
}

/// Plant (a): a surface dispatching after `run_controls::check` without the
/// gate.
#[test]
fn plant_a_a_surface_checking_its_run_itself_fails() {
    let mut planted = sources();
    let skills = planted
        .iter_mut()
        .find(|(f, _)| f == "src/routes/skills.rs")
        .expect("the skills route");
    skills.1.push_str(
        "async fn dispatch_unjudged(state: &S) { \
         let _ = crate::services::run_controls::check(state, step).await; }\n",
    );
    assert!(
        rule_1(&planted)
            .iter()
            .any(|v| v.contains("src/routes/skills.rs judges a step's run controls itself")),
        "{:?}",
        rule_1(&planted)
    );
}

/// Plant (c): a surface whose dispatched step's event is dropped.
#[test]
fn plant_c_a_surface_dropping_its_event_fails() {
    let mut planted = sources();
    let a2a = planted
        .iter_mut()
        .find(|(f, _)| f == "src/routes/a2a.rs")
        .expect("the A2A route");
    let before = a2a.1.clone();
    a2a.1 = a2a.1.replacen("event: proceed.event,", "event: None,", 1);
    assert_ne!(a2a.1, before, "the plant applies");
    assert!(
        rule_3(&planted)
            .iter()
            .any(|v| v.contains("drops the dispatched step's event")),
        "{:?}",
        rule_3(&planted)
    );
}

/// Plant (b): a response governance that no longer judges the model's tool
/// calls against the run policies.
#[test]
fn plant_b_a_response_governance_without_the_run_policies_fails() {
    let mut planted = sources();
    let preflight = planted
        .iter_mut()
        .find(|(f, _)| f == "src/services/llm_preflight.rs")
        .expect("the LLM preflight");
    let before = preflight.1.clone();
    preflight.1 = preflight.1.replacen(
        "run_policy::judge_model_calls(",
        "run_policy::judge_nothing(",
        1,
    );
    assert_ne!(preflight.1, before, "the plant applies");
    assert!(
        rule_2(&planted)
            .iter()
            .any(|v| v.contains("does not judge the response's tool calls")),
        "{:?}",
        rule_2(&planted)
    );
}

/// Plant (c) on the response side: a response path that never completes the
/// step's event (the MCP success path, the A2A reply, the model call's end).
#[test]
fn plant_c_a_response_path_dropping_its_event_fails() {
    for (file, from, function) in [
        (
            "src/routes/mcp.rs",
            "McpAnswer::Body {\n                    relayed: &resp_body,",
            "proxy_request",
        ),
        (
            "src/routes/a2a.rs",
            "crate::services::run_history::complete_a2a_delegated(\n        &state,\n        dispatched.event.take(),\n        dispatched.delegate.as_mut().map(|d| (d, reported)),",
            "outbound",
        ),
        (
            "src/middleware/run_end.rs",
            "step.complete(answered).await",
            "finish_model_step",
        ),
    ] {
        let mut planted = sources();
        let f = planted
            .iter_mut()
            .find(|(f, _)| f == file)
            .expect("the surface");
        let before = f.1.clone();
        // Every completion of the function goes.
        let (name, body) = fns::functions(&before)
            .into_iter()
            .find(|(n, _)| n == function)
            .expect("the function");
        assert!(body.contains(from), "{file}::{name}: the plant applies");
        let needle = COMPLETIONS
            .iter()
            .find(|(f2, n, _)| f2 == &file && n == &function)
            .map(|(_, _, c)| *c)
            .unwrap();
        f.1 = before.replace(&body, &body.replace(needle, "drop_unanswered("));
        assert!(
            rule_3(&planted).iter().any(|v| v.contains(&format!(
                "{file}::{function} drops the dispatched step's event"
            ))),
            "{:?}",
            rule_3(&planted)
        );
    }
}

/// A second caller of the engine's judgement, and an admission outside the
/// gate.
#[test]
fn a_second_caller_of_the_machinery_fails() {
    let mut planted = sources();
    planted.push((
        "src/routes/vmcp.rs".to_string(),
        "fn f() { crate::services::run_policy::judge_step_with(&ctx, &c, &h, &p, s); \
         crate::services::run_controls::admit_step(state, checked, &step); }\n"
            .to_string(),
    ));
    let v = rule_2(&planted);
    assert!(
        v.iter().any(|v| v.contains("run_policy::judge_step_with")),
        "{v:?}"
    );
    assert!(
        v.iter().any(|v| v.contains("run_controls::admit_step")),
        "{v:?}"
    );
}

/// An evaluation-only surface is no escape hatch: one that records the step,
/// hands an event on, enqueues a write, or asks with Enforce, fails.
#[test]
fn plant_d_an_evaluation_only_surface_that_writes_fails() {
    let (file, function) = EVALUATION_ONLY[0];
    if !here(file) {
        return;
    }
    let base = sources();
    let (_, code) = base.iter().find(|(f, _)| f == file).expect("the surface");
    let (_, body) = fns::functions(code)
        .into_iter()
        .find(|(n, _)| n == function)
        .expect("the function");
    assert!(
        body.contains("effect: GateEffect::Evaluate,"),
        "the plant applies"
    );
    let plants: [(&str, String, &str); 5] = [
        (
            "records the step",
            body.replacen(
                "    Ok(evaluation)\n",
                "    run_controls::record_stopped(&ctx, &record).await;\n    Ok(evaluation)\n",
                1,
            ),
            "records or enqueues (`run_controls::`)",
        ),
        (
            "completes a step in the history",
            body.replacen(
                "    Ok(evaluation)\n",
                "    run_history::complete(&state, event, outcome).await;\n    Ok(evaluation)\n",
                1,
            ),
            "records or enqueues (`run_history::`)",
        ),
        (
            "enqueues a write",
            body.replacen(
                "    Ok(evaluation)\n",
                "    ask.shared.background_writer.enqueue(row);\n    Ok(evaluation)\n",
                1,
            ),
            "records or enqueues (`background_writer`)",
        ),
        (
            "asks with Enforce",
            body.replacen(
                "effect: GateEffect::Evaluate,",
                "effect: GateEffect::Enforce,",
                1,
            ),
            "asks the gate with an effect other than",
        ),
        (
            "asks with an effect it decides at run time",
            body.replacen("effect: GateEffect::Evaluate,", "effect: chosen,", 1),
            "asks the gate with an effect other than",
        ),
    ];
    for (what, planted_body, expected) in plants {
        assert_ne!(planted_body, body, "{what}: the plant applies");
        let mut planted = base.clone();
        let f = planted.iter_mut().find(|(f, _)| f == file).unwrap();
        f.1 = f.1.replace(&body, &planted_body);
        let v = rule_3(&planted);
        assert!(
            v.iter()
                .any(|v| v.contains(&format!("{file}::{function}")) && v.contains(expected)),
            "{what}: {v:?}"
        );
    }
    // A second caller asking with Evaluate is not evaluation-only by saying
    // so: it must be listed.
    let mut planted = base.clone();
    planted.push((
        "enterprise/src/routes/runtime_hooks.rs".to_string(),
        "async fn peek() { action_gate::decide(GateInput { effect: GateEffect::Evaluate }).await; }\n"
            .to_string(),
    ));
    assert!(
        rule_3(&planted).iter().any(|v| v
            .contains("enterprise/src/routes/runtime_hooks.rs::peek asks the gate and is not in")),
        "{:?}",
        rule_3(&planted)
    );
}
