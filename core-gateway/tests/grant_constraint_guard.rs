// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Every grant check states the request's delegation depth, the counters
//! a grant's `rate` is judged against, and the target's risk classes.
//!
//! An agent grant's `max_delegation_depth` is enforced against the depth the
//! caller of `agent_authz::decide_for_agent` / `decide_for_agent_with` /
//! `decide_for_agent_targets` / `AgentGate::decide_target` passes, and its
//! `rate` against the counter store it passes. Every surface
//! once passed no depth, so the cap applied nowhere, and the skill surface
//! passed no store, so a skill grant's rate applied to nothing. Both were
//! silent: the grant was allowed, the row looked right.
//!
//! The depth is a plain number now (no surface lacks one); this guard holds
//! WHICH number, which counters and which risk classes each production call
//! passes, so a new call, or one that passes a literal, has to be added here
//! with its reason. The replay once passed no risk classes, so a grant's
//! `deny_tool_risk` was never re-decided: an `mcp_tool` check passes the
//! tool's risk classes, never an empty literal.
//!
//! A replay is not a call site any more: it re-decides a recorded step under
//! the contract it names with `agent_authz::judge_recorded`, which takes the
//! depth, the risk classes and the rate count from the step's record and
//! nothing else, and `tests/replay_guard.rs` forbids replay code to call the
//! live decision at all (`decide_for_agent_with` refuses a recorded step).
#[path = "support/roots.rs"]
mod roots;

use std::fs;
use std::path::{Path, PathBuf};

/// `(call, index of the action type, of the depth, of the counters, of the
/// risk classes)`: the free functions take them 4th, 7th, 8th and 9th; a
/// loaded gate's `decide_target(target, rg_decision, depth, counters,
/// tool_risk)` names no action type (the gate holds it) and takes the others
/// 3rd, 4th and 5th.
const CALLS: [(&str, Option<usize>, usize, usize, usize); 4] = [
    ("decide_for_agent(", Some(3), 6, 7, 8),
    ("decide_for_agent_with(", Some(3), 6, 7, 8),
    ("decide_for_agent_targets(", Some(3), 6, 7, 8),
    ("decide_target(", None, 2, 3, 4),
];

/// `(file, enclosing function, depth expression, counters expression,
/// risk-classes expression, why the counters are not the gateway's live
/// counters, where they are not)`.
type Site = (
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    Option<&'static str>,
);
/// `SITES` as this tree holds them: the sites of `enterprise/` only where that
/// tree is (a Community tree alone has no file for them to be in).
fn sites() -> Vec<Site> {
    let enterprise = roots::tree("enterprise").is_some();
    SITES
        .iter()
        .filter(|site| enterprise || !site.0.starts_with("enterprise/"))
        .copied()
        .collect()
}

const SITES: [Site; 7] = [
    (
        "src/services/agent_authz.rs",
        "decide_for_agent",
        "request_depth",
        "counters",
        "tool_risk",
        Some("forwards its caller's counters; every caller is listed here"),
    ),
    (
        "src/services/agent_authz.rs",
        "decide_for_agent_with",
        "request_depth",
        "counters",
        "tool_risk",
        Some("forwards its caller's counters; every caller is listed here"),
    ),
    (
        "src/services/agent_authz.rs",
        "decide_for_agent_targets",
        "request_depth",
        "counters",
        "tool_risk",
        Some("forwards its caller's counters; every caller is listed here"),
    ),
    (
        "src/services/agent_authz.rs",
        "would_serve",
        "request_depth",
        "Counters::Preview",
        "tool_risk",
        Some(
            "a listing shows what a call would be served; showing a target admits no call, so it \
             consumes none of a grant's rate",
        ),
    ),
    (
        "src/services/llm_preflight.rs",
        "callable_models",
        "depth",
        "crate::services::agent_authz::Counters::Preview",
        "&crate::services::agent_authz::ToolRisk::NotATool",
        Some(
            "the model list names the models the agent may call; listing them admits no call, \
             so it consumes none of a grant's rate",
        ),
    ),
    (
        "enterprise/src/runtime_hooks/points.rs",
        "pre_model_call",
        "depth",
        "Counters::Preview",
        "&ToolRisk::NotATool",
        Some(
            "a model call a host makes itself: the gateway carries no call to count against \
             the grant's rate, so the grant is judged as a preview; the run's depth",
        ),
    ),
    (
        "src/services/action_gate.rs",
        "autonomy_and_grants_step",
        "depth",
        "counters(input)",
        "grant.tool_risk",
        Some(
            "every MCP, skill, A2A and model call's grants, in the action gate: the gateway's \
             live counters with the request's approvals for a call (Pass::Execute, \
             `a_model_calls_grant_is_the_gates_with_the_requests_approvals`), none for the \
             preview of a skill's gates for the surface in front of it (Pass::Preview, \
             `skill_gate_passes`)",
        ),
    ),
];

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in fs::read_dir(dir).unwrap().flatten() {
        let p = e.path();
        if p.is_dir() {
            rust_files(&p, out);
        } else if p.extension().and_then(|s| s.to_str()) == Some("rs") {
            out.push(p);
        }
    }
}

/// The source with its `#[cfg(test)] mod … { … }` blocks blanked (kept as
/// empty lines, so line numbers hold) and its line comments removed.
fn production(src: &str) -> String {
    let lines: Vec<&str> = src.lines().collect();
    let mut out = Vec::with_capacity(lines.len());
    let mut i = 0;
    while i < lines.len() {
        let is_test_mod = lines[i].trim() == "#[cfg(test)]"
            && lines
                .get(i + 1)
                .is_some_and(|n| n.trim_start().starts_with("mod ") && n.contains('{'));
        if is_test_mod {
            let mut depth = 0i64;
            let mut j = i + 1;
            out.push("");
            loop {
                depth += lines[j].matches('{').count() as i64;
                depth -= lines[j].matches('}').count() as i64;
                out.push("");
                j += 1;
                if depth <= 0 || j >= lines.len() {
                    break;
                }
            }
            i = j;
            continue;
        }
        let l = lines[i];
        let code = match l.find("//") {
            Some(p) if !l[..p].contains('"') => &l[..p],
            _ => l,
        };
        out.push(code);
        i += 1;
    }
    out.join("\n")
}

/// The arguments of the call whose `(` is at `open`, split at top-level
/// commas, whitespace-normalised.
fn arguments(src: &str, open: usize) -> Vec<String> {
    let bytes = src.as_bytes();
    let (mut depth, mut start, mut args) = (0i32, open + 1, Vec::new());
    let mut i = open;
    while i < bytes.len() {
        match bytes[i] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => {
                depth -= 1;
                if depth == 0 {
                    args.push(&src[start..i]);
                    break;
                }
            }
            b',' if depth == 1 => {
                args.push(&src[start..i]);
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    args.into_iter()
        .map(|a| a.split_whitespace().collect::<String>().replace(",)", ")"))
        .filter(|a| !a.is_empty())
        .collect()
}

/// The function a byte offset is inside: the last `fn name` before it.
fn enclosing_fn(src: &str, at: usize) -> String {
    let before = &src[..at];
    let mut best = String::new();
    let mut from = 0;
    while let Some(p) = before[from..].find("fn ") {
        let idx = from + p;
        let boundary = idx == 0 || !before.as_bytes()[idx - 1].is_ascii_alphanumeric();
        if boundary {
            let name: String = before[idx + 3..]
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            if !name.is_empty() {
                best = name;
            }
        }
        from = idx + 3;
    }
    best
}

/// One grant check found in a source.
struct Check {
    func: String,
    action: String,
    depth: String,
    usage: String,
    risk: String,
    line: usize,
}

/// Every call of a grant check in `src`.
fn grant_checks(src: &str) -> Vec<Check> {
    let src = production(src);
    let mut out = Vec::new();
    for (call, action_arg, depth_arg, usage_arg, risk_arg) in CALLS {
        let mut from = 0;
        while let Some(p) = src[from..].find(call) {
            let idx = from + p;
            from = idx + call.len();
            let prev = src[..idx].trim_end();
            // The definition, and a longer name ending in this one.
            if prev.ends_with("fn")
                || idx > 0 && src.as_bytes()[idx - 1].is_ascii_alphanumeric()
                || idx > 0 && src.as_bytes()[idx - 1] == b'_'
            {
                continue;
            }
            let args = arguments(&src, idx + call.len() - 1);
            let get = |n: usize| args.get(n).cloned().unwrap_or_default();
            let line = src[..idx].matches('\n').count() + 1;
            out.push(Check {
                func: enclosing_fn(&src, idx),
                action: action_arg.map(get).unwrap_or_default(),
                depth: get(depth_arg),
                usage: get(usage_arg),
                risk: get(risk_arg),
                line,
            });
        }
    }
    out
}

/// What is wrong with the calls in `files` (`(path, source)`), measured
/// against [`SITES`].
fn problems(files: &[(String, String)]) -> Vec<String> {
    let mut found: Vec<(String, Check)> = Vec::new();
    for (path, src) in files {
        for check in grant_checks(src) {
            found.push((path.clone(), check));
        }
    }
    let norm = |s: &str| s.split_whitespace().collect::<String>();
    let mut out = Vec::new();
    for (path, c) in &found {
        let (func, depth, usage, risk, line) = (&c.func, &c.depth, &c.usage, &c.risk, c.line);
        if c.action == "\"mcp_tool\""
            && (risk == "&[]" || risk.contains("NotATool") || risk.contains("Classes("))
        {
            out.push(format!(
                "{path}:{line} ({func}): an mcp_tool check passes no risk classes, so a grant's \
                 deny_tool_risk is never decided"
            ));
        }
        let listed = sites()
            .into_iter()
            .find(|(f, n, ..)| *f == path && n == func);
        match listed {
            None => out.push(format!(
                "{path}:{line} ({func}): a grant check this guard does not list; add it to SITES \
                 with the depth it passes, the counters its rate is judged on and the risk \
                 classes"
            )),
            Some((_, _, want_depth, want_usage, want_risk, why)) => {
                let (want_depth, want_usage, want_risk) =
                    (norm(want_depth), norm(want_usage), norm(want_risk));
                if *depth != want_depth {
                    out.push(format!(
                        "{path}:{line} ({func}): passes `{depth}` as the request's delegation \
                         depth, expected `{want_depth}`: a grant's max_delegation_depth is \
                         enforced against it"
                    ));
                }
                if depth.parse::<u64>().is_ok() || depth == "None" {
                    out.push(format!(
                        "{path}:{line} ({func}): a literal depth `{depth}` is not the request's"
                    ));
                }
                if *usage != want_usage {
                    out.push(format!(
                        "{path}:{line} ({func}): passes `{usage}` as the rate's counters, \
                         expected `{want_usage}`"
                    ));
                }
                if !usage.contains("Counters::Live(") && why.is_none() {
                    out.push(format!(
                        "{path}:{line} ({func}): passes no live counters, so a grant's rate is \
                         skipped"
                    ));
                }
                if *risk != want_risk {
                    out.push(format!(
                        "{path}:{line} ({func}): passes `{risk}` as the target's risk classes, \
                         expected `{want_risk}`: a grant's deny_tool_risk is decided on them"
                    ));
                }
            }
        }
    }
    for (file, func, ..) in sites() {
        let n = found
            .iter()
            .filter(|(p, c)| p == file && c.func == func)
            .count();
        if n != 1 {
            out.push(format!(
                "{file} ({func}): {n} grant checks where SITES lists one"
            ));
        }
    }
    out
}

fn sources() -> Vec<(String, String)> {
    let community = roots::tree("community").expect("the Community root");
    let mut files = Vec::new();
    rust_files(&community.join("src"), &mut files);
    let mut out: Vec<(String, String)> = files
        .iter()
        .map(|f| {
            let rel = f
                .strip_prefix(&community)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            (rel, fs::read_to_string(f).unwrap())
        })
        .collect();
    if let Some(enterprise) = roots::tree("enterprise") {
        let mut ent = Vec::new();
        rust_files(&enterprise.join("src"), &mut ent);
        for f in ent {
            let rel = format!(
                "enterprise/{}",
                f.strip_prefix(&enterprise)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/")
            );
            out.push((rel, fs::read_to_string(&f).unwrap()));
        }
    }
    out
}

#[test]
fn every_grant_check_passes_the_depth_and_the_counters() {
    let problems = problems(&sources());
    assert!(
        problems.is_empty(),
        "grant checks that do not state the request's depth, the rate's counters or the \
         target's risk classes:\n{}",
        problems.join("\n")
    );
}

/// The skill surface decides its grants for two passes: the execution, which
/// admits a grant's rate, and the preview a surface in front of the skill
/// takes of its gates, which admits nothing. Each `gate_execution` call
/// states which it is, and only `execute_skill` is the execution.
#[test]
fn skill_gate_passes() {
    let path = "src/services/skill_orchestrator.rs";
    let src = sources()
        .into_iter()
        .find(|(p, _)| p == path)
        .map(|(_, s)| production(&s))
        .expect("the skill orchestrator");
    let mut seen = Vec::new();
    let mut from = 0;
    while let Some(p) = src[from..].find("gate_execution(") {
        let idx = from + p;
        from = idx + 1;
        if src[..idx].trim_end().ends_with("fn") {
            continue;
        }
        let args = arguments(&src, idx + "gate_execution".len());
        let pass = args
            .iter()
            .find_map(|a| a.find("Pass::").map(|at| a[at..].to_string()))
            .unwrap_or_default();
        seen.push((enclosing_fn(&src, idx), pass));
    }
    seen.sort();
    assert_eq!(
        seen,
        vec![
            ("execute_skill".to_string(), "Pass::Execute".to_string()),
            ("skill_hold".to_string(), "Pass::Preview".to_string()),
        ],
        "{path}: the execution admits the rate and the preview does not"
    );
    // The gate picks the counters from the effect and the pass: an enforced
    // execution's are the gateway's (made only with the proof of
    // enforcement), an enforced preview's none, an evaluation's a peek.
    let gate = sources()
        .into_iter()
        .find(|(p, _)| p == "src/services/action_gate.rs")
        .map(|(_, s)| production(&s).split_whitespace().collect::<String>())
        .expect("the action gate");
    assert!(
        gate.contains("(Some(proof),Pass::Execute)=>live_counters(input,proof)")
            && gate.contains("(Some(_),Pass::Preview)=>agent_authz::Counters::Preview")
            && gate.contains("(None,_)=>agent_authz::Counters::Peek(&input.state.usage_state)")
            && gate.contains(
                "_:Enforcing)->agent_authz::Counters<'a>{agent_authz::Counters::Live(&input.state.usage_state,Some(input.approvals))"
            ),
        "src/services/action_gate.rs: `counters` gives the execution the gateway's counters"
    );
}

/// The shapes that shipped: no depth at all, and no counters on skills.
#[test]
fn the_rule_catches_the_shapes_that_shipped() {
    let shipped_mcp = r#"
async fn autonomy_and_grants_step() {
    match decide_for_agent(
        &state.db,
        &tenant_id,
        &agent_id,
        "mcp_tool",
        &cap_name,
        None,
        None,
        Some(&state.usage_state),
        &tool_risk,
    )
    .await
    {}
}
"#;
    let a_literal = r#"
async fn enforce_actor_planes() {
    // decide_for_agent_with( in a comment is not a call
    match decide_for_agent_with(&state.db, t, &a, "llm_call", &m, None, 0, Some(&state.usage_state), &[], grant).await {}
}
"#;
    // The replay as it once shipped: no risk classes, the rate not judged,
    // and the live configuration deciding. No replay call is listed now.
    let shipped_replay = r#"
pub async fn evaluate_action(db: &PgPool) {
    let tool_risk: Vec<String> = Vec::new();
    let outcome = crate::services::agent_authz::decide_for_agent(
        db, tenant_id, agent_id, step.action_type(), &step.target(), None, step.depth(), None,
        &tool_risk,
    ).await?;
}
"#;
    let mcp_without_risk = r#"
fn another_tool_gate() { decide_for_agent(p, t, a, "mcp_tool", c, None, d, Counters::Live(&s, &q), &[]); }
"#;
    let mcp_as_no_tool = r#"
fn a_third_tool_gate() { decide_for_agent(p, t, a, "mcp_tool", c, None, d, Counters::Live(&s, None), &ToolRisk::NotATool); }
"#;
    let unlisted = r#"
fn somewhere_new() { decide_for_agent(p, t, a, "a2a_call", c, None, run.depth, None, &[]); }
fn listing_new() { decide_for_agent_targets(p, t, a, "llm_call", &n, None, 0, Counters::Preview, &r, g); }
fn gate_new() { gate.decide_target(&n, None, depth, Counters::Preview, &risk); }
"#;
    let tests_only = r#"
#[cfg(test)]
mod tests {
    fn t() { decide_for_agent(p, t, a, "a2a_call", c, None, 0, None, &[]); }
}
"#;
    let p = problems(&[
        ("src/services/action_gate.rs".into(), shipped_mcp.into()),
        ("src/services/llm_preflight.rs".into(), a_literal.into()),
        ("src/services/new.rs".into(), unlisted.into()),
        (
            "src/services/replay/executor.rs".into(),
            shipped_replay.into(),
        ),
        ("src/services/other.rs".into(), mcp_without_risk.into()),
        ("src/services/third.rs".into(), mcp_as_no_tool.into()),
        ("src/services/agent_authz.rs".into(), tests_only.into()),
    ]);
    let has = |needle: &str| p.iter().any(|m| m.contains(needle));
    assert!(
        has(
            "src/services/action_gate.rs:3 (autonomy_and_grants_step): passes `None` as the \
             request's delegation depth"
        ),
        "{p:#?}"
    );
    assert!(
        has("(autonomy_and_grants_step): a literal depth `None`"),
        "{p:#?}"
    );
    assert!(
        has("(autonomy_and_grants_step): passes `Some(&state.usage_state)` as the rate's counters"),
        "{p:#?}"
    );
    // The preflight decides no grant of its own: the gate does.
    assert!(
        has(
            "src/services/llm_preflight.rs:4 (enforce_actor_planes): a grant check this guard \
             does not list"
        ),
        "{p:#?}"
    );
    assert!(
        has("src/services/new.rs:2 (somewhere_new): a grant check this guard does not list"),
        "{p:#?}"
    );
    assert!(
        has("src/services/new.rs:3 (listing_new): a grant check this guard does not list"),
        "{p:#?}"
    );
    assert!(
        has("src/services/new.rs:4 (gate_new): a grant check this guard does not list"),
        "{p:#?}"
    );
    // A test module's call is not a production call: the A2A row is missing.
    assert!(
        has("src/services/agent_authz.rs (would_serve): 0 grant checks"),
        "{p:#?}"
    );
    assert!(
        has(
            "src/services/replay/executor.rs:4 (evaluate_action): a grant check this guard does \
             not list"
        ),
        "{p:#?}"
    );
    assert!(
        has(
            "src/services/other.rs:2 (another_tool_gate): an mcp_tool check passes no risk \
             classes"
        ),
        "{p:#?}"
    );
    assert!(
        has(
            "src/services/third.rs:2 (a_third_tool_gate): an mcp_tool check passes no risk classes"
        ),
        "{p:#?}"
    );
    assert!(!has("comment"), "{p:#?}");
}

/// What is wrong with how a model call's `llm_call` grant is decided.
///
/// The grant is decided where every surface's is, in the action gate's
/// grants step (the `SITES` row of `autonomy_and_grants_step`). The model
/// call's question (`LlmAsk::input`) hands the gate the grant (`llm_call`,
/// on the model, a model being no tool) and the request's approvals; the
/// gate decides every live grant with those approvals. A model call's rate
/// decided with no approvals counted the approved retry of a held call a
/// second time, and a grant that asked for a person could only refuse.
fn model_grant_problems(preflight: &str, gate: &str, others: &[(String, String)]) -> Vec<String> {
    let flat = |s: &str| production(s).split_whitespace().collect::<String>();
    let (preflight, gate) = (flat(preflight), flat(gate));
    let mut out = Vec::new();
    let ask = preflight
        .find("fninput<'a>(&'aself,at:LlmAt<'a>)")
        .map(|at| &preflight[at..])
        .and_then(|rest| rest.find("pass:Pass::Execute").map(|end| &rest[..end]));
    match ask {
        None => out.push("src/services/llm_preflight.rs: `LlmAsk::input` is gone".to_string()),
        Some(ask) => {
            for (needle, why) in [
                (
                    "grant:Some(GrantAsk{action_type:\"llm_call\",target:&self.grant_target,",
                    "hands the gate no `llm_call` grant on the model",
                ),
                (
                    "tool_risk:&crate::services::agent_authz::ToolRisk::NotATool",
                    "states no risk of a model (it is no tool)",
                ),
                ("access:Access::Model{", "is no model call's question"),
                (
                    "approvals:&self.approvals",
                    "hands the gate no request approvals",
                ),
            ] {
                if !ask.contains(needle) {
                    out.push(format!(
                        "src/services/llm_preflight.rs: `LlmAsk::input` {why}"
                    ));
                }
            }
        }
    }
    if !gate.contains(
        "_:Enforcing)->agent_authz::Counters<'a>{agent_authz::Counters::Live(&input.state.usage_state,Some(input.approvals))",
    ) {
        out.push(
            "src/services/action_gate.rs: the live counters are made without the request's \
             approvals"
                .to_string(),
        );
    }
    for (path, src) in others
        .iter()
        .filter(|(p, _)| p != "src/services/agent_authz.rs")
    {
        let code = flat(src);
        let mut from = 0;
        while let Some(at) = code[from..].find("Counters::Live(") {
            let call = &code[from + at..];
            from += at + 1;
            let args = call.split_once(')').map_or(call, |(a, _)| a);
            if args.ends_with(",None") {
                out.push(format!(
                    "{path}: a grant is decided live with no request approvals: `{args})`"
                ));
            }
        }
    }
    out
}

#[test]
fn a_model_calls_grant_is_the_gates_with_the_requests_approvals() {
    let all = sources();
    let get = |want: &str| {
        all.iter()
            .find(|(p, _)| p == want)
            .map(|(_, s)| s.clone())
            .unwrap_or_else(|| panic!("{want}"))
    };
    let problems = model_grant_problems(
        &get("src/services/llm_preflight.rs"),
        &get("src/services/action_gate.rs"),
        &all,
    );
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

/// The shapes this rule exists for: the model call's own counters with no
/// approvals, and a question that hands the gate no grant.
#[test]
fn the_model_grant_rule_catches_its_shapes() {
    let all = sources();
    let get = |want: &str| {
        all.iter()
            .find(|(p, _)| p == want)
            .map(|(_, s)| s.clone())
            .expect(want)
    };
    let (preflight, gate) = (
        get("src/services/llm_preflight.rs"),
        get("src/services/action_gate.rs"),
    );
    let own_counters = format!(
        "{gate}\nfn model_live_counters<'a>(input: &GateInput<'a>, _: Enforcing) -> agent_authz::Counters<'a> {{\n    agent_authz::Counters::Live(&input.state.usage_state, None)\n}}\n"
    );
    let p = model_grant_problems(
        &preflight,
        &own_counters,
        &[("src/services/action_gate.rs".into(), own_counters.clone())],
    );
    assert!(
        p.iter()
            .any(|m| m.contains("decided live with no request approvals")),
        "{p:#?}"
    );
    let no_grant = preflight.replacen("action_type: \"llm_call\"", "action_type: \"llm\"", 1);
    let p = model_grant_problems(&no_grant, &gate, &[]);
    assert!(
        p.iter()
            .any(|m| m.contains("hands the gate no `llm_call` grant")),
        "{p:#?}"
    );
    let no_approvals = preflight.replacen("approvals: &self.approvals", "approvals: &none", 1);
    let p = model_grant_problems(&no_approvals, &gate, &[]);
    assert!(
        p.iter()
            .any(|m| m.contains("hands the gate no request approvals")),
        "{p:#?}"
    );
}
