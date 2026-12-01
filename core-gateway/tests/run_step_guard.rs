// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Guard: every governed surface states whether its step counts against the
//! run's action ceiling, and the statement is the one written down here.
//!
//! The bug class: a new surface lets a run do work that is not a model call
//! (a tool, a skill, a hop to another agent) and the run's action ceiling
//! (`max_actions_per_run`) never hears of it, so a run that only ever uses
//! that surface has no ceiling at all. Or the opposite: one request passes
//! two surfaces and is counted twice.
//!
//! A surface asks "may this run take another step" through
//! `run_controls::check`, which takes the step's `StepKind`; a skill
//! execution is started through `skill_orchestrator::execute_skill`, which
//! takes one too. So the compiler already refuses a call that does not say.
//! This guard pins WHAT each call says: every production call of either
//! function, in both editions, must be in `LISTED` with the kind it passes
//! and why. A new call site fails until it is listed, and a listed site that
//! changes its answer fails until the list (and its reason) changes with it.
//!
//! A site that admits an action must also end the admission where its step
//! is dispatched (`StepAdmitted::commit`, `into_hold`), or the unit is given
//! back when the request ends and the step is never counted.
//!
//! Every run step also states what it costs (`run_controls::Step::price`,
//! a `tool_pricing::StepPrice`): the price its call resolves on the surface
//! that prices it, the platform's declared free price for Brutor's own tools,
//! or not priceable (a model call). `LISTED` pins the statement of each site
//! beside its kind, so a priceable call passing `NotPriceable` (it would
//! never be charged, and never refused for a missing price) fails here, and
//! `the_priceable_capabilities_are_priced` pins that every MCP capability
//! call that is priceable resolves a price kind.
//!
//! Behaviour is pinned by `tests/integration/run_actions.rs` and
//! `tests/integration/tool_prices.rs`.
#[path = "support/roots.rs"]
mod roots;

use std::fs;
use std::path::{Path, PathBuf};

const CHECK: &str = "run_controls::check(";
const EXECUTE: &str = "skill_orchestrator::execute_skill(";
const DECIDE: &str = "action_gate::decide(";

type Step = (
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    usize,
    &'static str,
);

/// `(file, call, the StepKind it passes, the price it states, how many such
/// calls, why)`.
///
/// `caller's` is the one call that passes on what its own caller stated
/// (`execute_skill`'s `step` argument, and the action gate's run step,
/// which passes on what the surface that asked the gate stated, its price
/// too). Prices: `capability` (the MCP capability's resolved price,
/// `tool_pricing::capability_step_price`), `free` (declared free by the
/// platform), `task` (the card's task price on a task-creating request,
/// `a2a_governance::TaskPrice::step_price`), `skill` (the skill's price per
/// invocation), `NotPriceable`; `-` for `execute_skill`, which states no
/// price (the orchestrator's own run step does).
const LISTED: [Step; 12] = [
    (
        "src/services/llm_preflight.rs",
        DECIDE,
        "ModelCall",
        "NotPriceable",
        1,
        "every model surface (chat, responses, messages, embeddings, media, batch), through the \
         action gate: counted by the model-call, token and cost terms in the call's own \
         admission, never as an action; a model call carries its own model cost",
    ),
    (
        "src/services/action_gate.rs",
        CHECK,
        "caller's",
        "caller's",
        1,
        "the action gate's run step passes on what the surface that asked the gate stated; \
         the surface ends the admission at dispatch",
    ),
    (
        "src/routes/mcp.rs",
        DECIDE,
        "Action",
        "capability",
        1,
        "an MCP capability call to an external server: one action, at the price its server \
         declares for the tool call, resource read or prompt get",
    ),
    (
        "src/routes/mcp.rs",
        DECIDE,
        "Action",
        "free",
        1,
        "a system server's tool call: one action, declared free by the platform",
    ),
    (
        "src/routes/a2a.rs",
        DECIDE,
        "Action",
        "task",
        2,
        "an outbound hop to a remote agent, and an inbound task: each is one action, at the \
         card's task price when the request creates a task",
    ),
    (
        "enterprise/src/runtime_hooks/points.rs",
        DECIDE,
        "Action",
        "NotPriceable",
        2,
        "a host's tool call the Decision API enforces (pre_tool_call): one action of the run, \
         booked under the extension surface runtime_hooks; its evaluation in observe \
         (pre_tool_call_observed) asks the same question and books nothing",
    ),
    (
        "src/routes/a2a_v1.rs",
        DECIDE,
        "Action",
        "task",
        1,
        "a message to an agent (the verbs that do work): one action, at the card's task price \
         when it creates a task",
    ),
    (
        "src/services/skill_orchestrator.rs",
        DECIDE,
        "caller's",
        "skill",
        1,
        "a skill execution is an action of its own or part of the request that started it; \
         whoever calls execute_skill says which; one invocation at the skill's price",
    ),
    (
        "src/routes/skills.rs",
        EXECUTE,
        "Action",
        "-",
        1,
        "the skill route received the request: the execution is the action",
    ),
    (
        "src/services/system_server.rs",
        EXECUTE,
        "PartOfAction",
        "-",
        1,
        "the MCP route admitted the tool call that runs the script",
    ),
    (
        "src/routes/a2a.rs",
        EXECUTE,
        "PartOfAction",
        "-",
        1,
        "the inbound route admitted the task whose handler is the skill",
    ),
    (
        "src/routes/a2a_v1.rs",
        EXECUTE,
        "PartOfAction",
        "-",
        1,
        "the message was admitted when the request was resolved",
    ),
];

/// What ends an admitted action at dispatch.
const DISPATCHED: [&str; 4] = [
    ".commit().await",
    ".into_hold()",
    ".split()",
    "step_dispatched().await",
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

/// Production code only: everything before the file's test module, without
/// comment lines.
fn production(src: &str) -> String {
    let mut out = String::new();
    let lines: Vec<&str> = src.lines().collect();
    for (i, line) in lines.iter().enumerate() {
        if line.starts_with("#[cfg(test)]")
            && lines
                .get(i + 1)
                .is_some_and(|next| next.trim_start().starts_with("mod "))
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

/// The `StepKind` each call of `call` in `code` passes: the variant it
/// names, `caller's` when it passes a `step` it was given, `unstated`
/// otherwise.
fn kinds(code: &str, call: &str) -> Vec<String> {
    statements(code, call).into_iter().map(|(k, _)| k).collect()
}

/// The price a run step's arguments state (the module's vocabulary).
fn price_statement(args: &str, call: &str) -> String {
    if call == EXECUTE {
        return "-".to_string();
    }
    let Some(at) = args.find("price:") else {
        return "unstated".to_string();
    };
    // The member's expression: up to the next member at the same depth.
    let expr = &args[at + "price:".len()..];
    let mut depth = 0i32;
    let mut end = expr.len();
    for (i, c) in expr.char_indices() {
        match c {
            '(' | '{' | '[' => depth += 1,
            ')' | '}' | ']' => depth -= 1,
            ',' if depth == 0 => {
                end = i;
                break;
            }
            _ => {}
        }
    }
    let expr = &expr[..end];
    if expr.contains("StepPrice::NotPriceable") {
        "NotPriceable"
    } else if expr.contains("Price::FREE") {
        "free"
    } else if expr.contains("capability_step_price(") {
        "capability"
    } else if expr.contains("task_price.step_price(") {
        "task"
    } else if expr.contains("PriceKind::Skill") {
        "skill"
    } else if expr.trim() == "input.price" {
        "caller's"
    } else {
        "unrecognised"
    }
    .to_string()
}

/// The `(StepKind, price)` each call of `call` in `code` states.
fn statements(code: &str, call: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut rest = code;
    while let Some(at) = rest.find(call) {
        let args_from = at + call.len();
        // The call's arguments: up to the parenthesis that closes it.
        let mut depth = 1usize;
        let mut end = rest.len();
        for (i, c) in rest[args_from..].char_indices() {
            match c {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        end = args_from + i;
                        break;
                    }
                }
                _ => {}
            }
        }
        let args = &rest[args_from..end];
        let kind = match args.find("StepKind::") {
            Some(k) => args[k + "StepKind::".len()..]
                .chars()
                .take_while(|c| c.is_alphanumeric())
                .collect(),
            None if args.split(',').any(|a| {
                matches!(
                    a.trim(),
                    "step" | "kind" | "kind: step" | "step: Some(step)"
                )
            }) =>
            {
                "caller's".to_string()
            }
            None => "unstated".to_string(),
        };
        out.push((kind, price_statement(args, call)));
        rest = &rest[end..];
    }
    out
}

type Found = Vec<(String, &'static str, String, String, usize)>;

/// `(file, call, kind, price) -> count` for one tree, with paths as `LISTED`
/// names them.
fn found_in(root: &Path, prefix: &str) -> Found {
    let mut files = Vec::new();
    rust_files(&root.join("src"), &mut files);
    files.sort();
    let mut out: Found = Vec::new();
    for path in files {
        let rel = path.strip_prefix(root).unwrap().to_string_lossy();
        let file = format!("{prefix}{rel}");
        let code = production(&fs::read_to_string(&path).unwrap());
        for call in [CHECK, EXECUTE, DECIDE] {
            for (kind, price) in statements(&code, call) {
                match out
                    .iter_mut()
                    .find(|(f, c, k, p, _)| *f == file && *c == call && *k == kind && *p == price)
                {
                    Some(entry) => entry.4 += 1,
                    None => out.push((file.clone(), call, kind, price, 1)),
                }
            }
        }
    }
    out
}

/// The list as this tree holds it: the statements of `enterprise/` are
/// listed, and expected, only where that tree is (a Community tree alone has
/// no file for them to be in).
fn steps() -> Vec<Step> {
    let enterprise = roots::tree("enterprise").is_some();
    LISTED
        .iter()
        .filter(|step| enterprise || !step.0.starts_with("enterprise/"))
        .copied()
        .collect()
}

fn found() -> Found {
    let community = roots::tree("community").expect("the Community tree");
    let mut out = found_in(&community, "");
    if let Some(enterprise) = roots::tree("enterprise") {
        out.extend(found_in(&enterprise, "enterprise/"));
    }
    out
}

#[test]
fn every_governed_surface_states_whether_its_step_counts() {
    let found = found();
    let problems = check_found(&found);
    assert!(
        problems.is_empty(),
        "a surface that lets a run take a step must say whether the step counts against the \
         run's action ceiling and what it costs, and tests/run_step_guard.rs must say so with \
         the reason (one request is one action, on the surface that received it; a model call \
         is none; a priceable call states its resolved price):\n{}",
        problems.join("\n")
    );
}

/// Every found statement against `LISTED`, and every listed one present.
fn check_found(found: &Found) -> Vec<String> {
    let mut problems = Vec::new();
    for (file, call, kind, price, n) in found {
        match steps()
            .iter()
            .find(|(f, c, k, p, _, _)| f == file && c == call && k == kind && p == price)
        {
            Some((_, _, _, _, expected, _)) if expected == n => {}
            Some((_, _, _, _, expected, _)) => problems.push(format!(
                "{file}: {n} call(s) of `{call}` pass `{kind}` at `{price}`, the list says \
                 {expected}"
            )),
            None => problems.push(format!(
                "{file}: `{call}` passing `{kind}` at price `{price}` is not in the list"
            )),
        }
    }
    for (file, call, kind, price, expected, _) in steps().iter() {
        if !found
            .iter()
            .any(|(f, c, k, p, _)| f == file && c == call && k == kind && p == price)
        {
            problems.push(format!(
                "{file}: the list says {expected} call(s) of `{call}` pass `{kind}` at \
                 `{price}`; there is none"
            ));
        }
    }
    problems
}

/// Every MCP capability call that is priceable (`tools/call`,
/// `resources/read`, `prompts/get`) resolves a price kind: a capability the
/// mapping leaves out would pass `NotPriceable` through
/// `capability_step_price` and never be charged.
#[test]
fn the_priceable_capabilities_are_priced() {
    let community = roots::tree("community").expect("the Community tree");
    let code = fs::read_to_string(community.join("src/services/tool_pricing.rs")).unwrap();
    let problems = capability_mapping_problems(&code);
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

fn capability_mapping_problems(code: &str) -> Vec<String> {
    let Some(at) = code.find("pub fn capability_kind(") else {
        return vec!["tool_pricing::capability_kind is gone".to_string()];
    };
    let body = &code[at..at + code[at..].find("\n}\n").unwrap_or(code.len() - at)];
    [
        ("tool", "PriceKind::Tool"),
        ("resource", "PriceKind::Resource"),
        ("prompt", "PriceKind::Prompt"),
    ]
    .iter()
    .filter(|(cap, kind)| !body.contains(&format!("\"{cap}\" => Some({kind})")))
    .map(|(cap, kind)| format!("capability `{cap}` is not mapped to `Some({kind})`"))
    .collect()
}

/// The two shapes the price column exists for, planted: the proxy's
/// `resources/read` falling out of the capability mapping, and an A2A
/// task-creating site passing `NotPriceable`.
#[test]
fn the_guard_catches_a_priceable_call_passing_not_priceable() {
    let community = roots::tree("community").expect("the Community tree");
    let code = fs::read_to_string(community.join("src/services/tool_pricing.rs")).unwrap();
    let planted = code.replace(
        "\"resource\" => Some(PriceKind::Resource)",
        "\"resource\" => None",
    );
    assert_ne!(planted, code, "the plant applies");
    assert_eq!(
        capability_mapping_problems(&planted),
        ["capability `resource` is not mapped to `Some(PriceKind::Resource)`"]
    );

    let a2a = production(&fs::read_to_string(community.join("src/routes/a2a.rs")).unwrap());
    let planted = a2a.replacen(
        "price: task_price.step_price(&card.id, &card.name),",
        "price: crate::services::tool_pricing::StepPrice::NotPriceable,",
        1,
    );
    assert_ne!(planted, a2a, "the plant applies");
    let mut found: Found = found()
        .into_iter()
        .filter(|(f, ..)| f != "src/routes/a2a.rs")
        .collect();
    for call in [CHECK, EXECUTE, DECIDE] {
        for (kind, price) in statements(&planted, call) {
            match found.iter_mut().find(|(f, c, k, p, _)| {
                f == "src/routes/a2a.rs" && *c == call && *k == kind && *p == price
            }) {
                Some(entry) => entry.4 += 1,
                None => found.push(("src/routes/a2a.rs".to_string(), call, kind, price, 1)),
            }
        }
    }
    let problems = check_found(&found);
    assert!(
        problems
            .iter()
            .any(|p| p.contains("src/routes/a2a.rs") && p.contains("`NotPriceable`")),
        "{problems:?}"
    );
}

#[test]
fn every_statement_carries_its_reason() {
    for (file, call, kind, _, _, why) in steps() {
        assert!(
            why.len() > 20,
            "{file}: `{call}` passing `{kind}` has no reason"
        );
    }
}

#[test]
fn an_admitted_action_is_ended_where_its_step_is_dispatched() {
    let community = roots::tree("community").expect("the Community tree");
    for (file, call, kind, _, _, _) in steps() {
        // The gate hands the admission back to the surface that asked it
        // (`Proceed::admitted`): the surface ends it.
        if call == EXECUTE || kind == "ModelCall" || file == "src/services/action_gate.rs" {
            continue;
        }
        let code = production(&fs::read_to_string(community.join(file)).unwrap());
        let after = &code[code.find(call).expect("listed")..];
        assert!(
            DISPATCHED.iter().any(|d| after.contains(d)),
            "{file} admits an action and never ends the admission at dispatch \
             (StepAdmitted::commit or into_hold): the unit is given back when the request \
             ends, and the step is never counted"
        );
    }
}

/// The arguments of every `call` in `code`, up to the parenthesis that
/// closes each.
fn call_args<'a>(code: &'a str, call: &str) -> Vec<&'a str> {
    let mut out = Vec::new();
    let mut rest = code;
    while let Some(at) = rest.find(call) {
        let from = at + call.len();
        let mut depth = 1usize;
        let mut end = rest.len();
        for (i, c) in rest[from..].char_indices() {
            match c {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        end = from + i;
                        break;
                    }
                }
                _ => {}
            }
        }
        out.push(&rest[from..end]);
        rest = &rest[end..];
    }
    out
}

/// Every step that can be an action names the surface and the canonical
/// action it is booked under: an action with neither is counted on its
/// run's total only, and its per-surface and per-action counts are lost.
#[test]
fn every_action_names_its_surface_and_action() {
    let community = roots::tree("community").expect("the Community tree");
    let mut problems = Vec::new();
    for (file, call, kind, _, _, _) in steps() {
        if call != CHECK || kind == "ModelCall" {
            continue;
        }
        let code = production(&fs::read_to_string(community.join(file)).unwrap());
        // The gate's run step books under the surface and the canonical
        // action every caller of the gate states (`GateInput::surface`,
        // `GateInput::action`, both required).
        let members: [&str; 2] = if file == "src/services/action_gate.rs" {
            [
                "surface: input.surface.booking()",
                "action: Some(input.action)",
            ]
        } else {
            ["surface: Some(", "action: Some("]
        };
        for args in call_args(&code, CHECK) {
            for member in members {
                if !step_names(&code, args, member) {
                    problems.push(format!("{file}: a run step without `{member}`"));
                }
            }
        }
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

/// Whether the step a `run_controls::check(state, <step>)` call passes names
/// `member`: written in the call, or, when the call passes a binding, in every
/// `run_controls::Step {` literal of the file (the gate builds its step once
/// and passes it on).
fn step_names(code: &str, args: &str, member: &str) -> bool {
    if args.contains(member) {
        return true;
    }
    let passed = args.rsplit(',').next().unwrap_or("").trim();
    if passed.is_empty() || !passed.chars().all(|c| c.is_alphanumeric() || c == '_') {
        return false;
    }
    let literals = struct_bodies(code, "run_controls::Step {");
    !literals.is_empty() && literals.iter().all(|l| l.contains(member))
}

/// The bodies of every `open` struct literal in `code`, up to the brace that
/// closes each.
fn struct_bodies<'a>(code: &'a str, open: &str) -> Vec<&'a str> {
    let mut out = Vec::new();
    let mut rest = code;
    while let Some(at) = rest.find(open) {
        let from = at + open.len();
        let mut depth = 1usize;
        let mut end = rest.len();
        for (i, c) in rest[from..].char_indices() {
            match c {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        end = from + i;
                        break;
                    }
                }
                _ => {}
            }
        }
        out.push(&rest[from..end]);
        rest = &rest[end..];
    }
    out
}

#[test]
fn a_step_passed_by_binding_is_read_where_it_is_built() {
    let built = "let step = run_controls::Step {\n    surface: Some(s),\n    action: Some(a),\n};\nrun_controls::check(state, step)";
    let args = call_args(built, CHECK);
    assert!(step_names(built, args[0], "surface: Some("));
    assert!(step_names(built, args[0], "action: Some("));
    let unnamed = "let step = run_controls::Step {\n    surface: None,\n    action: Some(a),\n};\nrun_controls::check(state, step)";
    let args = call_args(unnamed, CHECK);
    assert!(!step_names(unnamed, args[0], "surface: Some("));
    let inline = "run_controls::check(state, run_controls::Step { surface: None, action: None })";
    let args = call_args(inline, CHECK);
    assert!(!step_names(inline, args[0], "surface: Some("));
}

#[test]
fn the_scan_reads_the_kind_each_call_passes() {
    let code = r#"
        let step = crate::services::run_controls::check(
            &state,
            crate::services::run_controls::Step {
                tenant_id: &tenant_id,
                group_id: group(),
                kind: crate::services::run_controls::StepKind::Action,
                starter: starter.as_deref(),
            },
        )
        .await;
        match crate::services::run_controls::check(state, Step { run_id, kind: step, cid }).await {}
        if let Err(r) = run_controls::check(state, Step { g: g(a, b), kind: StepKind::ModelCall }).await {}
    "#;
    assert_eq!(kinds(code, CHECK), ["Action", "caller's", "ModelCall"]);
    let code = "skill_orchestrator::execute_skill(state, auth, &req, cid, run, \
                crate::services::run_controls::StepKind::PartOfAction).await";
    assert_eq!(kinds(code, EXECUTE), ["PartOfAction"]);
}

/// The shapes the guard exists for: a new surface that asks the run controls
/// (in a file the list does not name), and a listed surface that changed its
/// answer.
#[test]
fn the_guard_catches_a_surface_that_is_not_listed() {
    let dir = std::env::temp_dir().join(format!("run-step-guard-{}", std::process::id()));
    let src = dir.join("src/routes");
    fs::create_dir_all(&src).unwrap();
    fs::write(
        src.join("new_surface.rs"),
        "async fn handle() {\n    let _ = crate::services::run_controls::check(\n        s, t, g, \
         r, d,\n        StepKind::ModelCall,\n        cid,\n    )\n    .await;\n}\n\
         // run_controls::check(a comment is no call)\n\
         #[cfg(test)]\nmod tests {\n    fn t() { run_controls::check(x, StepKind::Action); }\n}\n",
    )
    .unwrap();
    let found = found_in(&dir, "");
    fs::remove_dir_all(&dir).unwrap();
    assert_eq!(
        found,
        [(
            "src/routes/new_surface.rs".to_string(),
            CHECK,
            "ModelCall".to_string(),
            "unstated".to_string(),
            1
        )]
    );
    assert!(
        !LISTED
            .iter()
            .any(|(f, _, _, _, _, _)| *f == "src/routes/new_surface.rs"),
        "the list would let it through"
    );
}
