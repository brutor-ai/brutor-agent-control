// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Guard: the tools of the built-in system MCP servers are governed like any
//! MCP tool. An agent calls one only under an `mcp_tool` grant (default
//! deny), and a list shows it only the tools its grants serve.
//!
//! The bug class: the system servers' tools went through the action gate
//! with no grant question (`grant: None`), so an agent with no grant at all
//! could run a skill script, read a skill's resources or search the web,
//! where the same agent was refused every external MCP tool.
//!
//! The guard pins, in `src/routes/mcp.rs`:
//!
//! 1. Every action-gate question about a system tool (`GateSurface::System`)
//!    asks the grants: its `GateInput` carries `grant: Some(GrantAsk` with the
//!    `mcp_tool` action and the tool's name as the target, and never
//!    `grant: None`.
//! 2. `handle_system_server` asks the gate before the system server runs a
//!    tool (`action_gate::decide(` comes before `system_server::handle_request(`),
//!    answers a grants refusal (`GateRefusal::Grants(`), and filters a list
//!    through `CapabilityListing` before answering it.
//!
//! Proven against a plant (`logs/` of the stream): `grant: None` back on the
//! system surface.

#[path = "support/fn_scan.rs"]
mod fns;

use std::fs;
use std::path::Path;

const ROUTE: &str = "src/routes/mcp.rs";

fn source() -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(ROUTE);
    fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

/// The text of every `GateInput { ... }` literal in `src`, by brace matching.
fn gate_inputs(src: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(at) = src[from..].find("GateInput {") {
        let start = from + at;
        let open = start + "GateInput ".len();
        let mut depth = 0usize;
        let mut end = open;
        for (i, c) in src[open..].char_indices() {
            match c {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        end = open + i + 1;
                        break;
                    }
                }
                _ => {}
            }
        }
        out.push(&src[start..end]);
        from = end.max(start + 1);
    }
    out
}

fn system_inputs(src: &str) -> Vec<&str> {
    gate_inputs(src)
        .into_iter()
        .filter(|g| g.contains("GateSurface::System"))
        .collect()
}

fn check_system_inputs(src: &str) -> Result<(), String> {
    let inputs = system_inputs(src);
    if inputs.is_empty() {
        return Err("no action-gate question about a system tool found".into());
    }
    for g in inputs {
        let compact: String = g.split_whitespace().collect::<Vec<_>>().join(" ");
        if compact.contains("grant: None") {
            return Err("a system tool is asked with `grant: None`".into());
        }
        if !compact.contains("grant: Some(GrantAsk {") {
            return Err("a system tool is asked without a `GrantAsk`".into());
        }
        if !compact.contains("action_type: crate::services::mcp_listing::MCP_ACTION") {
            return Err("a system tool's grant question is not an `mcp_tool` one".into());
        }
        if !compact.contains("target: tool_name") {
            return Err("a system tool's grant target is not the tool's name".into());
        }
    }
    Ok(())
}

fn check_handler(src: &str) -> Result<(), String> {
    let handler = fns::functions(src)
        .into_iter()
        .find(|(name, _)| name == "handle_system_server")
        .map(|(_, text)| text)
        .ok_or("no `handle_system_server` in the route")?;
    let decide = handler
        .find("action_gate::decide(")
        .ok_or("`handle_system_server` does not ask the action gate")?;
    let run = handler
        .find("system_server::handle_request(")
        .ok_or("`handle_system_server` does not run the system server")?;
    if decide > run {
        return Err("the system server runs before the action gate is asked".into());
    }
    if !handler.contains("GateRefusal::Grants(") {
        return Err("`handle_system_server` does not answer a grants refusal".into());
    }
    let listing = handler
        .find("CapabilityListing::load(")
        .ok_or("a system server's list is not filtered by what its calls would serve")?;
    if listing < run {
        return Err("the list is filtered before the system server answers it".into());
    }
    Ok(())
}

#[test]
fn every_system_tool_question_asks_the_grants() {
    check_system_inputs(&source()).unwrap_or_else(|e| panic!("{ROUTE}: {e}"));
}

#[test]
fn the_system_server_handler_gates_before_it_runs_and_filters_its_lists() {
    check_handler(&source()).unwrap_or_else(|e| panic!("{ROUTE}: {e}"));
}

/// The checks against the shapes they forbid.
#[test]
fn the_checks_catch_what_they_forbid() {
    let good = "GateInput { surface: GateSurface::System, grant: Some(GrantAsk { \
                action_type: crate::services::mcp_listing::MCP_ACTION, target: tool_name, }), }";
    assert!(check_system_inputs(good).is_ok());
    let none = "GateInput { surface: GateSurface::System, grant: None, }";
    assert!(check_system_inputs(none).is_err());
    let other_target = "GateInput { surface: GateSurface::System, grant: Some(GrantAsk { \
                action_type: crate::services::mcp_listing::MCP_ACTION, target: \"*\", }), }";
    assert!(check_system_inputs(other_target).is_err());
    let late = "async fn handle_system_server() {\n    system_server::handle_request(x);\n    \
                action_gate::decide(y);\n    GateRefusal::Grants(z);\n    CapabilityListing::load(w);\n}\n";
    assert!(check_handler(late).is_err());
    let unfiltered = "async fn handle_system_server() {\n    action_gate::decide(y);\n    \
                GateRefusal::Grants(z);\n    system_server::handle_request(x);\n}\n";
    assert!(check_handler(unfiltered).is_err());
}
