// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Guard: an MCP call's grant question and argument-policy question name the
//! call's server.
//!
//! The bug class: an `mcp_tool` grant and an `mcp_input` argument policy were
//! matched by the tool's name alone, so two servers offering a tool of the
//! same name were one target: an allow written for one server's tool allowed
//! the other's, and a deny, a hold or a policy written for one fell on the
//! other. A target now names its server (`<server id>/<tool>`), and the
//! action gate builds it from the question's `server_id`.
//!
//! The guard pins, in every source file of the gateway (Community and
//! Enterprise):
//!
//! 1. A `GrantAsk { ... }` whose action is the MCP one (`MCP_ACTION`,
//!    `"mcp_tool"`, `MCP_TOOL`) carries `server_id: Some(`.
//! 2. An `ArgumentAsk { ... }` on `Surface::McpInput` carries
//!    `server_id: Some(`.
//! 3. The listing's grant preview (`would_serve(` in `mcp_listing.rs`) is
//!    asked of `mcp_target(`.
//! 4. A `GateInput { ... }` on an MCP surface (`GateSurface::Mcp`,
//!    `GateSurface::System`) names its data scope by the server-qualified
//!    name: its `data_scope_name:` is `None`, or built by
//!    `data_scope::mcp_name(` (inline, or the nearest `let` binding of the
//!    name it reads before the question, whose value calls it). The same flaw class: a data-scope rule keyed by
//!    the tool's name alone judged every server's tool of that name.
//! 5. `services/data_scope.rs` matches a rule or an unscoped entry against a
//!    call through `rule_covers(` only: no `==` on a rule's tool, no
//!    `contains(` lookup of a call's name, in its non-test code.
//!
//! Proven against plants (`the_checks_catch_what_they_forbid`,
//! `the_data_scope_checks_catch_what_they_forbid`).

#[path = "support/roots.rs"]
mod roots;

use std::fs;
use std::path::{Path, PathBuf};

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap_or_else(|e| panic!("read {}: {e}", dir.display())) {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// The text of every `<name> { ... }` literal in `src`, by brace matching.
fn literals<'a>(src: &'a str, name: &str) -> Vec<&'a str> {
    let needle = format!("{name} {{");
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(at) = src[from..].find(&needle) {
        let start = from + at;
        // `struct GrantAsk<'a> {` is the definition, not a question.
        let open = start + name.len() + 1;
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

fn compact(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn check(src: &str) -> Result<usize, String> {
    let mut asked = 0;
    for g in literals(src, "GrantAsk") {
        let g = compact(g);
        let mcp = g.contains("MCP_ACTION") || g.contains("\"mcp_tool\"") || g.contains("MCP_TOOL");
        if mcp {
            asked += 1;
            if !g.contains("server_id: Some(") {
                return Err(format!(
                    "an mcp_tool grant question names no server: {}",
                    &g[..g.len().min(160)]
                ));
            }
        }
    }
    for a in literals(src, "ArgumentAsk") {
        let a = compact(a);
        if a.contains("Surface::McpInput") {
            asked += 1;
            if !a.contains("server_id: Some(") {
                return Err(format!(
                    "an mcp_input argument-policy question names no server: {}",
                    &a[..a.len().min(160)]
                ));
            }
        }
    }
    Ok(asked)
}

/// Whether the `let` binding of `ident` nearest before `before` in `src`
/// (compacted) has a value that calls `data_scope::mcp_name(`.
fn bound_to_mcp_name(src: &str, ident: &str, before: usize) -> bool {
    let needle = format!("let {ident} =");
    let Some(at) = src[..before].rfind(&needle) else {
        return false;
    };
    let rest = &src[at..before];
    rest[..rest.find(';').unwrap_or(rest.len())].contains("data_scope::mcp_name(")
}

/// The expression of the field `field:` in a compacted literal: up to the
/// next `,` (or the closing brace) outside brackets.
fn field_expr<'a>(literal: &'a str, field: &str) -> Option<&'a str> {
    let needle = format!(" {field}:");
    let at = literal.find(&needle)? + needle.len();
    let rest = &literal[at..];
    let mut depth = 0i32;
    for (i, c) in rest.char_indices() {
        match c {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' if depth == 0 => return Some(rest[..i].trim()),
            ')' | ']' | '}' => depth -= 1,
            ',' if depth == 0 => return Some(rest[..i].trim()),
            _ => {}
        }
    }
    Some(rest.trim())
}

/// Check 4 over one file: `(MCP gate questions seen, first problem)`.
fn check_data_scope_names(src: &str) -> Result<usize, String> {
    let compacted = compact(src);
    let mut asked = 0;
    for g in literals(&compacted, "GateInput") {
        let at = g.as_ptr() as usize - compacted.as_ptr() as usize;
        let mcp =
            g.contains("surface: GateSurface::Mcp") || g.contains("surface: GateSurface::System");
        if !mcp {
            continue;
        }
        asked += 1;
        let Some(expr) = field_expr(g, "data_scope_name") else {
            return Err(format!(
                "an MCP gate question without its data_scope_name: {}",
                &g[..g.len().min(160)]
            ));
        };
        let qualified = expr == "None"
            || expr.contains("data_scope::mcp_name(")
            || expr
                .split(|c: char| !(c.is_alphanumeric() || c == '_'))
                .next()
                .is_some_and(|ident| !ident.is_empty() && bound_to_mcp_name(&compacted, ident, at));
        if !qualified {
            return Err(format!(
                "an MCP gate question names its data scope by the tool alone: data_scope_name: {expr}"
            ));
        }
    }
    Ok(asked)
}

/// Check 5 over `services/data_scope.rs`: the first forbidden lookup in its
/// non-test code.
fn check_data_scope_matching(src: &str) -> Result<(), String> {
    let code = src.split("#[cfg(test)]").next().unwrap_or(src);
    for (n, line) in code.lines().enumerate() {
        let l = line.trim();
        if l.starts_with("//") {
            continue;
        }
        for forbidden in [
            ".tool ==",
            "== rule.tool",
            "== r.tool",
            "== tool",
            "== name",
            "t == tool",
            "unscoped_tools.contains(",
            "|t| t ==",
        ] {
            if l.contains(forbidden) {
                return Err(format!(
                    "data_scope.rs:{}: a rule is looked up by name alone (`{forbidden}`); match through rule_covers(",
                    n + 1
                ));
            }
        }
    }
    if !code.contains("pub fn rule_covers(") {
        return Err("data_scope.rs has no rule_covers(: the scan is blind".into());
    }
    Ok(())
}

#[test]
fn every_mcp_gate_question_names_its_data_scope_by_server_and_tool() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    rust_files(&root.join("src"), &mut files);
    if let Some(enterprise) = roots::tree("enterprise") {
        rust_files(&enterprise.join("src"), &mut files);
    }
    let mut asked = 0;
    for path in files {
        let src = fs::read_to_string(&path).expect("read");
        match check_data_scope_names(&src) {
            Ok(n) => asked += n,
            Err(e) => panic!("{}: {e}", path.display()),
        }
    }
    // The MCP route's two calls: an upstream tool, a system tool.
    assert!(
        asked >= 2,
        "only {asked} MCP gate questions found: the scan is blind"
    );
    let scope = fs::read_to_string(root.join("src/services/data_scope.rs")).expect("read");
    if let Err(e) = check_data_scope_matching(&scope) {
        panic!("{e}");
    }
}

/// Checks 4 and 5 against the shapes they forbid.
#[test]
fn the_data_scope_checks_catch_what_they_forbid() {
    let good = "let data_scope_name = (cap_type == \"tool\")\n    .then(|| crate::services::data_scope::mcp_name(&server.id, &cap_name));\n\
                action_gate::decide(GateInput { state: &state, surface: GateSurface::Mcp, \
                action: &action, data_scope_name: data_scope_name.as_deref(), policy_args: a, })";
    assert_eq!(check_data_scope_names(good), Ok(1));
    let inline = "action_gate::decide(GateInput { surface: GateSurface::System, \
                  data_scope_name: Some(&data_scope::mcp_name(&server.id, tool)), x: y, })";
    assert_eq!(check_data_scope_names(inline), Ok(1));
    // The flaw: the tool's name alone, on either MCP surface.
    let bare = good.replace(
        "data_scope_name: data_scope_name.as_deref()",
        "data_scope_name: (cap_type == \"tool\").then_some(cap_name.as_str())",
    );
    assert!(check_data_scope_names(&bare).is_err(), "a bare tool name");
    let system =
        "GateInput { surface: GateSurface::System, data_scope_name: inner_tool.as_deref(), x: y, }";
    assert!(
        check_data_scope_names(system).is_err(),
        "a bare system tool name"
    );
    // A binding that does not call mcp_name does not qualify a name.
    let unqualified_binding = "let data_scope_name = Some(cap_name.clone());\n\
                               GateInput { surface: GateSurface::Mcp, data_scope_name: data_scope_name.as_deref(), }";
    assert!(check_data_scope_names(unqualified_binding).is_err());
    // The nearest binding decides: a qualified one earlier in the file does
    // not cover a later unqualified one.
    let rebound = format!(
        "{good}\nlet data_scope_name = Some(cap_name.clone());\n\
         GateInput {{ surface: GateSurface::Mcp, data_scope_name: data_scope_name.as_deref(), }}"
    );
    assert!(check_data_scope_names(&rebound).is_err(), "a stale binding");
    // A question with no data_scope_name field at all.
    let missing = "GateInput { surface: GateSurface::Mcp, action: &a, }";
    assert!(check_data_scope_names(missing).is_err());
    // Another surface names its own data scope (skill:, a2a:).
    let skill =
        "GateInput { surface: GateSurface::Skill, data_scope_name: Some(&data_scope_name), }";
    assert_eq!(check_data_scope_names(skill), Ok(0));
    let none = "GateInput { surface: GateSurface::Mcp, data_scope_name: None, }";
    assert_eq!(check_data_scope_names(none), Ok(1));

    let matching = "pub fn rule_covers(entry: &str, call: &str) -> bool { true }\n\
                    for rule in config.rules.iter().filter(|r| rule_covers(&r.tool, tool)) {}\n\
                    #[cfg(test)]\nmod tests { fn t() { assert!(r.tool == tool); } }";
    assert_eq!(check_data_scope_matching(matching), Ok(()));
    for plant in [
        "for rule in config.rules.iter().filter(|r| r.tool == tool) {}",
        "if config.unscoped_tools.iter().any(|t| t == tool) {}",
        "config.rules.iter().any(|rule| rule.tool == name)",
        "if config.unscoped_tools.contains(&tool.to_string()) {}",
    ] {
        let planted = matching.replacen("for rule in", &format!("{plant}\nfor rule in"), 1);
        assert!(check_data_scope_matching(&planted).is_err(), "{plant}");
    }
    assert!(check_data_scope_matching("fn x() {}").is_err(), "blind");
}

#[test]
fn every_mcp_grant_and_argument_question_names_its_server() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    rust_files(&root.join("src"), &mut files);
    if let Some(enterprise) = roots::tree("enterprise") {
        rust_files(&enterprise.join("src"), &mut files);
    }
    let mut asked = 0;
    for path in files {
        let src = fs::read_to_string(&path).expect("read");
        match check(&src) {
            Ok(n) => asked += n,
            Err(e) => panic!("{}: {e}", path.display()),
        }
    }
    // The MCP route's two calls (an upstream tool, a system tool), each a
    // grant and an argument question.
    assert!(
        asked >= 4,
        "only {asked} MCP questions found: the scan is blind"
    );
}

#[test]
fn the_listing_previews_the_grants_of_the_server_qualified_target() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/services/mcp_listing.rs");
    let src = compact(&fs::read_to_string(path).expect("read"));
    let at = src
        .find("gate.would_serve(")
        .expect("the listing previews an agent's grants");
    assert!(
        src[at..at + 120].contains("mcp_target("),
        "the listing previews a grant by the tool's name alone"
    );
}

/// The checks against the shapes they forbid.
#[test]
fn the_checks_catch_what_they_forbid() {
    let good = "grant: Some(GrantAsk { action_type: crate::services::mcp_listing::MCP_ACTION, \
                target: &cap_name, server_id: Some(&server.id), tool_risk: &r, }), \
                argument: Some(ArgumentAsk { surface: Surface::McpInput, group_id: g, \
                target: t, server_id: Some(&server.id), arguments: a, })";
    assert_eq!(check(good), Ok(2));
    let no_server = good.replacen("server_id: Some(&server.id)", "server_id: None", 1);
    assert!(
        check(&no_server).is_err(),
        "a grant question without its server"
    );
    let no_field = good.replacen("server_id: Some(&server.id), tool_risk", "tool_risk", 1);
    assert!(check(&no_field).is_err());
    let arg_no_server = good.replacen(
        "target: t, server_id: Some(&server.id)",
        "target: t, server_id: None",
        1,
    );
    assert!(
        check(&arg_no_server).is_err(),
        "a policy question without its server"
    );
    let literal = good.replace("crate::services::mcp_listing::MCP_ACTION", "\"mcp_tool\"");
    assert!(check(&literal.replacen("server_id: Some(&server.id)", "server_id: None", 1)).is_err());
    // Another action type, another surface: no server to name.
    let other = "GrantAsk { action_type: SKILL_ACTION, target: t, server_id: None, } \
                 ArgumentAsk { surface: Surface::SkillInput, target: t, server_id: None, }";
    assert_eq!(check(other), Ok(0));
}
