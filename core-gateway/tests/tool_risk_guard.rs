// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! An unknown tool risk never passes a risk constraint.
//!
//! A tool the server's discovered capabilities did not list got an empty set
//! of risk classes, and an empty set intersects no deny list: a grant with
//! `deny_tool_risk` let any undiscovered tool through. The risk is now a
//! `ToolRisk` (`agent_authz`): classes read from a definition of the tool,
//! unknown, or not a tool. This guard holds the shapes that keep it so:
//!
//! 1. a tool's classes are built only from a definition
//!    (`ToolRisk::of_definition`): no production file outside
//!    `services/agent_authz.rs` writes `ToolRisk::Classes(`;
//! 2. the MCP route, and the lists that show what its calls would serve,
//!    resolve a capability's risk through one helper,
//!    `mcp_listing::capability_risk`, which asks `services::tool_risk` and
//!    names a target no tool only for a capability that is not a tool;
//! 3. the grant check decides the risk constraint on the `ToolRisk` itself
//!    (an unknown risk refuses, `tool_risk_unknown`), never on a flattened
//!    class list, which reads unknown as empty;
//! 4. the resolver never turns a missing definition into an empty set.
//!
//! Each rule is proven against the shape it forbids.
#[path = "support/roots.rs"]
mod roots;

use std::fs;
use std::path::{Path, PathBuf};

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

/// The production part of a source: before its first `#[cfg(test)]`, and
/// without line comments.
fn production(src: &str) -> String {
    src.split("#[cfg(test)]")
        .next()
        .unwrap_or(src)
        .lines()
        .map(|l| match l.find("//") {
            Some(p) if !l[..p].contains('"') => &l[..p],
            _ => l,
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// The body of `fn name` in `src` (to its first line that is a lone `}`).
fn body<'a>(src: &'a str, name: &str) -> Option<&'a str> {
    let start = src.find(&format!("fn {name}("))?;
    let rest = &src[start..];
    let end = rest.find("\n}\n").map_or(rest.len(), |e| e + 3);
    Some(&rest[..end])
}

/// What is wrong with `files` (`(path, source)`).
fn problems(files: &[(String, String)]) -> Vec<String> {
    let mut out = Vec::new();
    for (path, src) in files {
        let code = production(src);
        // 1. Classes only from a definition.
        if path != "src/services/agent_authz.rs" && code.contains("ToolRisk::Classes(") {
            out.push(format!(
                "{path}: builds ToolRisk::Classes itself; a tool's classes come only from a \
                 definition (ToolRisk::of_definition)"
            ));
        }
        // 2. The MCP route and its lists: one helper.
        if path == "src/routes/mcp.rs" && !code.contains("mcp_listing::capability_risk(") {
            out.push(format!(
                "{path}: a tool's risk is resolved through mcp_listing::capability_risk, as the \
                 lists resolve it"
            ));
        }
        if path == "src/services/mcp_listing.rs" {
            let ok = body(&code, "capability_risk").is_some_and(|b| {
                b.contains("crate::services::tool_risk::resolve(")
                    && b.contains("if capability_type != \"tool\" {")
            });
            if !ok {
                out.push(format!(
                    "{path}: capability_risk resolves a tool's risk through \
                     services::tool_risk::resolve, and a target is no tool only when the \
                     capability is not a tool"
                ));
            }
        }
        // 3. The constraint is decided on the ToolRisk.
        if path == "src/services/agent_authz.rs" {
            match body(&code, "constraint_refusal") {
                Some(b) => {
                    let decided =
                        b.contains("ToolRisk::Unknown(") && b.contains("tool_risk_unknown");
                    let flattened =
                        b.contains("tool_risk.classes()") || b.contains("tool_risk.iter()");
                    if !decided || flattened {
                        out.push(format!(
                            "{path}: constraint_refusal must refuse an unknown tool risk \
                             (ToolRisk::Unknown, tool_risk_unknown) and never decide the risk \
                             constraint on a flattened class list"
                        ));
                    }
                }
                None => out.push(format!("{path}: no constraint_refusal")),
            }
        }
        // 4. The resolver.
        if path == "src/services/tool_risk.rs"
            && ["unwrap_or_default()", "Vec::new()", "vec![]"]
                .iter()
                .any(|s| code.contains(s))
        {
            out.push(format!(
                "{path}: a missing definition is ToolRisk::Unknown, never an empty set"
            ));
        }
    }
    out
}

fn sources() -> Vec<(String, String)> {
    let community = roots::tree("community").expect("the Community root");
    let mut files = Vec::new();
    rust_files(&community.join("src"), &mut files);
    files
        .iter()
        .map(|f| {
            let rel = f
                .strip_prefix(&community)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            (rel, fs::read_to_string(f).unwrap())
        })
        .collect()
}

#[test]
fn an_unknown_tool_risk_never_passes_a_risk_constraint() {
    let files = sources();
    for must in [
        "src/routes/mcp.rs",
        "src/services/mcp_listing.rs",
        "src/services/agent_authz.rs",
        "src/services/tool_risk.rs",
    ] {
        assert!(files.iter().any(|(p, _)| p == must), "{must} is read");
    }
    let p = problems(&files);
    assert!(p.is_empty(), "{}", p.join("\n"));
}

/// Each shape the rules forbid.
#[test]
fn the_rules_catch_the_shapes_they_forbid() {
    let mcp_as_shipped = r#"
let tool_risk: Vec<String> = if cap_type == "tool" { server.capabilities.as_ref().map(|t| tool_risk_attributes(t.get("annotations"))).unwrap_or_default() } else { Vec::new() };
"#;
    let mcp_empty = r#"
let tool_risk = if cap_type == "tool" { crate::services::agent_authz::ToolRisk::Classes(Vec::new()) } else { crate::services::agent_authz::ToolRisk::NotATool };
"#;
    let flattened = r#"
async fn constraint_refusal(grant: &Grant, req: &Request<'_>) {
    if let Some(deny_list) = &grant.constraints.deny_tool_risk {
        if let Some(hit) = req.tool_risk.classes().iter().find(|a| deny_list.contains(a)) {}
    }
}
"#;
    let listing_own_reading = r#"
pub async fn capability_risk(capabilities: Option<&Value>, capability_type: &str, name: &str) -> ToolRisk {
    if capability_type != "tool" { return ToolRisk::NotATool; }
    crate::services::tool_risk::from_capabilities(capabilities, name).unwrap_or(ToolRisk::NotATool)
}
"#;
    let resolver = r#"
pub async fn resolve() -> ToolRisk { ToolRisk::of_definition(&x).unwrap_or_default() }
"#;
    // A comment is not code.
    let commented = "// ToolRisk::Classes( in a comment\nfn x() {}\n";
    let p = problems(&[
        ("src/routes/mcp.rs".into(), mcp_as_shipped.into()),
        ("src/routes/other.rs".into(), mcp_empty.into()),
        (
            "src/services/mcp_listing.rs".into(),
            listing_own_reading.into(),
        ),
        ("src/services/agent_authz.rs".into(), flattened.into()),
        ("src/services/tool_risk.rs".into(), resolver.into()),
        ("src/services/commented.rs".into(), commented.into()),
    ]);
    let has = |n: &str| p.iter().any(|m| m.contains(n));
    assert!(
        has("src/routes/mcp.rs: a tool's risk is resolved"),
        "{p:#?}"
    );
    assert!(
        has("src/services/mcp_listing.rs: capability_risk resolves"),
        "{p:#?}"
    );
    assert!(
        has("src/routes/other.rs: builds ToolRisk::Classes"),
        "{p:#?}"
    );
    assert!(
        has("src/services/agent_authz.rs: constraint_refusal must refuse"),
        "{p:#?}"
    );
    assert!(
        has("src/services/tool_risk.rs: a missing definition"),
        "{p:#?}"
    );
    assert!(!has("commented.rs"), "{p:#?}");
}
