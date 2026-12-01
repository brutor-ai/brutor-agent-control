// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Guard: `UnaddressedCaller` is taken only by service-to-service routes.
//!
//! `routes::request::UnaddressedCaller` is a `Caller` without the client's
//! address: no forwarded header is read and no address is recorded. That is
//! right for the control plane's service routes, which authenticate the
//! platform service key or a service principal and serve no person and no
//! agent. On any other route it would drop the address the audit rows, the
//! request log and the identities record.
//!
//! Held here:
//!
//! * every handler that takes an `UnaddressedCaller` is in [`ALLOWED`]
//!   (file and function), and every entry of [`ALLOWED`] still takes one;
//! * each of them hands the caller, first thing it does with it, to one of
//!   the service gates ([`GATES`]): a service principal or the platform
//!   service key is required before anything else uses the caller;
//! * each gate that is a local helper requires the service principal itself
//!   (`require_service_principal`).
//!
//! Proven against a plant (`the_guard_sees_every_shape_it_forbids`): a
//! route of another kind that takes an `UnaddressedCaller`, and a listed
//! route that uses its caller before the gate.

#[path = "support/production_source.rs"]
mod production_source;
#[path = "support/roots.rs"]
mod roots;

use std::fs;
use std::path::{Path, PathBuf};

/// The service routes that may take an `UnaddressedCaller`: (file, handler).
const ALLOWED: &[(&str, &str)] = &[
    ("src/routes/approvals.rs", "decide_internal"),
    ("src/routes/assurance_checks.rs", "compile"),
    ("src/routes/assurance_checks.rs", "backtest"),
    ("src/routes/assurance_checks.rs", "compile_condition"),
    ("src/routes/assurance_checks.rs", "condition_schema"),
    ("src/routes/audit.rs", "sign_export_manifest"),
    ("src/routes/audit.rs", "list_chains"),
    ("src/routes/audit.rs", "verify"),
    ("src/routes/evidence.rs", "seal"),
    ("src/routes/evidence.rs", "force_tree_head"),
    ("src/routes/evidence.rs", "verify_record"),
    ("src/routes/evidence.rs", "verify_statement"),
    ("src/routes/evidence.rs", "verify_tree_head"),
    ("src/routes/evidence.rs", "verify_receipt"),
    ("src/routes/evidence.rs", "verify_bundle"),
    ("src/routes/evidence.rs", "build_bundle"),
    ("src/routes/evidence.rs", "run_backfill"),
    ("src/routes/evidence.rs", "rotate_key"),
    ("src/routes/evidence_aac.rs", "record_capsule"),
    ("src/routes/identity_internal.rs", "verify_token"),
    ("src/routes/identity_internal.rs", "verify_certificate"),
    ("src/routes/identity_internal.rs", "pop_capabilities"),
    ("src/routes/identity_internal.rs", "network_classification"),
    ("src/routes/identity_internal.rs", "trust_bundle_status"),
    ("src/routes/llm.rs", "reset_resilience"),
    ("src/routes/llm.rs", "invalidate_model_cache"),
    ("src/routes/run_policy_assurance.rs", "start"),
    ("src/routes/run_policy_assurance.rs", "read"),
    ("src/routes/run_policy_assurance.rs", "cancel"),
    ("src/routes/run_policy_assurance.rs", "samples"),
    ("src/routes/run_policy_assurance.rs", "propose_route"),
];

/// What a listed route must hand its caller to first: each requires a
/// service principal (and a scope) or the platform service key.
const GATES: &[&str] = &[
    "require_service_principal(",
    "require_platform_key(",
    "require_system_caller(",
    "authorised_tenant(",
];

/// The gates that are helpers of a route module: each must require the
/// service principal itself.
const LOCAL_GATES: &[(&str, &str)] = &[
    ("src/routes/audit.rs", "require_system_caller"),
    ("src/routes/evidence.rs", "require_system_caller"),
    ("src/routes/assurance_auth.rs", "authorised_tenant"),
];

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("read dir") {
        let path = entry.expect("entry").path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// Every production source file, as (path relative to its tree, text);
/// test modules cut off.
fn sources() -> Vec<(String, String)> {
    let community = roots::tree("community").expect("the Community tree");
    let mut trees = vec![(community.clone(), "src")];
    if let Some(enterprise) = roots::tree("enterprise") {
        trees.push((enterprise, "src"));
    }
    let mut out = Vec::new();
    for (root, dir) in trees {
        let mut files = Vec::new();
        rust_files(&root.join(dir), &mut files);
        files.sort();
        for path in files {
            let rel = path
                .strip_prefix(&root)
                .expect("under its root")
                .display()
                .to_string();
            let label = if root == community {
                rel
            } else {
                format!("enterprise/{rel}")
            };
            let text = fs::read_to_string(&path).expect("read");
            let text = production_source::production(&text);
            out.push((label, text));
        }
    }
    out
}

/// A handler that takes an `UnaddressedCaller`: its file, name, the name
/// of its caller parameter, and its body.
#[derive(Debug)]
struct Taker {
    file: String,
    name: String,
    binding: String,
    body: String,
}

/// The function signature that ends at `at` (the parameter's position):
/// its name, and where its body starts.
fn takers(file: &str, text: &str) -> Vec<Taker> {
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(found) = text[from..].find("UnaddressedCaller") {
        let at = from + found;
        from = at + "UnaddressedCaller".len();
        // A parameter: `<binding>: <path::>UnaddressedCaller` inside a `fn`'s
        // parentheses. The type's own definition and impls are not.
        let line_start = text[..at].rfind('\n').map_or(0, |n| n + 1);
        let line = &text[line_start..at];
        // The first colon that is not half of a `::`.
        let bytes = line.as_bytes();
        let Some(colon) = (0..bytes.len()).find(|&i| {
            bytes[i] == b':' && bytes.get(i + 1) != Some(&b':') && (i == 0 || bytes[i - 1] != b':')
        }) else {
            continue;
        };
        // After it, only the type's path.
        if !line[colon + 1..]
            .trim()
            .chars()
            .all(|ch| ch.is_alphanumeric() || ch == '_' || ch == ':')
        {
            continue;
        }
        // The parameter's name: the identifier just before the colon.
        let before = line[..colon].trim_end();
        let binding: String = before
            .chars()
            .rev()
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        if binding.is_empty() || line.contains("struct ") || line.contains("impl ") {
            continue;
        }
        let Some(fn_at) = text[..at].rfind("fn ") else {
            continue;
        };
        let name: String = text[fn_at + 3..]
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect();
        let Some(open) = text[at..].find('{').map(|o| at + o) else {
            continue;
        };
        // The body: up to the matching brace.
        let mut depth = 0usize;
        let mut end = text.len();
        for (i, c) in text[open..].char_indices() {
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
        // The body without its comments: a comment that names the caller
        // is no use of it.
        let body = text[open..end]
            .lines()
            .map(|l| match l.find("//") {
                Some(at) => &l[..at],
                None => l,
            })
            .collect::<Vec<_>>()
            .join("\n");
        out.push(Taker {
            file: file.to_string(),
            name,
            binding,
            body,
        });
    }
    out
}

/// Why a taker breaks the rule, if it does.
fn judge(taker: &Taker) -> Option<String> {
    if !ALLOWED
        .iter()
        .any(|(file, name)| taker.file == *file && taker.name == *name)
    {
        return Some(format!(
            "{}: {} takes an UnaddressedCaller and is not a listed service route: take \
             Caller (the address is recorded), or, for a route that requires a service \
             principal or the platform key, add it to ALLOWED",
            taker.file, taker.name
        ));
    }
    let uses: Vec<usize> = taker
        .body
        .match_indices(taker.binding.as_str())
        .filter(|(at, _)| {
            let before = taker.body[..*at].chars().next_back();
            let after = taker.body[at + taker.binding.len()..].chars().next();
            !before.is_some_and(|c| c.is_alphanumeric() || c == '_')
                && !after.is_some_and(|c| c.is_alphanumeric() || c == '_')
        })
        .map(|(at, _)| at)
        .collect();
    let Some(first) = uses.first() else {
        return Some(format!(
            "{}: {} never hands its caller to a service gate",
            taker.file, taker.name
        ));
    };
    // The statement of the first use must be a gate's call.
    let statement_start = taker.body[..*first].rfind([';', '{']).map_or(0, |s| s + 1);
    let statement = &taker.body[statement_start..*first];
    if !GATES.iter().any(|gate| statement.contains(gate)) {
        return Some(format!(
            "{}: {} uses its caller before a service gate ({}): the service principal or \
             the platform key is required first",
            taker.file,
            taker.name,
            GATES.join(", ")
        ));
    }
    None
}

#[test]
fn only_service_routes_take_an_unaddressed_caller() {
    let files = sources();
    let takers: Vec<Taker> = files.iter().flat_map(|(f, t)| takers(f, t)).collect();
    let problems: Vec<String> = takers.iter().filter_map(judge).collect();
    assert!(problems.is_empty(), "{}", problems.join("\n"));
    for (file, name) in ALLOWED {
        assert!(
            takers.iter().any(|t| t.file == *file && t.name == *name),
            "{file}: {name} is listed and takes no UnaddressedCaller any more: remove it from \
             ALLOWED"
        );
    }
}

#[test]
fn every_local_gate_requires_the_service_principal() {
    let files = sources();
    for (file, gate) in LOCAL_GATES {
        let text = &files
            .iter()
            .find(|(f, _)| f == file)
            .unwrap_or_else(|| panic!("{file}"))
            .1;
        let at = text
            .find(&format!("fn {gate}("))
            .unwrap_or_else(|| panic!("{file}: no fn {gate}"));
        let body = &text[at..];
        let body = &body[..body.find("\n}\n").expect("end of fn")];
        assert!(
            body.contains("require_service_principal("),
            "{file}: {gate} must require the service principal"
        );
    }
}

#[test]
fn the_guard_sees_every_shape_it_forbids() {
    // A person's route taking an UnaddressedCaller.
    let planted = "async fn list_files(\n    State(state): State<SharedState>,\n    caller: \
                   crate::routes::request::UnaddressedCaller,\n) -> Response {\n    let user = \
                   extract_media_caller(&state, &headers, &caller.0).await;\n}\n";
    let found = takers("src/routes/files.rs", planted);
    assert_eq!(found.len(), 1);
    assert!(judge(&found[0]).is_some_and(|p| p.contains("not a listed service route")));

    // A listed route that uses its caller before the gate.
    let early = "async fn seal(\n    caller: crate::routes::request::UnaddressedCaller,\n) -> \
                 Response {\n    tracing::info!(ip = ?caller.0.ip());\n    if let Err(r) = \
                 require_system_caller(&state, &headers, &caller.0).await { return r; }\n}\n";
    let found = takers("src/routes/evidence.rs", early);
    assert_eq!(found.len(), 1);
    assert!(judge(&found[0]).is_some_and(|p| p.contains("before a service gate")));

    // The same route with the gate first passes.
    let gated = "async fn seal(\n    caller: crate::routes::request::UnaddressedCaller,\n) -> \
                 Response {\n    if let Err(r) = require_system_caller(&state, &headers, \
                 &caller.0).await { return r; }\n    tracing::info!(ip = ?caller.0.ip());\n}\n";
    let found = takers("src/routes/evidence.rs", gated);
    assert_eq!(found.len(), 1);
    assert_eq!(judge(&found[0]), None);

    // A signature on one line is a taker too.
    let one_line = "async fn plant(caller: crate::routes::request::UnaddressedCaller) -> String {\n    \
                    format!(\"{:?}\", caller.0.ip())\n}\n";
    let found = takers("src/routes/files.rs", one_line);
    assert_eq!(found.len(), 1);
    assert!(judge(&found[0]).is_some());

    // The type's definition and its impl are not takers.
    let definition = "pub struct UnaddressedCaller(pub Caller);\nimpl FromRequestParts<SharedState> \
                      for UnaddressedCaller {}\n";
    assert!(takers("src/routes/request.rs", definition).is_empty());
}
