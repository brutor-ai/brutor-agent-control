// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Guard: every production call of `auth::authenticate_request`, and of
//! `request::authenticate_portal_caller` (the Portal lists' authentication,
//! which hands its caller on to it), passes the request's `Caller`, with
//! its client IP.
//!
//! Why it matters: a network-bound API key (`api_keys.allowed_cidrs`) is
//! refused when the client IP is unknown, so a surface that authenticates
//! with `None` for it refuses every bound key, even one used from inside its
//! range (the skills, runs, virtual MCP and OTel ingest routes once did).
//! The address comes from `routes::request::Caller`, the one reader of the
//! peer and of `BRUTOR_TRUSTED_PROXIES`.
//!
//! The scan reads each call's caller (the fifth of six arguments of
//! `authenticate_request`, the fourth of four of `authenticate_portal_caller`)
//! and fails when it carries no address: the literal `None`, a caller made
//! with `Caller::detached`, or the caller of an `UnaddressedCaller`
//! (`.0`). Scanned: the Community `src/` and the Enterprise
//! `src/` where this checkout carries it, outside `#[cfg(test)]` modules.

#[path = "support/roots.rs"]
mod roots;

use std::fs;
use std::path::{Path, PathBuf};

/// Call sites that may pass a caller without its client IP, each with its reason. Empty: no
/// production surface authenticates without one.
const NO_CLIENT_IP_ALLOWED: &[(&str, &str)] = &[];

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

/// Every production source file, as (label, text without its test module).
fn sources() -> Vec<(String, String)> {
    let community = roots::tree("community").expect("the Community tree");
    let mut trees = vec![(community.clone(), "src", "")];
    if let Some(enterprise) = roots::tree("enterprise") {
        trees.push((enterprise, "src", "enterprise/"));
    }
    let mut out = Vec::new();
    for (root, dir, prefix) in trees {
        let mut files = Vec::new();
        rust_files(&root.join(dir), &mut files);
        files.sort();
        for path in files {
            let rel = path.strip_prefix(&root).expect("under its root").display();
            let text = fs::read_to_string(&path).expect("read");
            let text = match text.find("#[cfg(test)]\nmod ") {
                Some(at) => text[..at].to_string(),
                None => text,
            };
            out.push((format!("{prefix}{rel}"), text));
        }
    }
    out
}

/// The top-level arguments of the call whose `(` is at the start of `text`.
fn arguments(text: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut depth = 0usize;
    let mut current = String::new();
    for c in text.chars() {
        match c {
            '(' | '[' | '{' => {
                depth += 1;
                if depth == 1 {
                    continue;
                }
            }
            ')' | ']' | '}' => {
                depth -= 1;
                if depth == 0 {
                    // A trailing comma leaves nothing after it.
                    if !current.trim().is_empty() {
                        args.push(current.trim().to_string());
                    }
                    return args;
                }
            }
            ',' if depth == 1 => {
                args.push(current.trim().to_string());
                current.clear();
                continue;
            }
            _ => {}
        }
        current.push(c);
    }
    args
}

/// The fewest calls each edition's tree holds: a scan that finds fewer reads
/// the wrong files or no longer recognises the call. The Enterprise floor
/// applies where this checkout carries the Enterprise tree.
const COMMUNITY_CALLS_AT_LEAST: usize = 19;
const ENTERPRISE_CALLS_AT_LEAST: usize = 7;

/// `(function, its arity, the index of its caller argument)`.
const CALLS: &[(&str, usize, usize)] = &[
    ("authenticate_request", 6, 4),
    ("authenticate_portal_caller", 4, 3),
];

/// The label prefix of a file of the Enterprise tree (`sources`).
const ENTERPRISE_PREFIX: &str = "enterprise/";

/// Whether a call's caller argument carries no client IP.
fn carries_no_address(arg: &str) -> bool {
    arg == "None"
        || arg.contains("detached(")
        || arg.contains("UnaddressedCaller")
        || arg.ends_with(".0")
}

/// The calls the scan read, per edition: (Community, Enterprise), and
/// `file:line` of every call whose caller carries no client IP.
fn calls_without_a_client_ip(files: &[(String, String)]) -> ((usize, usize), Vec<String>) {
    let mut community = 0;
    let mut enterprise = 0;
    let mut found = Vec::new();
    for (path, text) in files {
        for (name, arity, ip_at) in CALLS {
            let mut from = 0;
            let call = format!("{name}(");
            while let Some(i) = text[from..].find(&call) {
                let at = from + i;
                from = at + call.len();
                // The definition, not a call.
                if text[..at].ends_with("fn ") {
                    continue;
                }
                let args = arguments(&text[at + name.len()..]);
                if args.len() != *arity {
                    continue; // prose, or a name that is not this function
                }
                if path.starts_with(ENTERPRISE_PREFIX) {
                    enterprise += 1;
                } else {
                    community += 1;
                }
                if carries_no_address(&args[*ip_at]) {
                    let line = text[..at].lines().count();
                    let site = format!("{path}:{line}");
                    if !NO_CLIENT_IP_ALLOWED.iter().any(|(s, _)| *s == site) {
                        found.push(site);
                    }
                }
            }
        }
    }
    ((community, enterprise), found)
}

#[test]
fn every_authentication_passes_the_client_ip() {
    let ((community, enterprise), found) = calls_without_a_client_ip(&sources());
    assert!(
        community >= COMMUNITY_CALLS_AT_LEAST,
        "the scan found only {community} calls in the Community tree (at least {COMMUNITY_CALLS_AT_LEAST})"
    );
    if roots::tree("enterprise").is_some() {
        assert!(
            enterprise >= ENTERPRISE_CALLS_AT_LEAST,
            "the scan found only {enterprise} calls in the Enterprise tree (at least {ENTERPRISE_CALLS_AT_LEAST})"
        );
    } else {
        assert_eq!(
            enterprise, 0,
            "no Enterprise tree, yet the scan read Enterprise calls"
        );
    }
    assert!(
        found.is_empty(),
        "authenticate_request is called with no client IP (a network-bound key is then \
         refused even inside its range); pass the request's Caller:\n{}",
        found.join("\n")
    );
}

/// The scan reads the fifth argument of a call, however it is laid out.
#[test]
fn the_scan_sees_a_literal_none() {
    let planted = "fn h() { let a = auth::authenticate_request(&headers, &t, \
                   &s.db, &s.credential_verifiers, None, true).await; }";
    let (calls, found) = calls_without_a_client_ip(&[("planted.rs".into(), planted.into())]);
    assert_eq!((calls, found.len()), ((1, 0), 1));
    for no_address in [
        "&Caller::detached(None, Method::POST, \"/\", state.pop.clone())",
        "&caller.0",
    ] {
        let planted = planted.replace("None, true", &format!("{no_address}, true"));
        let (calls, found) = calls_without_a_client_ip(&[("planted.rs".into(), planted)]);
        assert_eq!((calls, found.len()), ((1, 0), 1), "{no_address}");
    }
    let fine = planted.replace("None, true", "&client_addr, true");
    let (calls, found) = calls_without_a_client_ip(&[("fine.rs".into(), fine.clone())]);
    assert_eq!((calls, found.len()), ((1, 0), 0));
    // A file of the Enterprise tree counts toward the Enterprise floor.
    let (calls, found) =
        calls_without_a_client_ip(&[(format!("{ENTERPRISE_PREFIX}src/fine.rs"), fine)]);
    assert_eq!((calls, found.len()), ((0, 1), 0));
}

/// The Portal lists' authentication is read the same way.
#[test]
fn the_scan_reads_the_portal_callers_client_ip() {
    let planted = "fn h() { let s = request::authenticate_portal_caller(&state, &headers, &tenant, None).await; }";
    let (calls, found) =
        calls_without_a_client_ip(&[(format!("{ENTERPRISE_PREFIX}src/p.rs"), planted.into())]);
    assert_eq!((calls, found.len()), ((0, 1), 1));
    let fine = planted.replace(", None)", ", &client_addr)");
    let (calls, found) =
        calls_without_a_client_ip(&[(format!("{ENTERPRISE_PREFIX}src/p.rs"), fine)]);
    assert_eq!((calls, found.len()), ((0, 1), 0));
}
