// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Guard: every applicable argument policy is judged, and the strictest
//! effect decides.
//!
//! The bug class: a judgement that stops at the first violation. Policies
//! are judged in name order and rules in their order, so stopping at the
//! first hit lets a `warn` that sorts first (or a looser rule placed above a
//! stricter one, or a `warn` on an earlier tool call of one model answer)
//! mask a hold or a refusal: a fail-open.
//!
//! The guard pins:
//!
//! 1. `argument_policy::enforce_view` returns early only before it judges
//!    any policy (no policies bound; the policies could not be loaded):
//!    after its judgement starts, nothing returns, every policy is judged.
//! 2. `argument_policy::evaluate_all` returns nothing from inside its loop
//!    over the rules: every rule runs.
//! 3. Every production function, Community and Enterprise, that calls
//!    `argument_policy::enforce(` or `argument_policy::enforce_view(` acts
//!    on the whole judgement (`into_effect`, `decisive`, or `extend` into
//!    one), and neither `break`s nor returns a single violation
//!    (`return Some(`) on the way: one tool call's violation never ends the
//!    judgement of the others.
//! 4. No production code outside the module picks a violation by position
//!    (`violations().first()`, `violations()[0]`, `.iter().next()`,
//!    `.get(0)`): the decisive violation is the strictest, not the first.
//!
//! Proven against two plants (`logs/` of the stream): `enforce_view`
//! returning its first violation, and the LLM output path returning the
//! first tool call's violation.

#[path = "support/roots.rs"]
mod roots;

use std::fs;
use std::path::{Path, PathBuf};

/// The production part of a source file: everything before its test module.
fn production(src: &str) -> &str {
    match src.find("#[cfg(test)]\nmod tests") {
        Some(i) => &src[..i],
        None => src,
    }
}

fn read(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

/// Whether `line` opens a function at the left margin.
fn opens_fn(line: &str) -> bool {
    let l = line
        .trim_start_matches("pub(crate) ")
        .trim_start_matches("pub(super) ")
        .trim_start_matches("pub ");
    l.starts_with("fn ") || l.starts_with("async fn ")
}

/// The body of the left-margin function that holds byte `at` of `src`.
fn enclosing_fn(src: &str, at: usize) -> &str {
    let mut start = 0;
    let mut offset = 0;
    for line in src.split_inclusive('\n') {
        if offset > at {
            break;
        }
        if opens_fn(line) {
            start = offset;
        }
        offset += line.len();
    }
    let mut end = src.len();
    let mut offset = start;
    for (i, line) in src[start..].split_inclusive('\n').enumerate() {
        if i > 0 && (opens_fn(line) || line.starts_with("impl ") || line.starts_with("}\n")) {
            end = offset + if line.starts_with("}\n") { 2 } else { 0 };
            break;
        }
        offset += line.len();
    }
    &src[start..end]
}

/// The body of the function named `name` in `src`.
fn fn_named<'a>(src: &'a str, name: &str) -> &'a str {
    let at = src
        .find(&format!("fn {name}("))
        .unwrap_or_else(|| panic!("no fn {name}"));
    enclosing_fn(src, at)
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() {
            rust_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

/// Every production source file of the Community crate and, when it is
/// there, the Enterprise crate.
fn production_files() -> Vec<PathBuf> {
    let mut out = Vec::new();
    let community = roots::tree("community").expect("the Community root");
    rust_files(&community.join("src"), &mut out);
    if let Some(enterprise) = roots::tree("enterprise") {
        rust_files(&enterprise.join("src"), &mut out);
    }
    assert!(out.len() > 100, "the source trees were read: {}", out.len());
    out
}

fn module(file: &str) -> String {
    let root = roots::tree("community").expect("the Community root");
    read(&root.join("src/services/argument_policy").join(file))
}

#[test]
fn enforce_view_judges_every_policy() {
    let src = module("enforce.rs");
    let body = fn_named(production(&src), "enforce_view");
    let start = body
        .find("let mut judgement")
        .expect("enforce_view builds one judgement");
    let after = &body[start..];
    assert!(
        !after.contains("return "),
        "enforce_view returns after its judgement started: a policy sorted later is never \
         judged, so a `warn` that sorts first can mask a `deny`:\n{after}"
    );
    assert!(
        !after.contains("break"),
        "enforce_view stops judging the policies early:\n{after}"
    );
}

#[test]
fn evaluate_all_runs_every_rule() {
    let src = module("evaluator.rs");
    let body = fn_named(production(&src), "evaluate_all");
    let start = body
        .find("for rule in &policy.rules")
        .expect("evaluate_all loops over the rules");
    let after = &body[start..];
    assert!(
        !after.contains("return ") && !after.contains("break"),
        "evaluate_all stops at a tripped rule: a looser rule placed first masks a stricter \
         one:\n{after}"
    );
}

const CALLS: [&str; 2] = [
    "argument_policy::enforce(",
    "argument_policy::enforce_view(",
];
const WHOLE: [&str; 3] = [".into_effect()", ".decisive()", ".extend("];
const BY_POSITION: [&str; 4] = [
    "violations().first()",
    "violations()[0]",
    "violations().iter().next()",
    "violations().get(0)",
];

#[test]
fn every_caller_acts_on_the_whole_judgement() {
    let mut callers = 0;
    let mut problems = Vec::new();
    for path in production_files() {
        let src = read(&path);
        let prod = production(&src);
        // Comments name the functions too; only code calls them.
        let code: String = prod
            .lines()
            .map(|l| match l.trim_start().starts_with("//") {
                true => "",
                false => l,
            })
            .collect::<Vec<_>>()
            .join("\n");
        if path.ends_with("argument_policy/enforce.rs") {
            continue;
        }
        for call in CALLS {
            let mut from = 0;
            while let Some(i) = code[from..].find(call) {
                let at = from + i;
                from = at + call.len();
                callers += 1;
                let body = enclosing_fn(&code, at);
                let name = body.lines().next().unwrap_or("").trim().to_owned();
                if !WHOLE.iter().any(|w| body.contains(w)) {
                    problems.push(format!(
                        "{}: `{name}` does not act on the whole judgement",
                        path.display()
                    ));
                }
                if body.contains("break") || body.contains("return Some(") {
                    problems.push(format!(
                        "{}: `{name}` stops at a violation (break / return Some)",
                        path.display()
                    ));
                }
            }
        }
        if !path.to_string_lossy().contains("argument_policy/") {
            for pick in BY_POSITION {
                if code.contains(pick) {
                    problems.push(format!(
                        "{}: picks a violation by position (`{pick}`)",
                        path.display()
                    ));
                }
            }
        }
    }
    assert!(
        callers >= 2,
        "the callers were found (the gate and the LLM output path at least): {callers}"
    );
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}
