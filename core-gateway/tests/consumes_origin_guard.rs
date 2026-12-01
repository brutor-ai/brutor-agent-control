// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Guard: a delegate's outcome reaches the run history only from the
//! delegation itself, and a `consumes` policy correlates a record only on
//! its keyed hash.
//!
//! A `consumes` policy lets a commit proceed on what a delegate reported.
//! That is sound only if nothing the caller sends can stand in for it, and
//! if no clear record id is ever compared. So, in the production sources of
//! both editions:
//!
//! 1. a `delegate_reported` event is made in one place: the run history's
//!    delegate placeholder (`run_history::delegate_placeholder`, and the
//!    outbound append that calls it, `AppendPlan::outbound`), planned only
//!    by the step's admission (`run_controls::history_dim`, for a judged
//!    step whose delegation was resolved) and handed on only by
//!    `run_controls::recorded_from` (`DelegateEvent::new`). A delegation is
//!    resolved only for a step the gate was told delegates
//!    (`delegates: true`), which only the outbound A2A route
//!    (`routes/a2a.rs::outbound`) states, and the delegate's reported outcome
//!    (`run_history::Reported`) is built only there. Inside
//!    `run_history.rs`, `Provenance::DelegateReported` is written only in the
//!    placeholder (a comparison with it is a read);
//! 2. no run-policy file (`services/run_policy.rs`, `services/run_policy/`),
//!    no run-history file and no file of the run-policy step
//!    (`services/run_controls.rs`, `services/action_gate.rs`) reads an
//!    `x-brutor-outcome-*` header, a `brutor.outcome.*` member of a request
//!    body, or `proxy_logs.outcome_id`;
//! 3. none of those files, nor `services/replay/`, names
//!    `outcome_basis_clear`; and `consumes` correlates a record only through
//!    `record_id::matches` (never comparing an id or a keyed hash itself).
//!
//! Each rule is proven against the shape it forbids
//! ([`the_scan_catches_every_planted_shape`]).

#[path = "support/fn_scan.rs"]
mod fns;
#[path = "support/roots.rs"]
mod roots;

use std::fs;
use std::path::{Path, PathBuf};

const HISTORY: &str = "src/services/run_history.rs";
const CONSUMES: &str = "src/services/run_policy/consumes.rs";
const OUTBOUND: (&str, &str) = ("src/routes/a2a.rs", "outbound");

/// The constructors of a delegate event, and the one function each is
/// called from.
const MAKERS: [(&str, (&str, &str)); 3] = [
    ("delegate_placeholder(", ("src/services/run_history.rs", "")),
    (
        "AppendPlan::outbound(",
        ("src/services/run_controls.rs", "history_dim"),
    ),
    (
        "DelegateEvent::new(",
        ("src/services/run_controls.rs", "recorded_from"),
    ),
];

/// What only [`OUTBOUND`] states: that its step delegates, and what the
/// delegate reported.
const OUTBOUND_ONLY: [&str; 2] = ["delegates: true", "run_history::Reported {"];

/// The files a delegate's outcome must never be read from the caller in.
fn judging(rel: &str) -> bool {
    rel == "src/services/run_policy.rs"
        || rel.starts_with("src/services/run_policy/")
        || rel == HISTORY
        || rel == "src/services/run_history_durable.rs"
        || rel == "src/services/run_controls.rs"
        || rel == "src/services/action_gate.rs"
}

/// What a caller could send in place of a delegate's outcome.
const CALLER_OUTCOME: [&str; 6] = [
    "x-brutor-outcome",
    "OUTCOME_ID_HEADER",
    "OUTCOME_CONFORMANCE_HEADER",
    "\"brutor.outcome",
    "proxy_logs.outcome_id",
    "outcome_id FROM proxy_logs",
];

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// The production text of a file: everything before its first test module.
fn production(text: &str) -> String {
    let mut out = String::new();
    let lines: Vec<&str> = text.lines().collect();
    for (i, line) in lines.iter().enumerate() {
        if line.starts_with("#[cfg(test)]")
            && lines
                .get(i + 1)
                .is_some_and(|n| n.trim_start().starts_with("mod "))
        {
            break;
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

/// `(path relative to the core root, production text)` of both editions.
fn sources() -> Vec<(String, String)> {
    let community = roots::tree("community").expect("the Community tree");
    let mut out = Vec::new();
    for (root, prefix) in [
        (Some(community.clone()), ""),
        (roots::tree("enterprise"), "enterprise/"),
    ] {
        let Some(root) = root else { continue };
        let mut files = Vec::new();
        rust_files(&root.join("src"), &mut files);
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

/// A comparison with the provenance is a read, not a write.
fn writes_delegate_provenance(line: &str) -> bool {
    let p = "Provenance::DelegateReported";
    let mut rest = line;
    while let Some(at) = rest.find(p) {
        let before = rest[..at].trim_end();
        if !(before.ends_with("==") || before.ends_with("!=")) {
            return true;
        }
        rest = &rest[at + p.len()..];
    }
    false
}

/// A record compared other than through `record_id::matches`: an id or a
/// keyed hash compared as text.
fn compares_a_record_id(line: &str) -> bool {
    let l = line.replace(' ', "");
    l.contains(".id==")
        || l.contains("==id)")
        || l.contains("==*id")
        || l.contains("[\"id\"]==")
        || l.contains("id_hmac==")
        || l.contains("==el.id_hmac")
        || l.contains(".id_hmac.eq(")
        || l.contains("\"id\"]).eq(")
}

fn violations(files: &[(String, String)]) -> Vec<String> {
    let mut v = Vec::new();
    for (rel, text) in files {
        // 1. Each maker of a delegate event in its one place, and only the
        // outbound route states a delegation and its reported outcome.
        for marker in OUTBOUND_ONLY {
            for (name, body) in fns::functions(text) {
                if body.contains(marker) && (rel.as_str(), name.as_str()) != OUTBOUND {
                    v.push(format!("{rel}: fn {name} states `{marker}`"));
                }
            }
            let inside: usize = fns::functions(text)
                .iter()
                .map(|(_, b)| b.matches(marker).count())
                .sum();
            if text.matches(marker).count() > inside {
                v.push(format!("{rel}: states `{marker}` outside a function"));
            }
        }
        if rel != HISTORY {
            for (m, (file, func)) in MAKERS {
                if !text.contains(m) {
                    continue;
                }
                for (name, body) in fns::functions(text) {
                    if body.contains(m) && (rel.as_str(), name.as_str()) != (file, func) {
                        v.push(format!("{rel}: fn {name} makes a delegate event (`{m}`)"));
                    }
                }
                // A maker outside every top-level function (a method, a
                // closure in a static) is outside the outbound route too.
                let inside: usize = fns::functions(text)
                    .iter()
                    .map(|(_, b)| b.matches(m).count())
                    .sum();
                if text.matches(m).count() > inside {
                    v.push(format!("{rel}: makes a delegate event outside a function"));
                }
            }
        } else {
            // The placeholder's own lines: from its signature to the brace
            // that closes it at the top level.
            let mut inside = false;
            let mut found = false;
            for line in text.lines() {
                if line.starts_with("pub fn delegate_placeholder(") {
                    inside = true;
                    found = true;
                }
                if !inside && writes_delegate_provenance(line) {
                    v.push(format!(
                        "{HISTORY}: writes a delegate event outside the placeholder: {}",
                        line.trim()
                    ));
                }
                if inside && line == "}" {
                    inside = false;
                }
            }
            if !found {
                v.push(format!("{HISTORY}: the delegate placeholder is missing"));
            }
        }
        // 2. Nothing the caller sends stands in for an outcome.
        if judging(rel) {
            for c in CALLER_OUTCOME {
                if text.contains(c) {
                    v.push(format!("{rel}: reads a caller's outcome (`{c}`)"));
                }
            }
        }
        // 3. No clear basis, and records correlated on their keyed hash.
        if (judging(rel) || rel.starts_with("src/services/replay/"))
            && text.contains("outcome_basis_clear")
        {
            v.push(format!("{rel}: names outcome_basis_clear"));
        }
        if rel == CONSUMES {
            if !text.contains("record_id::matches(") {
                v.push(format!("{CONSUMES}: correlates without record_id::matches"));
            }
            for line in text.lines() {
                if compares_a_record_id(line) {
                    v.push(format!("{CONSUMES}: compares a record id: {}", line.trim()));
                }
            }
        }
    }
    if !files.iter().any(|(r, _)| r == CONSUMES) {
        v.push(format!("{CONSUMES} is missing"));
    }
    v
}

#[test]
fn a_delegate_outcome_comes_only_from_the_delegation_and_is_matched_on_its_keyed_hash() {
    let v = violations(&sources());
    assert!(v.is_empty(), "consumes origin guard:\n{}", v.join("\n"));
}

/// Every rule fails on the shape it forbids.
#[test]
fn the_scan_catches_every_planted_shape() {
    let clean = sources();
    assert!(violations(&clean).is_empty());
    let with = |rel: &str, text: &str| {
        let mut files = clean.clone();
        match files.iter_mut().find(|(r, _)| r == rel) {
            Some(f) => f.1.push_str(text),
            None => files.push((rel.to_owned(), text.to_owned())),
        }
        violations(&files)
    };
    // (a) A request-header read of the outcome id in `consumes`.
    assert!(
        !with(
            CONSUMES,
            "fn planted(h: &HeaderMap) -> Option<&str> {\n    h.get(\"x-brutor-outcome-id\")?.to_str().ok()\n}\n"
        )
        .is_empty()
    );
    // (b) A delegate placeholder appended from the MCP route.
    assert!(
        !with(
            "src/routes/mcp.rs",
            "fn planted(e: &RunEvent) -> RunEvent {\n    run_history::delegate_placeholder(e)\n}\n"
        )
        .is_empty()
    );
    assert!(
        !with(
            "src/routes/mcp.rs",
            "fn planted(e: RunEvent) -> AppendPlan {\n    AppendPlan::outbound(e, Default::default(), None, true)\n}\n"
        )
        .is_empty()
    );
    // (c) A `consumes` comparison of a clear id field.
    assert!(
        !with(
            CONSUMES,
            "fn planted(el: &Clear, id: &str) -> bool {\n    el.id == id\n}\n"
        )
        .is_empty()
    );
    // A delegate event written elsewhere in the run history, a body's
    // outcome member read by the run step, the clear basis in replay.
    assert!(
        !with(
            HISTORY,
            "fn planted() -> Provenance {\n    Provenance::DelegateReported\n}\n"
        )
        .is_empty()
    );
    assert!(
        !with(
            "src/services/run_controls.rs",
            "fn planted(b: &Value) -> Option<&Value> {\n    b.get(\"brutor.outcome.id\")\n}\n"
        )
        .is_empty()
    );
    assert!(
        !with(
            "src/services/replay/executor.rs",
            "const Q: &str = \"SELECT outcome_basis_clear FROM proxy_logs\";\n"
        )
        .is_empty()
    );
    // The outbound route itself may not append one: the admission plans it.
    assert!(
        !with(
            "src/routes/a2a.rs",
            "pub(crate) async fn outbound() {\n    let _ = run_history::delegate_placeholder(&e);\n}\n"
        )
        .is_empty(),
        "only the admission plans a delegate event"
    );
    // A step of another surface that claims to delegate, or a reported
    // outcome built elsewhere.
    assert!(
        !with(
            "src/routes/mcp.rs",
            "fn planted() -> GateInput {\n    GateInput { delegates: true, ..x }\n}\n"
        )
        .is_empty()
    );
    assert!(
        !with(
            "src/routes/a2a_v1.rs",
            "fn planted() -> R {\n    run_history::Reported { outcome_id: h.get(\"id\") }\n}\n"
        )
        .is_empty()
    );
    assert!(
        !with(
            "src/services/action_gate.rs",
            "fn planted(e: StepEvent) -> DelegateEvent {\n    DelegateEvent::new(e, d, s)\n}\n"
        )
        .is_empty()
    );
    assert!(
        !with(
            "src/services/run_controls.rs",
            "fn planted(e: RunEvent) -> AppendPlan {\n    AppendPlan::outbound(e, Default::default(), None, true)\n}\n"
        )
        .is_empty()
    );
    // The outbound route states them.
    assert!(
        with(
            "src/routes/a2a.rs",
            "pub(crate) async fn outbound() {\n    let _ = GateInput { delegates: true };\n}\n"
        )
        .iter()
        .all(|f| !f.contains("delegates: true")),
        "the outbound route is the one place a step delegates"
    );
}
