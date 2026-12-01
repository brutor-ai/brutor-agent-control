// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Guard: the guardrail `annotate` entry point stays pure, and stays
//! uncalled in the Community gateway.
//!
//! `GuardrailOrchestrator::annotate` runs a guardrail's detectors and hands
//! back what they found, for a caller that decides with the findings itself.
//! It must apply nothing: an annotation that blocked, redacted, raised an
//! alert, moved a counter or wrote an audit record would be a second,
//! unaccounted enforcement path. And no Community route may call it, or
//! build an orchestrator for it: on a governed call the guardrail is
//! enforced through `run`, never merely annotated.
//!
//! What fails:
//! * inside `annotate`'s body, a call into the action, alert, audit, metric
//!   or limit paths (the needle list below);
//! * a call to `.annotate(` in the Community crate's production code;
//! * `SurfaceKind::Annotator` in the Community crate's production code
//!   outside the orchestrator.

#[path = "support/roots.rs"]
mod roots;

use std::fs;
use std::path::{Path, PathBuf};

/// What `annotate` may not call.
const FORBIDDEN_IN_BODY: &[&str] = &[
    "apply_redactions",
    "record_guardrail_",
    "record_metric(",
    "proxy_metrics",
    "run_end::",
    "system_alerts",
    "assurance_inbox",
    "background_writer",
    "audit",
    "usage_state",
    "limits::",
    "CheckOutcome::",
    "Action::Block =>",
    "spawn_raise",
    "sqlx::",
    "redis::",
];

const ORCHESTRATOR: &str = "src/services/guardrails/orchestrator.rs";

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

/// The production part of a source file: everything before its first test
/// module.
fn production_part(text: &str) -> &str {
    match text.find("#[cfg(test)]") {
        Some(i) => &text[..i],
        None => text,
    }
}

/// The body of `pub async fn annotate(`, by brace matching.
fn annotate_body(text: &str) -> Option<&str> {
    let start = text.find("pub async fn annotate(")?;
    let open = start + text[start..].find('{')?;
    let mut depth = 0usize;
    for (i, c) in text[open..].char_indices() {
        match c {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(&text[open..=open + i]);
                }
            }
            _ => {}
        }
    }
    None
}

/// What the body calls that it may not.
fn body_offences(body: &str) -> Vec<String> {
    body.lines()
        .filter_map(|l| {
            let code = l.split("//").next().unwrap_or("");
            FORBIDDEN_IN_BODY
                .iter()
                .find(|n| code.contains(*n))
                .map(|n| format!("{n}: {}", l.trim()))
        })
        .collect()
}

/// Community production code that calls or builds an annotator.
fn caller_offences(name: &str, text: &str) -> Vec<String> {
    let is_orchestrator = name.replace('\\', "/").ends_with(ORCHESTRATOR);
    production_part(text)
        .lines()
        .enumerate()
        .filter_map(|(i, l)| {
            let code = l.split("//").next().unwrap_or("");
            let calls = code.contains(".annotate(");
            let builds = code.contains("SurfaceKind::Annotator") && !is_orchestrator;
            (calls || builds).then(|| format!("{name}:{}: {}", i + 1, l.trim()))
        })
        .collect()
}

#[test]
fn annotate_applies_nothing() {
    let community = roots::tree("community").expect("the Community root");
    let text = fs::read_to_string(community.join(ORCHESTRATOR)).unwrap();
    let body = annotate_body(production_part(&text)).expect("annotate is defined");
    assert!(
        body.contains("self.resolve("),
        "annotate runs each detector down the same ladder as run"
    );
    let found = body_offences(body);
    assert!(
        found.is_empty(),
        "annotate calls into an action, alert, audit, metric or limit path:\n{}",
        found.join("\n")
    );
}

#[test]
fn no_community_code_calls_or_builds_an_annotator() {
    let community = roots::tree("community").expect("the Community root");
    let mut files = Vec::new();
    rust_files(&community.join("src"), &mut files);
    assert!(
        files.len() > 100,
        "the scan read the sources: {}",
        files.len()
    );
    let mut found = Vec::new();
    for f in &files {
        let text = fs::read_to_string(f).unwrap();
        found.extend(caller_offences(&f.display().to_string(), &text));
    }
    assert!(
        found.is_empty(),
        "the Community gateway calls annotate or builds an annotator; governed calls \
         enforce guardrails through run:\n{}",
        found.join("\n")
    );
}

/// The guard catches each shape it forbids.
#[test]
fn the_guard_catches_a_redacting_annotate_and_a_community_caller() {
    let redacting = r#"
    pub async fn annotate(&self, content: &str) -> AnnotateOutcome {
        let current = apply_redactions(content, &spans);
        crate::middleware::run_end::record_guardrail_evidence("c", "pii", "redact");
        AnnotateOutcome { detections: vec![], failed: vec![], fail_closed: false }
    }
"#;
    let body = annotate_body(redacting).unwrap();
    assert_eq!(body_offences(body).len(), 2, "{:?}", body_offences(body));

    let route = r#"
async fn handler(state: State) -> Response {
    let (orch, _) = GuardrailOrchestrator::from_config(&cfg, http, SurfaceKind::Annotator, None);
    let found = orch.annotate(&body).await;
}
#[cfg(test)]
mod tests { fn t() { orch.annotate("x"); } }
"#;
    assert_eq!(
        caller_offences("src/routes/plant.rs", route).len(),
        2,
        "{:?}",
        caller_offences("src/routes/plant.rs", route)
    );
    // The orchestrator itself defines the variant and its tests call it.
    let own =
        "pub enum SurfaceKind { Input, Output, Annotator }\nfn f() { SurfaceKind::Annotator; }";
    assert!(caller_offences(ORCHESTRATOR, own).is_empty());
}
