// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The SPIFFE ID parser, held to the shared cases in
//! `tests/fixtures/spiffe_id_cases.json`. The control plane's parser reads
//! the same file from this repository, so both planes accept and refuse the
//! same IDs for the same reasons.

use brutor_gateway_core::services::spiffe_id::{Invalid, parse, workload_subject};
use serde_json::Value;

const FIXTURE: &str = include_str!("fixtures/spiffe_id_cases.json");

fn fixture() -> Value {
    let fixture: Value = serde_json::from_str(FIXTURE).expect("the fixture is JSON");
    assert_eq!(
        fixture["schema"], "brutor/spiffe-id-cases/1",
        "the fixture's schema"
    );
    fixture
}

fn section<'a>(fixture: &'a Value, name: &str) -> &'a Vec<Value> {
    let cases = fixture[name].as_array().expect("a list of cases");
    assert!(!cases.is_empty(), "{name} is empty");
    cases
}

fn text<'a>(case: &'a Value, member: &str) -> &'a str {
    case[member]
        .as_str()
        .unwrap_or_else(|| panic!("{case}: no {member}"))
}

/// A workload subject: a SPIFFE ID with a path, in the issuer's trust domain.
fn subject_verdict(id: &str, issuer_trust_domain: &str) -> String {
    match workload_subject(id, issuer_trust_domain) {
        Err(problem) => problem.as_str().to_owned(),
        Ok(_) => "ok".to_owned(),
    }
}

#[test]
fn the_reasons_are_this_crates() {
    let fixture = fixture();
    let names: Vec<&str> = Invalid::ALL.iter().map(|r| r.as_str()).collect();
    assert_eq!(fixture["reasons"], serde_json::json!(names));
}

#[test]
fn every_case_is_well_formed() {
    let fixture = fixture();
    let reasons: Vec<&str> = Invalid::ALL.iter().map(|r| r.as_str()).collect();
    for case in section(&fixture, "valid") {
        let id = text(case, "id");
        let trust_domain = text(case, "trust_domain");
        let path = text(case, "path");
        assert_eq!(id, format!("spiffe://{trust_domain}{path}"), "{id}");
        assert_eq!(case["has_path"], !path.is_empty(), "{id}");
    }
    for case in section(&fixture, "invalid") {
        assert!(
            reasons.contains(&text(case, "reason")),
            "{}: unknown reason",
            text(case, "name")
        );
    }
    for case in section(&fixture, "subject_cases") {
        let expect = text(case, "expect");
        assert!(
            ["ok", "no_path", "trust_domain_mismatch"].contains(&expect)
                || reasons.contains(&expect),
            "{}: unknown verdict {expect}",
            text(case, "id")
        );
    }
    // Every rule is exercised, and the two length limits at both edges.
    for reason in &reasons {
        assert!(
            section(&fixture, "invalid")
                .iter()
                .any(|case| text(case, "reason") == *reason),
            "no invalid case for {reason}"
        );
    }
    let longest = section(&fixture, "valid")
        .iter()
        .map(|case| text(case, "id").len())
        .max();
    assert_eq!(longest, Some(2048));
}

#[test]
fn every_valid_id_parses() {
    let fixture = fixture();
    let mut failures = Vec::new();
    for case in section(&fixture, "valid") {
        let id = text(case, "id");
        match parse(id) {
            Ok(parsed)
                if parsed.trust_domain == text(case, "trust_domain")
                    && parsed.path == text(case, "path") => {}
            got => failures.push(format!("{}: got {got:?}", text(case, "name"))),
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn every_invalid_id_is_refused_for_its_reason() {
    let fixture = fixture();
    let mut failures = Vec::new();
    for case in section(&fixture, "invalid") {
        let got = parse(text(case, "id"));
        if got.clone().map_err(Invalid::as_str) != Err(text(case, "reason")) {
            failures.push(format!(
                "{}: expected {}, got {got:?}",
                text(case, "name"),
                text(case, "reason")
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn every_subject_case() {
    let fixture = fixture();
    let mut failures = Vec::new();
    for case in section(&fixture, "subject_cases") {
        let got = subject_verdict(text(case, "id"), text(case, "issuer_trust_domain"));
        if got != text(case, "expect") {
            failures.push(format!(
                "{}: expected {}, got {got}",
                text(case, "id"),
                text(case, "expect")
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
