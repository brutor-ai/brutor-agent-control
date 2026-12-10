// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Class guard — an attempt's outcome is never manufactured by sending a
//! stand-in request.
//!
//! The MCP route reported its own first-byte timeout as the error of a
//! zero-timeout request to `http://192.0.2.0/`, expecting a timeout error.
//! What that request yields is decided by the network it meets: a refused or
//! unroutable connection beats a zero timeout, so it is often a connection
//! error, which the retry layer reads as "never reached the upstream" — and
//! a `tools/call` that had reached it was sent again (seen as 2 of 33 loaded
//! runs of `services::retry`'s tests; 100 of 100 against a refusing address).
//! A caller's own cut is `retry::AttemptError::NoAnswer`.
//!
//! A source scan, house style: the shape is a request built only for its
//! error — a zero timeout, or a documentation address (RFC 5737) as the
//! destination — and a new copy of it passes every test run on a network
//! where it happens to time out.

#[path = "support/roots.rs"]
mod roots;

use std::fs;
use std::path::{Path, PathBuf};

use regex_lite::Regex;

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

/// Production text: everything before the first `#[cfg(test)]`, comment
/// lines dropped.
fn production(src: &str) -> String {
    let prod = src.split("#[cfg(test)]").next().unwrap_or("");
    prod.lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// A request built for its error: a zero timeout, or a URL whose host is a
/// documentation address (192.0.2/24, 198.51.100/24, 203.0.113/24).
fn stand_in_request() -> Regex {
    Regex::new(
        r#"(?s)\.timeout\(\s*(std::time::)?Duration::(ZERO|from_(secs|millis|micros|nanos)\(\s*0\s*\))\s*\)|"https?://(192\.0\.2|198\.51\.100|203\.0\.113)\.\d+"#,
    )
    .unwrap()
}

#[test]
fn the_detector_flags_the_old_shape() {
    let re = stand_in_request();
    // The route's construction before the fix.
    let old = r#"Err(http_client
                                .get("http://192.0.2.0/")
                                .timeout(std::time::Duration::ZERO)
                                .send()"#;
    assert!(re.is_match(old));
    assert!(re.is_match(".timeout(Duration::ZERO)"));
    assert!(re.is_match(".timeout( Duration::from_millis(0) )"));
    assert!(re.is_match(r#".post("https://203.0.113.9:8443/x")"#));
    // Not the shape: a real timeout, an address in a CIDR allow-list.
    assert!(!re.is_match(".timeout(Duration::from_millis(50))"));
    assert!(!re.is_match(r#"with_allowed(&["192.0.2.0/24"])"#));
}

#[test]
fn no_attempt_outcome_is_manufactured_by_a_stand_in_request() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    rust_files(&root.join("src"), &mut files);
    // The Enterprise workspace too, where this repository carries it.
    if let Some(enterprise) = roots::tree("enterprise") {
        let before = files.len();
        rust_files(&root.join(enterprise).join("src"), &mut files);
        assert!(files.len() > before + 20, "the Enterprise sources");
    }
    let re = stand_in_request();
    let hits: Vec<String> = files
        .iter()
        .filter(|p| re.is_match(&production(&fs::read_to_string(p).unwrap())))
        .map(|p| p.strip_prefix(root).unwrap_or(p).display().to_string())
        .collect();
    assert!(
        hits.is_empty(),
        "a request sent for its error (report a caller's own cut as \
         retry::AttemptError::NoAnswer): {hits:?}"
    );
}

#[test]
fn the_mcp_route_reports_its_cut_as_no_answer() {
    let route = production(
        &fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/routes/mcp.rs"))
            .unwrap(),
    );
    assert!(
        route.contains("Err(_) => Err(AttemptError::NoAnswer(attempt_timeout)),"),
        "the MCP route's first-byte cut is an AttemptError::NoAnswer"
    );
}
