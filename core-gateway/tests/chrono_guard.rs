// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Guard: time is `brutor_time`, never chrono.
//!
//! chrono is unmaintained (RUSTSEC-2026-0543). Every instant is a
//! `brutor_time::UtcDateTime` (jiff underneath), which writes and reads the
//! platform's wire format in one place; a chrono value written to JSON, an
//! audit hash or a signed payload would be a second format beside it.
//!
//! One use remains, because a dependency's API needs it: CEL's timestamp
//! value is a chrono type (`cel::Value::Timestamp`), built in
//! `services::cel_profile::timestamp_of`. chrono stays in Cargo.lock
//! through cel's default `chrono` feature (CEL's `timestamp()` and
//! `duration()`), and the root manifest names it once, without its clock.
//!
//! What fails, in `src/`, `crates/*/src`, `tests/`, `benches/` and the
//! Enterprise workspace's `src/`, `tests/` and `benches/`:
//! * code (not a comment) naming `chrono`, except that one line;
//! * a manifest other than the root's naming chrono, or the root's naming it
//!   with its default features (the clock).

#[path = "support/roots.rs"]
mod roots;

use std::fs;
use std::path::{Path, PathBuf};

/// The one line allowed to name chrono, in the one file.
const CEL_BRIDGE_FILE: &str = "src/services/cel_profile.rs";
const CEL_BRIDGE_LINE: &str = "match chrono::DateTime::from_timestamp(unix, 0) {";

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() {
            if p.file_name().is_some_and(|n| n == "target") {
                continue;
            }
            rust_files(&p, out);
        } else if p.extension().and_then(|s| s.to_str()) == Some("rs") {
            out.push(p);
        }
    }
}

fn is_cel_bridge(name: &str) -> bool {
    name.replace('\\', "/").ends_with(CEL_BRIDGE_FILE)
}

/// Whether `code` names chrono: the word, not a word that contains it
/// (`synchronous`).
fn names_chrono(code: &str) -> bool {
    let word = |c: Option<char>| c.is_some_and(|c| c.is_alphanumeric() || c == '_');
    code.match_indices("chrono").any(|(i, m)| {
        !word(code[..i].chars().next_back()) && !word(code[i + m.len()..].chars().next())
    })
}

/// Every offence in one file's text, as `name:line: text`.
fn offences(name: &str, text: &str) -> Vec<String> {
    let mut found = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let code = line.split("//").next().unwrap_or("");
        if !names_chrono(code) {
            continue;
        }
        if is_cel_bridge(name) && line.trim() == CEL_BRIDGE_LINE {
            continue;
        }
        found.push(format!("{name}:{}: {}", i + 1, line.trim()));
    }
    found
}

fn scanned_files() -> Vec<PathBuf> {
    let community = roots::tree("community").expect("the Community root");
    let mut files = Vec::new();
    for dir in ["src", "tests", "benches"] {
        rust_files(&community.join(dir), &mut files);
    }
    if let Ok(crates) = fs::read_dir(community.join("crates")) {
        for c in crates.flatten() {
            rust_files(&c.path().join("src"), &mut files);
            rust_files(&c.path().join("tests"), &mut files);
        }
    }
    if let Some(ent) = roots::tree("enterprise") {
        for dir in ["src", "tests", "benches"] {
            rust_files(&ent.join(dir), &mut files);
        }
    }
    files
}

#[test]
fn no_code_names_chrono_but_the_cel_bridge() {
    let files = scanned_files();
    assert!(
        files.len() > 100,
        "the scan read the sources: {}",
        files.len()
    );
    let mut found = Vec::new();
    let mut bridge = 0;
    for f in &files {
        // This guard names chrono in its strings and plants.
        if f.ends_with("chrono_guard.rs") {
            continue;
        }
        let name = f.display().to_string();
        let text = fs::read_to_string(f).unwrap();
        if is_cel_bridge(&name) {
            bridge += text.lines().filter(|l| l.trim() == CEL_BRIDGE_LINE).count();
        }
        found.extend(offences(&name, &text));
    }
    assert_eq!(bridge, 1, "the CEL bridge is where the guard expects it");
    assert!(
        found.is_empty(),
        "chrono named outside the CEL bridge; use brutor_time::UtcDateTime / \
         jiff (the wire format lives in brutor-time):\n{}",
        found.join("\n")
    );
}

fn chrono_lines(text: &str) -> Vec<String> {
    text.lines()
        .filter(|l| {
            let t = l.trim_start();
            t.starts_with("chrono ")
                || t.starts_with("chrono=")
                || t.starts_with("[dependencies.chrono]")
        })
        .map(str::to_owned)
        .collect()
}

#[test]
fn only_the_root_manifest_names_chrono_and_without_its_clock() {
    let community = roots::tree("community").expect("the Community root");
    let root = fs::read_to_string(community.join("Cargo.toml")).unwrap();
    let lines = chrono_lines(&root);
    assert_eq!(
        lines.len(),
        1,
        "the root crate names chrono once: {lines:?}"
    );
    assert!(
        lines[0].contains("default-features = false") && !lines[0].contains("features = ["),
        "chrono without its default features (no clock, no serde): {}",
        lines[0]
    );
    let mut others = Vec::new();
    if let Ok(crates) = fs::read_dir(community.join("crates")) {
        for c in crates.flatten() {
            others.push(c.path().join("Cargo.toml"));
        }
    }
    if let Some(ent) = roots::tree("enterprise") {
        others.push(ent.join("Cargo.toml"));
    }
    for m in others {
        if let Ok(text) = fs::read_to_string(&m) {
            assert!(
                chrono_lines(&text).is_empty(),
                "{} names chrono",
                m.display()
            );
        }
    }
}

/// The guard catches each shape it forbids, and lets comments and the
/// bridge pass.
#[test]
fn the_guard_catches_chrono() {
    let planted = r#"
use chrono::{DateTime, Utc};
fn now() -> chrono::DateTime<chrono::Utc> { chrono::Utc::now() }
let t = sqlx::types::chrono::Utc::now();
match chrono::DateTime::from_timestamp(unix, 0) {
"#;
    assert_eq!(offences("src/services/other.rs", planted).len(), 4);
    let allowed = r#"
// chrono is named here only in a comment
fn ok() -> brutor_time::UtcDateTime { brutor_time::UtcDateTime::now() }
sqlx::query("SET synchronous_commit = on"); let chronology = 1;
    match chrono::DateTime::from_timestamp(unix, 0) {
"#;
    assert!(offences("src/services/cel_profile.rs", allowed).is_empty());
    assert_eq!(offences("src/services/other.rs", allowed).len(), 1);
}
