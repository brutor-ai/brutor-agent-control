// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Guard: one CEL engine, behind one profile.
//!
//! Every CEL expression the gateway compiles or evaluates goes through
//! `src/services/cel_profile.rs`: its compile rules (variables, functions,
//! literal paths, depth, cost), its restrictive resolution and its stack
//! protection apply to every caller only because no caller reaches the
//! crate around it. A module that compiles or evaluates CEL itself gets
//! none of them.
//!
//! What fails, in production code (`src/`, `enterprise/src/`, `crates/*/src`):
//! * compiling or parsing CEL (`Program::compile(`, `cel::parser`,
//!   `cel::Parser`) outside the profile;
//! * building a CEL context or environment (`cel::Context`, `cel::Env`)
//!   outside the profile;
//! * a manifest that names the `cel` crate twice, or anywhere but the root
//!   crate.

#[path = "support/roots.rs"]
mod roots;

use std::fs;
use std::path::{Path, PathBuf};

const NEEDLES: &[&str] = &[
    "Program::compile(",
    "cel::parser",
    "cel::Parser",
    "cel::Context",
    "cel::Env",
    "Context::with_env(",
];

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

/// The profile itself, and its own tests.
fn is_the_profile(p: &Path) -> bool {
    let s = p.to_string_lossy().replace('\\', "/");
    s.ends_with("src/services/cel_profile.rs") || s.contains("src/services/cel_profile/")
}

/// Every offence in one file's text, as `name:line: text`.
fn offences(name: &str, text: &str) -> Vec<String> {
    let mut found = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let code = line.split("//").next().unwrap_or("");
        if NEEDLES.iter().any(|n| code.contains(n)) {
            found.push(format!("{name}:{}: {}", i + 1, line.trim()));
        }
    }
    found
}

fn production_files() -> Vec<PathBuf> {
    let community = roots::tree("community").expect("the Community root");
    let mut files = Vec::new();
    rust_files(&community.join("src"), &mut files);
    if let Ok(crates) = fs::read_dir(community.join("crates")) {
        for c in crates.flatten() {
            rust_files(&c.path().join("src"), &mut files);
        }
    }
    if let Some(ent) = roots::tree("enterprise") {
        rust_files(&ent.join("src"), &mut files);
    }
    files
}

#[test]
fn cel_is_compiled_and_evaluated_only_by_the_profile() {
    let files = production_files();
    assert!(
        files.len() > 100,
        "the scan read the sources: {}",
        files.len()
    );
    assert!(
        files.iter().any(|f| is_the_profile(f)),
        "the profile itself is where the scan expects it"
    );
    let mut found = Vec::new();
    for f in files.iter().filter(|f| !is_the_profile(f)) {
        let text = fs::read_to_string(f).unwrap();
        found.extend(offences(&f.display().to_string(), &text));
    }
    assert!(
        found.is_empty(),
        "CEL is compiled or evaluated outside services::cel_profile; call the profile \
         (cel_profile::compile / compile_with, evaluate, evaluate_bool, StepScope):\n{}",
        found.join("\n")
    );
}

#[test]
fn the_manifests_name_one_cel_dependency() {
    let community = roots::tree("community").expect("the Community root");
    let root = fs::read_to_string(community.join("Cargo.toml")).unwrap();
    let cel_lines = |text: &str| {
        text.lines()
            .filter(|l| {
                let t = l.trim_start();
                t.starts_with("cel ")
                    || t.starts_with("cel=")
                    || t.starts_with("[dependencies.cel]")
            })
            .count()
    };
    assert_eq!(cel_lines(&root), 1, "the root crate names cel once");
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
            assert_eq!(cel_lines(&text), 0, "{} names cel", m.display());
        }
    }
}

/// The guard catches each shape it forbids, and lets comments and the
/// profile's own calls pass.
#[test]
fn the_guard_catches_a_second_engine() {
    let planted = r#"
fn sneak(src: &str) -> bool {
    let p = cel::Program::compile(src).unwrap();
    let ctx = cel::Context::default();
    let env = cel::Env::stdlib();
    let parsed = cel::parser::Parser::new().parse(src);
    true
}
use cel::Program;
fn sneak2(src: &str) { let _ = Program::compile(src); }
"#;
    assert_eq!(
        offences("planted.rs", planted).len(),
        5,
        "{:?}",
        offences("planted.rs", planted)
    );
    let allowed = r#"
// cel::Program::compile( is named here only in a comment
fn ok(src: &str) { let _ = crate::services::cel_profile::compile(&LEDGER, src); }
pub program: cel::Program,
"#;
    assert!(offences("allowed.rs", allowed).is_empty());
}
