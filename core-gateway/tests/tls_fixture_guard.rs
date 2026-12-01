// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Guard: every live TLS test reads its fixture (the TLS Valkey, its CA,
//! the server certificate) through ONE function, `tests/common/tls_fixture.rs`'s
//! `fixture()`, which fails the test where the run says TLS is there
//! (`BRUTOR_TEST_TLS=required`, the CI) and the fixture is not.
//!
//! A test that read `BRUTOR_TEST_TLS_*` itself would decide on its own to
//! return early, and pass a run that promised TLS without connecting once.
//! The names of the earlier variables (`BRUTOR_TEST_REDIS_TLS_*`,
//! `BRUTOR_TEST_EXTRA_CA_*`) are forbidden too: they are gone.
//!
//! Proven against the shape it forbids ([`the_scan_catches_a_planted_read`]).

use std::path::{Path, PathBuf};

#[path = "support/roots.rs"]
mod roots;

/// The one file that may name the fixture's variables, and this guard.
const ALLOWED: [&str; 2] = ["tests/common/tls_fixture.rs", "tests/tls_fixture_guard.rs"];

/// A string literal that starts with one of the names: what a read is made
/// of. A comment that names a variable in backticks is no read.
fn forbidden(line: &str) -> bool {
    [
        "BRUTOR_TEST_TLS",
        "BRUTOR_TEST_REDIS_TLS",
        "BRUTOR_TEST_EXTRA_CA",
    ]
    .iter()
    .any(|name| line.contains(&format!("\"{name}")))
}

fn reads_outside_the_fixture(root: &Path) -> Vec<String> {
    let mut found = Vec::new();
    let mut stack: Vec<PathBuf> = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = std::fs::read_dir(&dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display()));
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            if path.is_dir() {
                if name != "target" {
                    stack.push(path);
                }
            } else if name.ends_with(".rs") && !ALLOWED.iter().any(|a| path.ends_with(a)) {
                let text = std::fs::read_to_string(&path).unwrap_or_default();
                for (n, line) in text.lines().enumerate() {
                    if forbidden(line) {
                        found.push(format!("{}:{}", path.display(), n + 1));
                    }
                }
            }
        }
    }
    found.sort();
    found
}

#[test]
fn every_tls_test_reads_the_fixture_through_test_tls() {
    let root = roots::tree("community").expect("the Community tree");
    let mut found = Vec::new();
    for dir in ["src", "tests", "benches", "crates"] {
        found.extend(reads_outside_the_fixture(&root.join(dir)));
    }
    // The Enterprise workspace, where the run has it.
    if let Some(enterprise) = roots::tree("enterprise") {
        for dir in ["src", "tests"] {
            found.extend(reads_outside_the_fixture(&enterprise.join(dir)));
        }
    }
    assert!(
        found.is_empty(),
        "the TLS fixture is read outside tests/common/tls_fixture.rs (use test_tls::fixture()):\n{}",
        found.join("\n")
    );
}

#[test]
fn the_scan_catches_a_planted_read() {
    let dir = std::env::temp_dir().join(format!("brutor-tls-guard-{}", std::process::id()));
    std::fs::create_dir_all(dir.join("nested")).unwrap();
    std::fs::write(
        dir.join("nested/a.rs"),
        "let url = std::env::var(\"BRUTOR_TEST_TLS_REDIS_URL\");\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("b.rs"),
        "fn f() {}\nlet ca = std::env::var(\"BRUTOR_TEST_REDIS_TLS_CA\");\n",
    )
    .unwrap();
    std::fs::create_dir_all(dir.join("tests/common")).unwrap();
    std::fs::write(
        dir.join("tests/common/tls_fixture.rs"),
        "\"BRUTOR_TEST_TLS\"\n",
    )
    .unwrap();
    // The fixture's name elsewhere is no exemption.
    std::fs::write(
        dir.join("nested/tls_fixture.rs"),
        "\"BRUTOR_TEST_TLS_CA\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("c.rs"),
        "/// Fails where `BRUTOR_TEST_TLS=required`.\nfn nothing() {}\n",
    )
    .unwrap();
    let found = reads_outside_the_fixture(&dir);
    std::fs::remove_dir_all(&dir).unwrap();
    assert_eq!(found.len(), 3, "{found:?}");
    assert!(
        found.iter().any(|f| f.ends_with("nested/tls_fixture.rs:1")),
        "{found:?}"
    );
    assert!(
        found.iter().any(|f| f.ends_with("nested/a.rs:1")),
        "{found:?}"
    );
    assert!(found.iter().any(|f| f.ends_with("b.rs:2")), "{found:?}");
}
