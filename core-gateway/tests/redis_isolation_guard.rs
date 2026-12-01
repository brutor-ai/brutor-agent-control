// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Guard: no test chooses its own Redis database.
//!
//! The suite's Redis is the one `TEST_REDIS_URL` names, read in one place
//! (`tests/integration/common.rs`: `test_redis_url`), and keys every writer
//! shares (the spool lists) are put under a namespace of the run's own
//! (`test_redis_namespace`). A test that pinned a database index of its own
//! (`.../13`) met every other worktree's suite on that database whatever
//! `TEST_REDIS_URL` said: their replayers took each other's rows.
//!
//! What fails, in `tests/` and `enterprise/tests/`:
//! * reading `TEST_REDIS_URL` anywhere but `common.rs`;
//! * a `redis://` URL with a database index, unless it is the default in
//!   `common.rs` or a fixture that never connects (a `*.test` host, or
//!   port 1);
//! * replacing the database of a URL (`format!("{}/<n>", …)`).

#[path = "support/roots.rs"]
mod roots;

use std::fs;
use std::path::{Path, PathBuf};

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

/// Every offence in one file's text, as `line: text`.
fn offences(name: &str, text: &str) -> Vec<String> {
    let is_common = name.ends_with("tests/integration/common.rs");
    let url = regex_lite::Regex::new(r#"redis://([^"/\s]*)/(\d+)"#).unwrap();
    // The format string of a database replacement, on its own line or not.
    let rebase = regex_lite::Regex::new(r#""\{\}/\d+""#).unwrap();
    let mut found = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let at = || format!("{name}:{}: {}", i + 1, line.trim());
        if line.contains("\"TEST_REDIS_URL\"") && line.contains("env::var") && !is_common {
            found.push(at());
        }
        for c in url.captures_iter(line) {
            let authority = &c[1];
            let host = authority.rsplit('@').next().unwrap_or("");
            let never_connects = host.ends_with(".test")
                || host.ends_with(".test:6379")
                || host.ends_with(":1")
                || host.contains("{port}");
            let is_default = is_common && line.contains("DEFAULT_TEST_REDIS_URL");
            if !never_connects && !is_default {
                found.push(at());
            }
        }
        if rebase.is_match(line) {
            found.push(at());
        }
    }
    found
}

#[test]
fn no_test_pins_a_redis_database_of_its_own() {
    let community = roots::tree("community").expect("the Community root");
    let mut files = Vec::new();
    rust_files(&community.join("tests"), &mut files);
    if let Some(ent) = roots::tree("enterprise") {
        rust_files(&ent.join("tests"), &mut files);
    }
    assert!(files.len() > 50, "the scan read the tests: {}", files.len());
    let mut found = Vec::new();
    for f in &files {
        // This file names the shapes it forbids.
        if f.ends_with("tests/redis_isolation_guard.rs") {
            continue;
        }
        let text = fs::read_to_string(f).unwrap();
        found.extend(offences(&f.display().to_string(), &text));
    }
    assert!(
        found.is_empty(),
        "tests choose their own Redis database; take it from common::test_redis_url and \
         namespace shared keys with common::test_redis_namespace:\n{}",
        found.join("\n")
    );
}

/// The guard catches each shape it forbids, and lets the allowed ones pass.
#[test]
fn the_guard_catches_a_pinned_database() {
    let planted = r#"
        let url = std::env::var("TEST_REDIS_URL").unwrap_or_else(|_| "redis://127.0.0.1:6379/15".into());
        let url = format!(
            "{}/13",
            url.rsplit_once('/').map(|(b, _)| b).unwrap_or(&url)
        );
        let fixed = "redis://localhost:6379/14";
    "#;
    let found = offences("tests/integration/planted.rs", planted);
    assert_eq!(found.len(), 4, "{found:#?}");

    let allowed = r#"
        ("REDIS_URL", "redis://redis.test:6379/0"),
        const UNREACHABLE: &str = "redis://127.0.0.1:1/0";
        let url = common::test_redis_url();
    "#;
    assert!(offences("tests/integration/fine.rs", allowed).is_empty());
    let common = r#"
        std::env::var("TEST_REDIS_URL").unwrap_or_else(|_| DEFAULT_TEST_REDIS_URL.to_string())
        pub const DEFAULT_TEST_REDIS_URL: &str = "redis://127.0.0.1:6379/15";
    "#;
    assert!(offences("x/tests/integration/common.rs", common).is_empty());
}
