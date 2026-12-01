// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Guard: every call to Redis goes through the store's connection.
//!
//! A paused Redis keeps its sockets open and answers nothing; a call with
//! no deadline then waits for as long as its client does, and a request
//! that makes it is never answered. `store::StoreConn` is the one way to
//! Redis: every command it sends runs under the store's deadline, is not
//! sent at all while the store is known to be unreachable, and records what
//! it found. So no code outside the places below may hold a connection of
//! its own:
//!
//! * the store's connection itself (`usage_state/store.rs`);
//! * the builder, which connects at start, and the constructors it hands
//!   that connection to, which wrap it (`AppState::new`,
//!   `UsageState::new`);
//! * the single-instance lease, taken at start before there is a state to
//!   wrap it in, and renewed by its own task.
//!
//! The store's connection without the short-circuit
//! (`without_short_circuit`, still under the deadline) is for the calls
//! that must reach a store known to be unreachable: the watch's probe, which
//! is how an outage ends, and the operator's recycle of the connection.

#[path = "support/roots.rs"]
mod roots;

use std::fs;
use std::path::{Path, PathBuf};

/// Names that hold or open a Redis connection other than the store's.
const RAW_CONNECTIONS: [&str; 9] = [
    "ConnectionManager",
    "MultiplexedConnection",
    "get_multiplexed_async_connection",
    "get_multiplexed_tokio_connection",
    "get_connection_manager",
    "get_async_connection",
    "redis::aio::Connection",
    "redis::Connection",
    ".get_connection(",
];

/// The files that may name a raw connection, and why.
const RAW_ALLOWED: [(&str, &str); 5] = [
    (
        "src/services/cache/usage_state/store.rs",
        "the store's connection",
    ),
    ("src/builder.rs", "connects at start"),
    (
        "src/services/mod.rs",
        "AppState::new wraps the builder's connection",
    ),
    (
        "src/services/cache/usage_state.rs",
        "UsageState::new wraps it",
    ),
    (
        "src/services/instance_lease.rs",
        "taken at start, before any state; renewed by its own task",
    ),
];

/// The calls that reach a store known to be unreachable.
const SHORT_CIRCUIT_BYPASS: &str = "without_short_circuit(";
const BYPASS_ALLOWED: [(&str, &str); 3] = [
    ("src/services/cache/usage_state/store.rs", "defines it"),
    ("src/services/cache/usage_state.rs", "the watch's probe"),
    (
        "src/services/cache/usage_state/scope_ops.rs",
        "the operator's recycle",
    ),
];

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

/// Production sources: the Community crate, and the Enterprise one where
/// this repository carries it. Paths are given from the workspace root
/// (`src/...`, `enterprise/src/...`).
fn production_files() -> Vec<(String, String)> {
    let mut paths = Vec::new();
    rust_files(Path::new("src"), &mut paths);
    let mut out: Vec<(String, String)> = paths
        .into_iter()
        .map(|p| {
            let text = fs::read_to_string(&p).unwrap();
            (p.to_string_lossy().replace('\\', "/"), text)
        })
        .collect();
    if let Some(enterprise) = roots::tree("enterprise") {
        let mut ent = Vec::new();
        rust_files(&enterprise.join("src"), &mut ent);
        for p in ent {
            let rel = p
                .strip_prefix(&enterprise)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            out.push((format!("enterprise/{rel}"), fs::read_to_string(&p).unwrap()));
        }
    }
    out
}

/// Production code only: everything before the file's test module.
fn production(src: &str) -> &str {
    src.split("#[cfg(test)]\nmod tests").next().unwrap_or(src)
}

/// Every line of `src` (as `line: text`) that names one of `needles`,
/// comments aside.
fn naming(src: &str, needles: &[&str]) -> Vec<String> {
    production(src)
        .lines()
        .enumerate()
        .filter(|(_, l)| {
            let code = l.split("//").next().unwrap_or("");
            needles.iter().any(|n| names(code, n))
        })
        .map(|(i, l)| format!("{}: {}", i + 1, l.trim()))
        .collect()
}

/// Whether `code` names `needle` as a whole name (`redis::aio::Connection`
/// is not `redis::aio::ConnectionLike`, the trait every connection is).
fn names(code: &str, needle: &str) -> bool {
    let word = |c: char| c.is_ascii_alphanumeric() || c == '_';
    code.match_indices(needle).any(|(at, _)| {
        let ends_in_word = needle.chars().last().is_some_and(word);
        let starts_in_word = needle.chars().next().is_some_and(word);
        let after_ok = !ends_in_word || !code[at + needle.len()..].starts_with(word);
        let before_ok = !starts_in_word || !code[..at].ends_with(word);
        after_ok && before_ok
    })
}

fn offences(files: &[(String, String)]) -> Vec<String> {
    let mut found = Vec::new();
    for (name, text) in files {
        if !RAW_ALLOWED.iter().any(|(f, _)| f == name) {
            for l in naming(text, &RAW_CONNECTIONS) {
                found.push(format!("{name}:{l} (a Redis connection of its own)"));
            }
        }
        if !BYPASS_ALLOWED.iter().any(|(f, _)| f == name) {
            for l in naming(text, &[SHORT_CIRCUIT_BYPASS]) {
                found.push(format!("{name}:{l} (asks a store known to be unreachable)"));
            }
        }
    }
    found
}

#[test]
fn every_redis_call_goes_through_the_stores_connection() {
    let files = production_files();
    assert!(
        files
            .iter()
            .any(|(n, _)| n.ends_with("usage_state/store.rs")),
        "the guard reads the sources from the workspace root"
    );
    let found = offences(&files);
    assert!(
        found.is_empty(),
        "Redis is reached only through `store::StoreConn` (the store's deadline, and no call \
         while the store is known unreachable). Take the state's `redis` (a `StoreConn`) \
         instead:\n{}",
        found.join("\n")
    );
}

#[test]
fn every_allowed_file_still_exists() {
    let files = production_files();
    for (f, why) in RAW_ALLOWED.iter().chain(BYPASS_ALLOWED.iter()) {
        assert!(
            files.iter().any(|(n, _)| n == f),
            "{f} ({why}) is allowed but gone: drop it from the list"
        );
    }
}

#[test]
fn the_guard_catches_a_connection_of_its_own() {
    let planted = |text: &str| offences(&[("src/services/router_state.rs".into(), text.into())]);
    // The shape that shipped: a service holding the manager and calling it
    // with no deadline.
    let shipped =
        "pub struct RouterState {\n    redis: Option<redis::aio::ConnectionManager>,\n}\n";
    assert_eq!(planted(shipped).len(), 1, "{:?}", planted(shipped));
    // A connection opened on the side.
    let side = "let mut c = client.get_multiplexed_async_connection().await?;\n";
    assert_eq!(planted(side).len(), 1);
    // A request path that skips the short-circuit.
    let bypass = "let mut c = redis.without_short_circuit();\n";
    assert_eq!(planted(bypass).len(), 1);
    // The trait every connection is, which code may be generic over.
    let generic = "pub async fn read(c: &mut (impl redis::aio::ConnectionLike + Send)) {}\n";
    assert!(planted(generic).is_empty(), "{:?}", planted(generic));
    // What is allowed: the store's connection, comments, and test modules.
    let fine = "redis: Option<StoreConn>,\n// was a ConnectionManager\n\
                #[cfg(test)]\nmod tests {\n    fn f(_: redis::aio::ConnectionManager) {}\n}\n";
    assert!(planted(fine).is_empty(), "{:?}", planted(fine));
}
