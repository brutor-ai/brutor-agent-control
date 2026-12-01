// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The witness tests share one process with every other integration test
//! under `cargo test`. They are correct there only if they never read or
//! write the process environment: the kill switch and the outbound policy
//! reach them as an explicit `witness::Egress`. This guard scans the module
//! for the calls that would bring the process environment back.
//!
//! Plant: `WITNESS_GUARD_PLANT=<file>` scans that file instead (it must be
//! refused).

const FORBIDDEN: &[(&str, &str)] = &[
    ("std::env::set_var", "writes the process environment"),
    ("std::env::remove_var", "writes the process environment"),
    ("env::set_var", "writes the process environment"),
    ("env::remove_var", "writes the process environment"),
    (
        "reload_for_tests",
        "re-reads the process environment other tests write",
    ),
    (
        "witness::egress_enabled()",
        "reads the process's kill switch; use egress_enabled_in(&env)",
    ),
    (
        "witness::register_head(",
        "registers through the process's egress; use register_head_with",
    ),
    (
        "witness::retry_pending(",
        "registers through the process's egress; use retry_pending_with",
    ),
    ("Egress::process()", "uses the process's switch and policy"),
];

fn violations(source: &str) -> Vec<String> {
    source
        .lines()
        .enumerate()
        .filter(|(_, l)| !l.trim_start().starts_with("//"))
        .flat_map(|(n, l)| {
            FORBIDDEN
                .iter()
                .filter(|(needle, _)| l.contains(needle))
                .map(move |(needle, why)| format!("line {}: `{needle}` {why}", n + 1))
        })
        .collect()
}

#[test]
fn the_witness_tests_never_touch_the_process_environment() {
    let path = std::env::var("WITNESS_GUARD_PLANT").unwrap_or_else(|_| {
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/integration/evidence_witness.rs"
        )
        .to_owned()
    });
    let source = std::fs::read_to_string(&path).unwrap();
    let found = violations(&source);
    assert!(found.is_empty(), "{path}:\n{}", found.join("\n"));
}

#[test]
fn the_guard_refuses_each_shape_it_forbids() {
    for (needle, _) in FORBIDDEN {
        assert!(
            !violations(&format!("    {needle}x);")).is_empty(),
            "{needle}"
        );
    }
    assert!(violations("    // std::env::set_var in a comment").is_empty());
}
