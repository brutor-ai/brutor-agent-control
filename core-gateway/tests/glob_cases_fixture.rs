// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! One glob, held to one table.
//!
//! Agent grant targets, run-policy `applies_to` and matcher globs, the
//! `glob` operator of a run policy's `where`, named action patterns and the
//! condition index all match with one function, and
//! `tests/fixtures/glob_cases.json` states what it means: `*` any run of
//! characters, `?` exactly one character that is not `/`. The control plane
//! reads the same table, so both planes agree on every case.

use brutor_gateway_core::services::{agent_authz, run_policy};
use serde_json::Value;

const TABLE: &str = include_str!("fixtures/glob_cases.json");

#[test]
fn every_glob_in_the_gateway_follows_the_table() {
    let t: Value = serde_json::from_str(TABLE).unwrap();
    assert_eq!(t["schema"], "brutor/glob-cases/1");
    let cases = t["cases"].as_array().unwrap();
    assert!(cases.len() >= 30);
    let mut failures = Vec::new();
    for c in cases {
        let (p, s) = (c["pattern"].as_str().unwrap(), c["text"].as_str().unwrap());
        let want = c["expect"].as_bool().unwrap();
        for (name, got) in [
            ("agent_authz::glob_match", agent_authz::glob_match(p, s)),
            ("run_policy::glob_match", run_policy::glob_match(p, s)),
        ] {
            if got != want {
                failures.push(format!("{name}({p:?}, {s:?}) = {got}, want {want}"));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
