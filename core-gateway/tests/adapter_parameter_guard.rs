// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Adapter-parameter guard: the behavioural guard over every adapter's
//! parameter handling covers every provider the gateway dispatches to.
//!
//! The bug class: an adapter removed a parameter it had no field for and the
//! request was sent without it, answered `200` — `response_format:
//! json_object` to Claude, penalties and seeds to Gemini, a named tool choice
//! turned into "any tool" for Mistral. `services/llm_adapter/parameter_guard.rs`
//! drives every adapter with every known chat parameter and fails on a
//! parameter that is neither sent, translated (and declared), nor refused.
//! That guard is only as wide as its provider list: a provider name added to
//! `get_adapter` without being added there would be unguarded. This scan
//! keeps the two lists together.

use std::fs;

const REGISTRY: &str = "src/services/llm_adapter/mod.rs";
const GUARD: &str = "src/services/llm_adapter/parameter_guard.rs";

/// The provider names `get_adapter` matches (the quoted strings of its match
/// arms).
fn dispatched_providers(src: &str) -> Vec<String> {
    let start = src
        .find("pub fn get_adapter(")
        .expect("get_adapter not found");
    let body = &src[start..];
    let end = body.find("\n}\n").expect("end of get_adapter");
    let mut names = Vec::new();
    for line in body[..end].lines() {
        let Some((arms, _)) = line.split_once("=>") else {
            continue;
        };
        let mut rest = arms;
        while let Some(open) = rest.find('"') {
            let after = &rest[open + 1..];
            let Some(close) = after.find('"') else {
                break;
            };
            names.push(after[..close].to_string());
            rest = &after[close + 1..];
        }
    }
    names
}

/// The provider names the behavioural guard drives: the first string of each
/// `(provider, model)` tuple, however the tuple is laid out.
fn guarded_providers(src: &str) -> Vec<String> {
    let start = src
        .find("pub(crate) const PROVIDERS")
        .expect("PROVIDERS not found");
    let body = &src[start..];
    let body = &body[body.find("= &[").expect("PROVIDERS slice") + 4..];
    let body = &body[..body.find("];").expect("end of PROVIDERS")];
    let mut names = Vec::new();
    let mut rest = body;
    while let Some(open) = rest.find('(') {
        let after = &rest[open + 1..];
        let Some(q) = after.find('"') else { break };
        let name = &after[q + 1..];
        let Some(close) = name.find('"') else { break };
        names.push(name[..close].to_string());
        rest = &name[close + 1..];
        rest = &rest[rest.find(')').map_or(rest.len(), |i| i + 1)..];
    }
    names
}

#[test]
fn every_dispatched_provider_is_driven_by_the_parameter_guard() {
    let registry = fs::read_to_string(REGISTRY).unwrap();
    let guard = fs::read_to_string(GUARD).unwrap();
    let dispatched = dispatched_providers(&registry);
    let guarded = guarded_providers(&guard);
    assert!(
        dispatched.len() >= 20,
        "the scan no longer reads get_adapter ({} names): {dispatched:?}",
        dispatched.len()
    );
    let missing: Vec<&String> = dispatched.iter().filter(|p| !guarded.contains(p)).collect();
    assert!(
        missing.is_empty(),
        "provider names get_adapter dispatches that {GUARD} does not drive: {missing:?}"
    );
    // The fallback (`_ => OpenAiAdapter`) is driven by a name nothing matches.
    assert!(
        guarded.iter().any(|p| !dispatched.contains(p)),
        "{GUARD} must drive the fallback adapter with an unknown provider name"
    );
}

#[test]
fn the_guard_is_compiled_into_the_unit_tests() {
    let registry = fs::read_to_string(REGISTRY).unwrap();
    assert!(
        registry.contains("#[cfg(test)]\nmod parameter_guard;"),
        "{REGISTRY} must declare `mod parameter_guard` under #[cfg(test)]"
    );
}
