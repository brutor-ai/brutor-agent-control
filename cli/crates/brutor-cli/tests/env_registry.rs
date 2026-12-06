// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Every `BRUTOR_*` name the CLI's source writes is in the registry
//! (`src/env_vars.rs`), and every Brutor name of the registry is read
//! somewhere: the registry is the CLI's complete list of variables.

use std::collections::BTreeSet;
use std::path::Path;

use brutor_cli::env_vars::{Definer, REGISTRY};

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn sources(dir: &Path, out: &mut Vec<(String, String)>) {
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            sources(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push((
                p.display().to_string(),
                std::fs::read_to_string(&p).unwrap(),
            ));
        }
    }
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn brutor_names(text: &str) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    for (i, _) in text.match_indices("\"BRUTOR_") {
        let rest = &text[i + 1..];
        let end = rest
            .find(|c: char| !(c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_'))
            .unwrap_or(rest.len());
        if end > "BRUTOR_".len() && rest[end..].starts_with('"') {
            names.insert(rest[..end].to_owned());
        }
    }
    names
}

#[test]
fn the_registry_is_complete_and_has_nothing_unread() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    sources(&root.join("src"), &mut files);
    sources(&root.join("tests"), &mut files);
    let registered: BTreeSet<&str> = REGISTRY.iter().map(|v| v.name).collect();
    // A pattern (`BRUTOR_SERVICE_<NAME>_URL`) is named in the source by its
    // prefix, the part before `<NAME>`.
    let prefix_of = |name: &'static str| name.split_once("<NAME>").map(|(p, _)| p);
    let patterns: BTreeSet<&str> = REGISTRY.iter().filter_map(|v| prefix_of(v.name)).collect();
    let mut read = BTreeSet::new();
    for (path, text) in &files {
        if path.ends_with("env_vars.rs") || path.ends_with("env_registry.rs") {
            continue;
        }
        for name in brutor_names(text) {
            assert!(
                registered.contains(name.as_str())
                    || patterns.contains(name.as_str())
                    || brutor_cli::env_vars::get(&name).is_some(),
                "{path} names {name}, which src/env_vars.rs does not register"
            );
            read.insert(name);
        }
    }
    for v in REGISTRY.iter().filter(|v| v.definer == Definer::Brutor) {
        assert!(
            read.contains(v.name) || prefix_of(v.name).is_some_and(|p| read.contains(p)),
            "src/env_vars.rs registers {}, which nothing reads",
            v.name
        );
    }
}

#[test]
fn the_scan_finds_names() {
    assert_eq!(
        brutor_names(r#"env.var_os("BRUTOR_X1") "BRUTOR_" "BRUTOR_lower" "BRUTOR_Y""#)
            .into_iter()
            .collect::<Vec<_>>(),
        ["BRUTOR_X1", "BRUTOR_Y"]
    );
}
