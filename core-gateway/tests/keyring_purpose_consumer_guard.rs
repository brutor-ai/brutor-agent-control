// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Every keyring purpose has a consumer.
//!
//! A purpose is registered in two registries that are held to each other
//! (`crates/brutor-keyring/src/purpose.rs` and the Control Plane's
//! `app/services/keyring/purpose.py`) and carries an overlap that holds a
//! retired key version back from retirement. A purpose nothing derives,
//! seals or verifies with is a registration that only delays retirements and
//! reads as a protection that is not there. So each purpose is named by at
//! least one piece of production code outside the keyring crate and the
//! registries: in this repository's components (the gateway, its Enterprise
//! crate, the workers and the other crates), or in the Control Plane. Tests,
//! benches and comments do not count, nor does a test module kept in a file
//! of its own (`#[cfg(test)] mod tests;`, with or without `#[path]`): a
//! purpose only such a module names has no production consumer.

#[path = "support/roots.rs"]
mod roots;

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use brutor_keyring::Purpose;

/// `kebab-case` label → `CamelCase` (the Rust variant).
fn rust_name(label: &str) -> String {
    label
        .split('-')
        .map(|w| {
            let mut c = w.chars();
            c.next()
                .map(|f| f.to_ascii_uppercase().to_string() + c.as_str())
                .unwrap_or_default()
        })
        .collect()
}

/// `kebab-case` label → `SCREAMING_SNAKE` (the Python member).
fn python_name(label: &str) -> String {
    label.replace('-', "_").to_ascii_uppercase()
}

/// The file without its unit tests (`#[cfg(test)] mod ...` to the end) and
/// without comment lines.
fn rust_production(text: &str) -> String {
    let text = match text.find("#[cfg(test)]\nmod ") {
        Some(at) => &text[..at],
        None => text,
    };
    text.lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n")
}

fn python_production(text: &str) -> String {
    text.lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Whether `code` names `needle` as a whole word (`Purpose::MediaLink` is
/// not `Purpose::MediaLinkX`).
fn names(code: &str, needle: &str) -> bool {
    code.match_indices(needle).any(|(at, _)| {
        code[at + needle.len()..]
            .chars()
            .next()
            .is_none_or(|c| !(c.is_ascii_alphanumeric() || c == '_'))
    })
}

fn files(dir: &Path, ext: &str, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if path.is_dir() {
            if matches!(
                name,
                "target"
                    | "tests"
                    | "benches"
                    | "examples"
                    | "node_modules"
                    | ".venv"
                    | "brutor-keyring"
            ) {
                continue;
            }
            files(&path, ext, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some(ext) {
            out.push(path);
        }
    }
}

/// Whether a module attribute compiles its module only into tests.
fn test_only_attr(attr: &str) -> bool {
    let a: String = attr.chars().filter(|c| !c.is_whitespace()).collect();
    a == "#[cfg(test)]" || a.starts_with("#[cfg(any(test,")
}

/// The module declared by `line` without a body (`mod x;`, `pub(crate) mod x;`).
fn declared_module(line: &str) -> Option<&str> {
    let mut rest = line.trim();
    if let Some(r) = rest.strip_prefix("pub") {
        rest = r.trim_start();
        if rest.starts_with('(') {
            rest = rest[rest.find(')')? + 1..].trim_start();
        }
    }
    let name = rest.strip_prefix("mod ")?.trim().strip_suffix(';')?.trim();
    (!name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
        .then_some(name)
}

/// The files of the test-only modules that the files of `rs` declare
/// (`#[cfg(test)] mod x;`, `#[cfg(test)] #[path = ".."] mod x;`), with every
/// file under such a module's directory.
fn test_module_files(rs: &[PathBuf]) -> BTreeSet<PathBuf> {
    let mut roots = Vec::new();
    for file in rs {
        let Ok(text) = fs::read_to_string(file) else {
            continue;
        };
        let dir = file.parent().unwrap_or(Path::new("."));
        let stem = file.file_stem().and_then(|s| s.to_str()).unwrap_or("");
        let own_dir = if matches!(stem, "mod" | "lib" | "main") {
            dir.to_path_buf()
        } else {
            dir.join(stem)
        };
        let mut attrs: Vec<&str> = Vec::new();
        for line in text.lines() {
            let t = line.trim();
            if t.starts_with("#[") {
                attrs.push(t);
                continue;
            }
            if t.is_empty() || t.starts_with("//") {
                continue;
            }
            if let Some(name) = declared_module(t)
                && attrs.iter().any(|a| test_only_attr(a))
            {
                let path = attrs.iter().find_map(|a| {
                    let a = a.strip_prefix("#[path")?.trim_start().strip_prefix('=')?;
                    let a = a.trim().strip_suffix(']')?.trim();
                    Some(a.trim_matches('"').to_owned())
                });
                match path {
                    Some(p) => roots.push(dir.join(p)),
                    None => {
                        roots.push(own_dir.join(format!("{name}.rs")));
                        roots.push(own_dir.join(name));
                    }
                }
            }
            attrs.clear();
        }
    }
    let mut out = BTreeSet::new();
    for root in roots {
        let root = fs::canonicalize(&root).unwrap_or(root);
        for f in rs {
            let f = fs::canonicalize(f).unwrap_or_else(|_| f.clone());
            if f == root || f.starts_with(&root) || f.starts_with(root.with_extension("")) {
                out.insert(f);
            }
        }
    }
    out
}

/// The production code of the files of `rs`: each without its inline unit
/// tests and comments, and none of the test-only module files.
fn rust_sources(rs: &[PathBuf]) -> Vec<String> {
    let tests = test_module_files(rs);
    rs.iter()
        .filter(|p| !tests.contains(&fs::canonicalize(p).unwrap_or_else(|_| (*p).clone())))
        .map(|p| rust_production(&fs::read_to_string(p).expect("read")))
        .collect()
}

/// The purposes only the Enterprise Edition derives, seals or verifies with
/// (the Portal's challenge cookie): a Community tree alone has no consumer for them.
const ENTERPRISE_CONSUMED: &[&str] = &["portal-challenge"];

/// The production sources that may consume a purpose: Rust of this
/// repository's components, and the Control Plane's Python (its registry
/// excluded).
fn consumers() -> (Vec<String>, Vec<String>) {
    let community = roots::tree("community").expect("the Community root");
    let mut rust_dirs = vec![community.join("src"), community.join("crates")];
    if let Some(enterprise) = roots::tree("enterprise") {
        rust_dirs.push(enterprise.join("src"));
    }
    for sibling in ["skill-runner", "kb-uploader", "kb-connectors"] {
        if let Some(dir) = roots::tree(sibling) {
            rust_dirs.push(dir.join("src"));
        }
    }
    let mut rs = Vec::new();
    for dir in &rust_dirs {
        files(dir, "rs", &mut rs);
    }
    let rust = rust_sources(&rs);
    let mut py = Vec::new();
    if let Some(control) = roots::tree("control-plane") {
        files(&control.join("app"), "py", &mut py);
        files(
            &control.join("enterprise").join("brutor_enterprise"),
            "py",
            &mut py,
        );
    }
    let python = py
        .iter()
        .filter(|p| !p.ends_with("app/services/keyring/purpose.py"))
        .map(|p| python_production(&fs::read_to_string(p).expect("read")))
        .collect();
    (rust, python)
}

/// The purposes of `ALL` that no source of `rust` or `python` names.
fn unused(rust: &[String], python: &[String]) -> Vec<&'static str> {
    Purpose::ALL
        .into_iter()
        .filter(|p| {
            let r = format!("Purpose::{}", rust_name(p.label()));
            let py = format!("Purpose.{}", python_name(p.label()));
            !rust.iter().any(|t| names(t, &r)) && !python.iter().any(|t| names(t, &py))
        })
        .map(|p| p.label())
        .collect()
}

#[test]
fn every_purpose_has_a_consumer_outside_the_keyring() {
    let (rust, python) = consumers();
    assert!(!rust.is_empty(), "no Rust source was read");
    let mut unused = unused(&rust, &python);
    // Both editions carry one registry of purposes; the Enterprise Edition alone
    // consumes these. Where `enterprise/` is, they must be consumed like any other.
    if roots::tree("enterprise").is_none() {
        unused.retain(|label| !ENTERPRISE_CONSUMED.contains(label));
    }
    assert!(
        unused.is_empty(),
        "keyring purposes that nothing outside the keyring crate and its registries derives, \
         seals or verifies with: {unused:?}. Remove the purpose from both registries (its code \
         stays unused), or name its consumer"
    );
}

/// The scan on a plant: a purpose named only in a unit test, a comment or a
/// longer name is unused; named in production code, in either plane, it is
/// used.
#[test]
fn the_guard_sees_an_unused_purpose() {
    let all_but_media: Vec<String> = Purpose::ALL
        .into_iter()
        .filter(|p| *p != Purpose::MediaLink)
        .map(|p| format!("let _ = Purpose::{};", rust_name(p.label())))
        .collect();
    let planted = rust_production(
        "fn f() {}\n// Purpose::MediaLink\nlet x = Purpose::MediaLinkX;\n#[cfg(test)]\nmod tests { Purpose::MediaLink }\n",
    );
    let mut rust = all_but_media.clone();
    rust.push(planted);
    assert_eq!(unused(&rust, &[]), vec!["media-link"]);
    assert!(unused(&all_but_media, &["k = Purpose.MEDIA_LINK".to_string()]).is_empty());
    let mut used = all_but_media;
    used.push("fn g() { k(Purpose::MediaLink) }".to_string());
    assert!(unused(&used, &[]).is_empty());
}

/// The scan on a plant: a purpose named only in a test module kept in a
/// file of its own (by `#[path]`, by its name, or under its directory) has
/// no consumer; one named by a production module declared the same way has.
#[test]
fn a_test_module_in_its_own_file_is_no_consumer() {
    let dir = std::env::temp_dir().join(format!(
        "keyring-consumer-plant-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let write = |rel: &str, text: &str| {
        let p = dir.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, text).unwrap();
    };
    write(
        "services/thing.rs",
        "pub fn f() {}\n#[cfg(test)]\n#[path = \"thing_tests.rs\"]\nmod tests;\n\
         #[cfg(test)]\nmod helpers;\npub mod real;\n",
    );
    write(
        "services/thing_tests.rs",
        "fn t() { k(Purpose::MediaLink) }\n",
    );
    write(
        "services/thing/helpers.rs",
        "fn h() { k(Purpose::RecordRef) }\nmod deeper;\n",
    );
    write(
        "services/thing/helpers/deeper.rs",
        "fn d() { k(Purpose::SessionCsrf) }\n",
    );
    write(
        "services/thing/real.rs",
        "fn r() { k(Purpose::RunHandle) }\n",
    );
    write(
        "lib.rs",
        "pub mod services;\n#[cfg(any(test, feature = \"db-tests\"))]\npub(crate) mod fixtures;\n",
    );
    write("fixtures.rs", "fn x() { k(Purpose::CallChain) }\n");
    let mut rs = Vec::new();
    files(&dir, "rs", &mut rs);
    assert_eq!(rs.len(), 7, "{rs:?}");
    let rest: Vec<String> = Purpose::ALL
        .into_iter()
        .filter(|p| {
            !matches!(
                p,
                Purpose::MediaLink
                    | Purpose::RecordRef
                    | Purpose::SessionCsrf
                    | Purpose::RunHandle
                    | Purpose::CallChain
            )
        })
        .map(|p| format!("let _ = Purpose::{};", rust_name(p.label())))
        .collect();
    let mut rust = rest;
    rust.extend(rust_sources(&rs));
    fs::remove_dir_all(&dir).unwrap();
    let mut got = unused(&rust, &[]);
    got.sort_unstable();
    assert_eq!(
        got,
        vec!["call-chain", "media-link", "record-ref", "session-csrf"]
    );
}
