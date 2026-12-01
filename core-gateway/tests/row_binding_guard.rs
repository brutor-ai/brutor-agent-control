// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Guard: every stored secret is sealed for, and opened with, its row.
//!
//! A stored secret (purpose `at-rest`) is bound to its table, column,
//! primary key and tenant ([`Row`](brutor_gateway_core::services::encryption::Row)),
//! so a value copied into another row does not open. That holds only if no
//! code seals or opens an `at-rest` value with any other context. So no
//! source file of either edition, outside the encryption service that
//! defines the row-bound calls, may name `Purpose::AtRest` in a call that
//! takes a context of its own (`encrypt_for`, `decrypt_for`, `rewrap`,
//! `envelope::seal`, `envelope::open`), and none may pass an empty context
//! (`b""`) to one.
//!
//! The maintenance job re-encrypts with each value's own row context
//! (`maintenance.rs`, `brutor_keyring::row_context`) and is the one other
//! place that does: it is named below, with why.
//!
//! Proven against the shapes it forbids ([`the_scan_catches_every_shape`]).

#[path = "support/roots.rs"]
mod roots;

use std::fs;
use std::path::{Path, PathBuf};

/// Files that seal or open `at-rest` values with an explicit context, and
/// why that context is the row's.
const ALLOWED: &[(&str, &str)] = &[
    (
        "src/services/encryption.rs",
        "defines encrypt_row / decrypt_row, which pass Row::context()",
    ),
    (
        "src/services/encryption/maintenance.rs",
        "re-encrypts each value with brutor_keyring::row_context of the row it read",
    ),
];

const CALLS: &[&str] = &[
    "encrypt_for(",
    "decrypt_for(",
    "rewrap(",
    "envelope::seal(",
    "envelope::open(",
];

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|x| x == "rs") {
            out.push(path);
        }
    }
}

fn production(src: &str) -> &str {
    match src.find("#[cfg(test)]\nmod tests") {
        Some(at) => &src[..at],
        None => src,
    }
}

/// The argument list of the call whose `(` ends at `open`.
fn arguments(src: &str, open: usize) -> &str {
    let mut depth = 0i32;
    for (i, c) in src[open..].char_indices() {
        match c {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => {
                depth -= 1;
                if depth == 0 {
                    return &src[open..open + i + 1];
                }
            }
            _ => {}
        }
    }
    &src[open..]
}

/// `(line, why)` of every call in `src` that seals or opens an `at-rest`
/// value with a context of its own, or any value with an empty context.
fn offences(src: &str) -> Vec<(usize, String)> {
    let src = production(src);
    let mut out = Vec::new();
    for call in CALLS {
        let mut from = 0;
        while let Some(rel) = src[from..].find(call) {
            let at = from + rel;
            from = at + call.len();
            // A definition, not a call.
            if src[..at].trim_end().ends_with("fn") {
                continue;
            }
            let args: String = arguments(src, from - 1)
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect();
            let line = src[..at].lines().count().max(1);
            if args.contains("Purpose::AtRest") {
                out.push((line, format!("{call}Purpose::AtRest, …)")));
            } else if args.contains(",b\"\",") {
                out.push((line, format!("{call}…, b\"\", …)")));
            }
        }
    }
    out
}

#[test]
fn every_stored_secret_is_sealed_for_its_row() {
    let community = roots::tree("community").expect("the Community tree");
    let mut trees = vec![("", community.join("src"))];
    if let Some(e) = roots::tree("enterprise") {
        trees.push(("enterprise/", e.join("src")));
    }
    let mut found = Vec::new();
    for (prefix, dir) in trees {
        let mut files = Vec::new();
        rust_files(&dir, &mut files);
        assert!(
            files.len() > 10,
            "{} is not where the guard looks",
            dir.display()
        );
        let base = dir.parent().unwrap();
        for file in files {
            let rel = format!("{prefix}{}", file.strip_prefix(base).unwrap().display());
            if ALLOWED.iter().any(|(f, _)| *f == rel) {
                continue;
            }
            for (line, why) in offences(&fs::read_to_string(&file).unwrap()) {
                found.push(format!("{rel}:{line}: {why}"));
            }
        }
    }
    assert!(
        found.is_empty(),
        "an at-rest value is sealed or opened without its row; use encrypt_row / decrypt_row:\n{}",
        found.join("\n")
    );
    assert!(ALLOWED.iter().all(|(_, why)| why.len() > 20));
}

#[test]
fn the_scan_catches_every_shape() {
    for shape in [
        "let s = enc.encrypt_for(Purpose::AtRest, b\"\", &v)?;",
        "let s = enc.decrypt_for(\n    Purpose::AtRest,\n    &ctx,\n    &stored,\n)?;",
        "let s = enc.rewrap(Purpose::AtRest, &ctx, &v)?;",
        "let s = envelope::open(&ring, Purpose::AtRest, &ctx, v)?;",
        "let s = envelope::seal(&ring, Purpose::CallChain, b\"\", v, now)?;",
    ] {
        assert!(!offences(shape).is_empty(), "missed: {shape}");
    }
    for fine in [
        "let s = enc.encrypt_row(row, &v)?;",
        "let s = enc.decrypt_row(Row::new(\"t\", \"c\", &id, Some(&t)), &v)?;",
        "let s = enc.encrypt_for(Purpose::TokenSigningKey, &private_key_context(t, k), &pem)?;",
        "pub fn decrypt_for(&self, purpose: Purpose, context: &[u8], v: &str) {}",
    ] {
        assert!(offences(fine).is_empty(), "wrongly caught: {fine}");
    }
    assert!(
        offences("#[cfg(test)]\nmod tests { let s = e.encrypt_for(Purpose::AtRest, b\"\", v); }")
            .is_empty()
    );
}
