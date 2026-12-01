// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Guard: a stored secret that does not decrypt is never used.
//!
//! A decryption's error is a refusal: the caller answers with its coded
//! error (`provider_credential_missing`, `502` for an MCP token, a check
//! that cannot be built, re-authorisation) and never goes on with the
//! stored value or a stand-in for it. So no source file of either edition
//! may, in the statement of a decryption:
//!
//! * turn its error into a value (`unwrap_or(…)`, `unwrap_or_else(…)`,
//!   `unwrap_or_default()`);
//! * answer its error arm with the value it was asked to decrypt
//!   (`Err(_) => stored`).
//!
//! Proven against the shapes it forbids ([`the_scan_catches_every_shape`]).

#[path = "support/roots.rs"]
mod roots;

use std::fs;
use std::path::{Path, PathBuf};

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

/// The text of a file before its `#[cfg(test)]` module.
fn production(src: &str) -> &str {
    match src.find("#[cfg(test)]\nmod tests") {
        Some(at) => &src[..at],
        None => src,
    }
}

/// The statement that starts at `at`: up to the `;` at bracket depth 0, or
/// the end of the block that holds it.
fn statement(src: &str, at: usize) -> &str {
    let mut depth = 0i32;
    for (i, c) in src[at..].char_indices() {
        match c {
            '(' | '{' | '[' => depth += 1,
            ')' | '}' | ']' => {
                depth -= 1;
                if depth < 0 {
                    return &src[at..at + i];
                }
            }
            ';' if depth == 0 => return &src[at..at + i],
            _ => {}
        }
    }
    &src[at..]
}

const DECRYPTS: &[&str] = &[
    ".decrypt(",
    ".decrypt_for(",
    ".decrypt_row(",
    ".decrypt_row_optional(",
    "envelope::open(",
];
const SWALLOWS: &[&str] = &[".unwrap_or(", ".unwrap_or_else(", ".unwrap_or_default()"];

/// `(line, why)` of every decryption in `src` whose failure is turned into
/// a value.
fn offences(src: &str) -> Vec<(usize, String)> {
    let src = production(src);
    let mut out = Vec::new();
    for call in DECRYPTS {
        let mut from = 0;
        while let Some(rel) = src[from..].find(call) {
            let at = from + rel;
            from = at + call.len();
            let line = src[..at].lines().count().max(1);
            let start = src[..at].rfind(['\n', ';', '{']).map_or(0, |i| i + 1);
            let stmt = statement(src, start);
            if let Some(s) = SWALLOWS.iter().find(|s| stmt.contains(*s)) {
                out.push((line, format!("{call}…{s}")));
                continue;
            }
            // The value asked of the decryption (its last argument),
            // returned from its error arm.
            let call_args = statement(src, from);
            let last = call_args.rsplit(',').next().unwrap_or("");
            let arg: String = last
                .trim_start_matches(['&', ' ', '\n'])
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_' || *c == '.')
                .collect();
            if !arg.is_empty() {
                for arm in ["Err(_) =>", "Err(e) =>", "Err(_e) =>"] {
                    if let Some(i) = stmt.find(arm) {
                        let body = stmt[i + arm.len()..].trim_start();
                        let returned: String = body
                            .trim_start_matches(['{', ' ', '\n'])
                            .trim_start_matches("Some(")
                            .trim_start_matches("Ok(")
                            .chars()
                            .take_while(|c| c.is_alphanumeric() || *c == '_' || *c == '.')
                            .collect();
                        if returned == arg {
                            out.push((line, format!("{call}…{arm} {arg}")));
                        }
                    }
                }
            }
        }
    }
    out
}

#[test]
fn no_decryption_failure_is_turned_into_a_value() {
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
            // Where the decryptions are defined, not used.
            if rel == "src/services/encryption.rs" {
                continue;
            }
            for (line, why) in offences(&fs::read_to_string(&file).unwrap()) {
                found.push(format!("{rel}:{line}: {why}"));
            }
        }
    }
    assert!(
        found.is_empty(),
        "a stored secret that does not decrypt is turned into a value; refuse instead:\n{}",
        found.join("\n")
    );
}

#[test]
fn the_scan_catches_every_shape() {
    for shape in [
        "let key = enc.decrypt(&stored).unwrap_or(stored.clone());",
        "let key = enc.decrypt_row(&row, &stored).unwrap_or_else(|_| stored.clone());",
        "let key = enc.decrypt(&stored).unwrap_or_default();",
        "let key = match enc.decrypt(&stored) { Ok(k) => k, Err(_) => stored };",
        "let key = match enc.decrypt_for(p, c, &stored) { Ok(k) => Some(k), Err(_) => Some(stored) };",
    ] {
        assert!(!offences(shape).is_empty(), "missed: {shape}");
    }
    for fine in [
        "let key = enc.decrypt(&stored).map_err(|e| Refused(e))?;",
        "let key = match enc.decrypt(&stored) { Ok(k) => k, Err(e) => return Err(e.into()) };",
        "let n = values.iter().map(|v| v.len()).sum::<usize>().max(1); let k = enc.decrypt(&s).ok();",
    ] {
        assert!(offences(fine).is_empty(), "wrongly caught: {fine}");
    }
    assert!(offences("#[cfg(test)]\nmod tests { let k = e.decrypt(&s).unwrap_or(s); }").is_empty());
}
