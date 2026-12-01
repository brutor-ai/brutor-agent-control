// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The source scan of the run-identity guards of both workspaces
//! (`tests/run_identity_guard.rs`, `enterprise/tests/run_identity_guard.rs`):
//! running code only (no test items, no comments), and the lines of it that
//! hold a needle.

use std::fs;
use std::path::{Path, PathBuf};

/// `src` without its `#[cfg(test)]` items (a module, a function, a `use`):
/// each attribute and the item after it, to its `;` or its balanced braces.
pub fn without_test_items(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    let mut rest = src;
    while let Some(at) = rest.find("#[cfg(test)]") {
        out.push_str(&rest[..at]);
        let after = &rest[at + "#[cfg(test)]".len()..];
        let semi = after.find(';');
        let brace = after.find('{');
        let end = match (semi, brace) {
            (Some(s), Some(b)) if s < b => s + 1,
            (Some(s), None) => s + 1,
            (_, Some(b)) => {
                let mut depth = 0usize;
                let mut end = after.len();
                for (i, c) in after[b..].char_indices() {
                    match c {
                        '{' => depth += 1,
                        '}' => {
                            depth -= 1;
                            if depth == 0 {
                                end = b + i + 1;
                                break;
                            }
                        }
                        _ => {}
                    }
                }
                end
            }
            (None, None) => after.len(),
        };
        rest = &after[end..];
    }
    out.push_str(rest);
    out
}

/// A line without its comment: a line comment, or the text after ` //`.
fn code_of(line: &str) -> &str {
    let trimmed = line.trim_start();
    if trimmed.starts_with("//") {
        return "";
    }
    match line.find(" //") {
        Some(at) => &line[..at],
        None => line,
    }
}

/// Running code: no test items, no comments.
pub fn running_code(src: &str) -> String {
    without_test_items(src)
        .lines()
        .map(code_of)
        .collect::<Vec<_>>()
        .join("\n")
}

fn files_under(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            files_under(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

/// `(path relative to `root`, running code)` of every Rust source file
/// under `dir` (a crate's own `tests/` and `benches/` are no running code).
pub fn sources(root: &Path, dir: &str) -> Vec<(String, String)> {
    let mut files = Vec::new();
    files_under(&root.join(dir), &mut files);
    files.sort();
    files
        .into_iter()
        .filter_map(|f| {
            let rel = f
                .strip_prefix(root)
                .ok()?
                .to_string_lossy()
                .replace('\\', "/");
            if rel.contains("/tests/") || rel.contains("/benches/") {
                return None;
            }
            let text = fs::read_to_string(&f).ok()?;
            Some((rel, running_code(&text)))
        })
        .collect()
}

/// `file:line: needle` for every line of `code` that holds one of
/// `needles`.
pub fn hits(file: &str, code: &str, needles: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    for (i, line) in code.lines().enumerate() {
        for needle in needles {
            if line.contains(needle) {
                out.push(format!("{file}:{}: {needle}", i + 1));
            }
        }
    }
    out
}

/// The handle is sealed and opened in one place: the AEAD, the keyring's
/// run-handle purpose, the sealing and opening functions, and any reading
/// of a value as a handle (`"brr_"`).
pub const RULE_5_NEEDLES: &[&str] = &[
    "XChaCha20Poly1305",
    "chacha20poly1305::",
    "Purpose::RunHandle",
    "issue_with(",
    "open_handle(",
    "\"brr_",
];

/// The ways a run used to be decided outside the run identity: from the raw
/// credential or the headers before authentication, a principal of the
/// surface's own, a hand-set run header. And the run identity's own
/// test-only and injected-key entry points, which running code never uses.
pub const RULE_1_NEEDLES: &[&str] = &[
    "parse_or_mint(",
    "asserted_root(",
    "credential_fingerprint",
    "resolve_asserted_session(",
    "derive_asserted_root(",
    "derive_asserted_session(",
    "run_starter(",
    "stamp_run_root(",
    "headers::X_BRUTOR_RUN_ID",
    "root_for_tests(",
    "resolve_with(",
];

/// `file:line: needle` for every rule 1 needle in `code` that is not the
/// definition of a derivation in `a2a_delegation.rs` (the pure primitive
/// the run identity calls).
pub fn rule_1_hits(file: &str, code: &str) -> Vec<String> {
    let mut out = Vec::new();
    for (i, line) in code.lines().enumerate() {
        for needle in RULE_1_NEEDLES {
            if !line.contains(needle) {
                continue;
            }
            let definition = file.ends_with("src/services/a2a_delegation.rs")
                && line.trim_start().starts_with("pub fn derive_asserted_");
            if !definition {
                out.push(format!("{file}:{}: {needle}", i + 1));
            }
        }
    }
    out
}

/// Calls that act on a step of a run: they must be made on the run the run
/// identity resolved.
pub const RULE_2_ACTS: &[&str] = &[
    "run_controls::check(",
    "action_gate::decide(",
    "run_preflight(",
    "multimodal_preflight(",
];

/// A function's signature: its text up to the brace that opens its body.
fn signature(body: &str) -> &str {
    match body.find("{\n") {
        Some(at) => &body[..at],
        None => body,
    }
}

/// The functions of `functions` (`(name, text)`, the text starting with
/// the parameters) that act on a step of a run without the resolved run,
/// as `file::name`, leaving out the `exempt` ones.
pub fn rule_2_violations(
    file: &str,
    functions: &[(String, String)],
    exempt: &[(&str, &str, &str)],
) -> Vec<String> {
    functions
        .iter()
        .filter(|(_, body)| RULE_2_ACTS.iter().any(|a| body.contains(a)))
        .filter(|(name, body)| {
            let acts_only_through_a_preflight = RULE_2_ACTS
                .iter()
                .filter(|a| body.contains(*a))
                .all(|a| *a == "run_preflight(" || *a == "multimodal_preflight(")
                && *name != "run_preflight";
            let resolves = body.contains("run_identity::resolve(");
            let receives = signature(body).contains("RunResolution");
            !(resolves || receives || acts_only_through_a_preflight)
        })
        .filter(|(name, _)| !exempt.iter().any(|(f, n, _)| *f == file && n == name))
        .map(|(name, _)| format!("{file}::{name}"))
        .collect()
}
