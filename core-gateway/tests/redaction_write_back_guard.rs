// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! A guardrail's redaction is written back into the structured content it
//! was made for, or the content is refused: never forwarded as it came.
//!
//! The bug class: a writer that cannot place a redaction answers `false`
//! (or `None`) and its caller ignores the answer, so the original goes out
//! as if it had been redacted. It was found on the A2A v1 store, the legacy
//! A2A routes, every LLM input shape, MCP input, skill input and output and
//! the system server's script arguments.
//!
//! Two rules, over `src/` and `enterprise/src/`:
//! 1. Every redaction writer (`fn apply_*redact*`, `splice`, `split_back`,
//!    `split_redacted`) that answers `bool` or `Option` is `#[must_use]`, so
//!    an ignored answer fails `clippy -D warnings`.
//! 2. No call discards a writer's answer (`let _ = apply_…redact…(`).

#[path = "support/roots.rs"]
mod roots;

use std::path::Path;

const WRITER_NAMES: [&str; 3] = ["splice", "split_back", "split_redacted"];

fn is_writer(name: &str) -> bool {
    (name.starts_with("apply_") && name.contains("redact")) || WRITER_NAMES.contains(&name)
}

fn rs_files(dir: &Path, out: &mut Vec<(String, String)>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() {
            if p.file_name().is_some_and(|n| n == "target") {
                continue;
            }
            rs_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            let code = std::fs::read_to_string(&p).expect("readable source");
            out.push((p.display().to_string(), code));
        }
    }
}

/// The name of the fn a line declares, when it declares one.
fn declared_fn(line: &str) -> Option<&str> {
    let t = line.trim_start();
    let t = t
        .strip_prefix("pub(crate) ")
        .or_else(|| t.strip_prefix("pub "))
        .unwrap_or(t);
    let rest = t.strip_prefix("fn ")?;
    let end = rest.find(|c: char| !(c.is_alphanumeric() || c == '_'))?;
    Some(&rest[..end])
}

fn violations(file: &str, code: &str) -> Vec<String> {
    let lines: Vec<&str> = code.lines().collect();
    let mut out = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        if let Some(name) = declared_fn(line).filter(|n| is_writer(n)) {
            // The signature up to its body.
            let sig: String = lines[i..]
                .iter()
                .take_while(|l| !l.contains('{'))
                .chain(lines[i..].iter().find(|l| l.contains('{')))
                .copied()
                .collect::<Vec<_>>()
                .join(" ");
            let answers = sig.contains("-> bool") || sig.contains("-> Option<");
            // The attributes and docs above it.
            let attrs = lines[..i]
                .iter()
                .rev()
                .take_while(|l| {
                    let t = l.trim_start();
                    t.starts_with("#[") || t.starts_with("///") || t.starts_with("//")
                })
                .any(|l| l.trim_start().starts_with("#[must_use"));
            if answers && !attrs {
                out.push(format!(
                    "{file}:{}: redaction writer `{name}` is not #[must_use]",
                    i + 1
                ));
            }
        }
        let t = line.trim_start();
        if t.starts_with("let _ =") && t.contains("redact") && t.contains("apply_") {
            out.push(format!(
                "{file}:{}: a redaction writer's answer is discarded",
                i + 1
            ));
        }
    }
    out
}

#[test]
fn every_redaction_writer_is_must_use_and_answered() {
    let community = roots::tree("community").expect("the Community tree");
    let mut files = Vec::new();
    rs_files(&community.join("src"), &mut files);
    if let Some(enterprise) = roots::tree("enterprise") {
        rs_files(&enterprise.join("src"), &mut files);
    }
    assert!(
        files
            .iter()
            .any(|(f, _)| f.ends_with("services/guardrails/write_back.rs")),
        "the shared write-back module is scanned"
    );
    let found: Vec<String> = files.iter().flat_map(|(f, c)| violations(f, c)).collect();
    assert!(found.is_empty(), "{}", found.join("\n"));
    let writers = files
        .iter()
        .flat_map(|(_, c)| c.lines().filter_map(declared_fn).filter(|n| is_writer(n)))
        .count();
    assert!(writers >= 10, "the scan sees the writers ({writers})");
}

#[test]
fn the_guard_catches_a_writer_without_must_use() {
    let plant = "/// Writes.\npub fn apply_redactions_to_x(v: &mut Value, r: &str) -> bool {\n    true\n}\n";
    assert_eq!(violations("plant.rs", plant).len(), 1);
    let sound = "#[must_use = \"x\"]\npub fn apply_redactions_to_x(v: &mut Value, r: &str) -> bool {\n    true\n}\n";
    assert!(violations("sound.rs", sound).is_empty());
    let multi =
        "fn splice(\n    slots: Vec<&mut String>,\n    r: &str,\n) -> bool {\n    true\n}\n";
    assert_eq!(violations("multi.rs", multi).len(), 1);
}

#[test]
fn the_guard_catches_a_discarded_answer() {
    let plant = "fn f() {\n    let _ = a2a_guardrail::apply_outbound_redactions(&mut v, &t);\n}\n";
    assert_eq!(violations("plant.rs", plant).len(), 1);
}
