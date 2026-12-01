// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Guard: a string is never cut at a fixed byte length after a length check.
//!
//! Why it matters: `if s.len() > N { &s[..N] }` panics when byte `N` falls
//! inside a multi-byte character. The argument policy's excerpt did so on a
//! tool argument with a `€` at byte 1024: the request's task panicked and the
//! agent saw its connection dropped without an answer. Cut at
//! `s.floor_char_boundary(N)` instead (or walk back with `is_char_boundary`).

use std::fs;
use std::path::Path;

/// `(line number, line)` of every `&x[..N]` within three lines after an
/// `x.len() > N` (same name, same number).
fn byte_cuts(code: &str) -> Vec<(usize, String)> {
    let lines: Vec<&str> = code.lines().collect();
    let mut found = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        let l = line.trim();
        if l.starts_with("//") {
            continue;
        }
        let Some(at) = l.find(".len() > ") else {
            continue;
        };
        let name: String = l[..at]
            .chars()
            .rev()
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        let limit: String = l[at + ".len() > ".len()..]
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect();
        if name.is_empty() || limit.is_empty() {
            continue;
        }
        let cut = format!("&{name}[..{limit}]");
        for (j, next) in lines.iter().enumerate().skip(i).take(4) {
            if next.contains(&cut) {
                found.push((j + 1, next.trim().to_string()));
            }
        }
    }
    found
}

fn rust_files(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    for entry in fs::read_dir(dir).unwrap_or_else(|e| panic!("read {}: {e}", dir.display())) {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn the_guard_sees_the_shape_it_forbids() {
    let planted = "    } else if s.len() > 1024 {\n        Some(format!(\"{}…\", &s[..1024]))\n";
    assert_eq!(byte_cuts(planted).len(), 1);
    let planted = "let preview = if body_str.len() > 500 {\n    &body_str[..500]\n} else {\n";
    assert_eq!(byte_cuts(planted).len(), 1);
    let planted =
        "if s.len() > MAX_LEN { s[..MAX_LEN].to_string() } // no &\nif t.len() > MAX { &t[..MAX] }";
    assert_eq!(byte_cuts(planted).len(), 1);
    // Cut at a character boundary: allowed.
    let fixed = "    } else if s.len() > 1024 {\n        Some(format!(\"{}…\", &s[..s.floor_char_boundary(1024)]))\n";
    assert!(byte_cuts(fixed).is_empty());
}

#[test]
fn no_string_is_cut_inside_a_character() {
    let mut files = Vec::new();
    rust_files(Path::new("src"), &mut files);
    rust_files(Path::new("crates"), &mut files);
    let mut found = Vec::new();
    for file in &files {
        let code =
            fs::read_to_string(file).unwrap_or_else(|e| panic!("read {}: {e}", file.display()));
        for (n, line) in byte_cuts(&code) {
            found.push(format!("{}:{n}: {line}", file.display()));
        }
    }
    assert!(
        found.is_empty(),
        "a string cut at a fixed byte length panics inside a multi-byte character; \
         cut at floor_char_boundary(N):\n{}",
        found.join("\n")
    );
}
