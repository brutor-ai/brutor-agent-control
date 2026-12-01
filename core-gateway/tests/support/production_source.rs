// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The production part of a Rust source file, for the source-scan guards:
//! the text with every `#[cfg(test)]` module removed, brace for brace, and
//! nothing else. Code after a test module stays production code (a guard
//! that cut the file at its test module would not see a function placed
//! after it).
//!
//! Included by path (`#[path = "support/production_source.rs"] mod
//! production_source;`).

/// `text` without its `#[cfg(test)] mod … { … }` blocks. Braces inside
/// string and character literals and comments are not counted.
pub fn production(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find("#[cfg(test)]") {
        let after = &rest[at + "#[cfg(test)]".len()..];
        let trimmed = after.trim_start();
        let is_module = trimmed.starts_with("mod ")
            || trimmed.starts_with("pub mod ")
            || trimmed.starts_with("pub(crate) mod ");
        let Some(open) = is_module.then(|| after.find('{')).flatten() else {
            out.push_str(&rest[..at + "#[cfg(test)]".len()]);
            rest = after;
            continue;
        };
        out.push_str(&rest[..at]);
        let body = &after[open..];
        let end = matching_brace(body).map_or(body.len(), |e| e + 1);
        // The removed lines stay as empty lines: a guard's line numbers are
        // the file's.
        let removed = &rest[at..at + "#[cfg(test)]".len() + open + end];
        out.extend(std::iter::repeat_n('\n', removed.matches('\n').count()));
        rest = &body[end..];
    }
    out.push_str(rest);
    out
}

/// The index of the brace closing the one `text` starts with.
fn matching_brace(text: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut depth = 0usize;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'/' if bytes.get(i + 1) == Some(&b'/') => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'"' => {
                i += 1;
                while i < bytes.len() && bytes[i] != b'"' {
                    if bytes[i] == b'\\' {
                        i += 1;
                    }
                    i += 1;
                }
            }
            b'\'' if bytes.get(i + 2) == Some(&b'\'') => i += 2,
            b'\'' if bytes.get(i + 1) == Some(&b'\\') && bytes.get(i + 3) == Some(&b'\'') => i += 3,
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}
