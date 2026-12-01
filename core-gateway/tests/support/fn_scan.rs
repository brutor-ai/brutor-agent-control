// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The function splitter of the surface guards: the top-level functions of
//! a source file, each with its text (its parameters and its body).
//!
//! Included by path (`#[path = ".../support/fn_scan.rs"] mod fns;`).

/// `(name, text)` of each top-level function before the first test module,
/// without line comments: the text is its parameters and its body.
pub fn functions(src: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    let lines: Vec<&str> = src.lines().collect();
    for (i, line) in lines.iter().copied().enumerate() {
        if line.starts_with("#[cfg(test)]")
            && lines
                .get(i + 1)
                .is_some_and(|next| next.trim_start().starts_with("mod "))
        {
            break;
        }
        if line.trim_start().starts_with("//") {
            continue;
        }
        let top_level = !line.starts_with(' ') && !line.starts_with('\t');
        if top_level && let Some(at) = line.find("fn ") {
            let prefix = &line[..at];
            if prefix
                .split_whitespace()
                .all(|w| w == "pub" || w.starts_with("pub(") || w == "async")
            {
                let name: String = line[at + 3..]
                    .chars()
                    .take_while(|c| c.is_alphanumeric() || *c == '_')
                    .collect();
                // The rest of the line (its parameters, when they fit on
                // it) belongs to the function's text.
                let rest = &line[at + 3 + name.len()..];
                out.push((name, format!("{rest}\n")));
                continue;
            }
        }
        if let Some((_, body)) = out.last_mut() {
            body.push_str(line);
            body.push('\n');
        }
    }
    out
}
