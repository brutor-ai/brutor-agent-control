// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Writing MDX: text from the CLI's sources (help strings, schema
//! descriptions) made safe for a Starlight page, table cells, headings and
//! their anchors, and links between the generated pages.

use std::fmt::Write as _;

/// Text as MDX prose: code spans (`` `…` ``) are kept, and outside them the
/// characters MDX would read as JSX or an expression (`<`, `>`, `{`, `}`)
/// are written as entities. Line breaks become spaces, so the text fits on
/// one line (a table cell, a list item).
pub fn prose(text: &str) -> String {
    escape(text, false)
}

/// As [`prose`], for a table cell: a `|` is escaped too, inside code spans
/// as well (GitHub tables split a row on it before reading code spans).
pub fn cell(text: &str) -> String {
    escape(text, true)
}

fn escape(text: &str, in_table: bool) -> String {
    let text = one_line(text);
    let mut out = String::with_capacity(text.len());
    let mut rest = text.as_str();
    while let Some(start) = rest.find('`') {
        let (before, from) = rest.split_at(start);
        plain(before, in_table, &mut out);
        let ticks = from.len() - from.trim_start_matches('`').len();
        let fence = &from[..ticks];
        let after = &from[ticks..];
        match after.find(fence) {
            Some(end) => {
                out.push_str(fence);
                let code = &after[..end];
                if in_table {
                    out.push_str(&code.replace('|', "\\|"));
                } else {
                    out.push_str(code);
                }
                out.push_str(fence);
                rest = &after[end + ticks..];
            }
            None => {
                // An unpaired backtick is a character, not a code span.
                for _ in 0..ticks {
                    out.push_str("\\`");
                }
                rest = after;
            }
        }
    }
    plain(rest, in_table, &mut out);
    out
}

fn plain(text: &str, in_table: bool, out: &mut String) {
    for c in text.chars() {
        match c {
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '{' => out.push_str("&#123;"),
            '}' => out.push_str("&#125;"),
            '|' if in_table => out.push_str("\\|"),
            '\\' => out.push_str("\\\\"),
            _ => out.push(c),
        }
    }
}

/// The text on one line, runs of white space collapsed.
pub fn one_line(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// A code span of `text`, with a fence longer than any backtick run in it.
pub fn code(text: &str) -> String {
    let longest = text.split(|c| c != '`').map(str::len).max().unwrap_or(0);
    let fence = "`".repeat(longest + 1);
    let pad = if text.starts_with('`') || text.ends_with('`') {
        " "
    } else {
        ""
    };
    format!("{fence}{pad}{text}{pad}{fence}")
}

/// A code span for a table cell.
pub fn code_cell(text: &str) -> String {
    code(text).replace('|', "\\|")
}

/// The anchor Starlight gives a heading (GitHub's slugger): the text
/// lower-cased, without the characters that are not letters, digits,
/// spaces, `-` or `_`, spaces made `-`. Code spans count by their text.
pub fn anchor(heading: &str) -> String {
    let mut out = String::new();
    for c in heading.chars() {
        if c.is_alphanumeric() || c == '-' || c == '_' {
            out.extend(c.to_lowercase());
        } else if c == ' ' {
            out.push('-');
        }
    }
    out
}

/// `UpperCamelCase` as `kebab-case`, an acronym kept together:
/// `AvailableMcpServerList` → `available-mcp-server-list`, `MCPServer` →
/// `mcp-server`, `AISystem` → `ai-system`.
pub fn kebab(name: &str) -> String {
    let chars: Vec<char> = name.chars().collect();
    let mut out = String::new();
    for (i, &c) in chars.iter().enumerate() {
        if c.is_uppercase() && i > 0 {
            let prev = chars[i - 1];
            let next_lower = chars.get(i + 1).is_some_and(|n| n.is_lowercase());
            if prev.is_lowercase() || prev.is_ascii_digit() || (prev.is_uppercase() && next_lower) {
                out.push('-');
            }
        }
        if c == '_' || c == ' ' {
            out.push('-');
        } else {
            out.extend(c.to_lowercase());
        }
    }
    out
}

/// A YAML scalar for a frontmatter value: always double-quoted, JSON
/// escapes (a JSON string is a valid YAML double-quoted scalar).
pub fn yaml_string(text: &str) -> String {
    serde_json::Value::String(one_line(text)).to_string()
}

/// A Markdown table: the header row, the separator, one row per entry.
/// Every cell must already be escaped for a cell.
pub fn table(header: &[&str], rows: &[Vec<String>]) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "| {} |", header.join(" | "));
    let _ = writeln!(
        out,
        "|{}|",
        header.iter().map(|_| "---").collect::<Vec<_>>().join("|")
    );
    for row in rows {
        let cells: Vec<&str> = row
            .iter()
            .map(|c| if c.is_empty() { " " } else { c.as_str() })
            .collect();
        let _ = writeln!(out, "| {} |", cells.join(" | "));
    }
    out
}

/// A sentence: the text with a full stop when it ends without one.
pub fn sentence(text: &str) -> String {
    let t = one_line(text);
    match t.chars().last() {
        None => t,
        Some('.' | '!' | '?' | ':') => t,
        Some(_) => format!("{t}."),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prose_keeps_code_and_escapes_jsx() {
        assert_eq!(
            prose("Use `--x <NAME>` or {a} <b>"),
            "Use `--x <NAME>` or &#123;a&#125; &lt;b&gt;"
        );
        assert_eq!(cell("a | `b|c`"), "a \\| `b\\|c`");
        assert_eq!(prose("one `odd"), "one \\`odd");
        assert_eq!(prose("two\n  lines"), "two lines");
        assert_eq!(prose("a\\b"), "a\\\\b");
    }

    #[test]
    fn code_spans_hold_backticks() {
        assert_eq!(code("plain"), "`plain`");
        assert_eq!(code("a`b"), "``a`b``");
        assert_eq!(code("`x`"), "`` `x` ``");
    }

    #[test]
    fn anchors_are_starlights() {
        assert_eq!(anchor("`brutor skills init`"), "brutor-skills-init");
        assert_eq!(anchor("`ProviderInfo`"), "providerinfo");
        assert_eq!(anchor("Exit codes"), "exit-codes");
    }

    #[test]
    fn kebab_keeps_acronyms() {
        assert_eq!(kebab("AvailableMcpServerList"), "available-mcp-server-list");
        assert_eq!(kebab("MCPServer"), "mcp-server");
        assert_eq!(kebab("AISystem"), "ai-system");
        assert_eq!(kebab("Error"), "error");
        assert_eq!(kebab("EvidenceRecordProof"), "evidence-record-proof");
    }

    #[test]
    fn sentences_end() {
        assert_eq!(sentence("Print it"), "Print it.");
        assert_eq!(sentence("Done."), "Done.");
        assert_eq!(sentence("A pipe (for a tool)"), "A pipe (for a tool).");
    }
}
