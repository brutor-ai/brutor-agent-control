// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The table renderer: aligned columns, or `field: value` lines.
//!
//! Every cell is sanitised: a control character from a server (an escape
//! sequence that would move the cursor, recolour or retitle the terminal) is
//! written escaped, never raw, and a newline cannot forge a row.

use serde_json::Value;
use unicode_width::UnicodeWidthStr;

use crate::redact::Redactor;

/// What a table holds.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Table {
    header: Vec<String>,
    rows: Vec<Vec<String>>,
    fields: Vec<(String, String)>,
    lines: Vec<String>,
    empty: Option<String>,
}

/// A JSON value as a cell: a string as it is, `null` as `-`, a list joined
/// with `, `, anything else as compact JSON.
pub fn cell(v: &Value) -> String {
    match v {
        Value::Null => "-".to_owned(),
        Value::String(s) => s.clone(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::Array(items) if items.iter().all(|i| !i.is_object() && !i.is_array()) => {
            if items.is_empty() {
                "-".to_owned()
            } else {
                items.iter().map(cell).collect::<Vec<_>>().join(", ")
            }
        }
        other => other.to_string(),
    }
}

/// `text` with every control character escaped (`\x1b`, `\n`, `\t`...).
pub fn sanitize(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control()
                || matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}') =>
            {
                let n = u32::from(c);
                if n <= 0xff {
                    out.push_str(&format!("\\x{n:02x}"));
                } else {
                    out.push_str(&format!("\\u{{{n:04x}}}"));
                }
            }
            c => out.push(c),
        }
    }
    out
}

impl Table {
    /// Set the column headers.
    pub fn columns<'a>(&mut self, header: impl IntoIterator<Item = &'a str>) {
        self.header = header.into_iter().map(str::to_owned).collect();
    }

    /// Add a row.
    pub fn row(&mut self, cells: impl IntoIterator<Item = String>) {
        self.rows.push(cells.into_iter().collect());
    }

    /// Add a `field: value` line.
    pub fn field(&mut self, name: &str, value: impl Into<String>) {
        self.fields.push((name.to_owned(), value.into()));
    }

    /// Add a free line (an indented tree, a paragraph).
    pub fn line(&mut self, line: impl Into<String>) {
        self.lines.push(line.into());
    }

    /// What to say when there are no rows (`No approvals.`); without it, the header alone.
    pub fn when_empty(&mut self, note: impl Into<String>) {
        self.empty = Some(note.into());
    }

    fn clean(&self, text: &str, r: &Redactor) -> String {
        sanitize(&r.text(text))
    }

    /// The table: fields, then columns (header in capitals), then lines.
    pub fn render(&self, r: &Redactor) -> String {
        let mut out = String::new();
        let width = self
            .fields
            .iter()
            .map(|(n, _)| n.width())
            .max()
            .unwrap_or(0);
        for (name, value) in &self.fields {
            let name = self.clean(name, r);
            out.push_str(&format!(
                "{name}:{} {}\n",
                " ".repeat(width.saturating_sub(name.width())),
                self.clean(value, r)
            ));
        }
        if !self.header.is_empty() {
            if self.rows.is_empty()
                && let Some(note) = &self.empty
            {
                out.push_str(&self.clean(note, r));
                out.push('\n');
            } else {
                let header: Vec<String> = self
                    .header
                    .iter()
                    .map(|h| self.clean(&h.to_uppercase(), r))
                    .collect();
                let rows: Vec<Vec<String>> = self.cleaned_rows(r);
                let widths = self.widths(&header, &rows);
                out.push_str(&line(&header, &widths));
                for row in &rows {
                    out.push_str(&line(row, &widths));
                }
            }
        }
        for l in &self.lines {
            out.push_str(&self.clean(l, r));
            out.push('\n');
        }
        out
    }

    /// The rows alone, aligned to the header's widths (a stream's later items).
    pub fn render_rows(&self, r: &Redactor) -> String {
        let header: Vec<String> = self.header.iter().map(|h| h.to_uppercase()).collect();
        let rows = self.cleaned_rows(r);
        let widths = self.widths(&header, &rows);
        rows.iter().map(|row| line(row, &widths)).collect()
    }

    fn cleaned_rows(&self, r: &Redactor) -> Vec<Vec<String>> {
        self.rows
            .iter()
            .map(|row| row.iter().map(|c| self.clean(c, r)).collect())
            .collect()
    }

    fn widths(&self, header: &[String], rows: &[Vec<String>]) -> Vec<usize> {
        let n = header
            .len()
            .max(rows.iter().map(Vec::len).max().unwrap_or(0));
        (0..n)
            .map(|i| {
                std::iter::once(header.get(i))
                    .chain(rows.iter().map(|r| r.get(i)))
                    .flatten()
                    .map(|c| c.width())
                    .max()
                    .unwrap_or(0)
            })
            .collect()
    }
}

fn line(cells: &[String], widths: &[usize]) -> String {
    let mut out = String::new();
    for (i, c) in cells.iter().enumerate() {
        out.push_str(c);
        if i + 1 < cells.len() {
            let w = widths.get(i).copied().unwrap_or(0);
            out.push_str(&" ".repeat(w.saturating_sub(c.width()) + 2));
        }
    }
    out.push('\n');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn columns_align_by_display_width() {
        let mut t = Table::default();
        t.columns(["name", "status"]);
        t.row(["prod".to_owned(), "active".to_owned()]);
        t.row(["日本".to_owned(), "-".to_owned()]);
        assert_eq!(
            t.render(&Redactor::new()),
            "NAME  STATUS\nprod  active\n日本  -\n"
        );
    }

    #[test]
    fn fields_and_lines() {
        let mut t = Table::default();
        t.field("code", "usage");
        t.field("message", "bad");
        t.line("  sub");
        assert_eq!(
            t.render(&Redactor::new()),
            "code:    usage\nmessage: bad\n  sub\n"
        );
    }

    #[test]
    fn an_empty_table_says_so_when_asked() {
        let mut t = Table::default();
        t.columns(["id"]);
        assert_eq!(t.render(&Redactor::new()), "ID\n");
        t.when_empty("No approvals.");
        assert_eq!(t.render(&Redactor::new()), "No approvals.\n");
    }

    #[test]
    fn cells_cannot_reach_the_terminal() {
        let mut t = Table::default();
        t.columns(["name"]);
        t.row(["evil\x1b]0;owned\x07\nFAKE ROW\u{202e}".to_owned()]);
        assert_eq!(
            t.render(&Redactor::new()),
            "NAME\nevil\\x1b]0;owned\\x07\\nFAKE ROW\\u{202e}\n"
        );
    }

    #[test]
    fn cells_are_redacted() {
        let r = Redactor::new();
        r.register("supersecretvalue");
        let mut t = Table::default();
        t.field("note", "key supersecretvalue");
        t.columns(["a"]);
        t.row(["Bearer abc123def456ghi".to_owned()]);
        let text = t.render(&r);
        assert!(
            !text.contains("supersecretvalue") && !text.contains("abc123"),
            "{text}"
        );
    }

    #[test]
    fn values_as_cells() {
        assert_eq!(cell(&json!(null)), "-");
        assert_eq!(cell(&json!("x")), "x");
        assert_eq!(cell(&json!(3)), "3");
        assert_eq!(cell(&json!(true)), "true");
        assert_eq!(cell(&json!(["a", "b"])), "a, b");
        assert_eq!(cell(&json!([])), "-");
        assert_eq!(cell(&json!({"a": 1})), r#"{"a":1}"#);
    }

    #[test]
    fn stream_rows_align_to_the_header() {
        let mut t = Table::default();
        t.columns(["id", "status"]);
        t.row(["a1".to_owned(), "ok".to_owned()]);
        assert_eq!(t.render_rows(&Redactor::new()), "a1  ok\n");
    }
}
