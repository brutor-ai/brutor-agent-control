// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The YAML loader of configuration files.
//!
//! A configuration repository is data, never code: the loader refuses YAML
//! tags (`!tag`, a request to build a typed object), anchors and aliases
//! (`&a`, `*a`: the billion-laughs expansion, and a value that changes in
//! two places at once), and merge keys (`<<`), before the text reaches the
//! parser. A mapping's keys are strings and unique; a number is finite.
//! Each document becomes a JSON value, as the API takes it.

use serde::Deserialize;
use serde_json::{Map, Value};

/// Why a file's text is not a set of documents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct YamlError {
    /// The line (1-based), when known.
    pub line: Option<usize>,
    /// What is wrong.
    pub message: String,
}

impl std::fmt::Display for YamlError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.line {
            Some(l) => write!(f, "line {l}: {}", self.message),
            None => f.write_str(&self.message),
        }
    }
}

fn err(line: usize, message: impl Into<String>) -> YamlError {
    YamlError {
        line: Some(line),
        message: message.into(),
    }
}

/// The documents of a multi-document YAML text, each as JSON. An empty
/// document (a comment, `---` alone) is skipped.
pub fn documents(text: &str) -> Result<Vec<Value>, YamlError> {
    refuse_indicators(text)?;
    let mut out = Vec::new();
    for de in serde_yaml_ng::Deserializer::from_str(text) {
        let value = serde_yaml_ng::Value::deserialize(de).map_err(|e| YamlError {
            line: e.location().map(|l| l.line()),
            message: e.to_string(),
        })?;
        if value.is_null() {
            continue;
        }
        out.push(to_json(value, "")?);
    }
    Ok(out)
}

fn to_json(value: serde_yaml_ng::Value, at: &str) -> Result<Value, YamlError> {
    use serde_yaml_ng::Value as Y;
    let here = |m: String| YamlError {
        line: None,
        message: if at.is_empty() {
            m
        } else {
            format!("{at}: {m}")
        },
    };
    Ok(match value {
        Y::Null => Value::Null,
        Y::Bool(b) => Value::Bool(b),
        Y::Number(n) => {
            if let Some(i) = n.as_i64() {
                Value::from(i)
            } else if let Some(u) = n.as_u64() {
                Value::from(u)
            } else {
                let f = n.as_f64().unwrap_or(f64::NAN);
                Value::Number(
                    serde_json::Number::from_f64(f)
                        .ok_or_else(|| here(format!("{f} is not a finite number")))?,
                )
            }
        }
        Y::String(s) => Value::String(s),
        Y::Sequence(items) => Value::Array(
            items
                .into_iter()
                .enumerate()
                .map(|(i, v)| to_json(v, &format!("{at}[{i}]")))
                .collect::<Result<_, _>>()?,
        ),
        Y::Mapping(m) => {
            let mut out = Map::new();
            for (k, v) in m {
                let Y::String(key) = k else {
                    return Err(here("a mapping's keys are strings".into()));
                };
                if key == "<<" {
                    return Err(here("merge keys (`<<`) are refused".into()));
                }
                let path = if at.is_empty() {
                    key.clone()
                } else {
                    format!("{at}.{key}")
                };
                let v = to_json(v, &path)?;
                out.insert(key, v);
            }
            Value::Object(out)
        }
        Y::Tagged(t) => return Err(here(format!("the YAML tag {} is refused", t.tag))),
    })
}

/// Refuse a tag, an anchor or an alias where a node starts. Quoted and
/// block scalars and comments are skipped; inside a plain scalar `&`, `*`
/// and `!` are text (`a & b`), and a plain scalar never starts with one.
fn refuse_indicators(text: &str) -> Result<(), YamlError> {
    let chars: Vec<char> = text.chars().collect();
    let mut i = 0;
    let mut line = 1;
    // Whether the next non-blank character starts a node.
    let mut node_start = true;
    let mut flow = 0usize;
    // A block scalar (`|`, `>`): its content is the lines indented more than `indent`.
    let mut block: Option<usize> = None;
    let mut line_indent = 0usize;
    let mut at_line_start = true;
    while i < chars.len() {
        let c = chars[i];
        if c == '\n' {
            line += 1;
            i += 1;
            at_line_start = true;
            line_indent = 0;
            if flow == 0 {
                node_start = true;
            }
            continue;
        }
        if at_line_start {
            if c == ' ' {
                line_indent += 1;
                i += 1;
                continue;
            }
            at_line_start = false;
            if let Some(indent) = block {
                if line_indent > indent || c == '\r' {
                    // Content of the block scalar: skip the line.
                    while i < chars.len() && chars[i] != '\n' {
                        i += 1;
                    }
                    continue;
                }
                block = None;
            }
        }
        match c {
            ' ' | '\t' | '\r' => {
                i += 1;
            }
            '#' if i == 0 || chars[i - 1].is_whitespace() => {
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
            }
            '\'' | '"' if node_start => {
                // A quoted scalar, possibly over several lines.
                let quote = c;
                i += 1;
                loop {
                    let Some(&q) = chars.get(i) else {
                        return Err(err(line, "a quoted scalar is not closed"));
                    };
                    if q == '\n' {
                        line += 1;
                    }
                    if quote == '"' && q == '\\' {
                        i += 2;
                        continue;
                    }
                    if q == quote {
                        if quote == '\'' && chars.get(i + 1) == Some(&'\'') {
                            i += 2;
                            continue;
                        }
                        i += 1;
                        break;
                    }
                    i += 1;
                }
                node_start = false;
            }
            '&' | '*' | '!' if node_start => {
                let what = match c {
                    '&' => "anchors",
                    '*' => "aliases",
                    _ => "tags",
                };
                return Err(err(
                    line,
                    format!("YAML {what} are refused: a configuration file is plain data"),
                ));
            }
            '|' | '>' if node_start && flow == 0 => {
                block = Some(line_indent);
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
            }
            '[' | '{' => {
                flow += 1;
                node_start = true;
                i += 1;
            }
            ']' | '}' => {
                flow = flow.saturating_sub(1);
                node_start = false;
                i += 1;
            }
            ',' if flow > 0 => {
                node_start = true;
                i += 1;
            }
            '-' | '?' | ':'
                if chars.get(i + 1).is_none_or(|n| {
                    n.is_whitespace() || (flow > 0 && matches!(n, ',' | ']' | '}'))
                }) =>
            {
                node_start = true;
                i += 1;
            }
            _ => {
                // A plain scalar (or a directive, `---`, `...`): to its end.
                node_start = false;
                i += 1;
                while let Some(&n) = chars.get(i) {
                    if n == '\n' {
                        break;
                    }
                    if n == ':'
                        && chars.get(i + 1).is_none_or(|x| {
                            x.is_whitespace() || (flow > 0 && matches!(x, ',' | ']' | '}'))
                        })
                    {
                        break;
                    }
                    if n == '#' && chars[i - 1].is_whitespace() {
                        break;
                    }
                    if flow > 0 && matches!(n, ',' | ']' | '}') {
                        break;
                    }
                    i += 1;
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn several_documents_become_json() {
        let docs = documents(
            "# a comment\napiVersion: ai.brutor/config/v1\nkind: Guardrail\nmetadata: {name: a, labels: {team: x}}\nspec:\n  n: 400\n  f: 1.5\n  on: yes\n  list: [a, 'b c', \"d\"]\n---\n---\nkind: Model\n",
        )
        .unwrap();
        assert_eq!(docs.len(), 2);
        assert_eq!(docs[0]["spec"]["n"], json!(400));
        assert_eq!(docs[0]["spec"]["f"], json!(1.5));
        // YAML 1.2: `yes` is a string.
        assert_eq!(docs[0]["spec"]["on"], json!("yes"));
        assert_eq!(docs[0]["spec"]["list"], json!(["a", "b c", "d"]));
        assert_eq!(docs[1]["kind"], "Model");
    }

    #[test]
    fn text_that_looks_like_an_indicator_is_text() {
        let docs = documents(
            "a: R&D * 2 !important\nb: 'it''s &x'\nc: \"*y \\\" !z\"\nd: |\n  &not-an-anchor\n  *not-an-alias\ne: >\n  !not-a-tag\nf: x#y\ng: [a&b, \"&c\"]\nh: email@x.com # &comment *too\n",
        )
        .unwrap();
        assert_eq!(docs[0]["a"], "R&D * 2 !important");
        assert_eq!(docs[0]["b"], "it's &x");
        assert_eq!(docs[0]["d"], "&not-an-anchor\n*not-an-alias\n");
        assert_eq!(docs[0]["e"], "!not-a-tag\n");
        assert_eq!(docs[0]["g"], json!(["a&b", "&c"]));
    }

    #[test]
    fn anchors_aliases_tags_and_merge_keys_are_refused() {
        for (text, what) in [
            ("a: &x 1\nb: *x\n", "anchors"),
            ("a: 1\nb: *x\n", "aliases"),
            ("a: !!python/object:os.system x\n", "tags"),
            ("a: !secret x\n", "tags"),
            ("- &x a\n- b\n", "anchors"),
            ("a: [1, *x]\n", "aliases"),
            ("a: {b: !t c}\n", "tags"),
            ("&k key: v\n", "anchors"),
            ("lol: &a [x, x]\nlol2: [*a, *a, *a]\n", "anchors"),
        ] {
            let e = documents(text).unwrap_err();
            assert!(e.message.contains(what), "{text}: {e}");
            assert!(e.line.is_some());
        }
        let e = documents("base: {a: 1}\nx:\n  <<: {a: 2}\n").unwrap_err();
        assert!(e.message.contains("merge keys"), "{e}");
    }

    #[test]
    fn keys_are_strings_and_unique_and_numbers_finite() {
        assert!(
            documents("1: a\n")
                .unwrap_err()
                .message
                .contains("keys are strings")
        );
        assert!(
            documents("a: 1\na: 2\n")
                .unwrap_err()
                .message
                .contains("duplicate")
        );
        assert!(
            documents("a: .nan\n")
                .unwrap_err()
                .message
                .contains("finite")
        );
        assert!(documents("a: [\n").is_err());
    }
}
