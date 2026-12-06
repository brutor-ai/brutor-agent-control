// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! A JSON Schema (draft 2020-12, as the CLI's types and the control plane's
//! models produce them) as reference tables: one row per field, nested
//! inline objects as dotted paths, each `$defs` entry a section of its own
//! that the types link to.

use std::fmt::Write as _;

use super::json::Json;
use super::mdx;

/// How the sections of one schema are named on its page.
#[derive(Debug, Clone)]
pub struct Schema<'a> {
    pub root: &'a Json,
    /// Put before each definition's name in its heading, so two schemas'
    /// definitions on one page have distinct anchors (`ProviderDescription.`).
    pub prefix: String,
}

const MAX_DEPTH: usize = 8;

impl<'a> Schema<'a> {
    pub fn new(root: &'a Json) -> Schema<'a> {
        Schema {
            root,
            prefix: String::new(),
        }
    }

    fn defs(&self) -> &'a [(String, Json)] {
        self.root
            .get("$defs")
            .or_else(|| self.root.get("definitions"))
            .and_then(Json::as_object)
            .unwrap_or_default()
    }

    /// The heading of a definition's section.
    pub fn def_heading(&self, name: &str) -> String {
        mdx::code(&format!("{}{name}", self.prefix))
    }

    fn def_link(&self, name: &str) -> String {
        let heading = self.def_heading(name);
        format!(
            "[{}](#{})",
            mdx::code_cell(&format!("{}{name}", self.prefix)),
            mdx::anchor(&heading)
        )
    }

    /// The definition a `$ref` names, when it is one of this schema's.
    fn ref_name(reference: &str) -> Option<&str> {
        reference
            .strip_prefix("#/$defs/")
            .or_else(|| reference.strip_prefix("#/definitions/"))
    }

    /// The fields table of an object schema (empty when it has no fields).
    pub fn fields(&self, object: &Json) -> String {
        let mut rows = Vec::new();
        self.rows(object, "", 0, &mut rows);
        if rows.is_empty() {
            return String::new();
        }
        mdx::table(&["Field", "Type", "Required", "What it is"], &rows)
    }

    fn rows(&self, object: &Json, prefix: &str, depth: usize, out: &mut Vec<Vec<String>>) {
        let required: Vec<&str> = object
            .get("required")
            .and_then(Json::as_array)
            .unwrap_or_default()
            .iter()
            .filter_map(Json::as_str)
            .collect();
        let Some(properties) = object.get("properties").and_then(Json::as_object) else {
            return;
        };
        for (name, field) in properties {
            let path = format!("{prefix}{name}");
            out.push(vec![
                mdx::code_cell(&path),
                self.type_of(field),
                if required.contains(&name.as_str()) {
                    "yes".to_owned()
                } else {
                    String::new()
                },
                self.what(field),
            ]);
            if depth >= MAX_DEPTH {
                continue;
            }
            let inner = non_null(field);
            if inner.get("properties").is_some() {
                self.rows(inner, &format!("{path}."), depth + 1, out);
            } else if let Some(items) = inner.get("items")
                && non_null(items).get("properties").is_some()
            {
                self.rows(non_null(items), &format!("{path}[]."), depth + 1, out);
            }
        }
    }

    /// The type of a schema, as table-cell Markdown.
    pub fn type_of(&self, s: &Json) -> String {
        match s {
            Json::Bool(true) => return "any".to_owned(),
            Json::Bool(false) => return "nothing".to_owned(),
            _ => {}
        }
        if let Some(reference) = s.str_of("$ref") {
            return match Self::ref_name(reference) {
                Some(name) => self.def_link(name),
                None => mdx::code_cell(reference),
            };
        }
        if let Some(value) = s.get("const") {
            return format!("{} (always)", literal(value));
        }
        if let Some(values) = s.get("enum").and_then(Json::as_array) {
            return one_of(values.iter());
        }
        for key in ["anyOf", "oneOf"] {
            if let Some(alternatives) = s.get(key).and_then(Json::as_array) {
                let (nulls, others): (Vec<&Json>, Vec<&Json>) =
                    alternatives.iter().partition(|a| is_null(a));
                let consts: Option<Vec<&Json>> = others.iter().map(|a| a.get("const")).collect();
                let mut text = match consts {
                    Some(values) if !values.is_empty() => one_of(values.into_iter()),
                    _ => others
                        .iter()
                        .map(|a| self.type_of(a))
                        .collect::<Vec<_>>()
                        .join(" or "),
                };
                if !nulls.is_empty() {
                    text.push_str(" or null");
                }
                return text;
            }
        }
        let types: Vec<&str> = match s.get("type") {
            Some(Json::String(t)) => vec![t.as_str()],
            Some(Json::Array(ts)) => ts.iter().filter_map(Json::as_str).collect(),
            _ if s.get("properties").is_some() => vec!["object"],
            _ => return "any".to_owned(),
        };
        types
            .iter()
            .map(|t| match *t {
                "array" => match s.get("items") {
                    Some(items) => format!("array of {}", self.type_of(items)),
                    None => "array".to_owned(),
                },
                "object" => match s.get("additionalProperties") {
                    Some(value @ Json::Object(_)) if s.get("properties").is_none() => {
                        format!("map of string to {}", self.type_of(value))
                    }
                    _ => "object".to_owned(),
                },
                "string" => match s.str_of("format") {
                    Some(format) => format!("string ({})", mdx::cell(format)),
                    None => "string".to_owned(),
                },
                other => mdx::cell(other),
            })
            .collect::<Vec<_>>()
            .join(" or ")
    }

    /// A field's description with its default and constraints, as a cell.
    fn what(&self, s: &Json) -> String {
        let mut parts = Vec::new();
        if let Some(d) = s.str_of("description") {
            parts.push(mdx::cell(&mdx::sentence(d)));
        }
        let mut constraints = Vec::new();
        constraint_texts(s, &mut constraints);
        for alternative in alternatives(s) {
            if !is_null(alternative) {
                constraint_texts(alternative, &mut constraints);
            }
        }
        constraints.dedup();
        parts.extend(constraints);
        if let Some(default) = s.get("default")
            && *default != Json::Null
        {
            parts.push(format!("Default: {}.", literal(default)));
        }
        if matches!(s.get("writeOnly"), Some(Json::Bool(true))) {
            parts.push("Write-only: never returned.".to_owned());
        }
        if matches!(s.get("deprecated"), Some(Json::Bool(true))) {
            parts.push("Deprecated.".to_owned());
        }
        parts.join(" ")
    }

    /// Each definition as a section (`level` is its heading's `#` count).
    pub fn definitions(&self, level: usize) -> String {
        let mut out = String::new();
        let hashes = "#".repeat(level);
        for (name, def) in self.defs() {
            let _ = writeln!(out, "{hashes} {}\n", self.def_heading(name));
            if let Some(d) = def.str_of("description") {
                let _ = writeln!(out, "{}\n", mdx::prose(&mdx::sentence(d)));
            }
            out.push_str(&self.body(def));
        }
        out
    }

    /// What a definition is: its fields, its values, or its type.
    pub fn body(&self, def: &Json) -> String {
        if def.get("properties").is_some() {
            return format!("{}\n", self.fields(def));
        }
        let described: Option<Vec<(String, String)>> = def
            .get("oneOf")
            .or_else(|| def.get("anyOf"))
            .and_then(Json::as_array)
            .and_then(|alts| {
                alts.iter()
                    .map(|a| {
                        a.get("const").map(|c| {
                            (
                                literal(c),
                                a.str_of("description")
                                    .map(|d| mdx::cell(&mdx::sentence(d)))
                                    .unwrap_or_default(),
                            )
                        })
                    })
                    .collect()
            });
        if let Some(values) = described
            && values.iter().any(|(_, d)| !d.is_empty())
        {
            let rows: Vec<Vec<String>> = values.into_iter().map(|(v, d)| vec![v, d]).collect();
            return format!("{}\n", mdx::table(&["Value", "What it means"], &rows));
        }
        format!("Type: {}.\n\n", self.type_of(def))
    }
}

/// The schema without a `null` alternative (`anyOf: [X, {type: null}]` → X).
fn non_null(s: &Json) -> &Json {
    let others: Vec<&Json> = alternatives(s).iter().filter(|a| !is_null(a)).collect();
    match others.as_slice() {
        [only] => only,
        _ => s,
    }
}

fn alternatives(s: &Json) -> &[Json] {
    s.get("anyOf")
        .or_else(|| s.get("oneOf"))
        .and_then(Json::as_array)
        .unwrap_or_default()
}

fn is_null(s: &Json) -> bool {
    s.str_of("type") == Some("null")
}

/// A value as a code span: a string as itself, anything else as JSON.
pub fn literal(value: &Json) -> String {
    match value {
        Json::String(s) => mdx::code_cell(s),
        other => mdx::code_cell(&other.to_json()),
    }
}

fn one_of<'v>(values: impl Iterator<Item = &'v Json>) -> String {
    let values: Vec<String> = values.map(literal).collect();
    match values.as_slice() {
        [one] => format!("{one} (always)"),
        _ => format!("one of {}", values.join(", ")),
    }
}

fn number(s: &Json, key: &str) -> Option<String> {
    match s.get(key) {
        Some(Json::Number(n)) => Some(n.to_string()),
        _ => None,
    }
}

fn constraint_texts(s: &Json, out: &mut Vec<String>) {
    let pairs = [
        ("minLength", "At least {} characters."),
        ("maxLength", "At most {} characters."),
        ("minimum", "At least {}."),
        ("maximum", "At most {}."),
        ("exclusiveMinimum", "More than {}."),
        ("exclusiveMaximum", "Less than {}."),
        ("minItems", "At least {} items."),
        ("maxItems", "At most {} items."),
    ];
    for (key, text) in pairs {
        if let Some(n) = number(s, key) {
            out.push(text.replace("{}", &n));
        }
    }
    if let Some(p) = s.str_of("pattern") {
        out.push(format!("Pattern: {}.", mdx::code_cell(p)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn schema(text: &str) -> Result<Json, String> {
        Json::parse(text)
    }

    #[test]
    fn types_read_as_text() -> Result<(), String> {
        let root = schema(
            r##"{"$defs": {"Flag": {"type": "object", "properties": {}}}, "properties": {}}"##,
        )?;
        let s = Schema::new(&root);
        let t = |text: &str| -> Result<String, String> { Ok(s.type_of(&schema(text)?)) };
        assert_eq!(t(r#"{"type": ["string", "null"]}"#)?, "string or null");
        assert_eq!(
            t(r##"{"type": "array", "items": {"$ref": "#/$defs/Flag"}}"##)?,
            "array of [`Flag`](#flag)"
        );
        assert_eq!(
            t(r#"{"anyOf": [{"type": "integer"}, {"type": "null"}]}"#)?,
            "integer or null"
        );
        assert_eq!(t(r#"{"enum": ["a", "b"]}"#)?, "one of `a`, `b`");
        assert_eq!(t(r#"{"const": "v1"}"#)?, "`v1` (always)");
        assert_eq!(
            t(r#"{"type": "object", "additionalProperties": {"type": "string"}}"#)?,
            "map of string to string"
        );
        assert_eq!(
            t(r#"{"type": "string", "format": "date-time"}"#)?,
            "string (date-time)"
        );
        Ok(())
    }

    #[test]
    fn nested_objects_become_dotted_rows() -> Result<(), String> {
        let root = schema(
            r#"{"type": "object", "required": ["a"], "properties": {
                "a": {"type": "object", "description": "The a", "properties": {"b": {"type": "string", "maxLength": 3}}},
                "list": {"type": "array", "items": {"type": "object", "properties": {"c": {"type": "boolean", "default": false}}}},
                "p": {"anyOf": [{"type": "string", "pattern": "^x|y$"}, {"type": "null"}], "default": null}
            }}"#,
        )?;
        let table = Schema::new(&root).fields(&root);
        assert!(table.contains("| `a` | object | yes | The a. |"), "{table}");
        assert!(
            table.contains("| `a.b` | string |   | At most 3 characters. |"),
            "{table}"
        );
        assert!(
            table.contains("| `list[].c` | boolean |   | Default: `false`. |"),
            "{table}"
        );
        assert!(table.contains("Pattern: `^x\\|y$`."), "{table}");
        Ok(())
    }
}
