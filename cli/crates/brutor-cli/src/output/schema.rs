// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The JSON Schemas of the documents, and the golden check that holds them.
//!
//! Each kind of the CLI has its schema, produced by `schemars` from the Rust
//! type, recorded in `cli/schemas/output/<Kind>.json`. The check
//! ([`check_goldens`]) fails when a type's schema differs from its recording
//! (`BRUTOR_UPDATE_CLI_SCHEMAS=1` re-records), when a recording has no kind,
//! and, even when re-recording, on a change that is not additive within the
//! same `apiVersion` (a field removed, retyped, made nullable or optional):
//! that needs a new `apiVersion`, chosen with `--output-version`.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::io;
use std::path::Path;

use serde_json::{Map, Value, json};

use super::kinds::{Kind, KindEntry, Owner};
use super::{API_VERSION_V1, OutputVersion};

/// The variable that re-records the goldens.
pub const UPDATE_VAR: &str = "BRUTOR_UPDATE_CLI_SCHEMAS";

/// The schema of `K`'s document (`apiVersion`, `kind`, then its fields).
pub fn document_schema<K: Kind>() -> Value {
    let generator = schemars::generate::SchemaSettings::draft2020_12().into_generator();
    let schema = generator.into_root_schema_for::<K>();
    let Value::Object(mut body) = schema.to_value() else {
        return Value::Null;
    };
    let mut root = Map::new();
    if let Some(s) = body.remove("$schema") {
        root.insert("$schema".into(), s);
    }
    root.insert("title".into(), K::KIND.into());
    if let Some(d) = body.remove("description") {
        root.insert("description".into(), d);
    }
    body.remove("title");
    root.insert("type".into(), "object".into());
    body.remove("type");
    let mut properties = Map::new();
    properties.insert(
        "apiVersion".into(),
        json!({"description": "The version of the document contract.", "type": "string", "const": OutputVersion::V1.api_version()}),
    );
    properties.insert(
        "kind".into(),
        json!({"description": "The kind of the document.", "type": "string", "const": K::KIND}),
    );
    if let Some(Value::Object(p)) = body.remove("properties") {
        properties.extend(p);
    }
    root.insert("properties".into(), Value::Object(properties));
    let mut required = vec![Value::from("apiVersion"), Value::from("kind")];
    if let Some(Value::Array(r)) = body.remove("required") {
        required.extend(r);
    }
    root.insert("required".into(), Value::Array(required));
    root.extend(body);
    Value::Object(root)
}

/// The text a schema is recorded as.
pub fn golden_text(schema: &Value) -> String {
    serde_json::to_string_pretty(schema).unwrap_or_default() + "\n"
}

/// The changes from `old` to `new` that are not additive for a reader of the
/// document: a property removed or no longer required, a type widened (a
/// string that may now be `null`), a `const` changed. A new property, a new
/// optional field, a new enum value are additive.
pub fn breaking_changes(old: &Value, new: &Value) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    Compare {
        old_root: old,
        new_root: new,
        out: &mut out,
        seen: &mut seen,
    }
    .cmp(old, new, "$");
    out
}

struct Compare<'a, 'o> {
    old_root: &'a Value,
    new_root: &'a Value,
    out: &'o mut Vec<String>,
    seen: &'o mut HashSet<(usize, usize)>,
}

fn resolve<'a>(root: &'a Value, mut s: &'a Value) -> &'a Value {
    for _ in 0..32 {
        let Some(target) = s
            .get("$ref")
            .and_then(Value::as_str)
            .and_then(|r| r.strip_prefix("#/$defs/"))
            .and_then(|name| root.get("$defs")?.get(name))
        else {
            return s;
        };
        s = target;
    }
    s
}

fn branches<'a>(root: &'a Value, s: &'a Value) -> Vec<&'a Value> {
    let s = resolve(root, s);
    match s
        .get("anyOf")
        .or_else(|| s.get("oneOf"))
        .and_then(Value::as_array)
    {
        Some(b) => b.iter().flat_map(|b| branches(root, b)).collect(),
        None => vec![s],
    }
}

fn value_type(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(n) if n.is_f64() => "number",
        Value::Number(_) => "integer",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

/// The JSON types a schema admits (`any` when it does not say).
fn types(root: &Value, s: &Value) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for b in branches(root, s) {
        match b.get("type") {
            Some(Value::String(t)) => {
                out.insert(t.clone());
            }
            Some(Value::Array(ts)) => {
                out.extend(ts.iter().filter_map(Value::as_str).map(str::to_owned))
            }
            _ => {
                if let Some(c) = b.get("const") {
                    out.insert(value_type(c).to_owned());
                } else if let Some(e) = b.get("enum").and_then(Value::as_array) {
                    out.extend(e.iter().map(|v| value_type(v).to_owned()));
                } else {
                    out.insert("any".to_owned());
                }
            }
        }
    }
    // An integer is a number.
    if out.contains("number") {
        out.insert("integer".to_owned());
    }
    out
}

fn properties<'a>(root: &'a Value, s: &'a Value) -> BTreeMap<&'a str, &'a Value> {
    let mut out = BTreeMap::new();
    for b in branches(root, s) {
        if let Some(p) = b.get("properties").and_then(Value::as_object) {
            for (k, v) in p {
                out.entry(k.as_str()).or_insert(v);
            }
        }
    }
    out
}

fn required(root: &Value, s: &Value) -> BTreeSet<String> {
    branches(root, s)
        .into_iter()
        .filter_map(|b| b.get("required").and_then(Value::as_array))
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect()
}

fn first<'a>(root: &'a Value, s: &'a Value, key: &str) -> Option<&'a Value> {
    branches(root, s).into_iter().find_map(|b| b.get(key))
}

impl Compare<'_, '_> {
    fn cmp(&mut self, old: &Value, new: &Value, path: &str) {
        let (o, n) = (resolve(self.old_root, old), resolve(self.new_root, new));
        if !self.seen.insert((
            std::ptr::from_ref(o) as usize,
            std::ptr::from_ref(n) as usize,
        )) {
            return;
        }
        let (ot, nt) = (types(self.old_root, o), types(self.new_root, n));
        if !ot.contains("any") && !nt.is_subset(&ot) {
            self.out.push(format!(
                "{path}: the type was {}, it is {}",
                join(&ot),
                join(&nt)
            ));
        }
        let (oc, nc) = (
            first(self.old_root, o, "const"),
            first(self.new_root, n, "const"),
        );
        if let Some(oc) = oc
            && nc != Some(oc)
        {
            self.out.push(format!(
                "{path}: the constant was {oc}, it is {}",
                nc.map_or("none".to_owned(), Value::to_string)
            ));
        }
        let (op, np) = (properties(self.old_root, o), properties(self.new_root, n));
        for (k, ov) in &op {
            let child = format!("{path}.{k}");
            match np.get(k) {
                None => self.out.push(format!("{child}: removed")),
                Some(nv) => self.cmp(ov, nv, &child),
            }
        }
        let nr = required(self.new_root, n);
        for k in required(self.old_root, o) {
            if !nr.contains(&k) {
                self.out.push(format!("{path}.{k}: no longer required"));
            }
        }
        if let (Some(oi), Some(ni)) = (
            first(self.old_root, o, "items"),
            first(self.new_root, n, "items"),
        ) {
            self.cmp(oi, ni, &format!("{path}[]"));
        }
        if let Some(oa) = first(self.old_root, o, "additionalProperties").filter(|v| v.is_object())
        {
            match first(self.new_root, n, "additionalProperties") {
                Some(na) if na.is_object() => self.cmp(oa, na, &format!("{path}.*")),
                Some(Value::Bool(true)) | None => self
                    .out
                    .push(format!("{path}.*: the values were typed, they are not")),
                Some(_) => {}
            }
        }
    }
}

fn join(set: &BTreeSet<String>) -> String {
    set.iter().cloned().collect::<Vec<_>>().join("|")
}

/// What [`check_goldens`] found.
#[derive(Debug, Default)]
pub struct GoldenReport {
    /// Why the check fails (empty: it passes).
    pub failures: Vec<String>,
    /// The recordings written (when re-recording).
    pub written: Vec<String>,
}

/// Check (or, with `update`, re-record) the schemas of the CLI's kinds in
/// `dir` against their Rust types.
pub fn check_goldens(dir: &Path, kinds: &[KindEntry], update: bool) -> io::Result<GoldenReport> {
    let mut report = GoldenReport::default();
    let mut expected = BTreeSet::new();
    for k in kinds {
        let (Owner::Cli, Some(schema)) = (k.owner, k.schema) else {
            continue;
        };
        let file = format!("{}.json", k.name);
        expected.insert(file.clone());
        let path = dir.join(&file);
        let new = schema();
        let text = golden_text(&new);
        let old_text = match std::fs::read_to_string(&path) {
            Ok(t) => Some(t),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(e),
        };
        match old_text {
            Some(old) if old == text => {}
            Some(old) => {
                let old: Value = serde_json::from_str(&old).unwrap_or(Value::Null);
                let same_version = old["properties"]["apiVersion"]["const"]
                    == new["properties"]["apiVersion"]["const"];
                let breaking = if old.is_null() {
                    Vec::new()
                } else {
                    breaking_changes(&old, &new)
                };
                if same_version && !breaking.is_empty() {
                    report.failures.push(format!(
                        "{file}: not an additive change within {API_VERSION_V1} (a new apiVersion is needed): {}",
                        breaking.join("; ")
                    ));
                } else if update {
                    std::fs::write(&path, &text)?;
                    report.written.push(file);
                } else {
                    report.failures.push(format!(
                        "{file}: the {} type's schema differs from the recording ({UPDATE_VAR}=1 re-records an additive change)",
                        k.name
                    ));
                }
            }
            None if update => {
                std::fs::create_dir_all(dir)?;
                std::fs::write(&path, &text)?;
                report.written.push(file);
            }
            None => report.failures.push(format!(
                "{file}: the kind {} has no recorded schema ({UPDATE_VAR}=1 records it)",
                k.name
            )),
        }
    }
    if let Ok(entries) = std::fs::read_dir(dir) {
        let mut found: Vec<String> = entries
            .filter_map(Result::ok)
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        found.sort();
        for f in found {
            if !expected.contains(&f) {
                report.failures.push(format!(
                    "{f}: a recording of no kind of this CLI (removing a kind is not additive)"
                ));
            }
        }
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> Value {
        json!({
            "type": "object",
            "properties": {
                "apiVersion": {"type": "string", "const": "ai.brutor/cli/v1"},
                "name": {"type": "string"},
                "count": {"type": "integer"},
                "tags": {"type": "array", "items": {"type": "string"}},
                "owner": {"$ref": "#/$defs/Owner"},
                "labels": {"type": "object", "additionalProperties": {"type": "string"}}
            },
            "required": ["apiVersion", "name"],
            "$defs": {"Owner": {"type": "object", "properties": {"id": {"type": "string"}}, "required": ["id"]}}
        })
    }

    fn with(f: impl FnOnce(&mut Value)) -> Value {
        let mut v = base();
        f(&mut v);
        v
    }

    #[test]
    fn identical_and_additive_changes_pass() {
        assert!(breaking_changes(&base(), &base()).is_empty());
        let added = with(|v| {
            v["properties"]["extra"] = json!({"type": ["string", "null"]});
            v["required"].as_array_mut().unwrap().push("count".into());
            v["$defs"]["Owner"]["properties"]["name"] = json!({"type": "string"});
            v["properties"]["count"] = json!({"type": "integer", "enum": [1, 2, 3]});
        });
        assert!(
            breaking_changes(&base(), &added).is_empty(),
            "{:?}",
            breaking_changes(&base(), &added)
        );
    }

    #[test]
    fn every_breaking_change_is_found() {
        for (what, new, want) in [
            (
                "removed",
                with(|v| {
                    v["properties"].as_object_mut().unwrap().remove("count");
                }),
                "$.count: removed",
            ),
            (
                "retyped",
                with(|v| v["properties"]["name"] = json!({"type": "integer"})),
                "$.name: the type was string, it is integer",
            ),
            (
                "nullable",
                with(|v| v["properties"]["name"] = json!({"type": ["string", "null"]})),
                "$.name: the type was string, it is null|string",
            ),
            (
                "optional",
                with(|v| v["required"] = json!(["apiVersion"])),
                "$.name: no longer required",
            ),
            (
                "const",
                with(|v| v["properties"]["apiVersion"]["const"] = json!("ai.brutor/cli/v2")),
                "$.apiVersion: the constant was \"ai.brutor/cli/v1\", it is \"ai.brutor/cli/v2\"",
            ),
            (
                "items",
                with(|v| v["properties"]["tags"]["items"] = json!({"type": "object"})),
                "$.tags[]: the type was string, it is object",
            ),
            (
                "ref",
                with(|v| {
                    v["$defs"]["Owner"]["properties"]
                        .as_object_mut()
                        .unwrap()
                        .remove("id");
                }),
                "$.owner.id: removed",
            ),
            (
                "map",
                with(|v| {
                    v["properties"]["labels"]["additionalProperties"] = json!({"type": "integer"})
                }),
                "$.labels.*: the type was string, it is integer",
            ),
            (
                "untyped",
                with(|v| v["properties"]["labels"]["additionalProperties"] = json!(true)),
                "$.labels.*: the values were typed, they are not",
            ),
        ] {
            let found = breaking_changes(&base(), &new);
            assert!(found.iter().any(|f| f == want), "{what}: {found:?}");
        }
    }

    #[test]
    fn an_option_of_a_struct_is_compared_through_any_of() {
        let old = json!({"type": "object", "properties": {"o": {"anyOf": [{"$ref": "#/$defs/A"}, {"type": "null"}]}},
                          "$defs": {"A": {"type": "object", "properties": {"x": {"type": "string"}}}}});
        let new = json!({"type": "object", "properties": {"o": {"anyOf": [{"$ref": "#/$defs/A"}, {"type": "null"}]}},
                          "$defs": {"A": {"type": "object", "properties": {}}}});
        assert_eq!(breaking_changes(&old, &new), ["$.o.x: removed"]);
    }

    #[test]
    fn recursive_schemas_terminate() {
        let s = json!({"$ref": "#/$defs/N", "$defs": {"N": {"type": "object", "properties": {"children": {"type": "array", "items": {"$ref": "#/$defs/N"}}}}}});
        assert!(breaking_changes(&s, &s).is_empty());
        let looped = json!({"$ref": "#/$defs/A", "$defs": {"A": {"$ref": "#/$defs/A"}}});
        assert!(breaking_changes(&looped, &looped).is_empty());
    }
}
