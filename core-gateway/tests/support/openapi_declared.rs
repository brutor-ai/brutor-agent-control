// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Is what a handler serves declared by the OpenAPI document?
//!
//! [`gaps`] compares a served JSON answer with the schema the document
//! declares for `method path status` (`application/json`): every member the
//! answer carries must be a property of its schema (nested too), and every
//! property the schema requires must be there. A member the schema lacks is
//! one a generated client silently drops. Included by the tests that hold an
//! answer to the document (`#[path = ".../support/openapi_declared.rs"]`).

use serde_json::Value;

/// The schema of the JSON answer of `method path status`, `$ref`s resolved
/// one level (the nested ones are resolved while walking).
pub fn answer_schema<'a>(
    document: &'a Value,
    path: &str,
    method: &str,
    status: &str,
) -> Option<&'a Value> {
    let schema = document
        .pointer(&format!(
            "/paths/{}/{method}/responses/{status}/content/application~1json/schema",
            path.replace('~', "~0").replace('/', "~1")
        ))
        .filter(|s| !s.is_null())?;
    Some(resolve(document, schema))
}

fn resolve<'a>(document: &'a Value, schema: &'a Value) -> &'a Value {
    match schema.get("$ref").and_then(Value::as_str) {
        Some(r) => document
            .pointer(r.trim_start_matches('#'))
            .map_or(schema, |s| resolve(document, s)),
        None => schema,
    }
}

/// Every difference between `served` and the schema, as `pointer: what`.
/// Empty: the answer is exactly what the document declares.
pub fn gaps(document: &Value, schema: &Value, served: &Value) -> Vec<String> {
    let mut out = Vec::new();
    walk(document, schema, served, "", &mut out);
    out
}

fn walk(document: &Value, schema: &Value, served: &Value, at: &str, out: &mut Vec<String>) {
    let schema = resolve(document, schema);
    for key in ["oneOf", "anyOf"] {
        if let Some(alternatives) = schema.get(key).and_then(Value::as_array) {
            // The first alternative that holds the value whole.
            let mut best: Option<Vec<String>> = None;
            for alternative in alternatives {
                let mut found = Vec::new();
                walk(document, alternative, served, at, &mut found);
                if found.is_empty() {
                    return;
                }
                best =
                    Some(best.map_or(
                        found.clone(),
                        |b| {
                            if found.len() < b.len() { found } else { b }
                        },
                    ));
            }
            out.extend(best.unwrap_or_default());
            return;
        }
    }
    if let Some(all) = schema.get("allOf").and_then(Value::as_array) {
        // Members may be declared by any part.
        let mut merged = serde_json::Map::new();
        let mut required = Vec::new();
        for part in all {
            let part = resolve(document, part);
            if let Some(p) = part.get("properties").and_then(Value::as_object) {
                merged.extend(p.clone());
            }
            if let Some(r) = part.get("required").and_then(Value::as_array) {
                required.extend(r.iter().cloned());
            }
        }
        let combined =
            serde_json::json!({"type": "object", "properties": merged, "required": required});
        walk(document, &combined, served, at, out);
        return;
    }
    match served {
        Value::Object(members) => {
            let declared = schema.get("properties").and_then(Value::as_object);
            let extra = schema.get("additionalProperties");
            for (name, value) in members {
                let here = format!("{at}/{name}");
                match (declared.and_then(|d| d.get(name)), extra) {
                    (Some(child), _) => walk(document, child, value, &here, out),
                    (None, Some(Value::Object(child))) => {
                        walk(document, &Value::Object(child.clone()), value, &here, out)
                    }
                    (None, Some(Value::Bool(true))) => {}
                    (None, _) => out.push(format!("{here}: served but not declared")),
                }
            }
            if let Some(required) = schema.get("required").and_then(Value::as_array) {
                for name in required.iter().filter_map(Value::as_str) {
                    if !members.contains_key(name) {
                        out.push(format!("{at}/{name}: required but not served"));
                    }
                }
            }
            if declared.is_none() && extra.is_none() && !members.is_empty() {
                out.push(format!("{at}: served an object, declared none"));
            }
        }
        Value::Array(items) => match schema.get("items") {
            Some(item) => {
                for (i, v) in items.iter().enumerate() {
                    walk(document, item, v, &format!("{at}/{i}"), out);
                }
            }
            None => out.push(format!("{at}: served an array, declared none")),
        },
        _ => {}
    }
}
