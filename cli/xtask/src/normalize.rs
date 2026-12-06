// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The schemas as the client needs them: shapes, not constraints.
//!
//! The server is the one validator. A client that re-checks the server's
//! constraints breaks the day the server relaxes one, and a client that
//! applies the server's defaults sends values the server would have chosen
//! itself. So, before typify sees a schema:
//!
//! * validation keywords go (`pattern`, lengths, bounds, item and property
//!   counts, `propertyNames`, string `format`s: a timestamp stays the text
//!   the server wrote), as do `default`, examples and the other annotations
//!   that do not shape a type;
//! * `additionalProperties: false` goes, so an answer that gains a member
//!   still decodes;
//! * `patternProperties` with one pattern becomes `additionalProperties`;
//! * an `anyOf`/`oneOf` of bare scalar types becomes one `type` list;
//! * `title` goes below the top of a component, so nested types are named
//!   by where they are (FastAPI titles every enum by its field name, and two
//!   fields of one name would collide).

use serde_json::{Map, Value};

const DROPPED: &[&str] = &[
    "pattern",
    "minLength",
    "maxLength",
    "minimum",
    "maximum",
    "exclusiveMinimum",
    "exclusiveMaximum",
    "multipleOf",
    "minItems",
    "maxItems",
    "uniqueItems",
    "minProperties",
    "maxProperties",
    "propertyNames",
    "contains",
    "minContains",
    "maxContains",
    "default",
    "examples",
    "example",
    "readOnly",
    "writeOnly",
    "deprecated",
    "discriminator",
    "xml",
    "externalDocs",
    "contentMediaType",
    "contentEncoding",
    "contentSchema",
    "$comment",
];

/// `schema`, normalized; `top` keeps its title (a component's own).
pub fn normalize(schema: &Value, top: bool) -> Value {
    let mut out = schema.clone();
    walk(&mut out, top);
    out
}

fn walk(value: &mut Value, top: bool) {
    match value {
        Value::Object(map) => {
            if !top {
                map.remove("title");
            }
            for key in DROPPED {
                map.remove(*key);
            }
            // Extensions (`x-…`) annotate the document, not the type.
            map.retain(|k, _| !k.starts_with("x-"));
            if is_string(map) {
                map.remove("format");
            }
            if map.get("additionalProperties") == Some(&Value::Bool(false)) {
                map.remove("additionalProperties");
            }
            if let Some(Value::Object(patterns)) = map.remove("patternProperties")
                && patterns.len() == 1
                && !map.contains_key("additionalProperties")
                && let Some((_, schema)) = patterns.into_iter().next()
            {
                map.insert("additionalProperties".to_owned(), schema);
            }
            // `properties` holds names, not schemas: walk its values only.
            for (key, child) in map.iter_mut() {
                match key.as_str() {
                    "properties" | "$defs" | "definitions" | "dependentSchemas" => {
                        if let Value::Object(members) = child {
                            for member in members.values_mut() {
                                walk(member, false);
                            }
                        }
                    }
                    "enum" | "const" | "required" => {}
                    _ => walk(child, false),
                }
            }
            collapse_scalar_unions(map);
        }
        Value::Array(items) => {
            for item in items {
                walk(item, false);
            }
        }
        _ => {}
    }
}

fn is_string(map: &Map<String, Value>) -> bool {
    match map.get("type") {
        Some(Value::String(t)) => t == "string",
        Some(Value::Array(ts)) => ts.iter().any(|t| t == "string"),
        _ => false,
    }
}

fn collapse_scalar_unions(map: &mut Map<String, Value>) {
    for key in ["anyOf", "oneOf"] {
        let Some(Value::Array(branches)) = map.get(key) else {
            continue;
        };
        let scalar = |b: &Value| {
            b.as_object().is_some_and(|o| {
                o.len() == 1
                    && o.get("type")
                        .and_then(Value::as_str)
                        .is_some_and(|t| t != "object" && t != "array")
            })
        };
        if branches.is_empty() || !branches.iter().all(scalar) || map.contains_key("type") {
            continue;
        }
        let mut types: Vec<Value> = Vec::new();
        for branch in branches {
            let t = branch["type"].clone();
            if !types.contains(&t) {
                types.push(t);
            }
        }
        map.remove(key);
        let value = if types.len() == 1 {
            types.remove(0)
        } else {
            Value::Array(types)
        };
        map.insert("type".to_owned(), value);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn constraints_and_defaults_go() {
        let s = json!({"type": "string", "pattern": "^a$", "maxLength": 3, "format": "date-time", "default": "a", "title": "T"});
        assert_eq!(normalize(&s, false), json!({"type": "string"}));
        assert_eq!(normalize(&s, true), json!({"type": "string", "title": "T"}));
    }

    #[test]
    fn a_property_named_like_a_keyword_stays() {
        let s = json!({"type": "object", "properties": {"pattern": {"type": "string"}, "default": {"type": "integer", "minimum": 1}}, "required": ["pattern"]});
        assert_eq!(
            normalize(&s, true),
            json!({"type": "object", "properties": {"pattern": {"type": "string"}, "default": {"type": "integer"}}, "required": ["pattern"]})
        );
    }

    #[test]
    fn a_closed_object_opens() {
        let s = json!({"type": "object", "additionalProperties": false, "properties": {"a": {"type": "integer", "format": "int64"}}});
        assert_eq!(
            normalize(&s, true),
            json!({"type": "object", "properties": {"a": {"type": "integer", "format": "int64"}}})
        );
    }

    #[test]
    fn a_scalar_union_becomes_a_type_list() {
        let s = json!({"anyOf": [{"type": "number"}, {"type": "string", "pattern": "x"}, {"type": "string"}, {"type": "null"}]});
        assert_eq!(
            normalize(&s, true),
            json!({"type": ["number", "string", "null"]})
        );
        let s = json!({"anyOf": [{"$ref": "#/components/schemas/A"}, {"type": "null"}]});
        assert_eq!(normalize(&s, true), s);
    }

    #[test]
    fn one_pattern_property_becomes_additional_properties() {
        let s = json!({"type": "object", "patternProperties": {"^[a-z]+$": {"type": "integer"}}});
        assert_eq!(
            normalize(&s, true),
            json!({"type": "object", "additionalProperties": {"type": "integer"}})
        );
    }

    #[test]
    fn extensions_go() {
        let s = json!({"type": "integer", "x-brutor-unit": "ms"});
        assert_eq!(normalize(&s, true), json!({"type": "integer"}));
    }
}
