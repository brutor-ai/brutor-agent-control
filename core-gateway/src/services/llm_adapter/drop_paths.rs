// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The paths of an administrator's dropped-parameters list.
//!
//! A path names a field of the request body the gateway removes before the
//! request is sent (`providers::operator_dropped_params`). The grammar is the
//! one the Control Plane validates at save
//! (`app/services/llm/drop_param_paths.py`):
//!
//! ```text
//! path    = segment *( "." segment )
//! segment = key [ "[*]" ]
//! key     = 1*( ALPHA / DIGIT / "_" / "-" )
//! ```
//!
//! * `logit_bias`: the top-level field `logit_bias`;
//! * `metadata.trace`: the field `trace` of the object `metadata`;
//! * `tools[*].input_examples`: the field `input_examples` of every element
//!   of the array `tools`.
//!
//! The last segment is a key: removing every element of an array is
//! removing the array, which is named as such. At most 256 characters and 16
//! segments. A path that names nothing in a given body (a key that is not
//! there, an object where an array is named, or the other way round)
//! removes nothing from it.

use serde_json::{Map, Value};

/// The longest path, in bytes (every byte of a path is ASCII).
pub const MAX_PATH_LENGTH: usize = 256;
/// The most segments of a path.
pub const MAX_SEGMENTS: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
struct Segment {
    key: String,
    /// `[*]`: the key holds an array, and the rest of the path applies to
    /// each of its elements.
    every_element: bool,
}

/// A parsed dropped-parameter path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DropPath {
    text: String,
    segments: Vec<Segment>,
}

impl DropPath {
    /// Parse `text`; `Err` says why it is not a path.
    pub fn parse(text: &str) -> Result<Self, String> {
        if text.is_empty() {
            return Err("a path is not empty".into());
        }
        if text.len() > MAX_PATH_LENGTH {
            return Err(format!("a path is at most {MAX_PATH_LENGTH} characters"));
        }
        let parts: Vec<&str> = text.split('.').collect();
        if parts.len() > MAX_SEGMENTS {
            return Err(format!("a path has at most {MAX_SEGMENTS} segments"));
        }
        let mut segments = Vec::with_capacity(parts.len());
        for part in parts {
            let (key, every_element) = match part.strip_suffix("[*]") {
                Some(key) => (key, true),
                None => (part, false),
            };
            let key_ok = !key.is_empty()
                && key
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
            if !key_ok {
                return Err(format!(
                    "'{part}' is not a segment: a segment is a key of letters, digits, '_' and \
                     '-', optionally followed by '[*]' (every element of an array)"
                ));
            }
            segments.push(Segment {
                key: key.to_string(),
                every_element,
            });
        }
        if segments.last().is_some_and(|s| s.every_element) {
            return Err(
                "the last segment is a key: to remove a whole array, name the array".into(),
            );
        }
        Ok(Self {
            text: text.to_string(),
            segments,
        })
    }

    /// The path as written.
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// The top-level key the path starts at.
    pub fn top_level(&self) -> &str {
        &self.segments[0].key
    }

    /// Whether the path is one top-level key.
    pub fn is_top_level(&self) -> bool {
        self.segments.len() == 1
    }

    /// Remove what the path names from `obj`; true when anything was
    /// removed.
    pub fn remove_from(&self, obj: &mut Map<String, Value>) -> bool {
        remove(obj, &self.segments)
    }
}

fn remove(obj: &mut Map<String, Value>, segments: &[Segment]) -> bool {
    let Some((first, rest)) = segments.split_first() else {
        return false;
    };
    if rest.is_empty() {
        // The last segment is never `[*]` (`parse`).
        return obj.remove(&first.key).is_some();
    }
    let Some(value) = obj.get_mut(&first.key) else {
        return false;
    };
    if first.every_element {
        let Some(items) = value.as_array_mut() else {
            return false;
        };
        let mut removed = false;
        for item in items.iter_mut() {
            if let Some(inner) = item.as_object_mut() {
                removed |= remove(inner, rest);
            }
        }
        removed
    } else {
        value
            .as_object_mut()
            .is_some_and(|inner| remove(inner, rest))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn drop(path: &str, mut body: Value) -> (bool, Value) {
        let p = DropPath::parse(path).unwrap();
        let removed = p.remove_from(body.as_object_mut().unwrap());
        (removed, body)
    }

    #[test]
    fn a_top_level_key_is_removed() {
        let (removed, body) = drop("logit_bias", json!({"logit_bias": {"1": 1}, "n": 1}));
        assert!(removed);
        assert_eq!(body, json!({"n": 1}));
    }

    #[test]
    fn a_key_of_a_nested_object_is_removed() {
        let (removed, body) = drop(
            "metadata.trace",
            json!({"metadata": {"trace": "t", "k": "v"}}),
        );
        assert!(removed);
        assert_eq!(body, json!({"metadata": {"k": "v"}}));
    }

    #[test]
    fn a_key_of_every_element_of_an_array_is_removed() {
        let (removed, body) = drop(
            "tools[*].input_examples",
            json!({"tools": [
                {"name": "a", "input_examples": [{}]},
                {"name": "b"},
                "not an object",
                {"name": "c", "input_examples": []}
            ]}),
        );
        assert!(removed);
        assert_eq!(
            body,
            json!({"tools": [{"name": "a"}, {"name": "b"}, "not an object", {"name": "c"}]})
        );
    }

    #[test]
    fn arrays_and_objects_nest() {
        let (removed, body) = drop(
            "messages[*].content[*].cache_control",
            json!({"messages": [
                {"role": "user", "content": [
                    {"type": "text", "text": "x", "cache_control": {"type": "ephemeral"}}]},
                {"role": "assistant", "content": "plain"}
            ]}),
        );
        assert!(removed);
        assert_eq!(
            body,
            json!({"messages": [
                {"role": "user", "content": [{"type": "text", "text": "x"}]},
                {"role": "assistant", "content": "plain"}
            ]})
        );
        let (removed, body) = drop(
            "tools[*].function.strict",
            json!({"tools": [{"type": "function", "function": {"name": "f", "strict": true}}]}),
        );
        assert!(removed);
        assert_eq!(
            body,
            json!({"tools": [{"type": "function", "function": {"name": "f"}}]})
        );
    }

    #[test]
    fn a_path_that_names_nothing_removes_nothing() {
        for (path, body) in [
            ("stop", json!({"n": 1})),
            ("metadata.trace", json!({"metadata": "a string"})),
            ("metadata.trace", json!({"metadata": [{"trace": 1}]})),
            ("tools[*].x", json!({"tools": {"x": 1}})),
            ("tools[*].x", json!({"tools": [{"y": 1}]})),
        ] {
            let (removed, after) = drop(path, body.clone());
            assert!(!removed, "{path}");
            assert_eq!(after, body, "{path}");
        }
    }

    #[test]
    fn anything_else_is_not_a_path() {
        let long = "x".repeat(MAX_PATH_LENGTH + 1);
        let deep = vec!["a"; MAX_SEGMENTS + 1].join(".");
        for bad in [
            "",
            "tools[*]",
            "tools[0].x",
            "tools[].x",
            "tools.*.x",
            ".stop",
            "stop.",
            "a..b",
            "a b",
            "a[*][*].b",
            "$.stop",
            "a/b",
            "ä",
            long.as_str(),
            deep.as_str(),
        ] {
            assert!(DropPath::parse(bad).is_err(), "{bad:?}");
        }
        let ok = DropPath::parse("x-provider-flag").unwrap();
        assert!(ok.is_top_level());
        assert_eq!(ok.top_level(), "x-provider-flag");
        let nested = DropPath::parse("tools[*].input_examples").unwrap();
        assert!(!nested.is_top_level());
        assert_eq!(nested.top_level(), "tools");
        assert_eq!(nested.as_str(), "tools[*].input_examples");
    }
}
