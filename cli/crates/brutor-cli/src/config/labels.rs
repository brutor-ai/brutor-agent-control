// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Labels: the reserved `ai.brutor/` prefix and `ai.brutor/generated-by`.
//!
//! The prefix is Brutor's to extend: a document may set only the keys
//! registered here, so a label a later version gives a meaning cannot be
//! squatted today. `ai.brutor/generated-by` marks a document a tool
//! generated: `<tool>[/<version>]`, or `<Kind>/<name>` of the provider
//! document a provider expanded it from. The grammar is the server's
//! (`documents.GENERATED_BY_RE`).

use serde_json::Value;

/// The reserved prefix.
pub const RESERVED_PREFIX: &str = "ai.brutor/";
/// The label of a generated document.
pub const GENERATED_BY: &str = "ai.brutor/generated-by";
/// The reserved keys a document may set.
pub const REGISTERED: &[&str] = &[GENERATED_BY];
/// The longest `generated-by` value (the ownership row's column).
pub const GENERATED_BY_MAX: usize = 128;

/// Whether `value` is a `generated-by` value.
pub fn valid_generated_by(value: &str) -> bool {
    if value.is_empty() || value.chars().count() > GENERATED_BY_MAX {
        return false;
    }
    tool_form(value) || provider_form(value)
}

/// `<tool>[/<version>]`: a lower-case name, then optionally `/` and a version.
fn tool_form(value: &str) -> bool {
    let (tool, version) = match value.split_once('/') {
        Some((t, v)) => (t, Some(v)),
        None => (value, None),
    };
    let t = tool.as_bytes();
    let name_ok = (1..=64).contains(&t.len())
        && t.iter().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-')
        })
        && t[0].is_ascii_alphanumeric()
        && t[t.len() - 1].is_ascii_alphanumeric();
    let version_ok = version.is_none_or(|v| {
        (1..=64).contains(&v.len())
            && v.bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'+' | b'-'))
    });
    name_ok && version_ok
}

/// `<Kind>/<name>`: an `UpperCamelCase` kind, then the document's name.
fn provider_form(value: &str) -> bool {
    let Some((kind, name)) = value.split_once('/') else {
        return false;
    };
    crate::output::kinds::valid_kind_name(kind)
        && !name.is_empty()
        && !name.chars().any(char::is_control)
        && !name.starts_with(char::is_whitespace)
        && !name.ends_with(char::is_whitespace)
}

/// The problems of a document's labels: `(path, message)`.
pub fn check(doc: &Value) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let Some(labels) = doc["metadata"].get("labels") else {
        return out;
    };
    if labels.is_null() {
        return out;
    }
    let Some(map) = labels.as_object() else {
        out.push(("metadata.labels".into(), "is a mapping of strings".into()));
        return out;
    };
    for (key, value) in map {
        let path = format!("metadata.labels.{key}");
        let Some(text) = value.as_str() else {
            out.push((path, "a label's value is a string".into()));
            continue;
        };
        if key.starts_with(RESERVED_PREFIX) {
            if !REGISTERED.contains(&key.as_str()) {
                out.push((
                    path,
                    format!(
                        "the label prefix {RESERVED_PREFIX} is reserved: only {} may be set",
                        REGISTERED.join(", ")
                    ),
                ));
            } else if !valid_generated_by(text) {
                out.push((
                    path,
                    format!(
                        "is <tool>[/<version>] or <Kind>/<name>, at most {GENERATED_BY_MAX} characters"
                    ),
                ));
            }
        }
    }
    out
}

/// A document's `generated-by` label.
pub fn generated_by(doc: &Value) -> Option<&str> {
    doc["metadata"]["labels"][GENERATED_BY].as_str()
}

/// Whether a `generated-by` label names the provider document `owner`
/// (`<Kind>/<name>`): it is `owner`, or `owner/<part>`.
pub fn names_generator(label: &str, owner: &str) -> bool {
    label == owner
        || label
            .strip_prefix(owner)
            .is_some_and(|rest| rest.starts_with('/') && rest.len() > 1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_label_names_its_provider_document_or_a_part_of_it() {
        assert!(names_generator("Agent/loan", "Agent/loan"));
        assert!(names_generator("Agent/loan/model", "Agent/loan"));
        assert!(!names_generator("Agent/loan/", "Agent/loan"));
        assert!(!names_generator("Agent/loan-2", "Agent/loan"));
        assert!(!names_generator("Agent/lo", "Agent/loan"));
    }

    #[test]
    fn generated_by_is_a_tool_or_a_provider_document() {
        for ok in [
            "agent-runtime",
            "agent-runtime/0.3.1",
            "Agent/loan-screener",
            "ServiceTemplate/payments api",
        ] {
            assert!(valid_generated_by(ok), "{ok}");
        }
        for bad in [
            "",
            "Not A Tool!",
            "agent/two/versions",
            "Agent/ trailing ",
            "Agent/",
            "agent-",
            &format!("Agent/{}", "x".repeat(123)),
        ] {
            assert!(!valid_generated_by(bad), "{bad}");
        }
    }

    #[test]
    fn only_registered_reserved_keys() {
        let doc = json!({"metadata": {"labels": {
            "team": "x", "ai.brutor/owner": "me", "ai.brutor/generated-by": "Bad Value"}}});
        let p = check(&doc);
        assert_eq!(p.len(), 2, "{p:?}");
        assert!(
            p.iter()
                .any(|(path, m)| path.ends_with("owner") && m.contains("reserved"))
        );
        assert!(
            check(&json!({"metadata": {"labels": {"ai.brutor/generated-by": "Agent/a"}}}))
                .is_empty()
        );
    }
}
