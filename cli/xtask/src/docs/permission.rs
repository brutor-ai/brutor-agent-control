// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! What an operation's caller needs, as the control plane's document says
//! it (`x-brutor-permission`, read by the control plane from each route's
//! own authorization dependency): read strictly, so a form the docs cannot
//! say fails instead of being shown wrong.

use serde_json::Value;

/// The extension's name.
pub const EXTENSION: &str = "x-brutor-permission";

/// What a caller needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Requirement {
    /// Every group: one of its permissions.
    Permission(Vec<Vec<String>>),
    SystemAdministrator,
    PlatformAdministrator,
    /// Any administrator; `true`: of an Admin Console session.
    Administrator(bool),
    /// No administrator: this credential.
    Credential(String),
    /// Anyone.
    None,
}

fn group(value: &Value) -> Result<Vec<String>, String> {
    let names: Option<Vec<String>> = value
        .as_array()
        .map(|a| a.iter().map(|v| v.as_str().map(str::to_owned)).collect())
        .unwrap_or_default();
    match names {
        Some(names) if !names.is_empty() && names.iter().all(|n| !n.is_empty()) => Ok(names),
        _ => Err("`any_of` is a non-empty list of permission names".to_owned()),
    }
}

fn only(object: &serde_json::Map<String, Value>, members: &[&str]) -> Result<(), String> {
    match object
        .keys()
        .find(|k| k.as_str() != "requires" && !members.contains(&k.as_str()))
    {
        Some(k) => Err(format!("an unknown member `{k}`")),
        None => Ok(()),
    }
}

impl Requirement {
    /// Reads the extension's value.
    pub fn parse(value: &Value) -> Result<Requirement, String> {
        let object = value.as_object().ok_or("the extension is an object")?;
        let requires = object
            .get("requires")
            .and_then(Value::as_str)
            .ok_or("the extension has `requires`")?;
        match requires {
            "permission" => {
                if let Some(any) = object.get("any_of") {
                    only(object, &["any_of"])?;
                    return Ok(Requirement::Permission(vec![group(any)?]));
                }
                only(object, &["all_of"])?;
                let groups = object
                    .get("all_of")
                    .and_then(Value::as_array)
                    .ok_or("a permission requirement has `any_of` or `all_of`")?;
                let groups: Result<Vec<Vec<String>>, String> = groups
                    .iter()
                    .map(|g| {
                        g.get("any_of")
                            .ok_or_else(|| "each `all_of` group has `any_of`".to_owned())
                            .and_then(group)
                    })
                    .collect();
                let groups = groups?;
                if groups.len() < 2 {
                    return Err("`all_of` has two or more groups".to_owned());
                }
                Ok(Requirement::Permission(groups))
            }
            "system_administrator" => {
                only(object, &[])?;
                Ok(Requirement::SystemAdministrator)
            }
            "platform_administrator" => {
                only(object, &[])?;
                Ok(Requirement::PlatformAdministrator)
            }
            "administrator" => {
                only(object, &["session"])?;
                match object.get("session") {
                    None => Ok(Requirement::Administrator(false)),
                    Some(Value::String(s)) if s == "console" => {
                        Ok(Requirement::Administrator(true))
                    }
                    Some(other) => Err(format!("an unknown session {other}")),
                }
            }
            "credential" => {
                only(object, &["credential"])?;
                match object.get("credential").and_then(Value::as_str) {
                    Some(c) if !c.trim().is_empty() => Ok(Requirement::Credential(c.to_owned())),
                    _ => Err("a credential requirement names the credential".to_owned()),
                }
            }
            "none" => {
                only(object, &[])?;
                Ok(Requirement::None)
            }
            other => Err(format!("an unknown requirement `{other}`")),
        }
    }

    /// What the docs say of it (Markdown, one table cell).
    pub fn text(&self) -> String {
        let codes = |g: &[String]| -> String {
            let names: Vec<String> = g.iter().map(|n| format!("`{n}`")).collect();
            if names.len() == 1 {
                names.join("")
            } else {
                format!("one of {}", names.join(", "))
            }
        };
        match self {
            Requirement::Permission(groups) => groups
                .iter()
                .map(|g| codes(g))
                .collect::<Vec<_>>()
                .join(" and "),
            Requirement::SystemAdministrator => "the system administrator".to_owned(),
            Requirement::PlatformAdministrator => "the platform administrator".to_owned(),
            Requirement::Administrator(false) => "any administrator".to_owned(),
            Requirement::Administrator(true) => {
                "any administrator, in an Admin Console session".to_owned()
            }
            Requirement::Credential(c) => format!("no administrator: {c}"),
            Requirement::None => "none".to_owned(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Requirement;
    use serde_json::json;

    #[test]
    fn every_form_reads_and_says_what_it_is() {
        for (value, text) in [
            (
                json!({"requires": "permission", "any_of": ["llm:read"]}),
                "`llm:read`",
            ),
            (
                json!({"requires": "permission", "any_of": ["a:x", "b:y"]}),
                "one of `a:x`, `b:y`",
            ),
            (
                json!({"requires": "permission", "all_of": [{"any_of": ["a:x"]}, {"any_of": ["b:y", "c:z"]}]}),
                "`a:x` and one of `b:y`, `c:z`",
            ),
            (
                json!({"requires": "system_administrator"}),
                "the system administrator",
            ),
            (
                json!({"requires": "platform_administrator"}),
                "the platform administrator",
            ),
            (json!({"requires": "administrator"}), "any administrator"),
            (
                json!({"requires": "administrator", "session": "console"}),
                "any administrator, in an Admin Console session",
            ),
            (
                json!({"requires": "credential", "credential": "a password"}),
                "no administrator: a password",
            ),
            (json!({"requires": "none"}), "none"),
        ] {
            assert_eq!(
                Requirement::parse(&value).map(|r| r.text()),
                Ok(text.to_owned()),
                "{value}"
            );
        }
    }

    #[test]
    fn a_form_the_docs_cannot_say_fails() {
        for value in [
            json!("none"),
            json!({}),
            json!({"requires": "root"}),
            json!({"requires": "permission"}),
            json!({"requires": "permission", "any_of": []}),
            json!({"requires": "permission", "any_of": [""]}),
            json!({"requires": "permission", "all_of": [{"any_of": ["a:x"]}]}),
            json!({"requires": "permission", "any_of": ["a:x"], "why": "x"}),
            json!({"requires": "administrator", "session": "cli"}),
            json!({"requires": "credential"}),
            json!({"requires": "none", "why": "x"}),
        ] {
            assert!(Requirement::parse(&value).is_err(), "{value}");
        }
    }
}
