// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! A document's identity: the key the configuration API knows the resource
//! by, so two documents are "the same" here exactly when the server would
//! plan them as one resource.
//!
//! Most kinds are keyed by `Kind` and `metadata.name`. A few kinds' names
//! are unique only within a scope, and the server's key carries it:
//!
//! | Kind | Scope | Key |
//! |---|---|---|
//! | `RunPolicy`, `FactExtractor` | the AI System (`spec.systemRef.name`) | `Kind/<system>/<name>` |
//! | `AIAsset` | the subject's kind (`spec.subjectKind`), or `external:<spec.external.assetKind>` | `AIAsset/<scope>/<name>` |
//!
//! The scoped key is what Agent Control's plan answers as a resource's
//! `name` (`<scope>/<name>`), so the CLI's comparisons (a document named
//! twice, a generated document against a hand-written one or another
//! provider's, the expansion records of a merged plan) match the server's.

use serde_json::Value;

/// The identity of one document.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Identity {
    /// The kind.
    pub kind: String,
    /// The scope the name is unique in, for a scoped kind.
    pub scope: Option<Scope>,
    /// `metadata.name`.
    pub name: String,
}

/// What a scoped kind's name is unique within.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Scope {
    /// An AI System, by name.
    System(String),
    /// The kind of an AI asset's subject (`Model`, `MCPServer`, ...).
    Subject(String),
    /// A manual AI asset's asset kind.
    External(String),
}

impl Scope {
    /// The scope as the server writes it before the name.
    pub fn key(&self) -> String {
        match self {
            Self::System(s) | Self::Subject(s) => s.clone(),
            Self::External(k) => format!("external:{k}"),
        }
    }

    /// The scope in words, for a message.
    pub fn words(&self) -> String {
        match self {
            Self::System(s) => format!("the AI System {s}"),
            Self::Subject(k) => format!("the {k} assets"),
            Self::External(k) => format!("the external {k} assets"),
        }
    }
}

fn text<'a>(v: &'a Value, path: &[&str]) -> Option<&'a str> {
    path.iter()
        .try_fold(v, |v, k| v.get(*k))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
}

impl Identity {
    /// The identity of `doc`.
    pub fn of(doc: &Value) -> Self {
        let kind = doc["kind"].as_str().unwrap_or("?").to_owned();
        let name = doc["metadata"]["name"].as_str().unwrap_or("?").to_owned();
        let scope = match kind.as_str() {
            "RunPolicy" | "FactExtractor" => {
                text(doc, &["spec", "systemRef", "name"]).map(|s| Scope::System(s.to_owned()))
            }
            "AIAsset" => match text(doc, &["spec", "external", "assetKind"]) {
                Some(k) => Some(Scope::External(k.to_owned())),
                None => text(doc, &["spec", "subjectKind"]).map(|k| Scope::Subject(k.to_owned())),
            },
            _ => None,
        };
        Self { kind, scope, name }
    }

    /// The name as the server's plan answers it: `<scope>/<name>`, or the name.
    pub fn qualified_name(&self) -> String {
        match &self.scope {
            Some(s) => format!("{}/{}", s.key(), self.name),
            None => self.name.clone(),
        }
    }

    /// The key: `Kind/<scope>/<name>`, or `Kind/<name>`.
    pub fn key(&self) -> String {
        format!("{}/{}", self.kind, self.qualified_name())
    }

    /// The document in words: `RunPolicy/limits in the AI System refund-agent`.
    pub fn words(&self) -> String {
        match &self.scope {
            Some(s) => format!("{}/{} in {}", self.kind, self.name, s.words()),
            None => format!("{}/{}", self.kind, self.name),
        }
    }
}

impl std::fmt::Display for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.key())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn id(v: Value) -> Identity {
        Identity::of(&v)
    }

    /// The vectors the control plane holds its kinds' natural keys and its
    /// engine's qualified names to: one oracle for the server and the CLI.
    const ORACLE: &str = include_str!("../../tests/fixtures/config_identity.json");

    #[test]
    fn every_vector_of_the_shared_oracle_has_the_servers_key() {
        let oracle: Value = serde_json::from_str(ORACLE).expect("the oracle is JSON");
        let vectors = oracle["vectors"]
            .as_array()
            .expect("the oracle has vectors");
        let mut scopes = std::collections::BTreeSet::new();
        for v in vectors {
            let want = v["key"].as_str().expect("each vector has a key");
            let got = Identity::of(&v["document"]);
            assert_eq!(got.key(), want, "the identity of {}", v["document"]);
            assert_eq!(got.to_string(), want);
            assert_eq!(format!("{}/{}", got.kind, got.qualified_name()), want);
            scopes.insert(match &got.scope {
                None => "none",
                Some(Scope::System(_)) => "system",
                Some(Scope::Subject(_)) => "subject",
                Some(Scope::External(_)) => "external",
            });
        }
        // The oracle exercises every way a key is built, so it cannot lose a scope unnoticed.
        assert_eq!(
            scopes.into_iter().collect::<Vec<_>>(),
            ["external", "none", "subject", "system"]
        );
    }

    #[test]
    fn an_unscoped_kind_is_its_kind_and_name() {
        let i = id(json!({"kind": "Guardrail", "metadata": {"name": "pii"}, "spec": {}}));
        assert_eq!(i.key(), "Guardrail/pii");
        assert_eq!(i.qualified_name(), "pii");
        assert_eq!(i.words(), "Guardrail/pii");
        // A provider's kind is never scoped, whatever its spec holds.
        let a = id(
            json!({"kind": "Agent", "metadata": {"name": "a"}, "spec": {"systemRef": {"name": "x"}}}),
        );
        assert_eq!(a.key(), "Agent/a");
    }

    #[test]
    fn a_per_system_kind_is_keyed_within_its_system() {
        let rp = |system: &str| {
            id(json!({"kind": "RunPolicy", "metadata": {"name": "limits"},
                      "spec": {"systemRef": {"name": system}, "rule": {}}}))
        };
        assert_eq!(rp("refund-agent").key(), "RunPolicy/refund-agent/limits");
        assert_eq!(rp("refund-agent").qualified_name(), "refund-agent/limits");
        assert_ne!(rp("refund-agent"), rp("refund-agent-staging"));
        assert_eq!(rp("a"), rp("a"));
        assert_eq!(
            rp("refund-agent").words(),
            "RunPolicy/limits in the AI System refund-agent"
        );
        let fe = id(json!({"kind": "FactExtractor", "metadata": {"name": "f"},
                           "spec": {"systemRef": {"name": "s"}}}));
        assert_eq!(fe.key(), "FactExtractor/s/f");
        // No system named: the name alone (the schema refuses the document).
        let bare = id(json!({"kind": "RunPolicy", "metadata": {"name": "limits"}, "spec": {}}));
        assert_eq!(bare.key(), "RunPolicy/limits");
    }

    #[test]
    fn an_ai_asset_is_keyed_within_its_subject_kind_or_external_kind() {
        let subject = id(json!({"kind": "AIAsset", "metadata": {"name": "gpt"},
                                "spec": {"subjectKind": "Model"}}));
        assert_eq!(subject.key(), "AIAsset/Model/gpt");
        let other = id(json!({"kind": "AIAsset", "metadata": {"name": "gpt"},
                              "spec": {"subjectKind": "MCPServer"}}));
        assert_ne!(subject, other);
        let external = id(json!({"kind": "AIAsset", "metadata": {"name": "gpt"},
                                 "spec": {"external": {"assetKind": "model"}}}));
        assert_eq!(external.key(), "AIAsset/external:model/gpt");
        assert_eq!(external.words(), "AIAsset/gpt in the external model assets");
    }
}
