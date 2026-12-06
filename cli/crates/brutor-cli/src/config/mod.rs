// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Configuration as code: the files, their checks, the providers, and the
//! merged plan.
//!
//! The server plans and applies (the Declarative Configuration API,
//! `/v1/admin/config`); the CLI reads the files ([`load`]), checks what it
//! can offline ([`schemas`], [`labels`]), resolves the secrets the files
//! name ([`secrets`]), packs the skill directories ([`bundles`]), routes
//! each document to its owner (Agent Control or a configuration
//! [`provider`]), lets a provider expand its documents into Agent Control's
//! ([`expand`]), and renders and saves one merged [`plan`].

pub mod bundles;
pub mod expand;
pub mod identity;
pub mod jcs;
pub mod labels;
pub mod load;
pub mod plan;
pub mod provider;
pub mod schemas;
pub mod secrets;
pub mod yaml;

use serde::Serialize;
use serde_json::{Value, json};

use crate::error::{CliCode, CliError};

/// The configuration documents' `apiVersion`.
pub const API_VERSION: &str = "ai.brutor/config/v1";
/// The kind of the document that names a stack.
pub const STACK_KIND: &str = "Stack";
/// The server's plan and apply documents' `api_version`.
pub const PLAN_API_VERSION: &str = "ai.brutor/config-plan/v1";
/// The most documents one plan takes (the server's limit).
pub const MAX_DOCUMENTS: usize = 1000;
/// The owner name of Agent Control's own kinds.
pub const AGENT_CONTROL: &str = "agent-control";

/// What is wrong with one document (or a file), found before anything is sent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, schemars::JsonSchema)]
pub struct Problem {
    /// The document, `Kind/name`, or the file and index when it has no name yet.
    pub document: String,
    /// Where the document was read: `file` or `file#index` (0-based).
    pub source: String,
    /// The field, as a path into the document (`spec.builtin.pii.action`); empty: the document.
    pub path: String,
    /// What is wrong.
    pub message: String,
    /// The rule: `yaml`, `envelope`, `schema`, `reserved_label`, `secret_literal`, ...
    pub code: String,
}

impl Problem {
    /// A problem of `source`'s document `document` at `path`.
    pub fn new(
        document: impl Into<String>,
        source: impl Into<String>,
        path: impl Into<String>,
        code: &str,
        message: impl Into<String>,
    ) -> Self {
        Self {
            document: document.into(),
            source: source.into(),
            path: path.into(),
            message: message.into(),
            code: code.to_owned(),
        }
    }

    /// One line: `file#0 Guardrail/x: spec.a: message`.
    pub fn line(&self) -> String {
        let mut s = format!("{} {}", self.source, self.document);
        if !self.path.is_empty() {
            s.push_str(&format!(": {}", self.path));
        }
        s.push_str(&format!(": {}", self.message));
        s
    }
}

/// The error of a set of problems: `secret_literal` when a secret is
/// written as a value (the rule that matters most), else `code` (exit 2
/// for the files' own problems).
pub fn problems_error(code: CliCode, what: &str, problems: Vec<Problem>) -> CliError {
    let code =
        if problems.iter().any(|p| p.code == "secret_literal") && code == CliCode::InvalidFile {
            CliCode::SecretLiteral
        } else {
            code
        };
    let first = problems.first().map(Problem::line).unwrap_or_default();
    let message = if problems.len() == 1 {
        format!("{what}: {first}")
    } else {
        format!("{what}: {} problems, the first: {first}", problems.len())
    };
    let list: Vec<Value> = problems
        .iter()
        .map(|p| serde_json::to_value(p).unwrap_or(Value::Null))
        .collect();
    CliError::new(code, message).with_detail("problems", Value::Array(list))
}

/// `Kind/name` of a document, for messages; [`identity::Identity`] is
/// what two documents are compared by.
pub fn doc_id(doc: &Value) -> String {
    format!(
        "{}/{}",
        doc["kind"].as_str().unwrap_or("?"),
        doc["metadata"]["name"].as_str().unwrap_or("?")
    )
}

/// The `Stack` document of `name`.
pub fn stack_document(name: &str, prune: Option<bool>) -> Value {
    let mut spec = serde_json::Map::new();
    if let Some(p) = prune {
        spec.insert("prune".into(), Value::Bool(p));
    }
    json!({"apiVersion": API_VERSION, "kind": STACK_KIND, "metadata": {"name": name}, "spec": spec})
}

/// A `Stack` document as the CLI sends it: without `spec.include`, which
/// is the client's alone (the server never stores or digests it).
pub fn sent_stack_document(doc: &Value) -> Value {
    let mut out = doc.clone();
    if let Some(spec) = out.get_mut("spec").and_then(Value::as_object_mut) {
        spec.remove("include");
    }
    out
}

/// Whether `name` is a stack's name (a DNS label).
pub fn valid_stack_name(name: &str) -> bool {
    let b = name.as_bytes();
    (1..=63).contains(&b.len())
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
        && b[0] != b'-'
        && b[b.len() - 1] != b'-'
}
