// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The kinds of the `ai.brutor/cli/v1` documents: a closed registry.
//!
//! Every document `brutor` writes has a `kind` registered here, with the
//! JSON Schema of its Rust type (recorded in `cli/schemas/output/` and
//! golden-checked). Kinds that external subcommands own (`brutor-<name>`
//! binaries of other Brutor products) are registered too, without a schema
//! here (their schemas are checked in the owning product's repository), so
//! names never collide. The Enterprise extension registers its own kinds
//! through the same [`CommandRegistry`](crate::registry::CommandRegistry).

use serde::Serialize;
use serde_json::{Map, Value};

use super::OutputVersion;
use super::table::Table;
use crate::error::CliError;

/// The kind of the error document.
pub const ERROR: &str = "Error";

/// A document's body: a Rust type with a schema and a table form.
pub trait Kind: Serialize + schemars::JsonSchema {
    /// Its `kind`.
    const KIND: &'static str;

    /// Its table form, built from the (redacted) document.
    fn table(doc: &Value, table: &mut Table);
}

/// An item of a `<Kind>List` document.
pub trait ListItem: Serialize + schemars::JsonSchema {
    /// The list's `kind` (`ApprovalList`).
    const LIST_KIND: &'static str;
    /// The table's columns: header and field.
    const COLUMNS: &'static [(&'static str, &'static str)];
}

/// A list document: `items`, and the cursor of the next page (`null` on the last).
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct List<T: ListItem> {
    /// The items of this page.
    pub items: Vec<T>,
    /// The cursor of the next page, `null` on the last.
    pub next: Option<String>,
}

impl<T: ListItem> Kind for List<T> {
    const KIND: &'static str = T::LIST_KIND;

    fn table(doc: &Value, table: &mut Table) {
        table.columns(T::COLUMNS.iter().map(|(h, _)| *h));
        for item in doc["items"].as_array().into_iter().flatten() {
            table.row(
                T::COLUMNS
                    .iter()
                    .map(|(_, f)| super::table::cell(&item[*f])),
            );
        }
    }
}

/// A body with its `apiVersion` and `kind`.
#[derive(Debug)]
pub struct Document<'a, K: Kind> {
    version: OutputVersion,
    body: &'a K,
}

impl<'a, K: Kind> Document<'a, K> {
    /// `body` as a document of `version`.
    pub fn new(version: OutputVersion, body: &'a K) -> Self {
        Self { version, body }
    }

    /// The document: `apiVersion`, `kind`, then the body's fields.
    pub fn to_value(&self) -> Result<Value, CliError> {
        let body = serde_json::to_value(self.body).map_err(|e| {
            CliError::unexpected(format!("cannot serialise the {} document: {e}", K::KIND))
        })?;
        let Value::Object(fields) = body else {
            return Err(CliError::unexpected(format!(
                "the {} document is not an object",
                K::KIND
            )));
        };
        let mut doc = Map::new();
        doc.insert("apiVersion".into(), self.version.api_version().into());
        doc.insert("kind".into(), K::KIND.into());
        for (k, v) in fields {
            if k != "apiVersion" && k != "kind" {
                doc.insert(k, v);
            }
        }
        Ok(Value::Object(doc))
    }
}

/// Who owns a kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Owner {
    /// This CLI (the Community build or the extension that registered it):
    /// its schema is recorded here.
    Cli,
    /// An external subcommand's product (`brutor-<name>`), which records and
    /// checks the schema in its own repository.
    External(&'static str),
    /// Not a document: the bare value a credential helper writes to a pipe
    /// (no `apiVersion`, no `--output` form, never redacted, never to a terminal).
    Raw,
}

/// A registered kind.
#[derive(Debug, Clone, Copy)]
pub struct KindEntry {
    /// Its name (`UpperCamelCase`).
    pub name: &'static str,
    /// Who owns it.
    pub owner: Owner,
    /// One line: what it is.
    pub about: &'static str,
    /// Its schema (the CLI's kinds only).
    pub schema: Option<fn() -> Value>,
}

impl KindEntry {
    /// A kind of this CLI, with its Rust type's schema.
    pub fn cli<K: Kind>(about: &'static str) -> Self {
        Self {
            name: K::KIND,
            owner: Owner::Cli,
            about,
            schema: Some(super::schema::document_schema::<K>),
        }
    }

    /// A bare value, not a document (a credential helper's output).
    pub const fn raw(name: &'static str, about: &'static str) -> Self {
        Self {
            name,
            owner: Owner::Raw,
            about,
            schema: None,
        }
    }

    /// A kind an external subcommand owns (reserved: no schema here).
    pub const fn external(name: &'static str, product: &'static str, about: &'static str) -> Self {
        Self {
            name,
            owner: Owner::External(product),
            about,
            schema: None,
        }
    }
}

/// Whether `name` is a kind name: `UpperCamelCase`, ASCII letters and digits, at most 64.
pub fn valid_kind_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name.starts_with(|c: char| c.is_ascii_uppercase())
        && name.chars().all(|c| c.is_ascii_alphanumeric())
}

/// The product that owns the reserved Agent Runtime kinds.
pub const AGENT_RUNTIME: &str = "brutor-agent-runtime";

/// The kinds of the Community CLI and the reserved external ones.
pub fn community() -> Vec<KindEntry> {
    vec![
        KindEntry::cli::<ErrorDoc>("A failure: on stderr, the only document of a failed command"),
        KindEntry::cli::<crate::tree::CommandTree>(
            "The command tree: commands, flags, output kinds, exit codes, features (`brutor commands`)",
        ),
        KindEntry::external(
            "AgentRun",
            AGENT_RUNTIME,
            "An agent run (`brutor agent ...`)",
        ),
        KindEntry::external("AgentRunList", AGENT_RUNTIME, "A page of agent runs"),
        KindEntry::external("EvalResult", AGENT_RUNTIME, "The result of an evaluation"),
        KindEntry::external(
            "Promotion",
            AGENT_RUNTIME,
            "A promotion of an agent version",
        ),
        KindEntry::external(
            "AgentScaffold",
            AGENT_RUNTIME,
            "A new agent directory (`brutor agent init`)",
        ),
        KindEntry::external(
            "AgentBundle",
            AGENT_RUNTIME,
            "A built agent bundle (`brutor agent build`)",
        ),
        KindEntry::external(
            "AgentRelease",
            AGENT_RUNTIME,
            "A released agent version (`brutor agent release`)",
        ),
        KindEntry::external(
            "AgentRuntime",
            AGENT_RUNTIME,
            "A registered Agent Runtime (`brutor agent runtime add`)",
        ),
        KindEntry::external(
            "AgentRuntimeList",
            AGENT_RUNTIME,
            "The registered Agent Runtimes (`brutor agent runtime list`)",
        ),
        KindEntry::external(
            "AgentSelfTest",
            AGENT_RUNTIME,
            "An Agent Runtime's self-test (`brutor agent runtime self-test`)",
        ),
        KindEntry::external(
            "AgentDevEvent",
            AGENT_RUNTIME,
            "One event of a local development loop (`brutor agent dev`)",
        ),
        KindEntry::external(
            "AgentRunEvent",
            AGENT_RUNTIME,
            "One event of a followed run (`brutor agent run --follow`)",
        ),
    ]
}

/// A failure: on stderr, the only document of a failed command.
// Written by `render_error` from `CliError::to_value`; this type is its schema.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct ErrorDoc {
    /// The failure.
    pub error: ErrorBody,
}

/// The failure an `Error` document describes.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct ErrorBody {
    /// The server's refusal code when it sent one, else one of the CLI's
    /// codes (`brutor commands --json` lists them under `error_codes`).
    #[schemars(regex(pattern = r"^[a-z][a-z0-9_]{0,63}$"))]
    pub code: String,
    /// The message, for a person.
    pub message: String,
    /// The exit code `brutor` ends with.
    pub exit_code: crate::exit::Exit,
    /// The HTTP status, when a server refused.
    pub http_status: Option<u16>,
    /// The server's request id (`X-Request-ID`), when a server answered.
    pub request_id: Option<String>,
    /// The operation, `METHOD /path/template`, when a server refused.
    pub operation: Option<String>,
    /// Anything else the server (or the CLI) said about it.
    pub details: Map<String, Value>,
    /// What to do about it, when the CLI knows.
    pub hint: Option<String>,
}

impl Kind for ErrorDoc {
    const KIND: &'static str = ERROR;

    fn table(doc: &Value, table: &mut Table) {
        let e = &doc["error"];
        table.field("code", super::table::cell(&e["code"]));
        table.field("message", super::table::cell(&e["message"]));
    }
}
