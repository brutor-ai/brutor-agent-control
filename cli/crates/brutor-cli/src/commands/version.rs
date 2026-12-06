// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! `brutor version`: this CLI's version and API documents, and each
//! server's, compared. Same major.minor is supported; the API digest tells a
//! changed API from a changed version; `--strict-version` makes any
//! difference exit 12.

use clap::ArgMatches;
use serde::Serialize;
use serde_json::Value;

use crate::error::{CliCode, CliError};
use crate::exit::Exit;
use crate::output::kinds::{Kind, KindEntry};
use crate::output::table::{Table, cell};
use crate::registry::{CommandError, CommandGroup, CommandOutput, Context};
use crate::session::{ApiDocument, Compat, ServerVersion, compare, ops};

/// The kinds of this module.
pub fn kinds() -> Vec<KindEntry> {
    vec![KindEntry::cli::<VersionReport>(
        "This CLI's version and API documents, and each server's, compared (`brutor version`)",
    )]
}

/// The group of this module.
pub fn groups() -> Vec<CommandGroup> {
    vec![
        CommandGroup::community(
            "version",
            "This CLI's version, and the servers' versions, editions and APIs compared with it",
            || clap::Command::new("version"),
            run,
        )
        .with_outputs(&[CommandOutput {
            path: "",
            kind: "Version",
            exit_codes: Exit::SERVER,
        }]),
    ]
}

/// This CLI.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct CliInfo {
    /// Its version.
    pub version: String,
    /// Which build it is: `community` (every Community command group) or
    /// `enterprise` (those and the Enterprise groups).
    pub build: String,
    /// `<os>-<arch>`.
    pub platform: String,
    /// What it sends as `User-Agent` and `X-Brutor-Client`.
    pub client_label: String,
    /// The control plane document it was generated from.
    pub control_plane_api: ApiDocument,
    /// The gateway document it was generated from.
    pub runtime_api: ApiDocument,
}

/// A server, compared with this CLI.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct ServerInfo {
    /// Its URL.
    pub url: String,
    /// `community` or `enterprise`.
    pub edition: Option<String>,
    /// Its version (known signed in only).
    pub version: Option<String>,
    /// The API document it serves.
    pub api: Option<ApiDocument>,
    /// Whether a credential let the CLI ask its version.
    pub signed_in: bool,
    /// Same major.minor as this CLI (`null`: not known).
    pub compatible: Option<bool>,
    /// It serves the document this CLI was generated from (`null`: another
    /// edition's, or not known).
    pub api_matches: Option<bool>,
}

/// The versions.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct VersionReport {
    /// This CLI.
    pub cli: CliInfo,
    /// The control plane, when the profile names one.
    pub control_plane: Option<ServerInfo>,
    /// The gateway, when the profile names one.
    pub gateway: Option<ServerInfo>,
}

impl Kind for VersionReport {
    const KIND: &'static str = "Version";
    fn table(doc: &Value, t: &mut Table) {
        t.field("cli", cell(&doc["cli"]["version"]));
        t.field("build", cell(&doc["cli"]["build"]));
        t.field("client label", cell(&doc["cli"]["client_label"]));
        for s in ["control_plane", "gateway"] {
            let v = &doc[s];
            if v.is_null() {
                continue;
            }
            let compat = match (&v["compatible"], &v["api_matches"]) {
                (Value::Bool(false), _) => "another major.minor",
                (_, Value::Bool(false)) => "another API",
                (Value::Bool(true), _) => "compatible",
                _ => "not known (not signed in)",
            };
            t.field(
                s,
                format!(
                    "{} {} {} ({compat})",
                    cell(&v["url"]),
                    cell(&v["edition"]),
                    cell(&v["version"])
                ),
            );
        }
    }
}

fn server_info(
    url: &str,
    edition: Option<String>,
    v: Option<&ServerVersion>,
    c: Option<Compat>,
) -> ServerInfo {
    ServerInfo {
        url: url.to_owned(),
        edition: v.map(|v| v.edition.clone()).or(edition),
        version: v.map(|v| v.version.clone()),
        api: v.and_then(|v| v.api.clone()),
        signed_in: v.is_some(),
        compatible: c.map(|c| c.version),
        api_matches: c.and_then(|c| c.api),
    }
}

fn run(_: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let session = ctx.session;
    let docs = session.documents;
    let doc_of = |(document, sha256): (&str, &str)| ApiDocument {
        document: document.to_owned(),
        sha256: sha256.to_owned(),
    };
    let sel = session.selection()?.clone();
    let mut mismatches = Vec::new();
    let control_plane = match &sel.control_plane {
        None => None,
        Some(cp) => {
            let edition = session.auth_info()?.edition.clone();
            let v = session.server_version()?;
            let c = v.map(|v| compare(v, docs.control_plane));
            if c.is_some_and(|c| c.mismatch()) {
                mismatches.push("control plane");
            }
            Some(server_info(cp, Some(edition), v, c))
        }
    };
    let gateway = match &sel.gateway {
        None => None,
        Some(gw) => {
            let v = match session.runtime_transport()? {
                Some(t) => {
                    let v: ServerVersion =
                        session.call_json::<(), ServerVersion>(&t, &ops::RUNTIME_VERSION, None)?;
                    Some(v)
                }
                None => None,
            };
            let edition = match &v {
                Some(_) => None,
                None => {
                    let t = session.transport(gw, crate::http::Credential::None)?;
                    session
                        .call_json::<(), crate::session::AuthInfo>(
                            &t,
                            &ops::RUNTIME_AUTH_INFO,
                            None,
                        )
                        .ok()
                        .map(|i| i.edition)
                }
            };
            let c = v.as_ref().map(|v| compare(v, docs.runtime));
            if c.is_some_and(|c| c.mismatch()) {
                mismatches.push("gateway");
            }
            Some(server_info(gw, edition, v.as_ref(), c))
        }
    };
    if sel.strict_version && !mismatches.is_empty() {
        return Err(CliError::new(
            CliCode::NotAvailable,
            format!(
                "--strict-version: the {} differs from this CLI ({})",
                mismatches.join(" and the "),
                env!("CARGO_PKG_VERSION")
            ),
        )
        .with_detail("differs", mismatches)
        .into());
    }
    ctx.emit(&VersionReport {
        cli: CliInfo {
            version: env!("CARGO_PKG_VERSION").to_owned(),
            build: docs.build.to_owned(),
            platform: session.identity.platform.clone(),
            client_label: session.identity.label(),
            control_plane_api: doc_of(docs.control_plane),
            runtime_api: doc_of(docs.runtime),
        },
        control_plane,
        gateway,
    })
}
