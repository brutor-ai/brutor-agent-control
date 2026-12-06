// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! `brutor doctor`: checks the profile, the credential store, both servers
//! (reachable, TLS, signed in, versions) and the runtime key, and says what
//! to do about each failure. The report is written whatever it finds; a
//! failed check ends the command with exit 9 (`gate_failed`).

use clap::ArgMatches;
use serde::Serialize;
use serde_json::Value;

use crate::credentials::CredentialKind;
use crate::error::{CliCode, CliError};
use crate::exit::Exit;
use crate::http::Credential;
use crate::output::kinds::{Kind, KindEntry};
use crate::output::table::{Table, cell};
use crate::profile::is_insecure_remote;
use crate::registry::{CommandError, CommandGroup, CommandOutput, Context};
use crate::session::{compare, ops};

/// The kinds of this module.
pub fn kinds() -> Vec<KindEntry> {
    vec![KindEntry::cli::<DoctorReport>(
        "The checks of `brutor doctor`: each with its status, what was found and what to do",
    )]
}

/// The group of this module.
pub fn groups() -> Vec<CommandGroup> {
    vec![
        CommandGroup::community(
            "doctor",
            "Check the profile, the credential store, the servers, TLS, the sign-in and the versions",
            || clap::Command::new("doctor"),
            run,
        )
        .with_outputs(&[CommandOutput {
            path: "",
            kind: "DoctorReport",
            exit_codes: &[Exit::GateFailed],
        }]),
    ]
}

/// A check's outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// Fine.
    Ok,
    /// Works, with something to know.
    Warn,
    /// Does not work.
    Fail,
    /// Not checked (what it needs is not configured).
    Skip,
}

/// One check.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct Check {
    /// Its id.
    pub name: String,
    /// Its outcome.
    pub status: Status,
    /// What was found.
    pub detail: String,
    /// What to do, for a warning or a failure.
    pub hint: Option<String>,
    /// The error code, for a failure.
    pub code: Option<String>,
}

/// The report.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct DoctorReport {
    /// The profile checked.
    pub profile: String,
    /// The checks, in the order run.
    pub checks: Vec<Check>,
    /// How many failed.
    pub failed: usize,
}

impl Kind for DoctorReport {
    const KIND: &'static str = "DoctorReport";
    fn table(doc: &Value, t: &mut Table) {
        t.columns(["check", "status", "detail", "hint"]);
        for c in doc["checks"].as_array().into_iter().flatten() {
            t.row([
                cell(&c["name"]),
                cell(&c["status"]),
                cell(&c["detail"]),
                cell(&c["hint"]),
            ]);
        }
    }
}

struct Report(Vec<Check>);

impl Report {
    fn add(&mut self, name: &str, status: Status, detail: impl Into<String>, hint: Option<&str>) {
        self.0.push(Check {
            name: name.to_owned(),
            status,
            detail: detail.into(),
            hint: hint.map(str::to_owned),
            code: None,
        });
    }

    fn fail(&mut self, name: &str, e: &CliError) {
        self.0.push(Check {
            name: name.to_owned(),
            status: Status::Fail,
            detail: e.message.clone(),
            hint: e.hint.clone(),
            code: Some(e.code.clone()),
        });
    }
}

fn run(_: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let session = ctx.session;
    let mut r = Report(Vec::new());
    let profile = match session.selection() {
        Ok(sel) => {
            r.add(
                "profile",
                Status::Ok,
                format!(
                    "{} ({})",
                    sel.name,
                    crate::paths::for_display(&sel.config_path, session.host.env())
                ),
                None,
            );
            sel.clone()
        }
        Err(e) => {
            r.fail("profile", &e);
            return finish(ctx, String::new(), r);
        }
    };
    match session.identity.agent {
        Some(a) => r.add(
            "client",
            Status::Ok,
            format!(
                "{} (run by {}: a label, never an identity)",
                session.identity.label(),
                a.label
            ),
            None,
        ),
        None => r.add("client", Status::Ok, session.identity.label(), None),
    }
    let Some(cp) = profile.control_plane.clone() else {
        r.add(
            "control_plane",
            Status::Fail,
            "the profile names no control plane",
            Some("`brutor login URL`"),
        );
        return finish(ctx, profile.name, r);
    };
    // The store, before anything reads from it.
    let account = profile.account();
    match (account, session.host.store(profile.storage.policy())) {
        (Ok(a), Ok(store)) => match store.get(CredentialKind::Admin, &a) {
            Ok(_) if profile.storage == crate::profile::CredentialStorage::File => r.add(
                "credential_store",
                Status::Warn,
                "the credentials file (--insecure-file-storage)",
                Some("anyone who can read the file as you can use it; prefer the OS keychain"),
            ),
            Ok(_) => r.add("credential_store", Status::Ok, "the OS keychain", None),
            Err(e) => r.fail("credential_store", &crate::session::credential_error(e)),
        },
        (Err(e), _) => r.fail("credential_store", &e),
        (_, Err(e)) => r.fail("credential_store", &crate::session::credential_error(e)),
    }
    match session.auth_info() {
        Ok(info) => r.add(
            "control_plane",
            Status::Ok,
            format!("{cp} answers: {} edition", info.edition),
            None,
        ),
        Err(e) => {
            r.fail("control_plane", &e);
            return finish(ctx, profile.name, r);
        }
    }
    if is_insecure_remote(&cp) {
        r.add(
            "tls",
            Status::Warn,
            "plain HTTP to another machine: credentials cross the network unencrypted",
            Some("use the https URL of the control plane"),
        );
    }
    match session.credential(CredentialKind::Admin) {
        Ok(Some(c)) => {
            let source = super::auth::source_name(&c.source);
            match session
                .admin()
                .and_then(|client| session.run(client.get_session()))
            {
                Ok(s) => r.add(
                    "sign_in",
                    Status::Ok,
                    format!(
                        "signed in (credential from {source}; session ends {})",
                        s.expires_at.as_deref().unwrap_or("unknown")
                    ),
                    None,
                ),
                Err(e) => r.fail("sign_in", &e),
            }
        }
        Ok(None) => r.add(
            "sign_in",
            Status::Warn,
            "not signed in",
            Some("`brutor login`, or set BRUTOR_TOKEN"),
        ),
        Err(e) => r.fail("sign_in", &e),
    }
    match session.server_version() {
        Ok(Some(v)) => {
            let c = compare(v, session.documents.control_plane);
            if !c.version {
                r.add(
                    "version",
                    Status::Warn,
                    format!(
                        "the control plane runs {}, this CLI is {}",
                        v.version,
                        env!("CARGO_PKG_VERSION")
                    ),
                    Some("install the CLI of the server's major.minor"),
                );
            } else if c.api == Some(false) {
                r.add(
                    "version",
                    Status::Warn,
                    "the server's API differs from the one this CLI was generated from",
                    Some("install the CLI of the server's exact version"),
                );
            } else {
                r.add(
                    "version",
                    Status::Ok,
                    format!("{} on both", v.version),
                    None,
                );
            }
        }
        Ok(None) => r.add("version", Status::Skip, "needs a sign-in", None),
        Err(e) => r.fail("version", &e),
    }
    match &profile.gateway {
        None => r.add(
            "gateway",
            Status::Skip,
            "the profile names no gateway",
            Some("`brutor profile set gateway URL`"),
        ),
        Some(gw) => {
            match session
                .transport(gw, Credential::None)
                .and_then(|t| session.call_json::<(), Value>(&t, &ops::GATEWAY_HEALTH, None))
            {
                Ok(h) => {
                    let status = h.get("status").and_then(Value::as_str).unwrap_or("unknown");
                    let s = if status == "healthy" {
                        Status::Ok
                    } else {
                        Status::Warn
                    };
                    r.add("gateway", s, format!("{gw} is {status}"), None);
                }
                Err(e) => r.fail("gateway", &e),
            }
            match session.runtime_transport() {
                Ok(Some(t)) => {
                    match session.call_json::<(), Value>(&t, &ops::RUNTIME_VERSION, None) {
                        Ok(_) => r.add(
                            "runtime_key",
                            Status::Ok,
                            "the gateway accepts the runtime key",
                            None,
                        ),
                        Err(e) => r.fail("runtime_key", &e),
                    }
                }
                Ok(None) => r.add("runtime_key", Status::Skip, "no runtime key", None),
                Err(e) => r.fail("runtime_key", &e),
            }
        }
    }
    finish(ctx, profile.name, r)
}

fn finish(ctx: &mut Context<'_>, profile: String, r: Report) -> Result<(), CommandError> {
    let failed = r.0.iter().filter(|c| c.status == Status::Fail).count();
    ctx.emit(&DoctorReport {
        profile,
        checks: r.0,
        failed,
    })?;
    if failed > 0 {
        return Err(CliError::new(
            CliCode::GateFailed,
            format!("{failed} doctor check(s) failed"),
        )
        .into());
    }
    Ok(())
}
