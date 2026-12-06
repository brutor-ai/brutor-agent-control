// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Running an external subcommand (`brutor <name>` → `brutor-<name>`).

use std::ffi::OsString;
use std::io::Write;

use clap::ArgMatches;

use crate::channel::Served;
use crate::credentials::{CredentialKind, Source};
use crate::error::CliError;
use crate::external::{self, CLI_VERSION_VAR, ChildContext};
use crate::interaction::{Interaction, NonInteractive};
use crate::output::{OUTPUT_VAR, Output};
use crate::profile::{CONTROL_PLANE_VAR, GATEWAY_VAR, PROFILE_VAR, TENANT_VAR, service_var};
use crate::registry::CommandRegistry;
use crate::session::Session;

/// The context of `session` as the child's variables.
pub fn context(
    session: &Session<'_>,
    output: &Output,
    interaction: Interaction,
) -> Result<ChildContext, CliError> {
    let sel = session.selection()?;
    let mut set = vec![(PROFILE_VAR.to_owned(), sel.name.clone())];
    for (var, value) in [
        (CONTROL_PLANE_VAR, &sel.control_plane),
        (GATEWAY_VAR, &sel.gateway),
        (TENANT_VAR, &sel.tenant),
    ] {
        if let Some(v) = value {
            set.push((var.to_owned(), v.clone()));
        }
    }
    set.push((OUTPUT_VAR.to_owned(), output.format.name().to_owned()));
    if matches!(
        interaction.refused(),
        Some(NonInteractive::NoInputFlag | NonInteractive::Variable(_))
    ) {
        set.push(("BRUTOR_NO_INPUT".to_owned(), "1".to_owned()));
    }
    for (name, url) in &sel.services {
        set.push((service_var(name), url.clone()));
    }
    set.push((
        CLI_VERSION_VAR.to_owned(),
        env!("CARGO_PKG_VERSION").to_owned(),
    ));
    Ok(ChildContext { set })
}

/// The credentials this process read from the environment, which the
/// child's helpers get through the credential channel. A keychain
/// credential is not among them: the helper reads the keychain itself. A
/// credential the profile refuses (a read-only profile and `BRUTOR_TOKEN`)
/// is not served either.
fn served(session: &Session<'_>) -> Option<Served> {
    let profile = session.selection().ok()?.name.clone();
    let from_env = |kind: CredentialKind| {
        session.host.env().var_os(kind.env_var())?;
        match session.credential(kind) {
            Ok(Some(r)) if matches!(r.source, Source::Environment(_)) => Some(r.secret),
            _ => None,
        }
    };
    let served = Served {
        profile,
        admin: from_env(CredentialKind::Admin),
        runtime: from_env(CredentialKind::Runtime),
    };
    (!served.is_empty()).then_some(served)
}

/// The executable of `brutor <name>`, or the usage error that says there is none.
pub fn find(
    name: &str,
    registry: &CommandRegistry,
    host: &dyn crate::host::Host,
) -> Result<std::path::PathBuf, CliError> {
    let cwd = host.current_dir();
    let unknown = || {
        let builtins: Vec<&str> = registry.groups().iter().map(|g| g.group.name()).collect();
        let externals = external::list(host.env(), cwd.as_deref(), &builtins);
        let mut e = CliError::usage(format!(
            "no command {name:?}: not built in, and no executable brutor-{name} on PATH"
        ))
        .with_detail("command", name.to_owned());
        let names = builtins
            .iter()
            .copied()
            .chain(externals.iter().map(|(n, _)| n.as_str()));
        e = match external::suggest(name, names) {
            Some(s) => e.with_hint(format!("did you mean `brutor {s}`?")),
            None => e.with_hint("`brutor --help`, or `brutor commands --json` for the whole tree"),
        };
        e
    };
    if !external::valid_name(name) {
        return Err(unknown());
    }
    external::resolve(name, host.env(), cwd.as_deref()).ok_or_else(unknown)
}

/// Run `program` (`brutor <name>`) with the arguments after the name; its exit code.
pub fn run(
    name: &str,
    program: &std::path::Path,
    sub: &ArgMatches,
    session: &Session<'_>,
    output: &Output,
    interaction: Interaction,
    err: &mut dyn Write,
) -> Result<u8, CliError> {
    let args: Vec<OsString> = sub
        .get_many::<OsString>("")
        .map(|v| v.cloned().collect())
        .unwrap_or_default();
    let ctx = context(session, output, interaction)?;
    session.verbose(format!(
        "external subcommand `{name}`: {} (credential variables removed; context: {})",
        program.display(),
        ctx.set
            .iter()
            .map(|(k, _)| k.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    ));
    let served = served(session);
    if let Some(s) = &served {
        session.verbose(format!(
            "external subcommand `{name}`: the {} from the environment reach its credential helpers through \
             the credential channel ({}), not a variable",
            match (s.admin.is_some(), s.runtime.is_some()) {
                (true, true) => "admin credential and runtime key",
                (true, false) => "admin credential",
                _ => "runtime key",
            },
            crate::channel::VAR,
        ));
    }
    session.flush(err);
    let _ = err.flush();
    external::run(program, &args, &ctx, served)
        .map_err(|e| CliError::unexpected(format!("cannot run {}: {e}", program.display())))
}
