// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The Brutor CLI, `brutor`: one command line for people and agents.
//!
//! The library behind the Community binary (`src/main.rs`) and the
//! Enterprise one, which calls [`run`] with its [`registry::Extension`].

pub mod agent_skill;
pub mod agents;
pub mod bundle;
pub mod channel;
pub mod client_id;
pub mod commands;
pub mod config;
pub mod credentials;
pub mod decision;
pub mod env;
pub mod env_vars;
pub mod error;
pub mod exit;
pub mod external;
pub mod host;
pub mod http;
pub mod interaction;
pub mod mcp_client;
pub mod output;
pub mod paths;
pub mod profile;
pub mod redact;
pub mod registry;
pub mod retry;
pub mod session;
pub mod setup;
pub mod skill_archive;
pub mod skill_files;
pub mod step_up;
pub mod tool_config;
pub mod tree;

use std::ffi::OsString;
use std::io::Write;
use std::process::ExitCode;

use env::Env;
use error::{CliCode, CliError};
use exit::Exit;
use host::{Host, ProcessHost};
use interaction::{Interaction, Terminals};
use output::{Format, Output, OutputVersion};
use profile::Flags;
use registry::{
    Availability, CommandRegistry, Context, DispatchError, Extension, FeatureGate, NoCapabilities,
};
use session::{COMMUNITY_DOCUMENTS, Session};

/// The binary's name.
pub const BINARY: &str = "brutor";

/// The root command with the global flags, before the groups are added.
/// A name that is no group runs `brutor-<name>` from `PATH`.
pub fn root_command() -> clap::Command {
    profile::global_args(output::global_args(
        clap::Command::new(BINARY)
            .version(env!("CARGO_PKG_VERSION"))
            .about("Brutor: one command line for people and agents")
            .subcommand_required(true)
            .arg_required_else_help(true)
            .allow_external_subcommands(true)
            .external_subcommand_value_parser(clap::value_parser!(OsString)),
    ))
}

/// Run `brutor` on this process: its arguments, environment, terminals and
/// streams, with `extensions` added to the Community command groups.
pub fn run(extensions: &[&dyn Extension]) -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().collect();
    let host = ProcessHost::new();
    install_interrupt_handler(Output::prescan(&args, host.env()));
    // The streams are not locked for the whole run: the interrupt handler
    // writes the error to stderr from its own thread.
    let code = run_host(
        args,
        extensions,
        None,
        &host,
        &mut std::io::stdout(),
        &mut std::io::stderr(),
    );
    ExitCode::from(code)
}

/// On Ctrl-C: the `interrupted` error (as a document when one was asked
/// for) on stderr, and exit 130.
fn install_interrupt_handler((format, version): (Format, OutputVersion)) {
    // Without a handler (one is already installed), Ctrl-C still ends the
    // process, as the signal's default.
    let _ = ctrlc::set_handler(move || {
        let error = CliError::new(CliCode::Interrupted, "interrupted");
        let text = output::render_error(&error, format, version, &redact::Redactor::new(), false);
        let mut err = std::io::stderr();
        let _ = err.write_all(text.as_bytes());
        let _ = err.flush();
        std::process::exit(i32::from(Exit::Interrupted.code()));
    });
}

/// A host of an environment only: no terminal, no standard input, no
/// browser, and no keychain (a store refuses as an absent keychain does).
struct EnvHost<'a>(&'a (dyn Env + Sync));

impl std::fmt::Debug for EnvHost<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EnvHost")
    }
}

impl Host for EnvHost<'_> {
    fn env(&self) -> &dyn Env {
        self.0
    }
    fn terminals(&self) -> Terminals {
        Terminals::NONE
    }
    fn stdin_line(&self) -> std::io::Result<Option<zeroize::Zeroizing<String>>> {
        Ok(None)
    }
    fn ask_terminal(&self, _: &str) -> std::io::Result<zeroize::Zeroizing<String>> {
        Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "no terminal",
        ))
    }
    fn store(
        &self,
        policy: credentials::StoragePolicy,
    ) -> Result<Box<dyn credentials::SecretStore>, credentials::CredentialError> {
        match policy {
            credentials::StoragePolicy::Keychain => {
                Err(credentials::CredentialError::KeychainUnavailable {
                    detail: "no keychain in this host".into(),
                    env_var: "BRUTOR_TOKEN",
                })
            }
            credentials::StoragePolicy::InsecureFile => credentials::open(policy, self.0),
        }
    }
    fn open_browser(&self, _: &str) -> bool {
        false
    }
    fn hostname(&self) -> Option<String> {
        None
    }
    fn current_dir(&self) -> Option<std::path::PathBuf> {
        None
    }
}

/// Run `brutor` on the given arguments, gate, environment and streams, with
/// no terminal (never interactive) and no keychain; the exit code.
pub fn run_with(
    args: impl IntoIterator<Item = impl Into<OsString> + Clone>,
    extensions: &[&dyn Extension],
    gate: &dyn FeatureGate,
    env: &(dyn Env + Sync),
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> u8 {
    run_host(args, extensions, Some(gate), &EnvHost(env), out, err)
}

fn has_gated_groups(registry: &CommandRegistry) -> bool {
    registry
        .groups()
        .iter()
        .any(|g| g.group.feature().is_some())
}

/// Run `brutor` on the given arguments and host; the exit code. `gate`
/// decides the extension groups' availability; `None`: the server's
/// capabilities, asked only when a gated group is shown or run.
pub fn run_host(
    args: impl IntoIterator<Item = impl Into<OsString> + Clone>,
    extensions: &[&dyn Extension],
    gate: Option<&dyn FeatureGate>,
    host: &dyn Host,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> u8 {
    let args: Vec<OsString> = args.into_iter().map(Into::into).collect();
    let env = host.env();
    let (format, version) = Output::prescan(&args, env);
    let early = Output {
        format,
        version,
        ..Output::default()
    };
    let fail = |err: &mut dyn Write, output: &Output, e: CliError| {
        output.write_error(err, &e);
        e.exit.code()
    };
    let registry = match build_registry(extensions) {
        Ok(r) => r,
        Err(e) => {
            return fail(
                err,
                &early,
                CliError::unexpected(format!("internal error: {e}")),
            );
        }
    };
    let documents = extensions
        .iter()
        .find_map(|e| e.api_documents())
        .unwrap_or(COMMUNITY_DOCUMENTS);
    let root = root_command();
    let first_gate = gate.unwrap_or(&NoCapabilities);
    let matches = match registry
        .command(root.clone(), first_gate)
        .try_get_matches_from(&args)
    {
        Ok(m) => m,
        Err(e) => {
            // Help for the server the profile names: its groups shown as it offers them.
            let help = matches!(
                e.kind(),
                clap::error::ErrorKind::DisplayHelp
                    | clap::error::ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand
            );
            if help && gate.is_none() && has_gated_groups(&registry) {
                let session = Session::new(host, &early, Flags::prescan(&args), documents);
                if let Err(e) = registry
                    .command(root.clone(), &session)
                    .try_get_matches_from(&args)
                {
                    return clap_error(&e, &early, out, err);
                }
            }
            return clap_error(&e, &early, out, err);
        }
    };
    let output = match Output::from_matches(&matches, env, host.terminals().stderr) {
        Ok(o) => o,
        Err(e) => return fail(err, &early, e),
    };
    let interaction = Interaction::detect(matches.get_flag("no-input"), env, host.terminals());
    let session = Session::new(host, &output, Flags::from_matches(&matches), documents);
    let gate: &dyn FeatureGate = gate.unwrap_or(&session);
    if let Some((name, sub)) = matches.subcommand()
        && registry.get(name).is_none()
    {
        // Not found: the error in the format the whole line asked for (a
        // `--json` after the name would have been the child's).
        let program = match commands::external::find(name, &registry, host) {
            Ok(p) => p,
            Err(e) => return fail(err, &early, e),
        };
        let code =
            commands::external::run(name, &program, sub, &session, &output, interaction, err);
        session.flush(err);
        return match code {
            Ok(code) => code,
            Err(e) => fail(err, &output, e),
        };
    }
    let mut ctx = Context {
        out,
        err,
        env,
        registry: &registry,
        gate,
        output: &output,
        interaction,
        root: &root,
        session: &session,
    };
    let result = registry.dispatch(&matches, &mut ctx);
    session.flush(ctx.err);
    let error = match result {
        Ok(Ok(())) => return Exit::Ok.code(),
        Ok(Err(registry::CommandError::Verdict(exit))) if exit.is_verdict() => {
            return exit.code();
        }
        Ok(Err(e)) => e.into_cli(),
        Err(
            e @ DispatchError::Unavailable {
                feature,
                availability,
                ..
            },
        ) => CliError::new(CliCode::NotAvailable, e.to_string())
            .with_detail("feature", feature)
            .with_detail("availability", availability_name(availability))
            .with_hint("`brutor version` shows the server's edition and what it offers"),
        Err(e @ DispatchError::Unknown(_)) => CliError::usage(e.to_string()),
    };
    fail(ctx.err, &output, error)
}

fn availability_name(a: Availability) -> &'static str {
    match a {
        Availability::Available => "available",
        Availability::NotInEdition => "not_in_edition",
        Availability::NotLicensed => "not_licensed",
        Availability::Unknown => "unknown",
    }
}

/// A command line clap refused (or `--help`, `--version`).
fn clap_error(e: &clap::Error, output: &Output, out: &mut dyn Write, err: &mut dyn Write) -> u8 {
    let rendered = e.render().to_string();
    let code = u8::try_from(e.exit_code()).unwrap_or(Exit::Usage.code());
    if code == Exit::Ok.code() || !output.format.is_structured() {
        // Help and the version on stdout; a refusal as clap writes it, on stderr.
        let stream: &mut dyn Write = if e.use_stderr() { err } else { out };
        let _ = write!(stream, "{rendered}");
        return code;
    }
    // clap's first line, and the arguments it names on the lines under it
    // (the missing ones): a message that stopped at "were not provided:"
    // would not say what to pass.
    let mut lines = rendered.lines().skip_while(|l| l.trim().is_empty());
    let first = lines
        .next()
        .unwrap_or("bad usage")
        .trim()
        .trim_start_matches("error:")
        .trim()
        .to_owned();
    let named: Vec<String> = lines
        .take_while(|l| !l.trim().is_empty() && l.starts_with(char::is_whitespace))
        .map(|l| l.trim().to_owned())
        .collect();
    let message = if named.is_empty() {
        first
    } else {
        format!("{} {}", first, named.join(", "))
    };
    let mut error = CliError::usage(message)
        .with_detail("reason", clap_kind(e.kind()))
        .with_hint("`brutor --help`, or `brutor commands --json` for the whole tree");
    if !named.is_empty() {
        error = error.with_detail("arguments", named);
    }
    output.write_error(err, &error);
    Exit::Usage.code()
}

/// clap's error kind, `snake_case`.
fn clap_kind(kind: clap::error::ErrorKind) -> String {
    let mut out = String::new();
    for (i, c) in format!("{kind:?}").chars().enumerate() {
        if c.is_ascii_uppercase() {
            if i > 0 {
                out.push('_');
            }
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

/// The Community groups plus `extensions`'.
pub fn build_registry(
    extensions: &[&dyn Extension],
) -> Result<CommandRegistry, registry::RegistryError> {
    let mut registry = CommandRegistry::community()?;
    for ext in extensions {
        registry.extend(*ext)?;
    }
    Ok(registry)
}
