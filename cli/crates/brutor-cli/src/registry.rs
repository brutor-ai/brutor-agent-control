// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The command registry: every top-level command group of `brutor`.
//!
//! Community groups register themselves ([`CommandRegistry::community`]); an
//! extension (the Enterprise build) adds its groups through [`Extension`],
//! the seam the Core Gateway's `GatewayBuilder` extensions use: the
//! Enterprise binary is its own crate that depends on this one and calls
//! [`crate::run`] with its extension, so a Community build has no Enterprise
//! code in it and builds with the Enterprise directory deleted.
//!
//! Each group names the edition feature it needs: `None` for every Community
//! group, an `editions.yaml` `enterprise_features` id for every extension
//! group (both are enforced at registration). Whether a feature is usable is
//! the server's answer, behind [`FeatureGate`]: a gated group that is not
//! [`Availability::Available`] is hidden from help and refused when invoked
//! ([`DispatchError::Unavailable`], exit 12).

use std::fmt;
use std::io::{self, Write};

use clap::ArgMatches;

use crate::env::Env;
use crate::error::{CliCode, CliError};
use crate::exit::Exit;
use crate::interaction::Interaction;
use crate::output::Output;
use crate::output::kinds::{Kind, KindEntry, valid_kind_name};
use crate::session::{ApiDocuments, Session};

/// What a command group's handler gets.
pub struct Context<'a> {
    /// Standard output: documents only.
    pub out: &'a mut dyn Write,
    /// Standard error: errors, notes, progress and the `--verbose` log.
    pub err: &'a mut dyn Write,
    /// The environment.
    pub env: &'a dyn Env,
    /// The registry (for commands that describe the command tree).
    pub registry: &'a CommandRegistry,
    /// The feature gate in force.
    pub gate: &'a dyn FeatureGate,
    /// The output contract in force: format, version, redaction, log.
    pub output: &'a Output,
    /// Whether the command may prompt.
    pub interaction: Interaction,
    /// The root command (its global flags), for commands that describe the tree.
    pub root: &'a clap::Command,
    /// The profile, the credentials and the servers.
    pub session: &'a Session<'a>,
}

impl Context<'_> {
    /// Write `doc` to stdout as the command's document.
    pub fn emit<K: Kind>(&mut self, doc: &K) -> Result<(), CommandError> {
        self.session.flush(self.err);
        self.output.emit(self.out, doc).map_err(CommandError::from)
    }

    /// Refuse, before a secret is minted, to show it where it may not go
    /// (see [`Output::secret_destination`](crate::output::Output::secret_destination)).
    pub fn secret_destination(&self, what: &str) -> Result<(), CliError> {
        self.output
            .secret_destination(self.session.host.terminals().stdout, what)
    }

    /// Write `doc` with `secret` shown once as its member `field`, and
    /// nowhere else (see [`Output::emit_secret`](crate::output::Output::emit_secret)).
    pub fn emit_secret<K: Kind>(
        &mut self,
        doc: &K,
        field: &str,
        secret: &str,
    ) -> Result<(), CommandError> {
        self.output.redactor.register(secret);
        self.session.flush(self.err);
        self.output
            .emit_secret(self.out, doc, field, secret)
            .map_err(CommandError::from)
    }

    /// Write the session's request log and notes so far to stderr.
    pub fn flush(&mut self) {
        self.session.flush(self.err);
    }

    /// A note for a person on stderr (not with `--quiet`).
    pub fn note(&mut self, note: &str) {
        self.output.note(self.err, note);
    }

    /// A `--verbose` log line on stderr, redacted.
    pub fn verbose(&mut self, line: &str) {
        self.output.verbose(self.err, line);
    }
}

impl fmt::Debug for Context<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Context")
            .field("registry", self.registry)
            .finish_non_exhaustive()
    }
}

/// A command's failure.
#[derive(Debug, thiserror::Error)]
pub enum CommandError {
    /// Writing the output failed.
    #[error("cannot write the output: {0}")]
    Io(#[from] io::Error),
    /// The command failed: its error document and exit code.
    #[error("{0}")]
    Cli(#[from] CliError),
    /// The command wrote its document, and that document is a verdict a
    /// script branches on: a failed gate (9), changes (8), pending (10), a
    /// report of what the server refused (7: a skill that does not conform)
    /// or left alone (6: a skill version that already exists), a check that
    /// could not look at everything (13).
    /// Nothing is written to stderr beyond the command's own notes.
    #[error("the verdict is {}", .0.name())]
    Verdict(Exit),
}

impl CommandError {
    /// The error document's content.
    pub fn into_cli(self) -> CliError {
        match self {
            CommandError::Io(e) => CliError::new(
                CliCode::OutputFailed,
                format!("cannot write the output: {e}"),
            ),
            CommandError::Cli(e) => e,
            CommandError::Verdict(exit) => CliError::unexpected(format!(
                "internal error: the verdict {} reached the error path",
                exit.name()
            )),
        }
    }

    /// The verdict a command ends with, when it wrote a document: only
    /// [`Exit::VERDICTS`] qualify.
    pub fn verdict(exit: Exit) -> Self {
        debug_assert!(exit.is_verdict());
        CommandError::Verdict(exit)
    }
}

/// What a command (a group, or one of its subcommands) writes on success,
/// and the exit codes it can end with beyond [`Exit::LOCAL`].
#[derive(Debug, Clone, Copy)]
pub struct CommandOutput {
    /// The subcommand's path below the group, space-separated (`""`: the group itself).
    pub path: &'static str,
    /// The kind of its document.
    pub kind: &'static str,
    /// Its exit codes beyond [`Exit::LOCAL`] (a server call's: [`Exit::SERVER`]).
    pub exit_codes: &'static [Exit],
}

/// A document a command writes instead of its [`CommandOutput`]'s kind, and
/// when: the command tree lists it, so a reader knows every kind a command
/// can answer with (`systems lifecycle --to --check` writes a
/// `LifecycleCheck`, not a `Lifecycle`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutputVariant {
    /// The subcommand's path below the group, as in [`CommandOutput`].
    pub path: &'static str,
    /// The kind of the document it writes then.
    pub kind: &'static str,
    /// When, as a phrase a reader completes with the kind ("With --to and
    /// --check", "Without NAME").
    pub when: &'static str,
}

/// A group's handler: its own matches (the group's subcommand), and the context.
pub type Run = fn(&ArgMatches, &mut Context<'_>) -> Result<(), CommandError>;

/// Who registered a group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// The Community CLI.
    Community,
    /// The named extension.
    Extension(&'static str),
}

/// A top-level command group.
#[derive(Clone)]
pub struct CommandGroup {
    name: &'static str,
    about: &'static str,
    feature: Option<&'static str>,
    command: fn() -> clap::Command,
    run: Run,
    outputs: &'static [CommandOutput],
    variants: &'static [OutputVariant],
}

impl fmt::Debug for CommandGroup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CommandGroup")
            .field("name", &self.name)
            .field("feature", &self.feature)
            .finish_non_exhaustive()
    }
}

impl CommandGroup {
    /// A Community group: no feature needed.
    pub const fn community(
        name: &'static str,
        about: &'static str,
        command: fn() -> clap::Command,
        run: Run,
    ) -> Self {
        Self {
            name,
            about,
            feature: None,
            command,
            run,
            outputs: &[],
            variants: &[],
        }
    }

    /// A group that needs the edition feature `feature` (an `editions.yaml`
    /// `enterprise_features` id).
    pub const fn gated(
        name: &'static str,
        about: &'static str,
        feature: &'static str,
        command: fn() -> clap::Command,
        run: Run,
    ) -> Self {
        Self {
            name,
            about,
            feature: Some(feature),
            command,
            run,
            outputs: &[],
            variants: &[],
        }
    }

    /// This group, declaring what each of its commands writes.
    #[must_use]
    pub const fn with_outputs(mut self, outputs: &'static [CommandOutput]) -> Self {
        self.outputs = outputs;
        self
    }

    /// What its commands write.
    pub fn outputs(&self) -> &'static [CommandOutput] {
        self.outputs
    }

    /// This group, declaring the documents its commands write instead of
    /// their output's kind, and when.
    #[must_use]
    pub const fn with_output_variants(mut self, variants: &'static [OutputVariant]) -> Self {
        self.variants = variants;
        self
    }

    /// The documents its commands write instead of their output's kind.
    pub fn output_variants(&self) -> &'static [OutputVariant] {
        self.variants
    }

    /// The group's command name.
    pub fn name(&self) -> &'static str {
        self.name
    }

    /// Its one-line description.
    pub fn about(&self) -> &'static str {
        self.about
    }

    /// The feature it needs, `None` for Community.
    pub fn feature(&self) -> Option<&'static str> {
        self.feature
    }

    /// Its clap command, named and described as the group is.
    pub fn command(&self) -> clap::Command {
        (self.command)().name(self.name).about(self.about)
    }
}

/// A registered group and who registered it.
#[derive(Debug, Clone)]
pub struct Registered {
    /// The group.
    pub group: CommandGroup,
    /// Who registered it.
    pub origin: Origin,
}

/// Whether the server offers a feature (from its capabilities).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Availability {
    /// Mounted and licensed.
    Available,
    /// The server's edition does not have it.
    NotInEdition,
    /// The server has it, unlicensed.
    NotLicensed,
    /// The capabilities are not known (not signed in, or not asked yet).
    Unknown,
}

/// The server's answer for each feature.
pub trait FeatureGate {
    /// Whether `feature` is usable.
    fn availability(&self, feature: &str) -> Availability;
}

/// The gate before the server has been asked: every feature unknown.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoCapabilities;

impl FeatureGate for NoCapabilities {
    fn availability(&self, _: &str) -> Availability {
        Availability::Unknown
    }
}

/// A command group adder: the Enterprise build's command groups.
pub trait Extension {
    /// Its name, for errors and `brutor commands`.
    fn name(&self) -> &'static str;
    /// Register its groups.
    fn register(&self, registry: &mut CommandRegistry) -> Result<(), RegistryError>;
    /// The API documents its build was generated from, when not the
    /// Community ones (the version check compares the server's with them).
    fn api_documents(&self) -> Option<ApiDocuments> {
        None
    }
}

/// A group the registry refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RegistryError {
    /// Not a command name.
    #[error("command group {0:?}: a name is 1 to 32 of a-z, 0-9 and '-', starting with a letter")]
    InvalidName(&'static str),
    /// A name clap keeps for itself.
    #[error("command group {0:?}: the name is reserved")]
    Reserved(&'static str),
    /// Registered twice.
    #[error("command group {0:?} is registered twice")]
    Duplicate(&'static str),
    /// Not a feature id.
    #[error(
        "command group {group:?}: {feature:?} is not a feature id (a-z, 0-9 and '_', starting with a letter)"
    )]
    InvalidFeature {
        /// The group.
        group: &'static str,
        /// The feature.
        feature: &'static str,
    },
    /// A Community group that names a feature.
    #[error("command group {0:?}: a Community group needs no edition feature")]
    CommunityGated(&'static str),
    /// A command output that names no registered kind, or no command of the group.
    #[error("command group {group:?}: the output of {path:?} is invalid: {why}")]
    InvalidOutput {
        /// The group.
        group: &'static str,
        /// The command's path below the group.
        path: &'static str,
        /// Why.
        why: &'static str,
    },
    /// A kind name that is not `UpperCamelCase`, or registered twice.
    #[error("document kind {0:?}: not an UpperCamelCase name, or registered twice")]
    InvalidKind(&'static str),
    /// An extension group that names no feature.
    #[error("command group {group:?} of the extension {extension:?} names no edition feature")]
    UngatedExtension {
        /// The group.
        group: &'static str,
        /// The extension.
        extension: &'static str,
    },
}

/// Why a command line was not run.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DispatchError {
    /// The group's feature is not usable on this server.
    #[error("{}", unavailable_text(group, feature, *availability))]
    Unavailable {
        /// The group.
        group: &'static str,
        /// Its feature.
        feature: &'static str,
        /// The server's answer.
        availability: Availability,
    },
    /// No group by that name (clap refuses these first; kept for direct callers).
    #[error("no command group {0:?}")]
    Unknown(String),
}

fn unavailable_text(group: &str, feature: &str, availability: Availability) -> String {
    let why = match availability {
        Availability::NotInEdition => "which this server's edition does not have",
        Availability::NotLicensed => "which is not licensed on this server",
        Availability::Unknown => "and the server's capabilities are not known yet: sign in first",
        Availability::Available => "which is available",
    };
    format!("`brutor {group}` needs the feature `{feature}`, {why}")
}

const RESERVED: &[&str] = &["help"];

fn valid_name(name: &str) -> bool {
    (1..=32).contains(&name.len())
        && name.starts_with(|c: char| c.is_ascii_lowercase())
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

fn valid_feature(feature: &str) -> bool {
    !feature.is_empty()
        && feature.starts_with(|c: char| c.is_ascii_lowercase())
        && feature
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

/// Every command group, in registration order.
#[derive(Debug)]
pub struct CommandRegistry {
    groups: Vec<Registered>,
    kinds: Vec<KindEntry>,
    origin: Origin,
}

impl CommandRegistry {
    /// A registry with no group.
    pub fn empty() -> Self {
        Self {
            groups: Vec::new(),
            kinds: Vec::new(),
            origin: Origin::Community,
        }
    }

    /// The Community kinds and groups.
    pub fn community() -> Result<Self, RegistryError> {
        let mut r = Self::empty();
        for k in crate::output::kinds::community() {
            r.register_kind(k)?;
        }
        crate::commands::register(&mut r)?;
        Ok(r)
    }

    /// Add a document kind. Register kinds before the groups that write them.
    pub fn register_kind(&mut self, kind: KindEntry) -> Result<(), RegistryError> {
        if !valid_kind_name(kind.name) || self.kinds.iter().any(|k| k.name == kind.name) {
            return Err(RegistryError::InvalidKind(kind.name));
        }
        self.kinds.push(kind);
        Ok(())
    }

    /// The registered kinds, in order.
    pub fn kinds(&self) -> &[KindEntry] {
        &self.kinds
    }

    fn check_outputs(&self, group: &CommandGroup) -> Result<(), RegistryError> {
        let invalid = |path, why| RegistryError::InvalidOutput {
            group: group.name,
            path,
            why,
        };
        let cmd = group.command();
        for (i, o) in group.outputs.iter().enumerate() {
            if !self.kinds.iter().any(|k| k.name == o.kind) {
                return Err(invalid(o.path, "no such document kind"));
            }
            if group.outputs[..i].iter().any(|p| p.path == o.path) {
                return Err(invalid(o.path, "declared twice"));
            }
            if o.exit_codes.contains(&Exit::Ok) {
                return Err(invalid(o.path, "exit code 0 is implied"));
            }
            let found = o
                .path
                .split_whitespace()
                .try_fold(&cmd, |c, name| c.find_subcommand(name));
            if found.is_none() {
                return Err(invalid(o.path, "no such command in the group"));
            }
        }
        Ok(())
    }

    /// Add a group, as the Community CLI or, inside [`Self::extend`], as the
    /// extension.
    pub fn register(&mut self, group: CommandGroup) -> Result<(), RegistryError> {
        let name = group.name;
        if !valid_name(name) {
            return Err(RegistryError::InvalidName(name));
        }
        if RESERVED.contains(&name) {
            return Err(RegistryError::Reserved(name));
        }
        if self.groups.iter().any(|g| g.group.name == name) {
            return Err(RegistryError::Duplicate(name));
        }
        match (self.origin, group.feature) {
            (Origin::Community, Some(_)) => return Err(RegistryError::CommunityGated(name)),
            (Origin::Extension(extension), None) => {
                return Err(RegistryError::UngatedExtension {
                    group: name,
                    extension,
                });
            }
            (_, Some(feature)) if !valid_feature(feature) => {
                return Err(RegistryError::InvalidFeature {
                    group: name,
                    feature,
                });
            }
            _ => {}
        }
        self.check_outputs(&group)?;
        self.groups.push(Registered {
            group,
            origin: self.origin,
        });
        Ok(())
    }

    /// Add an extension's groups. Nothing of it is kept when it fails.
    pub fn extend(&mut self, extension: &dyn Extension) -> Result<(), RegistryError> {
        let (before, kinds_before) = (self.groups.len(), self.kinds.len());
        let previous = std::mem::replace(&mut self.origin, Origin::Extension(extension.name()));
        let result = extension.register(self);
        self.origin = previous;
        if result.is_err() {
            self.groups.truncate(before);
            self.kinds.truncate(kinds_before);
        }
        result
    }

    /// The registered groups, in order.
    pub fn groups(&self) -> &[Registered] {
        &self.groups
    }

    /// The group named `name`.
    pub fn get(&self, name: &str) -> Option<&Registered> {
        self.groups.iter().find(|g| g.group.name == name)
    }

    /// The `(group, feature)` pairs whose feature is not in `known` (the
    /// `editions.yaml` `enterprise_features` ids): each build's tests hold
    /// this empty.
    pub fn unknown_features<'k>(
        &self,
        known: impl IntoIterator<Item = &'k str>,
    ) -> Vec<(&'static str, &'static str)> {
        let known: Vec<&str> = known.into_iter().collect();
        self.groups
            .iter()
            .filter_map(|r| r.group.feature.map(|f| (r.group.name, f)))
            .filter(|(_, f)| !known.contains(f))
            .collect()
    }

    /// The runnable commands (`group subcommand ...`) that declare no output:
    /// each build's tests hold this empty, so `brutor commands` names the
    /// kind every command writes.
    pub fn undeclared_outputs(&self) -> Vec<String> {
        fn walk(
            cmd: &clap::Command,
            rel: &str,
            outputs: &[CommandOutput],
            group: &str,
            out: &mut Vec<String>,
        ) {
            let subs: Vec<&clap::Command> = cmd
                .get_subcommands()
                .filter(|s| s.get_name() != "help")
                .collect();
            let runnable = subs.is_empty() || !cmd.is_subcommand_required_set();
            if runnable && !outputs.iter().any(|o| o.path == rel) {
                out.push(format!("{group} {rel}").trim_end().to_owned());
            }
            for s in subs {
                let path = if rel.is_empty() {
                    s.get_name().to_owned()
                } else {
                    format!("{rel} {}", s.get_name())
                };
                walk(s, &path, outputs, group, out);
            }
        }
        let mut out = Vec::new();
        for r in &self.groups {
            walk(
                &r.group.command(),
                "",
                r.group.outputs,
                r.group.name,
                &mut out,
            );
        }
        out
    }

    /// Whether `group` is usable under `gate`.
    pub fn availability(group: &CommandGroup, gate: &dyn FeatureGate) -> Availability {
        group
            .feature
            .map_or(Availability::Available, |f| gate.availability(f))
    }

    /// The whole command line: `root` with every group as a subcommand, the
    /// unusable ones hidden (still parsed, so invoking one says why it is refused).
    pub fn command(&self, root: clap::Command, gate: &dyn FeatureGate) -> clap::Command {
        self.groups.iter().fold(root, |root, r| {
            let cmd = r.group.command();
            let hidden = Self::availability(&r.group, gate) != Availability::Available;
            root.subcommand(cmd.hide(hidden))
        })
    }

    /// Run the group the matches name.
    pub fn dispatch(
        &self,
        matches: &ArgMatches,
        ctx: &mut Context<'_>,
    ) -> Result<Result<(), CommandError>, DispatchError> {
        let Some((name, sub)) = matches.subcommand() else {
            return Err(DispatchError::Unknown(String::new()));
        };
        let r = self
            .get(name)
            .ok_or_else(|| DispatchError::Unknown(name.to_owned()))?;
        if let Some(feature) = r.group.feature {
            let availability = ctx.gate.availability(feature);
            if availability != Availability::Available {
                return Err(DispatchError::Unavailable {
                    group: r.group.name,
                    feature,
                    availability,
                });
            }
        }
        Ok((r.group.run)(sub, ctx))
    }
}
