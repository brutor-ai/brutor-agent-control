// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The `CommandTree` document (`brutor commands`): every command, its
//! arguments and flags with their types, its output kind, its exit codes and
//! the edition feature it needs; the global flags; the exit codes, error
//! codes and document kinds of the contract. A coding agent discovers the CLI
//! from it instead of scraping help. It is golden-checked
//! (`cli/tests/fixtures/commands.json`).

use std::any::TypeId;
use std::path::PathBuf;

use serde::Serialize;
use serde_json::Value;

use crate::error::CliCode;
use crate::exit::Exit;
use crate::output::GLOBAL_FLAG_ENV;
use crate::output::kinds::{Kind, Owner};
use crate::output::table::{Table, cell};
use crate::registry::{Availability, CommandRegistry, FeatureGate, Origin};

/// The command tree.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct CommandTree {
    /// The binary's name.
    pub binary: String,
    /// The flags every command takes.
    pub global_flags: Vec<Flag>,
    /// The top-level commands, in registration order.
    pub commands: Vec<CommandNode>,
    /// Every exit code.
    pub exit_codes: Vec<ExitCodeInfo>,
    /// The CLI's own error codes (a server's refusal codes come from the server).
    pub error_codes: Vec<ErrorCodeInfo>,
    /// Every document kind.
    pub kinds: Vec<KindInfo>,
}

/// A command.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct CommandNode {
    /// Its name.
    pub name: String,
    /// Its full path below the binary (`skills install`).
    pub path: String,
    /// What it does.
    pub about: Option<String>,
    /// The edition feature it needs (`null`: every edition).
    pub feature: Option<String>,
    /// `community`, or the name of the extension that registered it.
    pub origin: String,
    /// Whether it is an external subcommand (`brutor-<name>` on `PATH`).
    pub external: bool,
    /// The executable an external subcommand resolves to.
    pub executable: Option<PathBuf>,
    /// Whether the server offers its feature.
    pub availability: AvailabilityName,
    /// Whether it runs (a group with subcommands only lists them).
    pub runnable: bool,
    /// The kind of the document it writes on success.
    pub output: Option<String>,
    /// The documents it writes instead, and when (the flags that choose them).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    #[schemars(default)]
    pub other_outputs: Vec<OtherOutput>,
    /// The exit codes it can end with.
    pub exit_codes: Vec<Exit>,
    /// Its positional arguments.
    pub args: Vec<Positional>,
    /// Its own flags (the global flags are under `global_flags`).
    pub flags: Vec<Flag>,
    /// Its subcommands.
    pub subcommands: Vec<CommandNode>,
}

/// A document a command writes instead of its `output`, and when.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct OtherOutput {
    /// Its kind.
    pub kind: String,
    /// When, as a phrase ("With --to and --check", "Without NAME").
    pub when: String,
}

/// Whether the server offers a command's feature.
#[derive(Debug, Clone, Copy, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AvailabilityName {
    /// Usable.
    Available,
    /// The server's edition does not have it.
    NotInEdition,
    /// Not licensed on the server.
    NotLicensed,
    /// The server's capabilities are not known (not signed in yet).
    Unknown,
}

impl From<Availability> for AvailabilityName {
    fn from(a: Availability) -> Self {
        match a {
            Availability::Available => AvailabilityName::Available,
            Availability::NotInEdition => AvailabilityName::NotInEdition,
            Availability::NotLicensed => AvailabilityName::NotLicensed,
            Availability::Unknown => AvailabilityName::Unknown,
        }
    }
}

/// The type of a flag's or argument's value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ValueType {
    /// No value: the flag is a switch.
    Boolean,
    /// Text.
    String,
    /// A whole number.
    Integer,
    /// One of `values`.
    Enum,
    /// A file or directory path.
    Path,
    /// A URL.
    Url,
    /// A duration (`30s`, `2m`, `500ms`).
    Duration,
}

/// A flag.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct Flag {
    /// Its long name, without `--`.
    pub name: String,
    /// Its short name, without `-`.
    pub short: Option<String>,
    /// What it does.
    pub help: Option<String>,
    /// Its value's type.
    pub value_type: ValueType,
    /// Its value's placeholder (`FORMAT`).
    pub value_name: Option<String>,
    /// The values it accepts, for `enum`.
    pub values: Vec<String>,
    /// Its default, when it has one.
    pub default: Option<String>,
    /// The variable it falls back to.
    pub env: Option<String>,
    /// Whether it must be given.
    pub required: bool,
    /// Whether it may be given more than once.
    pub repeatable: bool,
}

/// A positional argument.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct Positional {
    /// Its name.
    pub name: String,
    /// What it is.
    pub help: Option<String>,
    /// Its value's type.
    pub value_type: ValueType,
    /// The values it accepts, for `enum`.
    pub values: Vec<String>,
    /// Whether it must be given.
    pub required: bool,
    /// Whether it takes several values.
    pub repeatable: bool,
}

/// An exit code.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct ExitCodeInfo {
    /// The code.
    pub code: Exit,
    /// Its stable name.
    pub name: String,
    /// What it means.
    pub meaning: String,
}

/// A CLI error code.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct ErrorCodeInfo {
    /// The code.
    pub code: String,
    /// The exit code it ends with.
    pub exit_code: Exit,
    /// What it means.
    pub meaning: String,
}

/// A document kind.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct KindInfo {
    /// Its name.
    pub name: String,
    /// `cli`; `raw` for a bare value that is not a document (a credential
    /// helper's); or the product that owns it (an external subcommand's).
    pub owner: String,
    /// What it is.
    pub about: String,
}

fn value_type(arg: &clap::Arg) -> ValueType {
    if !arg.get_action().takes_values() {
        return ValueType::Boolean;
    }
    if !arg.get_possible_values().is_empty() {
        return ValueType::Enum;
    }
    match arg.get_value_hint() {
        clap::ValueHint::FilePath | clap::ValueHint::DirPath | clap::ValueHint::AnyPath => {
            return ValueType::Path;
        }
        clap::ValueHint::Url => return ValueType::Url,
        _ => {}
    }
    let t = arg.get_value_parser().type_id();
    if [
        TypeId::of::<u8>(),
        TypeId::of::<u16>(),
        TypeId::of::<u32>(),
        TypeId::of::<u64>(),
        TypeId::of::<usize>(),
        TypeId::of::<i64>(),
        TypeId::of::<i32>(),
    ]
    .iter()
    .any(|id| t == *id)
    {
        ValueType::Integer
    } else if t == TypeId::of::<std::time::Duration>() {
        ValueType::Duration
    } else if t == TypeId::of::<PathBuf>() {
        ValueType::Path
    } else {
        ValueType::String
    }
}

fn repeatable(arg: &clap::Arg) -> bool {
    matches!(
        arg.get_action(),
        clap::ArgAction::Append | clap::ArgAction::Count
    ) || arg.get_num_args().is_some_and(|n| n.max_values() > 1)
}

fn values(arg: &clap::Arg) -> Vec<String> {
    arg.get_possible_values()
        .iter()
        .filter(|v| !v.is_hide_set())
        .map(|v| v.get_name().to_owned())
        .collect()
}

/// A hidden argument, or clap's own `--help` / `--version` flag. Known by
/// its action, not its name: a command's own argument may be called
/// `version` (`brutor contracts approve SYSTEM VERSION`).
fn hidden_builtin(arg: &clap::Arg) -> bool {
    arg.is_hide_set()
        || matches!(
            arg.get_action(),
            clap::ArgAction::Help
                | clap::ArgAction::HelpShort
                | clap::ArgAction::HelpLong
                | clap::ArgAction::Version
        )
}

fn flag(arg: &clap::Arg) -> Option<Flag> {
    let name = arg.get_long()?.to_owned();
    let takes = arg.get_action().takes_values();
    Some(Flag {
        short: arg.get_short().map(String::from),
        help: arg.get_help().map(|h| h.to_string()),
        value_type: value_type(arg),
        value_name: takes
            .then(|| {
                arg.get_value_names()
                    .and_then(|n| n.first())
                    .map(|n| n.to_string())
            })
            .flatten(),
        values: values(arg),
        default: takes
            .then(|| arg.get_default_values().first())
            .flatten()
            .map(|d| d.to_string_lossy().into_owned()),
        env: GLOBAL_FLAG_ENV
            .iter()
            .find(|(f, _)| *f == name)
            .map(|(_, v)| (*v).to_owned()),
        required: arg.is_required_set(),
        repeatable: repeatable(arg),
        name,
    })
}

fn positional(arg: &clap::Arg) -> Positional {
    Positional {
        name: arg.get_id().as_str().to_owned(),
        help: arg.get_help().map(|h| h.to_string()),
        value_type: value_type(arg),
        values: values(arg),
        required: arg.is_required_set(),
        repeatable: repeatable(arg),
    }
}

/// The global flags: those of `root` (the root command with the contract's flags).
pub fn global_flags(root: &clap::Command) -> Vec<Flag> {
    root.get_arguments()
        .filter(|a| a.is_global_set() && !hidden_builtin(a))
        .filter_map(flag)
        .collect()
}

struct Group<'a> {
    feature: Option<&'static str>,
    origin: String,
    availability: AvailabilityName,
    outputs: &'a [crate::registry::CommandOutput],
    variants: &'a [crate::registry::OutputVariant],
}

fn node(cmd: &clap::Command, parent: &str, g: &Group<'_>) -> CommandNode {
    let name = cmd.get_name().to_owned();
    let path = if parent.is_empty() {
        name.clone()
    } else {
        format!("{parent} {name}")
    };
    let rel = path.split_once(' ').map_or("", |(_, rest)| rest);
    let declared = g.outputs.iter().find(|o| o.path == rel);
    let subcommands: Vec<CommandNode> = cmd
        .get_subcommands()
        .filter(|s| s.get_name() != "help" && !s.is_hide_set())
        .map(|s| node(s, &path, g))
        .collect();
    let runnable = subcommands.is_empty() || !cmd.is_subcommand_required_set();
    let mut exit_codes: Vec<Exit> = Exit::LOCAL.to_vec();
    if runnable {
        if let Some(d) = declared {
            exit_codes.extend_from_slice(d.exit_codes);
        }
        if g.feature.is_some() {
            exit_codes.push(Exit::NotAvailable);
        }
    }
    exit_codes.sort_unstable();
    exit_codes.dedup();
    CommandNode {
        about: cmd.get_about().map(|a| a.to_string()),
        feature: g.feature.map(str::to_owned),
        origin: g.origin.clone(),
        external: false,
        executable: None,
        availability: g.availability,
        runnable,
        output: runnable
            .then(|| declared.map(|d| d.kind.to_owned()))
            .flatten(),
        other_outputs: if runnable {
            g.variants
                .iter()
                .filter(|v| v.path == rel)
                .map(|v| OtherOutput {
                    kind: v.kind.to_owned(),
                    when: v.when.to_owned(),
                })
                .collect()
        } else {
            Vec::new()
        },
        exit_codes,
        args: cmd
            .get_positionals()
            .filter(|a| !hidden_builtin(a))
            .map(positional)
            .collect(),
        flags: cmd
            .get_arguments()
            .filter(|a| !a.is_positional() && !a.is_global_set() && !hidden_builtin(a))
            .filter_map(flag)
            .collect(),
        subcommands,
        name,
        path,
    }
}

impl CommandTree {
    /// The tree of `registry` under `gate`, with the global flags of `root`.
    pub fn build(registry: &CommandRegistry, gate: &dyn FeatureGate, root: &clap::Command) -> Self {
        let commands = registry
            .groups()
            .iter()
            .map(|r| {
                let g = Group {
                    feature: r.group.feature(),
                    origin: match r.origin {
                        Origin::Community => "community".to_owned(),
                        Origin::Extension(e) => e.to_owned(),
                    },
                    availability: CommandRegistry::availability(&r.group, gate).into(),
                    outputs: r.group.outputs(),
                    variants: r.group.output_variants(),
                };
                node(&r.group.command(), "", &g)
            })
            .collect();
        CommandTree {
            binary: crate::BINARY.to_owned(),
            global_flags: global_flags(root),
            commands,
            exit_codes: Exit::ALL
                .iter()
                .map(|e| ExitCodeInfo {
                    code: *e,
                    name: e.name().to_owned(),
                    meaning: e.meaning().to_owned(),
                })
                .collect(),
            error_codes: CliCode::ALL
                .iter()
                .map(|c| ErrorCodeInfo {
                    code: c.name().to_owned(),
                    exit_code: c.exit(),
                    meaning: c.meaning().to_owned(),
                })
                .collect(),
            kinds: registry
                .kinds()
                .iter()
                .map(|k| KindInfo {
                    name: k.name.to_owned(),
                    owner: match k.owner {
                        Owner::Cli => "cli".to_owned(),
                        Owner::External(p) => p.to_owned(),
                        Owner::Raw => "raw".to_owned(),
                    },
                    about: k.about.to_owned(),
                })
                .collect(),
        }
    }
}

impl CommandTree {
    /// The tree with the external subcommands found on `PATH` after the built-in ones.
    #[must_use]
    pub fn with_externals(mut self, externals: &[(String, PathBuf)]) -> Self {
        for (name, path) in externals {
            self.commands.push(CommandNode {
                name: name.clone(),
                path: name.clone(),
                about: Some(format!("External subcommand: runs {}", path.display())),
                feature: None,
                origin: "external".to_owned(),
                external: true,
                executable: Some(path.clone()),
                availability: AvailabilityName::Available,
                runnable: true,
                output: None,
                other_outputs: Vec::new(),
                exit_codes: Exit::LOCAL.to_vec(),
                args: Vec::new(),
                flags: Vec::new(),
                subcommands: Vec::new(),
            });
        }
        self
    }
}

fn table_node(n: &Value, depth: usize, t: &mut Table) {
    let indent = "  ".repeat(depth);
    let about = n["about"]
        .as_str()
        .map(|a| format!("  {a}"))
        .unwrap_or_default();
    let needs = n["feature"]
        .as_str()
        .filter(|_| depth == 0)
        .map(|f| format!("  [needs {f}]"))
        .unwrap_or_default();
    t.line(format!("{indent}{}{about}{needs}", cell(&n["name"])));
    for s in n["subcommands"].as_array().into_iter().flatten() {
        table_node(s, depth + 1, t);
    }
}

impl Kind for CommandTree {
    const KIND: &'static str = "CommandTree";

    fn table(doc: &Value, t: &mut Table) {
        for c in doc["commands"].as_array().into_iter().flatten() {
            table_node(c, 0, t);
        }
    }
}
