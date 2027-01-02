// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The Community command groups. Each module adds its groups here.

pub mod approvals;
pub mod assurance;
pub mod audit;
pub mod auth;
pub mod catalog;
pub mod config;
pub mod contracts;
pub mod doctor;
pub mod drift;
pub mod evidence;
pub mod external;
pub mod files;
pub mod keys;
pub mod paging;
pub mod profile;
pub mod reports;
pub mod runs;
pub mod runtime;
pub mod service_accounts;
pub mod setup;
pub mod skills;
pub mod skills_check;
pub mod skills_local;
pub mod systems;
pub mod verify;
pub mod version;

use clap::ArgMatches;

use crate::registry::{
    CommandError, CommandGroup, CommandOutput, CommandRegistry, Context, RegistryError,
};
use crate::tree::CommandTree;

/// Register every Community kind and group.
pub fn register(registry: &mut CommandRegistry) -> Result<(), RegistryError> {
    for k in auth::kinds()
        .into_iter()
        .chain(profile::kinds())
        .chain(version::kinds())
        .chain(doctor::kinds())
        .chain(files::kinds())
        .chain(approvals::kinds())
        .chain(assurance::kinds())
        .chain(evidence::kinds())
        .chain(reports::kinds())
        .chain(skills::kinds())
        .chain(skills_check::kinds())
        .chain(skills_local::kinds())
        .chain(runtime::kinds())
        .chain(catalog::kinds())
        .chain(keys::kinds())
        .chain(service_accounts::kinds())
        .chain(audit::kinds())
        .chain(setup::kinds())
        .chain(config::kinds())
        .chain(systems::kinds())
        .chain(runs::kinds())
        .chain(contracts::kinds())
        .chain(drift::kinds())
    {
        registry.register_kind(k)?;
    }
    registry.register(
        CommandGroup::community(
            "commands",
            "Print the command tree: every command group, its subcommands, and the edition feature each needs",
            || clap::Command::new("commands"),
            run_commands,
        )
        .with_outputs(&[CommandOutput {
            path: "",
            kind: "CommandTree",
            exit_codes: &[],
        }]),
    )?;
    for g in auth::groups()
        .into_iter()
        .chain(profile::groups())
        .chain(version::groups())
        .chain(doctor::groups())
        .chain(approvals::groups())
        .chain(assurance::groups())
        .chain(evidence::groups())
        .chain(reports::groups())
        .chain(skills::groups())
        .chain(runtime::groups())
        .chain(keys::groups())
        .chain(service_accounts::groups())
        .chain(audit::groups())
        .chain(setup::groups())
        .chain(config::groups())
        .chain(systems::groups())
        .chain(contracts::groups())
        .chain(runs::groups())
        .chain(drift::groups())
    {
        registry.register(g)?;
    }
    Ok(())
}

fn run_commands(_: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let builtins: Vec<&str> = ctx
        .registry
        .groups()
        .iter()
        .map(|g| g.group.name())
        .collect();
    let externals = crate::external::list(
        ctx.session.host.env(),
        ctx.session.host.current_dir().as_deref(),
        &builtins,
    );
    let tree = CommandTree::build(ctx.registry, ctx.gate, ctx.root).with_externals(&externals);
    ctx.emit(&tree)
}
