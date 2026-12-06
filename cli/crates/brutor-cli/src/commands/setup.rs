// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! `brutor setup` (every tool, the models and every MCP server the runtime
//! key may use) and `brutor mcp connect NAME` (one server): the commands
//! over `crate::setup`, which knows each tool's files.
//!
//! `brutor setup --agent-skill` does something else: it installs the
//! `brutor-cli` Agent Skill this binary ships into the skills directory of
//! each coding agent (the one its documentation states, `agents::TOOLS`),
//! and creates the read-only profile the skill tells the agent to use
//! (`agent` by default), copied from the profile in use. It needs no server
//! and no key; the profile is signed in by the person
//! (`brutor login --profile agent --read-only`). An existing profile of that
//! name that is not read-only is never turned into one (it may hold a
//! credential that is not): it is a conflict, exit 6.

use std::collections::BTreeMap;

use clap::{Arg, ArgAction, ArgMatches};
use serde::Serialize;
use serde_json::Value;

use super::runtime;
use super::skills_local::{self, InstallSource, InstalledSkills};
use crate::agents::{self, Platform};
use crate::credentials::CredentialKind;
use crate::error::{CliCode, CliError};
use crate::exit::Exit;
use crate::output::kinds::{Kind, KindEntry};
use crate::output::table::{Table, cell};
use crate::profile::{ConfigFile, Flags, Selection};
use crate::registry::{CommandError, CommandGroup, CommandOutput, Context};
use crate::setup::{self, FileAction, FileOutcome, Mode, Server, State, Target};

const SETUP: &[Exit] = &[
    Exit::NotAuthenticated,
    Exit::PermissionDenied,
    Exit::NotFound,
    Exit::Conflict,
    Exit::Unavailable,
    Exit::NotAvailable,
];

/// The kinds of this module.
pub fn kinds() -> Vec<KindEntry> {
    vec![KindEntry::cli::<SetupResult>(
        "What `brutor setup` or `brutor mcp connect` changed (or would change, --dry-run; or put back, --undo) in each tool's files, and what to do by hand",
    )]
}

/// The group of this module.
pub fn groups() -> Vec<CommandGroup> {
    vec![
        CommandGroup::community(
            "setup",
            "Point local AI tools (Claude Code, Codex, Cursor, VS Code, Gemini CLI) at the gateway, keeping the key out of their files; or install the brutor-cli Agent Skill for coding agents",
            command,
            run,
        )
        .with_outputs(&[CommandOutput {
            path: "",
            kind: "SetupResult",
            exit_codes: SETUP,
        }]),
    ]
}

/// The flags of a command that writes tool files.
pub fn apply_args(c: clap::Command) -> clap::Command {
    c.arg(
        Arg::new("dry-run")
            .long("dry-run")
            .action(ArgAction::SetTrue)
            .help("Write nothing: show each file's diff"),
    )
    .arg(
        Arg::new("yes")
            .long("yes")
            .short('y')
            .action(ArgAction::SetTrue)
            .help("Make the changes without asking (needed when not at a terminal)"),
    )
    .arg(
        Arg::new("replace")
            .long("replace")
            .action(ArgAction::SetTrue)
            .help("Replace a member that holds a value setup did not write (default: leave the file and report the conflict, exit 6)"),
    )
}

/// The read-only profile `--agent-skill` creates, by default.
pub const AGENT_PROFILE: &str = "agent";

fn command() -> clap::Command {
    apply_args(
        clap::Command::new("setup")
            .about("Configure local AI tools to use the gateway's models and the MCP servers your runtime key may use; with --agent-skill, install the brutor-cli Agent Skill and a read-only profile for coding agents")
            .arg(
                Arg::new("tool")
                    .long("tool")
                    .value_name("TOOL")
                    .action(ArgAction::Append)
                    .value_parser(["claude-code", "codex", "cursor", "vscode", "gemini", "agents", "all"])
                    .help("The tool to configure (repeatable; `all`; default: the tools found on this machine; `agents`, the shared ~/.agents/skills, with --agent-skill only)"),
            )
            .arg(
                Arg::new("agent-skill")
                    .long("agent-skill")
                    .action(ArgAction::SetTrue)
                    .conflicts_with("replace")
                    .help("Install the brutor-cli Agent Skill into each coding agent's skills directory, and create the read-only profile it tells the agent to use (no server, no key); with --undo, remove the skill"),
            )
            .arg(
                Arg::new("agent-profile")
                    .long("agent-profile")
                    .value_name("NAME")
                    .requires("agent-skill")
                    .help("With --agent-skill: the read-only profile to create for the agent (default: agent), copied from the profile in use"),
            )
            .arg(
                Arg::new("undo")
                    .long("undo")
                    .action(ArgAction::SetTrue)
                    .conflicts_with("replace")
                    .help("Put back what setup changed: a file nothing changed since byte for byte, else only setup's members"),
            ),
    )
}

/// One tool's outcome.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct ToolOutcome {
    /// The tool's id (`--tool`).
    pub tool: String,
    /// Its name.
    pub label: String,
    /// Whether it was found on this machine.
    pub detected: bool,
    /// Its files.
    pub files: Vec<FileOutcome>,
    /// Lines for the shell profile (`~/.zshrc`, `~/.bashrc`): setup writes no
    /// shell file. None holds the key itself: it is read when the shell starts.
    pub shell: Vec<String>,
    /// Steps in the tool's own settings, for what no file holds.
    pub steps: Vec<String>,
    /// Anything else to know.
    pub notes: Vec<String>,
}

/// What setup did, would do, or undid.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct SetupResult {
    /// `setup`, `undo` or `connect`.
    pub action: String,
    /// Nothing was written (`--dry-run`).
    pub dry_run: bool,
    /// The gateway the tools are pointed at.
    pub gateway: Option<String>,
    /// The profile the credential helpers name.
    pub profile: Option<String>,
    /// The MCP servers configured (their entry names in the tools' files).
    pub servers: Vec<String>,
    /// Each tool.
    pub tools: Vec<ToolOutcome>,
    /// The Agent Skill and the read-only profile (`--agent-skill`).
    pub agent_skill: Option<AgentSkillOutcome>,
    /// Where setup records what it changed (for `--undo`).
    pub state_file: String,
}

/// What `--agent-skill` did, would do, or undid.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct AgentSkillOutcome {
    /// The skill's name (`brutor-cli`).
    pub name: String,
    /// The skill's version: this CLI's.
    pub version: String,
    /// The skill's portable bundle digest (`sha256:<hex>`).
    pub digest: String,
    /// Each skills directory, with the tools that load it.
    pub installs: Vec<AgentSkillInstall>,
    /// The read-only profile for the agent (none on `--undo`).
    pub profile: Option<AgentProfile>,
    /// What the person does next, by hand.
    pub steps: Vec<String>,
    /// Anything else to know.
    pub notes: Vec<String>,
}

/// The skill in one skills directory.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct AgentSkillInstall {
    /// The tools that load skills from it (`--tool` ids).
    pub tools: Vec<String>,
    /// The skill's directory (`<skills dir>/brutor-cli`).
    pub dir: String,
    /// `installed`, `updated`, `unchanged`, `conflict` (a directory of that
    /// name brutor did not install: left as it is) or `removed` (`--undo`).
    pub action: String,
    /// Why, for a conflict.
    pub message: Option<String>,
}

/// The agent's read-only profile.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct AgentProfile {
    /// Its name.
    pub name: String,
    /// `created`, `unchanged` (it exists and is read-only) or `conflict`
    /// (it exists and is not read-only: left as it is).
    pub action: String,
    /// The profile it was copied from.
    pub copied_from: Option<String>,
    /// Its control plane.
    pub control_plane: Option<String>,
    /// Whether it is read-only (false only for a conflict).
    pub read_only: bool,
    /// Whether a credential is stored for it.
    pub signed_in: bool,
}

impl Kind for SetupResult {
    const KIND: &'static str = "SetupResult";

    fn table(doc: &Value, t: &mut Table) {
        for tool in doc["tools"].as_array().into_iter().flatten() {
            t.line(format!("{}:", cell(&tool["label"])));
            for f in tool["files"].as_array().into_iter().flatten() {
                t.line(format!("  {:<10} {}", cell(&f["action"]), cell(&f["path"])));
                for c in f["conflicts"].as_array().into_iter().flatten() {
                    t.line(format!(
                        "             holds a value setup did not write: {}",
                        cell(c)
                    ));
                }
                if let Some(d) = f["diff"].as_str().filter(|d| !d.is_empty()) {
                    for l in d.lines() {
                        t.line(format!("    {l}"));
                    }
                }
            }
            let shell = tool["shell"]
                .as_array()
                .into_iter()
                .flatten()
                .collect::<Vec<_>>();
            if !shell.is_empty() {
                t.line("  add to your shell profile:");
                for l in shell {
                    t.line(format!("    {}", cell(l)));
                }
            }
            for s in tool["steps"].as_array().into_iter().flatten() {
                t.line(format!("  by hand: {}", cell(s)));
            }
            for n in tool["notes"].as_array().into_iter().flatten() {
                t.line(format!("  note: {}", cell(n)));
            }
        }
        let skill = &doc["agent_skill"];
        if skill.is_object() {
            t.line(format!(
                "Agent Skill {}@{}:",
                cell(&skill["name"]),
                cell(&skill["version"])
            ));
            for i in skill["installs"].as_array().into_iter().flatten() {
                let tools: Vec<String> = i["tools"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(cell)
                    .collect();
                t.line(format!(
                    "  {:<10} {} ({})",
                    cell(&i["action"]),
                    cell(&i["dir"]),
                    tools.join(", ")
                ));
                if let Some(m) = i["message"].as_str() {
                    t.line(format!("             {m}"));
                }
            }
            let p = &skill["profile"];
            if p.is_object() {
                t.line(format!(
                    "  profile    {} {}{}",
                    cell(&p["name"]),
                    cell(&p["action"]),
                    if p["read_only"] == Value::Bool(true) {
                        ", read-only"
                    } else {
                        ""
                    }
                ));
            }
            for s in skill["steps"].as_array().into_iter().flatten() {
                t.line(format!("  by hand: {}", cell(s)));
            }
            for n in skill["notes"].as_array().into_iter().flatten() {
                t.line(format!("  note: {}", cell(n)));
            }
        }
    }
}

fn label(tool: &str) -> String {
    agents::tool(tool).map_or_else(|| tool.to_owned(), |t| t.label.to_owned())
}

fn detected(ctx: &Context<'_>) -> BTreeMap<&'static str, bool> {
    agents::detect(ctx.env, Platform::current())
        .into_iter()
        .map(|d| (d.tool.id, d.detected()))
        .collect()
}

fn named_tools(m: &ArgMatches) -> Vec<String> {
    m.get_many::<String>("tool")
        .map(|v| v.cloned().collect())
        .unwrap_or_default()
}

/// The program a credential helper runs: `brutor` when that is what the
/// `PATH` finds, else this binary's absolute path.
fn helper_program(ctx: &Context<'_>) -> String {
    if agents::on_path(ctx.env, crate::BINARY, Platform::current()).is_some() {
        return crate::BINARY.to_owned();
    }
    std::env::current_exe()
        .ok()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| crate::BINARY.to_owned())
}

fn target(ctx: &Context<'_>, models: bool, servers: Vec<Server>) -> Result<Target, CliError> {
    let sel = ctx.session.selection()?.clone();
    let gateway = sel
        .gateway
        .clone()
        .ok_or_else(|| CliError::usage(format!("the profile {:?} names no gateway", sel.name)))?;
    Ok(Target {
        gateway: gateway.trim_end_matches('/').to_owned(),
        program: helper_program(ctx),
        profile: sel.name,
        models,
        servers,
    })
}

fn servers_of(entries: Vec<brutor_api::runtime::types::McpServerEntry>) -> Vec<Server> {
    entries
        .into_iter()
        .map(|e| Server {
            id: e.id,
            name: e.name,
            url: e.url,
            user_oauth: e.auth.user_oauth,
        })
        .collect()
}

fn run(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    if m.get_flag("agent-skill") {
        return agent_skill(m, ctx);
    }
    let state_path = State::path(ctx.env)?;
    if named_tools(m).iter().any(|t| t == "agents") {
        return Err(CliError::usage(
            "`agents` is a skills directory, not a tool setup configures: it goes with --agent-skill",
        )
        .into());
    }
    if m.get_flag("undo") {
        return undo(m, ctx, &state_path);
    }
    // The key must be there for the helpers to hand it out; listing the
    // servers proves it is (and that the gateway takes it).
    let servers = servers_of(runtime::all_servers(ctx.session)?);
    let detected = detected(ctx);
    let tools = setup::chosen(&named_tools(m), &detected);
    if tools.is_empty() {
        return Err(CliError::usage("no AI tool was found on this machine")
            .with_hint("name one: `brutor setup --tool claude-code` (or codex, cursor, vscode, gemini, all)")
            .into());
    }
    let target = target(ctx, true, servers)?;
    write(m, ctx, "setup", &tools, &detected, &target, &state_path)
}

/// `brutor mcp connect NAME`.
pub fn connect(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let state_path = State::path(ctx.env)?;
    let name = m
        .get_one::<String>("name")
        .map(String::as_str)
        .unwrap_or_default();
    let all = servers_of(runtime::all_servers(ctx.session)?);
    let entries = setup::entry_names(&all);
    let found: Vec<Server> = all
        .iter()
        .zip(&entries)
        .filter(|(s, e)| s.id == name || s.name == name || e.as_str() == name)
        .map(|(s, _)| s.clone())
        .collect();
    let server = match found.as_slice() {
        [one] => one.clone(),
        [] => {
            return Err(CliError::new(
                CliCode::NotFound,
                format!("no MCP server {name:?} is available to this runtime key"),
            )
            .with_hint("`brutor mcp available` lists them")
            .into());
        }
        _ => {
            return Err(
                CliError::usage(format!("{name:?} names several servers: give its id")).into(),
            );
        }
    };
    let detected = detected(ctx);
    let tools = setup::chosen(&named_tools(m), &detected);
    if tools.is_empty() {
        return Err(CliError::usage("no AI tool was found on this machine")
            .with_hint("name one: `--tool claude-code` (or codex, cursor, vscode, gemini, all)")
            .into());
    }
    // Its entry name as `setup` gives it among every server.
    let mut target = target(ctx, false, vec![server])?;
    if let Some(i) = all.iter().position(|s| s.id == target.servers[0].id) {
        target.servers[0].name = entries[i].trim_start_matches("brutor-").to_owned();
    }
    write(m, ctx, "connect", &tools, &detected, &target, &state_path)
}

fn write(
    m: &ArgMatches,
    ctx: &mut Context<'_>,
    action: &str,
    tools: &[&'static str],
    detected: &BTreeMap<&'static str, bool>,
    target: &Target,
    state_path: &std::path::Path,
) -> Result<(), CommandError> {
    let dry_run = m.get_flag("dry-run");
    let mode = Mode {
        dry_run,
        replace: m.get_flag("replace"),
    };
    let plans = tools
        .iter()
        .map(|t| setup::plan(t, ctx.env, Platform::current(), target))
        .collect::<Result<Vec<_>, CliError>>()?;
    let mut state = State::load(state_path)?;
    if !dry_run {
        // What would change, first: a person is asked, a script needs --yes.
        let preview: usize = plans
            .iter()
            .map(|p| {
                setup::apply(
                    p,
                    Mode {
                        dry_run: true,
                        ..mode
                    },
                    &mut state.clone(),
                    std::path::Path::new(""),
                )
                .map(|o| {
                    o.iter()
                        .filter(|f| matches!(f.action, FileAction::Created | FileAction::Modified))
                        .count()
                })
            })
            .sum::<Result<usize, CliError>>()?;
        if preview > 0 {
            confirm(
                m,
                ctx,
                &format!("change {preview} file(s) of {}", tools.join(", ")),
            )?;
        }
    }
    let backups = setup::backup_dir(ctx.env)?;
    let mut out = Vec::new();
    let mut conflict = false;
    for p in &plans {
        let files = setup::apply(p, mode, &mut state, &backups)?;
        conflict |= files.iter().any(|f| f.action == FileAction::Conflict);
        out.push(ToolOutcome {
            tool: p.tool.to_owned(),
            label: label(p.tool),
            detected: detected.get(p.tool).copied().unwrap_or(false),
            files,
            shell: p.shell.clone(),
            steps: p.steps.clone(),
            notes: p.notes.clone(),
        });
    }
    if !dry_run {
        state.save(state_path)?;
    }
    let names = setup::entry_names(&target.servers);
    ctx.emit(&SetupResult {
        action: action.to_owned(),
        dry_run,
        gateway: Some(target.gateway.clone()),
        profile: Some(target.profile.clone()),
        servers: if action == "connect" {
            target
                .servers
                .iter()
                .map(|s| format!("brutor-{}", s.name))
                .collect()
        } else {
            names
        },
        tools: out,
        agent_skill: None,
        state_file: state_path.display().to_string(),
    })?;
    if conflict {
        return Err(CommandError::verdict(Exit::Conflict));
    }
    Ok(())
}

fn confirm(m: &ArgMatches, ctx: &mut Context<'_>, what: &str) -> Result<(), CliError> {
    if m.get_flag("yes") {
        return Ok(());
    }
    ctx.interaction.require_confirmation(false, what)?;
    ctx.flush();
    let answer = ctx
        .session
        .host
        .ask_terminal(&format!("brutor will {what} (each backed up first; `--dry-run` shows the diff). Go ahead? [y/N] "))
        .map_err(|e| CliError::usage(format!("cannot read the confirmation: {e}")))?;
    if matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
        Ok(())
    } else {
        Err(CliError::usage("not confirmed: nothing was changed"))
    }
}

fn undo(
    m: &ArgMatches,
    ctx: &mut Context<'_>,
    state_path: &std::path::Path,
) -> Result<(), CommandError> {
    let dry_run = m.get_flag("dry-run");
    let named = named_tools(m);
    let tools: Vec<&str> = if named.iter().any(|n| n == "all") {
        Vec::new()
    } else {
        named.iter().map(String::as_str).collect()
    };
    let mut state = State::load(state_path)?;
    if !dry_run {
        let n = state
            .files
            .iter()
            .filter(|r| tools.is_empty() || tools.contains(&r.tool.as_str()))
            .count();
        if n > 0 {
            confirm(m, ctx, &format!("put back {n} file(s) setup changed"))?;
        }
    }
    let files = setup::undo(&mut state, &tools, dry_run)?;
    if !dry_run {
        state.save(state_path)?;
    }
    let mut by_tool: BTreeMap<String, Vec<FileOutcome>> = BTreeMap::new();
    for f in files {
        let tool = f.purpose.split(':').next().unwrap_or_default().to_owned();
        by_tool.entry(tool).or_default().push(f);
    }
    let detected = detected(ctx);
    let sel = ctx.session.selection().ok();
    ctx.emit(&SetupResult {
        action: "undo".into(),
        dry_run,
        gateway: sel.and_then(|s| s.gateway.clone()),
        profile: sel.map(|s| s.name.clone()),
        servers: Vec::new(),
        tools: by_tool
            .into_iter()
            .map(|(tool, files)| ToolOutcome {
                label: label(&tool),
                detected: detected.get(tool.as_str()).copied().unwrap_or(false),
                tool,
                files,
                shell: Vec::new(),
                steps: Vec::new(),
                notes: Vec::new(),
            })
            .collect(),
        agent_skill: None,
        state_file: state_path.display().to_string(),
    })
}

// ------------------------------------------------------------------ --agent-skill

/// The tools whose skills directories `--agent-skill` writes: those named
/// (`all`: every one), else the ones found on this machine.
fn skill_tools(
    named: &[String],
    detected: &BTreeMap<&'static str, bool>,
) -> Vec<&'static agents::Tool> {
    agents::TOOLS
        .iter()
        .filter(|t| {
            if named.iter().any(|n| n == "all") {
                true
            } else if named.is_empty() {
                detected.get(t.id).copied().unwrap_or(false)
            } else {
                named.iter().any(|n| n == t.id)
            }
        })
        .collect()
}

/// Each skills directory with the tools that load it, in the table's order.
fn skill_roots(
    ctx: &Context<'_>,
    tools: &[&'static agents::Tool],
) -> Result<Vec<(std::path::PathBuf, Vec<String>)>, CliError> {
    let mut roots: Vec<(std::path::PathBuf, Vec<String>)> = Vec::new();
    for t in tools {
        let dir = skills_local::tool_skills_dir(t.id, ctx.env)?;
        match roots.iter_mut().find(|(d, _)| *d == dir) {
            Some((_, ids)) => ids.push(t.id.to_owned()),
            None => roots.push((dir, vec![t.id.to_owned()])),
        }
    }
    Ok(roots)
}

fn skill_outcome(installs: Vec<AgentSkillInstall>) -> AgentSkillOutcome {
    AgentSkillOutcome {
        name: crate::agent_skill::NAME.to_owned(),
        version: crate::agent_skill::version().to_owned(),
        digest: crate::agent_skill::digest().to_owned(),
        installs,
        profile: None,
        steps: Vec::new(),
        notes: Vec::new(),
    }
}

/// `brutor setup --agent-skill [--undo]`.
fn agent_skill(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let dry_run = m.get_flag("dry-run");
    let named = named_tools(m);
    let detected = detected(ctx);
    let undoing = m.get_flag("undo");
    let tools = skill_tools(&named, &detected);
    if tools.is_empty() && !(undoing && named.is_empty()) {
        return Err(CliError::usage("no coding agent was found on this machine")
            .with_hint("name one: `brutor setup --agent-skill --tool claude-code` (or codex, cursor, vscode, gemini, agents, all)")
            .into());
    }
    let roots = skill_roots(ctx, &tools)?;
    let skills_path = InstalledSkills::path(ctx.env)?;
    let mut skills = InstalledSkills::load(&skills_path)?;
    let sel = ctx.session.selection()?.clone();
    if undoing {
        // No tool named: every install of the shipped skill.
        let dirs: Vec<std::path::PathBuf> = if named.is_empty() {
            Vec::new()
        } else {
            roots.iter().map(|(d, _)| d.clone()).collect()
        };
        let found = skills.remove_shipped(&dirs, true)?;
        if !dry_run && !found.is_empty() {
            confirm(
                m,
                ctx,
                &format!(
                    "remove the {} Agent Skill from {} director(ies)",
                    crate::agent_skill::NAME,
                    found.len()
                ),
            )?;
        }
        let removed = skills.remove_shipped(&dirs, dry_run)?;
        if !dry_run {
            skills.save(&skills_path)?;
        }
        let installs = removed
            .into_iter()
            .map(|s| {
                let root = std::path::Path::new(&s.dir)
                    .parent()
                    .map(std::path::Path::to_owned);
                AgentSkillInstall {
                    tools: agents::TOOLS
                        .iter()
                        .filter(|t| {
                            t.skills.and_then(|d| d.resolve(ctx.env)).as_ref() == root.as_ref()
                        })
                        .map(|t| t.id.to_owned())
                        .collect(),
                    dir: s.dir,
                    action: "removed".into(),
                    message: None,
                }
            })
            .collect();
        let mut outcome = skill_outcome(installs);
        let agent = m
            .get_one::<String>("agent-profile")
            .map_or(AGENT_PROFILE, String::as_str);
        outcome.notes.push(format!(
            "the profile {agent:?} is kept: `brutor profile delete {agent}` removes it and its credential"
        ));
        return ctx.emit(&SetupResult {
            action: "undo".into(),
            dry_run,
            gateway: sel.gateway.clone(),
            profile: Some(sel.name.clone()),
            servers: Vec::new(),
            tools: Vec::new(),
            agent_skill: Some(outcome),
            state_file: skills_path.display().to_string(),
        });
    }
    let agent = m
        .get_one::<String>("agent-profile")
        .map_or(AGENT_PROFILE, String::as_str)
        .to_owned();
    crate::profile::validate_profile_name(&agent)?;

    // What would change, first: a person is asked, a script needs --yes.
    let mut preview = skills.clone();
    let mut changes = 0usize;
    for (root, _) in &roots {
        if let Ok(i) = skills_local::install_shipped(root, &mut preview, true)
            && i.action != "unchanged"
        {
            changes += 1;
        }
    }
    let profile_preview = agent_profile(ctx, &sel, &agent, true)?;
    if profile_preview.action == "created" {
        changes += 1;
    }
    if !dry_run && changes > 0 {
        confirm(
            m,
            ctx,
            &format!(
                "install the {} Agent Skill for {} and create the read-only profile {agent:?}",
                crate::agent_skill::NAME,
                tools.iter().map(|t| t.id).collect::<Vec<_>>().join(", ")
            ),
        )?;
    }

    let mut installs = Vec::new();
    let mut conflict = false;
    for (root, ids) in &roots {
        match skills_local::install_shipped(root, &mut skills, dry_run) {
            Ok(i) => installs.push(AgentSkillInstall {
                tools: ids.clone(),
                dir: i.skill.dir,
                action: i.action,
                message: None,
            }),
            Err(e) if e.code == CliCode::Conflict.name() => {
                conflict = true;
                installs.push(AgentSkillInstall {
                    tools: ids.clone(),
                    dir: root.join(crate::agent_skill::NAME).display().to_string(),
                    action: "conflict".into(),
                    message: Some(e.message.clone()),
                });
            }
            Err(e) => return Err(e.into()),
        }
    }
    if !dry_run {
        skills.save(&skills_path)?;
    }
    let profile = agent_profile(ctx, &sel, &agent, dry_run)?;
    conflict |= profile.action == "conflict";
    let mut outcome = skill_outcome(installs);
    if profile.action == "conflict" {
        outcome.steps.push(format!(
            "the profile {agent:?} exists and is not read-only, so it was left as it is: name another with `--agent-profile NAME`"
        ));
    } else if !profile.signed_in {
        outcome.steps.push(match &profile.control_plane {
            Some(_) => format!("sign the agent's profile in, read-only: `brutor login --profile {agent} --read-only`"),
            None => format!("sign the agent's profile in, read-only: `brutor login URL --profile {agent} --read-only`"),
        });
    }
    outcome.notes.push(format!(
        "the skill tells the agent to pass `--profile {agent}`, to hand `apply` and every decision back to you, and never to print a credential"
    ));
    if skills.skills.iter().any(|s| s.source == InstallSource::Cli) {
        outcome.notes.push(
            "after upgrading brutor, `brutor skills update brutor-cli` brings the installed skill to the new version".to_owned(),
        );
    }
    outcome.profile = Some(profile);
    ctx.emit(&SetupResult {
        action: "agent_skill".into(),
        dry_run,
        gateway: sel.gateway.clone(),
        profile: Some(sel.name.clone()),
        servers: Vec::new(),
        tools: Vec::new(),
        agent_skill: Some(outcome),
        state_file: skills_path.display().to_string(),
    })?;
    if conflict {
        return Err(CommandError::verdict(Exit::Conflict));
    }
    Ok(())
}

/// Create (or find) the agent's read-only profile `name`, copied from
/// `source`: its control plane, gateway, tenant, CA file and credential
/// storage. Never a credential, and never an existing profile changed.
fn agent_profile(
    ctx: &Context<'_>,
    source: &Selection,
    name: &str,
    dry_run: bool,
) -> Result<AgentProfile, CliError> {
    let mut file = ConfigFile::load(&source.config_path)?;
    let (action, copied_from) = match file.profiles.get(name) {
        Some(p) if p.read_only => ("unchanged", None),
        Some(_) => ("conflict", None),
        None => {
            if !dry_run {
                let p = file.entry(name);
                p.control_plane = source.control_plane.clone();
                p.gateway = source.gateway.clone();
                p.tenant = source.tenant.clone();
                p.ca_file = source.ca_file.clone();
                p.credential_storage = source.storage;
                p.read_only = true;
                file.save(&source.config_path)?;
            }
            (
                "created",
                (source.name != name).then(|| source.name.clone()),
            )
        }
    };
    let stored = file.profiles.get(name).cloned();
    let control_plane = match &stored {
        Some(p) => p.control_plane.clone(),
        None => source.control_plane.clone(),
    };
    let read_only = action != "conflict";
    // Whether the person has signed it in already (only a profile of its
    // own: a new one has no credential).
    let signed_in = action != "created"
        && stored.is_some()
        && Selection::resolve_in(
            &Flags {
                profile: Some(name.to_owned()),
                ..Flags::default()
            },
            ctx.env,
            source.config_path.clone(),
            &file,
        )
        .ok()
        .and_then(|s| {
            let account = s.account().ok()?;
            let store = ctx.session.host.store(s.storage.policy()).ok()?;
            store.get(CredentialKind::Admin, &account).ok().flatten()
        })
        .is_some();
    Ok(AgentProfile {
        name: name.to_owned(),
        action: action.into(),
        copied_from,
        control_plane,
        read_only,
        signed_in,
    })
}
