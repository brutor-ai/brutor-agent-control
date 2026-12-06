// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! `brutor skills available|install|update|uninstall`: the developer's side.
//!
//! What a runtime key may install is what the gateway's standard
//! distribution serves it: the MCP Skills extension of the Agent Skills
//! server (`skills/list`, `skills/get`, `resources/read`), spoken through
//! that server's governed route, so admission's clearance decides and every
//! delivery is recorded as distribution evidence. A version the gateway
//! does not serve this key is refused (exit 4, the gateway's message).
//!
//! Each file is checked against the digest and size the entry states, then
//! the skill is written by the safe unpack (`bundle::unpack_files`: every
//! path checked, into a staging directory renamed onto
//! `<skills dir>/<name>` only when every file is written). Installs are
//! recorded in `$XDG_STATE_HOME/brutor/installed-skills.json` (name,
//! version, content hash, directory, source); `update` installs again when
//! the content the key is served changed, and `uninstall` removes only a
//! directory the CLI installed.
//!
//! The `brutor-cli` skill this binary ships (`brutor setup --agent-skill`,
//! [`install_shipped`]) is recorded the same way with the source `cli`:
//! `update` brings it to the copy of the binary that runs, with no server,
//! and `uninstall` removes it.
//!
//! The tool's directory is the one its documentation states
//! (`agents::TOOLS`); a tool with none is refused (`--dir` names one).

use std::path::{Path, PathBuf};

use base64::Engine as _;
use clap::{Arg, ArgAction, ArgMatches};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::runtime;
use crate::agents;
use crate::bundle::{self, LooseFile, UnpackLimits};
use crate::error::{CliCode, CliError};
use crate::exit::Exit;
use crate::mcp_client::{INVALID_PARAMS, METHOD_NOT_FOUND, McpClient};
use crate::output::kinds::{Kind, KindEntry, List, ListItem};
use crate::output::table::{Table, cell};
use crate::paths;
use crate::registry::{CommandError, Context};
use crate::session::Session;

/// The exit codes of a command that calls the gateway with the runtime key.
pub const RUNTIME: &[Exit] = &[
    Exit::NotAuthenticated,
    Exit::PermissionDenied,
    Exit::NotFound,
    Exit::Conflict,
    Exit::Unavailable,
    Exit::NotAvailable,
];

/// `uninstall`: local only.
pub const LOCAL: &[Exit] = &[Exit::NotFound];

/// The state file.
pub const INSTALLED_FILE: &str = "installed-skills.json";

/// Entry `_meta` keys (the gateway's prefix).
const META_VERSION: &str = "ai.brutor/skill-version";
const META_CONTENT_HASH: &str = "ai.brutor/content-hash";

/// The most pages of `skills/list` read (50 skills each).
const MAX_PAGES: usize = 200;

/// The kinds of this module.
pub fn kinds() -> Vec<KindEntry> {
    vec![
        KindEntry::cli::<List<AvailableSkill>>(
            "The skills the runtime key may install through standard distribution (`brutor skills available`)",
        ),
        KindEntry::cli::<SkillInstall>(
            "A skill written into a local tool's skills directory (`brutor skills install`)",
        ),
        KindEntry::cli::<SkillUpdate>(
            "The installed skills, each brought to what the gateway serves now (`brutor skills update`)",
        ),
        KindEntry::cli::<SkillUninstall>(
            "A skill the CLI installed, removed (`brutor skills uninstall`)",
        ),
    ]
}

fn tool_arg() -> Arg {
    Arg::new("tool")
        .long("tool")
        .value_name("TOOL")
        .value_parser(agents::skill_tools())
        .conflicts_with("dir")
        .help("The tool whose skills directory to write: claude-code (~/.claude/skills, default), vscode (~/.copilot/skills), or codex, cursor, gemini, agents (~/.agents/skills, which all four read)")
}

fn dir_arg() -> Arg {
    Arg::new("dir")
        .long("dir")
        .value_name("DIR")
        .help("Write into DIR/<name> instead of a tool's skills directory")
}

/// `skills available`.
pub fn available_command() -> clap::Command {
    clap::Command::new("available")
        .about("The skills your runtime key may install: what the gateway's standard distribution serves it")
}

/// `skills install`.
pub fn install_command() -> clap::Command {
    clap::Command::new("install")
        .about("Install a skill into a local tool's skills directory, as the gateway serves it to your runtime key")
        .arg(Arg::new("name").value_name("NAME").required(true).help("The skill's name"))
        .arg(tool_arg())
        .arg(dir_arg())
}

/// `skills update`.
pub fn update_command() -> clap::Command {
    clap::Command::new("update")
        .about("Install again each skill installed here whose served content changed (a new active version)")
        .arg(Arg::new("name").value_name("NAME").action(ArgAction::Append).help("Only these skills (default: every one installed)"))
}

/// `skills uninstall`.
pub fn uninstall_command() -> clap::Command {
    clap::Command::new("uninstall")
        .about("Remove a skill `brutor skills install` wrote")
        .arg(
            Arg::new("name")
                .value_name("NAME")
                .required(true)
                .help("The skill's name"),
        )
        .arg(tool_arg())
        .arg(dir_arg())
}

// ------------------------------------------------------------------ state

/// One installed skill.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct Installed {
    /// The skill's name.
    pub name: String,
    /// The version installed.
    pub version: String,
    /// The content hash the gateway stated for it.
    pub content_hash: String,
    /// The directory it was written to.
    pub dir: String,
    /// The gateway it came from (empty for the skill the CLI ships).
    pub gateway: String,
    /// The profile whose key fetched it (empty for the skill the CLI ships).
    pub profile: String,
    /// Its files, relative, sorted.
    pub files: Vec<String>,
    /// Where it came from.
    pub source: InstallSource,
}

/// Where an installed skill came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum InstallSource {
    /// The gateway's standard distribution, to the profile's runtime key
    /// (`brutor skills install`).
    Gateway,
    /// This CLI: the `brutor-cli` skill it ships (`brutor setup --agent-skill`).
    Cli,
}

/// `installed-skills.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledSkills {
    /// The installs.
    pub skills: Vec<Installed>,
}

impl InstalledSkills {
    /// The record's file on this host.
    pub fn path(env: &dyn crate::env::Env) -> Result<PathBuf, CliError> {
        Ok(paths::state_dir(env)
            .map_err(|e| CliError::usage(e.to_string()))?
            .join(INSTALLED_FILE))
    }

    /// Read it (absent: empty).
    pub fn load(path: &Path) -> Result<Self, CliError> {
        match std::fs::read(path) {
            Ok(b) => serde_json::from_slice(&b).map_err(|e| {
                CliError::new(
                    CliCode::InvalidFile,
                    format!(
                        "{} is not the CLI's record of installed skills: {e}",
                        path.display()
                    ),
                )
            }),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(CliError::new(
                CliCode::InvalidFile,
                format!("cannot read {}: {e}", path.display()),
            )),
        }
    }

    /// Write it.
    pub fn save(&self, path: &Path) -> Result<(), CliError> {
        let mut text = serde_json::to_string_pretty(self)
            .map_err(|e| CliError::unexpected(format!("cannot serialise the installs: {e}")))?;
        text.push('\n');
        crate::tool_config::write_file(path, text.as_bytes())
    }
}

/// The skills directory of `--tool` / `--dir`.
fn skills_root(m: &ArgMatches, env: &dyn crate::env::Env) -> Result<PathBuf, CliError> {
    if let Some(d) = m.get_one::<String>("dir") {
        let p = PathBuf::from(d);
        return if p.is_absolute() {
            Ok(p)
        } else {
            std::env::current_dir()
                .map(|c| c.join(p))
                .map_err(|e| CliError::usage(format!("cannot resolve --dir {d}: {e}")))
        };
    }
    let id = m
        .get_one::<String>("tool")
        .map_or("claude-code", String::as_str);
    tool_skills_dir(id, env)
}

/// The skills directory of the tool `id`, as its documentation states it;
/// refused for a tool with none.
pub fn tool_skills_dir(id: &str, env: &dyn crate::env::Env) -> Result<PathBuf, CliError> {
    let tool = agents::tool(id).ok_or_else(|| CliError::usage(format!("no tool {id:?}")))?;
    let dir = tool.skills.ok_or_else(|| {
        CliError::new(
            CliCode::NotAvailable,
            format!(
                "{}'s documentation states no directory it loads Agent Skills from: brutor does not guess one",
                tool.label
            ),
        )
        .with_hint("name the directory with --dir")
    })?;
    dir.resolve(env)
        .ok_or_else(|| CliError::usage("cannot find the home directory: set HOME, or pass --dir"))
}

/// A skill name as the Agent Skills specification writes it: lower-case
/// letters, digits and single hyphens, at most 64 (and so one safe path segment).
pub fn valid_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        && !name.starts_with('-')
        && !name.ends_with('-')
        && !name.contains("--")
}

// ------------------------------------------------------------------ the server

/// The Agent Skills server's client, or why the key has none.
fn skills_server<'s>(session: &'s Session<'s>) -> Result<McpClient<'s>, CliError> {
    let servers = runtime::all_servers(session)?;
    let Some(s) = servers.iter().find(|s| s.skills_extension) else {
        let listed = servers.iter().any(|s| s.system && s.name == "Agent Skills");
        return Err(CliError::new(
            CliCode::NotAvailable,
            if listed {
                "the Agent Skills server does not offer skills for local install here: the MCP Skills extension is off for this tenant"
            } else {
                "no Agent Skills server is available to this runtime key"
            },
        )
        .with_hint("an administrator switches on the MCP Skills extension and assigns the Agent Skills server to your group"));
    };
    McpClient::new(session, runtime::runtime_transport(session)?, &s.id)
}

/// A JSON-RPC refusal as the CLI's error.
fn refused(method: &str, e: crate::mcp_client::RpcError) -> CliError {
    let (code, hint) = match e.code {
        INVALID_PARAMS => (
            CliCode::PermissionDenied,
            "the gateway serves this key only skill versions cleared for standard distribution",
        ),
        METHOD_NOT_FOUND => (
            CliCode::NotAvailable,
            "the MCP Skills extension is off for this tenant",
        ),
        _ => (
            CliCode::ServerError,
            "retry; `--verbose` shows the exchange",
        ),
    };
    CliError::new(code, e.message)
        .with_detail("jsonrpc_code", e.code)
        .with_detail("method", method)
        .with_hint(hint)
}

/// Every entry of `skills/list`.
fn list_entries(client: &McpClient<'_>) -> Result<Vec<Value>, CliError> {
    let mut out = Vec::new();
    let mut cursor: Option<String> = None;
    for _ in 0..MAX_PAGES {
        let params = match &cursor {
            Some(c) => json!({"cursor": c}),
            None => json!({}),
        };
        let r = client
            .call("skills/list", params)?
            .map_err(|e| refused("skills/list", e))?;
        out.extend(r["skills"].as_array().cloned().unwrap_or_default());
        match r["nextCursor"].as_str() {
            Some(c) if !c.is_empty() && cursor.as_deref() != Some(c) => cursor = Some(c.to_owned()),
            _ => return Ok(out),
        }
    }
    Err(CliError::new(
        CliCode::InvalidResponse,
        format!("skills/list did not end within {MAX_PAGES} pages"),
    ))
}

/// The name of an entry (its frontmatter's).
fn entry_name(e: &Value) -> Option<&str> {
    e["frontmatter"]["name"].as_str()
}

// ------------------------------------------------------------------ available

/// A skill the key may install, as the gateway described it.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct AvailableSkill {
    /// Its name.
    pub name: String,
    /// The version served.
    pub version: Option<String>,
    /// Its description.
    pub description: Option<String>,
    /// The content hash of the version served.
    pub content_hash: Option<String>,
    /// How many files it has.
    pub files: usize,
    /// The URI of its SKILL.md (`skill://`).
    pub uri: String,
}

impl ListItem for AvailableSkill {
    const LIST_KIND: &'static str = "AvailableSkillList";
    const COLUMNS: &'static [(&'static str, &'static str)] = &[
        ("NAME", "name"),
        ("VERSION", "version"),
        ("FILES", "files"),
        ("DESCRIPTION", "description"),
    ];
}

fn describe(e: &Value) -> Option<AvailableSkill> {
    Some(AvailableSkill {
        name: entry_name(e)?.to_owned(),
        version: e["_meta"][META_VERSION].as_str().map(str::to_owned),
        description: e["frontmatter"]["description"].as_str().map(str::to_owned),
        content_hash: e["_meta"][META_CONTENT_HASH].as_str().map(str::to_owned),
        files: e["resources"].as_array().map_or(0, Vec::len),
        uri: e["uri"].as_str()?.to_owned(),
    })
}

/// `brutor skills available`.
pub fn available(_: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let client = skills_server(ctx.session)?;
    let mut items: Vec<AvailableSkill> =
        list_entries(&client)?.iter().filter_map(describe).collect();
    items.sort_by(|a, b| a.name.cmp(&b.name));
    ctx.emit(&List { items, next: None })
}

// ------------------------------------------------------------------ install

/// The `skill://` prefix of an entry's files: its SKILL.md URI less `SKILL.md`.
fn uri_prefix(entry_uri: &str) -> Option<&str> {
    entry_uri
        .strip_suffix("SKILL.md")
        .filter(|p| p.starts_with("skill://") && p.ends_with('/'))
}

/// A percent-decoded path segment (`None`: not valid UTF-8 or a bad escape).
fn decode_segment(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = std::str::from_utf8(bytes.get(i + 1..i + 3)?).ok()?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn bad(why: impl Into<String>) -> CliError {
    CliError::new(CliCode::InvalidResponse, why.into())
}

/// The files of a skill entry, each read and checked against the digest
/// and size the entry states.
pub fn fetch_files(
    entry: &Value,
    mut read: impl FnMut(&str) -> Result<Value, CliError>,
) -> Result<Vec<LooseFile>, CliError> {
    let uri = entry["uri"]
        .as_str()
        .ok_or_else(|| bad("the skill entry has no uri"))?;
    let prefix = uri_prefix(uri)
        .ok_or_else(|| bad(format!("the skill entry's uri {uri:?} is not a SKILL.md")))?;
    let resources = entry["resources"]
        .as_array()
        .ok_or_else(|| bad("the skill entry has no resources"))?;
    if resources.len() > UnpackLimits::SKILL.max_files {
        return Err(bad(format!(
            "the skill has more than {} files",
            UnpackLimits::SKILL.max_files
        )));
    }
    let mut files = Vec::with_capacity(resources.len());
    for r in resources {
        let ruri = r["uri"]
            .as_str()
            .ok_or_else(|| bad("a resource has no uri"))?;
        let rel = ruri.strip_prefix(prefix).ok_or_else(|| {
            bad(format!(
                "the resource {ruri:?} is not under the skill's {prefix:?}"
            ))
        })?;
        let path = rel
            .split('/')
            .map(decode_segment)
            .collect::<Option<Vec<String>>>()
            .ok_or_else(|| bad(format!("the resource {ruri:?} has an undecodable path")))?
            .join("/");
        let size = r["size"]
            .as_u64()
            .ok_or_else(|| bad(format!("{ruri}: no size")))?;
        if size > UnpackLimits::SKILL.max_file_bytes {
            return Err(bad(format!("{ruri}: over the size of one file")));
        }
        let digest = r["digest"]
            .as_str()
            .ok_or_else(|| bad(format!("{ruri}: no digest")))?;
        let want = digest
            .strip_prefix("sha256:")
            .ok_or_else(|| bad(format!("{ruri}: the digest {digest:?} is not sha256")))?;
        let answer = read(ruri)?;
        let content = answer["contents"]
            .as_array()
            .and_then(|c| c.iter().find(|c| c["uri"] == ruri))
            .ok_or_else(|| bad(format!("{ruri}: the answer has no contents for it")))?;
        let bytes = match (content["text"].as_str(), content["blob"].as_str()) {
            (Some(t), None) => t.as_bytes().to_vec(),
            (None, Some(b)) => base64::engine::general_purpose::STANDARD
                .decode(b)
                .map_err(|e| bad(format!("{ruri}: the blob is not base64: {e}")))?,
            _ => return Err(bad(format!("{ruri}: neither text nor blob"))),
        };
        let got: String = Sha256::digest(&bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        if bytes.len() as u64 != size || !got.eq_ignore_ascii_case(want) {
            return Err(CliError::new(
                CliCode::InvalidResponse,
                format!("{ruri}: the file served does not match the digest and size its entry states; nothing was written"),
            )
            .with_detail("uri", ruri));
        }
        files.push(LooseFile {
            path,
            bytes,
            executable: false,
        });
    }
    if !files.iter().any(|f| f.path == "SKILL.md") {
        return Err(bad("the skill has no SKILL.md"));
    }
    Ok(files)
}

/// Write `files` as `<root>/<name>`, replacing a directory of an earlier
/// install whole (never mixing old and new files).
fn write_skill(
    root: &Path,
    name: &str,
    files: &[LooseFile],
    replace: bool,
) -> Result<Vec<String>, CliError> {
    let target = root.join(name);
    let unpack_err = |e: bundle::UnpackError| match e {
        bundle::UnpackError::Io { .. } | bundle::UnpackError::NoParent(_) => {
            CliError::new(CliCode::OutputFailed, e.to_string())
        }
        bundle::UnpackError::TargetExists(_) => CliError::new(CliCode::Conflict, e.to_string()),
        _ => CliError::new(
            CliCode::InvalidResponse,
            format!("the served skill is refused: {e}"),
        ),
    };
    if !replace {
        return bundle::unpack_files(files, &target, &UnpackLimits::SKILL)
            .map(|u| u.files)
            .map_err(unpack_err);
    }
    let fresh = root.join(format!(".brutor-new-{name}"));
    let _ = std::fs::remove_dir_all(&fresh);
    let unpacked = bundle::unpack_files(files, &fresh, &UnpackLimits::SKILL).map_err(unpack_err)?;
    let old = root.join(format!(".brutor-old-{name}"));
    let _ = std::fs::remove_dir_all(&old);
    let io = |e: std::io::Error| {
        CliError::new(
            CliCode::OutputFailed,
            format!("cannot replace {}: {e}", target.display()),
        )
    };
    if target.exists() {
        std::fs::rename(&target, &old).map_err(io)?;
    }
    if let Err(e) = std::fs::rename(&fresh, &target) {
        let _ = std::fs::rename(&old, &target);
        return Err(io(e));
    }
    let _ = std::fs::remove_dir_all(&old);
    Ok(unpacked.files)
}

/// The skill installed.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct SkillInstall {
    /// The install.
    pub skill: Installed,
    /// `installed`, `updated` (an earlier install replaced) or `unchanged`.
    pub action: String,
}

impl Kind for SkillInstall {
    const KIND: &'static str = "SkillInstall";
    fn table(doc: &Value, t: &mut Table) {
        let s = &doc["skill"];
        t.field(
            "skill",
            format!("{}@{}", cell(&s["name"]), cell(&s["version"])),
        );
        t.field("action", cell(&doc["action"]));
        t.field("directory", cell(&s["dir"]));
        t.field(
            "files",
            s["files"].as_array().map_or(0, Vec::len).to_string(),
        );
    }
}

/// Install (or install again) `name` from `entries` into `root`.
fn install_one(
    ctx: &Context<'_>,
    client: &McpClient<'_>,
    entries: &[Value],
    name: &str,
    root: &Path,
    state: &mut InstalledSkills,
) -> Result<SkillInstall, CliError> {
    let entry = entries
        .iter()
        .find(|e| entry_name(e) == Some(name))
        .ok_or_else(|| {
            CliError::new(
                CliCode::NotFound,
                format!("no skill {name:?} is served to this runtime key for local install"),
            )
            .with_hint("`brutor skills available` lists them")
        })?;
    let uri = entry["uri"]
        .as_str()
        .ok_or_else(|| bad("the skill entry has no uri"))?;
    // The version's own description, as the gateway serves it now (and
    // records as distributed).
    let got = client
        .call("skills/get", json!({"uri": uri}))?
        .map_err(|e| refused("skills/get", e))?;
    let skill = &got["skill"];
    if entry_name(skill) != Some(name) {
        return Err(bad("skills/get answered another skill"));
    }
    let version = skill["_meta"][META_VERSION]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let hash = skill["_meta"][META_CONTENT_HASH]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let dir = root.join(name).display().to_string();
    let previous = state.skills.iter().position(|s| s.dir == dir);
    if let Some(i) = previous
        && state.skills[i].content_hash == hash
        && !hash.is_empty()
        && Path::new(&dir).is_dir()
    {
        return Ok(SkillInstall {
            skill: state.skills[i].clone(),
            action: "unchanged".into(),
        });
    }
    if previous.is_none() && root.join(name).symlink_metadata().is_ok() {
        return Err(CliError::new(
            CliCode::Conflict,
            format!("{dir} exists and was not installed by brutor: it is left as it is"),
        )
        .with_hint("remove it, or install elsewhere with --dir"));
    }
    let files = fetch_files(skill, |u| {
        client
            .call("resources/read", json!({"uri": u}))?
            .map_err(|e| refused("resources/read", e))
    })?;
    let written = write_skill(root, name, &files, previous.is_some())?;
    let sel = ctx.session.selection()?;
    let record = Installed {
        name: name.to_owned(),
        version,
        content_hash: hash,
        dir,
        gateway: sel.gateway.clone().unwrap_or_default(),
        profile: sel.name.clone(),
        files: written,
        source: InstallSource::Gateway,
    };
    state.skills.retain(|s| s.dir != record.dir);
    state.skills.push(record.clone());
    Ok(SkillInstall {
        skill: record,
        action: if previous.is_some() {
            "updated"
        } else {
            "installed"
        }
        .into(),
    })
}

/// `brutor skills install NAME`.
pub fn install(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let name = m
        .get_one::<String>("name")
        .map(String::as_str)
        .unwrap_or_default();
    if !valid_name(name) {
        return Err(CliError::usage(format!(
            "{name:?} is not a skill name: lower-case letters, digits and single hyphens, at most 64"
        ))
        .into());
    }
    let root = skills_root(m, ctx.env)?;
    let state_path = InstalledSkills::path(ctx.env)?;
    let mut state = InstalledSkills::load(&state_path)?;
    let client = skills_server(ctx.session)?;
    let entries = list_entries(&client)?;
    let done = install_one(ctx, &client, &entries, name, &root, &mut state)?;
    state.save(&state_path)?;
    ctx.emit(&done)
}

// ------------------------------------------------------------------ the shipped skill

/// Install the `brutor-cli` skill this binary ships into `root` (as
/// `<root>/brutor-cli`), or report it unchanged; `dry_run` writes nothing
/// and says what would happen. A directory of that name that the CLI did
/// not install is a conflict, left as it is.
pub fn install_shipped(
    root: &Path,
    state: &mut InstalledSkills,
    dry_run: bool,
) -> Result<SkillInstall, CliError> {
    let name = crate::agent_skill::NAME;
    let target = root.join(name);
    let dir = target.display().to_string();
    let hash = crate::agent_skill::digest().to_owned();
    let previous = state.skills.iter().position(|s| s.dir == dir);
    let mut files: Vec<String> = crate::agent_skill::FILES
        .iter()
        .map(|(p, _)| (*p).to_owned())
        .collect();
    files.sort();
    let record = Installed {
        name: name.to_owned(),
        version: crate::agent_skill::version().to_owned(),
        content_hash: hash.clone(),
        dir: dir.clone(),
        gateway: String::new(),
        profile: String::new(),
        files,
        source: InstallSource::Cli,
    };
    if let Some(i) = previous
        && state.skills[i].content_hash == hash
        && target.is_dir()
    {
        return Ok(SkillInstall {
            skill: state.skills[i].clone(),
            action: "unchanged".into(),
        });
    }
    if previous.is_none() && target.symlink_metadata().is_ok() {
        return Err(CliError::new(
            CliCode::Conflict,
            format!("{dir} exists and was not installed by brutor: it is left as it is"),
        )
        .with_hint("remove it, or install elsewhere with --dir"));
    }
    let action = if previous.is_some() {
        "updated"
    } else {
        "installed"
    };
    if !dry_run {
        if !root.is_dir() {
            std::fs::create_dir_all(root).map_err(|e| {
                CliError::new(
                    CliCode::OutputFailed,
                    format!("cannot create {}: {e}", root.display()),
                )
            })?;
        }
        let written = write_skill(
            root,
            name,
            &crate::agent_skill::loose_files(),
            previous.is_some(),
        )?;
        debug_assert_eq!(written, record.files);
        state.skills.retain(|s| s.dir != dir);
        state.skills.push(record.clone());
    }
    Ok(SkillInstall {
        skill: record,
        action: action.into(),
    })
}

impl InstalledSkills {
    /// Remove every install of the skill this CLI ships (`setup --undo
    /// --agent-skill`) whose directory is under one of `roots` (every one
    /// when `roots` is empty): the directories and their records. Returns
    /// what was removed (or, `dry_run`, would be).
    pub fn remove_shipped(
        &mut self,
        roots: &[PathBuf],
        dry_run: bool,
    ) -> Result<Vec<Installed>, CliError> {
        let chosen: Vec<Installed> = self
            .skills
            .iter()
            .filter(|s| s.source == InstallSource::Cli)
            .filter(|s| {
                roots.is_empty()
                    || Path::new(&s.dir)
                        .parent()
                        .is_some_and(|p| roots.iter().any(|r| r == p))
            })
            .cloned()
            .collect();
        if dry_run {
            return Ok(chosen);
        }
        for s in &chosen {
            match std::fs::remove_dir_all(&s.dir) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(CliError::new(
                        CliCode::OutputFailed,
                        format!("cannot remove {}: {e}", s.dir),
                    ));
                }
            }
            self.skills.retain(|r| r.dir != s.dir);
        }
        Ok(chosen)
    }
}

// ------------------------------------------------------------------ update

/// One installed skill after `update`.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct UpdateItem {
    /// Its name.
    pub name: String,
    /// Its directory.
    pub dir: String,
    /// The version before.
    pub from: String,
    /// The version now.
    pub to: Option<String>,
    /// `updated`, `unchanged`, or `not_served` (the gateway no longer serves
    /// it to this key: left as it is).
    pub action: String,
}

/// `brutor skills update`.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct SkillUpdate {
    /// Each installed skill.
    pub skills: Vec<UpdateItem>,
}

impl Kind for SkillUpdate {
    const KIND: &'static str = "SkillUpdate";
    fn table(doc: &Value, t: &mut Table) {
        t.columns(["NAME", "FROM", "TO", "ACTION", "DIRECTORY"]);
        for s in doc["skills"].as_array().into_iter().flatten() {
            t.row([
                cell(&s["name"]),
                cell(&s["from"]),
                cell(&s["to"]),
                cell(&s["action"]),
                cell(&s["dir"]),
            ]);
        }
    }
}

/// `brutor skills update [NAME...]`.
pub fn update(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let only: Vec<String> = m
        .get_many::<String>("name")
        .map(|v| v.cloned().collect())
        .unwrap_or_default();
    let state_path = InstalledSkills::path(ctx.env)?;
    let mut state = InstalledSkills::load(&state_path)?;
    let todo: Vec<Installed> = state
        .skills
        .iter()
        .filter(|s| only.is_empty() || only.contains(&s.name))
        .cloned()
        .collect();
    if let Some(missing) = only.iter().find(|n| !todo.iter().any(|s| &s.name == *n)) {
        return Err(CliError::new(
            CliCode::NotFound,
            format!("{missing:?} was not installed by brutor here"),
        )
        .into());
    }
    let mut items = Vec::new();
    let (shipped, todo): (Vec<Installed>, Vec<Installed>) = todo
        .into_iter()
        .partition(|s| s.source == InstallSource::Cli);
    for s in shipped {
        // The skill this CLI ships: brought to this binary's copy.
        let root = Path::new(&s.dir)
            .parent()
            .map(Path::to_owned)
            .unwrap_or_default();
        let done = install_shipped(&root, &mut state, false)?;
        items.push(UpdateItem {
            name: s.name,
            dir: s.dir,
            from: s.version,
            to: Some(done.skill.version),
            action: if done.action == "unchanged" {
                "unchanged"
            } else {
                "updated"
            }
            .into(),
        });
    }
    if !items.is_empty() {
        state.save(&state_path)?;
    }
    if !todo.is_empty() {
        let client = skills_server(ctx.session)?;
        let entries = list_entries(&client)?;
        for s in todo {
            let served = entries
                .iter()
                .find(|e| entry_name(e) == Some(s.name.as_str()));
            let Some(e) = served else {
                items.push(UpdateItem {
                    name: s.name.clone(),
                    dir: s.dir.clone(),
                    from: s.version.clone(),
                    to: None,
                    action: "not_served".into(),
                });
                continue;
            };
            if e["_meta"][META_CONTENT_HASH].as_str() == Some(s.content_hash.as_str())
                && Path::new(&s.dir).is_dir()
            {
                items.push(UpdateItem {
                    name: s.name.clone(),
                    dir: s.dir.clone(),
                    from: s.version.clone(),
                    to: Some(s.version.clone()),
                    action: "unchanged".into(),
                });
                continue;
            }
            let root = Path::new(&s.dir)
                .parent()
                .map(Path::to_owned)
                .unwrap_or_default();
            // Not "unchanged": the served content differs, so it is fetched again.
            if let Some(r) = state.skills.iter_mut().find(|r| r.dir == s.dir) {
                r.content_hash.clear();
            }
            let done = install_one(ctx, &client, &entries, &s.name, &root, &mut state)?;
            items.push(UpdateItem {
                name: s.name,
                dir: s.dir,
                from: s.version,
                to: Some(done.skill.version),
                action: "updated".into(),
            });
        }
        state.save(&state_path)?;
    }
    ctx.emit(&SkillUpdate { skills: items })
}

// ------------------------------------------------------------------ uninstall

/// A removed install.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct SkillUninstall {
    /// What was removed.
    pub skill: Installed,
}

impl Kind for SkillUninstall {
    const KIND: &'static str = "SkillUninstall";
    fn table(doc: &Value, t: &mut Table) {
        t.field("removed", cell(&doc["skill"]["dir"]));
    }
}

/// `brutor skills uninstall NAME`.
pub fn uninstall(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let name = m
        .get_one::<String>("name")
        .map(String::as_str)
        .unwrap_or_default();
    let root = skills_root(m, ctx.env)?;
    let dir = root.join(name).display().to_string();
    let state_path = InstalledSkills::path(ctx.env)?;
    let mut state = InstalledSkills::load(&state_path)?;
    let Some(i) = state
        .skills
        .iter()
        .position(|s| s.dir == dir && s.name == name)
    else {
        return Err(CliError::new(
            CliCode::NotFound,
            format!("{dir} was not installed by brutor"),
        )
        .into());
    };
    let record = state.skills.remove(i);
    match std::fs::remove_dir_all(&record.dir) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(CliError::new(
                CliCode::OutputFailed,
                format!("cannot remove {}: {e}", record.dir),
            )
            .into());
        }
    }
    state.save(&state_path)?;
    ctx.emit(&SkillUninstall { skill: record })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_one_safe_segment() {
        for ok in ["pdf-tools", "a", "x1-y2"] {
            assert!(valid_name(ok), "{ok}");
        }
        for bad in [
            "",
            "..",
            "../x",
            "A",
            "a--b",
            "-a",
            "a-",
            "a/b",
            "a b",
            &"a".repeat(65),
        ] {
            assert!(!valid_name(bad), "{bad}");
        }
    }

    #[test]
    fn segments_are_percent_decoded() {
        assert_eq!(decode_segment("a%20b").as_deref(), Some("a b"));
        assert_eq!(decode_segment("%2e%2e").as_deref(), Some(".."));
        assert_eq!(decode_segment("%zz"), None);
        assert_eq!(decode_segment("%f0"), None);
    }

    #[test]
    fn the_prefix_is_the_skill_md_directory() {
        assert_eq!(uri_prefix("skill://a/1/a/SKILL.md"), Some("skill://a/1/a/"));
        assert_eq!(uri_prefix("file:///SKILL.md"), None);
        assert_eq!(uri_prefix("skill://a/1/a/x.md"), None);
    }
}
