// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! `brutor skills`, the administrator's side: author a skill (`init`),
//! check it (`validate`: the safe-archive checks here, then the server's
//! conformance dry run), bring it in (`import`) and out (`export`), and
//! run its lifecycle: `publish`, `versions`, `activate`, `pin`, `scan`,
//! `scans`, `distribution`. The developer's side (`available`, `install`,
//! `update`, `uninstall`, over the runtime key) is `skills_local`, and
//! `check` is `skills_check`.
//!
//! A version is named `NAME@VERSION`, as `brutor.skill.yaml` writes it; the
//! CLI finds its id through `GET /v1/admin/skill-versions/{name}`. Every rule
//! about versions, content hashes, admission and distribution is the
//! server's: the CLI shows what it decided.

use std::path::Path;
use std::time::{Duration, Instant};

use brutor_api::Multipart;
use brutor_api::control_plane::{operations as ops, types};
use clap::{Arg, ArgAction, ArgMatches};
use serde::Serialize;
use serde_json::{Map, Value};

use super::files::{self, members, sha256_hex, to_value};
use super::paging::{self, Page};
use crate::error::{CliCode, CliError};
use crate::exit::Exit;
use crate::output::kinds::{Kind, KindEntry, List, ListItem};
use crate::output::table::{Table, cell};
use crate::registry::{CommandError, CommandGroup, CommandOutput, Context, OutputVariant};
use crate::server_document;
use crate::skill_archive::{self, ArchiveLimits, LocalRefusal};

/// The SKILL.md `skills init` writes.
pub const TEMPLATE_SKILL_MD: &str = include_str!("skill_template/SKILL.md");
/// The `brutor.skill.yaml` `skills init` writes.
pub const TEMPLATE_SIDECAR: &str = include_str!("skill_template/brutor.skill.yaml");
/// The description `skills init` writes when none is given.
pub const DEFAULT_DESCRIPTION: &str =
    "Describe what this skill does and when an agent should use it.";
/// The first version of a skill (the server's default too).
pub const DEFAULT_VERSION: &str = "1.0.0";

/// What an exported skill zip holds (`ExportedFile.content`).
pub const SKILL_ZIP_CONTENT: &str = "ai.brutor/agent-skill-zip";

/// How often `scan --wait` asks again.
const POLL: Duration = Duration::from_secs(2);

/// The exit codes of a command that reads or writes a skill version
/// (`validate`'s 7 and `import`'s 6 and 7 are verdicts: the report on stdout).
const SERVER: &[Exit] = Exit::SERVER;
/// `scan`: pending is exit 10.
const SCAN: &[Exit] = &[
    Exit::NotAuthenticated,
    Exit::PermissionDenied,
    Exit::NotFound,
    Exit::Conflict,
    Exit::Refused,
    Exit::Pending,
    Exit::Unavailable,
    Exit::NotAvailable,
];

/// The kinds of this module.
pub fn kinds() -> Vec<KindEntry> {
    vec![
        KindEntry::cli::<SkillScaffold>(
            "A skill directory `brutor skills init` wrote: its path and files",
        ),
        KindEntry::cli::<SkillConformance>(
            "The server's conformance dry run of skill zips, with what was sent (`brutor skills validate`)",
        ),
        KindEntry::cli::<SkillImport>(
            "The server's import of skill zips: each skill imported, refused or skipped, with what was sent (`brutor skills import`)",
        ),
        KindEntry::cli::<AgentSkill>(
            "One Agent Skill version, as the server sent it (`brutor skills publish`)",
        ),
        KindEntry::cli::<List<SkillItem>>(
            "A page of Agent Skill versions (`brutor skills versions` without a name)",
        ),
        KindEntry::cli::<SkillVersions>(
            "Every version of a skill name, its active version and its group pins (`brutor skills versions NAME`)",
        ),
        KindEntry::cli::<SkillSelection>(
            "The active version of a skill name after a change (`brutor skills activate`)",
        ),
        KindEntry::cli::<SkillPin>(
            "A group's pin on a skill name after a change (`brutor skills pin`)",
        ),
        KindEntry::cli::<SkillScan>(
            "Queued scans of a skill version and its admission decision (`brutor skills scan`)",
        ),
        KindEntry::cli::<List<ScanItem>>(
            "A page of a skill version's scan evidence (`brutor skills scans`)",
        ),
        KindEntry::cli::<SkillDistribution>(
            "A skill version's standard distribution: the switch, admission's clearance, and why not (`brutor skills distribution`)",
        ),
    ]
}

/// The group of this module.
pub fn groups() -> Vec<CommandGroup> {
    vec![
        CommandGroup::community(
            "skills",
            "Agent Skills: author, validate, import, export, publish, and choose the version callers get",
            command,
            run,
        )
        .with_output_variants(&[OutputVariant {
            path: "versions",
            kind: "AgentSkillList",
            when: "Without NAME (a page of every skill's versions)",
        }])
        .with_outputs(&[
            CommandOutput {
                path: "init",
                kind: "SkillScaffold",
                exit_codes: &[],
            },
            CommandOutput {
                path: "validate",
                kind: "SkillConformance",
                exit_codes: SERVER,
            },
            CommandOutput {
                path: "import",
                kind: "SkillImport",
                exit_codes: SERVER,
            },
            CommandOutput {
                path: "export",
                kind: "ExportedFile",
                exit_codes: SERVER,
            },
            CommandOutput {
                path: "publish",
                kind: "AgentSkill",
                exit_codes: SERVER,
            },
            CommandOutput {
                path: "versions",
                kind: "SkillVersions",
                exit_codes: SERVER,
            },
            CommandOutput {
                path: "activate",
                kind: "SkillSelection",
                exit_codes: SERVER,
            },
            CommandOutput {
                path: "pin",
                kind: "SkillPin",
                exit_codes: SERVER,
            },
            CommandOutput {
                path: "scan",
                kind: "SkillScan",
                exit_codes: SCAN,
            },
            CommandOutput {
                path: "scans",
                kind: "SkillScanList",
                exit_codes: SERVER,
            },
            CommandOutput {
                path: "distribution",
                kind: "SkillDistribution",
                exit_codes: SERVER,
            },
            CommandOutput {
                path: "available",
                kind: "AvailableSkillList",
                exit_codes: super::skills_local::RUNTIME,
            },
            CommandOutput {
                path: "check",
                kind: "SkillCheck",
                exit_codes: super::skills_check::CHECK,
            },
            CommandOutput {
                path: "install",
                kind: "SkillInstall",
                exit_codes: super::skills_local::RUNTIME,
            },
            CommandOutput {
                path: "update",
                kind: "SkillUpdate",
                exit_codes: super::skills_local::RUNTIME,
            },
            CommandOutput {
                path: "uninstall",
                kind: "SkillUninstall",
                exit_codes: super::skills_local::LOCAL,
            },
        ]),
    ]
}

fn version_arg(help: &'static str) -> Arg {
    Arg::new("version")
        .value_name("NAME@VERSION")
        .required(true)
        .help(help)
}

fn sources_arg(help: &'static str) -> Arg {
    Arg::new("paths")
        .value_name("DIR|ZIP")
        .required(true)
        .num_args(1..)
        .help(help)
}

fn command() -> clap::Command {
    clap::Command::new("skills")
        .subcommand_required(true)
        .subcommand(
            clap::Command::new("init")
                .about("Write a new skill directory: a SKILL.md with the specification's fields and a brutor.skill.yaml")
                .arg(Arg::new("name").value_name("NAME").required(true).help("The skill's name, which is also its directory's (lower-case letters, digits and hyphens)"))
                .arg(Arg::new("dir").long("dir").value_name("DIR").help("Create it in DIR (default: the current directory)"))
                .arg(Arg::new("description").long("description").value_name("TEXT").help("What the skill does and when to use it, one line (default: a placeholder to replace)"))
                .arg(Arg::new("skill-version").long("skill-version").value_name("X.Y.Z").default_value(DEFAULT_VERSION).help("The first version")),
        )
        .subcommand(
            clap::Command::new("validate")
                .about("Check skills against the Agent Skills format: the safe-archive checks here, then the server's dry run (nothing is stored)")
                .arg(sources_arg("Skill directories (packed as the import packs them) or zips")),
        )
        .subcommand(
            clap::Command::new("import")
                .about("Import skills as new draft versions (not enabled, in no group, until published)")
                .arg(sources_arg("Skill directories (packed) or zips; a zip may hold one skill per top-level folder")),
        )
        .subcommand(
            clap::Command::new("export")
                .about("Write a version as a portable zip: SKILL.md, its files, and brutor.skill.yaml with its bundle digest")
                .arg(Arg::new("version").value_name("NAME[@VERSION]").required(true).help("The version (default: the active version, else the highest)"))
                .arg(Arg::new("output-file").short('o').long("output-file").value_name("FILE").help("Write the zip to FILE (default: NAME-VERSION.zip; `-`: stdout, the zip alone)")),
        )
        .subcommand(
            clap::Command::new("publish")
                .about("Publish a version through admission (a draft is validated in the same step); its content is then fixed")
                .arg(version_arg("The version to publish")),
        )
        .subcommand(paging::args(
            clap::Command::new("versions")
                .about("Every version of a skill name, its active version and its pins; without a name, every skill version")
                .arg(Arg::new("name").value_name("NAME").help("The skill name"))
                .arg(Arg::new("status").long("status").value_name("STATUS").help("Without a name: only versions of this status (draft, validated, published, deprecated, archived, revoked)")),
        ))
        .subcommand(
            clap::Command::new("activate")
                .about("Select the version the tenant's groups reach by this name (an older one is a rollback), or clear the selection")
                .arg(Arg::new("version").value_name("NAME@VERSION").required(true).help("The published version; with --clear, the name alone"))
                .arg(Arg::new("reason").long("reason").value_name("TEXT").conflicts_with("clear").help("Why, recorded with the selection"))
                .arg(Arg::new("clear").long("clear").action(ArgAction::SetTrue).help("Clear the selection: groups reach the highest published version assigned to them")),
        )
        .subcommand(
            clap::Command::new("pin")
                .about("Pin a group to a version of a name (it must be published and assigned to the group), or remove the pin")
                .arg(Arg::new("version").value_name("NAME@VERSION").required(true).help("The version; with --remove, the name alone"))
                .arg(Arg::new("group").long("group").value_name("GROUP").required(true).help("The resource group's id"))
                .arg(Arg::new("remove").long("remove").action(ArgAction::SetTrue).help("Remove the group's pin on the name")),
        )
        .subcommand(
            clap::Command::new("scan")
                .about("Queue a scan of a version's exact content by each scanner (exit 10 while any is pending)")
                .arg(version_arg("The version to scan (not a draft)"))
                .arg(Arg::new("scanner").long("scanner").value_name("ID").action(ArgAction::Append).help("Only this scanner (repeatable; default: every one)"))
                .arg(Arg::new("wait").long("wait").action(ArgAction::SetTrue).help("Wait until no scan is queued or running"))
                .arg(Arg::new("wait-timeout").long("wait-timeout").value_name("SECONDS").requires("wait").value_parser(clap::value_parser!(u64)).default_value("600").help("With --wait: give up after SECONDS (exit 10)")),
        )
        .subcommand(paging::args(
            clap::Command::new("scans")
                .about("A version's scan evidence, newest first: scanner, status, highest severity, findings")
                .arg(version_arg("The version"))
                .arg(Arg::new("current").long("current").action(ArgAction::SetTrue).help("Only scans of the version's current content hash")),
        ))
        .subcommand(
            clap::Command::new("distribution")
                .about("Show, or switch on or off, a version's standard distribution to the callers who may use it")
                .arg(version_arg("The version"))
                .arg(Arg::new("switch").value_name("on|off").value_parser(["on", "off"]).help("Switch it (default: show it)")),
        )
        .subcommand(super::skills_local::available_command())
        .subcommand(super::skills_check::command())
        .subcommand(super::skills_local::install_command())
        .subcommand(super::skills_local::update_command())
        .subcommand(super::skills_local::uninstall_command())
}

fn run(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    match m.subcommand() {
        Some(("init", m)) => init(m, ctx),
        Some(("validate", m)) => validate(m, ctx),
        Some(("import", m)) => import(m, ctx),
        Some(("export", m)) => export(m, ctx),
        Some(("publish", m)) => publish(m, ctx),
        Some(("versions", m)) => versions(m, ctx),
        Some(("activate", m)) => activate(m, ctx),
        Some(("pin", m)) => pin(m, ctx),
        Some(("scan", m)) => scan(m, ctx),
        Some(("scans", m)) => scans(m, ctx),
        Some(("distribution", m)) => distribution(m, ctx),
        Some(("available", m)) => super::skills_local::available(m, ctx),
        Some(("check", m)) => super::skills_check::check(m, ctx),
        Some(("install", m)) => super::skills_local::install(m, ctx),
        Some(("update", m)) => super::skills_local::update(m, ctx),
        Some(("uninstall", m)) => super::skills_local::uninstall(m, ctx),
        _ => Err(CliError::usage("brutor skills: name a command (`--help`)").into()),
    }
}

fn arg<'a>(m: &'a ArgMatches, name: &str) -> Option<&'a str> {
    m.get_one::<String>(name).map(String::as_str)
}

// ------------------------------------------------------------------ names

/// `NAME@VERSION`, `NAME` alone when `version` may be absent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionRef {
    /// The skill name.
    pub name: String,
    /// The version, when given.
    pub version: Option<String>,
}

impl VersionRef {
    /// Parse `NAME[@VERSION]`.
    pub fn parse(text: &str) -> Result<VersionRef, CliError> {
        let (name, version) = match text.rsplit_once('@') {
            Some((n, v)) => (n, Some(v)),
            None => (text, None),
        };
        if name.is_empty() || version.is_some_and(str::is_empty) {
            return Err(CliError::usage(format!(
                "{text:?} is not a skill version: write NAME@VERSION, as `my-skill@1.2.0`"
            )));
        }
        Ok(VersionRef {
            name: name.to_owned(),
            version: version.map(str::to_owned),
        })
    }

    fn required(text: &str) -> Result<(String, String), CliError> {
        let r = Self::parse(text)?;
        let v = r.version.ok_or_else(|| {
            CliError::usage(format!(
                "{text:?} names no version: write {text}@VERSION (`brutor skills versions {text}` lists them)"
            ))
        })?;
        Ok((r.name, v))
    }
}

fn read_versions(ctx: &Context<'_>, name: &str) -> Result<types::VersionsResponse, CliError> {
    let client = ctx.session.admin()?;
    ctx.session.run(client.get_skill_versions_name(name))
}

/// The id of `name@version`, or with no version the active one, else the
/// highest (the server lists them highest first).
fn resolve(
    ctx: &Context<'_>,
    name: &str,
    version: Option<&str>,
) -> Result<(String, String), CliError> {
    let v = read_versions(ctx, name)?;
    let pick = |row: &Value| {
        Some((
            row.get("skill_id")?.as_str()?.to_owned(),
            row.get("version")?.as_str()?.to_owned(),
        ))
    };
    let found = match version {
        Some(want) => v
            .versions
            .iter()
            .find(|row| row.get("version").and_then(Value::as_str) == Some(want))
            .and_then(pick),
        None => v
            .active
            .as_ref()
            .and_then(|a| {
                Some((
                    a.get("skill_id")?.as_str()?.to_owned(),
                    a.get("version")?.as_str()?.to_owned(),
                ))
            })
            .or_else(|| v.versions.first().and_then(pick)),
    };
    found.ok_or_else(|| {
        let known: Vec<&str> = v
            .versions
            .iter()
            .filter_map(|r| r.get("version").and_then(Value::as_str))
            .collect();
        CliError::new(
            CliCode::NotFound,
            format!(
                "{name} has no version {}",
                version.unwrap_or("the server answered with")
            ),
        )
        .with_detail("name", name)
        .with_detail("versions", known.join(", "))
        .with_hint(format!("`brutor skills versions {name}` lists them"))
    })
}

fn skill_id(ctx: &Context<'_>, m: &ArgMatches) -> Result<(String, String, String), CliError> {
    let (name, version) = VersionRef::required(arg(m, "version").unwrap_or_default())?;
    let (id, version) = resolve(ctx, &name, Some(&version))?;
    Ok((name, version, id))
}

// ------------------------------------------------------------------ init

/// A skill directory `skills init` wrote.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct SkillScaffold {
    /// The directory written.
    pub path: String,
    /// The skill's name.
    pub name: String,
    /// Its first version.
    pub version: String,
    /// The files written, relative to the directory.
    pub files: Vec<String>,
}

impl Kind for SkillScaffold {
    const KIND: &'static str = "SkillScaffold";
    fn table(doc: &Value, t: &mut Table) {
        t.field("created", cell(&doc["path"]));
        t.field(
            "skill",
            format!("{}@{}", cell(&doc["name"]), cell(&doc["version"])),
        );
        for f in doc["files"].as_array().into_iter().flatten() {
            t.line(format!("  {}", cell(f)));
        }
        t.line(format!(
            "next: edit SKILL.md, then `brutor skills validate {}`",
            cell(&doc["path"])
        ));
    }
}

/// `text` as a YAML double-quoted scalar's content: `\` and `"` escaped;
/// one line, no control character.
fn quoted(what: &str, text: &str) -> Result<String, CliError> {
    if text.chars().any(char::is_control) {
        return Err(CliError::usage(format!(
            "the {what} is one line without control characters"
        )));
    }
    Ok(text.replace('\\', "\\\\").replace('"', "\\\""))
}

/// The SKILL.md and `brutor.skill.yaml` of a new skill.
pub fn scaffold(
    name: &str,
    description: &str,
    version: &str,
) -> Result<[(&'static str, String); 2], CliError> {
    let name_q = quoted("name", name)?;
    let skill_md = TEMPLATE_SKILL_MD
        .replace("{{description}}", &quoted("description", description)?)
        .replace("\"{{name}}\"", &format!("\"{name_q}\""))
        .replace("{{name}}", name);
    let sidecar = TEMPLATE_SIDECAR.replace("{{version}}", &quoted("version", version)?);
    Ok([
        (skill_archive::SKILL_MD, skill_md),
        (skill_archive::SIDECAR, sidecar),
    ])
}

fn init(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let name = arg(m, "name").unwrap_or_default();
    // A directory name, safe on every system; the specification's naming
    // rules are the server's (`brutor skills validate`).
    if name.is_empty()
        || name.contains(['/', '\\', ':'])
        || name.starts_with('.')
        || crate::bundle::check_path(name, &crate::bundle::UnpackLimits::SKILL).is_err()
    {
        return Err(CliError::usage(format!(
            "{name:?} cannot be a skill directory's name: use lower-case letters, digits and hyphens"
        ))
        .into());
    }
    let parent = arg(m, "dir").unwrap_or(".");
    let target = Path::new(parent).join(name);
    let version = arg(m, "skill-version").unwrap_or(DEFAULT_VERSION);
    let description = arg(m, "description").unwrap_or(DEFAULT_DESCRIPTION);
    let files = scaffold(name, description, version)?;
    let fail = |e: std::io::Error| {
        CliError::new(
            CliCode::OutputFailed,
            format!("cannot create {}: {e}", target.display()),
        )
    };
    std::fs::create_dir_all(parent).map_err(fail)?;
    // Never into an existing directory: `create_dir` refuses one.
    std::fs::create_dir(&target).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            CliError::usage(format!(
                "{} already exists: `skills init` writes a new directory only",
                target.display()
            ))
        } else {
            fail(e)
        }
    })?;
    for (file, text) in &files {
        files::write_atomically(&target.join(file), text.as_bytes())?;
    }
    ctx.emit(&SkillScaffold {
        path: target.display().to_string(),
        name: name.to_owned(),
        version: version.to_owned(),
        files: files.iter().map(|(f, _)| (*f).to_owned()).collect(),
    })
}

// ------------------------------------------------------------------ sources

/// One directory or zip as it was sent.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct SkillSource {
    /// The path given.
    pub path: String,
    /// `directory` (packed by the CLI) or `zip` (sent as it is).
    pub kind: String,
    /// The zip's file name as sent (the server names a root skill after it).
    pub zip_filename: String,
    /// The zip's size in bytes.
    pub bytes: u64,
    /// The SHA-256 of the zip sent, hex.
    pub sha256: String,
    /// The skill folders the safe-archive checks found (`""`: a root SKILL.md).
    pub skills: Vec<String>,
}

struct Prepared {
    source: SkillSource,
    bytes: Vec<u8>,
}

fn local_refusal(path: &str, r: LocalRefusal) -> CliError {
    let mut e = CliError::new(CliCode::InvalidFile, format!("{path}: {}", r.message))
        .with_detail("path", path)
        .with_detail("rule", r.rule);
    if let Some(entry) = r.path {
        e = e.with_detail("entry", entry);
    }
    e.with_hint(
        "checked here before anything is sent: the product's archive limits and safety rules",
    )
}

/// Read, pack and check every path; nothing is sent until all pass.
fn prepare(paths: &[String]) -> Result<Vec<Prepared>, CliError> {
    let limits = ArchiveLimits::PRODUCT;
    let mut out = Vec::with_capacity(paths.len());
    for p in paths {
        let path = Path::new(p);
        let meta = std::fs::metadata(path).map_err(|e| {
            CliError::new(CliCode::InvalidFile, format!("cannot read {p}: {e}"))
                .with_detail("path", p.as_str())
        })?;
        let (kind, filename, bytes) = if meta.is_dir() {
            let packed = skill_archive::pack_dir(path, &limits).map_err(|r| local_refusal(p, r))?;
            ("directory", packed.filename, packed.bytes)
        } else {
            if meta.len() > limits.archive_bytes {
                return Err(local_refusal(
                    p,
                    LocalRefusal {
                        rule: "archive.too_large",
                        message: format!(
                            "the zip is {} bytes, more than the archive limit of {}",
                            meta.len(),
                            limits.archive_bytes
                        ),
                        path: None,
                    },
                ));
            }
            let bytes = std::fs::read(path).map_err(|e| {
                CliError::new(CliCode::InvalidFile, format!("cannot read {p}: {e}"))
                    .with_detail("path", p.as_str())
            })?;
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("skill.zip")
                .to_owned();
            ("zip", name, bytes)
        };
        let checked = skill_archive::check_zip(&bytes, &limits).map_err(|r| local_refusal(p, r))?;
        out.push(Prepared {
            source: SkillSource {
                path: p.clone(),
                kind: kind.to_owned(),
                zip_filename: filename,
                bytes: bytes.len() as u64,
                sha256: sha256_hex(&bytes),
                skills: checked.skills,
            },
            bytes,
        });
    }
    Ok(out)
}

fn multipart(prepared: Vec<Prepared>) -> (Multipart, Vec<SkillSource>) {
    let mut body = Multipart::new();
    let mut sources = Vec::with_capacity(prepared.len());
    for p in prepared {
        body = body.file(
            "files",
            p.source.zip_filename.clone(),
            "application/zip",
            p.bytes,
        );
        sources.push(p.source);
    }
    (body, sources)
}

fn paths(m: &ArgMatches) -> Vec<String> {
    m.get_many::<String>("paths")
        .into_iter()
        .flatten()
        .cloned()
        .collect()
}

fn diagnostic_line(indent: &str, d: &Value) -> String {
    let mut at = String::new();
    if let Some(p) = d["path"].as_str() {
        at.push_str(&format!(" {p}"));
    }
    if let Some(f) = d["field"].as_str() {
        at.push_str(&format!(" ({f})"));
    }
    format!(
        "{indent}{} [{}]{at}: {}",
        cell(&d["rule"]),
        cell(&d["source"]),
        cell(&d["message"])
    )
}

// ------------------------------------------------------------------ validate

/// The server's conformance dry run, with what was sent.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct SkillConformance {
    /// The report's members, as the server sent them (`conforms`,
    /// `archives`, `upstream`).
    #[serde(flatten)]
    pub members: Map<String, Value>,
    /// Derived: each directory or zip as it was sent, in order.
    pub sources: Vec<SkillSource>,
}

impl Kind for SkillConformance {
    const KIND: &'static str = "SkillConformance";
    fn table(doc: &Value, t: &mut Table) {
        t.field("conforms", cell(&doc["conforms"]));
        t.field(
            "specification",
            format!(
                "{} at {}",
                cell(&doc["upstream"]["repository"]),
                cell(&doc["upstream"]["revision"])
            ),
        );
        for a in doc["archives"].as_array().into_iter().flatten() {
            t.line(format!(
                "{}: {}",
                cell(&a["zip_filename"]),
                if a["conforms"] == Value::Bool(true) {
                    "conforms"
                } else {
                    "does not conform"
                }
            ));
            for d in a["diagnostics"].as_array().into_iter().flatten() {
                t.line(diagnostic_line("  ", d));
            }
            for s in a["skills"].as_array().into_iter().flatten() {
                let version = s["version"]
                    .as_str()
                    .map(|v| format!("@{v}"))
                    .unwrap_or_default();
                t.line(format!(
                    "  {}{version}: {}",
                    cell(&s["name"]),
                    if s["conforms"] == Value::Bool(true) {
                        "conforms"
                    } else {
                        "does not conform"
                    }
                ));
                for d in s["diagnostics"].as_array().into_iter().flatten() {
                    t.line(diagnostic_line("    ", d));
                }
            }
        }
    }
}

fn validate(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let (body, sources) = multipart(prepare(&paths(m))?);
    let client = ctx.session.admin()?;
    let report = ctx
        .session
        .run(client.post_agent_skills_conformance(body))?;
    let conforms = report.conforms;
    ctx.emit(&SkillConformance {
        members: members(to_value(&report)?, "conformance report")?,
        sources,
    })?;
    if conforms {
        Ok(())
    } else {
        Err(CommandError::verdict(Exit::Refused))
    }
}

// ------------------------------------------------------------------ import

/// The server's import, with what was sent.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct SkillImport {
    /// The answer's members, as the server sent them (`results`,
    /// `archives`, the counts, `limits`).
    #[serde(flatten)]
    pub members: Map<String, Value>,
    /// Derived: each directory or zip as it was sent, in order.
    pub sources: Vec<SkillSource>,
}

impl Kind for SkillImport {
    const KIND: &'static str = "SkillImport";
    fn table(doc: &Value, t: &mut Table) {
        t.field("result", cell(&doc["message"]));
        t.columns(["zip", "skill", "status", "reason", "id"]);
        for r in doc["results"].as_array().into_iter().flatten() {
            t.row([
                cell(&r["zip_filename"]),
                cell(&r["skill_name"]),
                cell(&r["status"]),
                cell(&r["reason"]),
                cell(&r["skill_id"]),
            ]);
        }
        for r in doc["results"].as_array().into_iter().flatten() {
            if let Some(e) = r["error"].as_str() {
                t.line(format!("{}: {e}", cell(&r["skill_name"])));
            }
            for d in r["diagnostics"].as_array().into_iter().flatten() {
                t.line(diagnostic_line("  ", d));
            }
        }
        for a in doc["archives"].as_array().into_iter().flatten() {
            if let Some(e) = a["error"].as_str() {
                t.line(format!("{}: {e}", cell(&a["zip_filename"])));
            }
            let unassigned = a["unassigned_files"].as_array().map_or(0, Vec::len);
            if unassigned > 0 {
                t.line(format!(
                    "{}: {unassigned} file(s) in no skill folder, not imported",
                    cell(&a["zip_filename"])
                ));
            }
        }
        t.line("imported versions are drafts: not enabled and in no group until published");
    }
}

fn import(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let (body, sources) = multipart(prepare(&paths(m))?);
    let client = ctx.session.admin()?;
    let answer = ctx.session.run(client.post_agent_skills_import(body))?;
    let (refused, skipped) = (answer.refused_count, answer.skipped_count);
    ctx.emit(&SkillImport {
        members: members(to_value(&answer)?, "import result")?,
        sources,
    })?;
    if refused > 0 {
        Err(CommandError::verdict(Exit::Refused))
    } else if skipped > 0 {
        Err(CommandError::verdict(Exit::Conflict))
    } else {
        Ok(())
    }
}

// ------------------------------------------------------------------ export

fn export(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let r = VersionRef::parse(arg(m, "version").unwrap_or_default())?;
    let (id, version) = resolve(ctx, &r.name, r.version.as_deref())?;
    let client = ctx.session.admin()?;
    let zip = ctx
        .session
        .run(client.post_agent_skills_skill_id_export(&id))?;
    if !zip.data.starts_with(b"PK") {
        return Err(CliError::new(
            CliCode::InvalidResponse,
            "the server's answer is not a zip archive",
        )
        .into());
    }
    let mut facts = Map::new();
    facts.insert("skill_id".into(), Value::String(id));
    facts.insert("name".into(), Value::String(r.name.clone()));
    facts.insert("version".into(), Value::String(version.clone()));
    for (fact, header) in [
        ("bundle_digest", "x-brutor-bundle-digest"),
        ("content_hash", "x-brutor-content-hash"),
    ] {
        if let Some(v) = zip.header(header) {
            facts.insert(fact.into(), Value::String(v.to_owned()));
        }
    }
    let default = format!("{}-{version}.zip", r.name);
    let target = arg(m, "output-file").unwrap_or(&default).to_owned();
    files::export_bytes(ctx, &target, SKILL_ZIP_CONTENT, &zip.data, facts)
}

// ------------------------------------------------------------------ publish

server_document!(
    /// One Agent Skill version, as the server sent it.
    AgentSkill,
    "AgentSkill",
    |doc, t| {
        let s = &doc["skill"];
        t.field(
            "skill",
            format!("{}@{}", cell(&s["name"]), cell(&s["version"])),
        );
        t.field("id", cell(&s["id"]));
        t.field("status", cell(&s["status"]));
        t.field("enabled", cell(&s["enabled"]));
        t.field("content hash", cell(&s["content_hash"]));
        t.field("published", cell(&s["published_at"]));
    }
);

fn publish(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let (name, version, id) = skill_id(ctx, m)?;
    let client = ctx.session.admin()?;
    let answer = ctx
        .session
        .run(client.post_agent_skills_skill_id_publish(&id))
        .map_err(|e| {
            if e.code == "admission_refused" {
                e.with_hint(format!(
                    "`brutor skills scan {name}@{version} --wait` scans this content; `details.admission` lists each requirement"
                ))
            } else {
                e
            }
        })?;
    ctx.emit(&AgentSkill {
        members: members(to_value(&answer)?, "skill")?,
    })
}

// ------------------------------------------------------------------ versions

/// A skill version in a list, as the server sent it.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct SkillItem {
    /// The version's members, as the server sent them.
    #[serde(flatten)]
    pub members: Map<String, Value>,
}

impl ListItem for SkillItem {
    const LIST_KIND: &'static str = "AgentSkillList";
    const COLUMNS: &'static [(&'static str, &'static str)] = &[
        ("NAME", "name"),
        ("VERSION", "version"),
        ("STATUS", "status"),
        ("ENABLED", "enabled"),
        ("ID", "id"),
    ];
}

server_document!(
    /// Every version of a skill name, its active version and its pins.
    SkillVersions,
    "SkillVersions",
    |doc, t| {
        t.field("name", cell(&doc["name"]));
        let active = &doc["active"];
        t.field(
            "active",
            if active.is_null() {
                "none (groups reach the highest published version assigned to them)".to_owned()
            } else {
                format!(
                    "{} ({})",
                    cell(&active["version"]),
                    cell(&active["skill_id"])
                )
            },
        );
        t.columns(["version", "status", "enabled", "id", "published", "groups"]);
        for v in doc["versions"].as_array().into_iter().flatten() {
            let groups = v["assignments"].as_array().map_or(0, Vec::len);
            t.row([
                cell(&v["version"]),
                cell(&v["status"]),
                cell(&v["enabled"]),
                cell(&v["skill_id"]),
                cell(&v["published_at"]),
                groups.to_string(),
            ]);
        }
        for p in doc["pins"].as_array().into_iter().flatten() {
            let servable = if p["servable"] == Value::Bool(false) {
                " (not servable: the name is unavailable to the group)"
            } else {
                ""
            };
            t.line(format!(
                "pin: group {} -> {}{servable}",
                cell(&p["group_id"]),
                cell(&p["version"])
            ));
        }
    }
);

fn versions(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    if let Some(name) = arg(m, "name") {
        let v = read_versions(ctx, name)?;
        return ctx.emit(&SkillVersions {
            members: members(to_value(&v)?, "versions")?,
        });
    }
    let status = arg(m, "status").map(str::to_owned);
    let op = &ops::GET_AGENT_SKILLS;
    // Read as the server wrote it: the page's skills are in its order
    // (newest first), which a map keyed by id would lose.
    let list: List<SkillItem> = paging::collect(
        m,
        |offset, limit| {
            let query = types::GetAgentSkillsQuery {
                category: None,
                enabled: None,
                include_content: None,
                include_groups: None,
                limit: Some(limit),
                offset: Some(offset),
                status: status.clone(),
            };
            let page = paging::document(
                ctx,
                op,
                "/v1/admin/agent-skills".into(),
                &query,
                None::<&()>,
            )?;
            let items = page["skills"]
                .as_object()
                .ok_or_else(|| {
                    CliError::new(
                        CliCode::InvalidResponse,
                        "the server's skill list has no `skills`",
                    )
                })?
                .values()
                .map(|s| {
                    Ok(SkillItem {
                        members: members(s.clone(), "skill")?,
                    })
                })
                .collect::<Result<_, CliError>>()?;
            Ok(Page {
                items,
                offset: page["offset"].as_i64().unwrap_or(offset),
                total: page["total"].as_i64().unwrap_or(0),
            })
        },
        op,
    )?;
    ctx.emit(&list)
}

// ------------------------------------------------------------------ activate, pin

server_document!(
    /// The active version of a skill name, after a change.
    SkillSelection,
    "SkillSelection",
    |doc, t| {
        t.field("name", cell(&doc["name"]));
        let active = &doc["active"];
        t.field(
            "active",
            if active.is_null() {
                "none".to_owned()
            } else {
                format!(
                    "{} ({})",
                    cell(&active["version"]),
                    cell(&active["skill_id"])
                )
            },
        );
        t.field("previous", cell(&doc["previous_skill_id"]));
    }
);

fn activate(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let text = arg(m, "version").unwrap_or_default();
    let client = ctx.session.admin()?;
    let answer = if m.get_flag("clear") {
        let r = VersionRef::parse(text)?;
        if r.version.is_some() {
            return Err(CliError::usage("--clear takes the name alone, without @VERSION").into());
        }
        ctx.session
            .run(client.delete_skill_versions_name_active(&r.name))?
    } else {
        let (name, _, id) = skill_id(ctx, m)?;
        let body = types::ActiveRequest {
            skill_id: id,
            reason: arg(m, "reason").map(str::to_owned),
        };
        ctx.session
            .run(client.put_skill_versions_name_active(&name, &body))?
    };
    ctx.emit(&SkillSelection {
        members: members(to_value(&answer)?, "selection")?,
    })
}

server_document!(
    /// A group's pin on a skill name, after a change.
    SkillPin,
    "SkillPin",
    |doc, t| {
        t.field("name", cell(&doc["name"]));
        t.field("group", cell(&doc["group_id"]));
        t.field(
            "pinned",
            if doc["skill_id"].is_null() {
                "no".to_owned()
            } else {
                cell(&doc["skill_id"])
            },
        );
        t.field("previous", cell(&doc["previous_skill_id"]));
    }
);

fn pin(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let text = arg(m, "version").unwrap_or_default();
    let group = arg(m, "group").unwrap_or_default().to_owned();
    let client = ctx.session.admin()?;
    let answer = if m.get_flag("remove") {
        let r = VersionRef::parse(text)?;
        if r.version.is_some() {
            return Err(CliError::usage("--remove takes the name alone, without @VERSION").into());
        }
        ctx.session
            .run(client.delete_skill_versions_name_pins_group_id(&r.name, &group))?
    } else {
        let (name, _, id) = skill_id(ctx, m)?;
        let body = types::PinRequest { skill_id: id };
        ctx.session
            .run(client.put_skill_versions_name_pins_group_id(&name, &group, &body))?
    };
    ctx.emit(&SkillPin {
        members: members(to_value(&answer)?, "pin")?,
    })
}

// ------------------------------------------------------------------ scans

/// Queued scans and the admission decision.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct SkillScan {
    /// The scan requests queued (or already pending), as the server sent them.
    pub requests: Vec<Map<String, Value>>,
    /// The admission decision, as the server sent it; with `--wait`, the
    /// last one read.
    pub admission: Map<String, Value>,
    /// Derived: whether any scanner's state is still `queued` or `running`.
    pub pending: bool,
}

impl Kind for SkillScan {
    const KIND: &'static str = "SkillScan";
    fn table(doc: &Value, t: &mut Table) {
        let a = &doc["admission"];
        t.field("skill", cell(&a["skill_id"]));
        t.field("content hash", cell(&a["content_hash"]));
        t.field("admitted", cell(&a["admitted"]));
        t.field("pending", cell(&doc["pending"]));
        t.columns(["scanner", "required", "state"]);
        for s in a["scans"].as_array().into_iter().flatten() {
            t.row([
                cell(&s["scanner_id"]),
                cell(&s["required"]),
                cell(&s["state"]),
            ]);
        }
        for r in a["requirements"].as_array().into_iter().flatten() {
            if r["satisfied"] == Value::Bool(false) {
                t.line(format!(
                    "not met: {} ({}): {}",
                    cell(&r["requirement"]),
                    cell(&r["state"]),
                    cell(&r["detail"])
                ));
            }
        }
    }
}

/// Whether a scanner of `admission` is still queued or running.
pub fn scans_pending(admission: &Map<String, Value>) -> bool {
    admission
        .get("scans")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .any(|s| {
            matches!(
                s.get("state").and_then(Value::as_str),
                Some("queued" | "running")
            )
        })
}

fn scan(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let (name, version, id) = skill_id(ctx, m)?;
    let scanners: Option<Vec<String>> = m
        .get_many::<String>("scanner")
        .map(|s| s.cloned().collect());
    let body = scanners.map(|s| types::ScanRequest { scanners: Some(s) });
    let client = ctx.session.admin()?;
    let queued = match ctx
        .session
        .run(client.post_agent_skills_skill_id_scans(&id, Some(&body)))
    {
        // A draft has no content hash to scan (an import makes one): validate
        // it, then scan what it now is.
        Err(e) if e.code == "skill_draft" => {
            let v = ctx
                .session
                .run(client.post_agent_skills_skill_id_validate(&id))?;
            if !v.valid {
                return Err(CliError::new(
                    CliCode::Invalid,
                    format!(
                        "{name}@{version} is a draft that does not validate: {}",
                        v.errors.join("; ")
                    ),
                )
                .with_detail("errors", v.errors)
                .into());
            }
            ctx.note(&format!(
                "{name}@{version} was a draft: validated, so that its content hash is scanned"
            ));
            ctx.session
                .run(client.post_agent_skills_skill_id_scans(&id, Some(&body)))?
        }
        other => other?,
    };
    let mut admission = queued.admission;
    if m.get_flag("wait") && scans_pending(&admission) {
        let budget = Duration::from_secs(m.get_one::<u64>("wait-timeout").copied().unwrap_or(600));
        let deadline = Instant::now() + budget;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                ctx.note(&format!(
                    "{name}@{version}: a scan is still pending after {}s (`brutor skills scans {name}@{version}` shows the evidence so far)",
                    budget.as_secs()
                ));
                break;
            }
            std::thread::sleep(POLL.min(left));
            admission = ctx
                .session
                .run(client.get_agent_skills_skill_id_admission(&id))?
                .admission;
            if !scans_pending(&admission) {
                break;
            }
        }
    }
    let pending = scans_pending(&admission);
    ctx.emit(&SkillScan {
        requests: queued.requests,
        admission,
        pending,
    })?;
    if pending {
        Err(CommandError::verdict(Exit::Pending))
    } else {
        Ok(())
    }
}

/// One scan's evidence, as the server sent it.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct ScanItem {
    /// The evidence's members, as the server sent them.
    #[serde(flatten)]
    pub members: Map<String, Value>,
}

impl ListItem for ScanItem {
    const LIST_KIND: &'static str = "SkillScanList";
    const COLUMNS: &'static [(&'static str, &'static str)] = &[
        ("SCAN", "id"),
        ("SCANNER", "scanner_id"),
        ("STATUS", "status"),
        ("SEVERITY", "max_severity"),
        ("FINDINGS", "findings_count"),
        ("COMPLETED", "completed_at"),
    ];
}

fn scans(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let (_, _, id) = skill_id(ctx, m)?;
    let current = m.get_flag("current").then_some(true);
    let client = ctx.session.admin()?;
    let list: List<ScanItem> = paging::collect(
        m,
        |offset, limit| {
            let query = types::GetAgentSkillsSkillIdScansQuery {
                current,
                limit: Some(limit),
                offset: Some(offset),
            };
            let page = ctx
                .session
                .run(client.get_agent_skills_skill_id_scans(&id, &query))?;
            Ok(Page {
                items: page
                    .evidence
                    .iter()
                    .map(|e| {
                        Ok(ScanItem {
                            members: members(to_value(e)?, "scan evidence")?,
                        })
                    })
                    .collect::<Result<_, CliError>>()?,
                offset: page.offset,
                total: page.total,
            })
        },
        &ops::GET_AGENT_SKILLS_SKILL_ID_SCANS,
    )?;
    ctx.emit(&list)
}

// ------------------------------------------------------------------ distribution

server_document!(
    /// A version's standard distribution, as the server sent it.
    SkillDistribution,
    "SkillDistribution",
    |doc, t| {
        t.field(
            "skill",
            format!("{}@{}", cell(&doc["name"]), cell(&doc["version"])),
        );
        t.field(
            "distribution",
            if doc["distribution_enabled"] == Value::Bool(true) {
                "on"
            } else {
                "off"
            },
        );
        t.field("distributed now", cell(&doc["distributable"]));
        let blocked: Vec<String> = doc["blocked_by"]
            .as_array()
            .into_iter()
            .flatten()
            .map(cell)
            .collect();
        if !blocked.is_empty() {
            t.field("blocked by", blocked.join(", "));
        }
        if !doc["clearance"].is_null() {
            t.field("cleared", cell(&doc["clearance"]["admitted"]));
            t.field("valid until", cell(&doc["clearance"]["valid_until"]));
        }
        if !doc["mcp_limits"].is_null() {
            t.field("within MCP limits", cell(&doc["mcp_limits"]["within"]));
        }
    }
);

fn distribution(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let (_, _, id) = skill_id(ctx, m)?;
    let client = ctx.session.admin()?;
    let state = match arg(m, "switch") {
        Some(s) => {
            let body = types::DistributionRequest { enabled: s == "on" };
            ctx.session
                .run(client.put_agent_skills_skill_id_distribution(&id, &body))?
        }
        None => ctx
            .session
            .run(client.get_agent_skills_skill_id_distribution(&id))?,
    };
    ctx.emit(&SkillDistribution {
        members: members(to_value(&state)?, "distribution state")?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_references() {
        let r = VersionRef::parse("my-skill@1.2.0").ok();
        assert_eq!(
            r,
            Some(VersionRef {
                name: "my-skill".into(),
                version: Some("1.2.0".into())
            })
        );
        assert_eq!(
            VersionRef::parse("my-skill").ok().and_then(|r| r.version),
            None
        );
        for bad in ["", "@1.0.0", "my-skill@"] {
            assert!(VersionRef::parse(bad).is_err(), "{bad}");
        }
        assert!(VersionRef::required("my-skill").is_err());
    }

    #[test]
    fn the_scaffold_escapes_and_refuses() {
        let files = scaffold("pdf-tools", "Say \"hi\" \\ there", "2.0.0");
        assert!(files.is_ok());
        let Ok([(_, md), (_, side)]) = files else {
            return;
        };
        assert!(md.contains("name: \"pdf-tools\"\n"));
        assert!(md.contains("description: \"Say \\\"hi\\\" \\\\ there\"\n"));
        assert!(md.contains("# pdf-tools\n"));
        assert!(side.contains("version: \"2.0.0\"\n"));
        assert!(scaffold("x", "two\nlines", "1.0.0").is_err());
    }

    #[test]
    fn pending_is_queued_or_running() {
        let doc = |state: &str| {
            serde_json::json!({"scans": [{"state": "clean"}, {"state": state}]})
                .as_object()
                .cloned()
                .unwrap_or_default()
        };
        assert!(scans_pending(&doc("queued")));
        assert!(scans_pending(&doc("running")));
        assert!(!scans_pending(&doc("findings")));
        assert!(!scans_pending(&doc("not_scanned")));
    }
}
