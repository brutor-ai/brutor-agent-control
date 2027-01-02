// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! `brutor skills check`: are the skills on this computer approved ones?
//!
//! Looks in every directory the local AI tools load skills from
//! (`agents::read_dirs`), computes the digest of each skill's files there
//! (`skill_files`), and asks the gateway, with the profile's runtime key,
//! what each is (`POST /v1/proxy/skills/check`). It decides nothing from
//! `installed-skills.json`: what is on the disk now is what counts.
//!
//! Nothing on the computer is changed. Names and digests are sent, never a
//! file's content, a file's name or a directory.
//!
//! Exit 0 says that every skill found is approved, and that the gateway said
//! so: it is asked even when there is no skill. 9: at least one is not. 13:
//! none is known not to be, but something could not be looked at. Any other
//! code: the gateway was not reached or did not answer, and nothing is
//! known.

use std::path::{Path, PathBuf};

use brutor_api::runtime::types;
use clap::{Arg, ArgAction, ArgMatches};
use serde::Serialize;
use serde_json::Value;

use super::runtime;
use super::skills_local::valid_name;
use crate::error::{CliCode, CliError};
use crate::exit::Exit;
use crate::output::kinds::{Kind, KindEntry};
use crate::output::table::{Table, cell};
use crate::registry::{CommandError, Context};
use crate::session::Session;
use crate::skill_archive::{ArchiveLimits, SIDECAR};
use crate::skill_files::{self, HashedFile, LocalSkill};
use crate::{agent_skill, agents};

/// The exit codes of `skills check`.
pub const CHECK: &[Exit] = &[
    Exit::NotAuthenticated,
    Exit::PermissionDenied,
    Exit::Refused,
    Exit::GateFailed,
    Exit::Unavailable,
    Exit::NotAvailable,
    Exit::Incomplete,
];

/// The most copies one request asks about (the gateway's limit).
const BATCH: usize = 100;

/// The kinds of this module.
pub fn kinds() -> Vec<KindEntry> {
    vec![KindEntry::cli::<SkillCheck>(
        "The skills on this computer, each compared with the approved versions (`brutor skills check`)",
    )]
}

/// `skills check`.
pub fn command() -> clap::Command {
    clap::Command::new("check")
        .about("Compare the skills on this computer with the approved versions (reads only; exit 9 when one is not approved)")
        .long_about(
            "Compare the skills on this computer with the approved versions.\n\n\
             Looks in every directory the local AI tools load a user's skills from, and in the \
             project directories of the current directory up to the root of its repository. \
             Nothing is changed, moved or run.\n\n\
             The gateway is sent each skill's name and digests, never a file, a file's name or a \
             directory. It answers for the profile's runtime key: a skill the key's group does not \
             have is \"unknown\", whether or not it exists. A skill on the block list is \
             \"blocked\" for every key.\n\n\
             A copy is blocked when its files are exactly those of a blocked version, or those it \
             was imported from. The files an approved version was imported from are \"changed\": the \
             import writes the header of SKILL.md anew, and what was scanned is the result. \
             Where a copy \
             came from cannot be seen from its files, so a blocked repository is recognised only \
             in versions that were imported from it.\n\n\
             Not looked at: machine-wide directories and plugins (name them with --dir).\n\n\
             Exit codes: 0 every skill is approved; 9 at least one is not; 13 something could not \
             be looked at and nothing wrong was found in the rest; any other: the check was not \
             made.",
        )
        .arg(
            Arg::new("tool")
                .long("tool")
                .value_name("TOOL")
                .action(ArgAction::Append)
                .value_parser(agents::skill_tools())
                .help("Only the directories this tool reads (repeatable; default: every tool's)"),
        )
        .arg(
            Arg::new("dir")
                .long("dir")
                .value_name("DIR")
                .action(ArgAction::Append)
                .help("Look in DIR, a directory of skills or one skill (repeatable; without --tool, only there)"),
        )
}

/// What a skill on this computer is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum State {
    /// The files are those of the current approved version.
    Approved,
    /// The `brutor-cli` skill, exactly as this `brutor` ships it.
    Shipped,
    /// The files are those of another approved version than the current one.
    Older,
    /// A skill of this name is approved, and these are not its files.
    Changed,
    /// On the block list.
    Blocked,
    /// A version that was withdrawn.
    Revoked,
    /// A version that is not approved for use on a computer.
    NotCleared,
    /// Not approved for this key.
    Unknown,
    /// It could not be looked at.
    Unchecked,
}

impl State {
    /// Whether it needs no attention.
    const fn fine(self) -> bool {
        matches!(self, State::Approved | State::Shipped)
    }

    /// The gateway's word for it (`None`: a word this `brutor` does not know).
    fn of(word: &str) -> Option<State> {
        Some(match word {
            "approved" => State::Approved,
            "older" => State::Older,
            "changed" => State::Changed,
            "blocked" => State::Blocked,
            "revoked" => State::Revoked,
            "not_cleared" => State::NotCleared,
            "unknown" => State::Unknown,
            _ => return None,
        })
    }
}

/// How a file differs from the current version's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Change {
    /// The version does not have it.
    Added,
    /// The version has it, this copy does not.
    Missing,
    /// Its content is another.
    Changed,
}

/// A file that differs from the current version's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, schemars::JsonSchema)]
pub struct Difference {
    /// Its path in the skill's directory.
    pub path: String,
    /// How it differs.
    pub change: Change,
}

/// Whose a directory is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    /// The user's.
    User,
    /// A project's.
    Project,
    /// Named with `--dir`.
    Named,
}

/// Whether a directory was looked at.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Looked {
    /// It was.
    Checked,
    /// It does not exist.
    Absent,
    /// It, or something in it, could not be read.
    Unchecked,
}

/// A directory skills are loaded from.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct Directory {
    /// The directory.
    pub dir: String,
    /// Whose it is.
    pub scope: Scope,
    /// The tools that read it (`--tool` ids).
    pub tools: Vec<String>,
    /// Whether it was looked at.
    pub status: Looked,
    /// How many skills are in it.
    pub skills: usize,
    /// What could not be read, and why.
    pub problems: Vec<String>,
    /// Folders in it with no `SKILL.md`: not skills.
    pub not_skills: Vec<String>,
}

/// A skill on this computer.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct CheckedSkill {
    /// The name its `SKILL.md` states (`null`: none).
    pub name: Option<String>,
    /// Its directory.
    pub dir: String,
    /// What it is.
    pub state: State,
    /// The version whose files these are.
    pub version: Option<String>,
    /// The version approved now.
    pub current_version: Option<String>,
    /// Why it is blocked, withdrawn or could not be looked at.
    pub reason: Option<String>,
    /// `changed`: the files that differ from the current version's (`null`:
    /// the key may not see that version's files).
    pub differences: Option<Vec<Difference>>,
    /// The version that was imported from exactly these files. They are not
    /// its own: the import writes the header of `SKILL.md` anew.
    pub original_of: Option<String>,
    /// The portable bundle digest of its files.
    pub digest: Option<String>,
    /// Anything else to know about it.
    pub notes: Vec<String>,
}

/// How many there are.
#[derive(Debug, Clone, Copy, Default, Serialize, schemars::JsonSchema)]
pub struct Counts {
    /// Skills found.
    pub skills: usize,
    /// Approved, or shipped with this `brutor`.
    pub approved: usize,
    /// Not approved.
    pub not_approved: usize,
    /// Skills and directories that could not be looked at.
    pub unchecked: usize,
}

/// `brutor skills check`.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct SkillCheck {
    /// The gateway that was asked.
    pub gateway: String,
    /// How many there are.
    pub counts: Counts,
    /// Each skill found.
    pub skills: Vec<CheckedSkill>,
    /// Each directory, the ones that do not exist included.
    pub directories: Vec<Directory>,
}

impl Kind for SkillCheck {
    const KIND: &'static str = "SkillCheck";

    fn table(doc: &Value, t: &mut Table) {
        t.columns(["NAME", "STATE", "VERSION", "CURRENT", "DIRECTORY"]);
        t.when_empty("No skills on this computer in the directories below.");
        for s in doc["skills"].as_array().into_iter().flatten() {
            t.row([
                cell(&s["name"]),
                cell(&s["state"]).replace('_', " "),
                cell(&s["version"]),
                cell(&s["current_version"]),
                cell(&s["dir"]),
            ]);
        }
        for s in doc["skills"].as_array().into_iter().flatten() {
            let mut about: Vec<String> = Vec::new();
            about.extend(s["reason"].as_str().map(str::to_owned));
            for d in s["differences"].as_array().into_iter().flatten() {
                about.push(format!("{}: {}", cell(&d["change"]), cell(&d["path"])));
            }
            about.extend(s["notes"].as_array().into_iter().flatten().map(cell));
            if !about.is_empty() {
                t.line("");
                t.line(cell(&s["dir"]));
                for a in about {
                    t.line(format!("  {a}"));
                }
            }
        }
        t.line("");
        t.line("Looked in:");
        for d in doc["directories"].as_array().into_iter().flatten() {
            let what = match d["status"].as_str() {
                Some("absent") => "does not exist".to_owned(),
                _ if d["skills"] == 1 => "1 skill".to_owned(),
                _ => format!("{} skills", cell(&d["skills"])),
            };
            t.line(format!("  {} ({what})", cell(&d["dir"])));
            for p in d["problems"].as_array().into_iter().flatten() {
                t.line(format!("    could not be read: {}", cell(p)));
            }
        }
        let c = &doc["counts"];
        t.line("");
        t.line(format!(
            "Skills: {}. Approved: {}. Not approved: {}. Could not be looked at: {}.",
            cell(&c["skills"]),
            cell(&c["approved"]),
            cell(&c["not_approved"]),
            cell(&c["unchecked"]),
        ));
    }
}

/// The directories to look in, and whose each is.
fn directories(m: &ArgMatches, ctx: &Context<'_>) -> Result<Vec<Directory>, CliError> {
    let many = |id: &str| -> Vec<String> {
        m.get_many::<String>(id)
            .map(|v| v.cloned().collect())
            .unwrap_or_default()
    };
    let (tools, named) = (many("tool"), many("dir"));
    let cwd = ctx.session.host.current_dir();
    let mut out: Vec<Directory> = Vec::new();
    let mut add = |dir: PathBuf, scope: Scope, tools: Vec<String>| {
        out.push(Directory {
            dir: dir.display().to_string(),
            scope,
            tools,
            status: Looked::Absent,
            skills: 0,
            problems: Vec::new(),
            not_skills: Vec::new(),
        });
    };
    for d in &named {
        let p = PathBuf::from(d);
        let p = match (&cwd, p.is_absolute()) {
            (_, true) => p,
            (Some(c), false) => c.join(p),
            (None, false) => {
                return Err(CliError::usage(format!(
                    "cannot resolve --dir {d}: the current directory is not known"
                )));
            }
        };
        if !p.is_dir() {
            return Err(CliError::new(
                CliCode::InvalidFile,
                format!("--dir {}: no such directory", p.display()),
            ));
        }
        add(p, Scope::Named, Vec::new());
    }
    if named.is_empty() || !tools.is_empty() {
        let dirs = agents::read_dirs(ctx.env, cwd.as_deref(), &tools);
        if !dirs.iter().any(|d| !d.project) {
            return Err(CliError::usage(
                "cannot find the home directory: set HOME, or pass --dir",
            ));
        }
        for d in dirs {
            let scope = if d.project {
                Scope::Project
            } else {
                Scope::User
            };
            add(
                d.dir,
                scope,
                d.tools.into_iter().map(str::to_owned).collect(),
            );
        }
    }
    Ok(out)
}

/// The skills in `d`, each read; what could not be is written into `d`.
fn look(d: &mut Directory) -> Vec<(PathBuf, Result<LocalSkill, String>)> {
    let root = PathBuf::from(&d.dir);
    let found = match skill_files::find(&root) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Vec::new(),
        Err(e) => {
            d.status = Looked::Unchecked;
            d.problems.push(e.to_string());
            return Vec::new();
        }
    };
    d.status = if found.unread.is_empty() {
        Looked::Checked
    } else {
        Looked::Unchecked
    };
    d.skills = found.skills.len();
    d.problems = found
        .unread
        .iter()
        .map(|(p, why)| format!("{}: {why}", p.display()))
        .collect();
    d.not_skills = found
        .without
        .iter()
        .map(|p| p.display().to_string())
        .collect();
    found
        .skills
        .into_iter()
        .map(|p| {
            let r = skill_files::read(&p, &ArchiveLimits::PRODUCT);
            (p, r)
        })
        .collect()
}

/// Ask the gateway about `copies`, in batches; one answer for each. It is
/// asked once even with none, so that success always is the gateway's word.
fn ask(
    session: &Session<'_>,
    copies: Vec<types::SkillCopy>,
) -> Result<Vec<types::SkillCopyState>, CliError> {
    let client = runtime::runtime_client(session)?;
    let mut out = Vec::with_capacity(copies.len());
    let mut batches: Vec<Vec<types::SkillCopy>> = copies.chunks(BATCH).map(<[_]>::to_vec).collect();
    if batches.is_empty() {
        batches.push(Vec::new());
    }
    for skills in batches {
        let sent = skills.len();
        let answer = session
            .run(client.post_proxy_skills_check(&types::SkillCheckRequest { skills }))
            .map_err(|e| {
                if e.code == CliCode::NotFound.name() {
                    CliError::new(
                        CliCode::NotAvailable,
                        "this gateway cannot check skills: it is older than this brutor",
                    )
                    .with_hint("update Agent Control; nothing was checked")
                } else {
                    e
                }
            })?;
        if answer.skills.len() != sent {
            return Err(CliError::new(
                CliCode::InvalidResponse,
                format!(
                    "the gateway answered for {} skills of {sent}",
                    answer.skills.len()
                ),
            ));
        }
        out.extend(answer.skills);
    }
    Ok(out)
}

/// The files of `here` that are not `there`'s.
fn differences(here: &[HashedFile], there: &[types::SkillFileDigest]) -> Vec<Difference> {
    let mut out: Vec<Difference> = Vec::new();
    for f in here {
        let change = match there.iter().find(|t| t.path == f.path) {
            None => Change::Added,
            Some(t) if t.digest.strip_prefix("sha256:") == Some(&f.sha256) => continue,
            Some(_) => Change::Changed,
        };
        out.push(Difference {
            path: f.path.clone(),
            change,
        });
    }
    for t in there {
        if !here.iter().any(|f| f.path == t.path) {
            out.push(Difference {
                path: t.path.clone(),
                change: Change::Missing,
            });
        }
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    out
}

/// Whether `s` is the skill this binary ships, by its contents.
fn is_shipped(s: &LocalSkill) -> bool {
    use sha2::{Digest, Sha256};
    s.digest == agent_skill::digest()
        && s.settings_digest
            .as_ref()
            .is_none_or(|d| *d == format!("sha256:{:x}", Sha256::digest(agent_skill::SIDECAR)))
}

/// The skill in `dir`, before the gateway's answer.
fn unanswered(dir: &Path, read: &Result<LocalSkill, String>) -> CheckedSkill {
    let mut notes = Vec::new();
    let (name, digest, reason) = match read {
        Ok(s) => {
            match &s.name {
                Ok(n) if dir.file_name().is_some_and(|f| f != n.as_str()) => {
                    notes.push(format!("its folder is not named {n:?}, as its SKILL.md is"));
                }
                Ok(_) => {}
                Err(why) => notes.push(format!("it states no name: {why}")),
            }
            (s.name.clone().ok(), Some(s.digest.clone()), None)
        }
        Err(why) => (None, None, Some(why.clone())),
    };
    CheckedSkill {
        name,
        dir: dir.display().to_string(),
        state: State::Unchecked,
        version: None,
        current_version: None,
        reason,
        differences: None,
        original_of: None,
        digest,
        notes,
    }
}

/// Write the gateway's answer `a` about `s` into `out`.
fn answered(out: &mut CheckedSkill, s: &LocalSkill, a: types::SkillCopyState) {
    out.version = a.version;
    out.current_version = a.current_version;
    out.reason = a.reason;
    out.original_of = a.original_of;
    match State::of(&a.state) {
        // The block list comes first, for the shipped skill too.
        Some(state) if state != State::Blocked && is_shipped(s) => {
            out.state = State::Shipped;
            out.version = Some(agent_skill::version().to_owned());
            out.current_version = None;
            out.reason = None;
            out.original_of = None;
            return;
        }
        Some(state) => out.state = state,
        None => {
            out.reason = Some(format!(
                "the gateway answered {:?}, which this brutor does not know: update it",
                a.state
            ));
            return;
        }
    }
    if let Some(version) = &out.original_of {
        let what = match out.state {
            State::Blocked | State::Revoked => format!("version {version}"),
            _ => format!("the approved version {version}"),
        };
        out.notes
            .push(format!("These are the files {what} was imported from."));
        // The files of the current version are told to a key that may have them.
        if let (State::Changed, Some(name), Some(root), true) = (
            out.state,
            out.name.as_deref().filter(|n| valid_name(n)),
            Path::new(&out.dir).parent(),
            a.files.is_some(),
        ) {
            out.notes.push(format!(
                "Install the approved copy: move this folder away, then `brutor skills install {name} --dir {:?}`",
                root.display().to_string()
            ));
        }
    }
    match out.state {
        State::Changed => {
            out.differences = if a.settings_changed {
                Some(vec![Difference {
                    path: SIDECAR.to_owned(),
                    change: Change::Changed,
                }])
            } else {
                a.files.as_deref().map(|f| differences(&s.files, f))
            };
        }
        State::Blocked if out.reason.is_none() => {
            out.reason =
                Some("on the block list: stop using it, and ask your administrator why".to_owned());
        }
        State::Unknown if out.name.as_deref() == Some(agent_skill::NAME) => out.notes.push(
            format!(
                "not the {} skill of this brutor ({}): `brutor skills update {0}` brings it up to date if brutor installed it",
                agent_skill::NAME,
                agent_skill::version()
            ),
        ),
        _ => {}
    }
}

/// `brutor skills check`.
pub fn check(m: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let mut directories = directories(m, ctx)?;
    let looked: Vec<(PathBuf, Result<LocalSkill, String>)> =
        directories.iter_mut().flat_map(look).collect();
    let copies = looked
        .iter()
        .filter_map(|(_, r)| r.as_ref().ok())
        .map(|s| types::SkillCopy {
            // Only what is a skill's name: anything else it says stays here.
            name: s.name.as_ref().ok().filter(|n| valid_name(n)).cloned(),
            digest: s.digest.clone(),
            settings_digest: s.settings_digest.clone(),
        })
        .collect();
    let mut answers = ask(ctx.session, copies)?.into_iter();
    let mut skills: Vec<CheckedSkill> = Vec::with_capacity(looked.len());
    for (dir, read) in &looked {
        let mut item = unanswered(dir, read);
        if let (Ok(s), Some(a)) = (read, read.as_ref().ok().and_then(|_| answers.next())) {
            answered(&mut item, s, a);
        }
        skills.push(item);
    }
    let unread = skills
        .iter()
        .filter(|s| s.state == State::Unchecked)
        .count();
    let approved = skills.iter().filter(|s| s.state.fine()).count();
    let counts = Counts {
        skills: skills.len(),
        approved,
        not_approved: skills.len() - approved - unread,
        unchecked: unread
            + directories
                .iter()
                .filter(|d| d.status == Looked::Unchecked)
                .count(),
    };
    let doc = SkillCheck {
        gateway: ctx.session.selection()?.gateway.clone().unwrap_or_default(),
        counts,
        skills,
        directories,
    };
    ctx.emit(&doc)?;
    if counts.not_approved > 0 {
        Err(CommandError::verdict(Exit::GateFailed))
    } else if counts.unchecked > 0 {
        Err(CommandError::verdict(Exit::Incomplete))
    } else {
        Ok(())
    }
}
