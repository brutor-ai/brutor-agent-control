// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask skill [--check]`: the `brutor-cli` Agent Skill
//! (`cli/skill/brutor-cli/`), the part of it that is the CLI's own
//! contract written from the CLI's sources so it cannot drift:
//!
//! | File | Written from |
//! |---|---|
//! | `SKILL.md` | its template (`cli/skill/template/SKILL.md`), with `{{exit_codes}}` and `{{commands}}` filled from the command tree |
//! | `references/commands.md` | the command tree (`cli/tests/fixtures/commands.json`): every command, its arguments, flags, output kind and exit codes |
//! | `references/errors.md` | the command tree's error codes |
//! | `brutor.skill.yaml` | its template (`cli/skill/template/brutor.skill.yaml`), then the line `bundle_digest: "sha256:<hex>"`: the portable bundle digest of every other file of the directory |
//!
//! Every other file of the directory is hand-written (the recipes) and is
//! kept as it is; the bundle digest covers it, so editing one without
//! running the task fails `--check`. The digest is the one the control
//! plane's format package checks on import (`brutor-skill-bundle 1`: each
//! file's SHA-256, length and path, sorted bytewise by path), so the
//! control-plane test that imports the directory holds the two equal; the
//! binary installs the skill with it as its content hash
//! (`brutor setup --agent-skill`).
//!
//! `--check` fails when a committed file differs from what the sources
//! produce, or when a template names a placeholder that is not filled.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::Mode;
use crate::docs::tree::{Flag, Node, Tree};

/// The skill's name: its directory's.
pub const NAME: &str = "brutor-cli";
/// The product's settings file, which the bundle digest leaves out.
pub const SIDECAR: &str = "brutor.skill.yaml";
/// The files the task writes, beside the sidecar.
pub const GENERATED: [&str; 3] = ["SKILL.md", "references/commands.md", "references/errors.md"];
/// The placeholders of the SKILL.md template.
pub const PLACEHOLDERS: [&str; 2] = ["{{exit_codes}}", "{{commands}}"];

const BUNDLE_HEADER: &str = "brutor-skill-bundle 1";

/// Where the sources are, and where the skill is.
#[derive(Debug, Clone)]
pub struct SkillConfig {
    pub tree: PathBuf,
    pub template: PathBuf,
    /// The skill's directory (`cli/skill/brutor-cli`).
    pub out: PathBuf,
}

impl SkillConfig {
    /// The Community workspace of this repository.
    pub fn community() -> SkillConfig {
        let cli = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        SkillConfig {
            tree: cli.join("tests/fixtures/commands.json"),
            template: cli.join("skill/template"),
            out: cli.join("skill").join(NAME),
        }
    }
}

fn read(path: &Path) -> Result<String, String> {
    fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))
}

/// Every file under `dir`, by its path relative to it (`/`-separated), sorted.
fn list(dir: &Path) -> Result<Vec<String>, String> {
    fn walk(root: &Path, dir: &Path, out: &mut Vec<String>) -> Result<(), String> {
        let entries = match fs::read_dir(dir) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(format!("{}: {e}", dir.display())),
        };
        for entry in entries {
            let entry = entry.map_err(|e| format!("{}: {e}", dir.display()))?;
            let path = entry.path();
            let kind = entry
                .file_type()
                .map_err(|e| format!("{}: {e}", path.display()))?;
            if kind.is_symlink() {
                return Err(format!(
                    "{}: a symbolic link: a skill holds regular files only",
                    path.display()
                ));
            }
            if kind.is_dir() {
                walk(root, &path, out)?;
            } else if let Ok(rel) = path.strip_prefix(root) {
                let parts: Vec<String> = rel
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy().into_owned())
                    .collect();
                out.push(parts.join("/"));
            }
        }
        Ok(())
    }
    let mut out = Vec::new();
    walk(dir, dir, &mut out)?;
    out.sort();
    Ok(out)
}

/// The portable bundle digest of `files` (path relative to the skill's
/// directory, bytes; the sidecar not among them): `sha256:<hex>` of the
/// listing `brutor-skill-bundle 1` then `<sha256> <length> <path>` per file,
/// sorted bytewise by path, each line ended by a line feed.
pub fn bundle_digest<'a>(files: impl IntoIterator<Item = (&'a str, &'a [u8])>) -> String {
    let mut rows: Vec<(&str, &[u8])> = files.into_iter().collect();
    rows.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    let mut listing = format!("{BUNDLE_HEADER}\n");
    for (path, bytes) in rows {
        let _ = writeln!(
            listing,
            "{} {} {path}",
            hex::encode(Sha256::digest(bytes)),
            bytes.len()
        );
    }
    format!("sha256:{}", hex::encode(Sha256::digest(listing.as_bytes())))
}

/// Text on one line, for a Markdown table cell: runs of white space
/// collapsed, `|` escaped.
fn cell(text: &str) -> String {
    text.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .replace('|', "\\|")
}

fn table(header: &[&str], rows: &[Vec<String>]) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "| {} |", header.join(" | "));
    let _ = writeln!(
        out,
        "|{}|",
        header.iter().map(|_| "---").collect::<Vec<_>>().join("|")
    );
    for row in rows {
        let _ = writeln!(out, "| {} |", row.join(" | "));
    }
    out
}

/// The exit-code table of SKILL.md.
pub fn exit_codes(tree: &Tree) -> String {
    let rows: Vec<Vec<String>> = tree
        .exit_codes
        .iter()
        .map(|e| {
            vec![
                e.code.to_string(),
                format!("`{}`", e.name),
                cell(&e.meaning),
            ]
        })
        .collect();
    table(&["Exit", "Name", "Meaning"], &rows)
        .trim_end()
        .to_owned()
}

/// The runnable commands under `node` (itself included), depth first.
fn runnable(node: &Node) -> Vec<&Node> {
    let mut out = Vec::new();
    fn walk<'a>(n: &'a Node, out: &mut Vec<&'a Node>) {
        if n.runnable {
            out.push(n);
        }
        for s in &n.subcommands {
            walk(s, out);
        }
    }
    walk(node, &mut out);
    out
}

/// The command list of SKILL.md: one line per top-level command, its
/// subcommands named.
pub fn command_list(tree: &Tree) -> String {
    let mut out = String::new();
    for node in tree.commands.iter().filter(|n| !n.external) {
        let subs: Vec<String> = runnable(node)
            .into_iter()
            .filter(|n| n.path != node.path)
            .map(|n| n.path[node.path.len()..].trim().to_owned())
            .collect();
        let about = node.about.as_deref().map(cell).unwrap_or_default();
        let feature = node
            .feature
            .as_deref()
            .map(|f| format!(" (edition feature `{f}`)"))
            .unwrap_or_default();
        if subs.is_empty() {
            let _ = writeln!(out, "- `brutor {}`{feature}: {about}", node.path);
        } else {
            let _ = writeln!(
                out,
                "- `brutor {}` ({}){feature}: {about}",
                node.path,
                subs.join(", ")
            );
        }
    }
    out.trim_end().to_owned()
}

fn flag_cell(f: &Flag) -> String {
    let mut name = format!("--{}", f.name);
    if let Some(s) = &f.short {
        name = format!("-{s}, {name}");
    }
    if f.value_type != "boolean" {
        let v = f.value_name.as_deref().unwrap_or("VALUE");
        name = format!("{name} {v}");
    }
    format!("`{name}`")
}

fn flag_help(f: &Flag) -> String {
    let mut help = cell(f.help.as_deref().unwrap_or(""));
    if !f.values.is_empty() {
        let _ = write!(help, " (one of: {})", f.values.join(", "));
    }
    if f.required {
        help.push_str(" (required)");
    }
    if f.repeatable {
        help.push_str(" (repeatable)");
    }
    help
}

fn usage(n: &Node) -> String {
    let mut u = format!("brutor {}", n.path);
    for a in &n.args {
        let name = a.name.to_uppercase();
        let name = if a.repeatable {
            format!("{name}...")
        } else {
            name
        };
        if a.required {
            let _ = write!(u, " {name}");
        } else {
            let _ = write!(u, " [{name}]");
        }
    }
    if !n.flags.is_empty() {
        u.push_str(" [FLAGS]");
    }
    u
}

/// `references/commands.md`.
pub fn commands_page(tree: &Tree) -> String {
    let mut out = String::from(
        "# Commands\n\nGenerated from `brutor commands --json`, which prints the same tree as JSON: \
         every command, its arguments and flags, the kind of the document it writes (`--json`) and the \
         exit codes it can end with. Every command takes the global flags.\n\n## Global flags\n\n",
    );
    let rows: Vec<Vec<String>> = tree
        .global_flags
        .iter()
        .map(|f| vec![flag_cell(f), flag_help(f)])
        .collect();
    out.push_str(&table(&["Flag", "Meaning"], &rows));
    for node in tree.commands.iter().filter(|n| !n.external) {
        if !out.ends_with("\n\n") {
            out.push('\n');
        }
        let _ = write!(out, "## brutor {}\n\n", node.path);
        if let Some(about) = &node.about {
            let _ = writeln!(out, "{}\n", cell(about));
        }
        for n in runnable(node) {
            if n.path != node.path {
                let _ = write!(out, "### brutor {}\n\n", n.path);
                if let Some(about) = &n.about {
                    let _ = writeln!(out, "{}\n", cell(about));
                }
            }
            let _ = writeln!(out, "Usage: `{}`\n", usage(n));
            for a in &n.args {
                let _ = writeln!(
                    out,
                    "- `{}`: {}",
                    a.name.to_uppercase(),
                    cell(a.help.as_deref().unwrap_or(""))
                );
            }
            if !n.args.is_empty() {
                out.push('\n');
            }
            if !n.flags.is_empty() {
                let rows: Vec<Vec<String>> = n
                    .flags
                    .iter()
                    .map(|f| vec![flag_cell(f), flag_help(f)])
                    .collect();
                out.push_str(&table(&["Flag", "Meaning"], &rows));
                out.push('\n');
            }
            if let Some(kind) = &n.output {
                let _ = writeln!(out, "Writes: `{kind}`.");
            }
            for o in &n.other_outputs {
                let _ = writeln!(out, "{}: `{}`.", o.when, o.kind);
            }
            let codes: Vec<String> = n.exit_codes.iter().map(u16::to_string).collect();
            let _ = writeln!(out, "Exit codes: {}.", codes.join(", "));
            if let Some(f) = &n.feature {
                let _ = writeln!(out, "Edition feature: `{f}`.");
            }
            out.push('\n');
        }
    }
    format!("{}\n", out.trim_end())
}

/// `references/errors.md`.
pub fn errors_page(tree: &Tree) -> String {
    let mut out = String::from(
        "# Error codes\n\nGenerated from `brutor commands --json` (`error_codes`). A failed command writes one \
         `Error` document on standard error; branch on its `error.code` and the exit code. A server's own \
         refusal code, when it sent one, is passed through as `error.code` and maps to the exit code of its \
         HTTP status.\n\n",
    );
    let rows: Vec<Vec<String>> = tree
        .error_codes
        .iter()
        .map(|e| {
            vec![
                format!("`{}`", e.code),
                e.exit_code.to_string(),
                cell(&e.meaning),
            ]
        })
        .collect();
    out.push_str(&table(&["Code", "Exit", "Meaning"], &rows));
    out
}

/// SKILL.md: the template with its placeholders filled.
pub fn skill_md(template: &str, tree: &Tree) -> Result<String, Vec<String>> {
    let mut errors = Vec::new();
    for p in PLACEHOLDERS {
        if template.matches(p).count() != 1 {
            errors.push(format!(
                "cli/skill/template/SKILL.md: the placeholder {p} must be there once"
            ));
        }
    }
    let filled = template
        .replace("{{exit_codes}}", &exit_codes(tree))
        .replace("{{commands}}", &command_list(tree));
    if let Some(at) = filled.find("{{") {
        let rest: String = filled[at..].chars().take(40).collect();
        errors.push(format!(
            "cli/skill/template/SKILL.md: an unknown placeholder at {rest:?} (known: {})",
            PLACEHOLDERS.join(", ")
        ));
    }
    if errors.is_empty() {
        Ok(filled)
    } else {
        Err(errors)
    }
}

/// Every file of the skill as the sources produce it, by its path in the
/// skill's directory: the generated ones, the hand-written ones as they
/// are, and the sidecar with the bundle digest of all the others.
pub fn render(config: &SkillConfig) -> Result<BTreeMap<String, Vec<u8>>, Vec<String>> {
    let tree = Tree::parse(&read(&config.tree).map_err(|e| vec![e])?)
        .map_err(|e| vec![format!("{}: {e}", config.tree.display())])?;
    let template = read(&config.template.join("SKILL.md")).map_err(|e| vec![e])?;
    let sidecar = read(&config.template.join(SIDECAR)).map_err(|e| vec![e])?;
    if sidecar.lines().any(|l| l.starts_with("bundle_digest:")) {
        return Err(vec![format!(
            "cli/skill/template/{SIDECAR}: bundle_digest is written by `cargo xtask skill`, not by hand"
        )]);
    }
    if !sidecar.ends_with('\n') {
        return Err(vec![format!(
            "cli/skill/template/{SIDECAR}: end it with a line feed"
        )]);
    }
    let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    files.insert("SKILL.md".into(), skill_md(&template, &tree)?.into_bytes());
    files.insert(
        "references/commands.md".into(),
        commands_page(&tree).into_bytes(),
    );
    files.insert(
        "references/errors.md".into(),
        errors_page(&tree).into_bytes(),
    );
    for path in list(&config.out).map_err(|e| vec![e])? {
        if path == SIDECAR || files.contains_key(&path) {
            continue;
        }
        let bytes = fs::read(config.out.join(&path)).map_err(|e| vec![format!("{path}: {e}")])?;
        files.insert(path, bytes);
    }
    let digest = bundle_digest(files.iter().map(|(p, b)| (p.as_str(), b.as_slice())));
    files.insert(
        SIDECAR.into(),
        format!("{sidecar}bundle_digest: \"{digest}\"\n").into_bytes(),
    );
    Ok(files)
}

/// Runs `skill`. `Ok` holds the summary; `Err` every problem found.
pub fn skill(config: &SkillConfig, mode: Mode) -> Result<Vec<String>, Vec<String>> {
    let files = render(config)?;
    let shown = |p: &str| format!("cli/skill/{NAME}/{p}");
    let mut errors = Vec::new();
    for (path, content) in &files {
        let target = config.out.join(path);
        if fs::read(&target).ok().as_deref() == Some(content.as_slice()) {
            continue;
        }
        match mode {
            Mode::Check => errors.push(format!(
                "{} differs from what the CLI's sources produce: run `cargo xtask skill` and commit the result",
                shown(path)
            )),
            Mode::Write => {
                let written = target
                    .parent()
                    .map_or(Ok(()), fs::create_dir_all)
                    .and_then(|()| fs::write(&target, content));
                if let Err(e) = written {
                    errors.push(format!("{}: {e}", shown(path)));
                }
            }
        }
    }
    if !errors.is_empty() {
        return Err(errors);
    }
    let hand = files.len() - GENERATED.len() - 1;
    let digest = String::from_utf8_lossy(&files[SIDECAR])
        .lines()
        .find_map(|l| l.strip_prefix("bundle_digest: "))
        .unwrap_or_default()
        .trim_matches('"')
        .to_owned();
    Ok(vec![
        format!(
            "skill {NAME}: {} generated, {hand} hand-written",
            GENERATED.len()
        ),
        format!("bundle digest: {digest}"),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_bundle_digest_is_the_format_packages() {
        // The listing of the control plane's agent_skill_identity.bundle_listing.
        let d = bundle_digest([
            ("SKILL.md", b"---\nname: x\n---\n".as_slice()),
            ("a/b.md", b"hi".as_slice()),
        ]);
        // Sorted bytewise: 'S' (0x53) before 'a' (0x61).
        let listing = format!(
            "brutor-skill-bundle 1\n{} 16 SKILL.md\n{} 2 a/b.md\n",
            hex::encode(Sha256::digest(b"---\nname: x\n---\n")),
            hex::encode(Sha256::digest(b"hi"))
        );
        assert_eq!(
            d,
            format!("sha256:{}", hex::encode(Sha256::digest(listing.as_bytes())))
        );
        let swapped = bundle_digest([
            ("a/b.md", b"hi".as_slice()),
            ("SKILL.md", b"---\nname: x\n---\n".as_slice()),
        ]);
        assert_eq!(d, swapped);
    }

    #[test]
    fn a_cell_is_one_line_and_escapes_bars() {
        assert_eq!(cell("a  |\n b"), "a \\| b");
    }
}
