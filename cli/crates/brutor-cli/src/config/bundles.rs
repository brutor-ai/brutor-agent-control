// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Bundles: the directories a plan carries beside its documents, each a
//! `bundle` part of a `multipart/form-data` request (`request` is the JSON
//! request), packed deterministically (sorted entries, one fixed time and
//! mode, the safe-archive checks first), so equal directories give equal
//! bytes and a digest of the zip is a digest of the directory.
//!
//! - **A skill** (`Skill`, Agent Control's): its `spec.source` names the
//!   skill directory (`SKILL.md`, `brutor.skill.yaml`, its files), relative
//!   to the document's file; the part is `<metadata.name>.zip`, one folder
//!   of the directory's name inside, and the directory's name is the
//!   skill's. The server hashes it, checks its conformance and plans a
//!   version.
//! - **An agent** (`Agent`, the `agent-runtime` provider's): the document
//!   is the `agent.yaml` at the top of its agent directory, and the part is
//!   `<metadata.name>.zip` holding that directory at the zip's root
//!   (hidden entries and `__pycache__` left out, as the Runtime leaves them
//!   out of an agent's bundle), within the Runtime's limits: at most
//!   [`AGENT_LIMITS`]`.files` files of at most `file_bytes` each and
//!   `bytes` together. The Runtime checks that its `agent.yaml` is the
//!   request's document and builds the canonical bundle from it.
//!
//! A directory stays under the directory of the files given (a link or `..`
//! out of it is refused), and a link inside it is refused, never followed.
//! A saved plan records each bundle's `sha256`; applying it packs the
//! directories again and refuses one that changed.

use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};

use serde_json::Value;

use super::load::Source;
use super::{AGENT_CONTROL, Problem};
use crate::error::{CliCode, CliError};
use crate::skill_archive::{self, ArchiveLimits, Tree, TreeLimits};

/// The kind whose documents carry a skill directory (Agent Control's).
pub const SKILL_KIND: &str = "Skill";
/// The kind whose documents carry an agent directory (the Runtime's).
pub const AGENT_KIND: &str = "Agent";
/// The owner of [`AGENT_KIND`] in a merged plan: the `agent-runtime` provider.
pub const AGENT_RUNTIME_OWNER: &str = "provider:agent-runtime";
/// The agent document of an agent directory.
pub const AGENT_FILE: &str = "agent.yaml";
/// The refusal when a skill's `metadata.name`, its `SKILL.md` name and its
/// directory's name are not one string.
pub const NAME_MISMATCH: &str = "bundle_name_mismatch";
/// The most skill bundles one plan carries (the server's `MAX_BUNDLES`).
pub const MAX_BUNDLES: usize = 50;
/// The Runtime's limits on one agent directory (its bundle reader's).
pub const AGENT_LIMITS: TreeLimits = TreeLimits {
    files: 512,
    bytes: 16 * 1024 * 1024,
    file_bytes: 1024 * 1024,
    path_segments: 64,
};
/// The largest plan or apply body the Runtime takes, the request and every
/// agent's zip together.
pub const AGENT_REQUEST_BYTES: u64 = 16 * 1024 * 1024;
/// What a multipart part adds beside its bytes (boundary and headers), at most.
const PART_OVERHEAD: u64 = 512;

/// Which directory a document carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Layout {
    /// A skill directory, named by `spec.source`.
    Skill,
    /// The agent directory the document is the `agent.yaml` of.
    Agent,
}

impl Layout {
    /// The layout of a document of `kind` that `owner` plans (`agent-control`
    /// or `provider:<name>`), if it carries a directory.
    pub fn of(kind: &str, owner: &str) -> Option<Self> {
        match (kind, owner) {
            (SKILL_KIND, AGENT_CONTROL) => Some(Self::Skill),
            (AGENT_KIND, AGENT_RUNTIME_OWNER) => Some(Self::Agent),
            _ => None,
        }
    }
}

/// The limits a pack is held to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// A skill's (the control plane's archive limits).
    pub skill: ArchiveLimits,
    /// An agent's (the Runtime's).
    pub agent: TreeLimits,
}

impl Limits {
    /// The product's.
    pub const PRODUCT: Limits = Limits {
        skill: ArchiveLimits::PRODUCT,
        agent: AGENT_LIMITS,
    };
}

/// A packed directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bundle {
    /// The document's kind.
    pub kind: String,
    /// The document's `metadata.name`.
    pub name: String,
    /// `<name>.zip`.
    pub filename: String,
    /// The zip.
    pub bytes: Vec<u8>,
    /// `sha256:<hex>` of the zip (the server's `bundle.sha256`).
    pub sha256: String,
    /// The directory, as the document names it (an agent's: its directory).
    pub source: String,
}

/// Whether documents of `kind` carry a skill directory (`export` writes it).
pub fn takes_skill(kind: &str) -> bool {
    kind == SKILL_KIND
}

fn lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in path.components() {
        match c {
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Never in an agent's zip: hidden entries and `__pycache__` (the Runtime
/// leaves them out of the bundle; a `.env` never leaves the machine).
fn agent_skip(name: &str, _dir: bool) -> bool {
    name.starts_with('.') || name == "__pycache__"
}

/// `path`, resolved, if it is a directory under `source`'s root; else why not.
fn contained(path: &Path, source: &Source, shown: &str) -> Result<PathBuf, String> {
    let root = if source.root.as_os_str().is_empty() {
        Path::new(".")
    } else {
        &source.root
    };
    let (Ok(real), Ok(root)) = (std::fs::canonicalize(path), std::fs::canonicalize(root)) else {
        return Err(format!("{shown} cannot be read"));
    };
    if !real.starts_with(&root) {
        return Err(format!(
            "{shown} is outside {} (after links are resolved)",
            root.display()
        ));
    }
    if !real.is_dir() {
        return Err(format!("{shown} is not a directory"));
    }
    Ok(real)
}

fn sha256(bytes: &[u8]) -> String {
    format!("sha256:{}", crate::commands::files::sha256_hex(bytes))
}

fn pack_skill(
    doc: &Value,
    source: &Source,
    limits: &ArchiveLimits,
) -> Result<(skill_archive::Packed, String), (&'static str, String)> {
    let name = doc["metadata"]["name"].as_str().unwrap_or_default();
    let Some(dir) = doc["spec"]["source"].as_str().filter(|s| !s.is_empty()) else {
        return Err(("bundle", "names the skill's directory".into()));
    };
    if Path::new(dir).is_absolute() {
        return Err((
            "bundle",
            format!("{dir} is absolute: a skill's directory is relative to its document"),
        ));
    }
    let real =
        contained(&lexical(&source.dir.join(dir)), source, dir).map_err(|m| ("bundle", m))?;
    let dir_name = real
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default();
    if dir_name != name {
        return Err((
            NAME_MISMATCH,
            format!(
                "a skill's name is one string in three places; they differ: metadata.name is {name:?}, \
                 the directory {dir} is named {dir_name:?}; rename so all three match"
            ),
        ));
    }
    let packed = skill_archive::pack_dir(&real, limits)
        .map_err(|r| ("bundle", format!("{}: {}", r.rule, r.message)))?;
    match skill_archive::skill_md_name(&packed.bytes, name) {
        Ok(front) if front == name => {}
        Ok(front) => {
            return Err((
                NAME_MISMATCH,
                format!(
                    "a skill's name is one string in three places; they differ: metadata.name is {name:?}, \
                     the directory {dir} is named {dir_name:?}, the name in {dir}/SKILL.md is {front:?}; \
                     they are compared exactly, byte for byte"
                ),
            ));
        }
        Err(why) => {
            return Err((
                NAME_MISMATCH,
                format!(
                    "{dir}/SKILL.md names no skill ({why}): metadata.name is {name:?}, the directory is named {dir_name:?}; \
                     its front matter `name` must be the same string"
                ),
            ));
        }
    }
    Ok((packed, dir.to_owned()))
}

fn pack_agent(
    doc: &Value,
    source: &Source,
    limits: &TreeLimits,
) -> Result<(skill_archive::Packed, String), String> {
    if source.file == "-" {
        return Err(format!(
            "an Agent document is read from the {AGENT_FILE} of its agent directory, which is sent with it: give the directory or its {AGENT_FILE} with -f, not standard input"
        ));
    }
    let file = Path::new(&source.file);
    if file.file_name().and_then(|n| n.to_str()) != Some(AGENT_FILE) {
        return Err(format!(
            "{} is not an agent directory's {AGENT_FILE}: an Agent document is the {AGENT_FILE} at the top of its directory, which is sent with it",
            source.file
        ));
    }
    let shown = source.dir.display().to_string();
    let shown = if shown.is_empty() { ".".into() } else { shown };
    let dir = if source.dir.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        source.dir.clone()
    };
    let real = contained(&dir, source, &shown)?;
    let packed = skill_archive::pack_tree(
        &real,
        &Tree {
            noun: "an agent directory",
            prefix: None,
            skip: agent_skip,
            limits: *limits,
            too_large_rule: "archive.too_large",
        },
    )
    .map_err(|r| format!("the agent directory {shown}: {}: {}", r.rule, r.message))?;
    // What the Runtime compares: the agent.yaml packed is this document, alone.
    let packed_doc = agent_file(&packed.bytes)
        .ok_or_else(|| format!("the agent directory {shown} has no {AGENT_FILE} at its top"))?;
    match super::load::parse_text(AGENT_FILE, &packed_doc) {
        Ok(docs) if docs.as_slice() == std::slice::from_ref(doc) => {}
        Ok(_) => {
            return Err(format!(
                "the {AGENT_FILE} of {shown} is not this document alone (it holds other documents, or changed since it was read)"
            ));
        }
        Err(e) => return Err(format!("the {AGENT_FILE} of {shown}: {e}")),
    }
    Ok((packed, shown))
}

fn agent_file(zip: &[u8]) -> Option<String> {
    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(zip)).ok()?;
    let mut entry = archive.by_name(AGENT_FILE).ok()?;
    let mut text = String::new();
    std::io::Read::read_to_string(&mut entry, &mut text).ok()?;
    Some(text)
}

/// Pack the directory of each document that carries one; `owner` names a
/// kind's owner (`agent-control`, `provider:<name>`).
pub fn pack(
    docs: &[(&Value, &Source)],
    owner: &dyn Fn(&str) -> Option<String>,
    limits: &Limits,
    problems: &mut Vec<Problem>,
) -> Vec<Bundle> {
    let mut out: Vec<Bundle> = Vec::new();
    let mut skill_total: u64 = 0;
    let mut filenames: BTreeSet<(String, String)> = BTreeSet::new();
    for (doc, source) in docs {
        let kind = doc["kind"].as_str().unwrap_or_default();
        let Some(layout) = owner(kind).and_then(|o| Layout::of(kind, &o)) else {
            continue;
        };
        let id = super::doc_id(doc);
        let at = source.at();
        let name = doc["metadata"]["name"].as_str().unwrap_or_default();
        let mut bad_code = |code: &str, path: &str, m: String| {
            problems.push(Problem::new(id.clone(), at.clone(), path, code, m))
        };
        let packed = match layout {
            Layout::Skill => pack_skill(doc, source, &limits.skill),
            Layout::Agent => pack_agent(doc, source, &limits.agent).map_err(|m| ("bundle", m)),
        };
        let (packed, shown) = match packed {
            Ok(p) => p,
            Err((code, m)) => {
                let path = if layout == Layout::Skill {
                    "spec.source"
                } else {
                    ""
                };
                bad_code(code, path, m);
                continue;
            }
        };
        let mut bad = |path: &str, m: String| bad_code("bundle", path, m);
        if layout == Layout::Skill {
            skill_total += packed.bytes.len() as u64;
            if skill_total > limits.skill.archive_bytes {
                bad(
                    "spec.source",
                    format!(
                        "the bundles are larger than {} bytes, all of them together",
                        limits.skill.archive_bytes
                    ),
                );
                continue;
            }
        }
        let filename = format!("{name}.zip");
        if !filenames.insert((kind.to_owned(), filename.clone())) {
            bad(
                "metadata.name",
                format!("two {kind} documents carry the bundle {filename}"),
            );
            continue;
        }
        out.push(Bundle {
            kind: kind.to_owned(),
            name: name.to_owned(),
            filename,
            sha256: sha256(&packed.bytes),
            bytes: packed.bytes,
            source: shown,
        });
    }
    let skills = out.iter().filter(|b| b.kind == SKILL_KIND).count();
    if skills > MAX_BUNDLES {
        problems.push(Problem::new(
            "",
            "",
            "",
            "bundle",
            format!("at most {MAX_BUNDLES} skill bundles, not {skills}"),
        ));
    }
    out
}

/// The body of a plan or apply request: JSON, or with bundles
/// `multipart/form-data`, the request as the `request` part and each
/// bundle as a `bundle` part `<name>.zip` (`application/zip`).
pub fn body(
    op: &'static brutor_api::Operation,
    request: &Value,
    bundles: &[Bundle],
) -> Result<brutor_api::Body, CliError> {
    if bundles.is_empty() {
        return brutor_api::support::json_body(op, request).map_err(crate::session::api_error);
    }
    let text = serde_json::to_string(request).map_err(|e| CliError::unexpected(e.to_string()))?;
    let mut mp = brutor_api::Multipart::new().text("request", text);
    for b in bundles {
        mp = mp.file(
            "bundle",
            b.filename.clone(),
            "application/zip",
            b.bytes.clone(),
        );
    }
    Ok(brutor_api::Body::Multipart(mp))
}

/// A request to the Runtime is at most [`AGENT_REQUEST_BYTES`], its JSON
/// (`request_bytes`) and every agent's zip together.
pub fn check_agent_request(request_bytes: usize, bundles: &[Bundle]) -> Result<(), CliError> {
    let total = request_bytes as u64
        + bundles
            .iter()
            .map(|b| b.bytes.len() as u64 + PART_OVERHEAD)
            .sum::<u64>()
        + PART_OVERHEAD;
    if total > AGENT_REQUEST_BYTES {
        let names: Vec<&str> = bundles.iter().map(|b| b.name.as_str()).collect();
        return Err(CliError::new(
            CliCode::InvalidFile,
            format!(
                "the agents {} and their request are {total} bytes, more than the {AGENT_REQUEST_BYTES} one plan to the agent-runtime provider takes",
                names.join(", ")
            ),
        )
        .with_detail("bytes", total)
        .with_detail("limit", AGENT_REQUEST_BYTES)
        .with_hint("plan fewer agents at once (one stack per agent), or make an agent directory smaller"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn skill(name: &str, source: &str) -> Value {
        json!({"kind": "Skill", "metadata": {"name": name}, "spec": {"source": source}})
    }

    fn mk(root: &Path, name: &str) {
        let d = root.join("skills").join(name);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(
            d.join("SKILL.md"),
            format!("---\nname: {name}\ndescription: d\n---\nbody\n"),
        )
        .unwrap();
    }

    fn owners(kind: &str) -> Option<String> {
        match kind {
            "Skill" => Some(AGENT_CONTROL.into()),
            "Agent" => Some(AGENT_RUNTIME_OWNER.into()),
            _ => None,
        }
    }

    fn skills(
        docs: &[(&Value, &Source)],
        limits: &ArchiveLimits,
        p: &mut Vec<Problem>,
    ) -> Vec<Bundle> {
        let l = Limits {
            skill: *limits,
            ..Limits::PRODUCT
        };
        pack(docs, &owners, &l, p)
    }

    fn src(root: &Path) -> Source {
        Source {
            file: "f".into(),
            index: 0,
            dir: root.to_path_buf(),
            root: root.to_path_buf(),
        }
    }

    #[test]
    fn a_skill_directory_is_packed_deterministically() {
        let d = tempfile::tempdir().unwrap();
        mk(d.path(), "pdf-tools");
        let s = src(d.path());
        let doc = skill("pdf-tools", "./skills/pdf-tools");
        let mut p = Vec::new();
        let a = skills(&[(&doc, &s)], &ArchiveLimits::PRODUCT, &mut p);
        let b = skills(&[(&doc, &s)], &ArchiveLimits::PRODUCT, &mut p);
        assert!(p.is_empty(), "{p:?}");
        assert_eq!(a[0].filename, "pdf-tools.zip");
        assert_eq!(a, b);
        assert!(a[0].sha256.starts_with("sha256:"));
    }

    #[test]
    fn escaping_absolute_misnamed_and_oversized_bundles_are_refused() {
        let d = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        mk(d.path(), "pdf-tools");
        mk(outside.path(), "evil");
        let s = src(&d.path().join("skills"));
        let mut s2 = s.clone();
        s2.root = d.path().join("skills");
        let docs = [
            skill("evil", &format!("{}/skills/evil", outside.path().display())),
            skill("other", "pdf-tools"),
            skill("pdf-tools", "../../x"),
        ];
        let mut p = Vec::new();
        let refs: Vec<(&Value, &Source)> = docs.iter().map(|d| (d, &s2)).collect();
        assert!(skills(&refs, &ArchiveLimits::PRODUCT, &mut p).is_empty());
        assert_eq!(p.len(), 3, "{p:?}");
        let tiny = ArchiveLimits {
            archive_bytes: 10,
            ..ArchiveLimits::PRODUCT
        };
        let ok = skill("pdf-tools", "pdf-tools");
        let mut p = Vec::new();
        assert!(skills(&[(&ok, &s2)], &tiny, &mut p).is_empty());
        assert_eq!(p.len(), 1, "{p:?}");
    }

    fn mk_md(root: &Path, dir: &str, md: Option<&str>) {
        let d = root.join(dir);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("extra.txt"), "x").unwrap();
        if let Some(md) = md {
            std::fs::write(d.join("SKILL.md"), md).unwrap();
        }
    }

    fn refusal(name: &str, dir: &str, md: Option<&str>) -> Vec<Problem> {
        let d = tempfile::tempdir().unwrap();
        mk_md(d.path(), dir, md);
        let s = src(d.path());
        let doc = skill(name, dir);
        let mut p = Vec::new();
        let out = skills(&[(&doc, &s)], &ArchiveLimits::PRODUCT, &mut p);
        assert!(out.is_empty() || p.is_empty(), "{p:?}");
        p
    }

    fn fm(name: &str) -> String {
        format!("---\nname: {name}\ndescription: d\n---\nbody\n")
    }

    #[test]
    fn the_three_names_matching_pack() {
        assert!(refusal("pdf-tools", "pdf-tools", Some(&fm("pdf-tools"))).is_empty());
        // Quoted and CRLF front matter read the same name.
        assert!(
            refusal(
                "pdf-tools",
                "pdf-tools",
                Some("---\r\nname: \"pdf-tools\"\r\ndescription: d\r\n---\r\nb")
            )
            .is_empty()
        );
    }

    #[test]
    fn each_mismatched_pair_is_refused_with_all_three_names() {
        // SKILL.md differs.
        let p = refusal("pdf-tools", "pdf-tools", Some(&fm("other-name")));
        assert_eq!(p.len(), 1, "{p:?}");
        assert_eq!(p[0].code, NAME_MISMATCH);
        assert_eq!(p[0].path, "spec.source");
        for v in ["pdf-tools", "other-name", "SKILL.md"] {
            assert!(p[0].message.contains(v), "{}", p[0].message);
        }
        // Directory differs from metadata.name (SKILL.md matches the document).
        let p = refusal("pdf-tools", "dir-name", Some(&fm("pdf-tools")));
        assert_eq!(p[0].code, NAME_MISMATCH, "{p:?}");
        assert!(p[0].message.contains("dir-name") && p[0].message.contains("pdf-tools"));
        // Directory and SKILL.md agree, the document differs.
        let p = refusal("pdf-tools", "dir-name", Some(&fm("dir-name")));
        assert_eq!(p[0].code, NAME_MISMATCH, "{p:?}");
    }

    #[test]
    fn a_missing_or_nameless_skill_md_is_refused() {
        // No SKILL.md: there is no name to match.
        let p = refusal("pdf-tools", "pdf-tools", None);
        assert_eq!(p.len(), 1, "{p:?}");
        assert_eq!(p[0].code, NAME_MISMATCH);
        assert!(p[0].message.contains("missing"), "{p:?}");
        for md in [
            "no front matter\n",
            "---\nname: pdf-tools\nnever closed\n",
            "---\ndescription: d\n---\nb\n",
            "---\nname:\n---\nb\n",
            "---\nname: [a, b]\n---\nb\n",
            "---\n: : not yaml: [\n---\nb\n",
        ] {
            let p = refusal("pdf-tools", "pdf-tools", Some(md));
            assert_eq!(p.len(), 1, "{md:?}: {p:?}");
            assert_eq!(p[0].code, NAME_MISMATCH, "{md:?}");
            assert!(p[0].message.contains("pdf-tools"), "{md:?}");
        }
    }

    #[test]
    fn names_are_compared_byte_for_byte() {
        // Case.
        let p = refusal("pdf-tools", "pdf-tools", Some(&fm("PDF-Tools")));
        assert_eq!(p[0].code, NAME_MISMATCH, "{p:?}");
        // Unicode: precomposed (U+00E9) against decomposed (e + U+0301).
        let composed = "caf\u{e9}";
        let decomposed = "cafe\u{301}";
        let p = refusal(composed, composed, Some(&fm(decomposed)));
        assert_eq!(p.len(), 1, "{p:?}");
        assert_eq!(p[0].code, NAME_MISMATCH);
        // The same bytes everywhere pack.
        assert!(refusal(composed, composed, Some(&fm(composed))).is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn a_linked_directory_is_named_by_what_it_resolves_to() {
        let d = tempfile::tempdir().unwrap();
        mk(d.path(), "real-name");
        let skills_dir = d.path().join("skills");
        std::os::unix::fs::symlink(skills_dir.join("real-name"), skills_dir.join("alias")).unwrap();
        let s = src(d.path());
        // The link's own name is not the directory's name.
        let doc = skill("alias", "skills/alias");
        let mut p = Vec::new();
        assert!(skills(&[(&doc, &s)], &ArchiveLimits::PRODUCT, &mut p).is_empty());
        assert_eq!(p[0].code, NAME_MISMATCH, "{p:?}");
        assert!(p[0].message.contains("real-name"), "{p:?}");
        // Named by what it resolves to, it packs.
        let doc = skill("real-name", "skills/alias");
        let mut p = Vec::new();
        assert_eq!(
            skills(&[(&doc, &s)], &ArchiveLimits::PRODUCT, &mut p).len(),
            1,
            "{p:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_link_out_of_the_directory_is_refused() {
        let d = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        mk(outside.path(), "evil");
        std::os::unix::fs::symlink(outside.path().join("skills/evil"), d.path().join("evil"))
            .unwrap();
        let s = src(d.path());
        let doc = skill("evil", "evil");
        let mut p = Vec::new();
        assert!(skills(&[(&doc, &s)], &ArchiveLimits::PRODUCT, &mut p).is_empty());
        assert!(p[0].message.contains("outside"), "{p:?}");
    }

    // ── Agent directories ───────────────────────────────────────────────

    const AGENT: &str = "apiVersion: ai.brutor/config/v1\nkind: Agent\nmetadata: {name: screener}\nspec: {version: 0.1.0}\n";

    /// An agent directory `dir` under `root`, and its document as read.
    fn agent(root: &Path, dir: &str) -> (Value, Source) {
        let d = root.join(dir);
        std::fs::create_dir_all(d.join("prompts")).unwrap();
        std::fs::create_dir_all(d.join("evals")).unwrap();
        std::fs::write(d.join("agent.yaml"), AGENT).unwrap();
        std::fs::write(d.join("prompts/a.md.j2"), "hi").unwrap();
        std::fs::write(d.join("evals/smoke.yaml"), "kind: EvalSuite\n").unwrap();
        let doc = super::super::load::parse_text("agent.yaml", AGENT)
            .unwrap()
            .remove(0);
        let source = Source {
            file: d.join("agent.yaml").display().to_string(),
            index: 0,
            dir: d.clone(),
            root: root.to_path_buf(),
        };
        (doc, source)
    }

    fn agents(docs: &[(&Value, &Source)], limits: TreeLimits) -> (Vec<Bundle>, Vec<Problem>) {
        let mut p = Vec::new();
        let l = Limits {
            agent: limits,
            ..Limits::PRODUCT
        };
        let b = pack(docs, &owners, &l, &mut p);
        (b, p)
    }

    fn entries(zip: &[u8]) -> Vec<String> {
        let mut a = zip::ZipArchive::new(std::io::Cursor::new(zip)).unwrap();
        (0..a.len())
            .map(|i| a.by_index(i).unwrap().name().unwrap().into_owned())
            .collect()
    }

    #[test]
    fn an_agent_directory_is_packed_at_the_zip_root_deterministically() {
        let d = tempfile::tempdir().unwrap();
        let (doc, s) = agent(d.path(), "screener");
        std::fs::write(d.path().join("screener/.env"), "TOKEN=secret").unwrap();
        std::fs::create_dir_all(d.path().join("screener/code/__pycache__")).unwrap();
        std::fs::write(d.path().join("screener/code/__pycache__/x.pyc"), "x").unwrap();
        let (a, p) = agents(&[(&doc, &s)], AGENT_LIMITS);
        assert!(p.is_empty(), "{p:?}");
        let (b, _) = agents(&[(&doc, &s)], AGENT_LIMITS);
        assert_eq!(a, b);
        assert_eq!(a[0].kind, "Agent");
        assert_eq!(a[0].filename, "screener.zip");
        assert!(a[0].sha256.starts_with("sha256:"));
        // At the root, evals included, hidden entries and __pycache__ never sent.
        assert_eq!(
            entries(&a[0].bytes),
            ["agent.yaml", "evals/smoke.yaml", "prompts/a.md.j2"]
        );
        // The zip names the agent, whatever the directory is called.
        let (doc2, s2) = agent(d.path(), "elsewhere");
        let (c, p) = agents(&[(&doc2, &s2)], AGENT_LIMITS);
        assert!(p.is_empty(), "{p:?}");
        assert_eq!(c[0].filename, "screener.zip");
        // A changed file changes the digest.
        std::fs::write(d.path().join("screener/prompts/a.md.j2"), "changed").unwrap();
        let (e, _) = agents(&[(&doc, &s)], AGENT_LIMITS);
        assert_ne!(e[0].sha256, a[0].sha256);
    }

    #[test]
    fn an_agent_is_only_the_agent_runtime_providers() {
        let d = tempfile::tempdir().unwrap();
        let (doc, s) = agent(d.path(), "screener");
        let mut p = Vec::new();
        let other = |_: &str| Some("provider:someone-else".to_owned());
        assert!(pack(&[(&doc, &s)], &other, &Limits::PRODUCT, &mut p).is_empty());
        assert!(p.is_empty());
        assert_eq!(Layout::of("Agent", AGENT_CONTROL), None);
        assert_eq!(Layout::of("Skill", AGENT_RUNTIME_OWNER), None);
    }

    #[cfg(unix)]
    #[test]
    fn a_link_in_or_out_of_an_agent_directory_is_refused() {
        let d = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("id_rsa"), "secret").unwrap();
        let (doc, s) = agent(d.path(), "screener");
        std::os::unix::fs::symlink(
            outside.path().join("id_rsa"),
            d.path().join("screener/prompts/b.md.j2"),
        )
        .unwrap();
        let (b, p) = agents(&[(&doc, &s)], AGENT_LIMITS);
        assert!(b.is_empty());
        assert!(p[0].message.contains("symbolic link"), "{p:?}");
        // The agent directory itself reached through a link out of the root.
        let (doc, mut s) = agent(outside.path(), "away");
        let link = d.path().join("away");
        std::os::unix::fs::symlink(outside.path().join("away"), &link).unwrap();
        s.dir = link.clone();
        s.file = link.join("agent.yaml").display().to_string();
        s.root = d.path().to_path_buf();
        let (b, p) = agents(&[(&doc, &s)], AGENT_LIMITS);
        assert!(b.is_empty());
        assert!(p[0].message.contains("outside"), "{p:?}");
    }

    #[test]
    fn an_oversized_agent_directory_is_refused() {
        let d = tempfile::tempdir().unwrap();
        let (doc, s) = agent(d.path(), "screener");
        let small = |files, bytes, file_bytes| TreeLimits {
            files,
            bytes,
            file_bytes,
            ..AGENT_LIMITS
        };
        for (limits, rule) in [
            (small(2, 1 << 20, 1 << 20), "archive.too_many_files"),
            (small(512, 40, 1 << 20), "archive.too_large"),
            (small(512, 1 << 20, 10), "archive.file_too_large"),
        ] {
            let (b, p) = agents(&[(&doc, &s)], limits);
            assert!(b.is_empty(), "{rule}");
            assert!(p[0].message.contains(rule), "{rule}: {p:?}");
        }
        // The product's limits are the Runtime's.
        assert_eq!(
            (
                AGENT_LIMITS.files,
                AGENT_LIMITS.file_bytes,
                AGENT_LIMITS.bytes
            ),
            (512, 1024 * 1024, 16 * 1024 * 1024)
        );
    }

    #[test]
    fn a_missing_or_misplaced_agent_directory_is_refused() {
        let d = tempfile::tempdir().unwrap();
        let (doc, s) = agent(d.path(), "screener");
        // Gone since it was read (a saved plan applied later).
        std::fs::remove_dir_all(d.path().join("screener")).unwrap();
        let (b, p) = agents(&[(&doc, &s)], AGENT_LIMITS);
        assert!(b.is_empty());
        assert!(p[0].message.contains("cannot be read"), "{p:?}");
        // Not read from an agent.yaml.
        let (doc, mut s) = agent(d.path(), "other");
        s.file = d.path().join("other/agents.yaml").display().to_string();
        let (_, p) = agents(&[(&doc, &s)], AGENT_LIMITS);
        assert!(
            p[0].message
                .contains("is not an agent directory's agent.yaml"),
            "{p:?}"
        );
        s.file = "-".into();
        let (_, p) = agents(&[(&doc, &s)], AGENT_LIMITS);
        assert!(p[0].message.contains("standard input"), "{p:?}");
    }

    #[test]
    fn an_agent_yaml_that_is_not_the_document_is_refused() {
        let d = tempfile::tempdir().unwrap();
        let (doc, s) = agent(d.path(), "screener");
        std::fs::write(
            d.path().join("screener/agent.yaml"),
            format!("{AGENT}---\n{}", AGENT.replace("screener", "second")),
        )
        .unwrap();
        let (b, p) = agents(&[(&doc, &s)], AGENT_LIMITS);
        assert!(b.is_empty());
        assert!(p[0].message.contains("not this document alone"), "{p:?}");
    }

    #[test]
    fn two_agents_of_one_name_are_refused() {
        let d = tempfile::tempdir().unwrap();
        let (doc, s) = agent(d.path(), "one");
        let (doc2, s2) = agent(d.path(), "two");
        let (b, p) = agents(&[(&doc, &s), (&doc2, &s2)], AGENT_LIMITS);
        assert_eq!(b.len(), 1);
        assert!(
            p[0].message
                .contains("two Agent documents carry the bundle screener.zip"),
            "{p:?}"
        );
    }

    #[test]
    fn a_request_to_the_runtime_is_held_to_its_body_limit() {
        let b = |n: usize| Bundle {
            kind: "Agent".into(),
            name: format!("a{n}"),
            filename: format!("a{n}.zip"),
            bytes: vec![0; 6 * 1024 * 1024],
            sha256: String::new(),
            source: String::new(),
        };
        assert!(check_agent_request(1000, &[b(1), b(2)]).is_ok());
        let e = check_agent_request(1000, &[b(1), b(2), b(3)]).unwrap_err();
        assert_eq!(e.code, "invalid_file");
        assert!(e.message.contains("a1, a2, a3"), "{e}");
    }
}
