// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! A skill zip's safe-archive checks, and packing a skill directory into one.
//!
//! These are the checks `brutor skills validate` and `import` run before a
//! zip leaves the machine: the product's limits and safety rules on an
//! archive (the control plane's `agent_skill_format/archive.py`, with the
//! numbers of `app/constants/agent_skill.py`), never the Agent Skills
//! format itself. Whether a SKILL.md conforms is the server's one
//! definition (`POST /v1/admin/agent-skills/conformance`); a Rust copy of
//! it would drift.
//!
//! The archive is read from its central directory, then every file is
//! decompressed into nothing, capped at its declared size: a member that
//! unpacks to more than it declares (a zip bomb with a forged size) or
//! fails its CRC is refused. Nothing is written.
//!
//! Packing is deterministic: the same directory gives the same bytes
//! (entries sorted by path, one fixed timestamp, mode 0644 or 0755, no
//! directory entries), so a digest of the zip is a digest of the skill.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Read, Write};
use std::path::Path;

use crate::bundle::{UnpackError, UnpackLimits, check_path};

/// The product's limits on an imported zip and on each skill in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArchiveLimits {
    /// The most bytes one zip may be, and may unpack to.
    pub archive_bytes: u64,
    /// The most entries one zip may hold (files, folders, metadata alike).
    pub archive_entries: usize,
    /// The most skills one zip may hold.
    pub archive_skills: usize,
    /// The most files one skill may hold, its SKILL.md among them.
    pub skill_files: usize,
    /// The most bytes one skill may unpack to.
    pub skill_bytes: u64,
    /// The most bytes one file may unpack to.
    pub file_bytes: u64,
    /// The most segments of a file's path inside its skill.
    pub path_segments: usize,
}

impl ArchiveLimits {
    /// The control plane's (`app/constants/agent_skill.py`).
    pub const PRODUCT: ArchiveLimits = ArchiveLimits {
        archive_bytes: 300_000_000,
        archive_entries: 5_120,
        archive_skills: 50,
        skill_files: 512,
        skill_bytes: 30_000_000,
        file_bytes: 10_000_000,
        path_segments: 12,
    };
}

impl Default for ArchiveLimits {
    fn default() -> Self {
        Self::PRODUCT
    }
}

/// The skill's own file.
pub const SKILL_MD: &str = "SKILL.md";
/// The product's settings of a version, beside its SKILL.md.
pub const SIDECAR: &str = "brutor.skill.yaml";

/// Why an archive was refused before it was sent.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub struct LocalRefusal {
    /// The rule, named as the server names it (`archive.too_many_files`).
    pub rule: &'static str,
    /// One sentence.
    pub message: String,
    /// The entry it is about.
    pub path: Option<String>,
}

fn refuse(rule: &'static str, message: impl Into<String>, path: Option<&str>) -> LocalRefusal {
    LocalRefusal {
        rule,
        message: message.into(),
        path: path.map(str::to_owned),
    }
}

/// What the checks found in a zip that passed them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checked {
    /// The skill folders found (`""` for a root SKILL.md), sorted.
    pub skills: Vec<String>,
    /// Files in all (not directories).
    pub files: usize,
    /// Their bytes, uncompressed.
    pub bytes: u64,
}

/// What an archiver adds by itself: macOS resource forks, Finder files, a
/// top-level dotfile. Part of no skill (the server lists them as ignored).
pub fn is_archiver_metadata(name: &str) -> bool {
    let base = name
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or(name);
    name.starts_with("__MACOSX/")
        || name.contains("/__MACOSX/")
        || name.starts_with('.')
        || base == ".DS_Store"
}

struct Entry {
    index: usize,
    name: String,
    dir: bool,
    size: u64,
}

/// Run the safe-archive checks on the zip `bytes`.
pub fn check_zip(bytes: &[u8], limits: &ArchiveLimits) -> Result<Checked, LocalRefusal> {
    if bytes.len() as u64 > limits.archive_bytes {
        return Err(refuse(
            "archive.too_large",
            format!(
                "the zip is {} bytes, more than the archive limit of {}",
                bytes.len(),
                limits.archive_bytes
            ),
            None,
        ));
    }
    let mut zip = zip::ZipArchive::new(io::Cursor::new(bytes)).map_err(|e| {
        refuse(
            "archive.invalid",
            format!("the file is not a zip archive, or it is corrupt: {e}"),
            None,
        )
    })?;
    if zip.len() > limits.archive_entries {
        return Err(refuse(
            "archive.too_many_entries",
            format!(
                "the zip has {} entries, more than the limit of {}",
                zip.len(),
                limits.archive_entries
            ),
            None,
        ));
    }
    if zip.has_duplicate_names() {
        return Err(refuse(
            "archive.duplicate_entry",
            "the zip holds an entry more than once; which one is the skill's cannot be told",
            None,
        ));
    }
    // No segment limit here: it applies to a path inside its skill, below.
    let path_rules = UnpackLimits {
        max_path_segments: usize::MAX,
        ..UnpackLimits::SKILL
    };
    let mut entries = Vec::with_capacity(zip.len());
    let mut declared: u64 = 0;
    for index in 0..zip.len() {
        let zf = zip
            .by_index_raw(index)
            .map_err(|e| refuse("archive.invalid", format!("the zip is corrupt: {e}"), None))?;
        let raw = zf.name_raw();
        let lossy = String::from_utf8_lossy(raw).into_owned();
        let Ok(name) = std::str::from_utf8(raw) else {
            return Err(refuse(
                "archive.name_encoding",
                format!("the entry {lossy:?} has a name that is not UTF-8"),
                Some(&lossy),
            ));
        };
        if !name.is_ascii() && zf.flags().as_u16() & 0x800 == 0 {
            return Err(refuse(
                "archive.name_encoding",
                format!(
                    "the entry {name:?} has a non-ASCII name the archiver did not mark as UTF-8; create the zip with UTF-8 names"
                ),
                Some(name),
            ));
        }
        if zf.encrypted() {
            return Err(refuse(
                "archive.encrypted",
                format!("the entry {name:?} is encrypted"),
                Some(name),
            ));
        }
        let dir = name.ends_with('/');
        let kind = zf.unix_mode().map_or(0, |m| m & 0o170_000);
        let expected = if dir { 0o040_000 } else { 0o100_000 };
        if zf.is_symlink() || (kind != 0 && kind != expected) {
            let what = if zf.is_symlink() || kind == 0o120_000 {
                "a symbolic link"
            } else {
                "neither a regular file nor a folder"
            };
            return Err(refuse(
                "archive.entry_type",
                format!("the entry {name:?} is {what}; a skill holds regular files only"),
                Some(name),
            ));
        }
        check_path(name.strip_suffix('/').unwrap_or(name), &path_rules).map_err(|e| {
            let reason = match e {
                UnpackError::UnsafePath { reason, .. } => reason,
                _ => "an unsafe path",
            };
            refuse(
                "archive.path",
                format!("the entry {name:?} cannot be extracted safely: {reason}"),
                Some(name),
            )
        })?;
        declared = declared.saturating_add(zf.size());
        entries.push(Entry {
            index,
            name: name.to_owned(),
            dir,
            size: zf.size(),
        });
    }
    if declared > limits.archive_bytes {
        return Err(refuse(
            "archive.too_large",
            format!(
                "the zip unpacks to {declared} bytes, more than the archive limit of {}",
                limits.archive_bytes
            ),
            None,
        ));
    }

    let files: Vec<&Entry> = entries.iter().filter(|e| !e.dir).collect();
    let skills = skill_folders(&files);
    if skills.len() > limits.archive_skills {
        return Err(refuse(
            "archive.too_many_skills",
            format!(
                "the zip holds {} skills, more than the archive limit of {}",
                skills.len(),
                limits.archive_skills
            ),
            None,
        ));
    }
    for folder in &skills {
        check_skill(folder, &files, limits)?;
    }
    for e in &files {
        if e.size > limits.file_bytes {
            return Err(refuse(
                "archive.file_too_large",
                format!(
                    "the file {:?} unpacks to {} bytes, more than the per-file limit of {}",
                    e.name, e.size, limits.file_bytes
                ),
                Some(&e.name),
            ));
        }
    }
    // Every member decompressed into nothing, at most one byte past its
    // declared size: a forged size or a damaged stream is refused here.
    let mut total: u64 = 0;
    for e in &files {
        let corrupt = |detail: String| {
            refuse(
                "archive.member_corrupt",
                format!(
                    "the file {:?} cannot be read from the zip: {detail}",
                    e.name
                ),
                Some(&e.name),
            )
        };
        let zf = zip.by_index(e.index).map_err(|x| corrupt(x.to_string()))?;
        let mut limited = zf.take(e.size + 1);
        let n = io::copy(&mut limited, &mut io::sink()).map_err(|x| corrupt(x.to_string()))?;
        if n > e.size {
            return Err(corrupt("it unpacks to more than its declared size".into()));
        }
        total += n;
    }
    Ok(Checked {
        skills,
        files: files.len(),
        bytes: total,
    })
}

/// The skill folders of an archive, as the server finds them: a root
/// SKILL.md makes the whole zip one skill (`""`); otherwise each top-level
/// folder with a SKILL.md.
fn skill_folders(files: &[&Entry]) -> Vec<String> {
    if files.iter().any(|e| e.name == SKILL_MD) {
        return vec![String::new()];
    }
    files
        .iter()
        .filter(|e| !is_archiver_metadata(&e.name))
        .filter_map(|e| {
            let (folder, rest) = e.name.split_once('/')?;
            (rest == SKILL_MD).then(|| folder.to_owned())
        })
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

fn check_skill(folder: &str, files: &[&Entry], limits: &ArchiveLimits) -> Result<(), LocalRefusal> {
    let prefix = if folder.is_empty() {
        String::new()
    } else {
        format!("{folder}/")
    };
    let shown = if folder.is_empty() {
        "the zip's skill"
    } else {
        folder
    };
    let members: Vec<&&Entry> = files
        .iter()
        .filter(|e| !is_archiver_metadata(&e.name) && e.name.starts_with(&prefix))
        .collect();
    // SKILL.md and brutor.skill.yaml are not stored as files: SKILL.md counts once.
    let stored = members
        .iter()
        .filter(|e| {
            let rel = &e.name[prefix.len()..];
            rel != SKILL_MD && rel != SIDECAR
        })
        .count();
    if stored + 1 > limits.skill_files {
        return Err(refuse(
            "archive.too_many_files",
            format!(
                "the skill {shown:?} has {} files, its SKILL.md among them; a skill may have at most {}",
                stored + 1,
                limits.skill_files
            ),
            None,
        ));
    }
    let bytes: u64 = members.iter().map(|e| e.size).fold(0, u64::saturating_add);
    if bytes > limits.skill_bytes {
        return Err(refuse(
            "archive.skill_too_large",
            format!(
                "the skill {shown:?} unpacks to {bytes} bytes, more than the per-skill limit of {}",
                limits.skill_bytes
            ),
            None,
        ));
    }
    let mut taken: BTreeMap<String, &str> = BTreeMap::new();
    for e in &members {
        let rel = &e.name[prefix.len()..];
        if rel.split('/').count() > limits.path_segments {
            return Err(refuse(
                "archive.path",
                format!(
                    "the file {:?} has more than {} path segments inside its skill",
                    e.name, limits.path_segments
                ),
                Some(&e.name),
            ));
        }
        if let Some(other) = taken.insert(rel.to_lowercase(), &e.name) {
            return Err(refuse(
                "archive.path_collision",
                format!(
                    "the files {other:?} and {:?} are one path once case is ignored",
                    e.name
                ),
                Some(&e.name),
            ));
        }
    }
    Ok(())
}

/// A directory packed into a zip.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packed {
    /// The zip's file name: the directory's name with `.zip` (the server's
    /// name for a skill is its directory's).
    pub filename: String,
    /// The zip.
    pub bytes: Vec<u8>,
    /// The files packed, relative to the directory, sorted.
    pub files: Vec<String>,
}

/// Never packed in a skill: a version-control directory, and Finder's files.
fn excluded(name: &str, dir: bool) -> bool {
    (dir && matches!(name, ".git" | ".hg" | ".svn")) || (!dir && name == ".DS_Store")
}

/// What one packed directory may hold, checked as it is walked (before a
/// byte is read) and against what is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TreeLimits {
    /// The most files.
    pub files: usize,
    /// The most bytes of all files together.
    pub bytes: u64,
    /// The most bytes of one file.
    pub file_bytes: u64,
    /// The most segments of a file's path inside the directory.
    pub path_segments: usize,
}

impl From<&ArchiveLimits> for TreeLimits {
    fn from(l: &ArchiveLimits) -> Self {
        Self {
            files: l.skill_files,
            bytes: l.skill_bytes,
            file_bytes: l.file_bytes,
            path_segments: l.path_segments,
        }
    }
}

/// How a directory is packed.
#[derive(Debug, Clone, Copy)]
pub struct Tree<'a> {
    /// What the directory is, for a message: `a skill`, `an agent`.
    pub noun: &'a str,
    /// The folder every entry is under (`None`: the zip's root).
    pub prefix: Option<&'a str>,
    /// Entries never packed (`name`, whether it is a directory); they are
    /// not looked into, a link among them included.
    pub skip: fn(&str, bool) -> bool,
    /// The limits.
    pub limits: TreeLimits,
    /// The rule a directory over `limits.bytes` breaks.
    pub too_large_rule: &'static str,
}

/// Pack the skill directory `dir` into a zip whose one top-level folder is
/// the directory's name, then run [`check_zip`] on it. A symbolic link, a
/// device or a socket in the directory is refused, never followed.
pub fn pack_dir(dir: &Path, limits: &ArchiveLimits) -> Result<Packed, LocalRefusal> {
    let name = dir_name(dir)?;
    let packed = pack_tree(
        dir,
        &Tree {
            noun: "a skill",
            prefix: Some(&name),
            skip: excluded,
            limits: TreeLimits::from(limits),
            too_large_rule: "archive.skill_too_large",
        },
    )?;
    check_zip(&packed.bytes, limits)?;
    Ok(packed)
}

/// The `name` in the front matter of the `SKILL.md` of the skill folder
/// `folder` in the zip `bytes` (a packed directory), exactly as written:
/// no case folding and no Unicode normalisation. `Err` says why there is
/// none (no `SKILL.md`, no front matter, no string `name`).
pub fn skill_md_name(bytes: &[u8], folder: &str) -> Result<String, String> {
    use std::io::Read;
    let mut zip = zip::ZipArchive::new(std::io::Cursor::new(bytes))
        .map_err(|e| format!("the packed skill cannot be read: {e}"))?;
    let entry = format!("{folder}/{SKILL_MD}");
    let mut text = String::new();
    zip.by_name(&entry)
        .map_err(|_| format!("{SKILL_MD} is missing"))?
        .read_to_string(&mut text)
        .map_err(|_| format!("{SKILL_MD} is not UTF-8 text"))?;
    front_matter_name(&text)
}

/// The `name` in the front matter of the `SKILL.md` text `text`, as
/// [`skill_md_name`] reads it.
pub fn front_matter_name(text: &str) -> Result<String, String> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut lines = text.lines();
    if lines.next().map(str::trim_end) != Some("---") {
        return Err(format!(
            "{SKILL_MD} has no front matter (a `---` block first)"
        ));
    }
    let mut front = String::new();
    let mut closed = false;
    for line in lines {
        if line.trim_end() == "---" {
            closed = true;
            break;
        }
        front.push_str(line);
        front.push('\n');
    }
    if !closed {
        return Err(format!(
            "the front matter of {SKILL_MD} is not closed by `---`"
        ));
    }
    let value: serde_yaml_ng::Value = serde_yaml_ng::from_str(&front)
        .map_err(|e| format!("the front matter of {SKILL_MD} is not YAML: {e}"))?;
    match value.get("name") {
        Some(serde_yaml_ng::Value::String(n)) if !n.is_empty() => Ok(n.clone()),
        _ => Err(format!("the front matter of {SKILL_MD} has no `name`")),
    }
}

fn dir_name(dir: &Path) -> Result<String, LocalRefusal> {
    let shown = dir.display().to_string();
    let canonical = fs::canonicalize(dir).map_err(|e| {
        refuse(
            "archive.invalid",
            format!("cannot read {shown}: {e}"),
            Some(&shown),
        )
    })?;
    canonical
        .file_name()
        .and_then(|n| n.to_str())
        .map(str::to_owned)
        .ok_or_else(|| {
            refuse(
                "archive.path",
                format!("{shown} has no name that is UTF-8"),
                Some(&shown),
            )
        })
}

/// Pack the directory `dir` deterministically: entries sorted by path,
/// one fixed timestamp, mode 0644 or 0755, no directory entries, each path
/// a safe one (no absolute path, no `.` or `..` segment, no backslash, no
/// colon, no control character). A symbolic link, a device or a socket in
/// the directory is refused, never followed. The same files give the same
/// bytes, so a digest of the zip is a digest of the directory.
pub fn pack_tree(dir: &Path, tree: &Tree<'_>) -> Result<Packed, LocalRefusal> {
    let shown = dir.display().to_string();
    let name = dir_name(dir)?;
    let canonical = fs::canonicalize(dir).map_err(|e| {
        refuse(
            "archive.invalid",
            format!("cannot read {shown}: {e}"),
            Some(&shown),
        )
    })?;
    let mut files: Vec<(String, std::path::PathBuf, bool)> = Vec::new();
    let mut bytes: u64 = 0;
    walk(&canonical, "", &mut files, &mut bytes, tree)?;
    files.sort_by(|a, b| a.0.cmp(&b.0));
    let rules = UnpackLimits {
        max_path_segments: tree.limits.path_segments,
        ..UnpackLimits::SKILL
    };
    for (rel, _, _) in &files {
        check_path(rel, &rules).map_err(|e| {
            refuse(
                "archive.path",
                format!("{rel:?} is not a path {} may hold: {e}", tree.noun),
                Some(rel),
            )
        })?;
    }

    let mut zip = zip::ZipWriter::new(io::Cursor::new(Vec::new()));
    let base = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated)
        .last_modified_time(zip::DateTime::default());
    let fail = |e: String| refuse("archive.invalid", format!("cannot pack {shown}: {e}"), None);
    let mut read: u64 = 0;
    for (rel, path, executable) in &files {
        let data = read_capped(path, tree.limits.file_bytes).map_err(|e| {
            refuse(
                "archive.invalid",
                format!("cannot read {}: {e}", path.display()),
                Some(rel),
            )
        })?;
        // A file may have grown since it was listed.
        read = read.saturating_add(data.len() as u64);
        if read > tree.limits.bytes {
            return Err(too_large(tree));
        }
        let options = base.unix_permissions(if *executable { 0o755 } else { 0o644 });
        let entry = match tree.prefix {
            Some(p) => format!("{p}/{rel}"),
            None => rel.clone(),
        };
        zip.start_file(entry, options)
            .map_err(|e| fail(e.to_string()))?;
        zip.write_all(&data).map_err(|e| fail(e.to_string()))?;
    }
    let bytes_out = zip.finish().map_err(|e| fail(e.to_string()))?.into_inner();
    Ok(Packed {
        filename: format!("{name}.zip"),
        bytes: bytes_out,
        files: files.into_iter().map(|(rel, _, _)| rel).collect(),
    })
}

fn too_large(tree: &Tree<'_>) -> LocalRefusal {
    refuse(
        tree.too_large_rule,
        format!(
            "the directory holds more than {} bytes; {} may hold at most {}",
            tree.limits.bytes, tree.noun, tree.limits.bytes
        ),
        None,
    )
}

fn walk(
    dir: &Path,
    rel: &str,
    out: &mut Vec<(String, std::path::PathBuf, bool)>,
    bytes: &mut u64,
    tree: &Tree<'_>,
) -> Result<(), LocalRefusal> {
    let limits = &tree.limits;
    let unreadable = |p: &Path, e: io::Error| {
        refuse(
            "archive.invalid",
            format!("cannot read {}: {e}", p.display()),
            None,
        )
    };
    let mut children: Vec<_> = fs::read_dir(dir)
        .map_err(|e| unreadable(dir, e))?
        .collect::<Result<_, _>>()
        .map_err(|e| unreadable(dir, e))?;
    children.sort_by_key(fs::DirEntry::file_name);
    for child in children {
        let path = child.path();
        let Some(name) = child.file_name().to_str().map(str::to_owned) else {
            return Err(refuse(
                "archive.name_encoding",
                format!("{} has a name that is not UTF-8", path.display()),
                None,
            ));
        };
        let child_rel = if rel.is_empty() {
            name.clone()
        } else {
            format!("{rel}/{name}")
        };
        let meta = fs::symlink_metadata(&path).map_err(|e| unreadable(&path, e))?;
        let kind = meta.file_type();
        if (tree.skip)(&name, kind.is_dir()) {
            continue;
        }
        if kind.is_symlink() {
            return Err(refuse(
                "archive.entry_type",
                format!(
                    "{child_rel:?} is a symbolic link; {} holds regular files only",
                    tree.noun
                ),
                Some(&child_rel),
            ));
        }
        if kind.is_dir() {
            walk(&path, &child_rel, out, bytes, tree)?;
            continue;
        }
        if !kind.is_file() {
            return Err(refuse(
                "archive.entry_type",
                format!("{child_rel:?} is neither a regular file nor a folder"),
                Some(&child_rel),
            ));
        }
        // Early, before reading: the same limits the packed zip is held to.
        if meta.len() > limits.file_bytes {
            return Err(refuse(
                "archive.file_too_large",
                format!(
                    "the file {child_rel:?} is {} bytes, more than the per-file limit of {}",
                    meta.len(),
                    limits.file_bytes
                ),
                Some(&child_rel),
            ));
        }
        *bytes = bytes.saturating_add(meta.len());
        if *bytes > limits.bytes {
            return Err(too_large(tree));
        }
        if out.len() >= limits.files {
            return Err(refuse(
                "archive.too_many_files",
                format!(
                    "the directory holds more than {} files; {} may have at most {}",
                    limits.files, tree.noun, limits.files
                ),
                None,
            ));
        }
        out.push((child_rel, path, executable(&meta)));
    }
    Ok(())
}

#[cfg(unix)]
fn executable(meta: &fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o111 != 0
}

#[cfg(not(unix))]
fn executable(_: &fs::Metadata) -> bool {
    false
}

/// A file's bytes, refusing one that grew past `cap` since it was listed.
fn read_capped(path: &Path, cap: u64) -> io::Result<Vec<u8>> {
    let mut data = Vec::new();
    fs::File::open(path)?.take(cap + 1).read_to_end(&mut data)?;
    if data.len() as u64 > cap {
        return Err(io::Error::other("it grew past the per-file limit"));
    }
    Ok(data)
}
