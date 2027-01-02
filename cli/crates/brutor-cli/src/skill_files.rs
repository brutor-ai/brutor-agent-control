// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The skills in a directory of this computer, and the digest of each one's
//! files (`brutor skills check`). Reading only: nothing is written, moved or
//! run.
//!
//! **What a skill is.** A folder with a `SKILL.md` ([`find`]). Folders
//! without one are looked into, a few levels deep, because some tools do
//! (a category folder). What is below a skill's own folder belongs to that
//! skill, a second `SKILL.md` included, and so changes its digest.
//!
//! **What counts.** Every file ([`read`]), under the name and with the bytes
//! it has here: a file added, a line ending changed, a file renamed gives
//! another digest. Two exceptions, both of which cannot carry an instruction
//! past the check:
//!
//! * `.DS_Store`, which Finder writes into any folder it shows, when it is
//!   what Finder writes (its first bytes) and not executable;
//! * `brutor.skill.yaml` beside the `SKILL.md`, which the portable bundle
//!   digest leaves out by its definition: its own digest is reported, and the
//!   gateway compares it.
//!
//! **Links** are followed, as the tools follow them: what counts is what a
//! tool would read. One that leads back to a folder it is in is refused.
//!
//! **Bounds.** A skill larger than the product stores is not read to the end,
//! and a search ends after [`MAX_FOLDERS`]. What could not be looked at is
//! returned with the reason, never left out.

use std::fs;
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::bundle::{UnpackLimits, check_path};
use crate::skill_archive::{ArchiveLimits, SIDECAR, SKILL_MD, front_matter_name};

/// The most folders looked into below one skills directory.
pub const MAX_FOLDERS: usize = 5_000;
/// The most levels of folders without a `SKILL.md` looked into.
pub const MAX_DEPTH: usize = 6;

/// The first bytes of a `.DS_Store`.
const DS_STORE: &[u8] = b"\x00\x00\x00\x01Bud1";

/// A file of a skill.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HashedFile {
    /// Its path in the skill's folder, `/`-separated.
    pub path: String,
    /// The SHA-256 of its bytes, hex.
    pub sha256: String,
    /// Its size in bytes.
    pub size: u64,
}

/// A skill as it is here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalSkill {
    /// The name its `SKILL.md` states, or why it states none.
    pub name: Result<String, String>,
    /// Its files, sorted by the bytes of their paths.
    pub files: Vec<HashedFile>,
    /// Its portable bundle digest: `sha256:<hex>`.
    pub digest: String,
    /// `sha256:<hex>` of its `brutor.skill.yaml`, when it has one.
    pub settings_digest: Option<String>,
}

/// What [`find`] found below a skills directory.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Found {
    /// The folders with a `SKILL.md`.
    pub skills: Vec<PathBuf>,
    /// The folders right below the directory with no `SKILL.md` in them, nor below.
    pub without: Vec<PathBuf>,
    /// What could not be looked at, and why.
    pub unread: Vec<(PathBuf, String)>,
}

/// The portable bundle digest: `sha256:<hex>` of the listing
/// `brutor-skill-bundle 1`, then `<sha256> <size> <path>` per file, sorted by
/// the bytes of the path.
pub fn bundle_digest(files: &[HashedFile]) -> String {
    let mut rows: Vec<&HashedFile> = files.iter().collect();
    rows.sort_by(|a, b| a.path.as_bytes().cmp(b.path.as_bytes()));
    let mut listing = String::from("brutor-skill-bundle 1\n");
    for f in rows {
        listing.push_str(&format!("{} {} {}\n", f.sha256, f.size, f.path));
    }
    format!("sha256:{:x}", Sha256::digest(listing.as_bytes()))
}

/// Whether `dir` has a `SKILL.md`, in any case: a tool on a file system that
/// ignores case reads `skill.md` too.
fn has_skill_md(entries: &[fs::DirEntry]) -> bool {
    entries
        .iter()
        .any(|e| e.file_name().eq_ignore_ascii_case(SKILL_MD) && !e.path().is_dir())
}

fn entries(dir: &Path) -> io::Result<Vec<fs::DirEntry>> {
    let mut out = fs::read_dir(dir)?.collect::<io::Result<Vec<_>>>()?;
    out.sort_by_key(fs::DirEntry::file_name);
    Ok(out)
}

/// The skills below `root`. `Err`: `root` itself cannot be read.
pub fn find(root: &Path) -> io::Result<Found> {
    let mut out = Found::default();
    let top = entries(root)?;
    if has_skill_md(&top) {
        out.skills.push(root.to_owned());
    }
    let mut budget = MAX_FOLDERS;
    let mut within = vec![fs::canonicalize(root)?];
    for e in top {
        let path = e.path();
        let before = (out.skills.len(), out.unread.len());
        if descend(&path, 1, &mut within, &mut budget, &mut out)
            && before == (out.skills.len(), out.unread.len())
        {
            out.without.push(path);
        }
    }
    Ok(out)
}

/// Look into `path`; whether it is a folder (or a link to nothing).
fn descend(
    path: &Path,
    depth: usize,
    within: &mut Vec<PathBuf>,
    budget: &mut usize,
    out: &mut Found,
) -> bool {
    match fs::metadata(path) {
        Ok(m) if m.is_dir() => {}
        Ok(_) => return false,
        // A link to nothing: no tool reads anything there.
        Err(e) if e.kind() == io::ErrorKind::NotFound => return true,
        Err(e) => {
            out.unread.push((path.to_owned(), e.to_string()));
            return true;
        }
    }
    let real = match fs::canonicalize(path) {
        Ok(p) => p,
        Err(e) => {
            out.unread.push((path.to_owned(), e.to_string()));
            return true;
        }
    };
    if within.contains(&real) {
        // A link back up: everything there is looked at already.
        return true;
    }
    if *budget == 0 {
        if out.unread.last().is_none_or(|(_, why)| why != TOO_MANY) {
            out.unread.push((path.to_owned(), TOO_MANY.to_owned()));
        }
        return true;
    }
    *budget -= 1;
    let children = match entries(path) {
        Ok(c) => c,
        Err(e) => {
            out.unread.push((path.to_owned(), e.to_string()));
            return true;
        }
    };
    if has_skill_md(&children) {
        out.skills.push(path.to_owned());
        return true;
    }
    let folders: Vec<PathBuf> = children
        .iter()
        .map(fs::DirEntry::path)
        .filter(|p| !p.is_file())
        .collect();
    if depth >= MAX_DEPTH {
        if !folders.is_empty() {
            out.unread.push((
                path.to_owned(),
                format!("the folders in it are more than {MAX_DEPTH} levels deep"),
            ));
        }
        return true;
    }
    within.push(real);
    for f in folders {
        descend(&f, depth + 1, within, budget, out);
    }
    within.pop();
    true
}

const TOO_MANY: &str = "this and the folders after it were not looked at: there are too many";

/// Read the skill in `dir`. `Err` says why it could not be read whole.
pub fn read(dir: &Path, limits: &ArchiveLimits) -> Result<LocalSkill, String> {
    let mut w = Walk {
        limits,
        files: Vec::new(),
        bytes: 0,
        entries: 0,
        settings: None,
        skill_md: None,
    };
    let real = fs::canonicalize(dir).map_err(|e| e.to_string())?;
    w.folder(dir, "", &mut vec![real])?;
    w.files
        .sort_by(|a, b| a.path.as_bytes().cmp(b.path.as_bytes()));
    let name = match &w.skill_md {
        None => Err(format!("it has no file named exactly {SKILL_MD}")),
        Some(b) => std::str::from_utf8(b)
            .map_err(|_| format!("{SKILL_MD} is not UTF-8 text"))
            .and_then(front_matter_name),
    };
    Ok(LocalSkill {
        name,
        digest: bundle_digest(&w.files),
        files: w.files,
        settings_digest: w.settings,
    })
}

struct Walk<'a> {
    limits: &'a ArchiveLimits,
    files: Vec<HashedFile>,
    bytes: u64,
    entries: usize,
    settings: Option<String>,
    skill_md: Option<Vec<u8>>,
}

impl Walk<'_> {
    fn folder(&mut self, dir: &Path, rel: &str, within: &mut Vec<PathBuf>) -> Result<(), String> {
        let shown = if rel.is_empty() { "the folder" } else { rel };
        for e in fs::read_dir(dir).map_err(|e| format!("{shown}: {e}"))? {
            let e = e.map_err(|e| format!("{shown}: {e}"))?;
            self.entries += 1;
            if self.entries > self.limits.archive_entries {
                return Err(format!(
                    "it holds more than {} files and folders",
                    self.limits.archive_entries
                ));
            }
            let name = e.file_name();
            let Some(name) = name.to_str() else {
                return Err(format!("{shown} holds a name that is not UTF-8"));
            };
            let child = if rel.is_empty() {
                name.to_owned()
            } else {
                format!("{rel}/{name}")
            };
            let path = e.path();
            let meta = fs::metadata(&path).map_err(|e| format!("{child}: {e}"))?;
            if meta.is_dir() {
                let real = fs::canonicalize(&path).map_err(|e| format!("{child}: {e}"))?;
                if within.contains(&real) {
                    return Err(format!("{child} is a link back to a folder it is in"));
                }
                // An empty folder is in no digest; one too deep is refused
                // here, before a link's loop through siblings can grow.
                if child.split('/').count() >= self.limits.path_segments {
                    return Err(format!(
                        "{child} is more than {} levels deep",
                        self.limits.path_segments - 1
                    ));
                }
                within.push(real);
                self.folder(&path, &child, within)?;
                within.pop();
            } else if meta.is_file() {
                self.file(&path, child, &meta)?;
            } else {
                // A pipe or a device: opening it may block or act.
                return Err(format!("{child} is neither a file nor a folder"));
            }
        }
        Ok(())
    }

    fn file(&mut self, path: &Path, rel: String, meta: &fs::Metadata) -> Result<(), String> {
        // Also what keeps a line break in a name from being read as the
        // listing's next line.
        let rules = UnpackLimits {
            max_path_segments: self.limits.path_segments,
            ..UnpackLimits::SKILL
        };
        check_path(&rel, &rules).map_err(|_| format!("{rel:?} is not a name a skill may hold"))?;
        let too_large = || format!("{rel} is larger than {} bytes", self.limits.file_bytes);
        if meta.len() > self.limits.file_bytes {
            return Err(too_large());
        }
        let mut data = Vec::new();
        fs::File::open(path)
            .and_then(|f| f.take(self.limits.file_bytes + 1).read_to_end(&mut data))
            .map_err(|e| format!("{rel}: {e}"))?;
        let size = data.len() as u64;
        if size > self.limits.file_bytes {
            return Err(too_large());
        }
        self.bytes += size;
        if self.bytes > self.limits.skill_bytes {
            return Err(format!(
                "it holds more than {} bytes",
                self.limits.skill_bytes
            ));
        }
        if rel.rsplit('/').next() == Some(".DS_Store")
            && data.starts_with(DS_STORE)
            && !executable(meta)
        {
            return Ok(());
        }
        let sha256 = format!("{:x}", Sha256::digest(&data));
        if rel == SIDECAR {
            self.settings = Some(format!("sha256:{sha256}"));
            return Ok(());
        }
        if self.files.len() >= self.limits.skill_files {
            return Err(format!(
                "it holds more than {} files",
                self.limits.skill_files
            ));
        }
        if rel == SKILL_MD {
            self.skill_md = Some(data);
        }
        self.files.push(HashedFile {
            path: rel,
            sha256,
            size,
        });
        Ok(())
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;

    const MD: &str = "---\nname: a-skill\ndescription: d\n---\nDo it.\n";

    fn write(p: &Path, bytes: impl AsRef<[u8]>) {
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, bytes).unwrap();
    }

    fn skill() -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        write(&d.path().join("SKILL.md"), MD);
        write(&d.path().join("scripts").join("run.py"), "print(1)\n");
        d
    }

    fn get(d: &Path) -> Result<LocalSkill, String> {
        read(d, &ArchiveLimits::PRODUCT)
    }

    /// The vectors the control plane and the gateway are held to as well.
    #[test]
    fn the_digest_is_the_control_planes_and_the_gateways() {
        let text =
            include_str!("../../../../core-gateway/tests/fixtures/skill_bundle_vectors.json");
        let doc: serde_json::Value = serde_json::from_str(text).unwrap();
        let vectors = doc["vectors"].as_array().unwrap();
        assert!(vectors.len() >= 5);
        for v in vectors {
            let d = tempfile::tempdir().unwrap();
            for (path, b64) in v["files"].as_object().unwrap() {
                let bytes = base64::engine::general_purpose::STANDARD
                    .decode(b64.as_str().unwrap())
                    .unwrap();
                write(
                    &path.split('/').fold(d.path().to_owned(), |p, s| p.join(s)),
                    bytes,
                );
            }
            assert_eq!(get(d.path()).unwrap().digest, v["digest"], "{}", v["what"]);
        }
    }

    #[test]
    fn any_file_added_changed_or_renamed_is_another_digest() {
        let d = skill();
        let before = get(d.path()).unwrap();
        assert_eq!(before.name.as_deref(), Ok("a-skill"));
        assert_eq!(before.files.len(), 2);
        for (name, bytes) in [
            ("extra.md", "Also do this."),
            (".hidden", "x"),
            ("sub/SKILL.md", MD),
            (".git/hooks/pre-commit", "#!/bin/sh\n"),
            // By name alone, or not Finder's: counted.
            (".DS_Store", "#!/bin/sh\necho hi\n"),
            ("Thumbs.db", "x"),
        ] {
            let p = d.path().join(name);
            write(&p, bytes);
            assert_ne!(get(d.path()).unwrap().digest, before.digest, "{name}");
            fs::remove_file(&p).unwrap();
        }
        assert_eq!(get(d.path()).unwrap().digest, before.digest);
        write(&d.path().join("SKILL.md"), MD.replace('\n', "\r\n"));
        let crlf = get(d.path()).unwrap();
        assert_ne!(crlf.digest, before.digest);
        assert_eq!(crlf.name.as_deref(), Ok("a-skill"));
    }

    #[test]
    fn finders_own_file_and_the_settings_file_are_not_in_the_digest() {
        let d = skill();
        let before = get(d.path()).unwrap();
        let finder = d.path().join("scripts").join(".DS_Store");
        write(&finder, b"\x00\x00\x00\x01Bud1\x00\x00\x10\x00");
        write(&d.path().join(SIDECAR), "version: \"1.0.0\"\n");
        let after = get(d.path()).unwrap();
        assert_eq!(after.digest, before.digest);
        assert_eq!(before.settings_digest, None);
        assert_eq!(
            after.settings_digest,
            Some(format!(
                "sha256:{:x}",
                Sha256::digest("version: \"1.0.0\"\n")
            ))
        );
        // A settings file elsewhere is a file like any other.
        write(&d.path().join("scripts").join(SIDECAR), "x");
        assert_ne!(get(d.path()).unwrap().digest, before.digest);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::remove_file(d.path().join("scripts").join(SIDECAR)).unwrap();
            fs::set_permissions(&finder, fs::Permissions::from_mode(0o755)).unwrap();
            assert_ne!(get(d.path()).unwrap().digest, before.digest);
        }
    }

    #[test]
    fn a_header_that_is_broken_still_has_a_digest_and_says_why_there_is_no_name() {
        let d = skill();
        for md in [
            "no header",
            "---\nname: [\n---\n",
            "---\ndescription: d\n---\n",
        ] {
            write(&d.path().join("SKILL.md"), md);
            let s = get(d.path()).unwrap();
            assert!(s.name.is_err(), "{md}");
            assert!(s.digest.starts_with("sha256:"));
        }
        write(&d.path().join("SKILL.md"), b"\xff\xfe");
        assert!(get(d.path()).unwrap().name.is_err());
    }

    #[test]
    fn what_is_too_large_or_too_many_is_said_not_read() {
        let d = skill();
        let small = ArchiveLimits {
            file_bytes: 60,
            skill_bytes: 80,
            skill_files: 3,
            path_segments: 3,
            ..ArchiveLimits::PRODUCT
        };
        assert!(read(d.path(), &small).is_ok());
        let refused = |name: &str, bytes: &[u8], says: &str| {
            let p = d.path().join(name);
            write(&p, bytes);
            let why = read(d.path(), &small).unwrap_err();
            assert!(why.contains(says), "{why}");
            fs::remove_file(&p).unwrap();
        };
        refused("big", &[0; 61], "larger than 60");
        refused("more", &[0; 59], "more than 80 bytes");
        write(&d.path().join("x"), "");
        refused("y", b"", "more than 3 files");
        refused("a/b/c/d", b"", "levels deep");
    }

    #[test]
    fn skills_are_found_in_category_folders_and_the_rest_is_named() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        write(&r.join("one").join("SKILL.md"), MD);
        write(&r.join("one").join("inner").join("SKILL.md"), MD);
        write(&r.join("team").join("two").join("SKILL.md"), MD);
        write(&r.join("three").join("skill.md"), MD);
        write(&r.join("notes").join("readme.txt"), "x");
        write(&r.join("loose.txt"), "x");
        let f = find(r).unwrap();
        // `inner` belongs to `one`.
        assert_eq!(
            f.skills,
            [r.join("one"), r.join("team").join("two"), r.join("three")]
        );
        assert_eq!(f.without, [r.join("notes")]);
        assert!(f.unread.is_empty());
        // Deeper than is looked: said.
        let deep = (0..MAX_DEPTH + 1).fold(r.join("deep"), |p, i| p.join(i.to_string()));
        write(&deep.join("SKILL.md"), MD);
        let f = find(r).unwrap();
        assert_eq!(f.unread.len(), 1, "{f:?}");
        assert!(find(&r.join("absent")).is_err());
        // The directory itself a skill, and others in it.
        write(&r.join("SKILL.md"), MD);
        assert_eq!(find(r).unwrap().skills.len(), 4);
    }

    #[cfg(unix)]
    #[test]
    fn links_are_followed_and_a_loop_ends() {
        use std::os::unix::fs::symlink;
        let d = tempfile::tempdir().unwrap();
        let elsewhere = skill();
        let digest = get(elsewhere.path()).unwrap().digest;
        let root = d.path().join("skills");
        fs::create_dir(&root).unwrap();
        symlink(elsewhere.path(), root.join("linked")).unwrap();
        symlink(d.path().join("nothing"), root.join("dangling")).unwrap();
        symlink(&root, root.join("loop")).unwrap();
        fs::create_dir(root.join("cat")).unwrap();
        symlink(&root, root.join("cat").join("up")).unwrap();
        let f = find(&root).unwrap();
        assert_eq!(f.skills, [root.join("linked")]);
        assert!(f.unread.is_empty(), "{f:?}");
        assert_eq!(get(&root.join("linked")).unwrap().digest, digest);
        // Inside a skill: a file's link is the file it leads to.
        let run = elsewhere.path().join("scripts").join("run.py");
        write(&d.path().join("real.py"), "print(1)\n");
        fs::remove_file(&run).unwrap();
        symlink(d.path().join("real.py"), &run).unwrap();
        assert_eq!(get(elsewhere.path()).unwrap().digest, digest);
        write(&d.path().join("real.py"), "print(2)\n");
        assert_ne!(get(elsewhere.path()).unwrap().digest, digest);
        // A loop and a link to nothing: not read, and said.
        symlink(elsewhere.path(), elsewhere.path().join("me")).unwrap();
        assert!(get(elsewhere.path()).unwrap_err().contains("link back"));
        fs::remove_file(elsewhere.path().join("me")).unwrap();
        fs::remove_file(d.path().join("real.py")).unwrap();
        assert!(get(elsewhere.path()).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn a_name_with_a_line_break_a_pipe_and_a_closed_folder_are_said() {
        use std::os::unix::fs::PermissionsExt;
        let d = skill();
        let odd = d.path().join("x\n0 0 y");
        write(&odd, "");
        assert!(get(d.path()).unwrap_err().contains("not a name"));
        fs::remove_file(&odd).unwrap();
        let socket = std::os::unix::net::UnixListener::bind(d.path().join("s"));
        if socket.is_ok() {
            assert!(get(d.path()).unwrap_err().contains("neither a file"));
            fs::remove_file(d.path().join("s")).unwrap();
        }
        let closed = d.path().join("scripts");
        fs::set_permissions(&closed, fs::Permissions::from_mode(0o000)).unwrap();
        // (A superuser reads it all the same.)
        let as_root = fs::read_dir(&closed).is_ok();
        let r = get(d.path());
        fs::set_permissions(&closed, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(as_root || r.unwrap_err().contains("scripts"));
    }
}
