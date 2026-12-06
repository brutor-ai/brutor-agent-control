// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Unpacking a skill bundle (a zip) safely.
//!
//! The archive is checked whole, from its central directory, before anything
//! is written, and every rule refuses rather than repairs:
//!
//! * **Paths.** Each entry name is UTF-8, relative, `/`-separated, with no
//!   empty, `.` or `..` segment, no backslash, colon or control character, no
//!   segment a Windows file system would rename (`CON`, `NUL`, `COM1`, a
//!   trailing dot or space), and at most [`UnpackLimits::max_path_segments`]
//!   segments. Two entries may not name the same path, even differing only
//!   in case (they would overwrite each other on macOS and Windows), not
//!   even a directory, and a
//!   file may not also be a directory of another entry.
//! * **Kinds.** Regular files and directories only: no symbolic link, no
//!   encrypted entry.
//! * **Sizes.** Limits on entries, files, bytes per file and bytes in all,
//!   checked against the declared sizes first and then against the bytes
//!   actually decompressed (a forged size does not get past them). Each
//!   entry's CRC-32 is verified as it is read.
//!
//! Files are written into a new temporary directory beside the target,
//! created by this process (so nothing in it can be a planted link), with
//! `create_new`, mode 0644 (0755 when the entry is executable; never setuid);
//! the directory is renamed onto the target only when every entry is written.
//! The target must not exist: a failed unpack leaves nothing behind, and a
//! successful one never mixes with older files.

use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

/// Limits of one unpack.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnpackLimits {
    /// The most entries (files and directories).
    pub max_entries: usize,
    /// The most files.
    pub max_files: usize,
    /// The most bytes of one file, uncompressed.
    pub max_file_bytes: u64,
    /// The most bytes of all files, uncompressed.
    pub max_total_bytes: u64,
    /// The most segments of one path.
    pub max_path_segments: usize,
}

impl UnpackLimits {
    /// The product's limits on one skill (the control plane's
    /// `app/constants/agent_skill.py`): 512 files, 10 MB a file, 30 MB in
    /// all, 12 path segments; entries at most the files plus their directories.
    pub const SKILL: UnpackLimits = UnpackLimits {
        max_entries: 5_120,
        max_files: 512,
        max_file_bytes: 10_000_000,
        max_total_bytes: 30_000_000,
        max_path_segments: 12,
    };
}

impl Default for UnpackLimits {
    fn default() -> Self {
        Self::SKILL
    }
}

/// What an unpack wrote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unpacked {
    /// The files, relative to the target, `/`-separated, sorted.
    pub files: Vec<String>,
    /// Their bytes in all.
    pub total_bytes: u64,
}

/// Why a bundle was refused.
#[derive(Debug, thiserror::Error)]
pub enum UnpackError {
    /// Not a readable zip.
    #[error("the bundle is not a valid zip archive: {0}")]
    NotAZip(String),
    /// An entry's path is unsafe.
    #[error("the bundle holds an unsafe path {path:?}: {reason}")]
    UnsafePath {
        /// The entry name, lossily decoded.
        path: String,
        /// Why.
        reason: &'static str,
    },
    /// Two entries name one path.
    #[error("the bundle names {path:?} twice (paths that differ only in case are the same path)")]
    Duplicate {
        /// The second entry's name.
        path: String,
    },
    /// An entry is a symbolic link, encrypted, or of another kind.
    #[error("the bundle holds {path:?}, {reason}")]
    UnsupportedEntry {
        /// The entry name.
        path: String,
        /// What it is.
        reason: &'static str,
    },
    /// A limit was exceeded.
    #[error("the bundle exceeds the limit on {what}: more than {limit}")]
    TooLarge {
        /// Which limit.
        what: &'static str,
        /// Its value.
        limit: u64,
    },
    /// An entry's data is damaged (a CRC mismatch, a truncated stream).
    #[error("the bundle's entry {path:?} is damaged: {detail}")]
    Damaged {
        /// The entry name.
        path: String,
        /// The reader's error.
        detail: String,
    },
    /// The target already exists.
    #[error("{} already exists: unpacking never writes into an existing directory", .0.display())]
    TargetExists(PathBuf),
    /// The target has no parent directory to unpack beside.
    #[error("{} has no parent directory", .0.display())]
    NoParent(PathBuf),
    /// Writing failed.
    #[error("{}: {source}", path.display())]
    Io {
        /// The path.
        path: PathBuf,
        /// The error.
        source: io::Error,
    },
}

struct Planned {
    index: usize,
    path: String,
    dir: bool,
    executable: bool,
}

/// Unpack the zip `bytes` into the new directory `target` under `limits`.
pub fn unpack_zip(
    bytes: &[u8],
    target: &Path,
    limits: &UnpackLimits,
) -> Result<Unpacked, UnpackError> {
    let mut archive = zip::ZipArchive::new(io::Cursor::new(bytes))
        .map_err(|e| UnpackError::NotAZip(e.to_string()))?;
    let plan = plan(&mut archive, limits)?;

    let io_err = |path: &Path| {
        let path = path.to_owned();
        move |source| UnpackError::Io { path, source }
    };
    let staging = stage(target)?;

    let mut files = Vec::new();
    let mut total: u64 = 0;
    for entry in &plan {
        let out = entry
            .path
            .split('/')
            .fold(staging.path().to_owned(), |p, s| p.join(s));
        if entry.dir {
            fs::create_dir_all(&out).map_err(io_err(&out))?;
            continue;
        }
        if let Some(dir) = out.parent() {
            fs::create_dir_all(dir).map_err(io_err(dir))?;
        }
        let mut zf = archive
            .by_index(entry.index)
            .map_err(|e| UnpackError::Damaged {
                path: entry.path.clone(),
                detail: e.to_string(),
            })?;
        let mut file = create_new(&out, entry.executable).map_err(io_err(&out))?;
        let left = limits.max_total_bytes - total;
        let cap = limits.max_file_bytes.min(left);
        let written = copy_capped(&mut zf, &mut file, cap).map_err(|e| match e {
            CopyError::Read(e) => UnpackError::Damaged {
                path: entry.path.clone(),
                detail: e.to_string(),
            },
            CopyError::Write(source) => UnpackError::Io {
                path: out.clone(),
                source,
            },
            CopyError::Over if cap == limits.max_file_bytes => UnpackError::TooLarge {
                what: "bytes of one file",
                limit: limits.max_file_bytes,
            },
            CopyError::Over => UnpackError::TooLarge {
                what: "bytes in all",
                limit: limits.max_total_bytes,
            },
        })?;
        file.sync_all().map_err(io_err(&out))?;
        total += written;
        files.push(entry.path.clone());
    }

    commit(staging, target)?;
    files.sort();
    Ok(Unpacked {
        files,
        total_bytes: total,
    })
}

fn plan(
    archive: &mut zip::ZipArchive<io::Cursor<&[u8]>>,
    limits: &UnpackLimits,
) -> Result<Vec<Planned>, UnpackError> {
    if archive.len() > limits.max_entries {
        return Err(UnpackError::TooLarge {
            what: "entries",
            limit: limits.max_entries as u64,
        });
    }
    // The reader keeps one of two entries of one name: refuse the archive instead.
    if archive.has_duplicate_names() {
        return Err(UnpackError::Duplicate {
            path: "an entry of the central directory".into(),
        });
    }
    let mut out = Vec::with_capacity(archive.len());
    // every path, case-folded
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut file_paths: BTreeSet<String> = BTreeSet::new();
    let mut declared: u64 = 0;
    let mut file_count = 0usize;
    for index in 0..archive.len() {
        let zf = archive
            .by_index_raw(index)
            .map_err(|e| UnpackError::NotAZip(e.to_string()))?;
        let raw = String::from_utf8_lossy(zf.name_raw()).into_owned();
        let name = std::str::from_utf8(zf.name_raw()).map_err(|_| UnpackError::UnsafePath {
            path: raw.clone(),
            reason: "the name is not UTF-8",
        })?;
        let dir = name.ends_with('/');
        let path = check_path(name.strip_suffix('/').unwrap_or(name), limits)?;
        if zf.encrypted() {
            return Err(UnpackError::UnsupportedEntry {
                path: raw,
                reason: "an encrypted entry",
            });
        }
        if zf.is_symlink() {
            return Err(UnpackError::UnsupportedEntry {
                path: raw,
                reason: "a symbolic link",
            });
        }
        let mode = zf.unix_mode();
        if let Some(m) = mode {
            let kind = m & 0o170_000;
            let expected = if dir { 0o040_000 } else { 0o100_000 };
            // 0: archivers that record permission bits only
            if kind != 0 && kind != expected {
                return Err(UnpackError::UnsupportedEntry {
                    path: raw,
                    reason: "neither a regular file nor a directory",
                });
            }
        }
        let folded = path.to_lowercase();
        if !seen.insert(folded.clone()) {
            return Err(UnpackError::Duplicate { path: raw });
        }
        if !dir {
            file_count += 1;
            if file_count > limits.max_files {
                return Err(UnpackError::TooLarge {
                    what: "files",
                    limit: limits.max_files as u64,
                });
            }
            if zf.size() > limits.max_file_bytes {
                return Err(UnpackError::TooLarge {
                    what: "bytes of one file",
                    limit: limits.max_file_bytes,
                });
            }
            declared = declared.saturating_add(zf.size());
            if declared > limits.max_total_bytes {
                return Err(UnpackError::TooLarge {
                    what: "bytes in all",
                    limit: limits.max_total_bytes,
                });
            }
            file_paths.insert(folded);
        }
        out.push(Planned {
            index,
            path,
            dir,
            executable: !dir && mode.is_some_and(|m| m & 0o111 != 0),
        });
    }
    // A file may not be a directory of another entry: `a` and `a/b`.
    for entry in &out {
        let folded = entry.path.to_lowercase();
        let mut prefix = folded.as_str();
        while let Some((head, _)) = prefix.rsplit_once('/') {
            if file_paths.contains(head) {
                return Err(UnpackError::Duplicate {
                    path: entry.path.clone(),
                });
            }
            prefix = head;
        }
    }
    // Directories before the files in them; otherwise the archive's order.
    out.sort_by_key(|e| (!e.dir, e.index));
    Ok(out)
}

/// One file of a skill delivered file by file (the MCP Skills extension's
/// `resources/read`), to unpack by [`unpack_files`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LooseFile {
    /// Its path, relative, `/`-separated.
    pub path: String,
    /// Its bytes.
    pub bytes: Vec<u8>,
    /// Written with mode 0755 (a script the skill runs).
    pub executable: bool,
}

/// Unpack `files` into the new directory `target` under `limits`, by the
/// rules of [`unpack_zip`]: every path checked, no two naming one path (in
/// any case), no file that is another's directory, the limits on files and
/// bytes, written with `create_new` into a staging directory renamed onto
/// the target only when every file is written.
pub fn unpack_files(
    files: &[LooseFile],
    target: &Path,
    limits: &UnpackLimits,
) -> Result<Unpacked, UnpackError> {
    if files.len() > limits.max_files {
        return Err(UnpackError::TooLarge {
            what: "files",
            limit: limits.max_files as u64,
        });
    }
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut total: u64 = 0;
    for f in files {
        let path = check_path(&f.path, limits)?;
        if !seen.insert(path.to_lowercase()) {
            return Err(UnpackError::Duplicate { path });
        }
        let len = f.bytes.len() as u64;
        if len > limits.max_file_bytes {
            return Err(UnpackError::TooLarge {
                what: "bytes of one file",
                limit: limits.max_file_bytes,
            });
        }
        total = total.saturating_add(len);
        if total > limits.max_total_bytes {
            return Err(UnpackError::TooLarge {
                what: "bytes in all",
                limit: limits.max_total_bytes,
            });
        }
    }
    for f in files {
        let folded = f.path.to_lowercase();
        let mut prefix = folded.as_str();
        while let Some((head, _)) = prefix.rsplit_once('/') {
            if seen.contains(head) {
                return Err(UnpackError::Duplicate {
                    path: f.path.clone(),
                });
            }
            prefix = head;
        }
    }
    let staging = stage(target)?;
    let io_err = |path: &Path| {
        let path = path.to_owned();
        move |source| UnpackError::Io { path, source }
    };
    for f in files {
        let out = f
            .path
            .split('/')
            .fold(staging.path().to_owned(), |p, s| p.join(s));
        if let Some(dir) = out.parent() {
            fs::create_dir_all(dir).map_err(io_err(dir))?;
        }
        let mut file = create_new(&out, f.executable).map_err(io_err(&out))?;
        file.write_all(&f.bytes).map_err(io_err(&out))?;
        file.sync_all().map_err(io_err(&out))?;
    }
    commit(staging, target)?;
    let mut names: Vec<String> = files.iter().map(|f| f.path.clone()).collect();
    names.sort();
    Ok(Unpacked {
        files: names,
        total_bytes: total,
    })
}

/// A new staging directory beside `target`, which must not exist.
fn stage(target: &Path) -> Result<tempfile::TempDir, UnpackError> {
    match fs::symlink_metadata(target) {
        Ok(_) => return Err(UnpackError::TargetExists(target.to_owned())),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(source) => {
            return Err(UnpackError::Io {
                path: target.to_owned(),
                source,
            });
        }
    }
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| UnpackError::NoParent(target.to_owned()))?;
    fs::create_dir_all(parent).map_err(|source| UnpackError::Io {
        path: parent.to_owned(),
        source,
    })?;
    tempfile::Builder::new()
        .prefix(".brutor-unpack-")
        .tempdir_in(parent)
        .map_err(|source| UnpackError::Io {
            path: parent.to_owned(),
            source,
        })
}

/// Rename the staged directory onto `target`; nothing half-written stays.
fn commit(staging: tempfile::TempDir, target: &Path) -> Result<(), UnpackError> {
    let staged = staging.keep();
    if let Err(source) = fs::rename(&staged, target) {
        let _ = fs::remove_dir_all(&staged);
        return Err(UnpackError::Io {
            path: target.to_owned(),
            source,
        });
    }
    Ok(())
}

const WINDOWS_RESERVED: [&str; 22] = [
    "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8",
    "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
];

pub(crate) fn check_path(name: &str, limits: &UnpackLimits) -> Result<String, UnpackError> {
    let bad = |reason: &'static str| UnpackError::UnsafePath {
        path: name.to_owned(),
        reason,
    };
    if name.is_empty() {
        return Err(bad("an empty name"));
    }
    if name.starts_with('/') {
        return Err(bad("an absolute path"));
    }
    if name.contains('\\') {
        return Err(bad("a backslash"));
    }
    if name.contains(':') {
        return Err(bad("a colon (a drive letter or an alternate data stream)"));
    }
    if name.chars().any(char::is_control) {
        return Err(bad("a control character"));
    }
    let segments: Vec<&str> = name.split('/').collect();
    if segments.len() > limits.max_path_segments {
        return Err(bad("too many path segments"));
    }
    for s in &segments {
        match *s {
            "" => return Err(bad("an empty path segment")),
            "." | ".." => return Err(bad("a '.' or '..' segment")),
            _ => {}
        }
        if s.ends_with('.') || s.ends_with(' ') {
            return Err(bad("a segment ending in a dot or a space"));
        }
        let stem = s
            .split('.')
            .next()
            .unwrap_or(s)
            .trim_end()
            .to_ascii_lowercase();
        if WINDOWS_RESERVED.contains(&stem.as_str()) {
            return Err(bad("a reserved Windows device name"));
        }
        if s.chars()
            .any(|c| matches!(c, '<' | '>' | '"' | '|' | '?' | '*'))
        {
            return Err(bad("a character Windows does not allow in a name"));
        }
    }
    Ok(name.to_owned())
}

fn create_new(path: &Path, executable: bool) -> io::Result<fs::File> {
    let mut o = OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(if executable { 0o755 } else { 0o644 });
    }
    #[cfg(not(unix))]
    let _ = executable;
    o.open(path)
}

enum CopyError {
    Read(io::Error),
    Write(io::Error),
    Over,
}

/// Copy at most `cap` bytes; one byte more is [`CopyError::Over`].
fn copy_capped(from: &mut impl Read, to: &mut impl Write, cap: u64) -> Result<u64, CopyError> {
    let mut buf = [0u8; 64 * 1024];
    let mut n: u64 = 0;
    loop {
        let got = match from.read(&mut buf) {
            Ok(0) => return Ok(n),
            Ok(got) => got,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(CopyError::Read(e)),
        };
        n += got as u64;
        if n > cap {
            return Err(CopyError::Over);
        }
        to.write_all(&buf[..got]).map_err(CopyError::Write)?;
    }
}
