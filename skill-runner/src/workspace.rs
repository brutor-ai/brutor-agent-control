// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! A run's directories, and the session data a workflow's runs share.
//!
//! Every run gets directories of its own, created fresh and removed when it
//! ends ([`RunDir`]): `code`, the version's verified files (read-only to the
//! script and its working directory), and `data` (an `execute`'s data
//! directory). Each script's `HOME` and `TMPDIR` are further fresh
//! directories (`Sandbox::scratch_dir`). Nothing a run writes there is seen
//! by any other run.
//!
//! The one thing runs share is a data directory (`SKILL_DATA_DIR`): for L3
//! `skills__run_script`, `<root>/<tenant>/<session>/<skill>`, so the runs of
//! one skill in one workflow session can pass files to each other (and no
//! other skill, session or tenant sees them); for `execute`, one of that
//! execution's own. It is never on an interpreter's search path: code runs
//! only from `code`. This module owns the ONE persistence surface the runner
//! has, so it is where path-traversal and tenant-isolation are enforced:
//!
//! * `tenant_id` and `session_id` are encoded to a single safe path segment
//!   each — the encoding is injective (no collisions) and cannot contain `/`,
//!   `\`, `.` or `..`, so an attacker-controlled id can never escape the root
//!   or reach another tenant's tree.
//! * Every seeded file (asset / resource / script) is written under its path
//!   (normal form, `paths.rs`) without following a link ([`write_file`]).
//! * Workspaces older than a TTL are garbage-collected (best-effort): the
//!   tenant's own at each of its runs, and every tenant's every
//!   [`GC_INTERVAL`], so the files of a tenant that never runs a skill again
//!   (one that was deleted, say) go too. A per-tenant session cap bounds
//!   growth within the TTL; what
//!   a run and a tenant may hold at once is bounded by the workspace limits
//!   (`quota.rs`), and a `run_script` works on a copy of its session folder
//!   that replaces it only within them.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

/// Max session workspaces kept per tenant (oldest reaped beyond this).
const MAX_SESSIONS_PER_TENANT: usize = 64;

/// The longest segment [`safe_component`] writes: well inside a file name's
/// 255 bytes (`NAME_MAX`).
pub const MAX_COMPONENT_BYTES: usize = 200;

/// The first character of a long id's segment ([`safe_component`]). The
/// escaping never writes it (`=` is escaped as `_3d`), so a hashed segment is
/// never a short id's.
pub const HASHED_MARK: char = '=';

/// The length of a session workspace key: `ws-` and 64 lowercase hex digits,
/// the HMAC-SHA256 the Core Gateway derives
/// (`skill_runner_client::session_workspace_key`).
pub const SESSION_KEY_LEN: usize = 67;

/// Whether `s` is a session workspace key as the Core Gateway derives it.
/// The runner refuses any other `session_id` (it never names a folder of
/// its own choosing), so the session segment is always the key itself.
pub fn is_session_key(s: &str) -> bool {
    s.len() == SESSION_KEY_LEN
        && s.starts_with("ws-")
        && s.as_bytes()[3..]
            .iter()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Encode an arbitrary id (tenant, session, skill) into ONE safe path
/// segment.
///
/// Keeps `[A-Za-z0-9-]` verbatim and escapes every other byte as `_<hex>`.
/// Because `_` is itself escaped, the escaping is injective (distinct inputs
/// give distinct outputs, so two sessions never collide) and the result can
/// never be `.`, `..`, start with `.` (the runner's own folders), or contain
/// a path separator: traversal is structurally impossible.
///
/// An id whose escaped form would pass [`MAX_COMPONENT_BYTES`] (a tenant id
/// may be 255 characters, and a byte can take three) is never cut short,
/// which would let two ids alike in their first characters share a folder:
/// its segment is [`HASHED_MARK`] and the SHA-256 (hex) of the id, which no
/// escaped segment starts with. Distinct ids collide only by a SHA-256
/// collision.
pub fn safe_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' => out.push(b as char),
            _ => {
                out.push('_');
                out.push_str(&format!("{b:02x}"));
            }
        }
    }
    if out.is_empty() {
        out.push('0');
    }
    if out.len() > MAX_COMPONENT_BYTES {
        return format!("{HASHED_MARK}{}", crate::manifest::sha256_hex(s.as_bytes()));
    }
    out
}

/// Open the folder `name` of `dir` without following a link, as a
/// descriptor for the `*at` calls below.
///
/// Two independent guards, so neither a planted link nor a runtime that
/// follows one despite `O_NOFOLLOW` can redirect a write: the descriptor is
/// opened `O_PATH | O_DIRECTORY | O_NOFOLLOW` (on Linux; gVisor follows a
/// link for `O_DIRECTORY | O_NOFOLLOW` without `O_PATH`), and it must be the
/// very directory `fstatat(AT_SYMLINK_NOFOLLOW)` saw (same device and inode),
/// so a link, or a swap between the two calls, is refused with `ELOOP`.
#[cfg(unix)]
fn open_folder<Fd: rustix::fd::AsFd>(dir: Fd, name: &str) -> std::io::Result<rustix::fd::OwnedFd> {
    use rustix::fs::{AtFlags, FileType, Mode, OFlags, fstat, openat, statat};
    #[cfg(target_os = "linux")]
    let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    #[cfg(not(target_os = "linux"))]
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let seen = statat(&dir, name, AtFlags::SYMLINK_NOFOLLOW)?;
    if FileType::from_raw_mode(seen.st_mode) != FileType::Directory {
        return Err(rustix::io::Errno::LOOP.into());
    }
    let fd = openat(&dir, name, flags, Mode::empty())?;
    let opened = fstat(&fd)?;
    if opened.st_dev != seen.st_dev
        || opened.st_ino != seen.st_ino
        || FileType::from_raw_mode(opened.st_mode) != FileType::Directory
    {
        return Err(rustix::io::Errno::LOOP.into());
    }
    Ok(fd)
}

/// Write `content` at `path` (normal form, see `paths.rs`) inside the
/// workspace `root`, creating its folders (0700).
///
/// Every step is relative to a folder descriptor opened without following a
/// link ([`open_folder`]), and the file is created new
/// (`O_CREAT | O_EXCL | O_NOFOLLOW`, 0600) after any entry of that name is
/// unlinked. A link an earlier script of the same session planted (a folder
/// or the file itself pointing outside) is therefore never followed: the
/// write lands in the workspace or fails. The sandbox's private root (and
/// Landlock, where the kernel has it) is the backstop.
#[cfg(unix)]
pub fn write_file(root: &Path, path: &str, content: &[u8]) -> std::io::Result<()> {
    use rustix::fs::{AtFlags, Mode, OFlags, mkdirat, openat, unlinkat};
    use std::io::Write as _;

    crate::paths::check(path).map_err(|r| std::io::Error::other(r.message))?;
    let root_flags = OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::RDONLY;
    let mut dir = openat(rustix::fs::CWD, root, root_flags, Mode::empty())?;
    let segments: Vec<&str> = path.split('/').collect();
    let (name, folders) = segments.split_last().expect("a path has a segment");
    for folder in folders {
        match mkdirat(&dir, *folder, Mode::RWXU) {
            Ok(()) | Err(rustix::io::Errno::EXIST) => {}
            Err(e) => return Err(e.into()),
        }
        dir = open_folder(&dir, folder)?;
    }
    match unlinkat(&dir, *name, AtFlags::empty()) {
        Ok(()) | Err(rustix::io::Errno::NOENT) => {}
        Err(e) => return Err(e.into()),
    }
    let fd = openat(
        &dir,
        *name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    )?;
    let mut file = std::fs::File::from(fd);
    file.write_all(content)?;
    Ok(())
}

/// Remove the file at `path` inside `root`, never following a link.
#[cfg(unix)]
pub fn remove_file(root: &Path, path: &str) {
    use rustix::fs::{AtFlags, Mode, OFlags, openat, unlinkat};
    let root_flags = OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::RDONLY;
    let Ok(mut dir) = openat(rustix::fs::CWD, root, root_flags, Mode::empty()) else {
        return;
    };
    let segments: Vec<&str> = path.split('/').collect();
    let Some((name, folders)) = segments.split_last() else {
        return;
    };
    for folder in folders {
        match open_folder(&dir, folder) {
            Ok(d) => dir = d,
            Err(_) => return,
        }
    }
    let _ = unlinkat(&dir, *name, AtFlags::empty());
}

/// Removes a directory (and everything a script left in it, links never
/// followed) when dropped.
pub struct DirCleanup(pub PathBuf);
impl Drop for DirCleanup {
    fn drop(&mut self) {
        crate::diskwatch::remove_tree(&self.0);
    }
}

/// A run's own directories, `<root>/.run/<id>/{code,data}`, removed (with
/// everything in them) when dropped. `.run` cannot collide with a tenant's
/// directory: [`safe_component`] escapes `.`.
pub struct RunDir {
    /// The version's files, written by the runner; read-only to the script.
    pub code: PathBuf,
    /// A data directory of this run only (an `execute`'s scripts share it).
    pub data: PathBuf,
    _cleanup: DirCleanup,
}

impl RunDir {
    pub fn create(root: &Path) -> std::io::Result<Self> {
        let base = root
            .join(".run")
            .join(ulid::Ulid::new().to_string().to_ascii_lowercase());
        let code = base.join("code");
        let data = base.join("data");
        std::fs::create_dir_all(&code)?;
        std::fs::create_dir_all(&data)?;
        for d in [&base, &code, &data] {
            set_private_perms(d);
        }
        Ok(Self {
            code,
            data,
            _cleanup: DirCleanup(base),
        })
    }
}

/// Whether `name`, in the workspace root, is one of the runner's own
/// folders (runs, their HOME and TMPDIR, the self-test) rather than a
/// tenant's: a tenant's is a [`safe_component`], which never starts with
/// `.`.
pub fn is_runner_folder(name: &str) -> bool {
    name == ".run" || name == ".tmp" || name.starts_with(".self-test-")
}

/// Remove the run, temporary and self-test directories under `root` (at
/// start, before any run of this process exists).
pub fn remove_leftover_runs(root: &Path) {
    let Ok(entries) = std::fs::read_dir(root) else {
        return;
    };
    for e in entries.flatten() {
        let name = e.file_name();
        let name = name.to_string_lossy();
        if is_runner_folder(&name) {
            match e.file_type() {
                Ok(t) if t.is_dir() => crate::diskwatch::remove_tree(&e.path()),
                _ => {
                    let _ = std::fs::remove_file(e.path());
                }
            }
        }
    }
}

/// The data directory the runs of `skill_id` in a session share:
/// `<session>/<skill>`, created if missing. The session's own modification
/// time is refreshed, so its TTL counts from its last use.
pub fn session_data_dir(session: &Path, skill_id: &str) -> std::io::Result<PathBuf> {
    let dir = session.join(safe_component(skill_id));
    std::fs::create_dir_all(&dir)?;
    set_private_perms(&dir);
    let _ = std::fs::File::open(session).and_then(|f| f.set_modified(SystemTime::now()));
    Ok(dir)
}

/// The workspace directory for a (tenant, session) pair. Pure path derivation —
/// does not touch the filesystem.
pub fn session_dir(root: &Path, tenant_id: &str, session_id: &str) -> PathBuf {
    root.join(safe_component(tenant_id))
        .join(safe_component(session_id))
}

/// Ensure the session workspace exists (creating `<root>/<tenant>/<session>`),
/// returning its path. Also enforces the per-tenant session cap and the TTL GC.
pub fn ensure_session(
    root: &Path,
    tenant_id: &str,
    session_id: &str,
    ttl_secs: u64,
) -> std::io::Result<PathBuf> {
    let tenant_dir = root.join(safe_component(tenant_id));
    // Reap expired sessions (best-effort) before creating a new one.
    gc_tenant(&tenant_dir, ttl_secs);
    enforce_session_cap(&tenant_dir);

    let dir = tenant_dir.join(safe_component(session_id));
    std::fs::create_dir_all(&dir)?;
    set_private_perms(&dir);
    Ok(dir)
}

/// Most entries [`list_files`] reports.
pub const MAX_LISTED_FILES: usize = 1000;

/// The regular files in a workspace, as `/`-separated paths relative to it
/// (for reporting what a script produced), sorted. Links are not followed.
pub fn list_files(dir: &Path) -> Vec<String> {
    fn walk(base: &Path, rel: &str, out: &mut Vec<String>, depth: usize) {
        if depth > 32 || out.len() >= MAX_LISTED_FILES {
            return;
        }
        let Ok(entries) = std::fs::read_dir(base.join(rel)) else {
            return;
        };
        for e in entries.flatten() {
            let Ok(t) = e.file_type() else { continue };
            let name = e.file_name().to_string_lossy().to_string();
            let path = if rel.is_empty() {
                name
            } else {
                format!("{rel}/{name}")
            };
            if t.is_file() {
                if out.len() < MAX_LISTED_FILES {
                    out.push(path);
                }
            } else if t.is_dir() {
                walk(base, &path, out, depth + 1);
            }
        }
    }
    let mut names = Vec::new();
    walk(dir, "", &mut names, 0);
    names.sort();
    names
}

/// How often every tenant's expired sessions are removed.
pub const GC_INTERVAL: Duration = Duration::from_secs(600);

/// GC every tenant's expired sessions under `root` (best-effort), and the
/// folder of a tenant that has none left: its name is the tenant's id. The
/// runner's own folders (runs in progress) are not looked into.
pub fn gc_all(root: &Path, ttl_secs: u64) {
    let Ok(entries) = std::fs::read_dir(root) else {
        return;
    };
    for e in entries.flatten() {
        let is_folder = e.file_type().is_ok_and(|t| t.is_dir());
        if !is_folder || is_runner_folder(&e.file_name().to_string_lossy()) {
            continue;
        }
        gc_tenant(&e.path(), ttl_secs);
        // Removes an empty folder only. A run that starts now makes it anew.
        let _ = std::fs::remove_dir(e.path());
    }
}

/// Remove session dirs under one tenant dir whose mtime is older than the TTL.
fn gc_tenant(tenant_dir: &Path, ttl_secs: u64) {
    let ttl = Duration::from_secs(ttl_secs);
    let now = SystemTime::now();
    if let Ok(entries) = std::fs::read_dir(tenant_dir) {
        for e in entries.flatten() {
            let Ok(meta) = e.metadata() else { continue };
            if !meta.is_dir() {
                continue;
            }
            let expired = meta
                .modified()
                .ok()
                .and_then(|m| now.duration_since(m).ok())
                .map(|age| age > ttl)
                .unwrap_or(false);
            if expired {
                crate::diskwatch::remove_tree(&e.path());
            }
        }
    }
}

/// Keep at most `MAX_SESSIONS_PER_TENANT` session dirs, reaping the oldest.
fn enforce_session_cap(tenant_dir: &Path) {
    let mut dirs: Vec<(SystemTime, PathBuf)> = Vec::new();
    if let Ok(entries) = std::fs::read_dir(tenant_dir) {
        for e in entries.flatten() {
            if let Ok(meta) = e.metadata()
                && meta.is_dir()
            {
                let mtime = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
                dirs.push((mtime, e.path()));
            }
        }
    }
    if dirs.len() > MAX_SESSIONS_PER_TENANT {
        dirs.sort_by_key(|(t, _)| *t); // oldest first
        let excess = dirs.len() - MAX_SESSIONS_PER_TENANT;
        for (_, path) in dirs.into_iter().take(excess) {
            crate::diskwatch::remove_tree(&path);
        }
    }
}

#[cfg(unix)]
pub fn set_private_perms(dir: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
}

#[cfg(not(unix))]
pub fn set_private_perms(_dir: &Path) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_files_of_a_tenant_that_never_runs_again_go_after_the_ttl() {
        let root = std::env::temp_dir().join(format!("brutor-ws-gc-{}", ulid::Ulid::new()));
        let old = SystemTime::now() - Duration::from_secs(7200);
        for (tenant, last_used) in [("ten-gone", old), ("ten-here", SystemTime::now())] {
            let session = ensure_session(&root, tenant, "ws-1", 3600).unwrap();
            write_file(&session, "skill/data.csv", b"a customer's data").unwrap();
            std::fs::File::open(&session)
                .and_then(|f| f.set_modified(last_used))
                .unwrap();
        }
        let running = RunDir::create(&root).unwrap();
        std::fs::File::open(running.code.parent().unwrap())
            .and_then(|f| f.set_modified(old))
            .unwrap();

        gc_all(&root, 3600);

        assert!(!root.join("ten-gone").exists(), "nobody ran it again");
        assert!(
            session_dir(&root, "ten-here", "ws-1")
                .join("skill/data.csv")
                .exists()
        );
        assert!(running.code.exists(), "a run in progress is not a session");
        drop(running);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_folder_that_is_a_link_is_never_entered() {
        let base = std::env::temp_dir().join(format!("brutor-ws-link-{}", ulid::Ulid::new()));
        let root = base.join("ws");
        let outside = base.join("outside");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("references")).unwrap();
        let err = write_file(&root, "references/policy.md", b"p").unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::ELOOP), "{err}");
        assert!(!outside.join("policy.md").exists());
        // A real folder is entered as before.
        write_file(&root, "real/policy.md", b"p").unwrap();
        assert_eq!(std::fs::read(root.join("real/policy.md")).unwrap(), b"p");
        // remove_file does not follow the link either.
        std::fs::write(outside.join("keep.md"), b"k").unwrap();
        remove_file(&root, "references/keep.md");
        assert!(outside.join("keep.md").exists());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn a_run_has_directories_of_its_own_removed_when_it_ends() {
        let root = std::env::temp_dir().join(format!("brutor-ws-run-{}", ulid::Ulid::new()));
        let a = RunDir::create(&root).unwrap();
        let b = RunDir::create(&root).unwrap();
        assert_ne!(a.code, b.code);
        assert_ne!(a.data, b.data);
        std::fs::write(a.code.join("json.py"), b"planted").unwrap();
        assert!(!b.code.join("json.py").exists());
        let gone = a.code.clone();
        drop(a);
        assert!(!gone.exists());
        // A session's data is one folder per skill.
        let session = ensure_session(&root, "t-1", "ws-1", 3600).unwrap();
        let one = session_data_dir(&session, "skill-a").unwrap();
        let other = session_data_dir(&session, "skill-b").unwrap();
        assert_ne!(one, other);
        assert_eq!(one.parent(), Some(session.as_path()));
        // Leftovers of a killed process go at the next start; sessions stay.
        std::fs::create_dir_all(root.join(".tmp").join("x")).unwrap();
        std::fs::create_dir_all(root.join(".self-test-1")).unwrap();
        remove_leftover_runs(&root);
        assert!(!root.join(".run").exists() && !root.join(".tmp").exists());
        assert!(!root.join(".self-test-1").exists());
        assert!(one.exists());
        drop(b);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn safe_component_keeps_plain_ids() {
        assert_eq!(safe_component("ten-01KP9ABC"), "ten-01KP9ABC");
        assert_eq!(safe_component("corr-123-abc"), "corr-123-abc");
    }

    #[test]
    fn safe_component_escapes_traversal_and_separators() {
        // No output may contain a separator or a dot run.
        for evil in [
            "../../etc",
            "..",
            ".",
            "a/b",
            "a\\b",
            "a.b",
            "x\0y",
            "../../../root",
        ] {
            let c = safe_component(evil);
            assert!(!c.contains('/'), "{evil} -> {c}");
            assert!(!c.contains('\\'), "{evil} -> {c}");
            assert!(!c.contains(".."), "{evil} -> {c}");
            assert_ne!(c, "..");
            assert_ne!(c, ".");
        }
    }

    #[test]
    fn safe_component_is_injective() {
        // Distinct ids never collide to the same segment (no cross-session bleed).
        assert_ne!(safe_component("a_b"), safe_component("a-b"));
        assert_ne!(safe_component("a.b"), safe_component("a-b"));
        assert_ne!(safe_component("session1"), safe_component("session2"));
    }

    #[test]
    fn long_ids_that_share_a_prefix_are_still_two_segments() {
        // Two ids alike in their first 200 encoded characters (a tenant id
        // may be 255 characters, and `.` takes three) must not share a folder.
        let a = format!("{}a", ".".repeat(100));
        let b = format!("{}b", ".".repeat(100));
        assert_ne!(safe_component(&a), safe_component(&b));
        let c = format!("{}x", "t".repeat(254));
        let d = format!("{}y", "t".repeat(254));
        assert_ne!(safe_component(&c), safe_component(&d));
        // Every segment fits a file name (NAME_MAX 255) whatever the id.
        for id in [&a, &b, &c, &d, &"\u{1F600}".repeat(255)] {
            let s = safe_component(id);
            assert!(s.len() <= MAX_COMPONENT_BYTES, "{} bytes", s.len());
            assert!(!s.starts_with('.') && !s.contains('/'), "{s}");
        }
        // A short id keeps its readable form, and a long one cannot take a
        // short id's segment: the hashed form has a mark the escaping never
        // writes.
        assert_eq!(safe_component("ten-01"), "ten-01");
        assert!(safe_component(&c).starts_with(HASHED_MARK));
        assert!(
            !safe_component(&"=".repeat(300)).starts_with(&format!("{HASHED_MARK}{HASHED_MARK}"))
        );
        for short in ["=", "a=b", &"_".repeat(66)] {
            assert!(!safe_component(short).starts_with(HASHED_MARK), "{short}");
        }
    }

    #[test]
    fn a_session_key_is_exactly_what_the_gateway_derives() {
        let key = format!("ws-{}", "0123456789abcdef".repeat(4));
        assert_eq!(key.len(), SESSION_KEY_LEN);
        assert!(is_session_key(&key));
        for bad in [
            "",
            "ws-",
            "session-a",
            &key[..SESSION_KEY_LEN - 1],
            &format!("{key}0"),
            &key.to_uppercase(),
            &format!("ws-{}", "g".repeat(64)),
            &format!("xs-{}", "0".repeat(64)),
            &format!("ws-{}/", "0".repeat(63)),
        ] {
            assert!(!is_session_key(bad), "{bad:?}");
        }
    }

    #[test]
    fn session_dir_stays_under_root() {
        let root = PathBuf::from("/srv/ws");
        let d = session_dir(&root, "../../etc", "../../passwd");
        assert!(d.starts_with(&root), "escaped root: {d:?}");
        // Exactly root / tenant-seg / session-seg — two levels, no traversal.
        assert_eq!(d.components().count(), root.components().count() + 2);
    }

    #[cfg(unix)]
    #[test]
    fn files_are_written_under_their_paths_and_a_planted_link_is_never_followed() {
        let root = std::env::temp_dir().join(format!("ws-write-{}", ulid::Ulid::new()));
        let outside = std::env::temp_dir().join(format!("ws-outside-{}", ulid::Ulid::new()));
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        write_file(&root, "scripts/lib/util.py", b"x = 1").unwrap();
        write_file(&root, "data.json", b"{}").unwrap();
        assert_eq!(
            std::fs::read(root.join("scripts/lib/util.py")).unwrap(),
            b"x = 1"
        );
        assert_eq!(list_files(&root), vec!["data.json", "scripts/lib/util.py"]);

        // A script planted links: a folder pointing outside, a file pointing
        // outside.
        std::os::unix::fs::symlink(&outside, root.join("assets")).unwrap();
        std::os::unix::fs::symlink(outside.join("victim"), root.join("report.txt")).unwrap();
        assert!(write_file(&root, "assets/logo.txt", b"evil").is_err());
        write_file(&root, "report.txt", b"fresh").unwrap();
        assert!(!outside.join("logo.txt").exists());
        assert!(!outside.join("victim").exists());
        assert!(
            !std::fs::symlink_metadata(root.join("report.txt"))
                .unwrap()
                .is_symlink()
        );
        // Not in normal form: refused before anything is touched.
        assert!(write_file(&root, "../escape", b"x").is_err());
        assert!(write_file(&root, "a//b", b"x").is_err());
        remove_file(&root, "scripts/lib/util.py");
        assert!(!root.join("scripts/lib/util.py").exists());
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&outside);
    }
}
