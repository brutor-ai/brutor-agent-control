// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! What a run's writable places hold, as its workspace limits count it
//! (`quota.rs`), and how the runner reads it.
//!
//! A run can fill its data directory (`SKILL_DATA_DIR`), its HOME and its
//! TMPDIR, and nothing else (the sandbox's private root, and Landlock where
//! the kernel has it).
//! What they hold is counted so that no way of storing data escapes it:
//!
//! * every file's data at the larger of its apparent size and the space
//!   allocated to it, rounded up to whole 4 KiB blocks: a sparse file counts
//!   at its full size, a preallocated one (`fallocate`, also beyond its end)
//!   at what it holds;
//! * every name at least one block, so a run of many empty files, folders or
//!   links (each an inode and a directory entry of the kernel's memory) is
//!   bounded like one of large files;
//! * a file with several names (hard links) its data once, and each further
//!   name one block;
//! * a link as itself, never followed;
//! * a file a process of the run still holds open after deleting it, at its
//!   size, read from `/proc/<pid>/fd`; a deleted file a process holds only
//!   mapped (no descriptor), whose size the runner cannot read, at the
//!   largest a file may be (`RLIMIT_FSIZE`, never more than the run's
//!   limit) and a block for its inode.
//!
//! A run cannot set extended attributes (the seccomp allow-list, `confine.rs`),
//! so it cannot store data the counting does not see in them.
//!
//! During a run, the runner reads all of this every [`INTERVAL`] while the
//! run's processes may be changing it; once the run has ended (none of its
//! processes is left: [`wait_gone`]) it reads it once more, exactly, before
//! anything is kept. A folder the runner cannot read during a run counts as
//! past the limit: its size cannot be told.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// How often the runner reads a running script's workspace.
pub const INTERVAL: Duration = Duration::from_millis(20);

/// The unit of the count: a page of tmpfs, a block of most file systems.
pub const BLOCK: u64 = 4096;

/// The bytes a file of `size` bytes with `blocks` 512-byte blocks allocated
/// counts: the larger of the two, in whole blocks, at least one.
pub fn data_cost(size: u64, blocks: u64) -> u64 {
    let data = size.max(blocks.saturating_mul(512));
    data.div_ceil(BLOCK).max(1).saturating_mul(BLOCK)
}

/// What a set of directories holds, as the limits count it.
#[derive(Debug, Default)]
pub struct Tally {
    bytes: u64,
    /// `(device, inode)` of every file counted.
    inodes: HashSet<(u64, u64)>,
    /// Inodes counted at a size read from a descriptor, by inode alone (a
    /// mapping names its file's device in its own notation).
    nameless: HashSet<u64>,
}

impl Tally {
    pub fn bytes(&self) -> u64 {
        self.bytes
    }

    /// One name of the file `(dev, ino)`: its data the first time the file
    /// is seen, one block for every further name.
    pub fn name(&mut self, dev: u64, ino: u64, size: u64, blocks: u64) {
        let cost = if self.inodes.insert((dev, ino)) {
            data_cost(size, blocks)
        } else {
            BLOCK
        };
        self.bytes = self.bytes.saturating_add(cost);
    }

    /// A file with no name left (deleted, still open): its data, once.
    pub fn open_deleted(&mut self, dev: u64, ino: u64, size: u64, blocks: u64) {
        if self.inodes.insert((dev, ino)) {
            self.nameless.insert(ino);
            self.bytes = self.bytes.saturating_add(data_cost(size, blocks));
        }
    }

    /// A deleted file held only by a mapping: its size cannot be read, so it
    /// counts at `ceiling`, the largest a file may be, and a block for its
    /// inode; once.
    pub fn mapped_deleted(&mut self, ino: u64, ceiling: u64) {
        if self.nameless.insert(ino) {
            let cost = data_cost(ceiling, 0).saturating_add(BLOCK);
            self.bytes = self.bytes.saturating_add(cost);
        }
    }
}

/// Adds what `roots` hold (their contents; a root itself is not counted, and
/// one that does not exist holds nothing) to `tally`, except the folders in
/// `skip`, stopping once the tally passes `stop_above`. Links are never
/// followed. An entry removed meanwhile is not counted; a folder that cannot
/// be read is an error.
pub fn walk(
    roots: &[PathBuf],
    skip: &[PathBuf],
    tally: &mut Tally,
    stop_above: u64,
) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt as _;
    let mut stack: Vec<PathBuf> = roots.to_vec();
    while let Some(dir) = stack.pop() {
        let entries = match std::fs::read_dir(&dir) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(format!("{}: {e}", dir.display())),
        };
        for entry in entries {
            let entry = match entry {
                Ok(e) => e,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(format!("{}: {e}", dir.display())),
            };
            // Not following a link (`fstatat` with `AT_SYMLINK_NOFOLLOW`).
            let meta = match entry.metadata() {
                Ok(m) => m,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(format!("{}: {e}", entry.path().display())),
            };
            let path = entry.path();
            if meta.is_dir() && skip.contains(&path) {
                continue;
            }
            tally.name(meta.dev(), meta.ino(), meta.size(), meta.blocks());
            if tally.bytes() > stop_above {
                return Ok(());
            }
            if meta.is_dir() {
                stack.push(path);
            }
        }
    }
    Ok(())
}

/// Gives the runner back what a run may have taken from it in `roots`: every
/// folder readable, writable and enterable by its owner, every file readable
/// by it (so it can be measured, copied and removed). Links are not
/// followed. For a tree no process changes any more.
pub fn normalise(roots: &[PathBuf]) {
    use std::os::unix::fs::PermissionsExt as _;
    let fix = |path: &Path, meta: &std::fs::Metadata, need: u32| {
        let mode = meta.permissions().mode();
        if mode & need != need {
            let _ = std::fs::set_permissions(
                path,
                std::fs::Permissions::from_mode((mode | need) & 0o7777),
            );
        }
    };
    let mut stack: Vec<PathBuf> = Vec::new();
    for root in roots {
        if let Ok(meta) = std::fs::symlink_metadata(root)
            && meta.is_dir()
        {
            fix(root, &meta, 0o700);
            stack.push(root.clone());
        }
    }
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(meta) = entry.metadata() else { continue };
            let path = entry.path();
            if meta.is_dir() {
                fix(&path, &meta, 0o700);
                stack.push(path);
            } else if meta.is_file() {
                fix(&path, &meta, 0o400);
            }
        }
    }
}

/// Removes `path` and everything in it, links never followed, whatever
/// permissions a run left on it.
pub fn remove_tree(path: &Path) {
    if std::fs::remove_dir_all(path).is_ok() {
        return;
    }
    normalise(&[path.to_path_buf()]);
    let _ = std::fs::remove_dir_all(path);
}

/// The path a `/proc/<pid>/fd` link names, when its file has been deleted.
pub fn deleted_target(link: &str) -> Option<&str> {
    link.strip_suffix(" (deleted)")
}

/// Whether `path` is inside one of `dirs`.
pub fn is_under(path: &str, dirs: &[PathBuf]) -> bool {
    let path = Path::new(path);
    dirs.iter().any(|d| path.starts_with(d))
}

/// The inode and path of every mapping of a deleted file in a
/// `/proc/<pid>/maps`: `address perms offset dev inode path (deleted)`.
pub fn deleted_mappings(maps: &str) -> Vec<(u64, &str)> {
    let mut out = Vec::new();
    for line in maps.lines() {
        let mut rest = line;
        let mut fields = [""; 5];
        let mut ok = true;
        for field in &mut fields {
            rest = rest.trim_start();
            let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
            if end == 0 {
                ok = false;
                break;
            }
            *field = &rest[..end];
            rest = &rest[end..];
        }
        if !ok {
            continue;
        }
        let Ok(ino) = fields[4].parse::<u64>() else {
            continue;
        };
        if ino == 0 {
            continue;
        }
        if let Some(path) = deleted_target(rest.trim()) {
            out.push((ino, path));
        }
    }
    out
}

/// `(state, start time)` from a `/proc/<pid>/stat` line: the fields after
/// the command name's last `)` start with the state (field 3); the start
/// time is field 22.
pub fn state_and_start(stat: &str) -> Option<(char, u64)> {
    let after = &stat[stat.rfind(')')? + 1..];
    let mut fields = after.split_whitespace();
    let state = fields.next()?.chars().next()?;
    let start = fields.nth(18)?.parse().ok()?;
    Some((state, start))
}

/// Adds the files the processes `pids` hold that have no name left in
/// `dirs` (deleted, still open or mapped) to `tally`. A deleted file held
/// only mapped counts at `file_ceiling`.
#[cfg(target_os = "linux")]
pub fn hidden(pids: &[u32], dirs: &[PathBuf], file_ceiling: u64, tally: &mut Tally) {
    use std::os::unix::fs::MetadataExt as _;
    for &pid in pids {
        let fd_dir = format!("/proc/{pid}/fd");
        if let Ok(fds) = std::fs::read_dir(&fd_dir) {
            for fd in fds.flatten() {
                let Ok(link) = std::fs::read_link(fd.path()) else {
                    continue;
                };
                let link = link.to_string_lossy();
                let Some(target) = deleted_target(&link) else {
                    continue;
                };
                if !is_under(target, dirs) {
                    continue;
                }
                // The descriptor's own file, followed through /proc.
                if let Ok(meta) = std::fs::metadata(fd.path())
                    && meta.is_file()
                {
                    tally.open_deleted(meta.dev(), meta.ino(), meta.size(), meta.blocks());
                }
            }
        }
        if let Ok(maps) = std::fs::read_to_string(format!("/proc/{pid}/maps")) {
            for (ino, path) in deleted_mappings(&maps) {
                if is_under(path, dirs) {
                    tally.mapped_deleted(ino, file_ceiling);
                }
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
pub fn hidden(_pids: &[u32], _dirs: &[PathBuf], _file_ceiling: u64, _tally: &mut Tally) {}

/// `(pid, start time)` of every live process in `pids`.
#[cfg(target_os = "linux")]
pub fn identities(pids: &[u32]) -> Vec<(u32, u64)> {
    pids.iter()
        .filter_map(|&pid| {
            let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
            let (state, start) = state_and_start(&stat)?;
            (state != 'Z').then_some((pid, start))
        })
        .collect()
}

#[cfg(not(target_os = "linux"))]
pub fn identities(_pids: &[u32]) -> Vec<(u32, u64)> {
    Vec::new()
}

/// Resolves once none of `procs` (from [`identities`]) is left alive (a
/// zombie holds no file), or after `within`.
pub async fn wait_gone(procs: Vec<(u32, u64)>, within: Duration) {
    let deadline = tokio::time::Instant::now() + within;
    loop {
        let alive = procs.iter().any(|&(pid, start)| {
            std::fs::read_to_string(format!("/proc/{pid}/stat"))
                .ok()
                .and_then(|s| state_and_start(&s))
                .is_some_and(|(state, now)| now == start && state != 'Z')
        });
        if !alive || tokio::time::Instant::now() >= deadline {
            return;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
}

/// Copies the tree `from` to `to` (created), for a run to work on while the
/// original stays as it was: folders, files (content, permissions and
/// modification time) and links (as links, never followed); a file with
/// several names keeps them as one file. Anything else (a socket, a FIFO) is
/// left out. For a tree no process changes.
pub fn copy_tree(from: &Path, to: &Path) -> std::io::Result<()> {
    use std::collections::HashMap;
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    let mut first_name: HashMap<(u64, u64), PathBuf> = HashMap::new();
    let mut folders: Vec<(PathBuf, std::fs::Permissions)> = Vec::new();
    std::fs::create_dir_all(to)?;
    let mut stack = vec![(from.to_path_buf(), to.to_path_buf())];
    while let Some((src_dir, dst_dir)) = stack.pop() {
        let entries = match std::fs::read_dir(&src_dir) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && src_dir == from => {
                return Ok(());
            }
            Err(e) => return Err(e),
        };
        for entry in entries {
            let entry = entry?;
            let meta = entry.metadata()?;
            let src = entry.path();
            let dst = dst_dir.join(entry.file_name());
            let kind = meta.file_type();
            if kind.is_dir() {
                std::fs::create_dir(&dst)?;
                std::fs::set_permissions(&dst, std::fs::Permissions::from_mode(0o700))?;
                folders.push((dst.clone(), meta.permissions()));
                stack.push((src, dst));
            } else if kind.is_symlink() {
                std::os::unix::fs::symlink(std::fs::read_link(&src)?, &dst)?;
            } else if kind.is_file() {
                if let Some(first) = first_name.get(&(meta.dev(), meta.ino())) {
                    std::fs::hard_link(first, &dst)?;
                    continue;
                }
                let mut input = std::fs::File::open(&src)?;
                let mut output = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&dst)?;
                std::io::copy(&mut input, &mut output)?;
                if let Ok(modified) = meta.modified() {
                    output.set_modified(modified)?;
                }
                drop(output);
                std::fs::set_permissions(&dst, meta.permissions())?;
                first_name.insert((meta.dev(), meta.ino()), dst);
            }
        }
    }
    // Folders' own permissions last, deepest first, once their content is in.
    for (dir, perms) in folders.into_iter().rev() {
        std::fs::set_permissions(&dir, perms)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("brutor-dw-{name}-{}", ulid::Ulid::new()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn measure(roots: &[PathBuf]) -> u64 {
        let mut t = Tally::default();
        walk(roots, &[], &mut t, u64::MAX).unwrap();
        t.bytes()
    }

    #[test]
    fn a_file_counts_its_larger_size_in_whole_blocks_at_least_one() {
        assert_eq!(data_cost(0, 0), BLOCK);
        assert_eq!(data_cost(1, 0), BLOCK);
        assert_eq!(data_cost(4097, 16), 2 * BLOCK);
        // Sparse: 1 GiB apparent, nothing allocated.
        assert_eq!(data_cost(1 << 30, 0), 1 << 30);
        // Preallocated beyond its end (fallocate with KEEP_SIZE).
        assert_eq!(data_cost(0, 2048 * 8), 8 * 1024 * 1024);
        assert_eq!(data_cost(u64::MAX, u64::MAX), u64::MAX);
    }

    #[test]
    fn names_count_a_block_each_and_a_file_with_several_its_data_once() {
        let mut t = Tally::default();
        t.name(1, 10, 10 * BLOCK, 0);
        t.name(1, 10, 10 * BLOCK, 0);
        t.name(1, 10, 10 * BLOCK, 0);
        assert_eq!(t.bytes(), 12 * BLOCK);
        // The same inode number on another device is another file.
        t.name(2, 10, BLOCK, 0);
        assert_eq!(t.bytes(), 13 * BLOCK);
        // A deleted open file counted once, whether by descriptor or mapping.
        t.open_deleted(1, 99, 5 * BLOCK, 0);
        t.open_deleted(1, 99, 5 * BLOCK, 0);
        t.mapped_deleted(99, 1 << 20);
        assert_eq!(t.bytes(), 18 * BLOCK);
        t.mapped_deleted(100, 1 << 20);
        t.mapped_deleted(100, 1 << 20);
        assert_eq!(t.bytes(), 19 * BLOCK + (1 << 20));
    }

    #[test]
    fn the_walk_counts_every_kind_of_entry_and_follows_no_link() {
        let base = scratch("walk");
        let (home, tmp, outside) = (base.join("home"), base.join("tmp"), base.join("outside"));
        for d in [&home, &tmp, &outside] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::write(outside.join("big"), vec![7u8; 1 << 20]).unwrap();
        // Empty: nothing.
        assert_eq!(measure(&[home.clone(), tmp.clone()]), 0);
        // A missing root holds nothing.
        assert_eq!(measure(&[base.join("absent")]), 0);
        // Many small files: a block each.
        for i in 0..100 {
            std::fs::write(home.join(format!("f{i}")), b"x").unwrap();
        }
        assert_eq!(measure(std::slice::from_ref(&home)), 100 * BLOCK);
        // Folders count; their content too, however deep.
        let deep = tmp.join("a/b/c");
        std::fs::create_dir_all(&deep).unwrap();
        std::fs::write(deep.join("data"), vec![1u8; 3 * BLOCK as usize]).unwrap();
        assert_eq!(measure(std::slice::from_ref(&tmp)), 3 * BLOCK + 3 * BLOCK);
        // A link to a large file outside: the link alone.
        std::os::unix::fs::symlink(outside.join("big"), tmp.join("link")).unwrap();
        std::os::unix::fs::symlink(&outside, tmp.join("dirlink")).unwrap();
        assert_eq!(measure(std::slice::from_ref(&tmp)), 8 * BLOCK);
        // A hard link: one more block, not the data again.
        std::fs::hard_link(deep.join("data"), tmp.join("again")).unwrap();
        assert_eq!(measure(std::slice::from_ref(&tmp)), 9 * BLOCK);
        // Across roots too.
        std::fs::hard_link(deep.join("data"), home.join("third")).unwrap();
        assert_eq!(
            measure(&[home.clone(), tmp.clone()]),
            100 * BLOCK + 9 * BLOCK + BLOCK
        );
        // A sparse file: its full size.
        let sparse = std::fs::File::create(home.join("sparse")).unwrap();
        sparse.set_len(8 << 20).unwrap();
        // (Alone, `third` counts its data here.)
        assert_eq!(
            measure(std::slice::from_ref(&home)),
            103 * BLOCK + (8 << 20)
        );
        // A skipped folder is not entered.
        let mut t = Tally::default();
        walk(
            std::slice::from_ref(&base),
            &[tmp.clone(), outside.clone()],
            &mut t,
            u64::MAX,
        )
        .unwrap();
        assert_eq!(t.bytes(), BLOCK + 103 * BLOCK + (8 << 20));
        // The walk stops once past its bound.
        let mut t = Tally::default();
        walk(std::slice::from_ref(&home), &[], &mut t, 10 * BLOCK).unwrap();
        assert!(t.bytes() > 10 * BLOCK && t.bytes() <= 11 * BLOCK + (8 << 20));
        remove_tree(&base);
        assert!(!base.exists());
    }

    #[test]
    fn a_folder_a_run_made_unreadable_is_an_error_until_given_back() {
        let base = scratch("perm");
        let hidden_dir = base.join("hidden");
        std::fs::create_dir_all(hidden_dir.join("inner")).unwrap();
        std::fs::write(hidden_dir.join("inner/data"), vec![0u8; 1 << 20]).unwrap();
        std::fs::write(base.join("locked"), b"x").unwrap();
        std::fs::set_permissions(base.join("locked"), std::fs::Permissions::from_mode(0o0))
            .unwrap();
        std::fs::set_permissions(&hidden_dir, std::fs::Permissions::from_mode(0o0)).unwrap();
        let mut t = Tally::default();
        assert!(walk(std::slice::from_ref(&base), &[], &mut t, u64::MAX).is_err());
        normalise(std::slice::from_ref(&base));
        assert_eq!(measure(std::slice::from_ref(&base)), 3 * BLOCK + (1 << 20));
        assert_eq!(std::fs::read(base.join("locked")).unwrap(), b"x");
        // Removal works whatever was left.
        std::fs::set_permissions(&hidden_dir, std::fs::Permissions::from_mode(0o0)).unwrap();
        remove_tree(&base);
        assert!(!base.exists());
    }

    #[test]
    fn a_copy_is_the_same_tree_and_independent_of_it() {
        let base = scratch("copy");
        let (from, to) = (base.join("from"), base.join("to"));
        std::fs::create_dir_all(from.join("out/deep")).unwrap();
        std::fs::write(from.join("out/state.txt"), b"persisted").unwrap();
        std::fs::write(from.join("out/deep/big"), vec![3u8; 2 * BLOCK as usize]).unwrap();
        std::fs::hard_link(from.join("out/deep/big"), from.join("big-again")).unwrap();
        std::fs::set_permissions(
            from.join("out/state.txt"),
            std::fs::Permissions::from_mode(0o400),
        )
        .unwrap();
        std::os::unix::fs::symlink("/etc/passwd", from.join("link")).unwrap();
        let fifo = std::ffi::CString::new(from.join("fifo").to_str().unwrap()).unwrap();
        // SAFETY: a valid NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        copy_tree(&from, &to).unwrap();
        assert_eq!(
            std::fs::read(to.join("out/state.txt")).unwrap(),
            b"persisted"
        );
        let mode = std::fs::metadata(to.join("out/state.txt"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o400);
        assert_eq!(
            std::fs::read_link(to.join("link")).unwrap(),
            PathBuf::from("/etc/passwd")
        );
        assert!(!to.join("fifo").exists());
        // Hard links stay one file: the copy counts what the original does,
        // the FIFO aside.
        assert_eq!(
            measure(std::slice::from_ref(&to)),
            measure(std::slice::from_ref(&from)) - BLOCK
        );
        // Independent: a change to the copy leaves the original.
        std::fs::write(to.join("big-again"), b"changed").unwrap();
        assert_eq!(
            std::fs::read(from.join("big-again")).unwrap().len(),
            2 * BLOCK as usize
        );
        // A missing source is an empty copy.
        copy_tree(&base.join("absent"), &base.join("empty")).unwrap();
        assert_eq!(measure(&[base.join("empty")]), 0);
        remove_tree(&base);
    }

    #[test]
    fn proc_entries_are_read_as_written() {
        assert_eq!(deleted_target("/w/.tmp/a/f (deleted)"), Some("/w/.tmp/a/f"));
        assert_eq!(deleted_target("/w/.tmp/a/f"), None);
        let dirs = [PathBuf::from("/w/.tmp/a"), PathBuf::from("/w/t/s/k")];
        assert!(is_under("/w/.tmp/a/#123", &dirs));
        assert!(is_under("/w/t/s/k/x/y", &dirs));
        assert!(!is_under("/w/.tmp/ab/x", &dirs));
        assert!(!is_under("/usr/lib/libc.so", &dirs));
        let maps = "\
55d0a000-55d0b000 r--p 00000000 08:01 1234       /usr/bin/python3.12
7f00-7f10 rw-s 00000000 00:01 4096       /dev/zero (deleted)
7f10-7f20 rw-s 00001000 00:2a 77       /w/.tmp/a/my file (deleted)
7f20-7f30 rw-p 00000000 00:00 0
7ffc-7ffd rw-p 00000000 00:00 0          [stack]
garbage
";
        assert_eq!(
            deleted_mappings(maps),
            vec![(4096, "/dev/zero"), (77, "/w/.tmp/a/my file")]
        );
        let stat = "42 (py (x)) S 7 42 42 0 -1 4194560 1 0 0 0 5 1 0 0 20 0 1 0 987654 1000 10";
        assert_eq!(state_and_start(stat), Some(('S', 987654)));
        assert_eq!(state_and_start("42 (z) Z 1"), None);
        assert_eq!(state_and_start("garbage"), None);
    }
}
