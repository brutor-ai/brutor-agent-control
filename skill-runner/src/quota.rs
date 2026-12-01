// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The workspace limits: how much a run, and a tenant, may hold in the
//! runner's file system at once.
//!
//! * A **run** (one `execute`, or one `run_script`) may hold at most
//!   `BRUTOR_SKILL_RUNNER_RUN_WORKSPACE_MB` in all its writable places
//!   together: its data directory (`SKILL_DATA_DIR`: an `execute`'s own, or
//!   for `run_script` the session's folder for the skill, with what earlier
//!   runs left in it), and the HOME and TMPDIR of the script running.
//! * A **tenant** may hold at most `BRUTOR_SKILL_RUNNER_TENANT_WORKSPACE_MB`
//!   in all: the session data of all its sessions at rest, and everything
//!   its runs hold at that moment.
//! * **All tenants together** may hold at most
//!   `BRUTOR_SKILL_RUNNER_GLOBAL_WORKSPACE_MB` (by default three quarters of
//!   the workspace file system, read at start: [`workspace_mount_bytes`]):
//!   the session data of every tenant at rest, whether it runs anything or
//!   not, and everything every run holds at that moment. So one tenant's
//!   limit, times the tenants that run skills, cannot fill the runner's
//!   `/tmp` for everyone. The run and tenant limits are at most this one
//!   (`config.rs` refuses a start otherwise).
//!
//! What counts, and how it is read, is `diskwatch.rs`. A run past any limit
//! is stopped and fails with `workspace_quota_exceeded`, naming the limit,
//! and nothing it wrote is kept: a `run_script` works on a copy of the
//! session's folder, which replaces the folder only when the run ends within
//! every limit ([`RunQuota::commit`]); everything else of a run is removed
//! when it ends anyway. The runs of one skill in one session therefore take
//! turns (a second waits for the first to end).
//!
//! Which run is stopped at the tenant's, or the global, limit: the one whose
//! own growth took the total past it, so a run that holds still is not
//! stopped by another's writing. A run that is about to keep data (a
//! `run_script` ending) is held to both whatever the others do.
//!
//! Data at rest is read again when a run starts and when one keeps data:
//! every tenant's folder under the root (not the runner's own `.run`, `.tmp`
//! and self-test folders, whose files belong to runs and are counted as
//! theirs), each read stopping once the global limit is passed.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use crate::diskwatch::{self, Tally};

const MIB: u64 = 1024 * 1024;

/// The three limits, in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkspaceLimits {
    pub run_bytes: u64,
    pub tenant_bytes: u64,
    pub global_bytes: u64,
}

impl WorkspaceLimits {
    /// The registry's defaults (`env_vars.rs`) of the run's and the
    /// tenant's limits, in MiB.
    pub const DEFAULT_RUN_MB: u64 = 32;
    pub const DEFAULT_TENANT_MB: u64 = 64;
    /// The bounds the operator's values must keep, in MiB.
    pub const RUN_MB: std::ops::RangeInclusive<u64> = 1..=16384;
    pub const TENANT_MB_MAX: u64 = 65536;

    /// The default global limit on a workspace file system of
    /// `mount_bytes`: three quarters of it, in whole MiB (the rest is the
    /// skills' code, which runs read but do not count, and headroom).
    pub fn default_global_bytes(mount_bytes: u64) -> u64 {
        mount_bytes / 4 * 3 / MIB * MIB
    }

    /// The registry's defaults on a workspace file system of `mount_bytes`.
    pub fn defaults(mount_bytes: u64) -> Self {
        Self {
            run_bytes: Self::DEFAULT_RUN_MB * MIB,
            tenant_bytes: Self::DEFAULT_TENANT_MB * MIB,
            global_bytes: Self::default_global_bytes(mount_bytes),
        }
    }
}

/// The size, in bytes, of the file system `root` is on (or will be on: its
/// nearest folder that exists).
pub fn workspace_mount_bytes(root: &Path) -> std::io::Result<u64> {
    let mut at = root;
    while !at.exists() {
        at = at.parent().unwrap_or(Path::new("/"));
        if at.as_os_str().is_empty() {
            at = Path::new(".");
        }
    }
    let fs = rustix::fs::statvfs(at)?;
    Ok(fs.f_blocks.saturating_mul(fs.f_frsize))
}

/// Why a run was stopped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Exceeded {
    /// Past the run's limit (bytes).
    Run(u64),
    /// Past the tenant's limit (bytes).
    Tenant(u64),
    /// Past the global limit of all tenants together (bytes).
    Global(u64),
    /// The run's files could not be read (the run's limit, why).
    Unmeasurable(u64, String),
}

impl Exceeded {
    /// The code every message starts with.
    pub const CODE: &'static str = "workspace_quota_exceeded";

    pub fn message(&self) -> String {
        let kept = "the run was stopped and nothing it wrote was kept";
        match self {
            Exceeded::Run(limit) => format!(
                "{}: the run's files (its data directory, HOME and TMPDIR together) passed \
                 the workspace limit of {} MiB per run; {kept}",
                Self::CODE,
                limit / MIB
            ),
            Exceeded::Tenant(limit) => format!(
                "{}: the tenant's skill runs and session data together passed the tenant's \
                 workspace limit of {} MiB; {kept}",
                Self::CODE,
                limit / MIB
            ),
            Exceeded::Global(limit) => format!(
                "{}: the skill runs and session data of all tenants together passed the \
                 runner's global workspace limit of {} MiB; {kept}",
                Self::CODE,
                limit / MIB
            ),
            Exceeded::Unmeasurable(limit, _) => format!(
                "{}: the run's files could not be measured against the workspace limit of \
                 {} MiB per run (a folder it made unreadable); {kept}",
                Self::CODE,
                limit / MIB
            ),
        }
    }
}

/// What one tenant holds, or (`Quotas::all`) all of them together.
#[derive(Debug, Default)]
struct Book {
    /// Its session data at rest: everything under its directory except the
    /// folders runs have taken copies of.
    at_rest: u64,
    /// What each of its running runs holds.
    live: HashMap<u64, u64>,
    /// The session folders runs are working on copies of.
    checked_out: Vec<PathBuf>,
}

impl Book {
    fn total(&self) -> u64 {
        self.live
            .values()
            .fold(self.at_rest, |sum, &n| sum.saturating_add(n))
    }
}

/// Every tenant's account, all of theirs together, and the turns of the
/// session folders.
///
/// Locks are taken in one order: a tenant's book, then `all` (never a
/// book, or `tenants`, while `all` is held).
#[derive(Debug)]
pub struct Quotas {
    limits: WorkspaceLimits,
    root: PathBuf,
    tenants: Mutex<HashMap<String, Arc<Mutex<Book>>>>,
    all: Mutex<Book>,
    sessions: Mutex<HashMap<PathBuf, Arc<tokio::sync::Mutex<()>>>>,
    next: AtomicU64,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl Quotas {
    /// The accounts of the workspaces under `root`.
    pub fn new(root: PathBuf, limits: WorkspaceLimits) -> Self {
        Self {
            limits,
            root,
            tenants: Mutex::new(HashMap::new()),
            all: Mutex::new(Book::default()),
            sessions: Mutex::new(HashMap::new()),
            next: AtomicU64::new(1),
        }
    }

    pub fn limits(&self) -> WorkspaceLimits {
        self.limits
    }

    /// A run of `tenant` starts; `session_folder` is the session's folder
    /// for the skill a `run_script` works on a copy of (waiting for its
    /// turn on it). The tenant's data at rest is read again.
    pub async fn begin(self: &Arc<Self>, tenant: &str, session_folder: Option<&Path>) -> RunQuota {
        let turn = match session_folder {
            Some(folder) => {
                let m = lock(&self.sessions)
                    .entry(folder.to_path_buf())
                    .or_default()
                    .clone();
                Some(m.lock_owned().await)
            }
            None => None,
        };
        let book = lock(&self.tenants)
            .entry(tenant.to_string())
            .or_default()
            .clone();
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        {
            let mut b = lock(&book);
            let mut all = lock(&self.all);
            for b in [&mut *b, &mut *all] {
                b.live.insert(id, 0);
                if let Some(folder) = session_folder {
                    b.checked_out.push(folder.to_path_buf());
                }
            }
        }
        let run = RunQuota {
            quotas: self.clone(),
            tenant: tenant.to_string(),
            id,
            book,
            checkout: session_folder.map(Path::to_path_buf),
            exceeded: Mutex::new(None),
            turn,
        };
        let (quotas, book, tenant) = (self.clone(), run.book.clone(), run.tenant.clone());
        let _ = tokio::task::spawn_blocking(move || quotas.read_at_rest(&tenant, &mut lock(&book)))
            .await;
        run
    }

    /// Reads what `tenant` holds at rest into its book (held locked), and
    /// what all tenants hold at rest into `all`.
    fn read_at_rest(&self, tenant: &str, book: &mut Book) {
        let mut all = lock(&self.all);
        // The global limit is at least the tenant's, so a read stopped
        // past it is past both.
        let stop = self.limits.global_bytes;
        let measure = |dir: PathBuf, stop: u64, skip: &[PathBuf]| {
            let mut tally = Tally::default();
            match diskwatch::walk(&[dir], skip, &mut tally, stop) {
                Ok(()) => tally.bytes(),
                // Session data the runner cannot read counts as past the
                // limits.
                Err(_) => stop.saturating_add(1),
            }
        };
        let own = crate::workspace::safe_component(tenant);
        book.at_rest = measure(self.root.join(&own), stop, &all.checked_out);
        let mut total = book.at_rest;
        if let Ok(entries) = std::fs::read_dir(&self.root) {
            for e in entries.flatten() {
                if total > stop {
                    break;
                }
                let name = e.file_name();
                let name = name.to_string_lossy();
                // Only tenants' folders: the runner's own hold runs' files
                // (counted as theirs) and nothing else is put in the root.
                let is_dir = e.file_type().is_ok_and(|t| t.is_dir());
                if !is_dir || name == own.as_str() || crate::workspace::is_runner_folder(&name) {
                    continue;
                }
                let left = stop - total;
                total = total.saturating_add(measure(e.path(), left, &all.checked_out));
            }
        }
        all.at_rest = total;
    }
}

/// One run's account, given back when dropped.
#[derive(Debug)]
pub struct RunQuota {
    quotas: Arc<Quotas>,
    tenant: String,
    id: u64,
    book: Arc<Mutex<Book>>,
    checkout: Option<PathBuf>,
    exceeded: Mutex<Option<Exceeded>>,
    turn: Option<tokio::sync::OwnedMutexGuard<()>>,
}

/// When a reading is held to the tenant's limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hold {
    /// Only if the run grew since its last reading (during a run).
    IfGrown,
    /// Always (a run starting, or about to keep data).
    Always,
}

impl RunQuota {
    pub fn limits(&self) -> WorkspaceLimits {
        self.quotas.limits
    }

    /// Why the run was stopped, once it was.
    pub fn exceeded(&self) -> Option<Exceeded> {
        lock(&self.exceeded).clone()
    }

    /// Records that the run now holds `usage` bytes; the limit it passed,
    /// if any (and the run is then stopped: [`RunQuota::exceeded`]).
    pub fn record(&self, usage: u64, hold: Hold) -> Result<(), Exceeded> {
        let limits = self.quotas.limits;
        let over = {
            let mut b = lock(&self.book);
            let mut all = lock(&self.quotas.all);
            let before = b.live.insert(self.id, usage).unwrap_or(0);
            all.live.insert(self.id, usage);
            let held = hold == Hold::Always || usage > before;
            if usage > limits.run_bytes {
                Some(Exceeded::Run(limits.run_bytes))
            } else if held && b.total() > limits.tenant_bytes {
                Some(Exceeded::Tenant(limits.tenant_bytes))
            } else if held && all.total() > limits.global_bytes {
                Some(Exceeded::Global(limits.global_bytes))
            } else {
                None
            }
        };
        match over {
            Some(e) => Err(self.stop(e)),
            None => Ok(()),
        }
    }

    /// Records that the run is stopped for `why` (the first reason stays).
    pub fn stop(&self, why: Exceeded) -> Exceeded {
        lock(&self.exceeded).get_or_insert(why).clone()
    }

    /// Reads what the run holds in `dirs`, and in files the processes
    /// `pids` hold deleted, and records it. Blocking.
    pub fn read(
        &self,
        dirs: &[PathBuf],
        pids: &[u32],
        file_ceiling: u64,
        hold: Hold,
    ) -> Result<u64, Exceeded> {
        let limit = self.quotas.limits.run_bytes;
        let mut tally = Tally::default();
        if let Err(why) = diskwatch::walk(dirs, &[], &mut tally, limit) {
            return Err(self.stop(Exceeded::Unmeasurable(limit, why)));
        }
        diskwatch::hidden(pids, dirs, file_ceiling, &mut tally);
        self.record(tally.bytes(), hold)?;
        Ok(tally.bytes())
    }

    /// The run ended within its limits: `staged`, the copy it worked on,
    /// replaces the session folder it was taken from. The data at rest is
    /// read again.
    pub fn commit(&self, staged: &Path) -> std::io::Result<()> {
        let Some(folder) = &self.checkout else {
            return Ok(());
        };
        let mut b = lock(&self.book);
        let result = replace_folder(staged, folder);
        {
            let mut all = lock(&self.quotas.all);
            for b in [&mut *b, &mut *all] {
                b.checked_out.retain(|f| f != folder);
                b.live.remove(&self.id);
            }
        }
        self.quotas.read_at_rest(&self.tenant, &mut b);
        result
    }
}

/// `folder` becomes `staged` (on the same file system), the old content
/// removed.
fn replace_folder(staged: &Path, folder: &Path) -> std::io::Result<()> {
    let old = staged.with_file_name(format!(
        "replaced-{}",
        ulid::Ulid::new().to_string().to_ascii_lowercase()
    ));
    if let Some(parent) = folder.parent() {
        std::fs::create_dir_all(parent)?;
    }
    match std::fs::rename(folder, &old) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let moved = std::fs::rename(staged, folder);
    diskwatch::remove_tree(&old);
    crate::workspace::set_private_perms(folder);
    moved
}

impl Drop for RunQuota {
    fn drop(&mut self) {
        {
            let mut b = lock(&self.book);
            let mut all = lock(&self.quotas.all);
            for b in [&mut *b, &mut *all] {
                b.live.remove(&self.id);
                if let Some(folder) = &self.checkout {
                    b.checked_out.retain(|f| f != folder);
                }
            }
        }
        // Forget a tenant with no run left (its data at rest is read again
        // at its next run).
        {
            let mut tenants = lock(&self.quotas.tenants);
            if Arc::strong_count(&self.book) == 2 && lock(&self.book).live.is_empty() {
                tenants.remove(&self.tenant);
            }
        }
        drop(self.turn.take());
        if let Some(folder) = &self.checkout {
            let mut sessions = lock(&self.quotas.sessions);
            if sessions
                .get(folder)
                .is_some_and(|m| Arc::strong_count(m) == 1)
            {
                sessions.remove(folder);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diskwatch::BLOCK;

    fn quotas(run: u64, tenant: u64) -> (Arc<Quotas>, PathBuf) {
        quotas_of(run, tenant, 1 << 20)
    }

    fn quotas_of(run: u64, tenant: u64, global: u64) -> (Arc<Quotas>, PathBuf) {
        let root = std::env::temp_dir().join(format!("brutor-quota-{}", ulid::Ulid::new()));
        std::fs::create_dir_all(&root).unwrap();
        let limits = WorkspaceLimits {
            run_bytes: run * BLOCK,
            tenant_bytes: tenant * BLOCK,
            global_bytes: global * BLOCK,
        };
        (Arc::new(Quotas::new(root.clone(), limits)), root)
    }

    #[test]
    fn the_default_global_limit_is_three_quarters_of_the_mount_in_whole_mib() {
        assert_eq!(WorkspaceLimits::default_global_bytes(256 * MIB), 192 * MIB);
        assert_eq!(WorkspaceLimits::default_global_bytes(128 * MIB), 96 * MIB);
        assert_eq!(WorkspaceLimits::default_global_bytes(5 * MIB), 3 * MIB);
        assert_eq!(WorkspaceLimits::default_global_bytes(MIB), 0);
        assert_eq!(WorkspaceLimits::default_global_bytes(u64::MAX) % MIB, 0);
        let d = WorkspaceLimits::defaults(256 * MIB);
        assert_eq!(
            (d.run_bytes, d.tenant_bytes, d.global_bytes),
            (32 * MIB, 64 * MIB, 192 * MIB)
        );
        // A root that does not exist yet is on its nearest folder's mount.
        let tmp = std::env::temp_dir();
        let missing = tmp
            .join(format!("brutor-missing-{}", ulid::Ulid::new()))
            .join("a");
        let mount = workspace_mount_bytes(&tmp).unwrap();
        assert!(mount > 0);
        assert_eq!(workspace_mount_bytes(&missing).unwrap(), mount);
    }

    /// Every tenant's data at rest, running or not, and every run share the
    /// global limit; the run whose growth passes it is stopped, and session
    /// data removed, or checked out by a run, is not counted at rest.
    #[tokio::test]
    async fn all_tenants_runs_and_data_at_rest_share_the_global_limit() {
        let (q, root) = quotas_of(10, 20, 30);
        // Tenant u runs nothing but holds 7 blocks at rest.
        let u = root.join("u").join("s1").join("k");
        std::fs::create_dir_all(&u).unwrap();
        std::fs::write(u.join("f"), vec![0u8; 5 * BLOCK as usize]).unwrap();
        // The runner's own folders are the runs' (counted as theirs), not at
        // rest.
        for own in [".run", ".tmp", ".self-test-1"] {
            let d = root.join(own).join("x");
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(d.join("big"), vec![0u8; 50 * BLOCK as usize]).unwrap();
        }
        let a = q.begin("t", None).await;
        assert_eq!(lock(&q.all).at_rest, 7 * BLOCK);
        assert_eq!(a.record(10 * BLOCK, Hold::IfGrown), Ok(()));
        let b = q.begin("v", None).await;
        // 7 + 10 + 10 = 27.
        assert_eq!(b.record(10 * BLOCK, Hold::IfGrown), Ok(()));
        let c = q.begin("w", None).await;
        // Within its own and its tenant's limits, past the global one.
        assert_eq!(
            c.record(4 * BLOCK, Hold::IfGrown),
            Err(Exceeded::Global(30 * BLOCK))
        );
        assert_eq!(c.exceeded(), Some(Exceeded::Global(30 * BLOCK)));
        // a holds still: not stopped by c's growth; held always, it is.
        assert_eq!(a.record(10 * BLOCK, Hold::IfGrown), Ok(()));
        assert_eq!(
            a.record(10 * BLOCK, Hold::Always),
            Err(Exceeded::Global(30 * BLOCK))
        );
        // c ends: what it held is given back; 3 fits (30 exactly).
        drop(c);
        let d = q.begin("w", None).await;
        assert_eq!(d.record(3 * BLOCK, Hold::Always), Ok(()));
        // u's session expires: the next start no longer counts it.
        diskwatch::remove_tree(&root.join("u"));
        let e = q.begin("x", None).await;
        assert_eq!(lock(&q.all).at_rest, 0);
        assert_eq!(e.record(7 * BLOCK, Hold::Always), Ok(()));
        drop((a, b, d, e));
        // A folder a run of t works on a copy of is the run's, not at rest:
        // not counted twice.
        let folder = root.join("t").join("s1").join("k");
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(folder.join("f"), vec![0u8; 8 * BLOCK as usize]).unwrap();
        let other = root.join("y").join("s1").join("k");
        std::fs::create_dir_all(&other).unwrap();
        let f = q.begin("t", Some(&folder)).await;
        // t's session folder (1 block) and y's two.
        assert_eq!(lock(&q.all).at_rest, 3 * BLOCK);
        drop(f);
        let g = q.begin("y", None).await;
        assert_eq!(lock(&q.all).at_rest, 12 * BLOCK);
        drop(g);
        {
            let all = lock(&q.all);
            assert!(all.live.is_empty() && all.checked_out.is_empty());
        }
        diskwatch::remove_tree(&root);
    }

    #[tokio::test]
    async fn a_read_of_the_data_at_rest_stops_past_the_global_limit() {
        let (q, root) = quotas_of(10, 20, 30);
        for t in ["p", "q", "r", "s"] {
            let d = root.join(t).join("s1").join("k");
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(d.join("f"), vec![0u8; 20 * BLOCK as usize]).unwrap();
        }
        let a = q.begin("t", None).await;
        let at_rest = lock(&q.all).at_rest;
        assert!(at_rest > 30 * BLOCK && at_rest < 80 * BLOCK, "{at_rest}");
        assert_eq!(a.record(0, Hold::Always), Err(Exceeded::Global(30 * BLOCK)));
        drop(a);
        diskwatch::remove_tree(&root);
    }

    #[test]
    fn the_messages_name_the_code_and_the_limit() {
        let m = Exceeded::Run(32 * MIB).message();
        assert!(m.starts_with("workspace_quota_exceeded: "), "{m}");
        assert!(
            m.contains("32 MiB per run") && m.contains("nothing it wrote was kept"),
            "{m}"
        );
        let m = Exceeded::Tenant(64 * MIB).message();
        assert!(m.contains("tenant's workspace limit of 64 MiB"), "{m}");
        let m = Exceeded::Global(192 * MIB).message();
        assert!(
            m.contains("all tenants together")
                && m.contains("global workspace limit of 192 MiB")
                && m.contains("nothing it wrote was kept"),
            "{m}"
        );
        let m = Exceeded::Unmeasurable(32 * MIB, "x".into()).message();
        assert!(
            m.contains("could not be measured") && m.contains("32 MiB"),
            "{m}"
        );
    }

    #[tokio::test]
    async fn a_run_is_held_to_its_own_limit() {
        let (q, root) = quotas(10, 100);
        let run = q.begin("t", None).await;
        assert_eq!(run.record(10 * BLOCK, Hold::IfGrown), Ok(()));
        assert_eq!(run.exceeded(), None);
        assert_eq!(
            run.record(10 * BLOCK + 1, Hold::IfGrown),
            Err(Exceeded::Run(10 * BLOCK))
        );
        // The first reason stays.
        assert_eq!(run.stop(Exceeded::Tenant(1)), Exceeded::Run(10 * BLOCK));
        assert_eq!(run.exceeded(), Some(Exceeded::Run(10 * BLOCK)));
        drop(run);
        diskwatch::remove_tree(&root);
    }

    #[tokio::test]
    async fn a_tenants_runs_and_data_at_rest_share_its_limit() {
        let (q, root) = quotas(10, 20);
        // 7 blocks at rest in one of t's sessions (session and skill
        // folders, a file of 5 blocks).
        let skill = root.join("t").join("s1").join("k");
        std::fs::create_dir_all(&skill).unwrap();
        std::fs::write(skill.join("f"), vec![0u8; 5 * BLOCK as usize]).unwrap();
        let a = q.begin("t", None).await;
        let b = q.begin("t", None).await;
        let other = q.begin("u", None).await;
        assert_eq!(a.record(6 * BLOCK, Hold::IfGrown), Ok(()));
        // 7 + 6 + 7 = 20: at the limit, not past it.
        assert_eq!(b.record(7 * BLOCK, Hold::IfGrown), Ok(()));
        // b grows past it: b is stopped, not a.
        assert_eq!(
            b.record(8 * BLOCK, Hold::IfGrown),
            Err(Exceeded::Tenant(20 * BLOCK))
        );
        // a holds still: not stopped by b's growth.
        assert_eq!(a.record(6 * BLOCK, Hold::IfGrown), Ok(()));
        // Held always (about to keep data): stopped.
        assert_eq!(
            a.record(6 * BLOCK, Hold::Always),
            Err(Exceeded::Tenant(20 * BLOCK))
        );
        // Another tenant is untouched.
        assert_eq!(other.record(10 * BLOCK, Hold::IfGrown), Ok(()));
        // b ends: what it held is given back.
        drop(b);
        let c = q.begin("t", None).await;
        assert_eq!(c.record(6 * BLOCK, Hold::Always), Ok(()));
        drop((a, c, other));
        assert!(lock(&q.tenants).is_empty(), "an idle tenant is forgotten");
        diskwatch::remove_tree(&root);
    }

    #[tokio::test]
    async fn a_session_folder_is_worked_on_as_a_copy_kept_only_by_commit() {
        let (q, root) = quotas(100, 100);
        let folder = root.join("t").join("s1").join("k");
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(folder.join("state"), b"before").unwrap();
        let run = q.begin("t", Some(&folder)).await;
        // The checked-out folder is not at rest: its copy is the run's.
        assert_eq!(lock(&run.book).at_rest, BLOCK);
        let staged = root.join(".run").join("x").join("data");
        diskwatch::copy_tree(&folder, &staged).unwrap();
        std::fs::write(staged.join("state"), b"after").unwrap();
        std::fs::write(staged.join("new"), b"n").unwrap();
        run.commit(&staged).unwrap();
        assert_eq!(std::fs::read(folder.join("state")).unwrap(), b"after");
        assert!(folder.join("new").exists() && !staged.exists());
        assert_eq!(lock(&run.book).at_rest, 4 * BLOCK);
        assert!(
            std::fs::read_dir(root.join(".run").join("x"))
                .unwrap()
                .next()
                .is_none()
        );
        drop(run);
        // A run that is not committed leaves the folder as it was.
        let run = q.begin("t", Some(&folder)).await;
        let staged = root.join(".run").join("y").join("data");
        diskwatch::copy_tree(&folder, &staged).unwrap();
        std::fs::remove_file(staged.join("state")).unwrap();
        drop(run);
        assert_eq!(std::fs::read(folder.join("state")).unwrap(), b"after");
        // A folder removed meanwhile (its session expired) is made again.
        let run = q.begin("t", Some(&folder)).await;
        diskwatch::remove_tree(&root.join("t"));
        run.commit(&staged).unwrap();
        assert!(folder.join("new").exists());
        drop(run);
        assert!(lock(&q.sessions).is_empty(), "turns are forgotten");
        diskwatch::remove_tree(&root);
    }

    #[tokio::test]
    async fn the_runs_of_one_skill_in_one_session_take_turns() {
        let (q, root) = quotas(100, 100);
        let folder = root.join("t").join("s1").join("k");
        let first = q.begin("t", Some(&folder)).await;
        let (q2, f2) = (q.clone(), folder.clone());
        let second = tokio::spawn(async move { q2.begin("t", Some(&f2)).await });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(!second.is_finished(), "the second run waits for the first");
        // Another skill of the session does not wait.
        let other = q
            .begin("t", Some(&root.join("t").join("s1").join("j")))
            .await;
        drop(first);
        let second = second.await.unwrap();
        drop((second, other));
        diskwatch::remove_tree(&root);
    }

    #[tokio::test]
    async fn a_run_reads_its_folders_and_one_it_cannot_read_stops_it() {
        use std::os::unix::fs::PermissionsExt as _;
        let (q, root) = quotas(10, 100);
        let home = root.join(".tmp").join("h");
        std::fs::create_dir_all(home.join("d")).unwrap();
        std::fs::write(home.join("d").join("f"), vec![0u8; 3 * BLOCK as usize]).unwrap();
        let run = q.begin("t", None).await;
        assert_eq!(
            run.read(std::slice::from_ref(&home), &[], 0, Hold::IfGrown),
            Ok(4 * BLOCK)
        );
        std::fs::write(home.join("big"), vec![0u8; 7 * BLOCK as usize]).unwrap();
        assert_eq!(
            run.read(std::slice::from_ref(&home), &[], 0, Hold::IfGrown),
            Err(Exceeded::Run(10 * BLOCK))
        );
        drop(run);
        let run = q.begin("t", None).await;
        std::fs::remove_file(home.join("big")).unwrap();
        std::fs::set_permissions(home.join("d"), std::fs::Permissions::from_mode(0o0)).unwrap();
        assert!(matches!(
            run.read(std::slice::from_ref(&home), &[], 0, Hold::IfGrown),
            Err(Exceeded::Unmeasurable(..))
        ));
        drop(run);
        diskwatch::remove_tree(&root);
    }
}
