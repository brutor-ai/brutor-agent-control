// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Where a held stream's bytes are kept while it is held.
//!
//! In memory up to the stream's memory bound, reserved from the process's
//! memory budget; past it, in a file of the spill directory the extension
//! names, reserved from the process's disk budget, and the memory given
//! back. Every byte is also reserved from the tenant's limits, which bound
//! what one tenant's streams hold at once (bytes and streams) on this
//! gateway instance, so that one tenant cannot take the hold capacity of
//! every other. The limits are the installation's, or the tenant's own where
//! its settings state them ([`TenantHoldLimits`]).
//!
//! Fail closed: a byte that cannot be reserved, or a spill file that cannot
//! be written or read back, refuses the stream; nothing of it is released.
//! A spill file is created new and readable by this process only (`0600`, in
//! a directory of this process's own, `0700`), and removed when the hold
//! ends however it ends. At start the directories that no live process
//! holds (a gateway that stopped without removing its own) are removed.

use std::collections::HashMap;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};

use crate::services::policy_attachments::HoldBudget;

/// The name of the lock file that marks a process's spill directory live.
const LOCK: &str = ".lock";
/// The prefix of a process's spill directory.
const PROCESS_DIR_PREFIX: &str = "hold-";
/// The name of the root's lock file a starting process holds while it
/// sweeps and makes its own directory.
const START_LOCK: &str = ".start.lock";

/// The disk a gateway process spills held streams to: a directory of its
/// own under the extension's spill directory, and the disk budget every
/// held stream of the process reserves from.
#[derive(Debug)]
pub struct HoldSpill {
    dir: PathBuf,
    /// Held while the process runs: what tells another process's sweep the
    /// directory is live.
    _lock: File,
    budget: HoldBudget,
}

impl HoldSpill {
    /// The spill of this process under `root` (created `0700` if missing),
    /// with `total` bytes of disk. The directories under `root` that no live
    /// process holds are removed first.
    ///
    /// The sweep, the new directory and its lock are made under the root's
    /// start lock: without it, a gateway starting beside this one could
    /// sweep this directory after it is made and before its lock is held.
    pub fn open(root: &Path, total: u64) -> std::io::Result<Self> {
        create_private_dir(root)?;
        let start = private_file_kept(&root.join(START_LOCK))?;
        start.lock()?;
        let spill = Self::open_locked(root, total);
        drop(start);
        spill
    }

    /// [`open`](Self::open) with the root's start lock held.
    fn open_locked(root: &Path, total: u64) -> std::io::Result<Self> {
        sweep(root);
        let dir = root.join(format!(
            "{PROCESS_DIR_PREFIX}{}",
            uuid::Uuid::new_v4().simple()
        ));
        create_private_dir(&dir)?;
        let lock = private_file(&dir.join(LOCK))?;
        lock.try_lock().map_err(|e| match e {
            std::fs::TryLockError::Error(e) => e,
            std::fs::TryLockError::WouldBlock => {
                std::io::Error::other("the spill directory is locked by another process")
            }
        })?;
        Ok(Self {
            dir,
            _lock: lock,
            budget: HoldBudget::new(total),
        })
    }

    /// This process's spill directory.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// The disk budget.
    pub fn budget(&self) -> &HoldBudget {
        &self.budget
    }
}

impl Drop for HoldSpill {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[cfg(unix)]
fn create_private_dir(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    match std::fs::DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            // A directory the operator made: keep it, but never one that
            // others can read or write into.
            let meta = std::fs::symlink_metadata(path)?;
            if !meta.is_dir() {
                return Err(std::io::Error::other("the spill path is not a directory"));
            }
            if meta.permissions().mode() & 0o077 != 0 {
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
            }
            Ok(())
        }
        Err(e) => Err(e),
    }
}

#[cfg(not(unix))]
fn create_private_dir(path: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(path)
}

#[cfg(unix)]
fn private_file(path: &Path) -> std::io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

#[cfg(not(unix))]
fn private_file(path: &Path) -> std::io::Result<File> {
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(path)
}

/// A file every process opens in turn: created `0600` by the first, kept.
#[cfg(unix)]
fn private_file_kept(path: &Path) -> std::io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(path)
}

#[cfg(not(unix))]
fn private_file_kept(path: &Path) -> std::io::Result<File> {
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
}

/// Remove the process directories under `root` whose lock no process
/// holds.
fn sweep(root: &Path) {
    let Ok(entries) = std::fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        if !name.to_string_lossy().starts_with(PROCESS_DIR_PREFIX) {
            continue;
        }
        let path = entry.path();
        let live = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path.join(LOCK))
            .is_ok_and(|f| f.try_lock().is_err());
        if !live {
            match std::fs::remove_dir_all(&path) {
                Ok(()) => {
                    tracing::info!(dir = %path.display(), "a stale stream-hold spill was removed")
                }
                Err(e) => {
                    tracing::warn!(dir = %path.display(), error = %e, "a stale stream-hold spill could not be removed")
                }
            }
        }
    }
}

/// A tenant's own limits of its held streams, as its settings state them
/// (`None`: the installation's). Read with the tenant's status.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TenantHoldLimits {
    pub bytes: Option<u64>,
    pub streams: Option<u32>,
}

impl TenantHoldLimits {
    /// The limits of the two stored columns. A value that is not positive
    /// states nothing (the schema refuses one; read defensively all the
    /// same, never as "no limit").
    pub fn from_columns(bytes: Option<i64>, streams: Option<i32>) -> Self {
        Self {
            bytes: bytes.and_then(|b| u64::try_from(b).ok()).filter(|b| *b > 0),
            streams: streams
                .and_then(|s| u32::try_from(s).ok())
                .filter(|s| *s > 0),
        }
    }
}

/// What one tenant holds now, and the limits it is held to.
#[derive(Debug)]
struct Held {
    bytes: u64,
    streams: u32,
    max_bytes: u64,
    max_streams: u32,
}

/// What one tenant's held streams may hold at once on this instance: the
/// installation's limits, or the tenant's own.
#[derive(Debug)]
pub struct TenantHolds {
    max_bytes: u64,
    max_streams: u32,
    held: Mutex<HashMap<String, Held>>,
}

impl TenantHolds {
    /// The installation's limits, for a tenant that states none of its own.
    pub fn new(max_bytes: u64, max_streams: u32) -> Self {
        Self {
            max_bytes,
            max_streams,
            held: Mutex::new(HashMap::new()),
        }
    }

    /// The limits `tenant` is held to when its settings state `own`.
    pub fn limits(&self, own: TenantHoldLimits) -> (u64, u32) {
        (
            own.bytes.unwrap_or(self.max_bytes),
            own.streams.unwrap_or(self.max_streams),
        )
    }

    /// A stream slot for `tenant`, held to its own limits `own` (the
    /// installation's where it states none), or `None` when the tenant holds
    /// as many streams as it may. The limits apply from here to every held
    /// stream of the tenant, so a lowered limit also bounds the next bytes of
    /// the streams held already.
    pub fn admit(self: &Arc<Self>, tenant: &str, own: TenantHoldLimits) -> Option<TenantSlot> {
        let (max_bytes, max_streams) = self.limits(own);
        let mut held = self.held.lock().ok()?;
        let entry = held.entry(tenant.to_owned()).or_insert(Held {
            bytes: 0,
            streams: 0,
            max_bytes,
            max_streams,
        });
        entry.max_bytes = max_bytes;
        entry.max_streams = max_streams;
        if entry.streams >= max_streams {
            if entry.streams == 0 {
                held.remove(tenant);
            }
            return None;
        }
        entry.streams += 1;
        Some(TenantSlot {
            limits: self.clone(),
            tenant: tenant.to_owned(),
            bytes: 0,
        })
    }

    /// What `tenant` holds now: bytes and streams.
    pub fn held(&self, tenant: &str) -> (u64, u32) {
        self.held
            .lock()
            .ok()
            .and_then(|h| h.get(tenant).map(|e| (e.bytes, e.streams)))
            .unwrap_or((0, 0))
    }
}

/// One held stream's share of its tenant's limits, given back on drop.
#[derive(Debug)]
pub struct TenantSlot {
    limits: Arc<TenantHolds>,
    tenant: String,
    bytes: u64,
}

impl TenantSlot {
    /// Reserve `n` more bytes for the stream, or `false` (nothing reserved)
    /// when the tenant would hold more than it may.
    pub fn reserve(&mut self, n: u64) -> bool {
        let Ok(mut held) = self.limits.held.lock() else {
            return false;
        };
        let Some(entry) = held.get_mut(&self.tenant) else {
            return false;
        };
        match entry.bytes.checked_add(n).filter(|t| *t <= entry.max_bytes) {
            Some(t) => {
                entry.bytes = t;
                self.bytes += n;
                true
            }
            None => false,
        }
    }
}

impl Drop for TenantSlot {
    fn drop(&mut self) {
        if let Ok(mut held) = self.limits.held.lock()
            && let Some(entry) = held.get_mut(&self.tenant)
        {
            entry.bytes = entry.bytes.saturating_sub(self.bytes);
            entry.streams = entry.streams.saturating_sub(1);
            if (entry.bytes, entry.streams) == (0, 0) {
                held.remove(&self.tenant);
            }
        }
    }
}

/// Why a byte could not be held.
#[derive(Debug, PartialEq, Eq)]
pub enum NotHeld {
    /// The process's memory or disk budget cannot reserve it, or the spill
    /// file failed: the gateway cannot hold more now.
    Unavailable,
    /// The tenant holds as much as it may.
    TenantLimit,
}

/// A byte reservation of a budget, given back on drop.
struct Reserved<'a> {
    budget: &'a HoldBudget,
    bytes: u64,
}

impl Reserved<'_> {
    fn take(&mut self, n: u64) -> bool {
        if self.budget.reserve(n) {
            self.bytes += n;
            true
        } else {
            false
        }
    }
}

impl Drop for Reserved<'_> {
    fn drop(&mut self) {
        self.budget.release(self.bytes);
    }
}

/// A spill file, removed on drop. Written and read through the runtime's
/// blocking pool, never on a request's worker thread.
struct SpillFile {
    path: PathBuf,
    file: tokio::fs::File,
}

impl Drop for SpillFile {
    fn drop(&mut self) {
        if let Err(e) = std::fs::remove_file(&self.path)
            && e.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!(error = %e, "a stream-hold spill file could not be removed");
        }
    }
}

/// The bytes of one held stream.
pub struct HeldBytes<'a> {
    memory_bound: u64,
    memory: Vec<u8>,
    memory_reserved: Reserved<'a>,
    spill: Option<&'a HoldSpill>,
    file: Option<SpillFile>,
    disk_reserved: Option<Reserved<'a>>,
    tenant: TenantSlot,
    len: u64,
}

impl<'a> HeldBytes<'a> {
    /// An empty hold: `memory_bound` bytes in memory (from `memory`), the
    /// rest on `spill` when there is one.
    pub fn new(
        memory_bound: u64,
        memory: &'a HoldBudget,
        spill: Option<&'a HoldSpill>,
        tenant: TenantSlot,
    ) -> Self {
        Self {
            memory_bound,
            memory: Vec::new(),
            memory_reserved: Reserved {
                budget: memory,
                bytes: 0,
            },
            spill,
            file: None,
            disk_reserved: spill.map(|s| Reserved {
                budget: &s.budget,
                bytes: 0,
            }),
            tenant,
            len: 0,
        }
    }

    /// The bytes held so far.
    pub fn len(&self) -> u64 {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Whether the stream has spilled to disk.
    pub fn spilled(&self) -> bool {
        self.file.is_some()
    }

    /// Hold `chunk`.
    pub async fn push(&mut self, chunk: &[u8]) -> Result<(), NotHeld> {
        let n = chunk.len() as u64;
        if !self.tenant.reserve(n) {
            return Err(NotHeld::TenantLimit);
        }
        if self.file.is_none() && self.memory.len() as u64 + n <= self.memory_bound {
            if !self.memory_reserved.take(n) {
                return Err(NotHeld::Unavailable);
            }
            self.memory.extend_from_slice(chunk);
            self.len += n;
            return Ok(());
        }
        self.spill_chunk(chunk).await?;
        self.len += n;
        Ok(())
    }

    async fn spill_chunk(&mut self, chunk: &[u8]) -> Result<(), NotHeld> {
        let (Some(spill), Some(disk)) = (self.spill, self.disk_reserved.as_mut()) else {
            return Err(NotHeld::Unavailable);
        };
        if self.file.is_none() {
            // What is in memory moves to the file with this chunk.
            if !disk.take(self.memory.len() as u64 + chunk.len() as u64) {
                return Err(NotHeld::Unavailable);
            }
            let path = spill
                .dir
                .join(format!("{}.held", uuid::Uuid::new_v4().simple()));
            let created = {
                let path = path.clone();
                tokio::task::spawn_blocking(move || private_file(&path)).await
            };
            let file = match created {
                Ok(Ok(file)) => file,
                Ok(Err(e)) => {
                    tracing::warn!(error = %e, "a stream-hold spill file could not be created; refusing (fail closed)");
                    return Err(NotHeld::Unavailable);
                }
                Err(_) => return Err(NotHeld::Unavailable),
            };
            let mut file = SpillFile {
                path,
                file: tokio::fs::File::from_std(file),
            };
            write_all(&mut file.file, &self.memory).await?;
            write_all(&mut file.file, chunk).await?;
            self.file = Some(file);
            self.memory = Vec::new();
            let freed = self.memory_reserved.bytes;
            self.memory_reserved.budget.release(freed);
            self.memory_reserved.bytes = 0;
            metrics::counter!("brutor_stream_hold_spilled_total").increment(1);
            return Ok(());
        }
        if !disk.take(chunk.len() as u64) {
            return Err(NotHeld::Unavailable);
        }
        let file = self.file.as_mut().ok_or(NotHeld::Unavailable)?;
        write_all(&mut file.file, chunk).await
    }

    /// Every byte held, in memory, for the judgement. A spilled stream
    /// reserves its whole length from the memory budget for that (given back
    /// when the returned guard drops) and its file is removed.
    pub async fn into_bytes(mut self) -> Result<(Vec<u8>, HeldMemory<'a>), NotHeld> {
        let budget = self.memory_reserved.budget;
        let Some(mut file) = self.file.take() else {
            let reserved =
                std::mem::replace(&mut self.memory_reserved, Reserved { budget, bytes: 0 });
            return Ok((std::mem::take(&mut self.memory), HeldMemory(reserved)));
        };
        let mut reserved = Reserved { budget, bytes: 0 };
        if !reserved.take(self.len) {
            return Err(NotHeld::Unavailable);
        }
        let mut out =
            Vec::with_capacity(usize::try_from(self.len).map_err(|_| NotHeld::Unavailable)?);
        let read = async {
            file.file.flush().await?;
            file.file.seek(std::io::SeekFrom::Start(0)).await?;
            file.file.read_to_end(&mut out).await
        }
        .await;
        match read {
            Ok(_) if out.len() as u64 == self.len => Ok((out, HeldMemory(reserved))),
            Ok(_) => {
                tracing::warn!(
                    "a stream-hold spill file was short when read back; refusing (fail closed)"
                );
                Err(NotHeld::Unavailable)
            }
            Err(e) => {
                tracing::warn!(error = %e, "a stream-hold spill file could not be read back; refusing (fail closed)");
                Err(NotHeld::Unavailable)
            }
        }
    }
}

async fn write_all(file: &mut tokio::fs::File, bytes: &[u8]) -> Result<(), NotHeld> {
    file.write_all(bytes).await.map_err(|e| {
        tracing::warn!(error = %e, "a stream-hold spill file could not be written; refusing (fail closed)");
        NotHeld::Unavailable
    })
}

/// The memory a held stream's bytes take during its judgement, given back
/// on drop.
pub struct HeldMemory<'a>(Reserved<'a>);

impl std::fmt::Debug for HeldMemory<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("HeldMemory").field(&self.0.bytes).finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "brutor-hold-store-{tag}-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    fn files_in(dir: &Path) -> Vec<PathBuf> {
        std::fs::read_dir(dir)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.file_name().is_some_and(|n| n != LOCK))
            .collect()
    }

    /// A tenant that states no limits of its own.
    const OWN: TenantHoldLimits = TenantHoldLimits {
        bytes: None,
        streams: None,
    };

    fn tenants(bytes: u64, streams: u32) -> Arc<TenantHolds> {
        Arc::new(TenantHolds::new(bytes, streams))
    }

    #[tokio::test]
    async fn past_the_memory_bound_the_bytes_go_to_a_private_file_removed_at_the_end() {
        let root = root("spill");
        let spill = HoldSpill::open(&root, 1 << 20).unwrap();
        let memory = HoldBudget::new(1 << 20);
        let limits = tenants(1 << 20, 4);
        let mut held = HeldBytes::new(10, &memory, Some(&spill), limits.admit("t", OWN).unwrap());
        held.push(b"0123456").await.unwrap();
        assert!(!held.spilled());
        assert_eq!(memory.used(), 7);
        held.push(b"789abc").await.unwrap();
        assert!(held.spilled(), "past 10 bytes");
        assert_eq!(memory.used(), 0, "the memory is given back once spilled");
        assert_eq!(spill.budget().used(), 13);
        held.push(b"def").await.unwrap();
        assert_eq!(spill.budget().used(), 16);
        let files = files_in(spill.dir());
        assert_eq!(files.len(), 1);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&files[0]).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "the file is the process's alone");
            let mode = std::fs::metadata(spill.dir()).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o700);
        }
        assert_eq!(limits.held("t"), (16, 1));
        let (bytes, during) = held.into_bytes().await.unwrap();
        assert_eq!(bytes, b"0123456789abcdef");
        assert_eq!(memory.used(), 16, "the judgement's memory is reserved");
        assert!(files_in(spill.dir()).is_empty(), "the file is removed");
        assert_eq!(spill.budget().used(), 0);
        assert_eq!(limits.held("t"), (0, 0));
        drop(during);
        assert_eq!(memory.used(), 0);
        let dir = spill.dir().to_path_buf();
        drop(spill);
        assert!(!dir.exists(), "the process directory is removed on stop");
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn a_hold_dropped_midway_removes_its_file_and_gives_everything_back() {
        let root = root("drop");
        let spill = HoldSpill::open(&root, 1 << 20).unwrap();
        let memory = HoldBudget::new(1 << 20);
        let limits = tenants(1 << 20, 4);
        let mut held = HeldBytes::new(4, &memory, Some(&spill), limits.admit("t", OWN).unwrap());
        held.push(b"0123456789").await.unwrap();
        assert_eq!(files_in(spill.dir()).len(), 1);
        drop(held);
        assert!(files_in(spill.dir()).is_empty());
        assert_eq!((memory.used(), spill.budget().used()), (0, 0));
        assert_eq!(limits.held("t"), (0, 0));
        drop(spill);
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn without_a_spill_or_past_the_disk_budget_the_stream_is_unavailable() {
        let memory = HoldBudget::new(1 << 20);
        let limits = tenants(1 << 20, 4);
        let mut held = HeldBytes::new(4, &memory, None, limits.admit("t", OWN).unwrap());
        assert_eq!(held.push(b"0123456789").await, Err(NotHeld::Unavailable));
        drop(held);
        let root = root("disk");
        let spill = HoldSpill::open(&root, 8).unwrap();
        let mut held = HeldBytes::new(4, &memory, Some(&spill), limits.admit("t", OWN).unwrap());
        assert_eq!(held.push(b"0123456789").await, Err(NotHeld::Unavailable));
        assert!(
            files_in(spill.dir()).is_empty(),
            "no file for a refused spill"
        );
        assert_eq!(spill.budget().used(), 0);
        drop(held);
        assert_eq!(memory.used(), 0);
        drop(spill);
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn the_memory_budget_refuses_what_it_cannot_reserve_at_the_judgement_too() {
        let root = root("judge");
        let spill = HoldSpill::open(&root, 1 << 20).unwrap();
        let memory = HoldBudget::new(12);
        let limits = tenants(1 << 20, 4);
        let mut held = HeldBytes::new(4, &memory, Some(&spill), limits.admit("t", OWN).unwrap());
        held.push(b"0123456789abcdef").await.unwrap();
        assert_eq!(held.into_bytes().await.unwrap_err(), NotHeld::Unavailable);
        assert!(files_in(spill.dir()).is_empty());
        assert_eq!((memory.used(), spill.budget().used()), (0, 0));
        drop(spill);
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn a_tenant_holds_no_more_than_its_bytes_and_streams_and_others_are_unaffected() {
        let memory = HoldBudget::new(1 << 20);
        let limits = tenants(10, 2);
        let a1 = limits.admit("a", OWN).unwrap();
        let a2 = limits.admit("a", OWN).unwrap();
        assert!(limits.admit("a", OWN).is_none(), "a third stream of a");
        let b = limits
            .admit("b", OWN)
            .expect("another tenant is unaffected");
        let mut h1 = HeldBytes::new(1 << 10, &memory, None, a1);
        let mut h2 = HeldBytes::new(1 << 10, &memory, None, a2);
        h1.push(b"012345").await.unwrap();
        assert_eq!(
            h2.push(b"01234").await,
            Err(NotHeld::TenantLimit),
            "11 bytes of a"
        );
        h2.push(b"0123").await.unwrap();
        let mut hb = HeldBytes::new(1 << 10, &memory, None, b);
        hb.push(b"0123456789").await.unwrap();
        assert_eq!(limits.held("a"), (10, 2));
        drop(h1);
        assert_eq!(limits.held("a"), (4, 1));
        assert!(limits.admit("a", OWN).is_some(), "a slot is free again");
        drop((h2, hb));
        assert_eq!(limits.held("a"), (0, 0));
        assert_eq!(limits.held("b"), (0, 0));
        assert_eq!(memory.used(), 0);
    }

    /// A tenant's own limits replace the installation's for that tenant
    /// alone, a limit it does not state stays the installation's, and a
    /// lowered limit also bounds the next bytes of the streams held already.
    #[tokio::test]
    async fn a_tenant_s_own_limits_replace_the_installation_s_for_it_alone() {
        let memory = HoldBudget::new(1 << 20);
        let limits = tenants(10, 1);
        let own = TenantHoldLimits {
            bytes: Some(20),
            streams: Some(3),
        };
        assert_eq!(limits.limits(own), (20, 3));
        assert_eq!(limits.limits(OWN), (10, 1));
        let raised: Vec<_> = (0..3).map(|_| limits.admit("a", own).unwrap()).collect();
        assert!(limits.admit("a", own).is_none(), "a fourth stream of a");
        assert!(
            limits.admit("b", OWN).is_some(),
            "b is held to the installation's"
        );
        let b = limits.admit("c", OWN).unwrap();
        assert!(limits.admit("c", OWN).is_none(), "a second stream of c");
        drop(b);
        let mut slots = raised.into_iter();
        let mut h1 = HeldBytes::new(1 << 10, &memory, None, slots.next().unwrap());
        h1.push(b"0123456789abcdef").await.unwrap();
        // Only the bytes stated: the streams stay the installation's.
        drop(slots);
        let only_bytes = TenantHoldLimits {
            bytes: Some(18),
            streams: None,
        };
        let s2 = limits.admit("a", only_bytes);
        assert!(
            s2.is_none(),
            "a holds one stream; the installation's is one"
        );
        // The lowered byte limit bounds h1's next bytes.
        assert_eq!(h1.push(b"012").await, Err(NotHeld::TenantLimit));
        h1.push(b"01").await.unwrap();
        assert_eq!(limits.held("a"), (18, 1));
        drop(h1);
        assert_eq!(limits.held("a"), (0, 0));
        assert_eq!(memory.used(), 0);
    }

    #[test]
    fn the_stored_columns_state_a_positive_limit_or_nothing() {
        assert_eq!(
            TenantHoldLimits::from_columns(Some(2048), Some(4)),
            TenantHoldLimits {
                bytes: Some(2048),
                streams: Some(4)
            }
        );
        assert_eq!(
            TenantHoldLimits::from_columns(None, None),
            TenantHoldLimits::default()
        );
        for (b, s) in [
            (Some(0), Some(0)),
            (Some(-1), Some(-1)),
            (Some(i64::MIN), Some(i32::MIN)),
        ] {
            assert_eq!(
                TenantHoldLimits::from_columns(b, s),
                TenantHoldLimits::default(),
                "{b:?} {s:?}"
            );
        }
    }

    #[test]
    fn a_directory_no_live_process_holds_is_swept_and_a_live_one_is_not() {
        let root = root("sweep");
        let live = HoldSpill::open(&root, 1 << 20).unwrap();
        let stale = root.join(format!("{PROCESS_DIR_PREFIX}stale"));
        std::fs::create_dir_all(&stale).unwrap();
        std::fs::write(stale.join("x.held"), b"left by a stopped gateway").unwrap();
        std::fs::write(stale.join(LOCK), b"").unwrap();
        let other = HoldSpill::open(&root, 1 << 20).unwrap();
        assert!(!stale.exists(), "the stale directory is removed");
        assert!(live.dir().exists(), "the live one is kept");
        drop((live, other));
        let _ = std::fs::remove_dir_all(root);
    }

    /// Gateways that start together on one spill root each get their own
    /// directory: one's sweep never removes the directory another is still
    /// creating (before its lock is held), which refused that start with
    /// "entity not found". Each thread opens the root as a process does (its
    /// own lock file description), so the race is the processes' race.
    #[test]
    fn gateways_starting_together_on_one_root_all_start() {
        let root = root("together");
        for round in 0..200 {
            let barrier = Arc::new(std::sync::Barrier::new(8));
            let opened: Vec<std::io::Result<HoldSpill>> = std::thread::scope(|s| {
                let handles: Vec<_> = (0..8)
                    .map(|_| {
                        let barrier = barrier.clone();
                        let root = &root;
                        s.spawn(move || {
                            barrier.wait();
                            HoldSpill::open(root, 1 << 20)
                        })
                    })
                    .collect();
                handles.into_iter().map(|h| h.join().unwrap()).collect()
            });
            let spills: Vec<HoldSpill> = opened
                .into_iter()
                .map(|r| r.unwrap_or_else(|e| panic!("round {round}: a start was refused: {e}")))
                .collect();
            for spill in &spills {
                assert!(
                    spill.dir().join(LOCK).exists(),
                    "round {round}: a live directory was swept: {}",
                    spill.dir().display()
                );
            }
        }
        let _ = std::fs::remove_dir_all(root);
    }

    #[cfg(unix)]
    #[test]
    fn an_operator_directory_others_can_read_is_made_private() {
        use std::os::unix::fs::PermissionsExt;
        let root = root("perm");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o777)).unwrap();
        let spill = HoldSpill::open(&root, 1).unwrap();
        let mode = std::fs::metadata(&root).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
        drop(spill);
        let _ = std::fs::remove_dir_all(root);
    }
}
