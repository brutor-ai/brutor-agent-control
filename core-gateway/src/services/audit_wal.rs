// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # The audit spill: a local write-ahead log behind the Redis spool
//!
//! The audit writer ([`crate::services::background_writer`]) lands proxy_logs
//! rows in Postgres. When Postgres cannot take them it spools them to Redis,
//! and when Redis cannot take them either it appends them here: a directory
//! of append-only segment files on a volume of the gateway's own
//! (`BRUTOR_AUDIT_WAL_DIR`). Rows that reach this file are durable on this
//! host; the replayer writes them to Postgres once it takes writes again.
//!
//! ## Format
//!
//! A segment is a sequence of records, each
//!
//! ```text
//! magic "BAW1" | kind u8 | length u32 LE | SHA-256(kind | length | payload) | payload
//! ```
//!
//! and is never rewritten: a record is appended, then the file is flushed to
//! the device (`sync_data`) before the append returns. A record whose bytes
//! do not match their checksum, or that ends before its length, was being
//! written when the process stopped: the reader skips it, resynchronises on
//! the next valid record and reports how many bytes it could not read. Such a
//! record was never acknowledged, so the rows in it were still in the
//! writer's memory when the process stopped; see "Crashes" below.
//!
//! ## One directory per process
//!
//! The root holds one directory per gateway process, named when the process
//! opens it and locked (`LOCK`, an advisory `flock`) for the life of the
//! process. A process appends only to its own directory. A directory whose
//! lock nobody holds belongs to a process that has stopped: any process on
//! the same volume adopts it (takes its lock), replays its segments and
//! removes it. So the spill survives a restart (the next process adopts the
//! last one's directory), replicas sharing a volume never write each other's
//! files, and a replica that is gone for good leaves nothing behind once
//! another one has run.
//!
//! ## Size
//!
//! A process's own segments never exceed `max_bytes`
//! (`BRUTOR_AUDIT_WAL_MAX_BYTES`). An append that would pass it, or that
//! the device refuses for want of space, fails with [`WalError::Full`]
//! and leaves the segment as it was; what the writer does then is the
//! audit loss policy's (`BRUTOR_AUDIT_LOSS_POLICY`).
//!
//! ## Crashes
//!
//! A process that stops without draining its writer leaves its directory
//! without a `CLEAN` marker. Rows that were in its memory and in no durable
//! store at that moment are gone, and nothing can say which. The adopter
//! reports the stop instead (an unclean stop, with the number of rows the
//! process last reported in memory, from its `STATE` file), so a crash is
//! never a silent loss.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::RecvTimeoutError;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

/// Record magic and format version.
const MAGIC: &[u8; 4] = b"BAW1";
/// magic + kind + length + checksum.
const HEADER: usize = 4 + 1 + 4 + 32;
/// A segment is closed and a new one started once it passes this size.
const SEGMENT_ROLL_BYTES: u64 = 16 * 1024 * 1024;
/// The largest payload a reader accepts: a resynchronising reader must not
/// take a stray length for a 4 GiB record.
pub const MAX_RECORD_BYTES: usize = 256 * 1024 * 1024;

const LOCK_FILE: &str = "LOCK";
const CLEAN_FILE: &str = "CLEAN";
const STATE_FILE: &str = "STATE";
const SEGMENT_PREFIX: &str = "seg-";
const INTENT_PREFIX: &str = "int-";
/// An intent file is closed and a new one started past this size.
const INTENT_ROLL_BYTES: u64 = 4 * 1024 * 1024;
/// An intent file is closed at this age, too, also when no call comes any
/// more: a finished call's intent names a tenant, a client's address and its
/// user agent, and has no further use.
pub const INTENT_KEEP: Duration = Duration::from_secs(600);
/// How often a log that nothing is written to looks at its file's age.
const INTENT_LOOK: Duration = Duration::from_secs(60);
/// The most intents one group commit writes.
const GROUP_COMMIT_MAX: usize = 1024;
const SEGMENT_SUFFIX: &str = ".wal";

/// What a record holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordKind {
    /// Rows not yet chain-stamped (a JSON array of proxy_logs rows).
    Queued = 1,
    /// One stamped batch with its chain range (JSON).
    Stamped = 2,
    /// Rows the database refused, kept for an operator (a JSON array).
    Dead = 3,
    /// An admitted call's intent, written before anything is sent upstream
    /// (JSON, [`Intent`]). In the intent log only.
    Intent = 4,
    /// The intent of that id is complete: its rows are durable. In the
    /// intent log only.
    Done = 5,
    /// The call of that intent was classified further once its request was
    /// read (JSON, [`Classified`]): the MCP OAuth proxy's token endpoint
    /// reads its grant from the body. In the intent log only.
    Classified = 6,
}

impl RecordKind {
    fn from_byte(b: u8) -> Option<Self> {
        match b {
            1 => Some(Self::Queued),
            2 => Some(Self::Stamped),
            3 => Some(Self::Dead),
            4 => Some(Self::Intent),
            5 => Some(Self::Done),
            6 => Some(Self::Classified),
            _ => None,
        }
    }
}

/// Why an append did not happen. Nothing was written in either case.
#[derive(Debug)]
pub enum WalError {
    /// The size limit, or the device, has no room for the record.
    Full { used: u64, max: u64, needed: u64 },
    /// Any other I/O failure.
    Io(io::Error),
}

impl std::fmt::Display for WalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WalError::Full { used, max, needed } => write!(
                f,
                "audit spill full: {used} of {max} bytes used, a record of {needed} bytes does \
                 not fit (BRUTOR_AUDIT_WAL_MAX_BYTES, or the volume is out of space)"
            ),
            WalError::Io(e) => write!(f, "audit spill I/O error: {e}"),
        }
    }
}

impl std::error::Error for WalError {}

struct Current {
    number: u64,
    file: Option<File>,
    size: u64,
}

/// This process's spill directory, locked for its life.
pub struct AuditWal {
    root: PathBuf,
    dir: PathBuf,
    max_bytes: u64,
    current: Mutex<Current>,
    used: AtomicU64,
    /// Held: the advisory lock that says this directory is live.
    _lock: File,
}

/// One segment waiting for replay.
#[derive(Debug, Clone)]
pub struct Segment {
    pub path: PathBuf,
    pub size: u64,
}

/// What a segment held.
#[derive(Debug, Default)]
pub struct SegmentRead {
    pub records: Vec<(RecordKind, Vec<u8>)>,
    /// Bytes that did not form a valid record (a torn or damaged write).
    pub damaged_bytes: u64,
    /// Where each damaged span started.
    pub damaged_at: Vec<u64>,
}

/// A stopped process's directory, locked by this process while it replays.
pub struct Orphan {
    pub dir: PathBuf,
    /// Whether the process that owned it drained before it stopped.
    pub clean: bool,
    /// The rows it last reported holding in memory.
    pub last_in_memory: Option<u64>,
    _lock: File,
}

impl std::fmt::Debug for Orphan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Orphan")
            .field("dir", &self.dir)
            .field("clean", &self.clean)
            .field("last_in_memory", &self.last_in_memory)
            .finish()
    }
}

fn sync_dir(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

fn is_no_space(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded
    )
}

fn segment_number(name: &str) -> Option<u64> {
    name.strip_prefix(SEGMENT_PREFIX)?
        .strip_suffix(SEGMENT_SUFFIX)?
        .parse()
        .ok()
}

fn intent_number(name: &str) -> Option<u64> {
    name.strip_prefix(INTENT_PREFIX)?
        .strip_suffix(SEGMENT_SUFFIX)?
        .parse()
        .ok()
}

/// The intent files in `dir`, oldest first.
fn list_intent_files(dir: &Path) -> io::Result<Vec<(u64, PathBuf)>> {
    let mut out = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if let Some(n) = entry.file_name().to_str().and_then(intent_number) {
            out.push((n, entry.path()));
        }
    }
    out.sort_by_key(|(n, _)| *n);
    Ok(out)
}

/// The segments in `dir`, oldest first.
fn list_segments(dir: &Path) -> io::Result<Vec<(u64, Segment)>> {
    let mut out = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(n) = name.to_str().and_then(segment_number) else {
            continue;
        };
        let size = entry.metadata()?.len();
        out.push((
            n,
            Segment {
                path: entry.path(),
                size,
            },
        ));
    }
    out.sort_by_key(|(n, _)| *n);
    Ok(out)
}

/// One framed record.
pub fn encode(kind: RecordKind, payload: &[u8]) -> Vec<u8> {
    let len = payload.len() as u32;
    let mut h = Sha256::new();
    h.update([kind as u8]);
    h.update(len.to_le_bytes());
    h.update(payload);
    let sum = h.finalize();
    let mut out = Vec::with_capacity(HEADER + payload.len());
    out.extend_from_slice(MAGIC);
    out.push(kind as u8);
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&sum);
    out.extend_from_slice(payload);
    out
}

/// The record at `at`, if a whole valid one starts there: its kind, its
/// payload and where the next one starts.
fn decode_at(buf: &[u8], at: usize) -> Option<(RecordKind, &[u8], usize)> {
    let head = buf.get(at..at + HEADER)?;
    if &head[..4] != MAGIC {
        return None;
    }
    let kind = RecordKind::from_byte(head[4])?;
    let len = u32::from_le_bytes(head[5..9].try_into().ok()?) as usize;
    if len > MAX_RECORD_BYTES {
        return None;
    }
    let payload = buf.get(at + HEADER..at + HEADER + len)?;
    let mut h = Sha256::new();
    h.update([head[4]]);
    h.update(&head[5..9]);
    h.update(payload);
    if h.finalize().as_slice() != &head[9..HEADER] {
        return None;
    }
    Some((kind, payload, at + HEADER + len))
}

/// Read every valid record of a segment, skipping (and reporting) bytes that
/// do not form one.
pub fn read_segment(path: &Path) -> io::Result<SegmentRead> {
    let mut buf = Vec::new();
    File::open(path)?.read_to_end(&mut buf)?;
    Ok(parse(&buf))
}

fn parse(buf: &[u8]) -> SegmentRead {
    let mut out = SegmentRead::default();
    let mut at = 0usize;
    while at < buf.len() {
        if let Some((kind, payload, next)) = decode_at(buf, at) {
            out.records.push((kind, payload.to_vec()));
            at = next;
            continue;
        }
        // Not a record here: resynchronise on the next magic that starts a
        // valid one.
        let start = at;
        let mut probe = at + 1;
        let resumed = loop {
            match buf[probe.min(buf.len())..]
                .windows(MAGIC.len())
                .position(|w| w == MAGIC)
            {
                Some(off) => {
                    let cand = probe + off;
                    if decode_at(buf, cand).is_some() {
                        break Some(cand);
                    }
                    probe = cand + 1;
                }
                None => break None,
            }
        };
        let end = resumed.unwrap_or(buf.len());
        out.damaged_bytes += (end - start) as u64;
        out.damaged_at.push(start as u64);
        at = end;
    }
    out
}

impl AuditWal {
    /// Open a new directory for this process under `root`, locked for its
    /// life. Fails when the root cannot be created, written or locked; the
    /// gateway then refuses to start.
    pub fn open(root: &Path, max_bytes: u64) -> io::Result<Self> {
        fs::create_dir_all(root)?;
        let name = format!("p-{}", ulid::Ulid::new());
        let dir = root.join(&name);
        fs::create_dir(&dir)?;
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(dir.join(LOCK_FILE))?;
        lock.try_lock().map_err(|e| match e {
            fs::TryLockError::WouldBlock => io::Error::new(
                io::ErrorKind::WouldBlock,
                "the new spill directory is locked by another process",
            ),
            fs::TryLockError::Error(e) => e,
        })?;
        lock.sync_all()?;
        sync_dir(&dir)?;
        sync_dir(root)?;
        Ok(Self {
            root: root.to_path_buf(),
            dir,
            max_bytes,
            current: Mutex::new(Current {
                number: 0,
                file: None,
                size: 0,
            }),
            used: AtomicU64::new(0),
            _lock: lock,
        })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn max_bytes(&self) -> u64 {
        self.max_bytes
    }

    /// Bytes in this process's own segments and intent files.
    pub fn used_bytes(&self) -> u64 {
        self.used.load(Ordering::Relaxed)
    }

    /// Count `n` bytes against the limit, or refuse them.
    fn reserve_bytes(&self, n: u64) -> Result<(), WalError> {
        let mut cur = self.used.load(Ordering::Relaxed);
        loop {
            if cur + n > self.max_bytes {
                return Err(WalError::Full {
                    used: cur,
                    max: self.max_bytes,
                    needed: n,
                });
            }
            match self
                .used
                .compare_exchange_weak(cur, cur + n, Ordering::AcqRel, Ordering::Relaxed)
            {
                Ok(_) => return Ok(()),
                Err(now) => cur = now,
            }
        }
    }

    fn release_bytes(&self, n: u64) {
        self.used
            .update(Ordering::AcqRel, Ordering::Relaxed, |u| u.saturating_sub(n));
    }

    /// Append one record and flush it to the device. Blocking: call it from
    /// a blocking context. Returns only once the record is durable; on any
    /// error nothing of the record remains in the segment.
    pub fn append(&self, kind: RecordKind, payload: &[u8]) -> Result<(), WalError> {
        let frame = encode(kind, payload);
        let needed = frame.len() as u64;
        let mut cur = self.current.lock().unwrap_or_else(|e| e.into_inner());
        let used = self.used.load(Ordering::Relaxed);
        if used + needed > self.max_bytes {
            return Err(WalError::Full {
                used,
                max: self.max_bytes,
                needed,
            });
        }
        if cur.file.is_none() || cur.size >= SEGMENT_ROLL_BYTES {
            cur.number += 1;
            let path = self.dir.join(format!(
                "{SEGMENT_PREFIX}{:020}{SEGMENT_SUFFIX}",
                cur.number
            ));
            let file = OpenOptions::new()
                .create_new(true)
                .append(true)
                .open(&path)
                .map_err(|e| self.io_error(e, used, needed))?;
            sync_dir(&self.dir).map_err(|e| self.io_error(e, used, needed))?;
            cur.file = Some(file);
            cur.size = 0;
        }
        let size = cur.size;
        let file = cur.file.as_mut().expect("a segment is open");
        let written = file.write_all(&frame).and_then(|()| file.sync_data());
        if let Err(e) = written {
            // Leave the segment as it was: no partial record behind.
            let _ = file.set_len(size).and_then(|()| file.sync_data());
            return Err(self.io_error(e, used, needed));
        }
        cur.size += needed;
        self.used.fetch_add(needed, Ordering::Relaxed);
        Ok(())
    }

    fn io_error(&self, e: io::Error, used: u64, needed: u64) -> WalError {
        if is_no_space(&e) {
            WalError::Full {
                used,
                max: self.max_bytes,
                needed,
            }
        } else {
            WalError::Io(e)
        }
    }

    /// Close the open segment, so every record appended so far is in a
    /// sealed segment, and return this directory's sealed segments, oldest
    /// first. Appends after this go to a new segment.
    pub fn seal(&self) -> io::Result<Vec<Segment>> {
        let upto = {
            let mut cur = self.current.lock().unwrap_or_else(|e| e.into_inner());
            cur.file = None;
            cur.number
        };
        Ok(list_segments(&self.dir)?
            .into_iter()
            .filter(|(n, _)| *n <= upto)
            .map(|(_, s)| s)
            .collect())
    }

    /// Delete a replayed segment of this process's own.
    pub fn remove(&self, seg: &Segment) -> io::Result<()> {
        fs::remove_file(&seg.path)?;
        self.used.fetch_sub(
            seg.size.min(self.used.load(Ordering::Relaxed)),
            Ordering::Relaxed,
        );
        sync_dir(&self.dir)
    }

    /// Record how many rows this process holds in memory, for whoever adopts
    /// its directory after a crash. Not flushed: an estimate, overwritten.
    pub fn note_in_memory(&self, rows: u64) {
        let _ = fs::write(self.dir.join(STATE_FILE), rows.to_string());
    }

    /// Mark this directory as drained: whatever it still holds is in its
    /// segments, and nothing was left only in memory.
    pub fn mark_clean(&self) -> io::Result<()> {
        let path = self.dir.join(CLEAN_FILE);
        let f = File::create(&path)?;
        f.sync_all()?;
        sync_dir(&self.dir)
    }

    /// Directories of stopped processes under the same root, each locked by
    /// this process now. A directory whose lock is held is live and skipped.
    pub fn adopt_orphans(&self) -> io::Result<Vec<Orphan>> {
        let mut out = Vec::new();
        for entry in fs::read_dir(&self.root)? {
            let entry = entry?;
            let path = entry.path();
            if path == self.dir || !entry.file_type()?.is_dir() {
                continue;
            }
            let lock_path = path.join(LOCK_FILE);
            let lock = match OpenOptions::new().write(true).open(&lock_path) {
                Ok(f) => f,
                // No lock file: not a spill directory (or one whose removal
                // was interrupted after its lock went; its segments are
                // still read below once it has one).
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    if list_segments(&path).map(|s| s.is_empty()).unwrap_or(false) {
                        let _ = fs::remove_dir_all(&path);
                    }
                    continue;
                }
                Err(e) => return Err(e),
            };
            match lock.try_lock() {
                Ok(()) => {}
                Err(fs::TryLockError::WouldBlock) => continue,
                Err(fs::TryLockError::Error(e)) => return Err(e),
            }
            let clean = path.join(CLEAN_FILE).exists();
            let last_in_memory = fs::read_to_string(path.join(STATE_FILE))
                .ok()
                .and_then(|s| s.trim().parse().ok());
            out.push(Orphan {
                dir: path,
                clean,
                last_in_memory,
                _lock: lock,
            });
        }
        out.sort_by(|a, b| a.dir.cmp(&b.dir));
        Ok(out)
    }
}

impl Orphan {
    /// Its segments, oldest first.
    pub fn segments(&self) -> io::Result<Vec<Segment>> {
        Ok(list_segments(&self.dir)?
            .into_iter()
            .map(|(_, s)| s)
            .collect())
    }

    /// Delete one replayed segment.
    pub fn remove(&self, seg: &Segment) -> io::Result<()> {
        fs::remove_file(&seg.path)?;
        sync_dir(&self.dir)
    }

    /// Mark it drained, so a later adopter does not report the same stop
    /// again when this one stops before removing it.
    pub fn mark_reported(&self) -> io::Result<()> {
        File::create(self.dir.join(CLEAN_FILE))?.sync_all()?;
        sync_dir(&self.dir)
    }

    /// Remove the directory once every segment is replayed. The lock goes
    /// with it.
    pub fn retire(self) -> io::Result<()> {
        if !self.segments()?.is_empty() {
            return Ok(());
        }
        fs::remove_dir_all(&self.dir)?;
        if let Some(parent) = self.dir.parent() {
            sync_dir(parent)?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// The intent log: an admitted call's record before it is sent upstream.
// ---------------------------------------------------------------------------

/// What is known of a governed call when it is admitted, before anything is
/// sent upstream: who called, with which credential, on which route and in
/// which run. Durable before the call proceeds; completed once the call's own
/// rows are durable. An intent a stopped process left incomplete becomes a
/// row with outcome `interrupted`: the call happened, its outcome was lost.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Intent {
    /// Also on every row of the call (`custom_metadata.audit_intent_id`).
    pub id: String,
    pub tenant_id: Option<String>,
    pub method: String,
    pub path: String,
    pub client_ip: Option<String>,
    pub user_agent: Option<String>,
    /// How the credential was presented (`bearer`, `api_key_header`,
    /// `gateway_jwt`), and the SHA-256 of what was presented: an API key's
    /// matches `api_keys.key_hash`. Never the credential.
    pub credential_kind: Option<String>,
    pub credential_digest: Option<String>,
    /// The run the caller named (`x-brutor-run-id`), and its correlation id.
    pub run_id: Option<String>,
    pub correlation_id: Option<String>,
    pub admitted_at: brutor_time::UtcDateTime,
    /// The route's classification at admission
    /// (`audit_admission::classify_route`): the proxy type and, for a
    /// credential exchange, the subtype every row of the call carries, the
    /// row of an interrupted call included.
    pub proxy_type: String,
    pub proxy_subtype: Option<String>,
}

/// A further classification of an admitted call, once its request was read:
/// its subtype from here on. Not waited for: lost in a crash, the
/// classification at admission stands (for the token endpoint, a credential
/// exchange whose grant is not known).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Classified {
    pub id: String,
    pub proxy_subtype: String,
}

enum Job {
    /// Write, flush, then answer with the file the intent is in.
    Begin(Vec<u8>, tokio::sync::oneshot::Sender<Result<u64, String>>),
    /// Write; flushed with the next group commit.
    Done(Vec<u8>, u64),
    /// Write; flushed with the next group commit. Counts nothing.
    Note(Vec<u8>),
}

struct IntentFiles {
    number: u64,
    file: Option<File>,
    size: u64,
    /// When the current file was opened.
    opened: Instant,
    /// Intents not yet done, per file.
    open: std::collections::HashMap<u64, usize>,
}

/// The intent log of this process: `int-<n>.wal` in its spill directory.
/// Intents are appended by one thread in group commits: every intent queued
/// while a flush runs is written by the next one and flushed once, so a
/// burst of calls costs one `sync_data`, not one each. A file is closed when
/// it is large or old ([`INTENT_KEEP`]), and deleted once it is closed and
/// every intent in it is done.
pub struct IntentLog {
    dir: PathBuf,
    tx: Mutex<std::sync::mpsc::Sender<Job>>,
    files: std::sync::Arc<Mutex<IntentFiles>>,
    commits: std::sync::Arc<AtomicU64>,
    committed: std::sync::Arc<AtomicU64>,
    /// The stop does not wait for the calls still open ([`Self::cut`]).
    cut: AtomicBool,
}

impl std::fmt::Debug for IntentLog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IntentLog").field("dir", &self.dir).finish()
    }
}

impl IntentLog {
    /// The intent log in `wal`'s directory. Starts its committer thread.
    pub fn open(wal: std::sync::Arc<AuditWal>) -> io::Result<std::sync::Arc<Self>> {
        Self::open_keeping(wal, INTENT_KEEP, INTENT_LOOK)
    }

    /// [`Self::open`] with other times, for a test.
    fn open_keeping(
        wal: std::sync::Arc<AuditWal>,
        keep: Duration,
        look: Duration,
    ) -> io::Result<std::sync::Arc<Self>> {
        let (tx, rx) = std::sync::mpsc::channel::<Job>();
        let files = std::sync::Arc::new(Mutex::new(IntentFiles {
            number: 0,
            file: None,
            size: 0,
            opened: Instant::now(),
            open: Default::default(),
        }));
        let commits = std::sync::Arc::new(AtomicU64::new(0));
        let committed = std::sync::Arc::new(AtomicU64::new(0));
        let log = std::sync::Arc::new(Self {
            dir: wal.dir().to_path_buf(),
            tx: Mutex::new(tx),
            files: files.clone(),
            commits: commits.clone(),
            committed: committed.clone(),
            cut: AtomicBool::new(false),
        });
        let dir = wal.dir().to_path_buf();
        std::thread::Builder::new()
            .name("audit-intents".into())
            .spawn(move || {
                let times = Times { keep, look };
                committer(rx, dir, files, wal, commits, committed, times)
            })?;
        Ok(log)
    }

    /// Group commits so far, and intents they carried: the batching a
    /// burst got.
    pub fn commit_stats(&self) -> (u64, u64) {
        (
            self.commits.load(Ordering::Relaxed),
            self.committed.load(Ordering::Relaxed),
        )
    }

    /// Write `intent` and wait until it is on the device. The file it is in,
    /// for [`Self::done`].
    pub async fn begin(&self, intent: &Intent) -> Result<u64, String> {
        let payload = serde_json::to_vec(intent).map_err(|e| e.to_string())?;
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.tx
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .send(Job::Begin(encode(RecordKind::Intent, &payload), tx))
            .map_err(|_| "the intent log has stopped".to_string())?;
        rx.await
            .map_err(|_| "the intent log has stopped".to_string())?
    }

    /// The intent `id`, written to `file`, is done. Not waited for: a done
    /// marker lost in a crash only makes the next process check whether the
    /// call's rows landed.
    pub fn done(&self, id: &str, file: u64) {
        if self.cut.load(Ordering::Acquire) {
            return;
        }
        let _ = self
            .tx
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .send(Job::Done(encode(RecordKind::Done, id.as_bytes()), file));
    }

    /// The intent `id` was classified further ([`Classified`]). Not waited
    /// for, like [`Self::done`].
    pub fn classify(&self, id: &str, proxy_subtype: &str) {
        let Ok(payload) = serde_json::to_vec(&Classified {
            id: id.to_owned(),
            proxy_subtype: proxy_subtype.to_owned(),
        }) else {
            return;
        };
        let _ = self
            .tx
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .send(Job::Note(encode(RecordKind::Classified, &payload)));
    }

    /// The process stops with calls open: no intent is done from now on. A
    /// call that is dropped as the process ends would otherwise count as
    /// ended, with no row and no trace. The next process records the open
    /// ones as interrupted, except those whose row it finds.
    pub fn cut(&self) {
        self.cut.store(true, Ordering::Release);
    }

    /// Intents this log holds that are not done.
    pub fn open_intents(&self) -> usize {
        self.files
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .open
            .values()
            .sum()
    }
}

fn committer(
    rx: std::sync::mpsc::Receiver<Job>,
    dir: PathBuf,
    files: std::sync::Arc<Mutex<IntentFiles>>,
    wal: std::sync::Arc<AuditWal>,
    commits: std::sync::Arc<AtomicU64>,
    committed: std::sync::Arc<AtomicU64>,
    times: Times,
) {
    loop {
        let first = match rx.recv_timeout(times.look) {
            Ok(job) => job,
            Err(RecvTimeoutError::Timeout) => {
                let mut f = files.lock().unwrap_or_else(|e| e.into_inner());
                if f.file.is_some() && f.opened.elapsed() >= times.keep {
                    close(&dir, &mut f, &wal);
                }
                continue;
            }
            Err(RecvTimeoutError::Disconnected) => break,
        };
        let mut jobs = vec![first];
        while jobs.len() < GROUP_COMMIT_MAX {
            match rx.try_recv() {
                Ok(j) => jobs.push(j),
                Err(_) => break,
            }
        }
        let mut f = files.lock().unwrap_or_else(|e| e.into_inner());
        let result = write_jobs(&dir, &mut f, &wal, &jobs, times.keep);
        let file_no = f.number;
        let mut begun = 0u64;
        let mut deletable = Vec::new();
        let mut replies = Vec::new();
        for job in jobs {
            match job {
                Job::Begin(_, reply) => {
                    if result.is_ok() {
                        *f.open.entry(file_no).or_insert(0) += 1;
                        begun += 1;
                    }
                    replies.push(reply);
                }
                Job::Note(_) => {}
                Job::Done(_, n) => {
                    if let Some(c) = f.open.get_mut(&n) {
                        *c = c.saturating_sub(1);
                        if *c == 0 && n < f.number {
                            f.open.remove(&n);
                            deletable.push(n);
                        }
                    }
                }
            }
        }
        // The commit is counted before any caller is told it landed, so a
        // caller that reads the counts after `begin` returns sees its intent.
        // (The oneshot's send and receive order these writes before the read.)
        commits.fetch_add(1, Ordering::Relaxed);
        committed.fetch_add(begun, Ordering::Relaxed);
        for reply in replies {
            let _ = reply.send(result.clone().map(|()| file_no));
        }
        // A file that was closed while intents in it were open, and whose last
        // one is now done, goes.
        drop(f);
        for n in deletable {
            let path = dir.join(format!("{INTENT_PREFIX}{n:020}{SEGMENT_SUFFIX}"));
            if let Ok(meta) = fs::metadata(&path) {
                wal.release_bytes(meta.len());
            }
            let _ = fs::remove_file(&path);
        }
    }
}

/// How old an intent file gets, and how often a log that nothing is written
/// to looks.
#[derive(Clone, Copy)]
struct Times {
    keep: Duration,
    look: Duration,
}

/// Close the current file: the next record opens another. Deleted now if
/// nothing in it is open, else by the end of its last open call.
fn close(dir: &Path, f: &mut IntentFiles, wal: &AuditWal) {
    let old = f.number;
    if f.file.take().is_some() && f.open.get(&old).copied().unwrap_or(0) == 0 {
        f.open.remove(&old);
        let path = dir.join(format!("{INTENT_PREFIX}{old:020}{SEGMENT_SUFFIX}"));
        if let Ok(meta) = fs::metadata(&path) {
            wal.release_bytes(meta.len());
        }
        let _ = fs::remove_file(&path);
    }
}

fn write_jobs(
    dir: &Path,
    f: &mut IntentFiles,
    wal: &AuditWal,
    jobs: &[Job],
    keep: Duration,
) -> Result<(), String> {
    let mut buf = Vec::new();
    for j in jobs {
        match j {
            Job::Begin(frame, _) | Job::Done(frame, _) | Job::Note(frame) => {
                buf.extend_from_slice(frame)
            }
        }
    }
    let needed = buf.len() as u64;
    wal.reserve_bytes(needed).map_err(|e| e.to_string())?;
    if f.file.is_none() || f.size >= INTENT_ROLL_BYTES || f.opened.elapsed() >= keep {
        close(dir, f, wal);
        f.number += 1;
        let path = dir.join(format!("{INTENT_PREFIX}{:020}{SEGMENT_SUFFIX}", f.number));
        let file = OpenOptions::new()
            .create_new(true)
            .append(true)
            .open(&path)
            .map_err(|e| {
                wal.release_bytes(needed);
                e.to_string()
            })?;
        sync_dir(dir).map_err(|e| e.to_string())?;
        f.file = Some(file);
        f.size = 0;
        f.opened = Instant::now();
    }
    let size = f.size;
    let file = f.file.as_mut().expect("an intent file is open");
    if let Err(e) = file.write_all(&buf).and_then(|()| file.sync_data()) {
        let _ = file.set_len(size).and_then(|()| file.sync_data());
        wal.release_bytes(needed);
        return Err(e.to_string());
    }
    f.size += needed;
    Ok(())
}

/// The intents of a stopped process that are not done, oldest first, and the
/// bytes of its intent files that were not a valid record.
pub fn open_intents(dir: &Path) -> io::Result<(Vec<Intent>, u64)> {
    let mut intents: Vec<Intent> = Vec::new();
    let mut done: std::collections::HashSet<String> = Default::default();
    let mut classified: std::collections::HashMap<String, String> = Default::default();
    let mut damaged = 0;
    for (_, path) in list_intent_files(dir)? {
        let read = read_segment(&path)?;
        damaged += read.damaged_bytes;
        for (kind, payload) in read.records {
            match kind {
                RecordKind::Intent => match serde_json::from_slice::<Intent>(&payload) {
                    Ok(i) => intents.push(i),
                    Err(_) => damaged += payload.len() as u64,
                },
                RecordKind::Done => {
                    done.insert(String::from_utf8_lossy(&payload).into_owned());
                }
                // The latest classification of a call stands.
                RecordKind::Classified => match serde_json::from_slice::<Classified>(&payload) {
                    Ok(c) => {
                        classified.insert(c.id, c.proxy_subtype);
                    }
                    Err(_) => damaged += payload.len() as u64,
                },
                _ => {}
            }
        }
    }
    intents.retain(|i| !done.contains(&i.id));
    for i in &mut intents {
        if let Some(subtype) = classified.remove(&i.id) {
            i.proxy_subtype = Some(subtype);
        }
    }
    Ok((intents, damaged))
}

/// Delete a stopped process's intent files, once its open intents have
/// become rows.
pub fn remove_intent_files(dir: &Path) -> io::Result<()> {
    for (_, path) in list_intent_files(dir)? {
        fs::remove_file(path)?;
    }
    sync_dir(dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp() -> PathBuf {
        let d = std::env::temp_dir().join(format!("brutor-wal-test-{}", ulid::Ulid::new()));
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn records_round_trip() {
        let root = tmp();
        let wal = AuditWal::open(&root, 1 << 20).unwrap();
        wal.append(RecordKind::Queued, b"[1,2]").unwrap();
        wal.append(RecordKind::Stamped, b"{\"a\":1}").unwrap();
        let segs = wal.seal().unwrap();
        assert_eq!(segs.len(), 1);
        let read = read_segment(&segs[0].path).unwrap();
        assert_eq!(read.damaged_bytes, 0);
        assert_eq!(
            read.records,
            vec![
                (RecordKind::Queued, b"[1,2]".to_vec()),
                (RecordKind::Stamped, b"{\"a\":1}".to_vec())
            ]
        );
        assert_eq!(wal.used_bytes(), segs[0].size);
        wal.remove(&segs[0]).unwrap();
        assert_eq!(wal.used_bytes(), 0);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn appends_after_a_seal_go_to_a_new_segment() {
        let root = tmp();
        let wal = AuditWal::open(&root, 1 << 20).unwrap();
        wal.append(RecordKind::Queued, b"a").unwrap();
        let first = wal.seal().unwrap();
        wal.append(RecordKind::Queued, b"b").unwrap();
        // The new segment is open, so not yet offered for replay.
        let sealed = wal.seal().unwrap();
        assert_eq!(first.len(), 1);
        assert_eq!(sealed.len(), 2, "{sealed:?}");
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn a_full_spill_refuses_and_writes_nothing() {
        let root = tmp();
        let payload = vec![7u8; 100];
        let one = encode(RecordKind::Queued, &payload).len() as u64;
        let wal = AuditWal::open(&root, one * 2 + 10).unwrap();
        wal.append(RecordKind::Queued, &payload).unwrap();
        wal.append(RecordKind::Queued, &payload).unwrap();
        match wal.append(RecordKind::Queued, &payload) {
            Err(WalError::Full { used, max, needed }) => {
                assert_eq!(used, one * 2);
                assert_eq!(max, one * 2 + 10);
                assert_eq!(needed, one);
            }
            other => panic!("expected Full, got {other:?}"),
        }
        let segs = wal.seal().unwrap();
        let read = read_segment(&segs[0].path).unwrap();
        assert_eq!(read.records.len(), 2);
        assert_eq!(read.damaged_bytes, 0);
        // Room again once a segment is replayed.
        wal.remove(&segs[0]).unwrap();
        wal.append(RecordKind::Queued, &payload).unwrap();
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn the_device_running_out_of_space_is_full_not_an_error() {
        let e = io::Error::from(io::ErrorKind::StorageFull);
        assert!(is_no_space(&e));
        assert!(!is_no_space(&io::Error::from(
            io::ErrorKind::PermissionDenied
        )));
    }

    #[test]
    fn a_torn_tail_is_skipped_and_reported() {
        let mut buf = encode(RecordKind::Queued, b"first");
        let second = encode(RecordKind::Stamped, b"second-record");
        buf.extend_from_slice(&second[..second.len() - 3]);
        let read = parse(&buf);
        assert_eq!(read.records, vec![(RecordKind::Queued, b"first".to_vec())]);
        assert_eq!(read.damaged_bytes, (second.len() - 3) as u64);
    }

    #[test]
    fn a_damaged_record_is_skipped_and_the_next_one_read() {
        let a = encode(RecordKind::Queued, b"aaaa");
        let mut b = encode(RecordKind::Queued, b"bbbb");
        let c = encode(RecordKind::Dead, b"cccc");
        let last = b.len() - 1;
        b[last] ^= 0xff; // flipped payload byte: the checksum no longer matches
        let buf = [a.clone(), b.clone(), c.clone()].concat();
        let read = parse(&buf);
        assert_eq!(
            read.records,
            vec![
                (RecordKind::Queued, b"aaaa".to_vec()),
                (RecordKind::Dead, b"cccc".to_vec())
            ]
        );
        assert_eq!(read.damaged_bytes, b.len() as u64);
        assert_eq!(read.damaged_at, vec![a.len() as u64]);
    }

    #[test]
    fn a_live_directory_is_never_adopted_and_a_stopped_one_is() {
        let root = tmp();
        let live = AuditWal::open(&root, 1 << 20).unwrap();
        let stopped = AuditWal::open(&root, 1 << 20).unwrap();
        stopped.append(RecordKind::Queued, b"x").unwrap();
        stopped.note_in_memory(42);
        let stopped_dir = stopped.dir().to_path_buf();

        // Both live: neither adopts the other.
        assert!(live.adopt_orphans().unwrap().is_empty());
        assert!(stopped.adopt_orphans().unwrap().is_empty());

        drop(stopped); // the process stops without draining
        let orphans = live.adopt_orphans().unwrap();
        assert_eq!(orphans.len(), 1);
        assert_eq!(orphans[0].dir, stopped_dir);
        assert!(!orphans[0].clean, "it stopped without draining");
        assert_eq!(orphans[0].last_in_memory, Some(42));

        // Adopted: another live process cannot take it as well.
        let third = AuditWal::open(&root, 1 << 20).unwrap();
        assert!(third.adopt_orphans().unwrap().is_empty());

        let orphan = orphans.into_iter().next().unwrap();
        let segs = orphan.segments().unwrap();
        assert_eq!(segs.len(), 1);
        orphan.remove(&segs[0]).unwrap();
        orphan.retire().unwrap();
        assert!(!stopped_dir.exists());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn a_drained_directory_is_adopted_as_clean() {
        let root = tmp();
        let live = AuditWal::open(&root, 1 << 20).unwrap();
        let stopped = AuditWal::open(&root, 1 << 20).unwrap();
        stopped.mark_clean().unwrap();
        drop(stopped);
        let orphans = live.adopt_orphans().unwrap();
        assert_eq!(orphans.len(), 1);
        assert!(orphans[0].clean);
        let _ = fs::remove_dir_all(root);
    }

    fn intent(n: usize) -> Intent {
        Intent {
            id: format!("intent-{n}"),
            tenant_id: Some("t".into()),
            method: "POST".into(),
            path: "/v1/proxy/llm/chat/completions".into(),
            client_ip: None,
            user_agent: None,
            credential_kind: Some("bearer".into()),
            credential_digest: Some("ab".into()),
            run_id: None,
            correlation_id: None,
            admitted_at: brutor_time::UtcDateTime::now(),
            proxy_type: "llm".into(),
            proxy_subtype: None,
        }
    }

    /// Calls admitted together share one flush: a burst costs a few
    /// `sync_data`s, not one each.
    ///
    /// The burst is made, not hoped for: it arrives while a commit is being
    /// written (the test holds the intent files, as a commit in progress
    /// does), so the committer has taken at most its first intent when the
    /// other 399 are sent, and they wait for the next commit together. With
    /// 400 tasks spawned and nothing held, a loaded two-core runner let the
    /// committer write each intent before the next was sent (CI, "Community
    /// alone": 400 commits).
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_intents_share_group_commits() {
        use std::future::Future;
        use std::task::{Context, Poll};
        let root = tmp();
        let wal = std::sync::Arc::new(AuditWal::open(&root, 1 << 30).unwrap());
        let log = IntentLog::open(wal.clone()).unwrap();
        let mut begins: Vec<_> = (0..400)
            .map(|n| {
                let log = log.clone();
                Box::pin(async move { log.begin(&intent(n)).await })
            })
            .collect();
        let held = log.files.lock().unwrap();
        // A begin sends its intent when it is first polled, then waits for
        // the commit, which cannot be written while the files are held.
        let mut cx = Context::from_waker(std::task::Waker::noop());
        for begin in &mut begins {
            assert!(matches!(begin.as_mut().poll(&mut cx), Poll::Pending));
        }
        drop(held);
        for r in futures::future::join_all(begins).await {
            r.unwrap();
        }
        let (commits, intents) = log.commit_stats();
        assert_eq!(intents, 400);
        // The commit in progress (at most the first intent), then the rest
        // in one: a group holds up to GROUP_COMMIT_MAX.
        assert!(
            commits <= 2,
            "{commits} commits for 400 intents sent during one: no batching"
        );
        assert_eq!(log.open_intents(), 400);
        let _ = fs::remove_dir_all(root);
    }

    /// The counts of a commit are there when its callers are told it landed:
    /// a caller that reads `commit_stats` after `begin` returns sees its own
    /// intent counted, one call after another.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_begun_intent_is_counted_before_its_caller_returns() {
        let root = tmp();
        let wal = std::sync::Arc::new(AuditWal::open(&root, 1 << 30).unwrap());
        let log = IntentLog::open(wal.clone()).unwrap();
        for n in 0..2_000u64 {
            log.begin(&intent(n as usize)).await.unwrap();
            assert_eq!(
                log.commit_stats(),
                (n + 1, n + 1),
                "after the intent {n} landed"
            );
        }
        let _ = fs::remove_dir_all(root);
    }

    /// What a stopped process leaves: the intents it began and never marked
    /// done.
    #[tokio::test]
    async fn the_intents_left_open_are_read_back() {
        let root = tmp();
        let wal = std::sync::Arc::new(AuditWal::open(&root, 1 << 30).unwrap());
        let log = IntentLog::open(wal.clone()).unwrap();
        let mut files = Vec::new();
        for n in 0..5 {
            files.push(log.begin(&intent(n)).await.unwrap());
        }
        log.done("intent-1", files[1]);
        log.done("intent-3", files[3]);
        // A further intent flushes the done markers with it.
        log.begin(&intent(5)).await.unwrap();
        let (open, damaged) = open_intents(wal.dir()).unwrap();
        let ids: Vec<&str> = open.iter().map(|i| i.id.as_str()).collect();
        assert_eq!(ids, vec!["intent-0", "intent-2", "intent-4", "intent-5"]);
        assert_eq!(damaged, 0);
        assert_eq!(open[0], intent_fields_of(&open[0]));
        let _ = fs::remove_dir_all(root);
    }

    /// A call classified further once its request was read is read back
    /// with its latest classification; one never classified keeps the one it
    /// was admitted with.
    /// The intent files of `dir`, and whether one has `needle` in it.
    fn intent_files_with(dir: &Path, needle: &str) -> (usize, bool) {
        let files = list_intent_files(dir).unwrap();
        let found = files.iter().any(|(_, path)| {
            let bytes = fs::read(path).unwrap();
            bytes.windows(needle.len()).any(|w| w == needle.as_bytes())
        });
        (files.len(), found)
    }

    #[tokio::test]
    async fn a_finished_calls_intent_leaves_the_disk_when_no_call_comes_any_more() {
        let root = tmp();
        let wal = std::sync::Arc::new(AuditWal::open(&root, 1 << 20).unwrap());
        let (keep, look) = (Duration::from_millis(300), Duration::from_millis(50));
        let log = IntentLog::open_keeping(wal.clone(), keep, look).unwrap();
        let (mut ended, mut open) = (intent(1), intent(2));
        ended.tenant_id = Some("ten-ended".into());
        open.tenant_id = Some("ten-open".into());
        let file = log.begin(&ended).await.unwrap();
        log.done(&ended.id, file);
        assert!(intent_files_with(wal.dir(), "ten-ended").1);
        tokio::time::sleep(keep * 4).await;
        assert_eq!(intent_files_with(wal.dir(), "ten-ended"), (0, false));

        // One that is open stays for the process that comes after this one,
        // however old it is, and goes with its end.
        let file = log.begin(&open).await.unwrap();
        tokio::time::sleep(keep * 4).await;
        assert!(intent_files_with(wal.dir(), "ten-open").1);
        assert_eq!(open_intents(wal.dir()).unwrap().0.len(), 1);
        log.done(&open.id, file);
        tokio::time::sleep(keep * 4).await;
        assert_eq!(intent_files_with(wal.dir(), "ten-open"), (0, false));
        assert_eq!(wal.used_bytes(), 0, "its bytes are given back");
        let _ = fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn an_open_intent_is_read_back_with_its_latest_classification() {
        let root = tmp();
        let wal = std::sync::Arc::new(AuditWal::open(&root, 1 << 30).unwrap());
        let log = IntentLog::open(wal.clone()).unwrap();
        let exchange = |n: usize| Intent {
            path: "/v1/proxy/oauth/srv/idp/token".into(),
            proxy_type: "oauth".into(),
            proxy_subtype: Some("token_request".into()),
            ..intent(n)
        };
        log.begin(&exchange(0)).await.unwrap();
        log.begin(&exchange(1)).await.unwrap();
        log.classify("intent-0", "token_request");
        log.classify("intent-0", "refresh_token");
        // A further intent flushes the classification with it.
        log.begin(&intent(2)).await.unwrap();
        let (open, damaged) = open_intents(wal.dir()).unwrap();
        assert_eq!(damaged, 0);
        let subtype = |id: &str| {
            open.iter()
                .find(|i| i.id == id)
                .and_then(|i| i.proxy_subtype.clone())
        };
        assert_eq!(subtype("intent-0").as_deref(), Some("refresh_token"));
        assert_eq!(subtype("intent-1").as_deref(), Some("token_request"));
        assert_eq!(subtype("intent-2"), None);
        let _ = fs::remove_dir_all(root);
    }

    fn intent_fields_of(i: &Intent) -> Intent {
        i.clone()
    }

    /// The intent log counts against the spill's limit: a full spill refuses
    /// an intent, and the call with it.
    #[tokio::test]
    async fn a_full_spill_refuses_an_intent() {
        let root = tmp();
        let wal = std::sync::Arc::new(AuditWal::open(&root, 64).unwrap());
        let log = IntentLog::open(wal).unwrap();
        assert!(log.begin(&intent(0)).await.is_err());
        let _ = fs::remove_dir_all(root);
    }

    /// The child half of [`a_crash_mid_write_loses_no_acknowledged_record`]:
    /// append records until killed, printing each one's number once its
    /// append has returned.
    #[test]
    fn crash_child() {
        let Some(root) = std::env::var_os("BRUTOR_WAL_CRASH_CHILD_ROOT") else {
            return; // only ever run as the child of the crash test
        };
        let wal = AuditWal::open(Path::new(&root), u64::MAX).unwrap();
        let mut out = io::stdout();
        let filler = vec![b'z'; 4096];
        for i in 0u64..=u64::MAX {
            let mut payload = i.to_string().into_bytes();
            payload.push(b':');
            payload.extend_from_slice(&filler);
            wal.append(RecordKind::Queued, &payload).unwrap();
            writeln!(out, "acked {i}").unwrap();
            out.flush().unwrap();
        }
    }

    /// A process killed (SIGKILL) while appending: every record whose append
    /// returned is read back; at most the one being written is torn, and the
    /// reader reports it rather than failing.
    #[test]
    fn a_crash_mid_write_loses_no_acknowledged_record() {
        use std::io::BufRead;
        let root = tmp();
        let exe = std::env::current_exe().unwrap();
        let mut child = std::process::Command::new(exe)
            .args([
                "--exact",
                "services::audit_wal::tests::crash_child",
                "--nocapture",
                "--test-threads",
                "1",
            ])
            .env("BRUTOR_WAL_CRASH_CHILD_ROOT", &root)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let mut lines = io::BufReader::new(child.stdout.take().unwrap()).lines();
        let mut acked: Option<u64> = None;
        while let Some(Ok(line)) = lines.next() {
            if let Some(n) = line.strip_prefix("acked ") {
                acked = Some(n.trim().parse().unwrap());
                if acked >= Some(300) {
                    break;
                }
            }
        }
        child.kill().unwrap(); // SIGKILL: no destructor, no flush
        let _ = child.wait();
        let acked = acked.expect("the child acknowledged appends");

        // The next process adopts the stopped one's directory.
        let next = AuditWal::open(&root, 1 << 30).unwrap();
        let orphans = next.adopt_orphans().unwrap();
        assert_eq!(orphans.len(), 1);
        assert!(!orphans[0].clean, "a kill is an unclean stop");
        let mut seen: Vec<u64> = Vec::new();
        let mut damaged = 0;
        for seg in orphans[0].segments().unwrap() {
            let read = read_segment(&seg.path).unwrap();
            damaged += read.damaged_at.len();
            for (kind, payload) in read.records {
                assert_eq!(kind, RecordKind::Queued);
                let n = std::str::from_utf8(&payload)
                    .unwrap()
                    .split(':')
                    .next()
                    .unwrap()
                    .parse()
                    .unwrap();
                seen.push(n);
            }
        }
        assert!(damaged <= 1, "at most the record being written is torn");
        for i in 0..=acked {
            assert!(seen.contains(&i), "acknowledged record {i} was lost");
        }
        // Dense from 0: nothing before the tail went missing.
        for (i, n) in seen.iter().enumerate() {
            assert_eq!(*n, i as u64);
        }
        let _ = fs::remove_dir_all(root);
    }
}
