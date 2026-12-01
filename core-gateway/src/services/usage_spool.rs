// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Durable spool for `usage_logs` rows that cannot be written now.
//!
//! `usage_logs` is the billing ledger. The background writer used to hold a
//! row it could not queue in a spawned task per row (unbounded memory under a
//! database stall, lost on shutdown) and to drop a row whose insert failed
//! twice. Rows now go here instead, a Redis list shared by every replica:
//! Redis is required (core refuses to start without it), the list survives a
//! pod restart, and any replica's replayer writes it back once the database
//! takes writes again.
//!
//! Two lists:
//! * [`SPOOL_KEY`]: rows waiting for the database. Replayed.
//! * [`DEAD_KEY`]: rows the database REJECTED (a data error, not an outage),
//!   each as a [`DeadEntry`]. Retried with a growing interval, because a
//!   refusal can pass (a row that names a tenant or model written a moment
//!   later); a row still refused after [`DeadLetterPolicy::max_attempts`]
//!   tries, or older than its TTL, is given its terminal record in
//!   `usage_log_dead_letters` and raised in the tenant's Inbox. The list
//!   drains: nothing stays on it for ever, and nothing leaves it unrecorded.
//!
//! The audit stream (`proxy_logs`) uses the same mechanism, because
//! those rows are the audit record and feed run evidence and the cold seed
//! of two enforcement counters:
//! * [`AUDIT_SPOOL_KEY`]: rows the writer's channel had no room for. Not yet
//!   chain-stamped; replayed through the normal pipeline.
//! * [`AUDIT_STAMPED_KEY`]: whole batches that were stamped (chain sequence,
//!   row hash, digests, retention applied) when the database stopped taking
//!   writes. Replayed as they are, so the chain closes with the original
//!   sequence numbers instead of a declared gap.
//! * [`AUDIT_DEAD_KEY`]: spooled audit data that no longer decodes.
//!
//! ## Every list is bounded
//!
//! A database outage used to grow each list for as long as it lasted, until
//! Redis ran out of memory and refused every write, the quota counters'
//! included. Each list now holds at most [`SpoolKeys::max_items`] items
//! (`BRUTOR_SPOOL_MAX_ITEMS`). A push that would pass it is refused whole
//! ([`SpoolError::Full`]); nothing is evicted. What a refused push means is
//! the stream's to define, and neither drops a row:
//!
//! * usage rows are held by the writer, in memory that is bounded by its
//!   channels, and retried; meanwhile the [`UsageLedgerGate`] refuses every
//!   new governed call with `503 usage_unavailable` and `Retry-After`, before
//!   anything is sent upstream, so the rows in hand are the calls that
//!   already happened and no more come. The gate opens again as soon as the
//!   writer places every row it holds.
//! * audit data falls through to the local spill, and past it to the audit
//!   writer's own refusal (`audit_unavailable`).
//!
//! ## Nothing is lost on a crash
//!
//! Replayers claim items ([`super::spool_claim`]): a batch moves, in one
//! step, to the claiming worker's processing list and leaves it only once
//! it is written (or put back). A worker that stops holding a batch is
//! reaped once its lease runs out, and its batch goes back to the head of
//! its list. Replaying a batch twice writes it once.
//!
//! [`monitor`] samples every list (`brutor_spool_items`), raises a system
//! alert at 80 % and at full, and reports usage rows that were lost anyway
//! (a stop with nowhere to put them) as `capture_gap` Inbox items.

use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use crate::services::cache::usage_state::store::StoreConn;
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use brutor_time::{SignedDuration, UtcDateTime};
use redis::AsyncCommands;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sqlx::PgPool;

use super::spool_claim::{Claim, SpoolWorker};
use crate::models::db::UsageLogInsert;

/// Rows waiting to be written.
pub const SPOOL_KEY: &str = "brutor:spool:usage_logs";
/// Rows the database refused, retried until they are written or recorded as
/// terminal.
pub const DEAD_KEY: &str = "brutor:spool:usage_logs:dead";

/// Audit rows the writer's channel had no room for.
pub const AUDIT_SPOOL_KEY: &str = "brutor:spool:proxy_logs";
/// Stamped audit batches waiting for the database.
pub const AUDIT_STAMPED_KEY: &str = "brutor:spool:proxy_logs:stamped";
/// Spooled audit data that no longer decodes; kept for an operator.
pub const AUDIT_DEAD_KEY: &str = "brutor:spool:proxy_logs:dead";
/// The leases of the workers that consume the lists
/// ([`super::spool_claim`]): a sorted set, score = lease expiry.
pub const WORKERS_KEY: &str = "brutor:spool:workers";
/// The prefix of the run barrier's keys and channels
/// ([`crate::services::run_barrier`]): it asks every replica about the
/// audit rows it holds, so it lives beside the lists those rows wait on.
pub const RUN_BARRIER_PREFIX: &str = "brutor:run_barrier";

/// Items a list holds at most, unless `BRUTOR_SPOOL_MAX_ITEMS` says
/// otherwise. A usage row is about 1 KiB in Redis, so the five lists stay
/// within a few GiB at their worst.
pub const DEFAULT_MAX_ITEMS: u64 = 1_000_000;

/// The fill, as a fraction of [`SpoolKeys::max_items`], at which a list
/// raises a warning alert. Full raises a critical one.
pub const WARN_FILL: f64 = 0.8;

/// The spool's list names and their bound. A deployment uses
/// [`SpoolKeys::default`], the constants above, shared by every replica. A
/// test names its own ([`SpoolKeys::namespaced`]) so that tests sharing one
/// Redis, in one run or in several, never take each other's rows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpoolKeys {
    pub spool: String,
    pub dead: String,
    pub audit_spool: String,
    pub audit_stamped: String,
    pub audit_dead: String,
    /// The consumers' leases ([`WORKERS_KEY`]).
    pub workers: String,
    /// The run barrier's prefix ([`RUN_BARRIER_PREFIX`]).
    pub run_barrier: String,
    /// Items each list holds at most.
    pub max_items: u64,
}

/// The spool namespace of this test process: `test:` and a part unique to
/// this process. nextest runs each test in a process of its own, so no two
/// tests, in one run or in two worktrees on one Redis, share a spool; the
/// replicas of one test do. Not compiled into the gateway.
#[cfg(any(test, feature = "db-tests"))]
pub fn test_namespace() -> &'static str {
    static NS: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    NS.get_or_init(|| format!("test:{}", ulid::Ulid::new()))
}

impl Default for SpoolKeys {
    fn default() -> Self {
        Self {
            spool: SPOOL_KEY.into(),
            dead: DEAD_KEY.into(),
            audit_spool: AUDIT_SPOOL_KEY.into(),
            audit_stamped: AUDIT_STAMPED_KEY.into(),
            audit_dead: AUDIT_DEAD_KEY.into(),
            workers: WORKERS_KEY.into(),
            run_barrier: RUN_BARRIER_PREFIX.into(),
            max_items: DEFAULT_MAX_ITEMS,
        }
    }
}

impl SpoolKeys {
    /// The lists a writer uses unless told otherwise: the deployment's
    /// ([`SpoolKeys::default`]). A test build names the lists of its process
    /// ([`test_namespace`]): the test suites share one Redis but each test has
    /// a database of its own, and a replayer writes what it takes from the
    /// lists into its own database, so a shared list would move one test's
    /// rows into another's.
    pub fn for_this_process() -> Self {
        #[cfg(any(test, feature = "db-tests"))]
        {
            Self::namespaced(test_namespace())
        }
        #[cfg(not(any(test, feature = "db-tests")))]
        {
            Self::default()
        }
    }

    /// The same lists under `namespace`: `<namespace>:<key>`.
    pub fn namespaced(namespace: &str) -> Self {
        let d = Self::default();
        let n = |k: String| format!("{namespace}:{k}");
        Self {
            spool: n(d.spool),
            dead: n(d.dead),
            audit_spool: n(d.audit_spool),
            audit_stamped: n(d.audit_stamped),
            audit_dead: n(d.audit_dead),
            workers: n(d.workers),
            run_barrier: n(d.run_barrier),
            max_items: d.max_items,
        }
    }

    /// The same lists, each holding at most `max_items` (at least 1).
    pub fn with_max_items(mut self, max_items: u64) -> Self {
        self.max_items = max_items.max(1);
        self
    }

    /// Every list, with the name its metrics carry.
    pub fn lists(&self) -> [(&'static str, &str); 5] {
        [
            ("usage_logs", self.spool.as_str()),
            ("usage_logs_dead", self.dead.as_str()),
            ("proxy_logs", self.audit_spool.as_str()),
            ("proxy_logs_stamped", self.audit_stamped.as_str()),
            ("proxy_logs_dead", self.audit_dead.as_str()),
        ]
    }

    /// The lists replayers consume ([`super::spool_claim`]); each has a
    /// processing list per worker. The audit dead list is kept for an
    /// operator and consumed by none.
    pub fn sources(&self) -> [&str; 4] {
        [
            self.spool.as_str(),
            self.dead.as_str(),
            self.audit_spool.as_str(),
            self.audit_stamped.as_str(),
        ]
    }

    /// The metrics name of the list `key` (the key itself if it is none of
    /// them).
    pub fn label<'a>(&'a self, key: &'a str) -> &'a str {
        self.lists()
            .into_iter()
            .find(|(_, k)| *k == key)
            .map(|(l, _)| l)
            .unwrap_or(key)
    }
}

/// Why a push was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpoolError {
    /// The list holds `len` items and `adding` more would pass `max`.
    Full { len: u64, adding: u64, max: u64 },
    /// Redis did not answer, or refused the command.
    Redis(String),
    /// A row could not be encoded.
    Encode(String),
}

impl std::fmt::Display for SpoolError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Full { len, adding, max } => {
                write!(f, "spool full: {len} of {max} items, {adding} more refused")
            }
            Self::Redis(e) => write!(f, "spool push: {e}"),
            Self::Encode(e) => write!(f, "encode spooled row: {e}"),
        }
    }
}

impl std::error::Error for SpoolError {}

/// Append ARGV[2..] to KEYS[1] only if the list then holds at most ARGV[1]
/// items: all of them or none, in one step, so concurrent replicas cannot
/// pass the bound between a length check and a push. Pushes in chunks
/// (Lua's `unpack` has a stack limit). Answers `{1, new length}` or
/// `{0, current length}`.
const BOUNDED_RPUSH: &str = r#"
local max = tonumber(ARGV[1])
local len = redis.call('LLEN', KEYS[1])
local n = #ARGV - 1
if len + n > max then
  return {0, len}
end
local i = 2
while i <= #ARGV do
  local last = math.min(i + 999, #ARGV)
  redis.call('RPUSH', KEYS[1], unpack(ARGV, i, last))
  i = last + 1
end
return {1, len + n}
"#;

/// Append `rows` to `key`, all or none, if the list then holds at most
/// `max` items.
pub async fn push<T: Serialize>(
    redis: &mut StoreConn,
    key: &str,
    rows: &[T],
    max: u64,
) -> Result<(), SpoolError> {
    if rows.is_empty() {
        return Ok(());
    }
    let encoded: Vec<String> = rows
        .iter()
        .map(serde_json::to_string)
        .collect::<Result<_, _>>()
        .map_err(|e| SpoolError::Encode(e.to_string()))?;
    push_encoded(redis, key, &encoded, max).await
}

async fn push_encoded(
    redis: &mut StoreConn,
    key: &str,
    encoded: &[String],
    max: u64,
) -> Result<(), SpoolError> {
    let (placed, len): (i64, u64) = redis::Script::new(BOUNDED_RPUSH)
        .key(key)
        .arg(max)
        .arg(encoded)
        .invoke_async(redis)
        .await
        .map_err(|e| SpoolError::Redis(e.to_string()))?;
    if placed == 1 {
        return Ok(());
    }
    metrics::counter!("brutor_spool_full_total", "list" => list_label(key)).increment(1);
    Err(SpoolError::Full {
        len,
        adding: encoded.len() as u64,
        max,
    })
}

/// Append ARGV[2..] to KEYS[1] up to ARGV[1] items in the list: as many as
/// fit, from the first, in one step. Answers how many were pushed.
const RPUSH_UP_TO: &str = r#"
local max = tonumber(ARGV[1])
local room = max - redis.call('LLEN', KEYS[1])
local n = math.min(#ARGV - 1, math.max(room, 0))
local i = 2
while i <= n + 1 do
  local last = math.min(i + 999, n + 1)
  redis.call('RPUSH', KEYS[1], unpack(ARGV, i, last))
  i = last + 1
end
return n
"#;

/// Append as many of `rows` to `key`, from the first, as keep the list at
/// most `max` items. Answers how many were pushed; the rest are the
/// caller's to keep. Used where rows are independent (usage rows), so the
/// spool fills to its bound instead of refusing a batch that does not fit
/// whole.
pub async fn push_up_to<T: Serialize>(
    redis: &mut StoreConn,
    key: &str,
    rows: &[T],
    max: u64,
) -> Result<usize, SpoolError> {
    if rows.is_empty() {
        return Ok(0);
    }
    let encoded: Vec<String> = rows
        .iter()
        .map(serde_json::to_string)
        .collect::<Result<_, _>>()
        .map_err(|e| SpoolError::Encode(e.to_string()))?;
    let pushed: usize = redis::Script::new(RPUSH_UP_TO)
        .key(key)
        .arg(max)
        .arg(&encoded)
        .invoke_async(redis)
        .await
        .map_err(|e| SpoolError::Redis(e.to_string()))?;
    if pushed < rows.len() {
        metrics::counter!("brutor_spool_full_total", "list" => list_label(key)).increment(1);
    }
    Ok(pushed)
}

/// The metrics name of a list by its key alone (a test's namespaced key
/// ends with the production one).
fn list_label(key: &str) -> &'static str {
    let d = SpoolKeys::default();
    for (label, k) in d.lists() {
        if key == k || key.ends_with(&format!(":{k}")) {
            return label;
        }
    }
    "other"
}

/// Claim up to `n` usage rows from the head of the spool `keys` names for
/// `worker` ([`super::spool_claim`]): the rows stay on the worker's
/// processing list until the claim is acknowledged or settled. An item that
/// no longer decodes is moved to the dead list as a [`DeadEntry`], in the
/// same step as it leaves the processing list.
pub async fn pop(
    redis: &mut StoreConn,
    worker: &SpoolWorker,
    keys: &SpoolKeys,
    n: usize,
) -> Result<(Claim, Vec<UsageLogInsert>), String> {
    let mut claim = worker.claim(redis, &keys.spool, n).await?;
    let mut rows = Vec::new();
    for item in claim.items().to_vec() {
        match serde_json::from_str::<UsageLogInsert>(&item) {
            Ok(row) => rows.push(row),
            Err(e) => {
                tracing::error!(error = %e, "spooled usage row no longer decodes; dead-lettered");
                let entry = DeadEntry::undecodable(item.clone(), format!("no longer decodes: {e}"));
                let encoded =
                    serde_json::to_string(&entry).map_err(|e| format!("encode dead entry: {e}"))?;
                claim.divert(redis, &item, &keys.dead, &encoded).await?;
            }
        }
    }
    Ok((claim, rows))
}

/// Claim up to `n` items from the head of `key` for `worker`, as [`pop`]
/// does. An item that no longer decodes (a format change across versions)
/// is moved to `dead_key` as it is.
pub async fn pop_from<T: DeserializeOwned>(
    redis: &mut StoreConn,
    worker: &SpoolWorker,
    key: &str,
    dead_key: &str,
    n: usize,
) -> Result<(Claim, Vec<T>), String> {
    let mut claim = worker.claim(redis, key, n).await?;
    let mut rows = Vec::new();
    for item in claim.items().to_vec() {
        match serde_json::from_str::<T>(&item) {
            Ok(row) => rows.push(row),
            Err(e) => {
                tracing::error!(error = %e, key, "spooled item no longer decodes; moved to the dead list");
                claim.divert(redis, &item, dead_key, &item).await?;
            }
        }
    }
    Ok((claim, rows))
}

/// Rows waiting in the spool.
pub async fn len(redis: &mut StoreConn, key: &str) -> Result<u64, String> {
    redis.llen(key).await.map_err(|e| format!("spool len: {e}"))
}

/// Whether an insert error means "the database is not taking writes right
/// now" (spool and retry later) rather than "the database refused this
/// row" (dead-letter it).
pub fn is_transient(e: &sqlx::Error) -> bool {
    !matches!(e, sqlx::Error::Database(_))
}

// ---------------------------------------------------------------------------
// The usage ledger gate
// ---------------------------------------------------------------------------

/// The code of the 503 a governed call gets while the usage ledger has no
/// place for its row.
pub const USAGE_UNAVAILABLE_CODE: &str = "usage_unavailable";
/// `Retry-After` on that refusal.
pub const USAGE_UNAVAILABLE_RETRY_AFTER_SECS: u32 = 5;

/// Closed while the usage writer holds rows that neither the database nor
/// the spool takes: every new governed call is refused, so the rows in hand
/// are those of calls that already happened, and memory stays bounded. One
/// per writer, read by the admission layer.
#[derive(Default)]
pub struct UsageLedgerGate {
    /// Rows each holder (a writer task) cannot place right now.
    held: Mutex<BTreeMap<&'static str, usize>>,
    refusing: AtomicBool,
    refused: AtomicU64,
}

impl UsageLedgerGate {
    /// Whether governed calls are refused.
    pub fn is_refusing(&self) -> bool {
        self.refusing.load(Ordering::Acquire)
    }

    /// Calls refused so far.
    pub fn refused(&self) -> u64 {
        self.refused.load(Ordering::Relaxed)
    }

    /// `holder` holds `rows` it cannot place (0: it placed every row).
    pub fn report(&self, holder: &'static str, rows: usize) {
        let total: usize = {
            let mut held = self.held.lock().unwrap_or_else(|e| e.into_inner());
            if rows == 0 {
                held.remove(holder);
            } else {
                held.insert(holder, rows);
            }
            held.values().sum()
        };
        metrics::gauge!("brutor_usage_rows_held").set(total as f64);
        let refusing = total > 0;
        if self.refusing.swap(refusing, Ordering::AcqRel) != refusing {
            metrics::gauge!("brutor_usage_ledger_refusing").set(if refusing { 1.0 } else { 0.0 });
            if refusing {
                tracing::error!(
                    rows = total,
                    "usage ledger: rows neither the database nor the spool takes are held; \
                     governed calls are refused (503 usage_unavailable) until they are placed"
                );
            } else {
                tracing::info!(
                    "usage ledger: every held row is placed; governed calls are admitted again"
                );
            }
        }
    }

    /// Count one refused call.
    pub fn note_refused(&self) {
        self.refused.fetch_add(1, Ordering::Relaxed);
        metrics::counter!("brutor_usage_admission_refused_total").increment(1);
    }
}

/// The 503 a governed call gets while the gate is closed.
pub fn refusal_response() -> Response {
    let mut resp = (
        StatusCode::SERVICE_UNAVAILABLE,
        axum::Json(serde_json::json!({
            "error": {
                "type": USAGE_UNAVAILABLE_CODE,
                "code": USAGE_UNAVAILABLE_CODE,
                "message": "The gateway is not admitting governed calls right now: it cannot \
                            record their usage (the database and the usage spool are both \
                            unavailable or full). Nothing was sent upstream; retry after the \
                            interval in Retry-After.",
            }
        })),
    )
        .into_response();
    resp.headers_mut().insert(
        axum::http::header::RETRY_AFTER,
        HeaderValue::from(USAGE_UNAVAILABLE_RETRY_AFTER_SECS),
    );
    resp
}

// ---------------------------------------------------------------------------
// Usage rows lost anyway
// ---------------------------------------------------------------------------

/// Usage rows lost although the gate was closed: the writer's channels were
/// full, or a stop found no store for them. Counted at once
/// (`brutor_usage_rows_lost_total`), logged, and raised per tenant by
/// [`monitor`] as a critical `capture_gap` Inbox item.
#[derive(Default)]
pub struct UsageLosses {
    pending: Mutex<HashMap<(String, &'static str), u64>>,
}

impl UsageLosses {
    /// `n` rows of `tenant` lost for `reason`.
    pub fn lost(&self, tenant: &str, n: u64, reason: &'static str) {
        metrics::counter!("brutor_usage_rows_lost_total", "reason" => reason).increment(n);
        tracing::error!(tenant_id = %tenant, rows = n, reason, "usage_logs rows LOST");
        *self
            .pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry((tenant.to_string(), reason))
            .or_insert(0) += n;
    }

    /// Losses not yet raised.
    pub fn pending(&self) -> u64 {
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .sum()
    }

    /// Raise what is pending; keep what could not be raised.
    pub async fn report(&self, pool: &PgPool) {
        let pending: Vec<_> = self
            .pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain()
            .collect();
        for ((tenant, reason), rows) in pending {
            let raised = crate::services::assurance_inbox::raise_item(
                pool,
                &tenant,
                None,
                "capture_gap",
                crate::services::assurance_inbox::SEV_CRITICAL,
                &format!("capture_gap:usage_rows_lost:{reason}"),
                &format!(
                    "{rows} usage record(s) were not recorded in the usage ledger: {}",
                    explain_loss(reason)
                ),
                serde_json::json!({
                    "usage_rows_lost": rows,
                    "reason": reason,
                    "metric": "brutor_usage_rows_lost_total",
                }),
            )
            .await;
            if raised.is_none() {
                *self
                    .pending
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .entry((tenant, reason))
                    .or_insert(0) += rows;
            }
        }
    }
}

/// Why rows were lost, for a person.
fn explain_loss(reason: &str) -> &'static str {
    match reason {
        LOST_WRITER_FULL => {
            "the usage writer's queues were full (the database and the spool were not keeping up)"
        }
        LOST_AT_STOP => {
            "a Core Gateway process stopped while neither the database nor the spool took them"
        }
        _ => "they could not be written or kept",
    }
}

/// [`UsageLosses::lost`] reason: both writer channels were full.
pub const LOST_WRITER_FULL: &str = "writer_full";
/// [`UsageLosses::lost`] reason: a stop with nowhere to put them.
pub const LOST_AT_STOP: &str = "stopped_unplaced";

// ---------------------------------------------------------------------------
// Dead letters: retried, then recorded
// ---------------------------------------------------------------------------

/// A usage row the database refused, on [`DEAD_KEY`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DeadEntry {
    /// The row as it was spooled (or, when it no longer decoded, the item
    /// itself as a JSON string).
    pub row: serde_json::Value,
    /// The database's last refusal.
    pub error: String,
    /// Inserts refused so far.
    pub attempts: u32,
    pub first_failed_at: UtcDateTime,
    /// Not retried before this.
    pub next_attempt_at: UtcDateTime,
}

impl DeadEntry {
    /// A row refused once, just now.
    pub fn refused(
        row: &UsageLogInsert,
        error: impl Into<String>,
        policy: &DeadLetterPolicy,
    ) -> Self {
        let now = UtcDateTime::now();
        Self {
            row: serde_json::to_value(row).unwrap_or(serde_json::Value::Null),
            error: error.into(),
            attempts: 1,
            first_failed_at: now,
            next_attempt_at: now + policy.backoff(1),
        }
    }

    /// An item that does not decode as a row: recorded at the next pass.
    pub fn undecodable(raw: String, error: impl Into<String>) -> Self {
        let now = UtcDateTime::now();
        Self {
            row: serde_json::Value::String(raw),
            error: error.into(),
            attempts: 0,
            first_failed_at: now,
            next_attempt_at: now,
        }
    }

    fn tenant_id(&self) -> Option<String> {
        self.row
            .get("tenant_id")
            .and_then(|v| v.as_str())
            .map(String::from)
    }
}

/// How a dead-lettered row is retried before it is recorded as terminal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeadLetterPolicy {
    /// How long after its first refusal a row is still retried
    /// (`BRUTOR_USAGE_DEAD_LETTER_TTL_SECS`).
    pub ttl: Duration,
    /// Inserts refused before the row is recorded as terminal.
    pub max_attempts: u32,
    /// The wait after the first refusal; doubled after each.
    pub first_backoff: Duration,
    /// The longest wait between two tries.
    pub max_backoff: Duration,
}

impl Default for DeadLetterPolicy {
    fn default() -> Self {
        Self {
            ttl: Duration::from_secs(DEFAULT_DEAD_LETTER_TTL_SECS),
            max_attempts: 8,
            first_backoff: Duration::from_secs(60),
            max_backoff: Duration::from_secs(3600),
        }
    }
}

/// `BRUTOR_USAGE_DEAD_LETTER_TTL_SECS` when unset: a day.
pub const DEFAULT_DEAD_LETTER_TTL_SECS: u64 = 86_400;

impl DeadLetterPolicy {
    /// The wait after the `attempts`-th refusal.
    pub fn backoff(&self, attempts: u32) -> SignedDuration {
        let factor = 2u32.saturating_pow(attempts.saturating_sub(1));
        let wait = self
            .first_backoff
            .saturating_mul(factor)
            .min(self.max_backoff);
        SignedDuration::try_from(wait).unwrap_or(SignedDuration::MAX)
    }

    /// Whether `e` is past retrying at `now`.
    fn exhausted(&self, e: &DeadEntry, now: UtcDateTime) -> bool {
        let age = std::time::Duration::try_from(now - e.first_failed_at).unwrap_or_default();
        e.attempts >= self.max_attempts || age >= self.ttl
    }
}

/// What re-inserting a dead-lettered row came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Retry {
    /// The row is in `usage_logs` now.
    Written,
    /// Refused again, with the database's reason.
    Refused(String),
    /// The database is not taking writes: try again later, not counted.
    Unavailable(String),
}

impl Retry {
    /// The outcome of an insert.
    pub fn of(r: Result<(), sqlx::Error>) -> Self {
        match r {
            Ok(()) => Self::Written,
            Err(e) if is_transient(&e) => Self::Unavailable(e.to_string()),
            Err(e) => Self::Refused(e.to_string()),
        }
    }
}

/// What one pass over the dead list did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct DrainReport {
    /// Rows written to `usage_logs` on a retry.
    pub written: u64,
    /// Rows refused again and put back for a later try.
    pub retry_later: u64,
    /// Rows not yet due, put back.
    pub not_due: u64,
    /// Rows given their terminal record.
    pub terminal: u64,
    /// Whether the pass stopped early because the database was not taking
    /// writes.
    pub database_down: bool,
}

/// Entries taken per pass.
pub const DEAD_BATCH: usize = 100;

/// One pass over the dead list: every due entry is retried with `insert`;
/// one written is done, one refused again waits longer, one past its policy
/// is recorded in `usage_log_dead_letters` and raised in its tenant's
/// Inbox. Entries not due go back. The pass stops when the database is not
/// taking writes (the entry goes back unchanged).
///
/// The batch is claimed for `worker` ([`super::spool_claim`]): it stays on
/// the worker's processing list until the pass settles it (entries put back
/// with their new attempt count, the rest acknowledged), so a process
/// killed mid-pass loses nothing; its batch is passed over again, and the
/// retry and the terminal record are idempotent.
pub async fn drain_dead<F, Fut>(
    redis: &mut StoreConn,
    pool: &PgPool,
    worker: &SpoolWorker,
    keys: &SpoolKeys,
    policy: &DeadLetterPolicy,
    now: UtcDateTime,
    insert: F,
) -> Result<DrainReport, String>
where
    F: Fn(UsageLogInsert) -> Fut,
    Fut: std::future::Future<Output = Retry>,
{
    let mut report = DrainReport::default();
    let claim = worker.claim(redis, &keys.dead, DEAD_BATCH).await?;
    let mut back: Vec<DeadEntry> = Vec::new();
    let mut terminal: HashMap<Option<String>, Vec<String>> = HashMap::new();
    for item in claim.items().to_vec() {
        let mut entry = match serde_json::from_str::<DeadEntry>(&item) {
            Ok(e) => e,
            Err(e) => DeadEntry::undecodable(item, format!("dead entry no longer decodes: {e}")),
        };
        if report.database_down || entry.next_attempt_at > now {
            if !report.database_down {
                report.not_due += 1;
            }
            back.push(entry);
            continue;
        }
        let row = serde_json::from_value::<UsageLogInsert>(entry.row.clone());
        let outcome = match row {
            Ok(row) if !policy.exhausted(&entry, now) => Some(insert(row).await),
            Ok(_) => None,
            Err(e) => {
                entry.error = format!("{}; does not decode as a usage row: {e}", entry.error);
                None
            }
        };
        match outcome {
            Some(Retry::Written) => {
                report.written += 1;
                metrics::counter!("brutor_usage_dead_letter_retries_total", "outcome" => "written")
                    .increment(1);
                continue;
            }
            Some(Retry::Unavailable(e)) => {
                tracing::warn!(error = %e, "usage dead list: the database is not taking writes; retrying later");
                report.database_down = true;
                back.push(entry);
                continue;
            }
            Some(Retry::Refused(e)) => {
                metrics::counter!("brutor_usage_dead_letter_retries_total", "outcome" => "refused")
                    .increment(1);
                entry.attempts += 1;
                entry.error = e;
                entry.next_attempt_at = now + policy.backoff(entry.attempts);
                if !policy.exhausted(&entry, now) {
                    report.retry_later += 1;
                    back.push(entry);
                    continue;
                }
            }
            None => {}
        }
        match record_terminal(pool, &entry).await {
            Ok(Recorded::New(id)) => {
                report.terminal += 1;
                metrics::counter!("brutor_usage_dead_letter_terminal_total").increment(1);
                terminal.entry(entry.tenant_id()).or_default().push(id);
            }
            // Recorded by an earlier pass that stopped before it settled.
            Ok(Recorded::Already(_)) => report.terminal += 1,
            Err(e) => {
                tracing::warn!(error = %e, "usage dead list: terminal record not written; retrying later");
                report.database_down = true;
                back.push(entry);
            }
        }
    }
    // Back with their new attempt counts and off the processing list, in
    // one step. If Redis does not take it, the batch stays claimed and is
    // passed over again: what was written is not written twice, what was
    // recorded is not recorded twice.
    let encoded: Vec<String> = back
        .iter()
        .map(serde_json::to_string)
        .collect::<Result<_, _>>()
        .map_err(|e| format!("encode dead entry: {e}"))?;
    let settled = claim.settle(redis, &keys.dead, &encoded).await;
    raise_terminal(pool, terminal).await;
    settled?;
    Ok(report)
}

/// What [`record_terminal`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Recorded {
    /// The record was written now.
    New(String),
    /// The record was already there (the same row, recorded by a pass that
    /// stopped before it settled its batch).
    Already(String),
}

/// The terminal record's id for a dead-lettered `row`: derived from the row
/// itself, so recording the same row twice is one record.
pub fn dead_letter_id(row: &serde_json::Value) -> String {
    use sha2::Digest;
    let digest = sha2::Sha256::digest(row.to_string().as_bytes());
    format!("udl-{}", &hex::encode(digest)[..48])
}

/// Write `entry`'s terminal record, once per row ([`dead_letter_id`]).
pub async fn record_terminal(pool: &PgPool, entry: &DeadEntry) -> Result<Recorded, sqlx::Error> {
    let id = dead_letter_id(&entry.row);
    let done = sqlx::query(
        "INSERT INTO usage_log_dead_letters \
         (id, tenant_id, request_id, usage_row, error, attempts, first_failed_at, recorded_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, NOW()) ON CONFLICT (id) DO NOTHING",
    )
    .bind(&id)
    .bind(entry.tenant_id())
    .bind(
        entry
            .row
            .get("request_id")
            .and_then(|v| v.as_str())
            .map(String::from),
    )
    .bind(&entry.row)
    .bind(&entry.error)
    .bind(entry.attempts as i32)
    .bind(entry.first_failed_at)
    .execute(pool)
    .await?;
    Ok(if done.rows_affected() == 1 {
        Recorded::New(id)
    } else {
        Recorded::Already(id)
    })
}

/// Raise each tenant's terminal records as one critical `capture_gap`
/// Inbox item (records of no known tenant: a critical system alert).
async fn raise_terminal(pool: &PgPool, terminal: HashMap<Option<String>, Vec<String>>) {
    for (tenant, ids) in terminal {
        let n = ids.len();
        let evidence = serde_json::json!({
            "usage_dead_letter_ids": ids.iter().take(50).collect::<Vec<_>>(),
            "usage_dead_letters": n,
            "table": "usage_log_dead_letters",
        });
        let title = format!(
            "{n} usage record(s) the database kept refusing were set aside in \
             usage_log_dead_letters instead of the usage ledger"
        );
        match tenant {
            Some(t) => {
                crate::services::assurance_inbox::raise_item(
                    pool,
                    &t,
                    None,
                    "capture_gap",
                    crate::services::assurance_inbox::SEV_CRITICAL,
                    "capture_gap:usage_dead_letter",
                    &title,
                    evidence,
                )
                .await;
            }
            None => {
                let alert = crate::services::system_alerts::SystemAlertInput::internal_error(
                    None,
                    "usage_spool",
                    Some("usage_dead_letter_no_tenant".to_string()),
                    title,
                )
                .with_title("Usage records set aside")
                .with_context(evidence);
                let _ = crate::services::system_alerts::raise(pool, alert).await;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// The monitor
// ---------------------------------------------------------------------------

/// How often [`monitor`] samples the lists and drains the dead list.
pub const MONITOR_INTERVAL: Duration = Duration::from_secs(15);

/// How full a list is, as an alert severity: `None` under [`WARN_FILL`].
pub fn fill_severity(len: u64, max: u64) -> Option<crate::services::system_alerts::Severity> {
    use crate::services::system_alerts::Severity;
    if len >= max {
        Some(Severity::Critical)
    } else if (len as f64) >= WARN_FILL * max as f64 {
        Some(Severity::High)
    } else {
        None
    }
}

/// Sample every list once: the `brutor_spool_items` gauges, and an alert for
/// each list past [`WARN_FILL`]. Answers each list's length.
pub async fn sample(
    redis: &mut StoreConn,
    pool: &PgPool,
    keys: &SpoolKeys,
) -> Vec<(&'static str, u64)> {
    metrics::gauge!("brutor_spool_capacity_items").set(keys.max_items as f64);
    let mut out = Vec::new();
    for (label, key) in keys.lists() {
        let Ok(n) = len(redis, key).await else {
            continue;
        };
        metrics::gauge!("brutor_spool_items", "list" => label).set(n as f64);
        out.push((label, n));
        if let Some(severity) = fill_severity(n, keys.max_items) {
            let full = n >= keys.max_items;
            let alert = crate::services::system_alerts::SystemAlertInput::infrastructure_threshold(
                &format!("spool.{label}"),
                n as f64,
                if full {
                    keys.max_items as f64
                } else {
                    WARN_FILL * keys.max_items as f64
                },
                format!(
                    "The Redis spool list {label} holds {n} of at most {} items{}",
                    keys.max_items,
                    if full {
                        ": it is full. Usage rows are held and governed calls refused \
                         (usage_unavailable) until the database takes writes again; audit \
                         rows go to the local spill."
                    } else {
                        ". The database has not been taking writes for a while."
                    }
                ),
            )
            .with_severity(severity)
            .with_title(if full { "Spool full" } else { "Spool filling" });
            let _ = crate::services::system_alerts::raise(pool, alert).await;
        }
    }
    out
}

/// Every [`MONITOR_INTERVAL`] until `shutdown`: [`sample`], one
/// [`drain_dead`] pass with `insert`, and the usage losses raised. Once
/// more at shutdown for the losses.
pub async fn monitor<F, Fut>(
    pool: PgPool,
    mut redis: StoreConn,
    worker: std::sync::Arc<SpoolWorker>,
    keys: std::sync::Arc<SpoolKeys>,
    policy: DeadLetterPolicy,
    losses: std::sync::Arc<UsageLosses>,
    shutdown: tokio_util::sync::CancellationToken,
    insert: F,
) where
    F: Fn(UsageLogInsert) -> Fut,
    Fut: std::future::Future<Output = Retry>,
{
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => {
                losses.report(&pool).await;
                return;
            }
            _ = tokio::time::sleep(MONITOR_INTERVAL) => {}
        }
        sample(&mut redis, &pool, &keys).await;
        if let Err(e) = drain_dead(
            &mut redis,
            &pool,
            &worker,
            &keys,
            &policy,
            UtcDateTime::now(),
            &insert,
        )
        .await
        {
            tracing::warn!(error = %e, "usage dead list unreadable; retrying later");
        }
        losses.report(&pool).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_backoff_doubles_up_to_its_ceiling() {
        let p = DeadLetterPolicy::default();
        assert_eq!(p.backoff(1), SignedDuration::from_secs(60));
        assert_eq!(p.backoff(2), SignedDuration::from_secs(120));
        assert_eq!(p.backoff(4), SignedDuration::from_secs(480));
        assert_eq!(p.backoff(7), SignedDuration::from_secs(3600));
        assert_eq!(p.backoff(40), SignedDuration::from_secs(3600));
    }

    #[test]
    fn an_entry_is_exhausted_by_attempts_or_by_age() {
        let p = DeadLetterPolicy::default();
        let now = UtcDateTime::now();
        let mut e = DeadEntry::undecodable("x".into(), "e");
        e.attempts = 1;
        assert!(!p.exhausted(&e, now));
        e.attempts = p.max_attempts;
        assert!(p.exhausted(&e, now));
        e.attempts = 1;
        e.first_failed_at = now - SignedDuration::from_secs(DEFAULT_DEAD_LETTER_TTL_SECS as i64);
        assert!(p.exhausted(&e, now), "at its TTL");
    }

    #[test]
    fn fill_warns_at_eighty_percent_and_is_critical_when_full() {
        use crate::services::system_alerts::Severity;
        assert_eq!(fill_severity(0, 100), None);
        assert_eq!(fill_severity(79, 100), None);
        assert_eq!(fill_severity(80, 100), Some(Severity::High));
        assert_eq!(fill_severity(100, 100), Some(Severity::Critical));
        assert_eq!(fill_severity(120, 100), Some(Severity::Critical));
    }

    #[test]
    fn every_list_has_a_label_and_a_namespaced_one_keeps_it() {
        let k = SpoolKeys::namespaced("ns-1").with_max_items(0);
        assert_eq!(k.max_items, 1, "a bound of at least one");
        for (label, key) in k.lists() {
            assert_eq!(k.label(key), label);
            assert_eq!(list_label(key), label);
        }
        assert_eq!(list_label("something:else"), "other");
    }

    #[test]
    fn the_gate_refuses_while_any_holder_holds_rows() {
        let g = UsageLedgerGate::default();
        assert!(!g.is_refusing());
        g.report("consumer", 3);
        g.report("overflow", 2);
        assert!(g.is_refusing());
        g.report("consumer", 0);
        assert!(g.is_refusing(), "the overflow still holds rows");
        g.report("overflow", 0);
        assert!(!g.is_refusing());
    }

    #[tokio::test]
    async fn the_refusal_is_a_coded_503_with_retry_after() {
        let r = refusal_response();
        assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(r.headers().get("retry-after").unwrap(), "5");
        let b = axum::body::to_bytes(r.into_body(), 64 * 1024)
            .await
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(v["error"]["code"], USAGE_UNAVAILABLE_CODE);
        assert!(v["error"]["message"].as_str().unwrap().ends_with('.'));
    }

    #[test]
    fn a_full_error_says_how_full() {
        let e = SpoolError::Full {
            len: 10,
            adding: 3,
            max: 10,
        };
        assert_eq!(e.to_string(), "spool full: 10 of 10 items, 3 more refused");
    }

    #[test]
    fn a_dead_entry_carries_its_tenant() {
        let e = DeadEntry {
            row: serde_json::json!({"tenant_id": "acme", "request_id": "r1"}),
            error: "e".into(),
            attempts: 1,
            first_failed_at: UtcDateTime::now(),
            next_attempt_at: UtcDateTime::now(),
        };
        assert_eq!(e.tenant_id().as_deref(), Some("acme"));
        assert_eq!(DeadEntry::undecodable("{".into(), "e").tenant_id(), None);
    }
}
