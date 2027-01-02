// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # Brutor Agent Control Core Gateway — Background Writer Service
//!
//! For external Operational observability systems (Prometheus, OTel collector)
//! integration see telemetry.rs + proxy_metrics.rs
//!
//! This module provides a high-performance, non-blocking telemetry and logging
//! system. It decouples the primary AI request/response path from the database
//! persistence layer.
//!
//! Writes detailed per-request records to Postgres tables (proxy_logs,
//! proxy_metrics, usage_logs).
//!
//! ## Design: queues + batch consumers
//!
//! Each `write_*` call is a non-blocking send onto a queue. A single
//! long-lived consumer task per stream drains its queue, coalesces whatever
//! is queued into a batch (up to [`MAX_BATCH_ROWS`]), and persists it with
//! ONE multi-row INSERT.
//!
//! - **proxy_logs are the audit record, and are never discarded** (under the
//!   default `BRUTOR_AUDIT_LOSS_POLICY=fail_closed`). Their queue is bounded
//!   by admission, not by dropping: every governed call takes a slot of the
//!   writer's [`Custody`] before it reaches its upstream
//!   (`services::audit_admission`), its row carries that slot, and the slot
//!   comes back only when the row is durable. A row reaches durability in
//!   the first of three stores that takes it:
//!   1. Postgres (the batch INSERT);
//!   2. the Redis spool (`usage_spool`): rows the queue had no room for go
//!      there unstamped, and a stamped batch the database cannot take right
//!      now goes there whole, with its chain range;
//!   3. the local spill (`services::audit_wal`): the same, when Redis cannot
//!      take them either, appended and flushed to disk.
//!
//!   When none takes a batch, the writer holds it and retries, and admits
//!   no new governed call meanwhile ([`Custody::set_failing`]). The
//!   replayers write the Redis spool and the spill back into Postgres; a
//!   row replayed from either is checked against `proxy_logs` first, so a
//!   write that did commit before its acknowledgement was lost is not
//!   written twice. Under `shed` a row is discarded instead, and every
//!   discarded row is counted, logged and raised (see [`LossLedger`]).
//! - **proxy_metrics are dropped** when their channel is full
//!   (observability is best-effort; a `total_dropped` counter surfaces it).
//! - **usage_logs are billing data**: on a full channel a row goes to a
//!   bounded overflow channel whose single consumer moves it to the durable
//!   Redis spool; a batch the database cannot take right now is spooled
//!   too, and a row the database rejects is dead-lettered.
//! - **Connection pressure**: a handful of consumers hold a few concurrent
//!   checkouts in total (only during a flush), regardless of request rate.
//! - **Throughput**: one round-trip per batch instead of per row.
//!
//! Fault isolation is preserved: if a batched INSERT fails, the consumer falls
//! back to per-row inserts so a single poison row can't discard the whole
//! batch. A proxy_logs row the database refuses is dead-lettered (Redis, or
//! the spill) and its chain sequence declared `write_failed`.
//!
//! The consumers are started lazily on the first write (that's when the pool is
//! first available to this struct), so `BackgroundWriter::new()` stays
//! infallible and pool-free and every existing call site is unchanged.

use crate::services::cache::usage_state::store::StoreConn;
use brutor_time::UtcDateTime;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use sqlx::{PgPool, Postgres, QueryBuilder};
use tokio::sync::mpsc;

use crate::models::db::{ProxyLogInsert, ProxyMetricInsert, UsageLogInsert};
use crate::services::audit_admission::{Custody, LossPolicy};
use crate::services::audit_wal::{AuditWal, RecordKind};
use crate::services::cache::usage_state::audit_watermark::{
    WatermarkPin, WatermarkPublisher, WatermarkTracker,
};

/// Channel capacity per stream. Sized so a multi-second DB stall can be
/// absorbed at realistic request rates before we start shedding load.
const LOG_CHANNEL_CAPACITY: usize = 20_000;
const METRIC_CHANNEL_CAPACITY: usize = 20_000;
const USAGE_CHANNEL_CAPACITY: usize = 20_000;
/// Usage rows waiting to be spooled when the usage channel is full.
/// Bounded: this replaces one spawned task per row.
const USAGE_OVERFLOW_CAPACITY: usize = 50_000;
/// Audit rows the writer holds beyond its queue, on their way to the spool
/// or the spill. With [`LOG_CHANNEL_CAPACITY`] it makes the writer's
/// custody: the audit rows it holds in memory, not yet durable, before it
/// stops admitting governed calls.
const LOG_OVERFLOW_CAPACITY: usize = 10_000;
/// How often the replayer looks at the spool.
const SPOOL_REPLAY_INTERVAL: std::time::Duration = std::time::Duration::from_secs(5);
/// How long the writer waits before it tries the stores again for a batch
/// none of them took (doubling up to the second value).
const HOLD_RETRY_FIRST: std::time::Duration = std::time::Duration::from_millis(250);
const HOLD_RETRY_MAX: std::time::Duration = std::time::Duration::from_secs(5);
/// How often losses are raised in the Inbox (retried while the database is
/// down).
const LOSS_REPORT_INTERVAL: std::time::Duration = std::time::Duration::from_secs(5);

/// Max rows per multi-row INSERT of the smaller tables (proxy_metrics has 27
/// columns, usage_logs 31; Postgres caps a statement at 65 535 bind
/// parameters).
const MAX_BATCH_ROWS: usize = 500;

/// Postgres's limit on the bind parameters of one statement.
const MAX_BIND_PARAMETERS: usize = 65_535;

/// The columns of [`PROXY_LOG_INSERT_COLUMNS`].
const fn column_count(list: &str) -> usize {
    let b = list.as_bytes();
    let mut i = 0;
    let mut commas = 0;
    while i < b.len() {
        if b[i] == b',' {
            commas += 1;
        }
        i += 1;
    }
    commas + 1
}

/// Max rows per proxy_logs INSERT: as many as fit in one statement's bind
/// parameters. It was a fixed 500 when the table had 87 columns; at 136 a
/// full batch bound 68 000 parameters, which Postgres refuses, so every full
/// batch failed (and was spooled and replayed, failing again).
const MAX_LOG_BATCH_ROWS: usize = MAX_BIND_PARAMETERS / column_count(PROXY_LOG_INSERT_COLUMNS);

/// An audit row on its way to a store, and whether it holds a unit of the
/// writer's custody (a row replayed from the spool or the spill does not:
/// it was durable already).
struct Pending {
    row: ProxyLogInsert,
    counted: bool,
    /// The intent of the call that built the row: settled when the row is
    /// durable, or left open when it is lost.
    intent: Option<Arc<crate::services::audit_admission::IntentHandle>>,
}

impl Pending {
    fn settle(&self, durable: bool) {
        if let Some(i) = &self.intent {
            i.row_settled(durable);
        }
    }
}

/// Non-blocking background database writer.
///
/// Writes are enqueued and persisted in batches by per-stream consumer
/// tasks. See the module docs for the rationale.
pub struct BackgroundWriter {
    stats: Arc<WriterStats>,
    log_tx: mpsc::UnboundedSender<Pending>,
    metric_tx: mpsc::Sender<ProxyMetricInsert>,
    usage_tx: mpsc::Sender<UsageLogInsert>,
    /// Usage rows the usage channel had no room for.
    usage_overflow_tx: mpsc::Sender<UsageLogInsert>,
    /// Audit rows the log queue had no room for, on their way to the spool
    /// or the spill.
    log_overflow_tx: mpsc::UnboundedSender<Pending>,
    /// Rows in the log queue, and how many it takes before a row goes to
    /// the overflow instead.
    log_queued: Arc<AtomicUsize>,
    log_capacity: usize,
    /// The audit rows in memory, not yet durable, plus the slots of calls in
    /// flight: what admission is measured against.
    custody: Arc<Custody>,
    /// The local spill, when the deployment gives it a directory.
    wal: Option<Arc<AuditWal>>,
    /// Every audit row lost, to be raised.
    losses: Arc<LossLedger>,
    /// Receivers, taken once when the consumers are lazily started.
    pending: Mutex<PendingReceivers>,
    started: AtomicBool,
    /// The consumer tasks, so shutdown can wait for them.
    ///
    /// Without these the runtime was simply dropped at the end of `main`,
    /// aborting all three consumers wherever they happened to be. Each channel
    /// holds up to 20 000 rows, so every rolling deploy silently discarded
    /// whatever was queued — including `usage_logs`, the billing and quota
    /// ledger this module's own docs say is NEVER dropped.
    consumers: Mutex<Vec<tokio::task::JoinHandle<()>>>,
    /// Signals the consumers to sweep their channels and flush.
    shutdown: tokio_util::sync::CancellationToken,
    /// The pool the consumers were started with, for the last loss report.
    started_pool: Mutex<Option<PgPool>>,
    /// The Redis spool's list names and their bound.
    spool_keys: Arc<crate::services::usage_spool::SpoolKeys>,
    /// How long this writer's claim on spool items lasts without a renewal
    /// (`spool_claim`): a stopped process's batch is replayed by another
    /// within it.
    spool_lease: std::time::Duration,
    /// This writer's identity as a spool consumer, from its start.
    spool_worker: Mutex<Option<Arc<crate::services::spool_claim::SpoolWorker>>>,
    /// Closed while usage rows are held that no store takes; the admission
    /// layer refuses governed calls meanwhile.
    usage_gate: Arc<crate::services::usage_spool::UsageLedgerGate>,
    /// Usage rows lost anyway, to be raised.
    usage_losses: Arc<crate::services::usage_spool::UsageLosses>,
    /// How a dead-lettered usage row is retried before its terminal record.
    dead_policy: crate::services::usage_spool::DeadLetterPolicy,
    /// Cloned Redis handle for the quota-refactor SHADOW counters. `None` when
    /// Redis isn't configured → shadow recording is a no-op. Held here (not via
    /// `UsageState`) so `write_llm_usage_log` can fire it through the
    /// already-threaded `&BackgroundWriter` without touching ~13 call sites.
    shadow_redis: Option<StoreConn>,
    /// Where `store_bodies = redacted` takes each tenant's PII placeholder
    /// key. `None`: a body holding PII is not stored in that mode.
    placeholder_keys: Option<crate::services::encryption::EncryptionService>,
    /// Sightings of the rows that landed, for the network findings
    /// (`network_sightings`). Its consumer stops after the audit consumers,
    /// on its own token, so the sightings of the last rows are written.
    sightings: crate::services::network_sightings::Handoff,
    sightings_intervals: crate::services::network_sightings::Intervals,
    sightings_shutdown: tokio_util::sync::CancellationToken,
    /// The stop does not wait for the calls still open.
    calls_cut: std::sync::atomic::AtomicBool,
    sightings_consumer: Mutex<Option<tokio::task::JoinHandle<()>>>,
    /// What the audit rows' client addresses are classified with: the
    /// gateway's loaded classification (`AppState::network_classification`,
    /// shared, so a reload reaches the next batch). Read once per batch.
    classification: crate::services::source_network::Classification,
    /// The audit rows this replica holds that are not yet in Postgres (in
    /// memory, or in its spill): its watermark (`usage_state::audit_watermark`).
    watermark: Arc<WatermarkTracker>,
    /// Where the watermark is published, every interval, for the control
    /// plane's day close. `None`: not published (a writer in a test).
    watermark_publisher: Option<Arc<WatermarkPublisher>>,
    /// Held from the moment a spill is configured until the spill replayer
    /// has read every stopped process's spill it adopted at start: until
    /// then this replica cannot say which old rows wait on its volume.
    startup_pin: Mutex<Option<WatermarkPin>>,
    /// This replica's side of the run barrier: an explicit run end waits
    /// for the run's accepted steps (`services::run_barrier`).
    run_barrier: Arc<crate::services::run_barrier::RunBarrier>,
    /// How long an explicit run end waits for them.
    run_end_wait: std::time::Duration,
    /// Shared by every audit task ([`MARKER_CLOSES`]).
    marker_closes: Arc<tokio::sync::Semaphore>,
}

struct PendingReceivers {
    log_rx: Option<mpsc::UnboundedReceiver<Pending>>,
    metric_rx: Option<mpsc::Receiver<ProxyMetricInsert>>,
    usage_rx: Option<mpsc::Receiver<UsageLogInsert>>,
    usage_overflow_rx: Option<mpsc::Receiver<UsageLogInsert>>,
    log_overflow_rx: Option<mpsc::UnboundedReceiver<Pending>>,
    sightings_rx: Option<mpsc::Receiver<crate::services::network_sightings::Sighting>>,
}

pub struct WriterStats {
    pub total_scheduled: AtomicU64,
    pub total_completed: AtomicU64,
    pub total_failed: AtomicU64,
    /// Rows shed because a bounded channel was full (proxy_metrics; a
    /// usage_logs row only when its overflow is full too). Surfaced on the
    /// health endpoint.
    pub total_dropped: AtomicU64,
    /// proxy_logs rows moved to the durable spool: queued for want of
    /// room, or stamped and waiting for the database.
    pub audit_spooled: AtomicU64,
    /// proxy_logs rows appended to the local spill (neither Postgres nor
    /// Redis took them).
    pub audit_spilled: AtomicU64,
    /// proxy_logs rows the database refused, kept on a dead list.
    pub audit_dead_lettered: AtomicU64,
    /// proxy_logs rows lost: discarded under `shed`, still in memory at a
    /// shutdown no store took them in, or handed to a stopped writer. Each
    /// is logged at ERROR, counted in `brutor_audit_rows_lost_total` and
    /// raised in the Inbox. Under `fail_closed` while the process runs: 0.
    pub audit_lost: AtomicU64,
    /// usage_logs rows moved to the durable spool.
    pub total_spooled: AtomicU64,
    /// usage_logs rows the database rejected, kept on the dead list.
    pub total_dead_lettered: AtomicU64,
}

impl Default for BackgroundWriter {
    fn default() -> Self {
        Self::new()
    }
}

impl BackgroundWriter {
    pub fn new() -> Self {
        Self::with_log_channel_capacity(LOG_CHANNEL_CAPACITY)
    }

    /// A writer whose audit queue holds `capacity` rows before rows go to
    /// the overflow. Production uses [`BackgroundWriter::new`]; a small queue
    /// lets a test reach the full-queue path without a flood.
    pub fn with_log_channel_capacity(capacity: usize) -> Self {
        let capacity = capacity.max(1);
        let (log_tx, log_rx) = mpsc::unbounded_channel();
        let (log_overflow_tx, log_overflow_rx) = mpsc::unbounded_channel();
        let (metric_tx, metric_rx) = mpsc::channel(METRIC_CHANNEL_CAPACITY);
        let (usage_tx, usage_rx) = mpsc::channel(USAGE_CHANNEL_CAPACITY);
        let (usage_overflow_tx, usage_overflow_rx) = mpsc::channel(USAGE_OVERFLOW_CAPACITY);
        let (sightings, sightings_rx) = crate::services::network_sightings::Handoff::channel(
            crate::services::network_sightings::CHANNEL_CAPACITY,
        );
        Self {
            stats: Arc::new(WriterStats {
                total_scheduled: AtomicU64::new(0),
                total_completed: AtomicU64::new(0),
                total_failed: AtomicU64::new(0),
                total_dropped: AtomicU64::new(0),
                audit_spooled: AtomicU64::new(0),
                audit_spilled: AtomicU64::new(0),
                audit_dead_lettered: AtomicU64::new(0),
                audit_lost: AtomicU64::new(0),
                total_spooled: AtomicU64::new(0),
                total_dead_lettered: AtomicU64::new(0),
            }),
            log_tx,
            metric_tx,
            usage_tx,
            usage_overflow_tx,
            log_overflow_tx,
            log_queued: Arc::new(AtomicUsize::new(0)),
            log_capacity: capacity,
            // The queue plus half as much again on its way to the spool or
            // the spill (production: 20 000 + 10 000).
            custody: Arc::new(Custody::new(
                capacity + (capacity / 2).min(LOG_OVERFLOW_CAPACITY),
                LossPolicy::FailClosed,
            )),
            wal: None,
            losses: Arc::new(LossLedger::default()),
            pending: Mutex::new(PendingReceivers {
                log_rx: Some(log_rx),
                metric_rx: Some(metric_rx),
                usage_rx: Some(usage_rx),
                usage_overflow_rx: Some(usage_overflow_rx),
                log_overflow_rx: Some(log_overflow_rx),
                sightings_rx: Some(sightings_rx),
            }),
            started: AtomicBool::new(false),
            consumers: Mutex::new(Vec::new()),
            shutdown: tokio_util::sync::CancellationToken::new(),
            started_pool: Mutex::new(None),
            spool_keys: Arc::new(crate::services::usage_spool::SpoolKeys::for_this_process()),
            spool_lease: crate::services::spool_claim::DEFAULT_LEASE,
            spool_worker: Mutex::new(None),
            usage_gate: Arc::default(),
            usage_losses: Arc::default(),
            dead_policy: Default::default(),
            shadow_redis: None,
            placeholder_keys: None,
            sightings,
            sightings_intervals: Default::default(),
            sightings_shutdown: tokio_util::sync::CancellationToken::new(),
            calls_cut: Default::default(),
            sightings_consumer: Mutex::new(None),
            classification: crate::services::source_network::Classification::unconfigured(),
            watermark: Arc::new(WatermarkTracker::new()),
            watermark_publisher: None,
            startup_pin: Mutex::new(None),
            run_barrier: Arc::default(),
            run_end_wait: crate::services::run_barrier::DEFAULT_END_WAIT,
            marker_closes: Arc::new(tokio::sync::Semaphore::new(MARKER_CLOSES)),
        }
    }

    /// How long an explicit run end waits for the run's accepted steps to be
    /// written before it refuses. A test shortens it.
    pub fn with_run_end_wait(mut self, wait: std::time::Duration) -> Self {
        self.run_end_wait = wait;
        self
    }

    /// Answer the other replicas' run barriers, and hear their answers to
    /// this one's, over a pub/sub connection of `client` (the deployment's
    /// Redis). Without a Redis store (`with_shadow_redis`) there are no other
    /// replicas to answer, and nothing is started. Configure the writer
    /// (spool namespace included) first.
    pub fn spawn_run_barrier(&self, client: redis::Client) {
        let Some(store) = self.shadow_redis.clone() else {
            return;
        };
        self.run_barrier.spawn(
            client,
            store,
            self.spool_keys.clone(),
            self.watermark.clone(),
        );
    }

    /// Whether this replica's run barrier is listening (and so a member the
    /// other replicas ask).
    pub fn run_barrier_ready(&self) -> bool {
        self.run_barrier.is_listening()
    }

    /// Wait until every step of run `(tenant, root)` this or any other
    /// replica accepted is in Postgres, for at most the run end wait
    /// (`services::run_barrier`).
    pub async fn await_run_steps(
        &self,
        tenant: &str,
        root: &str,
    ) -> Result<(), crate::services::run_barrier::NotWritten> {
        crate::services::run_barrier::await_run_steps(
            &self.run_barrier,
            &self.watermark,
            self.shadow_redis.as_ref(),
            &self.spool_keys,
            tenant,
            root,
            self.run_end_wait,
        )
        .await
    }

    /// Publish this instance's audit watermark under `instance_id` (one per
    /// process: the instance lease's id) every `interval`, on
    /// `usage_state`'s Redis, from the moment the writer starts.
    pub fn with_audit_watermark(
        mut self,
        usage_state: Arc<crate::services::cache::usage_state::UsageState>,
        instance_id: String,
        interval: std::time::Duration,
    ) -> Self {
        self.watermark_publisher = Some(Arc::new(WatermarkPublisher::new(
            self.watermark.clone(),
            usage_state,
            instance_id,
            interval,
        )));
        self
    }

    /// The rows this replica holds that are not yet in Postgres.
    pub fn watermark_tracker(&self) -> &Arc<WatermarkTracker> {
        &self.watermark
    }

    /// Start the writer's tasks now rather than on the first write: the
    /// replays of a stopped process's spill, and the watermark's publisher,
    /// run from the process's start.
    pub fn start(&self, pool: &PgPool) {
        self.ensure_started(pool);
    }

    /// Classify the audit rows' client addresses with `classification`
    /// (shared: what is installed in it later is what the next batch reads).
    /// The gateway hands its own; without one, nothing is loaded: special
    /// ranges and `other`, no labels.
    pub fn with_classification(
        mut self,
        classification: crate::services::source_network::Classification,
    ) -> Self {
        self.classification = classification;
        self
    }

    /// A writer whose hand-off to the sightings writer holds `capacity`
    /// sightings. Production uses the default; a small one lets a test reach
    /// the full hand-off without a flood.
    pub fn with_sightings_channel_capacity(mut self, capacity: usize) -> Self {
        let (handoff, rx) = crate::services::network_sightings::Handoff::channel(capacity);
        self.sightings = handoff;
        self.pending
            .get_mut()
            .unwrap_or_else(|e| e.into_inner())
            .sightings_rx = Some(rx);
        self
    }

    /// The intervals at which network sightings are flushed (new pairs, every
    /// pair). Production keeps the defaults; a test shortens them.
    pub fn with_sighting_intervals(
        mut self,
        intervals: crate::services::network_sightings::Intervals,
    ) -> Self {
        self.sightings_intervals = intervals;
        self
    }

    /// Attach a Redis handle for shadow quota-counter recording. Builder-style
    /// so existing `BackgroundWriter::new()` callers (tests) are unaffected.
    pub fn with_shadow_redis(mut self, redis: Option<StoreConn>) -> Self {
        self.shadow_redis = redis;
        self
    }

    /// The keyring the writer derives each tenant's PII placeholder key
    /// from, for `store_bodies = redacted`. Set before the first write.
    pub fn with_placeholder_keys(
        mut self,
        keys: crate::services::encryption::EncryptionService,
    ) -> Self {
        self.placeholder_keys = Some(keys);
        self
    }

    /// The audit loss policy (`BRUTOR_AUDIT_LOSS_POLICY`). Set before the
    /// first write.
    pub fn with_loss_policy(mut self, policy: LossPolicy) -> Self {
        let custody = Custody::new(self.custody.capacity(), policy);
        if let Some(log) = self.custody.intent_log() {
            custody.set_intent_log(log.clone());
        }
        self.custody = Arc::new(custody);
        self
    }

    /// Spool under list names of its own (`usage_spool::SpoolKeys::namespaced`),
    /// so tests sharing a Redis never take each other's rows. Set before the
    /// first write. Not compiled into the gateway.
    #[cfg(any(test, feature = "db-tests"))]
    pub fn with_spool_namespace(mut self, namespace: &str) -> Self {
        self.spool_keys = Arc::new(
            crate::services::usage_spool::SpoolKeys::namespaced(namespace)
                .with_max_items(self.spool_keys.max_items),
        );
        self
    }

    /// Each spool list holds at most `max_items` (`BRUTOR_SPOOL_MAX_ITEMS`);
    /// a dead-lettered usage row is retried under `dead_policy`. Set before
    /// the first write.
    pub fn with_spool_limits(
        mut self,
        max_items: u64,
        dead_policy: crate::services::usage_spool::DeadLetterPolicy,
    ) -> Self {
        self.spool_keys = Arc::new((*self.spool_keys).clone().with_max_items(max_items));
        self.dead_policy = dead_policy;
        self
    }

    /// The spool consumer lease ([`crate::services::spool_claim`]). A test
    /// shortens it to see a stopped writer's batch reaped. Not compiled into
    /// the gateway.
    #[cfg(any(test, feature = "db-tests"))]
    pub fn with_spool_lease(mut self, lease: std::time::Duration) -> Self {
        self.spool_lease = lease;
        self
    }

    /// This writer's spool consumer identity, once it has started.
    pub fn spool_worker(&self) -> Option<Arc<crate::services::spool_claim::SpoolWorker>> {
        self.spool_worker
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// The usage ledger gate: closed while usage rows are held that no store
    /// takes.
    pub fn usage_gate(&self) -> &Arc<crate::services::usage_spool::UsageLedgerGate> {
        &self.usage_gate
    }

    /// Usage rows lost and not yet raised.
    pub fn usage_losses(&self) -> &Arc<crate::services::usage_spool::UsageLosses> {
        &self.usage_losses
    }

    /// The local spill (`BRUTOR_AUDIT_WAL_DIR`). Set before the first write.
    pub fn with_wal(mut self, wal: Option<Arc<AuditWal>>) -> Self {
        // Until the spill replayer has read the spills of stopped processes
        // it adopts, the watermark vouches for nothing.
        if wal.is_some() {
            *self
                .startup_pin
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(self.watermark.pin());
        }
        // The intent log lives beside the spill (`audit_wal::IntentLog`):
        // with a spill, every admitted call's intent is durable before it
        // proceeds.
        if let Some(w) = &wal {
            match crate::services::audit_wal::IntentLog::open(w.clone()) {
                Ok(log) => self.custody.set_intent_log(log),
                Err(e) => {
                    tracing::error!(error = %e, "audit intent log could not be started")
                }
            }
        }
        self.wal = wal;
        self
    }

    pub fn stats(&self) -> &Arc<WriterStats> {
        &self.stats
    }

    fn usage_ctx(&self, redis: Option<StoreConn>) -> UsageCtx {
        UsageCtx {
            stats: self.stats.clone(),
            redis,
            keys: self.spool_keys.clone(),
            gate: self.usage_gate.clone(),
            losses: self.usage_losses.clone(),
            dead_policy: self.dead_policy,
        }
    }

    /// The writer's custody: what governed calls are admitted against.
    pub fn custody(&self) -> &Arc<Custody> {
        &self.custody
    }

    /// The local spill, when there is one.
    pub fn wal(&self) -> Option<&Arc<AuditWal>> {
        self.wal.as_ref()
    }

    /// Fire-and-forget usage-counter increments for one LLM usage event. No-op
    /// without a Redis handle. Each increment is its own spawned task so the
    /// caller (the synchronous `write_*_usage_log`) never blocks.
    pub fn record_llm_shadow(
        &self,
        counters: Vec<(
            String,
            crate::services::cache::usage_state::QuotaWindow,
            i64,
        )>,
    ) {
        let Some(ref conn) = self.shadow_redis else {
            return;
        };
        for (counter_key, window, delta) in counters {
            let conn = conn.clone();
            tokio::spawn(crate::services::cache::usage_state::shadow_settle(
                conn,
                counter_key,
                window,
                delta,
            ));
        }
    }

    /// The stores an audit task lands, spools and spills into.
    fn tiers(&self) -> Tiers {
        Tiers {
            stats: self.stats.clone(),
            redis: self.shadow_redis.clone(),
            wal: self.wal.clone(),
            custody: self.custody.clone(),
            losses: self.losses.clone(),
            shutdown: self.shutdown.clone(),
            keys: self.spool_keys.clone(),
            sightings: self.sightings.clone(),
            classification: self.classification.clone(),
            watermark: self.watermark.clone(),
            publisher: self.watermark_publisher.clone(),
            placeholder_keys: self.placeholder_keys.clone(),
            run_barrier: self.run_barrier.clone(),
            run_end_wait: self.run_end_wait,
            marker_closes: self.marker_closes.clone(),
        }
    }

    /// Start the consumer tasks on first use. Idempotent and cheap on the
    /// hot path (one atomic load once started). Must be called from within a
    /// Tokio runtime — every `write_*` caller is on the request path, so that
    /// always holds.
    fn ensure_started(&self, pool: &PgPool) {
        if self.started.load(Ordering::Acquire) {
            return;
        }
        let mut pending = self.pending.lock().unwrap();
        if self.started.load(Ordering::Acquire) {
            return;
        }
        if let (
            Some(log_rx),
            Some(metric_rx),
            Some(usage_rx),
            Some(overflow_rx),
            Some(log_overflow_rx),
            Some(sightings_rx),
        ) = (
            pending.log_rx.take(),
            pending.metric_rx.take(),
            pending.usage_rx.take(),
            pending.usage_overflow_rx.take(),
            pending.log_overflow_rx.take(),
            pending.sightings_rx.take(),
        ) {
            if self.custody.policy() == LossPolicy::Shed {
                tracing::warn!(
                    "BRUTOR_AUDIT_LOSS_POLICY=shed: governed calls are never refused for want \
                     of audit capacity, and an audit record the writer cannot keep is \
                     DISCARDED (counted in brutor_audit_rows_lost_total and raised as a \
                     critical Inbox item). The default, fail_closed, refuses the call instead."
                );
            }
            *self
                .sightings_consumer
                .lock()
                .unwrap_or_else(|e| e.into_inner()) =
                Some(tokio::spawn(crate::services::network_sightings::consume(
                    pool.clone(),
                    self.sightings_shutdown.clone(),
                    sightings_rx,
                    self.sightings.clone(),
                    self.sightings_intervals,
                )));
            let mut handles = vec![
                tokio::spawn(log_consumer(
                    pool.clone(),
                    log_rx,
                    self.log_queued.clone(),
                    self.tiers(),
                )),
                tokio::spawn(audit_overflow_consumer(
                    pool.clone(),
                    log_overflow_rx,
                    self.tiers(),
                )),
                tokio::spawn(metric_consumer(
                    pool.clone(),
                    self.shutdown.clone(),
                    metric_rx,
                    self.stats.clone(),
                )),
                tokio::spawn(usage_consumer(
                    pool.clone(),
                    self.shutdown.clone(),
                    usage_rx,
                    self.usage_ctx(self.shadow_redis.clone()),
                )),
                tokio::spawn(usage_overflow_consumer(
                    self.shutdown.clone(),
                    overflow_rx,
                    self.usage_tx.clone(),
                    self.usage_ctx(self.shadow_redis.clone()),
                )),
                tokio::spawn(loss_reporter(
                    pool.clone(),
                    self.shutdown.clone(),
                    self.losses.clone(),
                )),
            ];
            if let Some(redis) = self.shadow_redis.clone() {
                let worker = Arc::new(crate::services::spool_claim::SpoolWorker::new(
                    self.spool_keys.clone(),
                    self.spool_lease,
                ));
                *self.spool_worker.lock().unwrap_or_else(|e| e.into_inner()) = Some(worker.clone());
                handles.push(tokio::spawn(crate::services::spool_claim::run(
                    worker.clone(),
                    redis.clone(),
                    self.shutdown.clone(),
                )));
                handles.push(tokio::spawn(usage_spool_replayer(
                    pool.clone(),
                    self.shutdown.clone(),
                    self.usage_tx.clone(),
                    redis.clone(),
                    worker.clone(),
                    self.usage_ctx(Some(redis.clone())),
                )));
                let retry_pool = pool.clone();
                handles.push(tokio::spawn(crate::services::usage_spool::monitor(
                    pool.clone(),
                    redis.clone(),
                    worker.clone(),
                    self.spool_keys.clone(),
                    self.dead_policy,
                    self.usage_losses.clone(),
                    self.shutdown.clone(),
                    move |row: UsageLogInsert| {
                        let pool = retry_pool.clone();
                        async move {
                            crate::services::usage_spool::Retry::of(
                                insert_usage(&pool, std::slice::from_ref(&row))
                                    .await
                                    .map(|_| ()),
                            )
                        }
                    },
                )));
                handles.push(tokio::spawn(audit_spool_replayer(
                    pool.clone(),
                    worker,
                    self.log_queued.clone(),
                    self.log_capacity,
                    self.tiers(),
                )));
            }
            if let Some(wal) = self.wal.clone() {
                let pin = self
                    .startup_pin
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take();
                handles.push(tokio::spawn(audit_spill_replayer(
                    pool.clone(),
                    wal,
                    self.tiers(),
                    pin,
                )));
            }
            if let Some(publisher) = self.watermark_publisher.clone() {
                handles.push(tokio::spawn(watermark_publisher(
                    publisher,
                    self.shutdown.clone(),
                )));
            }
            *self.consumers.lock().unwrap_or_else(|e| e.into_inner()) = handles;
            *self.started_pool.lock().unwrap_or_else(|e| e.into_inner()) = Some(pool.clone());
        }
        self.started.store(true, Ordering::Release);
    }

    /// Before a [`drain`](Self::drain) that does not wait for the calls still
    /// open (`crate::stop`): each keeps its intent, and the next process
    /// records it as interrupted.
    pub fn cut_open_calls(&self) {
        if let Some(log) = self.custody.intent_log() {
            self.calls_cut.store(true, Ordering::Release);
            log.cut();
        }
    }

    /// The units of calls that were cut: they hold no row in memory, and
    /// their intents are on the disk.
    fn units_of_cut_calls(&self) -> usize {
        match self.custody.intent_log() {
            Some(log) if self.calls_cut.load(Ordering::Acquire) => log.open_intents(),
            _ => 0,
        }
    }

    /// Flush everything queued, then wait for the consumers to finish.
    ///
    /// Call this after the HTTP server has drained and before
    /// the process exits. Dropping the senders is what lets each consumer see
    /// its channel close, write its final partial batch and return; without
    /// that the runtime just aborts them mid-batch.
    ///
    /// Bounded: a database that is already unreachable must not hold a
    /// shutdown open forever. Audit rows go to the spool or the spill when
    /// the database does not take them; what no store takes is counted lost
    /// and logged. The spill directory is marked drained only when nothing
    /// was left in memory, so the next process can tell a drain from a crash.
    pub async fn drain(&self, timeout: std::time::Duration) {
        self.drain_consumers(timeout).await;
        // Only now does this replica stop answering run barriers: until its
        // rows were written (or the drain gave up on them), an end elsewhere
        // had to wait for them.
        self.run_barrier
            .leave(std::time::Duration::from_secs(5))
            .await;
    }

    async fn drain_consumers(&self, timeout: std::time::Duration) {
        // The senders live on `SharedState` and cannot be dropped from here,
        // so the signal is the token: each consumer sweeps its channel with
        // `try_recv` and flushes what it finds.
        self.shutdown.cancel();

        let handles: Vec<tokio::task::JoinHandle<()>> = {
            let mut guard = self.consumers.lock().unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut *guard)
        };
        let sightings = self
            .sightings_consumer
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if handles.is_empty() && sightings.is_none() {
            if let Some(wal) = &self.wal {
                mark_clean(wal);
            }
            return;
        }
        let joined = tokio::time::timeout(timeout, async {
            for h in handles {
                let _ = h.await;
            }
            // Only now: the audit consumers have landed their last rows and
            // handed over their sightings.
            self.sightings_shutdown.cancel();
            if let Some(h) = sightings {
                let _ = h.await;
            }
        })
        .await;
        match joined {
            Ok(()) => {
                tracing::info!("background writer drained");
                // Every consumer is done: what this writer still has claimed
                // goes back now rather than after its lease.
                if let (Some(worker), Some(mut redis)) =
                    (self.spool_worker(), self.shadow_redis.clone())
                    && let Err(e) = worker.release(&mut redis).await
                {
                    tracing::warn!(error = %e, "spool claims not released; reaped after their lease");
                }
                // Losses recorded during the drain itself, raised now that
                // the consumers are done.
                let pool = self
                    .started_pool
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
                if let Some(pool) = pool {
                    self.losses.report(&pool).await;
                }
                // Drained only when no row is left in memory and every loss
                // was raised: otherwise the next process reports this stop.
                let (tenants, system) = self.losses.pending();
                if let Some(wal) = &self.wal
                    && self.custody.outstanding() <= self.units_of_cut_calls()
                    && tenants.is_empty()
                    && system.is_empty()
                {
                    mark_clean(wal);
                }
            }
            Err(_) => tracing::error!(
                queued_logs = self.custody.outstanding(),
                queued_usage = self.usage_tx.max_capacity() - self.usage_tx.capacity(),
                "background writer did not drain within the shutdown budget; \
                 queued rows were not persisted"
            ),
        }
    }

    /// Stop the writer's tasks the way a crash does, as far as the spill can
    /// tell: no drain, and the spill directory is not marked drained. For the
    /// tests of what the next process does with it. Not compiled into the
    /// gateway.
    #[cfg(any(test, feature = "db-tests"))]
    pub fn abandon_for_test(&self) {
        self.shutdown.cancel();
    }

    /// Start the writer's tasks without handing it a row. Not compiled into
    /// the gateway.
    #[cfg(any(test, feature = "db-tests"))]
    pub fn start_for_test(&self, pool: &PgPool) {
        self.ensure_started(pool);
    }

    /// Stop the writer's tasks the way a killed process does: wherever each
    /// is (mid-batch included), with no drain, no release and no last word
    /// to Redis. For the tests that nothing a replayer had taken is lost.
    /// Not compiled into the gateway.
    #[cfg(any(test, feature = "db-tests"))]
    pub fn kill_for_test(&self) {
        let handles =
            std::mem::take(&mut *self.consumers.lock().unwrap_or_else(|e| e.into_inner()));
        for h in handles {
            h.abort();
        }
        if let Some(h) = self
            .sightings_consumer
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            h.abort();
        }
    }

    /// Hand a proxy_logs row to the writer. Never blocks the caller and never
    /// spawns. The row takes over its call's audit slot (or charges a new
    /// unit), and is kept until a store has it: under `fail_closed` it is
    /// never discarded; under `shed` a row past the writer's capacity is
    /// discarded and reported.
    pub fn write_proxy_log(&self, pool: PgPool, mut log: ProxyLogInsert) {
        self.ensure_started(&pool);
        // No row holds an approval token, whichever surface built it.
        crate::services::proxy_logger::scrub_approval_tokens(&mut log);
        // A check that was configured but did not run is a governance
        // control that stopped working. The audit row records it; this makes
        // it *visible*, because nobody reads stderr and the row only helps
        // someone already looking. Raised here rather than in the
        // orchestrator, which is deliberately DB-free — this is the first
        // point that holds both the pool and the finished row.
        //
        // Fires before the enqueue on purpose: the row may wait in the spool
        // or the spill, but the fact that a guardrail silently skipped must
        // not wait with it.
        //
        // `spawn_raise` dedupes on a deterministic key, so a config failing on
        // every request in a storm produces one alert, not thousands.
        if let Some(skipped) = log.guardrails_skipped.as_ref() {
            for alert in build_skipped_guardrail_alerts(Some(log.tenant_id.as_str()), skipped) {
                crate::services::system_alerts::spawn_raise(pool.clone(), alert);
            }
        }
        // A guardrail hit is a review finding. Raised here for
        // the same reason as the skipped-check alerts above: this is the
        // first point holding both the pool and the finished row, and the
        // upsert dedupes on (group, config, check) so a storm is one item
        // with a counter. Spawned: the request path never waits on it.
        if log.guardrail_blocked || log.guardrail_action.is_some() {
            let inbox_pool = pool.clone();
            let tenant = log.tenant_id.clone();
            let rg = log.resource_group_id.clone();
            let cfg = log.guardrail_config_id.clone();
            let check = log.guardrail_check.clone();
            let action = log.guardrail_action.clone();
            let log_id = log.id.clone();
            let surface = log.proxy_type.clone();
            tokio::spawn(async move {
                crate::services::assurance_inbox::raise_guardrail_block(
                    &inbox_pool,
                    &tenant,
                    rg.as_deref(),
                    cfg.as_deref(),
                    check.as_deref(),
                    action.as_deref(),
                    &log_id,
                    &surface,
                )
                .await;
            });
        }
        self.stats.total_scheduled.fetch_add(1, Ordering::Relaxed);
        // The call's intent: the row names it, and completes it once durable.
        let intent = crate::services::audit_admission::current_intent();
        if let Some(i) = &intent {
            let meta = log
                .custom_metadata
                .get_or_insert_with(|| serde_json::Value::Object(Default::default()));
            if let Some(m) = meta.as_object_mut() {
                m.insert("audit_intent_id".into(), serde_json::json!(i.id()));
            }
            i.row_started();
        }
        crate::services::governed_calls::mark(&mut log);
        // The call's own slot, or a new unit for a row that came without one.
        if !crate::services::audit_admission::take_scope_unit() && !self.custody.charge() {
            // `shed`, past capacity: discarded, and said so.
            self.stats.audit_lost.fetch_add(1, Ordering::Relaxed);
            self.losses
                .lost(&log.tenant_id, 1, LossReason::ShedAtCapacity);
            if let Some(i) = &intent {
                i.row_settled(false);
            }
            return;
        }
        // In this replica's custody from here until a store has it: the
        // watermark holds at its time.
        self.watermark.accepted_in_run(
            &log.id,
            log.timestamp.unix_millis(),
            log.root_task_id
                .as_deref()
                .map(|root| (log.tenant_id.as_str(), root)),
        );
        let pending = Pending {
            row: log,
            counted: true,
            intent,
        };
        // A full queue sends the row on to the spool or the spill, where it is
        // durable sooner than behind a stalled database. Without either the
        // queue takes it (custody bounds it, not the queue).
        let overflow = self.log_queued.load(Ordering::Acquire) >= self.log_capacity
            && (self.shadow_redis.is_some() || self.wal.is_some());
        let sent = if overflow {
            self.log_overflow_tx.send(pending)
        } else {
            self.log_queued.fetch_add(1, Ordering::AcqRel);
            self.log_tx.send(pending).inspect_err(|_| {
                self.log_queued.fetch_sub(1, Ordering::AcqRel);
            })
        };
        if let Err(mpsc::error::SendError(p)) = sent {
            // The writer has stopped (after its drain): nothing will take
            // the row.
            p.settle(false);
            self.custody.release(1);
            self.watermark.written(&p.row.id);
            self.stats.audit_lost.fetch_add(1, Ordering::Relaxed);
            self.losses
                .lost(&p.row.tenant_id, 1, LossReason::WriterStopped);
        }
    }

    /// Enqueue a proxy metric write. Best-effort: dropped when the channel
    /// is full.
    pub fn write_proxy_metric(&self, pool: PgPool, metric: ProxyMetricInsert) {
        self.ensure_started(&pool);
        self.stats.total_scheduled.fetch_add(1, Ordering::Relaxed);
        match self.metric_tx.try_send(metric) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.stats.total_dropped.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(
                    "proxy_metrics writer channel full — dropping metric row (telemetry backpressure)"
                );
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                self.stats.total_dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Enqueue a usage log write. Usage rows are billing/quota data:
    /// on a full channel the row goes to the bounded overflow channel, whose
    /// consumer spools it durably. Never blocks the caller and never spawns.
    pub fn write_usage_log(&self, pool: PgPool, usage: UsageLogInsert) {
        self.ensure_started(&pool);
        self.stats.total_scheduled.fetch_add(1, Ordering::Relaxed);
        let usage = match self.usage_tx.try_send(usage) {
            Ok(()) => return,
            Err(mpsc::error::TrySendError::Full(usage))
            | Err(mpsc::error::TrySendError::Closed(usage)) => usage,
        };
        if let Err(e) = self.usage_overflow_tx.try_send(usage) {
            // 70 000 rows behind: the database and the spool are both not
            // keeping up, although the usage ledger gate refuses new calls
            // once a row is held. Bounded memory wins; the loss is counted,
            // logged and raised in the tenant's Inbox.
            let usage = match e {
                mpsc::error::TrySendError::Full(u) | mpsc::error::TrySendError::Closed(u) => u,
            };
            self.stats.total_dropped.fetch_add(1, Ordering::Relaxed);
            self.usage_losses.lost(
                &usage.tenant_id,
                1,
                crate::services::usage_spool::LOST_WRITER_FULL,
            );
        }
    }
}

fn mark_clean(wal: &AuditWal) {
    if let Err(e) = wal.mark_clean() {
        tracing::error!(error = %e, dir = %wal.dir().display(), "audit spill: could not mark the directory drained");
    }
}

// ---------------------------------------------------------------------------
// Losses: counted, logged and raised. Never silent.
// ---------------------------------------------------------------------------

/// Why an audit row was lost.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LossReason {
    /// `shed`: the writer was at capacity.
    ShedAtCapacity,
    /// `shed`: no store took the row.
    ShedNoStore,
    /// The process was stopping and no store took the row.
    Shutdown,
    /// The row was handed to a writer that had already stopped.
    WriterStopped,
    /// The database refused the row and no dead list took it.
    Refused,
}

impl LossReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ShedAtCapacity => "shed_at_capacity",
            Self::ShedNoStore => "shed_no_store",
            Self::Shutdown => "shutdown",
            Self::WriterStopped => "writer_stopped",
            Self::Refused => "refused",
        }
    }

    fn explain(self) -> &'static str {
        match self {
            Self::ShedAtCapacity => {
                "discarded under BRUTOR_AUDIT_LOSS_POLICY=shed: the audit writer was at capacity"
            }
            Self::ShedNoStore => {
                "discarded under BRUTOR_AUDIT_LOSS_POLICY=shed: Postgres, the Redis spool and \
                 the local spill all refused them"
            }
            Self::Shutdown => {
                "still in memory when the gateway stopped, with Postgres, the Redis spool and the \
                 local spill all refusing them"
            }
            Self::WriterStopped => "built after the audit writer had stopped",
            Self::Refused => {
                "refused by the database, and neither the Redis dead list nor the local spill \
                 could keep them"
            }
        }
    }
}

/// A loss with no tenant to raise it for.
#[derive(Debug, Clone)]
pub enum SystemLoss {
    /// A process stopped without draining (killed, crashed): the rows it held
    /// in memory are gone.
    UncleanStop {
        dir: String,
        last_in_memory: Option<u64>,
    },
    /// Spill bytes that were not a valid record (torn by a crash, or damaged).
    DamagedSpill { segment: String, bytes: u64 },
    /// A call in flight at a stop whose tenant is not known: it cannot be
    /// recorded as a row.
    InterruptedWithoutTenant { intent: String, path: String },
}

/// Every audit row lost, kept until it has been raised. Each loss is logged
/// at ERROR and counted (`brutor_audit_rows_lost_total{reason}`) at once,
/// then raised as a critical Inbox item for its tenant (category
/// `capture_gap`) by [`loss_reporter`], which retries while the database is
/// down. Losses with no tenant (an unclean stop, a damaged spill) are raised
/// as a critical system alert.
#[derive(Default)]
pub struct LossLedger {
    by_tenant: Mutex<HashMap<(String, LossReason), u64>>,
    system: Mutex<Vec<SystemLoss>>,
}

impl LossLedger {
    pub fn lost(&self, tenant: &str, rows: u64, reason: LossReason) {
        if rows == 0 {
            return;
        }
        metrics::counter!("brutor_audit_rows_lost_total", "reason" => reason.as_str())
            .increment(rows);
        tracing::error!(
            tenant_id = %tenant,
            rows,
            reason = reason.as_str(),
            "proxy_logs audit rows LOST: {}",
            reason.explain()
        );
        *self
            .lock_tenants()
            .entry((tenant.to_string(), reason))
            .or_insert(0) += rows;
    }

    pub fn system(&self, loss: SystemLoss) {
        match &loss {
            SystemLoss::UncleanStop {
                dir,
                last_in_memory,
            } => {
                metrics::counter!("brutor_audit_unclean_stops_total").increment(1);
                tracing::error!(
                    dir = %dir,
                    last_in_memory = ?last_in_memory,
                    "audit writer: a gateway process stopped without draining; the audit rows it \
                     held in memory at that moment are lost"
                );
            }
            SystemLoss::InterruptedWithoutTenant { intent, path } => {
                metrics::counter!("brutor_audit_rows_lost_total", "reason" => "interrupted_no_tenant")
                    .increment(1);
                tracing::error!(
                    intent = %intent,
                    path = %path,
                    "audit spill: a call in flight at a stop has no tenant to be recorded under"
                );
            }
            SystemLoss::DamagedSpill { segment, bytes } => {
                metrics::counter!("brutor_audit_spill_damaged_bytes_total").increment(*bytes);
                tracing::error!(
                    segment = %segment,
                    bytes,
                    "audit spill: bytes that are not a valid record were skipped (a write torn \
                     by a crash, or damage); the rows in them are lost"
                );
            }
        }
        self.system
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(loss);
    }

    fn lock_tenants(&self) -> std::sync::MutexGuard<'_, HashMap<(String, LossReason), u64>> {
        self.by_tenant.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Losses not yet raised.
    pub fn pending(&self) -> (Vec<((String, LossReason), u64)>, Vec<SystemLoss>) {
        let t = self
            .lock_tenants()
            .iter()
            .map(|(k, v)| (k.clone(), *v))
            .collect();
        let s = self
            .system
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        (t, s)
    }

    /// Raise what is pending; keep what could not be raised.
    pub async fn report(&self, pool: &PgPool) {
        let tenants: Vec<((String, LossReason), u64)> = self.lock_tenants().drain().collect();
        for ((tenant, reason), rows) in tenants {
            let raised = crate::services::assurance_inbox::raise_item(
                pool,
                &tenant,
                None,
                "capture_gap",
                crate::services::assurance_inbox::SEV_CRITICAL,
                &format!("capture_gap:audit_rows_lost:{}", reason.as_str()),
                &format!(
                    "{rows} audit record(s) of governed calls were not recorded: {}",
                    reason.explain()
                ),
                serde_json::json!({
                    "audit_rows_lost": rows,
                    "reason": reason.as_str(),
                    "metric": "brutor_audit_rows_lost_total",
                }),
            )
            .await;
            if raised.is_none() {
                *self.lock_tenants().entry((tenant, reason)).or_insert(0) += rows;
            }
        }
        let system: Vec<SystemLoss> =
            std::mem::take(&mut *self.system.lock().unwrap_or_else(|e| e.into_inner()));
        for loss in system {
            let (code, message, context) = match &loss {
                SystemLoss::UncleanStop {
                    dir,
                    last_in_memory,
                } => (
                    "audit_unclean_stop",
                    format!(
                        "A Core Gateway process stopped without draining its audit writer \
                         (killed, crashed or out of memory). The audit records it held in memory \
                         and had not yet persisted are lost{}. Its spilled records were \
                         replayed.",
                        match last_in_memory {
                            Some(n) => format!(" (it last reported {n} in memory)"),
                            None => String::new(),
                        }
                    ),
                    serde_json::json!({"spill_dir": dir, "last_in_memory": last_in_memory}),
                ),
                SystemLoss::InterruptedWithoutTenant { intent, path } => (
                    "audit_interrupted_no_tenant",
                    format!(
                        "A governed call ({path}) was in flight when a Core Gateway process \
                         stopped, and no tenant is known for it, so it could not be recorded as \
                         an interrupted call."
                    ),
                    serde_json::json!({"intent": intent, "path": path}),
                ),
                SystemLoss::DamagedSpill { segment, bytes } => (
                    "audit_spill_damaged",
                    format!(
                        "{bytes} byte(s) of the audit spill were not a valid record (a write torn \
                         by a crash, or damage) and were skipped; the audit records in them are \
                         lost."
                    ),
                    serde_json::json!({"segment": segment, "bytes": bytes}),
                ),
            };
            let alert = crate::services::system_alerts::SystemAlertInput::internal_error(
                None,
                "audit_writer",
                Some(code.to_string()),
                message,
            )
            .with_title("Audit records lost")
            .with_context(context);
            if crate::services::system_alerts::raise(pool, alert)
                .await
                .is_err()
            {
                self.system
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(loss);
            }
        }
    }
}

/// Raises losses as they are recorded, retrying while the database is down,
/// and once more at shutdown.
async fn loss_reporter(
    pool: PgPool,
    shutdown: tokio_util::sync::CancellationToken,
    losses: Arc<LossLedger>,
) {
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => {
                losses.report(&pool).await;
                return;
            }
            _ = tokio::time::sleep(LOSS_REPORT_INTERVAL) => {}
        }
        losses.report(&pool).await;
    }
}

/// The stores one audit task works with.
struct Tiers {
    stats: Arc<WriterStats>,
    redis: Option<StoreConn>,
    wal: Option<Arc<AuditWal>>,
    custody: Arc<Custody>,
    losses: Arc<LossLedger>,
    shutdown: tokio_util::sync::CancellationToken,
    keys: Arc<crate::services::usage_spool::SpoolKeys>,
    /// The hand-off to the network sightings writer: every row that lands is
    /// sighted (`network_sightings::observe`), whichever path landed it.
    sightings: crate::services::network_sightings::Handoff,
    /// What a batch's rows are stamped with ([`flush_logs`]).
    classification: crate::services::source_network::Classification,
    /// The rows this replica holds not yet in Postgres.
    watermark: Arc<WatermarkTracker>,
    /// Where the watermark is published, when it is.
    publisher: Option<Arc<WatermarkPublisher>>,
    /// Each tenant's PII placeholder key comes from here (`store_bodies`).
    placeholder_keys: Option<crate::services::encryption::EncryptionService>,
    /// A run closed by a step's marker waits for its other accepted steps.
    run_barrier: Arc<crate::services::run_barrier::RunBarrier>,
    run_end_wait: std::time::Duration,
    /// The batches whose marked runs are being closed ([`MARKER_CLOSES`]).
    marker_closes: Arc<tokio::sync::Semaphore>,
}

/// How many batches' marked runs may wait for their steps at once.
const MARKER_CLOSES: usize = 256;

impl Tiers {
    /// This replica took custody of `rows`.
    fn accepted<'a>(&self, rows: impl IntoIterator<Item = &'a ProxyLogInsert>) {
        for r in rows {
            self.watermark.accepted_in_run(
                &r.id,
                r.timestamp.unix_millis(),
                r.root_task_id
                    .as_deref()
                    .map(|root| (r.tenant_id.as_str(), root)),
            );
        }
    }

    /// `rows` left this replica's custody: in Postgres, handed to the shared
    /// spool, or lost.
    fn released<'a>(&self, rows: impl IntoIterator<Item = &'a ProxyLogInsert>) {
        for r in rows {
            self.watermark.written(&r.id);
        }
    }

    /// Publish the watermark now (a pin taken, or released). `false` when it
    /// could not be.
    async fn publish_watermark(&self) -> bool {
        match &self.publisher {
            Some(p) => match p.publish().await {
                Ok(()) => true,
                Err(e) => {
                    tracing::warn!(error = %e, "audit watermark: cannot be published");
                    false
                }
            },
            None => true,
        }
    }

    /// Append to the spill, off the async threads.
    async fn spill(&self, kind: RecordKind, payload: Vec<u8>) -> Result<(), String> {
        let Some(wal) = self.wal.clone() else {
            return Err("no local spill configured".into());
        };
        tokio::task::spawn_blocking(move || wal.append(kind, &payload))
            .await
            .map_err(|e| format!("spill task: {e}"))?
            .map_err(|e| e.to_string())
    }

    /// Wait before trying the stores again; `false` when the writer is
    /// stopping (the caller makes its last attempt).
    async fn hold(&self, attempt: u32) -> bool {
        if self.shutdown.is_cancelled() {
            return false;
        }
        let wait = HOLD_RETRY_FIRST
            .saturating_mul(1 << attempt.min(5))
            .min(HOLD_RETRY_MAX);
        tokio::select! {
            _ = self.shutdown.cancelled() => false,
            _ = tokio::time::sleep(wait) => true,
        }
    }
}
// ---------------------------------------------------------------------------
// Consumers — one long-lived task per stream.
// ---------------------------------------------------------------------------

/// Block for the first item, then opportunistically drain whatever else is
/// already queued (up to `MAX_BATCH_ROWS`) without waiting. Under load this
/// naturally coalesces the rows that accumulated while the previous flush was
/// in flight; under light load it degrades to batches of one. Returns `false`
/// when the channel is closed and drained (shutdown).
/// Build one health alert per guardrail config that skipped a check.
///
/// Pure so the grouping and message shape are testable without a pool.
///
/// Grouped by config rather than per check: an operator needs to know "this
/// guardrail is not running", and three checks failing on one broken provider
/// is one problem, not three.
pub fn build_skipped_guardrail_alerts(
    tenant_id: Option<&str>,
    skipped: &serde_json::Value,
) -> Vec<crate::services::system_alerts::SystemAlertInput> {
    let Some(entries) = skipped.as_array() else {
        return Vec::new();
    };
    // config -> (checks it skipped in first-seen order, first reason seen).
    let mut by_config: Vec<(String, Vec<String>, String)> = Vec::new();
    for e in entries {
        let config = e
            .get("config")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");
        let check = e.get("check").and_then(|v| v.as_str()).unwrap_or("unknown");
        let reason = e
            .get("reason")
            .and_then(|v| v.as_str())
            .unwrap_or("detector error");
        match by_config.iter_mut().find(|(c, _, _)| c == config) {
            Some((_, checks, _)) => {
                // Same check failing twice in one call is still one skip.
                if !checks.iter().any(|c| c == check) {
                    checks.push(check.to_string());
                }
            }
            None => by_config.push((
                config.to_string(),
                vec![check.to_string()],
                reason.to_string(),
            )),
        }
    }

    by_config
        .into_iter()
        .map(|(config, checks, reason)| {
            crate::services::system_alerts::SystemAlertInput::resource_health_change(
                tenant_id.map(str::to_string),
                "guardrail",
                &config,
                Some(config.clone()),
                // "unhealthy" (High), not "degraded" (Medium): a check that
                // is not running is not a partially-working control, and
                // traffic is passing unchecked while it stays that way.
                "unhealthy",
                format!(
                    "Guardrail '{}' did not run {} ({}) on at least one call \u{2014} the \
                     check failed and this config is set to allow on failure. \
                     Traffic passed UNCHECKED. Cause: {}",
                    config,
                    if checks.len() == 1 { "check" } else { "checks" },
                    checks.join(", "),
                    reason,
                ),
            )
            .with_title("Guardrail not running (traffic passed unchecked)")
        })
        .collect()
}

async fn collect_batch<T>(rx: &mut mpsc::Receiver<T>, batch: &mut Vec<T>) -> bool {
    match rx.recv().await {
        Some(item) => batch.push(item),
        None => return false,
    }
    while batch.len() < MAX_BATCH_ROWS {
        match rx.try_recv() {
            Ok(item) => batch.push(item),
            Err(_) => break, // empty or disconnected — flush what we have
        }
    }
    true
}

/// [`collect_batch`] for an unbounded queue.
async fn collect_queued(
    rx: &mut mpsc::UnboundedReceiver<Pending>,
    batch: &mut Vec<Pending>,
) -> bool {
    match rx.recv().await {
        Some(item) => batch.push(item),
        None => return false,
    }
    while batch.len() < MAX_LOG_BATCH_ROWS {
        match rx.try_recv() {
            Ok(item) => batch.push(item),
            Err(_) => break,
        }
    }
    true
}

/// Land one batch of queued audit rows and give back the custody units the
/// fresh ones held. Returns once every row is durable (or, under `shed` or
/// at the last attempt of a shutdown, counted lost).
async fn flush_pending(pool: &PgPool, batch: &mut Vec<Pending>, tiers: &mut Tiers) {
    if batch.is_empty() {
        return;
    }
    let counted = batch.iter().filter(|p| p.counted).count();
    let (rows, intents): (Vec<ProxyLogInsert>, Vec<_>) =
        batch.drain(..).map(|p| (p.row, p.intent)).unzip();
    let mut rows = rows;
    // A loss during this flush leaves its calls' intents open: the next
    // process then checks which of them landed (none is counted done
    // that might not be).
    let lost_before = tiers.stats.audit_lost.load(Ordering::Relaxed);
    flush_logs(pool, &mut rows, tiers, false).await;
    let durable = tiers.stats.audit_lost.load(Ordering::Relaxed) == lost_before;
    for i in intents.into_iter().flatten() {
        i.row_settled(durable);
    }
    tiers.custody.release(counted);
}

async fn log_consumer(
    pool: PgPool,
    mut rx: mpsc::UnboundedReceiver<Pending>,
    queued: Arc<AtomicUsize>,
    mut tiers: Tiers,
) {
    let shutdown = tiers.shutdown.clone();
    let mut batch: Vec<Pending> = Vec::with_capacity(MAX_LOG_BATCH_ROWS);
    loop {
        tokio::select! {
            more = collect_queued(&mut rx, &mut batch) => {
                queued.fetch_sub(batch.len(), Ordering::AcqRel);
                flush_pending(&pool, &mut batch, &mut tiers).await;
                if !more {
                    break;
                }
            }
            // Shutdown: take everything still queued and
            // write it, rather than being aborted mid-flight with the channel
            // full. `try_recv` in a loop because the senders are still alive
            // (they live on `SharedState`), so the channel never closes on its
            // own and `recv()` would block forever here.
            _ = shutdown.cancelled() => {
                while let Ok(item) = rx.try_recv() {
                    queued.fetch_sub(1, Ordering::AcqRel);
                    batch.push(item);
                    if batch.len() >= MAX_LOG_BATCH_ROWS {
                        flush_pending(&pool, &mut batch, &mut tiers).await;
                    }
                }
                flush_pending(&pool, &mut batch, &mut tiers).await;
                break;
            }
        }
    }
    if !batch.is_empty() {
        flush_pending(&pool, &mut batch, &mut tiers).await;
    }
}

async fn metric_consumer(
    pool: PgPool,
    shutdown: tokio_util::sync::CancellationToken,
    mut rx: mpsc::Receiver<ProxyMetricInsert>,
    stats: Arc<WriterStats>,
) {
    let mut batch: Vec<ProxyMetricInsert> = Vec::with_capacity(MAX_BATCH_ROWS);
    loop {
        tokio::select! {
            more = collect_batch(&mut rx, &mut batch) => {
                flush_metrics(&pool, &mut batch, &stats).await;
                if !more {
                    break;
                }
            }
            // Shutdown: take everything still queued and
            // write it, rather than being aborted mid-flight with the channel
            // full. `try_recv` in a loop because the senders are still alive
            // (they live on `SharedState`), so the channel never closes on its
            // own and `recv()` would block forever here.
            _ = shutdown.cancelled() => {
                while let Ok(item) = rx.try_recv() {
                    batch.push(item);
                    if batch.len() >= MAX_BATCH_ROWS {
                        flush_metrics(&pool, &mut batch, &stats).await;
                    }
                }
                flush_metrics(&pool, &mut batch, &stats).await;
                break;
            }
        }
    }
    if !batch.is_empty() {
        flush_metrics(&pool, &mut batch, &stats).await;
    }
}

/// What the usage tasks share.
#[derive(Clone)]
struct UsageCtx {
    stats: Arc<WriterStats>,
    redis: Option<StoreConn>,
    keys: Arc<crate::services::usage_spool::SpoolKeys>,
    gate: Arc<crate::services::usage_spool::UsageLedgerGate>,
    losses: Arc<crate::services::usage_spool::UsageLosses>,
    dead_policy: crate::services::usage_spool::DeadLetterPolicy,
}

/// How long a usage task that holds rows waits before it tries again to
/// place them.
const USAGE_HOLD_RETRY: std::time::Duration = std::time::Duration::from_secs(1);

/// The holder names the usage ledger gate is told about.
const HOLDER_WRITER: &str = "usage_writer";
const HOLDER_OVERFLOW: &str = "usage_overflow";

/// Rows lost at a stop: counted, logged and raised per tenant.
fn lost_at_stop(ctx: &UsageCtx, rows: Vec<UsageLogInsert>) {
    let mut by_tenant: HashMap<String, u64> = HashMap::new();
    for r in rows {
        *by_tenant.entry(r.tenant_id).or_insert(0) += 1;
    }
    for (tenant, n) in by_tenant {
        ctx.stats.total_failed.fetch_add(n, Ordering::Relaxed);
        ctx.losses
            .lost(&tenant, n, crate::services::usage_spool::LOST_AT_STOP);
    }
}

async fn usage_consumer(
    pool: PgPool,
    shutdown: tokio_util::sync::CancellationToken,
    mut rx: mpsc::Receiver<UsageLogInsert>,
    mut ctx: UsageCtx,
) {
    let mut batch: Vec<UsageLogInsert> = Vec::with_capacity(MAX_BATCH_ROWS);
    // Rows neither the database nor the spool took: held, retried, and
    // nothing more is taken from the channel until they are placed (the
    // channel fills, then its overflow, while the gate refuses new calls).
    let mut held: Vec<UsageLogInsert> = Vec::new();
    loop {
        ctx.gate.report(HOLDER_WRITER, held.len());
        if !held.is_empty() {
            tokio::select! {
                _ = shutdown.cancelled() => break,
                _ = tokio::time::sleep(USAGE_HOLD_RETRY) => {}
            }
            let mut rows = std::mem::take(&mut held);
            held = flush_usage(&pool, &mut rows, &mut ctx).await;
            continue;
        }
        tokio::select! {
            more = collect_batch(&mut rx, &mut batch) => {
                held = flush_usage(&pool, &mut batch, &mut ctx).await;
                if !more {
                    break;
                }
            }
            // Shutdown: take everything still queued and
            // write it, rather than being aborted mid-flight with the channel
            // full. `try_recv` in a loop because the senders are still alive
            // (they live on `SharedState`), so the channel never closes on its
            // own and `recv()` would block forever here.
            _ = shutdown.cancelled() => break,
        }
    }
    while let Ok(item) = rx.try_recv() {
        batch.push(item);
        if batch.len() >= MAX_BATCH_ROWS {
            held.extend(flush_usage(&pool, &mut batch, &mut ctx).await);
        }
    }
    held.extend(flush_usage(&pool, &mut batch, &mut ctx).await);
    if !held.is_empty() {
        // One last try for what was held.
        let mut rows = std::mem::take(&mut held);
        held = flush_usage(&pool, &mut rows, &mut ctx).await;
    }
    lost_at_stop(&ctx, held);
    ctx.gate.report(HOLDER_WRITER, 0);
}

// ---------------------------------------------------------------------------
// Flush helpers — batch INSERT with per-row fallback on failure.
// ---------------------------------------------------------------------------

/// Persist `$batch` with one multi-row INSERT (`$insert`). On batch failure,
/// fall back to per-row inserts so a single poison row can't discard the whole
/// batch — then clear the batch. A macro (not a generic fn) because the per-row
/// fallback returns a future borrowing each row, which is awkward to express as
/// a closure bound. `$insert` must accept `(&PgPool, &[T])`.
macro_rules! flush_with_fallback {
    ($pool:expr, $batch:expr, $stats:expr, $insert:ident, $kind:literal) => {{
        let n = $batch.len() as u64;
        match $insert($pool, $batch).await {
            Ok(_) => {
                $stats.total_completed.fetch_add(n, Ordering::Relaxed);
            }
            Err(e) => {
                tracing::warn!(
                    "Background {} batch write failed ({} rows): {}; retrying per-row",
                    $kind,
                    n,
                    e
                );
                for row in $batch.iter() {
                    match $insert($pool, std::slice::from_ref(row)).await {
                        Ok(_) => {
                            $stats.total_completed.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(e2) => {
                            tracing::warn!("Background {} per-row write failed: {}", $kind, e2);
                            $stats.total_failed.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            }
        }
        $batch.clear();
    }};
}

/// Prepare, stamp and land a batch of unstamped rows. With `replayed`
/// (rows back from the spool or the spill) the rows already in `proxy_logs`
/// are skipped first: a write that committed before its acknowledgement was
/// lost must not be written, and stamped, twice. `false` only when that
/// check could not be made (the database is not answering): nothing was
/// stamped, and the caller keeps the rows where they are.
async fn flush_logs(
    pool: &PgPool,
    batch: &mut Vec<ProxyLogInsert>,
    tiers: &mut Tiers,
    replayed: bool,
) -> bool {
    if replayed {
        match already_landed(pool, batch).await {
            Ok(present) => {
                tiers.released(batch.iter().filter(|l| present.contains(&l.id)));
                batch.retain(|l| !present.contains(&l.id));
            }
            Err(e) => {
                tracing::warn!(error = %e, rows = batch.len(), "audit replay: cannot check proxy_logs; retrying later");
                return false;
            }
        }
    }
    if batch.is_empty() {
        return true;
    }

    // The client's network facts, from one snapshot of the classification
    // for the whole batch: every row of it is classified alike, and a
    // reload between two batches is seen by the next. A row already stamped
    // (it never is here: rows reach this function unstamped) keeps its
    // facts. Outside the chain, so the order against `stamp_batch` is free;
    // before anything lands or is spooled stamped, so every path (the
    // batch, the per-row retry, the stamped spool, the replay of the raw
    // spool) carries them.
    {
        let snapshot = tiers.classification.snapshot();
        for log in batch.iter_mut() {
            snapshot.stamp(log);
        }
    }

    // Compliance tag stamp. Done here so we don't have to
    // thread ComplianceContext through every audit-row build site.
    //
    // The per-flush memo that used to sit here is gone:
    // `load_for_audit` now owns a process-wide `(tenant, RG)` cache with the
    // same 60 s TTL as its neighbour `load_body_policy` below. A memo
    // rebuilt for every batch meant a busy writer re-queried the same
    // handful of pairs thousands of times an hour inside the single-threaded
    // task the batching design exists to keep fast.
    for log in batch.iter_mut() {
        if log.compliance_tags.is_some() {
            continue;
        }
        let entry = match crate::services::compliance::load_for_audit(
            pool,
            &log.tenant_id,
            log.resource_group_id.as_deref(),
        )
        .await
        {
            Ok(e) => e,
            Err(e) => {
                // The row is audit data and is written anyway, untagged; the
                // gap is logged and counted per row, and the lookup is
                // retried for the next row rather than cached.
                tracing::error!(proxy_log_id = %log.id, error = %e, "compliance profile unreadable; row written without compliance tags");
                metrics::counter!("brutor_compliance_tag_gap_total").increment(1);
                continue;
            }
        };
        if let Some((profile, rg_fields)) = entry {
            let tags =
                crate::services::compliance::derive_tags_from_log_state(&profile, &rg_fields, log);
            crate::services::proxy_logger::apply_compliance_tags(log, tags);
        }
    }

    // Snapshot any explicit run-end markers before the
    // flush macro clears the batch. Collected here, acted on below: the whole
    // point of carrying the marker on the row is that the run is only closed
    // once that row is durably in `proxy_logs`, so the aggregate sees the step
    // that ended it.
    let ended: Vec<(String, String, String)> = batch
        .iter()
        .filter_map(|log| {
            let state = log.run_end_state.as_deref()?;
            let root = log.root_task_id.as_deref()?;
            Some((log.tenant_id.clone(), root.to_string(), state.to_string()))
        })
        .collect();

    // Seal content digests over the bodies as captured, before any
    // retention mode truncates, redacts or drops them. They are inside the
    // row hash stamped below, so what retention does to the preview cannot
    // touch what the row proves about the content.
    for log in batch.iter_mut() {
        crate::services::data_retention::seal_content_digests(log);
    }
    resolve_deciding_models(pool, batch).await;

    // Resolve evidence options and, for systems that salt
    // their digests, digest the bodies now: `store_bodies` below may
    // truncate or drop them, and the salted digest must commit to the same
    // captured value the content digests above do.
    let evidence = crate::services::evidence::writer::prepare(pool, batch).await;

    // Apply each tenant's body policy (`store_bodies`, and whether rows of
    // skill traffic keep the skill's content at all) before anything is
    // written.
    // One lookup per distinct tenant per flush; bodies are outside the hash
    // chain so this can run before stamping without affecting it.
    {
        let mut modes: HashMap<String, crate::services::data_retention::BodyPolicy> =
            HashMap::new();
        let mut keys: HashMap<String, Option<crate::services::guardrails::pii::PlaceholderKey>> =
            HashMap::new();
        for log in batch.iter_mut() {
            let mode = match modes.get(&log.tenant_id) {
                Some(m) => *m,
                None => {
                    let m = crate::services::data_retention::load_body_policy(pool, &log.tenant_id)
                        .await;
                    modes.insert(log.tenant_id.clone(), m);
                    m
                }
            };
            let key = keys
                .entry(log.tenant_id.clone())
                .or_insert_with(|| {
                    crate::services::data_retention::placeholder_key(
                        tiers.placeholder_keys.as_ref(),
                        &log.tenant_id,
                    )
                })
                .clone();
            crate::services::data_retention::apply_body_policy(log, mode, key.as_ref());
            // What the stored bodies cite: the key versions of the
            // placeholders they keep (a version is not retired while a
            // row cites it).
            log.pii_placeholder_kids = crate::services::data_retention::cited_placeholder_kids(log);
        }
    }

    // Hash-chain the batch immediately before it is written. Stamping
    // here rather than at build time means a row shed under backpressure never
    // consumes a sequence number, so shedding cannot manufacture a gap that
    // reads as a deletion.
    let range = crate::services::audit_chain::stamp_batch(batch);

    // Mint the sealed action records now that every row carries
    // its row hash, and stamp `record_id` onto the rows before they are
    // inserted. Best-effort per tenant; a row that lands without a record
    // is the visible capture gap the compliance resolvers report.
    crate::services::evidence::writer::mint_and_store(pool, batch, Some(evidence)).await;

    land_logs(
        pool,
        std::mem::take(batch),
        range,
        ended,
        tiers,
        Origin::Fresh,
    )
    .await
}

/// The ids of `rows` that are already in `proxy_logs`.
async fn already_landed(
    pool: &PgPool,
    rows: &[ProxyLogInsert],
) -> Result<HashSet<String>, sqlx::Error> {
    if rows.is_empty() {
        return Ok(HashSet::new());
    }
    let ids: Vec<&str> = rows.iter().map(|l| l.id.as_str()).collect();
    let found: Vec<(String,)> = sqlx::query_as("SELECT id FROM proxy_logs WHERE id = ANY($1)")
        .bind(&ids)
        .fetch_all(pool)
        .await?;
    Ok(found.into_iter().map(|(id,)| id).collect())
}

/// Stamp each action row with the model that decided it.
///
/// "Which model chose to call this tool" is the first question an incident
/// review asks of a tool-call row, and the answer lives on a *sibling* row:
/// the LLM call whose completion carried the tool call. Resolved here so it
/// is on the row an exporter reads rather than in a join they would have to
/// know to write. Rows in this batch are consulted first (same run, same
/// turn preferred, latest not after the action); the ledger answers for runs
/// whose model call was flushed earlier. Derived, not witnessed, and
/// best-effort: a lookup failure leaves the column empty rather than holding
/// the flush. Runs BEFORE `stamp_batch`, so the value is inside the row hash
/// from format v3 — the sibling it came from may be on another
/// writer's chain or already pruned, so the row itself has to prove it.
async fn resolve_deciding_models(pool: &PgPool, batch: &mut [ProxyLogInsert]) {
    let llm_rows: Vec<(String, Option<String>, brutor_time::UtcDateTime, String)> = batch
        .iter()
        .filter(|l| l.proxy_type == "llm")
        .filter_map(|l| {
            Some((
                l.root_task_id.clone()?,
                l.turn_id.clone(),
                l.timestamp,
                l.llm_model_used.clone()?,
            ))
        })
        .collect();

    let mut need: Vec<(String, String)> = Vec::new();
    for log in batch.iter_mut() {
        if log.proxy_type == "llm" || log.deciding_model.is_some() {
            continue;
        }
        let Some(root) = log.root_task_id.clone() else {
            continue;
        };
        // A candidate must not post-date the action it decided.
        //
        // `ts <= log.timestamp` used to be one term of the sort key rather
        // than a filter, so when EVERY llm row for the run came after the
        // action (a batch flushed out of order, a tool call recorded before
        // the completion that carried it) `max_by_key` still returned one:
        // the latest of them. The column then named a model call that had not
        // happened yet as the thing that decided the action. For a field an
        // incident review reads as causal, a confident wrong answer is worse
        // than an empty one.
        let best = llm_rows
            .iter()
            .filter(|(r, _, ts, _)| *r == root && *ts <= log.timestamp)
            .max_by_key(|(_, turn, ts, _)| (turn.is_some() && *turn == log.turn_id, *ts))
            .map(|(_, _, _, m)| m.clone());
        match best {
            Some(m) => log.deciding_model = Some(m),
            None => need.push((log.tenant_id.clone(), root)),
        }
    }
    if need.is_empty() {
        return;
    }
    need.sort();
    need.dedup();
    let tenants: Vec<String> = need.iter().map(|(t, _)| t.clone()).collect();
    let roots: Vec<String> = need.iter().map(|(_, r)| r.clone()).collect();
    // The ledger path needs the same "not after the action" rule,
    // and it cannot be expressed as one row per run: two actions in the same
    // run at different times have different answers. So fetch the CANDIDATES
    // bounded by the latest action that needs one, and choose per row below.
    // `LEDGER_CANDIDATE_LIMIT` bounds a pathological run rather than the
    // common case (a handful of model calls per run); ordering by timestamp
    // DESC means the rows dropped by the cap are the oldest, which are the
    // least likely to be the answer for any action in this batch.
    let latest_needed = batch
        .iter()
        .filter(|l| l.proxy_type != "llm" && l.deciding_model.is_none())
        .map(|l| l.timestamp)
        .max();
    let Some(latest_needed) = latest_needed else {
        return;
    };
    const LEDGER_CANDIDATE_LIMIT: i64 = 2_000;
    let found: Vec<(String, String, brutor_time::UtcDateTime, String)> = match sqlx::query_as(
        "SELECT tenant_id, root_task_id, timestamp, llm_model_used \
             FROM proxy_logs \
             WHERE tenant_id = ANY($1) AND root_task_id = ANY($2) \
               AND proxy_type = 'llm' AND llm_model_used IS NOT NULL \
               AND timestamp <= $3 \
             ORDER BY timestamp DESC \
             LIMIT $4",
    )
    .bind(&tenants)
    .bind(&roots)
    .bind(latest_needed)
    .bind(LEDGER_CANDIDATE_LIMIT)
    .fetch_all(pool)
    .await
    {
        Ok(rows) => rows,
        Err(e) => {
            tracing::warn!(error = %e, "deciding_model lookup failed — leaving column empty");
            return;
        }
    };
    if found.is_empty() {
        return;
    }
    for log in batch.iter_mut() {
        if log.proxy_type == "llm" || log.deciding_model.is_some() {
            continue;
        }
        let Some(root) = log.root_task_id.as_ref() else {
            continue;
        };
        let best = found
            .iter()
            .filter(|(t, r, ts, _)| t == &log.tenant_id && r == root && *ts <= log.timestamp)
            .max_by_key(|(_, _, ts, _)| *ts)
            .map(|(_, _, _, m)| m.clone());
        if let Some(m) = best {
            log.deciding_model = Some(m);
        }
    }
}

/// A stamped audit batch waiting in the spool: its rows as they were
/// to be inserted (chain sequence, row hash, digests, retention applied, any
/// stored `record_id`), the chain range a checkpoint will attest to, and the
/// run-end markers to act on once the rows land.
#[derive(serde::Serialize, serde::Deserialize)]
struct StampedBatch {
    range: Option<crate::services::audit_chain::ChainRange>,
    ended: Vec<(String, String, String)>,
    rows: Vec<ProxyLogInsert>,
}

/// Where a stamped batch comes from, which decides how it is landed.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Origin {
    /// Stamped just now by this writer.
    Fresh,
    /// Back from the Redis spool: its rows may already be in `proxy_logs`.
    Replayed,
    /// A record of the local spill: its rows may already be in
    /// `proxy_logs`, and it stays in the spill (`false` is returned) unless
    /// Postgres takes it.
    Spilled,
}

/// Land a stamped batch: insert it, dead-letter and declare any row the
/// database refused, checkpoint the range, then close the runs whose end
/// marker landed. Shared by the live flush and the replays.
///
/// When the database is not taking writes, the batch goes whole to the
/// Redis spool, else to the local spill: no declaration, no checkpoint,
/// nothing finalized; the replay lands it later with its original sequence
/// numbers, so the chain closes intact. When neither takes it, under
/// `fail_closed` the batch is held and the stores retried (no governed call
/// is admitted meanwhile); under `shed`, or at the last attempt of a
/// shutdown, it is counted lost and its sequences declared, so the chain
/// verifier reports the gap.
///
/// `false` only for a spilled batch Postgres did not take (it stays where
/// it is).
async fn land_logs(
    pool: &PgPool,
    mut rows: Vec<ProxyLogInsert>,
    mut range: Option<crate::services::audit_chain::ChainRange>,
    mut ended: Vec<(String, String, String)>,
    tiers: &mut Tiers,
    origin: Origin,
) -> bool {
    if rows.is_empty() {
        return true;
    }
    if origin != Origin::Fresh {
        match already_landed(pool, &rows).await {
            Ok(present) if !present.is_empty() => {
                tiers.released(rows.iter().filter(|l| present.contains(&l.id)));
                rows.retain(|l| !present.contains(&l.id));
                tracing::info!(
                    skipped = present.len(),
                    "audit replay: rows already in proxy_logs skipped"
                );
                if rows.is_empty() {
                    // Landed before; the checkpoint and the run ends went
                    // with it.
                    return true;
                }
            }
            Ok(_) => {}
            Err(e) if origin == Origin::Spilled => {
                tracing::warn!(error = %e, "audit replay: cannot check proxy_logs; retrying later");
                return false;
            }
            // From the spool, the batch is in memory now: the cascade below
            // keeps it.
            Err(_) => {}
        }
    }
    let mut attempt: u32 = 0;
    // Set when the writer is stopping: one more try of every store, then the
    // batch is counted lost.
    let mut last_try = false;
    loop {
        let err = match insert_logs(pool, &rows).await {
            Ok(_) => {
                tiers
                    .stats
                    .total_completed
                    .fetch_add(rows.len() as u64, Ordering::Relaxed);
                tiers.custody.set_failing(false);
                tiers.released(&rows);
                // Sighted only once landed: a row the database refused was
                // never a call on the record, and a parked batch is sighted
                // when it is replayed.
                crate::services::network_sightings::observe(pool, &tiers.sightings, &rows).await;
                break;
            }
            Err(e) => e,
        };
        if not_taking_writes(&err) {
            if origin == Origin::Spilled {
                return false;
            }
            let n = rows.len();
            let item = StampedBatch { range, ended, rows };
            match park_stamped(&item, tiers).await {
                Ok(parked) => {
                    if parked == Parked::Spool {
                        // On the shared spool: the day close reads it there.
                        tiers.released(&item.rows);
                    }
                    tracing::warn!(rows = n, error = %err, "proxy_logs batch not written; spooled with its chain range");
                    tiers.custody.set_failing(false);
                    return true;
                }
                Err(why) => {
                    let StampedBatch {
                        range: r,
                        ended: e,
                        rows: back,
                    } = item;
                    let shed = tiers.custody.policy() == LossPolicy::Shed;
                    if shed || last_try {
                        let reason = if tiers.custody.policy() == LossPolicy::Shed {
                            LossReason::ShedNoStore
                        } else {
                            LossReason::Shutdown
                        };
                        lose_stamped(pool, &back, r.as_ref(), reason, tiers).await;
                        return true;
                    }
                    if attempt == 0 {
                        tracing::error!(rows = n, error = %err, spool = %why, "proxy_logs batch: no store takes it; holding it and retrying");
                    }
                    tiers.custody.set_failing(true);
                    if !tiers.hold(attempt).await {
                        last_try = true;
                    }
                    attempt += 1;
                    range = r;
                    ended = e;
                    rows = back;
                    continue;
                }
            }
        }
        // The database refused the batch: find the rows it refuses.
        tracing::warn!(rows = rows.len(), error = %err, "proxy_logs batch refused; retrying per row");
        let mut refused: Vec<ProxyLogInsert> = Vec::new();
        let mut retry: Vec<ProxyLogInsert> = Vec::new();
        let mut landed: Vec<ProxyLogInsert> = Vec::new();
        for row in rows.drain(..) {
            if !retry.is_empty() {
                retry.push(row);
                continue;
            }
            match insert_logs(pool, std::slice::from_ref(&row)).await {
                Ok(_) => {
                    tiers.stats.total_completed.fetch_add(1, Ordering::Relaxed);
                    tiers.released(std::slice::from_ref(&row));
                    landed.push(row);
                }
                Err(e) if not_taking_writes(&e) => retry.push(row),
                Err(e) => {
                    tracing::error!(error = %e, proxy_log_id = %row.id, "proxy_logs row refused by the database");
                    tiers.stats.total_failed.fetch_add(1, Ordering::Relaxed);
                    refused.push(row);
                }
            }
        }
        crate::services::network_sightings::observe(pool, &tiers.sightings, &landed).await;
        drop(landed);
        if !refused.is_empty() {
            dead_letter(pool, &refused, range.as_ref(), tiers).await;
            // Never to be in Postgres: they do not hold the watermark.
            tiers.released(&refused);
        }
        if retry.is_empty() {
            break;
        }
        // The database stopped taking writes part-way: the rest goes the
        // way of a batch it could not take.
        rows = retry;
        if origin == Origin::Spilled {
            // The record stays in the spill; the rows that did land are
            // skipped when it is replayed again.
            return false;
        }
    }

    // Checkpoint after the rows land. If the INSERT failed, the rows are not
    // there to attest to; signing first would leave a checkpoint claiming
    // evidence that does not exist, which is worse than no checkpoint.
    if let Some(range) = range {
        write_checkpoint(pool, range).await;
    }

    if !ended.is_empty() {
        finalize_marked_runs(pool, ended, tiers).await;
    }
    true
}

/// Whether an INSERT failed because the database is not taking writes right
/// now (the connection, the pool), so the rows wait for it, rather than
/// because of the statement or the rows, which waiting does not change: those
/// go row by row, and a row the database still refuses is dead-lettered. A
/// deterministic failure taken for an outage would hold its rows (and, under
/// fail_closed, every governed call) for ever.
fn not_taking_writes(e: &sqlx::Error) -> bool {
    matches!(
        e,
        sqlx::Error::Io(_)
            | sqlx::Error::Tls(_)
            | sqlx::Error::PoolTimedOut
            | sqlx::Error::PoolClosed
            | sqlx::Error::WorkerCrashed
    )
}

/// Where a parked batch went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Parked {
    /// The shared Redis spool: any replica may land it.
    Spool,
    /// This replica's spill: this replica lands it.
    Spill,
}

/// Put a stamped batch where a replay will find it: the Redis spool, else
/// the local spill.
async fn park_stamped(item: &StampedBatch, tiers: &mut Tiers) -> Result<Parked, String> {
    let n = item.rows.len() as u64;
    let mut why = String::from("no Redis spool");
    if let Some(r) = tiers.redis.as_mut() {
        match crate::services::usage_spool::push(
            r,
            &tiers.keys.audit_stamped,
            std::slice::from_ref(item),
            tiers.keys.max_items,
        )
        .await
        {
            Ok(()) => {
                tiers.stats.audit_spooled.fetch_add(n, Ordering::Relaxed);
                return Ok(Parked::Spool);
            }
            Err(e) => why = e.to_string(),
        }
    }
    let payload = serde_json::to_vec(item).map_err(|e| format!("encode stamped batch: {e}"))?;
    match tiers.spill(RecordKind::Stamped, payload).await {
        Ok(()) => {
            tiers.stats.audit_spilled.fetch_add(n, Ordering::Relaxed);
            Ok(Parked::Spill)
        }
        Err(e) => Err(format!("{why}; {e}")),
    }
}

/// Count a stamped batch lost, and declare its sequences so the chain
/// verifier reports the hole for what it is (best effort: the database is
/// probably the reason it is lost).
async fn lose_stamped(
    pool: &PgPool,
    rows: &[ProxyLogInsert],
    range: Option<&crate::services::audit_chain::ChainRange>,
    reason: LossReason,
    tiers: &Tiers,
) {
    tiers
        .stats
        .audit_lost
        .fetch_add(rows.len() as u64, Ordering::Relaxed);
    let mut by_tenant: HashMap<&str, u64> = HashMap::new();
    for r in rows {
        *by_tenant.entry(r.tenant_id.as_str()).or_insert(0) += 1;
    }
    for (tenant, n) in by_tenant {
        tiers.losses.lost(tenant, n, reason);
    }
    // Lost, and reported as such: they do not hold the watermark.
    tiers.released(rows);
    if let Some(range) = range {
        declare_unwritten(pool, range, rows, reason.as_str()).await;
    }
}

/// Keep rows the database refused on a dead list (Redis, else the spill) for
/// an operator, and declare their sequences `write_failed`, so the chain
/// reads a declared gap and never an undeclared deletion.
async fn dead_letter(
    pool: &PgPool,
    rows: &[ProxyLogInsert],
    range: Option<&crate::services::audit_chain::ChainRange>,
    tiers: &mut Tiers,
) {
    let n = rows.len() as u64;
    let mut kept = false;
    if let Some(r) = tiers.redis.as_mut() {
        kept = crate::services::usage_spool::push(
            r,
            &tiers.keys.audit_dead,
            rows,
            tiers.keys.max_items,
        )
        .await
        .is_ok();
    }
    if !kept && let Ok(payload) = serde_json::to_vec(rows) {
        kept = tiers.spill(RecordKind::Dead, payload).await.is_ok();
    }
    if kept {
        tiers
            .stats
            .audit_dead_lettered
            .fetch_add(n, Ordering::Relaxed);
    } else {
        tiers.stats.audit_lost.fetch_add(n, Ordering::Relaxed);
        for r in rows {
            tiers.losses.lost(&r.tenant_id, 1, LossReason::Refused);
        }
    }
    if let Some(range) = range {
        declare_unwritten(pool, range, rows, "write_failed").await;
    }
}

/// Declare the sequence numbers this flush burned without writing.
///
/// `reason` is `write_failed` for rows the database refused (kept on the
/// dead list) and the loss reason for rows that were lost. Either way the
/// verifier reports the hole as a gap the writer declared (`unwritten`), never
/// as a retention prune and never as an undeclared deletion. Best-effort: the
/// write that failed may have failed because the database is unreachable, so
/// this one may fail too, and the hole then reads as an undeclared gap.
async fn declare_unwritten(
    pool: &PgPool,
    range: &crate::services::audit_chain::ChainRange,
    unwritten: &[ProxyLogInsert],
    reason: &str,
) {
    let stamped: Vec<(i64, String, String)> = unwritten
        .iter()
        .filter_map(|l| Some((l.chain_seq?, l.row_hash.clone()?, l.tenant_id.clone())))
        .collect();
    let mut missing: Vec<&(i64, String, String)> = stamped.iter().collect();
    if missing.is_empty() {
        return;
    }
    missing.sort_by_key(|(seq, _, _)| *seq);

    // Contiguous runs, each carrying the hash of its last row so a survivor
    // can be checked against the declared tail exactly as with a retention
    // prune.
    use brutor_verify::audit::{PruneRecord, PrunedRun, WRITER_ACTOR};
    let mut runs: Vec<PrunedRun> = Vec::new();
    for (seq, hash, _) in missing.iter() {
        match runs.last_mut() {
            Some(run) if *seq == run.to + 1 => {
                run.to = *seq;
                run.tail_hash = hash.clone();
            }
            _ => runs.push(PrunedRun {
                from: *seq,
                to: *seq,
                tail_hash: hash.clone(),
            }),
        }
    }
    let tenant = missing[0].2.clone();
    let row_count = missing.len() as i32;
    let record = PruneRecord {
        id: format!("prune-{}", ulid::Ulid::new()),
        chain_id: range.chain_id.clone(),
        tenant_id: Some(tenant),
        seq_min: missing.first().map(|m| m.0).unwrap_or(0),
        seq_max: missing.last().map(|m| m.0).unwrap_or(0),
        row_count: i64::from(row_count),
        runs,
        reason: reason.to_owned(),
        actor: WRITER_ACTOR.to_owned(),
        pruned_at: crate::services::audit_chain::seal_time(brutor_time::UtcDateTime::now()),
    };
    // Sealed like every prune record: an unsealed declaration declares
    // nothing, so the hole would read as undeclared. No key: unsealed, and
    // the health report already says the chain is unsigned.
    let seal = match crate::services::audit_chain::seal_prune(&record).await {
        Ok(seal) => Some(seal),
        Err(crate::services::audit_chain::SignError::NotConfigured) => None,
        Err(e) => {
            tracing::error!(error = %e, chain_id = %range.chain_id, "could not seal the declaration of unwritten audit rows; it is stored unsealed and reads as an undeclared gap");
            None
        }
    };
    let res = crate::services::audit_chain::insert_prune(pool, &record, seal.as_ref()).await;
    match res {
        Ok(_) => tracing::warn!(
            chain_id = %range.chain_id,
            rows = row_count,
            reason,
            "declared {row_count} unwritten audit row(s): the chain reports them as a gap the writer declared, not an undeclared deletion"
        ),
        Err(e) => tracing::error!(
            error = %e,
            chain_id = %range.chain_id,
            "could not declare unwritten audit rows; the chain will report an undeclared gap"
        ),
    }
}

/// The critical Inbox item of a chain nothing signs.
pub fn unsigned_chain_alert(detail: &str) -> crate::services::system_alerts::SystemAlertInput {
    crate::services::system_alerts::SystemAlertInput::internal_error(
        None,
        "audit_writer",
        Some("audit_chain_unsigned".to_string()),
        detail.to_string(),
    )
    .with_title("Audit chain unsigned")
}

/// Persist one signed checkpoint over a flushed range.
///
/// Off the request path: the rows have landed. A failure costs attestation
/// for one batch; the row hashes still chain, the next checkpoint covers
/// the chain's later rows, and the failure is counted
/// (`brutor_audit_checkpoint_failures_total`) and logged. No key configured:
/// nothing is signed, and the health report says the chain is unsigned.
async fn write_checkpoint(pool: &PgPool, range: crate::services::audit_chain::ChainRange) {
    use crate::services::audit_chain::{SignError, sign_range};
    let cp = match sign_range(&range).await {
        Ok(cp) => cp,
        Err(SignError::NotConfigured) => {
            // Once per process: the Inbox item is deduplicated, and the
            // health report carries the same critical on every read.
            static RAISED: std::sync::atomic::AtomicBool =
                std::sync::atomic::AtomicBool::new(false);
            if !RAISED.swap(true, Ordering::Relaxed) {
                crate::services::system_alerts::spawn_raise(
                    pool.clone(),
                    unsigned_chain_alert(crate::services::audit_chain::signing_status().detail),
                );
            }
            return;
        }
        Err(e) => {
            metrics::counter!("brutor_audit_checkpoint_failures_total", "stage" => "sign")
                .increment(1);
            tracing::error!(
                error = %e,
                chain_id = %range.chain_id,
                seq_start = range.seq_start,
                seq_end = range.seq_end,
                "audit checkpoint not signed; rows remain hash-chained but unattested",
            );
            crate::services::system_alerts::spawn_raise(
                pool.clone(),
                crate::services::system_alerts::SystemAlertInput::internal_error(
                    None,
                    "audit_writer",
                    Some("audit_checkpoint_unsigned".to_string()),
                    format!(
                        "The audit key did not sign the checkpoint over rows {}..{} of chain \
                         {}: {e}. Those rows are hash-chained and unattested until a later \
                         checkpoint covers them.",
                        range.seq_start, range.seq_end, range.chain_id
                    ),
                )
                .with_title("Audit checkpoint not signed"),
            );
            return;
        }
    };
    let res = sqlx::query(
        "INSERT INTO audit_chain_checkpoints \
         (id, chain_id, seq_start, seq_end, head_hash, signature, public_key) \
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(format!("ckpt-{}", ulid::Ulid::new()))
    .bind(&cp.range.chain_id)
    .bind(cp.range.seq_start)
    .bind(cp.range.seq_end)
    .bind(&cp.range.head_hash)
    .bind(&cp.signature)
    .bind(&cp.public_key)
    .execute(pool)
    .await;

    if let Err(e) = res {
        metrics::counter!("brutor_audit_checkpoint_failures_total", "stage" => "write")
            .increment(1);
        tracing::warn!(
            error = %e,
            chain_id = %cp.range.chain_id,
            seq_start = cp.range.seq_start,
            seq_end = cp.range.seq_end,
            "audit checkpoint write failed; rows remain hash-chained but unattested",
        );
    }
}

/// Close the runs whose final step carried an `X-Brutor-Run-End` marker.
///
/// Runs **after** the batch INSERT has committed, so `aggregate_run` counts
/// the step that asked for the close. Doing it before would produce a rollup
/// missing its own last step, which the late row would then reopen — a
/// `reopened_count` bump on every well-behaved client, i.e. a data-quality
/// signal fired by correct behaviour.
///
/// The module removed per-write `tokio::spawn` because it let tasks pile up
/// without bound under a slow database. The marked runs of a batch are closed
/// in one task, and at most [`MARKER_CLOSES`] such tasks wait at once: past
/// that the batch's runs are closed inline, without the wait below (a step
/// landing later reopens its run). The cost is bounded by the *run
/// completion* rate, not the step rate.
///
/// Failures are WARN, not ERROR: the idle sweeper is the backstop and will
/// close the run on a later tick, still as `explicit`, because it reads the
/// same marker off the same row.
///
/// No outcome is passed: the one the client reported is on the
/// same durable row (`proxy_logs.outcome_id`) the aggregate reads, so this
/// path and the sweeper backstop judge the run on exactly the same fact.
///
/// The marked row is in Postgres, but other steps of the run accepted before
/// it may not be (another batch, another replica, the spool): each run first
/// waits for them (`services::run_barrier`), in a task of its own so that the
/// writer is never held, and a wait that runs out closes the run with what
/// is written (a step landing later reopens it, as any late step does).
async fn finalize_marked_runs(pool: &PgPool, ended: Vec<(String, String, String)>, tiers: &Tiers) {
    let pool = pool.clone();
    let Ok(slot) = tiers.marker_closes.clone().try_acquire_owned() else {
        tracing::warn!(
            runs = ended.len(),
            "run-end marker: too many runs waiting for their steps; closing with what is written"
        );
        finalize_marked_runs_after_barrier(&pool, ended, |_, _| async { Ok(()) }).await;
        return;
    };
    let barrier = tiers.run_barrier.clone();
    let tracker = tiers.watermark.clone();
    let redis = tiers.redis.clone();
    let keys = tiers.keys.clone();
    let wait = tiers.run_end_wait;
    tokio::spawn(async move {
        finalize_marked_runs_after_barrier(&pool, ended, |tenant, root| {
            let (barrier, tracker, redis, keys) = (&barrier, &tracker, &redis, &keys);
            async move {
                crate::services::run_barrier::await_run_steps(
                    barrier,
                    tracker,
                    redis.as_ref(),
                    keys,
                    &tenant,
                    &root,
                    wait,
                )
                .await
            }
        })
        .await;
        drop(slot);
    });
}

async fn finalize_marked_runs_after_barrier<F, Fut>(
    pool: &PgPool,
    ended: Vec<(String, String, String)>,
    barrier: F,
) where
    F: Fn(String, String) -> Fut,
    Fut: std::future::Future<Output = Result<(), crate::services::run_barrier::NotWritten>>,
{
    // One batch can carry several steps of the same run (a retry, or a client
    // that set the header more than once). Closing it once is enough, and
    // repeating it would bump `reopened_count` for no reason.
    let mut seen: HashSet<(String, String)> = HashSet::new();

    for (tenant_id, root_task_id, state) in ended {
        if !seen.insert((tenant_id.clone(), root_task_id.clone())) {
            continue;
        }
        if let Err(why) = barrier(tenant_id.clone(), root_task_id.clone()).await {
            tracing::warn!(
                %root_task_id,
                reason = %why,
                "run-end marker: steps of the run are not all written; closing with what is"
            );
        }
        match crate::services::run_ledger::finalize_run(
            pool,
            &tenant_id,
            &root_task_id,
            crate::services::run_ledger::finalized_by::EXPLICIT,
            Some(&state),
            None,
        )
        .await
        {
            Ok(Some(run)) => tracing::debug!(
                run_id = %run.run_id,
                root_task_id = %run.root_task_id,
                terminal_state = %run.terminal_state,
                reopened = run.reopened,
                "run finalized by client run-end marker"
            ),
            // The marked row is in `proxy_logs` — we just wrote it — so an
            // empty aggregate means the run was filtered out (e.g. already
            // fragmented past MAX_REOPENS_BEFORE_FRAGMENTED). Not an error,
            // but worth a line, since a client asked for something that did
            // not happen.
            Ok(None) => tracing::debug!(
                %root_task_id,
                "run-end marker matched no aggregable run"
            ),
            Err(e) => tracing::warn!(
                error = %e,
                %root_task_id,
                "run-end finalization failed; idle sweep will retry"
            ),
        }
    }
}

async fn flush_metrics(pool: &PgPool, batch: &mut Vec<ProxyMetricInsert>, stats: &WriterStats) {
    if batch.is_empty() {
        return;
    }
    flush_with_fallback!(pool, batch, stats, insert_metrics, "proxy_metric");
}

/// Write a usage batch. Unlike the observability streams, a usage row that
/// cannot be written is not dropped:
/// * the database is not taking writes (connection, pool, timeout): the
///   whole batch is spooled at once, without a per-row retry against a
///   database that is down;
/// * the database refused the batch: per-row inserts isolate the bad row,
///   which is dead-lettered (a transient failure mid-way spools the rest).
///
/// Answers the rows it could place nowhere: the database did not take them
/// and the spool (or the dead list) is full or Redis did not answer. The
/// caller holds them and tries again.
///
/// Without Redis (tests, a misconfigured dev box) a row that cannot be
/// written is counted as failed and logged, as before.
async fn flush_usage(
    pool: &PgPool,
    batch: &mut Vec<UsageLogInsert>,
    ctx: &mut UsageCtx,
) -> Vec<UsageLogInsert> {
    if batch.is_empty() {
        return Vec::new();
    }
    let n = batch.len() as u64;
    let err = match insert_usage(pool, batch).await {
        Ok(_) => {
            ctx.stats.total_completed.fetch_add(n, Ordering::Relaxed);
            batch.clear();
            return Vec::new();
        }
        Err(e) => e,
    };
    if crate::services::usage_spool::is_transient(&err) {
        tracing::warn!(rows = n, error = %err, "usage_logs batch not written; spooling");
        return spool_usage(ctx, std::mem::take(batch)).await;
    }
    tracing::warn!(rows = n, error = %err, "usage_logs batch refused; retrying per row");
    let rows = std::mem::take(batch);
    let mut retry_later = Vec::new();
    let mut dead = Vec::new();
    for row in rows {
        match insert_usage(pool, std::slice::from_ref(&row)).await {
            Ok(_) => {
                ctx.stats.total_completed.fetch_add(1, Ordering::Relaxed);
            }
            Err(e) if crate::services::usage_spool::is_transient(&e) => retry_later.push(row),
            Err(e) => {
                tracing::error!(error = %e, request_id = %row.request_id, "usage_logs row refused by the database");
                dead.push((row, e.to_string()));
            }
        }
    }
    let mut held = spool_usage(ctx, retry_later).await;
    held.extend(dead_letter_usage(ctx, dead).await);
    held
}

/// Spool `rows`; answers those the spool did not take.
async fn spool_usage(ctx: &mut UsageCtx, rows: Vec<UsageLogInsert>) -> Vec<UsageLogInsert> {
    if rows.is_empty() {
        return rows;
    }
    let n = rows.len() as u64;
    let Some(r) = ctx.redis.as_mut() else {
        ctx.stats.total_failed.fetch_add(n, Ordering::Relaxed);
        tracing::error!(
            rows = n,
            stream = "usage_logs",
            "rows LOST: not written and no Redis to spool to"
        );
        return Vec::new();
    };
    // As many as fit: the spool fills to its bound, and only the rest is held.
    match crate::services::usage_spool::push_up_to(r, &ctx.keys.spool, &rows, ctx.keys.max_items)
        .await
    {
        Ok(pushed) => {
            ctx.stats
                .total_spooled
                .fetch_add(pushed as u64, Ordering::Relaxed);
            let mut rows = rows;
            let held = rows.split_off(pushed);
            if !held.is_empty() {
                tracing::error!(
                    rows = held.len(),
                    "usage_logs rows neither written nor spooled (the spool is full); held"
                );
            }
            held
        }
        Err(e) => {
            tracing::error!(rows = n, error = %e, "usage_logs rows neither written nor spooled; held");
            rows
        }
    }
}

/// Put refused rows on the dead list; answers those it did not take.
async fn dead_letter_usage(
    ctx: &mut UsageCtx,
    dead: Vec<(UsageLogInsert, String)>,
) -> Vec<UsageLogInsert> {
    if dead.is_empty() {
        return Vec::new();
    }
    let n = dead.len() as u64;
    let Some(r) = ctx.redis.as_mut() else {
        ctx.stats.total_failed.fetch_add(n, Ordering::Relaxed);
        tracing::error!(
            rows = n,
            stream = "usage_logs",
            "refused rows LOST: no Redis to keep them on"
        );
        return Vec::new();
    };
    let entries: Vec<_> = dead
        .iter()
        .map(|(row, e)| crate::services::usage_spool::DeadEntry::refused(row, e, &ctx.dead_policy))
        .collect();
    match crate::services::usage_spool::push(r, &ctx.keys.dead, &entries, ctx.keys.max_items).await
    {
        Ok(()) => {
            ctx.stats
                .total_dead_lettered
                .fetch_add(n, Ordering::Relaxed);
            Vec::new()
        }
        Err(e) => {
            tracing::error!(rows = n, error = %e, "refused usage_logs rows not dead-lettered; held");
            dead.into_iter().map(|(row, _)| row).collect()
        }
    }
}

/// Moves usage rows the channel had no room for to the spool.
/// One task, one bounded channel: memory stays bounded however long
/// the database stalls. What the spool does not take (full, or no Redis)
/// waits for room in the usage channel, whose writer holds what no store
/// takes (still one task).
async fn usage_overflow_consumer(
    shutdown: tokio_util::sync::CancellationToken,
    mut rx: mpsc::Receiver<UsageLogInsert>,
    tx: mpsc::Sender<UsageLogInsert>,
    mut ctx: UsageCtx,
) {
    let mut batch: Vec<UsageLogInsert> = Vec::with_capacity(MAX_BATCH_ROWS);
    loop {
        let more = tokio::select! {
            more = collect_batch(&mut rx, &mut batch) => more,
            _ = shutdown.cancelled() => {
                while let Ok(item) = rx.try_recv() {
                    batch.push(item);
                }
                false
            }
        };
        let rows = std::mem::take(&mut batch);
        let rows = if ctx.redis.is_some() {
            spool_usage(&mut ctx, rows).await
        } else {
            rows
        };
        if !rows.is_empty() {
            ctx.gate.report(HOLDER_OVERFLOW, rows.len());
            let mut stopped = Vec::new();
            for row in rows {
                if let Err(mpsc::error::SendError(row)) = tx.send(row).await {
                    stopped.push(row);
                }
            }
            lost_at_stop(&ctx, stopped);
            ctx.gate.report(HOLDER_OVERFLOW, 0);
        }
        if !more || shutdown.is_cancelled() {
            break;
        }
    }
}

/// Moves audit rows the log queue had no room for to the Redis spool, else
/// the local spill, and gives back their custody units once they are there.
/// When neither takes them it lands them itself, the way the log consumer
/// does (Postgres, holding what no store takes).
async fn audit_overflow_consumer(
    pool: PgPool,
    mut rx: mpsc::UnboundedReceiver<Pending>,
    mut tiers: Tiers,
) {
    let shutdown = tiers.shutdown.clone();
    let mut batch: Vec<Pending> = Vec::with_capacity(MAX_LOG_BATCH_ROWS);
    loop {
        let more = tokio::select! {
            more = collect_queued(&mut rx, &mut batch) => more,
            _ = shutdown.cancelled() => {
                while let Ok(item) = rx.try_recv() {
                    batch.push(item);
                }
                false
            }
        };
        if !batch.is_empty() {
            let rows: Vec<&ProxyLogInsert> = batch.iter().map(|p| &p.row).collect();
            let n = rows.len() as u64;
            let mut parked = false;
            if let Some(r) = tiers.redis.as_mut() {
                parked = crate::services::usage_spool::push(
                    r,
                    &tiers.keys.audit_spool,
                    &rows,
                    tiers.keys.max_items,
                )
                .await
                .is_ok();
                if parked {
                    tiers.stats.audit_spooled.fetch_add(n, Ordering::Relaxed);
                    // On the shared spool: the day close reads it there.
                    tiers.released(rows.iter().copied());
                }
            }
            if !parked
                && tiers.wal.is_some()
                && let Ok(payload) = serde_json::to_vec(&rows)
                && tiers.spill(RecordKind::Queued, payload).await.is_ok()
            {
                tiers.stats.audit_spilled.fetch_add(n, Ordering::Relaxed);
                parked = true;
            }
            if parked {
                for p in &batch {
                    p.settle(true);
                }
                tiers
                    .custody
                    .release(batch.iter().filter(|p| p.counted).count());
                batch.clear();
            } else {
                flush_pending(&pool, &mut batch, &mut tiers).await;
            }
        }
        if !more || shutdown.is_cancelled() {
            break;
        }
    }
}

/// Writes spooled audit data back, from any replica (a claim, `spool_claim`,
/// hands each item to exactly one and keeps it in Redis until it is landed
/// or spilled: a replica that stops in between leaves it claimed, and the
/// reaper returns it).
///
/// With a local spill, an item taken from Redis is appended to the spill
/// and the spill replayer lands it. Without a spill it is landed directly.
/// Landing skips rows already in `proxy_logs`, so an item passed over twice
/// lands once.
///
/// Stamped batches first: they already hold chain sequence numbers, and they
/// are the ones a still-failing database sent back. Queued rows only when no
/// stamped batch is left, and only while this replica's log queue is more
/// than half free: they go through the normal pipeline (stamped, sealed and
/// checkpointed like any new row), so replay never competes with live
/// traffic and never bypasses it.
async fn audit_spool_replayer(
    pool: PgPool,
    worker: Arc<crate::services::spool_claim::SpoolWorker>,
    queued: Arc<AtomicUsize>,
    log_capacity: usize,
    mut tiers: Tiers,
) {
    let keys = tiers.keys.clone();
    let (spool_key, stamped_key) = (keys.audit_spool.as_str(), keys.audit_stamped.as_str());
    let shutdown = tiers.shutdown.clone();
    let Some(mut redis) = tiers.redis.clone() else {
        return;
    };
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => return,
            _ = tokio::time::sleep(SPOOL_REPLAY_INTERVAL) => {}
        }
        // Rows taken from the shared spool come into this replica's custody.
        // The day close reads the spool and then the replicas' watermarks:
        // so that a row in transit is always seen in one of them, the
        // watermark is pinned (and published so) before anything is taken,
        // and released once the rows taken are in the tracker.
        let waiting = match (
            crate::services::usage_spool::len(&mut redis, stamped_key).await,
            crate::services::usage_spool::len(&mut redis, spool_key).await,
        ) {
            (Ok(a), Ok(b)) => a + b,
            (Err(e), _) | (_, Err(e)) => {
                tracing::warn!(error = %e, "audit spool unreadable; retrying later");
                continue;
            }
        };
        if waiting == 0 {
            continue;
        }
        let pin = tiers.watermark.pin();
        if !tiers.publish_watermark().await {
            // Not taken unless the pin is visible.
            continue;
        }
        audit_spool_pass(
            &pool,
            &queued,
            log_capacity,
            &mut tiers,
            &mut redis,
            &worker,
        )
        .await;
        drop(pin);
        tiers.publish_watermark().await;
    }
}

/// One pass of [`audit_spool_replayer`], under its pin.
async fn audit_spool_pass(
    pool: &PgPool,
    queued: &AtomicUsize,
    log_capacity: usize,
    tiers: &mut Tiers,
    redis: &mut StoreConn,
    worker: &crate::services::spool_claim::SpoolWorker,
) {
    let keys = tiers.keys.clone();
    let (dead_key, spool_key, stamped_key) = (
        keys.audit_dead.as_str(),
        keys.audit_spool.as_str(),
        keys.audit_stamped.as_str(),
    );
    let shutdown = tiers.shutdown.clone();
    {
        let mut stamped_left = false;
        while !shutdown.is_cancelled() {
            let (claim, item) = match crate::services::usage_spool::pop_from::<StampedBatch>(
                redis,
                worker,
                stamped_key,
                dead_key,
                1,
            )
            .await
            {
                Ok((claim, mut items)) => match items.pop() {
                    Some(item) => (claim, item),
                    None => break,
                },
                Err(e) => {
                    tracing::warn!(error = %e, "audit spool unreadable; retrying later");
                    stamped_left = true;
                    break;
                }
            };
            let n = item.rows.len();
            tiers.accepted(&item.rows);
            if tiers.wal.is_some()
                && let Ok(payload) = serde_json::to_vec(&item)
                && tiers.spill(RecordKind::Stamped, payload).await.is_ok()
            {
                tracing::info!(
                    rows = n,
                    "stamped audit batch moved from the spool to the spill"
                );
                ack_claim(redis, claim).await;
                continue;
            }
            let before = tiers.stats.audit_spooled.load(Ordering::Relaxed);
            land_logs(
                pool,
                item.rows,
                item.range,
                item.ended,
                tiers,
                Origin::Replayed,
            )
            .await;
            // Landed, spooled again or (past every store) counted lost: in
            // each case the claimed copy is done.
            ack_claim(redis, claim).await;
            if tiers.stats.audit_spooled.load(Ordering::Relaxed) > before {
                // Back on the spool: the database is still not taking writes.
                stamped_left = true;
                break;
            }
            tracing::info!(rows = n, "stamped audit batch replayed");
        }
        if stamped_left {
            return;
        }
        while queued.load(Ordering::Acquire) * 2 < log_capacity && !shutdown.is_cancelled() {
            let (claim, rows) = match crate::services::usage_spool::pop_from::<ProxyLogInsert>(
                redis,
                worker,
                spool_key,
                dead_key,
                MAX_LOG_BATCH_ROWS,
            )
            .await
            {
                Ok((claim, rows)) if rows.is_empty() => {
                    ack_claim(redis, claim).await;
                    break;
                }
                Ok(ok) => ok,
                Err(e) => {
                    tracing::warn!(error = %e, "audit spool unreadable; retrying later");
                    break;
                }
            };
            let n = rows.len();
            tiers.accepted(&rows);
            if tiers.wal.is_some()
                && let Ok(payload) = serde_json::to_vec(&rows)
                && tiers.spill(RecordKind::Queued, payload).await.is_ok()
            {
                tracing::info!(
                    rows = n,
                    "queued audit rows moved from the spool to the spill"
                );
                ack_claim(redis, claim).await;
                continue;
            }
            // Through the normal pipeline, checked against proxy_logs first.
            let mut rows = rows;
            if !flush_logs(pool, &mut rows, tiers, true).await {
                // Not checked, so not stamped: back on the spool, in one step
                // with the claim (never on no list), where the day close reads
                // it again; then out of this replica's custody. If Redis does
                // not take the step the rows stay claimed, and in custody,
                // until this worker's next claim (or the reaper) returns them.
                let back = claim.items().to_vec();
                match claim.settle(redis, spool_key, &back).await {
                    Ok(()) => tiers.released(&rows),
                    Err(e) => {
                        tracing::warn!(error = %e, "audit rows not put back on the spool; they stay claimed")
                    }
                }
                break;
            }
            ack_claim(redis, claim).await;
            tracing::info!(rows = n, "queued audit rows replayed");
        }
    }
}

/// Publish the replica's audit watermark every interval until the writer
/// stops. A failed publication is logged, never fatal: the key lapses and
/// the day close waits, which is the safe direction.
async fn watermark_publisher(
    publisher: Arc<WatermarkPublisher>,
    shutdown: tokio_util::sync::CancellationToken,
) {
    let mut failing = false;
    loop {
        match publisher.publish().await {
            Ok(()) => {
                if failing {
                    tracing::info!(
                        instance = publisher.instance_id(),
                        "audit watermark: published again"
                    );
                }
                failing = false;
            }
            Err(e) => {
                if !failing {
                    tracing::warn!(error = %e, instance = publisher.instance_id(), "audit watermark: cannot be published; the cost roll-up's day close waits");
                }
                failing = true;
            }
        }
        tokio::select! {
            _ = shutdown.cancelled() => return,
            _ = tokio::time::sleep(publisher.interval()) => {}
        }
    }
}

/// Lands the local spill into Postgres: this process's sealed segments, and
/// the directories of processes that stopped (adopted: their lock is free).
/// Runs at start, then every [`SPOOL_REPLAY_INTERVAL`]. A record leaves the
/// spill only once Postgres has it (or, for an unstamped one, once it has
/// been stamped and handed on); a segment is deleted once every record in it
/// has. A process that stopped without draining is reported; bytes that are
/// not a valid record are skipped and reported.
async fn audit_spill_replayer(
    pool: PgPool,
    wal: Arc<AuditWal>,
    mut tiers: Tiers,
    mut startup_pin: Option<WatermarkPin>,
) {
    let shutdown = tiers.shutdown.clone();
    let mut first = true;
    loop {
        if !first {
            tokio::select! {
                _ = shutdown.cancelled() => return,
                _ = tokio::time::sleep(SPOOL_REPLAY_INTERVAL) => {}
            }
        }
        first = false;
        wal.note_in_memory(tiers.custody.outstanding() as u64);
        metrics::gauge!("brutor_audit_spill_bytes").set(wal.used_bytes() as f64);

        let orphans = {
            let w = wal.clone();
            match tokio::task::spawn_blocking(move || w.adopt_orphans()).await {
                Ok(Ok(o)) => o,
                Ok(Err(e)) => {
                    tracing::warn!(error = %e, "audit spill: cannot read the spill root");
                    Vec::new()
                }
                Err(_) => Vec::new(),
            }
        };
        // A stopped process's rows are this replica's from adoption on: every
        // one of them is in the tracker before any is replayed, and the
        // watermark vouches for nothing until the spills present at start
        // have all been read.
        let mut all_read = true;
        for orphan in &orphans {
            all_read &= inventory_spill(orphan, &tiers).await;
        }
        if all_read && startup_pin.take().is_some() {
            tiers.publish_watermark().await;
        }
        for orphan in orphans {
            if !orphan.clean {
                tiers.losses.system(SystemLoss::UncleanStop {
                    dir: orphan.dir.display().to_string(),
                    last_in_memory: orphan.last_in_memory,
                });
                if let Err(e) = orphan.mark_reported() {
                    tracing::warn!(error = %e, "audit spill: cannot mark an adopted directory reported");
                }
            }
            let segments = orphan.segments().unwrap_or_default();
            let mut all = true;
            for seg in segments {
                if shutdown.is_cancelled() || !replay_segment(&pool, &seg, &mut tiers).await {
                    all = false;
                    break;
                }
                if let Err(e) = orphan.remove(&seg) {
                    tracing::warn!(error = %e, "audit spill: cannot remove a replayed segment");
                    all = false;
                    break;
                }
            }
            // Its calls that never completed: each becomes a row, outcome
            // `interrupted`, once its own rows are known not to have landed.
            if all && !shutdown.is_cancelled() {
                all = recover_intents(&pool, &orphan.dir, &mut tiers).await;
                if all && let Err(e) = crate::services::audit_wal::remove_intent_files(&orphan.dir)
                {
                    tracing::warn!(error = %e, "audit spill: cannot remove an adopted intent log");
                    all = false;
                }
            }
            if all && let Err(e) = orphan.retire() {
                tracing::warn!(error = %e, "audit spill: cannot remove an adopted directory");
            }
        }

        let own = {
            let w = wal.clone();
            match tokio::task::spawn_blocking(move || w.seal()).await {
                Ok(Ok(s)) => s,
                _ => Vec::new(),
            }
        };
        for seg in own {
            if shutdown.is_cancelled() || !replay_segment(&pool, &seg, &mut tiers).await {
                break;
            }
            if let Err(e) = wal.remove(&seg) {
                tracing::warn!(error = %e, "audit spill: cannot remove a replayed segment");
                break;
            }
        }
        metrics::gauge!("brutor_audit_spill_bytes").set(wal.used_bytes() as f64);
    }
}

/// Put every row of an adopted spill directory in this replica's tracker.
/// `false` when a segment could not be read (it is read again next pass).
async fn inventory_spill(orphan: &crate::services::audit_wal::Orphan, tiers: &Tiers) -> bool {
    let segments = match orphan.segments() {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(error = %e, dir = %orphan.dir.display(), "audit spill: cannot list an adopted directory");
            return false;
        }
    };
    for seg in segments {
        let path = seg.path.clone();
        let read = match tokio::task::spawn_blocking(move || {
            crate::services::audit_wal::read_segment(&path)
        })
        .await
        {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => {
                tracing::warn!(error = %e, segment = %seg.path.display(), "audit spill: cannot read a segment");
                return false;
            }
            Err(_) => return false,
        };
        for (kind, payload) in &read.records {
            match kind {
                RecordKind::Queued => {
                    if let Ok(rows) = serde_json::from_slice::<Vec<ProxyLogInsert>>(payload) {
                        tiers.accepted(&rows);
                    }
                }
                RecordKind::Stamped => {
                    if let Ok(b) = serde_json::from_slice::<StampedBatch>(payload) {
                        tiers.accepted(&b.rows);
                    }
                }
                // Dead rows are never to be in Postgres; intents become rows
                // when they are recovered (and are accepted then).
                RecordKind::Dead
                | RecordKind::Intent
                | RecordKind::Done
                | RecordKind::Classified => {}
            }
        }
    }
    true
}

/// Land every record of one segment. `false` when one could not be landed
/// now (the database is not taking writes): the segment stays, and the
/// records of it that did land are skipped next time.
async fn replay_segment(
    pool: &PgPool,
    seg: &crate::services::audit_wal::Segment,
    tiers: &mut Tiers,
) -> bool {
    let read = {
        let path = seg.path.clone();
        match tokio::task::spawn_blocking(move || crate::services::audit_wal::read_segment(&path))
            .await
        {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => {
                tracing::warn!(error = %e, segment = %seg.path.display(), "audit spill: cannot read a segment");
                return false;
            }
            Err(_) => return false,
        }
    };
    if read.damaged_bytes > 0 {
        tiers.losses.system(SystemLoss::DamagedSpill {
            segment: seg.path.display().to_string(),
            bytes: read.damaged_bytes,
        });
    }
    for (kind, payload) in read.records {
        let landed = match kind {
            RecordKind::Queued => match serde_json::from_slice::<Vec<ProxyLogInsert>>(&payload) {
                Ok(mut rows) => flush_logs(pool, &mut rows, tiers, true).await,
                Err(e) => undecodable(seg, &e, tiers),
            },
            RecordKind::Stamped => match serde_json::from_slice::<StampedBatch>(&payload) {
                Ok(b) => land_logs(pool, b.rows, b.range, b.ended, tiers, Origin::Spilled).await,
                Err(e) => undecodable(seg, &e, tiers),
            },
            // In the intent log only; a stray one in a segment is skipped.
            RecordKind::Intent | RecordKind::Done | RecordKind::Classified => true,
            RecordKind::Dead => match serde_json::from_slice::<Vec<ProxyLogInsert>>(&payload) {
                Ok(rows) => match tiers.redis.as_mut() {
                    Some(r) => crate::services::usage_spool::push(
                        r,
                        &tiers.keys.audit_dead,
                        &rows,
                        tiers.keys.max_items,
                    )
                    .await
                    .is_ok(),
                    // No Redis to keep it on: it stays in the spill.
                    None => false,
                },
                Err(e) => undecodable(seg, &e, tiers),
            },
        };
        if !landed {
            return false;
        }
    }
    true
}

/// The `error_type` of the row a call gets when the gateway stopped while it
/// was in flight.
pub const INTERRUPTED: &str = "interrupted";

/// Turn a stopped process's open intents into rows: one per call whose own
/// rows did not land, outcome [`INTERRUPTED`]. `false` when the database
/// could not be asked (the intents stay, for the next round).
async fn recover_intents(pool: &PgPool, dir: &std::path::Path, tiers: &mut Tiers) -> bool {
    let read = {
        let dir = dir.to_path_buf();
        tokio::task::spawn_blocking(move || crate::services::audit_wal::open_intents(&dir)).await
    };
    let (intents, damaged) = match read {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => {
            tracing::warn!(error = %e, dir = %dir.display(), "audit spill: cannot read an adopted intent log");
            return false;
        }
        Err(_) => return false,
    };
    if damaged > 0 {
        tiers.losses.system(SystemLoss::DamagedSpill {
            segment: format!("{}/int-*", dir.display()),
            bytes: damaged,
        });
    }
    if intents.is_empty() {
        return true;
    }
    // The calls whose own rows landed (a done marker can be lost in a crash).
    let ids: Vec<&str> = intents.iter().map(|i| i.id.as_str()).collect();
    let since = intents
        .iter()
        .map(|i| i.admitted_at)
        .min()
        .unwrap_or_else(UtcDateTime::now)
        - brutor_time::SignedDuration::from_mins(5);
    let landed: Vec<(Option<String>,)> = match sqlx::query_as(
        "SELECT DISTINCT custom_metadata->>'audit_intent_id' FROM proxy_logs \
         WHERE timestamp >= $1 AND custom_metadata->>'audit_intent_id' = ANY($2)",
    )
    .bind(since)
    .bind(&ids)
    .fetch_all(pool)
    .await
    {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(error = %e, "audit spill: cannot check an adopted intent log; retrying later");
            return false;
        }
    };
    let landed: HashSet<String> = landed.into_iter().filter_map(|(i,)| i).collect();
    let open: Vec<&crate::services::audit_wal::Intent> =
        intents.iter().filter(|i| !landed.contains(&i.id)).collect();
    if open.is_empty() {
        return true;
    }
    // The caller's key, from the digest of what it presented.
    let digests: Vec<&str> = open
        .iter()
        .filter_map(|i| i.credential_digest.as_deref())
        .collect();
    let keys: Vec<(String, String, Option<String>, String, Option<String>)> = match sqlx::query_as(
        "SELECT key_hash, id, name, tenant_id, group_id FROM api_keys WHERE key_hash = ANY($1)",
    )
    .bind(&digests)
    .fetch_all(pool)
    .await
    {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(error = %e, "audit spill: cannot resolve interrupted calls' keys; retrying later");
            return false;
        }
    };
    let keys: HashMap<String, InterruptedKey> = keys
        .into_iter()
        .map(|(hash, id, name, tenant_id, group_id)| {
            (
                hash,
                InterruptedKey {
                    id,
                    name,
                    tenant_id,
                    group_id,
                },
            )
        })
        .collect();
    let mut rows = Vec::new();
    for i in open {
        let key = i.credential_digest.as_ref().and_then(|d| keys.get(d));
        match interrupted_row(i, key) {
            Some(r) => rows.push(r),
            None => {
                // No tenant to record it under: a system alert says so.
                tiers.losses.system(SystemLoss::InterruptedWithoutTenant {
                    intent: i.id.clone(),
                    path: i.path.clone(),
                });
            }
        }
    }
    let n = rows.len();
    tiers.accepted(&rows);
    for chunk in rows.chunks(MAX_LOG_BATCH_ROWS) {
        let mut chunk = chunk.to_vec();
        if !flush_logs(pool, &mut chunk, tiers, true).await {
            return false;
        }
    }
    metrics::counter!("brutor_audit_interrupted_calls_total").increment(n as u64);
    tracing::warn!(
        calls = n,
        dir = %dir.display(),
        "audit spill: calls in flight when a gateway process stopped are recorded as interrupted"
    );
    true
}

struct InterruptedKey {
    id: String,
    name: Option<String>,
    tenant_id: String,
    group_id: Option<String>,
}

/// The row of a call that was admitted (its intent is durable) and whose own
/// row never landed: who called, with what, on which route and when; outcome
/// [`INTERRUPTED`]. Its id is derived from the intent's, so a replay writes
/// it once. `None` without a tenant to record it under.
fn interrupted_row(
    intent: &crate::services::audit_wal::Intent,
    key: Option<&InterruptedKey>,
) -> Option<ProxyLogInsert> {
    use crate::models::auth::{AuthContext, AuthType, Credential};
    let tenant = key
        .map(|k| k.tenant_id.clone())
        .or_else(|| intent.tenant_id.clone())?;
    let (auth_type, credential) = match key {
        Some(k) => (AuthType::ApiKey, Credential::api_key(&k.id, false)),
        None => (AuthType::Anonymous, Credential::anonymous()),
    };
    let auth = AuthContext {
        credential_kind: credential.kind,
        credential_assurance: credential.assurance,
        credential_ref: credential.reference,
        credential_detail: Default::default(),
        identity_verdict: None,
        auth_type,
        tenant_id: tenant,
        gateway_user_id: None,
        gateway_username: None,
        gateway_tenant_id: None,
        idp_user_id: None,
        idp_username: None,
        idp_email: None,
        api_key_id: key.map(|k| k.id.clone()),
        api_key_name: key.and_then(|k| k.name.clone()),
        api_key_scope: None,
        api_key_group_id: key.and_then(|k| k.group_id.clone()),
        api_key_is_platform: false,
        api_key_user_id: None,
        allowed_skill_ids: None,
        session_key: None,
        client_ip: intent.client_ip.clone(),
        resolved_group_id: key.and_then(|k| k.group_id.clone()),
        actor_agent_id: None,
        session_token_type: None,
        agent_impl: Default::default(),
        admission_hold: None,
        fallback_admission: None,
    };
    let correlation = intent
        .correlation_id
        .clone()
        .unwrap_or_else(|| intent.id.clone());
    // The route's classification at admission, or the grant the call was
    // classified by once its request was read (`audit_admission::classify_route`):
    // an interrupted credential exchange is still a credential exchange.
    let mut log = crate::services::proxy_logger::build_proxy_log(
        &intent.proxy_type,
        &auth,
        &intent.method,
        &intent.path,
        None,
        None,
        0,
        0.0,
        false,
        Some(
            "The gateway stopped while this call was in flight: it was admitted (its \
             record of intent was durable before it was sent) and its outcome was not \
             recorded. It may have reached its upstream.",
        ),
        &correlation,
    );
    log.id = format!("intr-{}", intent.id);
    log.timestamp = intent.admitted_at;
    log.error_type = Some(INTERRUPTED.to_string());
    if let Some(subtype) = &intent.proxy_subtype {
        match crate::services::proxy_logger::CredentialGrant::from_subtype(subtype) {
            Some(grant) => crate::services::proxy_logger::mark_credential_grant(&mut log, grant),
            None => log.proxy_subtype = Some(subtype.clone()),
        }
    }
    log.user_agent = intent.user_agent.clone();
    let mut meta = serde_json::Map::new();
    meta.insert("audit_intent_id".into(), serde_json::json!(intent.id));
    meta.insert("interrupted".into(), serde_json::json!(true));
    if let Some(k) = &intent.credential_kind {
        meta.insert("credential_presented".into(), serde_json::json!(k));
    }
    if let Some(r) = &intent.run_id {
        meta.insert("asserted_run_id".into(), serde_json::json!(r));
    }
    log.custom_metadata = Some(serde_json::Value::Object(meta));
    Some(log)
}

/// A record whose checksum holds but whose content does not decode: written
/// by a different version (there is no backwards compatibility). Reported as
/// damage and skipped.
fn undecodable(
    seg: &crate::services::audit_wal::Segment,
    e: &serde_json::Error,
    tiers: &Tiers,
) -> bool {
    tracing::error!(error = %e, segment = %seg.path.display(), "audit spill: a record does not decode");
    tiers.losses.system(SystemLoss::DamagedSpill {
        segment: seg.path.display().to_string(),
        bytes: 0,
    });
    true
}

/// Acknowledge a finished claim. If Redis does not take it the batch stays
/// claimed, and is passed over again by this worker's next claim (or the
/// reaper): replayed rows are written once.
async fn ack_claim(redis: &mut StoreConn, claim: crate::services::spool_claim::Claim) {
    if let Err(e) = claim.ack(redis).await {
        tracing::warn!(error = %e, "spool claim not acknowledged; its batch is passed over again");
    }
}

/// Writes spooled usage rows back, from any replica: a claim
/// (`spool_claim`) hands each row to exactly one, and keeps it in Redis
/// until it is written. Waits while this replica's usage channel is more
/// than half full, so replay never competes with live traffic.
async fn usage_spool_replayer(
    pool: PgPool,
    shutdown: tokio_util::sync::CancellationToken,
    usage_tx: mpsc::Sender<UsageLogInsert>,
    mut redis: StoreConn,
    worker: Arc<crate::services::spool_claim::SpoolWorker>,
    mut ctx: UsageCtx,
) {
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => return,
            _ = tokio::time::sleep(SPOOL_REPLAY_INTERVAL) => {}
        }
        while usage_tx.capacity() * 2 >= usage_tx.max_capacity() && !shutdown.is_cancelled() {
            let (claim, mut rows) = match crate::services::usage_spool::pop(
                &mut redis,
                &worker,
                &ctx.keys,
                MAX_BATCH_ROWS,
            )
            .await
            {
                Ok((claim, rows)) if rows.is_empty() => {
                    ack_claim(&mut redis, claim).await;
                    break;
                }
                Ok(ok) => ok,
                Err(e) => {
                    tracing::warn!(error = %e, "usage spool unreadable; retrying later");
                    break;
                }
            };
            let n = rows.len();
            let before = ctx.stats.total_completed.load(Ordering::Relaxed);
            let held = flush_usage(&pool, &mut rows, &mut ctx).await;
            let written = ctx.stats.total_completed.load(Ordering::Relaxed) - before;
            tracing::info!(rows = n, written, "usage spool replayed");
            // Written, spooled again or dead-lettered: the claimed copy is
            // done. What no store took goes back on the spool in the same
            // step, past the bound if other replicas filled it meanwhile. If
            // Redis does not take that, nothing moved: the batch is still
            // claimed, in Redis, and passed over again (a row written twice
            // is written once).
            let settled = match held
                .iter()
                .map(serde_json::to_string)
                .collect::<Result<Vec<_>, _>>()
            {
                Ok(back) => claim.settle(&mut redis, &ctx.keys.spool, &back).await,
                Err(e) => Err(format!("encode usage row: {e}")),
            };
            if let Err(e) = settled {
                tracing::warn!(error = %e, rows = n, "usage spool claim not settled; its batch is passed over again");
                break;
            }
            if !held.is_empty() {
                break;
            }
            if (written as usize) < n {
                // Some went back to the spool: the database is still not
                // taking writes. Try again next interval.
                break;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Multi-row INSERT builders. Column lists and bind order mirror the original
// single-row statements exactly — `tests/integration/background_writer_chain.rs`
// guards the proxy_logs bind positions against drift.
// ---------------------------------------------------------------------------

/// The `proxy_logs` columns the writer inserts, in bind order.
///
/// A constant rather than an inline literal so the audit chain's
/// column-coverage guard (`audit_chain::tests::every_inserted_column_is_covered_or_excluded`)
/// can read the same list the INSERT uses: every column here must be in the
/// canonical field list or on the chain's explicit exclusion list, so a new
/// column cannot land outside the hash chain without a recorded decision.
pub const PROXY_LOG_INSERT_COLUMNS: &str = "
            id, tenant_id, timestamp, proxy_type, proxy_subtype,
            skill_id, skill_execution_id,
            correlation_id, parent_request_id, request_id,
            end_user_session_id,
            gateway_user_id, gateway_user_username,
            idp_user_id, idp_user_username, idp_user_email,
            client_ip, user_agent, server_id, idp_server_id,
            resource_group_id, api_key_id, api_key_name,
            http_method, endpoint, target_url,
            request_size_bytes, request_headers, request_body_preview,
            http_status_code,
            response_size_bytes, response_headers, response_body_preview,
            success, error_message, error_type, duration_ms,
            mcp_method, mcp_request_id, mcp_capability_name,
            llm_model_requested, llm_model_used, llm_provider,
            llm_prompt_tokens, llm_completion_tokens, llm_total_tokens,
            llm_streaming, llm_temperature, llm_max_tokens,
            llm_function_calling, llm_used_fallback, llm_fallback_reason,
            llm_estimated_cost_usd,
            media_images_generated, media_audio_chars,
            media_audio_seconds_input, media_video_seconds_output,
            llm_cache_hit, llm_cache_layer, llm_tokens_saved, llm_cache_similarity_score,
            prompt_cache_write_tokens, prompt_cache_read_tokens, prompt_cache_savings_usd,
            llm_context_tokens,
            rag_enabled, rag_chunks_retrieved, rag_context_tokens,
            rag_collection_ids, prompt_fingerprint, rag_top_similarity_score, rag_retrieval_duration_ms,
            oauth_flow_type, oauth_scope,
            root_task_id, delegation_depth,
            current_task_id, parent_task_id,
            trace_root_kind, trace_continuity, run_end_state, outcome_id, source,
            region_routed_to, residency_class,
            compliance_tags,
            guardrail_blocked, argument_policy_denied,
            pii_detected, is_auth_event,
            actor_agent_id, subject_id, subject_kind,
            agent_authz_decision, agent_grant_id, semantic_policy_id,
            step_id, step_name, turn_id, turn_seq,
            chain_id, chain_seq, prev_hash, row_hash, chain_version,
            argument_policy_id,
            guardrail_config_id, guardrail_check, guardrail_action,
            guardrails_skipped,
            guardrails_degraded, pii_placeholder_kids,
            autonomy_level, autonomy_provenance,
            consumed_approval_request_id, upstream_request_id,
            pre_action_state,
            request_content_hash, response_content_hash,
            trace_id, span_id,
            server_version, tool_definition_hash, deciding_model,
            custom_metadata, tags,
            record_id, a2a_task_state,
            agent_impl_name, agent_impl_version, agent_impl_build, agent_impl_source,
            client_label,
            credential_kind, credential_assurance, credential_ref, credential_policy_outcome,
            tool_cost_usd, tool_unpriced, priced_kind, tool_charge_waived,
            tool_list_currency, tool_list_price, tool_fx_rate,
            source_network, network_class, network_label,
            outcome_basis, outcome_basis_clear, outcome_basis_conformance,
            run_policy_decisions,
            plan_count, plan_counted_at
";

async fn insert_logs(
    pool: &PgPool,
    rows: &[ProxyLogInsert],
) -> Result<sqlx::postgres::PgQueryResult, sqlx::Error> {
    // AI Systems are Resource Groups; per-RG audit attribution is
    // carried by `resource_group_id` below (the separate ai_system_id column +
    // its resolver were removed).
    let mut qb: QueryBuilder<Postgres> = QueryBuilder::new(format!(
        "INSERT INTO proxy_logs ({PROXY_LOG_INSERT_COLUMNS}) "
    ));

    qb.push_values(rows.iter(), |mut b, log| {
        b.push_bind(&log.id)
            .push_bind(&log.tenant_id)
            .push_bind(log.timestamp)
            .push_bind(&log.proxy_type)
            .push_bind(&log.proxy_subtype)
            .push_bind(&log.skill_id)
            .push_bind(&log.skill_execution_id)
            .push_bind(&log.correlation_id)
            .push_bind(&log.parent_request_id)
            .push_bind(&log.request_id)
            .push_bind(&log.end_user_session_id)
            .push_bind(&log.gateway_user_id)
            .push_bind(&log.gateway_user_username)
            .push_bind(&log.idp_user_id)
            .push_bind(&log.idp_user_username)
            .push_bind(&log.idp_user_email)
            .push_bind(&log.client_ip)
            .push_bind(&log.user_agent)
            .push_bind(&log.server_id)
            .push_bind(&log.idp_server_id)
            .push_bind(&log.resource_group_id)
            .push_bind(&log.api_key_id)
            .push_bind(&log.api_key_name)
            .push_bind(&log.http_method)
            .push_bind(&log.endpoint)
            .push_bind(&log.target_url)
            .push_bind(log.request_size_bytes)
            .push_bind(&log.request_headers)
            .push_bind(&log.request_body_preview)
            .push_bind(log.http_status_code)
            .push_bind(log.response_size_bytes)
            .push_bind(&log.response_headers)
            .push_bind(&log.response_body_preview)
            .push_bind(log.success)
            .push_bind(&log.error_message)
            .push_bind(&log.error_type)
            .push_bind(log.duration_ms)
            .push_bind(&log.mcp_method)
            .push_bind(&log.mcp_request_id)
            .push_bind(&log.mcp_capability_name)
            .push_bind(&log.llm_model_requested)
            .push_bind(&log.llm_model_used)
            .push_bind(&log.llm_provider)
            .push_bind(log.llm_prompt_tokens)
            .push_bind(log.llm_completion_tokens)
            .push_bind(log.llm_total_tokens)
            .push_bind(log.llm_streaming)
            .push_bind(log.llm_temperature)
            .push_bind(log.llm_max_tokens)
            .push_bind(log.llm_function_calling)
            .push_bind(log.llm_used_fallback)
            .push_bind(&log.llm_fallback_reason)
            .push_bind(log.llm_estimated_cost_usd)
            .push_bind(log.media_images_generated)
            .push_bind(log.media_audio_chars)
            .push_bind(log.media_audio_seconds_input)
            .push_bind(log.media_video_seconds_output)
            .push_bind(log.llm_cache_hit)
            .push_bind(&log.llm_cache_layer)
            .push_bind(log.llm_tokens_saved)
            .push_bind(log.llm_cache_similarity_score)
            .push_bind(log.prompt_cache_write_tokens)
            .push_bind(log.prompt_cache_read_tokens)
            .push_bind(log.prompt_cache_savings_usd)
            .push_bind(crate::services::proxy_logger::call_context_tokens(log))
            .push_bind(log.rag_enabled)
            .push_bind(log.rag_chunks_retrieved)
            .push_bind(log.rag_context_tokens)
            .push_bind(&log.rag_collection_ids)
            .push_bind(&log.prompt_fingerprint)
            .push_bind(log.rag_top_similarity_score)
            .push_bind(log.rag_retrieval_duration_ms)
            .push_bind(&log.oauth_flow_type)
            .push_bind(&log.oauth_scope)
            .push_bind(&log.root_task_id)
            .push_bind(log.delegation_depth)
            .push_bind(&log.current_task_id)
            .push_bind(&log.parent_task_id)
            .push_bind(&log.trace_root_kind)
            .push_bind(&log.trace_continuity)
            .push_bind(&log.run_end_state)
            .push_bind(&log.outcome_id)
            .push_bind(&log.source)
            .push_bind(&log.region_routed_to)
            .push_bind(&log.residency_class)
            .push_bind(&log.compliance_tags)
            .push_bind(log.guardrail_blocked)
            .push_bind(log.argument_policy_denied)
            .push_bind(log.pii_detected)
            .push_bind(log.is_auth_event)
            .push_bind(&log.actor_agent_id)
            .push_bind(&log.subject_id)
            .push_bind(&log.subject_kind)
            .push_bind(&log.agent_authz_decision)
            .push_bind(&log.agent_grant_id)
            .push_bind(&log.semantic_policy_id)
            // Decision record — bind order mirrors the column list above;
            // `background_writer_chain.rs` guards these positions against drift.
            .push_bind(&log.step_id)
            .push_bind(&log.step_name)
            .push_bind(&log.turn_id)
            .push_bind(log.turn_seq)
            .push_bind(&log.chain_id)
            .push_bind(log.chain_seq)
            .push_bind(&log.prev_hash)
            .push_bind(&log.row_hash)
            .push_bind(&log.chain_version)
            .push_bind(&log.argument_policy_id)
            .push_bind(&log.guardrail_config_id)
            .push_bind(&log.guardrail_check)
            .push_bind(&log.guardrail_action)
            .push_bind(&log.guardrails_skipped)
            .push_bind(&log.guardrails_degraded)
            .push_bind(&log.pii_placeholder_kids)
            .push_bind(&log.autonomy_level)
            .push_bind(&log.autonomy_provenance)
            .push_bind(&log.consumed_approval_request_id)
            .push_bind(&log.upstream_request_id)
            .push_bind(&log.pre_action_state)
            // Content digests, trace context, tool provenance, deciding model.
            .push_bind(&log.request_content_hash)
            .push_bind(&log.response_content_hash)
            .push_bind(&log.trace_id)
            .push_bind(&log.span_id)
            .push_bind(&log.server_version)
            .push_bind(&log.tool_definition_hash)
            .push_bind(&log.deciding_model)
            .push_bind(&log.custom_metadata)
            .push_bind(&log.tags)
            // Sealed evidence record id (derived, outside the chain).
            .push_bind(&log.record_id)
            // Outbound A2A task state (derived, outside the chain).
            .push_bind(&log.a2a_task_state)
            // The caller's release + client label.
            .push_bind(&log.agent_impl_name)
            .push_bind(&log.agent_impl_version)
            .push_bind(&log.agent_impl_build)
            .push_bind(&log.agent_impl_source)
            .push_bind(&log.client_label)
            // The credential that made the call (sealed).
            .push_bind(&log.credential_kind)
            .push_bind(&log.credential_assurance)
            .push_bind(&log.credential_ref)
            .push_bind(&log.credential_policy_outcome)
            // Declared tool prices (metering, outside the chain).
            .push_bind(log.tool_cost_usd)
            .push_bind(log.tool_unpriced)
            .push_bind(&log.priced_kind)
            .push_bind(log.tool_charge_waived)
            // What the price was declared as: exact decimals, never a float.
            .push_bind(&log.tool_list_currency)
            .push("CAST(")
            .push_bind_unseparated(&log.tool_list_price)
            .push_unseparated(" AS NUMERIC)")
            .push("CAST(")
            .push_bind_unseparated(&log.tool_fx_rate)
            .push_unseparated(" AS NUMERIC)")
            // The client's network (outside the chain).
            .push_bind(log.network.columns().0)
            .push_bind(log.network.columns().1)
            .push_bind(log.network.columns().2)
            // What a delegate reported (sealed; the clear column is not).
            .push_bind(&log.outcome_basis)
            .push_bind(&log.outcome_basis_clear)
            .push_bind(&log.outcome_basis_conformance)
            // The run-policy decisions on this step (sealed).
            .push_bind(&log.run_policy_decisions)
            .push_bind(log.plan_count)
            .push_bind(log.plan_counted_at);
    });

    // The rows and the run history they carry land together or not at all:
    // a replayed batch writes the same events and decisions again (the
    // upsert and `ON CONFLICT DO NOTHING` make that a no-op).
    let mut tx = pool.begin().await?;
    let landed = qb.build().execute(&mut *tx).await?;
    if rows.iter().any(|l| {
        !l.run_events.is_empty()
            || l.delegate_event.is_some()
            || !l.run_policy_decision_records.is_empty()
            || l.run_history_level.is_some()
            || l.run_history_incomplete
    }) {
        // The audit rows never wait on the history they carry: a history
        // the database refuses is rolled back alone (counted, and read as a
        // lost row by the next cold read, fail closed), the rows commit. A
        // database that stops taking writes fails the batch as before.
        sqlx::query("SAVEPOINT run_history")
            .execute(&mut *tx)
            .await?;
        match write_run_history(&mut tx, rows).await {
            Ok(()) => {
                sqlx::query("RELEASE SAVEPOINT run_history")
                    .execute(&mut *tx)
                    .await?;
            }
            Err(e) if not_taking_writes(&e) => return Err(e),
            Err(e) => {
                metrics::counter!("brutor_run_history_write_failed_total").increment(1);
                tracing::error!(error = %e, rows = rows.len(), "the run history of a proxy_logs batch was refused by the database; the rows are written without it");
                sqlx::query("ROLLBACK TO SAVEPOINT run_history")
                    .execute(&mut *tx)
                    .await?;
            }
        }
    }
    tx.commit().await?;
    Ok(landed)
}

/// The run history the rows carry, in the rows' transaction: each event
/// upserted into `run_event_facts` (`durability = 'async'`; a row the
/// synchronous append wrote keeps `sync`), each decision record into
/// `run_policy_decisions`, and a run's history level and lost-row flag
/// onto `ai_system_runs`.
async fn write_run_history(
    tx: &mut sqlx::Transaction<'_, Postgres>,
    rows: &[ProxyLogInsert],
) -> Result<(), sqlx::Error> {
    use crate::services::run_history_durable::{ASYNC, UPSERT_SQL, bind_upsert};
    for log in rows {
        for event in log.run_events.iter().chain(log.delegate_event.iter()) {
            let r = bind_upsert(sqlx::query(UPSERT_SQL), event, ASYNC)
                .execute(&mut **tx)
                .await?;
            if r.rows_affected() == 0 {
                // The seq was taken by a newer step after a cold rebuild
                // (a spooled row of an unnamed action arriving late): the
                // newer event is kept.
                metrics::counter!("brutor_run_history_seq_collision_total").increment(1);
                tracing::warn!(proxy_log_id = %event.proxy_log_id, seq = event.seq, "a run event's seq belongs to another step; not written");
            }
        }
    }
    let decisions: Vec<(
        &ProxyLogInsert,
        &crate::services::run_policy::DecisionRecord,
    )> = rows
        .iter()
        .flat_map(|log| {
            log.run_policy_decision_records
                .iter()
                .map(move |d| (log, d))
        })
        .collect();
    if !decisions.is_empty() {
        let mut qb: QueryBuilder<Postgres> = QueryBuilder::new(
            "INSERT INTO run_policy_decisions (tenant_id, root_task_id, seq, proxy_log_id, \
             ai_system_id, policy_id, policy_version, kind, verdict, mode, reason, relied_on_seqs, \
             correlation_ref, decided_at) ",
        );
        qb.push_values(decisions.iter(), |mut b, (log, d)| {
            // The run the decision's event is in.
            let root = log
                .run_events
                .iter()
                .find(|e| e.seq == d.seq as i32)
                .map(|e| e.root_task_id.clone())
                .or_else(|| log.root_task_id.clone())
                .unwrap_or_default();
            let decided_at =
                brutor_time::UtcDateTime::parse_rfc3339(&d.decided_at).unwrap_or(log.timestamp);
            let relied: Vec<i32> = d.relied_on_seqs.iter().map(|s| *s as i32).collect();
            b.push_bind(log.tenant_id.clone())
                .push_bind(root)
                .push_bind(d.seq as i32)
                .push_bind(log.id.clone())
                .push_bind(d.ai_system_id.clone())
                .push_bind(d.policy_id.clone())
                .push_bind(d.policy_version)
                .push_bind(d.kind.clone())
                .push_bind(d.verdict.clone())
                .push_bind(d.mode.clone())
                .push_bind(d.reason.clone())
                .push_bind(relied)
                .push_bind(d.correlation_ref.clone())
                .push_bind(decided_at);
        });
        qb.push(" ON CONFLICT DO NOTHING");
        qb.build().execute(&mut **tx).await?;
    }
    for log in rows {
        let Some(root) = log
            .run_events
            .first()
            .map(|e| e.root_task_id.as_str())
            .or(log.root_task_id.as_deref())
        else {
            continue;
        };
        if let Some(level) = log.run_history_level {
            sqlx::query(
                "UPDATE ai_system_runs SET run_history_level = GREATEST(run_history_level, $3), \
                 run_history_events = GREATEST(run_history_events, LEAST($4, 100000)) \
                 WHERE tenant_id = $1 AND root_task_id = $2",
            )
            .bind(&log.tenant_id)
            .bind(root)
            .bind(i16::from(level))
            .bind(log.run_history_events.unwrap_or(0))
            .execute(&mut **tx)
            .await?;
        }
        if log.run_history_incomplete {
            sqlx::query(
                "UPDATE ai_system_runs SET run_history_incomplete = true \
                 WHERE tenant_id = $1 AND root_task_id = $2 AND NOT run_history_incomplete",
            )
            .bind(&log.tenant_id)
            .bind(root)
            .execute(&mut **tx)
            .await?;
        }
    }
    Ok(())
}

async fn insert_metrics(
    pool: &PgPool,
    rows: &[ProxyMetricInsert],
) -> Result<sqlx::postgres::PgQueryResult, sqlx::Error> {
    let mut qb: QueryBuilder<Postgres> = QueryBuilder::new(
        r#"INSERT INTO proxy_metrics (
            id, tenant_id, timestamp, proxy_type, request_id, correlation_id,
            server_id, http_method, endpoint, endpoint_category,
            total_duration_ms, http_status_code, success, error_type,
            request_size_bytes, response_size_bytes,
            request_headers_count, response_headers_count,
            gateway_user_id, gateway_username, end_user_type, client_ip,
            user_agent_hash, mcp_data, llm_data,
            request_hour, request_day_of_week
        ) "#,
    );

    qb.push_values(rows.iter(), |mut b, metric| {
        b.push_bind(&metric.id)
            .push_bind(&metric.tenant_id)
            .push_bind(metric.timestamp)
            .push_bind(&metric.proxy_type)
            .push_bind(&metric.request_id)
            .push_bind(&metric.correlation_id)
            .push_bind(&metric.server_id)
            .push_bind(&metric.http_method)
            .push_bind(&metric.endpoint)
            .push_bind(&metric.endpoint_category)
            .push_bind(metric.total_duration_ms)
            .push_bind(metric.http_status_code)
            .push_bind(metric.success)
            .push_bind(&metric.error_type)
            .push_bind(metric.request_size_bytes)
            .push_bind(metric.response_size_bytes)
            .push_bind(metric.request_headers_count)
            .push_bind(metric.response_headers_count)
            .push_bind(&metric.gateway_user_id)
            .push_bind(&metric.gateway_username)
            .push_bind(&metric.end_user_type)
            .push_bind(&metric.client_ip)
            .push_bind(&metric.user_agent_hash)
            .push_bind(&metric.mcp_data)
            .push_bind(&metric.llm_data)
            .push_bind(metric.request_hour)
            .push_bind(metric.request_day_of_week);
    });

    qb.build().execute(pool).await
}

async fn insert_usage(
    pool: &PgPool,
    rows: &[UsageLogInsert],
) -> Result<sqlx::postgres::PgQueryResult, sqlx::Error> {
    // AI Systems are Resource Groups; per-RG cost/usage attribution
    // is carried by `group_id` below (the separate ai_system_id column + its
    // resolver were removed).
    let mut qb: QueryBuilder<Postgres> = QueryBuilder::new(
        r#"INSERT INTO usage_logs (
            tenant_id, user_id, group_id, ancestry_path, group_name,
            resource_type, resource_id, resource_name,
            prompt_tokens, completion_tokens, total_tokens,
            model_name, provider,
            mcp_tool_name, mcp_call_count,
            mcp_execution_time_ms, mcp_data_size_bytes,
            estimated_cost, currency, prompt_cost, completion_cost,
            request_id, status_code, response_time_ms,
            http_method, endpoint, client_ip, user_agent,
            is_inherited, inherited_from_group_id, created_at
        ) "#,
    );

    qb.push_values(rows.iter(), |mut b, usage| {
        b.push_bind(&usage.tenant_id)
            .push_bind(usage.user_id)
            .push_bind(&usage.group_id)
            .push_bind(&usage.ancestry_path)
            .push_bind(&usage.group_name)
            .push_bind(&usage.resource_type)
            .push_bind(&usage.resource_id)
            .push_bind(&usage.resource_name)
            .push_bind(usage.prompt_tokens)
            .push_bind(usage.completion_tokens)
            .push_bind(usage.total_tokens)
            .push_bind(&usage.model_name)
            .push_bind(&usage.provider)
            .push_bind(&usage.mcp_tool_name)
            .push_bind(usage.mcp_call_count)
            .push_bind(usage.mcp_execution_time_ms)
            .push_bind(usage.mcp_data_size_bytes)
            .push_bind(usage.estimated_cost)
            .push_bind(&usage.currency)
            .push_bind(usage.prompt_cost)
            .push_bind(usage.completion_cost)
            .push_bind(&usage.request_id)
            .push_bind(usage.status_code)
            .push_bind(usage.response_time_ms)
            .push_bind(&usage.http_method)
            .push_bind(&usage.endpoint)
            .push_bind(&usage.client_ip)
            .push_bind(&usage.user_agent)
            .push_bind(usage.is_inherited)
            .push_bind(&usage.inherited_from_group_id)
            .push_bind(usage.created_at);
    });

    // Idempotent on request_id (matches the original single-row statement).
    // ON CONFLICT DO NOTHING tolerates duplicate request_ids within one
    // multi-row INSERT — extra dupes are silently skipped, not errored.
    qb.push(" ON CONFLICT (request_id) DO NOTHING");

    qb.build().execute(pool).await
}

#[cfg(test)]
mod skipped_guardrail_alert_tests {
    //! The fail-open alert.
    //!
    //! A guardrail with `fail_open = true` that errors lets the call through
    //! unchecked. That is the opt-in case, not the default, and
    //! it is stamped on the audit row. These cover the third half: making it
    //! visible to an operator who is not already looking at the row.
    use super::build_skipped_guardrail_alerts;
    use crate::services::system_alerts::{Severity, compute_dedup_key};
    use serde_json::json;

    fn skip(config: &str, check: &str, reason: &str) -> serde_json::Value {
        json!({"config": config, "check": check, "reason": reason})
    }

    #[test]
    fn one_skipped_check_yields_one_alert() {
        let alerts = build_skipped_guardrail_alerts(
            Some("acme"),
            &json!([skip("pii-policy", "pii", "provider timeout")]),
        );
        assert_eq!(alerts.len(), 1);
        let a = &alerts[0];
        assert_eq!(a.tenant_id.as_deref(), Some("acme"));
        assert_eq!(a.resource_type.as_deref(), Some("guardrail"));
        assert_eq!(a.resource_id.as_deref(), Some("pii-policy"));
        assert_eq!(a.title, "Guardrail not running (traffic passed unchecked)");
        assert!(a.message.contains("pii-policy"));
        assert!(a.message.contains("provider timeout"));
    }

    #[test]
    fn severity_is_high_not_medium() {
        // A control that is not running is not "partially working". If this
        // drops to Medium it stops paging and the whole alert is decorative.
        let alerts =
            build_skipped_guardrail_alerts(Some("acme"), &json!([skip("c", "pii", "boom")]));
        assert!(matches!(alerts[0].severity, Severity::High));
    }

    #[test]
    fn message_names_the_traffic_consequence() {
        // The operator-facing point is not "a detector errored" (routine) but
        // "calls went out ungoverned" (not routine). Keep it in the text.
        let alerts =
            build_skipped_guardrail_alerts(Some("acme"), &json!([skip("c", "pii", "boom")]));
        assert!(
            alerts[0].message.contains("UNCHECKED"),
            "message must state that traffic passed unchecked: {}",
            alerts[0].message
        );
    }

    #[test]
    fn checks_from_one_config_group_into_a_single_alert() {
        // Three checks failing on one broken provider is one problem.
        let alerts = build_skipped_guardrail_alerts(
            Some("acme"),
            &json!([
                skip("strict", "pii", "provider down"),
                skip("strict", "toxicity", "provider down"),
                skip("strict", "prompt_injection", "provider down"),
            ]),
        );
        assert_eq!(alerts.len(), 1);
        let m = &alerts[0].message;
        assert!(m.contains("checks"), "plural form expected: {m}");
        for check in ["pii", "toxicity", "prompt_injection"] {
            assert!(m.contains(check), "{check} missing from {m}");
        }
    }

    #[test]
    fn distinct_configs_get_distinct_alerts_and_dedup_keys() {
        // The dedup key is (tenant, category, source, error_code) — NOT
        // resource_id. `resource_health_change` folds the id into `source`,
        // which is what keeps two broken configs from collapsing into one
        // alert and hiding the second outage.
        let alerts = build_skipped_guardrail_alerts(
            Some("acme"),
            &json!([
                skip("pii-policy", "pii", "x"),
                skip("tox-policy", "toxicity", "y")
            ]),
        );
        assert_eq!(alerts.len(), 2);
        let keys: Vec<String> = alerts
            .iter()
            .map(|a| {
                compute_dedup_key(
                    a.tenant_id.as_deref(),
                    a.category,
                    &a.source,
                    a.error_code.as_deref(),
                )
            })
            .collect();
        assert_ne!(keys[0], keys[1], "configs must not share a dedup key");
    }

    #[test]
    fn repeat_of_same_config_is_dedup_stable() {
        // A storm must bump occurrence_count on one row, not create thousands.
        // That depends on the key being identical across calls.
        let key_for = |reason: &str| {
            let alerts =
                build_skipped_guardrail_alerts(Some("acme"), &json!([skip("c", "pii", reason)]));
            compute_dedup_key(
                alerts[0].tenant_id.as_deref(),
                alerts[0].category,
                &alerts[0].source,
                alerts[0].error_code.as_deref(),
            )
        };
        // Even when the underlying error text differs between calls.
        assert_eq!(key_for("timeout after 5s"), key_for("connection reset"));
    }

    #[test]
    fn same_check_twice_in_one_call_is_not_listed_twice() {
        let alerts = build_skipped_guardrail_alerts(
            Some("acme"),
            &json!([skip("c", "pii", "boom"), skip("c", "pii", "boom")]),
        );
        assert_eq!(alerts.len(), 1);
        assert!(
            alerts[0].message.contains("(pii)") && alerts[0].message.contains("check ("),
            "singular, de-duplicated: {}",
            alerts[0].message
        );
    }

    #[test]
    fn null_and_empty_produce_no_alerts() {
        // The overwhelming majority of rows. Must be free and silent.
        assert!(build_skipped_guardrail_alerts(Some("acme"), &json!([])).is_empty());
        assert!(build_skipped_guardrail_alerts(Some("acme"), &json!(null)).is_empty());
        assert!(
            build_skipped_guardrail_alerts(Some("acme"), &json!({"not": "an array"})).is_empty()
        );
    }

    #[test]
    fn malformed_entry_still_alerts_rather_than_vanishing() {
        // A shape we did not expect is not a reason to drop the signal that a
        // guardrail stopped running — degrade to "unknown" and still page.
        let alerts = build_skipped_guardrail_alerts(Some("acme"), &json!([{"junk": 1}]));
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].resource_id.as_deref(), Some("unknown"));
    }

    #[test]
    fn missing_tenant_is_carried_as_none_not_invented() {
        let alerts = build_skipped_guardrail_alerts(None, &json!([skip("c", "pii", "boom")]));
        assert!(alerts[0].tenant_id.is_none());
    }
}

#[cfg(test)]
mod batch_size_tests {
    use super::*;

    /// A full proxy_logs batch must fit in one statement. It did not once the
    /// table passed 131 columns, and every full batch failed.
    #[test]
    fn a_full_audit_batch_fits_in_one_statement() {
        let columns = column_count(PROXY_LOG_INSERT_COLUMNS);
        let named = PROXY_LOG_INSERT_COLUMNS
            .split(',')
            .filter(|c| !c.trim().is_empty())
            .count();
        assert_eq!(columns, named);
        assert!(MAX_LOG_BATCH_ROWS * columns <= MAX_BIND_PARAMETERS);
        const { assert!(MAX_LOG_BATCH_ROWS >= 100, "batches stay worth batching") };
    }

    #[test]
    fn only_an_outage_holds_audit_rows() {
        assert!(not_taking_writes(&sqlx::Error::PoolTimedOut));
        assert!(not_taking_writes(&sqlx::Error::PoolClosed));
        assert!(not_taking_writes(&sqlx::Error::Io(std::io::Error::from(
            std::io::ErrorKind::ConnectionRefused
        ))));
        // The statement or the rows: waiting changes nothing.
        assert!(!not_taking_writes(&sqlx::Error::Protocol(
            "too many arguments for query: 68000".into()
        )));
        assert!(!not_taking_writes(&sqlx::Error::RowNotFound));
    }
}

#[cfg(test)]
mod interrupted_row_tests {
    use super::*;

    fn intent(
        path: &str,
        proxy_type: &str,
        subtype: Option<&str>,
    ) -> crate::services::audit_wal::Intent {
        crate::services::audit_wal::Intent {
            id: "intent-1".into(),
            tenant_id: Some("t".into()),
            method: "POST".into(),
            path: path.into(),
            client_ip: None,
            user_agent: None,
            credential_kind: None,
            credential_digest: None,
            run_id: None,
            correlation_id: None,
            admitted_at: UtcDateTime::now(),
            proxy_type: proxy_type.into(),
            proxy_subtype: subtype.map(str::to_string),
        }
    }

    /// The row of an interrupted call carries the classification its intent
    /// recorded: an interrupted credential exchange is typed by its subtype
    /// (and a grant of the OAuth flow by its flow), so the identity views
    /// leave it out of an AI System's calls; any other call keeps its
    /// surface and no subtype.
    #[test]
    fn an_interrupted_exchange_keeps_its_classification() {
        use crate::constants::proxy_subtype as st;
        for (path, subtype, flow) in [
            ("/v1/auth/token", st::TOKEN_EXCHANGE, None),
            ("/v1/proxy/oauth/s/i/token", st::TOKEN_REQUEST, None),
            (
                "/v1/proxy/oauth/s/i/token",
                st::REFRESH_TOKEN,
                Some(st::REFRESH_TOKEN),
            ),
            (
                "/v1/proxy/oauth/s/i/token",
                st::AUTHORIZATION_CODE,
                Some(st::AUTHORIZATION_CODE),
            ),
        ] {
            let row = interrupted_row(&intent(path, "oauth", Some(subtype)), None).unwrap();
            assert_eq!(row.proxy_type, "oauth", "{path}");
            assert_eq!(row.proxy_subtype.as_deref(), Some(subtype), "{path}");
            assert_eq!(row.oauth_flow_type.as_deref(), flow, "{path}");
            assert_eq!(row.error_type.as_deref(), Some(INTERRUPTED));
            assert!(!row.success);
        }
        let row = interrupted_row(&intent("/v1/proxy/mcp/s", "mcp", None), None).unwrap();
        assert_eq!(row.proxy_type, "mcp");
        assert_eq!(row.proxy_subtype, None);
    }
}
