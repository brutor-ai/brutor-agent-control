// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # The limits store: reachable, or not, and what the gateway does then
//!
//! Every usage limit is a counter in Redis, shared by every replica. When a
//! replica cannot reach Redis it does not count on its own: a per-replica
//! counter would multiply every limit by the number of replicas, and a
//! restart would reset it. So by default ([`WithoutRedis::Refuse`]) every
//! call whose limits must be admitted is refused with `503`
//! (`limits_unavailable`), readiness answers `503`, and a critical system
//! alert is raised.
//!
//! An installation may choose to keep serving instead
//! (`BRUTOR_LIMITS_WITHOUT_REDIS=divide_by_replicas`). Each replica then
//! admits on its own store against its share of each limit: the headroom it
//! last saw on the shared counter, divided by the number of live replicas
//! ([`super::degraded`]). The replicas together cannot admit more than the
//! headroom there was. A quota counter (budget, tokens, requests, skill and
//! MCP call counts, by day and month) this replica never saw starts from the
//! durable ledger (`usage_logs`), which each replica reads while the store
//! cannot be reached ([`LedgerBases`]); a run's limits (its counters, its
//! principal's new and open runs and delegated floor, its strictest cost
//! ceiling) start from the audit trail (`proxy_logs`,
//! [`super::run_ledger`]). A counter neither seen nor in a completed ledger
//! read has no known headroom, and its limit is refused, not guessed. Every audit row a call
//! admitted that way writes is marked (`pre_action_state.limits_store`), and
//! readiness answers `200` with `status: degraded`. The mode ends by itself
//! at the first answer from Redis.
//!
//! ## The live replicas
//!
//! A replica is live while its System Operations listener holds its
//! connection to Postgres: that connection carries the application name
//! `brutor-core/<instance id>` ([`application_name`]), and
//! [`count_live_replicas`] counts the distinct names in `pg_stat_activity`.
//! Postgres ends a dead process's session, so the count needs no heartbeat
//! and does not depend on Redis, which is the thing that is missing when the
//! count is needed. The control plane counts the same names to know how many
//! replicas must acknowledge an operator action.

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use brutor_time::UtcDateTime;
use dashmap::DashMap;
use serde::Serialize;

/// What the application name of every replica's listener connection starts
/// with. The control plane's census uses the same prefix.
pub const APPLICATION_NAME_PREFIX: &str = "brutor-core/";

/// How long one call to the limits store may take before the store counts
/// as unreachable for that call. A Redis that is paused keeps its sockets
/// open and answers nothing; without a deadline every governed call would
/// wait for it.
pub const STORE_DEADLINE: Duration = Duration::from_secs(2);

/// How often each replica counts the live replicas and asks Redis for a
/// sign of life (`tasks::limits_store_watch`).
pub const WATCH_EVERY: Duration = Duration::from_secs(2);

/// The `error_code` of the system alert raised while the store is
/// unreachable.
pub const ALERT_ERROR_CODE: &str = "limits_store_unavailable";

/// What a replica does with the calls it must admit while Redis cannot be
/// reached (`BRUTOR_LIMITS_WITHOUT_REDIS`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum WithoutRedis {
    /// Refuse them (`503 limits_unavailable`). The default.
    #[default]
    Refuse,
    /// Admit them on this replica's own store, against its share of each
    /// limit (the headroom last seen, divided by the live replicas).
    DivideByReplicas,
}

impl WithoutRedis {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "refuse" => Some(Self::Refuse),
            "divide_by_replicas" => Some(Self::DivideByReplicas),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Refuse => "refuse",
            Self::DivideByReplicas => "divide_by_replicas",
        }
    }
}

/// The application name a replica's listener connection carries.
pub fn application_name(instance_id: &str) -> String {
    format!("{APPLICATION_NAME_PREFIX}{instance_id}")
}

/// The distinct replicas whose listener connection is open right now.
pub async fn count_live_replicas(db: &sqlx::PgPool) -> Result<u32, sqlx::Error> {
    let n: i64 = sqlx::query_scalar(
        "SELECT count(DISTINCT application_name) FROM pg_stat_activity \
          WHERE datname = current_database() AND application_name LIKE $1",
    )
    .bind(format!("{APPLICATION_NAME_PREFIX}%"))
    .fetch_one(db)
    .await?;
    Ok(n.max(0) as u32)
}

/// Whether a store error means the store cannot be reached (as opposed to a
/// refused or malformed command, which is a defect and is refused as such).
pub fn is_unreachable(e: &redis::RedisError) -> bool {
    e.is_io_error()
        || e.is_connection_dropped()
        || e.is_connection_refusal()
        || e.is_timeout()
        || matches!(
            e.kind(),
            redis::ErrorKind::BusyLoadingError | redis::ErrorKind::TryAgain
        )
}

/// The error a call to the store that ran out of [`STORE_DEADLINE`] gives.
pub fn deadline_error() -> redis::RedisError {
    redis::RedisError::from(std::io::Error::new(
        std::io::ErrorKind::TimedOut,
        format!(
            "the limits store did not answer within {} s",
            STORE_DEADLINE.as_secs()
        ),
    ))
}

/// Run one call to the store under [`STORE_DEADLINE`].
pub async fn within_deadline<T>(
    call: impl std::future::Future<Output = Result<T, redis::RedisError>>,
) -> Result<T, redis::RedisError> {
    match tokio::time::timeout(STORE_DEADLINE, call).await {
        Ok(r) => r,
        Err(_) => Err(deadline_error()),
    }
}

/// The one connection to Redis every caller uses: the limits, the run
/// counters, the conversation and session state, the rate credits, the
/// caches, the OAuth bridge, the presence beats.
///
/// Every command it sends runs under [`STORE_DEADLINE`]: a paused Redis
/// keeps its sockets open and answers nothing, and a call with no deadline
/// waits for it as long as its client does. While the store is known to be
/// unreachable no command is sent at all; the call gets the
/// [`StoreState::known_unreachable`] error at once. What a command finds is
/// recorded: an unreachable store starts an outage, an answer ends one. So
/// each caller turns the one error into its own fail-closed answer: a limit
/// or an admission refuses, a cache misses, a best-effort write gives up.
///
/// It is a [`redis::aio::ConnectionLike`], so every command, pipeline and
/// script goes through it unchanged. `tests/redis_deadline_guard.rs` keeps
/// it the only way to Redis.
#[derive(Clone)]
pub struct StoreConn {
    manager: redis::aio::ConnectionManager,
    state: std::sync::Arc<StoreState>,
}

impl StoreConn {
    /// Wrap the builder's connection, recording into `state` (the limits
    /// store's, so every caller shares one view of the store).
    pub fn new(manager: redis::aio::ConnectionManager, state: std::sync::Arc<StoreState>) -> Self {
        Self { manager, state }
    }

    /// A connection with a record of the store of its own (refuse mode), for
    /// a test or tool that holds no gateway state. The gateway's callers all
    /// share the limits store's ([`super::UsageState::store_conn`]).
    pub fn standalone(manager: redis::aio::ConnectionManager) -> Self {
        Self::new(
            manager,
            std::sync::Arc::new(StoreState::new(WithoutRedis::Refuse)),
        )
    }

    /// The same connection, recording into `state` instead.
    pub(super) fn recording_into(self, state: std::sync::Arc<StoreState>) -> Self {
        Self {
            manager: self.manager,
            state,
        }
    }

    /// What this connection has found of the store.
    pub fn state(&self) -> &StoreState {
        &self.state
    }

    /// The same connection under the deadline, but sent even while the store
    /// is known unreachable, and recording nothing: for the calls that must
    /// reach such a store, the watch's probe (which is how an outage ends)
    /// and the operator's recycle of the connection (whose expected failure
    /// is no outage).
    pub fn without_short_circuit(&self) -> Deadlined {
        Deadlined(self.manager.clone())
    }

    fn observe<T>(&self, r: Result<T, redis::RedisError>) -> Result<T, redis::RedisError> {
        match &r {
            Ok(_) => {
                self.state.note_reachable();
            }
            Err(e) if is_unreachable(e) => {
                self.state.note_unreachable(e);
            }
            Err(_) => {}
        }
        r
    }
}

impl redis::aio::ConnectionLike for StoreConn {
    fn req_packed_command<'a>(
        &'a mut self,
        cmd: &'a redis::Cmd,
    ) -> redis::RedisFuture<'a, redis::Value> {
        Box::pin(async move {
            if let Some(e) = self.state.known_unreachable() {
                return Err(e);
            }
            let r = within_deadline(self.manager.req_packed_command(cmd)).await;
            self.observe(r)
        })
    }

    fn req_packed_commands<'a>(
        &'a mut self,
        cmd: &'a redis::Pipeline,
        offset: usize,
        count: usize,
    ) -> redis::RedisFuture<'a, Vec<redis::Value>> {
        Box::pin(async move {
            if let Some(e) = self.state.known_unreachable() {
                return Err(e);
            }
            let r = within_deadline(self.manager.req_packed_commands(cmd, offset, count)).await;
            self.observe(r)
        })
    }

    fn get_db(&self) -> i64 {
        self.manager.get_db()
    }
}

/// The store's connection under the deadline only
/// ([`StoreConn::without_short_circuit`]).
#[derive(Clone)]
pub struct Deadlined(redis::aio::ConnectionManager);

impl redis::aio::ConnectionLike for Deadlined {
    fn req_packed_command<'a>(
        &'a mut self,
        cmd: &'a redis::Cmd,
    ) -> redis::RedisFuture<'a, redis::Value> {
        Box::pin(within_deadline(self.0.req_packed_command(cmd)))
    }

    fn req_packed_commands<'a>(
        &'a mut self,
        cmd: &'a redis::Pipeline,
        offset: usize,
        count: usize,
    ) -> redis::RedisFuture<'a, Vec<redis::Value>> {
        Box::pin(within_deadline(
            self.0.req_packed_commands(cmd, offset, count),
        ))
    }

    fn get_db(&self) -> i64 {
        self.0.get_db()
    }
}

/// This gateway process among the live ones: an id minted at process
/// start, unique per process.
#[derive(Debug)]
pub struct InstanceIdentity {
    instance_id: String,
}

impl InstanceIdentity {
    fn mint() -> Self {
        Self {
            instance_id: uuid::Uuid::new_v4().simple().to_string(),
        }
    }

    pub fn instance_id(&self) -> &str {
        &self.instance_id
    }

    /// The application name of this process's listener connection.
    pub fn application_name(&self) -> String {
        application_name(&self.instance_id)
    }
}

/// The value one key held when this replica last saw it on the shared store,
/// and until when that key lives.
#[derive(Debug, Clone, Copy)]
pub(super) struct Seen {
    pub value: f64,
    pub expires_ms: i64,
}

/// How often a replica reads the durable ledger again while the store
/// cannot be reached.
pub const LEDGER_READ_EVERY: Duration = Duration::from_secs(60);

/// The counter families whose ledger read enumerates every scope that has
/// usage in the window (the groups, the group's models and skills with
/// ledger rows): after a complete read, a counter of one of these families
/// the read did not name has a ledger value of 0. The other families
/// (tenant-wide and subtree counters) are read for the scopes their limits
/// are configured on, so only the counters a read named have a base.
pub const ENUMERATED_FAMILIES: [&str; 6] = [
    "tok:grp:",
    "cost:grp:",
    "req:grp:",
    "tokin:grp:",
    "tokout:grp:",
    "skx:grp:",
];

/// What one read of the durable ledger gave the counters on the shared
/// store's keyspace (`brutor:uq:{d|m}:{counter}:{window index}`).
#[derive(Debug, Clone, Default)]
pub struct LedgerBases {
    /// Each counter's ledger value in its window, by its full key.
    pub values: Vec<(String, i64)>,
    /// The windows (`d`/`m` and the index) every query of the read answered
    /// for: in those, a counter of an [`ENUMERATED_FAMILIES`] family the read
    /// did not name has a ledger value of 0.
    pub complete: Vec<(&'static str, i64)>,
}

#[derive(Debug, Default)]
struct Inner {
    unreachable_since: Option<UtcDateTime>,
    last_error: Option<String>,
    /// The live replicas, as last counted, and when.
    census: Option<(u32, UtcDateTime)>,
    /// When this outage's last read of the durable ledger was recorded.
    ledger_read_at: Option<std::time::Instant>,
    /// A read of the ledger is under way.
    ledger_reading: bool,
    /// The windows the last complete read covered.
    ledger_complete: Vec<(&'static str, i64)>,
    /// When this outage's last read of the durable run ledger was recorded.
    run_ledger_read_at: Option<std::time::Instant>,
    /// A read of the run ledger is under way.
    run_ledger_reading: bool,
    /// What this outage's last complete read of the run ledger gave
    /// ([`super::run_ledger::RunLedger`]); none before one, or after one
    /// that could not be completed.
    run_ledger: Option<std::sync::Arc<super::run_ledger::RunLedger>>,
}

/// The state of the limits store as this replica sees it.
#[derive(Debug)]
pub struct StoreState {
    mode: WithoutRedis,
    inner: Mutex<Inner>,
    /// An outage began since the watch last looked (it may be over already:
    /// it is alerted all the same).
    outage_seen: AtomicBool,
    /// Set while an outage lasts: every store call reads it, and takes the
    /// lock only during an outage (`inner` says since when and why).
    down: AtomicBool,
    identity: InstanceIdentity,
    /// Shared-store values of the counters and member sets this replica
    /// admitted on: the headroom a degraded admission divides.
    pub(super) last_seen: DashMap<String, Seen>,
    /// The counters a degraded admission has based on in this outage: the
    /// value each started from.
    pub(super) degraded_base: DashMap<String, i64>,
    /// The holds this replica admitted on its own store, which end there.
    pub(super) degraded_holds: DashMap<String, ()>,
    /// The durable ledger's value of each quota counter, as this outage's
    /// last read of it gave them ([`LedgerBases`]).
    pub(super) ledger: DashMap<String, i64>,
}

/// What `/ready` and `/health` report of the limits store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct LimitsStatus {
    /// `reachable` or `unreachable`.
    pub store: String,
    /// `BRUTOR_LIMITS_WITHOUT_REDIS`: `refuse` or `divide_by_replicas`.
    pub mode: String,
    /// True while calls are admitted on this replica's own store.
    pub degraded: bool,
    /// The live replicas, as last counted.
    pub replicas: Option<u32>,
    /// Since when the store cannot be reached.
    #[schema(value_type = Option<String>, format = DateTime)]
    pub unreachable_since: Option<UtcDateTime>,
    /// Why, while it cannot be reached.
    pub reason: Option<String>,
}

impl StoreState {
    pub(super) fn new(mode: WithoutRedis) -> Self {
        Self {
            mode,
            inner: Mutex::new(Inner::default()),
            outage_seen: AtomicBool::new(false),
            down: AtomicBool::new(false),
            identity: InstanceIdentity::mint(),
            last_seen: DashMap::new(),
            degraded_base: DashMap::new(),
            degraded_holds: DashMap::new(),
            ledger: DashMap::new(),
        }
    }

    fn inner(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn mode(&self) -> WithoutRedis {
        self.mode
    }

    pub fn identity(&self) -> &InstanceIdentity {
        &self.identity
    }

    pub fn is_reachable(&self) -> bool {
        self.inner().unreachable_since.is_none()
    }

    /// The store failed a call. Returns true when this is the change from
    /// reachable to unreachable.
    pub fn note_unreachable(&self, e: &redis::RedisError) -> bool {
        let mut inner = self.inner();
        if inner.unreachable_since.is_some() {
            return false;
        }
        // The cause of the outage, as the call that found it saw it.
        inner.last_error = Some(e.to_string());
        inner.unreachable_since = Some(UtcDateTime::now());
        self.down.store(true, Ordering::Release);
        drop(inner);
        self.outage_seen.store(true, Ordering::Release);
        tracing::error!(
            error = %e,
            mode = self.mode.as_str(),
            "the limits store (Redis) cannot be reached: {}",
            match self.mode {
                WithoutRedis::Refuse => "calls whose limits must be admitted are refused",
                WithoutRedis::DivideByReplicas =>
                    "calls are admitted on this replica against its share of each limit",
            }
        );
        true
    }

    /// Whether an outage began since the last call.
    pub fn take_outage_seen(&self) -> bool {
        self.outage_seen.swap(false, Ordering::AcqRel)
    }

    /// While the store is known unreachable: the error a call to it gives
    /// without being made (it would only wait out [`STORE_DEADLINE`]). The
    /// watch's probe ([`WATCH_EVERY`]) is what finds it reachable again.
    pub fn known_unreachable(&self) -> Option<redis::RedisError> {
        if !self.down.load(Ordering::Acquire) {
            return None;
        }
        let inner = self.inner();
        inner.unreachable_since.map(|since| {
            redis::RedisError::from(std::io::Error::new(
                std::io::ErrorKind::NotConnected,
                format!(
                    "the limits store cannot be reached (since {since}; \
                     {})",
                    inner.last_error.as_deref().unwrap_or("no answer")
                ),
            ))
        })
    }

    /// The store answered. Returns true when this ends an outage.
    pub fn note_reachable(&self) -> bool {
        if !self.down.load(Ordering::Acquire) {
            return false;
        }
        let mut inner = self.inner();
        let Some(since) = inner.unreachable_since.take() else {
            return false;
        };
        self.down.store(false, Ordering::Release);
        inner.last_error = None;
        inner.ledger_read_at = None;
        inner.ledger_complete.clear();
        inner.run_ledger_read_at = None;
        inner.run_ledger = None;
        drop(inner);
        // The next outage bases on what is seen until then.
        self.degraded_base.clear();
        self.ledger.clear();
        tracing::info!(
            unreachable_since = %since,
            "the limits store (Redis) answers again: limits are admitted on the shared counters"
        );
        true
    }

    /// Keep a census.
    pub fn record_census(&self, live: u32) {
        self.inner().census = Some((live, UtcDateTime::now()));
    }

    /// The live replicas a degraded admission divides by: the last census,
    /// counting this replica at least. `None` before any census.
    pub fn replicas(&self) -> Option<u32> {
        self.inner().census.map(|(n, _)| n.max(1))
    }

    /// Calls are admitted on this replica's own store right now.
    pub fn is_degraded(&self) -> bool {
        self.mode == WithoutRedis::DivideByReplicas && !self.is_reachable()
    }

    pub fn status(&self) -> LimitsStatus {
        let inner = self.inner();
        let reachable = inner.unreachable_since.is_none();
        LimitsStatus {
            store: if reachable {
                "reachable"
            } else {
                "unreachable"
            }
            .to_string(),
            mode: self.mode.as_str().to_string(),
            degraded: !reachable && self.mode == WithoutRedis::DivideByReplicas,
            replicas: inner.census.map(|(n, _)| n.max(1)),
            unreachable_since: inner.unreachable_since,
            reason: (!reachable).then(|| {
                format!(
                    "the usage limits store (Redis at REDIS_URL) cannot be reached{}",
                    inner
                        .last_error
                        .as_deref()
                        .map(|e| format!(": {e}"))
                        .unwrap_or_default()
                )
            }),
        }
    }

    /// Whether this replica should read the durable ledger now: it admits on
    /// its own store, no read is under way, and none was recorded in this
    /// outage within [`LEDGER_READ_EVERY`]. `true` claims the read: the
    /// caller records it ([`Self::record_ledger`]).
    pub fn claim_ledger_read(&self) -> bool {
        if !self.is_degraded() {
            return false;
        }
        let mut inner = self.inner();
        let due = inner
            .ledger_read_at
            .is_none_or(|at| at.elapsed() >= LEDGER_READ_EVERY);
        if !due || inner.ledger_reading {
            return false;
        }
        inner.ledger_reading = true;
        true
    }

    /// Keep what a read of the durable ledger gave. A value only raises what
    /// an earlier read of this outage gave (the ledger only grows within a
    /// window). Ignored when the store answers again meanwhile.
    pub fn record_ledger(&self, read: LedgerBases) {
        let mut inner = self.inner();
        inner.ledger_reading = false;
        if inner.unreachable_since.is_none() {
            return;
        }
        inner.ledger_read_at = Some(std::time::Instant::now());
        inner.ledger_complete = read.complete;
        drop(inner);
        for (key, value) in read.values {
            let mut entry = self.ledger.entry(key).or_insert(value);
            if *entry < value {
                *entry = value;
            }
        }
    }

    /// The durable ledger's value of the counter `key`, when the reads of
    /// this outage know it: the value a read named, else 0 for a counter of
    /// an enumerated family in a window the last read covered completely.
    /// `None`: not known, and the counter has no durable base.
    pub(super) fn ledger_base(&self, key: &str) -> Option<i64> {
        if let Some(v) = self.ledger.get(key) {
            return Some(*v);
        }
        let rest = key.strip_prefix("brutor:uq:")?;
        let (label, rest) = rest.split_once(':')?;
        let (counter, idx) = rest.rsplit_once(':')?;
        let idx: i64 = idx.parse().ok()?;
        if !ENUMERATED_FAMILIES.iter().any(|f| counter.starts_with(f)) {
            return None;
        }
        self.inner()
            .ledger_complete
            .iter()
            .any(|(l, i)| *l == label && *i == idx)
            .then_some(0)
    }

    /// Whether this replica should read the durable run ledger now: as
    /// [`Self::claim_ledger_read`], for the run ledger
    /// (`services::degraded_run_ledger`). `true` claims the read: the caller
    /// records it ([`Self::record_run_ledger`]).
    pub fn claim_run_ledger_read(&self) -> bool {
        if !self.is_degraded() {
            return false;
        }
        let mut inner = self.inner();
        let due = inner
            .run_ledger_read_at
            .is_none_or(|at| at.elapsed() >= LEDGER_READ_EVERY);
        if !due || inner.run_ledger_reading {
            return false;
        }
        inner.run_ledger_reading = true;
        true
    }

    /// Keep what a read of the durable run ledger gave: `None` for a read
    /// that could not be completed, which leaves nothing known (a figure of
    /// a part of the ledger is no base: a run it missed would start at 0).
    /// Ignored when the store answers again meanwhile.
    pub fn record_run_ledger(&self, read: Option<super::run_ledger::RunLedger>) {
        let mut inner = self.inner();
        inner.run_ledger_reading = false;
        if inner.unreachable_since.is_none() {
            return;
        }
        inner.run_ledger_read_at = Some(std::time::Instant::now());
        inner.run_ledger = read.map(std::sync::Arc::new);
    }

    /// What this outage's last complete read of the run ledger gave.
    pub fn run_ledger(&self) -> Option<std::sync::Arc<super::run_ledger::RunLedger>> {
        self.inner().run_ledger.clone()
    }

    /// Remember what the shared store held for `key`.
    pub(super) fn saw(&self, key: &str, value: f64, ttl_secs: u64) {
        let expires_ms = super::now_epoch_ms() + ttl_secs.max(1) as i64 * 1000;
        self.last_seen
            .insert(key.to_string(), Seen { value, expires_ms });
    }

    /// Drop the values of keys that have expired on the shared store.
    pub fn prune(&self) {
        let now = super::now_epoch_ms();
        self.last_seen.retain(|_, s| s.expires_ms > now);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_mode_has_two_spellings_and_refuse_is_the_default() {
        assert_eq!(WithoutRedis::parse("refuse"), Some(WithoutRedis::Refuse));
        assert_eq!(
            WithoutRedis::parse(" divide_by_replicas "),
            Some(WithoutRedis::DivideByReplicas)
        );
        assert_eq!(WithoutRedis::parse("memory"), None);
        assert_eq!(WithoutRedis::parse(""), None);
        assert_eq!(WithoutRedis::default(), WithoutRedis::Refuse);
        for m in [WithoutRedis::Refuse, WithoutRedis::DivideByReplicas] {
            assert_eq!(WithoutRedis::parse(m.as_str()), Some(m));
        }
    }

    #[test]
    fn an_outage_is_reported_once_and_ends_at_the_first_answer() {
        let s = StoreState::new(WithoutRedis::Refuse);
        assert!(s.is_reachable() && !s.is_degraded());
        let e = deadline_error();
        assert!(is_unreachable(&e), "a missed deadline is unreachable");
        assert!(s.note_unreachable(&e));
        assert!(!s.note_unreachable(&e), "the change is reported once");
        let st = s.status();
        assert_eq!(st.store, "unreachable");
        assert!(!st.degraded, "refuse mode never degrades");
        assert!(st.reason.unwrap().contains("did not answer"));
        assert!(s.note_reachable());
        assert!(!s.note_reachable());
        assert_eq!(s.status().store, "reachable");
    }

    #[test]
    fn divide_mode_is_degraded_only_while_unreachable() {
        let s = StoreState::new(WithoutRedis::DivideByReplicas);
        assert!(!s.is_degraded());
        assert_eq!(s.replicas(), None, "no census, no share");
        s.record_census(0);
        assert_eq!(s.replicas(), Some(1), "this replica counts");
        s.record_census(3);
        s.note_unreachable(&deadline_error());
        assert!(s.is_degraded());
        let st = s.status();
        assert!(st.degraded && st.replicas == Some(3) && st.mode == "divide_by_replicas");
    }

    #[test]
    fn a_refused_command_is_not_an_unreachable_store() {
        let e = redis::RedisError::from((redis::ErrorKind::ResponseError, "ERR bad script"));
        assert!(!is_unreachable(&e));
    }

    #[test]
    fn every_process_has_its_own_id() {
        let (a, b) = (InstanceIdentity::mint(), InstanceIdentity::mint());
        assert_ne!(a.instance_id(), b.instance_id());
        assert!(a.application_name().starts_with(APPLICATION_NAME_PREFIX));
        assert!(
            a.application_name().len() < 64,
            "Postgres keeps 63 bytes of an application name"
        );
    }
}
