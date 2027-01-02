// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # Redis-Backed Usage State
//!
//! The shared counters every limit is enforced on: usage quotas, run and
//! session caps, rate buckets, in-flight slots — admitted atomically by the
//! [`admission`] engine, exact across every Core pod.
//!
//! The gateway does not run without Redis (main refuses to start). A Redis
//! that errors or does not answer refuses the requests whose limits it holds
//! (fail closed, `503 limits_unavailable`); a per-replica counter would
//! silently multiply every limit by the replica count. The one exception is
//! the installation's explicit choice to keep serving
//! (`BRUTOR_LIMITS_WITHOUT_REDIS=divide_by_replicas`): each replica then
//! admits against its share of each limit and marks the rows so admitted
//! ([`store`], [`degraded`]). `UsageState::new(None)` is the in-process store
//! the tests run on (`mem_kv`), under the same keys.

use brutor_time::UtcDateTime;
use dashmap::DashMap;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

mod admission;
pub mod audit_watermark;
mod degraded;
pub mod depth_floor;
mod durable;
mod founded;
mod mem_kv;
pub mod run_ledger;
pub mod scope_ops;
pub mod skill_activations;
pub mod store;

pub use admission::{
    Actual, Admission, Dim, DimKind, Fallback, Finish, HOLD_LEASE_MS, HOLD_RENEW_SECS, HoldGuard,
    Measure, NOT_THERE, OpenMode, Redirect, Shape, Verdict,
};
pub use durable::{DurableState, ReservedKey, Settled};

/// Fixed-window quota granularity. `Hour`/`Day` are rolling windows aligned to
/// the Unix epoch (so `Day` boundaries fall on UTC midnight); `Month` is a true
/// calendar month (variable length), indexed by `year*12 + month`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum QuotaWindow {
    Hour,
    Day,
    Month,
}

impl QuotaWindow {
    /// Nominal window length in seconds. For `Month` this is an approximation
    /// (30 days) used only where a coarse duration is acceptable — keying and
    /// TTL use [`QuotaWindow::index`] / [`QuotaWindow::ttl_secs`] instead, which
    /// are calendar-correct.
    pub fn secs(self) -> u64 {
        match self {
            QuotaWindow::Hour => 3600,
            QuotaWindow::Day => 86400,
            QuotaWindow::Month => 2_592_000,
        }
    }

    /// Short label used in Redis keys.
    pub fn label(self) -> &'static str {
        match self {
            QuotaWindow::Hour => "h",
            QuotaWindow::Day => "d",
            QuotaWindow::Month => "m",
        }
    }

    /// Stable index for the window containing `now`. Embedded in the counter
    /// key so the counter auto-rolls at the window boundary. `Hour`/`Day` divide
    /// the epoch timestamp (matching the legacy `now_secs / secs()` scheme);
    /// `Month` is `year*12 + month0` so December→January rolls correctly.
    pub fn index(self, now: UtcDateTime) -> i64 {
        match self {
            QuotaWindow::Hour => now.unix_seconds() / 3600,
            QuotaWindow::Day => now.unix_seconds() / 86400,
            QuotaWindow::Month => now.year() as i64 * 12 + now.month0() as i64,
        }
    }

    /// TTL for a counter key: window length + generous grace, so the previous
    /// window's key self-evicts well after it stops being read.
    pub fn ttl_secs(self) -> u64 {
        match self {
            QuotaWindow::Hour => 2 * 3600,
            QuotaWindow::Day => 2 * 86400,
            QuotaWindow::Month => 35 * 86400,
        }
    }
}

/// Raise a usage counter to at least the ledger value, atomically; never
/// lower it.
///
/// ARGV: value, ttl. Returns 1 when it raised the counter. Being a single
/// script it cannot interleave with an in-flight `INCRBY`/reserve, and since
/// it only ever increases, a concurrent increment can be over-counted
/// briefly, never lost. A fresh key gets the window TTL; an existing key
/// keeps its own.
const USAGE_RAISE_TO_LUA: &str = r#"
local cur = tonumber(redis.call('GET', KEYS[1]) or '0')
local v = tonumber(ARGV[1])
if v <= cur then
  return 0
end
if redis.call('EXISTS', KEYS[1]) == 1 then
  redis.call('SET', KEYS[1], v, 'KEEPTTL')
else
  redis.call('SET', KEYS[1], v, 'EX', tonumber(ARGV[2]))
end
return 1
"#;

/// Atomic counter increment: adjust a counter by a (possibly negative) delta,
/// flooring at zero so it can never go negative, and (re)set the window TTL.
/// Used by [`shadow_settle`] to accumulate each request's actual usage into the
/// quota counters. ARGV: delta, ttl.
const SETTLE_LUA: &str = r#"
local newv = redis.call('INCRBY', KEYS[1], tonumber(ARGV[1]))
if newv < 0 then
  redis.call('SET', KEYS[1], '0')
  newv = 0
end
redis.call('EXPIRE', KEYS[1], tonumber(ARGV[2]))
return newv
"#;

/// How long a run's counters outlive their last hop. Runs are finalized by
/// the idle sweeper long before this; the TTL only bounds abandoned keys.
///
/// A run parked on a human approval is the exception: its keys are kept alive
/// for the hold window on top of this (see [`UsageState::run_keep_alive`]),
/// because a `t0` that expired mid-hold would be re-created on the retry and
/// hand the run a fresh clock — a run could escape its ceiling by waiting.
pub const RUN_TTL_SECS: u64 = 86_400;

/// Every per-run key. Kept in one list so a keep-alive cannot extend some of
/// a run's counters and let the others lapse.
const RUN_FIELDS: [&str; 8] = [
    "t0",
    "paused",
    "calls",
    "tokens",
    "cost",
    "actions",
    RUN_FIELD_COST_CEILING,
    RUN_FIELD_REQUIRE_PRICES,
];

/// The field of a run's strictest cost ceiling (micro-USD): the lowest
/// `max_cost_per_run_usd` of every AI System that has taken a step in the
/// run ([`UsageState::run_strictest`]).
pub const RUN_FIELD_COST_CEILING: &str = "cost_ceiling";

/// The field of the price kinds a run requires a declared price for (a
/// bit set, `tool_pricing::KindSet`): every kind any AI System that has
/// taken a step in the run requires ([`UsageState::run_strictest`]).
pub const RUN_FIELD_REQUIRE_PRICES: &str = "require_prices";

/// The lower of two ceilings, either of which may be absent.
fn strictest_of(a: Option<i64>, b: Option<i64>) -> Option<i64> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

/// Lower a run's cost ceiling to the caller's own, add the price kinds the
/// caller requires to the run's, and answer both, in one atomic step.
/// KEYS[1] the ceiling, KEYS[2] the required kinds; ARGV[1] the caller's own
/// ceiling (-1: none), ARGV[2] the TTL, ARGV[3] the caller's required kinds
/// (bits, 0: none). Answers `{ceiling or -1, kinds}`. A key that exists
/// lives at least the TTL more, as the run's counters do with every step; a
/// longer TTL (a run parked on a human) is kept.
const RUN_CEILING_LUA: &str = r#"
local ttl = tonumber(ARGV[2])
local function hold(key, value, existed)
  if existed then
    redis.call('SET', key, tostring(value), 'KEEPTTL')
  else
    redis.call('SET', key, tostring(value), 'EX', ttl)
  end
end
local function refresh(key)
  local cur = redis.call('TTL', key)
  if cur >= 0 and cur < ttl then redis.call('EXPIRE', key, ttl) end
end
local v = tonumber(redis.call('GET', KEYS[1]) or '')
local own = tonumber(ARGV[1])
if own >= 0 and (v == nil or own < v) then
  hold(KEYS[1], own, v ~= nil)
  v = own
end
if v ~= nil then refresh(KEYS[1]) else v = -1 end
local k = tonumber(redis.call('GET', KEYS[2]) or '')
local add = tonumber(ARGV[3])
local merged = bit.bor(k or 0, add)
if k == nil or merged ~= k then
  if merged ~= 0 then hold(KEYS[2], merged, k ~= nil) end
end
if merged ~= 0 then refresh(KEYS[2]) end
return {v, merged}
"#;

/// What a run is held to, the strictest of every AI System that has taken
/// a step in it ([`UsageState::run_strictest`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RunStrictest {
    /// The lowest cost ceiling declared (micro-USD); `None`: none declared.
    pub ceiling: Option<i64>,
    /// Every price kind a declared price is required for.
    pub required: crate::services::tool_pricing::KindSet,
}

pub struct UsageState {
    /// The shared store, through the one connection every caller uses
    /// (its deadline, no call while it is known unreachable).
    redis: Option<store::StoreConn>,
    /// Run clocks for `new(None)` (tests): start and paused time. The run's
    /// counted terms live in `mem` under their Redis keys.
    mem_run: DashMap<String, MemRun>,
    /// The keyspace stand-in for `new(None)` (tests): the admission engine
    /// and the usage counters, under the same keys Redis would hold.
    mem: mem_kv::MemKv,
    /// Admission holds this replica owns: renewed while it lives, ended by
    /// settle or by their guard (see `admission`).
    live_holds: DashMap<String, std::sync::Arc<admission::LiveHold>>,
    /// Whether the shared store answers, what to do when it does not, and
    /// this replica's identity among the live ones. Shared with every
    /// clone of the store's connection ([`Self::store_conn`]).
    store: std::sync::Arc<store::StoreState>,
}

/// One run's accumulated spend, as the gate sees it.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct RunUsage {
    pub calls: i64,
    pub tokens: i64,
    pub cost_usd: f64,
    /// Seconds the run has been EXECUTING: since its first governed call,
    /// less the time it spent parked on a human approval (`paused_ms`).
    /// The per-run duration ceiling bounds the agent's own runtime; a wait
    /// for a person is governance, not runtime.
    pub age_secs: i64,
    /// Wall-clock start of the run's clock (epoch ms); 0 when unknown.
    pub started_ms: i64,
    /// Hold time already subtracted from `age_secs`.
    pub paused_ms: i64,
}

impl RunUsage {
    /// The same usage with a (larger) paused figure applied. Paused time only
    /// ever grows — see [`UsageState::run_record_paused`].
    pub fn with_paused(self, paused_ms: i64, now_ms: i64) -> Self {
        let paused_ms = paused_ms.max(self.paused_ms);
        if self.started_ms <= 0 {
            return Self { paused_ms, ..self };
        }
        Self {
            age_secs: ((now_ms - self.started_ms - paused_ms).max(0)) / 1000,
            paused_ms,
            ..self
        }
    }
}

/// The store's clock (Unix ms), for tests that read what an admission
/// wrote at the clock.
#[doc(hidden)]
pub fn now_ms_for_tests() -> i64 {
    now_epoch_ms()
}

pub(crate) fn now_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

#[derive(Debug, Clone, Copy)]
struct MemRun {
    started: Instant,
    paused_ms: i64,
}

impl MemRun {
    fn new() -> Self {
        Self {
            started: Instant::now(),
            paused_ms: 0,
        }
    }
}

impl UsageState {
    pub fn new(redis: Option<redis::aio::ConnectionManager>) -> Self {
        let store = std::sync::Arc::new(store::StoreState::new(store::WithoutRedis::Refuse));
        Self {
            redis: redis.map(|m| store::StoreConn::new(m, store.clone())),
            mem_run: DashMap::new(),
            mem: mem_kv::MemKv::default(),
            live_holds: DashMap::new(),
            store,
        }
    }

    /// The same store, with what to do while Redis cannot be reached
    /// (`BRUTOR_LIMITS_WITHOUT_REDIS`).
    pub fn without_redis(mut self, mode: store::WithoutRedis) -> Self {
        let state = std::sync::Arc::new(store::StoreState::new(mode));
        self.redis = self.redis.take().map(|c| c.recording_into(state.clone()));
        self.store = state;
        self
    }

    /// The store's connection, for every other caller of Redis: one view of
    /// whether the store answers, one deadline. `None` without Redis.
    pub fn store_conn(&self) -> Option<store::StoreConn> {
        self.redis.clone()
    }

    pub fn has_redis(&self) -> bool {
        self.redis.is_some()
    }

    /// Whether the shared store answers and what the gateway does when it
    /// does not.
    pub fn store(&self) -> &store::StoreState {
        &self.store
    }

    /// What readiness and health report of the limits store.
    pub fn limits_status(&self) -> store::LimitsStatus {
        self.store.status()
    }

    /// Ask the shared store for a sign of life, and keep what it says.
    /// Returns whether it answered. Without Redis (tests) it always does.
    pub async fn probe_store(&self) -> bool {
        let Some(redis) = self.redis.as_ref() else {
            return true;
        };
        // Asked even while the store is known unreachable: this is how an
        // outage ends.
        let mut conn = redis.without_short_circuit();
        match redis::cmd("PING").query_async::<String>(&mut conn).await {
            Ok(_) => {
                self.store.note_reachable();
                true
            }
            Err(e) => {
                self.store.note_unreachable(&e);
                false
            }
        }
    }

    /// One look at the limits store, every [`store::WATCH_EVERY`]: count the
    /// live replicas, ask Redis for a sign of life, and raise (again, while
    /// it lasts) or resolve the system alert. Returns whether Redis
    /// answered.
    pub async fn watch_store(&self, db: &sqlx::PgPool) -> bool {
        match store::count_live_replicas(db).await {
            Ok(n) => self.store.record_census(n),
            Err(e) => tracing::warn!(error = %e, "the live replicas could not be counted"),
        }
        let was_reachable = self.store.is_reachable();
        // The status of the outage as it was, for an alert of one that is
        // over by the time this looks.
        let before = self.store.status();
        let answered = self.probe_store().await;
        let began = self.store.take_outage_seen();
        self.store.prune();
        let status = if answered {
            before
        } else {
            self.store.status()
        };
        let alert =
            crate::services::system_alerts::SystemAlertInput::limits_store_unavailable(&status);
        if (!answered || began)
            && let Err(e) = crate::services::system_alerts::raise(db, alert.clone()).await
        {
            tracing::error!(error = %e, "the limits store alert could not be raised");
        }
        if answered
            && (began || !was_reachable)
            && let Err(e) = crate::services::system_alerts::resolve_recovered(
                db,
                &alert,
                "auto-resolved: the limits store answers again",
            )
            .await
        {
            tracing::warn!(error = %e, "the limits store alert could not be resolved");
        }
        answered
    }

    /// `e` came from the shared store: keep it, and say whether the call may
    /// go to this replica's own store instead (the store is unreachable and
    /// the installation chose to divide).
    fn store_failed(&self, e: &redis::RedisError) -> bool {
        if !store::is_unreachable(e) {
            return false;
        }
        self.store.note_unreachable(e);
        self.store.mode() == store::WithoutRedis::DivideByReplicas
    }

    fn current_minute_key() -> String {
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        format!("{}", secs / 60)
    }

    fn current_hour_key() -> String {
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        format!("{}", secs / 3600)
    }

    fn current_day_key() -> String {
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        format!("{}", secs / 86400)
    }

    // -----------------------------------------------------------------------
    // RPM (requests per minute)
    // -----------------------------------------------------------------------

    /// Increment RPM counter and return the new value.
    /// Uses Redis INCR with auto-expire for cross-pod aggregation.
    pub async fn increment_rpm(&self, model_id: &str) -> i64 {
        let key = format!("brutor:rpm:{}:{}", model_id, Self::current_minute_key());
        self.incr_with_ttl(&key, 1, 120).await
    }

    /// Get current RPM for a model from Redis.
    pub async fn get_rpm(&self, model_id: &str) -> i64 {
        let key = format!("brutor:rpm:{}:{}", model_id, Self::current_minute_key());
        self.get_i64(&key).await
    }

    /// Check if RPM exceeds limit.
    pub async fn check_rpm(&self, model_id: &str, limit: i32) -> bool {
        self.get_rpm(model_id).await >= limit as i64
    }

    // -----------------------------------------------------------------------
    // TPM (tokens per minute)
    // -----------------------------------------------------------------------

    /// Increment TPM counter by `tokens` and return the new value.
    pub async fn add_tpm(&self, model_id: &str, tokens: i64) -> i64 {
        let key = format!("brutor:tpm:{}:{}", model_id, Self::current_minute_key());
        self.incr_with_ttl(&key, tokens, 120).await
    }

    /// Get current TPM for a model from Redis.
    pub async fn get_tpm(&self, model_id: &str) -> i64 {
        let key = format!("brutor:tpm:{}:{}", model_id, Self::current_minute_key());
        self.get_i64(&key).await
    }

    /// Check if TPM exceeds limit.
    pub async fn check_tpm(&self, model_id: &str, limit: i32) -> bool {
        self.get_tpm(model_id).await >= limit as i64
    }

    // -----------------------------------------------------------------------
    // Cooldowns
    // -----------------------------------------------------------------------

    /// Set a cooldown for a model. TTL = cooldown duration.
    pub async fn set_cooldown(&self, model_id: &str, ttl_secs: u64) {
        let key = format!("brutor:cooldown:{model_id}");
        self.set_with_ttl(&key, "1", ttl_secs).await;
    }

    /// Check if a model is in cooldown.
    pub async fn is_cooled_down(&self, model_id: &str) -> bool {
        let key = format!("brutor:cooldown:{model_id}");
        self.exists(&key).await
    }

    /// Clear a cooldown for a model.
    pub async fn clear_cooldown(&self, model_id: &str) {
        let key = format!("brutor:cooldown:{model_id}");
        self.del(&key).await;
    }

    // -----------------------------------------------------------------------
    // Active requests (for least-busy routing)
    // -----------------------------------------------------------------------

    /// Increment active request count. Returns new value.
    pub async fn begin_request(&self, model_id: &str) -> i64 {
        let key = format!("brutor:active:{model_id}");
        self.incr_with_ttl(&key, 1, 300).await // 5min safety TTL
    }

    /// Decrement active request count (floored at 0).
    pub async fn end_request(&self, model_id: &str) {
        let key = format!("brutor:active:{model_id}");
        self.decr_floor_zero(&key).await;
    }

    /// Get active request count.
    pub async fn get_active_requests(&self, model_id: &str) -> i64 {
        let key = format!("brutor:active:{model_id}");
        self.get_i64(&key).await
    }

    // -----------------------------------------------------------------------
    // Per-run counters (run-level caps)
    //
    // Scoped to one `root_task_id` — the run id minted at request entry — so
    // a runaway agent loop is stopped at ITS OWN expense rather than after
    // it has consumed the whole resource group's daily budget and 429'd
    // every other system in the group until midnight.
    //
    // Cost is accumulated in integer micro-dollars: Redis INCRBY is integer,
    // and float accumulation over thousands of hops drifts.
    // -----------------------------------------------------------------------

    fn run_key(tenant_id: &str, run_id: &str, field: &str) -> String {
        format!("brutor:run:{}:{}:{}", tenant_id, run_id, field)
    }

    /// The key of one of a run's counted terms (`calls`, `tokens`, `cost`):
    /// what run-cap admission dimensions reserve and settle against.
    pub fn run_counter_key(tenant_id: &str, run_id: &str, field: &str) -> String {
        Self::run_key(tenant_id, run_id, field)
    }

    /// A tenant's principal hold epoch (`run_intervention::HOLD_EPOCH_KEY_PREFIX`):
    /// 0 when the control plane never moved it. `Err` when the store cannot
    /// be reached.
    pub async fn principal_hold_epoch(&self, tenant_id: &str) -> Result<i64, redis::RedisError> {
        let key = format!(
            "{}{tenant_id}",
            crate::services::run_intervention::HOLD_EPOCH_KEY_PREFIX
        );
        match self.redis.as_ref() {
            Some(redis) => {
                let mut conn = redis.clone();
                let v: Option<i64> =
                    store::within_deadline(redis::cmd("GET").arg(&key).query_async(&mut conn))
                        .await?;
                Ok(v.unwrap_or(0))
            }
            None => Ok(self.mem.lock(now_epoch_ms()).get_int(&key)),
        }
    }

    /// Move a tenant's hold epoch, as the control plane does after it holds
    /// or restores a principal. Tests (and the in-memory twin) only.
    #[doc(hidden)]
    pub async fn bump_principal_hold_epoch(
        &self,
        tenant_id: &str,
    ) -> Result<i64, redis::RedisError> {
        let key = format!(
            "{}{tenant_id}",
            crate::services::run_intervention::HOLD_EPOCH_KEY_PREFIX
        );
        match self.redis.as_ref() {
            Some(redis) => {
                let mut conn = redis.clone();
                store::within_deadline(redis::cmd("INCR").arg(&key).query_async(&mut conn)).await
            }
            None => {
                let mut tx = self.mem.lock(now_epoch_ms());
                tx.incr_floor(&key, 1, None, false);
                Ok(tx.get_int(&key))
            }
        }
    }

    // -----------------------------------------------------------------------
    // Open runs per principal
    //
    // One sorted set per principal: member = the run's root, score = when
    // the entry expires (ms). Admitted as `DimKind::Open`; closed here.
    // -----------------------------------------------------------------------

    /// The open-run set of `principal_ref` in `tenant_id`.
    pub fn open_runs_key(tenant_id: &str, principal_ref: &str) -> String {
        format!("brutor:openruns:{tenant_id}:{principal_ref}")
    }

    /// Close `root` in `principal_ref`'s open-run set: the run ended, was
    /// finalised or aborted, and frees its slot. `Err` when the store cannot
    /// be reached (the caller logs it; the entry then lapses at its expiry).
    pub async fn close_open_run(
        &self,
        tenant_id: &str,
        principal_ref: &str,
        root: &str,
    ) -> Result<bool, redis::RedisError> {
        let key = Self::open_runs_key(tenant_id, principal_ref);
        match self.redis.as_ref() {
            Some(redis) => {
                let mut conn = redis.clone();
                let removed: i64 = store::within_deadline(
                    redis::cmd("ZREM")
                        .arg(&key)
                        .arg(root)
                        .query_async(&mut conn),
                )
                .await?;
                Ok(removed > 0)
            }
            None => {
                let mut tx = self.mem.lock(now_epoch_ms());
                let present = tx.zscore(&key, root).is_some();
                tx.zrem(&key, root);
                Ok(present)
            }
        }
    }

    /// Extend `root`'s entry in `principal_ref`'s open runs to at least
    /// `secs` from now, if it is open (`ZADD XX GT`): a held run stays
    /// open while it waits on a person. Never adds an entry.
    pub async fn extend_open_run(
        &self,
        tenant_id: &str,
        principal_ref: &str,
        root: &str,
        secs: u64,
    ) -> Result<(), redis::RedisError> {
        let key = Self::open_runs_key(tenant_id, principal_ref);
        let now = now_epoch_ms();
        let until = now + i64::try_from(secs).unwrap_or(i64::MAX / 2_000) * 1000;
        match self.redis.as_ref() {
            Some(redis) => {
                let mut conn = redis.clone();
                let script = redis::Script::new(
                    r#"
                    redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', ARGV[1])
                    local n = redis.call('ZADD', KEYS[1], 'XX', 'GT', 'CH', ARGV[2], ARGV[3])
                    local ttl = tonumber(ARGV[2]) - tonumber(ARGV[1])
                    if redis.call('PTTL', KEYS[1]) < ttl then redis.call('PEXPIRE', KEYS[1], ttl) end
                    return n
                    "#,
                );
                let mut inv = script.prepare_invoke();
                inv.key(&key).arg(now).arg(until).arg(root);
                store::within_deadline(inv.invoke_async::<i64>(&mut conn)).await?;
                Ok(())
            }
            None => {
                let mut tx = self.mem.lock(now);
                tx.zrem_upto(&key, now);
                if tx.zscore(&key, root).is_some_and(|s| s < until) {
                    tx.zadd(&key, root, until);
                }
                Ok(())
            }
        }
    }

    /// The expiry (ms) of `root`'s open entry in `principal_ref`'s set, if
    /// it is open at `now` (ms). A reading for tests and operators, never a
    /// decision: the admission decides.
    pub async fn open_run_expiry(
        &self,
        tenant_id: &str,
        principal_ref: &str,
        root: &str,
        now: i64,
    ) -> Result<Option<i64>, redis::RedisError> {
        let key = Self::open_runs_key(tenant_id, principal_ref);
        let score = match self.redis.as_ref() {
            Some(redis) => {
                let mut conn = redis.clone();
                let s: Option<f64> = store::within_deadline(
                    redis::cmd("ZSCORE")
                        .arg(&key)
                        .arg(root)
                        .query_async(&mut conn),
                )
                .await?;
                s.map(|s| s as i64)
            }
            None => self.mem.lock(now).zscore(&key, root),
        };
        Ok(score.filter(|s| *s > now))
    }

    /// How many runs `principal_ref` holds open at `now` (ms). A reading,
    /// never a decision.
    pub async fn open_runs_at(
        &self,
        tenant_id: &str,
        principal_ref: &str,
        now: i64,
    ) -> Result<i64, redis::RedisError> {
        let key = Self::open_runs_key(tenant_id, principal_ref);
        match self.redis.as_ref() {
            Some(redis) => {
                let mut conn = redis.clone();
                store::within_deadline(
                    redis::cmd("ZCOUNT")
                        .arg(&key)
                        .arg(format!("({now}"))
                        .arg("+inf")
                        .query_async(&mut conn),
                )
                .await
            }
            None => {
                let mut tx = self.mem.lock(now);
                tx.zrem_upto(&key, now);
                Ok(tx.zcard(&key))
            }
        }
    }

    /// What the run is held to after this step: its cost ceiling lowered to
    /// `own` (the ceiling the AI System taking this step declares; `None`
    /// when it declares none), and the price kinds it requires a declared
    /// price for, with `own_required` added (the kinds this system's
    /// envelope requires).
    ///
    /// A run spans every system it delegates to, and every one of them adds
    /// to the run's one set of counters. So every step of the run is judged
    /// against the lowest ceiling any system in it has declared, not only
    /// against its own: a delegate that declares none cannot spend without
    /// limit inside a run whose root declared one, and a root cannot loosen
    /// what a delegate tightened. A price requirement follows the run the
    /// same way: once a system that requires prices has taken a step, every
    /// later step of the run, on any hop, is held to it. The lowering, the
    /// adding and the read are one atomic step on the shared keyspace, so
    /// two replicas cannot each keep the looser of two.
    ///
    /// `Err` when the shared keyspace cannot be reached: the caller refuses
    /// (fail closed).
    pub async fn run_strictest(
        &self,
        tenant_id: &str,
        run_id: &str,
        own: Option<i64>,
        own_required: crate::services::tool_pricing::KindSet,
    ) -> Result<RunStrictest, redis::RedisError> {
        use crate::services::tool_pricing::KindSet;
        let key = Self::run_key(tenant_id, run_id, RUN_FIELD_COST_CEILING);
        let kinds_key = Self::run_key(tenant_id, run_id, RUN_FIELD_REQUIRE_PRICES);
        let own = own.map(|o| o.max(0));
        // Degraded: the strictest of the run as this replica last saw it, its
        // own store's and the caller's own. What another replica added since
        // is not known here; every one of this replica's steps is held to
        // what it knows.
        let mut seen = None;
        let mut seen_kinds = KindSet::EMPTY;
        if let Some(redis) = self.redis.as_ref() {
            let mut conn = redis.clone();
            let answer = match self.store.known_unreachable() {
                Some(e) => Err(e),
                None => {
                    store::within_deadline(
                        redis::Script::new(RUN_CEILING_LUA)
                            .key(&key)
                            .key(&kinds_key)
                            .arg(own.unwrap_or(-1))
                            .arg(RUN_TTL_SECS)
                            .arg(i64::from(own_required.bits()))
                            .invoke_async::<(i64, i64)>(&mut conn),
                    )
                    .await
                }
            };
            match answer {
                Ok((v, kinds)) => {
                    self.store.note_reachable();
                    if v >= 0 {
                        self.store.saw(&key, v as f64, RUN_TTL_SECS);
                    }
                    if kinds > 0 {
                        self.store.saw(&kinds_key, kinds as f64, RUN_TTL_SECS);
                    }
                    return Ok(RunStrictest {
                        ceiling: (v >= 0).then_some(v),
                        required: KindSet::from_bits(kinds),
                    });
                }
                Err(e) if self.store_failed(&e) => {
                    let (ledger, ledger_kinds) = self.ledger_strictest(tenant_id, run_id);
                    seen = strictest_of(
                        self.store
                            .last_seen
                            .get(&key)
                            .map(|s| s.value.round() as i64),
                        ledger,
                    );
                    seen_kinds = self
                        .store
                        .last_seen
                        .get(&kinds_key)
                        .map(|s| KindSet::from_bits(s.value.round() as i64))
                        .unwrap_or_default()
                        .union(KindSet::from_bits(ledger_kinds));
                }
                Err(e) => return Err(e),
            }
        }
        let mut tx = self.mem.lock(now_epoch_ms());
        let ttl_ms = RUN_TTL_SECS as i64 * 1000;
        let stored = match (tx.exists(&key).then(|| tx.get_int(&key)), seen) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        let strictest = match (stored, own) {
            (Some(v), Some(o)) => Some(v.min(o)),
            (v, o) => v.or(o),
        };
        if let Some(v) = strictest {
            tx.set_int(&key, v, Some(ttl_ms));
        }
        let stored_kinds = if tx.exists(&kinds_key) {
            KindSet::from_bits(tx.get_int(&kinds_key))
        } else {
            KindSet::EMPTY
        };
        let required = stored_kinds.union(seen_kinds).union(own_required);
        if !required.is_empty() {
            tx.set_int(&kinds_key, i64::from(required.bits()), Some(ttl_ms));
        }
        Ok(RunStrictest {
            ceiling: strictest,
            required,
        })
    }

    /// The run's strictest cost ceiling and required price kinds as the
    /// durable run ledger's last read found them, while this replica admits
    /// on its own store: those of every group that took a step in the run
    /// (`usage_state::run_ledger`). Nothing for a run the read does not name.
    fn ledger_strictest(&self, tenant_id: &str, run_id: &str) -> (Option<i64>, i64) {
        self.store
            .run_ledger()
            .and_then(|l| l.strictest(tenant_id, run_id))
            .unwrap_or((None, 0))
    }

    /// What [`Self::run_strictest`] would answer, without lowering the run's
    /// ceiling or adding to its required kinds: what an evaluation of a step
    /// reads (it writes nothing). The same degraded reading: a store that
    /// failed answers what this replica last saw.
    pub async fn peek_run_strictest(
        &self,
        tenant_id: &str,
        run_id: &str,
        own: Option<i64>,
        own_required: crate::services::tool_pricing::KindSet,
    ) -> Result<RunStrictest, redis::RedisError> {
        use crate::services::tool_pricing::KindSet;
        let key = Self::run_key(tenant_id, run_id, RUN_FIELD_COST_CEILING);
        let kinds_key = Self::run_key(tenant_id, run_id, RUN_FIELD_REQUIRE_PRICES);
        let own = own.map(|o| o.max(0));
        let local = |this: &Self, key: &str| {
            let mut tx = this.mem.lock(now_epoch_ms());
            tx.exists(key).then(|| tx.get_int(key))
        };
        let (stored, stored_kinds) = if let Some(redis) = self.redis.as_ref() {
            let mut conn = redis.clone();
            let answer = match self.store.known_unreachable() {
                Some(e) => Err(e),
                None => {
                    store::within_deadline(
                        redis::cmd("MGET")
                            .arg(&key)
                            .arg(&kinds_key)
                            .query_async::<(Option<i64>, Option<i64>)>(&mut conn),
                    )
                    .await
                }
            };
            match answer {
                Ok((v, k)) => (v.filter(|v| *v >= 0), k.unwrap_or(0)),
                Err(e) if self.store_failed(&e) => {
                    let seen =
                        |k: &str| self.store.last_seen.get(k).map(|s| s.value.round() as i64);
                    let (ledger, ledger_kinds) = self.ledger_strictest(tenant_id, run_id);
                    let ceiling = strictest_of(strictest_of(local(self, &key), seen(&key)), ledger);
                    let kinds = local(self, &kinds_key).unwrap_or(0)
                        | seen(&kinds_key).unwrap_or(0)
                        | ledger_kinds;
                    (ceiling, kinds)
                }
                Err(e) => return Err(e),
            }
        } else {
            (local(self, &key), local(self, &kinds_key).unwrap_or(0))
        };
        Ok(RunStrictest {
            ceiling: match (stored, own) {
                (Some(v), Some(o)) => Some(v.min(o)),
                (v, o) => v.or(o),
            },
            required: KindSet::from_bits(stored_kinds).union(own_required),
        })
    }

    /// The current values of `keys` (0 for a key that does not exist), read
    /// in one round trip and written nowhere: what an evaluation's would-be
    /// admission (`limits::would_admit`) judges counter dimensions against.
    /// `Err` when the store cannot be read: the evaluation cannot decide.
    pub async fn peek_counters(&self, keys: &[&str]) -> Result<Vec<i64>, redis::RedisError> {
        if keys.is_empty() {
            return Ok(Vec::new());
        }
        if let Some(redis) = self.redis.as_ref() {
            if let Some(e) = self.store.known_unreachable() {
                return Err(e);
            }
            let mut conn = redis.clone();
            let values: Vec<Option<i64>> =
                store::within_deadline(redis::cmd("MGET").arg(keys).query_async(&mut conn)).await?;
            return Ok(values.into_iter().map(|v| v.unwrap_or(0)).collect());
        }
        let mut tx = self.mem.lock(now_epoch_ms());
        Ok(keys.iter().map(|k| tx.get_int(k)).collect())
    }

    /// Read the run's usage so far, establishing its start clock on first
    /// touch. Called by the gate BEFORE the upstream request.
    ///
    /// `Err` when the shared counters cannot be read. It used to read
    /// as an empty run (every counter 0), which let every call through while
    /// Redis was erroring; the caller now fails closed.
    pub async fn run_usage(
        &self,
        tenant_id: &str,
        run_id: &str,
    ) -> Result<RunUsage, redis::RedisError> {
        self.run_usage_with(tenant_id, run_id, true).await
    }

    /// [`Self::run_usage`] without starting the run's clock: what an
    /// evaluation of a step reads (it writes nothing). A run whose clock has
    /// not started reads as a run of age 0, as the step that starts it would.
    pub async fn peek_run_usage(
        &self,
        tenant_id: &str,
        run_id: &str,
    ) -> Result<RunUsage, redis::RedisError> {
        self.run_usage_with(tenant_id, run_id, false).await
    }

    async fn run_usage_with(
        &self,
        tenant_id: &str,
        run_id: &str,
        start_clock: bool,
    ) -> Result<RunUsage, redis::RedisError> {
        let now_ms = now_epoch_ms();

        if self.redis.is_some() {
            return match self
                .shared_run_usage(tenant_id, run_id, start_clock, now_ms)
                .await
            {
                // The installation divides its limits by the replicas: the
                // run as this replica's own store and the durable run ledger
                // know it (`degraded`).
                Err(e) if self.store_failed(&e) => self
                    .degraded_run_usage(tenant_id, run_id, start_clock, now_ms)
                    .ok_or(e),
                r => r,
            };
        }

        let key = format!("{}:{}", tenant_id, run_id);
        let (elapsed_ms, paused_ms) = if start_clock {
            let entry = self.mem_run.entry(key).or_insert_with(MemRun::new);
            (entry.started.elapsed().as_millis() as i64, entry.paused_ms)
        } else {
            self.mem_run.get(&key).map_or((0, 0), |entry| {
                (entry.started.elapsed().as_millis() as i64, entry.paused_ms)
            })
        };
        let mut tx = self.mem.lock(now_ms);
        let calls = tx.get_int(&Self::run_key(tenant_id, run_id, "calls"));
        let tokens = tx.get_int(&Self::run_key(tenant_id, run_id, "tokens"));
        let micros = tx.get_int(&Self::run_key(tenant_id, run_id, "cost"));
        Ok(RunUsage {
            calls,
            tokens,
            cost_usd: micros as f64 / 1_000_000.0,
            age_secs: (elapsed_ms - paused_ms).max(0) / 1000,
            started_ms: now_ms - elapsed_ms,
            paused_ms,
        })
    }

    /// [`Self::run_usage_with`] on the shared store.
    async fn shared_run_usage(
        &self,
        tenant_id: &str,
        run_id: &str,
        start_clock: bool,
        now_ms: i64,
    ) -> Result<RunUsage, redis::RedisError> {
        let t0_key = Self::run_key(tenant_id, run_id, "t0");
        // First writer wins: the run's clock starts at its first
        // governed call, not at whichever pod happens to serve hop N.
        if start_clock {
            self.set_nx_with_ttl(&t0_key, &now_ms.to_string(), RUN_TTL_SECS)
                .await;
        }
        let t0 = self.try_get_i64(&t0_key).await?;
        let paused = self
            .try_get_i64(&Self::run_key(tenant_id, run_id, "paused"))
            .await?
            .max(0);
        let calls = self
            .try_get_i64(&Self::run_key(tenant_id, run_id, "calls"))
            .await?;
        let tokens = self
            .try_get_i64(&Self::run_key(tenant_id, run_id, "tokens"))
            .await?;
        let micros = self
            .try_get_i64(&Self::run_key(tenant_id, run_id, "cost"))
            .await?;
        Ok(RunUsage {
            calls,
            tokens,
            cost_usd: micros as f64 / 1_000_000.0,
            age_secs: if t0 > 0 {
                (now_ms - t0 - paused).max(0) / 1000
            } else {
                0
            },
            started_ms: t0.max(0),
            paused_ms: paused,
        })
    }

    /// Wall-clock start of a run's clock (epoch ms), WITHOUT starting it.
    /// `None` when no governed call has touched the run yet — there is then
    /// no clock to pause.
    pub async fn run_started_ms(&self, tenant_id: &str, run_id: &str) -> Option<i64> {
        if self.redis.is_some() {
            return self
                .get_i64_opt(&Self::run_key(tenant_id, run_id, "t0"))
                .await
                .filter(|t0| *t0 > 0);
        }
        self.mem_run
            .get(&format!("{}:{}", tenant_id, run_id))
            .map(|e| now_epoch_ms() - e.started.elapsed().as_millis() as i64)
    }

    /// Move a run's clock start `by_ms` into the past — as if the run had
    /// been open that much longer. Test support only (the `db-tests` suite):
    /// it lets a duration-ceiling test put the run past its ceiling by
    /// construction instead of racing the wall clock with `sleep`, which is
    /// what made those tests flaky under load. No-op for a run with no clock.
    #[cfg(any(test, feature = "db-tests"))]
    pub async fn run_backdate_start(&self, tenant_id: &str, run_id: &str, by_ms: i64) {
        if self.redis.is_some() {
            let key = Self::run_key(tenant_id, run_id, "t0");
            if let Some(t0) = self.get_i64_opt(&key).await.filter(|t| *t > 0)
                && let Some(ref redis) = self.redis
            {
                let mut conn = redis.clone();
                let _: Result<(), _> = redis::cmd("SET")
                    .arg(&key)
                    .arg(t0 - by_ms)
                    .arg("KEEPTTL")
                    .query_async(&mut conn)
                    .await;
            }
            return;
        }
        if let Some(mut entry) = self.mem_run.get_mut(&format!("{}:{}", tenant_id, run_id))
            && let Some(earlier) = entry
                .started
                .checked_sub(std::time::Duration::from_millis(by_ms.max(0) as u64))
        {
            entry.started = earlier;
        }
    }

    /// Record how long the run has spent parked on a human approval, and keep
    /// its keys alive for at least `keep_alive_secs`.
    ///
    /// Monotone: the stored figure is the MAX of what is there and
    /// `paused_ms`. Callers compute it from `tool_approval_requests` (merged
    /// intervals, the ledger's own rule) rather than adding one hold at a time,
    /// so two pods reconciling the same run concurrently converge on the same
    /// value instead of double-counting it.
    pub async fn run_record_paused(
        &self,
        tenant_id: &str,
        run_id: &str,
        paused_ms: i64,
        keep_alive_secs: u64,
    ) {
        let paused_ms = paused_ms.max(0);
        if let Some(ref redis) = self.redis {
            let mut conn = redis.clone();
            // One script: the figure only grows, and the key is never without
            // an expiry. An existing key keeps its own (a longer one, set for
            // a hold, is kept) and lives at least `keep` more; a new one is
            // written with it. ARGV: paused ms, keep (s).
            let script = redis::Script::new(
                r#"
                local cur = tonumber(redis.call('GET', KEYS[1]) or '0') or 0
                local new = tonumber(ARGV[1])
                local keep = tonumber(ARGV[2]) * 1000
                if new > cur then
                    if redis.call('EXISTS', KEYS[1]) == 1 then
                        redis.call('SET', KEYS[1], new, 'KEEPTTL')
                    else
                        redis.call('SET', KEYS[1], new, 'PX', keep)
                    end
                end
                local left = redis.call('PTTL', KEYS[1])
                if left == -1 or (left >= 0 and left < keep) then
                    redis.call('PEXPIRE', KEYS[1], keep)
                end
                return 0
                "#,
            );
            let keep = keep_alive_secs.max(RUN_TTL_SECS);
            let key = Self::run_key(tenant_id, run_id, "paused");
            let result: Result<i64, _> = script
                .key(&key)
                .arg(paused_ms)
                .arg(keep)
                .invoke_async(&mut conn)
                .await;
            if let Err(e) = result {
                tracing::debug!(key, error = %e, "Redis run pause update failed");
            }
            // The run's other keys live as long.
            self.run_keep_alive(tenant_id, run_id, keep).await;
            return;
        }
        if let Some(mut entry) = self.mem_run.get_mut(&format!("{}:{}", tenant_id, run_id)) {
            entry.paused_ms = entry.paused_ms.max(paused_ms);
        }
    }

    /// Extend every one of the run's keys to live at least `secs` more.
    ///
    /// Called when a hold is raised (for the hold window plus the normal run
    /// TTL) and when one is redeemed. Only ever lengthens a TTL, and only on
    /// keys that exist — a keep-alive must not create a `t0` and start a
    /// clock the run never started. Redis-only: the in-process store holds
    /// no TTL for runs, it is dropped when the run finalizes.
    pub async fn run_keep_alive(&self, tenant_id: &str, run_id: &str, secs: u64) {
        let Some(ref redis) = self.redis else {
            return;
        };
        let mut conn = redis.clone();
        let script = redis::Script::new(
            r#"
            local ttl = tonumber(ARGV[1])
            for i, k in ipairs(KEYS) do
                -- -2: no such key (never create one); -1: no expiry (no
                -- writer of the run's keys leaves one so; kept as a repair).
                local cur = redis.call('TTL', k)
                if cur == -1 or (cur >= 0 and cur < ttl) then
                    redis.call('EXPIRE', k, ttl)
                end
            end
            return 0
            "#,
        );
        let mut inv = script.prepare_invoke();
        for field in RUN_FIELDS {
            inv.key(Self::run_key(tenant_id, run_id, field));
        }
        inv.arg(secs);
        let result: Result<i64, _> = inv.invoke_async(&mut conn).await;
        if let Err(e) = result {
            tracing::debug!(run_id, error = %e, "Redis run keep-alive failed");
        }
    }

    /// Record one completed hop against the run with its actual figures.
    /// Test support and paths without an admission: a governed LLM call books
    /// its run usage by settling its admission hold.
    pub async fn run_commit(&self, tenant_id: &str, run_id: &str, tokens: i64, cost_usd: f64) {
        let micros = (cost_usd * 1_000_000.0).round() as i64;
        if self.redis.is_some() {
            self.incr_with_ttl(&Self::run_key(tenant_id, run_id, "calls"), 1, RUN_TTL_SECS)
                .await;
            if tokens > 0 {
                self.incr_with_ttl(
                    &Self::run_key(tenant_id, run_id, "tokens"),
                    tokens,
                    RUN_TTL_SECS,
                )
                .await;
            }
            if micros > 0 {
                self.incr_with_ttl(
                    &Self::run_key(tenant_id, run_id, "cost"),
                    micros,
                    RUN_TTL_SECS,
                )
                .await;
            }
            return;
        }
        self.mem_run
            .entry(format!("{}:{}", tenant_id, run_id))
            .or_insert_with(MemRun::new);
        let mut tx = self.mem.lock(now_epoch_ms());
        let ttl = Some(RUN_TTL_SECS as i64 * 1000);
        tx.incr_floor(&Self::run_key(tenant_id, run_id, "calls"), 1, ttl, false);
        tx.incr_floor(
            &Self::run_key(tenant_id, run_id, "tokens"),
            tokens.max(0),
            ttl,
            false,
        );
        tx.incr_floor(
            &Self::run_key(tenant_id, run_id, "cost"),
            micros.max(0),
            ttl,
            false,
        );
    }

    // -----------------------------------------------------------------------
    // Raw counters (the conversation ceiling, see `session_budget`)
    // -----------------------------------------------------------------------

    /// Set `key` to `value` with `ttl_secs` unless it already exists: seeds a
    /// live counter from the ledger without ever clobbering one in use.
    pub async fn seed_key_if_absent(
        &self,
        key: &str,
        value: i64,
        ttl_secs: u64,
    ) -> Result<bool, redis::RedisError> {
        if let Some(ref redis) = self.redis {
            let mut conn = redis.clone();
            let r = match self.store.known_unreachable() {
                Some(e) => Err(e),
                None => {
                    store::within_deadline(
                        redis::cmd("SET")
                            .arg(key)
                            .arg(value)
                            .arg("NX")
                            .arg("EX")
                            .arg(ttl_secs)
                            .query_async::<Option<String>>(&mut conn),
                    )
                    .await
                }
            };
            match r {
                Ok(r) => return Ok(r.is_some()),
                // Degraded: the ledger's value seeds this replica's own
                // store, which the degraded admission then bases on.
                Err(e) if self.store_failed(&e) => {}
                Err(e) => return Err(e),
            }
        }
        let mut tx = self.mem.lock(now_epoch_ms());
        if tx.exists(key) {
            return Ok(false);
        }
        tx.set_int(key, value, Some(ttl_secs as i64 * 1000));
        Ok(true)
    }

    // -----------------------------------------------------------------------
    // Rate credits (an agent grant's rate counts a held call once)
    // -----------------------------------------------------------------------

    /// Keep a rate credit at `key` for `ttl_secs`: a held call was counted,
    /// and its approved retry takes the credit instead of counting again.
    pub async fn set_rate_credit(&self, key: &str, ttl_secs: u64) -> Result<(), redis::RedisError> {
        if let Some(ref redis) = self.redis {
            let mut conn = redis.clone();
            let _: () = redis::cmd("SET")
                .arg(key)
                .arg(1)
                .arg("EX")
                .arg(ttl_secs.max(1))
                .query_async(&mut conn)
                .await?;
            return Ok(());
        }
        let mut tx = self.mem.lock(now_epoch_ms());
        tx.set_int(key, 1, Some(ttl_secs.max(1) as i64 * 1000));
        Ok(())
    }

    /// Take the rate credit at `key`: `true` for exactly one taker however
    /// many replicas ask at once (one `DEL` on the shared store), `false`
    /// when there is none. `Err` when the store cannot be reached.
    pub async fn take_rate_credit(&self, key: &str) -> Result<bool, redis::RedisError> {
        if let Some(ref redis) = self.redis {
            let mut conn = redis.clone();
            let n: i64 = redis::cmd("DEL").arg(key).query_async(&mut conn).await?;
            return Ok(n == 1);
        }
        let mut tx = self.mem.lock(now_epoch_ms());
        let had = tx.exists(key);
        tx.del(key);
        Ok(had)
    }

    // -----------------------------------------------------------------------
    // Tool calls emitted per group (LLM governance `tool_use` limits)
    // -----------------------------------------------------------------------

    fn tool_call_keys(group_id: &str) -> [String; 2] {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        [
            format!("brutor:toolc:{group_id}:h:{}", now / 3600),
            format!("brutor:toolc:{group_id}:d:{}", now / 86_400),
        ]
    }

    /// Add `n` emitted tool calls to the group's hour and day counters,
    /// atomically per key on the shared store, returning the new totals —
    /// so two replicas' responses crossing the limit together cannot both
    /// read "under". `Err` when the store cannot be reached (fail closed).
    pub async fn tool_calls_add(
        &self,
        group_id: &str,
        n: i64,
    ) -> Result<(i64, i64), redis::RedisError> {
        let [h, d] = Self::tool_call_keys(group_id);
        if let Some(ref redis) = self.redis {
            let mut conn = redis.clone();
            let (hv, dv): (i64, i64) = redis::pipe()
                .atomic()
                .incr(&h, n)
                .expire(&h, 7_200)
                .ignore()
                .incr(&d, n)
                .expire(&d, 172_800)
                .ignore()
                .query_async(&mut conn)
                .await?;
            return Ok((hv, dv));
        }
        let mut tx = self.mem.lock(now_epoch_ms());
        Ok((
            tx.incr_floor(&h, n, Some(7_200_000), false),
            tx.incr_floor(&d, n, Some(172_800_000), false),
        ))
    }

    /// The group's hour and day tool-call totals so far.
    pub async fn tool_calls_get(&self, group_id: &str) -> Result<(i64, i64), redis::RedisError> {
        let [h, d] = Self::tool_call_keys(group_id);
        Ok((self.counter_value(&h).await?, self.counter_value(&d).await?))
    }

    /// Delete a key (best effort).
    pub async fn delete_key(&self, key: &str) {
        if self.redis.is_some() {
            self.del(key).await;
        } else {
            self.mem.lock(now_epoch_ms()).del(key);
        }
    }

    /// Drop a finalized run's counters. Best-effort tidy-up; the TTL is the
    /// real guarantee.
    pub fn forget_run(&self, tenant_id: &str, run_id: &str) {
        self.mem_run.remove(&format!("{}:{}", tenant_id, run_id));
        if self.redis.is_none() {
            let mut tx = self.mem.lock(now_epoch_ms());
            for f in ["calls", "tokens", "cost", "actions"] {
                tx.del(&Self::run_key(tenant_id, run_id, f));
            }
        }
    }

    async fn set_nx_with_ttl(&self, key: &str, value: &str, ttl_secs: u64) {
        if let Some(ref redis) = self.redis {
            let mut conn = redis.clone();
            let _: Result<i64, _> = redis::cmd("SET")
                .arg(key)
                .arg(value)
                .arg("NX")
                .arg("EX")
                .arg(ttl_secs)
                .query_async(&mut conn)
                .await;
        }
    }

    // -----------------------------------------------------------------------
    // Tool call counters
    // -----------------------------------------------------------------------

    /// Increment hourly tool call counter.
    pub async fn increment_tool_calls_hour(&self, group_id: &str, count: i64) -> i64 {
        let key = format!("brutor:tool_hour:{}:{}", group_id, Self::current_hour_key());
        self.incr_with_ttl(&key, count, 7200).await // 2h TTL
    }

    /// Increment daily tool call counter.
    pub async fn increment_tool_calls_day(&self, group_id: &str, count: i64) -> i64 {
        let key = format!("brutor:tool_day:{}:{}", group_id, Self::current_day_key());
        self.incr_with_ttl(&key, count, 172800).await // 48h TTL
    }

    /// Get hourly tool call count.
    pub async fn get_tool_calls_hour(&self, group_id: &str) -> i64 {
        let key = format!("brutor:tool_hour:{}:{}", group_id, Self::current_hour_key());
        self.get_i64(&key).await
    }

    /// Get daily tool call count.
    pub async fn get_tool_calls_day(&self, group_id: &str) -> i64 {
        let key = format!("brutor:tool_day:{}:{}", group_id, Self::current_day_key());
        self.get_i64(&key).await
    }

    // -----------------------------------------------------------------------
    // Cumulative usage counters — reserve/commit substrate for the quota
    // refactor. Redis is the live oracle; `usage_logs` remains the durable
    // ledger. All amounts are i64 (cost carried as micro-USD by callers) so a
    // single integer API covers tokens / requests / cost without float drift.
    // A Redis error refuses what these counters must admit; the reconcile
    // job heals the counters from the ledger afterwards.
    // -----------------------------------------------------------------------

    /// The full key of a cumulative counter in `window`'s CURRENT index.
    /// Admission dimensions use exactly this key, so whatever reads a counter
    /// sees what the admission reserved.
    pub fn usage_key(counter_key: &str, window: QuotaWindow) -> String {
        Self::usage_redis_key(counter_key, window, window.index(UtcDateTime::now()))
    }

    /// The full key of a cumulative counter in the index of `window` that
    /// holds `now`.
    pub fn usage_key_at(counter_key: &str, window: QuotaWindow, now: UtcDateTime) -> String {
        Self::usage_redis_key(counter_key, window, window.index(now))
    }

    fn usage_redis_key(counter_key: &str, window: QuotaWindow, idx: i64) -> String {
        format!("brutor:uq:{}:{}:{}", window.label(), counter_key, idx)
    }

    /// Like [`read_usage`](Self::read_usage) but returns `None` when the Redis
    /// read FAILS (vs `Some(0)` for "no usage yet"). The snapshot path uses
    /// this to fall back to the authoritative ledger on a Redis outage
    /// instead of reading 0. Enforcement does not read-then-decide at all: it
    /// admits ([`Self::admit`]).
    pub async fn try_read_usage(&self, counter_key: &str, window: QuotaWindow) -> Option<i64> {
        let key = Self::usage_key(counter_key, window);
        match self.redis.as_ref() {
            Some(redis) => {
                let mut conn = redis.clone();
                // Under the store's deadline, and not asked at all while the
                // store is known unreachable: a paused Redis must not hold
                // the call that reads it.
                let result: Result<Option<i64>, _> = match self.store.known_unreachable() {
                    Some(e) => Err(e),
                    None => {
                        store::within_deadline(redis::cmd("GET").arg(&key).query_async(&mut conn))
                            .await
                    }
                };
                match result {
                    Ok(v) => {
                        self.store.note_reachable();
                        Some(v.unwrap_or(0))
                    }
                    Err(e) => {
                        self.store_failed(&e);
                        tracing::warn!(key = %key, error = %e, "try_read_usage: Redis read failed — caller will fall back to ledger");
                        None
                    }
                }
            }
            None => Some(self.mem.lock(now_epoch_ms()).get_int(&key)),
        }
    }

    /// Apply a (possibly negative) delta to a cumulative counter in the
    /// current window, flooring at zero.
    pub async fn settle_usage(&self, counter_key: &str, window: QuotaWindow, delta: i64) {
        if delta == 0 {
            return;
        }
        if let Some(ref redis) = self.redis {
            shadow_settle(redis.clone(), counter_key.to_string(), window, delta).await;
            return;
        }
        let key = Self::usage_key(counter_key, window);
        self.mem.lock(now_epoch_ms()).incr_floor(
            &key,
            delta,
            Some(window.ttl_secs() as i64 * 1000),
            false,
        );
    }

    /// Current counter value for the active window (0 if unset, and 0 on a
    /// Redis error — a display read; nothing enforces on it).
    pub async fn read_usage(&self, counter_key: &str, window: QuotaWindow) -> i64 {
        self.try_read_usage(counter_key, window).await.unwrap_or(0)
    }

    /// Force-set a counter to `value` (overwriting), with the window TTL. Used
    /// by the one-time shadow baseline backfill when shadow is first enabled on
    /// a system that already has ledger usage this window — `seed_usage_if_absent`
    /// can't fix that case because the counter is already non-zero.
    pub async fn set_usage(&self, counter_key: &str, window: QuotaWindow, value: i64) {
        let key = Self::usage_key(counter_key, window);
        if let Some(ref redis) = self.redis {
            let mut conn = redis.clone();
            let r: Result<(), _> = redis::cmd("SET")
                .arg(&key)
                .arg(value.max(0))
                .arg("EX")
                .arg(window.ttl_secs() as i64)
                .query_async(&mut conn)
                .await;
            if let Err(e) = r {
                tracing::warn!(key = %key, error = %e, "set_usage failed");
            }
            return;
        }
        self.mem.lock(now_epoch_ms()).set_int(
            &key,
            value.max(0),
            Some(window.ttl_secs() as i64 * 1000),
        );
    }

    /// Claim the one-time shadow baseline (SET NX a sentinel). Returns `true`
    /// exactly once per Redis lifetime, so the startup backfill runs once when
    /// shadow is first enabled (and again only if Redis — and thus the counters
    /// — were flushed). No-op-true without Redis (tests / mem mode).
    pub async fn try_claim_shadow_baseline(&self) -> bool {
        if let Some(ref redis) = self.redis {
            let mut conn = redis.clone();
            let r: Result<Option<String>, _> = redis::cmd("SET")
                .arg("brutor:uq:baseline:done")
                .arg("1")
                .arg("NX")
                .query_async(&mut conn)
                .await;
            return matches!(r, Ok(Some(_)));
        }
        true
    }

    /// Seed a counter from the durable ledger on a cold window — but only if it
    /// isn't already populated (so live reserves are never clobbered). Returns
    /// `true` if it actually seeded. Backfill for the reserve/commit cutover.
    pub async fn seed_usage_if_absent(
        &self,
        counter_key: &str,
        window: QuotaWindow,
        value: i64,
    ) -> bool {
        if value < 0 {
            return false;
        }
        let key = Self::usage_key(counter_key, window);
        if let Some(ref redis) = self.redis {
            let mut conn = redis.clone();
            // SET … NX EX: set only if absent, with the window TTL.
            let result: Result<Option<String>, _> = redis::cmd("SET")
                .arg(&key)
                .arg(value)
                .arg("NX")
                .arg("EX")
                .arg(window.ttl_secs() as i64)
                .query_async(&mut conn)
                .await;
            return match result {
                Ok(opt) => opt.is_some(),
                Err(e) => {
                    tracing::warn!(key = %key, error = %e, "Redis seed_usage_if_absent failed");
                    false
                }
            };
        }
        let mut tx = self.mem.lock(now_epoch_ms());
        if tx.exists(&key) {
            return false;
        }
        tx.set_int(&key, value, Some(window.ttl_secs() as i64 * 1000));
        true
    }

    /// Raise `counter_key`'s current-window value to at least `value`; never
    /// lower it. The reconcile heal: a counter that missed increments
    /// while Redis was erroring is brought back up to the ledger, which a
    /// cold-only seed could not do. Returns true when it raised the counter.
    pub async fn raise_usage_to(&self, counter_key: &str, window: QuotaWindow, value: i64) -> bool {
        if value <= 0 {
            return false;
        }
        let key = Self::usage_key(counter_key, window);
        if let Some(ref redis) = self.redis {
            let mut conn = redis.clone();
            let result: Result<i64, _> = redis::Script::new(USAGE_RAISE_TO_LUA)
                .key(&key)
                .arg(value)
                .arg(window.ttl_secs() as i64)
                .invoke_async(&mut conn)
                .await;
            return match result {
                Ok(raised) => raised == 1,
                Err(e) => {
                    tracing::warn!(key = %key, error = %e, "Redis raise_usage_to failed");
                    false
                }
            };
        }
        let mut tx = self.mem.lock(now_epoch_ms());
        if value > tx.get_int(&key) {
            tx.set_int_keepttl(&key, value, Some(window.ttl_secs() as i64 * 1000));
            true
        } else {
            false
        }
    }

    // -----------------------------------------------------------------------
    // Low-level Redis operations
    // -----------------------------------------------------------------------

    async fn incr_with_ttl(&self, key: &str, amount: i64, ttl_secs: u64) -> i64 {
        if let Some(ref redis) = self.redis {
            let mut conn = redis.clone();
            let result: Result<i64, _> = redis::pipe()
                .atomic()
                .incr(key, amount)
                .expire(key, ttl_secs as i64)
                .ignore()
                .query_async(&mut conn)
                .await;
            match result {
                Ok(val) => val,
                Err(e) => {
                    tracing::debug!(key, error = %e, "Redis INCR failed");
                    0
                }
            }
        } else {
            0
        }
    }

    async fn get_i64(&self, key: &str) -> i64 {
        if let Some(ref redis) = self.redis {
            let mut conn = redis.clone();
            let result: Result<i64, _> = redis::cmd("GET").arg(key).query_async(&mut conn).await;
            result.unwrap_or(0)
        } else {
            0
        }
    }

    /// `None` on a cache MISS, as distinct from a cached zero.
    ///
    /// `get_i64` collapses both to 0, which is right for a counter that
    /// starts at zero but wrong for a read-through cache: a miss must send
    /// the caller to the ledger, while a cached zero must not.
    /// A counter that must be READ to enforce: absent is 0, an error is an
    /// error. `get_i64` folds both into 0, which is right for best-effort
    /// reads and wrong for a ceiling.
    async fn try_get_i64(&self, key: &str) -> Result<i64, redis::RedisError> {
        let Some(redis) = self.redis.as_ref() else {
            return Ok(0);
        };
        let mut conn = redis.clone();
        let v: Option<i64> = redis::cmd("GET").arg(key).query_async(&mut conn).await?;
        Ok(v.unwrap_or(0))
    }

    async fn get_i64_opt(&self, key: &str) -> Option<i64> {
        let redis = self.redis.as_ref()?;
        let mut conn = redis.clone();
        let result: Result<Option<i64>, _> =
            redis::cmd("GET").arg(key).query_async(&mut conn).await;
        result.ok().flatten()
    }

    async fn set_with_ttl(&self, key: &str, value: &str, ttl_secs: u64) {
        if let Some(ref redis) = self.redis {
            let mut conn = redis.clone();
            let result: Result<(), _> = redis::cmd("SET")
                .arg(key)
                .arg(value)
                .arg("EX")
                .arg(ttl_secs as i64)
                .query_async(&mut conn)
                .await;
            if let Err(e) = result {
                tracing::debug!(key, error = %e, "Redis SET failed");
            }
        }
    }

    async fn exists(&self, key: &str) -> bool {
        if let Some(ref redis) = self.redis {
            let mut conn = redis.clone();
            let result: Result<bool, _> =
                redis::cmd("EXISTS").arg(key).query_async(&mut conn).await;
            result.unwrap_or(false)
        } else {
            false
        }
    }

    async fn del(&self, key: &str) {
        if let Some(ref redis) = self.redis {
            let mut conn = redis.clone();
            let _: Result<(), _> = redis::cmd("DEL").arg(key).query_async(&mut conn).await;
        }
    }

    async fn decr_floor_zero(&self, key: &str) {
        if let Some(ref redis) = self.redis {
            let mut conn = redis.clone();
            let script = redis::Script::new(
                r#"
                local val = redis.call('DECR', KEYS[1])
                if val < 0 then
                    redis.call('SET', KEYS[1], 0)
                    return 0
                end
                return val
                "#,
            );
            let _: Result<i64, _> = script.key(key).invoke_async(&mut conn).await;
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// Direct Redis counter increment for callers that hold only a cloned
/// connection (the background writer's fire-and-forget usage increment) rather
/// than the full `UsageState`. The key scheme is identical to the rest of this
/// module so [`UsageState::read_usage`] sees the same counter. Best-effort — a
/// failed increment only costs counter accuracy (the cold-start seed heals it),
/// never enforcement.
pub async fn shadow_settle(
    mut conn: store::StoreConn,
    counter_key: String,
    window: QuotaWindow,
    delta: i64,
) {
    if delta == 0 {
        return;
    }
    let idx = window.index(UtcDateTime::now());
    let key = UsageState::usage_redis_key(&counter_key, window, idx);
    let script = redis::Script::new(SETTLE_LUA);
    let result: Result<i64, _> = script
        .key(&key)
        .arg(delta)
        .arg(window.ttl_secs() as i64)
        .invoke_async(&mut conn)
        .await;
    if let Err(e) = result {
        tracing::warn!(key = %key, error = %e, "shadow_settle failed (reconcile will heal)");
    }
}

#[cfg(test)]
mod tests {

    const NO_KIND: crate::services::tool_pricing::KindSet =
        crate::services::tool_pricing::KindSet::EMPTY;

    #[tokio::test]
    async fn a_runs_price_requirement_is_every_kind_any_step_required() {
        use crate::services::tool_pricing::{KindSet, PriceKind};
        let state = UsageState::new(None);
        let r = state.run_strictest("t", "r", None, NO_KIND).await.unwrap();
        assert!(r.required.is_empty());
        let r = state
            .run_strictest("t", "r", Some(5_000), KindSet::TOOL_PRICES)
            .await
            .unwrap();
        assert_eq!(
            r.ceiling,
            Some(5_000),
            "set in the same step as the ceiling"
        );
        assert_eq!(r.required, KindSet::TOOL_PRICES);
        let r = state.run_strictest("t", "r", None, NO_KIND).await.unwrap();
        assert_eq!(
            r.required,
            KindSet::TOOL_PRICES,
            "a delegate with none is held to it"
        );
        let r = state
            .run_strictest("t", "r", None, KindSet::RESOURCE_PRICES)
            .await
            .unwrap();
        assert!(
            PriceKind::ALL.iter().all(|k| r.required.contains(*k)),
            "added, never removed"
        );
        assert!(
            state
                .run_strictest("t", "other", None, NO_KIND)
                .await
                .unwrap()
                .required
                .is_empty(),
            "another run has its own"
        );
    }

    #[tokio::test]
    async fn a_runs_cost_ceiling_is_the_strictest_any_step_declared() {
        let state = UsageState::new(None);
        assert_eq!(
            state
                .run_strictest("t", "r", None, NO_KIND)
                .await
                .unwrap()
                .ceiling,
            None
        );
        assert_eq!(
            state
                .run_strictest("t", "r", Some(5_000), NO_KIND)
                .await
                .unwrap()
                .ceiling,
            Some(5_000),
            "the first ceiling is the run's"
        );
        assert_eq!(
            state
                .run_strictest("t", "r", None, NO_KIND)
                .await
                .unwrap()
                .ceiling,
            Some(5_000),
            "a step with none of its own is held to it"
        );
        assert_eq!(
            state
                .run_strictest("t", "r", Some(9_000), NO_KIND)
                .await
                .unwrap()
                .ceiling,
            Some(5_000),
            "a looser one does not loosen it"
        );
        assert_eq!(
            state
                .run_strictest("t", "r", Some(2_000), NO_KIND)
                .await
                .unwrap()
                .ceiling,
            Some(2_000),
            "a stricter one lowers it"
        );
        assert_eq!(
            state
                .run_strictest("t", "r", None, NO_KIND)
                .await
                .unwrap()
                .ceiling,
            Some(2_000)
        );
        assert_eq!(
            state
                .run_strictest("t", "other", None, NO_KIND)
                .await
                .unwrap()
                .ceiling,
            None,
            "another run has its own"
        );
        assert_eq!(
            state
                .run_strictest("t2", "r", None, NO_KIND)
                .await
                .unwrap()
                .ceiling,
            None,
            "another tenant's run of the same id has its own"
        );
    }
    use super::*;
    use brutor_time::UtcDateTime;

    // -----------------------------------------------------------------------
    // Reserve/commit usage-counter substrate (the in-process store).
    // -----------------------------------------------------------------------

    #[test]
    fn window_index_day_matches_epoch_division() {
        let now = UtcDateTime::from_unix(1_700_000_000, 0).unwrap();
        assert_eq!(QuotaWindow::Day.index(now), 1_700_000_000 / 86400);
        assert_eq!(QuotaWindow::Hour.index(now), 1_700_000_000 / 3600);
    }

    #[test]
    fn window_index_month_is_calendar_and_rolls() {
        let dec = UtcDateTime::from_ymd_hms(2025, 12, 15, 0, 0, 0).unwrap();
        let jan = UtcDateTime::from_ymd_hms(2026, 1, 1, 0, 0, 0).unwrap();
        assert_eq!(QuotaWindow::Month.index(dec), 2025 * 12 + 11);
        assert_eq!(QuotaWindow::Month.index(jan), 2026 * 12);
        assert_eq!(
            QuotaWindow::Month.index(jan) - QuotaWindow::Month.index(dec),
            1,
            "Dec → Jan must advance by exactly one month index"
        );
    }

    #[tokio::test]
    async fn windows_and_keys_are_isolated() {
        let s = UsageState::new(None);
        s.set_usage("tok:g1", QuotaWindow::Day, 100).await;
        // Different window → independent counter.
        assert_eq!(s.read_usage("tok:g1", QuotaWindow::Month).await, 0);
        // Different counter key → independent.
        assert_eq!(s.read_usage("tok:g2", QuotaWindow::Day).await, 0);
        assert_eq!(s.read_usage("tok:g1", QuotaWindow::Day).await, 100);
    }

    #[tokio::test]
    async fn set_usage_force_overwrites_even_when_populated() {
        let s = UsageState::new(None);
        s.set_usage("tok:g1", QuotaWindow::Day, 100).await;
        assert_eq!(s.read_usage("tok:g1", QuotaWindow::Day).await, 100);
        // Force-baseline to the ledger value — unlike seed_if_absent, overwrites.
        s.set_usage("tok:g1", QuotaWindow::Day, 50).await;
        assert_eq!(s.read_usage("tok:g1", QuotaWindow::Day).await, 50);
    }

    /// The heal raises a warm, under-counted counter to the ledger and
    /// never lowers one that is ahead (reservations in flight).
    #[tokio::test]
    async fn raise_usage_to_heals_up_and_never_down() {
        let s = UsageState::new(None);
        s.set_usage("tok:g1", QuotaWindow::Day, 100).await;
        // Warm but behind the ledger (lost increments): raised.
        assert!(s.raise_usage_to("tok:g1", QuotaWindow::Day, 250).await);
        assert_eq!(s.read_usage("tok:g1", QuotaWindow::Day).await, 250);
        // Ahead of the ledger: untouched.
        assert!(!s.raise_usage_to("tok:g1", QuotaWindow::Day, 200).await);
        assert_eq!(s.read_usage("tok:g1", QuotaWindow::Day).await, 250);
        // Cold: seeded, as before.
        assert!(s.raise_usage_to("tok:g2", QuotaWindow::Day, 40).await);
        assert_eq!(s.read_usage("tok:g2", QuotaWindow::Day).await, 40);
    }

    #[tokio::test]
    async fn claim_shadow_baseline_true_without_redis() {
        let s = UsageState::new(None);
        assert!(s.try_claim_shadow_baseline().await);
    }

    #[tokio::test]
    async fn seed_if_absent_seeds_then_no_ops() {
        let s = UsageState::new(None);
        assert!(
            s.seed_usage_if_absent("tok:g1", QuotaWindow::Month, 500)
                .await
        );
        assert_eq!(s.read_usage("tok:g1", QuotaWindow::Month).await, 500);
        // Already populated → must not clobber.
        assert!(
            !s.seed_usage_if_absent("tok:g1", QuotaWindow::Month, 999)
                .await
        );
        assert_eq!(s.read_usage("tok:g1", QuotaWindow::Month).await, 500);
    }

    #[tokio::test]
    async fn seed_then_read_returns_seed() {
        let s = UsageState::new(None);
        s.seed_usage_if_absent("tok:g1", QuotaWindow::Day, 800)
            .await;
        assert_eq!(s.read_usage("tok:g1", QuotaWindow::Day).await, 800);
    }

    #[test]
    fn minute_key_format() {
        let key = UsageState::current_minute_key();
        // Should be a numeric string
        assert!(key.parse::<u64>().is_ok());
    }

    #[test]
    fn hour_key_format() {
        let key = UsageState::current_hour_key();
        assert!(key.parse::<u64>().is_ok());
        // Hour key should be smaller than minute key
        let minute: u64 = UsageState::current_minute_key().parse().unwrap();
        let hour: u64 = key.parse().unwrap();
        assert!(hour < minute);
    }

    #[test]
    fn day_key_format() {
        let key = UsageState::current_day_key();
        assert!(key.parse::<u64>().is_ok());
        let hour: u64 = UsageState::current_hour_key().parse().unwrap();
        let day: u64 = key.parse().unwrap();
        assert!(day < hour);
    }

    #[test]
    fn no_redis_reports_false() {
        let state = UsageState::new(None);
        assert!(!state.has_redis());
    }

    #[tokio::test]
    async fn run_pause_comes_off_the_age_without_redis() {
        // The per-pod fallback keeps the same clock semantics: time
        // recorded as parked on a human is not the run's age.
        let state = UsageState::new(None);
        let first = state.run_usage("t", "r").await.unwrap();
        assert!(first.started_ms > 0, "the clock starts on first touch");
        assert!(state.run_started_ms("t", "r").await.is_some());
        assert!(
            state.run_started_ms("t", "unknown").await.is_none(),
            "no clock, nothing to pause"
        );
        // Pretend the run has been open 10 s, 9 s of it awaiting a person.
        if let Some(mut e) = state.mem_run.get_mut("t:r") {
            e.started = Instant::now() - std::time::Duration::from_secs(10);
        }
        state.run_record_paused("t", "r", 9_000, RUN_TTL_SECS).await;
        let u = state.run_usage("t", "r").await.unwrap();
        assert_eq!(u.paused_ms, 9_000);
        assert_eq!(u.age_secs, 1);
        // Monotone: a smaller figure from a stale reconcile does not shrink it.
        state.run_record_paused("t", "r", 1_000, RUN_TTL_SECS).await;
        assert_eq!(state.run_usage("t", "r").await.unwrap().paused_ms, 9_000);
    }

    #[tokio::test]
    async fn no_redis_rpm_returns_zero() {
        let state = UsageState::new(None);
        assert_eq!(state.get_rpm("model-1").await, 0);
        assert!(!state.check_rpm("model-1", 100).await);
    }

    #[tokio::test]
    async fn no_redis_tpm_returns_zero() {
        let state = UsageState::new(None);
        assert_eq!(state.get_tpm("model-1").await, 0);
        assert!(!state.check_tpm("model-1", 10000).await);
    }

    #[tokio::test]
    async fn no_redis_cooldown_returns_false() {
        let state = UsageState::new(None);
        assert!(!state.is_cooled_down("model-1").await);
    }

    #[tokio::test]
    async fn no_redis_active_requests_returns_zero() {
        let state = UsageState::new(None);
        assert_eq!(state.get_active_requests("model-1").await, 0);
    }

    #[tokio::test]
    async fn no_redis_tool_calls_return_zero() {
        let state = UsageState::new(None);
        assert_eq!(state.get_tool_calls_hour("group-1").await, 0);
        assert_eq!(state.get_tool_calls_day("group-1").await, 0);
    }

    // -----------------------------------------------------------------------
    // MCP rate limiting — token bucket / quota / cooldown
    // -----------------------------------------------------------------------

    // --- Token-bucket math (pure) ---

    #[test]
    fn quota_window_secs() {
        assert_eq!(QuotaWindow::Hour.secs(), 3600);
        assert_eq!(QuotaWindow::Day.secs(), 86400);
    }
}
