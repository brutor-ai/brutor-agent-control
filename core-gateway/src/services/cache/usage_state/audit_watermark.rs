// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # The audit writer's durable watermark
//!
//! The control plane closes a day's cost roll-up only once every audit row
//! of that day is in Postgres. A row is accepted by a replica's writer
//! (queued, spooled, written to its local log) before it is written; until
//! then, a day closed on what Postgres holds would miss it.
//!
//! Each replica publishes its **watermark**: a time before which every audit
//! row it accepted is in Postgres. It is the timestamp of the oldest row it
//! accepted and has not yet written, or the present when it holds none. It
//! is published under `brutor:audit_watermark:{replica id}` with a lease of
//! three publish intervals, so a replica that stops publishing (it died)
//! drops out. The day close reads the minimum over the live keys
//! ([`UsageState::audit_watermark`]); no key at all means no replica is
//! writing, and the present is the watermark.
//!
//! [`WatermarkTracker`] is the replica's side: the writer tells it of every
//! row it accepts and every row that reached Postgres; a row spooled for a
//! later replay stays pending until the replay writes it.
//!
//! The tracker also knows which run each pending row is a step of, so that
//! ending a run can wait until this replica holds none of its steps
//! (`services::run_barrier`).

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use super::{UsageState, now_epoch_ms, store};

/// The key prefix of the replicas' watermarks.
pub const WATERMARK_PREFIX: &str = "brutor:audit_watermark:";

/// The key of instance `instance_id`'s watermark.
pub fn watermark_key(instance_id: &str) -> String {
    format!("{WATERMARK_PREFIX}{instance_id}")
}

/// The audit rows one replica holds and has not yet written to Postgres
/// (in memory, or in its local spill), by row id, with their timestamps
/// (milliseconds since the epoch).
///
/// Keyed by id, so that telling it twice of one row (a spill record read
/// again after a partial replay, a replay that finds its row already
/// landed) never releases a different row with the same timestamp.
#[derive(Debug, Default)]
pub struct WatermarkTracker {
    inner: Mutex<Pending>,
    /// Woken whenever a row leaves custody or a pin is dropped: what a wait
    /// for a run's steps ([`Self::wait_run_clear`]) waits on.
    changed: tokio::sync::Notify,
}

/// A run: `(tenant id, root task id)`.
type RunKey = (String, String);

#[derive(Debug, Default)]
struct Pending {
    by_id: HashMap<String, (i64, Option<RunKey>)>,
    by_ts: BTreeMap<i64, u64>,
    /// Pending rows per run they are a step of.
    by_run: HashMap<RunKey, u64>,
    /// Pins held: while any is, the watermark is the epoch (nothing is
    /// vouched for). Taken while rows move into this replica's custody from
    /// a store the day close also reads, so that a row in transit is always
    /// covered by one of the two.
    pins: u64,
}

impl WatermarkTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// The replica took custody of row `id`, stamped `ts_ms`. Idempotent.
    pub fn accepted(&self, id: &str, ts_ms: i64) {
        self.accepted_in_run(id, ts_ms, None);
    }

    /// [`Self::accepted`] for a row that is a step of run `run`
    /// (`(tenant id, root task id)`).
    pub fn accepted_in_run(&self, id: &str, ts_ms: i64, run: Option<(&str, &str)>) {
        let mut p = self.lock();
        if p.by_id.contains_key(id) {
            return;
        }
        let run = run.map(|(t, r)| (t.to_string(), r.to_string()));
        if let Some(k) = &run {
            *p.by_run.entry(k.clone()).or_insert(0) += 1;
        }
        p.by_id.insert(id.to_string(), (ts_ms, run));
        *p.by_ts.entry(ts_ms).or_insert(0) += 1;
    }

    /// Row `id` left this replica's custody: it is in Postgres, it was
    /// handed to the shared spool, or it is lost (the loss policy reports
    /// it). A row it does not hold changes nothing.
    pub fn written(&self, id: &str) {
        {
            let mut p = self.lock();
            let Some((ts, run)) = p.by_id.remove(id) else {
                return;
            };
            if let Some(n) = p.by_ts.get_mut(&ts) {
                *n -= 1;
                if *n == 0 {
                    p.by_ts.remove(&ts);
                }
            }
            if let Some(k) = run
                && let Some(n) = p.by_run.get_mut(&k)
            {
                *n -= 1;
                if *n == 0 {
                    p.by_run.remove(&k);
                }
            }
        }
        self.changed.notify_waiters();
    }

    /// Steps of run `(tenant, root)` this replica holds not yet written.
    pub fn run_pending(&self, tenant: &str, root: &str) -> u64 {
        self.lock()
            .by_run
            .get(&(tenant.to_string(), root.to_string()))
            .copied()
            .unwrap_or(0)
    }

    /// Whether this replica can vouch that it holds no step of run
    /// `(tenant, root)` outside Postgres: none pending and no pin (a pin
    /// means rows are moving into its custody that it cannot see yet).
    pub fn run_clear(&self, tenant: &str, root: &str) -> bool {
        let p = self.lock();
        p.pins == 0
            && !p
                .by_run
                .contains_key(&(tenant.to_string(), root.to_string()))
    }

    /// Wait until [`Self::run_clear`], or `deadline`. `true` when clear.
    pub async fn wait_run_clear(
        &self,
        tenant: &str,
        root: &str,
        deadline: tokio::time::Instant,
    ) -> bool {
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            // Registered before the check, so a change between the check
            // and the wait is not missed.
            changed.as_mut().enable();
            if self.run_clear(tenant, root) {
                return true;
            }
            if tokio::time::timeout_at(deadline, changed).await.is_err() {
                return self.run_clear(tenant, root);
            }
        }
    }

    /// Rows held and not yet written.
    pub fn pending(&self) -> u64 {
        self.lock().by_id.len() as u64
    }

    /// Hold the watermark at the epoch until the pin is dropped.
    pub fn pin(self: &Arc<Self>) -> WatermarkPin {
        self.lock().pins += 1;
        WatermarkPin {
            tracker: self.clone(),
        }
    }

    /// The time before which every row this replica holds is in Postgres:
    /// its oldest pending row, or `now_ms` when none is pending (never later
    /// than `now_ms`); the epoch while pinned.
    pub fn watermark(&self, now_ms: i64) -> i64 {
        let p = self.lock();
        if p.pins > 0 {
            return 0;
        }
        p.by_ts
            .keys()
            .next()
            .map_or(now_ms, |oldest| (*oldest).min(now_ms))
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Pending> {
        // A panic while the map was held leaves it consistent (every
        // operation completes its updates before it can panic): keep going.
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// A pin on a [`WatermarkTracker`]: released on drop.
#[derive(Debug)]
pub struct WatermarkPin {
    tracker: Arc<WatermarkTracker>,
}

impl Drop for WatermarkPin {
    fn drop(&mut self) {
        {
            let mut p = self.tracker.lock();
            p.pins = p.pins.saturating_sub(1);
        }
        self.tracker.changed.notify_waiters();
    }
}

/// How often a replica publishes its watermark.
pub const PUBLISH_INTERVAL: std::time::Duration = std::time::Duration::from_secs(5);

/// One replica's watermark and where it publishes it.
pub struct WatermarkPublisher {
    tracker: Arc<WatermarkTracker>,
    usage_state: Arc<UsageState>,
    instance_id: String,
    interval: std::time::Duration,
}

impl WatermarkPublisher {
    pub fn new(
        tracker: Arc<WatermarkTracker>,
        usage_state: Arc<UsageState>,
        instance_id: String,
        interval: std::time::Duration,
    ) -> Self {
        Self {
            tracker,
            usage_state,
            instance_id,
            interval,
        }
    }

    pub fn instance_id(&self) -> &str {
        &self.instance_id
    }

    pub fn interval(&self) -> std::time::Duration {
        self.interval
    }

    /// Publish the watermark as it stands now.
    pub async fn publish(&self) -> Result<(), redis::RedisError> {
        let wm = self.tracker.watermark(now_epoch_ms());
        self.usage_state
            .publish_audit_watermark(
                &self.instance_id,
                wm,
                u64::try_from(self.interval.as_millis()).unwrap_or(u64::MAX),
            )
            .await
    }
}

/// How long a published watermark lives without being published again:
/// three publish intervals.
pub fn watermark_lease_ms(publish_interval_ms: u64) -> u64 {
    publish_interval_ms.saturating_mul(3).max(1)
}

impl UsageState {
    /// Publish `instance_id`'s watermark `watermark_ms`, live for three
    /// publish intervals.
    pub async fn publish_audit_watermark(
        &self,
        instance_id: &str,
        watermark_ms: i64,
        publish_interval_ms: u64,
    ) -> Result<(), redis::RedisError> {
        let key = watermark_key(instance_id);
        let lease = watermark_lease_ms(publish_interval_ms);
        let Some(redis) = self.redis.as_ref() else {
            self.mem
                .lock(now_epoch_ms())
                .set_int(&key, watermark_ms, Some(lease as i64));
            return Ok(());
        };
        if let Some(e) = self.store.known_unreachable() {
            return Err(e);
        }
        let mut conn = redis.clone();
        store::within_deadline(
            redis::cmd("SET")
                .arg(&key)
                .arg(watermark_ms)
                .arg("PX")
                .arg(lease)
                .query_async::<()>(&mut conn),
        )
        .await
    }

    /// The cluster's watermark: the lowest of the live replicas'
    /// (milliseconds since the epoch), `None` when no replica publishes one
    /// (no replica is writing: every accepted row is written).
    pub async fn audit_watermark(&self) -> Result<Option<i64>, redis::RedisError> {
        let Some(redis) = self.redis.as_ref() else {
            let mut tx = self.mem.lock(now_epoch_ms());
            let keys = tx.keys_with_prefix(WATERMARK_PREFIX);
            return Ok(keys.iter().map(|k| tx.get_int(k)).min());
        };
        if let Some(e) = self.store.known_unreachable() {
            return Err(e);
        }
        let mut conn = redis.clone();
        let mut keys: Vec<String> = Vec::new();
        let mut cursor: u64 = 0;
        loop {
            let (next, batch): (u64, Vec<String>) = store::within_deadline(
                redis::cmd("SCAN")
                    .arg(cursor)
                    .arg("MATCH")
                    .arg(format!("{WATERMARK_PREFIX}*"))
                    .arg("COUNT")
                    .arg(512)
                    .query_async(&mut conn),
            )
            .await?;
            keys.extend(batch);
            if next == 0 {
                break;
            }
            cursor = next;
        }
        if keys.is_empty() {
            return Ok(None);
        }
        let values: Vec<Option<i64>> =
            store::within_deadline(redis::cmd("MGET").arg(&keys).query_async(&mut conn)).await?;
        // A key that lapsed between the scan and the read is a replica gone.
        Ok(values.into_iter().flatten().min())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_watermark_is_the_oldest_row_not_yet_written() {
        let t = WatermarkTracker::new();
        assert_eq!(t.watermark(1_000), 1_000, "nothing pending: the present");
        t.accepted("a", 500);
        t.accepted("b", 500);
        t.accepted("c", 700);
        assert_eq!(t.watermark(1_000), 500);
        t.written("a");
        assert_eq!(t.watermark(1_000), 500, "one row of 500 is still pending");
        t.written("b");
        assert_eq!(t.watermark(1_000), 700);
        t.written("x");
        assert_eq!(t.pending(), 1, "a row it never held changes nothing");
        t.written("c");
        assert_eq!(t.watermark(1_000), 1_000);
        t.accepted("d", 5_000);
        assert_eq!(t.watermark(1_000), 1_000, "never later than the present");
    }

    #[test]
    fn telling_it_twice_of_one_row_never_releases_another() {
        let t = WatermarkTracker::new();
        t.accepted("a", 500);
        t.accepted("a", 500);
        t.accepted("b", 500);
        assert_eq!(t.pending(), 2, "one row accepted twice is one row");
        t.written("a");
        t.written("a");
        assert_eq!(
            t.watermark(1_000),
            500,
            "the second report of `a` does not release `b`, stamped the same millisecond"
        );
        t.written("b");
        assert_eq!(t.watermark(1_000), 1_000);
    }

    #[test]
    fn a_pin_holds_the_watermark_at_the_epoch_until_it_is_dropped() {
        let t = Arc::new(WatermarkTracker::new());
        t.accepted("a", 500);
        let p1 = t.pin();
        let p2 = t.pin();
        assert_eq!(t.watermark(1_000), 0);
        drop(p1);
        assert_eq!(t.watermark(1_000), 0, "a second pin still holds it");
        drop(p2);
        assert_eq!(t.watermark(1_000), 500);
    }

    #[test]
    fn the_tracker_counts_each_runs_pending_steps() {
        let t = Arc::new(WatermarkTracker::new());
        t.accepted_in_run("a", 500, Some(("t1", "r1")));
        t.accepted_in_run("a", 500, Some(("t1", "r1")));
        t.accepted_in_run("b", 600, Some(("t1", "r1")));
        t.accepted_in_run("c", 600, Some(("t2", "r1")));
        t.accepted("d", 700);
        assert_eq!(
            t.run_pending("t1", "r1"),
            2,
            "one row told twice is one step"
        );
        assert_eq!(t.run_pending("t2", "r1"), 1, "runs are per tenant");
        assert!(!t.run_clear("t1", "r1"));
        assert!(t.run_clear("t1", "r9"));
        t.written("a");
        t.written("a");
        assert_eq!(t.run_pending("t1", "r1"), 1);
        t.written("b");
        assert!(t.run_clear("t1", "r1"));
        let pin = t.pin();
        assert!(
            !t.run_clear("t1", "r1"),
            "a pinned replica vouches for nothing"
        );
        drop(pin);
        assert!(t.run_clear("t1", "r1"));
        assert_eq!(t.pending(), 2);
    }

    #[tokio::test]
    async fn a_wait_for_a_run_ends_when_its_last_step_is_written() {
        let t = Arc::new(WatermarkTracker::new());
        t.accepted_in_run("a", 500, Some(("t", "r")));
        let soon = tokio::time::Instant::now() + std::time::Duration::from_millis(50);
        assert!(
            !t.wait_run_clear("t", "r", soon).await,
            "times out while held"
        );
        let w = {
            let t = t.clone();
            tokio::spawn(async move {
                let later = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
                t.wait_run_clear("t", "r", later).await
            })
        };
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        t.written("a");
        assert!(
            w.await.unwrap(),
            "woken by the write, long before its deadline"
        );
    }

    #[tokio::test]
    async fn the_cluster_watermark_is_the_lowest_live_replicas() {
        let us = UsageState::new(None);
        assert_eq!(us.audit_watermark().await.unwrap(), None);
        us.publish_audit_watermark("a", 2_000, 5_000).await.unwrap();
        us.publish_audit_watermark("b", 1_500, 5_000).await.unwrap();
        assert_eq!(us.audit_watermark().await.unwrap(), Some(1_500));
        us.publish_audit_watermark("b", 2_500, 5_000).await.unwrap();
        assert_eq!(us.audit_watermark().await.unwrap(), Some(2_000));
        assert_eq!(watermark_lease_ms(5_000), 15_000);
    }

    #[tokio::test]
    async fn a_publisher_publishes_its_trackers_watermark() {
        let us = Arc::new(UsageState::new(None));
        let t = Arc::new(WatermarkTracker::new());
        let p = WatermarkPublisher::new(
            t.clone(),
            us.clone(),
            "r".into(),
            std::time::Duration::from_secs(5),
        );
        t.accepted("a", 1_234);
        p.publish().await.unwrap();
        assert_eq!(us.audit_watermark().await.unwrap(), Some(1_234));
        let pin = t.pin();
        p.publish().await.unwrap();
        assert_eq!(
            us.audit_watermark().await.unwrap(),
            Some(0),
            "pinned: the epoch"
        );
        drop(pin);
        t.written("a");
        p.publish().await.unwrap();
        assert!(us.audit_watermark().await.unwrap().unwrap() > 1_234);
    }
}
