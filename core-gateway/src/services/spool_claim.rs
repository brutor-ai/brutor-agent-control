// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Reliable consumption of the Redis spool lists ([`super::usage_spool`]).
//!
//! A replayer used to take items with `LPOP` and put back what it could not
//! write: an item was on no list between the two, so a process killed in
//! that moment lost its whole batch. Now an item never leaves Redis until
//! the store it was meant for has it:
//!
//! * [`SpoolWorker::claim`] moves a batch, in one step, from the head of the
//!   source list to this worker's processing list for it
//!   (`<source>:processing:<worker id>`), and renews the worker's lease.
//! * [`Claim::ack`] removes the batch from the processing list once it is
//!   written; [`Claim::settle`] does that and, in the same step, puts back
//!   what still waits (re-encoded, e.g. a dead entry with one more try
//!   counted); [`Claim::divert`] moves single items to another list (an item
//!   that no longer decodes, to the dead list).
//! * Every worker holds a lease in a sorted set (`workers`, score = expiry
//!   in Redis server time, so replica clocks never matter), renewed by each
//!   claim and by [`run`]'s heartbeat. [`SpoolWorker::reap`] returns the
//!   processing lists of every worker whose lease ran out to the head of
//!   their source lists, in order, and drops the worker. A stopped process's
//!   batch is therefore replayed by any replica within one lease.
//! * A claim first returns what is left on its own processing list for that
//!   source (an earlier claim whose acknowledgement did not reach Redis):
//!   each source has one consumer per worker, so a new claim means the
//!   earlier one is over.
//!
//! What replays twice is harmless by construction: a usage row is inserted
//! `ON CONFLICT (request_id) DO NOTHING`, an audit row is skipped when its id
//! is already in `proxy_logs`, and a terminal dead-letter record has an id
//! derived from the row it records. A worker that stalls past its lease is
//! reaped while alive; its batch is then written by two workers, once in
//! effect.

use std::sync::Arc;
use std::time::Duration;

use crate::services::cache::usage_state::store::StoreConn;

use super::usage_spool::SpoolKeys;

/// How long a worker's lease lasts without a renewal.
pub const DEFAULT_LEASE: Duration = Duration::from_secs(30);

/// Script prologue: the Redis server's clock in milliseconds, as `now`.
/// `replicate_commands` makes a script that reads `TIME` replicate its
/// effects on a server older than 7 (a no-op since).
const NOW: &str = r#"
if redis.replicate_commands then redis.replicate_commands() end
local t = redis.call('TIME')
local now = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
"#;

/// KEYS: source, processing, registry. ARGV: count, worker id, lease ms.
/// Renews the lease, returns the processing list's leftovers to the head of
/// the source (in order), then moves up to `count` items from the head of
/// the source to the processing list. Answers the items claimed.
const CLAIM: &str = r#"
redis.call('ZADD', KEYS[3], now + tonumber(ARGV[3]), ARGV[2])
while redis.call('LMOVE', KEYS[2], KEYS[1], 'RIGHT', 'LEFT') do end
local items = redis.call('LPOP', KEYS[1], tonumber(ARGV[1]))
if not items then return {} end
local i = 1
while i <= #items do
  local last = math.min(i + 999, #items)
  redis.call('RPUSH', KEYS[2], unpack(items, i, last))
  i = last + 1
end
return items
"#;

/// KEYS: processing, target. ARGV: k, then k items to remove from the
/// processing list, then the items to append to the target. One step.
const SETTLE: &str = r#"
local k = tonumber(ARGV[1])
for i = 2, k + 1 do
  redis.call('LREM', KEYS[1], 1, ARGV[i])
end
local first = k + 2
while first <= #ARGV do
  local last = math.min(first + 999, #ARGV)
  redis.call('RPUSH', KEYS[2], unpack(ARGV, first, last))
  first = last + 1
end
return 1
"#;

/// KEYS: registry, ARGV: worker id, lease ms. The heartbeat.
const RENEW: &str = r#"
redis.call('ZADD', KEYS[1], now + tonumber(ARGV[2]), ARGV[1])
return 1
"#;

/// KEYS: registry. ARGV: limit. The workers whose lease ran out.
const EXPIRED: &str = r#"
return redis.call('ZRANGEBYSCORE', KEYS[1], '-inf', now, 'LIMIT', 0, tonumber(ARGV[1]))
"#;

/// KEYS: registry, then (source, processing) pairs. ARGV: worker id, force.
/// Unless `force` (a worker releasing its own lists), does nothing (-1)
/// while the worker's lease holds: it renewed after it was listed as
/// expired. Otherwise returns every processing list to the head of its
/// source, in order, drops the worker, and answers the items returned.
const RETURN: &str = r#"
if ARGV[2] ~= '1' then
  local score = redis.call('ZSCORE', KEYS[1], ARGV[1])
  if score and tonumber(score) > now then return -1 end
end
local moved = 0
for i = 2, #KEYS, 2 do
  while redis.call('LMOVE', KEYS[i + 1], KEYS[i], 'RIGHT', 'LEFT') do
    moved = moved + 1
  end
end
redis.call('ZREM', KEYS[1], ARGV[1])
return moved
"#;

fn script(body: &str) -> redis::Script {
    redis::Script::new(&format!("{NOW}{body}"))
}

/// One consumer identity: a process's spool replayers, or a test's.
#[derive(Debug)]
pub struct SpoolWorker {
    id: String,
    keys: Arc<SpoolKeys>,
    lease: Duration,
}

impl SpoolWorker {
    /// A new worker (a fresh id) on the lists `keys` names.
    pub fn new(keys: Arc<SpoolKeys>, lease: Duration) -> Self {
        Self {
            id: ulid::Ulid::new().to_string().to_lowercase(),
            keys,
            lease: lease.max(Duration::from_millis(100)),
        }
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn lease(&self) -> Duration {
        self.lease
    }

    /// This worker's processing list for `source`.
    pub fn processing_key(&self, source: &str) -> String {
        processing_key(source, &self.id)
    }

    fn lease_ms(&self) -> u64 {
        u64::try_from(self.lease.as_millis()).unwrap_or(u64::MAX)
    }

    /// Claim up to `n` items from the head of `source`.
    pub async fn claim(
        &self,
        redis: &mut StoreConn,
        source: &str,
        n: usize,
    ) -> Result<Claim, String> {
        let processing = self.processing_key(source);
        if n == 0 {
            return Ok(Claim::new(processing, Vec::new()));
        }
        let items: Vec<String> = script(CLAIM)
            .key(source)
            .key(&processing)
            .key(&self.keys.workers)
            .arg(n)
            .arg(&self.id)
            .arg(self.lease_ms())
            .invoke_async(redis)
            .await
            .map_err(|e| format!("spool claim: {e}"))?;
        Ok(Claim::new(processing, items))
    }

    /// Renew the lease.
    pub async fn heartbeat(&self, redis: &mut StoreConn) -> Result<(), String> {
        let _: i64 = script(RENEW)
            .key(&self.keys.workers)
            .arg(&self.id)
            .arg(self.lease_ms())
            .invoke_async(redis)
            .await
            .map_err(|e| format!("spool heartbeat: {e}"))?;
        Ok(())
    }

    /// Return the processing lists of every worker whose lease ran out.
    /// Answers the items returned.
    pub async fn reap(&self, redis: &mut StoreConn) -> Result<u64, String> {
        let expired: Vec<String> = script(EXPIRED)
            .key(&self.keys.workers)
            .arg(100)
            .invoke_async(redis)
            .await
            .map_err(|e| format!("spool reap: {e}"))?;
        let mut total = 0u64;
        for worker in expired {
            let moved = return_lists(redis, &self.keys, &worker, false).await?;
            if moved > 0 {
                total += moved;
                metrics::counter!("brutor_spool_items_reaped_total").increment(moved);
                tracing::warn!(
                    worker = %worker,
                    items = moved,
                    "spool worker stopped without acknowledging its batch; \
                     the batch is back on its list and will be replayed"
                );
            }
        }
        Ok(total)
    }

    /// Return this worker's own processing lists and drop its lease: at a
    /// clean stop, once its consumers are done, so nothing waits a lease.
    pub async fn release(&self, redis: &mut StoreConn) -> Result<u64, String> {
        return_lists(redis, &self.keys, &self.id, true).await
    }
}

pub(crate) fn processing_key(source: &str, worker: &str) -> String {
    format!("{source}:processing:{worker}")
}

async fn return_lists(
    redis: &mut StoreConn,
    keys: &SpoolKeys,
    worker: &str,
    force: bool,
) -> Result<u64, String> {
    let s = script(RETURN);
    let mut call = s.prepare_invoke();
    call.key(&keys.workers);
    for source in keys.sources() {
        call.key(source).key(processing_key(source, worker));
    }
    let moved: i64 = call
        .arg(worker)
        .arg(if force { "1" } else { "0" })
        .invoke_async(redis)
        .await
        .map_err(|e| format!("spool return: {e}"))?;
    Ok(u64::try_from(moved).unwrap_or(0))
}

/// A batch on a worker's processing list. Dropping it without [`Claim::ack`]
/// or [`Claim::settle`] leaves the items there: the worker's next claim on
/// the same source, or the reaper once its lease runs out, puts them back.
#[derive(Debug)]
#[must_use = "a claim stays on the processing list until it is acknowledged or settled"]
pub struct Claim {
    processing: String,
    items: Vec<String>,
}

impl Claim {
    fn new(processing: String, items: Vec<String>) -> Self {
        Self { processing, items }
    }

    /// The items still held by this claim, as stored.
    pub fn items(&self) -> &[String] {
        &self.items
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Move `item` (one this claim holds) to the tail of `target` as
    /// `replacement`, in one step. Not bounded: the item was on a list a
    /// moment ago, so the lists hold no more than they did.
    pub async fn divert(
        &mut self,
        redis: &mut StoreConn,
        item: &str,
        target: &str,
        replacement: &str,
    ) -> Result<(), String> {
        run_settle(redis, &self.processing, target, &[item], &[replacement]).await?;
        if let Some(i) = self.items.iter().position(|x| x == item) {
            self.items.remove(i);
        }
        Ok(())
    }

    /// The batch is written: remove it from the processing list.
    pub async fn ack(self, redis: &mut StoreConn) -> Result<(), String> {
        self.settle(redis, "", &[]).await
    }

    /// Remove the batch from the processing list and append `back` to
    /// `target`, in one step (not bounded, as [`Claim::divert`]).
    pub async fn settle(
        self,
        redis: &mut StoreConn,
        target: &str,
        back: &[String],
    ) -> Result<(), String> {
        if self.items.is_empty() && back.is_empty() {
            return Ok(());
        }
        let remove: Vec<&str> = self.items.iter().map(String::as_str).collect();
        let back: Vec<&str> = back.iter().map(String::as_str).collect();
        let target = if back.is_empty() {
            self.processing.as_str()
        } else {
            target
        };
        run_settle(redis, &self.processing, target, &remove, &back).await
    }
}

async fn run_settle(
    redis: &mut StoreConn,
    processing: &str,
    target: &str,
    remove: &[&str],
    push: &[&str],
) -> Result<(), String> {
    let _: i64 = redis::Script::new(SETTLE)
        .key(processing)
        .key(target)
        .arg(remove.len())
        .arg(remove)
        .arg(push)
        .invoke_async(redis)
        .await
        .map_err(|e| format!("spool settle: {e}"))?;
    Ok(())
}

/// Until `shutdown`: renew `worker`'s lease and reap every worker whose
/// lease ran out, every sixth of a lease.
pub async fn run(
    worker: Arc<SpoolWorker>,
    mut redis: StoreConn,
    shutdown: tokio_util::sync::CancellationToken,
) {
    let every = worker.lease() / 6;
    loop {
        if let Err(e) = worker.heartbeat(&mut redis).await {
            tracing::warn!(error = %e, "spool worker lease not renewed; retrying");
        }
        if let Err(e) = worker.reap(&mut redis).await {
            tracing::warn!(error = %e, "spool reaper: Redis did not answer; retrying");
        }
        tokio::select! {
            _ = shutdown.cancelled() => return,
            _ = tokio::time::sleep(every) => {}
        }
    }
}
