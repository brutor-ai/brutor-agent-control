// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Batched `api_keys.usage_count` / `last_used_at` / `last_used_ip` /
//! `last_used_network` accounting.
//!
//! Every authenticated API-key request used to spawn a task that ran
//! `UPDATE api_keys SET usage_count = usage_count + 1, last_used_at = NOW()`
//! for its key — one hot-row write per request, serialised on the row
//! lock for any busy key and an unbounded spawn backlog under load. The
//! model-metrics aggregator solved the identical problem for `llm_model`;
//! this is the same shape: increment in memory, flush one bulk statement
//! every few seconds, and flush once more on shutdown.
//!
//! The counters are process-wide because `authenticate_request` has no
//! handle on `AppState`. Losing at most one flush interval of counts on a
//! crash is acceptable for what is a usage indicator, not a ledger.
//!
//! The client address of the key's last use in a batch is written with the
//! counts (the last value of the batch wins), with its network: the /24 of
//! an IPv4 address (`a.b.c.0/24`), the /48 of an IPv6 one (`x:x:x::/48`)
//! (`source_network::prefix`, the one implementation). A
//! use whose address is unknown leaves the stored address as it was.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::sync::OnceLock;
use std::time::Duration;

use sqlx::PgPool;
use tokio_util::sync::CancellationToken;

/// How often pending counts are written to the database.
pub const FLUSH_INTERVAL_SECS: u64 = 5;

/// The uses of one key since the last flush, and the address of the last
/// one whose address is known.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct Uses {
    count: i64,
    last_ip: Option<IpAddr>,
}

fn pending() -> &'static Mutex<HashMap<String, Uses>> {
    static PENDING: OnceLock<Mutex<HashMap<String, Uses>>> = OnceLock::new();
    PENDING.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Count one use of `key_id` whose client address is not known. Never
/// blocks on I/O.
pub fn record(key_id: &str) {
    record_from(key_id, None);
}

/// Count one use of `key_id` by a client at `client_ip` (in canonical form).
/// Never blocks on I/O.
pub fn record_from(key_id: &str, client_ip: Option<IpAddr>) {
    let mut map = pending().lock().unwrap_or_else(|p| p.into_inner());
    let uses = map.entry(key_id.to_string()).or_default();
    uses.count += 1;
    if client_ip.is_some() {
        uses.last_ip = client_ip;
    }
}

/// Take back one counted use of `key_id`: for a route that authenticates a
/// request to learn who is calling and then hands it to a pipeline that
/// authenticates the same request again (the media routes).
/// The two are one use. Never goes below what was counted here: a use that
/// was already flushed stays counted.
pub fn uncount(key_id: &str) {
    let mut map = pending().lock().unwrap_or_else(|p| p.into_inner());
    if let Some(uses) = map.get_mut(key_id) {
        uses.count -= 1;
        if uses.count <= 0 {
            map.remove(key_id);
        }
    }
}

/// Take everything recorded since the last flush.
fn drain() -> HashMap<String, Uses> {
    let mut map = pending().lock().unwrap_or_else(|p| p.into_inner());
    std::mem::take(&mut *map)
}

/// Write pending counts in one statement. Returns the number of keys
/// updated. On failure the counts are put back so the next flush retries
/// them rather than dropping them.
pub async fn flush_once(db: &PgPool) -> Result<usize, sqlx::Error> {
    let batch = drain();
    if batch.is_empty() {
        return Ok(0);
    }
    let mut ids = Vec::with_capacity(batch.len());
    let mut counts = Vec::with_capacity(batch.len());
    let mut ips: Vec<Option<String>> = Vec::with_capacity(batch.len());
    let mut networks: Vec<Option<String>> = Vec::with_capacity(batch.len());
    for (id, uses) in &batch {
        ids.push(id.clone());
        counts.push(uses.count);
        ips.push(uses.last_ip.map(|ip| ip.to_string()));
        networks.push(uses.last_ip.map(crate::services::source_network::prefix));
    }
    let result = sqlx::query(
        "UPDATE api_keys AS k \
         SET usage_count = k.usage_count + v.n, last_used_at = NOW(), \
             last_used_ip = COALESCE(v.ip, k.last_used_ip), \
             last_used_network = COALESCE(v.net, k.last_used_network) \
         FROM UNNEST($1::text[], $2::bigint[], $3::text[], $4::text[]) AS v(id, n, ip, net) \
         WHERE k.id = v.id",
    )
    .bind(&ids)
    .bind(&counts)
    .bind(&ips)
    .bind(&networks)
    .execute(db)
    .await;
    match result {
        Ok(done) => Ok(done.rows_affected() as usize),
        Err(e) => {
            let mut map = pending().lock().unwrap_or_else(|p| p.into_inner());
            for (k, v) in batch {
                let uses = map.entry(k).or_default();
                uses.count += v.count;
                // A use recorded since the failed flush is the later one.
                if uses.last_ip.is_none() {
                    uses.last_ip = v.last_ip;
                }
            }
            Err(e)
        }
    }
}

/// Number of keys with unflushed counts (test/diagnostic hook).
pub fn pending_keys() -> usize {
    pending().lock().unwrap_or_else(|p| p.into_inner()).len()
}

/// Flush every `interval` until `shutdown` fires, then flush one last time.
pub fn spawn_flusher(db: PgPool, interval: Duration, shutdown: CancellationToken) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => break,
                _ = tick.tick() => {
                    if let Err(e) = flush_once(&db).await {
                        tracing::warn!(error = %e, "api key usage flush failed; will retry");
                    }
                }
            }
        }
        match flush_once(&db).await {
            Ok(n) if n > 0 => tracing::info!(keys = n, "api key usage flushed on shutdown"),
            Ok(_) => {}
            Err(e) => tracing::warn!(error = %e, "final api key usage flush failed"),
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_accumulates_and_drain_empties() {
        // Other tests in the process may record too; use unique ids.
        let a = format!("k-{}", uuid::Uuid::new_v4());
        let b = format!("k-{}", uuid::Uuid::new_v4());
        let ip = |s: &str| Some(s.parse::<IpAddr>().unwrap());
        record_from(&a, ip("10.0.0.1"));
        record_from(&a, ip("10.0.0.2"));
        record(&a);
        record(&b);
        let taken = drain();
        assert_eq!(taken.get(&a).map(|u| u.count), Some(3));
        // The last known address of the batch wins.
        assert_eq!(taken.get(&a).and_then(|u| u.last_ip), ip("10.0.0.2"));
        assert_eq!(taken.get(&b).map(|u| u.count), Some(1));
        assert_eq!(taken.get(&b).and_then(|u| u.last_ip), None);
        assert!(!drain().contains_key(&a));
    }
}
