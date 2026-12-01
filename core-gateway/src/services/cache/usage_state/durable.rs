// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # Durable reservations: spend admitted now and settled over hours
//!
//! A hold (`admission`) lives as long as one request: it is renewed by the
//! replica serving it and abandoned when that replica dies. Some spend
//! outlives every request: a batch job is admitted at its submission and its
//! results arrive hours later, on whichever replica polls the provider,
//! possibly after a restart of every replica and on another UTC day.
//!
//! A durable reservation is that spend's record, kept in the store beside
//! the counters it reserved on (if the store loses it, it has lost the
//! counters with it):
//!
//! * the exact counter keys it reserved on, window index included, so a
//!   result that arrives after midnight settles on the day (and month) the
//!   job was admitted in, never on the day it arrived;
//! * each part's share of the reservation (a batch request's estimated
//!   maximum), so each part settles exactly once, on any replica: the share
//!   is taken out of the record in the same script that applies
//!   `actual − share` to every key;
//! * its state: `pending` while it is being admitted, `held` once the
//!   admission reserved it.
//!
//! The record is written `pending` before the admission and marked `held`
//! after it, so a replica that dies in between leaves either a pending
//! record (nothing to settle, nothing given back) with the counters
//! charged (an over-count until their windows end) or nothing at all; never
//! a record that gives back what was not reserved (an under-count). Every
//! counter adjustment is floored at 0 and never recreates a counter whose
//! window has ended.

use serde::{Deserialize, Serialize};

use super::{UsageState, now_epoch_ms, store};

/// One counter a durable reservation reserved on: its full key (window
/// index included) and the TTL a positive settle recreates it with when it
/// has expired meanwhile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReservedKey {
    #[serde(rename = "k")]
    pub key: String,
    #[serde(rename = "t")]
    pub ttl_secs: u64,
}

/// What settling one part of a durable reservation did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Settled {
    /// The part's share was replaced by its actual on every key.
    Settled,
    /// The part was settled before (by this replica or another): nothing
    /// changed.
    Already,
    /// No held reservation under this record: it was released, never
    /// held, or the store lost it with its counters.
    NotHeld,
}

/// A durable reservation as the store holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DurableState {
    pub held: bool,
    /// The shares not yet settled, micro-USD.
    pub remaining: i64,
    /// What the settled parts actually cost, micro-USD.
    pub settled: i64,
    /// Parts not yet settled.
    pub parts: usize,
}

fn keys_key(record: &str) -> String {
    format!("{record}:keys")
}

fn share_field(part: &str) -> String {
    format!("r:{part}")
}

/// Shared by the settle and release scripts: add `d` to every reserved key
/// that still exists, floored at 0; a key whose window has ended is
/// recreated only by a positive amount (with its TTL).
macro_rules! durable_adj_lua {
    () => {
        r#"
local function adj_all(keys_json, d)
  if d == 0 then return end
  local ks = cjson.decode(keys_json or '[]')
  for _, k in ipairs(ks) do
    if redis.call('EXISTS', k.k) == 1 then
      local v = redis.call('INCRBY', k.k, d)
      if v < 0 then redis.call('SET', k.k, 0, 'KEEPTTL') end
    elseif d > 0 then
      redis.call('SET', k.k, d, 'EX', k.t)
    end
  end
end
"#
    };
}

/// KEYS: record, record:keys. ARGV: part, actual micros.
const SETTLE_LUA: &str = concat!(
    durable_adj_lua!(),
    r#"
if redis.call('HGET', KEYS[1], 's') ~= '1' then return -1 end
local f = 'r:' .. ARGV[1]
local share = redis.call('HGET', KEYS[1], f)
if not share then return 0 end
redis.call('HDEL', KEYS[1], f)
local actual = tonumber(ARGV[2])
adj_all(redis.call('GET', KEYS[2]), actual - tonumber(share))
redis.call('HINCRBY', KEYS[1], 'settled', actual)
return 1
"#
);

/// KEYS: record, record:keys. Gives back every unsettled share; returns the
/// amount given back, -1 when nothing was held.
const RELEASE_LUA: &str = concat!(
    durable_adj_lua!(),
    r#"
local held = redis.call('HGET', KEYS[1], 's') == '1'
local sum = 0
if held then
  local all = redis.call('HGETALL', KEYS[1])
  for i = 1, #all, 2 do
    if string.sub(all[i], 1, 2) == 'r:' then sum = sum + tonumber(all[i + 1]) end
  end
  adj_all(redis.call('GET', KEYS[2]), -sum)
end
redis.call('DEL', KEYS[1], KEYS[2])
if held then return sum end
return -1
"#
);

/// KEYS: record. Marks a pending record held.
const HOLD_LUA: &str = r#"
if redis.call('HGET', KEYS[1], 's') == '0' then
  redis.call('HSET', KEYS[1], 's', 1)
  return 1
end
return 0
"#;

impl UsageState {
    fn durable_conn(
        &self,
    ) -> Result<crate::services::cache::usage_state::store::StoreConn, redis::RedisError> {
        match (&self.redis, self.store.known_unreachable()) {
            (Some(_), Some(e)) => Err(e),
            (Some(r), None) => Ok(r.clone()),
            (None, _) => Err(redis::RedisError::from((
                redis::ErrorKind::ClientError,
                "no shared store",
            ))),
        }
    }

    /// Write `record`, `pending`: the keys it will reserve on and each
    /// part's share, kept for `ttl_secs` (the longest window's).
    pub(crate) async fn durable_prepare(
        &self,
        record: &str,
        keys: &[ReservedKey],
        shares: &[(String, i64)],
        ttl_secs: u64,
    ) -> Result<(), redis::RedisError> {
        let keys_json = serde_json::to_string(keys).map_err(|e| {
            redis::RedisError::from((
                redis::ErrorKind::ClientError,
                "durable reservation keys",
                e.to_string(),
            ))
        })?;
        if self.redis.is_none() {
            let mut tx = self.mem.lock(now_epoch_ms());
            let ttl_ms = Some(ttl_secs as i64 * 1000);
            tx.del(record);
            tx.hset(record, "s", 0);
            tx.hset(record, "settled", 0);
            for (part, share) in shares {
                tx.hset(record, &share_field(part), *share);
            }
            if let Some(ms) = ttl_ms {
                tx.expire(record, ms);
            }
            tx.set_str(&keys_key(record), keys_json, ttl_ms);
            return Ok(());
        }
        let mut conn = self.durable_conn()?;
        let mut hset = redis::cmd("HSET");
        hset.arg(record).arg("s").arg(0).arg("settled").arg(0);
        for (part, share) in shares {
            hset.arg(share_field(part)).arg(*share);
        }
        let mut pipe = redis::pipe();
        pipe.atomic()
            .del(record)
            .add_command(hset)
            .expire(record, ttl_secs as i64)
            .set_ex(keys_key(record), keys_json, ttl_secs);
        store::within_deadline(pipe.query_async::<()>(&mut conn)).await
    }

    /// Mark a pending `record` held (its admission reserved it).
    pub(crate) async fn durable_hold(&self, record: &str) -> Result<bool, redis::RedisError> {
        if self.redis.is_none() {
            let mut tx = self.mem.lock(now_epoch_ms());
            if tx.hget(record, "s") == Some(0) {
                tx.hset(record, "s", 1);
                return Ok(true);
            }
            return Ok(false);
        }
        let mut conn = self.durable_conn()?;
        let n: i64 = store::within_deadline(
            redis::Script::new(HOLD_LUA)
                .key(record)
                .invoke_async(&mut conn),
        )
        .await?;
        Ok(n == 1)
    }

    /// Settle `part` of the held `record` at `actual_micros`: its share is
    /// replaced by the actual on every reserved key, exactly once.
    pub async fn durable_settle(
        &self,
        record: &str,
        part: &str,
        actual_micros: i64,
    ) -> Result<Settled, redis::RedisError> {
        let actual = actual_micros.max(0);
        let n = if self.redis.is_none() {
            let mut tx = self.mem.lock(now_epoch_ms());
            if tx.hget(record, "s") != Some(1) {
                -1
            } else if let Some(share) = tx.hget(record, &share_field(part)) {
                tx.hdel(record, &share_field(part));
                let keys = tx.get_str(&keys_key(record));
                mem_adj_all(&mut tx, keys.as_deref(), actual - share);
                let settled = tx.hget(record, "settled").unwrap_or(0);
                tx.hset(record, "settled", settled + actual);
                1
            } else {
                0
            }
        } else {
            let mut conn = self.durable_conn()?;
            store::within_deadline(
                redis::Script::new(SETTLE_LUA)
                    .key(record)
                    .key(keys_key(record))
                    .arg(part)
                    .arg(actual)
                    .invoke_async::<i64>(&mut conn),
            )
            .await?
        };
        Ok(match n {
            1 => Settled::Settled,
            0 => Settled::Already,
            _ => Settled::NotHeld,
        })
    }

    /// End `record`: every share not settled is given back on every key,
    /// and the record goes. `Some(given back)` for a held record; `None`
    /// for one that was pending (it reserved nothing) or is gone.
    pub async fn durable_release(&self, record: &str) -> Result<Option<i64>, redis::RedisError> {
        let n = if self.redis.is_none() {
            let mut tx = self.mem.lock(now_epoch_ms());
            let n = if tx.hget(record, "s") == Some(1) {
                let sum: i64 = tx
                    .hash_fields(record)
                    .into_iter()
                    .filter(|(f, _)| f.starts_with("r:"))
                    .map(|(_, v)| v)
                    .sum();
                let keys = tx.get_str(&keys_key(record));
                mem_adj_all(&mut tx, keys.as_deref(), -sum);
                sum
            } else {
                -1
            };
            tx.del(record);
            tx.del(&keys_key(record));
            n
        } else {
            let mut conn = self.durable_conn()?;
            store::within_deadline(
                redis::Script::new(RELEASE_LUA)
                    .key(record)
                    .key(keys_key(record))
                    .invoke_async::<i64>(&mut conn),
            )
            .await?
        };
        Ok((n >= 0).then_some(n))
    }

    /// The reservation under `record`, as the store holds it; `None` when
    /// there is none.
    pub async fn durable_state(
        &self,
        record: &str,
    ) -> Result<Option<DurableState>, redis::RedisError> {
        let fields: Vec<(String, i64)> = if self.redis.is_none() {
            self.mem.lock(now_epoch_ms()).hash_fields(record)
        } else {
            let mut conn = self.durable_conn()?;
            store::within_deadline(
                redis::cmd("HGETALL")
                    .arg(record)
                    .query_async::<Vec<(String, i64)>>(&mut conn),
            )
            .await?
        };
        if fields.is_empty() {
            return Ok(None);
        }
        let get = |name: &str| {
            fields
                .iter()
                .find(|(f, _)| f == name)
                .map_or(0, |(_, v)| *v)
        };
        let shares: Vec<i64> = fields
            .iter()
            .filter(|(f, _)| f.starts_with("r:"))
            .map(|(_, v)| *v)
            .collect();
        Ok(Some(DurableState {
            held: get("s") == 1,
            remaining: shares.iter().sum(),
            settled: get("settled"),
            parts: shares.len(),
        }))
    }
}

/// The in-memory twin of `adj_all`.
fn mem_adj_all(tx: &mut super::mem_kv::MemTx<'_>, keys_json: Option<&str>, d: i64) {
    if d == 0 {
        return;
    }
    let keys: Vec<ReservedKey> = keys_json
        .and_then(|j| serde_json::from_str(j).ok())
        .unwrap_or_default();
    for k in keys {
        if tx.exists(&k.key) {
            tx.incr_floor(&k.key, d, None, false);
        } else if d > 0 {
            tx.set_int(&k.key, d, Some(k.ttl_secs as i64 * 1000));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(k: &str) -> ReservedKey {
        ReservedKey {
            key: k.into(),
            ttl_secs: 3600,
        }
    }

    #[tokio::test]
    async fn each_part_settles_once_and_the_rest_is_given_back_once() {
        let us = UsageState::new(None);
        let get = |k: &str| us.mem.lock(now_epoch_ms()).get_int(k);
        for k in ["d:a", "d:b"] {
            us.mem
                .lock(now_epoch_ms())
                .set_int(k, 1_000, Some(3_600_000));
        }
        let shares = [("one".to_string(), 400), ("two".to_string(), 600)];
        us.durable_prepare("rec", &[key("d:a"), key("d:b")], &shares, 3600)
            .await
            .unwrap();
        // Pending: nothing settles.
        assert_eq!(
            us.durable_settle("rec", "one", 100).await.unwrap(),
            Settled::NotHeld
        );
        assert!(us.durable_hold("rec").await.unwrap());
        assert!(!us.durable_hold("rec").await.unwrap(), "held once");
        assert_eq!(
            us.durable_settle("rec", "one", 100).await.unwrap(),
            Settled::Settled
        );
        assert_eq!(
            (get("d:a"), get("d:b")),
            (700, 700),
            "400 reserved, 100 spent"
        );
        assert_eq!(
            us.durable_settle("rec", "one", 100).await.unwrap(),
            Settled::Already
        );
        assert_eq!(get("d:a"), 700, "a part settles once");
        let st = us.durable_state("rec").await.unwrap().unwrap();
        assert_eq!((st.remaining, st.settled, st.parts), (600, 100, 1));
        assert_eq!(us.durable_release("rec").await.unwrap(), Some(600));
        assert_eq!((get("d:a"), get("d:b")), (100, 100));
        assert_eq!(us.durable_release("rec").await.unwrap(), None, "once");
        assert_eq!(get("d:a"), 100);
    }

    #[tokio::test]
    async fn a_settle_never_drives_a_counter_below_zero_nor_revives_an_ended_window() {
        let us = UsageState::new(None);
        us.mem
            .lock(now_epoch_ms())
            .set_int("d:low", 50, Some(3_600_000));
        us.durable_prepare(
            "rec2",
            &[key("d:low"), key("d:gone")],
            &[("p".into(), 500)],
            3600,
        )
        .await
        .unwrap();
        us.durable_hold("rec2").await.unwrap();
        us.durable_settle("rec2", "p", 0).await.unwrap();
        let mut tx = us.mem.lock(now_epoch_ms());
        assert_eq!(tx.get_int("d:low"), 0, "floored");
        assert!(
            !tx.exists("d:gone"),
            "an ended window is not recreated by a give-back"
        );
    }
}
