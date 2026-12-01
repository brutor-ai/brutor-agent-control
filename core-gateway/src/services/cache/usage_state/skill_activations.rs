// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # The skill activations of a run, on the shared store
//!
//! One document per run holds every activation the run issued and the
//! run's delegation lineage, so one read answers which skill scopes a step
//! and one compare-and-set changes it (`services::skill_activation` decides;
//! this module only stores):
//!
//! * `brutor:skillact:{<tenant>:<run>}`: a hash. `v` is the document's
//!   version (moved by every write), `a:<id>` an activation's record (JSON),
//!   `d:<principal>` the principals that delegated to that principal in the
//!   run (JSON). The key lives as long as the run's state (a day after its
//!   last write).
//! * `brutor:skillact-id:<tenant>:<id>`: the run an activation id belongs
//!   to, so a handle presented in another run is named as such.
//!
//! A write states the version it read: a concurrent write in between makes
//! it change nothing (the caller reads again and decides again). A store
//! that cannot be reached is an error, never an empty document.

use std::collections::BTreeMap;

use super::{UsageState, store};

/// The prefix of a run's activation document.
const DOC_PREFIX: &str = "brutor:skillact:";
/// The prefix of an activation id's run index.
const INDEX_PREFIX: &str = "brutor:skillact-id:";
/// The version member of a document.
pub const VERSION_FIELD: &str = "v";

/// The compare-and-set of a document: `ARGV[1]` the version read,
/// `ARGV[2]` the key's lifetime (s), then field / value pairs (an empty
/// value removes the field). 1 when written, 0 when the version moved.
const CAS_LUA: &str = r#"
local v = tonumber(redis.call('HGET', KEYS[1], 'v') or '0')
if v ~= tonumber(ARGV[1]) then return 0 end
for i = 3, #ARGV, 2 do
  if ARGV[i + 1] == '' then
    redis.call('HDEL', KEYS[1], ARGV[i])
  else
    redis.call('HSET', KEYS[1], ARGV[i], ARGV[i + 1])
  end
end
redis.call('HSET', KEYS[1], 'v', v + 1)
redis.call('EXPIRE', KEYS[1], tonumber(ARGV[2]))
return 1
"#;

/// A run's activation document as read: its version and its fields (the
/// version member excluded).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ActivationDoc {
    pub version: i64,
    pub fields: BTreeMap<String, String>,
}

impl UsageState {
    /// The key of a run's activation document: one hash tag, one slot.
    pub fn skill_activation_key(tenant_id: &str, run_id: &str) -> String {
        format!("{DOC_PREFIX}{{{tenant_id}:{run_id}}}")
    }

    fn skill_activation_index_key(tenant_id: &str, activation_id: &str) -> String {
        format!("{INDEX_PREFIX}{tenant_id}:{activation_id}")
    }

    /// The run's activation document (empty, version 0, when it has none).
    pub async fn skill_activation_read(
        &self,
        tenant_id: &str,
        run_id: &str,
        now_ms: i64,
    ) -> Result<ActivationDoc, redis::RedisError> {
        let key = Self::skill_activation_key(tenant_id, run_id);
        let mut fields: BTreeMap<String, String> = match self.redis.as_ref() {
            Some(redis) => {
                let mut conn = redis.clone();
                store::within_deadline(redis::cmd("HGETALL").arg(&key).query_async(&mut conn))
                    .await?
            }
            None => mem_doc(&mut self.mem.lock(now_ms), &key),
        };
        let version = match fields.remove(VERSION_FIELD) {
            None => 0,
            Some(v) => v.parse::<i64>().map_err(|_| {
                redis::RedisError::from((
                    redis::ErrorKind::TypeError,
                    "a skill activation document has an unreadable version",
                ))
            })?,
        };
        Ok(ActivationDoc { version, fields })
    }

    /// Write `changes` (a `None` value removes the field) to the run's
    /// document if its version is still `expected`; `Ok(false)` when it
    /// moved. The key then lives `ttl_secs`.
    pub async fn skill_activation_write(
        &self,
        tenant_id: &str,
        run_id: &str,
        expected: i64,
        changes: &[(String, Option<String>)],
        ttl_secs: u64,
        now_ms: i64,
    ) -> Result<bool, redis::RedisError> {
        let key = Self::skill_activation_key(tenant_id, run_id);
        match self.redis.as_ref() {
            Some(redis) => {
                let mut conn = redis.clone();
                let script = redis::Script::new(CAS_LUA);
                let mut inv = script.prepare_invoke();
                inv.key(&key).arg(expected).arg(ttl_secs.max(1));
                for (f, v) in changes {
                    inv.arg(f).arg(v.as_deref().unwrap_or(""));
                }
                let n: i64 = store::within_deadline(inv.invoke_async(&mut conn)).await?;
                Ok(n == 1)
            }
            None => {
                let mut tx = self.mem.lock(now_ms);
                let mut doc = mem_doc(&mut tx, &key);
                let v = doc
                    .get(VERSION_FIELD)
                    .and_then(|v| v.parse::<i64>().ok())
                    .unwrap_or(0);
                if v != expected {
                    return Ok(false);
                }
                for (f, val) in changes {
                    match val {
                        Some(val) => doc.insert(f.clone(), val.clone()),
                        None => doc.remove(f),
                    };
                }
                doc.insert(VERSION_FIELD.to_owned(), (v + 1).to_string());
                let text = serde_json::to_string(&doc).unwrap_or_default();
                tx.set_str(&key, text, Some(ttl_ms(ttl_secs)));
                Ok(true)
            }
        }
    }

    /// Record which run activation `activation_id` belongs to.
    pub async fn skill_activation_index(
        &self,
        tenant_id: &str,
        activation_id: &str,
        run_id: &str,
        ttl_secs: u64,
        now_ms: i64,
    ) -> Result<(), redis::RedisError> {
        let key = Self::skill_activation_index_key(tenant_id, activation_id);
        match self.redis.as_ref() {
            Some(redis) => {
                let mut conn = redis.clone();
                store::within_deadline(
                    redis::cmd("SET")
                        .arg(&key)
                        .arg(run_id)
                        .arg("EX")
                        .arg(ttl_secs.max(1))
                        .query_async::<()>(&mut conn),
                )
                .await
            }
            None => {
                self.mem
                    .lock(now_ms)
                    .set_str(&key, run_id.to_owned(), Some(ttl_ms(ttl_secs)));
                Ok(())
            }
        }
    }

    /// The run activation `activation_id` belongs to, while it is indexed.
    pub async fn skill_activation_run_of(
        &self,
        tenant_id: &str,
        activation_id: &str,
        now_ms: i64,
    ) -> Result<Option<String>, redis::RedisError> {
        let key = Self::skill_activation_index_key(tenant_id, activation_id);
        match self.redis.as_ref() {
            Some(redis) => {
                let mut conn = redis.clone();
                store::within_deadline(redis::cmd("GET").arg(&key).query_async(&mut conn)).await
            }
            None => Ok(self.mem.lock(now_ms).get_str(&key)),
        }
    }
}

fn ttl_ms(ttl_secs: u64) -> i64 {
    i64::try_from(ttl_secs.max(1))
        .unwrap_or(i64::MAX / 2_000)
        .saturating_mul(1000)
}

/// The in-memory twin's document: one JSON string of the fields.
fn mem_doc(tx: &mut super::mem_kv::MemTx<'_>, key: &str) -> BTreeMap<String, String> {
    tx.get_str(key)
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_write_lands_only_on_the_version_it_read() {
        let u = UsageState::new(None);
        let now = 1_000;
        let d = u.skill_activation_read("t", "r", now).await.unwrap();
        assert_eq!(d, ActivationDoc::default());
        let w = |v| vec![("a:1".to_owned(), Some(format!("{v}")))];
        assert!(
            u.skill_activation_write("t", "r", 0, &w(1), 60, now)
                .await
                .unwrap()
        );
        // A writer that read version 0 lost the race: nothing changes.
        assert!(
            !u.skill_activation_write("t", "r", 0, &w(2), 60, now)
                .await
                .unwrap()
        );
        let d = u.skill_activation_read("t", "r", now).await.unwrap();
        assert_eq!(d.version, 1);
        assert_eq!(d.fields.get("a:1").map(String::as_str), Some("1"));
        assert!(
            u.skill_activation_write("t", "r", 1, &[("a:1".into(), None)], 60, now)
                .await
                .unwrap()
        );
        let d = u.skill_activation_read("t", "r", now).await.unwrap();
        assert_eq!(d.version, 2);
        assert!(d.fields.is_empty());
        // Another run's document is another key.
        assert_eq!(
            u.skill_activation_read("t", "r2", now)
                .await
                .unwrap()
                .version,
            0
        );
    }
}
