// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Counters that have a record elsewhere, so that a lost one is not a counter
//! at 0 ([`super::Dim::founded`]): who admits against one that is not there
//! founds it with what the record says, and admits again.

use super::UsageState;

/// Raise a counter that is there and lower than its record.
const RAISE_LUA: &str = r#"
local raised = 0
for i, key in ipairs(KEYS) do
  local v = redis.call('GET', key)
  if v and tonumber(v) < tonumber(ARGV[i]) then
    redis.call('SET', key, ARGV[i], 'KEEPTTL')
    raised = raised + 1
  end
end
return raised
"#;

impl UsageState {
    /// What each of `keys` holds now; `None` for one that is not there.
    pub async fn founded_counters(
        &self,
        keys: &[String],
    ) -> Result<Vec<Option<i64>>, redis::RedisError> {
        let Some(redis) = self.redis.as_ref() else {
            let mut tx = self.mem.lock(super::now_epoch_ms());
            return Ok(keys
                .iter()
                .map(|key| tx.exists(key).then(|| tx.get_int(key)))
                .collect());
        };
        let mut conn = redis.clone();
        redis::cmd("MGET").arg(keys).query_async(&mut conn).await
    }

    /// Put the counters that are not there at what their record says. One
    /// that somebody founded meanwhile stays as it is: calls have been
    /// counted on it.
    pub async fn found_counters(
        &self,
        counters: &[(String, i64)],
        ttl_secs: u64,
    ) -> Result<(), redis::RedisError> {
        let Some(redis) = self.redis.as_ref() else {
            let mut tx = self.mem.lock(super::now_epoch_ms());
            for (key, value) in counters {
                if !tx.exists(key) {
                    tx.set_int(key, *value, Some(ttl_secs as i64 * 1000));
                }
            }
            return Ok(());
        };
        let mut all = redis::pipe();
        all.atomic();
        for (key, value) in counters {
            all.cmd("SET")
                .arg(key)
                .arg(value)
                .arg("NX")
                .arg("EX")
                .arg(ttl_secs)
                .ignore();
        }
        let mut conn = redis.clone();
        all.query_async(&mut conn).await
    }

    /// Raise each counter that is there to its record, where it is lower: the
    /// store came back with what it held a while ago. How many were.
    pub async fn raise_counters(
        &self,
        counters: &[(String, i64)],
    ) -> Result<usize, redis::RedisError> {
        let Some(redis) = self.redis.as_ref() else {
            let mut tx = self.mem.lock(super::now_epoch_ms());
            let mut raised = 0;
            for (key, value) in counters {
                if tx.exists(key) && tx.get_int(key) < *value {
                    tx.set_int_keepttl(key, *value, None);
                    raised += 1;
                }
            }
            return Ok(raised);
        };
        let lua = redis::Script::new(RAISE_LUA);
        let mut call = lua.prepare_invoke();
        for (key, value) in counters {
            call.key(key).arg(value);
        }
        let mut conn = redis.clone();
        call.invoke_async(&mut conn).await
    }

    /// Which run of the store this is: another one after a restart or a
    /// failover. `None` where it does not say, or there is no shared store.
    pub async fn store_run(&self) -> Result<Option<String>, redis::RedisError> {
        let Some(redis) = self.redis.as_ref() else {
            return Ok(None);
        };
        let mut conn = redis.clone();
        let info: String = redis::cmd("INFO")
            .arg("server")
            .query_async(&mut conn)
            .await?;
        Ok(info
            .lines()
            .find_map(|line| line.strip_prefix("run_id:"))
            .map(|id| id.trim().to_string()))
    }

    /// Put a counter where it would be after many calls. For tests.
    #[cfg(any(test, feature = "db-tests"))]
    pub async fn set_counter_for_test(&self, key: &str, value: i64) {
        use redis::AsyncCommands;

        match self.redis.as_ref() {
            Some(redis) => {
                let mut conn = redis.clone();
                let () = conn
                    .set_ex(key, value, 3_600)
                    .await
                    .expect("the counter is set");
            }
            None => {
                let mut tx = self.mem.lock(super::now_epoch_ms());
                tx.set_int(key, value, Some(3_600_000));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::admission::NOT_THERE;
    use super::super::{Admission, Dim, Measure, Shape, UsageState, Verdict};

    fn ask(limit: i64, n: i64) -> Admission {
        Admission {
            hold_id: None,
            dims: vec![Dim::counter("k".into(), Some(limit), 60, Measure::InTokens).founded()],
            shape: Shape::several(n),
        }
    }

    #[tokio::test]
    async fn a_counter_that_is_not_there_is_founded_and_never_read_as_nothing() {
        let us = UsageState::new(None);
        let refused_at = |v: Verdict| match v {
            Verdict::Refused { current, .. } => Some(current),
            Verdict::Admitted { .. } => None,
        };
        let asked = async |limit, n| refused_at(us.admit(&ask(limit, n)).await.expect("answered"));
        assert_eq!(asked(10, 1).await, Some(NOT_THERE));
        us.found_counters(&[("k".into(), 7)], 60)
            .await
            .expect("founded");
        us.found_counters(&[("k".into(), 1)], 60)
            .await
            .expect("there already");
        assert_eq!(asked(10, 4).await, Some(7.0), "four do not fit");
        assert_eq!(asked(10, 3).await, None);
        assert_eq!(asked(10, 1).await, Some(10.0));
        let there = us.founded_counters(&["k".into(), "other".into()]).await;
        assert_eq!(there.expect("read"), [Some(10), None]);
        let raised = us
            .raise_counters(&[("k".into(), 12), ("other".into(), 5)])
            .await;
        assert_eq!(raised.expect("raised"), 1);
        assert_eq!(
            us.raise_counters(&[("k".into(), 3)]).await.expect("read"),
            0
        );
        let there = us.founded_counters(&["k".into(), "other".into()]).await;
        assert_eq!(there.expect("read"), [Some(12), None]);
    }
}
