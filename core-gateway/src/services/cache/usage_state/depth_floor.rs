// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # The delegated depth floor
//!
//! A principal that has been bound to a delegation at depth `d` acts at depth
//! `d` or deeper for as long as that delegation's run lasts, whatever it
//! presents: a delegate that drops its chain, echoes an older handle, sends a
//! chain that does not verify or opens a run of its own cannot climb back
//! towards the root and delegate again past a depth limit.
//!
//! The floor is server state on the shared store, never per replica:
//!
//! * `brutor:run:depthfloor:<tenant>:<principal>`: a sorted set, member = the
//!   root of the delegation's run, score = when the binding lapses (ms);
//! * `brutor:run:depthfloor:<tenant>:<principal>:dep`: a hash, the same
//!   member's depth;
//! * `brutor:run:depthfloor-root:<tenant>:<root>`: the principals bound in a
//!   run, so the run's end releases every binding it made.
//!
//! The floor of a principal is the largest depth among its unexpired
//! members, 0 when it has none. One script prunes what lapsed, binds or
//! refreshes this step's member and reads the floor, so two steps of the same
//! principal, on any replica, cannot see a floor between two writes. A store
//! that cannot be reached is an error: the caller refuses the step, and never
//! reads the depth as 0.

use super::admission::{Dim, DimKind, Measure};
use super::mem_kv::MemTx;
use super::{UsageState, store};

/// The prefix of a principal's floor keys.
const FLOOR_PREFIX: &str = "brutor:run:depthfloor:";

/// The prefix of a run's index of the principals bound in it.
const FLOOR_ROOT_PREFIX: &str = "brutor:run:depthfloor-root:";

/// The suffix of the hash beside a principal's sorted set.
const DEP_SUFFIX: &str = ":dep";

/// How many rounds a release takes at most: each round releases every
/// principal the run's index named when it started, so only a binding made
/// while the run was being released can need another.
const RELEASE_ROUNDS: usize = 8;

/// The Lua of one binding, shared by the floor step and the step's one
/// admission (`DimKind::DepthFloor`), so both bind identically:
/// `floor_prune(z, h, now)` drops the members that lapsed;
/// `floor_bind(z, h, idx, now, untl, root, bind, principal)` binds the
/// principal to `root` at `bind` (never lowering a depth, never shortening an
/// expiry), indexes it under the run and keeps the keys as long as their
/// longest-lived member.
macro_rules! floor_lua_functions {
    () => {
        r#"
local function floor_prune(z, h, now)
  local gone = redis.call('ZRANGEBYSCORE', z, '-inf', now)
  for _, m in ipairs(gone) do redis.call('HDEL', h, m) end
  if #gone > 0 then redis.call('ZREMRANGEBYSCORE', z, '-inf', now) end
end
local function floor_keep(z, h, now)
  if redis.call('ZCARD', z) > 0 then
    local top = redis.call('ZRANGE', z, -1, -1, 'WITHSCORES')
    local keep = tonumber(top[2]) - now
    if keep > 0 then
      redis.call('PEXPIRE', z, keep)
      redis.call('PEXPIRE', h, keep)
    end
  else
    redis.call('DEL', z, h)
  end
end
local function floor_index(idx, untl, now)
  local ttl = untl - now
  if redis.call('PTTL', idx) < ttl then redis.call('PEXPIRE', idx, ttl) end
end
local function floor_bind(z, h, idx, now, untl, root, bind, principal)
  floor_prune(z, h, now)
  local cur = tonumber(redis.call('HGET', h, root) or '-1')
  if bind > cur then redis.call('HSET', h, root, bind) end
  redis.call('ZADD', z, 'GT', untl, root)
  redis.call('SADD', idx, principal)
  floor_index(idx, untl, now)
  floor_keep(z, h, now)
end
"#
    };
}
pub(crate) use floor_lua_functions;

/// The step script: prune, bind or refresh, read.
///
/// `KEYS`: the sorted set, the hash, the run's index. `ARGV`: now (ms), the
/// binding's expiry (ms), the root, the depth to bind (`-1`: none), the
/// principal.
const STEP_SCRIPT: &str = concat!(
    floor_lua_functions!(),
    r#"
local now = tonumber(ARGV[1])
local untl = tonumber(ARGV[2])
local root = ARGV[3]
local bind = tonumber(ARGV[4])
if bind >= 1 then
  floor_bind(KEYS[1], KEYS[2], KEYS[3], now, untl, root, bind, ARGV[5])
else
  floor_prune(KEYS[1], KEYS[2], now)
  if root ~= '' and redis.call('ZSCORE', KEYS[1], root) then
    redis.call('ZADD', KEYS[1], 'XX', 'GT', untl, root)
    floor_index(KEYS[3], untl, now)
  end
end
local live = redis.call('ZRANGEBYSCORE', KEYS[1], '(' .. now, '+inf')
local floor = 0
for _, m in ipairs(live) do
  local d = tonumber(redis.call('HGET', KEYS[2], m) or '0')
  if d > floor then floor = d end
end
floor_keep(KEYS[1], KEYS[2], now)
return floor
"#
);

/// The release script: drop the run's member from every principal named.
///
/// `KEYS`: the run's index, then a sorted set and a hash per principal.
/// `ARGV`: the root, then the principals in the order of their keys.
const RELEASE_SCRIPT: &str = r#"
local root = ARGV[1]
local n = 0
for i = 2, #ARGV do
  local z = KEYS[2 * (i - 1)]
  local h = KEYS[2 * (i - 1) + 1]
  n = n + redis.call('ZREM', z, root)
  redis.call('HDEL', h, root)
  if redis.call('ZCARD', z) == 0 then redis.call('DEL', z, h) end
  redis.call('SREM', KEYS[1], ARGV[i])
end
if redis.call('SCARD', KEYS[1]) == 0 then redis.call('DEL', KEYS[1]) end
return n
"#;

/// What the floor step does besides reading the floor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FloorBinding {
    /// Read only: refresh this principal's member for the root, if it has
    /// one.
    Refresh,
    /// Bind the principal to the root at this depth (at least 1): its own
    /// verified chain, or a delegation forwarded to it.
    Bind(u32),
    /// Read only, refreshing nothing (an opening, a listing).
    ReadOnly,
}

/// The three keys of one principal's binding in one run: its sorted set,
/// its hash of depths and the run's index.
#[derive(Debug, Clone, Copy)]
pub(super) struct FloorKeys<'a> {
    pub z: &'a str,
    pub h: &'a str,
    pub idx: &'a str,
}

/// `floor_prune` of [`floor_lua_functions`] on the in-memory twin.
fn mem_floor_prune(tx: &mut MemTx<'_>, z: &str, h: &str, now_ms: i64) {
    for gone in tx.zrange_upto(z, now_ms, usize::MAX) {
        tx.hdel(h, &gone);
    }
    tx.zrem_upto(z, now_ms);
}

/// `floor_bind` of [`floor_lua_functions`] on the in-memory twin: bind
/// `principal_ref` to `root` at `bind` for `ttl_ms` from `now_ms`, never
/// lowering a depth or shortening an expiry.
pub(super) fn mem_floor_bind(
    tx: &mut MemTx<'_>,
    keys: FloorKeys<'_>,
    now_ms: i64,
    ttl_ms: i64,
    root: &str,
    bind: i64,
    principal_ref: &str,
) {
    let until = now_ms.saturating_add(ttl_ms);
    mem_floor_prune(tx, keys.z, keys.h, now_ms);
    if tx.hget(keys.h, root).is_none_or(|cur| cur < bind) {
        tx.hset(keys.h, root, bind);
    }
    if tx.zscore(keys.z, root).is_none_or(|s| s < until) {
        tx.zadd(keys.z, root, until);
    }
    tx.set_add(keys.idx, principal_ref, ttl_ms);
    if tx.pttl(keys.idx).is_none_or(|t| t < ttl_ms) {
        tx.expire(keys.idx, ttl_ms);
    }
}

/// The milliseconds of a binding lasting `ttl_secs`.
fn ttl_ms_of(ttl_secs: u64) -> i64 {
    i64::try_from(ttl_secs)
        .unwrap_or(i64::MAX / 2_000)
        .saturating_mul(1000)
}

impl Dim {
    /// The dimension that binds `principal_ref` to the run `root` at
    /// `depth` (at least 1) for `ttl_secs`, as part of the step's ONE
    /// admission (`DimKind::DepthFloor`): written only when every other
    /// dimension admits, so a refused step never raises a floor.
    pub fn depth_floor(
        tenant_id: &str,
        principal_ref: &str,
        root: &str,
        depth: u32,
        ttl_secs: u64,
    ) -> Self {
        Self {
            kind: DimKind::DepthFloor {
                key: UsageState::depth_floor_key(tenant_id, principal_ref),
                dep_key: UsageState::depth_floor_dep_key(tenant_id, principal_ref),
                root_key: UsageState::depth_floor_root_key(tenant_id, root),
                root: root.to_owned(),
                principal: principal_ref.to_owned(),
                depth: depth.max(1),
                ttl_ms: ttl_ms_of(ttl_secs),
            },
            measure: Measure::One,
            cooldown_on_refuse: None,
            founded: false,
        }
    }
}

impl UsageState {
    /// The sorted set of `principal_ref`'s floor in `tenant_id`.
    pub fn depth_floor_key(tenant_id: &str, principal_ref: &str) -> String {
        format!("{FLOOR_PREFIX}{tenant_id}:{principal_ref}")
    }

    /// The hash of depths beside [`Self::depth_floor_key`].
    pub fn depth_floor_dep_key(tenant_id: &str, principal_ref: &str) -> String {
        format!("{FLOOR_PREFIX}{tenant_id}:{principal_ref}{DEP_SUFFIX}")
    }

    /// The principals bound in the run `root`.
    pub fn depth_floor_root_key(tenant_id: &str, root: &str) -> String {
        format!("{FLOOR_ROOT_PREFIX}{tenant_id}:{root}")
    }

    /// One step of `principal_ref` in the run `root`, at `now_ms`: drop the
    /// bindings that lapsed, bind or refresh the run's member as `binding`
    /// says (a binding lasts `ttl_secs` from now and is never shortened, its
    /// depth never lowered), and answer the principal's floor: the largest
    /// depth among its live bindings, 0 when it has none. One atomic step on
    /// the shared store; `Err` when the store cannot be reached (the caller
    /// refuses, never reads 0).
    pub async fn depth_floor_step(
        &self,
        tenant_id: &str,
        principal_ref: &str,
        root: &str,
        binding: FloorBinding,
        ttl_secs: u64,
        now_ms: i64,
    ) -> Result<u32, redis::RedisError> {
        let z = Self::depth_floor_key(tenant_id, principal_ref);
        let h = Self::depth_floor_dep_key(tenant_id, principal_ref);
        let idx = Self::depth_floor_root_key(tenant_id, root);
        let ttl_ms = ttl_ms_of(ttl_secs);
        let until = now_ms.saturating_add(ttl_ms);
        let (root, bind) = match binding {
            FloorBinding::Bind(d) => (root, i64::from(d.max(1))),
            FloorBinding::Refresh => (root, -1),
            FloorBinding::ReadOnly => ("", -1),
        };
        match self.redis.as_ref() {
            Some(redis) => {
                let mut conn = redis.clone();
                let script = redis::Script::new(STEP_SCRIPT);
                let mut inv = script.prepare_invoke();
                inv.key(&z)
                    .key(&h)
                    .key(&idx)
                    .arg(now_ms)
                    .arg(until)
                    .arg(root)
                    .arg(bind)
                    .arg(principal_ref);
                match store::within_deadline(inv.invoke_async::<i64>(&mut conn)).await {
                    Ok(floor) => Ok(u32::try_from(floor).unwrap_or(u32::MAX)),
                    // The installation divides its limits by the replicas:
                    // the floor as the durable run ledger bounds it, never a
                    // replica's own. A binding is shared state no replica
                    // makes alone, and a floor no complete read knows is not
                    // assumed: both refuse.
                    Err(e)
                        if self.store_failed(&e) && !matches!(binding, FloorBinding::Bind(_)) =>
                    {
                        self.degraded_floor(tenant_id, principal_ref).ok_or(e)
                    }
                    Err(e) => Err(e),
                }
            }
            None => {
                let mut tx = self.mem.lock(now_ms);
                let keys = FloorKeys {
                    z: &z,
                    h: &h,
                    idx: &idx,
                };
                if bind >= 1 {
                    mem_floor_bind(&mut tx, keys, now_ms, ttl_ms, root, bind, principal_ref);
                } else {
                    mem_floor_prune(&mut tx, &z, &h, now_ms);
                    if !root.is_empty() && tx.zscore(&z, root).is_some_and(|s| s < until) {
                        tx.zadd(&z, root, until);
                        if tx.pttl(&idx).is_none_or(|t| t < ttl_ms) {
                            tx.expire(&idx, ttl_ms);
                        }
                    }
                }
                let floor = tx
                    .zmembers_above(&z, now_ms)
                    .iter()
                    .filter_map(|m| tx.hget(&h, m))
                    .max()
                    .unwrap_or(0);
                if tx.zcard(&z) == 0 {
                    tx.del(&z);
                    tx.del(&h);
                }
                Ok(u32::try_from(floor).unwrap_or(u32::MAX))
            }
        }
    }

    /// The delegated floor of `principal_ref` while this replica admits on
    /// its own store: the deepest depth the durable run ledger's last
    /// complete read found it acting at in a run that has not ended (never
    /// less than the floor on the shared store). `None` before such a read,
    /// or when this replica does not admit on its own store.
    pub fn degraded_floor(&self, tenant_id: &str, principal_ref: &str) -> Option<u32> {
        if !self.store.is_degraded() {
            return None;
        }
        self.store
            .run_ledger()
            .map(|l| l.floor(tenant_id, principal_ref))
    }

    /// Release every binding made in the run `root`: the run ended, was
    /// finalised as idle or was aborted. How many principals' bindings were
    /// dropped. `Err` when the store cannot be reached (the caller logs it;
    /// the bindings then lapse at their expiry, never later).
    pub async fn release_depth_floors(
        &self,
        tenant_id: &str,
        root: &str,
    ) -> Result<usize, redis::RedisError> {
        let idx = Self::depth_floor_root_key(tenant_id, root);
        match self.redis.as_ref() {
            Some(redis) => {
                let mut released = 0usize;
                for _ in 0..RELEASE_ROUNDS {
                    let mut conn = redis.clone();
                    let principals: Vec<String> = store::within_deadline(
                        redis::cmd("SMEMBERS").arg(&idx).query_async(&mut conn),
                    )
                    .await?;
                    if principals.is_empty() {
                        break;
                    }
                    let script = redis::Script::new(RELEASE_SCRIPT);
                    let mut inv = script.prepare_invoke();
                    inv.key(&idx).arg(root);
                    for p in &principals {
                        inv.key(Self::depth_floor_key(tenant_id, p))
                            .key(Self::depth_floor_dep_key(tenant_id, p))
                            .arg(p);
                    }
                    let n: i64 = store::within_deadline(inv.invoke_async(&mut conn)).await?;
                    released += usize::try_from(n).unwrap_or(0);
                }
                Ok(released)
            }
            None => {
                let mut tx = self.mem.lock(super::now_epoch_ms());
                let mut released = 0usize;
                for p in tx.set_members(&idx) {
                    let z = Self::depth_floor_key(tenant_id, &p);
                    let h = Self::depth_floor_dep_key(tenant_id, &p);
                    if tx.zscore(&z, root).is_some() {
                        released += 1;
                    }
                    tx.zrem(&z, root);
                    tx.hdel(&h, root);
                    if tx.zcard(&z) == 0 {
                        tx.del(&z);
                        tx.del(&h);
                    }
                    tx.set_rem(&idx, &p);
                }
                tx.del(&idx);
                Ok(released)
            }
        }
    }

    /// The depth and expiry (ms) of `principal_ref`'s binding in the run
    /// `root`, if it is live at `now_ms`. A reading: the floor step decides
    /// a step's depth; the chain join (`run_identity::join_chain`) reads it
    /// as the delegation's target binding (the delegation was forwarded to
    /// this principal), and refuses when the store cannot be read.
    pub async fn depth_floor_binding(
        &self,
        tenant_id: &str,
        principal_ref: &str,
        root: &str,
        now_ms: i64,
    ) -> Result<Option<(u32, i64)>, redis::RedisError> {
        let z = Self::depth_floor_key(tenant_id, principal_ref);
        let h = Self::depth_floor_dep_key(tenant_id, principal_ref);
        let (score, dep) = match self.redis.as_ref() {
            Some(redis) => {
                let mut conn = redis.clone();
                let score: Option<f64> = store::within_deadline(
                    redis::cmd("ZSCORE")
                        .arg(&z)
                        .arg(root)
                        .query_async(&mut conn),
                )
                .await?;
                let dep: Option<i64> = store::within_deadline(
                    redis::cmd("HGET").arg(&h).arg(root).query_async(&mut conn),
                )
                .await?;
                (score.map(|s| s as i64), dep)
            }
            None => {
                let mut tx = self.mem.lock(now_ms);
                (tx.zscore(&z, root), tx.hget(&h, root))
            }
        };
        Ok(match (score, dep) {
            (Some(s), Some(d)) if s > now_ms => Some((u32::try_from(d).unwrap_or(u32::MAX), s)),
            _ => None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: &str = "t1";
    /// The tests' "now": the real clock, read once per process. A fixed
    /// instant would not do: the in-memory store's release reads the real
    /// clock (`now_epoch_ms`), so bindings made at a fixed past instant
    /// lapse there once a day has gone by, and the tests went red a day
    /// after the instant was written.
    fn now() -> i64 {
        static NOW: std::sync::OnceLock<i64> = std::sync::OnceLock::new();
        *NOW.get_or_init(super::super::now_epoch_ms)
    }
    const DAY: u64 = 86_400;

    fn store() -> UsageState {
        UsageState::new(None)
    }

    async fn step(us: &UsageState, p: &str, root: &str, b: FloorBinding, now: i64) -> u32 {
        us.depth_floor_step(T, p, root, b, DAY, now).await.unwrap()
    }

    #[tokio::test]
    async fn no_binding_is_floor_zero() {
        let us = store();
        assert_eq!(
            step(&us, "agent:c", "r1", FloorBinding::Refresh, now()).await,
            0
        );
        assert_eq!(
            step(&us, "agent:c", "", FloorBinding::ReadOnly, now()).await,
            0
        );
    }

    #[tokio::test]
    async fn a_binding_is_the_floor_in_every_run_until_it_lapses() {
        let us = store();
        assert_eq!(
            step(&us, "agent:c", "r1", FloorBinding::Bind(2), now()).await,
            2
        );
        // Another run of the same principal: the floor holds there too.
        assert_eq!(
            step(&us, "agent:c", "r9", FloorBinding::Refresh, now()).await,
            2
        );
        // Another principal is not bound.
        assert_eq!(
            step(&us, "agent:d", "r1", FloorBinding::Refresh, now()).await,
            0
        );
        let later = now() + (DAY as i64) * 1000;
        assert_eq!(
            step(&us, "agent:c", "r9", FloorBinding::Refresh, later).await,
            0
        );
    }

    #[tokio::test]
    async fn the_largest_live_binding_wins_and_a_depth_is_never_lowered() {
        let us = store();
        step(&us, "agent:c", "r1", FloorBinding::Bind(2), now()).await;
        step(&us, "agent:c", "r2", FloorBinding::Bind(4), now()).await;
        assert_eq!(
            step(&us, "agent:c", "", FloorBinding::ReadOnly, now()).await,
            4
        );
        // Binding r2 again at a smaller depth keeps 4.
        assert_eq!(
            step(&us, "agent:c", "r2", FloorBinding::Bind(1), now()).await,
            4
        );
        us.release_depth_floors(T, "r2").await.unwrap();
        assert_eq!(
            step(&us, "agent:c", "", FloorBinding::ReadOnly, now()).await,
            2
        );
    }

    #[tokio::test]
    async fn a_step_in_the_run_refreshes_its_binding_and_only_that() {
        let us = store();
        step(&us, "agent:c", "r1", FloorBinding::Bind(2), now()).await;
        let half = now() + (DAY as i64) * 500;
        step(&us, "agent:c", "r1", FloorBinding::Refresh, half).await;
        let (_, exp) = us
            .depth_floor_binding(T, "agent:c", "r1", half)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(exp, half + (DAY as i64) * 1000);
        // A step in another run refreshes nothing.
        step(&us, "agent:c", "r7", FloorBinding::Refresh, half + 1).await;
        assert!(
            us.depth_floor_binding(T, "agent:c", "r7", half + 1)
                .await
                .unwrap()
                .is_none()
        );
        // A read refreshes nothing either.
        let read = half + 2;
        step(&us, "agent:c", "r1", FloorBinding::ReadOnly, read).await;
        let (_, exp2) = us
            .depth_floor_binding(T, "agent:c", "r1", read)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(exp2, exp);
    }

    #[tokio::test]
    async fn release_drops_every_principal_bound_in_the_run() {
        let us = store();
        step(&us, "agent:b", "r1", FloorBinding::Bind(1), now()).await;
        step(&us, "agent:c", "r1", FloorBinding::Bind(2), now()).await;
        step(&us, "agent:c", "r2", FloorBinding::Bind(1), now()).await;
        assert_eq!(us.release_depth_floors(T, "r1").await.unwrap(), 2);
        assert_eq!(
            step(&us, "agent:b", "", FloorBinding::ReadOnly, now()).await,
            0
        );
        assert_eq!(
            step(&us, "agent:c", "", FloorBinding::ReadOnly, now()).await,
            1
        );
        assert_eq!(us.release_depth_floors(T, "r1").await.unwrap(), 0);
    }

    #[tokio::test]
    async fn the_tenant_is_part_of_every_key() {
        let us = store();
        us.depth_floor_step("t1", "agent:c", "r1", FloorBinding::Bind(3), DAY, now())
            .await
            .unwrap();
        let other = us
            .depth_floor_step("t2", "agent:c", "", FloorBinding::ReadOnly, DAY, now())
            .await
            .unwrap();
        assert_eq!(other, 0);
    }

    /// An admission that binds a depth: the binding is written only when
    /// every other dimension admits, is never lowered by a later one, and
    /// is indexed under its run so the run's end releases it.
    #[tokio::test]
    async fn an_admission_binds_only_when_every_dimension_admits() {
        use super::super::Shape;
        use super::super::admission::{Admission, Verdict};
        let us = store();
        let bind = |depth| Dim::depth_floor(T, "agent:c", "r1", depth, DAY);
        let full = Dim::counter("k:full".into(), Some(0), DAY, Measure::One);
        let adm = |dims| Admission {
            hold_id: None,
            dims,
            shape: Shape::count(),
        };
        let refused = us.admit_at(&adm(vec![full, bind(3)]), now()).await.unwrap();
        assert!(
            matches!(refused, Verdict::Refused { dim: 0, .. }),
            "{refused:?}"
        );
        assert_eq!(
            step(&us, "agent:c", "", FloorBinding::ReadOnly, now()).await,
            0
        );
        assert_eq!(
            us.depth_floor_binding(T, "agent:c", "r1", now())
                .await
                .unwrap(),
            None
        );

        let open = Dim::counter("k:open".into(), Some(10), DAY, Measure::One);
        let admitted = us.admit_at(&adm(vec![open, bind(3)]), now()).await.unwrap();
        assert!(matches!(admitted, Verdict::Admitted { .. }), "{admitted:?}");
        assert_eq!(
            step(&us, "agent:c", "", FloorBinding::ReadOnly, now()).await,
            3
        );
        // A shallower admitted binding never lowers it.
        us.admit_at(&adm(vec![bind(2)]), now()).await.unwrap();
        assert_eq!(
            us.depth_floor_binding(T, "agent:c", "r1", now())
                .await
                .unwrap()
                .map(|b| b.0),
            Some(3)
        );
        assert_eq!(us.release_depth_floors(T, "r1").await.unwrap(), 1);
        assert_eq!(
            step(&us, "agent:c", "", FloorBinding::ReadOnly, now()).await,
            0
        );
    }
}
