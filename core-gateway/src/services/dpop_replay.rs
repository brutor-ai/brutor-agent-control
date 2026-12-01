// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # DPoP proof replay cache
//!
//! Every DPoP proof (RFC 9449 §11.1) is accepted once: its `(jkt, jti)` is
//! written to Redis with `SET <key> 1 NX EX 130` (the ±60 s proof window and
//! 10 s more), shared by every replica. The write is the last check of a
//! proof, so a proof that fails any other check writes nothing.
//!
//! Fail closed, always: a Redis error, a timeout ([`REPLAY_DEADLINE`]), no
//! Redis, or a Redis that may evict keys (the gateway's eviction readiness
//! rule, `services::redis_policy`: a key evicted inside its 130 s would let
//! its proof replay) refuses the proof with 503
//! `DPOP_REPLAY_CACHE_UNAVAILABLE`. Never retried with a weaker check, never
//! skipped. This module adds no rule of its own about the policy: it asks the
//! readiness rule.
//!
//! The key holds no secret: `brutor:dpop:jti:<tenant>:<hex SHA-256 of "<jkt>.<jti>">`
//! (built in `services::dpop`, the only module that names the prefix).

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;

use crate::services::redis_policy::RedisPolicy;

/// How long the replay write may take.
pub const REPLAY_DEADLINE: Duration = Duration::from_millis(250);

/// The replay cache cannot answer.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("the DPoP replay cache cannot answer: {0}")]
pub struct ReplayUnavailable(pub String);

/// Where proofs are recorded.
#[async_trait]
pub trait ReplayCache: Send + Sync {
    /// Record `key` for `ttl_secs`: `Ok(true)` the first time, `Ok(false)`
    /// when it is already there (a replay).
    async fn first_use(&self, key: &str, ttl_secs: u64) -> Result<bool, ReplayUnavailable>;
}

/// The production cache: the state's Redis connection, under the eviction
/// readiness rule.
pub struct RedisReplayCache {
    redis: Option<crate::services::cache::usage_state::store::StoreConn>,
    policy: Arc<RedisPolicy>,
}

impl std::fmt::Debug for RedisReplayCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedisReplayCache")
            .field("redis", &self.redis.is_some())
            .finish()
    }
}

impl RedisReplayCache {
    pub fn new(
        redis: Option<crate::services::cache::usage_state::store::StoreConn>,
        policy: Arc<RedisPolicy>,
    ) -> Self {
        Self { redis, policy }
    }
}

#[async_trait]
impl ReplayCache for RedisReplayCache {
    async fn first_use(&self, key: &str, ttl_secs: u64) -> Result<bool, ReplayUnavailable> {
        // The gateway's one rule on whether this Redis may evict keys.
        if !self.policy.is_ready() {
            metrics::counter!("brutor_dpop_replay_unavailable_total", "why" => "eviction_policy")
                .increment(1);
            return Err(ReplayUnavailable(
                "the Redis eviction policy is not confirmed as noeviction".into(),
            ));
        }
        let Some(mut conn) = self.redis.clone() else {
            metrics::counter!("brutor_dpop_replay_unavailable_total", "why" => "no_redis")
                .increment(1);
            return Err(ReplayUnavailable("no Redis is configured".into()));
        };
        let command = redis::cmd("SET")
            .arg(key)
            .arg(1)
            .arg("NX")
            .arg("EX")
            .arg(ttl_secs)
            .to_owned();
        let answer: Result<Result<Option<String>, redis::RedisError>, _> =
            tokio::time::timeout(REPLAY_DEADLINE, command.query_async(&mut conn)).await;
        match answer {
            Ok(Ok(Some(_))) => Ok(true),
            Ok(Ok(None)) => Ok(false),
            Ok(Err(e)) => {
                metrics::counter!("brutor_dpop_replay_unavailable_total", "why" => "error")
                    .increment(1);
                Err(ReplayUnavailable(format!(
                    "the replay write failed: {}",
                    e.kind_name()
                )))
            }
            Err(_) => {
                metrics::counter!("brutor_dpop_replay_unavailable_total", "why" => "timeout")
                    .increment(1);
                Err(ReplayUnavailable("the replay write timed out".into()))
            }
        }
    }
}

/// A replay cache that refuses every proof: the state of a gateway nobody
/// gave a Redis (fail closed).
#[derive(Debug, Default)]
pub struct NoReplayCache;

#[async_trait]
impl ReplayCache for NoReplayCache {
    async fn first_use(&self, _key: &str, _ttl_secs: u64) -> Result<bool, ReplayUnavailable> {
        Err(ReplayUnavailable("no replay cache is configured".into()))
    }
}

trait KindName {
    fn kind_name(&self) -> &'static str;
}

impl KindName for redis::RedisError {
    /// The error's kind, never its text (which may hold the server's words).
    fn kind_name(&self) -> &'static str {
        if self.is_timeout() {
            "timeout"
        } else if self.is_connection_dropped() || self.is_connection_refusal() {
            "connection"
        } else if self.is_io_error() {
            "io"
        } else {
            "response"
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn no_redis_refuses() {
        let policy = RedisPolicy::new(Some("noeviction".into()));
        let cache = RedisReplayCache::new(None, policy);
        assert!(cache.first_use("k", 130).await.is_err());
        assert!(NoReplayCache.first_use("k", 130).await.is_err());
    }

    #[tokio::test]
    async fn an_evicting_policy_refuses_before_any_write() {
        // A policy that was never confirmed as noeviction: not ready.
        let policy = RedisPolicy::new(None);
        let cache = RedisReplayCache::new(None, policy);
        let err = cache.first_use("k", 130).await.unwrap_err();
        assert!(err.0.contains("eviction"), "{err}");
    }
}
