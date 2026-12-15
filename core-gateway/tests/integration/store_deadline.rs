// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Every call a request makes to Redis is bounded by the store's deadline.
//!
//! The REAL test Redis, behind a relay the test pauses (`frozen_redis`):
//! sockets stay open and nothing answers, as with a paused container. A
//! call with no deadline waits for that answer for as long as the client
//! does; the gateway's own answer then never comes.
//!
//! For each class of call, on a replica that has not yet seen the store go
//! away (so nothing short-circuits it):
//!
//! * a call that decides whether a request is admitted (run counters, run
//!   ceilings, conversation counters, rate credits, tool-call counts) gives
//!   an error within the deadline, which its caller refuses on;
//! * a best-effort write (pause, keep-alive, tidy-up, baseline) gives up
//!   within the deadline;
//! * a cache or session read is a miss within the deadline.
//!
//! Once one call has found the store unreachable, every other call is
//! answered at once without asking it, until the watch's probe finds it
//! again: then calls go to the shared store again.

use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::http::HeaderMap;
use sqlx::PgPool;

use brutor_gateway_core::services::SharedState;
use brutor_gateway_core::services::cache::usage_state::QuotaWindow;
use brutor_gateway_core::services::cache::usage_state::store::STORE_DEADLINE;

use super::frozen_redis::{FrozenRedis, frozen_redis};

/// Within the deadline, with room for a loaded test host.
fn bound() -> Duration {
    STORE_DEADLINE + Duration::from_millis(1500)
}

/// What a test waits before it calls a call hung (the deadline missing).
const HUNG: Duration = Duration::from_secs(8);

/// Answered without asking the store.
const AT_ONCE: Duration = Duration::from_millis(250);

/// A replica on the test Redis through a relay; the connection is made and
/// used once before the relay is frozen.
async fn replica(pool: &PgPool) -> (FrozenRedis, SharedState) {
    let relay = frozen_redis().await;
    let config = brutor_gateway_core::config::AppConfig::for_test(
        "postgresql://placeholder/replaced".to_string(),
    );
    let state = Arc::new(brutor_gateway_core::services::AppState::new(
        config,
        pool.clone(),
        Some(relay.manager().await),
        reqwest::Client::new(),
        brutor_gateway_core::services::upstream_send::ProviderClient::for_local_upstreams()
            .expect("a provider client"),
        brutor_gateway_core::services::telemetry::TelemetryState {
            prometheus_handle: None,
        },
    ));
    assert!(state.usage_state.probe_store().await, "the relay answers");
    (relay, state)
}

/// Run `$call` on a fresh replica whose Redis is paused, and give its answer
/// with how long it took. Fails when the call is still waiting at [`HUNG`].
macro_rules! paused {
    ($pool:expr, |$state:ident| $call:expr) => {{
        let (relay, $state) = replica($pool).await;
        relay.freeze();
        let started = Instant::now();
        let answer = tokio::time::timeout(HUNG, async { $call })
            .await
            .unwrap_or_else(|_| {
                panic!(
                    "`{}` waited for a paused Redis: it has no deadline",
                    stringify!($call)
                )
            });
        let took = started.elapsed();
        assert!(
            took < bound(),
            "`{}` took {took:?}, beyond the store's deadline",
            stringify!($call)
        );
        assert_eq!(
            $state.usage_state.limits_status().store,
            "unreachable",
            "`{}`: a call that met a paused store records it",
            stringify!($call)
        );
        relay.thaw();
        answer
    }};
}

fn session_key(id: &str) -> brutor_gateway_core::services::agent_impl::SessionKey {
    let mut headers = HeaderMap::new();
    headers.insert("authorization", "Bearer sk-store-deadline".parse().unwrap());
    brutor_gateway_core::services::agent_impl::SessionScope::of(&headers).key(id)
}

// ---------------------------------------------------------------------------
// Calls that decide admission: an error within the deadline (the caller
// refuses on it)
// ---------------------------------------------------------------------------

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_run_counter_read_is_an_error_within_the_deadline(pool: PgPool) {
    let r = paused!(&pool, |s| s.usage_state.run_usage("t-sd", "run-1").await);
    assert!(r.is_err(), "{r:?}");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_conversation_counter_seed_is_an_error_within_the_deadline(pool: PgPool) {
    let r = paused!(&pool, |s| s
        .usage_state
        .seed_key_if_absent("brutor:sess:t-sd:c1:tokens", 10, 60)
        .await);
    assert!(r.is_err(), "{r:?}");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_counter_read_is_an_error_within_the_deadline(pool: PgPool) {
    let r = paused!(&pool, |s| s
        .usage_state
        .counter_value("brutor:sess:t-sd:c1:tokens")
        .await);
    assert!(r.is_err(), "{r:?}");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn taking_a_rate_credit_is_an_error_within_the_deadline(pool: PgPool) {
    let r = paused!(&pool, |s| s
        .usage_state
        .take_rate_credit("brutor:rate-credit:g1:c1")
        .await);
    assert!(r.is_err(), "{r:?}");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn keeping_a_rate_credit_is_an_error_within_the_deadline(pool: PgPool) {
    let r = paused!(&pool, |s| s
        .usage_state
        .set_rate_credit("brutor:rate-credit:g1:c1", 60)
        .await);
    assert!(r.is_err(), "{r:?}");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn counting_tool_calls_is_an_error_within_the_deadline(pool: PgPool) {
    let r = paused!(&pool, |s| s.usage_state.tool_calls_add("g-sd", 2).await);
    assert!(r.is_err(), "{r:?}");
    let r = paused!(&pool, |s| s.usage_state.tool_calls_get("g-sd").await);
    assert!(r.is_err(), "{r:?}");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_quota_read_is_unknown_within_the_deadline(pool: PgPool) {
    let r = paused!(&pool, |s| s
        .usage_state
        .try_read_usage("tok:grp:g-sd", QuotaWindow::Day)
        .await);
    assert_eq!(r, None, "unknown, never read as 0");
}

// ---------------------------------------------------------------------------
// Best-effort run-state and counter writes: they give up within the
// deadline
// ---------------------------------------------------------------------------

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_runs_clock_read_is_absent_within_the_deadline(pool: PgPool) {
    let r = paused!(&pool, |s| s
        .usage_state
        .run_started_ms("t-sd", "run-1")
        .await);
    assert_eq!(r, None);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn recording_a_runs_pause_gives_up_within_the_deadline(pool: PgPool) {
    paused!(&pool, |s| s
        .usage_state
        .run_record_paused("t-sd", "run-1", 1_000, 60)
        .await);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn keeping_a_run_alive_gives_up_within_the_deadline(pool: PgPool) {
    paused!(&pool, |s| s
        .usage_state
        .run_keep_alive("t-sd", "run-1", 600)
        .await);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn deleting_a_counter_gives_up_within_the_deadline(pool: PgPool) {
    paused!(&pool, |s| s
        .usage_state
        .delete_key("brutor:sess:t-sd:c1:tokens")
        .await);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn quota_counter_writes_give_up_within_the_deadline(pool: PgPool) {
    paused!(&pool, |s| s
        .usage_state
        .set_usage("tok:grp:g-sd", QuotaWindow::Day, 5)
        .await);
    let seeded = paused!(&pool, |s| s
        .usage_state
        .seed_usage_if_absent("tok:grp:g-sd", QuotaWindow::Day, 5)
        .await);
    assert!(!seeded);
    let raised = paused!(&pool, |s| s
        .usage_state
        .raise_usage_to("tok:grp:g-sd", QuotaWindow::Day, 5)
        .await);
    assert!(!raised);
    let claimed = paused!(&pool, |s| s.usage_state.try_claim_shadow_baseline().await);
    assert!(!claimed, "a baseline no store confirmed is not claimed");
}

// ---------------------------------------------------------------------------
// Session and bridge state: a miss within the deadline
// ---------------------------------------------------------------------------

/// The session store keeps a tighter budget of its own (attribution on the
/// hot path): its read is a miss within that, which is no proof the store is
/// gone, so it records nothing.
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_mcp_session_read_is_a_miss_within_the_deadline(pool: PgPool) {
    let key = session_key("sess-1");
    let (relay, s) = replica(&pool).await;
    relay.freeze();
    let started = Instant::now();
    let r = tokio::time::timeout(HUNG, s.mcp_sessions.resolve(&key))
        .await
        .expect("the session read waited for a paused Redis");
    assert!(r.is_none());
    assert!(started.elapsed() < bound(), "{:?}", started.elapsed());
    assert_eq!(
        s.mcp_sessions.unavailable_count(),
        1,
        "counted as unavailable"
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_oauth_bridge_read_is_an_error_within_the_deadline(pool: PgPool) {
    let r = paused!(&pool, |s| {
        let mut conn = s.redis.clone().expect("redis");
        brutor_gateway_core::services::cimd::redis_take_json::<serde_json::Value>(
            &mut conn,
            "brutor:cimd:code:sd",
        )
        .await
    });
    assert!(r.is_err(), "{r:?}");
}

// ---------------------------------------------------------------------------
// Known unreachable: no call waits; the probe finds the store again
// ---------------------------------------------------------------------------

#[sqlx::test(migrations = "./tests/migrations")]
async fn once_the_store_is_known_unreachable_every_call_is_answered_at_once(pool: PgPool) {
    let (relay, s) = replica(&pool).await;
    relay.freeze();
    // The first call meets the paused store and records it.
    assert!(s.usage_state.run_usage("t-sd", "run-2").await.is_err());
    assert_eq!(s.usage_state.limits_status().store, "unreachable");

    let us = &s.usage_state;
    let mut timed: Vec<(&str, Duration)> = Vec::new();
    macro_rules! at_once {
        ($label:expr, $call:expr) => {{
            let t = Instant::now();
            let r = $call;
            timed.push(($label, t.elapsed()));
            r
        }};
    }
    assert!(at_once!("run_usage", us.run_usage("t-sd", "run-2").await).is_err());
    assert!(
        at_once!(
            "seed_key_if_absent",
            us.seed_key_if_absent("brutor:sess:x", 1, 60).await
        )
        .is_err()
    );
    assert!(at_once!("counter_value", us.counter_value("brutor:sess:x").await).is_err());
    assert!(at_once!("take_rate_credit", us.take_rate_credit("brutor:rc:x").await).is_err());
    assert!(
        at_once!(
            "set_rate_credit",
            us.set_rate_credit("brutor:rc:x", 60).await
        )
        .is_err()
    );
    assert!(at_once!("tool_calls_add", us.tool_calls_add("g", 1).await).is_err());
    assert!(at_once!("tool_calls_get", us.tool_calls_get("g").await).is_err());
    assert_eq!(
        at_once!(
            "try_read_usage",
            us.try_read_usage("tok:grp:g", QuotaWindow::Day).await
        ),
        None
    );
    assert_eq!(
        at_once!("run_started_ms", us.run_started_ms("t-sd", "run-2").await),
        None
    );
    at_once!(
        "run_record_paused",
        us.run_record_paused("t-sd", "run-2", 5, 60).await
    );
    at_once!(
        "run_keep_alive",
        us.run_keep_alive("t-sd", "run-2", 60).await
    );
    at_once!("delete_key", us.delete_key("brutor:sess:x").await);
    at_once!(
        "set_usage",
        us.set_usage("tok:grp:g", QuotaWindow::Day, 1).await
    );
    assert!(!at_once!(
        "seed_usage_if_absent",
        us.seed_usage_if_absent("tok:grp:g", QuotaWindow::Day, 1)
            .await
    ));
    assert!(!at_once!(
        "raise_usage_to",
        us.raise_usage_to("tok:grp:g", QuotaWindow::Day, 1).await
    ));
    assert!(
        at_once!(
            "mcp_sessions.resolve",
            s.mcp_sessions.resolve(&session_key("sess-2")).await
        )
        .is_none()
    );
    let slow: Vec<_> = timed.iter().filter(|(_, d)| *d >= AT_ONCE).collect();
    assert!(
        slow.is_empty(),
        "these asked a store known to be unreachable: {slow:?}"
    );

    // Redis answers again. Until the watch's probe has seen it, calls are
    // still answered without asking; after, they reach the shared store.
    relay.thaw();
    assert!(us.run_usage("t-sd", "run-2").await.is_err());
    assert!(
        us.watch_store(&pool).await,
        "the probe asks the store itself"
    );
    assert_eq!(us.limits_status().store, "reachable");
    assert!(us.run_usage("t-sd", "run-2").await.is_ok());
    assert_eq!(
        us.seed_key_if_absent("brutor:sess:sd-back", 3, 60)
            .await
            .ok(),
        Some(true)
    );
    assert_eq!(us.counter_value("brutor:sess:sd-back").await.ok(), Some(3));
}
