// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The gateway is ready only on a Redis that never evicts the limits.
//!
//! Every usage limit is a Redis counter; an evicted counter starts again
//! from zero. The gateway read `maxmemory-policy` once at start and only
//! warned, and a server that refused `CONFIG` (a managed service) was not
//! even warned of. Now `/ready` answers 503 unless the policy is
//! `noeviction` (read from the server, or, where the server will not say,
//! stated by the operator in `BRUTOR_REDIS_MAXMEMORY_POLICY=noeviction`); `/health`
//! reports the policy and why; and a change at runtime flips readiness and
//! raises a system alert.
//!
//! The evicting and the managed servers are a small RESP server of the
//! test's own (the shared test Redis is not reconfigured); the noeviction
//! case is the real test Redis.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::Value;
use sqlx::PgPool;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tower::ServiceExt;

use brutor_gateway_core::services::SharedState;
use brutor_gateway_core::services::redis_policy::Source;

use crate::common;

/// What the fake server answers to `CONFIG GET maxmemory-policy`.
#[derive(Clone, Debug)]
enum Answer {
    Policy(&'static str),
    /// What a managed service answers: CONFIG is not this user's.
    NoPerm,
    /// A server with CONFIG renamed away.
    Unknown,
}

/// What the fake server answers to `INFO memory`.
#[derive(Clone, Debug)]
enum Info {
    /// The command is refused (renamed away, or not this user's).
    Refused,
    /// The memory section, as the server writes it.
    Text(String),
}

/// An `INFO memory` section with these values.
fn info_memory(policy: &str, used: u64, max: u64) -> Info {
    Info::Text(format!(
        "# Memory\r\nused_memory:{used}\r\nused_memory_human:1M\r\nmaxmemory:{max}\r\n\
         maxmemory_human:0B\r\nmaxmemory_policy:{policy}\r\nmem_allocator:jemalloc\r\n"
    ))
}

/// A RESP server: `CONFIG GET maxmemory-policy` answers as `answer` says,
/// `INFO` is refused, every other command `+OK`.
async fn fake_redis(answer: Arc<Mutex<Answer>>) -> String {
    fake_redis_with_info(answer, Arc::new(Mutex::new(Info::Refused))).await
}

/// A RESP server: `CONFIG GET maxmemory-policy` answers as `answer` says,
/// `INFO` as `info` says, every other command `+OK`.
async fn fake_redis_with_info(answer: Arc<Mutex<Answer>>, info: Arc<Mutex<Info>>) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let answer = answer.clone();
            let info = info.clone();
            tokio::spawn(async move {
                let (read, mut write) = stream.into_split();
                let mut read = BufReader::new(read);
                loop {
                    // `*<n>\r\n` then n times `$<len>\r\n<bytes>\r\n`.
                    let mut line = String::new();
                    if read.read_line(&mut line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    let Some(n) = line
                        .trim()
                        .strip_prefix('*')
                        .and_then(|n| n.parse::<usize>().ok())
                    else {
                        return;
                    };
                    let mut args = Vec::new();
                    for _ in 0..n {
                        let mut len = String::new();
                        read.read_line(&mut len).await.unwrap();
                        let len: usize = len.trim().trim_start_matches('$').parse().unwrap();
                        let mut buf = vec![0u8; len + 2];
                        read.read_exact(&mut buf).await.unwrap();
                        args.push(String::from_utf8_lossy(&buf[..len]).to_uppercase());
                    }
                    let reply = if args.first().map(String::as_str) == Some("CONFIG") {
                        match answer.lock().unwrap().clone() {
                            Answer::Policy(p) => {
                                format!("*2\r\n$16\r\nmaxmemory-policy\r\n${}\r\n{p}\r\n", p.len())
                            }
                            Answer::NoPerm => "-NOPERM this user has no permissions to run the \
                                               'config|get' command\r\n"
                                .to_string(),
                            Answer::Unknown => "-ERR unknown command 'CONFIG'\r\n".to_string(),
                        }
                    } else if args.first().map(String::as_str) == Some("INFO") {
                        match info.lock().unwrap().clone() {
                            Info::Refused => "-ERR unknown command 'INFO'\r\n".to_string(),
                            Info::Text(t) => format!("${}\r\n{t}\r\n", t.len()),
                        }
                    } else if args.first().map(String::as_str) == Some("PING") {
                        "+PONG\r\n".to_string()
                    } else {
                        "+OK\r\n".to_string()
                    };
                    if write.write_all(reply.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    format!("redis://127.0.0.1:{port}/0")
}

async fn manager(url: &str) -> redis::aio::ConnectionManager {
    let client = redis::Client::open(url).unwrap();
    redis::aio::ConnectionManager::new(client).await.unwrap()
}

/// What `/health` answers the platform: the detail.
async fn health_detail_of(state: &SharedState) -> (StatusCode, Value) {
    let app = brutor_gateway_core::app::router(state.clone()).expect("router");
    common::health_detail(state, &app, "/health").await
}

async fn get(state: &SharedState, path: &str) -> (StatusCode, Value) {
    let app = brutor_gateway_core::app::router(state.clone()).expect("router");
    let resp = app
        .oneshot(Request::get(path).body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// A gateway state, with or without the operator's statement.
fn state(pool: &PgPool, asserted: bool) -> SharedState {
    let state = common::build_test_state(pool.clone());
    state
        .redis_policy
        .set_stated_for_tests(asserted.then_some("noeviction"));
    state
}

async fn alerts(pool: &PgPool) -> Vec<(String, String)> {
    tokio::time::sleep(Duration::from_millis(300)).await;
    sqlx::query_as(
        "SELECT title, severity FROM system_alerts \
          WHERE category = 'downstream_cache' AND error_code = 'redis_state_unreliable' \
            AND status = 'active'",
    )
    .fetch_all(pool)
    .await
    .unwrap()
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_noeviction_redis_is_ready(pool: PgPool) {
    let url = common::test_redis_url();
    let state = state(&pool, false);
    state
        .redis_policy
        .check(&mut manager(&url).await, &pool)
        .await;
    let (status, body) = get(&state, "/ready").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (_, health) = health_detail_of(&state).await;
    let redis = &health["components"]["redis_eviction_policy"];
    assert_eq!(redis["ready"], true, "{health}");
    assert_eq!(redis["policy"], "noeviction");
    assert_eq!(redis["source"], "observed");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_evicting_redis_is_not_ready_and_says_why(pool: PgPool) {
    let answer = Arc::new(Mutex::new(Answer::Policy("allkeys-lru")));
    let url = fake_redis(answer).await;
    // Even with the operator's statement: the server's own answer wins.
    for asserted in [false, true] {
        let state = state(&pool, asserted);
        state
            .redis_policy
            .check(&mut manager(&url).await, &pool)
            .await;
        let (status, body) = get(&state, "/ready").await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        assert!(
            body["reason"].as_str().unwrap().contains("allkeys-lru"),
            "{body}"
        );
        let (_, health) = health_detail_of(&state).await;
        assert_eq!(health["status"], "degraded", "{health}");
        let redis = &health["components"]["redis_eviction_policy"];
        assert_eq!(redis["ready"], false);
        assert_eq!(redis["policy"], "allkeys-lru");
        assert!(redis["reason"].as_str().unwrap().contains("noeviction"));
    }
    let raised = alerts(&pool).await;
    assert_eq!(raised.len(), 1, "one alert, deduplicated: {raised:?}");
    assert_eq!(raised[0].1, "critical");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_managed_redis_needs_the_operators_statement(pool: PgPool) {
    for refusal in [Answer::NoPerm, Answer::Unknown] {
        let url = fake_redis(Arc::new(Mutex::new(refusal.clone()))).await;

        let unstated = state(&pool, false);
        unstated
            .redis_policy
            .check(&mut manager(&url).await, &pool)
            .await;
        let (status, body) = get(&unstated, "/ready").await;
        assert_eq!(
            status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{refusal:?}: {body}"
        );
        assert!(
            body["reason"]
                .as_str()
                .unwrap()
                .contains("BRUTOR_REDIS_MAXMEMORY_POLICY=noeviction"),
            "{refusal:?}: the refusal names the statement to make: {body}"
        );

        let stated = state(&pool, true);
        stated
            .redis_policy
            .check(&mut manager(&url).await, &pool)
            .await;
        assert_eq!(stated.redis_policy.status().source, Some(Source::Asserted));
        let (status, body) = get(&stated, "/ready").await;
        assert_eq!(status, StatusCode::OK, "{refusal:?}: {body}");
        let (_, health) = health_detail_of(&stated).await;
        assert_eq!(
            health["components"]["redis_eviction_policy"]["source"],
            "asserted"
        );
    }
}

/// The watch reads the policy again and again: a change at runtime flips
/// readiness (and raises an alert), and putting it right flips it back.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_runtime_change_flips_readiness(pool: PgPool) {
    let answer = Arc::new(Mutex::new(Answer::Policy("noeviction")));
    let url = fake_redis(answer.clone()).await;
    let state = state(&pool, false);
    let shutdown = tokio_util::sync::CancellationToken::new();
    state.redis_policy.clone().spawn_watch_every(
        manager(&url).await,
        pool.clone(),
        shutdown.clone(),
        Duration::from_millis(50),
    );
    let until = |want: StatusCode| {
        let state = state.clone();
        async move {
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                let (status, _) = get(&state, "/ready").await;
                if status == want {
                    return;
                }
                assert!(Instant::now() < deadline, "/ready never answered {want}");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
    };
    until(StatusCode::OK).await;
    assert!(alerts(&pool).await.is_empty());
    *answer.lock().unwrap() = Answer::Policy("volatile-ttl");
    until(StatusCode::SERVICE_UNAVAILABLE).await;
    let raised = alerts(&pool).await;
    assert_eq!(raised.len(), 1, "{raised:?}");
    assert!(raised[0].0.contains("volatile-ttl"), "{raised:?}");
    *answer.lock().unwrap() = Answer::Policy("noeviction");
    until(StatusCode::OK).await;
    shutdown.cancel();
}

/// Before the policy has been read the gateway is not ready.
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_unread_policy_is_not_ready(pool: PgPool) {
    let state = state(&pool, true);
    let (status, body) = get(&state, "/ready").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
}

/// A managed Redis that forbids `CONFIG` still answers `INFO memory`: the
/// policy is read from there, and no statement from the operator is needed.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_server_that_forbids_config_is_read_through_info(pool: PgPool) {
    let url = fake_redis_with_info(
        Arc::new(Mutex::new(Answer::NoPerm)),
        Arc::new(Mutex::new(info_memory("noeviction", 1_000_000, 0))),
    )
    .await;
    let unstated = state(&pool, false);
    unstated
        .redis_policy
        .check(&mut manager(&url).await, &pool)
        .await;
    let (status, body) = get(&unstated, "/ready").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (_, health) = health_detail_of(&unstated).await;
    let redis = &health["components"]["redis_eviction_policy"];
    assert_eq!(redis["source"], "observed", "{health}");
    assert_eq!(redis["run_state_reliable"], true, "{health}");
    assert_eq!(redis["memory"]["used_bytes"], 1_000_000, "{health}");
    assert_eq!(redis["memory"]["max_bytes"], 0, "{health}");
    assert!(redis["memory"]["used_percent"].is_null(), "{health}");

    // The same server reporting an evicting policy through INFO is not
    // ready, statement or not.
    let url = fake_redis_with_info(
        Arc::new(Mutex::new(Answer::NoPerm)),
        Arc::new(Mutex::new(info_memory("volatile-lru", 1_000_000, 0))),
    )
    .await;
    let stated = state(&pool, true);
    stated
        .redis_policy
        .check(&mut manager(&url).await, &pool)
        .await;
    let (status, body) = get(&stated, "/ready").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert!(body["reason"].as_str().unwrap().contains("volatile-lru"));
}

/// At 90 % of `maxmemory` the gateway stays ready (a full `noeviction`
/// Redis refuses writes, and the calls it cannot count are refused), but it
/// reports the state as not reliable, raises the alert and logs; when the
/// memory is freed the alert is resolved.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_nearly_full_redis_is_reported_and_stays_ready(pool: PgPool) {
    let info = Arc::new(Mutex::new(info_memory("noeviction", 950, 1000)));
    let url = fake_redis_with_info(Arc::new(Mutex::new(Answer::Unknown)), info.clone()).await;
    let state = state(&pool, false);
    let mut conn = manager(&url).await;
    state.redis_policy.check(&mut conn, &pool).await;
    let (status, body) = get(&state, "/ready").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (_, health) = health_detail_of(&state).await;
    let redis = &health["components"]["redis_eviction_policy"];
    assert_eq!(redis["ready"], true, "{health}");
    assert_eq!(redis["run_state_reliable"], false, "{health}");
    assert_eq!(redis["memory"]["used_percent"], 95, "{health}");
    assert!(
        redis["warning"].as_str().unwrap().contains("95 %"),
        "{health}"
    );
    let raised = alerts(&pool).await;
    assert_eq!(raised.len(), 1, "{raised:?}");
    assert!(raised[0].0.contains("95 %"), "{raised:?}");

    // Checked again while it lasts: still one alert.
    state.redis_policy.check(&mut conn, &pool).await;
    assert_eq!(alerts(&pool).await.len(), 1);

    *info.lock().unwrap() = info_memory("noeviction", 100, 1000);
    state.redis_policy.check(&mut conn, &pool).await;
    let (_, health) = health_detail_of(&state).await;
    assert_eq!(
        health["components"]["redis_eviction_policy"]["run_state_reliable"],
        true
    );
    assert!(
        alerts(&pool).await.is_empty(),
        "the alert is resolved when the memory is freed"
    );
}

/// The real thing, on a Valkey of the test's own (`TEST_REDIS_SCRATCH_URL`,
/// a server no other test uses: this test reconfigures it). One test, so the
/// steps never race each other.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_real_server_is_judged_by_what_it_reports(pool: PgPool) {
    let Ok(url) = std::env::var("TEST_REDIS_SCRATCH_URL") else {
        eprintln!(
            "SKIPPED: a_real_server_is_judged_by_what_it_reports needs a Valkey of its own \
             in TEST_REDIS_SCRATCH_URL"
        );
        return;
    };
    let mut admin = manager(&url).await;
    let configurer = admin.clone();
    let config = |k: &'static str, v: String| {
        let mut admin = configurer.clone();
        async move {
            let _: () = redis::cmd("CONFIG")
                .arg("SET")
                .arg(k)
                .arg(v)
                .query_async(&mut admin)
                .await
                .unwrap();
        }
    };
    config("maxmemory-policy", "noeviction".into()).await;
    config("maxmemory", "0".into()).await;

    // 1. A user that may not run CONFIG: read through INFO.
    let _: () = redis::cmd("ACL")
        .arg("SETUSER")
        .arg("brutor-managed")
        .arg("on")
        .arg(">throwaway-managed")
        .arg("~*")
        .arg("+@all")
        .arg("-config")
        .query_async(&mut admin)
        .await
        .unwrap();
    let managed_url = url.replacen("redis://", "redis://brutor-managed:throwaway-managed@", 1);
    let mut managed = manager(&managed_url).await;
    let state = state(&pool, false);
    state.redis_policy.check(&mut managed, &pool).await;
    let s = state.redis_policy.status();
    assert!(s.ready && s.run_state_reliable, "{s:?}");
    assert_eq!(s.source, Some(Source::Observed));
    assert!(s.memory.as_ref().unwrap().used_bytes > 0, "{s:?}");

    // 2. An evicting policy set at runtime: not ready, alert raised.
    config("maxmemory-policy", "allkeys-lru".into()).await;
    state.redis_policy.check(&mut managed, &pool).await;
    let (status, body) = get(&state, "/ready").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(alerts(&pool).await.len(), 1);
    config("maxmemory-policy", "noeviction".into()).await;
    state.redis_policy.check(&mut managed, &pool).await;
    assert!(state.redis_policy.status().ready);
    assert!(alerts(&pool).await.is_empty());

    // 3. Nearly full: maxmemory just above what is used.
    let used = state.redis_policy.status().memory.unwrap().used_bytes;
    config("maxmemory", (used + used / 20).to_string()).await;
    state.redis_policy.check(&mut managed, &pool).await;
    let s = state.redis_policy.status();
    assert!(s.ready && !s.run_state_reliable, "{s:?}");
    assert!(s.memory.unwrap().used_percent.unwrap() >= 90);

    // 4. Full: a write that needs memory is refused (OOM), nothing evicted.
    config("maxmemory", "1".into()).await;
    let refused: redis::RedisResult<()> = redis::cmd("SET")
        .arg("brutor:redis_policy:probe")
        .arg("x".repeat(4096))
        .query_async(&mut admin)
        .await;
    let err = refused.expect_err("a full noeviction server refuses writes");
    assert!(err.to_string().contains("OOM"), "{err}");

    config("maxmemory", "0".into()).await;
    let _: () = redis::cmd("ACL")
        .arg("DELUSER")
        .arg("brutor-managed")
        .query_async(&mut admin)
        .await
        .unwrap();
    state.redis_policy.check(&mut admin, &pool).await;
    assert!(state.redis_policy.status().run_state_reliable);
}
