// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The claim that makes an authorization-code exchange happen once.
//!
//! Before the facade's token endpoint sends a code to the IdP it claims the
//! exchange in Redis. A claim that cannot be made or read is not "no prior
//! exchange": the exchange is refused with a 503 the client may retry, and
//! the IdP is never called. Two concurrent claims of one exchange admit
//! exactly one of them.

use std::time::Duration;

use axum::http::StatusCode;
use serde_json::json;
use sqlx::PgPool;

use brutor_gateway_core::services::oauth_token_manager::{OAuthError, OAuthTokenManager};

use crate::audit_durable::{FaultProxy, redis_addr};
use crate::common;
use crate::oauth_routes::{
    code_form, idp_answers, put_code, redis, registered_code_state, send, state_with_redis,
    token_req, world_on,
};

/// The suite's Redis through `proxy`, failing within a second when it is
/// down or stalled.
async fn redis_through(proxy: &FaultProxy) -> redis::aio::ConnectionManager {
    let db = common::test_redis_url()
        .rsplit_once('/')
        .and_then(|(_, d)| d.parse::<u32>().ok())
        .unwrap_or(0);
    let url = format!("redis://127.0.0.1:{}/{db}", proxy.addr.port());
    let cfg = redis::aio::ConnectionManagerConfig::new()
        .set_response_timeout(Duration::from_secs(1))
        .set_connection_timeout(Duration::from_secs(1))
        .set_number_of_retries(1);
    redis::aio::ConnectionManager::new_with_config(redis::Client::open(url.as_str()).unwrap(), cfg)
        .await
        .unwrap()
}

/// A connection with no response timeout of its own: the claim must still
/// give up.
async fn redis_through_without_timeout(proxy: &FaultProxy) -> redis::aio::ConnectionManager {
    let db = common::test_redis_url()
        .rsplit_once('/')
        .and_then(|(_, d)| d.parse::<u32>().ok())
        .unwrap_or(0);
    let url = format!("redis://127.0.0.1:{}/{db}", proxy.addr.port());
    redis::aio::ConnectionManager::new(redis::Client::open(url.as_str()).unwrap())
        .await
        .unwrap()
}

fn fresh_key() -> String {
    format!("token_exchange:test-{}", uuid::Uuid::new_v4())
}

fn is_unavailable(r: &Result<Option<serde_json::Value>, OAuthError>) -> bool {
    matches!(r, Err(e) if e.status_code() == StatusCode::SERVICE_UNAVAILABLE)
}

#[tokio::test]
async fn a_claim_with_redis_down_is_refused_not_granted() {
    let proxy = FaultProxy::start(redis_addr()).await;
    let r = redis_through(&proxy).await;
    proxy.down();
    let got = OAuthTokenManager::check_idempotency(
        &mut brutor_gateway_core::services::cache::usage_state::store::StoreConn::standalone(
            r.clone(),
        ),
        &fresh_key(),
    )
    .await;
    assert!(is_unavailable(&got), "{got:?}");
}

#[tokio::test]
async fn a_claim_with_redis_stalled_is_refused_in_bounded_time() {
    let proxy = FaultProxy::start(redis_addr()).await;
    let r = redis_through_without_timeout(&proxy).await;
    proxy.pause();
    let started = std::time::Instant::now();
    let got = tokio::time::timeout(
        Duration::from_secs(10),
        OAuthTokenManager::check_idempotency(
            &mut brutor_gateway_core::services::cache::usage_state::store::StoreConn::standalone(
                r.clone(),
            ),
            &fresh_key(),
        ),
    )
    .await
    .expect("the claim gives up by itself");
    assert!(is_unavailable(&got), "{got:?}");
    assert!(started.elapsed() < Duration::from_secs(5));
    proxy.resume();
}

#[tokio::test]
async fn concurrent_claims_of_one_exchange_admit_exactly_one() {
    let base = redis().await;
    let key = fresh_key();
    let mut tasks = Vec::new();
    for _ in 0..32 {
        let r = base.clone();
        let key = key.clone();
        tasks.push(tokio::spawn(async move {
            OAuthTokenManager::check_idempotency(&mut brutor_gateway_core::services::cache::usage_state::store::StoreConn::standalone(r.clone()), &key).await
        }));
    }
    let (mut admitted, mut conflicts) = (0, 0);
    for t in tasks {
        match t.await.unwrap() {
            Ok(None) => admitted += 1,
            Err(OAuthError::DuplicateExchange) => conflicts += 1,
            other => panic!("unexpected claim result {other:?}"),
        }
    }
    assert_eq!((admitted, conflicts), (1, 31));
    let r = base.clone();
    OAuthTokenManager::cleanup_idempotency(
        &mut brutor_gateway_core::services::cache::usage_state::store::StoreConn::standalone(
            r.clone(),
        ),
        &key,
    )
    .await;
}

#[tokio::test]
async fn an_unreadable_or_unknown_record_is_not_a_fresh_start() {
    let mut r = redis().await;
    for stored in [
        "not json".to_string(),
        json!({"status": "something-else"}).to_string(),
        json!({"status": "completed"}).to_string(),
        json!({}).to_string(),
    ] {
        let key = fresh_key();
        let _: () = redis::cmd("SET")
            .arg(&key)
            .arg(&stored)
            .arg("EX")
            .arg(60)
            .query_async(&mut r)
            .await
            .unwrap();
        let got = OAuthTokenManager::check_idempotency(
            &mut brutor_gateway_core::services::cache::usage_state::store::StoreConn::standalone(
                r.clone(),
            ),
            &key,
        )
        .await;
        assert!(is_unavailable(&got), "{stored}: {got:?}");
        OAuthTokenManager::cleanup_idempotency(
            &mut brutor_gateway_core::services::cache::usage_state::store::StoreConn::standalone(
                r.clone(),
            ),
            &key,
        )
        .await;
    }
}

#[tokio::test]
async fn a_claim_expires_so_a_crashed_exchange_does_not_lock_the_code() {
    let mut r = redis().await;
    let key = fresh_key();
    assert!(
        OAuthTokenManager::check_idempotency(
            &mut brutor_gateway_core::services::cache::usage_state::store::StoreConn::standalone(
                r.clone()
            ),
            &key
        )
        .await
        .unwrap()
        .is_none()
    );
    let ttl: i64 = redis::cmd("TTL")
        .arg(&key)
        .query_async(&mut r)
        .await
        .unwrap();
    assert!((1..=60).contains(&ttl), "ttl {ttl}");
    OAuthTokenManager::cleanup_idempotency(
        &mut brutor_gateway_core::services::cache::usage_state::store::StoreConn::standalone(
            r.clone(),
        ),
        &key,
    )
    .await;
}

/// The token endpoint with Redis down: a coded 503, the IdP never called,
/// the code not spent (it is redeemed once Redis is back).
#[sqlx::test(migrations = "./tests/migrations")]
async fn the_token_endpoint_with_redis_down_refuses_and_never_calls_the_idp(pool: PgPool) {
    let proxy = FaultProxy::start(redis_addr()).await;
    let w = world_on(&pool, state_with_redis(&pool, redis_through(&proxy).await)).await;
    idp_answers(&w.idp).await;
    let code = put_code(&registered_code_state()).await;

    proxy.down();
    let (s, b, h) = send(&w.app, token_req(&code_form(&code))).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{b}");
    assert_eq!(b["error"], "temporarily_unavailable", "{b}");
    assert!(
        b["error_description"]
            .as_str()
            .is_some_and(|d| d.starts_with("exchange_claim_unavailable:")),
        "{b}"
    );
    assert!(h.contains_key("retry-after"), "{h:?}");
    assert_eq!(w.idp.received_requests().await.unwrap().len(), 0);
    assert!(b.get("access_token").is_none());

    proxy.up().await;
    // While the store is known unreachable no command is sent to it: the
    // limits store's watch (every 2 s in a running gateway) is what sees it
    // answer again and ends the outage.
    let mut ok = None;
    for _ in 0..40 {
        w.state.usage_state.watch_store(&pool).await;
        let (s, b, _) = send(&w.app, token_req(&code_form(&code))).await;
        if s != StatusCode::SERVICE_UNAVAILABLE {
            ok = Some((s, b));
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let (s, b) = ok.expect("Redis came back");
    assert_eq!(s, StatusCode::OK, "{b}");
    assert!(b["access_token"].is_string(), "{b}");
}

/// The gateway with no Redis at all refuses the exchange the same way.
#[sqlx::test(migrations = "./tests/migrations")]
async fn the_token_endpoint_without_redis_refuses_with_the_same_code(pool: PgPool) {
    let w = crate::oauth_routes::world_without_redis(&pool).await;
    idp_answers(&w.idp).await;
    let (s, b, _) = send(&w.app, token_req(&code_form("gwc_anything"))).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{b}");
    assert_eq!(b["error"], "temporarily_unavailable", "{b}");
    assert!(
        b["error_description"]
            .as_str()
            .is_some_and(|d| d.starts_with("exchange_claim_unavailable:")),
        "{b}"
    );
    assert_eq!(w.idp.received_requests().await.unwrap().len(), 0);
}
