// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The verified-token cache, evicted by the change notifications of agent
//! identities and identity providers.
//!
//! The control plane publishes `agent_identity` (with the agent's id) and
//! `idp_server` (with the provider's id) when either changes. No handler
//! answered them: the fallback flushed every cache of the tenant, so one
//! agent's edit re-verified every token of the tenant, and staleness was
//! otherwise bounded by the cache's 60 s. Now each has its handler, which
//! evicts exactly the entries of that agent or of that provider; a disabled,
//! revoked or expired agent stops authenticating on every replica as soon as
//! the notification reaches it.
//!
//! The notifications go through a REAL Redis, as the control plane sends
//! them, to listeners of the gateway states. The cache is one per process
//! (as each replica is one process); the two-instance cases run two
//! gateway states, each with its own listener, and also show that either
//! listener alone evicts.

use std::time::{Duration, Instant};

use axum::http::HeaderMap;
use brutor_gateway_core::services::SharedState;
use brutor_gateway_core::services::auth::{AuthError, authenticate_request};
use brutor_gateway_core::services::cache::{CacheInvalidator, INVALIDATION_CHANNEL};
use brutor_gateway_core::services::verified_token_cache;
use brutor_gateway_core::services::workload_identity::Purpose;
use sqlx::PgPool;
use tokio_util::sync::CancellationToken;

use super::workload_identity::{mint_token, mock_jwks, seed_agent_with_idp, seed_idp};
use crate::common;

const ISSUER_1: &str = "https://idp-1.tce.example/";
const ISSUER_2: &str = "https://idp-2.tce.example/";

fn redis_url() -> String {
    common::test_redis_url()
}

/// A tenant of the test's own: notifications cross every process listening
/// on the shared Redis.
fn tenant() -> String {
    format!("tenant-tce-{}", ulid::Ulid::new()).to_lowercase()
}

async fn authenticate(state: &SharedState, tenant: &str, token: &str) -> Result<(), AuthError> {
    let mut headers = HeaderMap::new();
    headers.insert("authorization", format!("Bearer {token}").parse().unwrap());
    authenticate_request(
        &headers,
        tenant,
        &state.db,
        &state.credential_verifiers,
        &crate::common::caller(None),
        true,
    )
    .await
    .map(|_| ())
}

/// Agents `agent-a` (`sub-a`) and `agent-b` (`sub-b`) of provider `idp-1`,
/// and `agent-c` (`sub-c`) of provider `idp-2`, each in the tenant's group.
async fn world(pool: &PgPool, tenant: &str, jwks_uri: &str) {
    let rg = format!("rg-{tenant}");
    common::seed_tenant(pool, tenant).await;
    common::seed_resource_group(pool, &rg, tenant).await;
    seed_idp(pool, &format!("idp-1-{tenant}"), tenant, ISSUER_1, jwks_uri).await;
    seed_idp(pool, &format!("idp-2-{tenant}"), tenant, ISSUER_2, jwks_uri).await;
    for (agent, idp, sub) in [
        ("agent-a", 1, "sub-a"),
        ("agent-b", 1, "sub-b"),
        ("agent-c", 2, "sub-c"),
    ] {
        let id = format!("{agent}-{tenant}");
        seed_agent_with_idp(pool, &id, tenant, &format!("idp-{idp}-{tenant}"), sub).await;
        sqlx::query(
            "INSERT INTO resource_group_agent_members (tenant_id, agent_id, group_id, joined_at) \
             VALUES ($1, $2, $3, clock_timestamp())",
        )
        .bind(tenant)
        .bind(&id)
        .bind(&rg)
        .execute(pool)
        .await
        .expect("membership");
    }
}

fn exp() -> usize {
    (common::db_now().unix_seconds() + 600) as usize
}

/// Start `state`'s invalidation listener, as the gateway's task does.
fn listen(state: &SharedState, shutdown: &CancellationToken) {
    CacheInvalidator {
        model_cache: state.model_cache.clone(),
        group_cache: state.group_cache.clone(),
        mcp_cache: state.mcp_cache.clone(),
        skill_cache: state.skill_cache.clone(),
        provider_cache: state.provider_cache.clone(),
        guardrails_cache: state.guardrails_cache.clone(),
        argument_policy_cache: state.argument_policy_cache.clone(),
        agent_card_cache: state.agent_card_cache.clone(),
        state: Some(state.clone()),
        redis: None,
        handlers: state.invalidation.clone(),
    }
    .spawn(redis_url(), None, shutdown.clone());
}

/// Start `state`'s listener and wait until it is subscribed: its first
/// subscribe drops every cached token (a notification may have been missed),
/// so a probe token cached before it is gone once it is up.
async fn listening(state: &SharedState, shutdown: &CancellationToken, tenant: &str) {
    let probe = mint_token(ISSUER_2, "sub-c", "kid-tce", exp());
    authenticate(state, tenant, &probe)
        .await
        .expect("the probe verifies");
    assert!(cached(tenant, &probe));
    listen(state, shutdown);
    let deadline = Instant::now() + Duration::from_secs(20);
    while cached(tenant, &probe) {
        assert!(Instant::now() < deadline, "listener never subscribed");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

/// Publish what the control plane publishes for a change.
async fn publish(resource_type: &str, tenant: &str, id: &str) {
    let client = redis::Client::open(redis_url().as_str()).unwrap();
    let mut c = client.get_multiplexed_async_connection().await.unwrap();
    let payload = serde_json::json!({
        "type": resource_type, "action": "update", "tenant_id": tenant, "id": id,
    })
    .to_string();
    let _: i64 = redis::cmd("PUBLISH")
        .arg(INVALIDATION_CHANNEL)
        .arg(payload)
        .query_async(&mut c)
        .await
        .unwrap();
}

/// Wait until `cond` holds, at most 5 s.
async fn eventually(what: &str, mut cond: impl AsyncFnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !cond().await {
        assert!(Instant::now() < deadline, "{what}");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

fn cached(tenant: &str, token: &str) -> bool {
    verified_token_cache::get(tenant, token, Purpose::Governed).is_some()
}

/// An agent's notification evicts that agent's tokens and no other's.
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_agent_identity_notification_evicts_that_agent_only(pool: PgPool) {
    let t = tenant();
    let jwks = mock_jwks("kid-tce").await;
    world(&pool, &t, &format!("{}/jwks", jwks.uri())).await;
    let state = common::build_test_state(pool.clone());
    let shutdown = CancellationToken::new();
    listening(&state, &shutdown, &t).await;

    let a = mint_token(ISSUER_1, "sub-a", "kid-tce", exp());
    let b = mint_token(ISSUER_1, "sub-b", "kid-tce", exp());
    authenticate(&state, &t, &a).await.expect("a verifies");
    authenticate(&state, &t, &b).await.expect("b verifies");
    assert!(cached(&t, &a) && cached(&t, &b));

    publish("agent_identity", &t, &format!("agent-a-{t}")).await;
    eventually("agent-a's token is evicted", async || !cached(&t, &a)).await;
    // Give a tenant-wide flush every chance to show itself.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        cached(&t, &b),
        "agent-b's token stays: the notification named agent-a"
    );
    shutdown.cancel();
}

/// A provider's notification evicts the tokens it vouched for and no others,
/// and its next token is verified against the provider as it is now.
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_idp_server_notification_evicts_its_tokens_only(pool: PgPool) {
    let t = tenant();
    let jwks = mock_jwks("kid-tce").await;
    world(&pool, &t, &format!("{}/jwks", jwks.uri())).await;
    let state = common::build_test_state(pool.clone());
    let shutdown = CancellationToken::new();
    listening(&state, &shutdown, &t).await;

    let a = mint_token(ISSUER_1, "sub-a", "kid-tce", exp());
    let b = mint_token(ISSUER_1, "sub-b", "kid-tce", exp());
    let c = mint_token(ISSUER_2, "sub-c", "kid-tce", exp());
    for token in [&a, &b, &c] {
        authenticate(&state, &t, token).await.expect("verifies");
    }

    sqlx::query("UPDATE idp_servers SET enabled = false WHERE id = $1")
        .bind(format!("idp-1-{t}"))
        .execute(&pool)
        .await
        .unwrap();
    publish("idp_server", &t, &format!("idp-1-{t}")).await;
    eventually("idp-1's tokens are evicted", async || {
        !cached(&t, &a) && !cached(&t, &b)
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(cached(&t, &c), "idp-2's token stays");
    assert!(matches!(
        authenticate(&state, &t, &a).await,
        Err(AuthError::InvalidJwt(_))
    ));
    authenticate(&state, &t, &c)
        .await
        .expect("idp-2 still vouches");
    shutdown.cancel();
}

/// A fallen agent (disabled, revoked or expired) stops authenticating on
/// both of two gateway instances sharing Redis once the notification
/// arrives, well inside the cache's own lifetime.
async fn a_fallen_agent_stops_on_every_instance(pool: PgPool, fall: &str, listeners: [bool; 2]) {
    let t = tenant();
    let jwks = mock_jwks("kid-tce").await;
    world(&pool, &t, &format!("{}/jwks", jwks.uri())).await;
    let one = common::build_test_state(pool.clone());
    let two = common::build_test_state(pool.clone());
    let shutdown = CancellationToken::new();
    for (state, on) in [&one, &two].into_iter().zip(listeners) {
        if on {
            listening(state, &shutdown, &t).await;
        }
    }

    let a = mint_token(ISSUER_1, "sub-a", "kid-tce", exp());
    authenticate(&one, &t, &a).await.expect("verifies on one");
    authenticate(&two, &t, &a).await.expect("verifies on two");

    let agent = format!("agent-a-{t}");
    // The test's own SQL text.
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "UPDATE agent_identities SET {fall} WHERE id = $1"
    )))
    .bind(&agent)
    .execute(&pool)
    .await
    .unwrap();
    // Before the notification the cached token still authenticates: it is
    // the notification that ends it.
    authenticate(&one, &t, &a)
        .await
        .expect("a hit until notified");

    let sent = Instant::now();
    publish("agent_identity", &t, &agent).await;
    for (name, state) in [("one", &one), ("two", &two)] {
        eventually(
            &format!("instance {name} refuses the fallen agent"),
            async || {
                matches!(
                    authenticate(state, &t, &a).await,
                    Err(AuthError::InvalidJwt(_))
                )
            },
        )
        .await;
    }
    assert!(
        sent.elapsed() < Duration::from_secs(verified_token_cache::MAX_TTL_S as u64),
        "refused at the notification, not at the cache's expiry"
    );
    shutdown.cancel();
}

macro_rules! fallen {
    ($($name:ident => $fall:expr, $listeners:expr),* $(,)?) => {$(
        #[sqlx::test(migrations = "./tests/migrations")]
        async fn $name(pool: PgPool) {
            a_fallen_agent_stops_on_every_instance(pool, $fall, $listeners).await;
        }
    )*};
}

fallen! {
    a_disabled_agent_stops_on_both_instances => "enabled = false", [true, true],
    a_revoked_agent_stops_on_both_instances =>
        "revoked_at = now(), status = 'suspended', enabled = false", [true, true],
    an_expired_agent_stops_on_both_instances => "expires_at = now() - interval '1 second'", [true, true],
    the_first_instances_listener_alone_evicts => "enabled = false", [true, false],
    the_second_instances_listener_alone_evicts => "enabled = false", [false, true],
}
