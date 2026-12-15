// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

// The verified-token cache: hits, invalidation, and what is never cached.

//! A workload token that verified is kept (its SHA-256 and purpose, the
//! principal) for its remaining life or 60 s: a hit verifies no signature and
//! reads no identity provider or agent row, but the acting group is still
//! resolved on every request. A change notification of an agent identity
//! or an identity provider evicts that agent's or that provider's entries
//! (`token_cache_events.rs`); a tenant's flush clears the tenant's. A
//! verification that failed is never kept.

use axum::http::{HeaderMap, StatusCode};
use brutor_gateway_core::services::SharedState;
use brutor_gateway_core::services::auth::{AuthError, authenticate_request};
use brutor_gateway_core::services::cache::ResourceCache;
use brutor_gateway_core::services::verified_token_cache;
use brutor_gateway_core::services::workload_identity::Purpose;
use sqlx::PgPool;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use super::workload_identity::{mint_token, mock_jwks, seed_agent_with_idp, seed_idp};
use crate::common;

const T: &str = "tenant-vtc";
const RG: &str = "rg-vtc";
const SUB: &str = "spiffe://acme/vtc";
const ISSUER: &str = "https://idp.vtc.example/";

async fn authenticate(state: &SharedState, token: &str) -> Result<(), AuthError> {
    let mut headers = HeaderMap::new();
    headers.insert("authorization", format!("Bearer {token}").parse().unwrap());
    authenticate_request(
        &headers,
        T,
        &state.db,
        &state.credential_verifiers,
        &crate::common::caller(None),
        true,
    )
    .await
    .map(|_| ())
}

async fn world(pool: &PgPool, jwks_uri: &str) -> SharedState {
    common::seed_tenant(pool, T).await;
    common::seed_resource_group(pool, RG, T).await;
    seed_idp(pool, "idp-vtc", T, ISSUER, jwks_uri).await;
    seed_agent_with_idp(pool, "agent-vtc", T, "idp-vtc", SUB).await;
    sqlx::query(
        "INSERT INTO resource_group_agent_members (tenant_id, agent_id, group_id, joined_at) \
         VALUES ($1, 'agent-vtc', $2, clock_timestamp())",
    )
    .bind(T)
    .bind(RG)
    .execute(pool)
    .await
    .expect("membership");
    common::build_test_state(pool.clone())
}

fn exp() -> usize {
    (common::db_now().unix_seconds() + 600) as usize
}

/// A hit reads neither the identity provider nor the agent: with both rows
/// gone the cached token still authenticates, until the tenant's change
/// notification clears it.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_hit_skips_verification_until_the_tenant_is_invalidated(pool: PgPool) {
    let jwks = mock_jwks("kid-vtc").await;
    let state = world(&pool, &format!("{}/jwks", jwks.uri())).await;
    let token = mint_token(ISSUER, SUB, "kid-vtc", exp());
    authenticate(&state, &token).await.expect("verified");
    assert!(verified_token_cache::get(T, &token, Purpose::Governed).is_some());
    assert!(
        verified_token_cache::get(T, &token, Purpose::Exchange).is_none(),
        "a governed verification is not an exchange one"
    );

    sqlx::query("UPDATE idp_servers SET enabled = false WHERE id = 'idp-vtc'")
        .execute(&pool)
        .await
        .unwrap();
    authenticate(&state, &token).await.expect("a hit");

    // The control plane publishes `idp_server` (and `agent_identity`) for
    // such a change: each has a handler of its own, which evicts that
    // provider's (that agent's) tokens (`token_cache_events.rs`). A tenant's
    // flush, which a type no handler knows still runs, clears the tenant's
    // tokens too.
    for resource_type in ["idp_server", "agent_identity"] {
        let names: Vec<&str> = state
            .invalidation
            .handlers_for(resource_type)
            .map(|h| h.name)
            .collect();
        assert_eq!(
            names,
            [resource_type],
            "{resource_type} has its own handler"
        );
    }
    state.group_cache.invalidate_tenant(T).await;
    assert!(verified_token_cache::get(T, &token, Purpose::Governed).is_none());
    assert!(matches!(
        authenticate(&state, &token).await,
        Err(AuthError::InvalidJwt(_))
    ));
}

/// An agent identity that reaches its `expires_at` stands no longer, and no
/// change notification says so: a cached token of it is a miss from that
/// moment, not up to the cache's own lifetime later.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_hit_ends_when_the_agent_identity_expires(pool: PgPool) {
    let jwks = mock_jwks("kid-vtc").await;
    let state = world(&pool, &format!("{}/jwks", jwks.uri())).await;
    // The identity expires 45 s from now: inside the cache's own 60 s
    // lifetime, so the entry ends at the expiry, and far enough ahead that
    // the verification lands before it however loaded the machine (2 s
    // ahead, a verification on a loaded machine landed after it and was not
    // cached at all).
    sqlx::query(
        "UPDATE agent_identities SET expires_at = now() + interval '45 seconds' \
          WHERE id = 'agent-vtc'",
    )
    .execute(&pool)
    .await
    .unwrap();
    let token = mint_token(ISSUER, SUB, "kid-vtc", exp());
    authenticate(&state, &token)
        .await
        .expect("verified, the identity stands");
    assert!(verified_token_cache::get(T, &token, Purpose::Governed).is_some());
    // The 45 s pass, on the cache's clock and on the database's (which
    // judges the identity): the entry ends there, before its own lifetime.
    verified_token_cache::advance_clock_for_tests(46);
    sqlx::query(
        "UPDATE agent_identities SET expires_at = now() - interval '1 second' \
          WHERE id = 'agent-vtc'",
    )
    .execute(&pool)
    .await
    .unwrap();
    assert!(verified_token_cache::get(T, &token, Purpose::Governed).is_none());
    assert!(matches!(
        authenticate(&state, &token).await,
        Err(AuthError::InvalidJwt(_))
    ));
}

/// The acting group is resolved on every request, hit or not.
#[sqlx::test(migrations = "./tests/migrations")]
async fn group_resolution_still_runs_on_a_hit(pool: PgPool) {
    let jwks = mock_jwks("kid-vtc").await;
    let state = world(&pool, &format!("{}/jwks", jwks.uri())).await;
    let token = mint_token(ISSUER, SUB, "kid-vtc", exp());
    authenticate(&state, &token).await.expect("verified");
    sqlx::query("DELETE FROM resource_group_agent_members WHERE agent_id = 'agent-vtc'")
        .execute(&pool)
        .await
        .unwrap();
    let refused = authenticate(&state, &token).await.unwrap_err();
    assert!(matches!(refused, AuthError::AgentNotBound), "{refused:?}");
    assert_eq!(refused.status_code(), StatusCode::FORBIDDEN);
}

/// A key-set fetch that failed is not kept: once the identity provider
/// answers, the same token verifies.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_failed_verification_is_never_cached(pool: PgPool) {
    let server = MockServer::start().await;
    let failing = Mock::given(method("GET"))
        .and(path("/jwks"))
        .respond_with(ResponseTemplate::new(503))
        .mount_as_scoped(&server)
        .await;
    let state = world(&pool, &format!("{}/jwks", server.uri())).await;
    let token = mint_token(ISSUER, SUB, "kid-vtc", exp());
    assert!(authenticate(&state, &token).await.is_err());
    assert!(verified_token_cache::get(T, &token, Purpose::Governed).is_none());
    drop(failing);

    let good = mock_jwks("kid-vtc").await;
    sqlx::query("UPDATE idp_servers SET jwks_uri = $1 WHERE id = 'idp-vtc'")
        .bind(format!("{}/jwks", good.uri()))
        .execute(&pool)
        .await
        .unwrap();
    authenticate(&state, &token).await.expect("verified now");
}
