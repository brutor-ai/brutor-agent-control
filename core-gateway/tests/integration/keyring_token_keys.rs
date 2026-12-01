// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

// The tenants' token signing keys on the installation keyring: a private
// key is sealed for its purpose and its own row (tenant and key id), and a
// value moved to another row, or sealed for another purpose, never signs.

use brutor_gateway_core::services::encryption::keyring::{
    self, Keyring, LocalBackend, Purpose, envelope,
};
use sqlx::PgPool;

use brutor_gateway_core::services::AppState;
use brutor_gateway_core::services::token_service::signing_keys::{self, SigningKeyError};

use super::brutor_token_use::TEST_EC_KEYS;
use super::common;

/// `pem` sealed the way the control plane seals a token key: the
/// installation keyring (here its bootstrap version, from the test
/// state's ENCRYPTION_KEY), purpose `token-signing-key`, the row's context.
fn sealed(state: &AppState, tenant: &str, kid: &str, pem: &str) -> String {
    let local =
        LocalBackend::new(state.config.encryption_key.as_bytes()).expect("a 32-byte test key");
    let ring = Keyring::bootstrap(&local).expect("the bootstrap keyring");
    envelope::seal(
        &ring,
        Purpose::TokenSigningKey,
        &signing_keys::private_key_context(tenant, kid),
        pem.as_bytes(),
        keyring::now(),
    )
    .expect("sealed")
}

async fn store(pool: &PgPool, tenant: &str, n: usize, private_key_encrypted: &str) {
    let (_, x, y, kid) = TEST_EC_KEYS[n];
    sqlx::query(
        "INSERT INTO brutor_token_keys \
           (id, tenant_id, kid, algorithm, public_jwk, private_key_encrypted, status) \
         VALUES ($1, $2, $3, 'ES256', $4, $5, 'active')",
    )
    .bind(format!("btk-{tenant}-{n}"))
    .bind(tenant)
    .bind(kid)
    .bind(serde_json::json!({"kty": "EC", "crv": "P-256", "x": x, "y": y, "kid": kid, "alg": "ES256"}))
    .bind(private_key_encrypted)
    .execute(pool)
    .await
    .expect("store a token key");
}

async fn setup(pool: &PgPool) -> AppState {
    signing_keys::clear_cache();
    common::seed_tenant(pool, "t1").await;
    common::seed_tenant(pool, "t2").await;
    common::new_state(pool.clone())
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_key_sealed_for_its_own_row_signs(pool: PgPool) {
    let state = setup(&pool).await;
    let (pem, _, _, kid) = TEST_EC_KEYS[0];
    store(&pool, "t1", 0, &sealed(&state, "t1", kid, pem)).await;
    let key = signing_keys::signing_key(&pool, &state.encryption, "t1")
        .await
        .expect("the sealed key signs");
    assert_eq!(key.kid, kid);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_sealed_key_moved_to_another_tenant_never_signs(pool: PgPool) {
    let state = setup(&pool).await;
    let (pem, _, _, kid) = TEST_EC_KEYS[0];
    // Sealed for t1's row, stored in t2's.
    store(&pool, "t2", 0, &sealed(&state, "t1", kid, pem)).await;
    assert!(matches!(
        signing_keys::signing_key(&pool, &state.encryption, "t2").await,
        Err(SigningKeyError::Unusable(_))
    ));
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_sealed_key_under_another_key_id_never_signs(pool: PgPool) {
    let state = setup(&pool).await;
    let (pem, _, _, _) = TEST_EC_KEYS[1];
    // Key 1's private half, sealed for key 0's id, stored as key 1.
    store(
        &pool,
        "t1",
        1,
        &sealed(&state, "t1", TEST_EC_KEYS[0].3, pem),
    )
    .await;
    assert!(matches!(
        signing_keys::signing_key(&pool, &state.encryption, "t1").await,
        Err(SigningKeyError::Unusable(_))
    ));
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_stored_secret_of_another_purpose_never_signs(pool: PgPool) {
    let state = setup(&pool).await;
    let (pem, _, _, _) = TEST_EC_KEYS[0];
    // Sealed as an ordinary stored secret, not as a token key.
    let at_rest = state
        .encryption
        .encrypt_row(
            brutor_gateway_core::services::encryption::Row::new(
                "brutor_token_keys",
                "private_key_encrypted",
                "tk-0",
                Some("t1"),
            ),
            pem,
        )
        .expect("sealed");
    store(&pool, "t1", 0, &at_rest).await;
    assert!(matches!(
        signing_keys::signing_key(&pool, &state.encryption, "t1").await,
        Err(SigningKeyError::Unusable(_))
    ));
}
