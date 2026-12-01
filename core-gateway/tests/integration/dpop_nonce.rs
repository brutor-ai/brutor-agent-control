// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! DPoP server nonces (RFC 9449 §8 and RFC 9449 §9) on the installation
//! keyring, against a real key table: a nonce issued before a keyring
//! rotation still verifies after it (every decrypting version is tried),
//! one issued after is under the new version; the derived-key cache is
//! emptied when the keyring changes; two replicas sharing the key table
//! verify each other's nonces; a tenant's nonce never verifies for another
//! tenant or the other audience; and a gateway with no nonce key answers
//! `503 dpop_nonce_key_unavailable` with `Retry-After`, never a nonce.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::Value;
use sqlx::PgPool;

use brutor_gateway_core::middleware::tenant::TenantContext;
use brutor_gateway_core::routes::auth_token;
use brutor_gateway_core::routes::request::Caller;
use brutor_gateway_core::services::dpop::PopServices;
use brutor_gateway_core::services::dpop_nonce::{
    self, KeyringNonceKeys, NonceAudience, NonceKey, NonceKeyError, NonceKeys, NonceRefusal,
};
use brutor_gateway_core::services::encryption::keyring;
use brutor_gateway_core::services::encryption::{EncryptionService, maintenance};

use super::common;
use super::keyring_maintenance::{rotated_document, write_table};
use super::token_exchange::{NoSts, exchange_form};

const MASTER: &str = "dpop-nonce-keyring-master-secret-of-32-bytes";
const T: &str = "t-nonce";

fn now() -> i64 {
    super::common::db_now().unix_seconds()
}

fn accepted(keys: &dyn NonceKeys, tenant: &str, audience: NonceAudience, nonce: &str) -> bool {
    dpop_nonce::check(
        keys,
        tenant,
        audience,
        Some(&Value::String(nonce.into())),
        now(),
    )
    .is_ok()
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_nonce_survives_a_keyring_rotation_and_the_cache_follows_the_keyring(pool: PgPool) {
    let encryption = EncryptionService::new(MASTER);
    maintenance::install_configured(&encryption, MASTER, &pool)
        .await
        .unwrap();
    let keys = KeyringNonceKeys::new(encryption.clone());
    let before = dpop_nonce::issue(&keys, T, NonceAudience::Resource, now()).unwrap();
    assert!(accepted(&keys, T, NonceAudience::Resource, &before));
    assert!(keys.cached() > 0);

    // The rotation, as the Control Plane writes it, read while running.
    let (doc, boot, next) = rotated_document(MASTER).await;
    write_table(&pool, &doc).await;
    let mut last = None;
    maintenance::reload_if_changed(&encryption, MASTER, &pool, &mut last)
        .await
        .unwrap();
    assert_eq!(
        encryption
            .keyring()
            .current()
            .encrypting_kid(keyring::now()),
        next
    );
    assert_eq!(keys.cached(), 0, "a new keyring empties the cache");

    // Issued before, under the bootstrap version: still verifies.
    assert!(accepted(&keys, T, NonceAudience::Resource, &before));
    // Issued now: under the new version, and verifies.
    let issuing = keys.issuing(T, NonceAudience::Resource, now()).unwrap();
    assert_eq!(issuing.kid, next);
    assert_ne!(issuing.kid, boot);
    let after = dpop_nonce::issue(&keys, T, NonceAudience::Resource, now()).unwrap();
    assert_ne!(after, before, "another version's key");
    assert!(accepted(&keys, T, NonceAudience::Resource, &after));
    // The verifying keys: the issuing version first.
    let verifying = keys.verifying(T, NonceAudience::Resource, now()).unwrap();
    assert_eq!(verifying[0].kid, next);
    assert!(verifying.iter().any(|k| k.kid == boot));
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn two_replicas_share_the_nonces_and_nothing_crosses_a_tenant_or_audience(pool: PgPool) {
    let a = EncryptionService::new(MASTER);
    let b = EncryptionService::new(MASTER);
    let (doc, _, _) = rotated_document(MASTER).await;
    write_table(&pool, &doc).await;
    for e in [&a, &b] {
        maintenance::install_configured(e, MASTER, &pool)
            .await
            .unwrap();
    }
    let (ka, kb) = (
        KeyringNonceKeys::new(a.clone()),
        KeyringNonceKeys::new(b.clone()),
    );
    for audience in [NonceAudience::Token, NonceAudience::Resource] {
        let from_a = dpop_nonce::issue(&ka, T, audience, now()).unwrap();
        let from_b = dpop_nonce::issue(&kb, T, audience, now()).unwrap();
        assert_eq!(from_a, from_b, "the same key on both replicas");
        assert!(accepted(&kb, T, audience, &from_a));
        assert!(accepted(&ka, T, audience, &from_b));
        assert!(!accepted(&ka, "another-tenant", audience, &from_a));
    }
    let token = dpop_nonce::issue(&ka, T, NonceAudience::Token, now()).unwrap();
    let wrong = dpop_nonce::check(
        &kb,
        T,
        NonceAudience::Resource,
        Some(&Value::String(token)),
        now(),
    )
    .unwrap_err();
    assert_eq!(
        wrong,
        dpop_nonce::NonceCheckError::Refused(NonceRefusal::WrongAudience)
    );
}

/// No nonce key: nothing to issue and nothing to verify with.
#[derive(Debug)]
struct NoNonceKey;

impl NonceKeys for NoNonceKey {
    fn issuing(&self, _: &str, _: NonceAudience, _: i64) -> Result<NonceKey, NonceKeyError> {
        Err(NonceKeyError("no decrypting version".into()))
    }
    fn verifying(&self, _: &str, _: NonceAudience, _: i64) -> Result<Vec<NonceKey>, NonceKeyError> {
        Err(NonceKeyError("no decrypting version".into()))
    }
}

async fn exchange_with(
    state: &brutor_gateway_core::services::SharedState,
    pop: &Arc<PopServices>,
    proof: &str,
) -> (StatusCode, axum::http::HeaderMap, Value) {
    let request = Request::post(auth_token::PATH)
        .header("content-type", "application/x-www-form-urlencoded")
        .header("DPoP", proof)
        .body(Body::from(exchange_form(
            "a.b.c",
            "urn:ietf:params:oauth:token-type:jwt",
        )))
        .unwrap();
    let caller = Caller::detached(
        None,
        axum::http::Method::POST,
        auth_token::PATH,
        pop.clone(),
    );
    let response = auth_token::serve(
        state,
        &NoSts,
        Some(TenantContext {
            tenant_id: T.into(),
            suspended: false,
        }),
        caller,
        request,
    )
    .await;
    let status = response.status();
    let headers = response.headers().clone();
    let body: Value =
        serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes())
            .unwrap_or(Value::Null);
    (status, headers, body)
}

/// No nonce key: a proof with a nonce, or without one, is answered 503
/// with `Retry-After` (a challenge without a nonce to use is never given),
/// and no answer carries a nonce.
#[sqlx::test(migrations = "./tests/migrations")]
async fn no_nonce_key_answers_503_with_retry_after_and_no_nonce(pool: PgPool) {
    common::seed_tenant(&pool, T).await;
    let state = common::build_community_test_state(pool.clone());
    let pop =
        Arc::new(PopServices::new(&state.config.public_url).with_nonce_keys(Arc::new(NoNonceKey)));
    // A well-formed nonce from another keyring: it parses, and is judged
    // against this gateway's keys, of which there are none.
    let elsewhere = KeyringNonceKeys::new(EncryptionService::new(MASTER));
    let foreign = dpop_nonce::issue(&elsewhere, T, NonceAudience::Token, now()).unwrap();
    let key = super::dpop_exchange::Key::new();
    let htu = brutor_gateway_core::services::dpop::expected_htu(
        &state.config.public_url,
        auth_token::PATH,
    );
    for nonce in [Some(foreign.as_str()), None] {
        let (status, headers, body) = exchange_with(&state, &pop, &key.proof(&htu, nonce)).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{nonce:?}: {body}");
        assert_eq!(body["error"], "temporarily_unavailable");
        assert_eq!(body["brutor_code"], "dpop_nonce_key_unavailable");
        assert_eq!(headers.get("retry-after").unwrap(), "1");
        assert!(headers.get("dpop-nonce").is_none(), "{body}");
    }
    assert!(
        pop.current_nonce(T, NonceAudience::Token).is_err(),
        "no nonce without a key"
    );
}
