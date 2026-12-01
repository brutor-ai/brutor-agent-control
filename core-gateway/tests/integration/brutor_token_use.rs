// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

// Brutor tokens on use: what `token_service::verify_brutor_token` accepts,
// against the tenant's keys in `brutor_token_keys` (active, retiring before
// and after its end, retired), the gateway's public URL, the tenant, the
// times and the algorithm.

use jsonwebtoken::EncodingKey;
use sqlx::PgPool;

use brutor_gateway_core::services::AppState;
use brutor_gateway_core::services::token_service::{
    brutor_token, signing_keys, verify_brutor_token,
};

use super::common;

/// Fixed P-256 key pairs generated for these tests only; they sign nothing
/// outside them. `(PKCS#8 PEM, x, y, JWK thumbprint)`.
pub(crate) const TEST_EC_KEYS: [(&str, &str, &str, &str); 3] = [
    (
        "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgJ7yIbiUjxwbF0sXs
oDBB577Ezo3Jvn7PD+pS7pwVnyihRANCAARV+svUK2rjtrNAmbat13kE3usWCgFk
nvD/XhLpokValrjGdVCIjKfEHwpQ/NqKkvYoJzKG1XEIokzq8/4RKQI6
-----END PRIVATE KEY-----
",
        "VfrL1Ctq47azQJm2rdd5BN7rFgoBZJ7w_14S6aJFWpY",
        "uMZ1UIiMp8QfClD82oqS9ignMobVcQiiTOrz_hEpAjo",
        "VHbHLV55M9I2a3vG_cPgbqyclSBvMfRT6qQfnd_oj48",
    ),
    (
        "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgGiVMS9QZTxEpsdqQ
sOVqz7RVkU9T/qt6wyqmI9FIXn2hRANCAAR1X1eOkHBN2XFhc2GST/5vp3IRMrSA
b2pVWIMBuA/S5iGdxAWwNoOu4JnqO3idBGr3ynfzUOW0TCrlzuxrghYJ
-----END PRIVATE KEY-----
",
        "dV9XjpBwTdlxYXNhkk_-b6dyETK0gG9qVViDAbgP0uY",
        "IZ3EBbA2g67gmeo7eJ0EavfKd_NQ5bRMKuXO7GuCFgk",
        "KpbxNbhDnl8L6GGykknKlA7wGFaJQfH_xrE17PDzrOA",
    ),
    (
        "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgcQQdBS3RAEFTUBpC
2QM19fXCHgUZbOko6RMYTuMPHKWhRANCAAR8kD6M4K4SbfFMk6xT8To8CXzVJR3z
ozytSir2S7kIylEZ13R1MwKXkRemrEJiJ+rcPu/6/62fF+QMKApe/HkR
-----END PRIVATE KEY-----
",
        "fJA-jOCuEm3xTJOsU_E6PAl81SUd86M8rUoq9ku5CMo",
        "URnXdHUzApeRF6asQmIn6tw-7_r_rZ8X5AwoCl78eRE",
        "qG3Fl0eU4DV1L-KLnEOBHmoNinnYddrphgaBwsIcYl4",
    ),
];

/// The kid of test key `n`.
pub(crate) fn kid(n: usize) -> &'static str {
    TEST_EC_KEYS[n].3
}

/// Store test key `n` for `tenant` with `status`; a `retiring` key ends
/// `retire_in_s` from now (negative: already past).
pub(crate) async fn seed_token_key(
    pool: &PgPool,
    state: &AppState,
    tenant: &str,
    n: usize,
    status: &str,
    retire_in_s: Option<i64>,
) {
    let (pem, x, y, kid) = TEST_EC_KEYS[n];
    let encrypted = signing_keys::seal_private_key(&state.encryption, tenant, kid, pem)
        .expect("seal the test key for its row");
    sqlx::query(
        "INSERT INTO brutor_token_keys \
           (id, tenant_id, kid, algorithm, public_jwk, private_key_encrypted, status, retire_after, retired_at) \
         VALUES ($1, $2, $3, 'ES256', $4, $5, $6, \
                 CASE WHEN $7::bigint IS NULL THEN NULL ELSE now() + make_interval(secs => $7::bigint) END, \
                 CASE WHEN $6 = 'retired' THEN now() ELSE NULL END)",
    )
    .bind(format!("btk-{tenant}-{n}"))
    .bind(tenant)
    .bind(kid)
    .bind(serde_json::json!({
        "kty": "EC", "crv": "P-256", "x": x, "y": y, "kid": kid, "alg": "ES256", "use": "sig"
    }))
    .bind(encrypted)
    .bind(status)
    .bind(retire_in_s)
    .execute(pool)
    .await
    .expect("seed a token key");
}

pub(crate) const PUBLIC_URL: &str = "https://gw.example.com/";

fn now() -> i64 {
    common::db_now().unix_seconds()
}

/// A token of `tenant` signed with test key `n`, issued `age_s` ago with
/// `lifetime_s`, after `edit` changed its claims.
fn token_with(
    n: usize,
    tenant: &str,
    age_s: i64,
    lifetime_s: i64,
    edit: impl FnOnce(&mut brutor_token::Claims),
) -> String {
    let issued = now() - age_s;
    let grant = brutor_token::Grant {
        tenant_id: tenant,
        agent_id: "agent-1",
        acting_group_id: "rg-1",
        idp_server_id: "idp-1",
        parent_subject: "spiffe://example.org/agent",
        parent_exp: Some(issued + lifetime_s),
        policy_max_token_lifetime_s: 3600,
    };
    let (mut claims, _) =
        brutor_token::claims(PUBLIC_URL, &grant, issued, &brutor_token::new_jti()).expect("claims");
    edit(&mut claims);
    let key = EncodingKey::from_ec_pem(TEST_EC_KEYS[n].0.as_bytes()).expect("the test key");
    brutor_token::sign(kid(n), &key, &claims).expect("signed")
}

fn token(n: usize, tenant: &str) -> String {
    token_with(n, tenant, 0, 900, |_| {})
}

async fn setup(pool: &PgPool) -> AppState {
    signing_keys::clear_cache();
    common::seed_tenant(pool, "t1").await;
    common::seed_tenant(pool, "t2").await;
    common::new_state(pool.clone())
}

async fn verifies(pool: &PgPool, tenant: &str, token: &str) -> bool {
    verify_brutor_token(pool, tenant, PUBLIC_URL, token)
        .await
        .expect("the keys are readable")
        .is_some()
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_token_signed_by_the_active_key_verifies_with_its_claims(pool: PgPool) {
    let state = setup(&pool).await;
    seed_token_key(&pool, &state, "t1", 0, "active", None).await;
    let token = token(0, "t1");
    let verified = verify_brutor_token(&pool, "t1", "https://gw.example.com", &token)
        .await
        .expect("readable")
        .expect("verifies (the public URL's trailing / is ignored)");
    assert_eq!(verified.agent_id, "agent-1");
    assert_eq!(verified.tenant_id, "t1");
    assert_eq!(verified.acting_group_id, "rg-1");
    assert_eq!(verified.idp_server_id, "idp-1");
    assert_eq!(
        verified.parent_ref,
        "token:idp-1:spiffe://example.org/agent"
    );
    assert_eq!(verified.lifetime_s(), 900);
    assert!(verified.credential_ref().starts_with("brutor_token:"));
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn another_tenant_never_verifies_the_token(pool: PgPool) {
    let state = setup(&pool).await;
    seed_token_key(&pool, &state, "t1", 0, "active", None).await;
    seed_token_key(&pool, &state, "t2", 1, "active", None).await;
    // Presented to t2: its keys do not hold t1's kid, and tid is t1.
    assert!(!verifies(&pool, "t2", &token(0, "t1")).await);
    // Signed by t1's key but claiming t2.
    assert!(!verifies(&pool, "t2", &token(0, "t2")).await);
    assert!(!verifies(&pool, "t1", &token(0, "t2")).await);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_retiring_key_verifies_until_its_end_and_a_retired_one_never(pool: PgPool) {
    let state = setup(&pool).await;
    seed_token_key(&pool, &state, "t1", 0, "retiring", Some(600)).await;
    seed_token_key(&pool, &state, "t1", 1, "active", None).await;
    assert!(
        verifies(&pool, "t1", &token(0, "t1")).await,
        "retiring, before its end"
    );
    assert!(verifies(&pool, "t1", &token(1, "t1")).await, "active");

    let state = setup(&pool).await;
    sqlx::query("DELETE FROM brutor_token_keys")
        .execute(&pool)
        .await
        .unwrap();
    seed_token_key(&pool, &state, "t1", 0, "retiring", Some(-1)).await;
    seed_token_key(&pool, &state, "t1", 2, "retired", None).await;
    seed_token_key(&pool, &state, "t1", 1, "active", None).await;
    assert!(
        !verifies(&pool, "t1", &token(0, "t1")).await,
        "retiring, past its end"
    );
    assert!(!verifies(&pool, "t1", &token(2, "t1")).await, "retired");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_cached_retiring_key_stops_verifying_at_its_end(pool: PgPool) {
    let state = setup(&pool).await;
    seed_token_key(&pool, &state, "t1", 0, "retiring", Some(2)).await;
    seed_token_key(&pool, &state, "t1", 1, "active", None).await;
    let token = token(0, "t1");
    assert!(verifies(&pool, "t1", &token).await);
    // The keys stay cached; the end is judged on every use.
    tokio::time::sleep(std::time::Duration::from_millis(2100)).await;
    assert!(!verifies(&pool, "t1", &token).await);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_key_added_after_the_keys_were_cached_verifies_at_once(pool: PgPool) {
    let state = setup(&pool).await;
    seed_token_key(&pool, &state, "t1", 0, "active", None).await;
    assert!(verifies(&pool, "t1", &token(0, "t1")).await);
    // A rotation: the cached set lacks the new kid, which re-reads it.
    sqlx::query(
        "UPDATE brutor_token_keys SET status = 'retiring', retire_after = now() + interval '20 minutes'",
    )
    .execute(&pool)
    .await
    .unwrap();
    seed_token_key(&pool, &state, "t1", 1, "active", None).await;
    assert!(verifies(&pool, "t1", &token(1, "t1")).await);
    assert!(verifies(&pool, "t1", &token(0, "t1")).await);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn signing_uses_the_active_key(pool: PgPool) {
    let state = setup(&pool).await;
    seed_token_key(&pool, &state, "t1", 0, "active", None).await;
    let key = signing_keys::signing_key(&pool, &state.encryption, "t1")
        .await
        .expect("a key");
    assert_eq!(key.kid, kid(0));
    // After a rotation, and once the cached key is dropped (within a
    // minute, or now), the new active key signs.
    sqlx::query(
        "UPDATE brutor_token_keys SET status = 'retiring', retire_after = now() + interval '20 minutes'",
    )
    .execute(&pool)
    .await
    .unwrap();
    seed_token_key(&pool, &state, "t1", 1, "active", None).await;
    signing_keys::clear_cache();
    let key = signing_keys::signing_key(&pool, &state.encryption, "t1")
        .await
        .expect("a key");
    assert_eq!(key.kid, kid(1));
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn no_key_or_a_key_that_does_not_decrypt_signs_nothing(pool: PgPool) {
    let state = setup(&pool).await;
    assert!(matches!(
        signing_keys::signing_key(&pool, &state.encryption, "t1").await,
        Err(signing_keys::SigningKeyError::NoKey)
    ));
    seed_token_key(&pool, &state, "t1", 0, "active", None).await;
    sqlx::query("UPDATE brutor_token_keys SET private_key_encrypted = 'not-a-fernet-token'")
        .execute(&pool)
        .await
        .unwrap();
    assert!(matches!(
        signing_keys::signing_key(&pool, &state.encryption, "t1").await,
        Err(signing_keys::SigningKeyError::Unusable(_))
    ));
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_issuer_the_audience_and_the_times_are_held(pool: PgPool) {
    let state = setup(&pool).await;
    seed_token_key(&pool, &state, "t1", 0, "active", None).await;
    let other = |edit: fn(&mut brutor_token::Claims)| token_with(0, "t1", 0, 900, edit);
    assert!(
        !verifies(
            &pool,
            "t1",
            &other(|c| c.iss = "https://evil.example".into())
        )
        .await
    );
    assert!(
        !verifies(
            &pool,
            "t1",
            &other(|c| c.aud = "https://evil.example".into())
        )
        .await
    );
    assert!(!verifies(&pool, "t1", &other(|c| c.src = "token:idp-2:x".into())).await);
    // Presented to a gateway with another public URL.
    assert_eq!(
        verify_brutor_token(&pool, "t1", "https://other.example.com", &token(0, "t1"))
            .await
            .expect("readable"),
        None
    );
    // Expired, within and beyond the 60 s leeway.
    assert!(verifies(&pool, "t1", &token_with(0, "t1", 930, 900, |_| {})).await);
    assert!(!verifies(&pool, "t1", &token_with(0, "t1", 961, 900, |_| {})).await);
    // Not yet valid beyond the leeway.
    assert!(
        !verifies(
            &pool,
            "t1",
            &other(|c| {
                c.nbf += 120;
                c.iat += 120;
                c.exp += 120;
            })
        )
        .await
    );
    // Longer than a Brutor token ever lives.
    assert!(!verifies(&pool, "t1", &other(|c| c.exp += 1)).await);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_forged_or_altered_token_never_verifies(pool: PgPool) {
    use base64::Engine as _;
    let state = setup(&pool).await;
    seed_token_key(&pool, &state, "t1", 0, "active", None).await;
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let genuine = token(0, "t1");
    let parts: Vec<&str> = genuine.split('.').collect();

    // The payload changed under the signature.
    let mut payload: serde_json::Value =
        serde_json::from_slice(&b64.decode(parts[1]).unwrap()).unwrap();
    payload["sub"] = "agent-2".into();
    let altered = format!(
        "{}.{}.{}",
        parts[0],
        b64.encode(serde_json::to_vec(&payload).unwrap()),
        parts[2]
    );
    assert!(!verifies(&pool, "t1", &altered).await);

    // HMAC with the public key as the secret (algorithm confusion).
    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256);
    header.typ = Some("brutor-at+jwt".into());
    header.kid = Some(kid(0).into());
    let hmac = jsonwebtoken::encode(
        &header,
        &payload,
        &EncodingKey::from_secret(TEST_EC_KEYS[0].1.as_bytes()),
    )
    .unwrap();
    assert!(!verifies(&pool, "t1", &hmac).await);

    // Signed by a key the tenant does not have, under the tenant's kid.
    let foreign = EncodingKey::from_ec_pem(TEST_EC_KEYS[2].0.as_bytes()).unwrap();
    let claims: brutor_token::Claims = serde_json::from_value(payload.clone()).unwrap();
    let forged = brutor_token::sign(kid(0), &foreign, &claims).unwrap();
    assert!(!verifies(&pool, "t1", &forged).await);

    // Unsigned.
    let unsigned = format!(
        "{}.{}.",
        b64.encode(r#"{"alg":"none","typ":"brutor-at+jwt","kid":"x"}"#),
        parts[1]
    );
    assert!(!verifies(&pool, "t1", &unsigned).await);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_unreadable_key_store_is_an_error_not_a_refusal(pool: PgPool) {
    let state = setup(&pool).await;
    seed_token_key(&pool, &state, "t1", 0, "active", None).await;
    let token = token(0, "t1");
    pool.close().await;
    assert!(
        verify_brutor_token(&pool, "t1", PUBLIC_URL, &token)
            .await
            .is_err()
    );
}
