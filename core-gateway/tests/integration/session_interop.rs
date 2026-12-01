// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Sessions across the two planes, from the Control Plane's recording
//! (`control-plane/tests/fixtures/session_interop_v1.json`, written and held
//! to the Control Plane by `tests/test_session_interop_control_core.py`
//! there):
//!
//! * the key rows the Control Plane wrote load into the gateway's issuer
//!   keys, and the administrator's session it signed verifies with them at
//!   the time it was signed, and with nothing else;
//! * the Portal issuer's private key, sealed by the Control Plane for its
//!   row, opens in the gateway's signer, and the Portal session it signs
//!   verifies with the recorded public key.

use serde_json::Value;
use sqlx::PgPool;

use brutor_gateway_core::models::auth::GatewayJwtClaims;
use brutor_gateway_core::services::encryption::EncryptionService;
use brutor_gateway_core::services::session_issuer_keys::{
    SessionIssuer, SessionIssuerKeys, SessionSigner, SessionTokenRefusal,
};

use super::common;

/// The recording, or `None` where the Control Plane's tree is absent and
/// sibling trees are optional (`tests/support/roots.rs`).
fn recording() -> Option<Value> {
    let path = common::control_plane_root()?
        .join("tests")
        .join("fixtures")
        .join("session_interop_v1.json");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("the session interop fixture at {}: {e}", path.display()));
    let fixture: Value = serde_json::from_str(&text).expect("the fixture is JSON");
    assert_eq!(fixture["format_version"], 1, "fixture version drift");
    Some(fixture)
}

/// Write the recorded key rows as the Control Plane wrote them; the keys
/// the gateway loads from them.
async fn keys_from(pool: &PgPool, fixture: &Value) -> SessionIssuerKeys {
    for row in fixture["keys"].as_array().expect("keys") {
        let text = |c: &str| row[c].as_str().unwrap_or_else(|| panic!("{c}")).to_owned();
        sqlx::query(
            "INSERT INTO issuer_signing_keys (id, issuer, jose_typ, session_typ, \
               max_token_lifetime_secs, kid, algorithm, public_jwk, private_key_encrypted, status, \
               created_by) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, 'interop fixture')",
        )
        .bind(text("id"))
        .bind(text("issuer"))
        .bind(text("jose_typ"))
        .bind(text("session_typ"))
        .bind(i32::try_from(row["max_token_lifetime_secs"].as_i64().expect("lifetime")).unwrap())
        .bind(text("kid"))
        .bind(text("algorithm"))
        .bind(row["public_jwk"].clone())
        .bind(text("private_key_encrypted"))
        .bind(text("status"))
        .execute(pool)
        .await
        .expect("a recorded key row");
    }
    let keys = SessionIssuerKeys::none();
    assert_eq!(keys.load(pool).await.expect("the keys load"), 2);
    keys
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_control_plane_admin_session_verifies_at_the_gateway(pool: PgPool) {
    let Some(fixture) = recording() else { return };
    let keys = keys_from(&pool, &fixture).await;
    let token = fixture["admin_session"].as_str().expect("admin_session");
    let now = fixture["now"].as_i64().expect("now");

    let claims = keys.verify(token, now).expect("the admin session verifies");
    assert_eq!(claims["typ"], "admin");
    assert_eq!(claims["iss"], SessionIssuer::ControlPlane.iss());
    assert_eq!(claims["tenant_id"], "t1");

    // Verified with the recorded key and nothing else: without it the
    // session's kid is unknown, and after its lifetime it has expired.
    assert_eq!(
        SessionIssuerKeys::none().verify(token, now).err(),
        Some(SessionTokenRefusal::KidUnknown)
    );
    let exp = claims["exp"].as_i64().expect("exp");
    assert_eq!(
        keys.verify(token, exp + 3600).err(),
        Some(SessionTokenRefusal::Expired)
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_portal_session_signed_with_the_control_planes_key_verifies(pool: PgPool) {
    let Some(fixture) = recording() else { return };
    let keys = keys_from(&pool, &fixture).await;
    let encryption = EncryptionService::new(fixture["master_key"].as_str().expect("master_key"));
    let now = crate::common::db_now().unix_seconds();
    let claims = GatewayJwtClaims {
        typ: Some("portal".into()),
        token_type: None,
        user_id: Some("1".into()),
        tenant_id: Some("t1".into()),
        email: None,
        username: None,
        user_type: Some("end_user".into()),
        permissions: None,
        admin_type: None,
        exp: Some(u64::try_from(now + 600).unwrap()),
        iat: Some(u64::try_from(now).unwrap()),
        jti: Some("interop".into()),
    };

    let token = SessionSigner::new(SessionIssuer::Portal, keys.clone())
        .sign(&pool, &encryption, &claims)
        .await
        .expect("the Control Plane's sealed Portal key opens and signs");
    let verified = keys
        .verify(&token, now)
        .expect("the Portal session verifies");
    assert_eq!(verified["typ"], "portal");
    assert_eq!(verified["iss"], SessionIssuer::Portal.iss());

    // The sealed key is bound to its row: under another master it opens
    // nowhere.
    let other = EncryptionService::new(&"b".repeat(44));
    assert!(
        SessionSigner::new(SessionIssuer::Portal, keys)
            .sign(&pool, &other, &claims)
            .await
            .is_err()
    );
}
