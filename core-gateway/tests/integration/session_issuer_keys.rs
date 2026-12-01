// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Session tokens verified with the session issuer keys, through
//! `authenticate_request`: a session signed with the shared secret of old
//! (HS256) is refused for its algorithm; a staged key verifies (every
//! replica holds it before it signs); a retiring key verifies until its
//! `retire_after` and not after; a Portal key never verifies an
//! administrator's session; a rotation across two replicas sharing the keys
//! refuses no request; the public JWK Set names every key with its status.

use axum::http::{HeaderMap, HeaderValue, Method};
use serde_json::json;
use sqlx::PgPool;

use brutor_gateway_core::routes::request::Caller;
use brutor_gateway_core::services::auth::{self, AuthError};
use brutor_gateway_core::services::session_issuer_keys::{KeyStatus, SessionIssuer};

use super::common::{self, session_keys};

const T: &str = "t-sik";

async fn authenticate(
    state: &brutor_gateway_core::services::SharedState,
    token: &str,
) -> Result<brutor_gateway_core::models::auth::AuthContext, AuthError> {
    let mut headers = HeaderMap::new();
    headers.insert(
        "x-gateway-authorization",
        HeaderValue::from_str(&format!("Bearer {token}")).unwrap(),
    );
    let caller = Caller::detached(None, Method::GET, "/v1/x", state.pop.clone());
    auth::authenticate_request(
        &headers,
        T,
        &state.db,
        &state.credential_verifiers,
        &caller,
        true,
    )
    .await
}

fn reason(e: &AuthError) -> String {
    match e {
        AuthError::InvalidToken(why) => why.split(':').next().unwrap().to_string(),
        other => format!("{other:?}"),
    }
}

/// A portal session's claims (no session row needed to reach the key check).
fn portal(tenant: &str) -> serde_json::Value {
    json!({"typ": "portal", "user_id": "1", "tenant_id": tenant, "user_type": "end_user",
           "exp": super::common::db_now().unix_seconds() + 600})
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_shared_secret_session_is_refused_for_its_algorithm(pool: PgPool) {
    common::seed_tenant(&pool, T).await;
    let state = common::build_community_test_state(pool.clone());
    let hs256 = jsonwebtoken::encode(
        &jsonwebtoken::Header::default(),
        &json!({"typ": "admin", "admin_type": "tenant", "tenant_id": T, "jti": "j",
                "exp": super::common::db_now().unix_seconds() + 600}),
        &jsonwebtoken::EncodingKey::from_secret(b"a-secret-the-gateway-no-longer-holds-0123"),
    )
    .unwrap();
    assert_eq!(
        auth::authenticate_request(
            &{
                let mut h = HeaderMap::new();
                h.insert(
                    "x-gateway-authorization",
                    HeaderValue::from_str(&format!("Bearer {hs256}")).unwrap(),
                );
                h
            },
            T,
            &state.db,
            &state.credential_verifiers,
            &Caller::detached(None, Method::GET, "/v1/x", state.pop.clone()),
            true,
        )
        .await
        .unwrap_err()
        .status_code()
        .as_u16(),
        401
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn key_states_and_the_issuer_binding(pool: PgPool) {
    common::seed_tenant(&pool, T).await;
    let state = common::build_community_test_state(pool.clone());
    let now = super::common::db_now().unix_seconds();
    let staged = session_keys::generate(SessionIssuer::ControlPlane, KeyStatus::Staged, None);
    let ending = session_keys::generate(
        SessionIssuer::ControlPlane,
        KeyStatus::Retiring,
        Some(now + 120),
    );
    let ended = session_keys::generate(
        SessionIssuer::ControlPlane,
        KeyStatus::Retiring,
        Some(now - 1),
    );
    let portal_key = &session_keys::keys().1;
    state.credential_verifiers.session_keys().install(vec![
        staged.public.clone(),
        ending.public.clone(),
        ended.public.clone(),
        portal_key.public.clone(),
    ]);
    let admin = |key: &session_keys::TestKey| {
        session_keys::mint_with(
            key,
            json!({"typ": "admin", "admin_type": "tenant", "tenant_id": T,
                   "exp": now + 600, "user_id": "a-1"}),
        )
    };
    // A staged key and a retiring one before its end verify the token (the
    // session row is the next check: the refusal is about the session, not
    // the key).
    for key in [&staged, &ending] {
        let e = authenticate(&state, &admin(key)).await.unwrap_err();
        assert!(!reason(&e).starts_with("session_token_"), "{e}");
    }
    // A retiring key past its end: no key verifies it.
    let e = authenticate(&state, &admin(&ended)).await.unwrap_err();
    assert_eq!(reason(&e), "session_token_kid_unknown");
    // A Portal key signing an administrator's session.
    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256);
    header.kid = Some(portal_key.public.kid.clone());
    header.typ = Some(SessionIssuer::ControlPlane.header_typ().into());
    let forged = jsonwebtoken::encode(
        &header,
        &json!({"iss": SessionIssuer::ControlPlane.iss(),
                "aud": [brutor_gateway_core::services::session_issuer_keys::CORE_GATEWAY_AUDIENCE],
                "typ": "admin", "admin_type": "tenant", "tenant_id": T, "jti": "j",
                "iat": now, "exp": now + 600}),
        &portal_key.encoding,
    )
    .unwrap();
    let e = authenticate(&state, &forged).await.unwrap_err();
    assert_eq!(reason(&e), "session_token_kid_unknown");
    // The Portal's own session on a Community gateway: its type has no
    // verifier there.
    let e = authenticate(&state, &session_keys::mint(portal(T)))
        .await
        .unwrap_err();
    assert_eq!(e.status_code().as_u16(), 401);
}

/// Two replicas holding the same keys through a rotation: the new key is
/// staged on both before it signs, the old one retires after: no request is
/// refused for its key.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_rotation_across_two_replicas_refuses_nothing(pool: PgPool) {
    common::seed_tenant(&pool, T).await;
    let a = common::build_community_test_state(pool.clone());
    let b = common::build_community_test_state(pool.clone());
    let now = super::common::db_now().unix_seconds();
    let old = session_keys::generate(SessionIssuer::ControlPlane, KeyStatus::Active, None);
    let new = session_keys::generate(SessionIssuer::ControlPlane, KeyStatus::Staged, None);
    let token = |k: &session_keys::TestKey| {
        session_keys::mint_with(
            k,
            json!({"typ": "admin", "admin_type": "tenant", "tenant_id": T, "exp": now + 600}),
        )
    };
    let key_refusal = |r: Result<brutor_gateway_core::models::auth::AuthContext, AuthError>| match r
    {
        Err(e) if reason(&e).starts_with("session_token_") => Some(reason(&e)),
        _ => None,
    };
    for state in [&a, &b] {
        state
            .credential_verifiers
            .session_keys()
            .install(vec![old.public.clone(), new.public.clone()]);
    }
    for state in [&a, &b] {
        assert_eq!(key_refusal(authenticate(state, &token(&old)).await), None);
        assert_eq!(key_refusal(authenticate(state, &token(&new)).await), None);
    }
    // The old key retires: its tokens stop verifying everywhere.
    let mut retired = old.public.clone();
    retired.status = KeyStatus::Retiring;
    retired.retire_after = Some(now - 1);
    for state in [&a, &b] {
        state
            .credential_verifiers
            .session_keys()
            .install(vec![retired.clone(), new.public.clone()]);
        assert_eq!(
            key_refusal(authenticate(state, &token(&old)).await).as_deref(),
            Some("session_token_kid_unknown")
        );
        assert_eq!(key_refusal(authenticate(state, &token(&new)).await), None);
    }
}

/// The public JWK Set: every key, staged ones too, with its status, and no
/// private member.
#[sqlx::test(migrations = "./tests/migrations")]
async fn the_public_key_set(pool: PgPool) {
    use tower::ServiceExt;
    let app = common::community_app(pool.clone());
    let response = app
        .oneshot(
            axum::http::Request::get("/.well-known/brutor-session-keys.json")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let bytes = http_body_util::BodyExt::collect(response.into_body())
        .await
        .unwrap()
        .to_bytes();
    let set: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let keys = set["keys"].as_array().unwrap();
    assert_eq!(keys.len(), 2, "{set}");
    for key in keys {
        assert!(key.get("d").is_none());
        assert_eq!(key["use"], "sig");
        assert_eq!(key["alg"], "ES256");
        assert_eq!(key["brutor_status"], "active");
        assert!(
            ["admin-session", "portal-session"].contains(&key["brutor_issuer"].as_str().unwrap())
        );
    }
}

/// Insert `key` as an `issuer_signing_keys` row of `status`, as the Control
/// Plane writes one (the private half is never read by these tests: a
/// placeholder stands for its sealed value).
async fn store(
    pool: &PgPool,
    key: &session_keys::TestKey,
    status: &str,
    activate_in: Option<i64>,
    retire_in: Option<i64>,
) {
    let issuer = key.public.issuer;
    sqlx::query(
        "INSERT INTO issuer_signing_keys (id, issuer, jose_typ, session_typ, max_token_lifetime_secs, \
           kid, algorithm, public_jwk, private_key_encrypted, status, created_by, activate_at, retire_after) \
         VALUES ($1, $2, $3, $4, $5, $6, 'ES256', $7, 'sealed-elsewhere', $8, 'test', \
           now() + make_interval(secs => $9), now() + make_interval(secs => $10))",
    )
    .bind(&key.public.id)
    .bind(issuer.name())
    .bind(issuer.header_typ())
    .bind(issuer.token_type())
    .bind(i32::try_from(issuer.max_token_lifetime_secs()).unwrap())
    .bind(&key.public.kid)
    .bind(serde_json::Value::Object(key.public.public_jwk.clone()))
    .bind(status)
    .bind(activate_in.map(|s| s as f64))
    .bind(retire_in.map(|s| s as f64))
    .execute(pool)
    .await
    .expect("an issuer key row");
}

/// The keys come from the table: an active row verifies; a key written
/// after the load verifies at once (the unknown `kid` forces one reload);
/// a key retired past its end verifies nothing after the next load; a row
/// of another issuer's type is no key.
#[sqlx::test(migrations = "./tests/migrations")]
async fn the_keys_are_read_from_the_table(pool: PgPool) {
    common::seed_tenant(&pool, T).await;
    let state = common::build_community_test_state(pool.clone());
    let keys = state.credential_verifiers.session_keys();
    let now = common::db_now().unix_seconds();
    let admin = |key: &session_keys::TestKey| {
        session_keys::mint_with(
            key,
            json!({"typ": "admin", "admin_type": "tenant", "tenant_id": T, "jti": "j-1",
                   "iat": now, "exp": now + 600}),
        )
    };
    let key_refusal = |r: Result<brutor_gateway_core::models::auth::AuthContext, AuthError>| match r
    {
        Err(e) if reason(&e).starts_with("session_token_") => Some(reason(&e)),
        _ => None,
    };

    let first = session_keys::generate(SessionIssuer::ControlPlane, KeyStatus::Active, None);
    store(&pool, &first, "active", None, None).await;
    assert_eq!(keys.load(&pool).await.unwrap(), 1);
    assert_eq!(
        key_refusal(authenticate(&state, &admin(&first)).await),
        None
    );

    // Written after the load: the unknown kid reloads once, then verifies.
    let second = session_keys::generate(SessionIssuer::ControlPlane, KeyStatus::Staged, None);
    store(&pool, &second, "staged", Some(3600), None).await;
    assert_eq!(
        key_refusal(authenticate(&state, &admin(&second)).await),
        None
    );

    // Retired past its end: nothing it signed verifies after the next load.
    sqlx::query(
        "UPDATE issuer_signing_keys SET status = 'retiring', retire_after = now() - interval '1 second' \
          WHERE id = $1",
    )
    .bind(&first.public.id)
    .execute(&pool)
    .await
    .unwrap();
    keys.load(&pool).await.unwrap();
    assert_eq!(
        key_refusal(authenticate(&state, &admin(&first)).await).as_deref(),
        Some("session_token_kid_unknown")
    );

    // The database binds a row's type and lifetime to its issuer.
    let portal = session_keys::generate(SessionIssuer::Portal, KeyStatus::Active, None);
    let refused = sqlx::query(
        "INSERT INTO issuer_signing_keys (id, issuer, jose_typ, session_typ, max_token_lifetime_secs, \
           kid, algorithm, public_jwk, private_key_encrypted, status, created_by) \
         VALUES ('x', 'admin-session', 'brutor-portal+jwt', 'portal', 86400, $1, 'ES256', $2, 's', 'active', 't')",
    )
    .bind(&portal.public.kid)
    .bind(serde_json::Value::Object(portal.public.public_jwk.clone()))
    .execute(&pool)
    .await;
    assert!(refused.is_err(), "a row of another issuer's type");
}

/// The Control Plane's notification of an issuer key change, exactly as it
/// publishes it on `brutor:cache:invalidate`: a global change (an empty
/// `tenant_id`) naming `<issuer>:<kid>`. Each action reloads the keys at
/// once, well before the 30 s poll would.
#[sqlx::test(migrations = "./tests/migrations")]
async fn the_control_planes_notification_reloads_the_keys(pool: PgPool) {
    use brutor_gateway_core::services::cache::{InvalidationRegistry, invalidation_rig};
    common::seed_tenant(&pool, T).await;
    let state = common::build_community_test_state(pool.clone());
    let keys = state.credential_verifiers.session_keys().clone();
    let first = session_keys::generate(SessionIssuer::ControlPlane, KeyStatus::Active, None);
    store(&pool, &first, "active", None, None).await;
    keys.load(&pool).await.unwrap();
    let shutdown = tokio_util::sync::CancellationToken::new();
    let watch = tokio::spawn(keys.clone().watch(pool.clone(), shutdown.clone()));
    let (encryption, guardrails_encryption) = invalidation_rig::test_keys();
    let rig = invalidation_rig::build_invalidator(
        encryption,
        guardrails_encryption,
        state.clone(),
        InvalidationRegistry::builtin(),
    );
    let kids = || {
        let mut kids: Vec<String> = keys.keys().into_iter().map(|k| k.kid).collect();
        kids.sort();
        kids
    };
    let notify = |action: &str, key: &session_keys::TestKey| {
        json!({
            "type": "issuer_signing_key",
            "action": action,
            "tenant_id": "",
            "id": format!("{}:{}", key.public.issuer.name(), key.public.kid),
        })
        .to_string()
    };
    async fn settles(kids: &dyn Fn() -> Vec<String>, want: &[&str]) -> bool {
        let mut want: Vec<String> = want.iter().map(|s| s.to_string()).collect();
        want.sort();
        for _ in 0..50 {
            if kids() == want {
                return true;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        false
    }

    let second = session_keys::generate(SessionIssuer::ControlPlane, KeyStatus::Staged, None);
    store(&pool, &second, "staged", Some(3600), None).await;
    invalidation_rig::deliver(&rig, &notify("create", &second)).await;
    assert!(
        settles(&kids, &[&first.public.kid, &second.public.kid]).await,
        "create: {:?}",
        kids()
    );

    sqlx::query(
        "UPDATE issuer_signing_keys SET status = 'retired', retired_at = now(), \
           private_key_encrypted = NULL WHERE id = $1",
    )
    .bind(&first.public.id)
    .execute(&pool)
    .await
    .unwrap();
    invalidation_rig::deliver(&rig, &notify("update", &first)).await;
    assert!(
        settles(&kids, &[&second.public.kid]).await,
        "update: {:?}",
        kids()
    );

    sqlx::query("DELETE FROM issuer_signing_keys WHERE id = $1")
        .bind(&second.public.id)
        .execute(&pool)
        .await
        .unwrap();
    invalidation_rig::deliver(&rig, &notify("delete", &second)).await;
    assert!(settles(&kids, &[]).await, "delete: {:?}", kids());

    shutdown.cancel();
    watch.await.unwrap();
}
