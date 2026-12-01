// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The tenant's card trust rule and card keys, as the gateway applies them.
//!
//! * With `require_signed_cards` on (the tenant's rule, or the card's own),
//!   an unsigned card is neither published (`404` at discovery) nor called
//!   (an A2A v1 message is refused with `card_signature_required`); a signed
//!   card is both. The card's own rule overrides the tenant's either way.
//! * A signed card is published exactly as it was signed (`signed_card_json`).
//! * The JWK Set lists the key that signs first, then a staged one, then a
//!   replaced one until its end; never a retired key or one past its overlap.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use crate::common;

const T: &str = "t-cardtrust";
const CARD: &str = "card-cardtrust";
const CARD_NAME: &str = "cardtrust-agent";
const RG: &str = "rg-cardtrust";

async fn topology(pool: &PgPool) -> String {
    common::seed_tenant(pool, T).await;
    common::seed_resource_group(pool, RG, T).await;
    common::seed_end_user(pool, 9981, T).await;
    common::add_direct_membership(pool, 9981, RG, T).await;
    common::seed_agent_card(pool, CARD, T, CARD_NAME).await;
    sqlx::query("UPDATE agent_cards SET card_json = $2 WHERE id = $1")
        .bind(CARD)
        .bind(json!({"name": CARD_NAME, "description": "d", "version": "1.0.0",
                     "supportedInterfaces": [{"url": "https://agents.test/a2a",
                                              "protocolBinding": "JSONRPC", "protocolVersion": "1.0"}],
                     "capabilities": {}, "defaultInputModes": ["text/plain"],
                     "defaultOutputModes": ["text/plain"], "skills": []}))
        .execute(pool)
        .await
        .expect("card body");
    common::bind_agent_card_to_rg(pool, CARD, RG).await;
    common::seed_api_key(pool, T, RG, Some(9981), "cardtrust-key").await
}

async fn require_signed(pool: &PgPool, tenant: Option<bool>, card: Option<bool>) {
    if let Some(rule) = tenant {
        sqlx::query(
            "INSERT INTO tenant_a2a_settings (tenant_id, require_signed_cards) VALUES ($1, $2) \
             ON CONFLICT (tenant_id) DO UPDATE SET require_signed_cards = EXCLUDED.require_signed_cards",
        )
        .bind(T)
        .bind(rule)
        .execute(pool)
        .await
        .expect("tenant rule");
    }
    sqlx::query("UPDATE agent_cards SET require_signed_cards = $2 WHERE id = $1")
        .bind(CARD)
        .bind(card)
        .execute(pool)
        .await
        .expect("card rule");
}

const SIGNED: &str = r#"{"name":"cardtrust-agent","description":"d","version":"1.0.0",
    "supportedInterfaces":[{"url":"https://agents.test/a2a","protocolBinding":"JSONRPC","protocolVersion":"1.0"}],
    "capabilities":{"extensions":[{"uri":"https://brutor.ai/a2a/extensions/delegation-chain/v1",
        "description":"Brutor HMAC-signed delegation chain — anti-spoofing primitive across gateways.","required":false}]},
    "defaultInputModes":["text/plain"],"defaultOutputModes":["text/plain"],
    "skills":[],"signatures":[{"protected":"eyJhbGciOiJFUzI1NiJ9","signature":"c2ln"}]}"#;

async fn sign(pool: &PgPool) {
    sqlx::query(
        "UPDATE agent_cards SET trust_tier = 'tenant_signed', signed_card_json = $2::jsonb WHERE id = $1",
    )
    .bind(CARD)
    .bind(SIGNED)
    .execute(pool)
    .await
    .expect("sign");
}

async fn get(pool: &PgPool, path: &str) -> (StatusCode, Value) {
    let state = common::build_test_state(pool.clone());
    let app = brutor_gateway_core::routes::a2a::discovery_router().with_state(state);
    let resp = app
        .oneshot(Request::get(path).body(Body::empty()).expect("request"))
        .await
        .expect("router");
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .expect("body");
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn send(pool: &PgPool, key: &str) -> (StatusCode, Value) {
    let req = common::build_post_request(
        &format!("/a2a/{T}/{CARD_NAME}/message:send"),
        json!({"message": {"messageId": ulid::Ulid::new().to_string(), "role": "ROLE_USER",
                           "parts": [{"text": "hi"}]}}),
        Some(key),
        Some(T),
    );
    let app = common::build_a2a_v1_app(common::build_test_state(pool.clone()));
    let resp = app.oneshot(req).await.expect("router");
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .expect("body");
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

fn discovery() -> String {
    format!("/.well-known/agent-card/{T}/{CARD_NAME}")
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_unsigned_card_is_published_and_called_while_no_rule_requires_a_signature(pool: PgPool) {
    let key = topology(&pool).await;
    let (status, body) = get(&pool, &discovery()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["trust_tier"], "unsigned");
    let (_, body) = send(&pool, &key).await;
    assert!(
        !body.to_string().contains("card_signature_required"),
        "{body}"
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_tenants_rule_hides_and_refuses_an_unsigned_card(pool: PgPool) {
    let key = topology(&pool).await;
    require_signed(&pool, Some(true), None).await;
    let (status, _) = get(&pool, &discovery()).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, body) = send(&pool, &key).await;
    assert_ne!(status, StatusCode::OK, "{body}");
    assert!(
        body.to_string().contains("card_signature_required"),
        "{body}"
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_signed_card_passes_the_rule_and_is_published_as_it_was_signed(pool: PgPool) {
    let key = topology(&pool).await;
    require_signed(&pool, Some(true), None).await;
    sign(&pool).await;
    let (status, body) = get(&pool, &discovery()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let signed: Value = serde_json::from_str(SIGNED).expect("json");
    assert_eq!(
        body["card"], signed,
        "the signed document, byte for byte in meaning"
    );
    for gone in ["signature", "signature_algorithm", "signed_by", "signed_at"] {
        assert!(body.get(gone).is_none(), "{gone}");
    }
    let (_, body) = send(&pool, &key).await;
    assert!(
        !body.to_string().contains("card_signature_required"),
        "{body}"
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_cards_own_rule_overrides_the_tenants_either_way(pool: PgPool) {
    topology(&pool).await;
    require_signed(&pool, Some(true), Some(false)).await;
    assert_eq!(
        get(&pool, &discovery()).await.0,
        StatusCode::OK,
        "the card allows itself unsigned"
    );
    require_signed(&pool, Some(false), Some(true)).await;
    assert_eq!(
        get(&pool, &discovery()).await.0,
        StatusCode::NOT_FOUND,
        "the card requires a signature"
    );
}

async fn key(
    pool: &PgPool,
    kid: &str,
    status: &str,
    activate: Option<i64>,
    retire: Option<i64>,
    age: i64,
) {
    sqlx::query(
        "INSERT INTO a2a_card_signing_keys (id, tenant_id, kid, algorithm, public_jwk, private_key_encrypted, \
         status, created_at, created_by, activate_at, retire_after, retired_at) \
         VALUES ($1, $2, $3, 'ES256', $4, CASE WHEN $5 = 'retired' THEN NULL ELSE 'sealed' END, $5, \
                 now() - make_interval(secs => $8), 'test', \
                 now() + make_interval(secs => $6), now() + make_interval(secs => $7), \
                 CASE WHEN $5 = 'retired' THEN now() ELSE NULL END)",
    )
    .bind(format!("csk-{kid}"))
    .bind(T)
    .bind(kid)
    .bind(json!({"kty": "EC", "crv": "P-256", "x": format!("x-{kid}"), "y": format!("y-{kid}")}))
    .bind(status)
    .bind(activate.map(|s| s as f64))
    .bind(retire.map(|s| s as f64))
    .bind(age as f64)
    .execute(pool)
    .await
    .expect("key");
}

fn kids(body: &Value) -> Vec<&str> {
    body["keys"]
        .as_array()
        .expect("keys")
        .iter()
        .map(|k| k["kid"].as_str().unwrap())
        .collect()
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_jwk_set_publishes_what_a_partner_must_hold(pool: PgPool) {
    topology(&pool).await;
    let jwks = format!("/.well-known/a2a-jwks/{T}");
    assert_eq!(
        get(&pool, &jwks).await.0,
        StatusCode::NOT_FOUND,
        "no key yet"
    );

    key(&pool, "old", "retiring", None, Some(3600), 300).await;
    key(&pool, "gone", "retired", None, None, 400).await;
    key(&pool, "lapsed", "retiring", None, Some(-1), 500).await;
    key(&pool, "cur", "active", None, None, 200).await;
    key(&pool, "next", "staged", Some(600), None, 100).await;
    let (status, body) = get(&pool, &jwks).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(kids(&body), ["cur", "next", "old"]);
    assert!(body["keys"][0].get("d").is_none());
    assert_eq!(body["keys"][0]["alg"], "ES256");

    // The staged key's time has come: it signs, the active one is replaced.
    sqlx::query("UPDATE a2a_card_signing_keys SET activate_at = now() - interval '1 second' WHERE kid = 'next'")
        .execute(&pool)
        .await
        .expect("activate");
    let (_, body) = get(&pool, &jwks).await;
    assert_eq!(kids(&body), ["next", "cur", "old"]);
}
