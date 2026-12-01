// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! DPoP at the token exchange (RFC 9449 §5, RFC 9449 §8), as the route serves it, with
//! a real Redis: an exchange with a proof and the token endpoint's nonce
//! issues a `DPoP` token bound to the proof's key; without a nonce it is
//! answered `400 use_dpop_nonce` with a fresh one; a resource nonce is the
//! wrong audience; a replayed proof is refused; every answer to a request
//! with a `DPoP` header carries `DPoP-Nonce`, and one without carries none;
//! an agent bound to proof of possession must send a proof, and one bound to
//! mTLS is issued nothing.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::PgPool;

use brutor_gateway_core::middleware::tenant::TenantContext;
use brutor_gateway_core::routes::auth_token;
use brutor_gateway_core::routes::request::Caller;
use brutor_gateway_core::services::SharedState;
use brutor_gateway_core::services::dpop::{self, PopServices};
use brutor_gateway_core::services::dpop_nonce::{self, KeyringNonceKeys, NonceAudience};
use brutor_gateway_core::services::dpop_replay::RedisReplayCache;
use brutor_gateway_core::services::redis_policy::{Read, RedisPolicy};

use super::common;
use super::token_exchange::{NoSts, exchange_form, seed_agent};
use super::workload_identity::{mint_token, mock_jwks, seed_idp};

const T: &str = "t-dpop-x";
const ISSUER: &str = "https://idp.dpop.example";
const SUBJECT: &str = "spiffe://example.org/dpop-agent";
const JWT: &str = "urn:ietf:params:oauth:token-type:jwt";

pub(crate) struct Key {
    key: super::common::session_keys::EcKey,
    jwk: Value,
}

impl Key {
    pub(crate) fn new() -> Self {
        let key = super::common::session_keys::EcKey::generate();
        let jwk = key.jwk.clone();
        Self { key, jwk }
    }

    pub(crate) fn jkt(&self) -> String {
        dpop::jwk_thumbprint(self.jwk.as_object().unwrap()).unwrap()
    }

    pub(crate) fn proof(&self, htu: &str, nonce: Option<&str>) -> String {
        let header = json!({"typ": "dpop+jwt", "alg": "ES256", "jwk": self.jwk});
        let mut payload = json!({"jti": uuid::Uuid::new_v4().to_string(), "htm": "POST",
            "htu": htu, "iat": super::common::db_now().unix_seconds()});
        if let Some(n) = nonce {
            payload["nonce"] = json!(n);
        }
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap()),
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap())
        );
        format!("{input}.{}", self.key.sign(&input))
    }
}

struct World {
    state: SharedState,
    pop: Arc<PopServices>,
    _jwks: wiremock::MockServer,
}

async fn world(pool: &PgPool, binding: &str) -> World {
    brutor_gateway_core::services::token_service::signing_keys::clear_cache();
    common::seed_tenant(pool, T).await;
    common::seed_resource_group(pool, "rg-x", T).await;
    let jwks = mock_jwks("k1").await;
    seed_idp(pool, "idp-x", T, ISSUER, &format!("{}/jwks", jwks.uri())).await;
    sqlx::query("UPDATE idp_servers SET workload_kind = 'generic_oidc' WHERE id = 'idp-x'")
        .execute(pool)
        .await
        .unwrap();
    seed_agent(pool, T, "agent-x", "idp-x", SUBJECT, &["rg-x"]).await;
    sqlx::query("UPDATE agent_identities SET credential_binding = $1 WHERE id = 'agent-x'")
        .bind(binding)
        .execute(pool)
        .await
        .unwrap();
    let state = common::build_community_test_state(pool.clone());
    super::brutor_token_use::seed_token_key(pool, &state, T, 0, "active", None).await;
    let client = redis::Client::open(common::test_redis_url()).unwrap();
    let redis = redis::aio::ConnectionManager::new(client).await.unwrap();
    let policy = RedisPolicy::new(None);
    policy.record(&Read::Policy("noeviction".into()).into());
    let pop = Arc::new(
        PopServices::new(&state.config.public_url)
            .with_nonce_keys(Arc::new(KeyringNonceKeys::new(state.encryption.clone())))
            .with_replay_cache(Arc::new(RedisReplayCache::new(
                Some(
                    brutor_gateway_core::services::cache::usage_state::store::StoreConn::standalone(
                        redis,
                    ),
                ),
                policy,
            ))),
    );
    World {
        state,
        pop,
        _jwks: jwks,
    }
}

struct Answer {
    status: StatusCode,
    body: Value,
    nonce: Option<String>,
}

async fn exchange(w: &World, proof: Option<&str>) -> Answer {
    let exp = common::db_now().unix_seconds() + 600;
    let jwt = mint_token(ISSUER, SUBJECT, "k1", usize::try_from(exp).unwrap());
    let mut request =
        Request::post(auth_token::PATH).header("content-type", "application/x-www-form-urlencoded");
    if let Some(proof) = proof {
        request = request.header("DPoP", proof);
    }
    let request = request.body(Body::from(exchange_form(&jwt, JWT))).unwrap();
    let caller = Caller::detached(
        None,
        axum::http::Method::POST,
        auth_token::PATH,
        w.pop.clone(),
    );
    let tenant = TenantContext {
        tenant_id: T.into(),
        suspended: false,
    };
    let response = auth_token::serve(&w.state, &NoSts, Some(tenant), caller, request).await;
    let status = response.status();
    let nonce = response
        .headers()
        .get("dpop-nonce")
        .map(|v| v.to_str().unwrap().to_string());
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    Answer {
        status,
        body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        nonce,
    }
}

fn htu(w: &World) -> String {
    dpop::expected_htu(&w.state.config.public_url, auth_token::PATH)
}

fn token_nonce(w: &World) -> String {
    dpop_nonce::issue(
        w.pop.nonce_keys().as_ref(),
        T,
        NonceAudience::Token,
        super::common::db_now().unix_seconds(),
    )
    .unwrap()
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_proof_with_the_token_nonce_binds_the_token(pool: PgPool) {
    let w = world(&pool, "any").await;
    let key = Key::new();
    // First, without a nonce: 400 use_dpop_nonce and a fresh token nonce.
    let first = exchange(&w, Some(&key.proof(&htu(&w), None))).await;
    assert_eq!(first.status, StatusCode::BAD_REQUEST, "{}", first.body);
    assert_eq!(first.body["error"], "use_dpop_nonce");
    assert_eq!(first.body["brutor_code"], "dpop_nonce_missing");
    assert!(
        first.body["error_description"]
            .as_str()
            .unwrap()
            .starts_with("use_dpop_nonce: dpop_nonce_missing: ")
    );
    let nonce = first.nonce.expect("a DPoP-Nonce on the 400");
    // Then with it: a DPoP token bound to the proof's key.
    let proof = key.proof(&htu(&w), Some(&nonce));
    let issued = exchange(&w, Some(&proof)).await;
    assert_eq!(issued.status, StatusCode::OK, "{}", issued.body);
    assert_eq!(issued.body["token_type"], "DPoP");
    assert!(issued.nonce.is_some(), "a DPoP-Nonce on the 200");
    let token = issued.body["access_token"].as_str().unwrap();
    let verified = brutor_gateway_core::services::token_service::verify_brutor_token(
        &pool,
        T,
        &w.state.config.public_url,
        token,
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(verified.cnf_jkt.as_deref(), Some(key.jkt().as_str()));
    // The same proof again: replayed.
    let again = exchange(&w, Some(&proof)).await;
    assert_eq!(again.status, StatusCode::BAD_REQUEST);
    assert_eq!(again.body["error"], "invalid_dpop_proof");
    assert_eq!(again.body["brutor_code"], "dpop_replayed");
    // A resource nonce at the token endpoint: the wrong audience.
    let resource = dpop_nonce::issue(
        w.pop.nonce_keys().as_ref(),
        T,
        NonceAudience::Resource,
        super::common::db_now().unix_seconds(),
    )
    .unwrap();
    let wrong = exchange(&w, Some(&key.proof(&htu(&w), Some(&resource)))).await;
    assert_eq!(wrong.body["brutor_code"], "dpop_nonce_wrong_audience");
    // Another htu: invalid_dpop_proof naming the expected URL.
    let elsewhere = exchange(
        &w,
        Some(&key.proof(
            "https://elsewhere.example/v1/auth/token",
            Some(&token_nonce(&w)),
        )),
    )
    .await;
    assert_eq!(elsewhere.body["brutor_code"], "dpop_htu");
    assert!(
        elsewhere.body["error_description"]
            .as_str()
            .unwrap()
            .ends_with(&htu(&w))
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn without_a_proof_a_bearer_token_and_no_nonce(pool: PgPool) {
    let w = world(&pool, "any").await;
    let issued = exchange(&w, None).await;
    assert_eq!(issued.status, StatusCode::OK, "{}", issued.body);
    assert_eq!(issued.body["token_type"], "Bearer");
    assert!(issued.nonce.is_none(), "no DPoP header, no nonce");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_binding_decides_after_the_proof(pool: PgPool) {
    // pop: no proof, no token.
    let w = world(&pool, "pop").await;
    let refused = exchange(&w, None).await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    assert_eq!(refused.body["error"], "invalid_request");
    assert_eq!(refused.body["brutor_code"], "dpop_proof_required");
    // pop with a proof: a DPoP token.
    let key = Key::new();
    let issued = exchange(&w, Some(&key.proof(&htu(&w), Some(&token_nonce(&w))))).await;
    assert_eq!(issued.body["token_type"], "DPoP", "{}", issued.body);
    // pop and a proof without a nonce: the proof is judged first.
    let first = exchange(&w, Some(&key.proof(&htu(&w), None))).await;
    assert_eq!(first.body["brutor_code"], "dpop_nonce_missing");
    // mtls: nothing is issued, with or without a proof.
    sqlx::query("UPDATE agent_identities SET credential_binding = 'mtls' WHERE id = 'agent-x'")
        .execute(&pool)
        .await
        .unwrap();
    brutor_gateway_core::services::verified_token_cache::invalidate_all();
    for proof in [None, Some(key.proof(&htu(&w), Some(&token_nonce(&w))))] {
        let refused = exchange(&w, proof.as_deref()).await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
        assert_eq!(refused.body["brutor_code"], "credential_binding_mtls");
        assert_eq!(refused.nonce.is_some(), proof.is_some());
    }
}
