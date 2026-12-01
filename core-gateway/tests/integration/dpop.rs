// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! DPoP proofs (RFC 9449) on Brutor tokens, through `authenticate_request`
//! with a real Postgres and a real Redis: a bound token with a valid proof is
//! `workload_pop`; the same proof again is a replay; a bound token as a
//! Bearer, an unbound one with the DPoP scheme, and an API key with the DPoP
//! scheme are refused, never downgraded; a proof without a current server
//! nonce is answered `use_dpop_nonce` and writes no replay key; a Redis whose
//! eviction policy is not known refuses (fail closed); the agent's credential
//! binding admits or refuses the form; and the answer layer puts the
//! `DPoP-Nonce` and the RFC 9449 challenge on a DPoP request's answer, and
//! nothing on a Bearer one.

use std::sync::Arc;

use axum::http::{HeaderMap, HeaderValue, Method};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::EncodingKey;
use serde_json::{Value, json};
use sqlx::PgPool;

use brutor_gateway_core::models::auth::{CredentialAssurance, CredentialKind};
use brutor_gateway_core::routes::request::Caller;
use brutor_gateway_core::services::AppState;
use brutor_gateway_core::services::auth::{self, AuthError};
use brutor_gateway_core::services::dpop::{self, PopServices, ProofRefusal};
use brutor_gateway_core::services::dpop_nonce::{
    self, KeyringNonceKeys, NonceAudience, NonceRefusal,
};
use brutor_gateway_core::services::dpop_replay::RedisReplayCache;
use brutor_gateway_core::services::redis_policy::{Read, RedisPolicy};
use brutor_gateway_core::services::refused_agent_credential::{self as refused, Recorder};
use brutor_gateway_core::services::token_service::{brutor_token, signing_keys};

use super::brutor_token_use::{PUBLIC_URL, TEST_EC_KEYS, kid, seed_token_key};
use super::common;

const T: &str = "t-dpop";
const AGENT: &str = "agent-dpop";
const RG: &str = "rg-dpop";
const PATH: &str = "/v1/chat/completions";

/// The agent's own DPoP key.
struct ClientKey {
    key: super::common::session_keys::EcKey,
    jwk: Value,
}

impl ClientKey {
    fn new() -> Self {
        let key = super::common::session_keys::EcKey::generate();
        let jwk = key.jwk.clone();
        Self { key, jwk }
    }

    fn jkt(&self) -> String {
        dpop::jwk_thumbprint(self.jwk.as_object().unwrap()).unwrap()
    }

    /// A proof for `method` `htu`, bound to `access_token`, with `nonce`.
    fn proof(&self, method: &str, htu: &str, access_token: &str, nonce: Option<&str>) -> String {
        let header = json!({"typ": "dpop+jwt", "alg": "ES256", "jwk": self.jwk});
        let mut payload = json!({
            "jti": uuid::Uuid::new_v4().to_string(),
            "htm": method,
            "htu": htu,
            "iat": super::common::db_now().unix_seconds(),
            "ath": dpop::access_token_hash(access_token),
        });
        if let Some(nonce) = nonce {
            payload["nonce"] = json!(nonce);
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
    state: AppState,
    pop: Arc<PopServices>,
    policy: Arc<RedisPolicy>,
    redis: redis::aio::ConnectionManager,
}

async fn redis() -> redis::aio::ConnectionManager {
    let client = redis::Client::open(common::test_redis_url()).expect("TEST_REDIS_URL");
    redis::aio::ConnectionManager::new(client)
        .await
        .expect("the test Redis answers")
}

async fn world(pool: &PgPool, binding: &str) -> World {
    signing_keys::clear_cache();
    common::seed_tenant(pool, T).await;
    common::seed_resource_group(pool, RG, T).await;
    sqlx::query(
        "INSERT INTO agent_identities (id, tenant_id, name, source, enabled, status, default_deny, \
         credential_binding) VALUES ($1, $2, 'screener', 'manual', true, 'active', false, $3)",
    )
    .bind(AGENT)
    .bind(T)
    .bind(binding)
    .execute(pool)
    .await
    .expect("an agent");
    sqlx::query(
        "INSERT INTO resource_group_agent_members (id, tenant_id, agent_id, group_id) \
         VALUES ((SELECT COALESCE(MAX(id), 0) + 1 FROM resource_group_agent_members), $1, $2, $3)",
    )
    .bind(T)
    .bind(AGENT)
    .bind(RG)
    .execute(pool)
    .await
    .expect("a membership");
    let state = common::new_state(pool.clone());
    seed_token_key(pool, &state, T, 0, "active", None).await;
    let redis = redis().await;
    let policy = RedisPolicy::new(None);
    policy.record(&Read::Policy("noeviction".into()).into());
    let pop = Arc::new(
        PopServices::new(PUBLIC_URL)
            .with_nonce_keys(Arc::new(KeyringNonceKeys::new(state.encryption.clone())))
            .with_replay_cache(Arc::new(RedisReplayCache::new(
                Some(
                    brutor_gateway_core::services::cache::usage_state::store::StoreConn::standalone(
                        redis.clone(),
                    ),
                ),
                policy.clone(),
            ))),
    );
    World {
        state,
        pop,
        policy,
        redis,
    }
}

/// A Brutor token of the agent, bound to `jkt` when given.
fn brutor(jkt: Option<String>) -> String {
    let now = common::db_now().unix_seconds();
    let grant = brutor_token::Grant {
        tenant_id: T,
        agent_id: AGENT,
        acting_group_id: RG,
        idp_server_id: "idp-dpop",
        parent_subject: "spiffe://example.org/screener",
        parent_exp: Some(now + 900),
        policy_max_token_lifetime_s: 3600,
    };
    let (mut claims, _) =
        brutor_token::claims(PUBLIC_URL, &grant, now, &brutor_token::new_jti()).unwrap();
    claims.cnf = jkt.map(|jkt| brutor_token::Confirmation { jkt });
    let key = EncodingKey::from_ec_pem(TEST_EC_KEYS[0].0.as_bytes()).unwrap();
    brutor_token::sign(kid(0), &key, &claims).unwrap()
}

fn htu() -> String {
    dpop::expected_htu(PUBLIC_URL, PATH)
}

fn nonce(w: &World) -> String {
    dpop_nonce::issue(
        w.pop.nonce_keys().as_ref(),
        T,
        NonceAudience::Resource,
        super::common::db_now().unix_seconds(),
    )
    .unwrap()
}

/// Authenticate `headers` as a request to `PATH` would be.
async fn authenticate(
    w: &World,
    headers: HeaderMap,
) -> Result<brutor_gateway_core::models::auth::AuthContext, AuthError> {
    let caller = Caller::detached(None, Method::POST, PATH, w.pop.clone());
    let scope = refused::RequestScope::new(
        PATH,
        &w.state.route_surfaces,
        Arc::new(Recorder::for_instance(PUBLIC_URL)),
    );
    refused::scope(
        scope,
        auth::authenticate_request(
            &headers,
            T,
            &w.state.db,
            &w.state.credential_verifiers,
            &caller,
            true,
        ),
    )
    .await
}

fn headers(authorization: &str, proof: Option<&str>) -> HeaderMap {
    let mut h = HeaderMap::new();
    h.insert(
        "authorization",
        HeaderValue::from_str(authorization).unwrap(),
    );
    if let Some(proof) = proof {
        h.insert("dpop", HeaderValue::from_str(proof).unwrap());
    }
    h
}

fn invalid_token_reason(e: &AuthError) -> String {
    match e {
        AuthError::InvalidToken(why) => why.split(':').next().unwrap_or_default().to_string(),
        other => panic!("not invalid_token: {other:?}"),
    }
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_bound_token_with_its_proof_is_workload_pop_once(pool: PgPool) {
    let w = world(&pool, "any").await;
    let key = ClientKey::new();
    let token = brutor(Some(key.jkt()));
    let proof = key.proof("POST", &htu(), &token, Some(&nonce(&w)));
    let ctx = authenticate(&w, headers(&format!("DPoP {token}"), Some(&proof)))
        .await
        .expect("a bound token with its proof");
    assert_eq!(ctx.credential_kind, CredentialKind::BrutorToken);
    assert_eq!(
        ctx.credential_assurance,
        Some(CredentialAssurance::WorkloadPop)
    );
    assert_eq!(
        ctx.credential_detail.possession.dpop_jkt.as_deref(),
        Some(key.jkt().as_str())
    );
    assert!(ctx.is_workload_agent());
    // The same proof again: a replay.
    let again = authenticate(&w, headers(&format!("DPoP {token}"), Some(&proof)))
        .await
        .unwrap_err();
    assert!(
        matches!(again, AuthError::InvalidDpopProof(ProofRefusal::Replayed)),
        "{again:?}"
    );
    assert_eq!(again.status_code().as_u16(), 401);
    // The scheme is case-insensitive.
    let proof = key.proof("POST", &htu(), &token, Some(&nonce(&w)));
    assert!(
        authenticate(&w, headers(&format!("dpop {token}"), Some(&proof)))
            .await
            .is_ok()
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn no_scheme_downgrades_a_binding(pool: PgPool) {
    let w = world(&pool, "any").await;
    let key = ClientKey::new();
    let bound = brutor(Some(key.jkt()));
    let unbound = brutor(None);
    // A bound token as a Bearer, even with a valid proof beside it.
    let proof = key.proof("POST", &htu(), &bound, Some(&nonce(&w)));
    for proof in [None, Some(proof.as_str())] {
        let e = authenticate(&w, headers(&format!("Bearer {bound}"), proof))
            .await
            .unwrap_err();
        assert_eq!(invalid_token_reason(&e), "dpop_bound_token_as_bearer");
    }
    // An unbound token with the DPoP scheme.
    let proof = key.proof("POST", &htu(), &unbound, Some(&nonce(&w)));
    let e = authenticate(&w, headers(&format!("DPoP {unbound}"), Some(&proof)))
        .await
        .unwrap_err();
    assert_eq!(invalid_token_reason(&e), "token_not_dpop_bound");
    // An API key with the DPoP scheme.
    let e = authenticate(&w, headers("DPoP sk_brutor_api_not-a-key", Some(&proof)))
        .await
        .unwrap_err();
    assert_eq!(invalid_token_reason(&e), "token_not_dpop_bound");
    // The unbound token as a Bearer: workload, no possession.
    let ctx = authenticate(&w, headers(&format!("Bearer {unbound}"), None))
        .await
        .expect("an unbound Bearer token");
    assert_eq!(
        ctx.credential_assurance,
        Some(CredentialAssurance::Workload)
    );
    assert!(!ctx.credential_detail.possession.is_proven());
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_proof_without_a_current_nonce_is_answered_use_dpop_nonce_and_writes_nothing(
    pool: PgPool,
) {
    let w = world(&pool, "any").await;
    let key = ClientKey::new();
    let token = brutor(Some(key.jkt()));
    let mut redis = w.redis.clone();
    for (nonce, want) in [
        (None, NonceRefusal::Missing),
        (
            Some("n1.AAAAAA.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string()),
            NonceRefusal::Invalid,
        ),
        (
            Some(
                dpop_nonce::issue(
                    w.pop.nonce_keys().as_ref(),
                    T,
                    NonceAudience::Token,
                    super::common::db_now().unix_seconds(),
                )
                .unwrap(),
            ),
            NonceRefusal::WrongAudience,
        ),
    ] {
        let proof = key.proof("POST", &htu(), &token, nonce.as_deref());
        let e = authenticate(&w, headers(&format!("DPoP {token}"), Some(&proof)))
            .await
            .unwrap_err();
        assert!(
            matches!(e, AuthError::UseDpopNonce(r) if r == want),
            "{e:?}"
        );
        assert!(e.to_string().starts_with("use_dpop_nonce: "), "{e}");
        // Nothing of the proof was written to the replay cache.
        let (header, payload) = {
            let mut parts = proof.split('.');
            (
                parts.next().unwrap().to_string(),
                parts.next().unwrap().to_string(),
            )
        };
        let _ = header;
        let claims: Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap();
        let replay_key = dpop::replay_key(T, &key.jkt(), claims["jti"].as_str().unwrap());
        let exists: bool = redis::cmd("EXISTS")
            .arg(&replay_key)
            .query_async(&mut redis)
            .await
            .unwrap();
        assert!(!exists, "a nonce refusal wrote its replay key");
    }
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_redis_that_may_evict_refuses_every_proof(pool: PgPool) {
    let w = world(&pool, "any").await;
    w.policy.record(&Read::Policy("allkeys-lru".into()).into());
    let key = ClientKey::new();
    let token = brutor(Some(key.jkt()));
    let proof = key.proof("POST", &htu(), &token, Some(&nonce(&w)));
    let e = authenticate(&w, headers(&format!("DPoP {token}"), Some(&proof)))
        .await
        .unwrap_err();
    assert!(matches!(e, AuthError::DpopReplayCacheUnavailable), "{e:?}");
    assert_eq!(e.status_code().as_u16(), 503);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_credential_binding_admits_or_refuses_the_form(pool: PgPool) {
    // pop: a Bearer token is refused, a DPoP-bound one is admitted.
    let w = world(&pool, "pop").await;
    let key = ClientKey::new();
    let unbound = brutor(None);
    let e = authenticate(&w, headers(&format!("Bearer {unbound}"), None))
        .await
        .unwrap_err();
    match &e {
        AuthError::CredentialBindingRequired(refused) => {
            assert_eq!(refused.agent_id, AGENT);
            assert_eq!(refused.to_json()["required"], "pop");
            assert_eq!(refused.to_json()["presented"], "bearer");
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(e.status_code().as_u16(), 403);
    assert_eq!(
        e.to_string(),
        "CREDENTIAL_BINDING_REQUIRED: Agent 'screener' must authenticate with proof of \
         possession; this request presented a bearer token"
    );
    let bound = brutor(Some(key.jkt()));
    let proof = key.proof("POST", &htu(), &bound, Some(&nonce(&w)));
    assert!(
        authenticate(&w, headers(&format!("DPoP {bound}"), Some(&proof)))
            .await
            .is_ok()
    );
    // mtls: even a DPoP-bound token with its proof is refused without a
    // certificate.
    sqlx::query("UPDATE agent_identities SET credential_binding = 'mtls' WHERE id = $1")
        .bind(AGENT)
        .execute(&pool)
        .await
        .unwrap();
    brutor_gateway_core::services::verified_token_cache::invalidate_all();
    let proof = key.proof("POST", &htu(), &bound, Some(&nonce(&w)));
    let e = authenticate(&w, headers(&format!("DPoP {bound}"), Some(&proof)))
        .await
        .unwrap_err();
    assert!(
        matches!(e, AuthError::CredentialBindingRequired(_)),
        "{e:?}"
    );
}

/// The answer layer: a DPoP request's answer carries a fresh resource nonce
/// and, on a 401, the RFC 9449 challenge; a Bearer request's answer carries
/// no nonce.
#[sqlx::test(migrations = "./tests/migrations")]
async fn the_answers_carry_the_nonce_and_the_challenge(pool: PgPool) {
    use axum::body::Body;
    use axum::response::IntoResponse;
    use tower::ServiceExt;
    let w = Arc::new(world(&pool, "any").await);
    let app = {
        let pop = w.pop.clone();
        let w = w.clone();
        axum::Router::new()
            .route(
                PATH,
                axum::routing::post(move |headers: HeaderMap| {
                    let w = w.clone();
                    async move {
                        match authenticate(&w, headers).await {
                            Ok(_) => axum::http::StatusCode::OK.into_response(),
                            Err(e) => (e.status_code(), e.to_string()).into_response(),
                        }
                    }
                }),
            )
            .layer(axum::middleware::from_fn_with_state(pop, dpop::pop_answers))
    };
    let key = ClientKey::new();
    let token = brutor(Some(key.jkt()));
    let send = |h: HeaderMap| {
        let app = app.clone();
        async move {
            let mut req = axum::http::Request::post(PATH).body(Body::empty()).unwrap();
            *req.headers_mut() = h;
            app.oneshot(req).await.unwrap()
        }
    };
    // No nonce: 401 use_dpop_nonce, the challenge, a fresh nonce.
    let proof = key.proof("POST", &htu(), &token, None);
    let r = send(headers(&format!("DPoP {token}"), Some(&proof))).await;
    assert_eq!(r.status(), 401);
    assert_eq!(
        r.headers()["www-authenticate"],
        r#"DPoP error="use_dpop_nonce", error_description="dpop_nonce_missing", algs="ES256 EdDSA""#
    );
    let fresh = r.headers()["dpop-nonce"].to_str().unwrap().to_string();
    // The retry with that nonce: 200, with a nonce again.
    let proof = key.proof("POST", &htu(), &token, Some(&fresh));
    let r = send(headers(&format!("DPoP {token}"), Some(&proof))).await;
    assert_eq!(r.status(), 200);
    assert!(r.headers().contains_key("dpop-nonce"));
    // A Bearer request: no nonce header at all.
    let r = send(headers(&format!("Bearer {}", brutor(None)), None)).await;
    assert_eq!(r.status(), 200);
    assert!(!r.headers().contains_key("dpop-nonce"));
    // A wrong htu: invalid_dpop_proof with its challenge.
    let proof = key.proof(
        "POST",
        "https://elsewhere.example/v1/x",
        &token,
        Some(&fresh),
    );
    let r = send(headers(&format!("DPoP {token}"), Some(&proof))).await;
    assert_eq!(r.status(), 401);
    assert_eq!(
        r.headers()["www-authenticate"],
        r#"DPoP algs="ES256 EdDSA", error="invalid_dpop_proof", error_description="dpop_htu""#
    );
}

/// Two replicas sharing one keyring accept each other's nonces; one with
/// another keyring root refuses them.
#[sqlx::test(migrations = "./tests/migrations")]
async fn replicas_sharing_a_keyring_accept_each_others_nonces(pool: PgPool) {
    let w = world(&pool, "any").await;
    let now = super::common::db_now().unix_seconds();
    let other_replica = KeyringNonceKeys::new(w.state.encryption.clone());
    let nonce = dpop_nonce::issue(&other_replica, T, NonceAudience::Resource, now).unwrap();
    assert!(
        dpop_nonce::check(
            w.pop.nonce_keys().as_ref(),
            T,
            NonceAudience::Resource,
            Some(&json!(nonce)),
            now
        )
        .is_ok()
    );
    let elsewhere = KeyringNonceKeys::new(
        brutor_gateway_core::services::encryption::EncryptionService::new(
            "another-installation-master-key-0123456789",
        ),
    );
    let foreign = dpop_nonce::issue(&elsewhere, T, NonceAudience::Resource, now).unwrap();
    assert_eq!(
        dpop_nonce::check(
            w.pop.nonce_keys().as_ref(),
            T,
            NonceAudience::Resource,
            Some(&json!(foreign)),
            now
        )
        .unwrap_err(),
        dpop_nonce::NonceCheckError::Refused(NonceRefusal::Invalid)
    );
}

/// The application over the world's state, its possession services in it.
fn application(w: World) -> axum::Router {
    let World { mut state, pop, .. } = w;
    state.pop = pop;
    state.config.public_url = PUBLIC_URL.to_string();
    // A Brutor token is verified against the request's public URL, which
    // the recorder carries into the request.
    state.refused_credentials = Arc::new(Recorder::for_instance(PUBLIC_URL));
    brutor_gateway_core::app::router(Arc::new(state)).expect("the application")
}

/// What the application answers on `GET /v1/proxy/llm/models` (the route the
/// demo's probes and the SDK's live test authenticate on): status,
/// `DPoP-Nonce`, body.
async fn models(app: &axum::Router, headers: HeaderMap) -> (u16, Option<String>, String) {
    use tower::ServiceExt;
    let mut request = axum::http::Request::get("/v1/proxy/llm/models")
        .header("x-tenant-id", T)
        .body(axum::body::Body::empty())
        .unwrap();
    request.headers_mut().extend(headers);
    request
        .extensions_mut()
        .insert(axum::extract::ConnectInfo(std::net::SocketAddr::from((
            [127, 0, 0, 1],
            55555,
        ))));
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status().as_u16();
    let nonce = response
        .headers()
        .get("dpop-nonce")
        .map(|v| v.to_str().unwrap().to_string());
    let bytes = http_body_util::BodyExt::collect(response.into_body())
        .await
        .unwrap()
        .to_bytes();
    (status, nonce, String::from_utf8_lossy(&bytes).to_string())
}

/// The model list holds an agent to its credential binding and to DPoP: a
/// bearer of a `pop`-bound agent is refused, the DPoP-bound token without a
/// nonce is answered `use_dpop_nonce` with one, and with it is served.
#[sqlx::test(migrations = "./tests/migrations")]
async fn the_model_list_applies_the_binding_and_dpop(pool: PgPool) {
    let htu = dpop::expected_htu(PUBLIC_URL, "/v1/proxy/llm/models");
    let w = world(&pool, "pop").await;
    let resource_nonce = nonce(&w);
    let app = application(w);
    // Bearer of an agent bound to proof of possession: 403, the binding named.
    let (status, _, body) = models(&app, headers(&format!("Bearer {}", brutor(None)), None)).await;
    assert_eq!(status, 403, "{body}");
    assert!(body.contains("CREDENTIAL_BINDING_REQUIRED"), "{body}");
    assert!(body.contains("credential_binding"), "{body}");
    // The bound token with a proof and no nonce: 401 use_dpop_nonce, a nonce.
    let key = ClientKey::new();
    let token = brutor(Some(key.jkt()));
    let proof = key.proof("GET", &htu, &token, None);
    let (status, fresh, body) = models(&app, headers(&format!("DPoP {token}"), Some(&proof))).await;
    assert_eq!(status, 401, "{body}");
    assert!(body.contains("use_dpop_nonce"), "{body}");
    assert!(fresh.is_some(), "a fresh DPoP-Nonce");
    // With the resource nonce: authenticated (the list itself).
    let proof = key.proof("GET", &htu, &token, Some(&resource_nonce));
    let (status, _, body) = models(&app, headers(&format!("DPoP {token}"), Some(&proof))).await;
    assert_eq!(status, 200, "{body}");
}
