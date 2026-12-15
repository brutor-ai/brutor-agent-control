// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! A DPoP-bound call through a virtual MCP server, over a real loopback, on
//! a real Postgres and Redis.
//!
//! The client's proof is verified at the virtual route, against the virtual
//! route (`htu`, `htm`, `iat`, nonce, `ath`, `cnf.jkt`, replay), and never
//! forwarded: the virtual route proves its verification to the member with
//! a carried possession (`services::carried_possession`), single use, bound
//! to the member, the token, its key and its agent. An agent whose binding
//! requires proof of possession is served through the virtual server; every
//! stolen, replayed, misbound or unnonced proof is refused there; and a
//! carried possession is refused at any other member, for any other token,
//! in any other tenant, beside a proof, or a second time.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::EncodingKey;
use reqwest::StatusCode;
use serde_json::{Value, json};
use sqlx::PgPool;
use wiremock::matchers::{body_partial_json, method};
use wiremock::{Mock, MockServer, ResponseTemplate};

use brutor_gateway_core::config::AppConfig;
use brutor_gateway_core::services::carried_possession;
use brutor_gateway_core::services::dpop;
use brutor_gateway_core::services::dpop_nonce::{self, NonceAudience};
use brutor_gateway_core::services::token_service::{brutor_token, signing_keys};

use super::brutor_token_use::{PUBLIC_URL, TEST_EC_KEYS, kid, seed_token_key};
use crate::common;

pub(super) const T: &str = "tenant-vdp";
pub(super) const T2: &str = "tenant-vdp-2";
pub(super) const RG: &str = "rg-vdp";
const RG2: &str = "rg-vdp-2";
pub(super) const AGENT: &str = "agent-vdp";
/// Another agent of [`T`], in [`RG`], bound to proof of possession.
const AGENT_B: &str = "agent-vdp-b";
/// An agent of [`T2`], in [`RG2`], bound to proof of possession.
const AGENT2: &str = "agent-vdp-t2";
pub(super) const A: &str = "ms-vdp-a";
pub(super) const B: &str = "ms-vdp-b";
pub(super) const VS: &str = "vs-vdp";
pub(super) const VS2: &str = "vs-vdp-2";
pub(super) const SAME: &str = "get_customer";
const VIA_A: &str = "a_get_customer";

/// The agent's own DPoP key.
struct ClientKey {
    key: common::session_keys::EcKey,
    jwk: Value,
}

/// What a proof says, each field changeable.
struct Proof<'a> {
    htm: &'a str,
    htu: String,
    ath: Option<String>,
    nonce: Option<String>,
}

impl ClientKey {
    fn new() -> Self {
        let key = common::session_keys::EcKey::generate();
        let jwk = key.jwk.clone();
        Self { key, jwk }
    }

    fn jkt(&self) -> String {
        dpop::jwk_thumbprint(self.jwk.as_object().unwrap()).unwrap()
    }

    fn sign(&self, p: &Proof<'_>) -> String {
        let header = json!({"typ": "dpop+jwt", "alg": "ES256", "jwk": self.jwk});
        let mut payload = json!({
            "jti": uuid::Uuid::new_v4().to_string(),
            "htm": p.htm,
            "htu": p.htu,
            "iat": common::db_now().unix_seconds(),
        });
        if let Some(ath) = &p.ath {
            payload["ath"] = json!(ath);
        }
        if let Some(nonce) = &p.nonce {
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

pub(super) struct World {
    pub(super) base: String,
    pub(super) state: brutor_gateway_core::services::SharedState,
    pub(super) upstream: MockServer,
    /// The gateway's application, to serve on another listener too.
    pub(super) app: axum::Router,
}

async fn upstream() -> MockServer {
    let mock = MockServer::start().await;
    Mock::given(method("POST"))
        .and(body_partial_json(json!({"method": "tools/call"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0", "id": 1,
            "result": {"content": [{"type": "text", "text": "served by A"}]}
        })))
        .mount(&mock)
        .await;
    mock
}

fn capabilities(server: &str) -> Value {
    json!({
        "tools": [{"server_id": server, "capability_name": SAME, "exposed_name": VIA_A,
                   "tool_def": {"name": SAME, "inputSchema": {"type": "object"}}}],
        "resources": [],
        "prompts": [],
        "mappings": {
            "tools": {VIA_A: {"server_id": server, "capability_name": SAME}},
            "resources": {},
            "prompts": {},
        },
    })
}

async fn virtual_server(pool: &PgPool, id: &str, member: &str) {
    sqlx::query(
        "INSERT INTO virtual_servers (id, tenant_id, name, capabilities, owner, enabled) \
         VALUES ($1, $2, $1, $3, 'tenant', true)",
    )
    .bind(id)
    .bind(T)
    .bind(sqlx::types::Json(capabilities(member)))
    .execute(pool)
    .await
    .expect("the virtual server");
    sqlx::query(
        "INSERT INTO server_configs (id, tenant_id, name, priority, is_default, enabled, \
         usage_count, virtual_server_id) VALUES ($1, $2, $1, 0, false, true, 0, $3)",
    )
    .bind(format!("sc-{id}"))
    .bind(T)
    .bind(id)
    .execute(pool)
    .await
    .expect("the virtual server's configuration");
    common::bind_server_config_to_rg(pool, &format!("sc-{id}"), RG).await;
}

/// A `pop`-bound agent `agent` of `tenant`, a member of `group`.
async fn pop_agent(pool: &PgPool, tenant: &str, agent: &str, group: &str) {
    sqlx::query(
        "INSERT INTO agent_identities (id, tenant_id, name, source, enabled, status, default_deny, \
         credential_binding) VALUES ($1, $2, $1, 'manual', true, 'active', false, 'pop')",
    )
    .bind(agent)
    .bind(tenant)
    .execute(pool)
    .await
    .expect("an agent");
    membership(pool, tenant, agent, group).await;
}

pub(super) async fn membership(pool: &PgPool, tenant: &str, agent: &str, group: &str) {
    sqlx::query(
        "INSERT INTO resource_group_agent_members (id, tenant_id, agent_id, group_id) \
         VALUES ((SELECT COALESCE(MAX(id), 0) + 1 FROM resource_group_agent_members), $1, $2, $3)",
    )
    .bind(tenant)
    .bind(agent)
    .bind(group)
    .execute(pool)
    .await
    .expect("a membership");
}

/// [`A`], [`B`], [`VS`] (over A) and [`VS2`] (over B) granted to [`RG`];
/// [`AGENT`] and [`AGENT_B`] members, bound to proof of possession;
/// [`AGENT2`] the same in [`T2`]. The gateway serves on a real port at
/// [`PUBLIC_URL`] with the suite's Redis.
async fn world(pool: &PgPool) -> World {
    world_with(pool, None).await
}

/// [`world`], its certificates verified against `trust` when given.
pub(super) async fn world_with(
    pool: &PgPool,
    trust: Option<std::sync::Arc<dyn brutor_gateway_core::mtls::CertificateTrust>>,
) -> World {
    signing_keys::clear_cache();
    let upstream = upstream().await;
    common::seed_tenant(pool, T).await;
    common::seed_tenant(pool, T2).await;
    common::seed_resource_group(pool, RG, T).await;
    common::seed_resource_group(pool, RG2, T2).await;
    pop_agent(pool, T, AGENT, RG).await;
    pop_agent(pool, T, AGENT_B, RG).await;
    pop_agent(pool, T2, AGENT2, RG2).await;
    for server in [A, B] {
        common::seed_mcp_server_with_base_url(pool, server, T, server, &upstream.uri()).await;
        common::seed_server_config(pool, &format!("sc-{server}"), T, server).await;
        common::bind_server_config_to_rg(pool, &format!("sc-{server}"), RG).await;
    }
    virtual_server(pool, VS, A).await;
    virtual_server(pool, VS2, B).await;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("a port");
    let addr = listener.local_addr().expect("the port");
    let client = redis::Client::open(common::test_redis_url()).expect("redis url");
    let redis = redis::aio::ConnectionManager::new(client)
        .await
        .expect("the test Redis answers");
    let mut config = AppConfig::for_test("postgresql://placeholder/replaced".to_string());
    config.public_url = PUBLIC_URL.to_string();
    config.listen_addr = addr.to_string();
    let mut state = brutor_gateway_core::services::AppState::new(
        config,
        pool.clone(),
        Some(redis),
        reqwest::Client::new(),
        brutor_gateway_core::services::upstream_send::ProviderClient::for_local_upstreams()
            .expect("a provider client"),
        brutor_gateway_core::services::telemetry::TelemetryState {
            prometheus_handle: None,
        },
    );
    // The test Redis runs `noeviction`: confirmed as the readiness task
    // would read it, so the replay cache answers.
    state.redis_policy.record(
        &brutor_gateway_core::services::redis_policy::Read::Policy("noeviction".into()).into(),
    );
    if let Some(trust) = trust {
        // The gateway's own possession services (its keyring, its replay
        // cache), with the test's certificate trust.
        state.pop = std::sync::Arc::new(
            brutor_gateway_core::services::dpop::PopServices::for_state(
                &state.config,
                &state.encryption,
                state.redis.clone(),
                state.redis_policy.clone(),
            )
            .with_trust(trust),
        );
    }
    seed_token_key(pool, &state, T, 0, "active", None).await;
    seed_token_key(pool, &state, T2, 1, "active", None).await;
    let gateway = common::compose(state, crate::composition::extensions());
    let app = gateway.app;
    let served = app.clone();
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await
        .expect("serve");
    });
    World {
        base: format!("http://{addr}"),
        state: gateway.state,
        upstream,
        app: served,
    }
}

/// A Brutor token of `agent` in `tenant`, signed with test key `n`, bound
/// to `jkt`.
pub(super) fn token_of(tenant: &str, n: usize, agent: &str, jkt: &str) -> String {
    let group = if tenant == T2 { RG2 } else { RG };
    token_in(tenant, n, agent, group, Some(jkt))
}

/// A Brutor token of `agent` acting in `group` of `tenant`, signed with
/// test key `n`, bound to `jkt` when given.
fn token_in(tenant: &str, n: usize, agent: &str, group: &str, jkt: Option<&str>) -> String {
    let now = common::db_now().unix_seconds();
    let grant = brutor_token::Grant {
        tenant_id: tenant,
        agent_id: agent,
        acting_group_id: group,
        idp_server_id: "idp-vdp",
        parent_subject: "spiffe://example.org/screener",
        parent_exp: Some(now + 900),
        policy_max_token_lifetime_s: 3600,
    };
    let (mut claims, _) =
        brutor_token::claims(PUBLIC_URL, &grant, now, &brutor_token::new_jti()).unwrap();
    claims.cnf = jkt.map(|jkt| brutor_token::Confirmation {
        jkt: jkt.to_string(),
    });
    let key = EncodingKey::from_ec_pem(TEST_EC_KEYS[n].0.as_bytes()).unwrap();
    brutor_token::sign(kid(n), &key, &claims).unwrap()
}

fn token(key: &ClientKey) -> String {
    token_of(T, 0, AGENT, &key.jkt())
}

pub(super) fn vmcp_path(vs: &str) -> String {
    format!("/v1/proxy/vmcp/{vs}")
}

pub(super) fn mcp_path(server: &str) -> String {
    format!("/v1/proxy/mcp/{server}")
}

fn htu(path: &str) -> String {
    dpop::expected_htu(PUBLIC_URL, path)
}

/// The tenant's current resource nonce, issued at `now` + `shift` seconds.
fn nonce_at(w: &World, tenant: &str, shift: i64) -> String {
    dpop_nonce::issue(
        w.state.pop.nonce_keys().as_ref(),
        tenant,
        NonceAudience::Resource,
        common::db_now().unix_seconds() + shift,
    )
    .unwrap()
}

fn nonce(w: &World) -> String {
    nonce_at(w, T, 0)
}

/// A proof of `key` for `POST path`, bound to `token`, with the nonce.
fn good(w: &World, path: &str, token: &str) -> Proof<'static> {
    Proof {
        htm: "POST",
        htu: htu(path),
        ath: Some(dpop::access_token_hash(token)),
        nonce: Some(nonce(w)),
    }
}

pub(super) fn call() -> Value {
    json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
           "params": {"name": VIA_A, "arguments": {}}})
}

pub(super) fn member_call() -> Value {
    json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
           "params": {"name": SAME, "arguments": {}}})
}

/// `POST path` with `DPoP token`, the proof (if any) and extra headers.
async fn send(
    w: &World,
    tenant: &str,
    path: &str,
    token: &str,
    proof: Option<&str>,
    extra: &[(&str, &str)],
    body: Value,
) -> (StatusCode, String) {
    send_as(
        w,
        &format!("DPoP {token}"),
        tenant,
        path,
        proof,
        extra,
        body,
    )
    .await
}

/// [`send`] with `authorization` as the whole `Authorization` header.
async fn send_as(
    w: &World,
    authorization: &str,
    tenant: &str,
    path: &str,
    proof: Option<&str>,
    extra: &[(&str, &str)],
    body: Value,
) -> (StatusCode, String) {
    let mut req = reqwest::Client::new()
        .post(format!("{}{path}", w.base))
        .header("authorization", authorization)
        .header("x-tenant-id", tenant)
        .header("accept", "application/json");
    if let Some(proof) = proof {
        req = req.header("dpop", proof);
    }
    for (k, v) in extra {
        req = req.header(*k, *v);
    }
    let resp = req.json(&body).send().await.expect("the gateway answers");
    let status = resp.status();
    (status, resp.text().await.expect("a body"))
}

pub(super) async fn upstream_calls(w: &World) -> usize {
    w.upstream
        .received_requests()
        .await
        .unwrap_or_default()
        .len()
}

/// A carried possession as the gateway makes one for `member`, `token` and
/// `jkt` in `tenant`: what a capture of the loopback would hold.
fn record(w: &World, tenant: &str, member: &str, token: &str, jkt: &str) -> String {
    record_of(w, tenant, member, token, jkt, AGENT)
}

/// [`record`] for `agent`.
fn record_of(w: &World, tenant: &str, member: &str, token: &str, jkt: &str, agent: &str) -> String {
    made(
        w,
        tenant,
        &carried_possession::Delegation {
            agent_id: agent,
            ..delegation(member, token, jkt)
        },
    )
}

/// What the gateway makes [`VS`]'s `POST` call of `member` with `token`
/// (bound to `jkt`) of [`AGENT`] from.
fn delegation<'a>(
    member: &'a str,
    token: &'a str,
    jkt: &'a str,
) -> carried_possession::Delegation<'a> {
    carried_possession::Delegation {
        virtual_server_id: VS,
        member_server_id: member,
        htm: "POST",
        access_token: token,
        jkt,
        agent_id: AGENT,
    }
}

/// The record the gateway makes of `d` in `tenant`.
fn made(w: &World, tenant: &str, d: &carried_possession::Delegation<'_>) -> String {
    carried_possession::header(&w.state.encryption, tenant, d).expect("a record")
}

// ---------------------------------------------------------------------------
// The happy path
// ---------------------------------------------------------------------------

/// A DPoP-bound call of a `pop`-bound agent through the virtual server is
/// served by the member, and the client's proof never reaches it.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_dpop_bound_call_through_a_virtual_server_is_served(pool: PgPool) {
    let w = world(&pool).await;
    let key = ClientKey::new();
    let token = token(&key);
    // The direct call of the member, as a control.
    let proof = key.sign(&good(&w, &mcp_path(A), &token));
    let (status, body) = send(
        &w,
        T,
        &mcp_path(A),
        &token,
        Some(&proof),
        &[],
        member_call(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "direct: {body}");
    assert!(body.contains("served by A"), "{body}");
    // Through the virtual server.
    let proof = key.sign(&good(&w, &vmcp_path(VS), &token));
    let (status, body) = send(&w, T, &vmcp_path(VS), &token, Some(&proof), &[], call()).await;
    assert_eq!(status, StatusCode::OK, "through the virtual server: {body}");
    assert!(body.contains("served by A"), "{body}");
    // Nothing of the client's proof or of the record left the gateway.
    for request in w.upstream.received_requests().await.unwrap_or_default() {
        for name in ["dpop", carried_possession::HEADER, "authorization"] {
            assert!(
                !request.headers.contains_key(name),
                "{name} reached the upstream"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// The client's proof, at the virtual route
// ---------------------------------------------------------------------------

/// Every misbound client proof is refused at the virtual route, before any
/// member is called.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_misbound_client_proof_is_refused_at_the_virtual_route(pool: PgPool) {
    let w = world(&pool).await;
    let key = ClientKey::new();
    let token = token(&key);
    let path = vmcp_path(VS);
    let other = ClientKey::new();
    let other_token = token_of(T, 0, AGENT, &other.jkt());
    let cases: Vec<(&str, String, &str)> = vec![
        // A stolen token with the thief's own key.
        (
            "stolen",
            other.sign(&good(&w, &path, &token)),
            "dpop_key_mismatch",
        ),
        // Bound to the member's URL, not the virtual server's.
        (
            "member url",
            key.sign(&Proof {
                htu: htu(&mcp_path(A)),
                ..good(&w, &path, &token)
            }),
            "dpop_htu",
        ),
        // Bound to another virtual server.
        (
            "other virtual server",
            key.sign(&Proof {
                htu: htu(&vmcp_path(VS2)),
                ..good(&w, &path, &token)
            }),
            "dpop_htu",
        ),
        (
            "wrong method",
            key.sign(&Proof {
                htm: "GET",
                ..good(&w, &path, &token)
            }),
            "dpop_htm",
        ),
        (
            "no ath",
            key.sign(&Proof {
                ath: None,
                ..good(&w, &path, &token)
            }),
            "dpop_ath",
        ),
        (
            "another token's hash",
            key.sign(&Proof {
                ath: Some(dpop::access_token_hash(&other_token)),
                ..good(&w, &path, &token)
            }),
            "dpop_ath",
        ),
    ];
    for (name, proof, reason) in cases {
        let (status, body) = send(&w, T, &path, &token, Some(&proof), &[], call()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{name}: {body}");
        assert!(body.contains(reason), "{name}: {body}");
    }
    // No proof at all.
    let (status, body) = send(&w, T, &path, &token, None, &[], call()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert!(body.contains("dpop_proof_missing"), "{body}");
    assert_eq!(upstream_calls(&w).await, 0, "a member was called");
}

/// A proof is used once: replayed at the virtual route it is refused, and
/// it was never good at the member.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_replayed_client_proof_is_refused(pool: PgPool) {
    let w = world(&pool).await;
    let key = ClientKey::new();
    let token = token(&key);
    let proof = key.sign(&good(&w, &vmcp_path(VS), &token));
    let (status, body) = send(&w, T, &vmcp_path(VS), &token, Some(&proof), &[], call()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = send(&w, T, &vmcp_path(VS), &token, Some(&proof), &[], call()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert!(body.contains("dpop_replayed"), "{body}");
    // The virtual server's proof presented at its member directly.
    let fresh = key.sign(&good(&w, &vmcp_path(VS), &token));
    let (status, body) = send(
        &w,
        T,
        &mcp_path(A),
        &token,
        Some(&fresh),
        &[],
        member_call(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert!(body.contains("dpop_htu"), "{body}");
    assert_eq!(upstream_calls(&w).await, 1);
}

/// The virtual route requires the tenant's current resource nonce: none,
/// an expired one, or a garbled one is answered `use_dpop_nonce` with a
/// fresh nonce.
#[sqlx::test(migrations = "./tests/migrations")]
async fn the_virtual_route_requires_a_current_nonce(pool: PgPool) {
    let w = world(&pool).await;
    let key = ClientKey::new();
    let token = token(&key);
    let path = vmcp_path(VS);
    for (name, nonce) in [
        ("none", None),
        ("expired", Some(nonce_at(&w, T, -(3 * 300 + 10)))),
        ("garbled", Some("not-a-nonce".to_string())),
        ("another tenant's", Some(nonce_at(&w, T2, 0))),
    ] {
        let proof = key.sign(&Proof {
            nonce,
            ..good(&w, &path, &token)
        });
        let resp = reqwest::Client::new()
            .post(format!("{}{path}", w.base))
            .header("authorization", format!("DPoP {token}"))
            .header("x-tenant-id", T)
            .header("dpop", proof)
            .json(&call())
            .send()
            .await
            .expect("an answer");
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "{name}");
        assert!(
            resp.headers().contains_key("dpop-nonce"),
            "{name}: a fresh nonce"
        );
        let body = resp.text().await.unwrap();
        assert!(body.contains("use_dpop_nonce"), "{name}: {body}");
    }
    assert_eq!(upstream_calls(&w).await, 0);
}

// ---------------------------------------------------------------------------
// The carried possession, at a member
// ---------------------------------------------------------------------------

/// A carried possession is good once, at its own member, for its own token
/// and key, in its own tenant, never beside a proof and never at a virtual
/// route.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_carried_possession_is_no_confused_deputy(pool: PgPool) {
    let w = world(&pool).await;
    let key = ClientKey::new();
    let token = token(&key);
    let jkt = key.jkt();
    let h = carried_possession::HEADER;
    let refused = |status: StatusCode, body: &str, name: &str, check: &str| {
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{name}: {body}");
        assert!(body.contains("dpop_carried_possession"), "{name}: {body}");
        assert!(body.contains(check), "{name}: {body}");
    };

    // Member A's record at member B.
    let r = record(&w, T, A, &token, &jkt);
    let (s, b) = send(&w, T, &mcp_path(B), &token, None, &[(h, &r)], member_call()).await;
    refused(s, &b, "another member", "another member server");

    // Another agent's token (its own key): the record names another token.
    let thief = ClientKey::new();
    let thief_token = token_of(T, 0, AGENT, &thief.jkt());
    let r = record(&w, T, A, &token, &jkt);
    let (s, b) = send(
        &w,
        T,
        &mcp_path(A),
        &thief_token,
        None,
        &[(h, &r)],
        member_call(),
    )
    .await;
    refused(s, &b, "another token", "another access token");

    // A record naming the thief's key for the victim's token.
    let r = record(&w, T, A, &token, &thief.jkt());
    let (s, b) = send(&w, T, &mcp_path(A), &token, None, &[(h, &r)], member_call()).await;
    refused(s, &b, "another key", "another key");

    // Made with another tenant's key.
    let r = record(&w, T2, A, &token, &jkt);
    let (s, b) = send(&w, T, &mcp_path(A), &token, None, &[(h, &r)], member_call()).await;
    refused(s, &b, "another tenant", "does not verify");

    // Forged.
    let (s, b) = send(
        &w,
        T,
        &mcp_path(A),
        &token,
        None,
        &[(h, "v1.dpop.forged")],
        member_call(),
    )
    .await;
    refused(s, &b, "forged", "does not verify");

    // Beside a proof (even a good one).
    let r = record(&w, T, A, &token, &jkt);
    let proof = key.sign(&good(&w, &mcp_path(A), &token));
    let (s, b) = send(
        &w,
        T,
        &mcp_path(A),
        &token,
        Some(&proof),
        &[(h, &r)],
        member_call(),
    )
    .await;
    refused(s, &b, "beside a proof", "no DPoP proof");

    // At a virtual route.
    let r = record(&w, T, A, &token, &jkt);
    let (s, b) = send(&w, T, &vmcp_path(VS), &token, None, &[(h, &r)], call()).await;
    refused(s, &b, "at a virtual route", "member server's route only");

    // Two records.
    let (r1, r2) = (
        record(&w, T, A, &token, &jkt),
        record(&w, T, A, &token, &jkt),
    );
    let (s, b) = send(
        &w,
        T,
        &mcp_path(A),
        &token,
        None,
        &[(h, &r1), (h, &r2)],
        member_call(),
    )
    .await;
    refused(s, &b, "two records", "one carried possession");
    assert_eq!(
        upstream_calls(&w).await,
        0,
        "a refused record reached the upstream"
    );

    // Its own member, token and key: once, then never again.
    let r = record(&w, T, A, &token, &jkt);
    let (s, b) = send(&w, T, &mcp_path(A), &token, None, &[(h, &r)], member_call()).await;
    assert_eq!(s, StatusCode::OK, "first use: {b}");
    let (s, b) = send(&w, T, &mcp_path(A), &token, None, &[(h, &r)], member_call()).await;
    refused(s, &b, "replayed", "already used");
}

/// `refused` of [`a_carried_possession_is_no_confused_deputy`], for the
/// cases below.
fn refused_carried(status: StatusCode, body: &str, name: &str, check: &str) {
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{name}: {body}");
    assert!(body.contains("dpop_carried_possession"), "{name}: {body}");
    assert!(body.contains(check), "{name}: {body}");
}

/// A record does not change the scheme's rules: a bound token presented as
/// a bearer beside one, and a token bound to no key under the DPoP scheme
/// beside one, are refused for their scheme, as without a record, and the
/// record is not spent by either.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_record_never_changes_the_schemes_rules(pool: PgPool) {
    let w = world(&pool).await;
    let key = ClientKey::new();
    let token = token(&key);
    let jkt = key.jkt();
    let h = carried_possession::HEADER;

    // The bound token as a bearer, with its own good record.
    let r = record(&w, T, A, &token, &jkt);
    let (s, b) = send_as(
        &w,
        &format!("Bearer {token}"),
        T,
        &mcp_path(A),
        None,
        &[(h, &r)],
        member_call(),
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "bearer: {b}");
    assert!(b.contains("dpop_bound_token_as_bearer"), "bearer: {b}");

    // A token bound to no key, under the DPoP scheme, with a record made
    // for it (naming the agent's key).
    let unbound = token_in(T, 0, AGENT, RG, None);
    let r_unbound = record(&w, T, A, &unbound, &jkt);
    let (s, b) = send(
        &w,
        T,
        &mcp_path(A),
        &unbound,
        None,
        &[(h, &r_unbound)],
        member_call(),
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "no cnf: {b}");
    assert!(b.contains("token_not_dpop_bound"), "no cnf: {b}");
    assert_eq!(upstream_calls(&w).await, 0, "a refused call was served");

    // Neither spent the record: it is still good once, under its scheme.
    let (s, b) = send(&w, T, &mcp_path(A), &token, None, &[(h, &r)], member_call()).await;
    assert_eq!(s, StatusCode::OK, "the record, then: {b}");
}

/// A record lives 30 s from when it was made, and is never made ahead.
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_expired_record_is_refused(pool: PgPool) {
    let w = world(&pool).await;
    let key = ClientKey::new();
    let token = token(&key);
    let signing = carried_possession::signing_key(&w.state.encryption, T).expect("a key");
    let made_at = |at: i64| {
        carried_possession::sign(
            &signing.key.expose()[..],
            T,
            &carried_possession::Carried {
                virtual_server_id: VS.into(),
                member_server_id: A.into(),
                htm: "POST".into(),
                jkt: key.jkt(),
                ath: dpop::access_token_hash(&token),
                agent_id: AGENT.into(),
                rid: carried_possession::new_rid().expect("an id"),
            },
            at,
        )
    };
    let now = common::db_now().unix_seconds();
    for (name, at) in [
        ("expired", now - carried_possession::TTL_SECS - 1),
        ("made ahead", now + 60),
    ] {
        let r = made_at(at);
        let (s, b) = send(
            &w,
            T,
            &mcp_path(A),
            &token,
            None,
            &[(carried_possession::HEADER, &r)],
            member_call(),
        )
        .await;
        refused_carried(s, &b, name, "has expired");
    }
    assert_eq!(upstream_calls(&w).await, 0);
    // The same record made now is good: only the time refused it.
    let r = made_at(now);
    let (s, b) = send(
        &w,
        T,
        &mcp_path(A),
        &token,
        None,
        &[(carried_possession::HEADER, &r)],
        member_call(),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "made now: {b}");
}

/// A record whose first use cannot be established (a Redis that may evict
/// its id) is answered 503, as a proof is, and is not spent: once the cache
/// answers again it is good.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_record_is_refused_while_the_replay_cache_cannot_answer(pool: PgPool) {
    use brutor_gateway_core::services::redis_policy::Read;
    let w = world(&pool).await;
    let key = ClientKey::new();
    let token = token(&key);
    let r = record(&w, T, A, &token, &key.jkt());
    let h = carried_possession::HEADER;
    w.state
        .redis_policy
        .record(&Read::Policy("allkeys-lru".into()).into());
    let (s, b) = send(&w, T, &mcp_path(A), &token, None, &[(h, &r)], member_call()).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{b}");
    assert!(b.contains("DPOP_REPLAY_CACHE_UNAVAILABLE"), "{b}");
    assert_eq!(upstream_calls(&w).await, 0);
    w.state
        .redis_policy
        .record(&Read::Policy("noeviction".into()).into());
    let (s, b) = send(&w, T, &mcp_path(A), &token, None, &[(h, &r)], member_call()).await;
    assert_eq!(s, StatusCode::OK, "{b}");
}

/// A record of one tenant is nothing in another: on [`T2`]'s route, with a
/// token [`T2`]'s own key signed (so the token verifies there), a record
/// made with [`T`]'s key does not verify.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_record_is_nothing_on_another_tenants_route(pool: PgPool) {
    let w = world(&pool).await;
    let key = ClientKey::new();
    let token2 = token_of(T2, 1, AGENT2, &key.jkt());
    let r = record_of(&w, T, A, &token2, &key.jkt(), AGENT2);
    let (s, b) = send(
        &w,
        T2,
        &mcp_path(A),
        &token2,
        None,
        &[(carried_possession::HEADER, &r)],
        member_call(),
    )
    .await;
    refused_carried(s, &b, "another tenant's route", "does not verify");
    assert_eq!(upstream_calls(&w).await, 0);
}

/// A record names its agent: another agent's record, for this token and
/// its key, is refused.
#[sqlx::test(migrations = "./tests/migrations")]
async fn another_agents_record_is_refused(pool: PgPool) {
    let w = world(&pool).await;
    let key = ClientKey::new();
    let token = token(&key);
    let r = record_of(&w, T, A, &token, &key.jkt(), AGENT_B);
    let (s, b) = send(
        &w,
        T,
        &mcp_path(A),
        &token,
        None,
        &[(carried_possession::HEADER, &r)],
        member_call(),
    )
    .await;
    refused_carried(s, &b, "another agent", "another agent");
    assert_eq!(upstream_calls(&w).await, 0);
}

/// A record names the method of the member call it was made for: one made
/// for another method is refused on a `POST`.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_record_for_another_method_is_refused(pool: PgPool) {
    let w = world(&pool).await;
    let key = ClientKey::new();
    let token = token(&key);
    let jkt = key.jkt();
    for htm in ["GET", "PUT", "post"] {
        let r = made(
            &w,
            T,
            &carried_possession::Delegation {
                htm,
                ..delegation(A, &token, &jkt)
            },
        );
        let (s, b) = send(
            &w,
            T,
            &mcp_path(A),
            &token,
            None,
            &[(carried_possession::HEADER, &r)],
            member_call(),
        )
        .await;
        refused_carried(s, &b, htm, "another HTTP method");
    }
    assert_eq!(upstream_calls(&w).await, 0);
}

/// A record is good only at a member of the virtual server it names: a
/// record naming [`VS`] (over [`A`]) for [`B`], one naming a virtual server
/// that does not exist, another tenant's or a disabled one, is refused at
/// [`B`]; [`VS2`]'s record for its member [`B`] is served.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_record_is_good_only_at_a_member_of_its_virtual_server(pool: PgPool) {
    let w = world(&pool).await;
    let key = ClientKey::new();
    let token = token(&key);
    let jkt = key.jkt();
    let at_b = |vs: &'static str| {
        made(
            &w,
            T,
            &carried_possession::Delegation {
                virtual_server_id: vs,
                ..delegation(B, &token, &jkt)
            },
        )
    };
    // A virtual server of the other tenant, over B, by the same name.
    sqlx::query(
        "INSERT INTO virtual_servers (id, tenant_id, name, capabilities, owner, enabled) \
         VALUES ('vs-vdp-t2', $1, 'vs-vdp-t2', $2, 'tenant', true)",
    )
    .bind(T2)
    .bind(sqlx::types::Json(capabilities(B)))
    .execute(&pool)
    .await
    .unwrap();
    // A disabled virtual server over B.
    sqlx::query(
        "INSERT INTO virtual_servers (id, tenant_id, name, capabilities, owner, enabled) \
         VALUES ('vs-vdp-off', $1, 'vs-vdp-off', $2, 'tenant', false)",
    )
    .bind(T)
    .bind(sqlx::types::Json(capabilities(B)))
    .execute(&pool)
    .await
    .unwrap();
    for (name, vs) in [
        ("a virtual server B is not a member of", VS),
        ("no such virtual server", "vs-vdp-none"),
        ("another tenant's virtual server", "vs-vdp-t2"),
        ("a disabled virtual server", "vs-vdp-off"),
    ] {
        let r = at_b(vs);
        let (s, b) = send(
            &w,
            T,
            &mcp_path(B),
            &token,
            None,
            &[(carried_possession::HEADER, &r)],
            member_call(),
        )
        .await;
        refused_carried(s, &b, name, "not a member of the virtual server");
    }
    assert_eq!(upstream_calls(&w).await, 0);
    let r = at_b(VS2);
    let (s, b) = send(
        &w,
        T,
        &mcp_path(B),
        &token,
        None,
        &[(carried_possession::HEADER, &r)],
        member_call(),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "VS2's member: {b}");
}

/// The member's audit row of a call a virtual server carried names that
/// virtual server (`custom_metadata.virtual_server_id`, from the verified
/// record); the row of a direct call names none.
#[sqlx::test(migrations = "./tests/migrations")]
async fn the_members_row_names_the_virtual_server_that_carried_the_call(pool: PgPool) {
    let w = world(&pool).await;
    let key = ClientKey::new();
    let token = token(&key);
    let proof = key.sign(&good(&w, &mcp_path(A), &token));
    let (s, b) = send(
        &w,
        T,
        &mcp_path(A),
        &token,
        Some(&proof),
        &[],
        member_call(),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "direct: {b}");
    let proof = key.sign(&good(&w, &vmcp_path(VS), &token));
    let (s, b) = send(&w, T, &vmcp_path(VS), &token, Some(&proof), &[], call()).await;
    assert_eq!(s, StatusCode::OK, "through the virtual server: {b}");

    let mut rows: Vec<(Option<String>,)> = Vec::new();
    for _ in 0..100 {
        rows = sqlx::query_as(
            "SELECT custom_metadata->>'virtual_server_id' FROM proxy_logs \
              WHERE tenant_id = $1 AND server_id = $2 AND mcp_capability_name = $3 \
                AND http_status_code = 200 \
              ORDER BY timestamp",
        )
        .bind(T)
        .bind(A)
        .bind(SAME)
        .fetch_all(&pool)
        .await
        .unwrap();
        if rows.len() >= 2 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(
        rows,
        vec![(None,), (Some(VS.to_string()),)],
        "the direct row, then the carried one"
    );
}
