// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The OAuth proxy routes end to end: a real router, a real database, a real
//! Redis where the route needs one, and a mock IdP and MCP upstream.
//!
//! What is pinned here is mostly the refusals: an unusable credential, a code
//! replayed or redeemed in the wrong place, a PKCE verifier that does not
//! match, a token from another tenant or server, and the upstream credential
//! that must never reach the client.

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use jsonwebtoken::{EncodingKey, Header, encode};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use wiremock::matchers::{body_string_contains, header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use brutor_gateway_core::config::AppConfig;
use brutor_gateway_core::services::cimd::{self, BridgeState, CodeState};
use brutor_gateway_core::services::mcp_access_token as mat;
use brutor_gateway_core::services::oauth_token_manager::OAuthTokenManager;
use brutor_gateway_core::services::telemetry::TelemetryState;
use brutor_gateway_core::services::{AppState, SharedState};

use crate::common;

pub(crate) const T: &str = "t-oauth";
pub(crate) const OTHER_T: &str = "t-oauth-other";
pub(crate) const SRV: &str = "srv-oauth";
pub(crate) const IDP: &str = "idp-oauth";
pub(crate) const CIMD_URL: &str = "https://cli.example.com/client.json";
pub(crate) const UPSTREAM_ACCESS: &str = "upstream-access-token-never-for-the-client";
pub(crate) const UPSTREAM_REFRESH: &str = "upstream-refresh-token-never-for-the-client";

pub(crate) fn redis_url() -> String {
    common::test_redis_url()
}

pub(crate) async fn redis() -> redis::aio::ConnectionManager {
    let url = redis_url();
    let client = redis::Client::open(url.as_str()).expect("redis url");
    redis::aio::ConnectionManager::new(client)
        .await
        .unwrap_or_else(|e| panic!("connect to the test Redis at {url} (set TEST_REDIS_URL): {e}"))
}

pub(crate) fn state_with_redis(pool: &PgPool, redis: redis::aio::ConnectionManager) -> SharedState {
    let config = AppConfig::for_test("postgresql://placeholder/replaced".to_string());
    let state = AppState::new(
        config,
        pool.clone(),
        Some(redis),
        reqwest::Client::new(),
        brutor_gateway_core::services::upstream_send::ProviderClient::for_local_upstreams()
            .expect("a provider client"),
        TelemetryState {
            prometheus_handle: None,
        },
    );
    // The test session issuer keys, as `common::new_state` installs them:
    // the sessions the tests mint verify here as the database's keys do in
    // a running gateway.
    common::session_keys::install(state.credential_verifiers.session_keys());
    Arc::new(state)
}

/// One tenant, one MCP server and one IdP, both pointing at mock servers.
pub(crate) struct World {
    pub(crate) idp: MockServer,
    pub(crate) mcp: MockServer,
    pub(crate) state: SharedState,
    pub(crate) app: Router,
}

/// `tenant` with its active token signing key, test key `n`, as the control
/// plane provisions one for every tenant: the key the facade signs that
/// tenant's MCP access and refresh tokens with.
pub(crate) async fn seed_tenant_with_token_key(pool: &PgPool, tenant: &str, n: usize) {
    common::seed_tenant(pool, tenant).await;
    brutor_gateway_core::services::token_service::signing_keys::clear_cache();
    let state = common::new_state(pool.clone());
    super::brutor_token_use::seed_token_key(pool, &state, tenant, n, "active", None).await;
}

pub(crate) async fn seed_world(pool: &PgPool, idp: &MockServer, mcp: &MockServer) {
    seed_tenant_with_token_key(pool, T, 0).await;
    common::seed_mcp_server_with_base_url(pool, SRV, T, "oauth", &mcp.uri()).await;
    common::seed_idp(pool, IDP, T, Some("https://idp.test.local/authorize"), None).await;
    sqlx::query("UPDATE idp_servers SET token_endpoint = $1, userinfo_endpoint = $2 WHERE id = $3")
        .bind(format!("{}/token", idp.uri()))
        .bind(format!("{}/userinfo", idp.uri()))
        .bind(IDP)
        .execute(pool)
        .await
        .unwrap();
    // The server's IdP: a code is exchanged only for
    // a server and IdP the tenant paired.
    sqlx::query("UPDATE mcp_servers SET idp_id = $1, auth_type = 'oauth' WHERE id = $2")
        .bind(IDP)
        .bind(SRV)
        .execute(pool)
        .await
        .unwrap();
}

/// The person the IdP's subject `idp-user-1` is ([`PERSON`]): a token of the
/// facade speaks for a person who stands, on every use and every refresh.
/// The worlds of the facade's tests ([`world_on`], [`redis_world`]) have
/// them; [`seed_world`] alone leaves the subject unlinked, for the tests of
/// how a link is made.
pub(crate) async fn seed_person(pool: &PgPool) {
    common::seed_end_user(pool, PERSON, T).await;
    common::seed_idp_link(pool, T, PERSON, IDP, "idp-user-1").await;
}

/// The end user the IdP's subject `idp-user-1` is linked to by [`seed_person`].
pub(crate) const PERSON: i32 = 9811;

/// The edition's gateway over a state with the shared test Redis: the
/// authorization bridge keeps its legs there.
pub(crate) async fn world(pool: &PgPool) -> World {
    let state = AppState::new(
        AppConfig::for_test("postgresql://placeholder/replaced".to_string()),
        pool.clone(),
        Some(redis().await),
        reqwest::Client::new(),
        brutor_gateway_core::services::upstream_send::ProviderClient::for_local_upstreams()
            .expect("a provider client"),
        TelemetryState {
            prometheus_handle: None,
        },
    );
    // The test session issuer keys, as `common::new_state` installs them.
    common::session_keys::install(state.credential_verifiers.session_keys());
    let state = common::compose(state, crate::composition::extensions()).state;
    world_on(pool, state).await
}

/// [`world`] over a state the test composed.
pub(crate) async fn world_on(pool: &PgPool, state: SharedState) -> World {
    let (idp, mcp) = (MockServer::start().await, MockServer::start().await);
    seed_world(pool, &idp, &mcp).await;
    seed_person(pool).await;
    let app = common::build_oauth_app(state.clone());
    World {
        idp,
        mcp,
        state,
        app,
    }
}

pub(crate) async fn redis_world(pool: &PgPool) -> World {
    let (idp, mcp) = (MockServer::start().await, MockServer::start().await);
    seed_world(pool, &idp, &mcp).await;
    seed_person(pool).await;
    let state = state_with_redis(pool, redis().await);
    let app = common::build_oauth_app(state.clone());
    World {
        idp,
        mcp,
        state,
        app,
    }
}

pub(crate) async fn idp_answers(idp: &MockServer) {
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": UPSTREAM_ACCESS,
            "refresh_token": UPSTREAM_REFRESH,
            "expires_in": 3600,
            "token_type": "Bearer",
            "scope": "openid email",
        })))
        .mount(idp)
        .await;
    Mock::given(method("GET"))
        .and(path("/userinfo"))
        .and(header(
            "authorization",
            format!("Bearer {UPSTREAM_ACCESS}").as_str(),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "sub": "idp-user-1",
            "preferred_username": "alice",
            "email": "alice@example.com",
            "name": "Alice",
        })))
        .mount(idp)
        .await;
}

pub(crate) async fn send(
    app: &Router,
    req: Request<Body>,
) -> (StatusCode, Value, axum::http::HeaderMap) {
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let body = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));
    (status, body, headers)
}

pub(crate) fn form(pairs: &[(&str, &str)]) -> String {
    serde_urlencoded::to_string(pairs).unwrap()
}

pub(crate) fn token_req_at(srv: &str, idp: &str, pairs: &[(&str, &str)]) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri(format!("/v1/proxy/oauth/{srv}/{idp}/token"))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from(form(pairs)))
        .unwrap()
}

pub(crate) fn token_req(pairs: &[(&str, &str)]) -> Request<Body> {
    token_req_at(SRV, IDP, pairs)
}

/// What the facade's callback stored for a bridged flow of `client-1`.
pub(crate) fn registered_code_state() -> CodeState {
    CodeState {
        bridge: BridgeState {
            tenant_id: T.into(),
            mcp_server_id: SRV.into(),
            idp_server_id: IDP.into(),
            client_id: "client-1".into(),
            client: cimd::BridgedClient::Registered,
            client_redirect_uri: "https://app.example/cb".into(),
            client_state: Some("client-state".into()),
            client_code_challenge: Some(cimd::s256_challenge("verifier-1")),
            client_confidential: false,
            gateway_verifier: GATEWAY_VERIFIER.into(),
            gateway_callback: GATEWAY_CALLBACK.into(),
            idp_client_id: "client-1".into(),
            resource: None,
        },
        upstream_code: format!("code-{}", uuid::Uuid::new_v4()),
        expires_at: crate::common::db_now().unix_seconds() + 120,
    }
}

/// The gateway's PKCE verifier and callback on the upstream leg of a bridged flow.
pub(crate) const GATEWAY_VERIFIER: &str = "gateway-verifier-1";
pub(crate) const GATEWAY_CALLBACK: &str =
    "https://gw.example/v1/proxy/oauth/srv-oauth/idp-oauth/callback";

/// A code the facade minted for a bridged flow of `client-1`, as its
/// callback hands it to the client: what the token endpoint redeems.
pub(crate) async fn unique_code() -> String {
    put_code(&registered_code_state()).await
}

/// A code whose authorization used no PKCE: the authorize step no longer
/// lets one be made, and the token endpoint refuses one.
pub(crate) async fn no_pkce_code() -> String {
    let mut cs = registered_code_state();
    cs.bridge.client_code_challenge = None;
    put_code(&cs).await
}

/// [`unique_code`] of a flow the facade of server `srv` and IdP `idp` bridged.
pub(crate) async fn code_at(srv: &str, idp: &str) -> String {
    code_for(srv, idp, "client-1").await
}

/// [`code_at`] for the client `client`.
pub(crate) async fn code_for(srv: &str, idp: &str, client: &str) -> String {
    let mut cs = registered_code_state();
    cs.bridge.mcp_server_id = srv.into();
    cs.bridge.idp_server_id = idp.into();
    cs.bridge.client_id = client.into();
    cs.bridge.idp_client_id = client.into();
    put_code(&cs).await
}

/// The edition's gateway with no Redis: what the bridge refuses to run on.
pub(crate) async fn world_without_redis(pool: &PgPool) -> World {
    world_on(pool, common::build_test_state(pool.clone())).await
}

pub(crate) fn code_form(code: &str) -> Vec<(&str, &str)> {
    vec![
        ("grant_type", "authorization_code"),
        ("code", code),
        ("client_id", "client-1"),
        ("code_verifier", "verifier-1"),
        ("redirect_uri", "https://app.example/cb"),
    ]
}

pub(crate) async fn stored_tokens(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM oauth_tokens")
        .fetch_one(pool)
        .await
        .unwrap()
}

pub(crate) async fn seed_stored_token(
    state: &SharedState,
    tenant: &str,
    user: &str,
    srv: &str,
    expires_in: i64,
    refresh: Option<&str>,
    issuer: Option<&str>,
) {
    state
        .oauth_token_manager
        .store_token(
            &state.db,
            None,
            user,
            srv,
            tenant,
            IDP,
            &brutor_gateway_core::services::oauth_token_manager::ExtractedTokens {
                access_token: "stored-access".into(),
                refresh_token: refresh.map(String::from),
                expires_in,
                token_type: "Bearer".into(),
                scope: Some("openid".into()),
            },
            Some("client-1"),
            Some("client-secret-1"),
            issuer,
        )
        .await
        .expect("store token");
}

/// The facade's access and refresh tokens for `user`'s credential on `srv`
/// at `idp`, for the server's own route, carrying the credential's current
/// generation (a fresh one when nothing is stored).
pub(crate) async fn issued_of(
    state: &SharedState,
    tenant: &str,
    user: &str,
    srv: &str,
    idp: &str,
) -> mat::Issued {
    let generation = mat::current_generation(&state.db, tenant, user, srv, idp)
        .await
        .unwrap()
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    let public = &state.config.public_url;
    let (family, jti) = (
        uuid::Uuid::new_v4().to_string(),
        uuid::Uuid::new_v4().to_string(),
    );
    let expires_at = crate::common::db_now().unix_seconds() + 30 * 24 * 3600;
    let issued = mat::issue(
        state.oauth_token_manager.mcp_token_keys(),
        public,
        &mat::Grant {
            tenant_id: tenant,
            subject: user,
            mcp_server_id: srv,
            idp_id: idp,
            audience: &mat::resource(public, "mcp", srv),
            credential_generation: &generation,
            client_id: Some("client-1"),
            username: Some("alice"),
            email: None,
            name: None,
            refresh: Some(mat::RefreshGrant {
                family: &family,
                jti: &jti,
                expires_at,
            }),
        },
        crate::common::db_now().unix_seconds(),
        3600,
    )
    .await
    .unwrap();
    // The grant the refresh token names, as a code's redemption opens it.
    let mut redis = brutor_gateway_core::services::cache::usage_state::store::StoreConn::standalone(
        redis().await,
    );
    brutor_gateway_core::services::facade_grants::open(
        &mut redis,
        &brutor_gateway_core::services::facade_grants::Grant {
            id: family.clone(),
            client_id: "client-1".into(),
            client_secret_sha256: None,
            tenant_id: tenant.into(),
            subject: user.into(),
            mcp_server_id: srv.into(),
            idp_id: idp.into(),
            expires_at,
        },
        &jti,
    )
    .await
    .unwrap();
    issued
}

/// A refresh request of the client the refresh tokens of [`issued_of`] are
/// bound to.
pub(crate) fn refresh_form(refresh_token: &str) -> Vec<(&'static str, &str)> {
    vec![
        ("grant_type", "refresh_token"),
        ("refresh_token", refresh_token),
        ("client_id", "client-1"),
    ]
}

/// The facade's access token for `user` on `srv` (see [`issued_of`]).
pub(crate) async fn mcp_jwt(state: &SharedState, tenant: &str, user: &str, srv: &str) -> String {
    mcp_jwt_of(state, tenant, user, srv, IDP).await
}

/// [`mcp_jwt`] for a subject of the IdP `idp`.
pub(crate) async fn mcp_jwt_of(
    state: &SharedState,
    tenant: &str,
    user: &str,
    srv: &str,
    idp: &str,
) -> String {
    issued_of(state, tenant, user, srv, idp).await.access_token
}

/// The facade's refresh token for `user` on `srv` (see [`issued_of`]).
pub(crate) async fn mcp_refresh(
    state: &SharedState,
    tenant: &str,
    user: &str,
    srv: &str,
) -> String {
    mcp_refresh_of(state, tenant, user, srv, IDP).await
}

/// [`mcp_refresh`] for a subject of the IdP `idp`.
pub(crate) async fn mcp_refresh_of(
    state: &SharedState,
    tenant: &str,
    user: &str,
    srv: &str,
    idp: &str,
) -> String {
    issued_of(state, tenant, user, srv, idp)
        .await
        .refresh_token
        .expect("a refresh token")
}

/// The claims of an access token of tenant [`T`], verified now.
pub(crate) async fn access_claims(state: &SharedState, token: &str) -> mat::McpTokenClaims {
    mat::verify(
        state.oauth_token_manager.mcp_token_keys(),
        &state.config.public_url,
        T,
        token,
        mat::Use::Access,
        crate::common::db_now().unix_seconds(),
    )
    .await
    .expect("a valid access token")
}

/// An MCP JWT with arbitrary issuer, type, expiry or signing key.
pub(crate) fn forged_jwt(secret: &str, iss: &str, typ: &str, exp_offset: i64) -> String {
    let now = common::db_now().unix_seconds();
    encode(
        &Header::default(),
        &json!({
            "sub": "idp-user-1", "iat": now, "exp": now + exp_offset, "iss": iss,
            "jti": "j", "tenant_id": T, "user_id": "idp-user-1", "mcp_server_id": SRV,
            "idp_id": IDP, "type": typ,
        }),
        &EncodingKey::from_secret(secret.as_bytes()),
    )
    .unwrap()
}

// ── The URLs the gateway advertises ────────────────────────────────────

/// The issuer, metadata and redirect URIs are built from
/// `BRUTOR_GATEWAY_PUBLIC_URL` only. They were built from `X-Forwarded-Proto`
/// / `X-Forwarded-Host` / `Host` whenever the public URL said "localhost", so
/// any caller chose the issuer and token endpoint a client was told to use.
#[sqlx::test(migrations = "./tests/migrations")]
async fn oauth_urls_come_from_the_public_url_never_from_request_headers(pool: PgPool) {
    let w = world(&pool).await;
    let public = w.state.config.public_url.trim_end_matches('/').to_string();
    assert!(
        public.contains("localhost"),
        "the case that used the headers"
    );
    let issuer = format!("{public}/v1/proxy/oauth/{SRV}/{IDP}");
    let get = |path: &str| {
        Request::builder()
            .uri(format!("/v1/proxy/oauth/{SRV}/{IDP}/.well-known/{path}"))
            .header("host", "host.attacker.example")
            .header("x-forwarded-proto", "https")
            .header("x-forwarded-host", "forwarded.attacker.example")
            .body(Body::empty())
            .unwrap()
    };

    let (s, b, _) = send(&w.app, get("openid-configuration")).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(b["issuer"], json!(issuer), "{b}");
    assert_eq!(b["token_endpoint"], json!(format!("{issuer}/token")), "{b}");
    assert!(!b.to_string().contains("attacker"), "{b}");

    let (s, b, _) = send(&w.app, get("oauth-protected-resource")).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(b["authorization_servers"], json!([issuer]), "{b}");
}

// ── Grant routing and required parameters ──────────────────────────────

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_unsupported_or_absent_grant_type_is_refused(pool: PgPool) {
    let w = world(&pool).await;
    let (s, b, _) = send(&w.app, token_req(&[("grant_type", "password")])).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    assert!(b.to_string().contains("Unsupported grant_type"), "{b}");
    let (s, _, _) = send(&w.app, token_req(&[])).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_exchange_without_code_or_client_never_reaches_the_idp(pool: PgPool) {
    let w = world(&pool).await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&w.idp)
        .await;
    for pairs in [
        vec![("grant_type", "authorization_code"), ("client_id", "c")],
        vec![("grant_type", "authorization_code"), ("code", "x")],
    ] {
        let (s, _, _) = send(&w.app, token_req(&pairs)).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
    }
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_unknown_server_has_no_tenant_context(pool: PgPool) {
    let w = world(&pool).await;
    let code = unique_code().await;
    let (s, _, _) = send(&w.app, token_req_at("srv-none", IDP, &code_form(&code))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_disabled_server_or_idp_is_not_found(pool: PgPool) {
    let w = world(&pool).await;
    let code = unique_code().await;

    sqlx::query("UPDATE idp_servers SET enabled = false WHERE id = $1")
        .bind(IDP)
        .execute(&pool)
        .await
        .unwrap();
    let (s, _, _) = send(&w.app, token_req(&code_form(&code))).await;
    assert_eq!(s, StatusCode::NOT_FOUND, "a disabled IdP");

    sqlx::query("UPDATE mcp_servers SET enabled = false WHERE id = $1")
        .bind(SRV)
        .execute(&pool)
        .await
        .unwrap();
    let (s, _, _) = send(&w.app, token_req(&code_form(&code))).await;
    assert_eq!(s, StatusCode::NOT_FOUND, "a disabled server");
}

/// Only an OpenID Connect provider is an identity provider of the OAuth
/// proxy: the schema holds no SAML one (`ck_idp_servers_protocol`),
/// and an AWS IAM issuer is not found, even with the id the request names.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_non_oidc_identity_provider_is_not_found(pool: PgPool) {
    let w = world(&pool).await;
    sqlx::query("UPDATE idp_servers SET protocol = 'saml' WHERE id = $1")
        .bind(IDP)
        .execute(&pool)
        .await
        .expect_err("the schema holds no SAML identity provider");
    sqlx::query(
        "UPDATE idp_servers SET protocol = 'aws_iam', workload_kind = 'aws_iam', \
         spiffe_trust_domain = NULL, max_token_lifetime_s = NULL, aws_server_id = 'srv-oauth' \
         WHERE id = $1",
    )
    .bind(IDP)
    .execute(&pool)
    .await
    .unwrap();
    let (s, _, _) = send(&w.app, token_req(&code_form(&unique_code().await))).await;
    assert_eq!(s, StatusCode::NOT_FOUND, "an AWS IAM identity provider");
}

/// The proxy POSTs to the IdP and the MCP server; a tenant-configured
/// cloud-metadata literal is refused before anything is sent.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_destination_the_outbound_policy_denies_is_refused(pool: PgPool) {
    let w = world(&pool).await;
    let code = unique_code().await;
    sqlx::query("UPDATE idp_servers SET token_endpoint = 'http://169.254.169.254/t' WHERE id = $1")
        .bind(IDP)
        .execute(&pool)
        .await
        .unwrap();
    let (s, b, _) = send(&w.app, token_req(&code_form(&code))).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{b}");

    sqlx::query("UPDATE mcp_servers SET base_url = 'http://169.254.169.254/' WHERE id = $1")
        .bind(SRV)
        .execute(&pool)
        .await
        .unwrap();
    let (s, b, _) = send(&w.app, token_req(&code_form(&code))).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{b}");
}

/// The server's tenant decides: an IdP that belongs to another tenant does not
/// exist, whatever the path says.
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_idp_of_another_tenant_is_not_reachable_through_this_server(pool: PgPool) {
    let w = world(&pool).await;
    seed_tenant_with_token_key(&pool, OTHER_T, 1).await;
    common::seed_idp(&pool, "idp-other", OTHER_T, None, None).await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&w.idp)
        .await;
    let code = unique_code().await;
    let (s, _, _) = send(&w.app, token_req_at(SRV, "idp-other", &code_form(&code))).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    assert_eq!(stored_tokens(&pool).await, 0);
}

// ── Authorization-code exchange ────────────────────────────────────────

/// The whole point of the proxy: the IdP's credentials stay on the server.
#[sqlx::test(migrations = "./tests/migrations")]
async fn the_client_gets_a_gateway_jwt_and_never_the_upstream_tokens(pool: PgPool) {
    let w = world(&pool).await;
    idp_answers(&w.idp).await;
    let code = unique_code().await;
    let (s, b, _) = send(&w.app, token_req(&code_form(&code))).await;
    assert_eq!(s, StatusCode::OK, "{b}");

    let raw = b.to_string();
    assert!(!raw.contains(UPSTREAM_ACCESS), "access token leaked: {raw}");
    assert!(
        !raw.contains(UPSTREAM_REFRESH),
        "refresh token leaked: {raw}"
    );

    let jwt = b["access_token"].as_str().unwrap();
    let claims = access_claims(&w.state, jwt).await;
    assert_eq!(claims.sub, "idp-user-1");
    assert_eq!(claims.tenant_id, T);
    assert_eq!(claims.mcp_server_id, SRV);
    assert_eq!(b["user"]["email"], "alice@example.com");
    assert_eq!(b["token_info"]["auto_refresh"], true);

    // A standard client sends back what it was given as `refresh_token`, and
    // the refresh grant accepts exactly that: the facade's refresh token,
    // which is not the access token.
    let handle = b["refresh_token"].as_str().unwrap();
    assert_ne!(handle, jwt);
    assert!(
        mat::verify(
            w.state.oauth_token_manager.mcp_token_keys(),
            &w.state.config.public_url,
            T,
            handle,
            mat::Use::Refresh,
            crate::common::db_now().unix_seconds(),
        )
        .await
        .is_ok()
    );
    let (s, b, _) = send(&w.app, token_req(&refresh_form(handle))).await;
    assert_eq!(s, StatusCode::OK, "{b}");
}

/// No upstream refresh token, nothing to offer a refresh grant with.
#[sqlx::test(migrations = "./tests/migrations")]
async fn no_refresh_handle_is_issued_without_an_upstream_refresh_token(pool: PgPool) {
    let w = world(&pool).await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"access_token": UPSTREAM_ACCESS})),
        )
        .mount(&w.idp)
        .await;
    Mock::given(method("GET"))
        .and(path("/userinfo"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"id": 4711})))
        .mount(&w.idp)
        .await;
    let code = unique_code().await;
    let (s, b, _) = send(&w.app, token_req(&code_form(&code))).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert!(b["refresh_token"].is_null(), "{b}");
    assert_eq!(b["token_info"]["auto_refresh"], false);
    assert_eq!(b["user"]["user_id"], "4711", "a numeric id is still an id");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn stored_credentials_are_encrypted_and_bound_to_the_issuer(pool: PgPool) {
    let w = world(&pool).await;
    idp_answers(&w.idp).await;
    let code = unique_code().await;
    let mut pairs = code_form(&code);
    pairs.push(("client_secret", "form-secret"));
    let (s, b, _) = send(&w.app, token_req(&pairs)).await;
    assert_eq!(s, StatusCode::OK, "{b}");

    let (id, access, refresh, secret, issuer, idp_id): (
        i32,
        String,
        Option<String>,
        Option<String>,
        Option<String>,
        String,
    ) = sqlx::query_as(
        "SELECT id, encrypted_access_token, encrypted_refresh_token, encrypted_client_secret, \
         issuer, idp_id FROM oauth_tokens WHERE tenant_id = $1 AND idp_user_id = 'idp-user-1' \
         AND mcp_server_id = $2",
    )
    .bind(T)
    .bind(SRV)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(!access.contains(UPSTREAM_ACCESS));
    assert_eq!(
        open_token(&w.state, id, "encrypted_access_token", &access),
        UPSTREAM_ACCESS
    );
    assert_eq!(
        open_token(&w.state, id, "encrypted_refresh_token", &refresh.unwrap()),
        UPSTREAM_REFRESH
    );
    assert_eq!(
        open_token(&w.state, id, "encrypted_client_secret", &secret.unwrap()),
        "form-secret"
    );
    assert_eq!(issuer.as_deref(), Some("https://idp.test.local"));
    assert_eq!(idp_id, IDP);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_exchange_sends_the_idp_the_gateways_leg_not_the_clients(pool: PgPool) {
    let w = world(&pool).await;
    // The client proved its PKCE to the facade; the IdP is answered with
    // what the facade sent it: its callback and the gateway's verifier.
    Mock::given(method("POST"))
        .and(path("/token"))
        .and(body_string_contains("grant_type=authorization_code"))
        .and(body_string_contains("code_verifier=gateway-verifier-1"))
        .and(body_string_contains("client_id=client-1"))
        .and(body_string_contains(
            "redirect_uri=https%3A%2F%2Fgw.example%2Fv1%2Fproxy%2Foauth%2Fsrv-oauth%2Fidp-oauth%2Fcallback",
        ))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"access_token": UPSTREAM_ACCESS})),
        )
        .expect(1)
        .mount(&w.idp)
        .await;
    Mock::given(method("GET"))
        .and(path("/userinfo"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"sub": "u"})))
        .mount(&w.idp)
        .await;
    let code = unique_code().await;
    let (s, b, _) = send(&w.app, token_req(&code_form(&code))).await;
    assert_eq!(s, StatusCode::OK, "{b}");
}

/// A wrong code, or a PKCE verifier the IdP rejects, stores nothing and gets
/// the client no token.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_code_the_idp_refuses_stores_nothing(pool: PgPool) {
    let w = world(&pool).await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({"error": "invalid_grant"})))
        .mount(&w.idp)
        .await;
    let code = unique_code().await;
    let (s, b, _) = send(&w.app, token_req(&code_form(&code))).await;
    assert_eq!(s, StatusCode::BAD_GATEWAY, "{b}");
    assert!(b.to_string().contains("invalid_grant"), "{b}");
    assert!(b.get("access_token").is_none());
    assert_eq!(stored_tokens(&pool).await, 0);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_idp_answer_without_an_access_token_is_a_failure(pool: PgPool) {
    let w = world(&pool).await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"token_type": "Bearer"})))
        .mount(&w.idp)
        .await;
    let code = unique_code().await;
    let (s, _, _) = send(&w.app, token_req(&code_form(&code))).await;
    assert_eq!(s, StatusCode::BAD_GATEWAY);
    assert_eq!(stored_tokens(&pool).await, 0);
}

/// Some IdPs answer form-encoded (GitHub's default).
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_form_encoded_token_answer_is_understood(pool: PgPool) {
    let w = world(&pool).await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_string(format!(
            "access_token={UPSTREAM_ACCESS}&expires_in=120&token_type=bearer"
        )))
        .mount(&w.idp)
        .await;
    Mock::given(method("GET"))
        .and(path("/userinfo"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"login": "octocat", "id": "g-1", "user": "octocat"})),
        )
        .mount(&w.idp)
        .await;
    let code = unique_code().await;
    let (s, b, _) = send(&w.app, token_req(&code_form(&code))).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(b["user"]["username"], "octocat");
    assert_eq!(b["user"]["user_id"], "g-1");
}

/// A credential with no owner is not storable.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_token_with_no_subject_is_refused_and_not_stored(pool: PgPool) {
    let w = world(&pool).await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"access_token": UPSTREAM_ACCESS})),
        )
        .mount(&w.idp)
        .await;
    // The userinfo call itself fails.
    Mock::given(method("GET"))
        .and(path("/userinfo"))
        .respond_with(ResponseTemplate::new(401))
        .mount(&w.idp)
        .await;
    let code = unique_code().await;
    let (s, b, _) = send(&w.app, token_req(&code_form(&code))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    assert!(b.to_string().contains("oauth_subject_unavailable"), "{b}");
    assert_eq!(stored_tokens(&pool).await, 0);

    // The IdP has no userinfo endpoint at all.
    sqlx::query("UPDATE idp_servers SET userinfo_endpoint = NULL WHERE id = $1")
        .bind(IDP)
        .execute(&pool)
        .await
        .unwrap();
    let code = unique_code().await;
    let (s, b, _) = send(&w.app, token_req(&code_form(&code))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    assert_eq!(stored_tokens(&pool).await, 0);
}

/// An empty or absent subject is no subject: every such user's token would
/// be filed under the same key, as with the literal "unknown".
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_empty_subject_from_userinfo_is_no_subject(pool: PgPool) {
    let w = world(&pool).await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"access_token": UPSTREAM_ACCESS})),
        )
        .mount(&w.idp)
        .await;
    Mock::given(method("GET"))
        .and(path("/userinfo"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"sub": ""})))
        .mount(&w.idp)
        .await;
    let code = unique_code().await;
    let (s, b, _) = send(&w.app, token_req(&code_form(&code))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    assert_eq!(stored_tokens(&pool).await, 0, "no token under an empty key");
}

/// A session of another tenant authenticates nobody here, so it cannot lend
/// the exchange an identity.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_gateway_session_of_another_tenant_lends_no_identity(pool: PgPool) {
    let w = world(&pool).await;
    idp_answers(&w.idp).await;
    sqlx::query("UPDATE idp_servers SET userinfo_endpoint = NULL WHERE id = $1")
        .bind(IDP)
        .execute(&pool)
        .await
        .unwrap();
    let jwt = common::make_portal_jwt(8802, "user-8802", OTHER_T);
    let code = unique_code().await;
    let mut req = token_req(&code_form(&code));
    req.headers_mut().insert(
        "x-gateway-authorization",
        format!("Bearer {jwt}").parse().unwrap(),
    );
    let (s, b, _) = send(&w.app, req).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    assert_eq!(stored_tokens(&pool).await, 0);
}

/// An authenticated person's own id is no subject at the identity provider:
/// without a subject the provider stated (no userinfo endpoint, or its call
/// failed), nothing is stored and no row of the provider's user with that
/// subject is taken over.
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_authenticated_callers_own_id_is_never_the_subject(pool: PgPool) {
    let w = world(&pool).await;
    common::seed_resource_group(&pool, "rg-m6", T).await;
    common::seed_end_user(&pool, 8803, T).await;
    let key = common::seed_api_key(&pool, T, "rg-m6", Some(8803), "m6-key").await;
    // The provider's own user "8803" authorized earlier: their row.
    seed_stored_token(&w.state, T, "8803", SRV, 3600, None, None).await;
    let before: (Option<String>, String) = sqlx::query_as(
        "SELECT gateway_user_id, credential_generation::text FROM oauth_tokens \
          WHERE idp_user_id = '8803'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"access_token": UPSTREAM_ACCESS})),
        )
        .mount(&w.idp)
        .await;
    Mock::given(method("GET"))
        .and(path("/userinfo"))
        .respond_with(ResponseTemplate::new(503))
        .mount(&w.idp)
        .await;
    for no_userinfo_endpoint in [false, true] {
        if no_userinfo_endpoint {
            sqlx::query("UPDATE idp_servers SET userinfo_endpoint = NULL WHERE id = $1")
                .bind(IDP)
                .execute(&pool)
                .await
                .unwrap();
        }
        let code = unique_code().await;
        let mut req = token_req(&code_form(&code));
        req.headers_mut().insert("x-api-key", key.parse().unwrap());
        let (s, b, _) = send(&w.app, req).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{no_userinfo_endpoint}: {b}");
        assert!(b.to_string().contains("oauth_subject_unavailable"), "{b}");
        assert!(b.get("access_token").is_none(), "{b}");
    }
    let after: (Option<String>, String) = sqlx::query_as(
        "SELECT gateway_user_id, credential_generation::text FROM oauth_tokens \
          WHERE idp_user_id = '8803'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(before, after, "the provider's user's row is untouched");
    assert_eq!(stored_tokens(&pool).await, 1);
}

// ── Client secret resolution ───────────────────────────────────────────

pub(crate) async fn seed_client(
    state: &SharedState,
    pool: &PgPool,
    client_type: &str,
    secret: Option<&str>,
    active: bool,
) {
    sqlx::query(
        "INSERT INTO oauth_app_clients (id, tenant_id, name, app_type, idp_id, client_id, \
         encrypted_client_secret, redirect_uri, scopes, client_type, supports_pkce, \
         allowed_grant_types, is_active) \
         VALUES ('oac-1', $1, 'oac', 'web', $2, 'client-1', $3, 'https://app.example/cb', \
                 '[]'::json, $4, true, '[]'::json, $5)",
    )
    .bind(T)
    .bind(IDP)
    .bind(secret.map(|s| {
        state
            .encryption
            .encrypt_row(
                brutor_gateway_core::services::encryption::Row::new(
                    "oauth_app_clients",
                    "encrypted_client_secret",
                    "oac-1",
                    Some(T),
                ),
                s,
            )
            .unwrap()
    }))
    .bind(client_type)
    .bind(active)
    .execute(pool)
    .await
    .unwrap();
    common::seed_server_config(pool, "sc-oauth", T, SRV).await;
    sqlx::query("UPDATE server_configs SET oauth_client_id = 'oac-1' WHERE id = 'sc-oauth'")
        .execute(pool)
        .await
        .unwrap();
}

pub(crate) fn no_pkce_form(code: &str) -> Vec<(&str, &str)> {
    vec![
        ("grant_type", "authorization_code"),
        ("code", code),
        ("client_id", "client-1"),
    ]
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_confidential_clients_stored_secret_goes_to_the_idp_not_the_client(pool: PgPool) {
    let w = world(&pool).await;
    seed_client(&w.state, &pool, "confidential", Some("stored-s3cret"), true).await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .and(body_string_contains("client_secret=stored-s3cret"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"access_token": UPSTREAM_ACCESS})),
        )
        .expect(1)
        .mount(&w.idp)
        .await;
    Mock::given(method("GET"))
        .and(path("/userinfo"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"sub": "u1"})))
        .mount(&w.idp)
        .await;
    // The client authenticates with its secret; the gateway verifies it and
    // sends the IdP the one it holds (the client presenting none is refused:
    // `facade_grants`).
    let code = unique_code().await;
    let mut form = code_form(&code);
    form.push(("client_secret", "stored-s3cret"));
    let (s, b, _) = send(&w.app, token_req(&form)).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert!(!b.to_string().contains("stored-s3cret"));
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_public_pkce_client_sends_no_secret(pool: PgPool) {
    let w = world(&pool).await;
    seed_client(&w.state, &pool, "public", None, true).await;
    idp_answers(&w.idp).await;
    let code = unique_code().await;
    let (s, b, _) = send(&w.app, token_req(&code_form(&code))).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let sent = w.idp.received_requests().await.unwrap();
    let body = String::from_utf8_lossy(&sent[0].body).to_string();
    assert!(!body.contains("client_secret"), "{body}");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_confidential_client_with_no_usable_secret_fails_before_the_idp(pool: PgPool) {
    let w = world(&pool).await;
    seed_client(&w.state, &pool, "confidential", None, true).await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&w.idp)
        .await;
    let code = unique_code().await;
    let mut form = code_form(&code);
    form.push(("client_secret", "presented"));
    let (s, b, _) = send(&w.app, token_req(&form)).await;
    assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR, "{b}");
    assert!(b.to_string().contains("no stored secret"), "{b}");

    // A secret that cannot be decrypted is a failure too, not "no secret".
    sqlx::query("UPDATE oauth_app_clients SET encrypted_client_secret = 'not-a-ciphertext'")
        .execute(&pool)
        .await
        .unwrap();
    let code = unique_code().await;
    let mut form = code_form(&code);
    form.push(("client_secret", "presented"));
    let (s, b, _) = send(&w.app, token_req(&form)).await;
    assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR, "{b}");
    assert!(b.to_string().contains("decrypt"), "{b}");
}

/// A code whose authorization used no PKCE is refused before any client
/// lookup (PKCE is required of every client), and so is a code presented with
/// another client id than its authorization's; neither reaches the IdP.
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_unmatched_client_is_refused_with_its_reason(pool: PgPool) {
    let w = world(&pool).await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&w.idp)
        .await;
    for client_type in [None, Some("confidential"), Some("public")] {
        if let Some(t) = client_type {
            sqlx::query("DELETE FROM server_configs")
                .execute(&pool)
                .await
                .unwrap();
            sqlx::query("DELETE FROM oauth_app_clients")
                .execute(&pool)
                .await
                .unwrap();
            seed_client(&w.state, &pool, t, Some("s"), true).await;
        }
        let code = no_pkce_code().await;
        let mut form = no_pkce_form(&code);
        form.push(("client_secret", "s"));
        let (s, b, _) = send(&w.app, token_req(&form)).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{client_type:?}: {b}");
        assert_eq!(b["error"], "invalid_grant", "{b}");
        assert!(b.to_string().contains("PKCE"), "{b}");
    }

    // A code presented with another client id than its authorization's is
    // refused by the bridge before any client lookup.
    let code = unique_code().await;
    let (s, b, _) = send(
        &w.app,
        token_req(&[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("client_id", "client-other"),
            ("code_verifier", "verifier-1"),
        ]),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    assert!(b.to_string().contains("client_id does not match"), "{b}");
}

// ── Capability discovery on the first exchange ─────────────────────────

pub(crate) async fn discovered(
    pool: &PgPool,
) -> (Option<Value>, Option<bool>, Option<String>, Option<String>) {
    sqlx::query_as(
        "SELECT capabilities::json, wants_listener, protocol_version, dialect \
         FROM mcp_servers WHERE id = $1",
    )
    .bind(SRV)
    .fetch_one(pool)
    .await
    .unwrap()
}

pub(crate) async fn answer_list(mcp: &MockServer, rpc: &str, key: &str, item: &str) {
    Mock::given(method("POST"))
        .and(body_string_contains(format!("\"method\":\"{rpc}\"")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0", "id": 2, "result": {key: [{"name": item}]},
        })))
        .mount(mcp)
        .await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_first_exchange_discovers_a_stateless_server(pool: PgPool) {
    let w = world(&pool).await;
    idp_answers(&w.idp).await;
    Mock::given(method("POST"))
        .and(body_string_contains("\"method\":\"server/discover\""))
        .and(header(
            "authorization",
            format!("Bearer {UPSTREAM_ACCESS}").as_str(),
        ))
        .and(header("mcp-method", "server/discover"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0", "id": 1,
            "result": {
                "supportedVersions": ["2025-01-01", "2026-07-28"],
                "ttlMs": 60000,
                "capabilities": {"extensions": {"io.modelcontextprotocol/tasks": {}}},
            },
        })))
        .mount(&w.mcp)
        .await;
    answer_list(&w.mcp, "tools/list", "tools", "t1").await;
    answer_list(&w.mcp, "resources/list", "resources", "r1").await;
    answer_list(&w.mcp, "prompts/list", "prompts", "p1").await;
    answer_list(
        &w.mcp,
        "resources/templates/list",
        "resourceTemplates",
        "rt1",
    )
    .await;

    let code = unique_code().await;
    let (s, b, _) = send(&w.app, token_req(&code_form(&code))).await;
    assert_eq!(s, StatusCode::OK, "{b}");

    let (caps, listener, version, dialect) = discovered(&pool).await;
    let caps = caps.expect("capabilities");
    assert_eq!(caps["tools"][0]["name"], "t1");
    assert_eq!(caps["resource_templates"][0]["name"], "rt1");
    assert_eq!(caps["_brutor"]["ttl_ms"], 60000);
    assert!(
        caps["extensions"]
            .get("io.modelcontextprotocol/tasks")
            .is_some()
    );
    assert_eq!(listener, Some(false), "stateless servers have no listener");
    assert_eq!(version.as_deref(), Some("2026-07-28"));
    assert_eq!(dialect.as_deref(), Some("stateless"));
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_first_exchange_falls_back_to_the_legacy_handshake(pool: PgPool) {
    let w = world(&pool).await;
    idp_answers(&w.idp).await;
    Mock::given(method("POST"))
        .and(body_string_contains("\"method\":\"server/discover\""))
        .respond_with(ResponseTemplate::new(404))
        .mount(&w.mcp)
        .await;
    Mock::given(method("POST"))
        .and(body_string_contains("\"method\":\"initialize\""))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("mcp-session-id", "sess-1")
                .set_body_json(json!({
                    "jsonrpc": "2.0", "id": 1,
                    "result": {
                        "protocolVersion": "2025-03-26",
                        "capabilities": {"tools": {"listChanged": true}},
                    },
                })),
        )
        .mount(&w.mcp)
        .await;
    Mock::given(method("POST"))
        .and(body_string_contains("notifications/initialized"))
        .and(header("mcp-session-id", "sess-1"))
        .respond_with(ResponseTemplate::new(202))
        .expect(1)
        .mount(&w.mcp)
        .await;
    // An SSE answer to a plain request, as some servers send.
    Mock::given(method("POST"))
        .and(body_string_contains("\"method\":\"tools/list\""))
        .and(header("mcp-session-id", "sess-1"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(
            "event: progress\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"note\"}\n\n\
             data: {\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"tools\":[{\"name\":\"sse-tool\"}]}}\n\n",
            "text/event-stream",
        ))
        .mount(&w.mcp)
        .await;
    // The other lists are unsupported: best-effort, empty.
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(405))
        .mount(&w.mcp)
        .await;

    let code = unique_code().await;
    let (s, b, _) = send(&w.app, token_req(&code_form(&code))).await;
    assert_eq!(s, StatusCode::OK, "{b}");

    let (caps, listener, version, dialect) = discovered(&pool).await;
    let caps = caps.expect("capabilities");
    assert_eq!(caps["tools"][0]["name"], "sse-tool");
    assert_eq!(caps["resources"], json!([]));
    assert_eq!(listener, Some(true), "listChanged wants the listener");
    assert_eq!(version.as_deref(), Some("2025-03-26"));
    assert_eq!(dialect.as_deref(), Some("handshake"));
}

/// A broken upstream must not cost the user their authorization.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_server_that_cannot_be_discovered_does_not_fail_the_exchange(pool: PgPool) {
    let w = world(&pool).await;
    idp_answers(&w.idp).await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_string("this is not json"))
        .mount(&w.mcp)
        .await;
    let code = unique_code().await;
    let (s, b, _) = send(&w.app, token_req(&code_form(&code))).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(stored_tokens(&pool).await, 1);
    let (caps, _, _, _) = discovered(&pool).await;
    assert!(caps.is_none() || caps == Some(json!({})), "{caps:?}");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_server_with_capabilities_is_not_discovered_again(pool: PgPool) {
    let w = world(&pool).await;
    idp_answers(&w.idp).await;
    sqlx::query("UPDATE mcp_servers SET capabilities = $1 WHERE id = $2")
        .bind(json!({"tools": [{"name": "known"}]}))
        .bind(SRV)
        .execute(&pool)
        .await
        .unwrap();
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&w.mcp)
        .await;
    let code = unique_code().await;
    let (s, b, _) = send(&w.app, token_req(&code_form(&code))).await;
    assert_eq!(s, StatusCode::OK, "{b}");
}

// ── Refresh grant ──────────────────────────────────────────────────────

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_refresh_token_that_is_not_our_jwt_is_refused(pool: PgPool) {
    let w = world(&pool).await;
    let secret = common::TEST_KEYRING_MASTER;
    let cases = [
        ("garbage", "not-a-jwt".to_string(), StatusCode::BAD_REQUEST),
        (
            "another signing key",
            forged_jwt(
                "a-completely-different-secret-of-sufficient-length",
                "brutor-agent-control",
                "mcp_auth",
                3600,
            ),
            StatusCode::BAD_REQUEST,
        ),
        (
            "another issuer",
            forged_jwt(secret, "someone-else", "mcp_auth", 3600),
            StatusCode::BAD_REQUEST,
        ),
        (
            "another token type",
            forged_jwt(secret, "brutor-agent-control", "portal", 3600),
            StatusCode::BAD_REQUEST,
        ),
        (
            "a portal session",
            common::make_portal_jwt(1, "u", T),
            StatusCode::BAD_REQUEST,
        ),
    ];
    for (what, token, expected) in cases {
        let (s, b, _) = send(&w.app, token_req(&refresh_form(&token))).await;
        assert_eq!(s, expected, "{what}: {b}");
        assert!(b.get("access_token").is_none(), "{what}: {b}");
    }
    let (s, _, _) = send(&w.app, token_req(&[("grant_type", "refresh_token")])).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "missing refresh_token");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_jwt_for_another_server_cannot_refresh_here(pool: PgPool) {
    let w = world(&pool).await;
    seed_stored_token(&w.state, T, "idp-user-1", "srv-2", 3600, None, None).await;
    let jwt = mcp_refresh(&w.state, T, "idp-user-1", "srv-2").await;
    let (s, b, _) = send(&w.app, token_req(&refresh_form(&jwt))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    assert!(
        b.to_string()
            .contains("not issued by this authorization server"),
        "{b}"
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_refresh_token_refreshes_while_the_stored_token_holds(pool: PgPool) {
    let w = world(&pool).await;
    seed_stored_token(&w.state, T, "idp-user-1", SRV, 3600, None, None).await;
    // An expired access token is no refresh token, however it was signed.
    let expired = forged_jwt(
        common::TEST_KEYRING_MASTER,
        "brutor-agent-control",
        "mcp_auth",
        -3600,
    );
    let (s, b, _) = send(&w.app, token_req(&refresh_form(&expired))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    assert_eq!(b["error"], "invalid_grant", "{b}");
    let access = mcp_jwt(&w.state, T, "idp-user-1", SRV).await;
    let (s, b, _) = send(&w.app, token_req(&refresh_form(&access))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "an access token: {b}");
    // No call to the IdP: the stored token is still good.
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&w.idp)
        .await;
    let refresh = mcp_refresh(&w.state, T, "idp-user-1", SRV).await;
    let (s, b, _) = send(&w.app, token_req(&refresh_form(&refresh))).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(b["token_info"]["auto_refresh"], false);
    let claims = access_claims(&w.state, b["access_token"].as_str().unwrap()).await;
    assert_eq!(claims.sub, "idp-user-1");
    assert!(!b.to_string().contains("stored-access"));
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn no_stored_token_means_no_new_jwt(pool: PgPool) {
    let w = world(&pool).await;
    let jwt = mcp_refresh(&w.state, T, "idp-user-1", SRV).await;
    let (s, b, _) = send(&w.app, token_req(&refresh_form(&jwt))).await;
    // A refresh token of no stored credential stands for nothing.
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    assert_eq!(b["error"], "invalid_grant", "{b}");
    assert!(b.get("access_token").is_none());
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_expired_stored_token_without_refresh_needs_reauthentication(pool: PgPool) {
    let w = world(&pool).await;
    seed_stored_token(&w.state, T, "idp-user-1", SRV, -60, None, None).await;
    let jwt = mcp_refresh(&w.state, T, "idp-user-1", SRV).await;
    let (s, b, _) = send(&w.app, token_req(&refresh_form(&jwt))).await;
    assert_eq!(s, StatusCode::BAD_GATEWAY, "{b}");
    assert!(b.to_string().contains("re-authenticate"), "{b}");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_expired_stored_token_is_refreshed_upstream_with_its_stored_credentials(pool: PgPool) {
    let w = world(&pool).await;
    seed_stored_token(
        &w.state,
        T,
        "idp-user-1",
        SRV,
        -60,
        Some("old-refresh"),
        Some("https://idp.test.local"),
    )
    .await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .and(body_string_contains("grant_type=refresh_token"))
        .and(body_string_contains("refresh_token=old-refresh"))
        .and(body_string_contains("client_id=client-1"))
        .and(body_string_contains("client_secret=client-secret-1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "new-access", "expires_in": "1800",
        })))
        .expect(1)
        .mount(&w.idp)
        .await;
    let jwt = mcp_refresh(&w.state, T, "idp-user-1", SRV).await;
    let (s, b, _) = send(&w.app, token_req(&refresh_form(&jwt))).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(b["token_info"]["auto_refresh"], true);

    let got = w
        .state
        .oauth_token_manager
        .get_valid_token(&pool, None, "idp-user-1", SRV, T, IDP, false)
        .await;
    assert_eq!(got.as_deref(), Some("new-access"));
    // The IdP sent no new refresh token: the old one stays usable.
    let (id, enc): (i32, Option<String>) =
        sqlx::query_as("SELECT id, encrypted_refresh_token FROM oauth_tokens")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        open_token(&w.state, id, "encrypted_refresh_token", &enc.unwrap()),
        "old-refresh"
    );
}

/// The IdP says the grant is gone: the token is revoked, not retried forever.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_401_from_the_idp_revokes_the_stored_token(pool: PgPool) {
    let w = world(&pool).await;
    seed_stored_token(&w.state, T, "idp-user-1", SRV, -60, Some("old"), None).await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(401))
        .mount(&w.idp)
        .await;
    let jwt = mcp_refresh(&w.state, T, "idp-user-1", SRV).await;
    let (s, _, _) = send(&w.app, token_req(&refresh_form(&jwt))).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let revoked: bool = sqlx::query_scalar("SELECT revoked FROM oauth_tokens")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(revoked);

    // And the same refresh token is refused for good: its credential was
    // revoked after it was issued.
    let (s, b, _) = send(&w.app, token_req(&refresh_form(&jwt))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    assert_eq!(b["error"], "invalid_grant", "{b}");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_idp_outage_on_refresh_keeps_the_token_and_fails(pool: PgPool) {
    let w = world(&pool).await;
    seed_stored_token(&w.state, T, "idp-user-1", SRV, -60, Some("old"), None).await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(503).set_body_string("maintenance"))
        .mount(&w.idp)
        .await;
    let jwt = mcp_refresh(&w.state, T, "idp-user-1", SRV).await;
    let (s, b, _) = send(&w.app, token_req(&refresh_form(&jwt))).await;
    assert_eq!(s, StatusCode::BAD_GATEWAY, "{b}");
    let revoked: bool = sqlx::query_scalar("SELECT revoked FROM oauth_tokens")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(!revoked, "an outage is not a revocation");
}

/// SEP-2352 — a token minted under one issuer is never refreshed against
/// another, and is revoked rather than sent there.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_token_minted_under_another_issuer_is_revoked_not_refreshed(pool: PgPool) {
    let w = world(&pool).await;
    seed_stored_token(
        &w.state,
        T,
        "idp-user-1",
        SRV,
        -60,
        Some("old"),
        Some("https://previous-issuer.example"),
    )
    .await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&w.idp)
        .await;
    let jwt = mcp_refresh(&w.state, T, "idp-user-1", SRV).await;
    let (s, b, _) = send(&w.app, token_req(&refresh_form(&jwt))).await;
    assert_eq!(s, StatusCode::BAD_GATEWAY, "{b}");
    assert!(b.to_string().contains("issuer changed"), "{b}");
    let revoked: bool = sqlx::query_scalar("SELECT revoked FROM oauth_tokens")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(revoked);
}

// ── Revocation and listing ─────────────────────────────────────────────

pub(crate) fn revoke_req(srv: &str, bearer: Option<&str>, form_body: &str) -> Request<Body> {
    let mut b = Request::builder()
        .method("POST")
        .uri(format!("/v1/proxy/oauth/{srv}/{IDP}/revoke"))
        .header("content-type", "application/x-www-form-urlencoded");
    if let Some(t) = bearer {
        b = b.header("authorization", format!("Bearer {t}"));
    }
    b.body(Body::from(form_body.to_string())).unwrap()
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn revoking_needs_a_valid_token_and_works_once(pool: PgPool) {
    let w = world(&pool).await;
    seed_stored_token(&w.state, T, "idp-user-1", SRV, 3600, None, None).await;
    let jwt = mcp_jwt(&w.state, T, "idp-user-1", SRV).await;

    let (s, _, _) = send(&w.app, revoke_req(SRV, None, "")).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "no token at all");
    let (s, _, _) = send(&w.app, revoke_req(SRV, Some("garbage"), "")).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _, _) = send(&w.app, revoke_req(SRV, None, "token=garbage")).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert!(
        w.state
            .oauth_token_manager
            .get_valid_token(&pool, None, "idp-user-1", SRV, T, IDP, false)
            .await
            .is_some(),
        "a refused revocation changes nothing"
    );

    let (s, b, _) = send(&w.app, revoke_req(SRV, Some(&jwt), "")).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(b["revoked"], true);
    assert!(
        w.state
            .oauth_token_manager
            .get_valid_token(&pool, None, "idp-user-1", SRV, T, IDP, false)
            .await
            .is_none(),
        "a revoked token is not served"
    );
    let (s, _, _) = send(&w.app, revoke_req(SRV, Some(&jwt), "")).await;
    assert_eq!(s, StatusCode::NOT_FOUND, "nothing left to revoke");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn revoking_through_the_form_field_works(pool: PgPool) {
    let w = world(&pool).await;
    seed_stored_token(&w.state, T, "idp-user-1", SRV, 3600, None, None).await;
    let jwt = mcp_jwt(&w.state, T, "idp-user-1", SRV).await;
    let (s, b, _) = send(
        &w.app,
        revoke_req(SRV, None, &form(&[("token", jwt.as_str())])),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{b}");
}

/// A JWT authorizes its own (tenant, user, server) and nothing else, or the
/// same IdP subject in another tenant could have their credential revoked.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_jwt_cannot_revoke_in_another_tenant_or_on_another_server(pool: PgPool) {
    let w = world(&pool).await;
    seed_stored_token(&w.state, T, "shared-subject", SRV, 3600, None, None).await;
    seed_stored_token(&w.state, T, "shared-subject", "srv-2", 3600, None, None).await;

    // The other tenant, with its own token signing key.
    seed_tenant_with_token_key(&pool, OTHER_T, 1).await;
    let foreign = mcp_jwt(&w.state, OTHER_T, "shared-subject", SRV).await;
    // Signed under the other tenant's key: no token of this tenant at all.
    let (s, b, _) = send(&w.app, revoke_req(SRV, Some(&foreign), "")).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "other tenant: {b}");

    let other_server = mcp_jwt(&w.state, T, "shared-subject", "srv-2").await;
    let (s, b, _) = send(&w.app, revoke_req(SRV, Some(&other_server), "")).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "other server: {b}");

    let live: i64 = sqlx::query_scalar("SELECT count(*) FROM oauth_tokens WHERE NOT revoked")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(live, 2, "nothing was revoked");
}

pub(crate) fn list_req(bearer: Option<&str>) -> Request<Body> {
    let mut b = Request::builder()
        .method("GET")
        .uri(format!("/v1/proxy/oauth/{SRV}/{IDP}/tokens"));
    if let Some(t) = bearer {
        b = b.header("authorization", format!("Bearer {t}"));
    }
    b.body(Body::empty()).unwrap()
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn listing_needs_authentication_and_shows_metadata_only(pool: PgPool) {
    let w = world(&pool).await;
    seed_stored_token(&w.state, T, "idp-user-1", SRV, 3600, Some("r"), None).await;
    seed_stored_token(&w.state, T, "idp-user-2", SRV, 3600, None, None).await;

    let (s, _, _) = send(&w.app, list_req(None)).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _, _) = send(&w.app, list_req(Some("garbage"))).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    let jwt = mcp_jwt(&w.state, T, "idp-user-1", SRV).await;
    let (s, b, _) = send(&w.app, list_req(Some(&jwt))).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let tokens = b["tokens"].as_array().unwrap();
    assert_eq!(tokens.len(), 1, "another user's token is not listed: {b}");
    assert_eq!(tokens[0]["has_refresh_token"], true);
    assert_eq!(tokens[0]["scopes"], json!(["openid"]));
    let raw = b.to_string();
    assert!(!raw.contains("encrypted"), "{raw}");
    assert!(!raw.contains("stored-access"), "{raw}");
    assert!(!raw.contains("client-secret-1"), "{raw}");

    // An expired JWT is not a credential for this route (only for a refresh).
    let expired = forged_jwt(
        common::TEST_KEYRING_MASTER,
        "brutor-agent-control",
        "mcp_auth",
        -3600,
    );
    let (s, _, _) = send(&w.app, list_req(Some(&expired))).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    // A portal session lists what is stored under its gateway user id —
    // where portal sessions are a credential (the Portal extension). A
    // Community gateway refuses the token as it refuses any it cannot verify.
    common::seed_end_user(&pool, 8810, T).await;
    seed_stored_token(&w.state, T, "8810", SRV, 3600, None, None).await;
    let session = common::make_portal_jwt(8810, "user-8810", T);
    let (s, b, _) = send(&w.app, list_req(Some(&session))).await;
    if common::edition_composes("portal") {
        assert_eq!(s, StatusCode::OK, "{b}");
        assert_eq!(b["user_id"], "8810");
        assert_eq!(b["tokens"].as_array().unwrap().len(), 1);
    } else {
        assert_eq!(s, StatusCode::UNAUTHORIZED, "{b}");
    }
}

/// The JWT tenant is checked against the server's tenant before any listing.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_jwt_of_another_tenant_lists_nothing_here(pool: PgPool) {
    let w = world(&pool).await;
    seed_stored_token(&w.state, T, "shared-subject", SRV, 3600, None, None).await;
    // The other tenant, with its own token signing key.
    seed_tenant_with_token_key(&pool, OTHER_T, 1).await;
    let foreign = mcp_jwt(&w.state, OTHER_T, "shared-subject", SRV).await;
    let (s, b, _) = send(&w.app, list_req(Some(&foreign))).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "{b}");
    assert!(b.get("tokens").is_none());
}

// ── Discovery documents ────────────────────────────────────────────────

pub(crate) fn discovery(doc: &str, extra: &[(&str, &str)]) -> Request<Body> {
    let mut b = Request::builder()
        .method("GET")
        .uri(format!("/v1/proxy/oauth/{SRV}/{IDP}/.well-known/{doc}"));
    for (k, v) in extra {
        b = b.header(*k, *v);
    }
    b.body(Body::empty()).unwrap()
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn protected_resource_metadata_points_through_the_gateway(pool: PgPool) {
    let w = world(&pool).await;
    let (s, b, _) = send(
        &w.app,
        discovery(
            "oauth-protected-resource",
            &[
                ("x-forwarded-proto", "https"),
                ("x-forwarded-host", "gw.example"),
            ],
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    // Through the gateway at its public URL; the forwarded headers are not
    // believed (they were, whenever the public URL said localhost).
    assert_eq!(
        b["authorization_servers"][0],
        format!(
            "{}/v1/proxy/oauth/{SRV}/{IDP}",
            w.state.config.public_url.trim_end_matches('/')
        )
    );
    // The resource is the governed route the client calls, never the
    // upstream: the facade's tokens are issued for that route (RFC 8707).
    assert_eq!(
        b["resource"],
        format!(
            "{}/v1/proxy/mcp/{SRV}",
            w.state.config.public_url.trim_end_matches('/')
        )
    );
    assert_ne!(b["resource"], w.mcp.uri());
    assert_eq!(b["bearer_methods_supported"], json!(["header"]));
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_configured_public_url_beats_forwarded_headers(pool: PgPool) {
    let (idp, mcp) = (MockServer::start().await, MockServer::start().await);
    seed_world(&pool, &idp, &mcp).await;
    let mut config = AppConfig::for_test("postgresql://placeholder/replaced".to_string());
    config.public_url = "https://gateway.brutor.example/".to_string();
    let state: SharedState = Arc::new(AppState::new(
        config,
        pool.clone(),
        None,
        reqwest::Client::new(),
        brutor_gateway_core::services::upstream_send::ProviderClient::for_local_upstreams()
            .expect("a provider client"),
        TelemetryState {
            prometheus_handle: None,
        },
    ));
    let app = common::build_oauth_app(state);
    let (s, b, _) = send(
        &app,
        discovery(
            "openid-configuration",
            &[("x-forwarded-host", "attacker.example")],
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let raw = b.to_string();
    assert!(!raw.contains("attacker.example"), "{raw}");
    assert_eq!(
        b["token_endpoint"],
        format!("https://gateway.brutor.example/v1/proxy/oauth/{SRV}/{IDP}/token")
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_openid_document_rewrites_what_the_gateway_fronts_and_keeps_the_rest(pool: PgPool) {
    let w = world(&pool).await;
    sqlx::query(
        "UPDATE idp_servers SET cached_config = $1, jwks_uri = 'https://idp.test.local/jwks', \
         scopes_supported = $2, registration_endpoint = 'https://idp.test.local/reg', \
         dcr_mode = 'open' WHERE id = $3",
    )
    .bind(json!({
        "issuer": "https://idp.test.local",
        "token_endpoint": "https://idp.test.local/token",
        "authorization_response_iss_parameter_supported": true,
        "custom_field": "kept",
        "response_types_supported": ["code", "id_token"],
    }))
    .bind(json!(["openid", "tasks"]))
    .bind(IDP)
    .execute(&pool)
    .await
    .unwrap();

    let (s, b, _) = send(&w.app, discovery("openid-configuration", &[])).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let gw = format!("http://localhost:8100/v1/proxy/oauth/{SRV}/{IDP}");
    assert_eq!(b["issuer"], gw);
    assert_eq!(b["token_endpoint"], format!("{gw}/token"));
    assert_eq!(b["authorization_endpoint"], format!("{gw}/authorize"));
    assert_eq!(b["registration_endpoint"], format!("{gw}/register"));
    assert_eq!(b["custom_field"], "kept");
    assert_eq!(b["response_types_supported"], json!(["code", "id_token"]));
    // The keys this issuer's tokens are signed with: the tenant's token
    // signing keys, never the identity provider's.
    assert_eq!(
        b["jwks_uri"],
        format!("http://localhost:8100/.well-known/brutor-token-keys/{T}")
    );
    assert_eq!(b["scopes_supported"], json!(["openid", "tasks"]));
    assert_eq!(b["code_challenge_methods_supported"], json!(["S256"]));
    // Every authorization response is the facade's, naming it.
    assert_eq!(b["authorization_response_iss_parameter_supported"], true);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn no_authorize_endpoint_is_advertised_without_one_upstream(pool: PgPool) {
    let w = world(&pool).await;
    sqlx::query("UPDATE idp_servers SET authorization_endpoint = NULL WHERE id = $1")
        .bind(IDP)
        .execute(&pool)
        .await
        .unwrap();
    let (s, b, _) = send(&w.app, discovery("openid-configuration", &[])).await;
    assert_eq!(s, StatusCode::OK);
    assert!(b.get("authorization_endpoint").is_none(), "{b}");
    assert!(b.get("client_id_metadata_document_supported").is_none());
}

// ── Authorize ──────────────────────────────────────────────────────────

pub(crate) fn get_req(uri: &str) -> Request<Body> {
    Request::builder()
        .method("GET")
        .uri(uri)
        .body(Body::empty())
        .unwrap()
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn authorize_refuses_an_unknown_server_or_an_idp_with_no_endpoint(pool: PgPool) {
    let w = world(&pool).await;
    let (s, _, _) = send(
        &w.app,
        get_req(&format!(
            "/v1/proxy/oauth/srv-none/{IDP}/authorize?client_id=c"
        )),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _, _) = send(
        &w.app,
        get_req(&format!(
            "/v1/proxy/oauth/{SRV}/idp-none/authorize?client_id=c"
        )),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    sqlx::query("UPDATE idp_servers SET authorization_endpoint = '' WHERE id = $1")
        .bind(IDP)
        .execute(&pool)
        .await
        .unwrap();
    let (s, _, _) = send(
        &w.app,
        get_req(&format!(
            "/v1/proxy/oauth/{SRV}/{IDP}/authorize?client_id=c"
        )),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn authorize_keeps_a_query_already_on_the_idp_endpoint(pool: PgPool) {
    let w = world(&pool).await;
    sqlx::query(
        "UPDATE idp_servers SET authorization_endpoint = 'https://idp.test.local/a?tenant=x' \
         WHERE id = $1",
    )
    .bind(IDP)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO oauth_facade_clients (id, tenant_id, idp_id, client_id, redirect_uris, \
         token_endpoint_auth_method) VALUES ('fc-q', $1, $2, 'c1', '[\"https://app.example/cb\"]', 'none')",
    )
    .bind(T)
    .bind(IDP)
    .execute(&pool)
    .await
    .unwrap();
    let (s, _, h) = send(
        &w.app,
        get_req(&format!(
            "/v1/proxy/oauth/{SRV}/{IDP}/authorize?response_type=code&client_id=c1\
             &redirect_uri=https%3A%2F%2Fapp.example%2Fcb&code_challenge=abc&code_challenge_method=S256&state=s1"
        )),
    )
    .await;
    assert_eq!(s, StatusCode::TEMPORARY_REDIRECT);
    let loc = h["location"].to_str().unwrap();
    assert!(
        loc.starts_with("https://idp.test.local/a?tenant=x&"),
        "{loc}"
    );
    // The state upstream is the bridge's own; the client's stays at the gateway.
    assert!(loc.contains("state="), "{loc}");
    assert!(!loc.contains("state=s1"), "{loc}");
}

/// SSRF: a CIMD document on a private or loopback address is never fetched,
/// and no redirect to the IdP is issued. The answer is a fixed text: why the
/// fetch failed (here, the policy's reason) is logged, never told to an
/// unauthenticated caller (R2-rv1-3).
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_cimd_document_on_a_blocked_address_is_refused(pool: PgPool) {
    let w = redis_world(&pool).await;
    let q = form(&[
        ("response_type", "code"),
        ("client_id", "https://127.0.0.1:9/client.json"),
        ("redirect_uri", "http://127.0.0.1:1/cb"),
        ("code_challenge", "abc"),
        ("code_challenge_method", "S256"),
    ]);
    let (s, b, h) = send(
        &w.app,
        get_req(&format!("/v1/proxy/oauth/{SRV}/{IDP}/authorize?{q}")),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    let text = b.to_string();
    assert!(text.contains("could not be fetched"), "{b}");
    assert!(
        !text.contains("loopback") && !text.contains("refused") && !text.contains("127.0.0.1"),
        "no reason is answered: {b}"
    );
    assert!(!h.contains_key("location"));
}

// ── CIMD callback ──────────────────────────────────────────────────────

pub(crate) fn bridge(idp_secret_enc: Option<String>, verifier_challenge: &str) -> BridgeState {
    BridgeState {
        tenant_id: T.into(),
        mcp_server_id: SRV.into(),
        idp_server_id: IDP.into(),
        client_id: CIMD_URL.into(),
        client: cimd::BridgedClient::Cimd {
            cimd_url: CIMD_URL.into(),
            cimd_client_row: CIMD_ROW.into(),
            idp_client_secret_enc: idp_secret_enc,
        },
        client_redirect_uri: "https://cli.example.com/cb".into(),
        client_state: Some("client-state".into()),
        client_code_challenge: Some(verifier_challenge.into()),
        client_confidential: false,
        gateway_verifier: "gateway-verifier".into(),
        gateway_callback: "https://gw.example/callback".into(),
        idp_client_id: "gateway-owned-client".into(),
        resource: None,
    }
}

/// The `oauth_cimd_clients` row the bridge's secret is sealed for.
pub(crate) const CIMD_ROW: &str = "cimd-test-row";

/// `secret` sealed for [`CIMD_ROW`].
pub(crate) fn sealed_cimd_secret(state: &SharedState, secret: &str) -> String {
    state
        .encryption
        .encrypt_row(
            brutor_gateway_core::services::encryption::Row::new(
                "oauth_cimd_clients",
                "idp_client_secret_encrypted",
                CIMD_ROW,
                Some(T),
            ),
            secret,
        )
        .unwrap()
}

pub(crate) async fn put_bridge(b: &BridgeState) -> String {
    let id = cimd::random_token(24);
    let mut r = brutor_gateway_core::services::cache::usage_state::store::StoreConn::standalone(
        redis().await,
    );
    cimd::redis_put_json(
        &mut r,
        &format!("{}{id}", cimd::BRIDGE_KEY_PREFIX),
        b,
        cimd::BRIDGE_TTL_SECS,
    )
    .await
    .unwrap();
    id
}

pub(crate) async fn put_code(cs: &CodeState) -> String {
    let code = format!("{}{}", cimd::GW_CODE_PREFIX, cimd::random_token(32));
    let mut r = brutor_gateway_core::services::cache::usage_state::store::StoreConn::standalone(
        redis().await,
    );
    cimd::redis_put_json(
        &mut r,
        &format!("{}{code}", cimd::CODE_KEY_PREFIX),
        cs,
        cimd::CODE_TTL_SECS,
    )
    .await
    .unwrap();
    code
}

pub(crate) fn callback_uri(q: &str) -> String {
    format!("/v1/proxy/oauth/{SRV}/{IDP}/callback?{q}")
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_callback_fails_closed_without_redis(pool: PgPool) {
    let w = world_without_redis(&pool).await;
    let (s, _, _) = send(&w.app, get_req(&callback_uri("state=x&code=y"))).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_callback_needs_a_state_it_issued_and_each_state_works_once(pool: PgPool) {
    let w = redis_world(&pool).await;

    let (s, _, _) = send(&w.app, get_req(&callback_uri("code=y"))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "no state");
    let (s, _, h) = send(&w.app, get_req(&callback_uri("code=y&state=forged"))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "a state we never issued");
    assert!(!h.contains_key("location"));

    let id = put_bridge(&bridge(None, "ch")).await;
    let (s, b, h) = send(
        &w.app,
        get_req(&callback_uri(&format!("state={id}&code=idp-code"))),
    )
    .await;
    assert_eq!(s, StatusCode::TEMPORARY_REDIRECT, "{b}");
    let loc = h["location"].to_str().unwrap().to_string();
    assert!(
        loc.starts_with("https://cli.example.com/cb?code=gwc_"),
        "{loc}"
    );
    assert!(loc.contains("state=client-state"), "{loc}");
    assert!(
        !loc.contains("idp-code"),
        "the upstream code stays here: {loc}"
    );

    let (s, _, _) = send(
        &w.app,
        get_req(&callback_uri(&format!("state={id}&code=idp-code"))),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "a replayed state");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_callback_without_a_code_is_refused(pool: PgPool) {
    let w = redis_world(&pool).await;
    let id = put_bridge(&bridge(None, "ch")).await;
    let (s, _, h) = send(&w.app, get_req(&callback_uri(&format!("state={id}")))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert!(!h.contains_key("location"));
}

/// RFC 6749 §4.1.2.1 — the IdP's refusal goes back to the client, with its
/// state, on the redirect the client registered.
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_idp_error_returns_to_the_clients_redirect_with_its_state(pool: PgPool) {
    let w = redis_world(&pool).await;
    let id = put_bridge(&bridge(None, "ch")).await;
    let (s, _, h) = send(
        &w.app,
        get_req(&callback_uri(&format!(
            "state={id}&error=access_denied&error_description=no+thanks"
        ))),
    )
    .await;
    assert_eq!(s, StatusCode::TEMPORARY_REDIRECT);
    let loc = h["location"].to_str().unwrap();
    assert!(loc.starts_with("https://cli.example.com/cb?"), "{loc}");
    assert!(loc.contains("error=access_denied"), "{loc}");
    assert!(loc.contains("error_description=no+thanks"), "{loc}");
    assert!(loc.contains("state=client-state"), "{loc}");
}

/// A redirect URI that already has a query keeps it: a second `?` would
/// corrupt the client's own parameter and lose the error.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_redirect_with_a_query_stays_well_formed(pool: PgPool) {
    let w = redis_world(&pool).await;
    let mut b = bridge(None, "ch");
    b.client_redirect_uri = "https://cli.example.com/cb?tab=1".into();

    let id = put_bridge(&b).await;
    let (s, _, h) = send(
        &w.app,
        get_req(&callback_uri(&format!("state={id}&code=c"))),
    )
    .await;
    assert_eq!(s, StatusCode::TEMPORARY_REDIRECT);
    assert!(
        h["location"]
            .to_str()
            .unwrap()
            .starts_with("https://cli.example.com/cb?tab=1&code=gwc_"),
        "{:?}",
        h["location"]
    );

    let id = put_bridge(&b).await;
    let (s, _, h) = send(
        &w.app,
        get_req(&callback_uri(&format!("state={id}&error=access_denied"))),
    )
    .await;
    assert_eq!(s, StatusCode::TEMPORARY_REDIRECT);
    assert!(
        h["location"]
            .to_str()
            .unwrap()
            .starts_with("https://cli.example.com/cb?tab=1&error=access_denied"),
        "{:?}",
        h["location"]
    );
}

/// A bridge opened for one server and IdP is completed through that path.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_bridge_cannot_be_completed_through_another_servers_callback(pool: PgPool) {
    let w = redis_world(&pool).await;
    let id = put_bridge(&bridge(None, "ch")).await;
    let (s, _, h) = send(
        &w.app,
        get_req(&format!(
            "/v1/proxy/oauth/srv-other/{IDP}/callback?state={id}&code=c"
        )),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert!(!h.contains_key("location"));
}

// ── CIMD token leg ─────────────────────────────────────────────────────

pub(crate) const CLIENT_VERIFIER: &str = "client-pkce-verifier-0123456789";

pub(crate) fn cimd_form<'a>(code: &'a str, verifier: Option<&'a str>) -> Vec<(&'a str, &'a str)> {
    let mut f = vec![
        ("grant_type", "authorization_code"),
        ("code", code),
        ("client_id", CIMD_URL),
        ("redirect_uri", "https://cli.example.com/cb"),
    ];
    if let Some(v) = verifier {
        f.push(("code_verifier", v));
    }
    f
}

pub(crate) fn code_state(secret_enc: Option<String>) -> CodeState {
    CodeState {
        bridge: bridge(secret_enc, &cimd::s256_challenge(CLIENT_VERIFIER)),
        upstream_code: "the-idp-code".into(),
        expires_at: crate::common::db_now().unix_seconds() + 120,
    }
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_bridged_code_without_redis_fails_closed(pool: PgPool) {
    let w = world_without_redis(&pool).await;
    let (s, _, _) = send(
        &w.app,
        token_req(&cimd_form("gwc_x", Some(CLIENT_VERIFIER))),
    )
    .await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_bridged_exchange_uses_the_gateway_leg_upstream(pool: PgPool) {
    let w = redis_world(&pool).await;
    let enc = sealed_cimd_secret(&w.state, "gateway-client-secret");
    let code = put_code(&code_state(Some(enc))).await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .and(body_string_contains("code=the-idp-code"))
        .and(body_string_contains("client_id=gateway-owned-client"))
        .and(body_string_contains("client_secret=gateway-client-secret"))
        .and(body_string_contains("code_verifier=gateway-verifier"))
        .and(body_string_contains(
            "redirect_uri=https%3A%2F%2Fgw.example%2Fcallback",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": UPSTREAM_ACCESS, "refresh_token": UPSTREAM_REFRESH,
        })))
        .expect(1)
        .mount(&w.idp)
        .await;
    Mock::given(method("GET"))
        .and(path("/userinfo"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"sub": "cimd-user"})))
        .mount(&w.idp)
        .await;

    let (s, b, _) = send(&w.app, token_req(&cimd_form(&code, Some(CLIENT_VERIFIER)))).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let raw = b.to_string();
    assert!(!raw.contains(UPSTREAM_ACCESS) && !raw.contains(UPSTREAM_REFRESH));
    assert!(!raw.contains("gateway-client-secret"));
    assert_eq!(b["user"]["user_id"], "cimd-user");
}

/// RFC 7636: the code is bound to the client that started the flow. Each bad
/// proof consumes the code, so a guess gets one try.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_bridged_code_needs_the_right_client_and_pkce_proof(pool: PgPool) {
    let w = redis_world(&pool).await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&w.idp)
        .await;

    let code = put_code(&code_state(None)).await;
    let (s, b, _) = send(
        &w.app,
        token_req(&cimd_form(&code, Some("the-wrong-verifier"))),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    assert!(b.to_string().contains("PKCE"), "{b}");

    // The attempt spent the code: the right verifier is now too late.
    let (s, b, _) = send(&w.app, token_req(&cimd_form(&code, Some(CLIENT_VERIFIER)))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    assert!(b.to_string().contains("already-used"), "{b}");

    let code = put_code(&code_state(None)).await;
    let (s, b, _) = send(&w.app, token_req(&cimd_form(&code, None))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    assert!(b.to_string().contains("code_verifier"), "{b}");

    let code = put_code(&code_state(None)).await;
    let (s, b, _) = send(
        &w.app,
        token_req(&[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("client_id", "https://evil.example/client.json"),
            ("code_verifier", CLIENT_VERIFIER),
        ]),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    assert!(b.to_string().contains("does not match"), "{b}");

    let (s, _, _) = send(
        &w.app,
        token_req(&cimd_form("gwc_never-minted", Some(CLIENT_VERIFIER))),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert_eq!(stored_tokens(&pool).await, 0);
}

/// RFC 6749 §4.1.3 — the redirect the client names must be the one it used.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_bridged_code_is_refused_for_a_different_redirect_uri(pool: PgPool) {
    let w = redis_world(&pool).await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&w.idp)
        .await;
    let code = put_code(&code_state(None)).await;
    let (s, b, _) = send(
        &w.app,
        token_req(&[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("client_id", CIMD_URL),
            ("code_verifier", CLIENT_VERIFIER),
            ("redirect_uri", "https://evil.example/cb"),
        ]),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    assert!(b.to_string().contains("redirect_uri"), "{b}");
}

/// A code is redeemed where it was issued. Otherwise a code minted for one
/// tenant's server files the upstream credential under another's.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_bridged_code_cannot_be_redeemed_at_another_server_or_tenant(pool: PgPool) {
    let w = redis_world(&pool).await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&w.idp)
        .await;
    seed_tenant_with_token_key(&pool, OTHER_T, 1).await;
    common::seed_mcp_server_with_base_url(&pool, "srv-other", OTHER_T, "other", &w.mcp.uri()).await;
    common::seed_idp(&pool, "idp-other", OTHER_T, None, None).await;
    sqlx::query("UPDATE idp_servers SET token_endpoint = $1 WHERE id = 'idp-other'")
        .bind(format!("{}/token", w.idp.uri()))
        .execute(&pool)
        .await
        .unwrap();

    let code = put_code(&code_state(None)).await;
    let (s, b, _) = send(
        &w.app,
        token_req_at(
            "srv-other",
            "idp-other",
            &cimd_form(&code, Some(CLIENT_VERIFIER)),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "other tenant: {b}");
    assert_eq!(stored_tokens(&pool).await, 0);

    common::seed_mcp_server_with_base_url(&pool, "srv-sibling", T, "sib", &w.mcp.uri()).await;
    let code = put_code(&code_state(None)).await;
    let (s, b, _) = send(
        &w.app,
        token_req_at("srv-sibling", IDP, &cimd_form(&code, Some(CLIENT_VERIFIER))),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "sibling server: {b}");
    assert_eq!(stored_tokens(&pool).await, 0);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_bridge_secret_that_cannot_be_decrypted_fails_closed(pool: PgPool) {
    let w = redis_world(&pool).await;
    let code = put_code(&code_state(Some("not-a-ciphertext".into()))).await;
    let (s, b, _) = send(&w.app, token_req(&cimd_form(&code, Some(CLIENT_VERIFIER)))).await;
    assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR, "{b}");
}

// ── Idempotency ────────────────────────────────────────────────────────

/// A code works once (RFC 6749 §4.1.2): the same request again, a retry or
/// a copy of it, gets no token and reaches no IdP (what it issued is revoked:
/// `facade_grants`).
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_retried_exchange_gets_no_token_and_no_second_idp_call(pool: PgPool) {
    let w = redis_world(&pool).await;
    idp_answers(&w.idp).await;
    let code = unique_code().await;
    let (s, first, _) = send(&w.app, token_req(&code_form(&code))).await;
    assert_eq!(s, StatusCode::OK, "{first}");
    let (s, second, _) = send(&w.app, token_req(&code_form(&code))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{second}");
    assert_eq!(second["error"], "invalid_grant", "{second}");
    assert!(second.get("access_token").is_none(), "{second}");
    let token_calls = w
        .idp
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| r.url.path() == "/token")
        .count();
    assert_eq!(token_calls, 1);
}

/// An intercepted code alone gets nothing either, whatever proof it carries.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_replayed_code_with_another_proof_does_not_get_the_cached_token(pool: PgPool) {
    let w = redis_world(&pool).await;
    idp_answers(&w.idp).await;
    let code = unique_code().await;
    let (s, first, _) = send(&w.app, token_req(&code_form(&code))).await;
    assert_eq!(s, StatusCode::OK, "{first}");

    let stolen = [
        ("grant_type", "authorization_code"),
        ("code", code.as_str()),
        ("client_id", "client-1"),
        ("code_verifier", "attacker-guess"),
    ];
    w.idp.reset().await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({"error": "invalid_grant"})))
        .mount(&w.idp)
        .await;
    let (s, b, _) = send(&w.app, token_req(&stolen)).await;
    // The facade's code is single-use: a replay reaches no IdP.
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    assert_eq!(w.idp.received_requests().await.unwrap().len(), 0);
    assert!(b.get("access_token").is_none(), "{b}");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_duplicate_in_flight_exchange_is_a_conflict(pool: PgPool) {
    let w = redis_world(&pool).await;
    let code = unique_code().await;
    let key =
        OAuthTokenManager::create_idempotency_key(IDP, &code, SRV, "client-1", Some("verifier-1"));
    let mut r = brutor_gateway_core::services::cache::usage_state::store::StoreConn::standalone(
        redis().await,
    );
    assert!(
        OAuthTokenManager::check_idempotency(&mut r, &key)
            .await
            .unwrap()
            .is_none(),
        "the first caller proceeds"
    );
    let (s, b, _) = send(&w.app, token_req(&code_form(&code))).await;
    assert_eq!(s, StatusCode::CONFLICT, "{b}");
    assert_eq!(w.idp.received_requests().await.unwrap().len(), 0);
    OAuthTokenManager::cleanup_idempotency(&mut r, &key).await;
}

/// A failure releases the code, or the client's retry would see a 409.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_failed_exchange_can_be_retried(pool: PgPool) {
    let w = redis_world(&pool).await;
    let code = unique_code().await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(500))
        .up_to_n_times(1)
        .mount(&w.idp)
        .await;
    let (s, _, _) = send(&w.app, token_req(&code_form(&code))).await;
    assert_eq!(s, StatusCode::BAD_GATEWAY);

    idp_answers(&w.idp).await;
    let (s, b, _) = send(&w.app, token_req(&code_form(&code))).await;
    assert_eq!(s, StatusCode::OK, "{b}");
}

/// A code put back after a failure keeps its first deadline: one at its
/// deadline stays spent.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_failed_exchange_puts_the_code_back_only_until_its_deadline(pool: PgPool) {
    let w = redis_world(&pool).await;
    let mut cs = registered_code_state();
    cs.expires_at = crate::common::db_now().unix_seconds();
    let code = put_code(&cs).await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&w.idp)
        .await;
    let (s, _, _) = send(&w.app, token_req(&code_form(&code))).await;
    assert_eq!(s, StatusCode::BAD_GATEWAY);
    let (s, b, _) = send(&w.app, token_req(&code_form(&code))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    assert!(b.to_string().contains("already-used"), "{b}");
}

/// A wrong verifier never puts the code back: only the client that proved
/// its PKCE may retry.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_wrong_verifier_spends_the_code(pool: PgPool) {
    let w = redis_world(&pool).await;
    let code = unique_code().await;
    let wrong = [
        ("grant_type", "authorization_code"),
        ("code", code.as_str()),
        ("client_id", "client-1"),
        ("code_verifier", "attacker-guess"),
    ];
    let (s, _, _) = send(&w.app, token_req(&wrong)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    idp_answers(&w.idp).await;
    let (s, b, _) = send(&w.app, token_req(&code_form(&code))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    assert_eq!(w.idp.received_requests().await.unwrap().len(), 0);
}

/// The subject refusal too: it is a definite answer, repeated, not a 409.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_refused_subject_releases_the_code(pool: PgPool) {
    let w = redis_world(&pool).await;
    sqlx::query("UPDATE idp_servers SET userinfo_endpoint = NULL WHERE id = $1")
        .bind(IDP)
        .execute(&pool)
        .await
        .unwrap();
    idp_answers(&w.idp).await;
    let code = unique_code().await;
    for _ in 0..2 {
        let (s, b, _) = send(&w.app, token_req(&code_form(&code))).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    }
}

// ── Dynamic client registration ────────────────────────────────────────

pub(crate) fn register_req(tenant: Option<&str>, body: &str) -> Request<Body> {
    let mut b = Request::builder()
        .method("POST")
        .uri(format!("/v1/proxy/oauth/{SRV}/{IDP}/register"))
        .header("content-type", "application/json");
    if let Some(t) = tenant {
        b = b.header("x-tenant-id", t);
    }
    b.body(Body::from(body.to_string())).unwrap()
}

/// The IdP registers clients (`registration_endpoint`), and the operator
/// opened registration for it (`dcr_mode` `open`); the registration rate
/// limit's windows of the tenant are cleared (they live in the shared test
/// Redis).
pub(crate) async fn with_registration(w: &World, pool: &PgPool) {
    sqlx::query(
        "UPDATE idp_servers SET registration_endpoint = $1, dcr_mode = 'open' WHERE id = $2",
    )
    .bind(format!("{}/register", w.idp.uri()))
    .bind(IDP)
    .execute(pool)
    .await
    .unwrap();
    clear_registration_limits().await;
}

/// Forget the registration rate limit's counts for tenant [`T`] and the test
/// peer address.
pub(crate) async fn clear_registration_limits() {
    let mut r = redis().await;
    let now = crate::common::db_now().unix_seconds();
    for key in brutor_gateway_core::routes::oauth::registration_limit_keys(T, Some(&peer_ip()), now)
    {
        let _: () = redis::cmd("DEL")
            .arg(&key)
            .query_async(&mut r)
            .await
            .unwrap();
    }
}

/// The address [`with_peer`] gives a request: one of this test process's
/// own (from the benchmarking range, by process id). The per-address count
/// lives in the shared test Redis, and every test that opens registration
/// clears this process's count only: a test of another process clearing its
/// own cannot reset the count a test here is filling.
pub(crate) fn peer_ip() -> String {
    let pid = std::process::id();
    format!("198.18.{}.{}", (pid >> 8) & 0xff, pid & 0xff)
}

/// `req` arriving from [`peer_ip`].
pub(crate) fn with_peer(mut req: Request<Body>) -> Request<Body> {
    let peer: std::net::SocketAddr = format!("{}:40000", peer_ip()).parse().unwrap();
    req.extensions_mut()
        .insert(axum::extract::ConnectInfo(peer));
    req
}

/// Registration through the facade is off until the operator turns it on
/// for the IdP (`dcr_mode`, the Control Plane's setting for its own
/// registration endpoint too): `disabled` answers as for an unknown provider
/// and reaches no IdP, and the discovery document advertises no
/// `registration_endpoint`; `initial_access_token` needs a live token
/// (one use each); `open` is rate limited per address and per tenant.
#[sqlx::test(migrations = "./tests/migrations")]
async fn registration_is_off_unless_the_operator_turns_it_on(pool: PgPool) {
    let w = world(&pool).await;
    with_registration(&w, &pool).await;
    sqlx::query("UPDATE idp_servers SET dcr_mode = 'disabled' WHERE id = $1")
        .bind(IDP)
        .execute(&pool)
        .await
        .unwrap();
    Mock::given(method("POST"))
        .and(path("/register"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({"error": "nope"})))
        .mount(&w.idp)
        .await;
    let body = r#"{"redirect_uris":["https://app.example/cb"]}"#;
    let (s, b, _) = send(&w.app, register_req(Some(T), body)).await;
    assert_eq!(s, StatusCode::NOT_FOUND, "{b}");
    assert_eq!(b["error"], "invalid_client_metadata", "{b}");
    assert_eq!(
        w.idp.received_requests().await.unwrap().len(),
        0,
        "no IdP call"
    );
    let (_, discovery, _) = send(
        &w.app,
        get_req(&format!(
            "/v1/proxy/oauth/{SRV}/{IDP}/.well-known/openid-configuration"
        )),
    )
    .await;
    assert!(
        discovery.get("registration_endpoint").is_none(),
        "{discovery}"
    );

    // An initial access token, one use.
    sqlx::query("UPDATE idp_servers SET dcr_mode = 'initial_access_token' WHERE id = $1")
        .bind(IDP)
        .execute(&pool)
        .await
        .unwrap();
    let (s, b, h) = send(&w.app, register_req(Some(T), body)).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "{b}");
    assert_eq!(b["error"], "invalid_token", "{b}");
    assert!(h.get("www-authenticate").is_some());
    use sha2::Digest as _;
    sqlx::query(
        "INSERT INTO dcr_initial_access_tokens (id, tenant_id, idp_id, label, token_sha256, \
         max_uses, uses, created_by, created_at, expires_at) \
         VALUES ('iat-1', $1, $2, 'rollout', $3, 1, 0, 'admin', now(), now() + interval '1 hour')",
    )
    .bind(T)
    .bind(IDP)
    .bind(hex::encode(sha2::Sha256::digest(b"bdcr_live")))
    .execute(&pool)
    .await
    .unwrap();
    for (n, expected) in [(0, StatusCode::BAD_REQUEST), (1, StatusCode::UNAUTHORIZED)] {
        let mut req = register_req(Some(T), body);
        req.headers_mut()
            .insert("authorization", "Bearer bdcr_live".parse().unwrap());
        let (s, b, _) = send(&w.app, req).await;
        // The first use reaches the IdP (which refuses here); the second
        // finds the token used up.
        assert_eq!(s, expected, "use {n}: {b}");
    }
    let uses: i32 =
        sqlx::query_scalar("SELECT uses FROM dcr_initial_access_tokens WHERE id = 'iat-1'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(uses, 1);

    // Open: ten an hour from one address.
    sqlx::query("UPDATE idp_servers SET dcr_mode = 'open' WHERE id = $1")
        .bind(IDP)
        .execute(&pool)
        .await
        .unwrap();
    // The eleven registrations fall in one window of the limit's (an hour
    // on the gateway's clock), not across its edge.
    let into_window = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("after the epoch")
        .as_secs()
        % 3600;
    if into_window > 3600 - 30 {
        tokio::time::sleep(std::time::Duration::from_secs(3601 - into_window)).await;
    }
    clear_registration_limits().await;
    for n in 0..10 {
        let (s, b, _) = send(&w.app, with_peer(register_req(Some(T), body))).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "attempt {n}: {b}");
    }
    let (s, b, h) = send(&w.app, with_peer(register_req(Some(T), body))).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS, "{b}");
    assert!(h.get("retry-after").is_some());
    clear_registration_limits().await;
}

/// A client id the IdP issues again never rewrites the redirect URIs the
/// gateway keeps for it (pre-review L10).
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_reissued_client_id_does_not_rewrite_its_redirect_uris(pool: PgPool) {
    let w = world(&pool).await;
    with_registration(&w, &pool).await;
    Mock::given(method("POST"))
        .and(path("/register"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({"client_id": "same"})))
        .mount(&w.idp)
        .await;
    let (s, b, _) = send(
        &w.app,
        register_req(Some(T), r#"{"redirect_uris":["https://app.example/cb"]}"#),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    let (s, b, _) = send(
        &w.app,
        register_req(
            Some(T),
            r#"{"redirect_uris":["https://attacker.example/cb"]}"#,
        ),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_GATEWAY, "{b}");
    let uris: Value = sqlx::query_scalar(
        "SELECT redirect_uris::jsonb FROM oauth_facade_clients WHERE client_id = 'same'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(uris, json!(["https://app.example/cb"]));
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn registration_refusals(pool: PgPool) {
    let w = world(&pool).await;
    let (s, _, _) = send(&w.app, register_req(None, "{}")).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "no tenant");
    let (s, _, _) = send(&w.app, register_req(Some(OTHER_T), "{}")).await;
    assert_eq!(s, StatusCode::NOT_FOUND, "an IdP of another tenant");
    let (s, _, _) = send(&w.app, register_req(Some(T), "{}")).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "no registration endpoint");

    sqlx::query(
        "UPDATE idp_servers SET registration_endpoint = 'http://169.254.169.254/r' WHERE id = $1",
    )
    .bind(IDP)
    .execute(&pool)
    .await
    .unwrap();
    let (s, _, _) = send(&w.app, register_req(Some(T), "{}")).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "a denied destination");
}

/// SEP-837 — a native client that names no type is not registered as a web
/// client; an explicit type is never overridden.
#[sqlx::test(migrations = "./tests/migrations")]
async fn registration_infers_the_application_type_only_when_absent(pool: PgPool) {
    let w = world(&pool).await;
    with_registration(&w, &pool).await;
    Mock::given(method("POST"))
        .and(path("/register"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({"client_id": "new"})))
        .mount(&w.idp)
        .await;

    let cases = [
        (r#"{"redirect_uris":["http://localhost:9/cb"]}"#, "native"),
        (r#"{"redirect_uris":["http://127.0.0.1:9/cb"]}"#, "native"),
        (r#"{"redirect_uris":["com.app:/cb"]}"#, "native"),
        (r#"{"redirect_uris":["https://app.example/cb"]}"#, "web"),
        (
            r#"{"application_type":"web","redirect_uris":["http://localhost:9/cb"]}"#,
            "web",
        ),
    ];
    for (i, (body, expected)) in cases.iter().enumerate() {
        // The mock IdP issues the same client id each time, which the facade
        // keeps once: forget it between cases.
        sqlx::query("DELETE FROM oauth_facade_clients")
            .execute(&pool)
            .await
            .unwrap();
        let (s, b, _) = send(&w.app, register_req(Some(T), body)).await;
        assert_eq!(s, StatusCode::CREATED, "{b}");
        let got = &w.idp.received_requests().await.unwrap()[i];
        let sent: Value = serde_json::from_slice(&got.body).unwrap();
        assert_eq!(sent["application_type"], *expected, "{body}");
    }

    // Not JSON, or no redirect URI: refused here, never forwarded.
    let before = w.idp.received_requests().await.unwrap().len();
    for body in ["not-json", r#"{"client_name":"none"}"#] {
        let (s, b, _) = send(&w.app, register_req(Some(T), body)).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{body}: {b}");
    }
    assert_eq!(w.idp.received_requests().await.unwrap().len(), before);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_registration_error_passes_through_and_an_outage_is_a_502(pool: PgPool) {
    let w = world(&pool).await;
    with_registration(&w, &pool).await;
    Mock::given(method("POST"))
        .and(path("/register"))
        .respond_with(
            ResponseTemplate::new(400).set_body_json(json!({"error": "invalid_redirect_uri"})),
        )
        .mount(&w.idp)
        .await;
    let (s, b, _) = send(
        &w.app,
        register_req(Some(T), r#"{"redirect_uris":["https://app.example/cb"]}"#),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert_eq!(b["error"], "invalid_redirect_uri");

    sqlx::query("UPDATE idp_servers SET registration_endpoint = 'http://127.0.0.1:1/r'")
        .execute(&pool)
        .await
        .unwrap();
    let (s, _, _) = send(
        &w.app,
        register_req(Some(T), r#"{"redirect_uris":["https://app.example/cb"]}"#),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_GATEWAY);
}

// ── The token manager on its own ───────────────────────────────────────

/// The facade's tokens verify as what they are and nothing else: an access
/// token expires, a refresh token does not; a token of the old shape, of
/// another issuer or signed with the installation's secret itself verifies
/// as neither.
#[sqlx::test(migrations = "./tests/migrations")]
async fn the_facades_tokens_verify_as_themselves_only(pool: PgPool) {
    seed_tenant_with_token_key(&pool, T, 0).await;
    let state = common::build_test_state(pool);
    let keys = state.oauth_token_manager.mcp_token_keys();
    let public = state.config.public_url.clone();
    let now = crate::common::db_now().unix_seconds();
    let verify = async |token: &str, usage| mat::verify(keys, &public, T, token, usage, now).await;
    let secret = common::TEST_KEYRING_MASTER;
    for token in [
        forged_jwt(secret, "brutor-agent-control", "mcp_auth", -3600),
        forged_jwt(secret, "brutor-agent-control", "mcp_auth", 3600),
        forged_jwt(secret, "brutor-agent-control", "portal", 3600),
        forged_jwt(secret, "other", "mcp_auth", 3600),
        forged_jwt(
            "wrong-key-wrong-key-wrong-key-wrong-key-wrong-key",
            "brutor-agent-control",
            "mcp_auth",
            3600,
        ),
    ] {
        assert!(verify(&token, mat::Use::Access).await.is_err(), "{token}");
        assert!(verify(&token, mat::Use::Refresh).await.is_err(), "{token}");
    }
    let issued = issued_of(&state, T, "u", SRV, IDP).await;
    assert_eq!(
        verify(&issued.access_token, mat::Use::Access)
            .await
            .unwrap()
            .sub,
        "u"
    );
    assert!(
        verify(&issued.access_token, mat::Use::Refresh)
            .await
            .is_err()
    );
    assert_eq!(
        verify(issued.refresh_token.as_deref().unwrap(), mat::Use::Refresh)
            .await
            .unwrap()
            .sub,
        "u"
    );
    assert!(
        verify(issued.refresh_token.as_deref().unwrap(), mat::Use::Access)
            .await
            .is_err()
    );
    assert_eq!(
        mat::verify(
            keys,
            &public,
            T,
            &issued.access_token,
            mat::Use::Access,
            now + 7200
        )
        .await,
        Err(mat::Invalid::Expired)
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn get_valid_token_refreshes_only_when_allowed(pool: PgPool) {
    let w = world(&pool).await;
    let m = &w.state.oauth_token_manager;
    assert!(
        m.get_valid_token(&pool, None, "nobody", SRV, T, IDP, true)
            .await
            .is_none()
    );

    seed_stored_token(&w.state, T, "u1", SRV, -60, Some("r1"), None).await;
    assert!(
        m.get_valid_token(&pool, None, "u1", SRV, T, IDP, false)
            .await
            .is_none(),
        "auto_refresh off: an expired token is not served"
    );

    Mock::given(method("POST"))
        .and(path("/token"))
        .and(body_string_contains("refresh_token=r1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "fresh", "refresh_token": "r2",
        })))
        .expect(1)
        .mount(&w.idp)
        .await;
    assert_eq!(
        m.get_valid_token(&pool, Some("gw-7"), "u1", SRV, T, IDP, true)
            .await
            .as_deref(),
        Some("fresh")
    );
    // Now valid: no second refresh.
    assert_eq!(
        m.get_valid_token(&pool, None, "u1", SRV, T, IDP, true)
            .await
            .as_deref(),
        Some("fresh")
    );
    let (gw, refresh_count): (Option<String>, i32) =
        sqlx::query_as("SELECT gateway_user_id, refresh_count FROM oauth_tokens")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(gw.as_deref(), Some("gw-7"));
    assert_eq!(refresh_count, 1);
}

/// Fail closed: a token that cannot be used is no token, and the failure is
/// raised as a downstream alert instead of being retried in silence.
#[sqlx::test(migrations = "./tests/migrations")]
async fn get_valid_token_returns_nothing_when_refresh_fails(pool: PgPool) {
    let w = world(&pool).await;
    let m = &w.state.oauth_token_manager;
    seed_stored_token(&w.state, T, "u1", SRV, -60, Some("r1"), None).await;

    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(500).set_body_string("boom"))
        .mount(&w.idp)
        .await;
    assert!(
        m.get_valid_token(&pool, None, "u1", SRV, T, IDP, true)
            .await
            .is_none()
    );

    // No expired token, no refresh token: nothing to try.
    seed_stored_token(&w.state, T, "u2", SRV, -60, None, None).await;
    assert!(
        m.get_valid_token(&pool, None, "u2", SRV, T, IDP, true)
            .await
            .is_none()
    );

    // A stored ciphertext that does not decrypt is not served as anything.
    seed_stored_token(&w.state, T, "u3", SRV, 3600, None, None).await;
    sqlx::query(
        "UPDATE oauth_tokens SET encrypted_access_token = 'garbage' WHERE idp_user_id = 'u3'",
    )
    .execute(&pool)
    .await
    .unwrap();
    assert!(
        m.get_valid_token(&pool, None, "u3", SRV, T, IDP, true)
            .await
            .is_none()
    );

    // A corrupt refresh token or client secret fails the refresh.
    seed_stored_token(&w.state, T, "u4", SRV, -60, Some("r4"), None).await;
    sqlx::query(
        "UPDATE oauth_tokens SET encrypted_refresh_token = 'garbage' WHERE idp_user_id = 'u4'",
    )
    .execute(&pool)
    .await
    .unwrap();
    assert!(
        m.get_valid_token(&pool, None, "u4", SRV, T, IDP, true)
            .await
            .is_none()
    );
    seed_stored_token(&w.state, T, "u5", SRV, -60, Some("r5"), None).await;
    sqlx::query(
        "UPDATE oauth_tokens SET encrypted_client_secret = 'garbage' WHERE idp_user_id = 'u5'",
    )
    .execute(&pool)
    .await
    .unwrap();
    assert!(
        m.get_valid_token(&pool, None, "u5", SRV, T, IDP, true)
            .await
            .is_none()
    );

    // A disabled IdP cannot refresh.
    seed_stored_token(&w.state, T, "u6", SRV, -60, Some("r6"), None).await;
    sqlx::query("UPDATE idp_servers SET enabled = false WHERE id = $1")
        .bind(IDP)
        .execute(&pool)
        .await
        .unwrap();
    assert!(
        m.get_valid_token(&pool, None, "u6", SRV, T, IDP, true)
            .await
            .is_none()
    );
}

/// The token lookup is keyed on the tenant.
#[sqlx::test(migrations = "./tests/migrations")]
async fn tokens_do_not_cross_tenants(pool: PgPool) {
    let w = world(&pool).await;
    let m = &w.state.oauth_token_manager;
    seed_stored_token(&w.state, T, "shared", SRV, 3600, None, None).await;
    assert!(
        m.get_valid_token(&pool, None, "shared", SRV, OTHER_T, IDP, true)
            .await
            .is_none()
    );
    assert!(
        !m.revoke_token(&pool, "shared", SRV, OTHER_T, IDP)
            .await
            .unwrap(),
        "another tenant's revocation touches nothing"
    );
    assert!(
        m.get_all_tokens_for_user(&pool, "shared", OTHER_T, None)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        m.get_all_tokens_for_user(&pool, "shared", T, None)
            .await
            .unwrap()
            .len(),
        1
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn storing_again_updates_the_one_row_and_keeps_what_the_idp_did_not_resend(pool: PgPool) {
    let w = world(&pool).await;
    seed_stored_token(&w.state, T, "u", SRV, 3600, Some("r1"), Some("iss-1")).await;
    sqlx::query("UPDATE oauth_tokens SET revoked = true, revoked_at = now()")
        .execute(&pool)
        .await
        .unwrap();
    seed_stored_token(&w.state, T, "u", SRV, 3600, None, None).await;
    let (id, n, revoked, count, issuer, refresh): (
        i32,
        i64,
        bool,
        i32,
        Option<String>,
        Option<String>,
    ) = sqlx::query_as(
        "SELECT id, count(*) OVER (), revoked, refresh_count, issuer, encrypted_refresh_token \
             FROM oauth_tokens",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(n, 1);
    assert!(!revoked, "a new grant reinstates the row");
    assert_eq!(count, 1);
    assert_eq!(issuer.as_deref(), Some("iss-1"));
    assert_eq!(
        open_token(&w.state, id, "encrypted_refresh_token", &refresh.unwrap()),
        "r1"
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn cleanup_respects_the_tenant(pool: PgPool) {
    let w = world(&pool).await;
    let m = &w.state.oauth_token_manager;
    seed_tenant_with_token_key(&pool, OTHER_T, 1).await;
    seed_stored_token(&w.state, T, "live", SRV, 3600, Some("r"), None).await;
    seed_stored_token(&w.state, T, "old", SRV, -40 * 86_400, None, None).await;
    seed_stored_token(&w.state, OTHER_T, "old", SRV, -40 * 86_400, None, None).await;
    seed_stored_token(&w.state, T, "gone", SRV, 3600, None, None).await;
    m.revoke_token(&pool, "gone", SRV, T, IDP).await.unwrap();

    assert_eq!(
        m.cleanup_expired_tokens(&pool, Some(T), 30).await.unwrap(),
        1,
        "only this tenant's old row"
    );
    assert_eq!(
        m.cleanup_expired_tokens(&pool, None, 30).await.unwrap(),
        1,
        "then everyone's"
    );
    assert_eq!(m.cleanup_expired_tokens(&pool, None, 30).await.unwrap(), 0);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn user_info_parses_each_identity_shape_and_refuses_the_rest(pool: PgPool) {
    let state = common::build_test_state(pool);
    let m = &state.oauth_token_manager;
    let idp = MockServer::start().await;
    let at = format!("{}/ui", idp.uri());

    for (body, expect_id, expect_username) in [
        (json!({"sub": "s1", "login": "l"}), "s1", Some("l")),
        (json!({"id": 42}), "42", None),
        (json!({"id_str": "x"}), "x", None),
        (json!({"user": "bob"}), "bob", Some("bob")),
        (json!({"user_id": "uid"}), "uid", None),
        (
            json!({"userid": "uid2", "username": "n"}),
            "uid2",
            Some("n"),
        ),
        (
            json!({"hub_id": 9007199254740993_u64}),
            "9007199254740993",
            None,
        ),
    ] {
        idp.reset().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_json(body.clone()))
            .mount(&idp)
            .await;
        let info = m.get_user_info("tok", &at).await.unwrap();
        assert_eq!(info.user_id, expect_id, "{body}");
        assert_eq!(info.username.as_deref(), expect_username, "{body}");
    }

    for (status, body) in [
        (200, json!({"email": "only@example.com"})),
        (200, json!({"sub": ""})),
        (500, json!({})),
    ] {
        idp.reset().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(status).set_body_json(body.clone()))
            .mount(&idp)
            .await;
        assert!(m.get_user_info("tok", &at).await.is_err(), "{body}");
    }

    idp.reset().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_string("not json"))
        .mount(&idp)
        .await;
    assert!(m.get_user_info("tok", &at).await.is_err());

    // A denied destination never gets the token.
    assert!(
        m.get_user_info("tok", "https://169.254.169.254/ui")
            .await
            .is_err()
    );
}

/// HubSpot puts the token in the URL. It goes there, not in a header, and it
/// must not surface in the error a failed call produces (that error is logged).
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_token_in_the_userinfo_url_stays_out_of_the_error(pool: PgPool) {
    let state = common::build_test_state(pool);
    let m = &state.oauth_token_manager;
    let idp = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/oauth/v1/access-tokens/secret-tok"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"hub_id": 7})))
        .mount(&idp)
        .await;
    let info = m
        .get_user_info(
            "secret-tok",
            &format!("{}/oauth/v1/access-tokens/{{token}}", idp.uri()),
        )
        .await
        .unwrap();
    assert_eq!(info.user_id, "7");
    let sent = &idp.received_requests().await.unwrap()[0];
    assert!(!sent.headers.contains_key("authorization"));

    let err = m
        .get_user_info("secret-tok", "http://127.0.0.1:1/at/{token}")
        .await
        .unwrap_err()
        .to_string();
    assert!(!err.contains("secret-tok"), "token in the error: {err}");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn manager_token_calls_surface_transport_and_config_failures(pool: PgPool) {
    use brutor_gateway_core::models::db::IdpServer;
    let w = world(&pool).await;
    let m = &w.state.oauth_token_manager;
    let mut idp: IdpServer = sqlx::query_as("SELECT * FROM idp_servers WHERE id = $1")
        .bind(IDP)
        .fetch_one(&pool)
        .await
        .unwrap();

    idp.token_endpoint = None;
    assert!(
        m.exchange_authorization_code(&idp, "c", "i", None, None, None)
            .await
            .is_err()
    );
    assert!(
        m.refresh_token_with_idp(&idp, "r", "i", None)
            .await
            .is_err()
    );

    idp.token_endpoint = Some("http://127.0.0.1:1/token".into());
    let e = m
        .exchange_authorization_code(&idp, "c", "i", None, None, None)
        .await
        .unwrap_err();
    assert_eq!(e.status_code(), StatusCode::BAD_GATEWAY);
    let e = m
        .refresh_token_with_idp(&idp, "r", "i", None)
        .await
        .unwrap_err();
    assert_eq!(e.status_code(), StatusCode::BAD_GATEWAY);

    idp.token_endpoint = Some("http://169.254.169.254/token".into());
    assert!(
        m.exchange_authorization_code(&idp, "c", "i", None, None, None)
            .await
            .is_err()
    );
    assert!(
        m.refresh_token_with_idp(&idp, "r", "i", None)
            .await
            .is_err()
    );
}

#[test]
fn idempotency_keys_differ_by_every_part() {
    let base = OAuthTokenManager::create_idempotency_key("i", "c", "s", "cl", Some("p"));
    assert_eq!(
        base,
        OAuthTokenManager::create_idempotency_key("i", "c", "s", "cl", Some("p"))
    );
    for other in [
        OAuthTokenManager::create_idempotency_key("x", "c", "s", "cl", Some("p")),
        OAuthTokenManager::create_idempotency_key("i", "x", "s", "cl", Some("p")),
        OAuthTokenManager::create_idempotency_key("i", "c", "x", "cl", Some("p")),
        OAuthTokenManager::create_idempotency_key("i", "c", "s", "x", Some("p")),
        OAuthTokenManager::create_idempotency_key("i", "c", "s", "cl", Some("x")),
        OAuthTokenManager::create_idempotency_key("i", "c", "s", "cl", None),
    ] {
        assert_ne!(base, other);
    }
    assert!(base.starts_with("token_exchange:"));
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn idempotency_state_machine(_pool: PgPool) {
    let mut r = brutor_gateway_core::services::cache::usage_state::store::StoreConn::standalone(
        redis().await,
    );
    let key = format!("token_exchange:test-{}", uuid::Uuid::new_v4());
    assert!(
        OAuthTokenManager::check_idempotency(&mut r, &key)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        OAuthTokenManager::check_idempotency(&mut r, &key)
            .await
            .unwrap_err()
            .status_code(),
        StatusCode::CONFLICT
    );
    OAuthTokenManager::mark_exchange_completed(&mut r, &key).await;
    // A completed exchange holds no token: a later claim reads the marker
    // the token endpoint answers as a code used again.
    assert_eq!(
        OAuthTokenManager::check_idempotency(&mut r, &key)
            .await
            .unwrap(),
        Some(json!({"redeemed": true}))
    );
    OAuthTokenManager::cleanup_idempotency(&mut r, &key).await;
    assert!(
        OAuthTokenManager::check_idempotency(&mut r, &key)
            .await
            .unwrap()
            .is_none()
    );
    OAuthTokenManager::cleanup_idempotency(&mut r, &key).await;
}

// ── The MCP proxy and the MCP JWT ──────────────

pub(crate) const SRV_Y: &str = "srv-oauth-y";

/// [`world`] plus a second OAuth server with its own upstream, both servers
/// in one resource group, and an API key of that group: the caller's gateway
/// credential, beside which the MCP JWT travels in `Authorization`.
pub(crate) async fn proxy_world(pool: &PgPool) -> (World, MockServer, Router, String) {
    let w = world(pool).await;
    let y = MockServer::start().await;
    common::seed_mcp_server_with_base_url(pool, SRV_Y, T, "oauth-y", &y.uri()).await;
    common::seed_resource_group(pool, "rg-oauth", T).await;
    common::seed_end_user(pool, 9811, T).await;
    common::add_direct_membership(pool, 9811, "rg-oauth", T).await;
    for (sc, srv) in [("sc-px-x", SRV), ("sc-px-y", SRV_Y)] {
        common::seed_server_config(pool, sc, T, srv).await;
        common::bind_server_config_to_rg(pool, sc, "rg-oauth").await;
    }
    let key = common::seed_api_key(pool, T, "rg-oauth", Some(9811), "k-oauth-proxy").await;
    for upstream in [&w.mcp, &y] {
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "jsonrpc": "2.0", "id": 1, "result": {"tools": []},
            })))
            .mount(upstream)
            .await;
    }
    let app = common::build_mcp_app(w.state.clone());
    (w, y, app, key)
}

/// A stored credential for `user` on `srv` whose access token is `access`.
pub(crate) async fn store_access(state: &SharedState, user: &str, srv: &str, access: &str) {
    state
        .oauth_token_manager
        .store_token(
            &state.db,
            None,
            user,
            srv,
            T,
            IDP,
            &brutor_gateway_core::services::oauth_token_manager::ExtractedTokens {
                access_token: access.into(),
                refresh_token: None,
                expires_in: 3600,
                token_type: "Bearer".into(),
                scope: None,
            },
            Some("client-1"),
            None,
            None,
        )
        .await
        .expect("store token");
}

/// `tools/list` on the proxy route of `srv`: the API key in `x-api-key`, the
/// MCP JWT (when there is one) as the bearer.
pub(crate) async fn proxy_list(
    app: &Router,
    key: &str,
    srv: &str,
    jwt: Option<&str>,
) -> (StatusCode, Value) {
    let mut req = common::build_post_request(
        &format!("/v1/proxy/mcp/{srv}"),
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}),
        None,
        Some(T),
    );
    req.headers_mut().insert("x-api-key", key.parse().unwrap());
    if let Some(jwt) = jwt {
        req.headers_mut()
            .insert("authorization", format!("Bearer {jwt}").parse().unwrap());
    }
    let (s, b, _) = send(app, req).await;
    (s, b)
}

/// `tools/list` on `srv`'s route with the facade token `jwt` as the call's
/// only credential (beside another it is refused, `mcp_token_not_alone`).
pub(crate) async fn proxy_list_token(app: &Router, srv: &str, jwt: &str) -> (StatusCode, Value) {
    let req = common::build_post_request(
        &format!("/v1/proxy/mcp/{srv}"),
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}),
        Some(jwt),
        Some(T),
    );
    let (s, b, _) = send(app, req).await;
    (s, b)
}

/// The distinct `Authorization` values `upstream` received (the proxied call
/// and, when a credential was injected, the background capability discovery
/// that follows it). Empty when nothing reached it.
pub(crate) async fn upstream_authorizations(upstream: &MockServer) -> Vec<Option<String>> {
    let mut seen: Vec<Option<String>> = upstream
        .received_requests()
        .await
        .unwrap()
        .iter()
        .map(|r| {
            r.headers
                .get("authorization")
                .map(|v| v.to_str().unwrap().to_string())
        })
        .collect();
    seen.sort();
    seen.dedup();
    seen
}

/// The IdP subject the proxy stamped on the audit rows of `srv`.
pub(crate) async fn audited_idp_users(pool: &PgPool, srv: &str) -> Vec<Option<String>> {
    for _ in 0..100 {
        let rows: Vec<Option<String>> = sqlx::query_scalar(
            "SELECT idp_user_id FROM proxy_logs WHERE tenant_id = $1 AND server_id = $2",
        )
        .bind(T)
        .bind(srv)
        .fetch_all(pool)
        .await
        .unwrap();
        if !rows.is_empty() {
            return rows;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("no audit row for {srv}");
}

/// The positive case: the JWT of a server, on that server's route, injects
/// that server's stored credential and names its IdP user in the audit row.
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_mcp_jwt_injects_its_own_servers_credential_on_its_own_route(pool: PgPool) {
    let (w, y, app, _key) = proxy_world(&pool).await;
    store_access(&w.state, "idp-user-1", SRV, "x-access").await;
    store_access(&w.state, "idp-user-1", SRV_Y, "y-access").await;
    sqlx::query("UPDATE mcp_servers SET auth_type = 'oauth', idp_id = $1 WHERE id = $2")
        .bind(IDP)
        .bind(SRV_Y)
        .execute(&pool)
        .await
        .unwrap();
    let jwt_y = mcp_jwt(&w.state, T, "idp-user-1", SRV_Y).await;

    let (s, b) = proxy_list_token(&app, SRV_Y, &jwt_y).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(
        upstream_authorizations(&y).await,
        vec![Some("Bearer y-access".to_string())]
    );
    assert!(upstream_authorizations(&w.mcp).await.is_empty());
    assert_eq!(
        audited_idp_users(&pool, SRV_Y).await,
        vec![Some("idp-user-1".to_string())]
    );
}

/// An MCP JWT speaks for the server it was minted
/// for. Sent on another server's route it is no credential there (401): the
/// user's upstream token for X is not handed to Y's upstream, nor is the
/// user's own token for Y, which this JWT does not name. Beside another
/// credential it is refused outright (`mcp_token_not_alone`).
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_mcp_jwt_for_another_server_injects_nothing_on_this_route(pool: PgPool) {
    let (w, y, app, key) = proxy_world(&pool).await;
    store_access(&w.state, "idp-user-1", SRV, "x-access").await;
    store_access(&w.state, "idp-user-1", SRV_Y, "y-access").await;
    let jwt_x = mcp_jwt(&w.state, T, "idp-user-1", SRV).await;

    let (s, b) = proxy_list_token(&app, SRV_Y, &jwt_x).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "{b}");
    assert!(b.to_string().contains("not issued for this route"), "{b}");
    let (s, b) = proxy_list(&app, &key, SRV_Y, Some(&jwt_x)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    assert!(b.to_string().contains("mcp_token_not_alone"), "{b}");
    assert!(
        upstream_authorizations(&y).await.is_empty(),
        "Y's upstream is never called"
    );
    assert!(upstream_authorizations(&w.mcp).await.is_empty());
}

/// The same for the tenant: a JWT minted in another tenant names a subject of
/// that tenant's IdP, and names that tenant: on a request naming this tenant
/// it is a credential of another tenant than the request's, refused before
/// any route runs, and nothing is sent.
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_mcp_jwt_of_another_tenant_injects_nothing_on_this_route(pool: PgPool) {
    let (w, _y, app, _key) = proxy_world(&pool).await;
    store_access(&w.state, "idp-user-1", SRV, "x-access").await;
    // The other tenant, with its own token signing key.
    seed_tenant_with_token_key(&pool, OTHER_T, 1).await;
    let foreign = mcp_jwt(&w.state, OTHER_T, "idp-user-1", SRV).await;

    let (s, b) = proxy_list_token(&app, SRV, &foreign).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{b}");
    assert_eq!(b["code"], "tenant_mismatch", "{b}");
    assert!(
        upstream_authorizations(&w.mcp).await.is_empty(),
        "the upstream must not be called"
    );
}

// ── Server and IdP pairing; the IdP in the store ─

pub(crate) const IDP_B: &str = "idp-oauth-b";
pub(crate) const B_ACCESS: &str = "idp-b-access-token";

/// A second enabled IdP of the same tenant, with its own mock. It answers a
/// code exchange with its own access token and names the SAME subject as the
/// first IdP does (`idp-user-1`): two IdPs number their users independently.
/// Nothing links it to [`SRV`].
pub(crate) async fn second_idp(pool: &PgPool) -> MockServer {
    let b = MockServer::start().await;
    common::seed_idp_with_issuer(
        pool,
        IDP_B,
        T,
        "https://idp-b.test.local",
        Some("https://idp-b.test.local/authorize"),
        None,
    )
    .await;
    sqlx::query(
        "UPDATE idp_servers SET token_endpoint = $1, \
         userinfo_endpoint = $2 WHERE id = $3",
    )
    .bind(format!("{}/token", b.uri()))
    .bind(format!("{}/userinfo", b.uri()))
    .bind(IDP_B)
    .execute(pool)
    .await
    .unwrap();
    b
}

pub(crate) async fn idp_b_answers(b: &MockServer) {
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": B_ACCESS, "expires_in": 3600, "token_type": "Bearer",
        })))
        .mount(b)
        .await;
    Mock::given(method("GET"))
        .and(path("/userinfo"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"sub": "idp-user-1"})))
        .mount(b)
        .await;
}

pub(crate) async fn idp_b_is_never_called(b: &MockServer) {
    Mock::given(wiremock::matchers::any())
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(b)
        .await;
}

/// The path names the IdP, and for a PKCE client
/// nothing checked that the tenant configured that IdP for that server: any
/// enabled IdP of the tenant could be named for any server, and the credential
/// it issued was filed under the server.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_pkce_exchange_for_an_unpaired_server_and_idp_is_refused(pool: PgPool) {
    let w = world(&pool).await;
    let b = second_idp(&pool).await;
    idp_b_is_never_called(&b).await;
    let code = code_at(SRV, IDP_B).await;
    let (s, body, _) = send(&w.app, token_req_at(SRV, IDP_B, &code_form(&code))).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{body}");
    assert!(
        body.to_string()
            .contains("not configured for this MCP server"),
        "{body}"
    );
    assert_eq!(stored_tokens(&pool).await, 0);
}

/// The same door for a client that brings its own secret: the secret proves
/// the client to the IdP, not that the IdP belongs to the server.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_client_secret_in_the_form_does_not_pair_a_server_with_an_idp(pool: PgPool) {
    let w = world(&pool).await;
    let b = second_idp(&pool).await;
    idp_b_is_never_called(&b).await;
    let code = {
        let mut cs = registered_code_state();
        cs.bridge.idp_server_id = IDP_B.into();
        put_code(&cs).await
    };
    let mut pairs = code_form(&code);
    pairs.push(("client_secret", "its-own-secret"));
    let (s, body, _) = send(&w.app, token_req_at(SRV, IDP_B, &pairs)).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(stored_tokens(&pool).await, 0);
}

/// And for a CIMD-bridged code: the bridge binds the code to the pair it was
/// started on, which says nothing about whether that pair is configured.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_bridged_code_for_an_unpaired_server_and_idp_is_refused(pool: PgPool) {
    let w = redis_world(&pool).await;
    let b = second_idp(&pool).await;
    idp_b_is_never_called(&b).await;
    let mut cs = code_state(None);
    cs.bridge.idp_server_id = IDP_B.into();
    let code = put_code(&cs).await;
    let (s, body, _) = send(
        &w.app,
        token_req_at(SRV, IDP_B, &cimd_form(&code, Some(CLIENT_VERIFIER))),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(stored_tokens(&pool).await, 0);
}

/// What pairs them: the server's own `idp_id`, or an active OAuth client of
/// that IdP attached to the server. A dynamically registered public client
/// (its `client_id` is in no client row) works on a paired server either way.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_dynamic_pkce_client_works_on_a_server_paired_either_way(pool: PgPool) {
    let w = world(&pool).await;
    let b = second_idp(&pool).await;
    idp_b_answers(&b).await;
    fn dynamic(code: &str) -> Vec<(&str, &str)> {
        vec![
            ("grant_type", "authorization_code"),
            ("code", code),
            ("client_id", "dcr-client-the-idp-issued"),
            ("code_verifier", "verifier-1"),
        ]
    }

    // Paired by the server's `idp_id`.
    sqlx::query("UPDATE mcp_servers SET idp_id = $1 WHERE id = $2")
        .bind(IDP_B)
        .bind(SRV)
        .execute(&pool)
        .await
        .unwrap();
    let (s, body, _) = send(
        &w.app,
        token_req_at(
            SRV,
            IDP_B,
            &dynamic(&code_for(SRV, IDP_B, "dcr-client-the-idp-issued").await),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{body}");

    // Paired by an active client of IdP B on the server, and by nothing else.
    sqlx::query("UPDATE mcp_servers SET idp_id = NULL WHERE id = $1")
        .bind(SRV)
        .execute(&pool)
        .await
        .unwrap();
    seed_client(&w.state, &pool, "public", None, true).await;
    sqlx::query("UPDATE oauth_app_clients SET idp_id = $1")
        .bind(IDP_B)
        .execute(&pool)
        .await
        .unwrap();
    let (s, body, _) = send(
        &w.app,
        token_req_at(
            SRV,
            IDP_B,
            &dynamic(&code_for(SRV, IDP_B, "dcr-client-the-idp-issued").await),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{body}");

    // An inactive client pairs nothing.
    sqlx::query("UPDATE oauth_app_clients SET is_active = false")
        .execute(&pool)
        .await
        .unwrap();
    let (s, body, _) = send(
        &w.app,
        token_req_at(
            SRV,
            IDP_B,
            &dynamic(&code_for(SRV, IDP_B, "dcr-client-the-idp-issued").await),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{body}");

    // Nor does an active client of ANOTHER IdP on the same server.
    sqlx::query("UPDATE oauth_app_clients SET is_active = true, idp_id = $1")
        .bind(IDP)
        .execute(&pool)
        .await
        .unwrap();
    let (s, body, _) = send(
        &w.app,
        token_req_at(
            SRV,
            IDP_B,
            &dynamic(&code_for(SRV, IDP_B, "dcr-client-the-idp-issued").await),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{body}");
}

/// A credential of `idp` for `user` on [`SRV`], with everything a refresh
/// needs, as an exchange at that IdP would have stored it.
pub(crate) async fn store_for_idp(
    state: &SharedState,
    user: &str,
    idp: &str,
    access: &str,
    refresh: Option<&str>,
    expires_in: i64,
) -> Result<(), brutor_gateway_core::services::oauth_token_manager::OAuthError> {
    let issuer: String = sqlx::query_scalar("SELECT issuer FROM idp_servers WHERE id = $1")
        .bind(idp)
        .fetch_one(&state.db)
        .await
        .unwrap();
    state
        .oauth_token_manager
        .store_token(
            &state.db,
            None,
            user,
            SRV,
            T,
            idp,
            &brutor_gateway_core::services::oauth_token_manager::ExtractedTokens {
                access_token: access.into(),
                refresh_token: refresh.map(String::from),
                expires_in,
                token_type: "Bearer".into(),
                scope: None,
            },
            Some(&format!("client-of-{idp}")),
            refresh.map(|_| "secret-of-the-first-client"),
            Some(&issuer),
        )
        .await
}

type StoredRow = (
    String,
    Option<String>,
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    i32,
    bool,
);

/// idp_id, issuer, access (decrypted), refresh (decrypted), client secret
/// (decrypted), client_id, refresh_count, revoked — of the one stored row.
pub(crate) async fn the_stored_row(state: &SharedState) -> StoredRow {
    let rows = stored_rows(state, None).await;
    assert_eq!(rows.len(), 1, "exactly one stored row");
    rows.into_iter().next().unwrap()
}

/// The same, of the one row `idp` holds.
pub(crate) async fn the_stored_row_of(state: &SharedState, idp: &str) -> StoredRow {
    let rows = stored_rows(state, Some(idp)).await;
    assert_eq!(rows.len(), 1, "exactly one stored row of {idp}");
    rows.into_iter().next().unwrap()
}

/// A secret of the `oauth_tokens` row `id` (of `T`), opened for its row.
pub(crate) fn open_token(state: &SharedState, id: i32, column: &str, stored: &str) -> String {
    let id = id.to_string();
    state
        .encryption
        .decrypt_row(
            brutor_gateway_core::services::encryption::Row::new(
                "oauth_tokens",
                column,
                &id,
                Some(T),
            ),
            stored,
        )
        .unwrap_or_else(|e| {
            panic!("oauth_tokens.{column} of row {id} does not open for its row: {e}")
        })
}

/// A stored row as read: id, idp_id, issuer, the three sealed secrets,
/// client_id, refresh_count, revoked.
type StoredRawRow = (
    i32,
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    i32,
    bool,
);

async fn stored_rows(state: &SharedState, idp: Option<&str>) -> Vec<StoredRow> {
    let rows: Vec<StoredRawRow> = sqlx::query_as(
        "SELECT id, idp_id, issuer, encrypted_access_token, encrypted_refresh_token,          encrypted_client_secret, client_id, refresh_count, revoked FROM oauth_tokens          WHERE $1::text IS NULL OR idp_id = $1 ORDER BY id",
    )
    .bind(idp)
    .fetch_all(&state.db)
    .await
    .unwrap();
    rows.into_iter()
        .map(
            |(id, idp_id, issuer, access, refresh, secret, client_id, count, revoked)| {
                let dec = |column: &str, v: String| open_token(state, id, column, &v);
                (
                    idp_id,
                    issuer,
                    dec(
                        "encrypted_access_token",
                        access.expect("a live row's access token"),
                    ),
                    refresh.map(|v| dec("encrypted_refresh_token", v)),
                    secret.map(|v| dec("encrypted_client_secret", v)),
                    client_id,
                    count,
                    revoked,
                )
            },
        )
        .collect()
}

/// Every lookup names the IdP. The same subject
/// string under a second IdP is another person: they do not get the first
/// IdP's credential served, refreshed, revoked, listed or stamped.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_stored_credential_serves_only_the_idp_that_issued_it(pool: PgPool) {
    let w = world(&pool).await;
    let _b = second_idp(&pool).await;
    let m = &w.state.oauth_token_manager;
    store_for_idp(&w.state, "u", IDP, "a-access", None, 3600)
        .await
        .unwrap();

    assert!(
        m.get_valid_token(&pool, None, "u", SRV, T, IDP_B, true)
            .await
            .is_none(),
        "the second IdP's subject is served the first IdP's access token"
    );
    assert_eq!(
        m.get_valid_token(&pool, None, "u", SRV, T, IDP, true)
            .await
            .as_deref(),
        Some("a-access")
    );

    m.record_agent_use(&pool, T, "u", SRV, IDP_B, "agent-of-b")
        .await;
    let actor: Option<String> = sqlx::query_scalar("SELECT last_actor_agent_id FROM oauth_tokens")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(actor, None, "another IdP's use is not this row's use");

    assert!(
        m.get_all_tokens_for_user(&pool, "u", T, Some(IDP_B))
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        m.get_all_tokens_for_user(&pool, "u", T, Some(IDP))
            .await
            .unwrap()
            .len(),
        1
    );

    assert!(
        !m.revoke_token(&pool, "u", SRV, T, IDP_B).await.unwrap(),
        "the second IdP's subject revoked the first IdP's credential"
    );
    assert!(!the_stored_row(&w.state).await.7);
    assert!(m.revoke_token(&pool, "u", SRV, T, IDP).await.unwrap());
}

/// An expired credential is not refreshed for another IdP's subject either:
/// the first IdP's refresh token is not spent on their behalf.
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_expired_credential_is_not_refreshed_for_another_idps_subject(pool: PgPool) {
    let w = world(&pool).await;
    let _b = second_idp(&pool).await;
    Mock::given(wiremock::matchers::any())
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"access_token": "fresh"})))
        .expect(0)
        .mount(&w.idp)
        .await;
    store_for_idp(&w.state, "u", IDP, "a-access", Some("r-a"), -60)
        .await
        .unwrap();
    assert!(
        w.state
            .oauth_token_manager
            .get_valid_token(&pool, None, "u", SRV, T, IDP_B, true)
            .await
            .is_none()
    );
    // Nor through the refresh grant with a token that names the other IdP.
    let jwt_b = mcp_refresh_of(&w.state, T, "u", SRV, IDP_B).await;
    let (s, b, _) = send(&w.app, token_req_at(SRV, IDP_B, &refresh_form(&jwt_b))).await;
    assert_ne!(s, StatusCode::OK, "{b}");
    assert!(b.get("access_token").is_none(), "{b}");
}

/// The store's unique key includes the identity provider: the same subject
/// string at two identity providers is two people, and each holds their own
/// credential for one server. Storing the second writes nothing into the
/// first, each is served only to its own, and each one's re-grant renews its
/// own row.
#[sqlx::test(migrations = "./tests/migrations")]
async fn the_same_subject_at_two_idps_holds_two_independent_credentials(pool: PgPool) {
    let w = world(&pool).await;
    let _b = second_idp(&pool).await;
    let m = &w.state.oauth_token_manager;
    store_for_idp(&w.state, "u", IDP, "a-access", Some("r-a"), 3600)
        .await
        .unwrap();
    let a_before = the_stored_row(&w.state).await;

    store_for_idp(&w.state, "u", IDP_B, "b-access", None, 3600)
        .await
        .expect("the second identity provider stores its own credential");
    assert_eq!(
        the_stored_row_of(&w.state, IDP).await,
        a_before,
        "the second identity provider's credential changed the first one's"
    );
    let b = the_stored_row_of(&w.state, IDP_B).await;
    assert_eq!(b.1.as_deref(), Some("https://idp-b.test.local"));
    assert_eq!(b.2, "b-access");
    assert_eq!(
        b.3, None,
        "the first IdP's refresh token is in the second's row"
    );
    assert_eq!(
        b.4, None,
        "the first client's secret is in the second's row"
    );
    assert_eq!(b.5.as_deref(), Some("client-of-idp-oauth-b"));
    assert_eq!((b.6, b.7), (0, false));

    assert_eq!(
        m.get_valid_token(&pool, None, "u", SRV, T, IDP, true)
            .await
            .as_deref(),
        Some("a-access")
    );
    assert_eq!(
        m.get_valid_token(&pool, None, "u", SRV, T, IDP_B, true)
            .await
            .as_deref(),
        Some("b-access")
    );
    for idp in [IDP, IDP_B] {
        let listed = m
            .get_all_tokens_for_user(&pool, "u", T, Some(idp))
            .await
            .unwrap();
        assert_eq!(listed.len(), 1, "{idp} lists its own credential only");
        assert_eq!(listed[0].idp_id, idp);
    }

    // An agent's use is stamped on the credential it used.
    m.record_agent_use(&pool, T, "u", SRV, IDP_B, "agent-of-b")
        .await;
    let actors: Vec<(String, Option<String>)> =
        sqlx::query_as("SELECT idp_id, last_actor_agent_id FROM oauth_tokens ORDER BY idp_id")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(
        actors,
        vec![
            (IDP.to_string(), None),
            (IDP_B.to_string(), Some("agent-of-b".to_string()))
        ]
    );

    // Each identity provider's re-grant renews its own row and no other.
    store_for_idp(&w.state, "u", IDP, "a-access-2", None, 3600)
        .await
        .unwrap();
    let a = the_stored_row_of(&w.state, IDP).await;
    assert_eq!((a.0.as_str(), a.2.as_str()), (IDP, "a-access-2"));
    assert_eq!(a.3.as_deref(), Some("r-a"), "kept: the IdP sent none");
    assert_eq!(a.6, 1);
    assert_eq!(the_stored_row_of(&w.state, IDP_B).await, b);
}

/// Revoking one identity provider's credential leaves the other's: it is
/// still live, still served, and nothing of it changed. The revoked one stays
/// revoked while the other is stored or renewed, and a new authorization at
/// its own identity provider brings it back without touching the other.
#[sqlx::test(migrations = "./tests/migrations")]
async fn revoking_one_idps_credential_leaves_the_other_idps(pool: PgPool) {
    let w = world(&pool).await;
    let _b = second_idp(&pool).await;
    let m = &w.state.oauth_token_manager;
    store_for_idp(&w.state, "u", IDP, "a-access", Some("r-a"), 3600)
        .await
        .unwrap();
    store_for_idp(&w.state, "u", IDP_B, "b-access", Some("r-b"), 3600)
        .await
        .unwrap();
    let b_before = the_stored_row_of(&w.state, IDP_B).await;

    assert!(m.revoke_token(&pool, "u", SRV, T, IDP).await.unwrap());
    assert!(the_stored_row_of(&w.state, IDP).await.7);
    assert_eq!(
        the_stored_row_of(&w.state, IDP_B).await,
        b_before,
        "revoking the first IdP's credential changed the second IdP's"
    );
    assert!(
        m.get_valid_token(&pool, None, "u", SRV, T, IDP, true)
            .await
            .is_none(),
        "a revoked credential is served, or the other IdP's is served in its place"
    );
    assert_eq!(
        m.get_valid_token(&pool, None, "u", SRV, T, IDP_B, true)
            .await
            .as_deref(),
        Some("b-access")
    );
    assert!(
        !m.revoke_token(&pool, "u", SRV, T, IDP).await.unwrap(),
        "nothing live is left to revoke at the first IdP"
    );
    assert!(!the_stored_row_of(&w.state, IDP_B).await.7);

    // The second IdP's re-grant does not bring the first one's back.
    store_for_idp(&w.state, "u", IDP_B, "b-access-2", None, 3600)
        .await
        .unwrap();
    let a = the_stored_row_of(&w.state, IDP).await;
    assert!(a.7, "another IdP's grant revived a revoked credential");
    assert_eq!((a.2.as_str(), a.3.as_deref()), ("a-access", Some("r-a")));

    // The first IdP's own new authorization does, in its own row.
    store_for_idp(&w.state, "u", IDP, "a-access-2", None, 3600)
        .await
        .unwrap();
    let a = the_stored_row_of(&w.state, IDP).await;
    assert_eq!((a.2.as_str(), a.7), ("a-access-2", false));
    let b = the_stored_row_of(&w.state, IDP_B).await;
    assert_eq!(
        (b.2.as_str(), b.3.as_deref(), b.7),
        ("b-access-2", Some("r-b"), false)
    );
}

/// The number of requests `upstream` has received once no more arrive: a
/// background discovery started by an earlier call has finished.
async fn settled_request_count(upstream: &MockServer) -> usize {
    let mut seen = upstream.received_requests().await.unwrap().len();
    loop {
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        let now = upstream.received_requests().await.unwrap().len();
        if now == seen {
            return seen;
        }
        seen = now;
    }
}

/// The whole flow: the tenant has two IdPs, one person authorised [`SRV`] at
/// the first, and a subject of the same name at the second completes a code
/// exchange for the same server. Both exchanges succeed, each JWT names its
/// own IdP, and on the proxy each JWT carries its own IdP's credential
/// upstream: neither replaced or reaches the other's.
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_exchange_at_a_second_idp_stores_its_own_credential_beside_the_first(pool: PgPool) {
    let (w, _y, app, _key) = proxy_world(&pool).await;
    let b = second_idp(&pool).await;
    // The same person at both IdPs: each token speaks for a person who stands.
    common::seed_idp_link(&pool, T, PERSON, IDP_B, "idp-user-1").await;
    idp_b_answers(&b).await;
    idp_answers(&w.idp).await;
    let oauth = common::build_oauth_app(w.state.clone());

    let (s, body, _) = send(&oauth, token_req(&code_form(&unique_code().await))).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    let first_jwt = body["access_token"].as_str().unwrap().to_string();
    let claims = access_claims(&w.state, &first_jwt).await;
    assert_eq!(claims.idp_id, IDP, "the JWT names the IdP of its subject");
    let first_subject = claims.sub;

    // The tenant pairs the server with the second IdP as well.
    seed_client(&w.state, &pool, "public", None, true).await;
    sqlx::query("UPDATE oauth_app_clients SET idp_id = $1")
        .bind(IDP_B)
        .execute(&pool)
        .await
        .unwrap();
    let (s, body, _) = send(
        &oauth,
        token_req_at(SRV, IDP_B, &code_form(&code_at(SRV, IDP_B).await)),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert!(!body.to_string().contains(B_ACCESS), "{body}");
    let second_jwt = body["access_token"].as_str().unwrap().to_string();
    let claims = access_claims(&w.state, &second_jwt).await;
    assert_eq!(claims.idp_id, IDP_B);
    assert_eq!(
        claims.sub, first_subject,
        "the test is about one subject string at two IdPs"
    );

    let a_row = the_stored_row_of(&w.state, IDP).await;
    assert_eq!(a_row.2, UPSTREAM_ACCESS);
    assert_eq!(a_row.1.as_deref(), Some("https://idp.test.local"));
    let b_row = the_stored_row_of(&w.state, IDP_B).await;
    assert_eq!(b_row.2, B_ACCESS);
    assert_eq!(b_row.1.as_deref(), Some("https://idp-b.test.local"));

    // What each JWT carries upstream: the requests the upstream received
    // since the call started (the proxied call and the capability discovery
    // that follows it), all with that JWT's own IdP's credential.
    for (jwt, access) in [(&first_jwt, UPSTREAM_ACCESS), (&second_jwt, B_ACCESS)] {
        let before = settled_request_count(&w.mcp).await;
        let (s, body) = proxy_list_token(&app, SRV, jwt).await;
        assert_eq!(s, StatusCode::OK, "{body}");
        settled_request_count(&w.mcp).await;
        let carried: Vec<Option<String>> = w.mcp.received_requests().await.unwrap()[before..]
            .iter()
            .map(|r| {
                r.headers
                    .get("authorization")
                    .map(|v| v.to_str().unwrap().to_string())
            })
            .collect();
        assert!(!carried.is_empty(), "the upstream was not called");
        assert!(
            carried
                .iter()
                .all(|v| v.as_deref() == Some(&format!("Bearer {access}"))),
            "{carried:?}"
        );
    }

    // Revoking with the first JWT revokes the first IdP's credential only.
    let (s, body, _) = send(&oauth, revoke_req(SRV, Some(&first_jwt), "")).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert!(the_stored_row_of(&w.state, IDP).await.7);
    assert!(!the_stored_row_of(&w.state, IDP_B).await.7);
    let (s, body) = proxy_list_token(&app, SRV, &first_jwt).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "{body}");
    let (s, body) = proxy_list_token(&app, SRV, &second_jwt).await;
    assert_eq!(s, StatusCode::OK, "{body}");
}

/// On the proxy, a JWT that names another IdP than the stored credential's
/// stands for no stored credential: refused (401), and the upstream is not
/// called with the first IdP's token.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_jwt_naming_another_idp_finds_no_credential_on_the_proxy(pool: PgPool) {
    let (w, _y, app, _key) = proxy_world(&pool).await;
    let _b = second_idp(&pool).await;
    // The person stands at the second IdP too; only the credential is missing.
    common::seed_idp_link(&pool, T, PERSON, IDP_B, "idp-user-1").await;
    store_access(&w.state, "idp-user-1", SRV, "x-access").await;
    let jwt_b = mcp_jwt_of(&w.state, T, "idp-user-1", SRV, IDP_B).await;
    let (s, body) = proxy_list_token(&app, SRV, &jwt_b).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "{body}");
    assert!(
        body.to_string().contains("credential was revoked"),
        "{body}"
    );
    assert!(upstream_authorizations(&w.mcp).await.is_empty());
}

/// No backwards compatibility: a JWT minted before the `idp_id` claim existed
/// names no IdP, so it stands for no credential. It is refused everywhere a
/// JWT is verified, live or expired, and the proxy call it came with is the
/// consent refusal, never sent upstream.
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_mcp_jwt_without_an_idp_is_refused(pool: PgPool) {
    let (w, _y, app, key) = proxy_world(&pool).await;
    store_access(&w.state, "idp-user-1", SRV, "x-access").await;
    let now = common::db_now().unix_seconds();
    let old = encode(
        &Header::default(),
        &json!({
            "sub": "idp-user-1", "iat": now, "exp": now + 3600,
            "iss": "brutor-agent-control", "jti": "j", "tenant_id": T,
            "user_id": "idp-user-1", "mcp_server_id": SRV, "type": "mcp_auth",
        }),
        &EncodingKey::from_secret(common::TEST_KEYRING_MASTER.as_bytes()),
    )
    .unwrap();
    let keys = w.state.oauth_token_manager.mcp_token_keys();
    let now = crate::common::db_now().unix_seconds();
    for usage in [mat::Use::Access, mat::Use::Refresh] {
        assert!(
            mat::verify(keys, &w.state.config.public_url, T, &old, usage, now)
                .await
                .is_err()
        );
    }

    let (s, body) = proxy_list(&app, &key, SRV, Some(&old)).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body["error"], "oauth_consent_required", "{body}");
    assert!(upstream_authorizations(&w.mcp).await.is_empty());

    let oauth = common::build_oauth_app(w.state.clone());
    let (s, _, _) = send(&oauth, token_req(&refresh_form(&old))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "invalid_grant");
    let (s, _, _) = send(&oauth, revoke_req(SRV, Some(&old), "")).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert!(!the_stored_row(&w.state).await.7, "nothing was revoked");
}

/// The refresh and revoke routes name an IdP in their path. A JWT of another
/// IdP is not a credential there, as a JWT of another server is not.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_jwt_of_another_idp_cannot_refresh_revoke_or_list_here(pool: PgPool) {
    let w = world(&pool).await;
    let _b = second_idp(&pool).await;
    // The subject is a person at the first IdP (a token lists only while its
    // person stands); at the second it is nobody.
    common::seed_end_user(&pool, 9817, T).await;
    common::seed_idp_link(&pool, T, 9817, IDP, "u").await;
    store_for_idp(&w.state, "u", IDP, "a-access", Some("r-a"), 3600)
        .await
        .unwrap();
    let jwt_b = mcp_jwt_of(&w.state, T, "u", SRV, IDP_B).await;
    let refresh_b = mcp_refresh_of(&w.state, T, "u", SRV, IDP_B).await;

    // On the first IdP's routes.
    let (s, b, _) = send(
        &w.app,
        token_req(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", &refresh_b),
        ]),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    assert!(b.get("access_token").is_none(), "{b}");
    let (s, b, _) = send(&w.app, revoke_req(SRV, Some(&jwt_b), "")).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{b}");
    assert!(!the_stored_row(&w.state).await.7, "nothing was revoked");

    // Another facade's token is no credential at this facade's token list.
    let (s, b, _) = send(&w.app, list_req(Some(&jwt_b))).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "another IdP's token: {b}");
    let jwt_a = mcp_jwt(&w.state, T, "u", SRV).await;
    let (_, b, _) = send(&w.app, list_req(Some(&jwt_a))).await;
    assert_eq!(b["tokens"].as_array().unwrap().len(), 1, "{b}");
}

// ── A refresh in flight, a revocation, and the other identity provider
//     ──────────────────────────────────────────────

/// The first IdP answers a refresh grant slowly: the window in which the
/// stored row can change under a refresh that has already read it.
async fn idp_refresh_is_slow(idp: &MockServer, answer: ResponseTemplate) {
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(answer.set_delay(std::time::Duration::from_millis(700)))
        .mount(idp)
        .await;
}

/// Start a refresh of `u`'s expired credential of the first IdP and return
/// once the IdP has the request (so the row was read before what follows).
async fn refresh_in_flight(w: &World) -> tokio::task::JoinHandle<Option<String>> {
    let state = w.state.clone();
    let handle = tokio::spawn(async move {
        state
            .oauth_token_manager
            .get_valid_token(&state.db, None, "u", SRV, T, IDP, true)
            .await
    });
    for _ in 0..100 {
        if !w.idp.received_requests().await.unwrap().is_empty() {
            return handle;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    panic!("the refresh never reached the IdP");
}

/// A revocation holds against a refresh that was already in
/// flight. The refresh wrote its result back through the code-exchange
/// upsert, which sets `revoked = false`: a credential revoked while the IdP
/// was answering came back to life, with a new access and refresh token.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_refresh_in_flight_does_not_bring_a_revoked_credential_back(pool: PgPool) {
    let w = world(&pool).await;
    idp_refresh_is_slow(
        &w.idp,
        ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "fresh-access", "refresh_token": "fresh-refresh",
            "expires_in": 3600, "token_type": "Bearer",
        })),
    )
    .await;
    store_for_idp(&w.state, "u", IDP, "a-access", Some("r-a"), -60)
        .await
        .unwrap();

    let refresh = refresh_in_flight(&w).await;
    assert!(
        w.state
            .oauth_token_manager
            .revoke_token(&pool, "u", SRV, T, IDP)
            .await
            .unwrap()
    );
    assert_eq!(
        refresh.await.unwrap(),
        None,
        "a revoked credential's refresh was served"
    );

    let row = the_stored_row(&w.state).await;
    assert!(row.7, "the refresh brought the revoked credential back");
    assert_eq!(row.2, "a-access", "the refresh wrote over a revoked row");
    assert_eq!(row.3.as_deref(), Some("r-a"));
    assert!(
        w.state
            .oauth_token_manager
            .get_valid_token(&pool, None, "u", SRV, T, IDP, true)
            .await
            .is_none()
    );
}

/// A refresh of one identity provider's credential that is in flight while
/// that credential is revoked and the other identity provider stores its own
/// ends on its own row: told `401`, it revokes nothing of the other's.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_stale_refresh_cannot_revoke_another_idps_credential(pool: PgPool) {
    let w = world(&pool).await;
    let _b = second_idp(&pool).await;
    idp_refresh_is_slow(&w.idp, ResponseTemplate::new(401)).await;
    store_for_idp(&w.state, "u", IDP, "a-access", Some("r-a"), -60)
        .await
        .unwrap();
    let m = &w.state.oauth_token_manager;

    let refresh = refresh_in_flight(&w).await;
    assert!(m.revoke_token(&pool, "u", SRV, T, IDP).await.unwrap());
    store_for_idp(&w.state, "u", IDP_B, "b-access", None, 3600)
        .await
        .expect("the second identity provider stores its own credential");
    assert_eq!(refresh.await.unwrap(), None);

    assert!(the_stored_row_of(&w.state, IDP).await.7);
    assert!(
        !the_stored_row_of(&w.state, IDP_B).await.7,
        "the first IdP's stale refresh revoked the second IdP's credential"
    );
    assert_eq!(
        m.get_valid_token(&pool, None, "u", SRV, T, IDP_B, true)
            .await
            .as_deref(),
        Some("b-access")
    );
}

/// The same for a refresh that SUCCEEDS: its tokens belong to the first
/// IdP's revoked credential and are written nowhere, not into the revoked row
/// and not into the other identity provider's.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_stale_refresh_writes_nothing_into_another_idps_credential(pool: PgPool) {
    let w = world(&pool).await;
    let _b = second_idp(&pool).await;
    idp_refresh_is_slow(
        &w.idp,
        ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "fresh-access", "refresh_token": "fresh-refresh",
            "expires_in": 3600, "token_type": "Bearer",
        })),
    )
    .await;
    store_for_idp(&w.state, "u", IDP, "a-access", Some("r-a"), -60)
        .await
        .unwrap();
    let m = &w.state.oauth_token_manager;

    let refresh = refresh_in_flight(&w).await;
    assert!(m.revoke_token(&pool, "u", SRV, T, IDP).await.unwrap());
    store_for_idp(&w.state, "u", IDP_B, "b-access", None, 3600)
        .await
        .expect("the second identity provider stores its own credential");
    assert_eq!(refresh.await.unwrap(), None);

    let b = the_stored_row_of(&w.state, IDP_B).await;
    assert_eq!(
        (b.2.as_str(), b.3.as_deref(), b.7),
        ("b-access", None, false),
        "the second IdP's row carries something of the first IdP's refresh"
    );
    let a = the_stored_row_of(&w.state, IDP).await;
    assert_eq!(
        (a.2.as_str(), a.3.as_deref(), a.7),
        ("a-access", Some("r-a"), true),
        "the refresh wrote into, or revived, the revoked credential"
    );
}

/// The statements a refresh ends with are keyed on the row id AND the
/// identity provider the refresh read. A row whose identity provider is no
/// longer that one (nothing in the gateway does this; another writer of the
/// table could) is neither revoked nor written by a refresh that read it
/// before.
async fn a_refresh_ends_only_on_a_row_still_held_by_the_idp_it_read(
    pool: &PgPool,
    answer: ResponseTemplate,
) {
    let w = world(pool).await;
    let _b = second_idp(pool).await;
    idp_refresh_is_slow(&w.idp, answer).await;
    store_for_idp(&w.state, "u", IDP, "a-access", Some("r-a"), -60)
        .await
        .unwrap();

    let refresh = refresh_in_flight(&w).await;
    sqlx::query("UPDATE oauth_tokens SET idp_id = $1")
        .bind(IDP_B)
        .execute(pool)
        .await
        .unwrap();
    assert_eq!(refresh.await.unwrap(), None);

    let row = the_stored_row(&w.state).await;
    assert_eq!(
        (row.0.as_str(), row.2.as_str(), row.3.as_deref(), row.7),
        (IDP_B, "a-access", Some("r-a"), false),
        "a refresh ended on a row that is no longer its identity provider's"
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_refused_refresh_does_not_revoke_a_row_another_idp_holds_by_then(pool: PgPool) {
    a_refresh_ends_only_on_a_row_still_held_by_the_idp_it_read(&pool, ResponseTemplate::new(401))
        .await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_granted_refresh_does_not_write_a_row_another_idp_holds_by_then(pool: PgPool) {
    a_refresh_ends_only_on_a_row_still_held_by_the_idp_it_read(
        &pool,
        ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "fresh-access", "refresh_token": "fresh-refresh",
            "expires_in": 3600, "token_type": "Bearer",
        })),
    )
    .await;
}

// ---------------------------------------------------------------------------
// A grant's audit row names its grant
// ---------------------------------------------------------------------------

/// The `oauth` rows of tenant [`T`] (proxy type, subtype, flow, success),
/// oldest first, once the background writer has written `n` of them.
async fn grant_rows(
    pool: &PgPool,
    n: usize,
) -> Vec<(String, Option<String>, Option<String>, bool)> {
    for _ in 0..100 {
        let rows: Vec<(String, Option<String>, Option<String>, bool)> = sqlx::query_as(
            "SELECT proxy_type, proxy_subtype, oauth_flow_type, success FROM proxy_logs \
              WHERE tenant_id = $1 AND proxy_type = 'oauth' ORDER BY timestamp, created_at",
        )
        .bind(T)
        .fetch_all(pool)
        .await
        .unwrap();
        if rows.len() >= n {
            return rows;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("fewer than {n} oauth rows for {T}");
}

/// A grant of the MCP OAuth proxy mints a credential: its row is typed by
/// the grant (`proxy_subtype` = `oauth_flow_type`), which is how the
/// control plane's identity views tell it from a call, never by its path.
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_issued_grant_row_names_its_grant(pool: PgPool) {
    use brutor_gateway_core::constants::proxy_subtype;
    let w = world(&pool).await;
    idp_answers(&w.idp).await;
    let code = unique_code().await;
    let (s, b, _) = send(&w.app, token_req(&code_form(&code))).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let (s, b, _) = send(
        &w.app,
        token_req(&refresh_form(b["refresh_token"].as_str().unwrap())),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let rows = grant_rows(&pool, 2).await;
    let ac = proxy_subtype::AUTHORIZATION_CODE.to_string();
    let rt = proxy_subtype::REFRESH_TOKEN.to_string();
    assert_eq!(
        rows,
        vec![
            ("oauth".into(), Some(ac.clone()), Some(ac), true),
            ("oauth".into(), Some(rt.clone()), Some(rt), true),
        ]
    );
}

/// A grant the IdP refuses writes its row with the same subtype.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_refused_code_grant_row_names_its_grant(pool: PgPool) {
    use brutor_gateway_core::constants::proxy_subtype;
    let w = world(&pool).await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({"error": "invalid_grant"})))
        .mount(&w.idp)
        .await;
    let code = unique_code().await;
    let (s, b, _) = send(&w.app, token_req(&code_form(&code))).await;
    assert_eq!(s, StatusCode::BAD_GATEWAY, "{b}");
    let ac = proxy_subtype::AUTHORIZATION_CODE.to_string();
    assert_eq!(
        grant_rows(&pool, 1).await,
        vec![("oauth".into(), Some(ac.clone()), Some(ac), false)]
    );
}

/// A refresh the IdP cannot serve writes its row with the same subtype.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_refused_refresh_grant_row_names_its_grant(pool: PgPool) {
    use brutor_gateway_core::constants::proxy_subtype;
    let w = world(&pool).await;
    seed_stored_token(&w.state, T, "idp-user-1", SRV, -60, Some("old"), None).await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(503).set_body_string("maintenance"))
        .mount(&w.idp)
        .await;
    let jwt = mcp_refresh(&w.state, T, "idp-user-1", SRV).await;
    let (s, b, _) = send(&w.app, token_req(&refresh_form(&jwt))).await;
    assert_eq!(s, StatusCode::BAD_GATEWAY, "{b}");
    let rt = proxy_subtype::REFRESH_TOKEN.to_string();
    assert_eq!(
        grant_rows(&pool, 1).await,
        vec![("oauth".into(), Some(rt.clone()), Some(rt), false)]
    );
}

// ---------------------------------------------------------------------------
// An interrupted grant is still a credential exchange
// ---------------------------------------------------------------------------

/// The rows of `tenant` recorded as interrupted:
/// `(proxy type, subtype, flow, success, custom_metadata.interrupted)`,
/// once `n` are there (or after five seconds, whatever is there).
pub(crate) async fn interrupted_rows(
    pool: &PgPool,
    tenant: &str,
    n: usize,
) -> Vec<(String, Option<String>, Option<String>, bool, Option<bool>)> {
    let mut rows = Vec::new();
    for _ in 0..100 {
        rows = sqlx::query_as(
            "SELECT proxy_type, proxy_subtype, oauth_flow_type, success, \
                    (custom_metadata->>'interrupted')::boolean \
               FROM proxy_logs WHERE tenant_id = $1 AND error_type = 'interrupted' \
              ORDER BY timestamp, id",
        )
        .bind(tenant)
        .fetch_all(pool)
        .await
        .unwrap();
        if rows.len() >= n {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    rows
}

/// Every row of `tenant`.
async fn all_rows(pool: &PgPool, tenant: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM proxy_logs WHERE tenant_id = $1")
        .bind(tenant)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// Send `req` and drop it after `after`, as a client that disconnects (or a
/// timeout) drops the handler's future. It must not have finished by then.
pub(crate) async fn drop_after(app: &Router, req: Request<Body>, after: std::time::Duration) {
    let finished = tokio::time::timeout(after, app.clone().oneshot(req)).await;
    assert!(
        finished.is_err(),
        "the request finished before it was dropped"
    );
}

/// A token request whose body never arrives: the handler waits for its form.
fn hanging_token_req() -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri(format!("/v1/proxy/oauth/{SRV}/{IDP}/token"))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from_stream(futures::stream::pending::<
            Result<axum::body::Bytes, std::io::Error>,
        >()))
        .unwrap()
}

/// Was: a token request dropped mid-exchange (the client disconnected) wrote
/// no row with its grant, so the identity views counted whatever was written
/// for it as a call. Now the exchange is typed when its grant is read, and
/// dropped while the IdP holds the code it writes its row as interrupted,
/// with the grant as its subtype.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_code_grant_dropped_mid_exchange_is_recorded_with_its_grant(pool: PgPool) {
    use brutor_gateway_core::constants::proxy_subtype;
    let w = world(&pool).await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_delay(std::time::Duration::from_secs(30)))
        .mount(&w.idp)
        .await;
    let code = unique_code().await;
    drop_after(
        &w.app,
        token_req(&code_form(&code)),
        std::time::Duration::from_millis(1500),
    )
    .await;
    assert!(
        !w.idp.received_requests().await.unwrap().is_empty(),
        "dropped while the IdP held the code"
    );
    let ac = proxy_subtype::AUTHORIZATION_CODE.to_string();
    assert_eq!(
        interrupted_rows(&pool, T, 1).await,
        vec![(
            "oauth".into(),
            Some(ac.clone()),
            Some(ac),
            false,
            Some(true)
        )]
    );
}

/// A refresh dropped while the IdP refreshes: interrupted, typed by its grant.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_refresh_dropped_mid_exchange_is_recorded_with_its_grant(pool: PgPool) {
    use brutor_gateway_core::constants::proxy_subtype;
    let w = world(&pool).await;
    seed_stored_token(&w.state, T, "idp-user-1", SRV, -60, Some("old"), None).await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_delay(std::time::Duration::from_secs(30)))
        .mount(&w.idp)
        .await;
    let jwt = mcp_refresh(&w.state, T, "idp-user-1", SRV).await;
    drop_after(
        &w.app,
        token_req(&refresh_form(&jwt)),
        std::time::Duration::from_millis(1500),
    )
    .await;
    assert!(!w.idp.received_requests().await.unwrap().is_empty());
    let rt = proxy_subtype::REFRESH_TOKEN.to_string();
    assert_eq!(
        interrupted_rows(&pool, T, 1).await,
        vec![(
            "oauth".into(),
            Some(rt.clone()),
            Some(rt),
            false,
            Some(true)
        )]
    );
}

/// Dropped before its grant was read (the body never came): every request
/// to the token endpoint asks for a credential, so the row is a credential
/// exchange, `token_request`, with no flow.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_token_request_dropped_before_its_grant_is_read_is_still_an_exchange(pool: PgPool) {
    use brutor_gateway_core::constants::proxy_subtype;
    let w = world(&pool).await;
    drop_after(
        &w.app,
        hanging_token_req(),
        std::time::Duration::from_millis(500),
    )
    .await;
    assert_eq!(
        interrupted_rows(&pool, T, 1).await,
        vec![(
            "oauth".into(),
            Some(proxy_subtype::TOKEN_REQUEST.to_string()),
            None,
            false,
            Some(true)
        )]
    );
    assert!(proxy_subtype::CREDENTIAL_EXCHANGES.contains(&proxy_subtype::TOKEN_REQUEST));
}

/// A request that completes writes no interrupted row, whether or not the
/// exchange wrote one of its own: an unsupported grant is refused with no
/// row at all, a completed grant with its own.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_completed_token_request_writes_no_interrupted_row(pool: PgPool) {
    let w = world(&pool).await;
    idp_answers(&w.idp).await;
    let (s, b, _) = send(&w.app, token_req(&[("grant_type", "password")])).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    let (s, b, _) = send(&w.app, token_req(&[("grant_type", "client_credentials")])).await;
    assert!(s.is_client_error(), "{b}");
    let code = unique_code().await;
    let (s, b, _) = send(&w.app, token_req(&code_form(&code))).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    grant_rows(&pool, 1).await;
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    assert_eq!(all_rows(&pool, T).await, 1, "the issued grant's row only");
    assert!(interrupted_rows(&pool, T, 0).await.is_empty());
}

/// A caller that drops token requests at any rate grows the audit chain by
/// a bounded number of rows: past the bound they are counted, not written.
#[sqlx::test(migrations = "./tests/migrations")]
async fn interrupted_token_requests_are_bounded_per_caller(pool: PgPool) {
    use brutor_gateway_core::services::proxy_logger::INTERRUPTED_EXCHANGE_ROWS_PER_CALLER as BOUND;
    let w = world(&pool).await;
    for _ in 0..BOUND + 5 {
        drop_after(
            &w.app,
            hanging_token_req(),
            std::time::Duration::from_millis(100),
        )
        .await;
    }
    let rows = interrupted_rows(&pool, T, BOUND).await;
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    assert_eq!(rows.len(), BOUND);
    assert_eq!(interrupted_rows(&pool, T, BOUND).await.len(), BOUND);
}

/// Where the grant is only known from the body, the call is classified by it
/// as soon as it is parsed, its intent included: a gateway that stops now
/// leaves an intent the next process records as an interrupted
/// `refresh_token` exchange (until then it was a `token_request`). Dropped
/// instead, the guard writes the same row.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_grant_read_from_the_body_classifies_the_calls_intent(pool: PgPool) {
    use brutor_gateway_core::constants::proxy_subtype;
    use brutor_gateway_core::services::audit_admission::AuditAdmissionLayer;
    use brutor_gateway_core::services::background_writer::BackgroundWriter;
    let _serial = crate::audit_durable::SERIAL.lock().await;
    let root = crate::audit_durable::spill_root();
    let mut state = AppState::new(
        AppConfig::for_test("postgresql://placeholder/replaced".to_string()),
        pool.clone(),
        Some(redis().await),
        reqwest::Client::new(),
        brutor_gateway_core::services::upstream_send::ProviderClient::for_local_upstreams()
            .expect("a provider client"),
        TelemetryState {
            prometheus_handle: None,
        },
    );
    common::session_keys::install(state.credential_verifiers.session_keys());
    state.background_writer = BackgroundWriter::new().with_wal(Some(
        crate::audit_durable::open_spill(&root, 64 * 1024 * 1024),
    ));
    let state = common::compose(state, crate::composition::extensions()).state;
    let w = world_on(&pool, state.clone()).await;
    let app = w.app.clone().layer(AuditAdmissionLayer::new(state.clone()));
    seed_stored_token(&w.state, T, "idp-user-1", SRV, -60, Some("old"), None).await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_delay(std::time::Duration::from_secs(30)))
        .mount(&w.idp)
        .await;
    let jwt = mcp_refresh(&w.state, T, "idp-user-1", SRV).await;
    let call = tokio::spawn(app.oneshot(token_req(&refresh_form(&jwt))));
    crate::audit_durable::until("the IdP holds the refresh", 30, async || {
        !w.idp.received_requests().await.unwrap().is_empty()
    })
    .await;
    assert!(
        state.background_writer.custody().intent_log().is_some(),
        "a spill brings an intent log"
    );
    let token_path = format!("/v1/proxy/oauth/{SRV}/{IDP}/token");
    let subtype_on_disk = || {
        std::fs::read_dir(&root)
            .unwrap()
            .filter_map(Result::ok)
            .filter_map(|d| brutor_gateway_core::services::audit_wal::open_intents(&d.path()).ok())
            .flat_map(|(intents, _)| intents)
            .find(|i| i.path == token_path)
            .and_then(|i| i.proxy_subtype)
    };
    crate::audit_durable::until("the intent names the grant", 30, async || {
        subtype_on_disk().as_deref() == Some(proxy_subtype::REFRESH_TOKEN)
    })
    .await;
    // Dropped (the client disconnected): the guard's row, with the grant.
    call.abort();
    let _ = call.await;
    let rt = proxy_subtype::REFRESH_TOKEN.to_string();
    assert_eq!(
        interrupted_rows(&pool, T, 1).await,
        vec![(
            "oauth".into(),
            Some(rt.clone()),
            Some(rt),
            false,
            Some(true)
        )]
    );
    state
        .background_writer
        .drain(std::time::Duration::from_secs(10))
        .await;
    let _ = std::fs::remove_dir_all(root);
}
