// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The OAuth facade's grants, through the
//! real router, a real database, the shared test Redis and a mock IdP:
//!
//! * an authorization code works once. Used again, with the same
//!   proof or another, it answers `invalid_grant` and nothing else, and what
//!   its first redemption issued is revoked (RFC 6749 §4.1.2);
//! * PKCE (S256) is required of every client at the authorize step,
//!   and a confidential client authenticates at the token endpoint
//!   (`client_secret_basic` or `client_secret_post`): the gateway never
//!   fills in the secret it holds for a caller that presented none;
//! * a refresh token expires at its grant's end, works once (each
//!   refresh answers a new one), is bound to its client (and a confidential
//!   client's secret), and the reuse of a rotated one revokes the grant and
//!   the stored credential.

use axum::http::StatusCode;
use base64::Engine as _;
use serde_json::json;
use sqlx::PgPool;
use wiremock::matchers::{body_string_contains, method, path};
use wiremock::{Mock, ResponseTemplate};

use brutor_gateway_core::services::mcp_access_token as mat;

use super::oauth_routes::{
    IDP, SRV, T, UPSTREAM_ACCESS, World, code_form, get_req, idp_answers, refresh_form,
    seed_client, send, token_req, unique_code, world,
};

async fn verify_at(
    w: &World,
    token: &str,
    usage: mat::Use,
    now: i64,
) -> Result<mat::McpTokenClaims, mat::Invalid> {
    mat::verify(
        w.state.oauth_token_manager.mcp_token_keys(),
        &w.state.config.public_url,
        T,
        token,
        usage,
        now,
    )
    .await
}

async fn verify(
    w: &World,
    token: &str,
    usage: mat::Use,
) -> Result<mat::McpTokenClaims, mat::Invalid> {
    verify_at(w, token, usage, crate::common::db_now().unix_seconds()).await
}

async fn stands(w: &World, access_token: &str) -> bool {
    let claims = verify(w, access_token, mat::Use::Access)
        .await
        .expect("an access token");
    mat::credential_stands(&w.state.db, &claims).await.unwrap()
}

fn basic(id: &str, secret: &str) -> String {
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{id}:{secret}"))
    )
}

fn token_calls(received: &[wiremock::Request]) -> usize {
    received.iter().filter(|r| r.url.path() == "/token").count()
}

// ── a code works once ──────────────────────────────────────────────

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_code_used_again_gets_nothing_and_revokes_what_it_issued(pool: PgPool) {
    let w = world(&pool).await;
    idp_answers(&w.idp).await;
    let code = unique_code().await;
    let (s, first, _) = send(&w.app, token_req(&code_form(&code))).await;
    assert_eq!(s, StatusCode::OK, "{first}");
    let access = first["access_token"].as_str().unwrap().to_string();
    let refresh = first["refresh_token"].as_str().unwrap().to_string();
    assert!(stands(&w, &access).await);

    // The same request again: the retry of a client, or a copy of it.
    let (s, again, _) = send(&w.app, token_req(&code_form(&code))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{again}");
    assert_eq!(again["error"], "invalid_grant", "{again}");
    assert!(again.get("access_token").is_none(), "{again}");
    assert!(again.get("refresh_token").is_none(), "{again}");
    // What the first redemption issued is revoked.
    assert!(!stands(&w, &access).await, "the access token is revoked");
    let (s, b, _) = send(&w.app, token_req(&refresh_form(&refresh))).await;
    assert_eq!(
        s,
        StatusCode::BAD_REQUEST,
        "the refresh token is revoked: {b}"
    );
    assert_eq!(token_calls(&w.idp.received_requests().await.unwrap()), 1);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_code_used_again_with_another_proof_revokes_too(pool: PgPool) {
    let w = world(&pool).await;
    idp_answers(&w.idp).await;
    let code = unique_code().await;
    let (s, first, _) = send(&w.app, token_req(&code_form(&code))).await;
    assert_eq!(s, StatusCode::OK, "{first}");
    let access = first["access_token"].as_str().unwrap().to_string();
    let stolen = [
        ("grant_type", "authorization_code"),
        ("code", code.as_str()),
        ("client_id", "client-1"),
        ("code_verifier", "an-attackers-guess"),
    ];
    let (s, b, _) = send(&w.app, token_req(&stolen)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    assert_eq!(b["error"], "invalid_grant", "{b}");
    assert!(
        !stands(&w, &access).await,
        "the first redemption's tokens are revoked"
    );
}

// ── PKCE for every client, client authentication ───────────────────

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_confidential_client_needs_pkce_at_authorize(pool: PgPool) {
    let w = world(&pool).await;
    sqlx::query(
        "INSERT INTO oauth_app_clients (id, tenant_id, name, app_type, idp_id, client_id, \
         redirect_uri, scopes, client_type, supports_pkce, allowed_grant_types, is_active) \
         VALUES ('oac-pkce', $1, 'oac', 'web', $2, 'app-client', 'https://app.example/cb', \
                 '[]'::json, 'confidential', false, '[]'::json, true)",
    )
    .bind(T)
    .bind(IDP)
    .execute(&pool)
    .await
    .unwrap();
    let (s, b, _) = send(
        &w.app,
        get_req(&format!(
            "/v1/proxy/oauth/{SRV}/{IDP}/authorize?response_type=code&client_id=app-client\
             &redirect_uri=https%3A%2F%2Fapp.example%2Fcb"
        )),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    assert_eq!(b["error"], "invalid_request", "{b}");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_confidential_client_authenticates_and_the_stored_secret_is_never_filled_in(
    pool: PgPool,
) {
    let w = world(&pool).await;
    seed_client(&w.state, &pool, "confidential", Some("stored-s3cret"), true).await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .and(body_string_contains("client_secret=stored-s3cret"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"access_token": UPSTREAM_ACCESS})),
        )
        .mount(&w.idp)
        .await;
    Mock::given(method("GET"))
        .and(path("/userinfo"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"sub": "u1"})))
        .mount(&w.idp)
        .await;
    let code = unique_code().await;

    // The code and the verifier alone: no client authentication.
    let (s, b, h) = send(&w.app, token_req(&code_form(&code))).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "{b}");
    assert_eq!(b["error"], "invalid_client", "{b}");
    assert!(h.get("www-authenticate").is_some());
    // A wrong secret.
    let mut wrong = code_form(&code);
    wrong.push(("client_secret", "guess"));
    let (s, b, _) = send(&w.app, token_req(&wrong)).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "{b}");
    assert_eq!(b["error"], "invalid_client", "{b}");
    assert_eq!(
        token_calls(&w.idp.received_requests().await.unwrap()),
        0,
        "nothing reached the IdP"
    );
    // Two methods at once.
    let mut both = token_req(&{
        let mut f = code_form(&code);
        f.push(("client_secret", "stored-s3cret"));
        f
    });
    both.headers_mut().insert(
        "authorization",
        basic("client-1", "stored-s3cret").parse().unwrap(),
    );
    let (s, b, _) = send(&w.app, both).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    assert_eq!(b["error"], "invalid_request", "{b}");

    // client_secret_basic, the right secret.
    let mut right = token_req(&code_form(&code));
    right.headers_mut().insert(
        "authorization",
        basic("client-1", "stored-s3cret").parse().unwrap(),
    );
    let (s, b, _) = send(&w.app, right).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert!(!b.to_string().contains("stored-s3cret"));
}

// ── refresh tokens expire, rotate and are bound to their client ────

async fn redeemed(w: &World) -> (String, String) {
    idp_answers(&w.idp).await;
    let code = unique_code().await;
    let (s, b, _) = send(&w.app, token_req(&code_form(&code))).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    (
        b["access_token"].as_str().unwrap().to_string(),
        b["refresh_token"].as_str().unwrap().to_string(),
    )
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_refresh_token_expires_at_its_grants_end(pool: PgPool) {
    let w = world(&pool).await;
    let (_, refresh) = redeemed(&w).await;
    let claims = verify(&w, &refresh, mat::Use::Refresh).await.unwrap();
    let exp = claims.exp.expect("a refresh token expires");
    assert_eq!(
        exp - claims.iat,
        w.state.config.oauth_refresh_token_lifetime_secs,
        "the configured lifetime"
    );
    assert!(claims.fam.is_some(), "it names its grant");
    assert_eq!(claims.client_id.as_deref(), Some("client-1"));
    // Past its end (and the leeway) it is refused, however it was rotated.
    assert_eq!(
        verify_at(&w, &refresh, mat::Use::Refresh, exp + mat::LEEWAY_S).await,
        Err(mat::Invalid::Expired)
    );
    assert!(
        verify_at(&w, &refresh, mat::Use::Refresh, exp - 1)
            .await
            .is_ok()
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_refresh_token_works_once_and_its_reuse_revokes_the_grant(pool: PgPool) {
    let w = world(&pool).await;
    let (_, r1) = redeemed(&w).await;
    let (s, b, _) = send(&w.app, token_req(&refresh_form(&r1))).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let r2 = b["refresh_token"].as_str().unwrap().to_string();
    let a2 = b["access_token"].as_str().unwrap().to_string();
    assert_ne!(r1, r2, "rotated");
    assert!(stands(&w, &a2).await);

    // The first one again: a copy was taken.
    let (s, b, _) = send(&w.app, token_req(&refresh_form(&r1))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    assert_eq!(b["error"], "invalid_grant", "{b}");
    assert!(b.get("access_token").is_none());
    // The grant and the stored credential are revoked: the current refresh
    // token and the access token issued with it stop.
    let (s, b, _) = send(&w.app, token_req(&refresh_form(&r2))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    assert!(!stands(&w, &a2).await, "the access token is revoked");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_refresh_token_is_bound_to_its_client(pool: PgPool) {
    let w = world(&pool).await;
    let (_, r1) = redeemed(&w).await;
    // No client named.
    let (s, b, _) = send(
        &w.app,
        token_req(&[("grant_type", "refresh_token"), ("refresh_token", &r1)]),
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "{b}");
    assert_eq!(b["error"], "invalid_client", "{b}");
    // Another client.
    let (s, b, _) = send(
        &w.app,
        token_req(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", &r1),
            ("client_id", "client-other"),
        ]),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    assert_eq!(b["error"], "invalid_grant", "{b}");
    // Neither refusal spent it.
    let (s, b, _) = send(&w.app, token_req(&refresh_form(&r1))).await;
    assert_eq!(s, StatusCode::OK, "{b}");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_confidential_clients_refresh_needs_its_secret(pool: PgPool) {
    let w = world(&pool).await;
    seed_client(&w.state, &pool, "confidential", Some("stored-s3cret"), true).await;
    idp_answers(&w.idp).await;
    let code = unique_code().await;
    let mut form = code_form(&code);
    form.push(("client_secret", "stored-s3cret"));
    let (s, b, _) = send(&w.app, token_req(&form)).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let r1 = b["refresh_token"].as_str().unwrap().to_string();

    let (s, b, _) = send(&w.app, token_req(&refresh_form(&r1))).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "no secret: {b}");
    let mut wrong = refresh_form(&r1);
    wrong.push(("client_secret", "guess"));
    let (s, b, _) = send(&w.app, token_req(&wrong)).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "a wrong secret: {b}");
    let mut right = token_req(&refresh_form(&r1));
    right.headers_mut().insert(
        "authorization",
        basic("client-1", "stored-s3cret").parse().unwrap(),
    );
    let (s, b, _) = send(&w.app, right).await;
    assert_eq!(s, StatusCode::OK, "{b}");
}
