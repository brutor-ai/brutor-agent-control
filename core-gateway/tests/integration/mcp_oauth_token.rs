// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The OAuth facade's MCP access token as the credential of a governed MCP
//! route: accepted on the one route it was issued for, for the end user its
//! subject is federated as, with every grant and default deny of that person;
//! refused everywhere else and in every shape it can be forged, expired,
//! revoked or unmapped in.

use axum::Router;
use axum::http::{Request, StatusCode};
use base64::Engine;
use hmac::{Hmac, Mac};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde_json::{Value, json};
use sha2::Sha256;
use sqlx::PgPool;
use wiremock::matchers::method;
use wiremock::{Mock, MockServer, ResponseTemplate};

use brutor_gateway_core::services::SharedState;
use brutor_gateway_core::services::mcp_access_token::{self as mat, Grant, McpTokenKeys};
use brutor_gateway_core::services::token_service::signing_keys;

use super::brutor_token_use::{TEST_EC_KEYS, kid as test_kid, seed_token_key};
use super::oauth_routes::{
    IDP, OTHER_T, SRV, SRV_Y, T, World, proxy_world, refresh_form, send, store_access,
    upstream_authorizations,
};
use crate::common;

/// The person: end user 9811 of `proxy_world`, a member of the group that
/// grants both servers.
pub(crate) const USER: i32 = super::oauth_routes::PERSON;
const SUB: &str = "idp-user-1";

/// `user` is federated from `idp` as `subject`.
async fn federate(pool: &PgPool, user: i32, idp: &str, subject: &str) {
    common::seed_idp_link(pool, T, user, idp, subject).await;
}

/// The world: `proxy_world`, both servers per-user OAuth through [`IDP`], the
/// person federated, and their stored credential for each server.
async fn world(pool: &PgPool) -> (World, MockServer, Router) {
    let (w, y, app, _key) = proxy_world(pool).await;
    sqlx::query("UPDATE mcp_servers SET auth_type = 'oauth', idp_id = $1 WHERE id = $2")
        .bind(IDP)
        .bind(SRV_Y)
        .execute(pool)
        .await
        .unwrap();
    // `seed_person` linked SUB to USER.
    store_access(&w.state, SUB, SRV, "x-access").await;
    store_access(&w.state, SUB, SRV_Y, "y-access").await;
    (w, y, app)
}

pub(crate) fn now() -> i64 {
    crate::common::db_now().unix_seconds()
}

pub(crate) fn public(state: &SharedState) -> String {
    state.config.public_url.clone()
}

/// The facade's access token for `sub`'s credential on `srv`, issued at
/// `iat` for `audience`, in `tenant`, signed with `keys`.
pub(crate) async fn token_with(
    state: &SharedState,
    keys: &McpTokenKeys,
    tenant: &str,
    srv: &str,
    audience: &str,
    iat: i64,
) -> String {
    let generation = mat::current_generation(&state.db, T, SUB, srv, IDP)
        .await
        .unwrap()
        .unwrap_or_else(|| "00000000-0000-4000-8000-000000000000".into());
    mat::issue(
        keys,
        &public(state),
        &Grant {
            tenant_id: tenant,
            subject: SUB,
            mcp_server_id: srv,
            idp_id: IDP,
            audience,
            credential_generation: &generation,
            client_id: Some("client-1"),
            username: Some("alice"),
            email: None,
            name: None,
            refresh: None,
        },
        iat,
        3600,
    )
    .await
    .unwrap()
    .access_token
}

/// The access token of `srv`'s own MCP route.
async fn token(state: &SharedState, srv: &str) -> String {
    let aud = mat::resource(&public(state), "mcp", srv);
    token_with(
        state,
        state.oauth_token_manager.mcp_token_keys(),
        T,
        srv,
        &aud,
        now(),
    )
    .await
}

/// `tools/list` on the route of `srv` with `bearer` as the only credential.
async fn list(app: &Router, srv: &str, bearer: &str, tenant: &str) -> (StatusCode, Value, String) {
    let req = common::build_post_request(
        &format!("/v1/proxy/mcp/{srv}"),
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}),
        Some(bearer),
        Some(tenant),
    );
    let (s, b, h) = send(app, req).await;
    let challenge = h
        .get("www-authenticate")
        .map(|v| v.to_str().unwrap().to_string())
        .unwrap_or_default();
    (s, b, challenge)
}

/// [`list`] with no `X-Tenant-ID`: what a standard MCP client sends.
async fn list_without_tenant(app: &Router, srv: &str, bearer: &str) -> (StatusCode, Value) {
    let req = common::build_post_request(
        &format!("/v1/proxy/mcp/{srv}"),
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}),
        Some(bearer),
        None,
    );
    let (s, b, _) = send(app, req).await;
    (s, b)
}

/// The credential kinds the audit rows of `srv` record.
async fn audited_kinds(pool: &PgPool, srv: &str) -> Vec<(Option<String>, Option<String>)> {
    for _ in 0..100 {
        let rows: Vec<(Option<String>, Option<String>)> = sqlx::query_as(
            "SELECT credential_kind, credential_ref FROM proxy_logs \
              WHERE tenant_id = $1 AND server_id = $2",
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

/// The HMAC key these tokens were signed with before they were signed with
/// the tenant's token keys: no token under it may ever verify.
fn tenant_key(secret: &str, tenant: &str) -> Vec<u8> {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).unwrap();
    mac.update(b"brutor-mcp-access-token-v1\0");
    mac.update(tenant.as_bytes());
    mac.finalize().into_bytes().to_vec()
}

/// The claims of a valid access token for `SRV`'s route, at `now`.
fn claims_json(state: &SharedState) -> Value {
    let p = public(state);
    json!({
        "iss": mat::issuer(&p, SRV, IDP), "sub": SUB, "aud": mat::resource(&p, "mcp", SRV),
        "iat": now(), "exp": now() + 600, "jti": "forged", "tenant_id": T,
        "mcp_server_id": SRV, "idp_id": IDP, "cred": "00000000-0000-4000-8000-000000000000",
    })
}

fn sign(alg: Algorithm, typ: &str, claims: &Value, key: &[u8]) -> String {
    let mut h = Header::new(alg);
    h.typ = Some(typ.into());
    jsonwebtoken::encode(&h, claims, &EncodingKey::from_secret(key)).unwrap()
}

// ── Accepted on its own route, as the person ───────────────────────────────

/// The positive case: the token alone, on its own server's route, is the
/// federated person's credential: the call is served with their stored
/// upstream token, and the audit row records the credential kind.
#[sqlx::test(migrations = "./tests/migrations")]
async fn the_token_alone_is_the_persons_credential_on_its_own_route(pool: PgPool) {
    let (w, y, app) = world(&pool).await;
    let jwt = token(&w.state, SRV).await;
    let (s, b, _) = list(&app, SRV, &jwt, T).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(
        upstream_authorizations(&w.mcp).await,
        vec![Some("Bearer x-access".to_string())]
    );
    assert!(upstream_authorizations(&y).await.is_empty());
    // A standard MCP client names no tenant: the token names it.
    let (s, b) = list_without_tenant(&app, SRV, &jwt).await;
    assert_eq!(s, StatusCode::OK, "no X-Tenant-ID: {b}");
    let expected = (
        Some("mcp_oauth_token".to_string()),
        Some(format!("mcp_oauth:{IDP}:{SUB}")),
    );
    let rows = audited_kinds(&pool, SRV).await;
    assert!(rows.iter().all(|r| *r == expected), "{rows:?}");
}

// ── Refused on every route but its own ─────────────────────────────────────

/// Issued for X, presented on Y's route (where the same person holds a
/// credential): no credential there, and Y's upstream is never called.
#[sqlx::test(migrations = "./tests/migrations")]
async fn the_token_on_another_servers_route_is_refused(pool: PgPool) {
    let (w, y, app) = world(&pool).await;
    let jwt = token(&w.state, SRV).await;
    let (s, b, challenge) = list(&app, SRV_Y, &jwt, T).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "{b}");
    assert!(
        challenge.contains("resource_metadata="),
        "the 401 still points to the route's metadata: {challenge}"
    );
    assert!(upstream_authorizations(&y).await.is_empty());
    assert!(upstream_authorizations(&w.mcp).await.is_empty());
}

/// A token of another tenant (signed under that tenant's key, naming it), and
/// this tenant's token sent with another tenant's context: both refused.
#[sqlx::test(migrations = "./tests/migrations")]
async fn the_token_on_another_tenants_route_is_refused(pool: PgPool) {
    let (w, _y, app) = world(&pool).await;
    super::oauth_routes::seed_tenant_with_token_key(&pool, OTHER_T, 1).await;
    let aud = mat::resource(&public(&w.state), "mcp", SRV);
    let foreign = token_with(
        &w.state,
        w.state.oauth_token_manager.mcp_token_keys(),
        OTHER_T,
        SRV,
        &aud,
        now(),
    )
    .await;
    // The tenant layer reads the other tenant from the token (it verifies
    // under that tenant's key) and refuses the request that names this one.
    let (s, b, _) = list(&app, SRV, &foreign, T).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "another tenant's token: {b}");
    assert!(b.to_string().contains("tenant_mismatch"), "{b}");
    // Named nowhere but in the token: the other tenant's request, where this
    // server is not, and the token was not issued for its route.
    let (s, b) = list_without_tenant(&app, SRV, &foreign).await;
    assert_ne!(s, StatusCode::OK, "{b}");

    let own = token(&w.state, SRV).await;
    let (s, b, _) = list(&app, SRV, &own, OTHER_T).await;
    assert_eq!(
        s,
        StatusCode::FORBIDDEN,
        "this tenant's token in another tenant's context: {b}"
    );
    assert!(upstream_authorizations(&w.mcp).await.is_empty());
}

/// The token on an LLM route, on a virtual server route it was not issued
/// for, and on another facade's token list: refused, as a token that is a
/// credential only on its own MCP route.
#[sqlx::test(migrations = "./tests/migrations")]
async fn the_token_on_any_other_route_is_refused(pool: PgPool) {
    let (w, _y, _app) = world(&pool).await;
    let jwt = token(&w.state, SRV).await;

    let llm = common::build_llm_app(w.state.clone());
    let req = common::build_post_request(
        "/v1/proxy/llm/chat/completions",
        json!({"model": "any", "messages": [{"role": "user", "content": "hi"}]}),
        Some(&jwt),
        Some(T),
    );
    let (s, b, _) = send(&llm, req).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "the LLM route: {b}");
    assert!(
        b.to_string()
            .contains("only on the MCP or virtual MCP route"),
        "{b}"
    );

    let mcp = common::build_mcp_app(w.state.clone());
    let req = common::build_post_request(
        "/v1/proxy/vmcp/vs-none",
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}),
        Some(&jwt),
        Some(T),
    );
    let (s, b, _) = send(&mcp, req).await;
    assert!(
        s == StatusCode::UNAUTHORIZED || s == StatusCode::NOT_FOUND,
        "a virtual server route: {s} {b}"
    );
    assert_ne!(s, StatusCode::OK);

    let other_facade = axum::http::Request::builder()
        .method("GET")
        .uri(format!("/v1/proxy/oauth/{SRV_Y}/{IDP}/tokens"))
        .header("authorization", format!("Bearer {jwt}"))
        .body(axum::body::Body::empty())
        .unwrap();
    let (s, b, _) = send(&w.app, other_facade).await;
    assert_eq!(
        s,
        StatusCode::UNAUTHORIZED,
        "another facade's token list: {b}"
    );
}

// ── Expired, forged, revoked ────────────────────────────────────────────────

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_expired_token_is_refused(pool: PgPool) {
    let (w, _y, app) = world(&pool).await;
    let aud = mat::resource(&public(&w.state), "mcp", SRV);
    let expired = token_with(
        &w.state,
        w.state.oauth_token_manager.mcp_token_keys(),
        T,
        SRV,
        &aud,
        now() - 3600 - 2 * mat::LEEWAY_S,
    )
    .await;
    let (s, b, _) = list(&app, SRV, &expired, T).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "{b}");
    assert!(b.to_string().contains("expired"), "{b}");
    assert!(upstream_authorizations(&w.mcp).await.is_empty());
}

/// Forgeries: an HMAC under another key, under the installation's secret
/// itself (the session key) or under the HMAC key these tokens were once
/// signed with, `alg: none`, an unsigned or tampered body, and the refresh
/// token presented as an access token.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_forged_token_is_refused_in_every_shape(pool: PgPool) {
    let (w, _y, app) = world(&pool).await;
    let secret = common::TEST_KEYRING_MASTER;
    let claims = claims_json(&w.state);
    let b64 = |v: &Value| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(v.to_string());
    let good = token(&w.state, SRV).await;
    let mut parts: Vec<&str> = good.split('.').collect();
    let mut tampered_claims: Value = serde_json::from_slice(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(parts[1])
            .unwrap(),
    )
    .unwrap();
    tampered_claims["sub"] = json!("idp-user-2");
    let tampered_body = b64(&tampered_claims);
    parts[1] = &tampered_body;
    let tampered = parts.join(".");
    let refresh = {
        let generation = mat::current_generation(&w.state.db, T, SUB, SRV, IDP)
            .await
            .unwrap()
            .unwrap();
        mat::issue(
            w.state.oauth_token_manager.mcp_token_keys(),
            &public(&w.state),
            &Grant {
                tenant_id: T,
                subject: SUB,
                mcp_server_id: SRV,
                idp_id: IDP,
                audience: &mat::resource(&public(&w.state), "mcp", SRV),
                credential_generation: &generation,
                client_id: None,
                username: None,
                email: None,
                name: None,
                refresh: Some(mat::RefreshGrant {
                    family: "a-grant",
                    jti: "a-refresh-token",
                    expires_at: now() + 3600,
                }),
            },
            now(),
            600,
        )
        .await
        .unwrap()
        .refresh_token
        .expect("a refresh token")
    };
    let forgeries = [
        (
            "another key",
            sign(
                Algorithm::HS256,
                mat::ACCESS_TYP,
                &claims,
                b"another-secret-that-is-long-enough-to-sign-with!!",
            ),
        ),
        (
            "the session key",
            sign(
                Algorithm::HS256,
                mat::ACCESS_TYP,
                &claims,
                secret.as_bytes(),
            ),
        ),
        (
            "HS512 with the formerly derived tenant key",
            sign(
                Algorithm::HS512,
                mat::ACCESS_TYP,
                &claims,
                &tenant_key(secret, T),
            ),
        ),
        (
            "alg none",
            format!(
                "{}.{}.",
                b64(&json!({"alg": "none", "typ": mat::ACCESS_TYP})),
                b64(&claims)
            ),
        ),
        (
            "alg RS256 header",
            format!(
                "{}.{}.{}",
                b64(&json!({"alg": "RS256", "typ": mat::ACCESS_TYP})),
                b64(&claims),
                parts[2]
            ),
        ),
        ("a tampered subject", tampered),
        ("the refresh token", refresh),
    ];
    for (what, forged) in forgeries {
        let (s, b, _) = list(&app, SRV, &forged, T).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "{what}: {b}");
    }
    // The right key, the right algorithm, a credential generation the stored
    // credential never had: well signed, and still no credential.
    let (s, b, _) = list(
        &app,
        SRV,
        &es256_raw(0, &access_header(test_kid(0)), &claims),
        T,
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "another generation: {b}");
    assert!(b.to_string().contains("revoked"), "{b}");
    assert!(upstream_authorizations(&w.mcp).await.is_empty());
}

/// Revoked: refused. Authorized again afterwards: the token issued before
/// the revocation stays refused; one issued now is accepted.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_revoked_token_stays_refused_after_the_person_authorizes_again(pool: PgPool) {
    let (w, _y, app) = world(&pool).await;
    let before = token(&w.state, SRV).await;
    let (s, b, _) = list(&app, SRV, &before, T).await;
    assert_eq!(s, StatusCode::OK, "{b}");

    sqlx::query(
        "UPDATE oauth_tokens SET revoked = true, revoked_at = now() \
          WHERE tenant_id = $1 AND idp_user_id = $2 AND mcp_server_id = $3",
    )
    .bind(T)
    .bind(SUB)
    .bind(SRV)
    .execute(&pool)
    .await
    .unwrap();
    let (s, b, _) = list(&app, SRV, &before, T).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "revoked: {b}");

    store_access(&w.state, SUB, SRV, "x-access-2").await;
    let (s, b, _) = list(&app, SRV, &before, T).await;
    assert_eq!(
        s,
        StatusCode::UNAUTHORIZED,
        "issued before the revocation: {b}"
    );
    let after = token(&w.state, SRV).await;
    let (s, b, _) = list(&app, SRV, &after, T).await;
    assert_eq!(s, StatusCode::OK, "issued after: {b}");
}

/// The person's sessions were ended after the token was issued: refused.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_token_issued_before_the_persons_session_cutoff_is_refused(pool: PgPool) {
    let (w, _y, app) = world(&pool).await;
    let aud = mat::resource(&public(&w.state), "mcp", SRV);
    let old = token_with(
        &w.state,
        w.state.oauth_token_manager.mcp_token_keys(),
        T,
        SRV,
        &aud,
        now() - 120,
    )
    .await;
    // A person of its own (the cutoff is cached per person), a member of the
    // granting group, whose sessions were ended a minute ago.
    common::remove_idp_links(&pool, USER).await;
    common::seed_end_user(&pool, 9814, T).await;
    common::add_direct_membership(&pool, 9814, "rg-oauth", T).await;
    federate(&pool, 9814, IDP, SUB).await;
    sqlx::query(
        "UPDATE end_users SET sessions_valid_after = now() - interval '60 seconds' WHERE id = $1",
    )
    .bind(9814)
    .execute(&pool)
    .await
    .unwrap();
    let (s, b, _) = list(&app, SRV, &old, T).await;
    if common::edition_composes("portal") {
        // The portal's cutoff ends the person's MCP access tokens too.
        assert_eq!(s, StatusCode::UNAUTHORIZED, "{b}");
        let fresh = token(&w.state, SRV).await;
        let (s, b, _) = list(&app, SRV, &fresh, T).await;
        assert_eq!(s, StatusCode::OK, "issued after the cutoff: {b}");
    } else {
        // A Community gateway has nothing that ends a person's sessions.
        assert_eq!(s, StatusCode::OK, "{b}");
    }
}

// ── The person it maps to ───────────────────────────────────────────────────

/// A subject linked to no end user, or to an inactive one, is no person:
/// refused (403, so a client does not authorize again in a loop) with a code
/// and a sentence that tell the person to connect the server once in the
/// Portal. A subject can never be two people: the schema refuses it.
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_unlinked_subject_is_refused_and_told_to_connect_in_the_portal(pool: PgPool) {
    let (w, _y, app) = world(&pool).await;
    let jwt = token(&w.state, SRV).await;

    common::remove_idp_links(&pool, USER).await;
    let (s, b, _) = list(&app, SRV, &jwt, T).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "unlinked: {b}");
    let text = b.to_string();
    assert!(text.contains("mcp_subject_not_linked"), "{b}");
    assert!(text.contains("Portal") && text.contains("connect"), "{b}");
    // A Community gateway has no Portal: the administrator's way is named too.
    assert!(
        text.contains("administrator") && text.contains("Admin Console"),
        "{b}"
    );

    // Linked from another identity provider with the same subject string.
    common::seed_idp_with_issuer(
        &pool,
        "idp-other",
        T,
        "https://idp-other.test.local",
        None,
        None,
    )
    .await;
    federate(&pool, USER, "idp-other", SUB).await;
    let (s, b, _) = list(&app, SRV, &jwt, T).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "another IdP's subject: {b}");
    assert!(b.to_string().contains("mcp_subject_not_linked"), "{b}");

    // A second person with this IdP and subject: the schema refuses it.
    federate(&pool, USER, IDP, SUB).await;
    common::seed_end_user(&pool, 9812, T).await;
    let second = sqlx::query(
        "INSERT INTO end_user_idp_links \
         (id, tenant_id, end_user_id, idp_server_id, idp_subject, linked_by) \
         VALUES (gen_random_uuid()::text, $1, 9812, $2, $3, 'person')",
    )
    .bind(T)
    .bind(IDP)
    .bind(SUB)
    .execute(&pool)
    .await;
    assert!(second.is_err(), "one person per subject");

    // Linked, but inactive.
    sqlx::query("UPDATE end_users SET is_active = false WHERE id = $1")
        .bind(USER)
        .execute(&pool)
        .await
        .unwrap();
    let (s, b, _) = list(&app, SRV, &jwt, T).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "inactive: {b}");
    assert!(upstream_authorizations(&w.mcp).await.is_empty());
}

/// The link removed: the same token is refused from the next call on; linked
/// again, it is the person's credential again (its stored credential still
/// stands).
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_removed_link_refuses_the_token_from_the_next_call(pool: PgPool) {
    use brutor_gateway_core::services::federation_link as fl;
    let (w, _y, app) = world(&pool).await;
    let jwt = token(&w.state, SRV).await;
    let (s, b, _) = list(&app, SRV, &jwt, T).await;
    assert_eq!(s, StatusCode::OK, "linked: {b}");

    let [link] = fl::links(&pool, T, USER).await.unwrap().try_into().unwrap();
    let removed = fl::unlink(&pool, T, USER, &link.id)
        .await
        .unwrap()
        .expect("a link");
    assert_eq!(
        (removed.idp_server_id.as_str(), removed.idp_subject.as_str()),
        (IDP, SUB)
    );
    let (s, b, _) = list(&app, SRV, &jwt, T).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "unlinked: {b}");
    assert!(b.to_string().contains("mcp_subject_not_linked"), "{b}");

    fl::link(&pool, T, USER, IDP, SUB).await.unwrap().unwrap();
    let (s, b, _) = list(&app, SRV, &jwt, T).await;
    assert_eq!(s, StatusCode::OK, "linked again: {b}");
}

/// An administrator's link (the Admin Console's, the way in on a Community
/// gateway, which has no Portal) makes the token the person's credential
/// exactly as the person's own link does; removed, the token is refused.
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_administrators_link_makes_the_token_the_persons_credential(pool: PgPool) {
    let (w, _y, app) = world(&pool).await;
    let jwt = token(&w.state, SRV).await;
    common::remove_idp_links(&pool, USER).await;
    let (s, b, _) = list(&app, SRV, &jwt, T).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "unlinked: {b}");
    sqlx::query(
        "INSERT INTO end_user_idp_links \
         (id, tenant_id, end_user_id, idp_server_id, idp_subject, linked_by, linked_by_admin) \
         VALUES (gen_random_uuid()::text, $1, $2, $3, $4, 'administrator', 'admin')",
    )
    .bind(T)
    .bind(USER)
    .bind(IDP)
    .bind(SUB)
    .execute(&pool)
    .await
    .unwrap();
    let (s, b, _) = list(&app, SRV, &jwt, T).await;
    assert_eq!(s, StatusCode::OK, "linked by an administrator: {b}");
    common::remove_idp_links(&pool, USER).await;
    let (s, b, _) = list(&app, SRV, &jwt, T).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "removed: {b}");
}

/// The person's grants decide, as for any of their credentials: a person no
/// group grants the server is refused by default deny, and the upstream is
/// never called.
#[sqlx::test(migrations = "./tests/migrations")]
async fn grants_and_default_deny_apply_to_the_token(pool: PgPool) {
    let (w, _y, app) = world(&pool).await;
    // The subject is federated as an end user of no group (and no longer as
    // the member of the granting group).
    common::remove_idp_links(&pool, USER).await;
    common::seed_end_user(&pool, 9813, T).await;
    federate(&pool, 9813, IDP, SUB).await;
    let jwt = token(&w.state, SRV).await;
    let (s, b, _) = list(&app, SRV, &jwt, T).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "no group grants the person: {b}");
    assert!(upstream_authorizations(&w.mcp).await.is_empty());
}

// ── The person stands on every use (R2-rv2-1) ──────────────────────────────

/// How many requests `upstream` has received.
async fn received(upstream: &MockServer) -> usize {
    upstream.received_requests().await.unwrap().len()
}

/// The token alone speaks for the person only while the person stands:
/// deactivated, or no longer linked, the call is refused and the person's
/// stored upstream credential is never sent; linked again, it is theirs again.
#[sqlx::test(migrations = "./tests/migrations")]
async fn the_token_needs_the_person_to_stand(pool: PgPool) {
    let (w, _y, app) = world(&pool).await;
    let jwt = token(&w.state, SRV).await;
    let (s, b, _) = list(&app, SRV, &jwt, T).await;
    assert_eq!(s, StatusCode::OK, "the person stands: {b}");

    // Deactivated (as the Control Plane's deactivation writes it).
    sqlx::query(
        "UPDATE end_users SET is_active = false, sessions_valid_after = now() WHERE id = $1",
    )
    .bind(USER)
    .execute(&pool)
    .await
    .unwrap();
    let before = received(&w.mcp).await;
    let (s, b, _) = list(&app, SRV, &jwt, T).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "deactivated: {b}");
    assert_eq!(received(&w.mcp).await, before, "nothing was sent upstream");

    // Active again, but the link was removed: no person.
    sqlx::query("UPDATE end_users SET is_active = true, sessions_valid_after = NULL WHERE id = $1")
        .bind(USER)
        .execute(&pool)
        .await
        .unwrap();
    common::remove_idp_links(&pool, USER).await;
    let (s, b, _) = list(&app, SRV, &jwt, T).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "unlinked: {b}");
    assert!(b.to_string().contains("mcp_subject_not_linked"), "{b}");
    assert_eq!(received(&w.mcp).await, before, "nothing was sent upstream");

    // Linked again: the person's credential again.
    federate(&pool, USER, IDP, SUB).await;
    let (s, b, _) = list(&app, SRV, &jwt, T).await;
    assert_eq!(s, StatusCode::OK, "linked again: {b}");
}

// ── The token alone, or refused ─────────────────────────────────────────────

/// The code of the refusal of a facade token presented beside another
/// credential.
const NOT_ALONE: &str = "mcp_token_not_alone";

/// What a request carries beside the facade token, in every form a client
/// can send it: each is refused outright, whatever it is worth on its own.
fn beside_the_token(team_key: &str, jwt: &str) -> Vec<(&'static str, Vec<(&'static str, String)>)> {
    let session = common::make_portal_jwt(USER, "alice", T);
    vec![
        ("a team API key", vec![("x-api-key", team_key.to_string())]),
        (
            "an API key that is no key",
            vec![("x-api-key", "sk_brutor_api_not_a_key".to_string())],
        ),
        ("an empty X-API-Key", vec![("x-api-key", String::new())]),
        (
            "the API key as a second Authorization",
            vec![("authorization", format!("Bearer {team_key}"))],
        ),
        (
            "the token twice",
            vec![("authorization", format!("Bearer {jwt}"))],
        ),
        (
            "the token as the API key too",
            vec![("x-api-key", jwt.to_string())],
        ),
        (
            "a portal session",
            vec![("x-gateway-authorization", format!("Bearer {session}"))],
        ),
        (
            "a session that is none",
            vec![("x-gateway-authorization", "Bearer garbage".to_string())],
        ),
        (
            "a DPoP proof",
            vec![("dpop", "eyJhbGciOiJFUzI1NiJ9.e30.c2ln".to_string())],
        ),
    ]
}

/// The refusal: 400, the code, and nothing of the call served.
fn assert_not_alone(what: &str, s: StatusCode, b: &Value) {
    assert_eq!(s, StatusCode::BAD_REQUEST, "{what}: {b}");
    assert!(b.to_string().contains(NOT_ALONE), "{what}: {b}");
}

/// The MCP route: a valid token of this route, for a person who stands, is
/// refused beside any other credential, and nothing is sent upstream. Alone
/// it is served.
#[sqlx::test(migrations = "./tests/migrations")]
async fn the_token_beside_any_other_credential_is_refused_on_the_mcp_route(pool: PgPool) {
    let (w, _y, app) = world(&pool).await;
    let team = common::seed_api_key(&pool, T, "rg-oauth", None, "k-team").await;
    let jwt = token(&w.state, SRV).await;
    for (what, extra) in beside_the_token(&team, &jwt) {
        let mut req = common::build_post_request(
            &format!("/v1/proxy/mcp/{SRV}"),
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}),
            Some(&jwt),
            Some(T),
        );
        for (k, v) in extra {
            req.headers_mut().append(k, v.parse().unwrap());
        }
        let (s, b, _) = send(&app, req).await;
        assert_not_alone(what, s, &b);
        assert_eq!(
            received(&w.mcp).await,
            0,
            "{what}: nothing was sent upstream"
        );
    }
    // The other credential's place carries the token, beside a key.
    for (what, auth) in [
        ("the token in the DPoP scheme", format!("DPoP {jwt}")),
        ("the token in the colon form", format!("Bearer: {jwt}")),
    ] {
        let mut req = common::build_post_request(
            &format!("/v1/proxy/mcp/{SRV}"),
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}),
            None,
            Some(T),
        );
        req.headers_mut()
            .insert("authorization", auth.parse().unwrap());
        req.headers_mut().insert("x-api-key", team.parse().unwrap());
        let (s, b, _) = send(&app, req).await;
        assert_not_alone(what, s, &b);
    }
    let mut req = common::build_post_request(
        &format!("/v1/proxy/mcp/{SRV}"),
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}),
        None,
        Some(T),
    );
    req.headers_mut().insert(
        "x-gateway-authorization",
        format!("Bearer {jwt}").parse().unwrap(),
    );
    req.headers_mut().insert("x-api-key", team.parse().unwrap());
    let (s, b, _) = send(&app, req).await;
    assert_not_alone("the token as the session, beside a key", s, &b);
    assert_eq!(received(&w.mcp).await, 0, "nothing was sent upstream");

    // Alone: the person's credential.
    let (s, b, _) = list(&app, SRV, &jwt, T).await;
    assert_eq!(s, StatusCode::OK, "alone: {b}");
    // And the key alone is the key's.
    let (s, b) = super::oauth_routes::proxy_list(&app, &team, SRV, None).await;
    assert_ne!(s, StatusCode::BAD_REQUEST, "the key alone: {b}");
}

/// The portal's session cookie beside the token: refused where the gateway
/// reads the cookie (the Enterprise Portal registers it); where no cookie is
/// registered it is no credential, and the token alone is served.
#[sqlx::test(migrations = "./tests/migrations")]
async fn the_token_beside_the_session_cookie_is_refused(pool: PgPool) {
    let (w, _y, app) = world(&pool).await;
    let jwt = token(&w.state, SRV).await;
    let cookie = format!(
        "{}={}",
        super::credential_surface_matrix::PORTAL_SESSION_COOKIE,
        common::make_portal_jwt(USER, "alice", T)
    );
    let mut req = common::build_post_request(
        &format!("/v1/proxy/mcp/{SRV}"),
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}),
        Some(&jwt),
        Some(T),
    );
    req.headers_mut().insert("cookie", cookie.parse().unwrap());
    let (s, b, _) = send(&app, req).await;
    let mut listed = super::oauth_routes::list_req(Some(&jwt));
    listed
        .headers_mut()
        .insert("cookie", cookie.parse().unwrap());
    listed
        .headers_mut()
        .insert("x-tenant-id", T.parse().unwrap());
    let (ls, lb, _) = send(&w.app, listed).await;
    if common::edition_composes("portal") {
        assert_not_alone("the session cookie", s, &b);
        assert_eq!(received(&w.mcp).await, 0, "nothing was sent upstream");
        assert_not_alone("the session cookie, at the token list", ls, &lb);
    } else {
        assert_eq!(s, StatusCode::OK, "no cookie is read: {b}");
        assert_eq!(ls, StatusCode::OK, "no cookie is read: {lb}");
    }
}

/// The facade's token list: the token beside any other credential is
/// refused, and nothing is listed.
#[sqlx::test(migrations = "./tests/migrations")]
async fn the_token_beside_any_other_credential_is_refused_at_the_token_list(pool: PgPool) {
    let (w, _y, _app) = world(&pool).await;
    let team = common::seed_api_key(&pool, T, "rg-oauth", None, "k-team").await;
    let jwt = token(&w.state, SRV).await;
    for (what, extra) in beside_the_token(&team, &jwt) {
        let mut req = super::oauth_routes::list_req(Some(&jwt));
        req.headers_mut().insert("x-tenant-id", T.parse().unwrap());
        for (k, v) in extra {
            req.headers_mut().append(k, v.parse().unwrap());
        }
        let (s, b, _) = send(&w.app, req).await;
        assert_not_alone(what, s, &b);
        assert!(b.get("tokens").is_none(), "{what}: {b}");
    }
    let (s, b, _) = send(&w.app, super::oauth_routes::list_req(Some(&jwt))).await;
    assert_eq!(s, StatusCode::OK, "alone: {b}");
}

/// The virtual MCP route: its own token beside any other credential is
/// refused before any member is called.
#[sqlx::test(migrations = "./tests/migrations")]
async fn the_token_beside_any_other_credential_is_refused_on_the_vmcp_route(pool: PgPool) {
    let (w, plain, base) = vmcp_world(&pool).await;
    let state = &w.state;
    let team = common::seed_api_key(&pool, T, "rg-oauth", None, "k-team").await;
    let vaud = mat::resource(&public(state), "vmcp", VS);
    let vtoken = token_with(
        state,
        state.oauth_token_manager.mcp_token_keys(),
        T,
        SRV,
        &vaud,
        now(),
    )
    .await;
    let route = format!("/v1/proxy/vmcp/{VS}");
    for (what, extra) in beside_the_token(&team, &vtoken) {
        let mut req = reqwest::Client::new()
            .post(format!("{base}{route}"))
            .header("authorization", format!("Bearer {vtoken}"))
            .header("x-tenant-id", T)
            .header("accept", "application/json")
            .json(&call("lookup"));
        for (k, v) in extra {
            req = req.header(k, v);
        }
        let resp = req.send().await.unwrap();
        let s = StatusCode::from_u16(resp.status().as_u16()).unwrap();
        let b: Value = resp.json().await.unwrap_or(Value::Null);
        assert_not_alone(what, s, &b);
    }
    assert_eq!(received(&w.mcp).await, 0, "no member was called");
    assert!(plain.received_requests().await.unwrap().is_empty());
    let (s, b) = rpc(&base, &route, &vtoken, None, call("lookup")).await;
    assert_eq!(s, 200, "alone: {b}");
}

/// The token lists the person's stored credentials only while the person
/// stands.
#[sqlx::test(migrations = "./tests/migrations")]
async fn the_token_lists_nothing_once_the_person_is_deactivated(pool: PgPool) {
    let (w, _y, _app) = world(&pool).await;
    let jwt = token(&w.state, SRV).await;
    let (s, b, _) = send(&w.app, super::oauth_routes::list_req(Some(&jwt))).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    sqlx::query("UPDATE end_users SET is_active = false WHERE id = $1")
        .bind(USER)
        .execute(&pool)
        .await
        .unwrap();
    let (s, b, _) = send(&w.app, super::oauth_routes::list_req(Some(&jwt))).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{b}");
    assert!(b.get("tokens").is_none(), "{b}");
}

/// The refresh grant asks whether the person still stands: for one who was
/// deactivated, or whose link is gone, it is refused and the grant and the
/// stored credential are revoked, so a reactivation does not bring it back.
#[sqlx::test(migrations = "./tests/migrations")]
async fn the_refresh_grant_ends_with_a_deactivated_person(pool: PgPool) {
    the_refresh_grant_ends_when(&pool, "deactivated").await;
}

/// [`the_refresh_grant_ends_with_a_deactivated_person`], for a link removed
/// (as a deletion of the person removes it).
#[sqlx::test(migrations = "./tests/migrations")]
async fn the_refresh_grant_ends_with_the_persons_link(pool: PgPool) {
    the_refresh_grant_ends_when(&pool, "unlinked").await;
}

async fn the_refresh_grant_ends_when(pool: &PgPool, gone: &str) {
    let pool = pool.clone();
    {
        let w = super::oauth_routes::world(&pool).await;
        super::oauth_routes::idp_answers(&w.idp).await;
        // `seed_person` linked SUB to USER.
        let person = USER;
        let code = super::oauth_routes::unique_code().await;
        let (s, b, _) = send(
            &w.app,
            token_request(&super::oauth_routes::code_form(&code)),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{gone}: {b}");
        let refresh = b["refresh_token"].as_str().unwrap().to_string();
        let (s, b, _) = send(&w.app, token_request(&refresh_form(&refresh))).await;
        assert_eq!(s, StatusCode::OK, "{gone}: the person stands: {b}");
        let refresh = b["refresh_token"].as_str().unwrap().to_string();

        match gone {
            "deactivated" => {
                sqlx::query("UPDATE end_users SET is_active = false WHERE id = $1")
                    .bind(person)
                    .execute(&pool)
                    .await
                    .unwrap();
            }
            _ => common::remove_idp_links(&pool, person).await,
        }
        let (s, b, _) = send(&w.app, token_request(&refresh_form(&refresh))).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{gone}: {b}");
        assert_eq!(b["error"], "invalid_grant", "{gone}: {b}");
        let live: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM oauth_tokens WHERE tenant_id = $1 AND idp_user_id = $2 \
             AND NOT revoked",
        )
        .bind(T)
        .bind(SUB)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(live, 0, "{gone}: the stored credential is revoked");

        // The person stands again: the grant stays ended.
        sqlx::query("UPDATE end_users SET is_active = true WHERE id = $1")
            .bind(person)
            .execute(&pool)
            .await
            .unwrap();
        common::remove_idp_links(&pool, person).await;
        federate(&pool, person, IDP, SUB).await;
        let (s, b, _) = send(&w.app, token_request(&refresh_form(&refresh))).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{gone}: revoked: {b}");
        assert_eq!(b["error"], "invalid_grant", "{gone}: {b}");
    }
}

// ── Virtual MCP servers ─────────────────────────────────────────────────────

pub(crate) const VS: &str = "vs-mcp-jwt";
pub(crate) const PLAIN: &str = "ms-mcp-jwt-plain";

/// A virtual server with the OAuth member [`SRV`] (tool `lookup`) and a plain
/// member (tool `echo`), granted to the person's group, served on a real
/// port (the virtual server delegates over the loopback).
pub(crate) async fn vmcp_world(pool: &PgPool) -> (World, MockServer, String) {
    let (w, _y, _app) = world(pool).await;
    let plain = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0", "id": 1, "result": {"content": [{"type": "text", "text": "plain"}]},
        })))
        .mount(&plain)
        .await;
    common::seed_mcp_server_with_base_url(pool, PLAIN, T, PLAIN, &plain.uri()).await;
    common::seed_server_config(pool, "sc-mcp-jwt-plain", T, PLAIN).await;
    common::bind_server_config_to_rg(pool, "sc-mcp-jwt-plain", "rg-oauth").await;
    let capabilities = json!({
        "tools": [
            {"server_id": SRV, "capability_name": "lookup", "exposed_name": "lookup",
             "tool_def": {"name": "lookup", "inputSchema": {"type": "object"}}},
            {"server_id": PLAIN, "capability_name": "echo", "exposed_name": "echo",
             "tool_def": {"name": "echo", "inputSchema": {"type": "object"}}},
        ],
        "mappings": {"tools": {
            "lookup": {"server_id": SRV, "capability_name": "lookup"},
            "echo": {"server_id": PLAIN, "capability_name": "echo"},
        }},
    });
    sqlx::query(
        "INSERT INTO virtual_servers (id, tenant_id, name, capabilities, owner, enabled) \
         VALUES ($1, $2, $1, $3, 'tenant', true)",
    )
    .bind(VS)
    .bind(T)
    .bind(sqlx::types::Json(capabilities))
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO server_configs (id, tenant_id, name, priority, is_default, enabled, \
         usage_count, virtual_server_id) VALUES ($1, $2, $1, 0, false, true, 0, $3)",
    )
    .bind("sc-vs-mcp-jwt")
    .bind(T)
    .bind(VS)
    .execute(pool)
    .await
    .unwrap();
    common::bind_server_config_to_rg(pool, "sc-vs-mcp-jwt", "rg-oauth").await;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut state = common::new_state(pool.clone());
    state.config.listen_addr = addr.to_string();
    let app = common::compose(state, crate::composition::extensions()).app;
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await
        .unwrap();
    });
    (w, plain, format!("http://{addr}"))
}

pub(crate) async fn rpc(
    base: &str,
    route: &str,
    bearer: &str,
    extra: Option<(&str, &str)>,
    body: Value,
) -> (u16, Value) {
    let mut req = reqwest::Client::new()
        .post(format!("{base}{route}"))
        .header("authorization", format!("Bearer {bearer}"))
        .header("x-tenant-id", T)
        .header("accept", "application/json")
        .json(&body);
    if let Some((k, v)) = extra {
        req = req.header(k, v);
    }
    let resp = req.send().await.unwrap();
    let status = resp.status().as_u16();
    (status, resp.json().await.unwrap_or(Value::Null))
}

pub(crate) fn call(tool: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
           "params": {"name": tool, "arguments": {}}})
}

/// A token issued for the virtual server: a credential on its route, and on
/// each member's route only for the virtual server's own delegated call
/// (the OAuth member is served with the person's own upstream token). The
/// same token sent straight to the member's route, with or without a forged
/// delegation proof, is refused; a token of the member's own route is
/// refused on the virtual server's route.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_virtual_servers_token_is_its_credential_and_its_delegations_only(pool: PgPool) {
    let (w, plain, base) = vmcp_world(&pool).await;
    let state = &w.state;
    let vaud = mat::resource(&public(state), "vmcp", VS);
    let vtoken = token_with(
        state,
        state.oauth_token_manager.mcp_token_keys(),
        T,
        SRV,
        &vaud,
        now(),
    )
    .await;

    let (s, b) = rpc(
        &base,
        &format!("/v1/proxy/vmcp/{VS}"),
        &vtoken,
        None,
        call("lookup"),
    )
    .await;
    assert_eq!(s, 200, "the OAuth member through the virtual server: {b}");
    assert!(b.get("error").is_none(), "{b}");
    assert!(
        upstream_authorizations(&w.mcp)
            .await
            .contains(&Some("Bearer x-access".to_string()))
    );
    let (s, b) = rpc(
        &base,
        &format!("/v1/proxy/vmcp/{VS}"),
        &vtoken,
        None,
        call("echo"),
    )
    .await;
    assert_eq!(s, 200, "the plain member through the virtual server: {b}");
    assert!(!plain.received_requests().await.unwrap().is_empty());

    let direct = format!("/v1/proxy/mcp/{SRV}");
    let list = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}});
    let (s, b) = rpc(&base, &direct, &vtoken, None, list.clone()).await;
    assert_eq!(
        s, 401,
        "the virtual server's token on the member's route: {b}"
    );
    let forged = format!("{VS}.{}.AAAA", now() + 30);
    let (s, b) = rpc(
        &base,
        &direct,
        &vtoken,
        Some((mat::DELEGATION_HEADER, &forged)),
        list.clone(),
    )
    .await;
    assert_eq!(s, 401, "a forged delegation proof: {b}");
    // A genuine proof for another token is no proof for this one.
    let other_jti = mat::delegation_proof(
        state.config.encryption_key.as_bytes(),
        T,
        VS,
        SRV,
        "another-jti",
        now(),
    );
    let (s, b) = rpc(
        &base,
        &direct,
        &vtoken,
        Some((mat::DELEGATION_HEADER, &other_jti)),
        list,
    )
    .await;
    assert_eq!(s, 401, "a proof of another token: {b}");

    let own = token(state, SRV).await;
    let (s, b) = rpc(
        &base,
        &format!("/v1/proxy/vmcp/{VS}"),
        &own,
        None,
        call("lookup"),
    )
    .await;
    assert_eq!(
        s, 401,
        "the member's own token on the virtual server's route: {b}"
    );
}

// ── The facade issues the tokens ────────────────────────────────────────────

fn token_request(pairs: &[(&str, &str)]) -> Request<axum::body::Body> {
    super::oauth_routes::token_req(pairs)
}

/// A code exchange answers an access token for the route the client named
/// (RFC 8707 `resource`), the server's own route when it named none, and
/// refuses a resource that is no route of this facade (`invalid_target`).
#[sqlx::test(migrations = "./tests/migrations")]
async fn the_access_token_names_the_requested_resource(pool: PgPool) {
    let w = super::oauth_routes::world(&pool).await;
    super::oauth_routes::idp_answers(&w.idp).await;
    let p = public(&w.state);

    let code = super::oauth_routes::unique_code().await;
    let (s, b, _) = send(
        &w.app,
        token_request(&super::oauth_routes::code_form(&code)),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let access = b["access_token"].as_str().unwrap();
    let claims = mat::verify(
        w.state.oauth_token_manager.mcp_token_keys(),
        &p,
        T,
        access,
        mat::Use::Access,
        now(),
    )
    .await
    .unwrap();
    assert_eq!(claims.aud, mat::resource(&p, "mcp", SRV));
    assert_eq!(claims.iss, mat::issuer(&p, SRV, IDP));
    assert_ne!(b["refresh_token"], b["access_token"], "two distinct tokens");

    let code = super::oauth_routes::unique_code().await;
    let mut form = super::oauth_routes::code_form(&code);
    let elsewhere = mat::resource(&p, "mcp", "srv-not-this-one");
    form.push(("resource", &elsewhere));
    let (s, b, _) = send(&w.app, token_request(&form)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    assert_eq!(b["error"], "invalid_target", "{b}");
}

/// The refresh grant takes the refresh token only (never the access token),
/// and refuses one whose credential was revoked since, even after the person
/// authorized again.
#[sqlx::test(migrations = "./tests/migrations")]
async fn the_refresh_grant_takes_a_standing_refresh_token_only(pool: PgPool) {
    let w = super::oauth_routes::world(&pool).await;
    super::oauth_routes::idp_answers(&w.idp).await;
    let code = super::oauth_routes::unique_code().await;
    let (s, b, _) = send(
        &w.app,
        token_request(&super::oauth_routes::code_form(&code)),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let access = b["access_token"].as_str().unwrap().to_string();
    let refresh = b["refresh_token"].as_str().unwrap().to_string();

    let (s, b, _) = send(&w.app, token_request(&refresh_form(&access))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "the access token: {b}");
    assert_eq!(b["error"], "invalid_grant");

    let (s, b, _) = send(&w.app, token_request(&refresh_form(&refresh))).await;
    assert_eq!(s, StatusCode::OK, "the refresh token: {b}");
    assert!(b["access_token"].is_string());

    sqlx::query("UPDATE oauth_tokens SET revoked = true WHERE tenant_id = $1")
        .bind(T)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE oauth_tokens SET revoked = false WHERE tenant_id = $1")
        .bind(T)
        .execute(&pool)
        .await
        .unwrap();
    let (s, b, _) = send(&w.app, token_request(&refresh_form(&refresh))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "revoked since: {b}");
    assert_eq!(b["error"], "invalid_grant");
}

/// A code exchange of a subject federated as an end user files the stored
/// credential under that person, so it serves them on every route their
/// MCP access tokens reach (a virtual server's other members included).
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_exchange_files_the_credential_under_the_federated_person(pool: PgPool) {
    let w = super::oauth_routes::world(&pool).await;
    super::oauth_routes::idp_answers(&w.idp).await;
    common::remove_idp_links(&pool, USER).await;
    common::seed_end_user(&pool, 9815, T).await;
    federate(&pool, 9815, IDP, SUB).await;
    let code = super::oauth_routes::unique_code().await;
    let (s, b, _) = send(
        &w.app,
        token_request(&super::oauth_routes::code_form(&code)),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let filed: Option<String> = sqlx::query_scalar(
        "SELECT gateway_user_id FROM oauth_tokens WHERE tenant_id = $1 AND idp_user_id = $2",
    )
    .bind(T)
    .bind(SUB)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(filed.as_deref(), Some("9815"));
}

/// A virtual server with two OAuth members: the token issued for it through
/// one member's facade serves the other member with the person's own
/// credential for that member (filed under the person), and the plain one.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_virtual_servers_token_serves_each_oauth_member_with_the_persons_own_token(pool: PgPool) {
    let (w, _plain, base) = vmcp_world(&pool).await;
    let y = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0", "id": 1, "result": {"content": [{"type": "text", "text": "y"}]},
        })))
        .mount(&y)
        .await;
    sqlx::query("UPDATE mcp_servers SET base_url = $1 WHERE id = $2")
        .bind(y.uri())
        .bind(SRV_Y)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE virtual_servers SET capabilities = jsonb_set(jsonb_set(capabilities::jsonb, \
           '{tools}', (capabilities::jsonb->'tools') || $2::jsonb), \
           '{mappings,tools,deals}', $3::jsonb)::json \
         WHERE id = $1",
    )
    .bind(VS)
    .bind(
        json!([{"server_id": SRV_Y, "capability_name": "deals", "exposed_name": "deals",
                  "tool_def": {"name": "deals", "inputSchema": {"type": "object"}}}]),
    )
    .bind(json!({"server_id": SRV_Y, "capability_name": "deals"}))
    .execute(&pool)
    .await
    .unwrap();
    // The exchange of the person's Y credential filed it under them.
    sqlx::query("UPDATE oauth_tokens SET gateway_user_id = $1 WHERE mcp_server_id = $2")
        .bind(USER.to_string())
        .bind(SRV_Y)
        .execute(&pool)
        .await
        .unwrap();
    let state = &w.state;
    let vtoken = token_with(
        state,
        state.oauth_token_manager.mcp_token_keys(),
        T,
        SRV,
        &mat::resource(&public(state), "vmcp", VS),
        now(),
    )
    .await;
    let (s, b) = rpc(
        &base,
        &format!("/v1/proxy/vmcp/{VS}"),
        &vtoken,
        None,
        call("deals"),
    )
    .await;
    assert_eq!(s, 200, "the second OAuth member: {b}");
    assert!(b.get("error").is_none(), "{b}");
    assert!(
        upstream_authorizations(&y)
            .await
            .contains(&Some("Bearer y-access".to_string())),
        "served with the person's own Y token"
    );
}

// ── Signed with the tenant's token keys (ES256, by key id) ─────────────────

fn b64_json(v: &Value) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(v.to_string())
}

/// `header` and `claims` signed ES256 with test key `n`, the header exactly
/// as given (members a library would never write included).
fn es256_raw(n: usize, header: &Value, claims: &Value) -> String {
    let message = format!("{}.{}", b64_json(header), b64_json(claims));
    let key = EncodingKey::from_ec_pem(TEST_EC_KEYS[n].0.as_bytes()).unwrap();
    let signature = jsonwebtoken::crypto::sign(message.as_bytes(), &key, Algorithm::ES256).unwrap();
    format!("{message}.{signature}")
}

/// `header` and `claims` signed `alg` (an HMAC algorithm) with `secret`.
fn hmac_raw(alg: Algorithm, header: &Value, claims: &Value, secret: &[u8]) -> String {
    let message = format!("{}.{}", b64_json(header), b64_json(claims));
    let signature =
        jsonwebtoken::crypto::sign(message.as_bytes(), &EncodingKey::from_secret(secret), alg)
            .unwrap();
    format!("{message}.{signature}")
}

/// The claims of a valid access token for `SRV`'s route, now, carrying the
/// stored credential's own generation: refused only for its header or
/// signature.
async fn live_claims(state: &SharedState) -> Value {
    let mut claims = claims_json(state);
    claims["cred"] = json!(
        mat::current_generation(&state.db, T, SUB, SRV, IDP)
            .await
            .unwrap()
            .unwrap()
    );
    claims
}

fn access_header(kid: &str) -> Value {
    json!({"alg": "ES256", "typ": mat::ACCESS_TYP, "kid": kid})
}

fn header_of(token: &str) -> Value {
    serde_json::from_slice(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(token.split('.').next().unwrap())
            .unwrap(),
    )
    .unwrap()
}

/// Both tokens the facade issues are ES256 under the tenant's active token
/// key, named by its key id, whose public half the tenant's JWK Set
/// publishes; each with its own `typ`.
#[sqlx::test(migrations = "./tests/migrations")]
async fn the_facade_signs_es256_with_the_tenants_active_token_key(pool: PgPool) {
    let w = super::oauth_routes::world(&pool).await;
    super::oauth_routes::idp_answers(&w.idp).await;
    let code = super::oauth_routes::unique_code().await;
    let (s, b, _) = send(
        &w.app,
        token_request(&super::oauth_routes::code_form(&code)),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let published = signing_keys::jwk_set(&pool, T, now()).await.unwrap();
    for (field, typ) in [
        ("access_token", mat::ACCESS_TYP),
        ("refresh_token", mat::REFRESH_TYP),
    ] {
        let token = b[field].as_str().unwrap();
        assert_eq!(
            header_of(token),
            json!({"alg": "ES256", "typ": typ, "kid": test_kid(0)}),
            "{field}: exactly alg, typ and kid"
        );
        let (_, x, y, _) = TEST_EC_KEYS[0];
        let mut validation = jsonwebtoken::Validation::new(Algorithm::ES256);
        validation.validate_exp = false;
        validation.validate_aud = false;
        validation.required_spec_claims.clear();
        jsonwebtoken::decode::<Value>(
            token,
            &jsonwebtoken::DecodingKey::from_ec_components(x, y).unwrap(),
            &validation,
        )
        .unwrap_or_else(|e| panic!("{field} verifies under the published key: {e}"));
        assert!(
            published.iter().any(|k| k["kid"] == test_kid(0)),
            "the tenant's JWK Set publishes the key: {published:?}"
        );
    }
}

/// The positive control of the forgeries below: a token of exactly the
/// facade's shape, signed by the tenant's active key, is the credential.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_token_of_the_facades_shape_under_the_active_key_is_accepted(pool: PgPool) {
    let (w, _y, app) = world(&pool).await;
    let claims = live_claims(&w.state).await;
    let token = es256_raw(0, &access_header(test_kid(0)), &claims);
    let (s, b, _) = list(&app, SRV, &token, T).await;
    assert_eq!(s, StatusCode::OK, "{b}");
}

/// HS256 is no algorithm of these tokens, whatever its key: the HMAC key
/// derived from the installation's secret, the secret itself, or the
/// tenant's public key used as an HMAC secret (algorithm confusion), with or
/// without the active key's id.
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_hmac_token_is_refused_whatever_its_key(pool: PgPool) {
    let (w, _y, app) = world(&pool).await;
    let claims = live_claims(&w.state).await;
    let secret = common::TEST_KEYRING_MASTER;
    let (_, x, y, _) = TEST_EC_KEYS[0];
    let jwk = json!({"kty": "EC", "crv": "P-256", "x": x, "y": y}).to_string();
    let secrets: [(&str, Vec<u8>); 4] = [
        ("the derived tenant key", tenant_key(secret, T)),
        ("the installation's secret", secret.as_bytes().to_vec()),
        ("the public JWK as a secret", jwk.into_bytes()),
        ("the public x coordinate as a secret", x.as_bytes().to_vec()),
    ];
    for (what, key) in &secrets {
        for alg in [Algorithm::HS256, Algorithm::HS384, Algorithm::HS512] {
            for kid in [None, Some(test_kid(0))] {
                let mut header = json!({"alg": format!("{alg:?}"), "typ": mat::ACCESS_TYP});
                if let Some(kid) = kid {
                    header["kid"] = json!(kid);
                }
                let forged = hmac_raw(alg, &header, &claims, key);
                let (s, b, _) = list(&app, SRV, &forged, T).await;
                assert_eq!(
                    s,
                    StatusCode::UNAUTHORIZED,
                    "{what}, {alg:?}, kid {kid:?}: {b}"
                );
            }
        }
    }
    assert!(upstream_authorizations(&w.mcp).await.is_empty());
}

/// A key id is looked up among the tenant's own token keys only, and the
/// signature must be that key's: a key the tenant does not hold (under its
/// own id or the active key's), another tenant's real key, a key carried in
/// the header itself, a key URL, critical extensions, and malformed ids.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_forged_or_foreign_key_id_is_refused(pool: PgPool) {
    let (w, _y, app) = world(&pool).await;
    super::oauth_routes::seed_tenant_with_token_key(&pool, OTHER_T, 1).await;
    let claims = live_claims(&w.state).await;
    let (_, x2, y2, _) = TEST_EC_KEYS[2];
    let forgeries = [
        (
            "an unknown key under the active key's id",
            es256_raw(2, &access_header(test_kid(0)), &claims),
        ),
        (
            "an unknown key under its own id",
            es256_raw(2, &access_header(test_kid(2)), &claims),
        ),
        (
            "another tenant's active key",
            es256_raw(1, &access_header(test_kid(1)), &claims),
        ),
        (
            "no key id",
            es256_raw(0, &json!({"alg": "ES256", "typ": mat::ACCESS_TYP}), &claims),
        ),
        ("an empty key id", es256_raw(0, &access_header(""), &claims)),
        (
            "a key id that is no string",
            es256_raw(
                0,
                &json!({"alg": "ES256", "typ": mat::ACCESS_TYP, "kid": 7}),
                &claims,
            ),
        ),
        (
            "a path as key id",
            es256_raw(0, &access_header("../../default/k"), &claims),
        ),
        (
            "the key in the header",
            es256_raw(
                2,
                &json!({"alg": "ES256", "typ": mat::ACCESS_TYP, "kid": test_kid(2),
                        "jwk": {"kty": "EC", "crv": "P-256", "x": x2, "y": y2}}),
                &claims,
            ),
        ),
        (
            "a key URL",
            es256_raw(
                0,
                &json!({"alg": "ES256", "typ": mat::ACCESS_TYP, "kid": test_kid(0),
                        "jku": "https://attacker.example/jwks.json"}),
                &claims,
            ),
        ),
        (
            "a certificate URL",
            es256_raw(
                0,
                &json!({"alg": "ES256", "typ": mat::ACCESS_TYP, "kid": test_kid(0),
                        "x5u": "https://attacker.example/cert.pem"}),
                &claims,
            ),
        ),
        (
            "a critical extension",
            es256_raw(
                0,
                &json!({"alg": "ES256", "typ": mat::ACCESS_TYP, "kid": test_kid(0),
                        "crit": ["b64"], "b64": false}),
                &claims,
            ),
        ),
        (
            "ES384 named",
            es256_raw(
                0,
                &json!({"alg": "ES384", "typ": mat::ACCESS_TYP, "kid": test_kid(0)}),
                &claims,
            ),
        ),
    ];
    for (what, forged) in forgeries {
        let (s, b, _) = list(&app, SRV, &forged, T).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "{what}: {b}");
        let (s, b) = list_without_tenant(&app, SRV, &forged).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "{what}, no X-Tenant-ID: {b}");
    }
    assert!(upstream_authorizations(&w.mcp).await.is_empty());
}

/// Signed by the right key with the right claims, under any `typ` but the
/// access token's: refused. The Brutor token (same keys, its own `typ`) and
/// the facade's tokens never verify as each other.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_token_of_another_type_is_refused(pool: PgPool) {
    let (w, _y, app) = world(&pool).await;
    let claims = live_claims(&w.state).await;
    let mut refresh_claims = claims.clone();
    refresh_claims.as_object_mut().unwrap().remove("exp");
    let typed = |typ: Option<&str>, claims: &Value| {
        let mut header = json!({"alg": "ES256", "kid": test_kid(0)});
        if let Some(typ) = typ {
            header["typ"] = json!(typ);
        }
        es256_raw(0, &header, claims)
    };
    let others = [
        (
            "the Brutor token's typ",
            typed(Some("brutor-at+jwt"), &claims),
        ),
        ("typ JWT", typed(Some("JWT"), &claims)),
        ("typ at+jwt", typed(Some("at+jwt"), &claims)),
        ("no typ", typed(None, &claims)),
        (
            "the refresh token's typ",
            typed(Some(mat::REFRESH_TYP), &refresh_claims),
        ),
        (
            "the access typ in another case",
            typed(Some("BRUTOR-MCP-AT+JWT"), &claims),
        ),
    ];
    for (what, forged) in others {
        let (s, b, _) = list(&app, SRV, &forged, T).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "{what}: {b}");
    }
    let access = token(&w.state, SRV).await;
    assert_eq!(
        brutor_gateway_core::services::token_service::verify_brutor_token(
            &pool,
            T,
            &public(&w.state),
            &access
        )
        .await
        .unwrap(),
        None,
        "the facade's access token is no Brutor token"
    );
    assert!(upstream_authorizations(&w.mcp).await.is_empty());
}

/// Rotation, as the token keys rotate: a token signed by the key that is now
/// retiring stands until the key's end, the refresh grant meanwhile issues
/// under the new active key, and once the old key ended (or was retired)
/// its tokens, access and refresh, are refused.
#[sqlx::test(migrations = "./tests/migrations")]
async fn rotation_follows_the_token_keys_overlap(pool: PgPool) {
    let w = super::oauth_routes::world(&pool).await;
    super::oauth_routes::idp_answers(&w.idp).await;
    let code = super::oauth_routes::unique_code().await;
    let (s, b, _) = send(
        &w.app,
        token_request(&super::oauth_routes::code_form(&code)),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let old_refresh = b["refresh_token"].as_str().unwrap().to_string();

    // The rotation: key 0 retiring for ten more minutes, key 1 active.
    sqlx::query(
        "UPDATE brutor_token_keys SET status = 'retiring', retire_after = now() + interval '600 seconds' \
          WHERE tenant_id = $1 AND kid = $2",
    )
    .bind(T)
    .bind(test_kid(0))
    .execute(&pool)
    .await
    .unwrap();
    seed_token_key(&pool, &w.state, T, 1, "active", None).await;
    signing_keys::clear_cache();

    let (s, b, _) = send(&w.app, token_request(&refresh_form(&old_refresh))).await;
    assert_eq!(
        s,
        StatusCode::OK,
        "a refresh token of the retiring key: {b}"
    );
    let new_access = b["access_token"].as_str().unwrap().to_string();
    let new_refresh = b["refresh_token"].as_str().unwrap().to_string();
    assert_eq!(
        header_of(&new_access)["kid"],
        test_kid(1),
        "issued under the new key"
    );
    assert_eq!(header_of(&new_refresh)["kid"], test_kid(1));

    // The old key ends.
    sqlx::query(
        "UPDATE brutor_token_keys SET retire_after = now() - interval '1 second' \
          WHERE tenant_id = $1 AND kid = $2",
    )
    .bind(T)
    .bind(test_kid(0))
    .execute(&pool)
    .await
    .unwrap();
    signing_keys::clear_cache();
    let (s, b, _) = send(&w.app, token_request(&refresh_form(&old_refresh))).await;
    assert_eq!(
        s,
        StatusCode::BAD_REQUEST,
        "the ended key's refresh token: {b}"
    );
    assert_eq!(b["error"], "invalid_grant");
    let (s, b, _) = send(&w.app, token_request(&refresh_form(&new_refresh))).await;
    assert_eq!(s, StatusCode::OK, "the new key's refresh token: {b}");
}

/// The same, on a governed route: an access token of a retiring key is the
/// credential until the key's end, and never once the key is retired.
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_access_token_stands_while_its_key_verifies(pool: PgPool) {
    let (w, _y, app) = world(&pool).await;
    let old = token(&w.state, SRV).await;
    sqlx::query(
        "UPDATE brutor_token_keys SET status = 'retiring', retire_after = now() + interval '600 seconds' \
          WHERE tenant_id = $1 AND kid = $2",
    )
    .bind(T)
    .bind(test_kid(0))
    .execute(&pool)
    .await
    .unwrap();
    seed_token_key(&pool, &w.state, T, 1, "active", None).await;
    signing_keys::clear_cache();
    let (s, b, _) = list(&app, SRV, &old, T).await;
    assert_eq!(s, StatusCode::OK, "the retiring key: {b}");
    let new = token(&w.state, SRV).await;
    assert_eq!(header_of(&new)["kid"], test_kid(1));

    sqlx::query(
        "UPDATE brutor_token_keys SET status = 'retired', retired_at = now() \
          WHERE tenant_id = $1 AND kid = $2",
    )
    .bind(T)
    .bind(test_kid(0))
    .execute(&pool)
    .await
    .unwrap();
    signing_keys::clear_cache();
    let (s, b, _) = list(&app, SRV, &old, T).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "the retired key: {b}");
    let (s, b) = list_without_tenant(&app, SRV, &old).await;
    assert_eq!(
        s,
        StatusCode::UNAUTHORIZED,
        "the retired key, no X-Tenant-ID: {b}"
    );
    let (s, b, _) = list(&app, SRV, &new, T).await;
    assert_eq!(s, StatusCode::OK, "the active key: {b}");
}
