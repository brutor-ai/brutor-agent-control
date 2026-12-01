// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Every authorization flow through an MCP server's OAuth facade is bridged:
//! the IdP is given the facade's callback, PKCE and state, so the gateway
//! sees every authorization response, checks the IdP's `iss` and names its
//! own. A real router, a real database, the shared test Redis and a mock IdP.
//!
//! * a client registers at the facade: the IdP gets the facade's callback
//!   as the only redirect URI, the client's own are kept by the gateway;
//! * the facade's authorize step knows the client (registered there, or an
//!   OAuth App Client of the tenant), sends it back only to a redirect URI it
//!   registered, and requires PKCE of a public client;
//! * a whole flow: authorize, the IdP's answer at the callback (its `iss`
//!   checked), the facade's answer to the client (its own `iss`), the token
//!   exchange with the gateway's leg upstream;
//! * a code the IdP answered to a client directly is refused at the token
//!   endpoint, before anything is sent upstream;
//! * the discovery document advertises the issuer parameter.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use sqlx::PgPool;
use wiremock::matchers::{body_string_contains, method, path};
use wiremock::{Mock, ResponseTemplate};

use crate::oauth_routes::{
    IDP, SRV, T, UPSTREAM_ACCESS, World, form, get_req, send, token_req, world,
};

const IDP_ISSUER: &str = "https://idp.test.local";
const CLIENT_CB: &str = "http://127.0.0.1:8765/callback";
const VERIFIER: &str = "client-verifier-0123456789-0123456789-0123";

fn facade(w: &World) -> String {
    format!(
        "{}/v1/proxy/oauth/{SRV}/{IDP}",
        w.state.config.public_url.trim_end_matches('/')
    )
}

fn query_of(location: &str) -> std::collections::HashMap<String, String> {
    let url = reqwest::Url::parse(location).expect("absolute Location");
    url.query_pairs().into_owned().collect()
}

async fn with_registration(pool: &PgPool, w: &World) {
    crate::oauth_routes::with_registration(w, pool).await;
}

/// Register a public client at the facade with `CLIENT_CB`; the IdP issues `c-reg`.
async fn register_public(pool: &PgPool, w: &World) -> (StatusCode, Value) {
    with_registration(pool, w).await;
    let callback = format!("{}/callback", facade(w));
    Mock::given(method("POST"))
        .and(path("/register"))
        .and(body_string_contains(
            serde_json::to_string(&callback).unwrap().as_str(),
        ))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "client_id": "c-reg",
            "token_endpoint_auth_method": "none",
            "redirect_uris": [callback],
            "client_name": "CLI",
        })))
        .expect(1)
        .mount(&w.idp)
        .await;
    let req = Request::builder()
        .method("POST")
        .uri(format!("/v1/proxy/oauth/{SRV}/{IDP}/register"))
        .header("x-tenant-id", T)
        .header("content-type", "application/json")
        .body(Body::from(
            json!({
                "client_name": "CLI",
                "redirect_uris": [CLIENT_CB],
                "token_endpoint_auth_method": "none",
                "grant_types": ["authorization_code", "refresh_token"],
            })
            .to_string(),
        ))
        .unwrap();
    let (s, b, _) = send(&w.app, req).await;
    (s, b)
}

fn authorize(q: &[(&str, &str)]) -> Request<Body> {
    get_req(&format!(
        "/v1/proxy/oauth/{SRV}/{IDP}/authorize?{}",
        form(q)
    ))
}

fn public_authorize(state: &str) -> Vec<(&'static str, String)> {
    vec![
        ("response_type", "code".into()),
        ("client_id", "c-reg".into()),
        ("redirect_uri", CLIENT_CB.into()),
        ("state", state.into()),
        ("scope", "openid".into()),
        (
            "code_challenge",
            brutor_gateway_core::services::cimd::s256_challenge(VERIFIER),
        ),
        ("code_challenge_method", "S256".into()),
    ]
}

fn pairs<'a>(v: &'a [(&'static str, String)]) -> Vec<(&'static str, &'a str)> {
    v.iter().map(|(k, s)| (*k, s.as_str())).collect()
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn registration_gives_the_idp_the_facades_callback_and_keeps_the_clients(pool: PgPool) {
    let w = world(&pool).await;
    let (s, b) = register_public(&pool, &w).await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    // The client is told what it registered.
    assert_eq!(b["client_id"], "c-reg");
    assert_eq!(b["redirect_uris"], json!([CLIENT_CB]), "{b}");

    let (uris, method): (Value, String) = sqlx::query_as(
        "SELECT redirect_uris::jsonb, token_endpoint_auth_method FROM oauth_facade_clients \
         WHERE tenant_id = $1 AND idp_id = $2 AND client_id = 'c-reg'",
    )
    .bind(T)
    .bind(IDP)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(uris, json!([CLIENT_CB]));
    assert_eq!(method, "none");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_registration_without_redirect_uris_never_reaches_the_idp(pool: PgPool) {
    let w = world(&pool).await;
    with_registration(&pool, &w).await;
    Mock::given(method("POST"))
        .and(path("/register"))
        .respond_with(ResponseTemplate::new(201))
        .expect(0)
        .mount(&w.idp)
        .await;
    for body in [
        json!({"client_name": "x"}),
        json!({"redirect_uris": ["not a uri"]}),
        json!([1]),
    ] {
        let req = Request::builder()
            .method("POST")
            .uri(format!("/v1/proxy/oauth/{SRV}/{IDP}/register"))
            .header("x-tenant-id", T)
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let (s, b, _) = send(&w.app, req).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{body}: {b}");
        assert!(b["error"].as_str().unwrap().starts_with("invalid_"), "{b}");
    }
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_unknown_client_is_refused_and_sent_nowhere(pool: PgPool) {
    let w = world(&pool).await;
    let (s, b, h) = send(
        &w.app,
        authorize(&[
            ("response_type", "code"),
            ("client_id", "never-registered"),
            ("redirect_uri", "https://evil.example/cb"),
            ("code_challenge", "abc"),
            ("code_challenge_method", "S256"),
        ]),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    assert_eq!(b["error"], "invalid_client", "{b}");
    assert!(!h.contains_key("location"));
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_registered_client_is_bridged_with_the_gateways_leg(pool: PgPool) {
    let w = world(&pool).await;
    register_public(&pool, &w).await;
    let q = public_authorize("client-state-1");
    let (s, b, h) = send(&w.app, authorize(&pairs(&q))).await;
    assert_eq!(s, StatusCode::TEMPORARY_REDIRECT, "{b}");
    let location = h["location"].to_str().unwrap();
    assert!(
        location.starts_with("https://idp.test.local/authorize?"),
        "{location}"
    );
    let up = query_of(location);
    assert_eq!(up["client_id"], "c-reg");
    assert_eq!(up["redirect_uri"], format!("{}/callback", facade(&w)));
    assert_eq!(up["code_challenge_method"], "S256");
    assert_ne!(
        up["state"], "client-state-1",
        "the client's state stays at the gateway"
    );
    assert_ne!(
        up["code_challenge"],
        brutor_gateway_core::services::cimd::s256_challenge(VERIFIER),
        "the IdP gets the gateway's PKCE, not the client's"
    );
    assert_eq!(up["scope"], "openid");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_redirect_uri_the_client_did_not_register_is_refused(pool: PgPool) {
    let w = world(&pool).await;
    register_public(&pool, &w).await;
    let mut q = public_authorize("s");
    q[2] = ("redirect_uri", "https://evil.example/cb".into());
    let (s, b, h) = send(&w.app, authorize(&pairs(&q))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    assert!(b.to_string().contains("redirect_uri"), "{b}");
    assert!(!h.contains_key("location"));
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_public_client_without_pkce_is_refused(pool: PgPool) {
    let w = world(&pool).await;
    register_public(&pool, &w).await;
    let q: Vec<_> = public_authorize("s")
        .into_iter()
        .filter(|(k, _)| !k.starts_with("code_challenge"))
        .collect();
    let (s, b, _) = send(&w.app, authorize(&pairs(&q))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    assert!(b.to_string().contains("PKCE"), "{b}");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_oauth_app_client_of_the_tenant_is_bridged_too(pool: PgPool) {
    let w = world(&pool).await;
    sqlx::query(
        "INSERT INTO oauth_app_clients (id, tenant_id, name, app_type, idp_id, client_id, \
         redirect_uri, scopes, client_type, supports_pkce, allowed_grant_types, is_active) \
         VALUES ('oac-b', $1, 'oac', 'web', $2, 'app-client', 'https://app.example/cb', \
                 '[]'::json, 'confidential', false, '[]'::json, true)",
    )
    .bind(T)
    .bind(IDP)
    .execute(&pool)
    .await
    .unwrap();
    // A confidential client uses PKCE too (the authorize step requires it
    // of every client), and proves itself with its secret at the token
    // endpoint.
    let challenge = brutor_gateway_core::services::cimd::s256_challenge(VERIFIER);
    let (s, b, h) = send(
        &w.app,
        authorize(&[
            ("response_type", "code"),
            ("client_id", "app-client"),
            ("redirect_uri", "https://app.example/cb"),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
        ]),
    )
    .await;
    assert_eq!(s, StatusCode::TEMPORARY_REDIRECT, "{b}");
    let up = query_of(h["location"].to_str().unwrap());
    assert_eq!(up["client_id"], "app-client");
    assert_eq!(up["redirect_uri"], format!("{}/callback", facade(&w)));
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_whole_flow_checks_the_idps_issuer_and_names_the_facade(pool: PgPool) {
    let w = world(&pool).await;
    register_public(&pool, &w).await;
    let q = public_authorize("client-state-2");
    let (_, _, h) = send(&w.app, authorize(&pairs(&q))).await;
    let bridge_state = query_of(h["location"].to_str().unwrap())["state"].clone();

    // The IdP answers at the facade's callback, naming itself.
    let (s, b, h) = send(
        &w.app,
        get_req(&format!(
            "/v1/proxy/oauth/{SRV}/{IDP}/callback?{}",
            form(&[
                ("code", "idp-code-1"),
                ("state", &bridge_state),
                ("iss", IDP_ISSUER)
            ])
        )),
    )
    .await;
    assert_eq!(s, StatusCode::TEMPORARY_REDIRECT, "{b}");
    let location = h["location"].to_str().unwrap();
    assert!(location.starts_with(CLIENT_CB), "{location}");
    let back = query_of(location);
    assert_eq!(back["state"], "client-state-2");
    assert_eq!(back["iss"], facade(&w), "the facade names itself");
    let code = back["code"].clone();
    assert!(code.starts_with("gwc_"), "{code}");
    assert_ne!(
        code, "idp-code-1",
        "the IdP's code never reaches the client"
    );

    // The token exchange: the client's PKCE at the facade, the gateway's leg upstream.
    Mock::given(method("POST"))
        .and(path("/token"))
        .and(body_string_contains("code=idp-code-1"))
        .and(body_string_contains("client_id=c-reg"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": UPSTREAM_ACCESS, "expires_in": 3600, "token_type": "Bearer",
        })))
        .expect(1)
        .mount(&w.idp)
        .await;
    Mock::given(method("GET"))
        .and(path("/userinfo"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"sub": "u-1"})))
        .mount(&w.idp)
        .await;
    let (s, b, _) = send(
        &w.app,
        token_req(&[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("client_id", "c-reg"),
            ("redirect_uri", CLIENT_CB),
            ("code_verifier", VERIFIER),
        ]),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert!(!b.to_string().contains(UPSTREAM_ACCESS), "{b}");
    let sent = &w.idp.received_requests().await.unwrap();
    let token_call = sent.iter().find(|r| r.url.path() == "/token").unwrap();
    let body = String::from_utf8_lossy(&token_call.body).to_string();
    assert!(
        !body.contains(VERIFIER),
        "the client's verifier stays at the gateway: {body}"
    );
    assert!(
        body.contains("callback"),
        "the facade's callback goes upstream: {body}"
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_wrong_verifier_at_the_token_endpoint_reaches_no_idp(pool: PgPool) {
    let w = world(&pool).await;
    register_public(&pool, &w).await;
    let q = public_authorize("s");
    let (_, _, h) = send(&w.app, authorize(&pairs(&q))).await;
    let bridge_state = query_of(h["location"].to_str().unwrap())["state"].clone();
    let (_, _, h) = send(
        &w.app,
        get_req(&format!(
            "/v1/proxy/oauth/{SRV}/{IDP}/callback?{}",
            form(&[
                ("code", "idp-code-2"),
                ("state", &bridge_state),
                ("iss", IDP_ISSUER)
            ])
        )),
    )
    .await;
    let code = query_of(h["location"].to_str().unwrap())["code"].clone();
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&w.idp)
        .await;
    let (s, b, _) = send(
        &w.app,
        token_req(&[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("client_id", "c-reg"),
            ("code_verifier", "not-the-verifier"),
        ]),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    assert!(b.to_string().contains("PKCE"), "{b}");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_answer_naming_another_issuer_is_refused_with_the_facades_name(pool: PgPool) {
    let w = world(&pool).await;
    register_public(&pool, &w).await;
    let q = public_authorize("client-state-3");
    let (_, _, h) = send(&w.app, authorize(&pairs(&q))).await;
    let bridge_state = query_of(h["location"].to_str().unwrap())["state"].clone();
    let (s, _, h) = send(
        &w.app,
        get_req(&format!(
            "/v1/proxy/oauth/{SRV}/{IDP}/callback?{}",
            form(&[
                ("code", "c"),
                ("state", &bridge_state),
                ("iss", "https://attacker.example")
            ])
        )),
    )
    .await;
    assert_eq!(s, StatusCode::TEMPORARY_REDIRECT);
    let back = query_of(h["location"].to_str().unwrap());
    assert_eq!(back["error"], "access_denied");
    assert_eq!(back["iss"], facade(&w));
    assert_eq!(back["state"], "client-state-3");
    assert!(!back.contains_key("code"));
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_code_the_idp_answered_to_the_client_directly_is_refused(pool: PgPool) {
    let w = world(&pool).await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&w.idp)
        .await;
    let (s, b, _) = send(
        &w.app,
        token_req(&[
            ("grant_type", "authorization_code"),
            ("code", "raw-idp-code"),
            ("client_id", "client-1"),
            ("code_verifier", "v"),
        ]),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    assert_eq!(b["error"], "invalid_grant", "{b}");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_discovery_document_advertises_the_issuer_parameter(pool: PgPool) {
    let w = world(&pool).await;
    let (s, b, _) = send(
        &w.app,
        get_req(&format!(
            "/v1/proxy/oauth/{SRV}/{IDP}/.well-known/openid-configuration"
        )),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(b["issuer"], facade(&w));
    assert_eq!(
        b["authorization_endpoint"],
        format!("{}/authorize", facade(&w))
    );
    assert_eq!(
        b["authorization_response_iss_parameter_supported"], true,
        "{b}"
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn without_an_authorize_endpoint_no_issuer_parameter_is_claimed(pool: PgPool) {
    let w = world(&pool).await;
    // The IdP's own document says it sends one; that is not the facade's claim.
    sqlx::query(
        "UPDATE idp_servers SET authorization_endpoint = NULL, \
         cached_config = '{\"authorization_response_iss_parameter_supported\": true}'::json WHERE id = $1",
    )
    .bind(IDP)
    .execute(&pool)
    .await
    .unwrap();
    let (s, b, _) = send(
        &w.app,
        get_req(&format!(
            "/v1/proxy/oauth/{SRV}/{IDP}/.well-known/openid-configuration"
        )),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert!(b.get("authorization_endpoint").is_none(), "{b}");
    assert!(
        b.get("authorization_response_iss_parameter_supported")
            .is_none(),
        "{b}"
    );
}
