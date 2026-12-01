// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The issuer of an authorization response, on both sides of the facade's
//! callback.
//!
//! - As the identity provider's client, the gateway compares the provider's
//!   `iss` with the provider's issuer before it uses anything of the answer:
//!   another issuer is refused, and so is no issuer from a provider whose
//!   metadata says it sends one. A refused answer mints no code and passes on
//!   none of the provider's text.
//! - As the client's authorization server, every authorization response the
//!   facade sends (a code or an error) names the facade: `iss` = the issuer of
//!   the facade's discovery document.

use axum::http::StatusCode;
use serde_json::json;
use sqlx::PgPool;

use super::oauth_routes::{IDP, SRV, bridge, callback_uri, get_req, put_bridge, redis_world, send};

const IDP_ISSUER: &str = "https://idp.test.local";

fn facade_issuer(w: &super::oauth_routes::World) -> String {
    format!(
        "{}/v1/proxy/oauth/{SRV}/{IDP}",
        w.state.config.public_url.trim_end_matches('/')
    )
}

/// The query of the redirect, decoded.
fn redirect_query(h: &axum::http::HeaderMap) -> (String, Vec<(String, String)>) {
    let loc = h["location"].to_str().unwrap().to_string();
    let (base, q) = loc.split_once('?').expect("a query");
    (
        base.to_string(),
        serde_urlencoded::from_str::<Vec<(String, String)>>(q).unwrap(),
    )
}

fn get<'a>(q: &'a [(String, String)], k: &str) -> Option<&'a str> {
    q.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str())
}

async fn advertise(pool: &PgPool, supported: bool) {
    sqlx::query("UPDATE idp_servers SET cached_config = $1 WHERE id = $2")
        .bind(json!({"issuer": IDP_ISSUER,
                     "authorization_response_iss_parameter_supported": supported}))
        .bind(IDP)
        .execute(pool)
        .await
        .unwrap();
}

async fn callback(
    w: &super::oauth_routes::World,
    extra: &str,
) -> (StatusCode, Vec<(String, String)>) {
    let id = put_bridge(&bridge(None, "ch")).await;
    let (s, b, h) = send(
        &w.app,
        get_req(&callback_uri(&format!("state={id}&{extra}"))),
    )
    .await;
    assert_eq!(s, StatusCode::TEMPORARY_REDIRECT, "{b}");
    let (base, q) = redirect_query(&h);
    assert_eq!(base, "https://cli.example.com/cb");
    (s, q)
}

fn enc(v: &str) -> String {
    serde_urlencoded::to_string([("x", v)]).unwrap()[2..].to_string()
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_code_names_the_facade_as_its_issuer(pool: PgPool) {
    let w = redis_world(&pool).await;
    let (_, q) = callback(&w, "code=idp-code").await;
    assert!(get(&q, "code").unwrap().starts_with("gwc_"));
    assert_eq!(get(&q, "state"), Some("client-state"));
    assert_eq!(get(&q, "iss"), Some(facade_issuer(&w).as_str()));
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_error_names_the_facade_as_its_issuer(pool: PgPool) {
    let w = redis_world(&pool).await;
    let (_, q) = callback(&w, "error=access_denied&error_description=no").await;
    assert_eq!(get(&q, "error"), Some("access_denied"));
    assert_eq!(get(&q, "iss"), Some(facade_issuer(&w).as_str()));
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_providers_own_issuer_is_accepted_advertised_or_not(pool: PgPool) {
    let w = redis_world(&pool).await;
    for supported in [false, true] {
        advertise(&pool, supported).await;
        let (_, q) = callback(&w, &format!("code=c&iss={}", enc(IDP_ISSUER))).await;
        assert!(get(&q, "code").is_some(), "advertised={supported}: {q:?}");
    }
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn another_issuer_is_refused_with_no_code_and_none_of_its_text(pool: PgPool) {
    let w = redis_world(&pool).await;
    for supported in [false, true] {
        advertise(&pool, supported).await;
        for extra in [
            format!("code=c&iss={}", enc("https://attacker.example")),
            format!(
                "error=x&error_description=attacker+text&iss={}",
                enc("https://attacker.example")
            ),
            format!("code=c&iss={}", enc("https://idp.test.local/")),
        ] {
            let (_, q) = callback(&w, &extra).await;
            assert_eq!(get(&q, "code"), None, "{extra}");
            assert_eq!(get(&q, "error"), Some("access_denied"), "{extra}");
            assert!(!format!("{q:?}").contains("attacker"), "{extra}: {q:?}");
            assert_eq!(get(&q, "iss"), Some(facade_issuer(&w).as_str()));
            assert_eq!(get(&q, "state"), Some("client-state"));
        }
    }
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn no_issuer_is_refused_only_from_a_provider_that_sends_one(pool: PgPool) {
    let w = redis_world(&pool).await;
    advertise(&pool, false).await;
    let (_, q) = callback(&w, "code=c").await;
    assert!(get(&q, "code").is_some(), "{q:?}");
    advertise(&pool, true).await;
    let (_, q) = callback(&w, "code=c").await;
    assert_eq!(get(&q, "code"), None, "{q:?}");
    assert_eq!(get(&q, "error"), Some("access_denied"));
    let (_, q) = callback(&w, "error=server_error").await;
    assert_eq!(
        get(&q, "error"),
        Some("access_denied"),
        "an error without iss is not the provider's"
    );
}
