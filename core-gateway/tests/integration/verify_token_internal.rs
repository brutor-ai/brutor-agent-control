// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

// The internal "verify a token" route: every check reported, nothing written.

//! `POST /v1/internal/identity/verify-token` (the platform service key only)
//! runs the workload verifier on a token against a named identity provider
//! and reports each check in a fixed order, the registered claims, the
//! agent, the acting group, the level and the identity judge's verdict. It
//! writes nothing: no proxy log row, no refused-credential record, no
//! verified-token cache entry, and an unknown key id is reported without
//! fetching the key set again.

use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use brutor_gateway_core::middleware;
use brutor_gateway_core::routes::identity_internal;
use brutor_gateway_core::services::SharedState;
use brutor_gateway_core::services::refused_agent_credential as refused;
use brutor_gateway_core::services::verified_token_cache;
use brutor_gateway_core::services::workload_identity::Purpose;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use super::workload_identity::{
    WL_AUDIENCE, mint_claims, mock_jwks, seed_agent_with_idp, seed_idp,
};
use crate::common;

const T: &str = "tenant-verify-token";
const RG: &str = "rg-verify-token";
const ISSUER: &str = "https://idp.verify.example/";
const SUB: &str = "spiffe://acme/verify";

fn app(state: SharedState) -> Router {
    Router::new()
        .merge(identity_internal::router())
        .layer(middleware::tenant::TenantLayer::new(state.clone()))
        .with_state(state)
}

async fn ask(state: &SharedState, key: &str, body: Value) -> (StatusCode, Value) {
    let mut req = Request::builder()
        .method("POST")
        .uri(identity_internal::VERIFY_TOKEN_PATH)
        .header("X-Tenant-ID", T)
        .header("authorization", format!("Bearer {key}"))
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    req.extensions_mut().insert(axum::extract::ConnectInfo(
        "127.0.0.1:55555".parse::<std::net::SocketAddr>().unwrap(),
    ));
    let response = app(state.clone()).oneshot(req).await.unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

struct World {
    state: SharedState,
    platform_key: String,
    jwks: wiremock::MockServer,
}

async fn world(pool: &PgPool) -> World {
    common::seed_tenant(pool, T).await;
    common::seed_resource_group(pool, RG, T).await;
    common::seed_unbound_system_group(pool, "rg-verify-unbound", T).await;
    let jwks = mock_jwks("kid-verify").await;
    seed_idp(
        pool,
        "idp-verify",
        T,
        ISSUER,
        &format!("{}/jwks", jwks.uri()),
    )
    .await;
    seed_agent_with_idp(pool, "agent-verify", T, "idp-verify", SUB).await;
    sqlx::query(
        "INSERT INTO resource_group_agent_members (tenant_id, agent_id, group_id, joined_at) \
         VALUES ($1, 'agent-verify', $2, clock_timestamp())",
    )
    .bind(T)
    .bind(RG)
    .execute(pool)
    .await
    .unwrap();
    let platform_key = common::seed_key(pool, T, None, true, "platform").await;
    World {
        state: common::build_test_state(pool.clone()),
        platform_key,
        jwks,
    }
}

fn token(kid: &str, extra: Value) -> String {
    let iat = common::db_now().unix_seconds();
    let mut claims = json!({
        "iss": ISSUER, "sub": SUB, "aud": WL_AUDIENCE, "iat": iat, "exp": iat + 600,
    });
    if let Value::Object(extra) = extra {
        claims.as_object_mut().unwrap().extend(extra);
    }
    mint_claims(kid, claims)
}

fn statuses(report: &Value) -> Vec<(String, String)> {
    report["checks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| {
            (
                c["check"].as_str().unwrap().to_string(),
                c["status"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

async fn proxy_log_rows(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM proxy_logs WHERE tenant_id = $1")
        .bind(T)
        .fetch_one(pool)
        .await
        .unwrap()
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_good_token_is_reported_check_by_check(pool: PgPool) {
    let w = world(&pool).await;
    let t = token("kid-verify", json!({"secret_claim": "do-not-show"}));
    let (status, report) = ask(
        &w.state,
        &w.platform_key,
        json!({"idp_server_id": "idp-verify", "token": t, "resource_group_id": null}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{report}");
    assert_eq!(report["verified"], true);
    assert_eq!(report["usable_on"], "governed_routes");
    let names: Vec<String> = statuses(&report).into_iter().map(|(n, _)| n).collect();
    let expected: Vec<&str> = identity_internal::CHECKS
        .iter()
        .copied()
        .filter(|c| {
            ![
                "spiffe_id",
                "trust_domain",
                "aws_request",
                "aws_sts",
                "aws_principal",
            ]
            .contains(c)
        })
        .collect();
    assert_eq!(
        names, expected,
        "fixed order; kind-specific checks only for their kind"
    );
    assert!(
        statuses(&report).iter().all(|(_, s)| s == "pass"),
        "{report}"
    );
    assert_eq!(report["claims"]["sub"], SUB);
    assert_eq!(report["claims"]["aud"], json!([WL_AUDIENCE]));
    assert_eq!(report["claims"]["kid"], "kid-verify");
    assert!(
        !report.to_string().contains("do-not-show"),
        "only registered claims"
    );
    assert_eq!(report["agent"]["id"], "agent-verify");
    assert_eq!(report["agent"]["stands"], true);
    assert_eq!(report["acting_group"]["id"], RG);
    assert_eq!(report["level"], "workload");
    assert_eq!(report["verdict"]["outcome"], "met");

    // Nothing written, nothing cached.
    assert!(verified_token_cache::get(T, &t, Purpose::Governed).is_none());
    assert_eq!(
        refused::flush_due(&w.state, Instant::now(), Duration::ZERO).await,
        0
    );
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(proxy_log_rows(&pool).await, 0);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_failed_check_stops_the_rest_and_records_nothing(pool: PgPool) {
    let w = world(&pool).await;
    // A fallen agent: reported, never recorded as a refusal.
    sqlx::query("UPDATE agent_identities SET enabled = false WHERE id = 'agent-verify'")
        .execute(&pool)
        .await
        .unwrap();
    let (_, report) = ask(
        &w.state,
        &w.platform_key,
        json!({"idp_server_id": "idp-verify", "token": token("kid-verify", json!({}))}),
    )
    .await;
    assert_eq!(report["verified"], false);
    assert_eq!(report["usable_on"], Value::Null);
    let s = statuses(&report);
    let at = |name: &str| s.iter().find(|(n, _)| n == name).unwrap().1.clone();
    assert_eq!(at("signature"), "pass");
    assert_eq!(at("agent"), "fail");
    assert_eq!(at("required_claims"), "skipped");
    assert_eq!(at("policy"), "skipped");
    assert_eq!(report["agent"]["stands"], false);
    assert_eq!(
        refused::flush_due(&w.state, Instant::now(), Duration::ZERO).await,
        0
    );
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(proxy_log_rows(&pool).await, 0);
}

/// An unknown key id is reported from the cached key set; the route does
/// not take the forced refetch a key rotation would get.
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_unknown_key_id_is_reported_not_fetched(pool: PgPool) {
    let w = world(&pool).await;
    let ask_kid =
        |kid: &str| json!({"idp_server_id": "idp-verify", "token": token(kid, json!({}))});
    ask(&w.state, &w.platform_key, ask_kid("kid-verify")).await;
    let fetches = w.jwks.received_requests().await.unwrap_or_default().len();
    for i in 0..3 {
        let (_, report) = ask(
            &w.state,
            &w.platform_key,
            ask_kid(&format!("kid-other-{i}")),
        )
        .await;
        let s = statuses(&report);
        assert!(
            s.contains(&("key".to_string(), "fail".to_string())),
            "{report}"
        );
    }
    assert_eq!(
        w.jwks.received_requests().await.unwrap_or_default().len(),
        fetches,
        "no refetch"
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn only_the_platform_service_key_may_ask(pool: PgPool) {
    let w = world(&pool).await;
    let tenant_key = common::seed_shared_group_api_key(&pool, T, RG, "k").await;
    let body = json!({"idp_server_id": "idp-verify", "token": token("kid-verify", json!({}))});
    let (status, _) = ask(&w.state, &tenant_key, body.clone()).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, report) = ask(&w.state, "sk_brutor_api_nobody", body).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{report}");
}

/// An identity provider of another tenant is no identity provider here.
#[sqlx::test(migrations = "./tests/migrations")]
async fn another_tenants_identity_provider_is_not_found(pool: PgPool) {
    let w = world(&pool).await;
    common::seed_tenant(&pool, "tenant-verify-other").await;
    seed_idp(
        &pool,
        "idp-other",
        "tenant-verify-other",
        ISSUER,
        "http://127.0.0.1:1/jwks",
    )
    .await;
    let (_, report) = ask(
        &w.state,
        &w.platform_key,
        json!({"idp_server_id": "idp-other", "token": token("kid-verify", json!({}))}),
    )
    .await;
    assert_eq!(report["verified"], false);
    let s = statuses(&report);
    assert_eq!(s[1], ("idp".to_string(), "fail".to_string()));
}

/// An agent bound to a certificate or to proof of possession: its bearer
/// token is reported as refused, with the form it would need, and nothing
/// after the binding is checked.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_binding_that_refuses_a_bearer_token_is_reported(pool: PgPool) {
    let w = world(&pool).await;
    for (binding, needs) in [("mtls", "a certificate"), ("pop", "proof of possession")] {
        sqlx::query(
            "UPDATE agent_identities SET credential_binding = $1 WHERE id = 'agent-verify'",
        )
        .bind(binding)
        .execute(&pool)
        .await
        .unwrap();
        let (status, report) = ask(
            &w.state,
            &w.platform_key,
            json!({"idp_server_id": "idp-verify", "token": token("kid-verify", json!({}))}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{report}");
        assert_eq!(report["verified"], false, "{binding}: {report}");
        let check = report["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["check"] == "credential_binding")
            .unwrap()
            .clone();
        assert_eq!(check["status"], "fail", "{binding}");
        assert_eq!(
            check["detail"],
            format!(
                "CREDENTIAL_BINDING_REQUIRED: Agent 'agent-verify' must authenticate with \
                 {needs}; this request presented a bearer token"
            )
        );
        let s = statuses(&report);
        let at = |name: &str| s.iter().find(|(n, _)| n == name).unwrap().1.clone();
        assert_eq!(at("agent"), "pass");
        assert_eq!(at("acting_group"), "skipped");
        assert_eq!(at("policy"), "skipped");
    }
}
