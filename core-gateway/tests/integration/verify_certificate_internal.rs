// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! `POST /v1/internal/identity/verify-certificate` (the platform service key
//! only) runs the certificate path on a chain an administrator pastes and
//! reports every check in a fixed order, the certificate (with its full
//! `x5t#S256`), the agent, its credential binding, the acting group, the
//! level and the identity judge's verdict. It writes nothing: no proxy log
//! row, no refused-credential record. A pasted private key is refused as
//! not a chain and never echoed.

use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::Engine as _;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sha2::Digest as _;
use sqlx::PgPool;
use tower::ServiceExt;

use brutor_gateway_core::middleware;
use brutor_gateway_core::routes::identity_internal;
use brutor_gateway_core::services::SharedState;
use brutor_gateway_core::services::dpop::PopServices;
use brutor_gateway_core::services::refused_agent_credential as refused;

use super::mtls_listener::mtls_pki::{self, Ca, P256, TestTrust};
use super::workload_identity::{seed_agent_with_idp, seed_idp};
use crate::common;

const T: &str = "tenant-verify-cert";
const RG: &str = "rg-verify-cert";
const TD: &str = "cert.example";
const ID: &str = "spiffe://cert.example/ns/pay/sa/agent";
const IDP: &str = "idp-verify-cert";
const AGENT: &str = "agent-verify-cert";

struct World {
    state: SharedState,
    platform_key: String,
    root: Ca,
    trust: Arc<TestTrust>,
}

async fn world(pool: &PgPool) -> World {
    common::seed_tenant(pool, T).await;
    common::seed_resource_group(pool, RG, T).await;
    seed_idp(
        pool,
        IDP,
        T,
        "https://unused.cert.example/",
        "https://unused.cert.example/jwks",
    )
    .await;
    sqlx::query("UPDATE idp_servers SET workload_kind = 'spiffe', spiffe_trust_domain = 'cert.example' WHERE id = $1")
        .bind(IDP)
        .execute(pool)
        .await
        .unwrap();
    seed_agent_with_idp(pool, AGENT, T, IDP, ID).await;
    sqlx::query(
        "INSERT INTO resource_group_agent_members (tenant_id, agent_id, group_id, joined_at) \
         VALUES ($1, $2, $3, clock_timestamp())",
    )
    .bind(T)
    .bind(AGENT)
    .bind(RG)
    .execute(pool)
    .await
    .unwrap();
    let platform_key = common::seed_key(pool, T, None, true, "platform").await;
    let root = Ca::root("cert.example root", P256, 30);
    let trust = TestTrust::new();
    trust.trust(T, TD, IDP, vec![root.authority()]);
    let mut state = common::new_state(pool.clone());
    state.pop = Arc::new(
        PopServices::new(&state.config.public_url)
            .with_trust(trust.clone() as Arc<dyn brutor_gateway_core::mtls::CertificateTrust>),
    );
    World {
        state: Arc::new(state),
        platform_key,
        root,
        trust,
    }
}

fn app(state: SharedState) -> Router {
    Router::new()
        .merge(identity_internal::router())
        .layer(middleware::tenant::TenantLayer::new(state.clone()))
        .with_state(state)
}

async fn ask(w: &World, body: Value) -> (StatusCode, Value) {
    let mut req = Request::builder()
        .method("POST")
        .uri(identity_internal::VERIFY_CERTIFICATE_PATH)
        .header("X-Tenant-ID", T)
        .header("authorization", format!("Bearer {}", w.platform_key))
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    req.extensions_mut().insert(axum::extract::ConnectInfo(
        "127.0.0.1:55556".parse::<std::net::SocketAddr>().unwrap(),
    ));
    let response = app(w.state.clone()).oneshot(req).await.unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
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

fn status_of(report: &Value, name: &str) -> String {
    statuses(report)
        .into_iter()
        .find(|(n, _)| n == name)
        .unwrap()
        .1
}

async fn proxy_log_rows(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM proxy_logs WHERE tenant_id = $1")
        .bind(T)
        .fetch_one(pool)
        .await
        .unwrap()
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_good_certificate_is_reported_check_by_check(pool: PgPool) {
    let w = world(&pool).await;
    let leaf = mtls_pki::svid(&w.root, ID);
    let (status, report) = ask(
        &w,
        json!({"idp_server_id": IDP, "certificate_pem": leaf.pem(), "resource_group_id": null}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{report}");
    let names: Vec<String> = statuses(&report).into_iter().map(|(n, _)| n).collect();
    assert_eq!(
        names,
        identity_internal::CERTIFICATE_CHECKS,
        "the fixed order"
    );
    assert!(
        statuses(&report).iter().all(|(_, s)| s == "pass"),
        "{report}"
    );
    assert_eq!(report["verified"], true);
    assert_eq!(report["level"], "workload_pop");
    assert_eq!(report["certificate"]["spiffe_id"], ID);
    let x5t =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sha2::Sha256::digest(&leaf.der));
    assert_eq!(
        report["certificate"]["x5t_s256"], x5t,
        "the full thumbprint"
    );
    assert_eq!(
        report["certificate"]["sha256_prefix"]
            .as_str()
            .unwrap()
            .len(),
        16
    );
    assert_eq!(report["agent"]["id"], AGENT);
    assert_eq!(report["credential_binding"], "any");
    assert_eq!(report["acting_group"]["id"], RG);
    assert_eq!(report["note"], identity_internal::CERTIFICATE_NOTE);
    // Nothing written.
    assert_eq!(
        refused::flush_due(&w.state, Instant::now(), Duration::ZERO).await,
        0
    );
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(proxy_log_rows(&pool).await, 0);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn each_refusal_is_reported_at_its_check_and_the_rest_is_skipped(pool: PgPool) {
    let w = world(&pool).await;
    let leaf = mtls_pki::svid(&w.root, ID);
    let x5t =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sha2::Sha256::digest(&leaf.der));

    // Another authority: the chain.
    let other = Ca::root("not trusted", P256, 30);
    let (_, r) = ask(
        &w,
        json!({"idp_server_id": IDP, "certificate_pem": mtls_pki::svid(&other, ID).pem()}),
    )
    .await;
    assert_eq!(r["verified"], false);
    assert_eq!(status_of(&r, "trust_domain"), "pass");
    assert_eq!(status_of(&r, "chain"), "fail", "{r}");
    assert_eq!(status_of(&r, "agent"), "skipped");

    // A trust domain nobody of the tenant trusts.
    let (_, r) = ask(
        &w,
        json!({"idp_server_id": IDP, "certificate_pem": mtls_pki::svid(&w.root, "spiffe://elsewhere.example/x").pem()}),
    )
    .await;
    assert_eq!(status_of(&r, "trust_domain"), "fail", "{r}");

    // A denied certificate.
    w.trust.deny(IDP, &x5t);
    let (_, r) = ask(
        &w,
        json!({"idp_server_id": IDP, "certificate_pem": leaf.pem()}),
    )
    .await;
    assert_eq!(status_of(&r, "validity"), "pass");
    assert_eq!(status_of(&r, "denied"), "fail", "{r}");

    // An agent bound to tokens is refused a certificate.
    let fresh = mtls_pki::svid(&w.root, ID);
    sqlx::query("UPDATE agent_identities SET credential_binding = 'token' WHERE id = $1")
        .bind(AGENT)
        .execute(&pool)
        .await
        .unwrap();
    let (_, r) = ask(
        &w,
        json!({"idp_server_id": IDP, "certificate_pem": fresh.pem()}),
    )
    .await;
    assert_eq!(status_of(&r, "agent"), "pass");
    assert_eq!(status_of(&r, "credential_binding"), "fail", "{r}");
    assert_eq!(status_of(&r, "acting_group"), "skipped");
    assert_eq!(r["credential_binding"], "token");

    // No agent names the SPIFFE ID.
    let (_, r) = ask(
        &w,
        json!({"idp_server_id": IDP, "certificate_pem": mtls_pki::svid(&w.root, "spiffe://cert.example/nobody").pem()}),
    )
    .await;
    assert_eq!(status_of(&r, "revocation"), "pass");
    assert_eq!(status_of(&r, "agent"), "fail", "{r}");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn what_is_not_a_chain_is_refused_and_never_echoed(pool: PgPool) {
    let w = world(&pool).await;
    let leaf = mtls_pki::svid(&w.root, ID);
    let key_pem = leaf.key.serialize_pem();
    let (status, r) = ask(
        &w,
        json!({"idp_server_id": IDP, "certificate_pem": key_pem}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(status_of(&r, "format"), "fail");
    assert_eq!(status_of(&r, "chain_size"), "skipped");
    assert!(!r.to_string().contains("PRIVATE KEY"), "{r}");
    // A body of another shape.
    let (status, r) = ask(&w, json!({"idp_server_id": IDP, "pem": "x"})).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{r}");
    // Too long.
    let (status, _) = ask(
        &w,
        json!({"idp_server_id": IDP, "certificate_pem": "A".repeat(identity_internal::MAX_CERTIFICATE_PEM_BYTES + 1)}),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
}
