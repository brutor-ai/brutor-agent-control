// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! What the gateway says about itself to a caller without a credential.
//!
//! Before a credential, a route answers only what a probe or a client's
//! start needs: `/health` and `/healthz` the status, `/ready` the readiness,
//! `/v1/auth/info` the edition. The exact version, the runtime, the service
//! name and the component detail answer a credential: `GET /v1/version` any
//! valid one, the detail of `/health` the platform service key or a system
//! administrator's session. An unauthenticated version helps whoever looks
//! for a deployment of a vulnerable release. The API document a browser
//! reads without a credential names the API's `MAJOR.MINOR` only.
//!
//! The pin: each unauthenticated answer's exact keys. A field added to one of
//! them fails here, deliberately.

use std::net::SocketAddr;

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::Value;
use sqlx::PgPool;
use tower::ServiceExt;

use crate::common;

/// Each unauthenticated self-describing route and its exact answer keys.
const UNAUTHENTICATED_ANSWER_KEYS: &[(&str, &[&str])] = &[
    ("/health", &["status"]),
    ("/healthz", &["status"]),
    ("/ready", &["limits", "reason", "status", "trust_bundles"]),
    ("/v1/auth/info", &["edition"]),
];

/// What no unauthenticated answer may carry.
const FINGERPRINTS: &[&str] = &[
    "\"version\"",
    "\"service\"",
    "\"runtime\"",
    "\"uptime",
    "\"features\"",
    "brutor-gateway-core",
    "rust/tokio",
];

async fn get(app: &Router, path: &str, bearer: Option<&str>) -> (StatusCode, String) {
    let mut request = Request::get(path);
    if let Some(token) = bearer {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    let mut request = request.body(Body::empty()).unwrap();
    let peer: SocketAddr = "127.0.0.1:55555".parse().unwrap();
    request.extensions_mut().insert(ConnectInfo(peer));
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

fn keys(body: &str) -> Vec<String> {
    let value: Value = serde_json::from_str(body).unwrap_or_else(|_| panic!("JSON: {body}"));
    let mut keys: Vec<String> = value.as_object().expect(body).keys().cloned().collect();
    keys.sort();
    keys
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn each_unauthenticated_answer_has_exactly_its_keys(pool: PgPool) {
    let app = common::edition_app(pool);
    for (path, expected) in UNAUTHENTICATED_ANSWER_KEYS {
        let (status, body) = get(&app, path, None).await;
        assert!(
            status == StatusCode::OK || status == StatusCode::SERVICE_UNAVAILABLE,
            "{path}: {status} {body}"
        );
        assert_eq!(keys(&body), *expected, "{path}: {body}");
        for leaked in FINGERPRINTS {
            assert!(!body.contains(leaked), "{path} answers {leaked}: {body}");
        }
        assert!(
            !body.contains(env!("CARGO_PKG_VERSION")),
            "{path} answers the version: {body}"
        );
    }
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn auth_info_names_the_edition_the_gateway_is_composed_as(pool: PgPool) {
    let gateway = common::edition_gateway(pool);
    let (status, body) = get(&gateway.app, "/v1/auth/info", None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let body: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        body["edition"],
        gateway.state.composition.edition().as_str()
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_version_answers_a_valid_credential_only(pool: PgPool) {
    let tenant = format!("tenant-version-{}", ulid::Ulid::new()).to_lowercase();
    common::seed_tenant(&pool, &tenant).await;
    let rg = format!("rg-{}", ulid::Ulid::new()).to_lowercase();
    common::seed_resource_group(&pool, &rg, &tenant).await;
    let tenant_key = common::seed_api_key(&pool, &tenant, &rg, None, "version-reader").await;
    let platform_key = common::seed_key(&pool, &tenant, None, true, "version-platform").await;
    let gateway = common::edition_gateway(pool);
    let app = &gateway.app;

    for bearer in [None, Some("sk_brutor_api_not_a_key")] {
        let (status, body) = get(app, "/v1/version", bearer).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{bearer:?}: {body}");
        assert!(!body.contains(env!("CARGO_PKG_VERSION")), "{body}");
    }
    for bearer in [&tenant_key, &platform_key] {
        let (status, body) = get(app, "/v1/version", Some(bearer)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let body: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(body["version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(body["service"], "brutor-gateway-core");
        assert_eq!(body["runtime"], "rust/tokio");
        assert_eq!(
            body["edition"],
            gateway.state.composition.edition().as_str()
        );
    }
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_health_detail_answers_the_platform_key_only(pool: PgPool) {
    let tenant = format!("tenant-health-{}", ulid::Ulid::new()).to_lowercase();
    common::seed_tenant(&pool, &tenant).await;
    let rg = format!("rg-{}", ulid::Ulid::new()).to_lowercase();
    common::seed_resource_group(&pool, &rg, &tenant).await;
    let tenant_key = common::seed_api_key(&pool, &tenant, &rg, None, "health-reader").await;
    let platform_key = common::seed_key(&pool, &tenant, None, true, "health-platform").await;
    let app = common::edition_app(pool);

    for path in ["/health", "/healthz"] {
        let (status, body) = get(&app, path, Some(&platform_key)).await;
        assert_eq!(status, StatusCode::OK, "{path}: {body}");
        let detail: Value = serde_json::from_str(&body).unwrap();
        assert!(detail["status"].is_string(), "{body}");
        assert_eq!(detail["components"]["database"], "up", "{body}");
        assert!(detail["stats"]["background_writes"].is_object(), "{body}");
        assert!(detail["criticals"].is_array(), "{body}");

        // A credential that is not the platform's is refused, never
        // answered the detail; a credential that does not verify is 401.
        let (status, body) = get(&app, path, Some(&tenant_key)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}: {body}");
        assert!(!body.contains("components"), "{body}");
        let (status, body) = get(&app, path, Some("sk_brutor_api_not_a_key")).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}: {body}");
        assert!(!body.contains("components"), "{body}");
    }
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_api_document_names_the_api_major_minor_only(pool: PgPool) {
    let app = common::edition_app(pool);
    let (status, body) = get(&app, "/api-docs/openapi.json", None).await;
    assert_eq!(status, StatusCode::OK);
    let document: Value = serde_json::from_str(&body).unwrap();
    let compatibility = brutor_gateway_core::routes::gateway::compatibility();
    assert_eq!(document["info"]["version"], compatibility.as_str());
    let mut parts = env!("CARGO_PKG_VERSION").split('.');
    assert_eq!(
        compatibility,
        format!("{}.{}", parts.next().unwrap(), parts.next().unwrap())
    );
    if compatibility != env!("CARGO_PKG_VERSION") {
        assert!(
            !body.contains(&format!("\"{}\"", env!("CARGO_PKG_VERSION"))),
            "the document names the build's version"
        );
    }
}
