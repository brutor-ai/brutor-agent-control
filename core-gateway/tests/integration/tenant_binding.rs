// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! A credential is bound to its own tenant, and a suspended tenant's
//! credentials are refused.
//!
//! * The authenticated principal's tenant is the request's tenant. A
//!   tenant administrator's session names its tenant (in
//!   `X-Gateway-Authorization` or in `Authorization`), an API key belongs to
//!   one; an `X-Tenant-ID` header that names another tenant is refused by the
//!   tenant layer (403 `tenant_mismatch`) on every path, before any route
//!   runs. It used to be ignored where the token was read first, so the
//!   request went on as the token's tenant, and refused or not by each route
//!   on its own where it was not.
//! * A suspended tenant is refused (403 `tenant_suspended`) on every path
//!   that resolves a tenant, whatever names it. Paths whose rule was "tenant
//!   optional" (the assurance checks, the OTLP ingest, the evidence API, run
//!   closing, the approvals list) used to serve a suspended tenant's
//!   administrator or key: `POST /v1/assurance/checks/compile` answered 200
//!   to the session of a suspended tenant's administrator.
//!
//! The tenant-resolution matrix asks the same of every route; this file is
//! the defect's own record, on the routes it was seen on.

use axum::body::Body;
use axum::http::Request;
use sqlx::PgPool;
use tower::ServiceExt;

use crate::common;
use crate::credential_surface_matrix::{OTHER_TENANT, ROUTES, TENANT as VALID, request_with};
use crate::tenant_resolution_matrix::{SUSPENDED, SUSPENSION_REASON, outcome, seed_world, token};

const COMPILE: &str = "POST /v1/assurance/checks/compile";
const BACKTEST: &str = "POST /v1/assurance/checks/backtest";
const OTLP: &str = "POST /v1/ingest/otel/v1/traces";
const MODELS: &str = "GET /v1/proxy/llm/models";

const MISMATCH: &str = "403 layer:tenant_mismatch";

fn suspended_block() -> String {
    format!("403 layer:blocked tenant_suspended: {SUSPENSION_REASON}")
}

fn route(name: &str) -> &'static crate::credential_surface_matrix::Route {
    ROUTES
        .iter()
        .find(|r| r.name() == name)
        .unwrap_or_else(|| panic!("{name} is not a route of the matrix"))
}

async fn ask(pool: &PgPool, name: &str, headers: &[(&'static str, String)]) -> String {
    let app = common::community_app(pool.clone());
    let request: Request<Body> = request_with(route(name), headers);
    let response = app.oneshot(request).await.expect("router");
    let status = response.status().as_u16();
    let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
        .await
        .unwrap_or_default();
    outcome(status, &body)
}

fn gateway(t: String) -> (&'static str, String) {
    ("x-gateway-authorization", format!("Bearer {t}"))
}

fn authorization(t: String) -> (&'static str, String) {
    ("authorization", format!("Bearer {t}"))
}

fn tenant(id: &str) -> (&'static str, String) {
    ("x-tenant-id", id.to_string())
}

/// The defect as it was seen: the session of a suspended tenant's administrator,
/// beside the header of a valid tenant, compiled a check (200).
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_suspended_tenants_session_beside_another_tenants_header_is_refused(pool: PgPool) {
    seed_world(&pool).await;
    for name in [COMPILE, BACKTEST] {
        let got = ask(
            &pool,
            name,
            &[gateway(token(SUSPENDED, 3600)), tenant(VALID)],
        )
        .await;
        assert_eq!(got, MISMATCH, "{name}");
    }
}

/// The same session alone, in either header: refused for the suspension.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_suspended_tenants_session_is_refused(pool: PgPool) {
    seed_world(&pool).await;
    for name in [COMPILE, BACKTEST, MODELS] {
        for carried in [
            gateway(token(SUSPENDED, 3600)),
            authorization(token(SUSPENDED, 3600)),
        ] {
            let got = ask(&pool, name, std::slice::from_ref(&carried)).await;
            assert_eq!(got, suspended_block(), "{name} with {}", carried.0);
        }
    }
}

/// A valid tenant's administrator naming another valid tenant: refused on
/// every surface, wherever the token is carried.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_session_naming_another_tenant_is_refused(pool: PgPool) {
    seed_world(&pool).await;
    for name in [COMPILE, BACKTEST, MODELS, OTLP] {
        for carried in [
            gateway(token(VALID, 3600)),
            authorization(token(VALID, 3600)),
        ] {
            let got = ask(&pool, name, &[carried.clone(), tenant(OTHER_TENANT)]).await;
            assert_eq!(got, MISMATCH, "{name} with {}", carried.0);
        }
    }
}

/// An agreeing header is no refusal: the principal's own tenant is served.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_session_naming_its_own_tenant_is_served(pool: PgPool) {
    seed_world(&pool).await;
    let got = ask(
        &pool,
        COMPILE,
        &[gateway(token(VALID, 3600)), tenant(VALID)],
    )
    .await;
    assert_eq!(got, "200 inner");
}

/// A suspended tenant's API key on a route whose rule was "tenant
/// optional": the OTLP ingest stored its spans (200).
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_suspended_tenants_key_is_refused_on_the_ingest(pool: PgPool) {
    seed_world(&pool).await;
    common::seed_resource_group(&pool, "rg-tb-suspended", SUSPENDED).await;
    let key = common::seed_api_key(&pool, SUSPENDED, "rg-tb-suspended", None, "tb-suspended").await;
    let got = ask(&pool, OTLP, &[("x-api-key", key)]).await;
    assert_eq!(got, suspended_block());
}

/// A tenant's API key beside another tenant's header: refused by the layer.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_key_naming_another_tenant_is_refused(pool: PgPool) {
    seed_world(&pool).await;
    common::seed_resource_group(&pool, "rg-tb-valid", VALID).await;
    let key = common::seed_api_key(&pool, VALID, "rg-tb-valid", None, "tb-valid").await;
    for name in [COMPILE, MODELS, OTLP] {
        let got = ask(
            &pool,
            name,
            &[("x-api-key", key.clone()), tenant(OTHER_TENANT)],
        )
        .await;
        assert_eq!(got, MISMATCH, "{name}");
    }
}

/// A tenant administrator's token is held to its session's tenant: a token
/// signed for another tenant with the session id of this one's
/// administrator stands for neither.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_tenant_administrators_token_is_held_to_its_sessions_tenant(pool: PgPool) {
    seed_world(&pool).await;
    brutor_gateway_core::services::auth::clear_admin_session_cache();
    let now = common::db_now().unix_seconds();
    let forged = crate::credential_surface_matrix::sign(&serde_json::json!({
        "typ": "admin", "admin_type": "tenant",
        "jti": format!("tr-session-{VALID}"), "user_id": format!("tr-admin-{VALID}"),
        "username": "admin", "tenant_id": OTHER_TENANT,
        "exp": now + 3600, "iat": now - 60,
    }));
    let got = ask(&pool, COMPILE, &[gateway(forged)]).await;
    assert_eq!(got, "401 inner");
    // The same session, with its own tenant, stands.
    let got = ask(&pool, COMPILE, &[gateway(token(VALID, 3600))]).await;
    assert_eq!(got, "200 inner");
}
