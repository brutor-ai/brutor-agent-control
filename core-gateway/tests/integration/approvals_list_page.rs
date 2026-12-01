// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! `GET /v1/approvals` serves the page asked for or refuses it, never a
//! clamped one.
//!
//! Why it matters: a page size of 500 served as 200, or page 0 served as
//! page 1, answers a window the approver did not ask for and says nothing.
//! The refusal names the bound. A person in no group is answered the page
//! they asked for (empty), not a hard-coded page 1 of 50, and an
//! out-of-range page is refused for them too.
//!
//! The list serves a Portal session, so it is judged where a Portal session
//! is a credential (the Enterprise composition); a Community gateway refuses
//! the session as no credential of it.

use axum::Router;
use axum::http::StatusCode;
use serde_json::Value;
use sqlx::PgPool;
use tower::ServiceExt;
use ulid::Ulid;

use crate::common;

const T: &str = "tenant-approvals-page";
const GROUP: &str = "rg-approvals-page";
const MEMBER: i32 = 9611;
const LONER: i32 = 9612;

async fn get(app: &Router, user: i32, query: &str) -> (StatusCode, Value) {
    let jwt = common::make_portal_jwt(user, &format!("user-{user}"), T);
    let req = common::build_get_request(&format!("/v1/approvals{query}"), Some(&jwt), Some(T));
    let resp = app.clone().oneshot(req).await.expect("router");
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .expect("body");
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn seed(pool: &PgPool, approvals: usize) {
    common::seed_tenant(pool, T).await;
    common::seed_resource_group(pool, GROUP, T).await;
    common::seed_end_user(pool, MEMBER, T).await;
    common::seed_end_user(pool, LONER, T).await;
    common::add_direct_membership(pool, MEMBER, GROUP, T).await;
    for _ in 0..approvals {
        sqlx::query(
            "INSERT INTO tool_approval_requests \
             (id, tenant_id, server_config_id, server_name, capability_type, capability_name, \
              requester_type, requester_group_id, status, timeout_seconds, expires_at, created_at, \
              originating_delegation_depth) \
             VALUES ($1, $2, 'srv-1', 'payments', 'tool', 'send_payment', 'agent', $3, \
                     'pending', 600, NOW() + INTERVAL '10 minutes', NOW(), 0)",
        )
        .bind(format!("apr-{}", Ulid::new()).to_lowercase())
        .bind(T)
        .bind(GROUP)
        .execute(pool)
        .await
        .expect("seed approval");
    }
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_approvals_page_out_of_range_is_refused_not_clamped(pool: PgPool) {
    seed(&pool, 3).await;
    let app = common::edition_app(pool.clone());
    if !common::edition_composes("portal") {
        assert_eq!(get(&app, MEMBER, "").await.0, StatusCode::UNAUTHORIZED);
        return;
    }

    let (s, b) = get(&app, MEMBER, "?page=2&page_size=2").await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(
        (b["page"].as_i64(), b["page_size"].as_i64()),
        (Some(2), Some(2))
    );
    assert_eq!(b["total"], 3, "{b}");
    assert_eq!(b["items"].as_array().map(Vec::len), Some(1), "{b}");

    for user in [MEMBER, LONER] {
        for (query, code, bound) in [
            ("?page=0", "invalid_page", "page must be 1 to"),
            ("?page=-1", "invalid_page", "page must be 1 to"),
            (
                "?page_size=0",
                "invalid_page_size",
                "page_size must be 1 to 200",
            ),
            (
                "?page_size=201",
                "invalid_page_size",
                "page_size must be 1 to 200",
            ),
        ] {
            let (s, b) = get(&app, user, query).await;
            assert_eq!(s, StatusCode::BAD_REQUEST, "user {user} {query}: {b}");
            assert_eq!(b["code"], code, "user {user} {query}: {b}");
            assert!(
                b["error"].as_str().is_some_and(|e| e.contains(bound)),
                "user {user} {query}: the refusal names the bound: {b}"
            );
        }
    }
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_person_in_no_group_is_answered_the_page_they_asked_for(pool: PgPool) {
    seed(&pool, 0).await;
    let app = common::edition_app(pool.clone());
    if !common::edition_composes("portal") {
        assert_eq!(get(&app, LONER, "").await.0, StatusCode::UNAUTHORIZED);
        return;
    }
    let (s, b) = get(&app, LONER, "?page=3&page_size=10").await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(b["total"], 0, "{b}");
    assert_eq!(
        (b["page"].as_i64(), b["page_size"].as_i64()),
        (Some(3), Some(10)),
        "the page asked for, not a hard-coded 1 of 50: {b}"
    );
}
