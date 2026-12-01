// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! A Community gateway registers no session cookie and reads none: a
//! request whose only credential is a browser session cookie carrying a
//! valid session token is a request with no credential (`401`, the cookie
//! neither honoured nor dropped), on a read and on a write.

use std::net::SocketAddr;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode, header};
use sqlx::PgPool;
use tower::ServiceExt;

use brutor_gateway_core::models::auth::GatewayJwtClaims;

use super::common;

const T: &str = "default";

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_community_gateway_reads_no_session_cookie(pool: PgPool) {
    common::seed_tenant(&pool, T).await;
    let gateway = common::community_gateway(pool.clone());
    assert!(
        gateway
            .state
            .credential_verifiers
            .session_cookie()
            .is_none()
    );
    let now = common::db_now().unix_seconds() as u64;
    // Valid sessions of both kinds an installation issues: neither is read
    // from a cookie on a Community gateway.
    let admin = common::session_keys::mint(&GatewayJwtClaims {
        typ: Some("admin".into()),
        user_id: Some("1".into()),
        tenant_id: Some(T.into()),
        admin_type: Some("tenant".into()),
        exp: Some(now + 3600),
        iat: Some(now),
        jti: Some("jti-admin".into()),
        ..Default::default()
    });
    let portal = common::session_keys::mint(&GatewayJwtClaims {
        typ: Some("portal".into()),
        user_id: Some("7".into()),
        tenant_id: Some(T.into()),
        user_type: Some("end_user".into()),
        exp: Some(now + 3600),
        iat: Some(now),
        jti: Some("jti-portal".into()),
        ..Default::default()
    });
    for token in [admin, portal] {
        for (method, path) in [
            ("GET", "/v1/proxy/llm/models"),
            ("POST", "/v1/proxy/llm/chat/completions"),
        ] {
            let mut req = Request::builder()
                .method(method)
                .uri(path)
                .header("x-tenant-id", T)
                .header("content-type", "application/json")
                .header(
                    "cookie",
                    format!("__Host-brutor_portal_session={token}; brutor_session={token}"),
                )
                .body(if method == "GET" {
                    Body::empty()
                } else {
                    Body::from(r#"{"model":"m","messages":[]}"#)
                })
                .unwrap();
            let peer: SocketAddr = "127.0.0.1:55555".parse().unwrap();
            req.extensions_mut().insert(ConnectInfo(peer));
            let response = gateway.app.clone().oneshot(req).await.unwrap();
            assert_eq!(
                response.status(),
                StatusCode::UNAUTHORIZED,
                "{method} {path}"
            );
            assert!(
                response.headers().get(header::SET_COOKIE).is_none(),
                "{method} {path}: the cookie is not read, so not dropped"
            );
            let bytes = http_body_util::BodyExt::collect(response.into_body())
                .await
                .unwrap()
                .to_bytes();
            let text = String::from_utf8_lossy(&bytes);
            assert!(!text.contains("session_ended"), "{method} {path}: {text}");
            assert!(!text.contains("csrf_failed"), "{method} {path}: {text}");
        }
    }
}
