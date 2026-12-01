// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The MCP proxy's upstream credential, end to end on the governed routes.
//!
//! - A per-user OAuth server is never called without the caller's own token:
//!   the caller is told where to authorize (`401 oauth_consent_required`,
//!   with the facade's protected-resource metadata in `WWW-Authenticate`).
//! - The caller's Portal session (cookie, CSRF header, origin) never reaches
//!   an upstream.
//! - The governed route answers its own OAuth protected-resource metadata
//!   (the gateway's facade is the authorization server) and forwards no
//!   `/.well-known/*` upstream; a virtual server names the facade of each of
//!   its per-user OAuth members. The root-level form of that metadata
//!   (`/.well-known/oauth-protected-resource/v1/proxy/{mcp,vmcp}/{id}`)
//!   answers exactly what the route's own form answers.
//! - A call without a gateway credential is a 401 that points to the route's
//!   metadata, where the route has an authorization server.

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use serde_json::{Value, json};
use sqlx::PgPool;

use super::oauth_routes::{
    IDP, SRV, SRV_Y, T, World, mcp_jwt_of, proxy_list_token, proxy_world, send, store_access,
    upstream_authorizations,
};
use crate::common;
use brutor_gateway_core::routes;
use brutor_gateway_core::services::SharedState;

const VS: &str = "vs-wiring";

/// The MCP and vMCP routes as the gateway serves them, with the layer that
/// gives every 401 its challenge.
fn governed(state: &SharedState) -> Router {
    Router::new()
        .nest("/v1/proxy/mcp", routes::mcp::router())
        .nest("/v1/proxy/vmcp", routes::vmcp::router())
        .layer(axum::middleware::from_fn(
            brutor_gateway_core::middleware::bearer_challenge::bearer_challenges,
        ))
        .layer(brutor_gateway_core::middleware::run_end::RunEndLayer::new(
            state.mcp_sessions.clone(),
        ))
        .layer(brutor_gateway_core::middleware::tenant::TenantLayer::new(
            state.clone(),
        ))
        .with_state(state.clone())
}

fn facade(w: &World) -> String {
    format!(
        "{}/v1/proxy/oauth/{SRV}/{IDP}",
        w.state.config.public_url.trim_end_matches('/')
    )
}

fn get(uri: &str) -> Request<Body> {
    Request::get(uri)
        .header("x-tenant-id", T)
        .extension(axum::extract::ConnectInfo(std::net::SocketAddr::from((
            [127, 0, 0, 1],
            40000,
        ))))
        .body(Body::empty())
        .unwrap()
}

/// No token for a per-user OAuth server: the call is refused with the way to
/// authorize, and the upstream is never called (no fallback to no credential).
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_per_user_server_without_the_callers_token_is_refused_and_not_called(pool: PgPool) {
    let (w, _y, _app, key) = proxy_world(&pool).await;
    let app = governed(&w.state);
    let mut req = common::build_post_request(
        &format!("/v1/proxy/mcp/{SRV}"),
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}),
        None,
        Some(T),
    );
    req.headers_mut().insert("x-api-key", key.parse().unwrap());
    let (s, body, headers) = send(&app, req).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body["error"], "oauth_consent_required", "{body}");
    assert_eq!(body["mcp_server_id"], SRV, "{body}");
    assert_eq!(body["idp_id"], IDP, "{body}");
    assert_eq!(body["authorization_server"], facade(&w), "{body}");
    let challenge = headers[header::WWW_AUTHENTICATE].to_str().unwrap();
    assert!(
        challenge.contains(&format!(
            "resource_metadata=\"{}/.well-known/oauth-protected-resource\"",
            facade(&w)
        )),
        "{challenge}"
    );
    assert!(upstream_authorizations(&w.mcp).await.is_empty());
    let row = refusal_row(&pool, SRV).await;
    assert_eq!(row["http_status_code"], 401, "{row}");
    assert_eq!(row["success"], json!(false), "{row}");
    assert!(
        row["error_message"]
            .as_str()
            .is_some_and(|m| m.starts_with("oauth_consent_required")),
        "{row}"
    );
}

/// The audit row of the refused call to `srv`.
pub(crate) async fn refusal_row(pool: &PgPool, srv: &str) -> Value {
    for _ in 0..100 {
        let row: Option<Value> = sqlx::query_scalar(
            "SELECT row_to_json(p)::jsonb FROM proxy_logs p \
              WHERE server_id = $1 AND proxy_type = 'mcp' AND NOT success",
        )
        .bind(srv)
        .fetch_optional(pool)
        .await
        .unwrap();
        if let Some(row) = row {
            return row;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("no refusal row for {srv}");
}

/// A JWT for this server is served with its subject's stored token; once the
/// token is revoked the same JWT stands for nothing (401), never a call
/// without a credential.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_jwt_is_served_with_its_subjects_token_and_a_revoked_one_is_refused(pool: PgPool) {
    let (w, _y, app, _key) = proxy_world(&pool).await;
    store_access(&w.state, "idp-user-1", SRV, "the-users-access").await;
    let jwt = mcp_jwt_of(&w.state, T, "idp-user-1", SRV, IDP).await;
    let (s, body) = proxy_list_token(&app, SRV, &jwt).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert_eq!(
        upstream_authorizations(&w.mcp).await,
        vec![Some("Bearer the-users-access".to_string())]
    );
    sqlx::query("UPDATE oauth_tokens SET revoked = true WHERE mcp_server_id = $1")
        .bind(SRV)
        .execute(&pool)
        .await
        .unwrap();
    w.mcp.reset().await;
    let (s, body) = proxy_list_token(&app, SRV, &jwt).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "{body}");
    assert!(
        body.to_string().contains("credential was revoked"),
        "{body}"
    );
    assert!(w.mcp.received_requests().await.unwrap().is_empty());
}

/// The caller's Portal session and browser context stay in the gateway.
#[sqlx::test(migrations = "./tests/migrations")]
async fn the_portal_session_never_reaches_the_upstream(pool: PgPool) {
    let (w, y, app, key) = proxy_world(&pool).await;
    let _ = w;
    let mut req = common::build_post_request(
        &format!("/v1/proxy/mcp/{SRV_Y}"),
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}),
        None,
        Some(T),
    );
    let h = req.headers_mut();
    h.insert("x-api-key", key.parse().unwrap());
    h.insert("cookie", "brutor_session=secret-session".parse().unwrap());
    h.insert("x-csrf-token", "csrf-secret".parse().unwrap());
    h.insert("origin", "https://portal.example".parse().unwrap());
    let (s, body, _) = send(&app, req).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    let received = y.received_requests().await.unwrap();
    assert!(!received.is_empty());
    for r in received {
        for name in [
            "cookie",
            "x-csrf-token",
            "origin",
            "x-api-key",
            "authorization",
        ] {
            assert!(r.headers.get(name).is_none(), "{name} reached the upstream");
        }
    }
}

/// The governed route of a per-user OAuth server answers its protected
/// resource metadata itself: the resource is the governed route and the
/// authorization server the gateway's facade. No `/.well-known/*` of a
/// governed route is forwarded upstream.
#[sqlx::test(migrations = "./tests/migrations")]
async fn the_governed_route_answers_its_protected_resource_metadata(pool: PgPool) {
    let (w, y, _app, _key) = proxy_world(&pool).await;
    let app = governed(&w.state);
    let base = w.state.config.public_url.trim_end_matches('/').to_string();

    let (s, doc, _) = send(
        &app,
        get(&format!(
            "/v1/proxy/mcp/{SRV}/.well-known/oauth-protected-resource"
        )),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{doc}");
    assert_eq!(
        doc["resource"],
        format!("{base}/v1/proxy/mcp/{SRV}"),
        "{doc}"
    );
    assert_eq!(doc["authorization_servers"], json!([facade(&w)]), "{doc}");
    assert_eq!(doc["bearer_methods_supported"], json!(["header"]), "{doc}");

    for (srv, name) in [
        (SRV, "oauth-authorization-server"),
        (SRV, "openid-configuration"),
        (SRV_Y, "oauth-protected-resource"),
        (SRV_Y, "oauth-authorization-server"),
    ] {
        let (s, body, _) = send(
            &app,
            get(&format!("/v1/proxy/mcp/{srv}/.well-known/{name}")),
        )
        .await;
        assert_eq!(s, StatusCode::NOT_FOUND, "{srv} {name}: {body}");
    }
    assert!(w.mcp.received_requests().await.unwrap().is_empty());
    assert!(y.received_requests().await.unwrap().is_empty());
}

/// A virtual server's metadata names the facade of each of its per-user
/// OAuth members, and the virtual server as the resource.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_virtual_servers_metadata_names_each_per_user_members_facade(pool: PgPool) {
    let (w, _y, _app, _key) = proxy_world(&pool).await;
    seed_virtual_server(&pool).await;
    let app = governed(&w.state);
    let base = w.state.config.public_url.trim_end_matches('/').to_string();
    let (s, doc, _) = send(
        &app,
        get(&format!(
            "/v1/proxy/vmcp/{VS}/.well-known/oauth-protected-resource"
        )),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{doc}");
    assert_eq!(
        doc["resource"],
        format!("{base}/v1/proxy/vmcp/{VS}"),
        "{doc}"
    );
    assert_eq!(doc["authorization_servers"], json!([facade(&w)]), "{doc}");

    let (s, body, _) = send(
        &app,
        get("/v1/proxy/vmcp/vs-unknown/.well-known/oauth-protected-resource"),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND, "{body}");
}

/// [`VS`]: a virtual server with a per-user OAuth member ([`SRV`]) and one
/// without ([`SRV_Y`]).
async fn seed_virtual_server(pool: &PgPool) {
    let caps: Value = json!({
        "tools": [
            {"server_id": SRV, "capability_name": "a", "exposed_name": "a"},
            {"server_id": SRV_Y, "capability_name": "b", "exposed_name": "b"},
        ],
        "resources": [
            {"server_id": SRV, "capability_name": "file:///r", "exposed_name": "file:///r"},
        ],
        "prompts": [],
        "mappings": {
            "tools": {"a": {"server_id": SRV, "capability_name": "a"},
                      "b": {"server_id": SRV_Y, "capability_name": "b"}},
            "resources": {"file:///r": {"server_id": SRV, "capability_name": "file:///r"}},
            "prompts": {},
        },
    });
    sqlx::query(
        "INSERT INTO virtual_servers (id, tenant_id, name, capabilities, owner, enabled) \
         VALUES ($1, $2, $1, $3, 'tenant', true)",
    )
    .bind(VS)
    .bind(T)
    .bind(sqlx::types::Json(caps))
    .execute(pool)
    .await
    .unwrap();
}

/// The gateway as it is assembled: every route and every layer.
fn assembled(state: &SharedState) -> Router {
    brutor_gateway_core::app::router(state.clone()).expect("router")
}

/// The root-level form of a governed route's protected-resource metadata
/// (the well-known name between the host and the route's path) answers
/// exactly what the per-route form answers: the same status and the same
/// document, for a route with metadata, a route without, and an unknown one;
/// and both require the tenant alike.
#[sqlx::test(migrations = "./tests/migrations")]
async fn the_root_level_metadata_answers_what_the_per_route_form_answers(pool: PgPool) {
    let (w, y, _app, _key) = proxy_world(&pool).await;
    seed_virtual_server(&pool).await;
    let app = assembled(&w.state);
    let mut served = 0;
    for (kind, id) in [
        ("mcp", SRV),
        ("mcp", SRV_Y),
        ("mcp", "srv-unknown"),
        ("vmcp", VS),
        ("vmcp", "vs-unknown"),
    ] {
        let per_route = send(
            &app,
            get(&format!(
                "/v1/proxy/{kind}/{id}/.well-known/oauth-protected-resource"
            )),
        )
        .await;
        let root = send(
            &app,
            get(&format!(
                "/.well-known/oauth-protected-resource/v1/proxy/{kind}/{id}"
            )),
        )
        .await;
        assert_eq!(
            root.0, per_route.0,
            "{kind} {id}: {} vs {}",
            root.1, per_route.1
        );
        assert_eq!(root.1, per_route.1, "{kind} {id}");
        if root.0 == StatusCode::OK {
            served += 1;
        }

        // Without a tenant, both forms answer alike (the server id's tenant).
        let untenanted = |uri: String| Request::get(uri).body(Body::empty()).unwrap();
        let a = send(
            &app,
            untenanted(format!(
                "/v1/proxy/{kind}/{id}/.well-known/oauth-protected-resource"
            )),
        )
        .await;
        let b = send(
            &app,
            untenanted(format!(
                "/.well-known/oauth-protected-resource/v1/proxy/{kind}/{id}"
            )),
        )
        .await;
        assert_eq!(a.0, b.0, "{kind} {id} without a tenant");
    }
    assert_eq!(served, 2, "the MCP and the vMCP route of a per-user server");
    assert!(w.mcp.received_requests().await.unwrap().is_empty());
    assert!(y.received_requests().await.unwrap().is_empty());

    // Only the governed routes have a root-level form.
    for uri in [
        "/.well-known/oauth-protected-resource",
        "/.well-known/oauth-protected-resource/v1/proxy/llm/chat/completions",
        &format!("/.well-known/oauth-protected-resource/v1/proxy/mcp/{SRV}/extra"),
    ] {
        let (s, body, _) = send(&app, get(uri)).await;
        assert_eq!(s, StatusCode::NOT_FOUND, "{uri}: {body}");
    }
}

fn tools_list(uri: &str, credential: Option<(&'static str, &str)>) -> Request<Body> {
    let mut req = common::build_post_request(
        uri,
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}),
        None,
        Some(T),
    );
    if let Some((name, value)) = credential {
        req.headers_mut().insert(name, value.parse().unwrap());
    }
    req
}

/// The `resource_metadata` of a challenge, if it names one.
fn resource_metadata(challenge: &str) -> Option<String> {
    let rest = challenge.split_once("resource_metadata=\"")?.1;
    rest.split_once('"').map(|(url, _)| url.to_string())
}

/// A call with no gateway credential is a 401 (never the access rule's 403),
/// whose challenge names no error (RFC 6750 §3.1) and, where the route has an
/// authorization server, points to the route's own protected-resource
/// metadata, which answers. A refused credential's 401 points there too. A
/// route without an authorization server, or an unknown one, names none.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_call_without_a_gateway_credential_is_pointed_to_the_routes_metadata(pool: PgPool) {
    let (w, y, _app, _key) = proxy_world(&pool).await;
    seed_virtual_server(&pool).await;
    let app = assembled(&w.state);
    let base = w.state.config.public_url.trim_end_matches('/').to_string();

    for (kind, id, metadata) in [
        ("mcp", SRV, true),
        ("vmcp", VS, true),
        ("mcp", SRV_Y, false),
        ("mcp", "srv-unknown", false),
        ("vmcp", "vs-unknown", false),
    ] {
        for credential in [None, Some(("x-api-key", "sk_brutor_api_not-a-key"))] {
            let (s, body, headers) = send(
                &app,
                tools_list(&format!("/v1/proxy/{kind}/{id}"), credential),
            )
            .await;
            assert_eq!(
                s,
                StatusCode::UNAUTHORIZED,
                "{kind} {id} {credential:?}: {body}"
            );
            let challenge = headers[header::WWW_AUTHENTICATE].to_str().unwrap();
            assert!(challenge.starts_with("Bearer "), "{challenge}");
            assert_eq!(
                challenge.contains("error="),
                credential.is_some(),
                "{kind} {id} {credential:?}: {challenge}"
            );
            let url = resource_metadata(challenge);
            if !metadata {
                assert_eq!(url, None, "{kind} {id}: {challenge}");
                continue;
            }
            let expected =
                format!("{base}/.well-known/oauth-protected-resource/v1/proxy/{kind}/{id}");
            assert_eq!(url.as_deref(), Some(expected.as_str()), "{challenge}");
            let (s, doc, _) = send(&app, get(&expected[base.len()..])).await;
            assert_eq!(s, StatusCode::OK, "{doc}");
            assert_eq!(
                doc["resource"],
                format!("{base}/v1/proxy/{kind}/{id}"),
                "{doc}"
            );
        }
    }
    assert!(w.mcp.received_requests().await.unwrap().is_empty());
    assert!(y.received_requests().await.unwrap().is_empty());
}

// ── The tenant from the server id: the two public answers only ──────────────

/// A request with no `X-Tenant-ID` and no credential: what a standard MCP
/// client sends before it has authorized.
fn bare(method: &str, uri: &str, body: Option<Value>) -> Request<Body> {
    let mut b = Request::builder().method(method).uri(uri);
    if body.is_some() {
        b = b.header("content-type", "application/json");
    }
    b.extension(axum::extract::ConnectInfo(std::net::SocketAddr::from((
        [127, 0, 0, 1],
        40001,
    ))))
    .body(Body::from(body.map(|v| v.to_string()).unwrap_or_default()))
    .unwrap()
}

fn bare_call(kind: &str, id: &str) -> Request<Body> {
    bare(
        "POST",
        &format!("/v1/proxy/{kind}/{id}"),
        Some(json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})),
    )
}

fn metadata_uris(kind: &str, id: &str) -> [String; 2] {
    [
        format!("/v1/proxy/{kind}/{id}/.well-known/oauth-protected-resource"),
        format!("/.well-known/oauth-protected-resource/v1/proxy/{kind}/{id}"),
    ]
}

/// Without `X-Tenant-ID`, a governed route's metadata (both forms) is found
/// from the server id: the same document as with the tenant named.
#[sqlx::test(migrations = "./tests/migrations")]
async fn without_a_tenant_the_metadata_is_found_from_the_server_id(pool: PgPool) {
    let (w, y, _app, _key) = proxy_world(&pool).await;
    seed_virtual_server(&pool).await;
    let app = assembled(&w.state);
    let base = w.state.config.public_url.trim_end_matches('/').to_string();
    for (kind, id) in [("mcp", SRV), ("vmcp", VS)] {
        for uri in metadata_uris(kind, id) {
            let (s, doc, _) = send(&app, bare("GET", &uri, None)).await;
            assert_eq!(s, StatusCode::OK, "{uri}: {doc}");
            assert_eq!(doc["resource"], format!("{base}/v1/proxy/{kind}/{id}"));
            let (_, named, _) = send(&app, get(&uri)).await;
            assert_eq!(
                doc, named,
                "{uri}: the same document as with the tenant named"
            );
        }
    }
    assert!(w.mcp.received_requests().await.unwrap().is_empty());
    assert!(y.received_requests().await.unwrap().is_empty());
}

/// A call with no credential and no tenant is the 401 a call without a
/// credential gets, pointed to the metadata when the server id's tenant has
/// it; never served, never sent upstream.
#[sqlx::test(migrations = "./tests/migrations")]
async fn without_a_tenant_or_credential_a_call_is_pointed_to_the_metadata(pool: PgPool) {
    let (w, y, _app, _key) = proxy_world(&pool).await;
    seed_virtual_server(&pool).await;
    let app = assembled(&w.state);
    let base = w.state.config.public_url.trim_end_matches('/').to_string();
    for (kind, id, metadata) in [
        ("mcp", SRV, true),
        ("vmcp", VS, true),
        ("mcp", SRV_Y, false),
    ] {
        let (s, body, headers) = send(&app, bare_call(kind, id)).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "{kind} {id}: {body}");
        let challenge = headers[header::WWW_AUTHENTICATE].to_str().unwrap();
        assert!(
            !challenge.contains("error="),
            "no credential, no error: {challenge}"
        );
        let expected = metadata
            .then(|| format!("{base}/.well-known/oauth-protected-resource/v1/proxy/{kind}/{id}"));
        assert_eq!(resource_metadata(challenge), expected, "{kind} {id}");
        // The same answer as the call with its tenant named.
        let (s2, named, _) = send(&app, tools_list(&format!("/v1/proxy/{kind}/{id}"), None)).await;
        assert_eq!((s, &body), (s2, &named), "{kind} {id}");
    }
    assert!(w.mcp.received_requests().await.unwrap().is_empty());
    assert!(y.received_requests().await.unwrap().is_empty());
}

/// The server id's tenant is never an authorization input: a call that
/// carries any credential (a key, a bearer that names no tenant, a session
/// header, a cookie) but names no tenant is refused as the tenant layer
/// refuses a request without one, with no pointer to metadata, and nothing is
/// sent upstream. A suspended tenant's or a disabled server's id is answered
/// as an unknown one.
#[sqlx::test(migrations = "./tests/migrations")]
async fn the_server_ids_tenant_never_authorizes_a_call(pool: PgPool) {
    let (w, y, _app, _key) = proxy_world(&pool).await;
    seed_virtual_server(&pool).await;
    let app = assembled(&w.state);
    for (kind, id) in [("mcp", SRV), ("vmcp", VS)] {
        for (name, value) in [
            ("x-api-key", "sk_brutor_api_not-a-key"),
            ("authorization", "Bearer not-a-token"),
            ("x-gateway-authorization", "Bearer not-a-session"),
            ("cookie", "brutor_portal_session=x"),
        ] {
            let mut req = bare_call(kind, id);
            req.headers_mut().insert(name, value.parse().unwrap());
            let (s, body, headers) = send(&app, req).await;
            assert_ne!(s, StatusCode::OK, "{kind} {name}: {body}");
            if s == StatusCode::UNAUTHORIZED {
                let challenge = headers[header::WWW_AUTHENTICATE].to_str().unwrap();
                assert_eq!(
                    resource_metadata(challenge),
                    None,
                    "{kind} {name}: {challenge}"
                );
            }
        }
    }
    assert!(w.mcp.received_requests().await.unwrap().is_empty());
    assert!(y.received_requests().await.unwrap().is_empty());

    let unknown_call = send(&app, bare_call("mcp", "srv-unknown")).await;
    let unknown_doc = send(
        &app,
        bare("GET", &metadata_uris("mcp", "srv-unknown")[1], None),
    )
    .await;
    let same = |label: &str,
                call: (StatusCode, Value, axum::http::HeaderMap),
                doc: (StatusCode, Value, axum::http::HeaderMap)| {
        assert_eq!(
            (call.0, &call.1),
            (unknown_call.0, &unknown_call.1),
            "{label} call"
        );
        assert_eq!(
            call.2.get(header::WWW_AUTHENTICATE),
            unknown_call.2.get(header::WWW_AUTHENTICATE),
            "{label} challenge"
        );
        assert_eq!(
            (doc.0, &doc.1),
            (unknown_doc.0, &unknown_doc.1),
            "{label} metadata"
        );
    };
    sqlx::query("UPDATE mcp_servers SET enabled = false WHERE id = $1")
        .bind(SRV)
        .execute(&pool)
        .await
        .unwrap();
    same(
        "disabled",
        send(&app, bare_call("mcp", SRV)).await,
        send(&app, bare("GET", &metadata_uris("mcp", SRV)[1], None)).await,
    );
    sqlx::query("UPDATE mcp_servers SET enabled = true WHERE id = $1")
        .bind(SRV)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE tenants SET suspended = true WHERE id = $1")
        .bind(T)
        .execute(&pool)
        .await
        .unwrap();
    same(
        "suspended",
        send(&app, bare_call("mcp", SRV)).await,
        send(&app, bare("GET", &metadata_uris("mcp", SRV)[1], None)).await,
    );
}

/// Ids no server could have: too long, a NUL, a line break, a DEL.
fn malformed_ids() -> Vec<String> {
    vec![
        "s".repeat(300),
        "srv%00x".into(),
        "srv%0Ax".into(),
        "srv%7Fx".into(),
    ]
}

/// An unknown server id and a malformed one get exactly the same answer on
/// every public surface, without a tenant and with one: the same status, the
/// same body and the same challenge.
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_unknown_server_id_is_answered_exactly_as_a_malformed_one(pool: PgPool) {
    let (w, _y, _app, _key) = proxy_world(&pool).await;
    seed_virtual_server(&pool).await;
    let app = assembled(&w.state);
    for kind in ["mcp", "vmcp"] {
        let unknown = format!("{kind}-does-not-exist");
        for named in [false, true] {
            let answer = |id: &str| {
                let mut reqs = vec![bare_call(kind, id)];
                reqs.extend(metadata_uris(kind, id).iter().map(|u| bare("GET", u, None)));
                if named {
                    for r in &mut reqs {
                        r.headers_mut().insert("x-tenant-id", T.parse().unwrap());
                    }
                }
                reqs
            };
            let mut expected = Vec::new();
            for req in answer(&unknown) {
                let (s, body, headers) = send(&app, req).await;
                assert_ne!(s, StatusCode::OK, "{kind} unknown: {body}");
                expected.push((s, body, headers.get(header::WWW_AUTHENTICATE).cloned()));
            }
            for bad in malformed_ids() {
                for (i, req) in answer(&bad).into_iter().enumerate() {
                    let (s, body, headers) = send(&app, req).await;
                    let got = (s, body, headers.get(header::WWW_AUTHENTICATE).cloned());
                    assert_eq!(got, expected[i], "{kind} {bad:?} named={named} surface {i}");
                }
            }
        }
    }
}

/// And in comparable time: a malformed id is looked up as an unknown one is
/// (one round trip), never refused early, so its answer comes no faster.
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_unknown_server_id_is_answered_in_the_time_of_a_malformed_one(pool: PgPool) {
    let (w, _y, _app, _key) = proxy_world(&pool).await;
    let app = assembled(&w.state);
    async fn median(app: &Router, uri: &str, call: bool) -> std::time::Duration {
        let mut times = Vec::new();
        for _ in 0..41 {
            let req = if call {
                bare_call("mcp", uri)
            } else {
                bare("GET", &metadata_uris("mcp", uri)[1], None)
            };
            let t = std::time::Instant::now();
            let _ = send(app, req).await;
            times.push(t.elapsed());
        }
        times.sort();
        times[times.len() / 2]
    }
    for call in [false, true] {
        // Warm both paths first.
        median(&app, "srv-warm", call).await;
        let unknown = median(&app, "srv-does-not-exist", call).await;
        let malformed = median(&app, "srv%00x", call).await;
        let (lo, hi) = if unknown < malformed {
            (unknown, malformed)
        } else {
            (malformed, unknown)
        };
        assert!(
            hi <= lo * 3 + std::time::Duration::from_millis(2),
            "call={call}: unknown {unknown:?}, malformed {malformed:?}"
        );
    }
}
