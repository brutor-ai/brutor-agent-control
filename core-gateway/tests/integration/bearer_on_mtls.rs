// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! A bearer token presented on an mTLS connection, over real TLS, through
//! `authenticate_request`: the certificate alone authenticates its agent
//! (`x509_svid`, `workload_pop`); a JWT-SVID naming the certificate's agent
//! reaches `workload_pop` (possession of the certificate's key was proven in
//! the handshake); one naming another agent is refused
//! (`token_subject_not_certificate`); and a certificate that does not verify
//! for the request's tenant refuses the request even with a good bearer.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use bytes::Bytes;
use http_body_util::{BodyExt, Empty};
use hyper::Request;
use hyper_util::rt::TokioIo;
use sqlx::PgPool;
use tokio_util::sync::CancellationToken;

use brutor_gateway_core::mtls::listener::TlsListener;
use brutor_gateway_core::mtls::server_config::ListenerTls;
use brutor_gateway_core::mtls::{CertificateTrust, HandshakeLimits};
use brutor_gateway_core::routes::request::Caller;
use brutor_gateway_core::services::SharedState;
use brutor_gateway_core::services::auth;
use brutor_gateway_core::services::dpop::PopServices;

use super::mtls_listener::identity;
use super::mtls_listener::mtls_pki::{self, Ca, P256, TempDir, TestTrust};
use super::workload_identity::{mint_token, mock_jwks, seed_agent_with_idp, seed_idp};
use crate::common;

const T: &str = "t-bearer-mtls";
const OTHER: &str = "t-bearer-mtls-other";
const RG: &str = "rg-bearer-mtls";
const TD: &str = "bearer.example";
const ID: &str = "spiffe://bearer.example/ns/pay/sa/agent";
const ID_2: &str = "spiffe://bearer.example/ns/pay/sa/other";
const IDP: &str = "idp-bearer-mtls";
const ISSUER: &str = "https://oidc.bearer.example";

/// What authentication made of the request, as `status|auth_type|level`.
async fn who(State(state): State<SharedState>, caller: Caller, headers: HeaderMap) -> Response {
    let tenant = headers
        .get("x-tenant-id")
        .and_then(|v| v.to_str().ok())
        .unwrap_or(T)
        .to_string();
    match auth::authenticate_request(
        &headers,
        &tenant,
        &state.db,
        &state.credential_verifiers,
        &caller,
        true,
    )
    .await
    {
        Ok(ctx) => (
            StatusCode::OK,
            format!(
                "{}|{}",
                ctx.auth_type,
                ctx.credential_assurance.map_or("none", |a| a.as_str())
            ),
        )
            .into_response(),
        Err(e) => (e.status_code(), e.to_string()).into_response(),
    }
}

/// [`who`] as the governed MCP routes authenticate
/// (`auth::authenticate_mcp_request`).
async fn who_mcp(State(state): State<SharedState>, caller: Caller, headers: HeaderMap) -> Response {
    let tenant = headers
        .get("x-tenant-id")
        .and_then(|v| v.to_str().ok())
        .unwrap_or(T)
        .to_string();
    let route = auth::McpRoute {
        binding: brutor_gateway_core::services::mcp_access_token::RouteBinding {
            kind: brutor_gateway_core::services::mcp_access_token::RouteKind::Mcp,
            id: "ms-bearer-mtls",
            delegated_by: None,
        },
        keys: state.oauth_token_manager.mcp_token_keys(),
        public_url: &state.config.public_url,
    };
    match auth::authenticate_mcp_request(
        &headers,
        &tenant,
        &state.db,
        &state.credential_verifiers,
        &caller,
        &route,
    )
    .await
    {
        Ok(ctx) => (StatusCode::OK, ctx.auth_type.to_string()).into_response(),
        Err(e) => (e.status_code(), e.to_string()).into_response(),
    }
}

/// A token of the OAuth facade's shape: its header names an MCP access
/// token; nothing of it verifies (the refusal beside a certificate is made
/// before any token is judged).
pub(crate) fn facade_shaped_token() -> String {
    use base64::Engine as _;
    let header = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
        serde_json::json!({
            "alg": "ES256",
            "typ": brutor_gateway_core::services::mcp_access_token::ACCESS_TYP,
            "kid": "k1",
        })
        .to_string(),
    );
    format!("{header}.e30.c2ln")
}

struct World {
    addr: SocketAddr,
    server_ca: Ca,
    root: Ca,
    shutdown: CancellationToken,
    _dir: TempDir,
    _jwks: wiremock::MockServer,
}

async fn world(pool: &PgPool) -> World {
    common::seed_tenant(pool, T).await;
    common::seed_tenant(pool, OTHER).await;
    common::seed_resource_group(pool, RG, T).await;
    let jwks = mock_jwks("k-bearer").await;
    seed_idp(pool, IDP, T, ISSUER, &format!("{}/jwks", jwks.uri())).await;
    sqlx::query(
        "UPDATE idp_servers SET workload_kind = 'spiffe', spiffe_trust_domain = $2 WHERE id = $1",
    )
    .bind(IDP)
    .bind(TD)
    .execute(pool)
    .await
    .unwrap();
    for (agent, id) in [("agent-bearer", ID), ("agent-bearer-2", ID_2)] {
        seed_agent_with_idp(pool, agent, T, IDP, id).await;
        sqlx::query(
            "INSERT INTO resource_group_agent_members (tenant_id, agent_id, group_id, joined_at) \
             VALUES ($1, $2, $3, clock_timestamp())",
        )
        .bind(T)
        .bind(agent)
        .bind(RG)
        .execute(pool)
        .await
        .unwrap();
    }

    let root = Ca::root("bearer.example root", P256, 30);
    let trust = TestTrust::new();
    trust.trust(T, TD, IDP, vec![root.authority()]);
    let trust_dyn = trust.clone() as Arc<dyn CertificateTrust>;
    let mut state = common::new_state(pool.clone());
    state.pop = Arc::new(PopServices::new(&state.config.public_url).with_trust(trust_dyn.clone()));
    let state: SharedState = Arc::new(state);

    let server_ca = Ca::root("gateway server CA", P256, 30);
    let leaf = mtls_pki::server(&server_ca, &["localhost", "127.0.0.1"]);
    let dir = TempDir::new();
    let (cert, key) = mtls_pki::server_files(&dir, "server", &leaf, &[]);
    let limits = HandshakeLimits::DEFAULT;
    let tls = Arc::new(ListenerTls::mtls(cert, key, trust_dyn, limits).expect("TLS"));
    let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = tcp.local_addr().unwrap();
    let shutdown = CancellationToken::new();
    let app = Router::new()
        .route("/v1/who", get(who))
        .route("/v1/who-mcp", get(who_mcp))
        .with_state(state);
    tokio::spawn(TlsListener::new(tcp, tls, limits).serve(app, shutdown.clone()));
    World {
        addr,
        server_ca,
        root,
        shutdown,
        _dir: dir,
        _jwks: jwks,
    }
}

async fn ask(
    w: &World,
    leaf: &mtls_pki::Leaf,
    bearer: Option<&str>,
    tenant: &str,
) -> (StatusCode, String) {
    ask_at(w, "/v1/who", leaf, bearer, tenant).await
}

async fn ask_at(
    w: &World,
    path: &str,
    leaf: &mtls_pki::Leaf,
    bearer: Option<&str>,
    tenant: &str,
) -> (StatusCode, String) {
    let config = mtls_pki::client_config(&w.server_ca, Some(identity(leaf, &[])), &[b"http/1.1"]);
    let stream = mtls_pki::connect(w.addr, config).await.expect("connects");
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .unwrap();
    tokio::spawn(connection);
    let mut request = Request::get(path)
        .header("host", "localhost")
        .header("x-tenant-id", tenant);
    if let Some(token) = bearer {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    let response = sender
        .send_request(request.body(Empty::<Bytes>::new()).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&body).to_string())
}

fn svid_token(sub: &str) -> String {
    let exp = common::db_now().unix_seconds() + 600;
    mint_token(ISSUER, sub, "k-bearer", usize::try_from(exp).unwrap())
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_bearer_on_mtls_is_held_to_the_certificate(pool: PgPool) {
    let w = world(&pool).await;
    let leaf = mtls_pki::svid(&w.root, ID);

    // The certificate alone.
    let (status, body) = ask(&w, &leaf, None, T).await;
    assert_eq!(
        (status, body.as_str()),
        (StatusCode::OK, "x509_svid|workload_pop")
    );

    // A token of the certificate's own agent: proven possession.
    let (status, body) = ask(&w, &leaf, Some(&svid_token(ID)), T).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.ends_with("|workload_pop"), "{body}");

    // A token of another agent on this certificate.
    let (status, body) = ask(&w, &leaf, Some(&svid_token(ID_2)), T).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert!(body.contains("token_subject_not_certificate"), "{body}");

    // The certificate does not verify for the other tenant (no provider
    // there for its trust domain): refused, even with a good token.
    let (status, body) = ask(&w, &leaf, Some(&svid_token(ID)), OTHER).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert!(body.contains("certificate_trust_domain_unknown"), "{body}");

    w.shutdown.cancel();
}

/// An MCP access token of the OAuth facade on a connection that presents a
/// client certificate: two credentials, refused outright (400
/// `mcp_token_not_alone`), before either is judged. The certificate alone is
/// still the agent's credential on the MCP route.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_facade_token_on_mtls_is_refused(pool: PgPool) {
    let w = world(&pool).await;
    let leaf = mtls_pki::svid(&w.root, ID);
    let (status, body) = ask_at(&w, "/v1/who-mcp", &leaf, None, T).await;
    assert_eq!((status, body.as_str()), (StatusCode::OK, "x509_svid"));
    let (status, body) = ask_at(&w, "/v1/who-mcp", &leaf, Some(&facade_shaped_token()), T).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body.starts_with("mcp_token_not_alone: ") && body.contains("a client certificate"),
        "{body}"
    );
    // A certificate that would not verify is presented all the same.
    let (status, body) = ask_at(
        &w,
        "/v1/who-mcp",
        &leaf,
        Some(&facade_shaped_token()),
        OTHER,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(body.starts_with("mcp_token_not_alone: "), "{body}");
    w.shutdown.cancel();
}
