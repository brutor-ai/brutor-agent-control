// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! A client certificate through a virtual MCP server, over real TLS and a
//! real loopback, on a real Postgres and Redis: a bearer token on an mTLS
//! connection, and a certificate alone.
//!
//! The loopback carries no certificate. The virtual route verifies the
//! certificate (and the bearer's agent against it) and proves it to each
//! member with a carried possession of the method `mtls`
//! (`services::carried_possession`): single use, 30 s, bound to the member,
//! the virtual server, the method, the leaf's `x5t#S256`, the presented
//! bearer (or none), the certificate's agent and identity, under the
//! tenant's key. An agent bound to `pop` or `mtls` is served through the
//! virtual server; a record is refused for any other member, virtual
//! server, method, bearer, agent, tenant or certificate, expired, replayed,
//! beside a certificate of the request's own, of the other method, while
//! the replay cache cannot answer, or once the certificate is denied or
//! its trust domain distrusted. A direct call is judged as before.

use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::Request;
use hyper_util::rt::TokioIo;
use reqwest::StatusCode;
use serde_json::Value;
use sqlx::PgPool;
use tokio_util::sync::CancellationToken;

use brutor_gateway_core::mtls::listener::TlsListener;
use brutor_gateway_core::mtls::server_config::ListenerTls;
use brutor_gateway_core::mtls::svid::SvidIdentity;
use brutor_gateway_core::mtls::{CertificateSource, CertificateTrust, HandshakeLimits};
use brutor_gateway_core::services::carried_possession::{self, CertificateDelegation};

use super::mtls_listener::identity;
use super::mtls_listener::mtls_pki::{self, Ca, Leaf, P256, State, TempDir, TestTrust};
use super::vmcp_dpop::{
    A, AGENT as DPOP_AGENT, B, RG, T, T2, VS, VS2, World, call, mcp_path, member_call, membership,
    token_of, upstream_calls, vmcp_path, world_with,
};
use super::workload_identity::{mint_token, mock_jwks, seed_agent_with_idp, seed_idp};
use crate::common;

const TD: &str = "vmt.example";
const ID: &str = "spiffe://vmt.example/ns/pay/sa/agent";
const ID_B: &str = "spiffe://vmt.example/ns/pay/sa/other";
const IDP: &str = "idp-vmt";
const ISSUER: &str = "https://oidc.vmt.example";
const JWKS_KID: &str = "k-vmt";
/// The agent of [`ID`]; its binding is the world's.
const AGENT: &str = "agent-vmt";
/// The agent of [`ID_B`], bound to `pop`.
const AGENT_B: &str = "agent-vmt-b";
const H: &str = carried_possession::HEADER;

struct M {
    w: World,
    addr: std::net::SocketAddr,
    server_ca: Ca,
    trust: Arc<TestTrust>,
    /// [`ID`]'s certificate and [`ID_B`]'s.
    leaf: Leaf,
    leaf_b: Leaf,
    shutdown: CancellationToken,
    _dir: TempDir,
    _jwks: wiremock::MockServer,
}

impl Drop for M {
    fn drop(&mut self) {
        self.shutdown.cancel();
    }
}

/// The DPoP world ([`world_with`]) with [`T`]'s `spiffe` provider for
/// [`TD`], [`AGENT`] (bound `binding`) and [`AGENT_B`] (bound `pop`), both
/// members of [`RG`], and the gateway also served on an mTLS listener.
async fn mworld(pool: &PgPool, binding: &str) -> M {
    let root = Ca::root("vmt.example root", P256, 30);
    let trust = TestTrust::new();
    trust.trust(T, TD, IDP, vec![root.authority()]);
    let trust_dyn = trust.clone() as Arc<dyn CertificateTrust>;
    let w = world_with(pool, Some(trust_dyn.clone())).await;
    let jwks = mock_jwks(JWKS_KID).await;
    seed_idp(pool, IDP, T, ISSUER, &format!("{}/jwks", jwks.uri())).await;
    sqlx::query(
        "UPDATE idp_servers SET workload_kind = 'spiffe', spiffe_trust_domain = $2 WHERE id = $1",
    )
    .bind(IDP)
    .bind(TD)
    .execute(pool)
    .await
    .unwrap();
    for (agent, id, bound) in [(AGENT, ID, binding), (AGENT_B, ID_B, "pop")] {
        seed_agent_with_idp(pool, agent, T, IDP, id).await;
        sqlx::query(
            "UPDATE agent_identities SET default_deny = false, credential_binding = $2 \
             WHERE id = $1",
        )
        .bind(agent)
        .bind(bound)
        .execute(pool)
        .await
        .unwrap();
        membership(pool, T, agent, RG).await;
    }

    let server_ca = Ca::root("gateway server CA", P256, 30);
    let server_leaf = mtls_pki::server(&server_ca, &["localhost", "127.0.0.1"]);
    let dir = TempDir::new();
    let (cert, key) = mtls_pki::server_files(&dir, "server", &server_leaf, &[]);
    let limits = HandshakeLimits::DEFAULT;
    let tls = Arc::new(ListenerTls::mtls(cert, key, trust_dyn, limits).expect("TLS"));
    let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = tcp.local_addr().unwrap();
    let shutdown = CancellationToken::new();
    tokio::spawn(TlsListener::new(tcp, tls, limits).serve(w.app.clone(), shutdown.clone()));
    M {
        w,
        addr,
        server_ca,
        trust,
        leaf: mtls_pki::svid(&root, ID),
        leaf_b: mtls_pki::svid(&root, ID_B),
        shutdown,
        _dir: dir,
        _jwks: jwks,
    }
}

/// A JWT-SVID of `spiffe_id`, as the agent's own workload token.
fn workload_token(spiffe_id: &str) -> String {
    workload_token_expiring(spiffe_id, 600)
}

/// [`workload_token`], expiring `secs` from now: tokens of one agent with
/// another `secs` are other tokens, however close together they are minted.
fn workload_token_expiring(spiffe_id: &str, secs: i64) -> String {
    let exp = usize::try_from(common::db_now().unix_seconds() + secs).unwrap();
    mint_token(ISSUER, spiffe_id, JWKS_KID, exp)
}

/// `POST path` of [`T`] over mTLS with `leaf`'s certificate, `Bearer token`
/// when given, and `extra` headers.
async fn ask(
    m: &M,
    leaf: &Leaf,
    path: &str,
    token: Option<&str>,
    extra: &[(&str, &str)],
    body: &Value,
) -> (StatusCode, String) {
    let config = mtls_pki::client_config(&m.server_ca, Some(identity(leaf, &[])), &[b"http/1.1"]);
    let stream = mtls_pki::connect(m.addr, config).await.expect("connects");
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .unwrap();
    tokio::spawn(connection);
    let mut request = Request::post(path)
        .header("host", "localhost")
        .header("x-tenant-id", T)
        .header("content-type", "application/json")
        .header("accept", "application/json");
    if let Some(token) = token {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    for (k, v) in extra {
        request = request.header(*k, *v);
    }
    let request = request
        .body(Full::new(Bytes::from(serde_json::to_vec(body).unwrap())))
        .unwrap();
    let response = sender.send_request(request).await.unwrap();
    let status = StatusCode::from_u16(response.status().as_u16()).unwrap();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&body).to_string())
}

/// `POST path` of `tenant` on the plain listener (no certificate), with
/// `authorization` as the whole header when given, and `extra` headers:
/// what a capture of the loopback could replay.
async fn plain(
    m: &M,
    tenant: &str,
    path: &str,
    authorization: Option<&str>,
    extra: &[(&str, &str)],
) -> (StatusCode, String) {
    let mut req = reqwest::Client::new()
        .post(format!("{}{path}", m.w.base))
        .header("x-tenant-id", tenant)
        .header("accept", "application/json");
    if let Some(authorization) = authorization {
        req = req.header("authorization", authorization);
    }
    for (k, v) in extra {
        req = req.header(*k, *v);
    }
    let resp = req
        .json(&member_call())
        .send()
        .await
        .expect("the gateway answers");
    let status = resp.status();
    (status, resp.text().await.expect("a body"))
}

/// What the verification of `leaf` (of `spiffe_id`) establishes for [`T`].
fn verified(leaf: &Leaf, spiffe_id: &str) -> SvidIdentity {
    let x5t = brutor_gateway_core::mtls::denials::x5t_s256(leaf.der.as_ref());
    let sha = hex::encode(URL_SAFE_NO_PAD.decode(&x5t).unwrap());
    let now = common::db_now();
    let not_before = now - std::time::Duration::from_secs(10);
    let not_after = now + std::time::Duration::from_secs(1800);
    SvidIdentity {
        spiffe_id: spiffe_id.to_string(),
        trust_domain: TD.to_string(),
        idp_server_id: IDP.to_string(),
        leaf_sha256: sha,
        x5t_s256: x5t,
        not_before,
        not_after,
        lifetime_s: 1810,
        generation: brutor_gateway_core::mtls::bundles::Generation(1),
        source: CertificateSource::Direct,
    }
}

/// What a record is made of: [`VS`]'s `POST` call of `member` for
/// `agent`'s certificate `identity`, with `token` (or none).
struct Rec<'a> {
    tenant: &'a str,
    vs: &'a str,
    member: &'a str,
    htm: &'a str,
    token: Option<&'a str>,
    agent: &'a str,
    identity: SvidIdentity,
}

impl M {
    fn rec(&self, token: Option<&'static str>) -> Rec<'static> {
        Rec {
            tenant: T,
            vs: VS,
            member: A,
            htm: "POST",
            token,
            agent: AGENT,
            identity: verified(&self.leaf, ID),
        }
    }

    /// The record the gateway makes of `r`.
    fn made(&self, r: &Rec<'_>) -> String {
        carried_possession::certificate_header(
            &self.w.state.encryption,
            r.tenant,
            &CertificateDelegation {
                virtual_server_id: r.vs,
                member_server_id: r.member,
                htm: r.htm,
                access_token: r.token,
                agent_id: r.agent,
                identity: &r.identity,
            },
        )
        .expect("a record")
    }
}

fn refused(status: StatusCode, body: &str, name: &str, check: &str) {
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{name}: {body}");
    assert!(
        body.contains("certificate_carried_possession"),
        "{name}: {body}"
    );
    assert!(body.contains(check), "{name}: {body}");
}

/// The member's rows of [`A`]'s tool, oldest first: the virtual server each
/// names.
async fn member_rows(pool: &PgPool, n: usize) -> Vec<(Option<String>,)> {
    let mut rows = Vec::new();
    for _ in 0..100 {
        rows = sqlx::query_as(
            "SELECT custom_metadata->>'virtual_server_id' FROM proxy_logs \
              WHERE tenant_id = $1 AND server_id = $2 AND http_status_code = 200 \
              ORDER BY timestamp",
        )
        .bind(T)
        .bind(A)
        .fetch_all(pool)
        .await
        .unwrap();
        if rows.len() >= n {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    rows
}

// ---------------------------------------------------------------------------
// Served
// ---------------------------------------------------------------------------

/// A `pop`-bound agent presenting a bearer on an mTLS connection is served
/// by the member directly (the control) and through the virtual server;
/// nothing of the certificate, the bearer or the record reaches the
/// upstream; the carried call's row names the virtual server.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_bearer_on_mtls_through_a_virtual_server_is_served(pool: PgPool) {
    let m = mworld(&pool, "pop").await;
    let token = workload_token(ID);
    let (s, b) = ask(&m, &m.leaf, &mcp_path(A), Some(&token), &[], &member_call()).await;
    assert_eq!(s, StatusCode::OK, "direct: {b}");
    assert!(b.contains("served by A"), "direct: {b}");
    let (s, b) = ask(&m, &m.leaf, &vmcp_path(VS), Some(&token), &[], &call()).await;
    assert_eq!(s, StatusCode::OK, "through the virtual server: {b}");
    assert!(b.contains("served by A"), "through the virtual server: {b}");
    assert_eq!(upstream_calls(&m.w).await, 2);
    for request in m.w.upstream.received_requests().await.unwrap_or_default() {
        for name in [H, "authorization", "x-forwarded-client-cert"] {
            assert!(
                !request.headers.contains_key(name),
                "{name} reached the upstream"
            );
        }
    }
    assert_eq!(
        member_rows(&pool, 2).await,
        vec![(None,), (Some(VS.to_string()),)],
        "the direct row, then the carried one"
    );
}

/// An `mtls`-bound agent presenting its certificate alone is served by the
/// member directly and through the virtual server.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_certificate_alone_through_a_virtual_server_is_served(pool: PgPool) {
    let m = mworld(&pool, "mtls").await;
    let (s, b) = ask(&m, &m.leaf, &mcp_path(A), None, &[], &member_call()).await;
    assert_eq!(s, StatusCode::OK, "direct: {b}");
    let (s, b) = ask(&m, &m.leaf, &vmcp_path(VS), None, &[], &call()).await;
    assert_eq!(s, StatusCode::OK, "through the virtual server: {b}");
    assert!(b.contains("served by A"), "through the virtual server: {b}");
    assert_eq!(upstream_calls(&m.w).await, 2);
    assert_eq!(
        member_rows(&pool, 2).await,
        vec![(None,), (Some(VS.to_string()),)],
    );
}

/// A record made by the gateway for a certificate alone is good once at its
/// member, on the plain listener (where no certificate is), and never again.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_record_is_good_once(pool: PgPool) {
    let m = mworld(&pool, "mtls").await;
    let r = m.made(&m.rec(None));
    let (s, b) = plain(&m, T, &mcp_path(A), None, &[(H, &r)]).await;
    assert_eq!(s, StatusCode::OK, "first use: {b}");
    let (s, b) = plain(&m, T, &mcp_path(A), None, &[(H, &r)]).await;
    refused(s, &b, "replayed", "already used");
    assert_eq!(upstream_calls(&m.w).await, 1);
}

// ---------------------------------------------------------------------------
// Refused at the virtual route
// ---------------------------------------------------------------------------

/// A bearer of another agent than the certificate's is refused at the
/// virtual route; a denied certificate is refused there; nothing is
/// delegated.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_misbound_or_denied_certificate_is_refused_at_the_virtual_route(pool: PgPool) {
    let m = mworld(&pool, "pop").await;
    // [`AGENT_B`]'s token on [`AGENT`]'s certificate.
    let (s, b) = ask(
        &m,
        &m.leaf,
        &vmcp_path(VS),
        Some(&workload_token(ID_B)),
        &[],
        &call(),
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "{b}");
    assert!(b.contains("token_subject_not_certificate"), "{b}");
    m.trust.deny(
        IDP,
        &brutor_gateway_core::mtls::denials::x5t_s256(m.leaf.der.as_ref()),
    );
    let (s, b) = ask(&m, &m.leaf, &vmcp_path(VS), None, &[], &call()).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "{b}");
    assert!(b.contains("certificate_denied"), "{b}");
    assert_eq!(upstream_calls(&m.w).await, 0);
}

/// A client's own `x-brutor-carried-possession` is refused at the virtual
/// route (a record is accepted on a member's route only) and never reaches
/// a member.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_client_supplied_record_is_refused_at_the_virtual_route(pool: PgPool) {
    let m = mworld(&pool, "mtls").await;
    let r = m.made(&m.rec(None));
    let (s, b) = plain(&m, T, &vmcp_path(VS), None, &[(H, &r)]).await;
    refused(s, &b, "at a virtual route", "member server's route only");
    // Beside the client's own certificate, too.
    let (s, b) = ask(&m, &m.leaf, &vmcp_path(VS), None, &[(H, &r)], &call()).await;
    refused(s, &b, "beside a certificate", "one carried possession");
    assert_eq!(upstream_calls(&m.w).await, 0);
    // Never spent by those refusals.
    let (s, b) = plain(&m, T, &mcp_path(A), None, &[(H, &r)]).await;
    assert_eq!(s, StatusCode::OK, "{b}");
}

// ---------------------------------------------------------------------------
// Refused at the member
// ---------------------------------------------------------------------------

/// A record is no confused deputy: refused for another member, virtual
/// server (the member is not one of its members), method, tenant, agent,
/// certificate, bearer or none; forged, or two at once; beside a
/// certificate of the request's own.
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_mtls_record_is_no_confused_deputy(pool: PgPool) {
    let m = mworld(&pool, "pop").await;
    let token: &'static str = Box::leak(workload_token(ID).into_boxed_str());
    let bearer = format!("Bearer {token}");
    // Another token of the same agent, minted at the same moment: it
    // expires a minute later, so it is another token.
    let other_token: &'static str = Box::leak(workload_token_expiring(ID, 660).into_boxed_str());
    let other = format!("Bearer {other_token}");
    assert_ne!(
        other, bearer,
        "another bearer: the case presents the same token as the record's"
    );

    // Member A's record at member B.
    let r = m.made(&m.rec(None));
    let (s, b) = plain(&m, T, &mcp_path(B), None, &[(H, &r)]).await;
    refused(s, &b, "another member", "another member server");

    // Made for VS2, whose member A is not.
    let r = m.made(&Rec {
        vs: VS2,
        ..m.rec(None)
    });
    let (s, b) = plain(&m, T, &mcp_path(A), None, &[(H, &r)]).await;
    refused(s, &b, "not a member", "not a member of the virtual server");

    // Made for a GET.
    let r = m.made(&Rec {
        htm: "GET",
        ..m.rec(None)
    });
    let (s, b) = plain(&m, T, &mcp_path(A), None, &[(H, &r)]).await;
    refused(s, &b, "another method", "another HTTP method");

    // Made with another tenant's key, and presented on another tenant's route.
    let r = m.made(&Rec {
        tenant: T2,
        ..m.rec(None)
    });
    let (s, b) = plain(&m, T, &mcp_path(A), None, &[(H, &r)]).await;
    refused(s, &b, "another tenant's key", "does not verify");
    let r = m.made(&m.rec(None));
    let (s, b) = plain(&m, T2, &mcp_path(A), None, &[(H, &r)]).await;
    refused(s, &b, "another tenant's route", "does not verify");

    // Naming another agent than the certificate's.
    let r = m.made(&Rec {
        agent: AGENT_B,
        ..m.rec(None)
    });
    let (s, b) = plain(&m, T, &mcp_path(A), None, &[(H, &r)]).await;
    refused(s, &b, "another agent", "another agent");

    // [`AGENT`]'s record over [`AGENT_B`]'s certificate: the certificate names
    // another agent.
    let r = m.made(&Rec {
        identity: verified(&m.leaf_b, ID_B),
        ..m.rec(None)
    });
    let (s, b) = plain(&m, T, &mcp_path(A), None, &[(H, &r)]).await;
    refused(s, &b, "a certificate of another identity", "another agent");

    // Made for a bearer, presented without one; for none, with one; for one
    // bearer, with another.
    let r = m.made(&m.rec(Some(token)));
    let (s, b) = plain(&m, T, &mcp_path(A), None, &[(H, &r)]).await;
    refused(s, &b, "bearer missing", "another access token");
    let r = m.made(&m.rec(None));
    let (s, b) = plain(&m, T, &mcp_path(A), Some(&bearer), &[(H, &r)]).await;
    refused(s, &b, "bearer added", "another access token");
    let r = m.made(&m.rec(Some(token)));
    let (s, b) = plain(&m, T, &mcp_path(A), Some(&other), &[(H, &r)]).await;
    refused(s, &b, "another bearer", "another access token");

    // A thumbprint not its own (the MAC covers it), and forged.
    let r = m.made(&m.rec(None));
    let mut fields: Vec<String> = r.split('.').map(str::to_owned).collect();
    fields[5] = brutor_gateway_core::mtls::denials::x5t_s256(m.leaf_b.der.as_ref());
    let (s, b) = plain(&m, T, &mcp_path(A), None, &[(H, &fields.join("."))]).await;
    refused(s, &b, "another thumbprint", "does not verify");
    let (s, b) = plain(&m, T, &mcp_path(A), None, &[(H, "v1.mtls.forged")]).await;
    refused(s, &b, "forged", "does not verify");

    // Two records.
    let (r1, r2) = (m.made(&m.rec(None)), m.made(&m.rec(None)));
    let (s, b) = plain(&m, T, &mcp_path(A), None, &[(H, &r1), (H, &r2)]).await;
    refused(s, &b, "two records", "one carried possession");

    // Beside a certificate of the request's own (even the same one).
    let r = m.made(&m.rec(None));
    let (s, b) = ask(&m, &m.leaf, &mcp_path(A), None, &[(H, &r)], &member_call()).await;
    refused(s, &b, "beside a certificate", "one carried possession");

    assert_eq!(
        upstream_calls(&m.w).await,
        0,
        "a refused record reached the upstream"
    );
    // The bearer's own record, with it: served; and the other bearer's own,
    // with it (that bearer stands, so it was refused above only for being
    // another bearer than the record's).
    let r = m.made(&m.rec(Some(token)));
    let (s, b) = plain(&m, T, &mcp_path(A), Some(&bearer), &[(H, &r)]).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let r = m.made(&m.rec(Some(other_token)));
    let (s, b) = plain(&m, T, &mcp_path(A), Some(&other), &[(H, &r)]).await;
    assert_eq!(s, StatusCode::OK, "the other bearer's own record: {b}");
}

/// A record expires, and is never made far ahead.
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_expired_mtls_record_is_refused(pool: PgPool) {
    let m = mworld(&pool, "mtls").await;
    let signing = carried_possession::signing_key(&m.w.state.encryption, T).expect("a key");
    let identity = verified(&m.leaf, ID);
    let now = common::db_now().unix_seconds();
    for (name, at) in [
        ("expired", now - carried_possession::TTL_SECS - 1),
        ("far ahead", now + 120),
    ] {
        let r = carried_possession::sign_certificate(
            &signing.key.expose()[..],
            T,
            &carried_possession::CarriedCertificate {
                virtual_server_id: VS.into(),
                member_server_id: A.into(),
                htm: "POST".into(),
                x5t_s256: identity.x5t_s256.clone(),
                ath: String::new(),
                agent_id: AGENT.into(),
                rid: carried_possession::new_rid().expect("an id"),
                spiffe_id: ID.into(),
                trust_domain: TD.into(),
                idp_server_id: IDP.into(),
                not_before: identity.not_before.unix_seconds(),
                not_after: identity.not_after.unix_seconds(),
                source: CertificateSource::Direct,
            },
            at,
        );
        let (s, b) = plain(&m, T, &mcp_path(A), None, &[(H, &r)]).await;
        refused(s, &b, name, "expired");
    }
    assert_eq!(upstream_calls(&m.w).await, 0);
}

/// The certificate's standing is checked again at the member: denied, or
/// its trust domain distrusted, after the record was made, it is refused;
/// its bundle unavailable, 503.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_certificate_that_fell_since_the_record_is_refused(pool: PgPool) {
    let m = mworld(&pool, "mtls").await;
    let r = m.made(&m.rec(None));
    m.trust.set_state(IDP, State::Unavailable);
    let (s, b) = plain(&m, T, &mcp_path(A), None, &[(H, &r)]).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "unavailable: {b}");
    m.trust.set_state(IDP, State::Distrusted);
    let (s, b) = plain(&m, T, &mcp_path(A), None, &[(H, &r)]).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "distrusted: {b}");
    assert!(b.contains("certificate_trust_domain_distrusted"), "{b}");
    m.trust.set_state(IDP, State::Ok);
    m.trust.deny(
        IDP,
        &brutor_gateway_core::mtls::denials::x5t_s256(m.leaf.der.as_ref()),
    );
    let (s, b) = plain(&m, T, &mcp_path(A), None, &[(H, &r)]).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "denied: {b}");
    assert!(b.contains("certificate_denied"), "{b}");
    assert_eq!(upstream_calls(&m.w).await, 0);
}

/// A record whose first use cannot be established is answered 503 and not
/// spent: once the cache answers again it is good.
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_mtls_record_is_refused_while_the_replay_cache_cannot_answer(pool: PgPool) {
    use brutor_gateway_core::services::redis_policy::Read;
    let m = mworld(&pool, "mtls").await;
    let r = m.made(&m.rec(None));
    m.w.state
        .redis_policy
        .record(&Read::Policy("allkeys-lru".into()).into());
    let (s, b) = plain(&m, T, &mcp_path(A), None, &[(H, &r)]).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{b}");
    assert!(b.contains("DPOP_REPLAY_CACHE_UNAVAILABLE"), "{b}");
    assert_eq!(upstream_calls(&m.w).await, 0);
    m.w.state
        .redis_policy
        .record(&Read::Policy("noeviction".into()).into());
    let (s, b) = plain(&m, T, &mcp_path(A), None, &[(H, &r)]).await;
    assert_eq!(s, StatusCode::OK, "{b}");
}

/// The two methods never mix: an `mtls` record on the `DPoP` scheme is
/// checked as a DPoP one and refused; a `dpop` record grants nothing to a
/// certificate's call.
#[sqlx::test(migrations = "./tests/migrations")]
async fn dpop_and_mtls_records_never_mix(pool: PgPool) {
    let m = mworld(&pool, "mtls").await;
    let r = m.made(&m.rec(None));
    // A DPoP-bound Brutor token of the DPoP world's agent: it verifies, and
    // its scheme reads the record as a DPoP one.
    let token = token_of(
        T,
        0,
        DPOP_AGENT,
        "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I",
    );
    let (s, b) = plain(
        &m,
        T,
        &mcp_path(A),
        Some(&format!("DPoP {token}")),
        &[(H, &r)],
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "{b}");
    assert!(b.contains("dpop_carried_possession"), "{b}");
    assert!(b.contains("does not verify"), "{b}");
    // A `dpop` record with no credential: no certificate is carried by it.
    let dpop_record = carried_possession::header(
        &m.w.state.encryption,
        T,
        &carried_possession::Delegation {
            virtual_server_id: VS,
            member_server_id: A,
            htm: "POST",
            access_token: &token,
            jkt: "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I",
            agent_id: AGENT,
        },
    )
    .expect("a record");
    let (s, b) = plain(&m, T, &mcp_path(A), None, &[(H, &dpop_record)]).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "{b}");
    assert_eq!(upstream_calls(&m.w).await, 0);
    // The mtls record was not spent by the refusal on the DPoP scheme.
    let (s, b) = plain(&m, T, &mcp_path(A), None, &[(H, &r)]).await;
    assert_eq!(s, StatusCode::OK, "{b}");
}

/// The direct mTLS path is unchanged: a bearer of the certificate's agent,
/// the certificate alone, and a bearer of another agent (refused).
#[sqlx::test(migrations = "./tests/migrations")]
async fn the_direct_mtls_path_is_unchanged(pool: PgPool) {
    let m = mworld(&pool, "pop").await;
    let (s, b) = ask(&m, &m.leaf, &mcp_path(A), None, &[], &member_call()).await;
    assert_eq!(s, StatusCode::OK, "certificate alone: {b}");
    let (s, b) = ask(
        &m,
        &m.leaf,
        &mcp_path(A),
        Some(&workload_token(ID)),
        &[],
        &member_call(),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "bearer on mTLS: {b}");
    let (s, b) = ask(
        &m,
        &m.leaf,
        &mcp_path(A),
        Some(&workload_token(ID_B)),
        &[],
        &member_call(),
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "{b}");
    assert!(b.contains("token_subject_not_certificate"), "{b}");
    // A bearer alone, without the certificate, for a `pop`-bound agent.
    let (s, b) = plain(
        &m,
        T,
        &mcp_path(A),
        Some(&format!("Bearer {}", workload_token(ID))),
        &[],
    )
    .await;
    assert_ne!(s, StatusCode::OK, "{b}");
    assert!(b.contains("CREDENTIAL_BINDING_REQUIRED"), "{b}");
    assert_eq!(upstream_calls(&m.w).await, 2);
}
