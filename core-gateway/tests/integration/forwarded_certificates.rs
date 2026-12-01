// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Client certificates forwarded by a trusted terminating proxy (Envoy's
//! `X-Forwarded-Client-Cert`), over a real proxy listener, through
//! `authenticate_request`. A forwarded certificate is believed only when
//! every rule holds: the forwarded mode is `envoy`, the request came over
//! the proxy listener from a pinned proxy, the proxy's TCP address is in the
//! trusted proxies, and the self-test passed. Then it authenticates its
//! agent as a direct one does (`x509_svid`, possession `envoy`). A hop the
//! self-test has not proven answers 503 `FORWARDED_CERTIFICATE_UNAVAILABLE`
//! (never as if no certificate came); an untrusted hop's header is ignored
//! (the request carries no credential); a header that does not parse is
//! refused.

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

use brutor_gateway_core::config::tls::ForwardedClientCert;
use brutor_gateway_core::mtls::listener::TlsListener;
use brutor_gateway_core::mtls::server_config::ListenerTls;
use brutor_gateway_core::mtls::{CertificateTrust, HandshakeLimits, ProxyPin};
use brutor_gateway_core::routes::request::Caller;
use brutor_gateway_core::services::SharedState;
use brutor_gateway_core::services::auth;
use brutor_gateway_core::services::dpop::PopServices;
use brutor_gateway_core::services::forwarded_self_test::{
    CanaryAnswer, ForwardedSelfTest, ProxyIdentity, Round,
};
use brutor_gateway_core::services::trusted_proxies::TrustedProxies;

use super::mtls_listener::identity;
use super::mtls_listener::mtls_pki::{self, Ca, Leaf, P256, TempDir, TestTrust};
use super::workload_identity::{seed_agent_with_idp, seed_idp};
use crate::common;

const T: &str = "t-forwarded";
const RG: &str = "rg-forwarded";
const TD: &str = "forwarded.example";
const ID: &str = "spiffe://forwarded.example/ns/pay/sa/agent";
const IDP: &str = "idp-forwarded";

async fn who(State(state): State<SharedState>, caller: Caller, headers: HeaderMap) -> Response {
    match auth::authenticate_request(
        &headers,
        T,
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
                "{}|{}|{}",
                ctx.auth_type,
                ctx.credential_assurance.map_or("none", |a| a.as_str()),
                ctx.credential_detail
                    .possession
                    .certificate
                    .map_or("none", |s| s.as_str())
            ),
        )
            .into_response(),
        Err(e) => (e.status_code(), e.to_string()).into_response(),
    }
}

/// [`who`] as the governed MCP routes authenticate
/// (`auth::authenticate_mcp_request`).
async fn who_mcp(State(state): State<SharedState>, caller: Caller, headers: HeaderMap) -> Response {
    let route = auth::McpRoute {
        binding: brutor_gateway_core::services::mcp_access_token::RouteBinding {
            kind: brutor_gateway_core::services::mcp_access_token::RouteKind::Mcp,
            id: "ms-forwarded",
            delegated_by: None,
        },
        keys: state.oauth_token_manager.mcp_token_keys(),
        public_url: &state.config.public_url,
    };
    match auth::authenticate_mcp_request(
        &headers,
        T,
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

/// Which proxy the self-test's pass was carried by.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Proven {
    /// No pass.
    No,
    /// The proxy the requests come from.
    ThisProxy,
    /// Another pinned proxy (another certificate at the same address).
    AnotherProxy,
}

/// How the gateway is set up for one case.
struct Setup {
    mode: ForwardedClientCert,
    trusted: &'static str,
    proven: Proven,
}

struct World {
    addr: SocketAddr,
    server_ca: Ca,
    proxy: Leaf,
    root: Ca,
    keys: brutor_gateway_core::services::encryption::EncryptionService,
    shutdown: CancellationToken,
    _dir: TempDir,
}

async fn seed(pool: &PgPool) {
    common::seed_tenant(pool, T).await;
    common::seed_resource_group(pool, RG, T).await;
    seed_idp(
        pool,
        IDP,
        T,
        "https://unused.forwarded.example",
        "https://unused.forwarded.example/jwks",
    )
    .await;
    sqlx::query(
        "UPDATE idp_servers SET workload_kind = 'spiffe', spiffe_trust_domain = $2 WHERE id = $1",
    )
    .bind(IDP)
    .bind(TD)
    .execute(pool)
    .await
    .unwrap();
    seed_agent_with_idp(pool, "agent-forwarded", T, IDP, ID).await;
    sqlx::query(
        "INSERT INTO resource_group_agent_members (tenant_id, agent_id, group_id, joined_at) \
         VALUES ($1, 'agent-forwarded', $2, clock_timestamp())",
    )
    .bind(T)
    .bind(RG)
    .execute(pool)
    .await
    .unwrap();
}

async fn world(pool: &PgPool, setup: Setup) -> World {
    let root = Ca::root("forwarded.example root", P256, 30);
    let trust = TestTrust::new();
    trust.trust(T, TD, IDP, vec![root.authority()]);
    let limits = HandshakeLimits::DEFAULT;
    let server_ca = Ca::root("gateway server CA", P256, 30);
    let proxy_ca = Ca::root("proxy client CA", P256, 30);
    let proxy = mtls_pki::proxy_client(&proxy_ca, &["envoy.internal"], &[]);
    let test = ForwardedSelfTest::new(setup.mode, None);
    let carried_by = match setup.proven {
        Proven::No => None,
        Proven::ThisProxy => Some(x5t(&proxy)),
        Proven::AnotherProxy => Some(x5t(&mtls_pki::proxy_client(
            &proxy_ca,
            &["envoy.internal"],
            &[],
        ))),
    };
    if let Some(x5t_s256) = carried_by {
        test.record(
            &[Round {
                presented: Ok(CanaryAnswer {
                    verdict: "replaced".into(),
                    listener: "proxy".into(),
                    hop: "authenticated".into(),
                    hashes: vec!["a1b2".into()],
                    proxy: Some(ProxyIdentity {
                        x5t_s256,
                        address: "127.0.0.1".parse().unwrap(),
                    }),
                }),
                bare: Err("connect".into()),
            }],
            "a1b2",
            super::common::db_now(),
        );
    }
    let mut state = common::new_state(pool.clone());
    state.pop = Arc::new(
        PopServices::new(&state.config.public_url)
            .with_trust(trust as Arc<dyn CertificateTrust>)
            .with_proxy_listener(true)
            .with_forwarded_self_test(test)
            .with_forwarding(TrustedProxies::parse(setup.trusted).unwrap(), limits),
    );
    let state: SharedState = Arc::new(state);
    let keys = state.encryption.clone();

    let dir = TempDir::new();
    let leaf = mtls_pki::server(&server_ca, &["localhost", "127.0.0.1"]);
    let (cert, key) = mtls_pki::server_files(&dir, "proxy-listener", &leaf, &[]);
    let ca_file = dir.write("proxy-ca.pem", &proxy_ca.pem());
    let pins_file = dir.write(
        "proxy-pins.txt",
        &format!("{}\n", ProxyPin::Dns("envoy.internal".into())),
    );
    let tls = Arc::new(
        ListenerTls::proxy(cert, key, ca_file, pins_file, limits)
            .expect("the proxy listener's TLS"),
    );
    let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = tcp.local_addr().unwrap();
    let shutdown = CancellationToken::new();
    // The answer layers the application has: the possession layer and the
    // bearer challenges.
    let app = Router::new()
        .route("/v1/who", get(who))
        .route("/v1/who-mcp", get(who_mcp))
        .merge(brutor_gateway_core::routes::forwarded_canary::router())
        .layer(axum::middleware::from_fn_with_state(
            state.pop.clone(),
            brutor_gateway_core::services::dpop::pop_answers,
        ))
        .layer(axum::middleware::from_fn(
            brutor_gateway_core::middleware::bearer_challenge::bearer_challenges,
        ))
        .with_state(state);
    tokio::spawn(TlsListener::new(tcp, tls, limits).serve(app, shutdown.clone()));
    World {
        addr,
        server_ca,
        proxy,
        root,
        keys,
        shutdown,
        _dir: dir,
    }
}

/// The `x5t#S256` of a proxy's leaf: what the proxy listener names it by.
fn x5t(leaf: &Leaf) -> String {
    use base64::Engine as _;
    use sha2::Digest as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sha2::Sha256::digest(leaf.der.as_ref()))
}

/// Percent-encode everything but RFC 3986's unreserved characters.
fn percent(text: &str) -> String {
    text.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

fn xfcc_of(leaf: &Leaf) -> String {
    format!(
        "By=spiffe://forwarded.example/ns/edge/sa/envoy;Cert=\"{}\";URI={ID}",
        percent(&leaf.pem())
    )
}

async fn ask(w: &World, xfcc: Option<&str>) -> (StatusCode, String) {
    let (status, body, _) = ask_with(w, xfcc, None).await;
    (status, body)
}

/// [`ask`] with a bearer beside the header, answering the challenges too.
async fn ask_with(
    w: &World,
    xfcc: Option<&str>,
    bearer: Option<&str>,
) -> (StatusCode, String, Vec<String>) {
    get_on_proxy_listener(w, "/v1/who", xfcc, bearer).await
}

/// A GET of `path` from the pinned proxy, on the proxy listener.
async fn get_on_proxy_listener(
    w: &World,
    path: &str,
    xfcc: Option<&str>,
    bearer: Option<&str>,
) -> (StatusCode, String, Vec<String>) {
    let config =
        mtls_pki::client_config(&w.server_ca, Some(identity(&w.proxy, &[])), &[b"http/1.1"]);
    let stream = mtls_pki::connect(w.addr, config).await.expect("connects");
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .unwrap();
    tokio::spawn(connection);
    let mut request = Request::get(path).header("host", "localhost");
    if let Some(value) = xfcc {
        request = request.header("x-forwarded-client-cert", value);
    }
    if let Some(token) = bearer {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    let response = sender
        .send_request(request.body(Empty::<Bytes>::new()).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let challenges = response
        .headers()
        .get_all("www-authenticate")
        .iter()
        .map(|v| v.to_str().unwrap().to_string())
        .collect();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        String::from_utf8_lossy(&body).to_string(),
        challenges,
    )
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_forwarded_certificate_from_a_pinned_trusted_proven_hop_authenticates(pool: PgPool) {
    seed(&pool).await;
    let w = world(
        &pool,
        Setup {
            mode: ForwardedClientCert::Envoy,
            trusted: "127.0.0.1/32",
            proven: Proven::ThisProxy,
        },
    )
    .await;
    let leaf = mtls_pki::svid(&w.root, ID);
    let (status, body) = ask(&w, Some(&xfcc_of(&leaf))).await;
    assert_eq!(
        (status, body.as_str()),
        (StatusCode::OK, "x509_svid|workload_pop|envoy")
    );
    // A forwarded certificate of an untrusted authority: refused, never
    // served as if no certificate came.
    let other = Ca::root("not trusted", P256, 30);
    let (status, body) = ask(&w, Some(&xfcc_of(&mtls_pki::svid(&other, ID)))).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert!(body.contains("certificate_chain_untrusted"), "{body}");
    // A header that does not parse.
    let (status, body) = ask(&w, Some("Cert=\"not a certificate\"")).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert!(
        body.starts_with("invalid_client_certificate: forwarded_certificate_malformed"),
        "{body}"
    );
    w.shutdown.cancel();
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_unproven_hop_answers_503(pool: PgPool) {
    seed(&pool).await;
    let w = world(
        &pool,
        Setup {
            mode: ForwardedClientCert::Envoy,
            trusted: "127.0.0.1/32",
            proven: Proven::No,
        },
    )
    .await;
    let leaf = mtls_pki::svid(&w.root, ID);
    let (status, body) = ask(&w, Some(&xfcc_of(&leaf))).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert!(body.contains("FORWARDED_CERTIFICATE_UNAVAILABLE"), "{body}");
    w.shutdown.cancel();
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_header_is_ignored_where_it_is_not_read(pool: PgPool) {
    seed(&pool).await;
    for setup in [
        // The proxy's address is not a trusted proxy.
        Setup {
            mode: ForwardedClientCert::Envoy,
            trusted: "10.0.0.0/8",
            proven: Proven::ThisProxy,
        },
        // The forwarded mode is off.
        Setup {
            mode: ForwardedClientCert::Off,
            trusted: "127.0.0.1/32",
            proven: Proven::ThisProxy,
        },
    ] {
        let w = world(&pool, setup).await;
        let leaf = mtls_pki::svid(&w.root, ID);
        let (status, body) = ask(&w, Some(&xfcc_of(&leaf))).await;
        // As a request without a credential: never authenticated by the
        // header.
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
        assert!(!body.contains("x509_svid"), "{body}");
        w.shutdown.cancel();
    }
}

/// A refused certificate on a request that presents no bearer is answered
/// without a `Bearer` challenge: the client offered no bearer, and asking
/// for one would send it to the wrong credential. A refused request that
/// does present a bearer keeps its challenge.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_refused_certificate_alone_is_answered_without_a_bearer_challenge(pool: PgPool) {
    seed(&pool).await;
    let w = world(
        &pool,
        Setup {
            mode: ForwardedClientCert::Envoy,
            trusted: "127.0.0.1/32",
            proven: Proven::ThisProxy,
        },
    )
    .await;
    let other = Ca::root("not trusted", P256, 30);
    let refused = xfcc_of(&mtls_pki::svid(&other, ID));
    let (status, body, challenges) = ask_with(&w, Some(&refused), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert!(body.contains("certificate_chain_untrusted"), "{body}");
    assert!(
        !challenges
            .iter()
            .any(|c| c.trim_start().starts_with("Bearer")),
        "{challenges:?}"
    );
    let (status, body, challenges) = ask_with(&w, Some(&refused), Some("eyJnot.a.token")).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert!(
        challenges
            .iter()
            .any(|c| c.trim_start().starts_with("Bearer")),
        "{challenges:?}"
    );
    // No certificate and no bearer: the request offered nothing, and is
    // asked for a bearer (RFC 6750 §3).
    let (status, _, challenges) = ask_with(&w, None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(
        challenges
            .iter()
            .any(|c| c.trim_start().starts_with("Bearer")),
        "{challenges:?}"
    );
    w.shutdown.cancel();
}

/// R2-rv3-5: a pass vouches only for the pinned proxy that carried it. A
/// pass through another pinned proxy (here another certificate at the same
/// address: another Envoy, listener or replica) used to vouch for every pin,
/// so a forward-only proxy beside a sanitising one had its forged headers
/// honoured.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_pass_through_another_proxy_does_not_vouch_for_this_one(pool: PgPool) {
    seed(&pool).await;
    let w = world(
        &pool,
        Setup {
            mode: ForwardedClientCert::Envoy,
            trusted: "127.0.0.1/32",
            proven: Proven::AnotherProxy,
        },
    )
    .await;
    let leaf = mtls_pki::svid(&w.root, ID);
    let (status, body) = ask(&w, Some(&xfcc_of(&leaf))).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert!(body.contains("FORWARDED_CERTIFICATE_UNAVAILABLE"), "{body}");
    w.shutdown.cancel();
}

/// The canary route names the pinned proxy that carried a request only to
/// the self-test's own challenge (this installation's MAC): that is what a
/// pass is scoped to. An outsider's challenge is answered without it.
#[sqlx::test(migrations = "./tests/migrations")]
async fn the_canary_names_the_carrying_proxy_to_the_self_test_alone(pool: PgPool) {
    use base64::Engine as _;
    use brutor_gateway_core::services::forwarded_self_test::{CANARY_PATH, mint_challenge};
    seed(&pool).await;
    let w = world(
        &pool,
        Setup {
            mode: ForwardedClientCert::Envoy,
            trusted: "127.0.0.1/32",
            proven: Proven::No,
        },
    )
    .await;
    let encode = |c: [u8; 32]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(c);
    let ours =
        mint_challenge(&w.keys, crate::common::db_now().unix_seconds()).expect("a challenge");
    let (status, body, _) =
        get_on_proxy_listener(&w, &format!("{CANARY_PATH}{}", encode(ours)), None, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let answer: CanaryAnswer = serde_json::from_str(&body).expect("an answer");
    assert_eq!(
        answer.proxy,
        Some(ProxyIdentity {
            x5t_s256: x5t(&w.proxy),
            address: "127.0.0.1".parse().unwrap(),
        }),
        "{body}"
    );
    assert_eq!(answer.hop, "authenticated", "{body}");
    let (status, body, _) = get_on_proxy_listener(
        &w,
        &format!("{CANARY_PATH}{}", encode([9u8; 32])),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(
        !body.contains("\"proxy\":"),
        "an outsider learns no proxy: {body}"
    );
    w.shutdown.cancel();
}

/// An MCP access token of the OAuth facade beside a certificate a pinned,
/// trusted, proven proxy forwarded: two credentials, refused outright (400
/// `mcp_token_not_alone`), whether the certificate would verify or not, and
/// even where the hop is not proven (it is presented all the same). A
/// header that is not read on this hop is no credential: the token is then
/// judged alone (this one does not verify: 401).
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_facade_token_beside_a_forwarded_certificate_is_refused(pool: PgPool) {
    seed(&pool).await;
    let token = super::bearer_on_mtls::facade_shaped_token();
    let leaf = mtls_pki::svid(&Ca::root("forwarded.example root", P256, 30), ID);
    for (proven, trusted, read) in [
        (Proven::ThisProxy, "127.0.0.1/32", true),
        (Proven::No, "127.0.0.1/32", true),
        (Proven::ThisProxy, "10.9.9.9/32", false),
    ] {
        let w = world(
            &pool,
            Setup {
                mode: ForwardedClientCert::Envoy,
                trusted,
                proven,
            },
        )
        .await;
        let good = mtls_pki::svid(&w.root, ID);
        for xfcc in [
            xfcc_of(&good),
            xfcc_of(&leaf),
            "Cert=\"garbage\"".to_string(),
        ] {
            let (status, body, _) =
                get_on_proxy_listener(&w, "/v1/who-mcp", Some(&xfcc), Some(&token)).await;
            if read {
                assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
                assert!(
                    body.starts_with("mcp_token_not_alone: ")
                        && body.contains("a client certificate"),
                    "{body}"
                );
            } else {
                assert_eq!(status, StatusCode::UNAUTHORIZED, "not read here: {body}");
                assert!(!body.contains("mcp_token_not_alone"), "{body}");
            }
        }
        if read && proven == Proven::ThisProxy {
            // The certificate alone is its agent's credential.
            let (status, body, _) =
                get_on_proxy_listener(&w, "/v1/who-mcp", Some(&xfcc_of(&good)), None).await;
            assert_eq!((status, body.as_str()), (StatusCode::OK, "x509_svid"));
        }
        w.shutdown.cancel();
    }
}
