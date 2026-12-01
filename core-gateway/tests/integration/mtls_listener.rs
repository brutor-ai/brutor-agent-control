// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The mTLS listener: the TLS rules (1.3 only, ALPN, no resumption, a
//! mandatory client certificate, no CA hints), the handshake limits (chain
//! size, handshakes in flight, the timeout, the connection cap), the
//! per-connection service (HTTP/1.1, HTTP/2, WebSocket upgrades), the
//! server certificate reload, the union's generation and the graceful
//! stop. Real TLS on loopback, certificates minted at test time.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::Extension;
use axum::extract::ws::{Message, WebSocketUpgrade};
use axum::http::{HeaderMap, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use brutor_gateway_core::mtls::listener::TlsListener;
use brutor_gateway_core::mtls::server_config::ListenerTls;
use brutor_gateway_core::mtls::{CertificateTrust, HandshakeLimits, svid};
use brutor_gateway_core::routes::request::Caller;
use brutor_gateway_core::services::SharedState;
use bytes::Bytes;
use http_body_util::{BodyExt, Empty};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::pki_types::CertificateDer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

#[path = "../support/mtls_pki.rs"]
pub(crate) mod mtls_pki;

use mtls_pki::{Ca, Leaf, P256, RSA2048, State, TempDir, TestTrust};

pub(crate) const TD: &str = "example.org";
pub(crate) const ID: &str = "spiffe://example.org/ns/loans/sa/screener";

/// What a request on the listener saw: its listener, and the per-tenant
/// verification of its certificate for the tenant named in `x-test-tenant`
/// (default `tenant-a`).
async fn who(
    caller: Caller,
    Extension(trust): Extension<Arc<TestTrust>>,
    headers: HeaderMap,
) -> Response {
    let tenant = headers
        .get("x-test-tenant")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("tenant-a");
    let listener = caller.listener().as_str();
    match caller.certificate() {
        None => (StatusCode::OK, format!("{listener}|none")).into_response(),
        Some(certificate) => {
            match svid::verify_for_tenant(&*trust, tenant, certificate, super::common::db_now())
                .await
            {
                Ok(identity) => (
                    StatusCode::OK,
                    format!(
                        "{listener}|{}|{}",
                        identity.spiffe_id,
                        identity.credential_ref()
                    ),
                )
                    .into_response(),
                Err(refusal) => (refusal.status(), refusal.code().to_string()).into_response(),
            }
        }
    }
}

async fn slow() -> &'static str {
    tokio::time::sleep(Duration::from_millis(600)).await;
    "slow"
}

async fn ws(upgrade: WebSocketUpgrade) -> Response {
    upgrade.on_upgrade(|mut socket| async move {
        while let Some(Ok(message)) = socket.recv().await {
            if let Message::Text(text) = message {
                let _ = socket
                    .send(Message::Text(format!("echo:{text}").into()))
                    .await;
            }
        }
    })
}

pub(crate) fn app(trust: Arc<TestTrust>) -> Router {
    let state: SharedState =
        Arc::new(brutor_gateway_core::services::cache::invalidation_rig::bare_state());
    Router::new()
        .route("/v1/who", get(who))
        .route("/v1/slow", get(slow))
        .route("/v1/ws", get(ws))
        .layer(Extension(trust))
        .with_state(state)
}

/// A running mTLS listener and what a test needs of it.
pub(crate) struct Running {
    pub addr: SocketAddr,
    pub shutdown: CancellationToken,
    pub served: tokio::task::JoinHandle<()>,
    pub tls: Arc<ListenerTls>,
    pub server_ca: Ca,
    pub dir: TempDir,
}

/// The tenants' PKI: `tenant-a` trusts root A for example.org.
pub(crate) struct Pki {
    pub root: Ca,
    pub trust: Arc<TestTrust>,
}

pub(crate) fn pki() -> Pki {
    let root = Ca::root("example.org root", P256, 30);
    let trust = TestTrust::new();
    trust.trust("tenant-a", TD, "idp-a", vec![root.authority()]);
    Pki { root, trust }
}

pub(crate) async fn start(trust: Arc<TestTrust>, limits: HandshakeLimits) -> Running {
    let server_ca = Ca::root("gateway server CA", P256, 30);
    let leaf = mtls_pki::server(&server_ca, &["localhost", "127.0.0.1"]);
    let dir = TempDir::new();
    let (cert, key) = mtls_pki::server_files(&dir, "server", &leaf, &[]);
    let tls = Arc::new(
        ListenerTls::mtls(
            cert,
            key,
            trust.clone() as Arc<dyn CertificateTrust>,
            limits,
        )
        .expect("the listener's TLS"),
    );
    let tcp = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = tcp.local_addr().expect("addr");
    let shutdown = CancellationToken::new();
    let listener = TlsListener::new(tcp, tls.clone(), limits);
    let served = tokio::spawn(listener.serve(app(trust), shutdown.clone()));
    Running {
        addr,
        shutdown,
        served,
        tls,
        server_ca,
        dir,
    }
}

pub(crate) fn identity(
    leaf: &Leaf,
    chain: &[&Ca],
) -> (
    Vec<CertificateDer<'static>>,
    rustls::pki_types::PrivateKeyDer<'static>,
) {
    let mut certificates = vec![leaf.der.clone()];
    certificates.extend(chain.iter().map(|c| c.der.clone()));
    (certificates, leaf.key_der())
}

pub(crate) type H1 = hyper::client::conn::http1::SendRequest<Empty<Bytes>>;
pub(crate) type H2 = hyper::client::conn::http2::SendRequest<Empty<Bytes>>;

pub(crate) async fn h1(
    running: &Running,
    client: Option<(
        Vec<CertificateDer<'static>>,
        rustls::pki_types::PrivateKeyDer<'static>,
    )>,
) -> std::io::Result<H1> {
    let config = mtls_pki::client_config(&running.server_ca, client, &[b"http/1.1"]);
    let stream = mtls_pki::connect(running.addr, config).await?;
    let (sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(std::io::Error::other)?;
    tokio::spawn(connection.with_upgrades());
    Ok(sender)
}

pub(crate) async fn h2(
    running: &Running,
    client: Option<(
        Vec<CertificateDer<'static>>,
        rustls::pki_types::PrivateKeyDer<'static>,
    )>,
) -> std::io::Result<H2> {
    let config = mtls_pki::client_config(&running.server_ca, client, &[b"h2"]);
    let stream = mtls_pki::connect(running.addr, config).await?;
    assert_eq!(stream.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
    let (sender, connection) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
            .await
            .map_err(std::io::Error::other)?;
    tokio::spawn(connection);
    Ok(sender)
}

/// `GET path` on an HTTP/1.1 connection: status and body, or the error.
pub(crate) async fn get1(
    sender: &mut H1,
    path: &str,
    tenant: Option<&str>,
) -> Result<(StatusCode, String), String> {
    sender.ready().await.map_err(|e| e.to_string())?;
    let mut request = Request::get(path).header("host", "localhost");
    if let Some(tenant) = tenant {
        request = request.header("x-test-tenant", tenant);
    }
    let response = sender
        .send_request(request.body(Empty::new()).expect("request"))
        .await
        .map_err(|e| e.to_string())?;
    let status = response.status();
    let body = response
        .into_body()
        .collect()
        .await
        .map_err(|e| e.to_string())?;
    Ok((
        status,
        String::from_utf8_lossy(&body.to_bytes()).to_string(),
    ))
}

pub(crate) async fn get2(sender: &mut H2, path: &str) -> Result<(StatusCode, String), String> {
    sender.ready().await.map_err(|e| e.to_string())?;
    let request = Request::get(format!("https://localhost{path}"))
        .body(Empty::new())
        .expect("request");
    let response = sender
        .send_request(request)
        .await
        .map_err(|e| e.to_string())?;
    let status = response.status();
    let body = response
        .into_body()
        .collect()
        .await
        .map_err(|e| e.to_string())?;
    Ok((
        status,
        String::from_utf8_lossy(&body.to_bytes()).to_string(),
    ))
}

fn limits() -> HandshakeLimits {
    HandshakeLimits::DEFAULT
}

#[tokio::test]
async fn a_workload_certificate_is_verified_and_served_over_http1_and_http2() {
    let pki = pki();
    let running = start(pki.trust.clone(), limits()).await;
    let leaf = mtls_pki::svid(&pki.root, ID);

    let mut one = h1(&running, Some(identity(&leaf, &[])))
        .await
        .expect("connects");
    let (status, body) = get1(&mut one, "/v1/who", None).await.expect("answered");
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.starts_with(&format!("mtls|{ID}|x509:{ID}#")), "{body}");

    // HTTP/2: several streams at once on one connection.
    let mut two = h2(&running, Some(identity(&leaf, &[])))
        .await
        .expect("connects");
    let mut streams = Vec::new();
    for _ in 0..8 {
        let mut sender = two.clone();
        streams.push(tokio::spawn(
            async move { get2(&mut sender, "/v1/who").await },
        ));
    }
    for stream in streams {
        let (status, body) = stream.await.expect("joined").expect("answered");
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    let (status, _) = get2(&mut two, "/v1/who").await.expect("answered");
    assert_eq!(status, StatusCode::OK);
    running.shutdown.cancel();
}

#[tokio::test]
async fn an_rsa_2048_chain_through_two_intermediates_is_served() {
    let root = Ca::root("example.org RSA root", RSA2048, 30);
    let trust = TestTrust::new();
    trust.trust("tenant-a", TD, "idp-a", vec![root.authority()]);
    let running = start(trust, limits()).await;
    let i1 = root.intermediate("rsa i1", RSA2048);
    let i2 = i1.intermediate("rsa i2", RSA2048);
    let leaf = mtls_pki::svid_with(
        &i2,
        ID,
        RSA2048,
        time::Duration::seconds(10),
        time::Duration::minutes(30),
    );
    let mut sender = h1(&running, Some(identity(&leaf, &[&i2, &i1])))
        .await
        .expect("connects");
    let (status, body) = get1(&mut sender, "/v1/who", None).await.expect("answered");
    assert_eq!(status, StatusCode::OK, "{body}");
    running.shutdown.cancel();
}

#[tokio::test]
async fn only_tls_1_3_is_spoken() {
    let pki = pki();
    let running = start(pki.trust.clone(), limits()).await;
    let leaf = mtls_pki::svid(&pki.root, ID);
    let (chain, key) = identity(&leaf, &[]);
    let mut roots = rustls::RootCertStore::empty();
    roots.add(running.server_ca.der.clone()).expect("root");
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS12])
    .expect("tls 1.2")
    .with_root_certificates(roots)
    .with_client_auth_cert(chain, key)
    .expect("client cert");
    let refused = mtls_pki::connect(running.addr, Arc::new(config)).await;
    assert!(refused.is_err(), "a TLS 1.2 handshake must fail");
    running.shutdown.cancel();
}

#[tokio::test]
async fn a_connection_without_a_client_certificate_is_never_served() {
    let pki = pki();
    let running = start(pki.trust.clone(), limits()).await;
    let outcome = match h1(&running, None).await {
        Err(_) => Err("handshake".to_string()),
        Ok(mut sender) => get1(&mut sender, "/v1/who", None).await,
    };
    assert!(
        outcome.is_err(),
        "served without a certificate: {outcome:?}"
    );
    running.shutdown.cancel();
}

#[tokio::test]
async fn a_certificate_of_no_tenants_authority_fails_the_handshake() {
    let pki = pki();
    let running = start(pki.trust.clone(), limits()).await;
    let stranger = Ca::root("nobody's root", P256, 30);
    let leaf = mtls_pki::svid(&stranger, ID);
    let outcome = match h1(&running, Some(identity(&leaf, &[]))).await {
        Err(_) => Err("handshake".to_string()),
        Ok(mut sender) => get1(&mut sender, "/v1/who", None).await,
    };
    assert!(outcome.is_err(), "served: {outcome:?}");
    running.shutdown.cancel();
}

/// Records the CA names the server's CertificateRequest carried.
#[derive(Debug)]
struct HintRecorder {
    seen: std::sync::Mutex<Vec<usize>>,
    key: Arc<rustls::sign::CertifiedKey>,
}

impl rustls::client::ResolvesClientCert for HintRecorder {
    fn resolve(
        &self,
        root_hint_subjects: &[&[u8]],
        _sigschemes: &[rustls::SignatureScheme],
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        self.seen
            .lock()
            .expect("lock")
            .push(root_hint_subjects.len());
        Some(self.key.clone())
    }

    fn has_certs(&self) -> bool {
        true
    }
}

#[tokio::test]
async fn the_certificate_request_names_no_authority_and_no_session_is_resumed() {
    let pki = pki();
    let running = start(pki.trust.clone(), limits()).await;
    let leaf = mtls_pki::svid(&pki.root, ID);
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let signing = provider
        .key_provider
        .load_private_key(leaf.key_der())
        .expect("key");
    let recorder = Arc::new(HintRecorder {
        seen: std::sync::Mutex::new(Vec::new()),
        key: Arc::new(rustls::sign::CertifiedKey::new(
            vec![leaf.der.clone()],
            signing,
        )),
    });
    let mut roots = rustls::RootCertStore::empty();
    roots.add(running.server_ca.der.clone()).expect("root");
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls 1.3")
        .with_root_certificates(roots)
        .with_client_cert_resolver(recorder.clone());
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config.resumption = rustls::client::Resumption::in_memory_sessions(16);
    let config = Arc::new(config);

    for attempt in 0..3 {
        let stream = mtls_pki::connect(running.addr, config.clone())
            .await
            .expect("connects");
        // A ticket the server sent would be read with the first response.
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .expect("http");
        let watched = tokio::spawn(connection);
        let (status, _) = get1(&mut sender, "/v1/who", None).await.expect("answered");
        assert_eq!(status, StatusCode::OK);
        drop(sender);
        let _ = watched.await;
        let next = mtls_pki::connect(running.addr, config.clone())
            .await
            .expect("connects");
        assert_eq!(
            next.get_ref().1.handshake_kind(),
            Some(rustls::HandshakeKind::Full),
            "attempt {attempt}: the server resumed a session"
        );
    }
    let seen = recorder.seen.lock().expect("lock").clone();
    assert!(!seen.is_empty());
    assert!(
        seen.iter().all(|n| *n == 0),
        "CA names in the CertificateRequest: {seen:?}"
    );
    running.shutdown.cancel();
}

#[tokio::test]
async fn a_chain_over_the_limits_fails_the_handshake() {
    let pki = pki();
    // Three certificates at most.
    let limits = HandshakeLimits {
        max_chain_certificates: 3,
        ..HandshakeLimits::DEFAULT
    };
    let running = start(pki.trust.clone(), limits).await;
    let i1 = pki.root.intermediate("i1", P256);
    let i2 = i1.intermediate("i2", P256);
    let i3 = i2.intermediate("i3", P256);
    let short = mtls_pki::svid(&i2, ID);
    let mut sender = h1(&running, Some(identity(&short, &[&i2, &i1])))
        .await
        .expect("connects");
    let (status, body) = get1(&mut sender, "/v1/who", None).await.expect("answered");
    assert_eq!(status, StatusCode::OK, "{body}");

    let long = mtls_pki::svid(&i3, ID);
    let outcome = match h1(&running, Some(identity(&long, &[&i3, &i2, &i1]))).await {
        Err(_) => Err("handshake".to_string()),
        Ok(mut sender) => get1(&mut sender, "/v1/who", None).await,
    };
    assert!(
        outcome.is_err(),
        "a 4-certificate chain was served: {outcome:?}"
    );
    running.shutdown.cancel();
}

#[tokio::test]
async fn six_hundred_slow_handshakes_leave_the_listener_answering() {
    let pki = pki();
    let limits = HandshakeLimits {
        handshake_timeout: Duration::from_millis(1_000),
        max_handshakes_in_flight: 512,
        ..HandshakeLimits::DEFAULT
    };
    let running = start(pki.trust.clone(), limits).await;
    let mut stalled = Vec::new();
    for _ in 0..600 {
        stalled.push(
            tokio::net::TcpStream::connect(running.addr)
                .await
                .expect("a TCP connection"),
        );
    }
    // Over the 512 in flight, connections are closed at once.
    let mut closed_at_once = 0;
    for stream in &mut stalled[512..] {
        let mut byte = [0u8; 1];
        if let Ok(Ok(0)) =
            tokio::time::timeout(Duration::from_millis(500), stream.read(&mut byte)).await
        {
            closed_at_once += 1;
        }
    }
    assert!(
        closed_at_once >= 80,
        "closed at once: {closed_at_once} of 88"
    );

    // The stalled handshakes time out; a real client is then served.
    tokio::time::sleep(Duration::from_millis(1_300)).await;
    let leaf = mtls_pki::svid(&pki.root, ID);
    let mut sender = h1(&running, Some(identity(&leaf, &[])))
        .await
        .expect("connects");
    let (status, body) = get1(&mut sender, "/v1/who", None).await.expect("answered");
    assert_eq!(status, StatusCode::OK, "{body}");
    // And the stalled ones were dropped by the timeout.
    let mut dropped = 0;
    for stream in &mut stalled[..512] {
        let mut byte = [0u8; 1];
        if let Ok(Ok(0) | Err(_)) =
            tokio::time::timeout(Duration::from_millis(200), stream.read(&mut byte)).await
        {
            dropped += 1;
        }
    }
    assert!(dropped >= 500, "dropped by the timeout: {dropped} of 512");
    running.shutdown.cancel();
}

#[tokio::test]
async fn the_connection_cap_closes_a_connection_over_it() {
    let pki = pki();
    let limits = HandshakeLimits {
        max_connections: 64,
        ..HandshakeLimits::DEFAULT
    };
    let running = start(pki.trust.clone(), limits).await;
    let leaf = mtls_pki::svid(&pki.root, ID);
    let mut open = Vec::new();
    for _ in 0..64 {
        let mut sender = h1(&running, Some(identity(&leaf, &[])))
            .await
            .expect("connects");
        let (status, _) = get1(&mut sender, "/v1/who", None).await.expect("answered");
        assert_eq!(status, StatusCode::OK);
        open.push(sender);
    }
    let over = match h1(&running, Some(identity(&leaf, &[]))).await {
        Err(_) => Err("closed".to_string()),
        Ok(mut sender) => get1(&mut sender, "/v1/who", None).await,
    };
    assert!(over.is_err(), "the 65th connection was served: {over:?}");
    // One closes; a new one is served.
    drop(open.pop());
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut sender = h1(&running, Some(identity(&leaf, &[])))
        .await
        .expect("connects");
    assert_eq!(
        get1(&mut sender, "/v1/who", None)
            .await
            .expect("answered")
            .0,
        StatusCode::OK
    );
    running.shutdown.cancel();
}

#[tokio::test]
async fn a_certificate_expiring_mid_connection_refuses_the_next_request_and_closes_it() {
    let pki = pki();
    let running = start(pki.trust.clone(), limits()).await;
    let leaf = mtls_pki::svid_with(
        &pki.root,
        ID,
        P256,
        time::Duration::seconds(1),
        time::Duration::seconds(4),
    );
    let mut sender = h2(&running, Some(identity(&leaf, &[])))
        .await
        .expect("connects");
    let (status, body) = get2(&mut sender, "/v1/who").await.expect("answered");
    assert_eq!(status, StatusCode::OK, "{body}");
    tokio::time::sleep(Duration::from_millis(3_500)).await;
    let (status, body) = get2(&mut sender, "/v1/who").await.expect("answered");
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body, "certificate_validity");
    // Closed after that response (HTTP/2 GOAWAY).
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        get2(&mut sender, "/v1/who").await.is_err(),
        "the connection stayed open"
    );
    running.shutdown.cancel();
}

#[tokio::test]
async fn a_bundle_rotation_refuses_an_open_connection_and_new_handshakes_of_the_old_root() {
    let pki = pki();
    let running = start(pki.trust.clone(), limits()).await;
    let leaf = mtls_pki::svid(&pki.root, ID);
    let mut sender = h1(&running, Some(identity(&leaf, &[])))
        .await
        .expect("connects");
    assert_eq!(
        get1(&mut sender, "/v1/who", None)
            .await
            .expect("answered")
            .0,
        StatusCode::OK
    );

    let rotated = Ca::root("example.org root 2", P256, 30);
    pki.trust.rotate("idp-a", vec![rotated.authority()]);
    let (status, body) = get1(&mut sender, "/v1/who", None).await.expect("answered");
    assert_eq!(
        (status, body.as_str()),
        (StatusCode::UNAUTHORIZED, "certificate_chain_untrusted")
    );
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        get1(&mut sender, "/v1/who", None).await.is_err(),
        "the connection stayed open"
    );

    // A new handshake with the old root's leaf: no authority of the union.
    let outcome = match h1(&running, Some(identity(&leaf, &[]))).await {
        Err(_) => Err("handshake".to_string()),
        Ok(mut sender) => get1(&mut sender, "/v1/who", None).await,
    };
    assert!(
        outcome.is_err(),
        "the old root's leaf was served: {outcome:?}"
    );
    // The new root's is.
    let new_leaf = mtls_pki::svid(&rotated, ID);
    let mut sender = h1(&running, Some(identity(&new_leaf, &[])))
        .await
        .expect("connects");
    assert_eq!(
        get1(&mut sender, "/v1/who", None)
            .await
            .expect("answered")
            .0,
        StatusCode::OK
    );
    running.shutdown.cancel();
}

#[tokio::test]
async fn a_distrusted_trust_domain_refuses_the_next_request_and_a_stale_one_answers_503() {
    let pki = pki();
    let running = start(pki.trust.clone(), limits()).await;
    let leaf = mtls_pki::svid(&pki.root, ID);

    let mut stale = h1(&running, Some(identity(&leaf, &[])))
        .await
        .expect("connects");
    let mut distrusted = h2(&running, Some(identity(&leaf, &[])))
        .await
        .expect("connects");
    assert_eq!(
        get1(&mut stale, "/v1/who", None).await.expect("answered").0,
        StatusCode::OK
    );
    assert_eq!(
        get2(&mut distrusted, "/v1/who").await.expect("answered").0,
        StatusCode::OK
    );

    pki.trust.set_state("idp-a", State::Unavailable);
    let (status, body) = get1(&mut stale, "/v1/who", None).await.expect("answered");
    assert_eq!(
        (status, body.as_str()),
        (StatusCode::SERVICE_UNAVAILABLE, "TRUST_BUNDLE_UNAVAILABLE")
    );
    // An outage does not close the connection.
    pki.trust.set_state("idp-a", State::Ok);
    assert_eq!(
        get1(&mut stale, "/v1/who", None).await.expect("answered").0,
        StatusCode::OK
    );

    pki.trust.set_state("idp-a", State::Distrusted);
    let (status, body) = get2(&mut distrusted, "/v1/who").await.expect("answered");
    assert_eq!(
        (status, body.as_str()),
        (
            StatusCode::UNAUTHORIZED,
            "certificate_trust_domain_distrusted"
        )
    );
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        get2(&mut distrusted, "/v1/who").await.is_err(),
        "the connection stayed open"
    );
    running.shutdown.cancel();
}

#[tokio::test]
async fn a_websocket_upgrade_works_over_the_mtls_listener() {
    let pki = pki();
    let running = start(pki.trust.clone(), limits()).await;
    let leaf = mtls_pki::svid(&pki.root, ID);
    let mut sender = h1(&running, Some(identity(&leaf, &[])))
        .await
        .expect("connects");
    sender.ready().await.expect("ready");
    let request = Request::get("/v1/ws")
        .header("host", "localhost")
        .header("connection", "upgrade")
        .header("upgrade", "websocket")
        .header("sec-websocket-version", "13")
        .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
        .body(Empty::new())
        .expect("request");
    let response = sender.send_request(request).await.expect("answered");
    assert_eq!(response.status(), StatusCode::SWITCHING_PROTOCOLS);
    let upgraded = hyper::upgrade::on(response).await.expect("upgraded");
    let mut io = TokioIo::new(upgraded);
    // One masked text frame "hi".
    let mask = [1u8, 2, 3, 4];
    let payload: Vec<u8> = b"hi"
        .iter()
        .zip(mask.iter().cycle())
        .map(|(b, m)| b ^ m)
        .collect();
    let mut frame = vec![0x81, 0x80 | 2];
    frame.extend(mask);
    frame.extend(payload);
    io.write_all(&frame).await.expect("sent");
    let mut header = [0u8; 2];
    io.read_exact(&mut header).await.expect("frame");
    assert_eq!(header[0], 0x81);
    let mut text = vec![0u8; usize::from(header[1] & 0x7f)];
    io.read_exact(&mut text).await.expect("payload");
    assert_eq!(text, b"echo:hi");
    running.shutdown.cancel();
}

#[tokio::test]
async fn a_changed_server_certificate_is_used_for_new_connections_and_a_broken_one_is_not() {
    let pki = pki();
    let running = start(pki.trust.clone(), limits()).await;
    let leaf = mtls_pki::svid(&pki.root, ID);
    let first = mtls_pki::client_config(
        &running.server_ca,
        Some(identity(&leaf, &[])),
        &[b"http/1.1"],
    );
    let stream = mtls_pki::connect(running.addr, first.clone())
        .await
        .expect("connects");
    let before = stream
        .get_ref()
        .1
        .peer_certificates()
        .expect("server chain")[0]
        .clone();
    drop(stream);

    // A broken file: the current certificate stays.
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    running.dir.write(
        "server.pem",
        "-----BEGIN CERTIFICATE-----\nnot base64\n-----END CERTIFICATE-----\n",
    );
    assert!(!running.tls.reload_if_changed());
    let stream = mtls_pki::connect(running.addr, first.clone())
        .await
        .expect("connects");
    assert_eq!(
        stream.get_ref().1.peer_certificates().expect("chain")[0],
        before
    );
    drop(stream);

    // A new certificate of the same CA: new connections get it.
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    let renewed = mtls_pki::server(&running.server_ca, &["localhost"]);
    mtls_pki::server_files(&running.dir, "server", &renewed, &[]);
    assert!(running.tls.reload_if_changed());
    let stream = mtls_pki::connect(running.addr, first)
        .await
        .expect("connects");
    let after = stream.get_ref().1.peer_certificates().expect("chain")[0].clone();
    assert_eq!(after, renewed.der);
    assert_ne!(after, before);
    running.shutdown.cancel();
}

#[tokio::test]
async fn a_graceful_stop_drains_a_request_in_flight_and_accepts_nothing_new() {
    let pki = pki();
    let running = start(pki.trust.clone(), limits()).await;
    let leaf = mtls_pki::svid(&pki.root, ID);
    let mut sender = h1(&running, Some(identity(&leaf, &[])))
        .await
        .expect("connects");
    let in_flight = tokio::spawn(async move { get1(&mut sender, "/v1/slow", None).await });
    tokio::time::sleep(Duration::from_millis(150)).await;
    running.shutdown.cancel();
    let (status, body) = in_flight
        .await
        .expect("joined")
        .expect("drained, not dropped");
    assert_eq!((status, body.as_str()), (StatusCode::OK, "slow"));
    tokio::time::timeout(Duration::from_secs(5), running.served)
        .await
        .expect("the listener returned after the drain")
        .expect("joined");
    assert!(
        tokio::net::TcpStream::connect(running.addr).await.is_err()
            || h1_refused(&running.server_ca, running.addr, &leaf).await,
        "a new connection was accepted after the stop"
    );
}

async fn h1_refused(server_ca: &Ca, addr: SocketAddr, leaf: &Leaf) -> bool {
    let config = mtls_pki::client_config(server_ca, Some(identity(leaf, &[])), &[b"http/1.1"]);
    mtls_pki::connect(addr, config).await.is_err()
}
