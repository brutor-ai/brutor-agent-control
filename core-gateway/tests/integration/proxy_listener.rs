// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The proxy listener: the only listener a forwarded client certificate may
//! be read on, so its TLS peer must be the proxy the operator pinned. A
//! client certificate that chains to a proxy CA and matches a pin (`uri:`,
//! `dns:`, `x5t#S256:`) is served, with its pin and TCP address on the
//! request's `Caller`; one that chains but matches no pin, one of another
//! CA with a matching name, and one presenting nothing fail the handshake.
//! The CA file and the pins file apply from the next handshake when they
//! change; a pin removed from the file also refuses the next request on an
//! open connection of that proxy, which is then closed; a pins file that
//! no longer parses keeps the pins in force. The proxy's own certificate
//! authenticates no agent.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::get;
use base64::Engine as _;
use brutor_gateway_core::mtls::listener::TlsListener;
use brutor_gateway_core::mtls::server_config::ListenerTls;
use brutor_gateway_core::mtls::{HandshakeLimits, ProxyPin};
use brutor_gateway_core::routes::request::Caller;
use brutor_gateway_core::services::SharedState;
use sha2::Digest as _;
use tokio_util::sync::CancellationToken;

use super::mtls_listener::mtls_pki::{self, Ca, Leaf, P256, TempDir};
use super::mtls_listener::{H1, get1, identity};

/// What a request on the proxy listener saw.
async fn hop(caller: Caller) -> impl IntoResponse {
    let hop = caller.proxy_hop().map_or("none".to_string(), |h| {
        format!("{}@{}", h.peer.pin, h.tcp_peer)
    });
    let certificate = if caller.certificate().is_some() {
        "certificate"
    } else {
        "none"
    };
    format!("{}|{hop}|{certificate}", caller.listener().as_str())
}

struct Proxy {
    addr: SocketAddr,
    shutdown: CancellationToken,
    tls: Arc<ListenerTls>,
    server_ca: Ca,
    proxy_ca: Ca,
    dir: TempDir,
}

/// The text of a pins file holding `pins`.
fn pins_text(pins: &[ProxyPin]) -> String {
    let mut text = String::from("# proxies of this test\n\n");
    for pin in pins {
        text.push_str(&format!("{pin}\n"));
    }
    text
}

async fn start(pins: Vec<ProxyPin>) -> Proxy {
    let server_ca = Ca::root("gateway server CA", P256, 30);
    let proxy_ca = Ca::root("proxy client CA", P256, 30);
    let dir = TempDir::new();
    let leaf = mtls_pki::server(&server_ca, &["localhost", "127.0.0.1"]);
    let (cert, key) = mtls_pki::server_files(&dir, "proxy-listener", &leaf, &[]);
    let ca_file = dir.write("proxy-ca.pem", &proxy_ca.pem());
    let pins_file = dir.write("proxy-pins.txt", &pins_text(&pins));
    let tls = Arc::new(
        ListenerTls::proxy(cert, key, ca_file, pins_file, HandshakeLimits::DEFAULT)
            .expect("the proxy listener's TLS"),
    );
    let tcp = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = tcp.local_addr().expect("addr");
    let shutdown = CancellationToken::new();
    let state: SharedState =
        Arc::new(brutor_gateway_core::services::cache::invalidation_rig::bare_state());
    let app = Router::new().route("/v1/hop", get(hop)).with_state(state);
    tokio::spawn(
        TlsListener::new(tcp, tls.clone(), HandshakeLimits::DEFAULT).serve(app, shutdown.clone()),
    );
    Proxy {
        addr,
        shutdown,
        tls,
        server_ca,
        proxy_ca,
        dir,
    }
}

async fn connect(proxy: &Proxy, client: Option<&Leaf>) -> Result<H1, String> {
    let config = mtls_pki::client_config(
        &proxy.server_ca,
        client.map(|leaf| identity(leaf, &[])),
        &[b"http/1.1"],
    );
    let stream = mtls_pki::connect(proxy.addr, config)
        .await
        .map_err(|e| e.to_string())?;
    let (sender, connection) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream))
            .await
            .map_err(|e| e.to_string())?;
    tokio::spawn(connection);
    Ok(sender)
}

/// The answer of `GET /v1/hop`, or why there was none.
async fn ask(proxy: &Proxy, client: Option<&Leaf>) -> Result<(StatusCode, String), String> {
    let mut sender = connect(proxy, client).await?;
    get1(&mut sender, "/v1/hop", None).await
}

fn x5t(leaf: &Leaf) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sha2::Sha256::digest(&leaf.der))
}

#[tokio::test]
async fn a_pinned_proxy_is_served_with_its_pin_and_address_and_no_certificate() {
    let probe = start(vec![ProxyPin::Dns("never.example".into())]).await;
    let by_dns = mtls_pki::proxy_client(&probe.proxy_ca, &["envoy.internal"], &[]);
    let by_uri = mtls_pki::proxy_client(&probe.proxy_ca, &[], &["spiffe://example.org/envoy"]);
    let by_x5t = mtls_pki::proxy_client(&probe.proxy_ca, &["other.internal"], &[]);
    probe
        .tls
        .proxy_verifier()
        .expect("a proxy verifier")
        .set_pins(vec![
            ProxyPin::Dns("envoy.internal".into()),
            ProxyPin::Uri("spiffe://example.org/envoy".into()),
            ProxyPin::Thumbprint(x5t(&by_x5t)),
        ]);
    for (leaf, pin) in [
        (&by_dns, "dns:envoy.internal".to_string()),
        (&by_uri, "uri:spiffe://example.org/envoy".to_string()),
        (&by_x5t, format!("x5t#S256:{}", x5t(&by_x5t))),
    ] {
        let (status, body) = ask(&probe, Some(leaf)).await.expect("served");
        assert_eq!(status, StatusCode::OK);
        // The hop is the proxy; it presents no agent certificate.
        assert_eq!(body, format!("proxy|{pin}@127.0.0.1|none"));
    }
    probe.shutdown.cancel();
}

#[tokio::test]
async fn a_certificate_of_the_proxy_ca_that_matches_no_pin_fails_the_handshake() {
    let proxy = start(vec![ProxyPin::Dns("envoy.internal".into())]).await;
    let unpinned = mtls_pki::proxy_client(
        &proxy.proxy_ca,
        &["intruder.internal"],
        &["spiffe://example.org/intruder"],
    );
    assert!(
        ask(&proxy, Some(&unpinned)).await.is_err(),
        "an unpinned proxy was served"
    );
    proxy.shutdown.cancel();
}

#[tokio::test]
async fn a_certificate_of_another_ca_with_a_pinned_name_fails_the_handshake() {
    let proxy = start(vec![ProxyPin::Dns("envoy.internal".into())]).await;
    let other_ca = Ca::root("another CA", P256, 30);
    let impostor = mtls_pki::proxy_client(&other_ca, &["envoy.internal"], &[]);
    assert!(
        ask(&proxy, Some(&impostor)).await.is_err(),
        "another CA's certificate was served"
    );
    assert!(
        ask(&proxy, None).await.is_err(),
        "a proxy without a certificate was served"
    );
    proxy.shutdown.cancel();
}

#[tokio::test]
async fn a_removed_pin_refuses_the_next_handshake_and_a_changed_ca_file_applies() {
    let proxy = start(vec![ProxyPin::Dns("envoy.internal".into())]).await;
    let envoy = mtls_pki::proxy_client(&proxy.proxy_ca, &["envoy.internal"], &[]);
    assert_eq!(
        ask(&proxy, Some(&envoy)).await.expect("served").0,
        StatusCode::OK
    );

    let verifier = proxy.tls.proxy_verifier().expect("a proxy verifier");
    verifier.set_pins(vec![ProxyPin::Dns("envoy-2.internal".into())]);
    assert!(
        ask(&proxy, Some(&envoy)).await.is_err(),
        "a removed pin still connects"
    );
    verifier.set_pins(vec![ProxyPin::Dns("envoy.internal".into())]);
    assert_eq!(
        ask(&proxy, Some(&envoy)).await.expect("served").0,
        StatusCode::OK
    );

    // The CA file changes to another CA: the old CA's proxies are refused.
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    let next_ca = Ca::root("proxy client CA 2", P256, 30);
    proxy.dir.write("proxy-ca.pem", &next_ca.pem());
    assert!(proxy.tls.reload_if_changed());
    assert_eq!(verifier.counts(), (1, 1));
    assert!(
        ask(&proxy, Some(&envoy)).await.is_err(),
        "the old CA still verifies"
    );
    let next = mtls_pki::proxy_client(&next_ca, &["envoy.internal"], &[]);
    assert_eq!(
        ask(&proxy, Some(&next)).await.expect("served").0,
        StatusCode::OK
    );

    // A broken CA file keeps the set in force.
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    proxy.dir.write("proxy-ca.pem", "not a PEM file\n");
    assert!(!proxy.tls.reload_if_changed());
    assert_eq!(
        ask(&proxy, Some(&next)).await.expect("served").0,
        StatusCode::OK
    );
    proxy.shutdown.cancel();
}

/// `GET /v1/hop` again on an open connection.
async fn again(sender: &mut H1) -> Result<(StatusCode, String), String> {
    get1(sender, "/v1/hop", None).await
}

#[tokio::test]
async fn a_pin_removed_from_the_file_refuses_the_next_handshake_and_the_next_request_on_an_open_connection()
 {
    let proxy = start(vec![
        ProxyPin::Dns("envoy.internal".into()),
        ProxyPin::Dns("envoy-2.internal".into()),
    ])
    .await;
    let envoy = mtls_pki::proxy_client(&proxy.proxy_ca, &["envoy.internal"], &[]);
    let envoy_2 = mtls_pki::proxy_client(&proxy.proxy_ca, &["envoy-2.internal"], &[]);
    let mut open = connect(&proxy, Some(&envoy)).await.expect("connects");
    let mut stays = connect(&proxy, Some(&envoy_2)).await.expect("connects");
    assert_eq!(again(&mut open).await.expect("served").0, StatusCode::OK);
    assert_eq!(again(&mut stays).await.expect("served").0, StatusCode::OK);

    // envoy.internal leaves the file.
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    proxy.dir.write(
        "proxy-pins.txt",
        &pins_text(&[ProxyPin::Dns("envoy-2.internal".into())]),
    );
    assert!(
        proxy.tls.reload_if_changed(),
        "the pins file was not re-read"
    );
    let verifier = proxy.tls.proxy_verifier().expect("a proxy verifier");
    assert_eq!(verifier.counts(), (1, 1));

    // Its next handshake fails.
    assert!(
        ask(&proxy, Some(&envoy)).await.is_err(),
        "a pin removed from the file still connects"
    );
    // The next request on its open connection is refused, and the
    // connection is closed after that answer.
    let (status, body) = again(&mut open).await.expect("answered");
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(body.contains("proxy_peer_not_pinned"), "{body}");
    assert!(
        again(&mut open).await.is_err(),
        "the connection of an unpinned proxy stayed open"
    );
    // The proxy that is still pinned keeps its connection.
    let (status, body) = again(&mut stays).await.expect("served");
    assert_eq!(
        (status, body.as_str()),
        (StatusCode::OK, "proxy|dns:envoy-2.internal@127.0.0.1|none")
    );
    proxy.shutdown.cancel();
}

#[tokio::test]
async fn a_pins_file_change_that_does_not_parse_keeps_the_pins_in_force() {
    let proxy = start(vec![ProxyPin::Dns("envoy.internal".into())]).await;
    let envoy = mtls_pki::proxy_client(&proxy.proxy_ca, &["envoy.internal"], &[]);
    let mut open = connect(&proxy, Some(&envoy)).await.expect("connects");
    assert_eq!(again(&mut open).await.expect("served").0, StatusCode::OK);
    let verifier = proxy.tls.proxy_verifier().expect("a proxy verifier");
    for broken in [
        "dns:envoy-2.internal\nnot a pin\n",
        "# every pin removed\n",
        "",
    ] {
        tokio::time::sleep(Duration::from_millis(1_100)).await;
        proxy.dir.write("proxy-pins.txt", broken);
        assert!(
            !proxy.tls.reload_if_changed(),
            "a broken pins file was swapped in: {broken:?}"
        );
        assert_eq!(verifier.counts(), (1, 1));
        assert_eq!(again(&mut open).await.expect("served").0, StatusCode::OK);
        assert_eq!(
            ask(&proxy, Some(&envoy)).await.expect("served").0,
            StatusCode::OK
        );
    }
    // A file that parses again applies.
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    proxy.dir.write(
        "proxy-pins.txt",
        &pins_text(&[ProxyPin::Dns("envoy-3.internal".into())]),
    );
    assert!(proxy.tls.reload_if_changed());
    assert!(ask(&proxy, Some(&envoy)).await.is_err());
    // A removed file keeps the pins in force too.
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    std::fs::remove_file(proxy.dir.0.join("proxy-pins.txt")).expect("remove");
    assert!(!proxy.tls.reload_if_changed());
    assert_eq!(verifier.counts(), (1, 1));
    proxy.shutdown.cancel();
}
