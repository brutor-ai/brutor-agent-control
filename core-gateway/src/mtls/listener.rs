// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # The TLS listeners' accept loop
//!
//! Each accepted TCP connection of the mTLS or proxy listener:
//!
//! 1. takes a connection slot (`BRUTOR_GATEWAY_MTLS_MAX_CONNECTIONS`) and a
//!    handshake slot (`BRUTOR_GATEWAY_MTLS_MAX_HANDSHAKES_IN_FLIGHT`); with
//!    either full it is closed at once;
//! 2. runs the TLS handshake under `BRUTOR_GATEWAY_MTLS_HANDSHAKE_TIMEOUT_MS`
//!    (a handshake not done in time is dropped), with the listener's
//!    current configuration ([`super::server_config::ListenerTls`]);
//! 3. establishes what the connection is: on the mTLS listener the
//!    workload's [`super::VerifiedPeer`] (the X.509-SVID profile judged
//!    once), on the proxy listener the pinned [`super::ProxyPeer`];
//! 4. serves the application router on it through
//!    `routes::request::connection_service`: HTTP/1.1 or HTTP/2 as ALPN
//!    chose, upgrades included (WebSocket routes keep working).
//!
//! A connection is closed after its current response when a request on it
//! found its certificate expired, distrusted, denied or revoked
//! ([`super::ConnectionState::close_after_response`]). On stop, the
//! listener stops accepting, handshakes in progress are dropped, and every
//! connection drains (HTTP/2 GOAWAY, HTTP/1 after the current response)
//! before [`serve`] returns.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder;
use hyper_util::service::TowerToHyperService;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, mpsc};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;

use super::server_config::ListenerTls;
use super::{ConnectionState, HandshakeLimits, Listener, VerifiedPeer};
use crate::routes::request::connection_service;

/// A TLS listener ready to serve: its socket, its TLS and its limits.
pub struct TlsListener {
    tcp: TcpListener,
    tls: Arc<ListenerTls>,
    limits: HandshakeLimits,
}

impl TlsListener {
    pub fn new(tcp: TcpListener, tls: Arc<ListenerTls>, limits: HandshakeLimits) -> Self {
        Self { tcp, tls, limits }
    }

    /// The address it is bound to.
    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.tcp.local_addr()
    }

    /// Which listener it is.
    pub fn listener(&self) -> Listener {
        self.tls.listener()
    }

    /// Serve `router` until `shutdown` fires, then drain every connection.
    pub async fn serve(self, router: Router, shutdown: CancellationToken) {
        serve(self, router, shutdown).await;
    }
}

/// Why a TCP connection was closed before it was served, as the metric
/// labels it.
fn refuse(listener: Listener, limit: &'static str) {
    metrics::counter!(
        "brutor_tls_listener_connections_refused_total",
        "listener" => listener.as_str(),
        "limit" => limit
    )
    .increment(1);
}

/// The accept loop; see the module documentation.
pub async fn serve(listener: TlsListener, router: Router, shutdown: CancellationToken) {
    let TlsListener { tcp, tls, limits } = listener;
    let kind = tls.listener();
    let connections = Arc::new(Semaphore::new(limits.max_connections));
    let handshakes = Arc::new(Semaphore::new(limits.max_handshakes_in_flight));
    // Every connection task holds a sender; the drain waits until all are
    // dropped.
    let (alive, mut drained) = mpsc::channel::<()>(1);
    // The files are looked at every minute while the listener runs.
    let reload = {
        let tls = tls.clone();
        let shutdown = shutdown.clone();
        tokio::spawn(async move {
            let mut every = tokio::time::interval(super::server_config::RELOAD_POLL);
            every.tick().await;
            loop {
                tokio::select! {
                    () = shutdown.cancelled() => break,
                    _ = every.tick() => {
                        let tls = tls.clone();
                        // File reads off the reactor.
                        let _ = tokio::task::spawn_blocking(move || tls.reload_if_changed()).await;
                    }
                }
            }
        })
    };

    loop {
        let accepted = tokio::select! {
            () = shutdown.cancelled() => break,
            accepted = tcp.accept() => accepted,
        };
        let (stream, peer) = match accepted {
            Ok(accepted) => accepted,
            Err(error) => {
                // A transient accept error (out of descriptors, a reset
                // before accept) must not stop the listener.
                tracing::debug!(listener = kind.as_str(), %error, "accept failed");
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                continue;
            }
        };
        let Ok(connection_slot) = connections.clone().try_acquire_owned() else {
            refuse(kind, "max_connections");
            drop(stream);
            continue;
        };
        let Ok(handshake_slot) = handshakes.clone().try_acquire_owned() else {
            refuse(kind, "max_handshakes_in_flight");
            drop(stream);
            continue;
        };
        let tls = tls.clone();
        let router = router.clone();
        let shutdown = shutdown.clone();
        let alive = alive.clone();
        tokio::spawn(async move {
            let _alive = alive;
            let _connection_slot = connection_slot;
            connection(stream, peer, &tls, limits, router, shutdown, handshake_slot).await;
        });
    }

    reload.abort();
    drop(alive);
    // Every connection drains (each saw the shutdown token).
    let _ = drained.recv().await;
}

/// One accepted connection: the handshake, then the service.
async fn connection(
    stream: TcpStream,
    peer: SocketAddr,
    tls: &ListenerTls,
    limits: HandshakeLimits,
    router: Router,
    shutdown: CancellationToken,
    handshake_slot: tokio::sync::OwnedSemaphorePermit,
) {
    let kind = tls.listener();
    let _ = stream.set_nodelay(true);
    let acceptor = TlsAcceptor::from(tls.current());
    let handshake = tokio::time::timeout(limits.handshake_timeout, acceptor.accept(stream));
    let stream = tokio::select! {
        () = shutdown.cancelled() => return,
        done = handshake => match done {
            Ok(Ok(stream)) => stream,
            Ok(Err(_)) => {
                metrics::counter!(
                    "brutor_tls_listener_handshakes_failed_total",
                    "listener" => kind.as_str()
                )
                .increment(1);
                return;
            }
            Err(_) => {
                refuse(kind, "handshake_timeout");
                return;
            }
        },
    };
    drop(handshake_slot);

    let state = Arc::new(ConnectionState::new());
    let certificates = stream.get_ref().1.peer_certificates().unwrap_or(&[]);
    let service = match kind {
        Listener::Mtls => {
            let verified = VerifiedPeer::from_handshake(certificates, &limits, state.clone());
            connection_service(router, peer, kind, Some(Arc::new(verified)), None)
        }
        Listener::Proxy => {
            let (Some(leaf), Some(verifier)) = (certificates.first(), tls.proxy_verifier()) else {
                return;
            };
            let Some(pinned) = verifier.peer_of(leaf) else {
                // The pins changed between the handshake and now, and none
                // matches any more: never served unpinned.
                return;
            };
            let service = connection_service(router, peer, kind, None, Some(Arc::new(pinned)));
            // The pins are asked again at every request: a proxy removed
            // from the pins file while connected is refused from its next
            // request on, and the connection is closed after that answer.
            service.layer(axum::middleware::from_fn_with_state(
                PinnedConnection {
                    verifier: verifier.clone(),
                    leaf: leaf.clone().into_owned(),
                    state: state.clone(),
                },
                still_pinned,
            ))
        }
        // A TLS listener is never the plain one.
        Listener::Plain => return,
    };

    let mut builder = Builder::new(TokioExecutor::new());
    builder.http2().enable_connect_protocol();
    let connection = builder
        .serve_connection_with_upgrades(TokioIo::new(stream), TowerToHyperService::new(service));
    tokio::pin!(connection);
    let mut stopping = false;
    loop {
        tokio::select! {
            _ = connection.as_mut() => break,
            () = shutdown.cancelled(), if !stopping => {
                stopping = true;
                connection.as_mut().graceful_shutdown();
            }
            () = state.closing(), if !stopping => {
                stopping = true;
                connection.as_mut().graceful_shutdown();
            }
        }
    }
}

/// A proxy-listener connection's peer, judged against the pins at each
/// request.
#[derive(Clone)]
struct PinnedConnection {
    verifier: Arc<super::proxy_verifier::ProxyClientVerifier>,
    leaf: rustls::pki_types::CertificateDer<'static>,
    state: Arc<ConnectionState>,
}

/// The pin check of every request on a proxy-listener connection: a proxy
/// that no pin matches any more is answered `403 proxy_peer_not_pinned` and
/// its connection is closed after that answer.
async fn still_pinned(
    axum::extract::State(connection): axum::extract::State<PinnedConnection>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    if connection.verifier.peer_of(&connection.leaf).is_some() {
        return next.run(request).await;
    }
    connection.state.close_after_response();
    metrics::counter!("brutor_proxy_listener_requests_refused_total", "reason" => "proxy_peer_not_pinned")
        .increment(1);
    crate::routes::request::coded_refusal(
        axum::http::StatusCode::FORBIDDEN,
        "proxy_peer_not_pinned",
        "the reverse proxy this connection comes from is no longer pinned \
         (BRUTOR_GATEWAY_PROXY_CLIENT_IDS_FILE); the connection is closed",
    )
}

/// Why a TLS listener could not be set up at start: the variable at fault,
/// never a file's content.
#[derive(Debug)]
pub struct StartRefusal(pub String);

impl std::fmt::Display for StartRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for StartRefusal {}

fn refusal(listener: &str, error: super::server_config::SetupError) -> StartRefusal {
    use super::server_config::{IdentityError, SetupError};
    let (cert, key, ca) = match listener {
        "proxy" => (
            "BRUTOR_GATEWAY_PROXY_CERT_FILE",
            "BRUTOR_GATEWAY_PROXY_KEY_FILE",
            "BRUTOR_GATEWAY_PROXY_CLIENT_CA_FILE",
        ),
        _ => (
            "BRUTOR_GATEWAY_MTLS_CERT_FILE",
            "BRUTOR_GATEWAY_MTLS_KEY_FILE",
            "",
        ),
    };
    StartRefusal(match error {
        SetupError::Identity(IdentityError::Certificate) => {
            format!("{cert} is not a readable PEM certificate chain")
        }
        SetupError::Identity(IdentityError::Key | IdentityError::Mismatch) => {
            format!("{key} is not the readable PEM private key of {cert}'s leaf")
        }
        SetupError::ProxyCa => {
            format!("{ca} is not a readable PEM file of 1 to 50 CA certificates")
        }
        SetupError::ProxyPins(problem) => format!(
            "BRUTOR_GATEWAY_PROXY_CLIENT_IDS_FILE is not valid: {}",
            problem.problem()
        ),
        SetupError::Tls => format!("the {listener} listener's TLS configuration was refused"),
    })
}

/// Bind the TLS listeners `tls` configures (none, the mTLS one, the proxy
/// one or both), each with its configuration built; logs the start line of
/// each (counts only). A file that no longer parses or an address that
/// cannot be bound refuses the start.
pub async fn bind_all(
    tls: &crate::config::tls::TlsSettings,
    trust: Arc<dyn super::CertificateTrust>,
) -> anyhow::Result<Vec<TlsListener>> {
    let mut listeners = Vec::new();
    if let Some(mtls) = &tls.mtls {
        let config = ListenerTls::mtls(
            mtls.cert_file.clone(),
            mtls.key_file.clone(),
            trust,
            tls.limits,
        )
        .map_err(|e| refusal("mtls", e))?;
        let tcp = TcpListener::bind(mtls.listen_addr).await?;
        let (domains, authorities) = config.union_counts().unwrap_or((0, 0));
        tracing::info!(
            "mTLS listener on {}: {domains} trust domains, {authorities} authorities",
            mtls.listen_addr
        );
        if authorities == 0 {
            tracing::warn!(
                "the mTLS listener has no trust bundle authority yet: every handshake fails \
                 until a spiffe identity provider's bundle is loaded"
            );
        }
        listeners.push(TlsListener::new(tcp, Arc::new(config), tls.limits));
    }
    if let Some(proxy) = &tls.proxy {
        let config = ListenerTls::proxy(
            proxy.cert_file.clone(),
            proxy.key_file.clone(),
            proxy.client_ca_file.clone(),
            proxy.client_ids_file.clone(),
            tls.limits,
        )
        .map_err(|e| refusal("proxy", e))?;
        let tcp = TcpListener::bind(proxy.listen_addr).await?;
        tracing::info!(
            "proxy listener on {}: forwarded client certificates ({}) from {} pinned proxy \
             identities",
            proxy.listen_addr,
            tls.forwarded_client_cert.as_str(),
            proxy.client_ids.len()
        );
        listeners.push(TlsListener::new(tcp, Arc::new(config), tls.limits));
    }
    Ok(listeners)
}
