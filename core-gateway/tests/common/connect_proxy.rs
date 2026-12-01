// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The egress-proxy tests' forward proxy and destinations. Test code only.
//!
//! [`ConnectProxy`] is a small forward proxy that speaks `CONNECT` and
//! nothing else, as a corporate egress proxy does for HTTPS: over plain TCP
//! or, given the TLS fixture's server certificate, over TLS (an `https://`
//! proxy). It records what it was asked ([`Seen`]): every connection it
//! accepted, each `CONNECT` line with its `Proxy-Authorization` header, the
//! first bytes the client sent through the tunnel (to show they are a TLS
//! record, never the request in plain text) and the TLS handshakes that
//! failed. It can refuse every tunnel with a status of its choice
//! ([`Answer::Status`]) or require one `Proxy-Authorization` value (`407`
//! otherwise).
//!
//! [`https_redirect`] is an HTTPS destination with the fixture's certificate
//! that answers every request `302` to a given location, and [`http_server`]
//! a plain-HTTP one.
//!
//! The same file in the Core Gateway, the KB Connector Sync and the MCP
//! Registry (`tests/common/connect_proxy.rs`, included by path), byte for
//! byte after the licence header. It names nothing of the crate it is
//! compiled into.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// How the proxy answers a `CONNECT`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// Open the tunnel (when the authorization matches, if one is required).
    Tunnel,
    /// Refuse every tunnel with this status.
    Status(u16),
}

/// One `CONNECT` the proxy was asked for.
#[derive(Debug, Clone, Default)]
pub struct Connect {
    /// `host:port`, as the request line named it.
    pub authority: String,
    /// The `Proxy-Authorization` header's value, if one was sent.
    pub proxy_authorization: Option<String>,
    /// The first bytes the client sent through the tunnel (up to 4 KiB).
    pub client_bytes: Vec<u8>,
}

/// What the proxy saw.
#[derive(Debug, Clone, Default)]
pub struct Seen {
    /// Connections accepted (a TLS proxy counts those whose handshake failed
    /// too).
    pub accepted: usize,
    /// The `CONNECT` requests, in order.
    pub connects: Vec<Connect>,
    /// TLS handshakes with a client that failed (a TLS proxy only).
    pub tls_failures: usize,
}

/// A running forward proxy on a loopback port; it runs until the process
/// ends.
pub struct ConnectProxy {
    pub addr: SocketAddr,
    seen: Arc<Mutex<Seen>>,
}

impl ConnectProxy {
    /// A plain-TCP proxy.
    pub fn start(answer: Answer, require: Option<String>) -> Self {
        Self::spawn(None, answer, require)
    }

    /// A proxy that speaks TLS first, with the fixture's server certificate
    /// (`localhost`, `127.0.0.1`).
    pub fn start_tls(cert: &Path, key: &Path, answer: Answer, require: Option<String>) -> Self {
        Self::spawn(Some(server_config(cert, key)), answer, require)
    }

    /// What it saw so far.
    pub fn seen(&self) -> Seen {
        self.seen.lock().unwrap().clone()
    }

    /// `http://127.0.0.1:<port>`, or `https://localhost:<port>` for a TLS
    /// proxy (the name its certificate is for).
    pub fn url(&self, tls: bool) -> String {
        if tls {
            format!("https://localhost:{}", self.addr.port())
        } else {
            format!("http://127.0.0.1:{}", self.addr.port())
        }
    }

    fn spawn(
        tls: Option<Arc<rustls::ServerConfig>>,
        answer: Answer,
        require: Option<String>,
    ) -> Self {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind the proxy");
        listener.set_nonblocking(true).expect("non-blocking");
        let addr = listener.local_addr().expect("the proxy's address");
        let seen = Arc::new(Mutex::new(Seen::default()));
        let state = seen.clone();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .expect("the proxy's runtime");
            runtime.block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener).expect("listener");
                let acceptor = tls.map(tokio_rustls::TlsAcceptor::from);
                loop {
                    let Ok((stream, _)) = listener.accept().await else {
                        continue;
                    };
                    state.lock().unwrap().accepted += 1;
                    let (state, answer, require, acceptor) = (
                        state.clone(),
                        answer.clone(),
                        require.clone(),
                        acceptor.clone(),
                    );
                    tokio::spawn(async move {
                        match acceptor {
                            Some(acceptor) => match acceptor.accept(stream).await {
                                Ok(tls) => serve(tls, state, answer, require).await,
                                Err(_) => state.lock().unwrap().tls_failures += 1,
                            },
                            None => serve(stream, state, answer, require).await,
                        }
                    });
                }
            });
        });
        Self { addr, seen }
    }
}

fn server_config(cert: &Path, key: &Path) -> Arc<rustls::ServerConfig> {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};

    let certs = CertificateDer::pem_file_iter(cert)
        .expect("the server certificate")
        .collect::<Result<Vec<_>, _>>()
        .expect("the server certificate");
    let key = PrivateKeyDer::from_pem_file(key).expect("the server key");
    Arc::new(
        rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("the provider's protocol versions")
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .expect("the server's TLS configuration"),
    )
}

/// The request head (up to the blank line) and what came after it.
async fn read_head<S: AsyncRead + Unpin>(stream: &mut S) -> Option<(String, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(at) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let rest = buf.split_off(at + 4);
            return Some((String::from_utf8_lossy(&buf).into_owned(), rest));
        }
        if buf.len() > 64 * 1024 {
            return None;
        }
    }
}

async fn serve<S>(mut client: S, state: Arc<Mutex<Seen>>, answer: Answer, require: Option<String>)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let Some((head, rest)) = read_head(&mut client).await else {
        return;
    };
    let mut lines = head.split("\r\n");
    let request = lines.next().unwrap_or_default().to_string();
    let mut parts = request.split_whitespace();
    let (method, authority) = (
        parts.next().unwrap_or_default(),
        parts.next().unwrap_or_default(),
    );
    let proxy_authorization = lines.find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.trim()
            .eq_ignore_ascii_case("proxy-authorization")
            .then(|| value.trim().to_string())
    });
    if method != "CONNECT" {
        let _ = client
            .write_all(b"HTTP/1.1 405 Method Not Allowed\r\ncontent-length: 0\r\n\r\n")
            .await;
        return;
    }
    let index = {
        let mut seen = state.lock().unwrap();
        seen.connects.push(Connect {
            authority: authority.to_string(),
            proxy_authorization: proxy_authorization.clone(),
            client_bytes: Vec::new(),
        });
        seen.connects.len() - 1
    };
    if let Answer::Status(status) = answer {
        let _ = client
            .write_all(format!("HTTP/1.1 {status} Refused\r\ncontent-length: 0\r\n\r\n").as_bytes())
            .await;
        return;
    }
    if require.is_some() && proxy_authorization != require {
        let _ = client
            .write_all(
                b"HTTP/1.1 407 Proxy Authentication Required\r\nproxy-authenticate: Basic realm=\"test\"\r\ncontent-length: 0\r\n\r\n",
            )
            .await;
        return;
    }
    let Ok(mut upstream) = tokio::net::TcpStream::connect(authority).await else {
        let _ = client
            .write_all(b"HTTP/1.1 502 Bad Gateway\r\ncontent-length: 0\r\n\r\n")
            .await;
        return;
    };
    if client
        .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
        .await
        .is_err()
    {
        return;
    }
    // The first bytes through the tunnel, kept to show what the proxy saw.
    let mut first = rest;
    if first.is_empty() {
        let mut chunk = [0u8; 4096];
        match client.read(&mut chunk).await {
            Ok(n) if n > 0 => first.extend_from_slice(&chunk[..n]),
            _ => return,
        }
    }
    state.lock().unwrap().connects[index].client_bytes = first.iter().copied().take(4096).collect();
    if upstream.write_all(&first).await.is_err() {
        return;
    }
    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
}

/// An HTTPS server with the fixture's certificate that answers every
/// request `302 Location: <location>`; its URL, `https://localhost:<port>`.
pub fn https_redirect(cert: &Path, key: &Path, location: &str) -> String {
    let config = server_config(cert, key);
    let response = format!(
        "HTTP/1.1 302 Found\r\nlocation: {location}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
    );
    let addr = serve_each(move |stream| {
        let (config, response) = (config.clone(), response.clone());
        async move {
            let Ok(mut tls) = tokio_rustls::TlsAcceptor::from(config).accept(stream).await else {
                return;
            };
            if read_head(&mut tls).await.is_some() {
                let _ = tls.write_all(response.as_bytes()).await;
                let _ = tls.shutdown().await;
            }
        }
    });
    format!("https://localhost:{}", addr.port())
}

/// A plain-HTTP server that answers every request `200` with `body`; its
/// URL, `http://127.0.0.1:<port>`.
pub fn http_server(body: &'static str) -> String {
    let addr = serve_each(move |mut stream| async move {
        if read_head(&mut stream).await.is_some() {
            let response = format!(
                "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(response.as_bytes()).await;
            let _ = stream.shutdown().await;
        }
    });
    format!("http://127.0.0.1:{}", addr.port())
}

/// A loopback listener whose every connection `handle` serves, on a runtime
/// of its own; it runs until the process ends.
fn serve_each<F, Fut>(handle: F) -> SocketAddr
where
    F: Fn(tokio::net::TcpStream) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    listener.set_nonblocking(true).expect("non-blocking");
    let addr = listener.local_addr().expect("address");
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("the server's runtime");
        runtime.block_on(async move {
            let listener = tokio::net::TcpListener::from_std(listener).expect("listener");
            loop {
                if let Ok((stream, _)) = listener.accept().await {
                    tokio::spawn(handle(stream));
                }
            }
        });
    });
    addr
}

/// `Basic <base64(user:password)>`, as a client sends it.
pub fn basic(user: &str, password: &str) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let input = format!("{user}:{password}").into_bytes();
    let mut out = String::new();
    for chunk in input.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(TABLE[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    format!("Basic {out}")
}
