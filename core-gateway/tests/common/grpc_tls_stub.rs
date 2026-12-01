// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! A gRPC server stub behind TLS, for the live TLS tests of the gateway's
//! gRPC clients (the OTLP trace exporter; the Enterprise Qdrant client): HTTP/2
//! over rustls with the TLS fixture's server certificate (ALPN `h2`). Each
//! call to a known method is answered with that method's canned message, one
//! gRPC frame, and `grpc-status: 0`; any other method with
//! `grpc-status: 12` (unimplemented). It counts the calls per method.
//!
//! Included by path where a test needs it (`#[path = "../tests/common/
//! grpc_tls_stub.rs"]`); test code only.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

/// A running stub: its URL (`https://localhost:<port>`) and its calls.
pub struct GrpcTlsStub {
    pub url: String,
    calls: Arc<Mutex<HashMap<String, usize>>>,
}

impl GrpcTlsStub {
    /// How many calls `path` (`/package.Service/Method`) received.
    pub fn calls(&self, path: &str) -> usize {
        self.calls.lock().unwrap().get(path).copied().unwrap_or(0)
    }
}

/// Start a stub with `cert_pem`/`key_pem`, answering `answers` (method path
/// → the encoded protobuf message of its answer). It runs until the process
/// ends.
pub async fn start(
    cert_pem: &std::path::Path,
    key_pem: &std::path::Path,
    answers: HashMap<&'static str, Vec<u8>>,
) -> GrpcTlsStub {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};

    let certs = CertificateDer::pem_file_iter(cert_pem)
        .expect("the server certificate")
        .collect::<Result<Vec<_>, _>>()
        .expect("the server certificate");
    let key = PrivateKeyDer::from_pem_file(key_pem).expect("the server key");
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("the provider's protocol versions")
    .with_no_client_auth()
    .with_single_cert(certs, key)
    .expect("the stub's TLS configuration");
    config.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let port = listener.local_addr().expect("address").port();
    let calls = Arc::new(Mutex::new(HashMap::new()));
    let counted = calls.clone();
    let answers = Arc::new(answers);
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let counted = counted.clone();
            let answers = answers.clone();
            tokio::spawn(async move {
                // A client that refuses the certificate ends it here.
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let service = hyper::service::service_fn(
                    move |request: hyper::Request<hyper::body::Incoming>| {
                        let counted = counted.clone();
                        let answers = answers.clone();
                        async move {
                            use http_body_util::BodyExt;
                            let path = request.uri().path().to_string();
                            let _ = request.into_body().collect().await;
                            *counted.lock().unwrap().entry(path.clone()).or_insert(0) += 1;
                            let mut trailers = hyper::HeaderMap::new();
                            let mut frames = Vec::new();
                            match answers.get(path.as_str()) {
                                Some(message) => {
                                    // One frame: no compression, the length, the message.
                                    let mut frame = vec![0u8];
                                    frame.extend_from_slice(&(message.len() as u32).to_be_bytes());
                                    frame.extend_from_slice(message);
                                    frames.push(Ok::<_, std::convert::Infallible>(
                                        hyper::body::Frame::data(bytes::Bytes::from(frame)),
                                    ));
                                    trailers.insert(
                                        "grpc-status",
                                        hyper::header::HeaderValue::from_static("0"),
                                    );
                                }
                                None => {
                                    trailers.insert(
                                        "grpc-status",
                                        hyper::header::HeaderValue::from_static("12"),
                                    );
                                }
                            }
                            frames.push(Ok(hyper::body::Frame::trailers(trailers)));
                            let body =
                                http_body_util::StreamBody::new(futures::stream::iter(frames));
                            Ok::<_, std::convert::Infallible>(
                                hyper::Response::builder()
                                    .header("content-type", "application/grpc")
                                    .body(body)
                                    .expect("a response"),
                            )
                        }
                    },
                );
                let _ = hyper_util::server::conn::auto::Builder::new(
                    hyper_util::rt::TokioExecutor::new(),
                )
                .http2_only()
                .serve_connection(hyper_util::rt::TokioIo::new(tls), service)
                .await;
            });
        }
    });
    GrpcTlsStub {
        url: format!("https://localhost:{port}"),
        calls,
    }
}
