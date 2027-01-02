// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The installation's extra trust root: `BRUTOR_EXTRA_CA_FILE`, a PEM bundle
//! of certificate authorities added to the system's root certificates for
//! every outbound TLS connection the gateway makes itself.
//!
//! The packages and the Helm chart make a certificate authority per
//! installation and sign with it the certificates of the services they run
//! inside it (their Valkey; the SPIRE OIDC Discovery Provider). No system
//! store holds that CA. With the variable set it is trusted *in addition to*
//! the system's roots, by:
//!
//! * every HTTP client built through `outbound_policy` (identity providers'
//!   JWKS and OIDC discovery, MCP servers, models and their token endpoints,
//!   webhooks, witnesses), the egress relay's TLS to an `https://` proxy
//!   ([`egress_tls`]), the
//!   skill runner's client and the Enterprise reranker's: [`apply`];
//! * the Redis client of `REDIS_URL`: [`redis_client`];
//! * the AWS SDK's client (the media store on S3 or an S3-compatible store):
//!   [`aws_http_client`];
//! * the OTLP trace exporter, for an `https` endpoint: [`otlp_tls_config`].
//!
//! The process's system store is not changed, and nothing else is trusted.
//! `tests/tls_trust_guard.rs` fails on a TLS client built any other way.
//! Not covered, by what they are: the database (its TLS is DATABASE_URL's
//! `sslmode` and `sslrootcert`). The Enterprise Qdrant client (`QdrantGrpc`, in the
//! Enterprise workspace) takes [`pem`] for its channel.

use std::collections::HashMap;
use std::sync::{Arc, OnceLock};

use base64::Engine as _;
use redis::{Client, ConnectionAddr, IntoConnectionInfo, RedisResult, TlsCertificates};
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::ServerName;

use crate::services::tenant_networks::Authorities;

/// Whether a PEM holds at least one certificate.
pub fn holds_a_certificate(pem: &[u8]) -> bool {
    String::from_utf8_lossy(pem).contains("-----BEGIN CERTIFICATE-----")
}

/// The configured bundle, read once from the process's environment. The
/// configuration refused a start with an unreadable file or one without a
/// certificate (`config::extra_ca_pem`).
pub fn pem() -> Option<&'static [u8]> {
    static PEM: OnceLock<Option<Vec<u8>>> = OnceLock::new();
    PEM.get_or_init(|| {
        let path = crate::env_vars::process().path(&crate::env_vars::BRUTOR_EXTRA_CA_FILE)?;
        match std::fs::read(&path) {
            Ok(pem) if holds_a_certificate(&pem) => Some(pem),
            _ => {
                tracing::error!(
                    "BRUTOR_EXTRA_CA_FILE holds no readable certificate: no extra root is trusted"
                );
                None
            }
        }
    })
    .as_deref()
}

/// `builder`, trusting `pem`'s certificates besides the system's roots, and
/// routing nothing through the environment's proxies (`HTTP_PROXY`,
/// `HTTPS_PROXY`, `ALL_PROXY`, the system's proxy settings): a client of
/// the installation's own services never goes through a proxy, and an
/// administrator destination goes through `BRUTOR_OUTBOUND_PROXY` alone
/// (`services::egress_proxy`), added after this.
pub fn apply_pem(builder: reqwest::ClientBuilder, pem: Option<&[u8]>) -> reqwest::ClientBuilder {
    let builder = builder.no_proxy();
    let Some(pem) = pem else { return builder };
    match reqwest::Certificate::from_pem_bundle(pem) {
        Ok(certs) => certs
            .into_iter()
            .fold(builder, |b, cert| b.add_root_certificate(cert)),
        Err(e) => {
            tracing::error!(error = %e, "BRUTOR_EXTRA_CA_FILE could not be parsed: no extra root is trusted");
            builder
        }
    }
}

/// `builder`, trusting the installation's extra roots besides the system's.
pub fn apply(builder: reqwest::ClientBuilder) -> reqwest::ClientBuilder {
    apply_pem(builder, pem())
}

/// TLS to an `https://` egress proxy (`services::egress_proxy`), verified
/// against the system's roots and `extra`'s besides them, and the proxy's
/// host name.
pub fn egress_tls_with(extra: Option<&[u8]>) -> Arc<dyn crate::services::egress_proxy::ProxyTls> {
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject;

    crate::services::tls_crypto::ensure_crypto_provider();
    let mut roots = rustls::RootCertStore::empty();
    for cert in rustls_native_certs::load_native_certs().certs {
        let _ = roots.add(cert);
    }
    if let Some(pem) = extra {
        for cert in CertificateDer::pem_slice_iter(pem).flatten() {
            let _ = roots.add(cert);
        }
    }
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("the provider's protocol versions")
    .with_root_certificates(roots)
    .with_no_client_auth();
    Arc::new(EgressTls(tokio_rustls::TlsConnector::from(Arc::new(
        config,
    ))))
}

/// [`egress_tls_with`] the installation's extra roots.
pub fn egress_tls() -> Arc<dyn crate::services::egress_proxy::ProxyTls> {
    egress_tls_with(pem())
}

struct EgressTls(tokio_rustls::TlsConnector);

impl crate::services::egress_proxy::ProxyTls for EgressTls {
    fn connect(
        &self,
        tcp: tokio::net::TcpStream,
        server_name: String,
    ) -> crate::services::egress_proxy::BoxFuture<
        'static,
        std::io::Result<Box<dyn crate::services::egress_proxy::Io>>,
    > {
        let connector = self.0.clone();
        Box::pin(async move {
            let name = rustls::pki_types::ServerName::try_from(server_name).map_err(|_| {
                std::io::Error::other("the egress proxy's host is no TLS server name")
            })?;
            let tls = connector.connect(name, tcp).await?;
            Ok(Box::new(tls) as Box<dyn crate::services::egress_proxy::Io>)
        })
    }
}

/// `builder`, which also believes the authorities of private networks, each for
/// the servers of its own network and for no other host. Everything else is
/// verified against the system's roots and the installation's extra ones, which
/// are read once for all clients that are made here.
pub fn by_host(
    builder: reqwest::ClientBuilder,
    authorities: Option<Arc<dyn Authorities>>,
) -> reqwest::ClientBuilder {
    crate::services::tls_crypto::ensure_crypto_provider();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifier = |roots: rustls::RootCertStore| {
        WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone()).build()
    };
    let everybodys = match verifier(roots_with(&[])) {
        Ok(verifier) => verifier,
        Err(error) => {
            // The builder's own roots are left, and no network's.
            tracing::error!(%error, "no root certificate was found: no authority of a private network is believed");
            return builder;
        }
    };
    let networks = authorities
        .iter()
        .flat_map(|authorities| authorities.all())
        .filter_map(|(number, pem)| Some((number, verifier(roots_with(&pem)).ok()?)))
        .collect();
    let mut config = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .expect("the provider's protocol versions")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(ByHost {
            everybodys,
            networks,
            authorities,
        }))
        .with_no_client_auth();
    // What reqwest offers with a configuration of its own.
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    builder.use_preconfigured_tls(config)
}

/// The system's roots, the installation's extra ones and `more` (PEM).
fn roots_with(more: &[u8]) -> rustls::RootCertStore {
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject;

    static OURS: OnceLock<rustls::RootCertStore> = OnceLock::new();
    let add = |roots: &mut rustls::RootCertStore, pem: &[u8]| {
        for cert in CertificateDer::pem_slice_iter(pem).flatten() {
            let _ = roots.add(cert);
        }
    };
    let mut roots = OURS
        .get_or_init(|| {
            let mut roots = rustls::RootCertStore::empty();
            for cert in rustls_native_certs::load_native_certs().certs {
                let _ = roots.add(cert);
            }
            add(&mut roots, pem().unwrap_or_default());
            roots
        })
        .clone();
    add(&mut roots, more);
    roots
}

/// Verifies a server by the authorities that are believed for its name.
#[derive(Debug)]
struct ByHost {
    everybodys: Arc<WebPkiServerVerifier>,
    networks: HashMap<usize, Arc<WebPkiServerVerifier>>,
    authorities: Option<Arc<dyn Authorities>>,
}

impl std::fmt::Debug for dyn Authorities {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Authorities")
    }
}

impl ServerCertVerifier for ByHost {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        intermediates: &[rustls::pki_types::CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: rustls::pki_types::UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let host = match server_name {
            ServerName::DnsName(name) => Some(name.as_ref().to_string()),
            ServerName::IpAddress(ip) => Some(std::net::IpAddr::from(*ip).to_string()),
            _ => None,
        };
        let of = self
            .authorities
            .as_ref()
            .zip(host)
            .and_then(|(authorities, host)| authorities.of(&host));
        let verifier = of
            .and_then(|number| self.networks.get(&number))
            .unwrap_or(&self.everybodys);
        verifier.verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.everybodys.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.everybodys.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.everybodys.supported_verify_schemes()
    }
}

/// The system's root certificates as PEM: the same roots a `rediss://`
/// client trusts without an extra bundle.
fn native_roots_pem() -> Vec<u8> {
    let found = rustls_native_certs::load_native_certs();
    let mut pem = Vec::new();
    for cert in found.certs {
        let body = base64::engine::general_purpose::STANDARD.encode(cert.as_ref());
        pem.extend_from_slice(b"-----BEGIN CERTIFICATE-----\n");
        for line in body.as_bytes().chunks(64) {
            pem.extend_from_slice(line);
            pem.push(b'\n');
        }
        pem.extend_from_slice(b"-----END CERTIFICATE-----\n");
    }
    pem
}

/// The Redis client for `url`, trusting `extra` besides the system's roots.
/// Only a `rediss://` URL has a certificate to verify: with any other the
/// library refuses a TLS configuration, and the gateway would not start.
pub fn redis_client_with(url: &str, extra: Option<&[u8]>) -> RedisResult<Client> {
    crate::services::tls_crypto::ensure_crypto_provider();
    let tls = matches!(
        url.into_connection_info()?.addr,
        ConnectionAddr::TcpTls { .. }
    );
    match extra.filter(|_| tls) {
        None => Client::open(url),
        Some(pem) => {
            // redis' own root store replaces the system's: give it both.
            let mut roots = native_roots_pem();
            roots.extend_from_slice(pem);
            Client::build_with_tls(
                url,
                TlsCertificates {
                    client_tls: None,
                    root_cert: Some(roots),
                },
            )
        }
    }
}

/// The Redis client for `url`, with the installation's extra roots.
pub fn redis_client(url: &str) -> RedisResult<Client> {
    redis_client_with(url, pem())
}

/// The AWS SDK's HTTP client, trusting `extra` besides the system's roots
/// (the SDK's trust store starts from the system's and adds these).
pub fn aws_http_client_with(extra: Option<&[u8]>) -> aws_sdk_s3::config::SharedHttpClient {
    use aws_smithy_http_client::tls;

    let mut store = tls::TrustStore::default().with_native_roots(true);
    if let Some(pem) = extra {
        store = store.with_pem_certificate(pem.to_vec());
    }
    aws_smithy_http_client::Builder::new()
        .tls_provider(tls::Provider::Rustls(
            tls::rustls_provider::CryptoMode::AwsLc,
        ))
        .tls_context(
            tls::TlsContext::builder()
                .with_trust_store(store)
                .build()
                .expect("a trust store builds"),
        )
        .build_https()
}

/// The AWS SDK's HTTP client, with the installation's extra roots.
pub fn aws_http_client() -> aws_sdk_s3::config::SharedHttpClient {
    aws_http_client_with(pem())
}

/// The TLS configuration of the OTLP exporter (gRPC, tonic) for an
/// `https` endpoint: the system's roots and `extra`'s besides them, the
/// endpoint's host name verified.
pub fn otlp_tls_config_with(
    extra: Option<&[u8]>,
) -> opentelemetry_otlp::tonic_types::transport::ClientTlsConfig {
    use opentelemetry_otlp::tonic_types::transport::{Certificate, ClientTlsConfig};

    crate::services::tls_crypto::ensure_crypto_provider();
    let config = ClientTlsConfig::new().with_native_roots();
    match extra {
        Some(pem) => config.ca_certificate(Certificate::from_pem(pem)),
        None => config,
    }
}

/// The OTLP exporter's TLS configuration, with the installation's extra
/// roots.
pub fn otlp_tls_config() -> opentelemetry_otlp::tonic_types::transport::ClientTlsConfig {
    otlp_tls_config_with(pem())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The Redis client's roots are the system's AND the extra bundle's:
    /// redis replaces its store with what it is given, so the system's must
    /// be in it.
    #[test]
    fn the_system_roots_are_kept_beside_the_extra_ones() {
        let native = native_roots_pem();
        assert!(
            holds_a_certificate(&native),
            "no system root certificate was found"
        );
    }

    /// An installation whose Valkey speaks no TLS (`redis://`; the packages
    /// have `rediss://`) can still name an extra root for the rest. The Redis
    /// library refuses a TLS configuration for such a URL.
    #[test]
    fn a_redis_without_tls_opens_beside_an_extra_root() {
        let extra = native_roots_pem();
        for url in ["redis://valkey:6379/0", "rediss://valkey:6379/0"] {
            let opened = redis_client_with(url, Some(&extra));
            assert!(opened.is_ok(), "{url}: {:?}", opened.err());
        }
        assert!(redis_client_with("http://valkey:6379", Some(&extra)).is_err());
    }

    #[test]
    fn a_file_without_a_certificate_holds_none() {
        assert!(!holds_a_certificate(b"just text"));
        assert!(holds_a_certificate(
            b"-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----\n"
        ));
    }

    /// An HTTPS server whose certificate the installation's CA signed, and
    /// the gateway's outbound client (`outbound_policy`, which adds
    /// BRUTOR_EXTRA_CA_FILE as read at a start): trusted where the case's
    /// trust holds that CA, refused everywhere else (`test_tls::CASES`: the
    /// installation's CA, the system's roots alone, an unknown CA, and the
    /// extra CA added to the system's roots rather than replacing them).
    /// Each case runs in a child process. Skipped without the fixture; a
    /// failure where the run requires it (`BRUTOR_TEST_TLS=required`).
    #[tokio::test]
    async fn an_outbound_client_trusts_the_extra_ca_besides_the_system_roots() {
        let Some(tls) = crate::test_tls::fixture() else {
            return;
        };
        let test = crate::test_tls::test_path(
            module_path!(),
            "an_outbound_client_trusts_the_extra_ca_besides_the_system_roots",
        );
        let Some(case) = crate::test_tls::each_case_in_a_child(&tls, &test, &[]) else {
            return;
        };
        let url = crate::test_tls::https_server(&tls, "{}");
        let loopback = crate::services::outbound_policy::OutboundPolicy::with_allowed(&[
            "localhost",
            "127.0.0.0/8",
            "::1",
        ])
        .unwrap();
        let client = crate::services::outbound_policy::client_builder_with(loopback)
            .timeout(std::time::Duration::from_secs(10))
            .build()
            .unwrap();
        match client.get(&url).send().await {
            Ok(response) => {
                assert!(case.trusted, "{}: trusted ({})", case.name, case.why);
                assert!(response.status().is_success(), "{}", response.status());
            }
            Err(refused) => {
                assert!(
                    !case.trusted,
                    "{}: refused ({}): {refused:?}",
                    case.name, case.why
                );
                // Refused at the certificate, not for any other reason.
                assert!(
                    refused.is_connect() && format!("{refused:?}").contains("InvalidCertificate"),
                    "not a refused certificate: {refused:?}"
                );
            }
        }
    }
}
