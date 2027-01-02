// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Test PKI for the TLS listeners, minted at test time (no private key is
//! ever committed): authorities, X.509-SVID leaves, server and proxy
//! certificates, the files the listeners read, a trust a test controls, and
//! a TLS client that presents a chain.
//!
//! Included by path (`#[path = "…/support/mtls_pki.rs"] mod mtls_pki;`) by
//! the listener tests and the handshake benchmark, each of which uses every
//! helper (so neither leaves part of it unused).

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use brutor_gateway_core::mtls::authority::{Authority, TenantAnchors, UnionAnchors};
use brutor_gateway_core::mtls::{
    BundleRefusal, CertRefusal, CertificateTrust, Generation, StatusCheck, TrustDomainProvider,
    VerifyingBundle,
};
use brutor_time::UtcDateTime;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, SanType, SignatureAlgorithm,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};

/// ECDSA P-256 with SHA-256.
pub static P256: &SignatureAlgorithm = &rcgen::PKCS_ECDSA_P256_SHA256;
/// RSA PKCS#1 v1.5 with SHA-256 (2048-bit keys).
pub static RSA2048: &SignatureAlgorithm = &rcgen::PKCS_RSA_SHA256;

fn key_for(alg: &'static SignatureAlgorithm) -> KeyPair {
    KeyPair::generate_for(alg).expect("a key")
}

fn now() -> time::OffsetDateTime {
    time::OffsetDateTime::now_utc()
}

/// A certificate authority: its parameters and key sign what it issues.
pub struct Ca {
    pub params: CertificateParams,
    pub key: KeyPair,
    pub der: CertificateDer<'static>,
}

impl Ca {
    /// A root valid from an hour ago for `days`.
    pub fn root(name: &str, alg: &'static SignatureAlgorithm, days: i64) -> Self {
        let mut params = CertificateParams::new(Vec::<String>::new()).expect("params");
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, name);
        params.distinguished_name = dn;
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        params.not_before = now() - time::Duration::hours(1);
        params.not_after = now() + time::Duration::days(days);
        let key = key_for(alg);
        let der = params.self_signed(&key).expect("root").der().clone();
        Self { params, key, der }
    }

    /// An intermediate this authority issues.
    pub fn intermediate(&self, name: &str, alg: &'static SignatureAlgorithm) -> Self {
        let mut params = CertificateParams::new(Vec::<String>::new()).expect("params");
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, name);
        params.distinguished_name = dn;
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        params.not_before = now() - time::Duration::hours(1);
        params.not_after = now() + time::Duration::days(30);
        let key = key_for(alg);
        let der = params
            .signed_by(&key, &self.issuer())
            .expect("intermediate")
            .der()
            .clone();
        Self { params, key, der }
    }

    pub fn issuer(&self) -> Issuer<'_, &KeyPair> {
        Issuer::from_params(&self.params, &self.key)
    }

    pub fn pem(&self) -> String {
        pem_of(&self.der)
    }

    pub fn authority(&self) -> Authority {
        Authority::from_der(self.der.clone()).expect("an authority")
    }
}

/// A leaf and its key.
pub struct Leaf {
    pub der: CertificateDer<'static>,
    pub key: KeyPair,
}

impl Leaf {
    pub fn key_der(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key.serialize_der()))
    }

    pub fn pem(&self) -> String {
        pem_of(&self.der)
    }
}

/// An X.509-SVID for `spiffe_id`, valid from `backdate` ago for
/// `lifetime`.
pub fn svid_with(
    ca: &Ca,
    spiffe_id: &str,
    alg: &'static SignatureAlgorithm,
    backdate: time::Duration,
    lifetime: time::Duration,
) -> Leaf {
    let mut params = CertificateParams::new(Vec::<String>::new()).expect("params");
    params.subject_alt_names = vec![SanType::URI(spiffe_id.try_into().expect("a URI"))];
    params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyEncipherment,
        KeyUsagePurpose::KeyAgreement,
    ];
    params.extended_key_usages = vec![
        ExtendedKeyUsagePurpose::ClientAuth,
        ExtendedKeyUsagePurpose::ServerAuth,
    ];
    params.not_before = now() - backdate;
    params.not_after = params.not_before + lifetime;
    let key = key_for(alg);
    let der = params
        .signed_by(&key, &ca.issuer())
        .expect("svid")
        .der()
        .clone();
    Leaf { der, key }
}

/// A SPIRE-shaped SVID: backdated 10 s, 30 minutes.
pub fn svid(ca: &Ca, spiffe_id: &str) -> Leaf {
    svid_with(
        ca,
        spiffe_id,
        P256,
        time::Duration::seconds(10),
        time::Duration::minutes(30),
    )
}

/// A TLS server certificate for `names` (DNS or IP SANs), `serverAuth`.
pub fn server(ca: &Ca, names: &[&str]) -> Leaf {
    let mut params =
        CertificateParams::new(names.iter().map(|n| n.to_string()).collect::<Vec<_>>())
            .expect("params");
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params.not_before = now() - time::Duration::hours(1);
    params.not_after = now() + time::Duration::days(2);
    let key = key_for(P256);
    let der = params
        .signed_by(&key, &ca.issuer())
        .expect("server")
        .der()
        .clone();
    Leaf { der, key }
}

/// A proxy's client certificate with `dns` and `uri` SANs, `clientAuth`.
pub fn proxy_client(ca: &Ca, dns: &[&str], uris: &[&str]) -> Leaf {
    let mut params = CertificateParams::new(dns.iter().map(|n| n.to_string()).collect::<Vec<_>>())
        .expect("params");
    for uri in uris {
        params
            .subject_alt_names
            .push(SanType::URI((*uri).try_into().expect("a URI")));
    }
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    params.not_before = now() - time::Duration::hours(1);
    params.not_after = now() + time::Duration::days(2);
    let key = key_for(P256);
    let der = params
        .signed_by(&key, &ca.issuer())
        .expect("proxy client")
        .der()
        .clone();
    Leaf { der, key }
}

pub fn pem_of(der: &CertificateDer<'_>) -> String {
    use base64::Engine as _;
    let body = base64::engine::general_purpose::STANDARD.encode(der.as_ref());
    let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in body.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).expect("ascii"));
        out.push('\n');
    }
    out.push_str("-----END CERTIFICATE-----\n");
    out
}

/// A directory of its own under the system's temporary directory, removed
/// on drop.
pub struct TempDir(pub PathBuf);

impl TempDir {
    pub fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("brutor-mtls-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        Self(dir)
    }

    pub fn write(&self, name: &str, text: &str) -> PathBuf {
        let path = self.0.join(name);
        std::fs::write(&path, text).expect("write");
        path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A server certificate (chain) and key written as the listener reads them.
pub fn server_files(dir: &TempDir, prefix: &str, leaf: &Leaf, chain: &[&Ca]) -> (PathBuf, PathBuf) {
    let mut pem = leaf.pem();
    for ca in chain {
        pem.push_str(&ca.pem());
    }
    let cert = dir.write(&format!("{prefix}.pem"), &pem);
    let key = dir.write(&format!("{prefix}_key.pem"), &leaf.key.serialize_pem());
    (cert, key)
}

// ── a trust the test controls ──────────────────────────────────────────────

/// The state a provider's bundle is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Ok,
    Distrusted,
    Unavailable,
}

#[derive(Debug, Clone)]
struct Provider {
    tenant_id: String,
    trust_domain: String,
    idp_server_id: String,
    authorities: Vec<Authority>,
    state: State,
    generation: u64,
    denied: Vec<String>,
}

/// Tenants' providers and their bundles, changed by the test while the
/// listener runs; every change moves the union's generation.
#[derive(Default)]
pub struct TestTrust {
    providers: Mutex<BTreeMap<String, Provider>>,
    union_generation: Mutex<u64>,
}

impl TestTrust {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn bump(&self) {
        *self.union_generation.lock().expect("lock") += 1;
    }

    /// Tenant `tenant_id` trusts `authorities` for `trust_domain` through
    /// provider `idp_server_id`.
    pub fn trust(
        &self,
        tenant_id: &str,
        trust_domain: &str,
        idp_server_id: &str,
        authorities: Vec<Authority>,
    ) {
        self.providers.lock().expect("lock").insert(
            idp_server_id.to_string(),
            Provider {
                tenant_id: tenant_id.to_string(),
                trust_domain: trust_domain.to_string(),
                idp_server_id: idp_server_id.to_string(),
                authorities,
                state: State::Ok,
                generation: 1,
                denied: Vec::new(),
            },
        );
        self.bump();
    }

    /// The provider's bundle is now `authorities` (a rotation).
    pub fn rotate(&self, idp_server_id: &str, authorities: Vec<Authority>) {
        let mut providers = self.providers.lock().expect("lock");
        let provider = providers.get_mut(idp_server_id).expect("a provider");
        provider.authorities = authorities;
        provider.generation += 1;
        drop(providers);
        self.bump();
    }

    pub fn set_state(&self, idp_server_id: &str, state: State) {
        let mut providers = self.providers.lock().expect("lock");
        let provider = providers.get_mut(idp_server_id).expect("a provider");
        provider.state = state;
        provider.generation += 1;
        drop(providers);
        self.bump();
    }

    /// The tenant of `idp_server_id` denies the leaf of `x5t_s256`.
    pub fn deny(&self, idp_server_id: &str, x5t_s256: &str) {
        let mut providers = self.providers.lock().expect("lock");
        let provider = providers.get_mut(idp_server_id).expect("a provider");
        provider.denied.push(x5t_s256.to_string());
    }
}

impl CertificateTrust for TestTrust {
    fn identity_provider(
        &self,
        tenant_id: &str,
        trust_domain: &str,
    ) -> Option<TrustDomainProvider> {
        self.providers
            .lock()
            .expect("lock")
            .values()
            .find(|p| p.tenant_id == tenant_id && p.trust_domain == trust_domain)
            .map(|p| TrustDomainProvider {
                idp_server_id: p.idp_server_id.clone(),
                max_token_lifetime_s: None,
            })
    }

    fn authenticates(
        &self,
        idp_server_id: &str,
        _now: UtcDateTime,
    ) -> Result<VerifyingBundle, BundleRefusal> {
        let providers = self.providers.lock().expect("lock");
        let provider = providers
            .get(idp_server_id)
            .ok_or(BundleRefusal::Unavailable)?;
        match provider.state {
            State::Ok => Ok(VerifyingBundle {
                generation: Generation(provider.generation),
                authorities: provider.authorities.clone().into(),
            }),
            State::Distrusted => Err(BundleRefusal::Distrusted),
            State::Unavailable => Err(BundleRefusal::Unavailable),
        }
    }

    fn union(&self) -> Arc<UnionAnchors> {
        let providers = self.providers.lock().expect("lock");
        let serving: Vec<&Provider> = providers
            .values()
            .filter(|p| p.state == State::Ok)
            .collect();
        let domains: std::collections::BTreeSet<&str> =
            serving.iter().map(|p| p.trust_domain.as_str()).collect();
        Arc::new(UnionAnchors::new(
            Generation(*self.union_generation.lock().expect("lock")),
            serving
                .iter()
                .flat_map(|p| p.authorities.iter().cloned())
                .collect::<Vec<_>>(),
            domains.len(),
        ))
    }

    fn anchors_of(&self, tenant_id: &str, _now: UtcDateTime) -> TenantAnchors {
        let providers = self.providers.lock().expect("lock");
        let own = providers
            .values()
            .filter(|p| p.tenant_id == tenant_id && p.state == State::Ok);
        let (generations, bundles) = own
            .map(|p| (Generation(p.generation), p.authorities.clone().into()))
            .unzip();
        TenantAnchors {
            generations,
            bundles,
        }
    }

    fn certificate_status<'a>(
        &'a self,
        check: StatusCheck<'a>,
    ) -> futures::future::BoxFuture<'a, Result<(), CertRefusal>> {
        let providers = self.providers.lock().expect("lock");
        let denied = providers
            .get(check.idp_server_id)
            .is_some_and(|p| p.denied.iter().any(|d| d == check.leaf_x5t_s256));
        Box::pin(std::future::ready(if denied {
            Err(CertRefusal::Denied)
        } else {
            Ok(())
        }))
    }

    fn denied_at_handshake(&self, _leaf: &CertificateDer<'_>) -> bool {
        false
    }

    fn denies(&self, tenant_id: &str, x5t_s256: &str) -> bool {
        self.providers
            .lock()
            .expect("lock")
            .values()
            .any(|p| p.tenant_id == tenant_id && p.denied.iter().any(|d| d == x5t_s256))
    }
}

// ── a TLS client ───────────────────────────────────────────────────────────

/// A client that trusts `server_ca`, presents `chain` with `key` (or no
/// certificate), offers `alpn`, and keeps a session store (so a server that
/// resumed would be seen).
pub fn client_config(
    server_ca: &Ca,
    client: Option<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)>,
    alpn: &[&[u8]],
) -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(server_ca.der.clone()).expect("root");
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_root_certificates(roots);
    let mut config = match client {
        Some((chain, key)) => builder
            .with_client_auth_cert(chain, key)
            .expect("client cert"),
        None => builder.with_no_client_auth(),
    };
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    config.resumption = rustls::client::Resumption::in_memory_sessions(16);
    Arc::new(config)
}

/// Connect to `addr` as `localhost` and complete the handshake.
pub async fn connect(
    addr: SocketAddr,
    config: Arc<rustls::ClientConfig>,
) -> std::io::Result<tokio_rustls::client::TlsStream<tokio::net::TcpStream>> {
    connect_to(addr, "localhost", config).await
}

/// Connect to `addr`, asking for the server `name` in the handshake.
pub async fn connect_to(
    addr: SocketAddr,
    name: &str,
    config: Arc<rustls::ClientConfig>,
) -> std::io::Result<tokio_rustls::client::TlsStream<tokio::net::TcpStream>> {
    let tcp = tokio::net::TcpStream::connect(addr).await?;
    let connector = tokio_rustls::TlsConnector::from(config);
    // A TLS 1.3 server refuses a client certificate after the client's
    // Finished: the refusal shows on the first read or write.
    connector
        .connect(ServerName::try_from(name.to_string()).expect("name"), tcp)
        .await
}
