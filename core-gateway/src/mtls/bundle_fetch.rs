// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # Fetching trust bundles from their endpoints
//!
//! A trust bundle endpoint publishes a SPIFFE bundle: a JWK Set whose
//! `x509-svid` entries are the trust domain's X.509 authorities and whose
//! `jwt-svid` entries are its JWT authorities (SPIFFE Trust Domain and
//! Bundle specification). This module
//!
//! * reads such a document ([`parse_document`]), all or nothing: one entry
//!   that fails makes the whole document invalid;
//! * fetches it ([`fetch`]) through the outbound policy client
//!   (`BRUTOR_OUTBOUND_ALLOW_HOSTS`, the DNS policy), with no redirect, a
//!   10 s timeout and at most 1 MiB, authenticating the endpoint by its
//!   profile:
//!   * `https_web`: the web PKI, with the installation's trust (the system's
//!     roots and `BRUTOR_EXTRA_CA_FILE`), the host name checked;
//!   * `https_spiffe`: the endpoint's own X.509-SVID
//!     ([`SpiffeEndpointVerifier`]), verified against the X.509 authorities of
//!     the endpoint SPIFFE ID's trust domain, its one URI SAN equal to the
//!     configured endpoint SPIFFE ID, no host name check (SPIFFE
//!     authentication replaces it). The only TLS client of the gateway that
//!     does not verify with the installation's trust, by what it is
//!     (`tests/tls_trust_guard.rs` allows it in this file and nowhere else);
//! * keeps the last good document of each endpoint source as a snapshot
//!   (`idp_trust_bundle_snapshots`, [`write_snapshot`], [`read_snapshots`]),
//!   so a restarted replica serves within the same grace rule as a running
//!   one, and an `https_spiffe` endpoint is verified with its latest
//!   authorities instead of an outdated bootstrap.
//!
//! An error is a code (`fetch_failed`, `http_status`, `too_large`,
//! `document_invalid`, `bundle_no_authorities`, `endpoint_svid_untrusted`,
//! `endpoint_spiffe_id_mismatch`, `endpoint_trust_domain_unavailable`,
//! `bootstrap_invalid`), never a body.

use crate::services::outbound_policy::PolicyClient;
use std::collections::HashSet;
use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use base64::Engine as _;
use brutor_time::UtcDateTime;
use jsonwebtoken::jwk::Jwk;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use sqlx::PgPool;

use super::authority::Authority;
use super::svid::{crypto_provider, workload_spiffe_id};

/// The largest bundle document read, in bytes.
pub const MAX_DOCUMENT_BYTES: usize = 1024 * 1024;
/// A fetch not answered in this time failed.
pub const FETCH_TIMEOUT: Duration = Duration::from_secs(10);
/// The refresh hint when the document names none, and its bounds.
pub const DEFAULT_REFRESH_HINT_S: i64 = 300;
pub const MIN_REFRESH_HINT_S: i64 = 60;
pub const MAX_REFRESH_HINT_S: i64 = 86_400;
/// The longest `kid` of a JWT authority.
const MAX_KID_CHARS: usize = 255;

/// Why a fetch or a document failed, as the status and the metrics name it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FetchError {
    /// No answer: DNS, connect, TLS (other than the endpoint SVID), timeout,
    /// the outbound policy.
    FetchFailed,
    /// An answer other than 200 (a redirect included: none is followed).
    HttpStatus,
    /// More than 1 MiB.
    TooLarge,
    /// Not a SPIFFE bundle this gateway accepts.
    DocumentInvalid,
    /// A valid document with no authority of either kind (or only expired
    /// ones).
    NoAuthorities,
    /// `https_spiffe`: the endpoint's certificate does not chain to the
    /// authorities that verify it, or is not an X.509-SVID.
    EndpointSvidUntrusted,
    /// `https_spiffe`: the endpoint's SVID names another SPIFFE ID.
    EndpointSpiffeIdMismatch,
    /// `https_spiffe` in another trust domain: that trust domain's identity
    /// provider does not serve now (or is distrusted).
    EndpointTrustDomainUnavailable,
    /// `https_spiffe`: the bootstrap authorities cannot be read.
    BootstrapInvalid,
    /// A PEM source's text is not 1 to 50 CA certificates.
    PemInvalid,
}

impl FetchError {
    pub fn code(self) -> &'static str {
        match self {
            Self::FetchFailed => "fetch_failed",
            Self::HttpStatus => "http_status",
            Self::TooLarge => "too_large",
            Self::DocumentInvalid => "document_invalid",
            Self::NoAuthorities => "bundle_no_authorities",
            Self::EndpointSvidUntrusted => "endpoint_svid_untrusted",
            Self::EndpointSpiffeIdMismatch => "endpoint_spiffe_id_mismatch",
            Self::EndpointTrustDomainUnavailable => "endpoint_trust_domain_unavailable",
            Self::BootstrapInvalid => "bootstrap_invalid",
            Self::PemInvalid => "pem_invalid",
        }
    }
}

impl fmt::Display for FetchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

/// One JWT authority of a bundle: a public signing key of the trust domain.
#[derive(Debug, Clone)]
pub struct JwtAuthority {
    pub kid: String,
    /// `EC`, `RSA` or `OKP`.
    pub kty: &'static str,
    /// The `alg` the entry states, when it states one.
    pub alg: Option<jsonwebtoken::Algorithm>,
    /// RFC 7638 JWK thumbprint (SHA-256, base64url).
    pub thumbprint: String,
    pub jwk: Arc<Jwk>,
}

impl JwtAuthority {
    /// Whether this key may verify a token signed with `alg`: the algorithm
    /// fits the key's type and curve, and is the stated one when the entry
    /// states one.
    pub fn accepts(&self, alg: jsonwebtoken::Algorithm) -> bool {
        use jsonwebtoken::Algorithm as A;
        let fits = match (self.kty, &self.jwk.algorithm) {
            ("EC", jsonwebtoken::jwk::AlgorithmParameters::EllipticCurve(ec)) => matches!(
                (&ec.curve, alg),
                (jsonwebtoken::jwk::EllipticCurve::P256, A::ES256)
                    | (jsonwebtoken::jwk::EllipticCurve::P384, A::ES384)
            ),
            ("RSA", _) => matches!(
                alg,
                A::RS256 | A::RS384 | A::RS512 | A::PS256 | A::PS384 | A::PS512
            ),
            ("OKP", _) => alg == A::EdDSA,
            _ => false,
        };
        fits && self.alg.is_none_or(|stated| stated == alg)
    }
}

/// A bundle document as read: its authorities of both kinds, its sequence
/// and refresh hint, and its text (what a snapshot keeps).
#[derive(Debug, Clone)]
pub struct BundleDocument {
    /// The X.509 authorities valid at load, in document order, de-duplicated.
    pub authorities: Vec<Authority>,
    /// The X.509 authorities whose `notAfter` had passed at load.
    pub dropped_expired: Vec<Authority>,
    pub jwt_authorities: Vec<JwtAuthority>,
    /// `spiffe_sequence`.
    pub sequence: Option<i64>,
    /// `spiffe_refresh_hint`, clamped to 60 … 86400 (300 when absent).
    pub refresh_hint_s: i64,
    /// The document as received.
    pub text: String,
}

impl BundleDocument {
    /// A PEM source's authorities as a document (no JWT authority, no
    /// sequence, never refreshed).
    pub fn from_pem(text: &str, now: UtcDateTime) -> Result<Self, FetchError> {
        let loaded = super::authority::parse_pem_bundle(text, now).map_err(|e| match e {
            super::authority::PemBundleError::Invalid => FetchError::PemInvalid,
            super::authority::PemBundleError::NoAuthorities => FetchError::NoAuthorities,
        })?;
        Ok(Self {
            authorities: loaded.authorities,
            dropped_expired: loaded.dropped_expired,
            jwt_authorities: Vec::new(),
            sequence: None,
            refresh_hint_s: DEFAULT_REFRESH_HINT_S,
            text: String::new(),
        })
    }
}

/// Read `body` as a SPIFFE bundle at `now`: an object with a `keys` array;
/// each `x509-svid` entry carries `x5c` with exactly one standard-base64
/// DER CA certificate; each `jwt-svid` entry is a public signing key with a
/// unique `kid`; other `use` values and unknown members are ignored.
/// `spiffe_sequence` is a non-negative integer, `spiffe_refresh_hint` an
/// integer (clamped to 60 … 86400). One entry that fails makes the document
/// invalid; a document with no authority of either kind (expired X.509
/// authorities dropped) is [`FetchError::NoAuthorities`].
pub fn parse_document(body: &[u8], now: UtcDateTime) -> Result<BundleDocument, FetchError> {
    if body.len() > MAX_DOCUMENT_BYTES {
        return Err(FetchError::TooLarge);
    }
    let text = std::str::from_utf8(body).map_err(|_| FetchError::DocumentInvalid)?;
    let value: Value = serde_json::from_str(text).map_err(|_| FetchError::DocumentInvalid)?;
    let object = value.as_object().ok_or(FetchError::DocumentInvalid)?;
    let keys = object
        .get("keys")
        .and_then(Value::as_array)
        .ok_or(FetchError::DocumentInvalid)?;
    let sequence = match object.get("spiffe_sequence") {
        None | Some(Value::Null) => None,
        Some(v) => Some(
            v.as_u64()
                .and_then(|s| i64::try_from(s).ok())
                .ok_or(FetchError::DocumentInvalid)?,
        ),
    };
    let refresh_hint_s = match object.get("spiffe_refresh_hint") {
        None | Some(Value::Null) => DEFAULT_REFRESH_HINT_S,
        Some(Value::Number(n)) if n.is_i64() || n.is_u64() => n
            .as_i64()
            .unwrap_or(i64::MAX)
            .clamp(MIN_REFRESH_HINT_S, MAX_REFRESH_HINT_S),
        Some(_) => return Err(FetchError::DocumentInvalid),
    };
    let mut seen = HashSet::new();
    let mut authorities = Vec::new();
    let mut dropped_expired = Vec::new();
    let mut jwt_authorities: Vec<JwtAuthority> = Vec::new();
    for entry in keys {
        let entry = entry.as_object().ok_or(FetchError::DocumentInvalid)?;
        match entry.get("use").and_then(Value::as_str) {
            Some("x509-svid") => {
                let authority = x509_entry(entry)?;
                if !seen.insert(*authority.sha256()) {
                    continue;
                }
                if authority.is_valid_at(now) {
                    authorities.push(authority);
                } else {
                    dropped_expired.push(authority);
                }
            }
            Some("jwt-svid") => {
                let authority = jwt_entry(entry)?;
                if jwt_authorities.iter().any(|a| a.kid == authority.kid) {
                    return Err(FetchError::DocumentInvalid);
                }
                jwt_authorities.push(authority);
            }
            _ => {}
        }
    }
    if authorities.is_empty() && jwt_authorities.is_empty() {
        return Err(FetchError::NoAuthorities);
    }
    Ok(BundleDocument {
        authorities,
        dropped_expired,
        jwt_authorities,
        sequence,
        refresh_hint_s,
        text: text.to_string(),
    })
}

fn x509_entry(entry: &Map<String, Value>) -> Result<Authority, FetchError> {
    let x5c = entry
        .get("x5c")
        .and_then(Value::as_array)
        .ok_or(FetchError::DocumentInvalid)?;
    let [one] = x5c.as_slice() else {
        return Err(FetchError::DocumentInvalid);
    };
    let der = one
        .as_str()
        .and_then(|b64| base64::engine::general_purpose::STANDARD.decode(b64).ok())
        .ok_or(FetchError::DocumentInvalid)?;
    Authority::from_der(CertificateDer::from(der)).map_err(|_| FetchError::DocumentInvalid)
}

/// The private members of a JWK: an entry with any of them is refused.
const PRIVATE_MEMBERS: &[&str] = &["d", "p", "q", "dp", "dq", "qi", "k", "oth"];

fn b64url(value: Option<&Value>) -> Result<Vec<u8>, FetchError> {
    value
        .and_then(Value::as_str)
        .and_then(|s| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(s)
                .ok()
        })
        .filter(|bytes| !bytes.is_empty())
        .ok_or(FetchError::DocumentInvalid)
}

fn member<'a>(entry: &'a Map<String, Value>, name: &str) -> Result<&'a str, FetchError> {
    entry
        .get(name)
        .and_then(Value::as_str)
        .ok_or(FetchError::DocumentInvalid)
}

fn jwt_entry(entry: &Map<String, Value>) -> Result<JwtAuthority, FetchError> {
    use jsonwebtoken::Algorithm as A;
    if PRIVATE_MEMBERS.iter().any(|m| entry.contains_key(*m)) {
        return Err(FetchError::DocumentInvalid);
    }
    let kid = member(entry, "kid")?;
    if kid.is_empty()
        || kid.chars().count() > MAX_KID_CHARS
        || !kid.bytes().all(|b| (0x20..0x7f).contains(&b))
    {
        return Err(FetchError::DocumentInvalid);
    }
    let alg = match entry.get("alg") {
        None => None,
        Some(Value::String(name)) => {
            Some(name.parse::<A>().map_err(|_| FetchError::DocumentInvalid)?)
        }
        Some(_) => return Err(FetchError::DocumentInvalid),
    };
    let kty = member(entry, "kty")?;
    // The members RFC 7638 hashes, in lexicographic order, per key type.
    let (kty, canonical, allowed): (&'static str, String, &[A]) = match kty {
        "EC" => {
            let crv = member(entry, "crv")?;
            let (size, allowed): (usize, &[A]) = match crv {
                "P-256" => (32, &[A::ES256]),
                "P-384" => (48, &[A::ES384]),
                _ => return Err(FetchError::DocumentInvalid),
            };
            let (x, y) = (b64url(entry.get("x"))?, b64url(entry.get("y"))?);
            if x.len() != size || y.len() != size {
                return Err(FetchError::DocumentInvalid);
            }
            let canonical = format!(
                r#"{{"crv":"{crv}","kty":"EC","x":"{}","y":"{}"}}"#,
                member(entry, "x")?,
                member(entry, "y")?
            );
            ("EC", canonical, allowed)
        }
        "RSA" => {
            let n = b64url(entry.get("n"))?;
            let e = b64url(entry.get("e"))?;
            let significant = n.iter().skip_while(|b| **b == 0).count();
            let bits = significant * 8
                - n.iter()
                    .find(|b| **b != 0)
                    .map_or(8, |b| b.leading_zeros() as usize);
            if bits < 2048 || e.len() > 8 {
                return Err(FetchError::DocumentInvalid);
            }
            let canonical = format!(
                r#"{{"e":"{}","kty":"RSA","n":"{}"}}"#,
                member(entry, "e")?,
                member(entry, "n")?
            );
            (
                "RSA",
                canonical,
                &[A::RS256, A::RS384, A::RS512, A::PS256, A::PS384, A::PS512],
            )
        }
        "OKP" => {
            if member(entry, "crv")? != "Ed25519" || b64url(entry.get("x"))?.len() != 32 {
                return Err(FetchError::DocumentInvalid);
            }
            let canonical = format!(
                r#"{{"crv":"Ed25519","kty":"OKP","x":"{}"}}"#,
                member(entry, "x")?
            );
            ("OKP", canonical, &[A::EdDSA])
        }
        _ => return Err(FetchError::DocumentInvalid),
    };
    if alg.is_some_and(|a| !allowed.contains(&a)) {
        return Err(FetchError::DocumentInvalid);
    }
    // The library's key type, without the SPIFFE `use` (not a JWK use).
    let mut plain = entry.clone();
    plain.remove("use");
    let jwk: Jwk =
        serde_json::from_value(Value::Object(plain)).map_err(|_| FetchError::DocumentInvalid)?;
    jsonwebtoken::DecodingKey::from_jwk(&jwk).map_err(|_| FetchError::DocumentInvalid)?;
    let thumbprint =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(Sha256::digest(canonical));
    Ok(JwtAuthority {
        kid: kid.to_string(),
        kty,
        alg,
        thumbprint,
        jwk: Arc::new(jwk),
    })
}

// ── fetching ───────────────────────────────────────────────────────────────

/// How an endpoint is authenticated, with what it is verified against.
#[derive(Debug, Clone)]
pub enum EndpointAuth {
    /// `https_web`: the installation's trust, the host name checked.
    WebPki,
    /// `https_spiffe`: the endpoint's X.509-SVID against `authorities`, its
    /// URI SAN equal to `spiffe_id`.
    Spiffe {
        spiffe_id: String,
        authorities: Arc<[Authority]>,
    },
}

/// A fetched and validated document.
#[derive(Debug)]
pub struct Fetched {
    pub document: BundleDocument,
}

/// The fetcher of bundle endpoints: the `https_web` client (the outbound
/// policy and the installation's trust, no redirect, the fetch timeout),
/// built once, and a client per `https_spiffe` fetch.
#[derive(Clone)]
pub struct Fetcher {
    web: Option<Arc<PolicyClient>>,
}

impl fmt::Debug for Fetcher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Fetcher")
            .field("web", &self.web.is_some())
            .finish()
    }
}

impl Fetcher {
    /// With the installation's trust (the system's roots and
    /// `BRUTOR_EXTRA_CA_FILE`).
    pub fn installation() -> Self {
        Self::of(crate::services::outbound_policy::client_builder())
    }

    /// With the installation's trust and the roots of `pem` besides (a
    /// test's own web PKI), through the same trust builder.
    pub fn trusting(pem: &[u8]) -> Self {
        Self::of(crate::services::extra_ca::apply_pem(
            crate::services::outbound_policy::client_builder(),
            Some(pem),
        ))
    }

    fn of(builder: reqwest::ClientBuilder) -> Self {
        let build = |builder: reqwest::ClientBuilder| {
            builder
                .redirect(reqwest::redirect::Policy::none())
                .timeout(FETCH_TIMEOUT)
                .connect_timeout(FETCH_TIMEOUT)
        };
        let web = build(builder).build().map(|shared| {
            Arc::new(PolicyClient::with_shared(
                Some(crate::services::tenant_networks::Purpose::Identity),
                shared,
                build,
            ))
        });
        if let Err(e) = &web {
            tracing::error!(error = %e, "the trust bundle client could not be built: every endpoint fetch fails");
        }
        Self { web: web.ok() }
    }

    /// [`fetch`] with this fetcher.
    pub async fn fetch(
        &self,
        url: &str,
        auth: &EndpointAuth,
        now: UtcDateTime,
    ) -> Result<Fetched, FetchError> {
        // The client of whoever's source this is.
        let web = self.web.as_ref().and_then(|web| web.get().ok());
        fetch_with(web.as_ref(), url, auth, now).await
    }
}

/// A client of one `https_spiffe` endpoint: the outbound policy (DNS and
/// allowed hosts), no redirect, and TLS verified by the endpoint's SVID.
fn spiffe_client(verifier: Arc<SpiffeEndpointVerifier>) -> Result<reqwest::Client, FetchError> {
    let provider = crypto_provider();
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|_| FetchError::FetchFailed)?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    crate::services::outbound_policy::one_use_builder(
        crate::services::tenant_networks::Purpose::Identity,
    )
    .use_preconfigured_tls(tls)
    .redirect(reqwest::redirect::Policy::none())
    .timeout(FETCH_TIMEOUT)
    .connect_timeout(FETCH_TIMEOUT)
    .build()
    .map_err(|_| FetchError::FetchFailed)
}

/// Fetch and validate the bundle at `url` at `now`, authenticating the
/// endpoint by `auth`, with the installation's trust. Never follows a
/// redirect; reads at most 1 MiB.
pub async fn fetch(
    url: &str,
    auth: &EndpointAuth,
    now: UtcDateTime,
) -> Result<Fetched, FetchError> {
    static FETCHER: std::sync::OnceLock<Fetcher> = std::sync::OnceLock::new();
    FETCHER
        .get_or_init(Fetcher::installation)
        .fetch(url, auth, now)
        .await
}

async fn fetch_with(
    web: Option<&reqwest::Client>,
    url: &str,
    auth: &EndpointAuth,
    now: UtcDateTime,
) -> Result<Fetched, FetchError> {
    if !url.starts_with("https://") {
        return Err(FetchError::FetchFailed);
    }
    if let Err(denied) = crate::services::outbound_policy::check_url(url) {
        tracing::warn!(host = %denied.host, reason = denied.reason, "trust bundle endpoint refused by the outbound policy");
        return Err(FetchError::FetchFailed);
    }
    let verifier = match auth {
        EndpointAuth::WebPki => None,
        EndpointAuth::Spiffe {
            spiffe_id,
            authorities,
        } => Some(Arc::new(SpiffeEndpointVerifier::new(
            spiffe_id.clone(),
            authorities.clone(),
        ))),
    };
    let owned;
    let client = match &verifier {
        None => web.ok_or(FetchError::FetchFailed)?,
        Some(verifier) => {
            owned = spiffe_client(verifier.clone())?;
            &owned
        }
    };
    let sent = client
        .get(url)
        .header(reqwest::header::ACCEPT, "application/json")
        .send()
        .await;
    let mut response = match sent {
        Ok(response) => response,
        Err(_) => {
            // The endpoint SVID's own reason when the TLS verifier refused it.
            return Err(verifier
                .and_then(|v| v.refusal())
                .unwrap_or(FetchError::FetchFailed));
        }
    };
    if response.status() != reqwest::StatusCode::OK {
        return Err(FetchError::HttpStatus);
    }
    if response
        .content_length()
        .is_some_and(|n| n > MAX_DOCUMENT_BYTES as u64)
    {
        return Err(FetchError::TooLarge);
    }
    let mut body = Vec::new();
    loop {
        match response.chunk().await {
            Ok(Some(chunk)) => {
                if body.len() + chunk.len() > MAX_DOCUMENT_BYTES {
                    return Err(FetchError::TooLarge);
                }
                body.extend_from_slice(&chunk);
            }
            Ok(None) => break,
            Err(_) => return Err(FetchError::FetchFailed),
        }
    }
    Ok(Fetched {
        document: parse_document(&body, now)?,
    })
}

// ── the https_spiffe endpoint verifier ─────────────────────────────────────

/// The server verifier of an `https_spiffe` bundle endpoint (SPIFFE Trust
/// Domain and Bundle, "https_spiffe" profile): the endpoint's chain verifies
/// for server authentication against `authorities` (the X.509 authorities
/// of the endpoint SPIFFE ID's trust domain) at the handshake's time, its
/// leaf is an X.509-SVID (one URI SAN, a SPIFFE ID with a path, not a CA,
/// a signing key) and that SPIFFE ID equals the configured one exactly.
/// The host name is not checked: SPIFFE authentication replaces it.
pub struct SpiffeEndpointVerifier {
    spiffe_id: String,
    authorities: Arc<[Authority]>,
    provider: Arc<CryptoProvider>,
    /// Why the last handshake was refused (the fetch's error code).
    refused: Mutex<Option<FetchError>>,
}

impl fmt::Debug for SpiffeEndpointVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SpiffeEndpointVerifier")
            .field("spiffe_id", &self.spiffe_id)
            .field("authorities", &self.authorities.len())
            .finish()
    }
}

impl SpiffeEndpointVerifier {
    pub fn new(spiffe_id: String, authorities: Arc<[Authority]>) -> Self {
        Self {
            spiffe_id,
            authorities,
            provider: crypto_provider(),
            refused: Mutex::new(None),
        }
    }

    /// Why the last handshake was refused, if it was.
    pub fn refusal(&self) -> Option<FetchError> {
        *self.refused.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The judgement of a presented server chain at `now`.
    pub fn judge(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<(), FetchError> {
        let anchors: Vec<_> = self
            .authorities
            .iter()
            .filter(|a| {
                i64::try_from(now.as_secs()).is_ok_and(|secs| a.not_after().unix_seconds() > secs)
            })
            .map(|a| a.anchor().clone())
            .collect();
        if anchors.is_empty() {
            return Err(FetchError::EndpointSvidUntrusted);
        }
        let leaf = webpki::EndEntityCert::try_from(end_entity)
            .map_err(|_| FetchError::EndpointSvidUntrusted)?;
        leaf.verify_for_usage(
            self.provider.signature_verification_algorithms.all,
            &anchors,
            intermediates,
            now,
            webpki::KeyUsage::server_auth(),
            None,
            None,
        )
        .map_err(|_| FetchError::EndpointSvidUntrusted)?;
        let (spiffe_id, _) = workload_spiffe_id(end_entity.as_ref())
            .map_err(|_| FetchError::EndpointSvidUntrusted)?;
        if spiffe_id != self.spiffe_id {
            return Err(FetchError::EndpointSpiffeIdMismatch);
        }
        Ok(())
    }
}

impl ServerCertVerifier for SpiffeEndpointVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        match self.judge(end_entity, intermediates, now) {
            Ok(()) => Ok(ServerCertVerified::assertion()),
            Err(reason) => {
                *self.refused.lock().unwrap_or_else(PoisonError::into_inner) = Some(reason);
                Err(rustls::Error::InvalidCertificate(
                    rustls::CertificateError::ApplicationVerificationFailure,
                ))
            }
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

// ── snapshots ──────────────────────────────────────────────────────────────

/// The last good document of an endpoint source, kept for a restart. Only a
/// newer fetch replaces it, and never one of a lower sequence.
pub const UPSERT_SNAPSHOT_SQL: &str = "\
INSERT INTO idp_trust_bundle_snapshots (source_id, tenant_id, bundle_document, sequence, fetched_at, instance_id) \
VALUES ($1, $2, $3, $4, $5, $6) \
ON CONFLICT (source_id) DO UPDATE SET bundle_document = EXCLUDED.bundle_document, \
sequence = EXCLUDED.sequence, fetched_at = EXCLUDED.fetched_at, instance_id = EXCLUDED.instance_id \
WHERE idp_trust_bundle_snapshots.fetched_at < EXCLUDED.fetched_at \
AND (idp_trust_bundle_snapshots.sequence IS NULL OR EXCLUDED.sequence IS NULL \
OR idp_trust_bundle_snapshots.sequence <= EXCLUDED.sequence)";

/// The snapshots of the given sources.
pub const READ_SNAPSHOTS_SQL: &str = "\
SELECT source_id, bundle_document, sequence, fetched_at FROM idp_trust_bundle_snapshots \
WHERE source_id = ANY($1)";

/// A snapshot as read.
#[derive(Debug, Clone)]
pub struct Snapshot {
    pub source_id: String,
    pub document: String,
    pub sequence: Option<i64>,
    pub fetched_at: UtcDateTime,
}

/// Write a source's snapshot after a fetch. Whether the row was written
/// (`false`: a newer or higher-sequence snapshot is already there).
pub async fn write_snapshot(
    db: &PgPool,
    source_id: &str,
    tenant_id: &str,
    document: &BundleDocument,
    fetched_at: UtcDateTime,
    instance_id: &str,
) -> Result<bool, sqlx::Error> {
    let done = sqlx::query(UPSERT_SNAPSHOT_SQL)
        .bind(source_id)
        .bind(tenant_id)
        .bind(&document.text)
        .bind(document.sequence)
        .bind(fetched_at)
        .bind(instance_id)
        .execute(db)
        .await?;
    Ok(done.rows_affected() == 1)
}

/// The snapshots of `source_ids`.
pub async fn read_snapshots(
    db: &PgPool,
    source_ids: &[String],
) -> Result<Vec<Snapshot>, sqlx::Error> {
    let rows: Vec<(String, String, Option<i64>, UtcDateTime)> = sqlx::query_as(READ_SNAPSHOTS_SQL)
        .bind(source_ids)
        .fetch_all(db)
        .await?;
    Ok(rows
        .into_iter()
        .map(|(source_id, document, sequence, fetched_at)| Snapshot {
            source_id,
            document,
            sequence,
            fetched_at,
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn now() -> UtcDateTime {
        UtcDateTime::from_unix(1_800_000_000, 0).expect("a time")
    }

    fn ec_key(kid: &str) -> Value {
        let key = rcgen::KeyPair::generate().expect("key");
        let raw = key.public_key_raw();
        let b64 = |b: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b);
        json!({"use": "jwt-svid", "kid": kid, "kty": "EC", "crv": "P-256",
               "x": b64(&raw[1..33]), "y": b64(&raw[33..65])})
    }

    fn read(keys: Vec<Value>) -> Result<BundleDocument, FetchError> {
        parse_document(json!({"keys": keys}).to_string().as_bytes(), now())
    }

    #[test]
    fn jwt_authorities_are_all_or_nothing() {
        assert_eq!(
            read(vec![ec_key("a"), ec_key("b")]).map(|d| d.jwt_authorities.len()),
            Ok(2)
        );
        // A duplicate kid, a private member, no kid, an unprintable kid, an
        // alg that does not fit the key, an HMAC key, an unknown curve.
        let mut private = ec_key("p");
        private["d"] = json!("AAAA");
        let mut no_kid = ec_key("x");
        no_kid.as_object_mut().expect("object").remove("kid");
        let mut odd_kid = ec_key("x");
        odd_kid["kid"] = json!("tab\there");
        let mut wrong_alg = ec_key("w");
        wrong_alg["alg"] = json!("ES384");
        let mut hs = ec_key("h");
        hs["alg"] = json!("HS256");
        let mut curve = ec_key("c");
        curve["crv"] = json!("P-521");
        let oct = json!({"use": "jwt-svid", "kid": "o", "kty": "oct", "k": "c2VjcmV0"});
        let long_kid = {
            let mut k = ec_key("l");
            k["kid"] = json!("k".repeat(256));
            k
        };
        for (what, keys) in [
            ("duplicate kid", vec![ec_key("a"), ec_key("a")]),
            ("private member", vec![private]),
            ("no kid", vec![no_kid]),
            ("unprintable kid", vec![odd_kid]),
            ("alg of another curve", vec![wrong_alg]),
            ("hmac alg", vec![hs]),
            ("unknown curve", vec![curve]),
            ("symmetric key", vec![oct]),
            ("kid over 255", vec![long_kid]),
        ] {
            assert_eq!(
                read(keys).map(|_| ()),
                Err(FetchError::DocumentInvalid),
                "{what}"
            );
        }
        let mut stated = ec_key("s");
        stated["alg"] = json!("ES256");
        assert!(read(vec![stated]).is_ok());
    }

    #[test]
    fn an_rsa_key_under_2048_bits_is_refused() {
        let b64 = |b: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b);
        let small = json!({"use": "jwt-svid", "kid": "r", "kty": "RSA",
                           "n": b64(&[0xc5; 128]), "e": b64(&[1, 0, 1])});
        assert_eq!(
            read(vec![small]).map(|_| ()),
            Err(FetchError::DocumentInvalid)
        );
    }

    #[test]
    fn a_document_over_1_mib_is_too_large() {
        let body = vec![b' '; MAX_DOCUMENT_BYTES + 1];
        assert_eq!(
            parse_document(&body, now()).map(|_| ()),
            Err(FetchError::TooLarge)
        );
    }

    fn svid_endpoint(
        spiffe_id: &str,
        ca_ca: bool,
    ) -> (CertificateDer<'static>, Authority, CertificateDer<'static>) {
        let mut root = rcgen::CertificateParams::new(Vec::<String>::new()).expect("params");
        root.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        root.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
        let root_key = rcgen::KeyPair::generate().expect("key");
        let root_der = root.self_signed(&root_key).expect("root").der().clone();
        let issuer = rcgen::Issuer::from_params(&root, &root_key);
        let mut leaf = rcgen::CertificateParams::new(Vec::<String>::new()).expect("params");
        leaf.subject_alt_names = vec![rcgen::SanType::URI(spiffe_id.try_into().expect("uri"))];
        leaf.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        leaf.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        let key = rcgen::KeyPair::generate().expect("key");
        let leaf_der = leaf.signed_by(&key, &issuer).expect("leaf").der().clone();
        let mut web =
            rcgen::CertificateParams::new(vec!["bundle.example".to_string()]).expect("params");
        web.is_ca = if ca_ca {
            rcgen::IsCa::NoCa
        } else {
            rcgen::IsCa::ExplicitNoCa
        };
        web.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        web.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        let web_der = web.signed_by(&key, &issuer).expect("web").der().clone();
        (
            leaf_der,
            Authority::from_der(root_der).expect("root"),
            web_der,
        )
    }

    #[test]
    fn the_spiffe_endpoint_verifier_wants_that_svid_of_those_authorities() {
        let id = "spiffe://example.org/spire/server";
        let (leaf, root, web) = svid_endpoint(id, true);
        let now = UnixTime::now();
        let verifier = SpiffeEndpointVerifier::new(id.to_string(), vec![root.clone()].into());
        assert_eq!(verifier.judge(&leaf, &[], now), Ok(()));
        // Another SPIFFE ID of the same authority.
        let other = SpiffeEndpointVerifier::new(
            "spiffe://example.org/other".into(),
            vec![root.clone()].into(),
        );
        assert_eq!(
            other.judge(&leaf, &[], now),
            Err(FetchError::EndpointSpiffeIdMismatch)
        );
        // A web PKI certificate (a DNS name, no URI SAN) of the same authority.
        assert_eq!(
            verifier.judge(&web, &[], now),
            Err(FetchError::EndpointSvidUntrusted)
        );
        // Another trust domain's authorities.
        let (_, stranger, _) = svid_endpoint(id, true);
        let elsewhere = SpiffeEndpointVerifier::new(id.to_string(), vec![stranger].into());
        assert_eq!(
            elsewhere.judge(&leaf, &[], now),
            Err(FetchError::EndpointSvidUntrusted)
        );
        // No authority at all.
        let none = SpiffeEndpointVerifier::new(id.to_string(), Vec::new().into());
        assert_eq!(
            none.judge(&leaf, &[], now),
            Err(FetchError::EndpointSvidUntrusted)
        );
    }
}
