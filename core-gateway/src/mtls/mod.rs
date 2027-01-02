// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # Mutual TLS: the TLS listeners and the certificates they verify
//!
//! A gateway can open, next to the plain listener, two TLS listeners that
//! require a client certificate (TLS 1.3, RFC 8705 style):
//!
//! * the **mTLS** listener, for workloads: a workload proves possession of
//!   its X.509-SVID in the handshake, and the gateway judges the chain per
//!   request against the trust bundle of an identity provider of the
//!   request's tenant. A certificate never selects a tenant;
//! * the **proxy** listener, for a terminating proxy whose own client
//!   certificate is pinned: the only place a forwarded client certificate
//!   may ever be read.
//!
//! Modules:
//!
//! * [`listener`]: the accept loop, the handshake limits, the
//!   per-connection service (`routes::request::connection_service`) and the
//!   graceful stop.
//! * [`server_config`]: the `rustls::ServerConfig` of each listener, the
//!   server certificate reload and the swaps.
//! * [`client_verifier`]: the mTLS handshake's verifier over the union of
//!   every tenant's authorities, or over one tenant's.
//! * [`by_tenant`]: the mTLS listener of an installation whose tenants have
//!   an address each: whose a connection is, before a certificate is asked
//!   for, and what each tenant may hold.
//! * [`proxy_verifier`]: the proxy handshake's verifier (the proxy CAs and
//!   the pins).
//! * [`svid`]: the X.509-SVID profile and the per-tenant verification.
//! * [`authority`]: a trust anchor as the verifications use it, and the
//!   strict PEM bundle reader ([`pem`] decodes the blocks).
//! * [`bundles`]: the trust bundles, their grace, health and distrust.
//! * [`bundle_fetch`]: fetching bundles from their endpoints.
//! * [`revocation`]: CRL and OCSP.
//! * [`denials`]: the certificate deny list.
//! * [`bundle_signals`]: the Assurance Inbox items and metrics of a bundle.
//!
//! This module holds the types every one of them and the request layer
//! share: what a connection established ([`VerifiedPeer`], [`ProxyPeer`]),
//! what a request presents ([`PresentedCertificate`]), why a certificate is
//! refused ([`CertRefusal`]), the handshake limits ([`HandshakeLimits`]) and
//! the one interface every certificate path reads its trust through
//! ([`CertificateTrust`]).

pub mod authority;
pub mod bundle_fetch;
pub mod bundle_signals;
pub mod bundles;
pub mod by_tenant;
pub mod client_verifier;
pub mod denials;
pub mod listener;
pub mod pem;
pub mod proxy_verifier;
pub mod revocation;
pub mod server_config;
pub mod svid;

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use axum::http::StatusCode;
use brutor_time::UtcDateTime;
use rustls::pki_types::CertificateDer;
use tokio_util::sync::CancellationToken;

pub use authority::{Authority, TenantAnchors, UnionAnchors};
pub use bundles::{BundleRefusal, BundleState, Generation, TrustBundles};
pub use svid::{SvidIdentity, SvidProfile};

/// The listener a request arrived on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Listener {
    /// The plain listener (no TLS, no client certificate).
    Plain,
    /// The mTLS listener: the handshake required and verified a workload's
    /// client certificate.
    Mtls,
    /// The proxy listener: a pinned terminating proxy connects over mTLS
    /// and may forward its client's certificate.
    Proxy,
}

impl Listener {
    /// The name recorded and logged for the listener.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Plain => "plain",
            Self::Mtls => "mtls",
            Self::Proxy => "proxy",
        }
    }
}

/// Where a request's client certificate came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CertificateSource {
    /// The client presented it in this gateway's own mTLS handshake.
    Direct,
    /// A pinned Envoy proxy forwarded it (`X-Forwarded-Client-Cert`) on the
    /// proxy listener.
    Envoy,
}

impl CertificateSource {
    /// The name recorded with the possession the certificate proves.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Envoy => "envoy",
        }
    }

    /// The source named `name` ([`Self::as_str`]); `None` for any other name.
    pub fn parse(name: &str) -> Option<Self> {
        [Self::Direct, Self::Envoy]
            .into_iter()
            .find(|source| source.as_str() == name)
    }
}

// ── handshake limits ───────────────────────────────────────────────────────

/// The resource limits of one TLS listener, read once at start
/// (`BRUTOR_GATEWAY_MTLS_*`, `config::tls`). Each TLS listener applies them
/// with its own counters; the forwarded-certificate reader applies the
/// chain limits too, so a proxy cannot carry a chain the listener would
/// refuse.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandshakeLimits {
    /// A handshake not finished in this time is dropped.
    pub handshake_timeout: Duration,
    /// Handshakes in progress; a TCP connection over it is closed at once.
    pub max_handshakes_in_flight: usize,
    /// Established TLS connections; a TCP connection over it is closed at
    /// once.
    pub max_connections: usize,
    /// Certificates a client may present (leaf and intermediates, a
    /// presented root counted).
    pub max_chain_certificates: usize,
    /// DER size of one presented certificate.
    pub max_certificate_bytes: usize,
    /// DER size of the whole presented chain.
    pub max_chain_bytes: usize,
}

impl HandshakeLimits {
    /// The registry's defaults (`env_vars::BRUTOR_GATEWAY_MTLS_*`).
    pub const DEFAULT: Self = Self {
        handshake_timeout: Duration::from_millis(10_000),
        max_handshakes_in_flight: 512,
        max_connections: 10_000,
        max_chain_certificates: 5,
        max_certificate_bytes: 16_384,
        max_chain_bytes: 49_152,
    };

    /// Rule 1 of the X.509-SVID profile: the chain as presented (a
    /// presented root counted) within the count and size limits. Judged
    /// before anything of the chain is parsed.
    pub fn check_chain<'a>(
        &self,
        certificates: impl IntoIterator<Item = &'a [u8]>,
    ) -> Result<(), CertRefusal> {
        let mut count = 0usize;
        let mut total = 0usize;
        for der in certificates {
            count += 1;
            total = total.saturating_add(der.len());
            if count > self.max_chain_certificates
                || der.len() > self.max_certificate_bytes
                || total > self.max_chain_bytes
            {
                return Err(CertRefusal::ChainTooLong);
            }
        }
        Ok(())
    }
}

impl Default for HandshakeLimits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

// ── chains and certificates ────────────────────────────────────────────────

/// A presented certificate chain, DER, leaf first, as the handshake (or the
/// forwarding proxy) gave it. Nothing in it is trusted yet. Cheap to clone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerChain {
    certificates: Arc<[CertificateDer<'static>]>,
}

impl PeerChain {
    /// The chain, leaf first. `None` for an empty chain: a chain always has
    /// its leaf.
    pub fn new(certificates: Vec<CertificateDer<'static>>) -> Option<Self> {
        if certificates.is_empty() {
            return None;
        }
        Some(Self {
            certificates: certificates.into(),
        })
    }

    /// The leaf certificate.
    pub fn leaf(&self) -> &CertificateDer<'static> {
        &self.certificates[0]
    }

    /// The certificates after the leaf, as presented.
    pub fn intermediates(&self) -> &[CertificateDer<'static>] {
        &self.certificates[1..]
    }

    /// The whole chain, leaf first.
    pub fn certificates(&self) -> &[CertificateDer<'static>] {
        &self.certificates
    }
}

/// The client certificate a request presents: its source, its chain and
/// its X.509-SVID profile (rules 1 to 8, judged once per connection or per
/// forwarded header). Only a chain whose profile passed becomes one; the
/// per-tenant rules come from [`svid::verify_for_tenant`].
#[derive(Debug, Clone)]
pub struct PresentedCertificate {
    source: CertificateSource,
    chain: PeerChain,
    profile: Arc<SvidProfile>,
    /// The connection the certificate was presented on (direct only): the
    /// per-connection verification cache and the close-after-response
    /// signal.
    connection: Option<Arc<ConnectionState>>,
}

impl PresentedCertificate {
    /// A presented chain judged against the X.509-SVID profile with the
    /// listener's chain limits: what the forwarded-certificate reader makes
    /// of a chain a pinned proxy forwarded, and the verify-certificate
    /// route of a chain it was given. The refusal is the request's answer
    /// (`401 invalid_client_certificate`).
    pub fn new(
        source: CertificateSource,
        chain: PeerChain,
        limits: &HandshakeLimits,
    ) -> Result<Self, CertRefusal> {
        let profile = svid::profile(&chain, limits)?;
        Ok(Self {
            source,
            chain,
            profile: Arc::new(profile),
            connection: None,
        })
    }

    /// Where the certificate came from.
    pub fn source(&self) -> CertificateSource {
        self.source
    }

    /// The chain as presented, leaf first.
    pub fn chain(&self) -> &PeerChain {
        &self.chain
    }

    /// The X.509-SVID profile of the leaf.
    pub fn profile(&self) -> &SvidProfile {
        &self.profile
    }

    pub(crate) fn connection(&self) -> Option<&Arc<ConnectionState>> {
        self.connection.as_ref()
    }
}

impl PartialEq for PresentedCertificate {
    fn eq(&self, other: &Self) -> bool {
        self.source == other.source && self.chain == other.chain
    }
}

/// What the mTLS handshake established about a connection, once per
/// connection. A chain that fails the X.509-SVID profile does not close the
/// connection: every request on it is refused with the reason.
#[derive(Debug, Clone)]
pub enum VerifiedPeer {
    /// The handshake verified the chain against the union anchors and it
    /// passed the profile.
    Presented(PresentedCertificate),
    /// The chain failed the profile: every request is refused with this.
    Refused(CertRefusal),
}

impl VerifiedPeer {
    /// The peer of a connection whose handshake verified `certificates`
    /// (leaf first): the profile judged once, the connection's state
    /// attached.
    pub fn from_handshake(
        certificates: &[CertificateDer<'_>],
        limits: &HandshakeLimits,
        connection: Arc<ConnectionState>,
    ) -> Self {
        let owned = certificates
            .iter()
            .map(|c| c.clone().into_owned())
            .collect();
        let Some(chain) = PeerChain::new(owned) else {
            // The handshake requires a certificate; a connection without one
            // never gets here. Refused, never served as certificate-less.
            return Self::Refused(CertRefusal::Malformed);
        };
        match svid::profile(&chain, limits) {
            Ok(profile) => Self::Presented(PresentedCertificate {
                source: CertificateSource::Direct,
                chain,
                profile: Arc::new(profile),
                connection: Some(connection),
            }),
            Err(reason) => Self::Refused(reason),
        }
    }
}

/// The pin a proxy listener's TLS peer matched, from
/// `BRUTOR_GATEWAY_PROXY_CLIENT_IDS`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ProxyPin {
    /// `uri:<URI SAN>`, compared exactly.
    Uri(String),
    /// `dns:<DNS SAN>`, lower case, compared with the SAN lower-cased.
    Dns(String),
    /// `x5t#S256:<base64url SHA-256 of the leaf DER>`.
    Thumbprint(String),
}

impl std::fmt::Display for ProxyPin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Uri(uri) => write!(f, "uri:{uri}"),
            Self::Dns(name) => write!(f, "dns:{name}"),
            Self::Thumbprint(x5t) => write!(f, "x5t#S256:{x5t}"),
        }
    }
}

/// The TLS peer of a proxy-listener connection: a terminating proxy whose
/// certificate chained to a proxy CA and matched a pin in the handshake. It
/// authenticates no agent; it is the hop a forwarded certificate may come
/// over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyPeer {
    /// The pin the certificate matched (the first in configuration order).
    pub pin: ProxyPin,
    /// base64url SHA-256 of the proxy's leaf certificate (`x5t#S256`).
    pub leaf_x5t_s256: String,
}

/// The per-connection state of an mTLS connection: the verifications done
/// for each tenant (rule 11 is re-run only when the bundle generation, or
/// the time, requires it) and the signal that closes the connection after
/// the response being written.
#[derive(Debug, Default)]
pub struct ConnectionState {
    verified: Mutex<Vec<svid::CachedVerification>>,
    close: CancellationToken,
    /// The tenants the connection has served, each held open
    /// (`services::open_work`).
    serving: Mutex<Vec<Serving>>,
    /// The host the connection was opened for, where every tenant has an
    /// address of its own ([`by_tenant`]).
    host: Option<Arc<str>>,
}

/// One tenant of a connection. Dropped with it.
#[derive(Debug)]
struct Serving {
    tenant_id: String,
    ends: tokio::task::JoinHandle<()>,
}

impl Drop for Serving {
    fn drop(&mut self) {
        self.ends.abort();
    }
}

impl ConnectionState {
    /// Verifications kept per connection (one per tenant and identity
    /// provider); the oldest is dropped beyond it.
    const MAX_CACHED: usize = 8;

    pub fn new() -> Self {
        Self::default()
    }

    /// The state of a connection that was opened for `host`.
    pub fn opened_for(host: Arc<str>) -> Self {
        Self {
            host: Some(host),
            ..Self::default()
        }
    }

    /// The host the connection was opened for; `None` where the handshake
    /// does not say whose it is.
    pub fn host(&self) -> Option<&str> {
        self.host.as_deref()
    }

    /// Close the connection once the response being written is sent (an
    /// HTTP/2 connection gets a GOAWAY; streams in flight finish).
    pub fn close_after_response(&self) {
        self.close.cancel();
    }

    /// The connection has served `tenant_id`: it is closed when the tenant is
    /// stopped, after the responses in progress.
    pub fn serves(&self, tenant_id: &str, hold: &crate::services::open_work::Hold) {
        let mut serving = self.serving.lock().unwrap_or_else(PoisonError::into_inner);
        serving.retain(|s| !s.ends.is_finished());
        if serving.iter().any(|s| s.tenant_id == tenant_id) {
            return;
        }
        let (hold, close) = (hold.again(), self.close.clone());
        serving.push(Serving {
            tenant_id: tenant_id.to_string(),
            ends: tokio::spawn(async move {
                hold.stopped().await;
                close.cancel();
            }),
        });
    }

    /// Whether the connection is to be closed after its current response.
    pub fn is_closing(&self) -> bool {
        self.close.is_cancelled()
    }

    /// Resolves when [`Self::close_after_response`] was called.
    pub async fn closing(&self) {
        self.close.cancelled().await;
    }

    fn cached(&self, tenant_id: &str, idp_server_id: &str) -> Option<svid::CachedVerification> {
        let verified = self.verified.lock().unwrap_or_else(PoisonError::into_inner);
        verified
            .iter()
            .find(|c| c.tenant_id == tenant_id && c.idp_server_id == idp_server_id)
            .cloned()
    }

    fn had_success(&self) -> bool {
        !self
            .verified
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_empty()
    }

    fn remember(&self, entry: svid::CachedVerification) {
        let mut verified = self.verified.lock().unwrap_or_else(PoisonError::into_inner);
        verified.retain(|c| {
            !(c.tenant_id == entry.tenant_id && c.idp_server_id == entry.idp_server_id)
        });
        if verified.len() >= Self::MAX_CACHED {
            verified.remove(0);
        }
        verified.push(entry);
    }

    fn forget(&self, tenant_id: &str, idp_server_id: &str) {
        self.verified
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|c| !(c.tenant_id == tenant_id && c.idp_server_id == idp_server_id));
    }
}

// ── refusals ───────────────────────────────────────────────────────────────

/// Why a client certificate is refused. Each is answered `401
/// invalid_client_certificate` with its reason, except
/// [`CertRefusal::TrustBundleUnavailable`] (`503 TRUST_BUNDLE_UNAVAILABLE`:
/// the trust domain's bundle is not loaded, or is stale) and
/// [`CertRefusal::CertificateStatusUnavailable`] (`503
/// CERTIFICATE_STATUS_UNAVAILABLE`: a revocation status that must be known
/// is not), both fail closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CertRefusal {
    ChainTooLong,
    Malformed,
    Profile,
    San,
    SpiffeId,
    Lifetime,
    TrustDomainUnknown,
    TrustDomainDistrusted,
    TrustBundleUnavailable,
    ChainUntrusted,
    Validity,
    Denied,
    Revoked,
    RevocationUnpublished,
    RevocationUnsupported,
    CertificateStatusUnavailable,
}

impl CertRefusal {
    /// Every refusal, in the order the rules are checked.
    pub const ALL: [CertRefusal; 16] = [
        Self::ChainTooLong,
        Self::Malformed,
        Self::Profile,
        Self::San,
        Self::SpiffeId,
        Self::Lifetime,
        Self::TrustDomainUnknown,
        Self::TrustDomainDistrusted,
        Self::TrustBundleUnavailable,
        Self::ChainUntrusted,
        Self::Validity,
        Self::Denied,
        Self::RevocationUnsupported,
        Self::RevocationUnpublished,
        Self::Revoked,
        Self::CertificateStatusUnavailable,
    ];

    /// The machine-readable reason (`error_description`'s first word). For
    /// the two 503s it is the code itself.
    pub fn code(self) -> &'static str {
        match self {
            Self::ChainTooLong => "certificate_chain_too_long",
            Self::Malformed => "certificate_malformed",
            Self::Profile => "certificate_profile",
            Self::San => "certificate_san",
            Self::SpiffeId => "certificate_spiffe_id",
            Self::Lifetime => "certificate_lifetime",
            Self::TrustDomainUnknown => "certificate_trust_domain_unknown",
            Self::TrustDomainDistrusted => "certificate_trust_domain_distrusted",
            Self::TrustBundleUnavailable => "TRUST_BUNDLE_UNAVAILABLE",
            Self::ChainUntrusted => "certificate_chain_untrusted",
            Self::Validity => "certificate_validity",
            Self::Denied => "certificate_denied",
            Self::Revoked => "certificate_revoked",
            Self::RevocationUnpublished => "certificate_revocation_unpublished",
            Self::RevocationUnsupported => "certificate_revocation_unsupported",
            Self::CertificateStatusUnavailable => "CERTIFICATE_STATUS_UNAVAILABLE",
        }
    }

    /// The error code of the answer: `invalid_client_certificate` for the
    /// 401s, the 503's own code otherwise.
    pub fn error_code(self) -> &'static str {
        match self {
            Self::TrustBundleUnavailable | Self::CertificateStatusUnavailable => self.code(),
            _ => "invalid_client_certificate",
        }
    }

    /// The status of the answer.
    pub fn status(self) -> StatusCode {
        match self {
            Self::TrustBundleUnavailable | Self::CertificateStatusUnavailable => {
                StatusCode::SERVICE_UNAVAILABLE
            }
            _ => StatusCode::UNAUTHORIZED,
        }
    }

    /// `Retry-After` seconds of the answer: the 503s only (an outage,
    /// retried); a 401 is a decision, never retried.
    pub fn retry_after_secs(self) -> Option<u64> {
        match self.status() {
            StatusCode::SERVICE_UNAVAILABLE => Some(30),
            _ => None,
        }
    }

    /// Whether a refusal of this kind on an open connection closes it after
    /// the response: the certificate expired, its trust domain was
    /// distrusted, it was denied or revoked. A profile or tenant refusal
    /// does not (another tenant's request on the same connection may be
    /// served).
    fn closes_connection(self) -> bool {
        matches!(
            self,
            Self::Validity | Self::TrustDomainDistrusted | Self::Denied | Self::Revoked
        )
    }
}

impl std::fmt::Display for CertRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code())
    }
}

// ── the trust every certificate path reads ─────────────────────────────────

/// The tenant's `spiffe` identity provider of a trust domain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustDomainProvider {
    pub idp_server_id: String,
    /// The provider's `max_token_lifetime_s`, when set: it lowers the
    /// certificate lifetime ceiling, never raises it.
    pub max_token_lifetime_s: Option<i64>,
}

/// The authorities a provider's bundle trusts now, with the generation of
/// the bundle they come from.
#[derive(Debug, Clone)]
pub struct VerifyingBundle {
    pub generation: Generation,
    pub authorities: Arc<[Authority]>,
}

/// What the revocation and deny-list rules (12a to 12d) are asked about one
/// verified chain.
#[derive(Debug, Clone, Copy)]
pub struct StatusCheck<'a> {
    pub tenant_id: &'a str,
    pub idp_server_id: &'a str,
    /// base64url SHA-256 of the leaf DER (`x5t#S256`).
    pub leaf_x5t_s256: &'a str,
    /// The verified path without its trust anchor: the leaf, then each
    /// intermediate the path used.
    pub path: &'a [CertificateDer<'static>],
    /// The authority the path ends at.
    pub anchor: &'a Authority,
    pub now: UtcDateTime,
}

/// The one interface every certificate path reads its trust through: the
/// mTLS handshake ([`client_verifier`]), the per-request verification of a
/// direct or forwarded certificate ([`svid::verify_for_tenant`]) and the
/// verify-certificate route. [`TrustBundles`] is the gateway's; a test may
/// provide its own.
pub trait CertificateTrust: Send + Sync {
    /// Rule 9: the request tenant's enabled `spiffe` identity provider for
    /// `trust_domain` that has trust bundle sources. `None` whether another
    /// tenant has that trust domain or nobody has (no oracle).
    fn identity_provider(&self, tenant_id: &str, trust_domain: &str)
    -> Option<TrustDomainProvider>;

    /// Rules 10a and 10: whether the provider's bundle authenticates at
    /// `now` (not distrusted and, after a re-trust, loaded since; loaded and
    /// not stale), and with which authorities and generation (rule 11).
    fn authenticates(
        &self,
        idp_server_id: &str,
        now: UtcDateTime,
    ) -> Result<VerifyingBundle, BundleRefusal>;

    /// The union anchors of the mTLS handshake: every authority of every
    /// provider whose bundle authenticates, of every tenant, de-duplicated,
    /// with the generation of the union. Read on every accepted connection;
    /// the listener rebuilds its configuration when the generation moved.
    fn union(&self) -> Arc<UnionAnchors>;

    /// The anchors of the handshake at `tenant_id`'s own address: the
    /// authorities of its own providers whose bundles authenticate at `now`,
    /// and of nobody else's. Read on every such connection; the tenant's
    /// configuration is made again when they changed.
    fn anchors_of(&self, tenant_id: &str, now: UtcDateTime) -> TenantAnchors;

    /// Rules 12a to 12d, in the order 12a, 12d, 12b, 12c: the tenant's deny
    /// list, then the revocation status of every certificate of the path
    /// under the provider's revocation mode. A status not in the cache is
    /// fetched (one fetch per provider and URL; concurrent requests wait for it): never
    /// in a handshake, which asks only [`Self::denied_at_handshake`].
    fn certificate_status<'a>(
        &'a self,
        check: StatusCheck<'a>,
    ) -> futures::future::BoxFuture<'a, Result<(), CertRefusal>>;

    /// The handshake's deny check: whether every tenant with an identity
    /// provider for the leaf's trust domain denies this leaf (then no
    /// tenant would accept it, and the handshake fails).
    fn denied_at_handshake(&self, leaf: &CertificateDer<'_>) -> bool;

    /// Rule 12a alone, by thumbprint: whether `tenant_id` denies the leaf of
    /// `x5t_s256` now. Asked in the handshake at the tenant's own address,
    /// and where a certificate is judged again without its chain: a virtual
    /// MCP server's carried possession at the member
    /// (`services::carried_possession`).
    fn denies(&self, tenant_id: &str, x5t_s256: &str) -> bool;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chain_limits_count_every_presented_certificate_and_byte() {
        let limits = HandshakeLimits::DEFAULT;
        let one = vec![0u8; 100];
        assert_eq!(
            limits.check_chain(std::iter::repeat_n(one.as_slice(), 5)),
            Ok(())
        );
        assert_eq!(
            limits.check_chain(std::iter::repeat_n(one.as_slice(), 6)),
            Err(CertRefusal::ChainTooLong)
        );
        let big = vec![0u8; 16_384];
        assert_eq!(limits.check_chain([big.as_slice()]), Ok(()));
        let bigger = vec![0u8; 16_385];
        assert_eq!(
            limits.check_chain([bigger.as_slice()]),
            Err(CertRefusal::ChainTooLong)
        );
        let third = vec![0u8; 16_384];
        let over = vec![0u8; 1];
        assert_eq!(
            limits.check_chain([third.as_slice(), third.as_slice(), third.as_slice()]),
            Ok(())
        );
        assert_eq!(
            limits.check_chain([
                third.as_slice(),
                third.as_slice(),
                third.as_slice(),
                over.as_slice()
            ]),
            Err(CertRefusal::ChainTooLong)
        );
    }

    #[test]
    fn the_two_outages_answer_503_with_retry_after_and_the_rest_401() {
        for refusal in CertRefusal::ALL {
            match refusal {
                CertRefusal::TrustBundleUnavailable | CertRefusal::CertificateStatusUnavailable => {
                    assert_eq!(refusal.status(), StatusCode::SERVICE_UNAVAILABLE);
                    assert_eq!(refusal.retry_after_secs(), Some(30));
                    assert_eq!(refusal.error_code(), refusal.code());
                }
                _ => {
                    assert_eq!(refusal.status(), StatusCode::UNAUTHORIZED);
                    assert_eq!(refusal.retry_after_secs(), None);
                    assert_eq!(refusal.error_code(), "invalid_client_certificate");
                    assert!(refusal.code().starts_with("certificate_"), "{refusal}");
                }
            }
        }
    }

    #[test]
    fn the_unloaded_bundles_trust_nothing() {
        let bundles = TrustBundles::new();
        let trust: &dyn CertificateTrust = &bundles;
        assert_eq!(trust.identity_provider("default", "example.org"), None);
        assert!(matches!(
            trust.authenticates("idp-1", UtcDateTime::now()),
            Err(BundleRefusal::Unavailable)
        ));
        assert!(trust.union().authorities.is_empty());
        assert_eq!(
            bundles.state("idp-1", UtcDateTime::now()),
            BundleState::NotLoaded
        );
        assert!(!bundles.health(UtcDateTime::now()).is_degraded());
    }
}
