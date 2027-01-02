// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # The mTLS handshake's client verifier
//!
//! [`UnionClientVerifier`] verifies a presented chain in the handshake:
//!
//! 1. the chain as presented within the listener's limits (count, size of
//!    each certificate, size of the whole), before any parsing;
//! 2. the chain against the **union anchors** (every authority of every
//!    loaded, not stale, not distrusted bundle of every tenant), usage
//!    `clientAuth`, through rustls's webpki verifier;
//! 3. the deny list: a leaf every tenant with a provider for its trust
//!    domain denies fails the handshake.
//!
//! At the address of one tenant ([`super::by_tenant`]) the anchors are that
//! tenant's and so is the deny list ([`UnionClientVerifier::of_tenant`]).
//!
//! A client certificate is mandatory, and the `CertificateRequest` carries
//! no CA names (tenants' authorities are nobody else's business). Passing
//! the handshake proves possession of the key of a certificate that chains
//! to *some* tenant's authority, nothing more: identity is decided per
//! request ([`super::svid::verify_for_tenant`]).

use std::fmt;
use std::sync::Arc;

use rustls::client::danger::HandshakeSignatureValid;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, UnixTime};
use rustls::server::WebPkiClientVerifier;
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{CertificateError, DigitallySignedStruct, DistinguishedName, RootCertStore};

use super::bundles::Generation;
use super::denials::x5t_s256;
use super::svid::crypto_provider;
use super::{CertificateTrust, HandshakeLimits, TenantAnchors, UnionAnchors};

/// Why a handshake's client certificate was refused, as the metric labels
/// it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandshakeRefusal {
    ChainTooLong,
    Untrusted,
    Denied,
    NotPinned,
}

impl HandshakeRefusal {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ChainTooLong => "chain_too_long",
            Self::Untrusted => "untrusted",
            Self::Denied => "denied",
            Self::NotPinned => "proxy_peer_not_pinned",
        }
    }
}

impl fmt::Display for HandshakeRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::error::Error for HandshakeRefusal {}

/// The rustls error of a refused client certificate.
pub(crate) fn refused(reason: HandshakeRefusal) -> rustls::Error {
    let error = match reason {
        HandshakeRefusal::ChainTooLong | HandshakeRefusal::NotPinned => {
            CertificateError::Other(rustls::OtherError(Arc::new(reason)))
        }
        HandshakeRefusal::Untrusted => CertificateError::UnknownIssuer,
        HandshakeRefusal::Denied => CertificateError::Revoked,
    };
    rustls::Error::InvalidCertificate(error)
}

/// The rustls webpki verifier over `roots`, client certificate mandatory,
/// no CRL; `None` for no root (rustls refuses to build one: every handshake
/// then fails).
pub(crate) fn webpki_verifier(
    roots: impl IntoIterator<Item = rustls::pki_types::TrustAnchor<'static>>,
    provider: Arc<CryptoProvider>,
) -> Option<Arc<dyn ClientCertVerifier>> {
    let mut store = RootCertStore::empty();
    store.extend(roots);
    if store.is_empty() {
        return None;
    }
    WebPkiClientVerifier::builder_with_provider(Arc::new(store), provider)
        .build()
        .ok()
}

/// The mTLS handshake's verifier over the union anchors of one generation, or
/// over the anchors of one tenant.
pub struct UnionClientVerifier {
    limits: HandshakeLimits,
    generation: Generation,
    /// Whose anchors they are; `None`: everybody's.
    tenant_id: Option<String>,
    inner: Option<Arc<dyn ClientCertVerifier>>,
    trust: Arc<dyn CertificateTrust>,
    provider: Arc<CryptoProvider>,
}

impl fmt::Debug for UnionClientVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnionClientVerifier")
            .field("limits", &self.limits)
            .field("generation", &self.generation)
            .field("anchored", &self.inner.is_some())
            .finish()
    }
}

impl UnionClientVerifier {
    /// The verifier of `union`. With no authority every handshake fails.
    pub fn new(
        union: &UnionAnchors,
        trust: Arc<dyn CertificateTrust>,
        limits: HandshakeLimits,
    ) -> Self {
        let provider = crypto_provider();
        let inner = webpki_verifier(
            union.authorities.iter().map(|a| a.anchor().clone()),
            provider.clone(),
        );
        Self {
            limits,
            generation: union.generation,
            tenant_id: None,
            inner,
            trust,
            provider,
        }
    }

    /// The verifier at the address of `tenant_id`, over its own `anchors`.
    /// With no authority every handshake fails.
    pub fn of_tenant(
        tenant_id: &str,
        anchors: &TenantAnchors,
        trust: Arc<dyn CertificateTrust>,
        limits: HandshakeLimits,
    ) -> Self {
        let provider = crypto_provider();
        let inner = webpki_verifier(
            anchors.authorities().map(|a| a.anchor().clone()),
            provider.clone(),
        );
        Self {
            limits,
            generation: anchors
                .generations
                .iter()
                .copied()
                .max()
                .unwrap_or(Generation(0)),
            tenant_id: Some(tenant_id.to_string()),
            inner,
            trust,
            provider,
        }
    }

    /// The generation of the union it verifies against.
    pub fn generation(&self) -> Generation {
        self.generation
    }

    /// Steps 1 to 3 of the handshake's judgement, with the reason.
    pub fn judge(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<(), HandshakeRefusal> {
        self.limits
            .check_chain(
                std::iter::once(end_entity.as_ref())
                    .chain(intermediates.iter().map(|c| c.as_ref())),
            )
            .map_err(|_| HandshakeRefusal::ChainTooLong)?;
        let Some(inner) = &self.inner else {
            return Err(HandshakeRefusal::Untrusted);
        };
        inner
            .verify_client_cert(end_entity, intermediates, now)
            .map_err(|_| HandshakeRefusal::Untrusted)?;
        let denied = match &self.tenant_id {
            Some(tenant_id) => self.trust.denies(tenant_id, &x5t_s256(end_entity)),
            None => self.trust.denied_at_handshake(end_entity),
        };
        if denied {
            return Err(HandshakeRefusal::Denied);
        }
        Ok(())
    }
}

impl ClientCertVerifier for UnionClientVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        match self.judge(end_entity, intermediates, now) {
            Ok(()) => Ok(ClientCertVerified::assertion()),
            Err(reason) => {
                metrics::counter!(
                    "brutor_mtls_listener_handshake_failures_total",
                    "reason" => reason.as_str()
                )
                .increment(1);
                Err(refused(reason))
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

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}
