// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # Authorities: the trust anchors of the certificate verifications
//!
//! An [`Authority`] is one CA certificate a trust bundle (or the proxy CA
//! file) trusts, parsed once: its DER, the webpki trust anchor, its SHA-256
//! and its `notAfter` (webpki does not judge an anchor's validity; the
//! per-request verification does). [`parse_pem_bundle`] reads a PEM source
//! under the bundle rules; [`UnionAnchors`] is the handshake's union, and
//! [`TenantAnchors`] what it is at the address of one tenant.

use std::collections::HashSet;
use std::sync::Arc;

use brutor_time::UtcDateTime;
use rustls::pki_types::{CertificateDer, TrustAnchor};
use sha2::{Digest, Sha256};
use x509_cert::Certificate;
use x509_cert::der::Decode;
use x509_cert::ext::pkix::BasicConstraints;

use super::bundles::Generation;
use super::pem;

/// The most certificates a PEM source or the proxy CA file may hold.
pub const MAX_PEM_CERTIFICATES: usize = 50;

/// One trusted CA certificate.
#[derive(Debug, Clone)]
pub struct Authority {
    der: CertificateDer<'static>,
    anchor: TrustAnchor<'static>,
    sha256: [u8; 32],
    subject: String,
    not_after: UtcDateTime,
}

/// Why a certificate is not an authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthorityError {
    /// Not an X.509 certificate in DER, or webpki cannot make a trust
    /// anchor of it.
    Unreadable,
    /// Not a CA (`basicConstraints` absent or `cA = false`).
    NotCa,
}

impl Authority {
    /// Parse `der` as a CA certificate.
    pub fn from_der(der: CertificateDer<'static>) -> Result<Self, AuthorityError> {
        let certificate =
            Certificate::from_der(der.as_ref()).map_err(|_| AuthorityError::Unreadable)?;
        let tbs = &certificate.tbs_certificate;
        let is_ca = matches!(
            tbs.get::<BasicConstraints>(),
            Ok(Some((_, BasicConstraints { ca: true, .. })))
        );
        if !is_ca {
            return Err(AuthorityError::NotCa);
        }
        let not_after = to_utc(&tbs.validity.not_after).ok_or(AuthorityError::Unreadable)?;
        let anchor = webpki::anchor_from_trusted_cert(&der)
            .map_err(|_| AuthorityError::Unreadable)?
            .to_owned();
        let sha256 = Sha256::digest(der.as_ref()).into();
        Ok(Self {
            subject: tbs.subject.to_string(),
            der,
            anchor,
            sha256,
            not_after,
        })
    }

    /// The certificate, DER.
    pub fn der(&self) -> &CertificateDer<'static> {
        &self.der
    }

    /// The webpki trust anchor.
    pub fn anchor(&self) -> &TrustAnchor<'static> {
        &self.anchor
    }

    /// SHA-256 of the DER.
    pub fn sha256(&self) -> &[u8; 32] {
        &self.sha256
    }

    /// Lowercase hex SHA-256 of the DER, as the status shows it.
    pub fn sha256_hex(&self) -> String {
        hex::encode(self.sha256)
    }

    /// The subject distinguished name (the LDAP string form of a distinguished name).
    pub fn subject(&self) -> &str {
        &self.subject
    }

    /// The authority's `notAfter`.
    pub fn not_after(&self) -> UtcDateTime {
        self.not_after
    }

    /// Whether the authority is still valid at `now` (`notAfter` later than
    /// `now`).
    pub fn is_valid_at(&self, now: UtcDateTime) -> bool {
        self.not_after > now
    }

    /// Whether `anchor` is this authority's trust anchor.
    pub(crate) fn is_anchor(&self, anchor: &TrustAnchor<'_>) -> bool {
        self.anchor.subject.as_ref() == anchor.subject.as_ref()
            && self.anchor.subject_public_key_info.as_ref()
                == anchor.subject_public_key_info.as_ref()
    }
}

/// An X.509 time as UTC.
pub(crate) fn to_utc(time: &x509_cert::time::Time) -> Option<UtcDateTime> {
    let secs = i64::try_from(time.to_unix_duration().as_secs()).ok()?;
    UtcDateTime::from_unix(secs, 0)
}

/// The authorities a PEM source holds at `now`.
#[derive(Debug, Clone)]
pub struct PemAuthorities {
    /// In document order, de-duplicated by DER.
    pub authorities: Vec<Authority>,
    /// Those whose `notAfter` was not later than `now`: dropped.
    pub dropped_expired: Vec<Authority>,
}

/// Why a PEM source authenticates nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PemBundleError {
    /// Not 1 to 50 `CERTIFICATE` blocks of CA certificates and whitespace,
    /// or it names a private key (`pem_invalid`).
    Invalid,
    /// Every authority had expired (`bundle_no_authorities`).
    NoAuthorities,
}

impl PemBundleError {
    /// The code the bundle status shows.
    pub fn code(self) -> &'static str {
        match self {
            Self::Invalid => "pem_invalid",
            Self::NoAuthorities => "bundle_no_authorities",
        }
    }
}

/// Read `text` as a PEM source of authorities at `now`: 1 to 50
/// `CERTIFICATE` blocks with nothing but whitespace outside them, each a CA
/// certificate; a text that mentions `PRIVATE KEY` anywhere is refused
/// whole. An authority that has expired by `now` is dropped and listed.
pub fn parse_pem_bundle(text: &str, now: UtcDateTime) -> Result<PemAuthorities, PemBundleError> {
    if text.contains("PRIVATE KEY") {
        return Err(PemBundleError::Invalid);
    }
    let blocks = pem::decode(text).map_err(|_| PemBundleError::Invalid)?;
    if blocks.is_empty() || blocks.len() > MAX_PEM_CERTIFICATES {
        return Err(PemBundleError::Invalid);
    }
    let mut seen = HashSet::new();
    let mut authorities = Vec::new();
    let mut dropped_expired = Vec::new();
    for block in blocks {
        if block.label != "CERTIFICATE" {
            return Err(PemBundleError::Invalid);
        }
        let authority = Authority::from_der(CertificateDer::from(block.der))
            .map_err(|_| PemBundleError::Invalid)?;
        if !seen.insert(*authority.sha256()) {
            continue;
        }
        if authority.is_valid_at(now) {
            authorities.push(authority);
        } else {
            dropped_expired.push(authority);
        }
    }
    if authorities.is_empty() {
        return Err(PemBundleError::NoAuthorities);
    }
    Ok(PemAuthorities {
        authorities,
        dropped_expired,
    })
}

/// The union anchors of the mTLS handshake: every authority of every
/// provider whose bundle authenticates, of every tenant, de-duplicated by
/// DER SHA-256. Passing the handshake proves only that the peer holds the
/// key of a certificate that chains to *some* tenant's authority; identity
/// is decided per request.
#[derive(Debug, Clone)]
pub struct UnionAnchors {
    /// The generation of the union: it moves whenever the set changes.
    pub generation: Generation,
    pub authorities: Arc<[Authority]>,
    /// How many trust domains contributed (the startup log's count).
    pub trust_domains: usize,
}

impl UnionAnchors {
    /// The union of `authorities` (de-duplicated, first kept).
    pub fn new(
        generation: Generation,
        authorities: impl IntoIterator<Item = Authority>,
        trust_domains: usize,
    ) -> Self {
        let mut seen = HashSet::new();
        let authorities: Vec<Authority> = authorities
            .into_iter()
            .filter(|a| seen.insert(*a.sha256()))
            .collect();
        Self {
            generation,
            authorities: authorities.into(),
            trust_domains,
        }
    }

    /// No authority: every handshake fails.
    pub fn empty() -> Self {
        Self::new(Generation(0), [], 0)
    }
}

/// The anchors of the handshake at one tenant's own address: the bundles of
/// its providers that authenticate now, shared with the verification of each
/// request and copied for nobody.
#[derive(Debug, Clone, Default)]
pub struct TenantAnchors {
    /// Which bundles they are. Two of the same generations are the same.
    pub generations: Vec<Generation>,
    pub bundles: Vec<Arc<[Authority]>>,
}

impl TenantAnchors {
    pub fn authorities(&self) -> impl Iterator<Item = &Authority> {
        self.bundles.iter().flat_map(|bundle| bundle.iter())
    }
}
