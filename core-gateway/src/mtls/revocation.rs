// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # Revocation of client certificates: CRL and OCSP
//!
//! Rules 12d, 12b and 12c of the X.509-SVID verification, after the deny
//! list (12a), for every certificate of the verified path but its trust
//! anchor (the leaf and each intermediate), under the identity provider's
//! `certificate_revocation_mode`:
//!
//! * **Sources** are read from the certificates only: OCSP responders from
//!   the Authority Information Access (`id-ad-ocsp`, `http`/`https`), CRL
//!   distribution points (full-name `http`/`https` URIs). A certificate that
//!   names only sources this gateway does not support (`ldap`, `ftp`, a
//!   relative name, an indirect CRL, a partial-reason CRL, a delta CRL) is
//!   refused under either mode (`certificate_revocation_unsupported`);
//!   under `require` a certificate that names none is refused
//!   (`certificate_revocation_unpublished`). Under `if_published` a
//!   certificate that names none (a SPIRE SVID) is judged by its lifetime.
//! * **Status**: OCSP first; when OCSP gives no fresh, verifiable answer,
//!   the CRL. `revoked` from either refuses (`certificate_revoked`), even
//!   when the other said good; a certificate whose status is required and
//!   not known fresh refuses with `503 CERTIFICATE_STATUS_UNAVAILABLE` (an
//!   outage, fail closed; there is no soft-fail mode). A revoked status of
//!   one certificate wins over a missing status of another.
//! * **OCSP** (RFC 6960): a `BasicOCSPResponse` whose `CertID` (SHA-1 or
//!   SHA-256) matches the certificate's issuer name hash, issuer key hash
//!   and serial; signed by the issuer, or by a delegated responder
//!   certificate issued directly by the issuer, carrying
//!   `id-kp-OCSPSigning`, valid now (RFC 6960 §4.2.2.2); signature
//!   algorithms of the gateway's provider; `thisUpdate ≤ now + 60 s`,
//!   `nextUpdate > now` (absent: fresh for 300 s after `thisUpdate`);
//!   `unknown` is no status. No request nonce: answers are cached per
//!   (issuer key hash, serial) until `nextUpdate`, at most 100 000.
//! * **CRL** (RFC 5280): parsed by rustls-webpki's `OwnedCertRevocationList`
//!   (version 2, `nextUpdate` required, no delta CRL, no indirect CRL),
//!   signed by the certificate's issuer (whose key usage, when stated,
//!   includes `cRLSign`), the issuer name the certificate's, the issuing
//!   distribution point's scope covering the certificate (user or CA
//!   certificates, the distribution point fetched, no partial reasons),
//!   `thisUpdate ≤ now + 60 s`, never used past `nextUpdate`. Cached by URL
//!   until `nextUpdate` and refreshed in the background from 75 % of
//!   `thisUpdate → nextUpdate`.
//! * **Fetching**: through the outbound policy client (allowed hosts, DNS
//!   policy, the installation's trust for `https`), plain `http` allowed for
//!   these two signed objects only (RFC 5280 §4.2.1.13, RFC 6960 Appendix A:
//!   the signature is their integrity), no redirect; OCSP `POST
//!   application/ocsp-request`, answer ≤ 64 KiB in 5 s; CRL `GET` ≤ 10 MiB
//!   in 10 s. One fetch per URL at a time (concurrent requests wait for it);
//!   a failed URL is not asked again for 10 s. Nothing is fetched in a TLS
//!   handshake: the checks run per request, after the chain verified (a
//!   URL is only ever read from a certificate that chains to a trusted
//!   authority).
//! * A distrust of the trust domain discards its caches with its bundles.

use crate::services::outbound_policy::{self, PolicyClient};
use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use brutor_time::{SignedDuration, UtcDateTime};
use dashmap::DashMap;
use rustls::pki_types::CertificateDer;
use serde_json::{Value, json};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use x509_cert::Certificate;
use x509_cert::der::asn1::{Null, ObjectIdentifier, OctetString};
use x509_cert::der::{Decode, Encode};
use x509_cert::ext::pkix::crl::dp::IssuingDistributionPoint;
use x509_cert::ext::pkix::name::{DistributionPointName, GeneralName};
use x509_cert::ext::pkix::{
    AuthorityInfoAccessSyntax, CrlDistributionPoints, ExtendedKeyUsage, FreshestCrl, KeyUsage,
};
use x509_cert::spki::AlgorithmIdentifierOwned;

use super::authority::to_utc;
use super::bundles::RevocationMode;
use super::svid::crypto_provider;
use super::{CertRefusal, StatusCheck};

/// The largest OCSP answer read.
pub const MAX_OCSP_BYTES: usize = 64 * 1024;
/// The largest CRL read.
pub const MAX_CRL_BYTES: usize = 10 * 1024 * 1024;
/// OCSP answers kept.
pub const MAX_OCSP_ENTRIES: u64 = 100_000;
/// How long an OCSP answer without `nextUpdate` is fresh.
pub const OCSP_DEFAULT_FRESH_S: i64 = 300;
/// The clock skew `thisUpdate` may show.
pub const THIS_UPDATE_SKEW_S: i64 = 60;
/// How long a failed URL is not asked again.
pub const FAILURE_HOLD_S: i64 = 10;
const OCSP_TIMEOUT: Duration = Duration::from_secs(5);
const CRL_TIMEOUT: Duration = Duration::from_secs(10);

const ID_AD_OCSP: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.48.1");
const ID_PKIX_OCSP_BASIC: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.48.1.1");
const ID_KP_OCSP_SIGNING: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.9");
const ID_SHA1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.14.3.2.26");
const ID_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
const ID_CE_ISSUING_DISTRIBUTION_POINT: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.5.29.28");
const ID_CE_DELTA_CRL_INDICATOR: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.27");

/// The method a status came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Method {
    Ocsp,
    Crl,
}

impl Method {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ocsp => "ocsp",
            Self::Crl => "crl",
        }
    }
}

/// A certificate's status as an authority published it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Good,
    Revoked,
}

/// Why a status could not be had, as the metrics and the status name it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StatusError {
    FetchFailed,
    HttpStatus,
    TooLarge,
    /// Not a response or list this gateway accepts.
    DocumentInvalid,
    /// The signature, the signer or the scope does not verify.
    Unverifiable,
    /// Not fresh (`thisUpdate` in the future, past `nextUpdate`).
    NotFresh,
    /// OCSP `unknown`, or an answer about another certificate.
    Unknown,
}

impl StatusError {
    pub fn code(self) -> &'static str {
        match self {
            Self::FetchFailed => "fetch_failed",
            Self::HttpStatus => "http_status",
            Self::TooLarge => "too_large",
            Self::DocumentInvalid => "document_invalid",
            Self::Unverifiable => "unverifiable",
            Self::NotFresh => "not_fresh",
            Self::Unknown => "unknown",
        }
    }
}

// ── what a certificate publishes ───────────────────────────────────────────

/// What a certificate of the path says about its revocation, and what its
/// issuer is.
#[derive(Debug, Clone)]
pub(crate) struct Facts {
    ocsp: Vec<String>,
    crls: Vec<String>,
    /// It names a source, and none of them is supported.
    only_unsupported: bool,
    /// It names a CRL distribution point (supported or not).
    names_crl: bool,
    serial: Vec<u8>,
    is_ca: bool,
    /// The certificate's issuer name, DER.
    issuer_name: Vec<u8>,
    issuer: Arc<Issuer>,
}

/// The issuer of a certificate, as the status checks need it.
#[derive(Debug)]
pub(crate) struct Issuer {
    subject: Vec<u8>,
    /// The SubjectPublicKeyInfo, DER.
    spki: Vec<u8>,
    key_usage_crl_sign: Option<bool>,
    sha1_name: Vec<u8>,
    sha1_key: Vec<u8>,
    sha256_name: Vec<u8>,
    sha256_key: Vec<u8>,
}

impl Issuer {
    fn of(der: &[u8]) -> Option<Self> {
        let certificate = Certificate::from_der(der).ok()?;
        let tbs = &certificate.tbs_certificate;
        let subject = tbs.subject.to_der().ok()?;
        let spki = tbs.subject_public_key_info.to_der().ok()?;
        let key = tbs
            .subject_public_key_info
            .subject_public_key
            .raw_bytes()
            .to_vec();
        let key_usage_crl_sign = match tbs.get::<KeyUsage>() {
            Ok(Some((_, usage))) => Some(usage.crl_sign()),
            Ok(None) => None,
            Err(_) => return None,
        };
        Some(Self {
            sha1_name: Sha1::digest(&subject).to_vec(),
            sha1_key: Sha1::digest(&key).to_vec(),
            sha256_name: Sha256::digest(&subject).to_vec(),
            sha256_key: Sha256::digest(&key).to_vec(),
            subject,
            spki,
            key_usage_crl_sign,
        })
    }
}

fn http_uri(name: &GeneralName) -> Option<String> {
    match name {
        GeneralName::UniformResourceIdentifier(uri) => {
            let uri = uri.as_str();
            (uri.starts_with("http://") || uri.starts_with("https://")).then(|| uri.to_string())
        }
        _ => None,
    }
}

/// Read a certificate's sources and its issuer's identity.
pub(crate) fn facts(der: &[u8], issuer_der: &[u8]) -> Option<Facts> {
    let certificate = Certificate::from_der(der).ok()?;
    let tbs = &certificate.tbs_certificate;
    let mut named = false;
    let mut ocsp = Vec::new();
    if let Some((_, aia)) = tbs.get::<AuthorityInfoAccessSyntax>().ok()? {
        for access in aia.0 {
            if access.access_method == ID_AD_OCSP {
                named = true;
                ocsp.extend(http_uri(&access.access_location));
            }
        }
    }
    let delta = tbs.get::<FreshestCrl>().ok()?.is_some();
    let mut crls = Vec::new();
    let mut names_crl = false;
    if let Some((_, points)) = tbs.get::<CrlDistributionPoints>().ok()? {
        for point in points.0 {
            named = true;
            names_crl = true;
            // An indirect CRL (another issuer) and a partial-reason CRL are
            // not supported; nor is a base CRL that a delta CRL completes.
            if point.crl_issuer.is_some() || point.reasons.is_some() || delta {
                continue;
            }
            if let Some(DistributionPointName::FullName(names)) = &point.distribution_point {
                crls.extend(names.iter().filter_map(http_uri));
            }
        }
    }
    let is_ca = matches!(
        tbs.get::<x509_cert::ext::pkix::BasicConstraints>().ok()?,
        Some((_, x509_cert::ext::pkix::BasicConstraints { ca: true, .. }))
    );
    ocsp.dedup();
    crls.dedup();
    Some(Facts {
        only_unsupported: named && ocsp.is_empty() && crls.is_empty(),
        names_crl,
        ocsp,
        crls,
        serial: tbs.serial_number.as_bytes().to_vec(),
        is_ca,
        issuer_name: tbs.issuer.to_der().ok()?,
        issuer: Arc::new(Issuer::of(issuer_der)?),
    })
}

// ── signatures ─────────────────────────────────────────────────────────────

/// The DER content of a SEQUENCE (its header removed): webpki's form of an
/// algorithm identifier.
fn sequence_content(der: &[u8]) -> Option<&[u8]> {
    if der.first() != Some(&0x30) {
        return None;
    }
    let first = *der.get(1)?;
    let (header, len) = if first < 0x80 {
        (2, usize::from(first))
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 4 {
            return None;
        }
        let mut len = 0usize;
        for b in der.get(2..2 + n)? {
            len = (len << 8) | usize::from(*b);
        }
        (2 + n, len)
    };
    let content = der.get(header..header + len)?;
    (header + len == der.len()).then_some(content)
}

/// Whether `signature` over `message` verifies with the key of `spki` (a
/// SubjectPublicKeyInfo, DER) under `algorithm`, with the gateway's
/// signature algorithms (webpki's set on aws-lc).
pub(crate) fn verify_signature(
    spki: &[u8],
    algorithm: &AlgorithmIdentifierOwned,
    message: &[u8],
    signature: &[u8],
) -> bool {
    let Ok(spki) = x509_cert::spki::SubjectPublicKeyInfoOwned::from_der(spki) else {
        return false;
    };
    let (Ok(key_alg_der), Ok(sig_alg_der)) = (spki.algorithm.to_der(), algorithm.to_der()) else {
        return false;
    };
    let (Some(key_alg), Some(sig_alg)) = (
        sequence_content(&key_alg_der),
        sequence_content(&sig_alg_der),
    ) else {
        return false;
    };
    let key = spki.subject_public_key.raw_bytes();
    let provider = crypto_provider();
    provider
        .signature_verification_algorithms
        .all
        .iter()
        .filter(|alg| {
            alg.public_key_alg_id().as_ref() == key_alg
                && alg.signature_alg_id().as_ref() == sig_alg
        })
        .any(|alg| alg.verify_signature(key, message, signature).is_ok())
}

// ── OCSP ───────────────────────────────────────────────────────────────────

/// The OCSP request for a certificate (one `CertID`, SHA-1 as RFC 5019
/// profiles it; responses with a SHA-256 `CertID` are accepted too).
pub(crate) fn ocsp_request(facts: &Facts) -> Option<Vec<u8>> {
    use x509_ocsp::{OcspRequest, Request, TbsRequest, Version};
    let cert_id = x509_ocsp::CertId {
        hash_algorithm: AlgorithmIdentifierOwned {
            oid: ID_SHA1,
            parameters: Some(Null.into()),
        },
        issuer_name_hash: OctetString::new(facts.issuer.sha1_name.clone()).ok()?,
        issuer_key_hash: OctetString::new(facts.issuer.sha1_key.clone()).ok()?,
        serial_number: x509_cert::serial_number::SerialNumber::new(&facts.serial).ok()?,
    };
    OcspRequest {
        tbs_request: TbsRequest {
            version: Version::V1,
            requestor_name: None,
            request_list: vec![Request {
                req_cert: cert_id,
                single_request_extensions: None,
            }],
            request_extensions: None,
        },
        optional_signature: None,
    }
    .to_der()
    .ok()
}

fn ocsp_time(time: &x509_ocsp::OcspGeneralizedTime) -> Option<UtcDateTime> {
    let secs = i64::try_from(time.0.to_unix_duration().as_secs()).ok()?;
    UtcDateTime::from_unix(secs, 0)
}

/// A verified OCSP answer about one certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct OcspAnswer {
    pub status: Status,
    pub this_update: UtcDateTime,
    /// Until when it may be used.
    pub fresh_until: UtcDateTime,
}

/// Validate an OCSP response about `facts`' certificate at `now` (module
/// documentation).
pub(crate) fn validate_ocsp(
    body: &[u8],
    facts: &Facts,
    now: UtcDateTime,
) -> Result<OcspAnswer, StatusError> {
    use x509_ocsp::{BasicOcspResponse, CertStatus, OcspResponse, OcspResponseStatus, ResponderId};
    let response = OcspResponse::from_der(body).map_err(|_| StatusError::DocumentInvalid)?;
    if response.response_status != OcspResponseStatus::Successful {
        return Err(StatusError::Unknown);
    }
    let bytes = response
        .response_bytes
        .ok_or(StatusError::DocumentInvalid)?;
    if bytes.response_type != ID_PKIX_OCSP_BASIC {
        return Err(StatusError::DocumentInvalid);
    }
    let basic = BasicOcspResponse::from_der(bytes.response.as_bytes())
        .map_err(|_| StatusError::DocumentInvalid)?;
    let tbs = basic
        .tbs_response_data
        .to_der()
        .map_err(|_| StatusError::DocumentInvalid)?;
    let signature = basic
        .signature
        .as_bytes()
        .ok_or(StatusError::DocumentInvalid)?;
    let issuer = &facts.issuer;
    // The signer: the issuer itself, or a delegated responder certificate
    // the response carries, issued directly by the issuer.
    let names_issuer = match &basic.tbs_response_data.responder_id {
        ResponderId::ByName(name) => {
            name.to_der().ok().as_deref() == Some(issuer.subject.as_slice())
        }
        ResponderId::ByKey(hash) => hash.as_bytes() == issuer.sha1_key.as_slice(),
    };
    let signer_spki = if names_issuer {
        issuer.spki.clone()
    } else {
        delegated_responder(&basic, issuer, now)?
    };
    if !verify_signature(&signer_spki, &basic.signature_algorithm, &tbs, signature) {
        return Err(StatusError::Unverifiable);
    }
    let single = basic
        .tbs_response_data
        .responses
        .iter()
        .find(|single| cert_id_matches(&single.cert_id, facts))
        .ok_or(StatusError::Unknown)?;
    let this_update = ocsp_time(&single.this_update).ok_or(StatusError::DocumentInvalid)?;
    if this_update > now + SignedDuration::from_secs(THIS_UPDATE_SKEW_S) {
        return Err(StatusError::NotFresh);
    }
    let fresh_until = match &single.next_update {
        Some(next) => ocsp_time(next).ok_or(StatusError::DocumentInvalid)?,
        None => this_update + SignedDuration::from_secs(OCSP_DEFAULT_FRESH_S),
    };
    if fresh_until <= now {
        return Err(StatusError::NotFresh);
    }
    let status = match single.cert_status {
        CertStatus::Good(_) => Status::Good,
        CertStatus::Revoked(_) => Status::Revoked,
        CertStatus::Unknown(_) => return Err(StatusError::Unknown),
    };
    Ok(OcspAnswer {
        status,
        this_update,
        fresh_until,
    })
}

fn cert_id_matches(cert_id: &x509_ocsp::CertId, facts: &Facts) -> bool {
    let (name, key) = if cert_id.hash_algorithm.oid == ID_SHA1 {
        (&facts.issuer.sha1_name, &facts.issuer.sha1_key)
    } else if cert_id.hash_algorithm.oid == ID_SHA256 {
        (&facts.issuer.sha256_name, &facts.issuer.sha256_key)
    } else {
        return false;
    };
    cert_id.issuer_name_hash.as_bytes() == name.as_slice()
        && cert_id.issuer_key_hash.as_bytes() == key.as_slice()
        && cert_id.serial_number.as_bytes() == facts.serial.as_slice()
        // The certificate's issuer is the one named (a path whose
        // certificate names another issuer never gets here).
        && facts.issuer_name == facts.issuer.subject
}

/// The SubjectPublicKeyInfo of the delegated responder that signed `basic`
/// (RFC 6960 §4.2.2.2): a certificate the response carries, named by the
/// responder ID, issued directly by `issuer` (its issuer name, its
/// signature), with `id-kp-OCSPSigning`, valid at `now`.
fn delegated_responder(
    basic: &x509_ocsp::BasicOcspResponse,
    issuer: &Issuer,
    now: UtcDateTime,
) -> Result<Vec<u8>, StatusError> {
    use x509_ocsp::ResponderId;
    let certs = basic.certs.as_deref().unwrap_or(&[]);
    for responder in certs {
        let tbs = &responder.tbs_certificate;
        let named = match &basic.tbs_response_data.responder_id {
            ResponderId::ByName(name) => *name == tbs.subject,
            ResponderId::ByKey(hash) => {
                hash.as_bytes()
                    == Sha1::digest(tbs.subject_public_key_info.subject_public_key.raw_bytes())
                        .as_slice()
            }
        };
        if !named {
            continue;
        }
        if tbs.issuer.to_der().ok().as_deref() != Some(issuer.subject.as_slice()) {
            return Err(StatusError::Unverifiable);
        }
        let (Ok(tbs_der), Some(signature)) = (tbs.to_der(), responder.signature.as_bytes()) else {
            return Err(StatusError::Unverifiable);
        };
        if !verify_signature(
            &issuer.spki,
            &responder.signature_algorithm,
            &tbs_der,
            signature,
        ) {
            return Err(StatusError::Unverifiable);
        }
        let signing = matches!(
            tbs.get::<ExtendedKeyUsage>(),
            Ok(Some((_, eku))) if eku.0.contains(&ID_KP_OCSP_SIGNING)
        );
        if !signing {
            return Err(StatusError::Unverifiable);
        }
        let (Some(not_before), Some(not_after)) = (
            to_utc(&tbs.validity.not_before),
            to_utc(&tbs.validity.not_after),
        ) else {
            return Err(StatusError::Unverifiable);
        };
        if now < not_before || now >= not_after {
            return Err(StatusError::Unverifiable);
        }
        return tbs
            .subject_public_key_info
            .to_der()
            .map_err(|_| StatusError::Unverifiable);
    }
    Err(StatusError::Unverifiable)
}

// ── CRL ────────────────────────────────────────────────────────────────────

/// A CRL validated for one issuer and distribution point.
#[derive(Debug)]
pub(crate) struct ValidCrl {
    crl: webpki::CertRevocationList<'static>,
    pub this_update: UtcDateTime,
    pub next_update: UtcDateTime,
    pub entries: usize,
    only_user: bool,
    only_ca: bool,
}

impl ValidCrl {
    /// The status of a certificate of serial `serial` (a CA certificate
    /// when `is_ca`) at `now`; `None` when this CRL does not cover it or is
    /// past its `nextUpdate`.
    fn status(&self, serial: &[u8], is_ca: bool, now: UtcDateTime) -> Option<Status> {
        if now >= self.next_update || (self.only_user && is_ca) || (self.only_ca && !is_ca) {
            return None;
        }
        match self.crl.find_serial(serial) {
            Ok(None) => Some(Status::Good),
            Ok(Some(_)) => Some(Status::Revoked),
            Err(_) => None,
        }
    }
}

/// Validate a CRL fetched from `url` for certificates of `issuer` at `now`
/// (module documentation).
pub(crate) fn validate_crl(
    body: &[u8],
    url: &str,
    issuer: &Issuer,
    now: UtcDateTime,
) -> Result<ValidCrl, StatusError> {
    // webpki's reading: version 2, nextUpdate present, no delta, no
    // indirect CRL, entries well formed.
    let owned = webpki::OwnedCertRevocationList::from_der(body)
        .map_err(|_| StatusError::DocumentInvalid)?;
    let list = x509_cert::crl::CertificateList::from_der(body)
        .map_err(|_| StatusError::DocumentInvalid)?;
    let tbs = &list.tbs_cert_list;
    // The issuer name, both readings: x509-cert's DER of the Name, webpki's
    // content of it (the SEQUENCE's value).
    if tbs.issuer.to_der().ok().as_deref() != Some(issuer.subject.as_slice())
        || Some(webpki::CertRevocationList::from(owned.clone()).issuer())
            != sequence_content(&issuer.subject)
    {
        return Err(StatusError::Unverifiable);
    }
    if issuer.key_usage_crl_sign == Some(false) {
        return Err(StatusError::Unverifiable);
    }
    let tbs_der = tbs.to_der().map_err(|_| StatusError::DocumentInvalid)?;
    let signature = list
        .signature
        .as_bytes()
        .ok_or(StatusError::DocumentInvalid)?;
    if !verify_signature(&issuer.spki, &list.signature_algorithm, &tbs_der, signature) {
        return Err(StatusError::Unverifiable);
    }
    let this_update = to_utc(&tbs.this_update).ok_or(StatusError::DocumentInvalid)?;
    let next_update = tbs
        .next_update
        .as_ref()
        .and_then(to_utc)
        .ok_or(StatusError::DocumentInvalid)?;
    if this_update > now + SignedDuration::from_secs(THIS_UPDATE_SKEW_S) || next_update <= now {
        return Err(StatusError::NotFresh);
    }
    let mut only_user = false;
    let mut only_ca = false;
    for extension in tbs.crl_extensions.as_deref().unwrap_or(&[]) {
        if extension.extn_id == ID_CE_DELTA_CRL_INDICATOR {
            return Err(StatusError::DocumentInvalid);
        }
        if extension.extn_id == ID_CE_ISSUING_DISTRIBUTION_POINT {
            let idp = IssuingDistributionPoint::from_der(extension.extn_value.as_bytes())
                .map_err(|_| StatusError::DocumentInvalid)?;
            if idp.indirect_crl
                || idp.only_contains_attribute_certs
                || idp.only_some_reasons.is_some()
            {
                return Err(StatusError::Unverifiable);
            }
            if let Some(name) = &idp.distribution_point {
                let DistributionPointName::FullName(names) = name else {
                    return Err(StatusError::Unverifiable);
                };
                if !names.iter().filter_map(http_uri).any(|u| u == url) {
                    return Err(StatusError::Unverifiable);
                }
            }
            only_user = idp.only_contains_user_certs;
            only_ca = idp.only_contains_ca_certs;
        }
    }
    let entries = tbs.revoked_certificates.as_ref().map_or(0, Vec::len);
    Ok(ValidCrl {
        crl: webpki::CertRevocationList::from(owned),
        this_update,
        next_update,
        entries,
        only_user,
        only_ca,
    })
}

// ── the caches and the check ───────────────────────────────────────────────

#[derive(Debug)]
struct CrlEntry {
    url: String,
    crl: Option<Arc<ValidCrl>>,
    last_fetch_at: Option<UtcDateTime>,
    last_error: Option<StatusError>,
    /// A failed fetch is not tried again before this.
    hold_until: Option<UtcDateTime>,
    refreshing: bool,
}

#[derive(Debug)]
struct Inner {
    /// (provider, issuer key SHA-256, serial) → answer.
    ocsp: DashMap<(String, Vec<u8>, Vec<u8>), OcspAnswer>,
    /// (provider, responder URL) → a failure hold, the last error.
    ocsp_failures: DashMap<(String, String), (UtcDateTime, StatusError)>,
    /// (provider, CRL URL, issuer key SHA-256) → the list.
    crls: DashMap<(String, String, Vec<u8>), CrlEntry>,
    /// The OCSP responders asked, per provider.
    responders: DashMap<(String, String), ()>,
    /// One fetch per provider and URL at a time: a URL that two tenants use
    /// is waited for by nobody on the other's account.
    flights: DashMap<(String, String), Arc<tokio::sync::Mutex<()>>>,
    /// Certificates' revocation facts, by (certificate, issuer) SHA-256.
    facts: moka::sync::Cache<([u8; 32], [u8; 32]), Option<Arc<Facts>>>,
}

/// The revocation checks of every provider, with their caches.
#[derive(Debug, Clone)]
pub struct Revocation {
    inner: Arc<Inner>,
}

impl Default for Revocation {
    fn default() -> Self {
        Self::new()
    }
}

/// The verdict on one certificate of a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    NotNeeded,
    Good,
    Revoked,
    Unavailable,
}

fn ocsp_client() -> Option<reqwest::Client> {
    static CLIENT: PolicyClient = PolicyClient::new(
        crate::services::tenant_networks::Purpose::Identity,
        |builder| {
            builder
                .redirect(reqwest::redirect::Policy::none())
                .timeout(OCSP_TIMEOUT)
                .connect_timeout(OCSP_TIMEOUT)
        },
    );
    CLIENT.get().ok()
}

fn crl_client() -> Option<reqwest::Client> {
    static CLIENT: PolicyClient = PolicyClient::new(
        crate::services::tenant_networks::Purpose::Identity,
        |builder| {
            builder
                .redirect(reqwest::redirect::Policy::none())
                .timeout(CRL_TIMEOUT)
                .connect_timeout(CRL_TIMEOUT)
        },
    );
    CLIENT.get().ok()
}

/// Read a response of at most `limit` bytes.
async fn bounded_body(response: reqwest::Response, limit: usize) -> Result<Vec<u8>, StatusError> {
    let mut response = response;
    if response.status() != reqwest::StatusCode::OK {
        return Err(StatusError::HttpStatus);
    }
    if response.content_length().is_some_and(|n| n > limit as u64) {
        return Err(StatusError::TooLarge);
    }
    let mut body = Vec::new();
    loop {
        match response.chunk().await {
            Ok(Some(chunk)) => {
                if body.len() + chunk.len() > limit {
                    return Err(StatusError::TooLarge);
                }
                body.extend_from_slice(&chunk);
            }
            Ok(None) => return Ok(body),
            Err(_) => return Err(StatusError::FetchFailed),
        }
    }
}

fn policy_allows(url: &str) -> bool {
    match crate::services::outbound_policy::check_url(url) {
        Ok(()) => true,
        Err(denied) => {
            tracing::warn!(host = %denied.host, reason = denied.reason, "revocation source refused by the outbound policy");
            false
        }
    }
}

/// Runs a fetch from an address that a certificate names. Whoever connects to
/// us shows the certificate, so the address does not lead into a private network.
async fn as_a_certificate_says<F: Future>(fetch: F) -> F::Output {
    outbound_policy::under(outbound_policy::following(None), fetch).await
}

async fn fetch_ocsp(url: &str, request: Vec<u8>) -> Result<Vec<u8>, StatusError> {
    if !policy_allows(url) {
        return Err(StatusError::FetchFailed);
    }
    let client = ocsp_client().ok_or(StatusError::FetchFailed)?;
    let response = client
        .post(url)
        .header(reqwest::header::CONTENT_TYPE, "application/ocsp-request")
        .header(reqwest::header::ACCEPT, "application/ocsp-response")
        .body(request)
        .send()
        .await
        .map_err(|_| StatusError::FetchFailed)?;
    bounded_body(response, MAX_OCSP_BYTES).await
}

async fn fetch_crl(url: &str) -> Result<Vec<u8>, StatusError> {
    if !policy_allows(url) {
        return Err(StatusError::FetchFailed);
    }
    let client = crl_client().ok_or(StatusError::FetchFailed)?;
    let response = client
        .get(url)
        .send()
        .await
        .map_err(|_| StatusError::FetchFailed)?;
    bounded_body(response, MAX_CRL_BYTES).await
}

fn check_metric(idp: &str, method: Method, result: &'static str) {
    metrics::counter!(
        "brutor_certificate_revocation_checks_total",
        "idp_server_id" => idp.to_string(),
        "method" => method.as_str(),
        "result" => result
    )
    .increment(1);
}

fn failure_metric(method: Method, error: StatusError) {
    metrics::counter!(
        "brutor_certificate_revocation_fetch_failures_total",
        "method" => method.as_str(),
        "error" => error.code()
    )
    .increment(1);
}

impl Revocation {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Inner {
                ocsp: DashMap::new(),
                ocsp_failures: DashMap::new(),
                crls: DashMap::new(),
                responders: DashMap::new(),
                flights: DashMap::new(),
                facts: moka::sync::Cache::builder().max_capacity(10_000).build(),
            }),
        }
    }

    fn record_sizes(&self) {
        metrics::gauge!("brutor_certificate_revocation_cache_entries", "method" => "ocsp")
            .set(self.inner.ocsp.len() as f64);
        metrics::gauge!("brutor_certificate_revocation_cache_entries", "method" => "crl")
            .set(self.inner.crls.len() as f64);
    }

    /// Discard every cache of a provider (a distrust, a removed provider).
    pub fn forget_idp(&self, idp_server_id: &str) {
        self.inner
            .ocsp
            .retain(|(idp, _, _), _| idp != idp_server_id);
        self.inner
            .ocsp_failures
            .retain(|(idp, _), _| idp != idp_server_id);
        self.inner
            .responders
            .retain(|(idp, _), _| idp != idp_server_id);
        self.inner
            .crls
            .retain(|(idp, _, _), _| idp != idp_server_id);
        self.inner
            .flights
            .retain(|(idp, _), _| idp != idp_server_id);
        self.record_sizes();
    }

    fn facts_of(&self, der: &CertificateDer<'_>, issuer: &[u8]) -> Option<Arc<Facts>> {
        let key: ([u8; 32], [u8; 32]) = (
            Sha256::digest(der.as_ref()).into(),
            Sha256::digest(issuer).into(),
        );
        self.inner
            .facts
            .get_with(key, || facts(der.as_ref(), issuer).map(Arc::new))
    }

    /// Rules 12d, 12b and 12c for the path of `check` under `mode`.
    pub async fn check(
        &self,
        idp_server_id: &str,
        mode: RevocationMode,
        check: &StatusCheck<'_>,
    ) -> Result<(), CertRefusal> {
        let now = check.now;
        // Each certificate with its issuer: the next of the path, the anchor
        // for the last.
        let mut all = Vec::with_capacity(check.path.len());
        for (i, cert) in check.path.iter().enumerate() {
            let issuer = check
                .path
                .get(i + 1)
                .map_or_else(|| check.anchor.der().as_ref(), |c| c.as_ref());
            let Some(facts) = self.facts_of(cert, issuer) else {
                // A certificate of a verified path that cannot be read for
                // its sources: no status can be judged.
                return Err(CertRefusal::RevocationUnsupported);
            };
            all.push(facts);
        }
        // 12d.
        for facts in &all {
            if facts.only_unsupported {
                let method = if facts.names_crl {
                    Method::Crl
                } else {
                    Method::Ocsp
                };
                check_metric(idp_server_id, method, "unsupported");
                return Err(CertRefusal::RevocationUnsupported);
            }
            if mode == RevocationMode::Require && facts.ocsp.is_empty() && facts.crls.is_empty() {
                return Err(CertRefusal::RevocationUnpublished);
            }
        }
        // 12b, 12c: every certificate's verdict, then revoked before
        // unavailable.
        let mut verdicts = Vec::with_capacity(all.len());
        for facts in &all {
            verdicts.push(self.verdict(idp_server_id, facts, now).await);
        }
        if verdicts.contains(&Verdict::Revoked) {
            return Err(CertRefusal::Revoked);
        }
        if verdicts.contains(&Verdict::Unavailable) {
            return Err(CertRefusal::CertificateStatusUnavailable);
        }
        Ok(())
    }

    async fn verdict(&self, idp: &str, facts: &Facts, now: UtcDateTime) -> Verdict {
        if facts.ocsp.is_empty() && facts.crls.is_empty() {
            return Verdict::NotNeeded;
        }
        let mut status = None;
        if !facts.ocsp.is_empty() {
            let (answer, unknown) = self.ocsp_status(idp, facts, now).await;
            status = answer;
            let result = match (status, unknown) {
                (Some(Status::Good), _) => "good",
                (Some(Status::Revoked), _) => "revoked",
                (None, true) => "unknown",
                (None, false) => "unavailable",
            };
            check_metric(idp, Method::Ocsp, result);
        }
        // The CRL when OCSP gave no fresh answer; a revoked answer of OCSP
        // needs no CRL (it refuses whatever the CRL says).
        if status.is_none() && !facts.crls.is_empty() {
            status = self.crl_status(idp, facts, now).await;
            match status {
                Some(s) => check_metric(
                    idp,
                    Method::Crl,
                    if s == Status::Good { "good" } else { "revoked" },
                ),
                None => check_metric(idp, Method::Crl, "unavailable"),
            }
        } else if status == Some(Status::Good) && !facts.crls.is_empty() {
            // A good OCSP answer, and a cached CRL that says revoked: revoked
            // wins. Only the cache is read (no fetch for a known-good one).
            if self.cached_crl_status(idp, facts, now) == Some(Status::Revoked) {
                status = Some(Status::Revoked);
            }
        }
        match status {
            Some(Status::Good) => Verdict::Good,
            Some(Status::Revoked) => Verdict::Revoked,
            None => Verdict::Unavailable,
        }
    }

    /// The OCSP status of `facts`' certificate, and whether a responder
    /// answered `unknown` (no status, as opposed to no answer).
    async fn ocsp_status(
        &self,
        idp: &str,
        facts: &Facts,
        now: UtcDateTime,
    ) -> (Option<Status>, bool) {
        let key = (
            idp.to_string(),
            facts.issuer.sha256_key.clone(),
            facts.serial.clone(),
        );
        if let Some(answer) = self.inner.ocsp.get(&key)
            && answer.fresh_until > now
        {
            return (Some(answer.status), false);
        }
        let mut unknown = false;
        for url in &facts.ocsp {
            let fail_key = (idp.to_string(), url.clone());
            if self
                .inner
                .ocsp_failures
                .get(&fail_key)
                .is_some_and(|f| f.0 > now)
            {
                continue;
            }
            self.inner.responders.insert(fail_key.clone(), ());
            let flight = self.flight(idp, url);
            let _one = flight.lock().await;
            // Another request may have fetched it meanwhile.
            if let Some(answer) = self.inner.ocsp.get(&key)
                && answer.fresh_until > now
            {
                return (Some(answer.status), false);
            }
            let Some(request) = ocsp_request(facts) else {
                continue;
            };
            let result = match as_a_certificate_says(fetch_ocsp(url, request)).await {
                Ok(body) => validate_ocsp(&body, facts, UtcDateTime::now()),
                Err(e) => Err(e),
            };
            match result {
                Ok(answer) => {
                    self.inner.ocsp_failures.remove(&fail_key);
                    if self.inner.ocsp.len() as u64 >= MAX_OCSP_ENTRIES {
                        // Full: drop the answers that are no longer fresh,
                        // then, if still full, one arbitrary answer.
                        self.inner.ocsp.retain(|_, a| a.fresh_until > now);
                        if self.inner.ocsp.len() as u64 >= MAX_OCSP_ENTRIES
                            && let Some(victim) =
                                self.inner.ocsp.iter().next().map(|e| e.key().clone())
                        {
                            self.inner.ocsp.remove(&victim);
                        }
                    }
                    self.inner.ocsp.insert(key.clone(), answer);
                    self.record_sizes();
                    return (Some(answer.status), false);
                }
                Err(error) => {
                    unknown |= error == StatusError::Unknown;
                    failure_metric(Method::Ocsp, error);
                    self.inner.ocsp_failures.insert(
                        fail_key,
                        (
                            UtcDateTime::now() + SignedDuration::from_secs(FAILURE_HOLD_S),
                            error,
                        ),
                    );
                }
            }
        }
        (None, unknown)
    }

    fn flight(&self, idp: &str, url: &str) -> Arc<tokio::sync::Mutex<()>> {
        self.inner
            .flights
            .entry((idp.to_string(), url.to_string()))
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    }

    fn cached_crl_status(&self, idp: &str, facts: &Facts, now: UtcDateTime) -> Option<Status> {
        facts.crls.iter().find_map(|url| {
            let key = (
                idp.to_string(),
                url.clone(),
                facts.issuer.sha256_key.clone(),
            );
            self.inner
                .crls
                .get(&key)
                .and_then(|e| e.crl.clone())
                .and_then(|crl| crl.status(&facts.serial, facts.is_ca, now))
        })
    }

    async fn crl_status(&self, idp: &str, facts: &Facts, now: UtcDateTime) -> Option<Status> {
        for url in &facts.crls {
            let key = (
                idp.to_string(),
                url.clone(),
                facts.issuer.sha256_key.clone(),
            );
            let (cached, refresh, held) = match self.inner.crls.get(&key) {
                Some(entry) => {
                    let crl = entry.crl.clone().filter(|c| c.next_update > now);
                    let refresh = crl.as_ref().is_some_and(|c| {
                        let span = (c.next_update - c.this_update).as_secs().max(0);
                        now >= c.this_update + SignedDuration::from_secs(span * 3 / 4)
                    }) && !entry.refreshing;
                    (crl, refresh, entry.hold_until.is_some_and(|h| h > now))
                }
                None => (None, false, false),
            };
            if let Some(crl) = cached {
                if refresh {
                    self.refresh_crl_in_background(idp, url, facts.issuer.clone(), key.clone());
                }
                if let Some(status) = crl.status(&facts.serial, facts.is_ca, now) {
                    return Some(status);
                }
                continue;
            }
            if held {
                continue;
            }
            if let Some(crl) = self.load_crl(url, &facts.issuer, &key, false).await
                && let Some(status) = crl.status(&facts.serial, facts.is_ca, UtcDateTime::now())
            {
                return Some(status);
            }
        }
        None
    }

    /// Fetch and validate a CRL (one fetch per provider and URL at a time), store it or
    /// the failure. A request that waited for another's fetch takes its
    /// result (`refresh` false); the background refresh always fetches.
    async fn load_crl(
        &self,
        url: &str,
        issuer: &Arc<Issuer>,
        key: &(String, String, Vec<u8>),
        refresh: bool,
    ) -> Option<Arc<ValidCrl>> {
        let flight = self.flight(&key.0, url);
        let _one = flight.lock().await;
        let now = UtcDateTime::now();
        if !refresh
            && let Some(entry) = self.inner.crls.get(key)
            && let Some(crl) = entry.crl.clone().filter(|c| c.next_update > now)
        {
            return Some(crl);
        }
        let result = match as_a_certificate_says(fetch_crl(url)).await {
            Ok(body) => validate_crl(&body, url, issuer, UtcDateTime::now()),
            Err(e) => Err(e),
        };
        let now = UtcDateTime::now();
        let mut entry = self
            .inner
            .crls
            .entry(key.clone())
            .or_insert_with(|| CrlEntry {
                url: url.to_string(),
                crl: None,
                last_fetch_at: None,
                last_error: None,
                hold_until: None,
                refreshing: false,
            });
        entry.last_fetch_at = Some(now);
        entry.refreshing = false;
        let out = match result {
            Ok(crl) => {
                let crl = Arc::new(crl);
                entry.crl = Some(crl.clone());
                entry.last_error = None;
                entry.hold_until = None;
                Some(crl)
            }
            Err(error) => {
                failure_metric(Method::Crl, error);
                entry.last_error = Some(error);
                entry.hold_until = Some(now + SignedDuration::from_secs(FAILURE_HOLD_S));
                // The list in force stays until its own nextUpdate.
                None
            }
        };
        drop(entry);
        self.record_sizes();
        out
    }

    fn refresh_crl_in_background(
        &self,
        _idp: &str,
        url: &str,
        issuer: Arc<Issuer>,
        key: (String, String, Vec<u8>),
    ) {
        if let Some(mut entry) = self.inner.crls.get_mut(&key) {
            if entry.refreshing {
                return;
            }
            entry.refreshing = true;
        }
        let this = self.clone();
        let url = url.to_string();
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            let fetch = async move {
                this.load_crl(&url, &issuer, &key, true).await;
            };
            runtime.spawn(outbound_policy::under(
                outbound_policy::of_this_work(),
                fetch,
            ));
        }
    }

    /// The provider's revocation block of the status.
    pub fn status(&self, idp_server_id: &str, mode: RevocationMode, now: UtcDateTime) -> Value {
        let crls: Vec<Value> = self
            .inner
            .crls
            .iter()
            .filter(|e| e.key().0 == idp_server_id)
            .map(|e| {
                let v = e.value();
                json!({
                    "url": v.url,
                    "this_update": v.crl.as_ref().map(|c| c.this_update),
                    "next_update": v.crl.as_ref().map(|c| c.next_update),
                    "entries": v.crl.as_ref().map(|c| c.entries),
                    "last_fetch_at": v.last_fetch_at,
                    "last_error": v.last_error.map(StatusError::code),
                })
            })
            .collect();
        let responders: BTreeSet<String> = self
            .inner
            .responders
            .iter()
            .filter(|e| e.key().0 == idp_server_id)
            .map(|e| e.key().1.clone())
            .collect();
        let cached = self
            .inner
            .ocsp
            .iter()
            .filter(|e| e.key().0 == idp_server_id && e.value().fresh_until > now)
            .count();
        let last_error = self
            .inner
            .ocsp_failures
            .iter()
            .filter(|e| e.key().0 == idp_server_id)
            .max_by_key(|e| e.value().0)
            .map(|e| e.value().1.code());
        json!({
            "mode": mode.as_str(),
            "crls": crls,
            "ocsp": {
                "responders": responders.len(),
                "cached_responses": cached,
                "last_error": last_error,
            },
        })
    }
}
