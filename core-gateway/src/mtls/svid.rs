// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # X.509-SVIDs: the profile and the per-tenant verification
//!
//! A client certificate is a workload's X.509-SVID (SPIFFE X509-SVID
//! specification): a leaf with exactly one URI SAN naming a SPIFFE ID with
//! a path, short-lived, chaining to an authority of the trust bundle of an
//! identity provider of the request's tenant. The rules are checked in a
//! fixed order and the first failure is the answer:
//!
//! | # | rule | refusal |
//! |---|---|---|
//! | 1 | the chain as presented within the handshake limits | `certificate_chain_too_long` |
//! | 2 | the leaf is X.509 v3, strict DER | `certificate_malformed` |
//! | 3 | `basicConstraints` absent or `cA = false` | `certificate_profile` |
//! | 4 | `keyUsage` with `digitalSignature`, without `keyCertSign` and `cRLSign` | `certificate_profile` |
//! | 5 | exactly one URI SAN | `certificate_san` |
//! | 6 | it is a SPIFFE ID whose credential reference fits 512 characters | `certificate_spiffe_id` |
//! | 7 | the SPIFFE ID has a path | `certificate_spiffe_id` |
//! | 8 | lifetime ≤ 3600 s + 60 s of backdating (then ≤ the provider's ceiling + 60 s) | `certificate_lifetime` |
//! | 9 | the tenant has a provider for the trust domain | `certificate_trust_domain_unknown` |
//! | 10a | its bundle is not distrusted | `certificate_trust_domain_distrusted` |
//! | 10 | its bundle is loaded and not stale | `503 TRUST_BUNDLE_UNAVAILABLE` |
//! | 11 | the chain verifies against that bundle only, client usage; the anchor is valid | `certificate_chain_untrusted` / `certificate_validity` |
//! | 12 | the leaf's `notAfter` is later than now, at each request | `certificate_validity` |
//! | 12a–12d | the deny list and the revocation status | `certificate_denied`, `certificate_revocation_*`, `certificate_revoked`, `503 CERTIFICATE_STATUS_UNAVAILABLE` |
//!
//! Rules 1 to 8 are judged once per connection ([`profile`]); 9 to 12d at
//! every request ([`verify_for_tenant`]), where rule 11's chain building is
//! kept per connection and re-run when the bundle generation moved or a
//! certificate of the path (or its anchor) reached its `notAfter`.

use std::sync::{Arc, LazyLock};
use std::time::Duration;

use base64::Engine as _;
use brutor_time::UtcDateTime;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, UnixTime};
use sha2::{Digest, Sha256};
use x509_cert::Certificate;
use x509_cert::certificate::Version;
use x509_cert::der::Decode;
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::{BasicConstraints, KeyUsage, SubjectAltName};

use super::authority::{Authority, to_utc};
use super::bundles::{BundleRefusal, Generation};
use super::{
    CertRefusal, CertificateSource, CertificateTrust, HandshakeLimits, PeerChain,
    PresentedCertificate, StatusCheck,
};
use crate::services::spiffe_id;

/// The certificate lifetime ceiling, in seconds: the token ceiling.
pub const LIFETIME_CEILING_SECS: i64 = 3600;
/// Backdating of `notBefore` admitted on top of the ceiling (SPIRE backdates
/// its SVIDs by 10 s).
pub const BACKDATING_SECS: i64 = 60;
/// The longest credential reference (`x509:<SPIFFE ID>#<16 hex>`).
pub const MAX_CREDENTIAL_REF_CHARS: usize = 512;
/// `x509:` + `#` + 16 hex characters around the SPIFFE ID.
const CREDENTIAL_REF_OVERHEAD: usize = "x509:".len() + "#".len() + 16;

/// The crypto provider of the TLS listeners and the chain verifications
/// (aws-lc-rs, as the process installs it): one signature algorithm set for
/// the handshake and the per-request verification.
pub(crate) fn crypto_provider() -> Arc<CryptoProvider> {
    static PROVIDER: LazyLock<Arc<CryptoProvider>> =
        LazyLock::new(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider()));
    PROVIDER.clone()
}

/// The X.509-SVID profile of a leaf (rules 1 to 8, judged once).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SvidProfile {
    spiffe_id: String,
    trust_domain: String,
    leaf_sha256: [u8; 32],
    not_before: UtcDateTime,
    not_after: UtcDateTime,
    lifetime_s: i64,
}

impl SvidProfile {
    /// The SPIFFE ID of the leaf's URI SAN.
    pub fn spiffe_id(&self) -> &str {
        &self.spiffe_id
    }

    /// Its trust domain.
    pub fn trust_domain(&self) -> &str {
        &self.trust_domain
    }

    /// Lowercase hex SHA-256 of the leaf DER.
    pub fn leaf_sha256_hex(&self) -> String {
        hex::encode(self.leaf_sha256)
    }

    /// base64url (no padding) SHA-256 of the leaf DER: RFC 8705 `x5t#S256`.
    pub fn x5t_s256(&self) -> String {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(self.leaf_sha256)
    }

    pub fn not_before(&self) -> UtcDateTime {
        self.not_before
    }

    pub fn not_after(&self) -> UtcDateTime {
        self.not_after
    }

    /// `notAfter − notBefore`, whole seconds.
    pub fn lifetime_s(&self) -> i64 {
        self.lifetime_s
    }

    /// The credential reference: `x509:<SPIFFE ID>#<first 16 hex of the
    /// leaf's SHA-256>`.
    pub fn credential_ref(&self) -> String {
        format!("x509:{}#{}", self.spiffe_id, &self.leaf_sha256_hex()[..16])
    }
}

/// Rules 1 to 8 of the profile, with the lifetime ceiling of 3600 s (a
/// provider's lower ceiling is applied once the provider is known, at
/// rule 9).
pub fn profile(chain: &PeerChain, limits: &HandshakeLimits) -> Result<SvidProfile, CertRefusal> {
    // 1. The chain as presented, before anything of it is parsed.
    limits.check_chain(chain.certificates().iter().map(|c| c.as_ref()))?;
    let der = chain.leaf().as_ref();
    let leaf = leaf_rules(der)?;
    // 8. Short-lived.
    let lifetime_s = (leaf.not_after - leaf.not_before).as_secs();
    if lifetime_s > LIFETIME_CEILING_SECS + BACKDATING_SECS {
        return Err(CertRefusal::Lifetime);
    }
    Ok(SvidProfile {
        spiffe_id: leaf.spiffe_id,
        trust_domain: leaf.trust_domain,
        leaf_sha256: Sha256::digest(der).into(),
        not_before: leaf.not_before,
        not_after: leaf.not_after,
        lifetime_s,
    })
}

/// Rules 2 to 7 of the profile on a leaf's DER: the SPIFFE ID of an
/// X.509-SVID and its trust domain, without the lifetime rule. What an
/// `https_spiffe` bundle endpoint's serving certificate must be.
pub(crate) fn workload_spiffe_id(der: &[u8]) -> Result<(String, String), CertRefusal> {
    let leaf = leaf_rules(der)?;
    Ok((leaf.spiffe_id, leaf.trust_domain))
}

struct LeafFacts {
    spiffe_id: String,
    trust_domain: String,
    not_before: UtcDateTime,
    not_after: UtcDateTime,
}

/// Rules 2 to 7.
fn leaf_rules(der: &[u8]) -> Result<LeafFacts, CertRefusal> {
    // 2. Strict DER (a trailing byte refuses), X.509 v3, each extension at
    //    most once, the validity readable.
    let certificate = Certificate::from_der(der).map_err(|_| CertRefusal::Malformed)?;
    let tbs = &certificate.tbs_certificate;
    if tbs.version != Version::V3 {
        return Err(CertRefusal::Malformed);
    }
    let extensions = tbs.extensions.as_deref().unwrap_or(&[]);
    for (at, extension) in extensions.iter().enumerate() {
        if extensions[..at]
            .iter()
            .any(|e| e.extn_id == extension.extn_id)
        {
            return Err(CertRefusal::Malformed);
        }
    }
    let basic_constraints = tbs
        .get::<BasicConstraints>()
        .map_err(|_| CertRefusal::Malformed)?;
    let key_usage = tbs.get::<KeyUsage>().map_err(|_| CertRefusal::Malformed)?;
    let san = tbs
        .get::<SubjectAltName>()
        .map_err(|_| CertRefusal::Malformed)?;
    let not_before = to_utc(&tbs.validity.not_before).ok_or(CertRefusal::Malformed)?;
    let not_after = to_utc(&tbs.validity.not_after).ok_or(CertRefusal::Malformed)?;

    // 3. Not a CA.
    if matches!(
        basic_constraints,
        Some((_, BasicConstraints { ca: true, .. }))
    ) {
        return Err(CertRefusal::Profile);
    }
    // 4. A signing key, and not a certificate or CRL signer.
    match key_usage {
        Some((_, usage))
            if usage.digital_signature() && !usage.key_cert_sign() && !usage.crl_sign() => {}
        _ => return Err(CertRefusal::Profile),
    }
    // 5. Exactly one URI SAN; other SAN types are allowed and ignored.
    let mut uris = san
        .iter()
        .flat_map(|(_, names)| names.0.iter())
        .filter_map(|name| match name {
            GeneralName::UniformResourceIdentifier(uri) => Some(uri.as_str()),
            _ => None,
        });
    let (Some(uri), None) = (uris.next(), uris.next()) else {
        return Err(CertRefusal::San);
    };
    // 6. A SPIFFE ID whose credential reference fits.
    let id = spiffe_id::parse(uri).map_err(|_| CertRefusal::SpiffeId)?;
    if uri.len() + CREDENTIAL_REF_OVERHEAD > MAX_CREDENTIAL_REF_CHARS {
        return Err(CertRefusal::SpiffeId);
    }
    // 7. A workload, not a trust domain.
    if id.path.is_empty() {
        return Err(CertRefusal::SpiffeId);
    }
    Ok(LeafFacts {
        spiffe_id: uri.to_string(),
        trust_domain: id.trust_domain,
        not_before,
        not_after,
    })
}

/// The workload a verified certificate proves, for one tenant: what the
/// authentication records (`AuthType::X509Svid`, `credential_kind
/// x509_svid`, `workload_pop`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SvidIdentity {
    /// The SPIFFE ID of the leaf's URI SAN.
    pub spiffe_id: String,
    pub trust_domain: String,
    /// The tenant's `spiffe` identity provider whose bundle verified it.
    pub idp_server_id: String,
    /// Lowercase hex SHA-256 of the leaf DER.
    pub leaf_sha256: String,
    /// base64url SHA-256 of the leaf DER (`x5t#S256`).
    pub x5t_s256: String,
    pub not_before: UtcDateTime,
    pub not_after: UtcDateTime,
    /// `notAfter − notBefore` in seconds: the lifetime the judge weighs.
    pub lifetime_s: i64,
    /// The bundle generation the chain verified against.
    pub generation: Generation,
    pub source: CertificateSource,
}

impl SvidIdentity {
    /// `x509:<SPIFFE ID>#<first 16 hex of SHA-256(leaf DER)>`.
    pub fn credential_ref(&self) -> String {
        format!("x509:{}#{}", self.spiffe_id, &self.leaf_sha256[..16])
    }
}

/// The certificate a virtual MCP server verified and carried to its member
/// in a record it MACed (`services::carried_possession`, method `mtls`):
/// what that verification established. The member holds no chain.
#[derive(Debug, Clone, Copy)]
pub struct CarriedIdentity<'a> {
    pub spiffe_id: &'a str,
    pub trust_domain: &'a str,
    pub idp_server_id: &'a str,
    /// base64url SHA-256 of the leaf DER (`x5t#S256`).
    pub x5t_s256: &'a str,
    /// Lowercase hex SHA-256 of the leaf DER.
    pub leaf_sha256: &'a str,
    /// The certificate's validity (epoch seconds).
    pub not_before: i64,
    pub not_after: i64,
    pub source: CertificateSource,
}

/// The carried certificate `carried`, judged again for `tenant_id` at `now`
/// by every rule that needs no chain: valid now (rule 12), the tenant's
/// provider for its trust domain still the one that verified it (rule 9),
/// that provider's bundle authenticating now (rules 10a, 10), and the leaf
/// not on the tenant's deny list (rule 12a). The chain (rule 11) and the
/// revocation status (12b to 12d) were judged by the virtual route for the
/// same call, by [`verify_for_tenant`], when it authenticated the call: at
/// most that call's time to its forward, plus the record's 30 s, earlier.
pub fn judge_carried(
    trust: &dyn CertificateTrust,
    tenant_id: &str,
    carried: &CarriedIdentity<'_>,
    now: UtcDateTime,
) -> Result<SvidIdentity, CertRefusal> {
    let not_before =
        UtcDateTime::from_unix_seconds(carried.not_before).ok_or(CertRefusal::Validity)?;
    let not_after =
        UtcDateTime::from_unix_seconds(carried.not_after).ok_or(CertRefusal::Validity)?;
    if not_after <= now || not_before > now {
        return Err(CertRefusal::Validity);
    }
    let provider = trust
        .identity_provider(tenant_id, carried.trust_domain)
        .filter(|p| p.idp_server_id == carried.idp_server_id)
        .ok_or(CertRefusal::TrustDomainUnknown)?;
    let bundle =
        trust
            .authenticates(&provider.idp_server_id, now)
            .map_err(|refusal| match refusal {
                BundleRefusal::Distrusted => CertRefusal::TrustDomainDistrusted,
                BundleRefusal::Unavailable => CertRefusal::TrustBundleUnavailable,
            })?;
    if trust.denies(tenant_id, carried.x5t_s256) {
        return Err(CertRefusal::Denied);
    }
    Ok(SvidIdentity {
        spiffe_id: carried.spiffe_id.to_string(),
        trust_domain: carried.trust_domain.to_string(),
        idp_server_id: provider.idp_server_id,
        leaf_sha256: carried.leaf_sha256.to_string(),
        x5t_s256: carried.x5t_s256.to_string(),
        not_before,
        not_after,
        lifetime_s: carried.not_after - carried.not_before,
        generation: bundle.generation,
        source: carried.source,
    })
}

/// Rule 11's result on a connection: the path the chain verified along,
/// for one tenant's provider and bundle generation.
#[derive(Debug, Clone)]
pub(crate) struct CachedVerification {
    pub(crate) tenant_id: String,
    pub(crate) idp_server_id: String,
    generation: Generation,
    /// The earliest `notAfter` of the intermediates the path used and of
    /// its anchor: from then on the path is built again.
    recheck_at: UtcDateTime,
    anchor: Authority,
    /// The leaf and the intermediates the path used.
    path: Arc<[CertificateDer<'static>]>,
}

/// Verify `certificate` for `tenant_id` at `now`: rules 9 to 12d (rules 1
/// to 8 were judged when the certificate was presented). Every certificate
/// path calls this: direct, forwarded, bearer on mTLS and the
/// verify-certificate route.
///
/// On a direct connection, a refusal because the certificate expired, its
/// trust domain was distrusted, or it was denied or revoked closes the
/// connection after the response.
pub async fn verify_for_tenant(
    trust: &dyn CertificateTrust,
    tenant_id: &str,
    certificate: &PresentedCertificate,
    now: UtcDateTime,
) -> Result<SvidIdentity, CertRefusal> {
    // Whether the connection had verified before this request: a chain
    // that verified then and no longer does (a rotated bundle) closes it.
    let verified_before = certificate
        .connection()
        .is_some_and(|connection| connection.had_success());
    let outcome = verify(trust, tenant_id, certificate, now).await;
    if let (Err(refusal), Some(connection)) = (&outcome, certificate.connection())
        && (refusal.closes_connection()
            || (*refusal == CertRefusal::ChainUntrusted && verified_before))
    {
        connection.close_after_response();
    }
    outcome
}

async fn verify(
    trust: &dyn CertificateTrust,
    tenant_id: &str,
    certificate: &PresentedCertificate,
    now: UtcDateTime,
) -> Result<SvidIdentity, CertRefusal> {
    let profile = certificate.profile();

    // 9. The tenant's provider for the trust domain; the same answer whether
    //    another tenant has the trust domain or nobody has.
    let provider = trust
        .identity_provider(tenant_id, profile.trust_domain())
        .ok_or(CertRefusal::TrustDomainUnknown)?;

    // 8, the provider's part: its ceiling lowers the 3600 s one.
    let ceiling = provider
        .max_token_lifetime_s
        .map_or(LIFETIME_CEILING_SECS, |max| max.min(LIFETIME_CEILING_SECS));
    if profile.lifetime_s() > ceiling + BACKDATING_SECS {
        return Err(CertRefusal::Lifetime);
    }

    // 10a, 10. The provider's bundle authenticates now.
    let bundle =
        trust
            .authenticates(&provider.idp_server_id, now)
            .map_err(|refusal| match refusal {
                BundleRefusal::Distrusted => CertRefusal::TrustDomainDistrusted,
                BundleRefusal::Unavailable => CertRefusal::TrustBundleUnavailable,
            })?;

    // 11. The chain against that bundle's authorities only, built once per
    //     connection and bundle generation.
    let connection = certificate.connection();
    let cached = connection
        .and_then(|c| c.cached(tenant_id, &provider.idp_server_id))
        .filter(|c| c.generation == bundle.generation && now < c.recheck_at);
    let verified = match cached {
        Some(cached) => cached,
        None => {
            if let Some(connection) = connection {
                connection.forget(tenant_id, &provider.idp_server_id);
            }
            let verified = verify_chain(
                &bundle.authorities,
                certificate.chain(),
                now,
                tenant_id,
                &provider.idp_server_id,
                bundle.generation,
            )?;
            if let Some(connection) = connection {
                connection.remember(verified.clone());
            }
            verified
        }
    };
    // The anchor's own validity (webpki does not judge it), at each request.
    if !verified.anchor.is_valid_at(now) {
        return Err(CertRefusal::Validity);
    }

    // 12. Strict: refused from the leaf's notAfter on.
    if profile.not_after() <= now || profile.not_before() > now {
        return Err(CertRefusal::Validity);
    }

    // 12a–12d. The deny list and the revocation status of the path.
    let x5t_s256 = profile.x5t_s256();
    trust
        .certificate_status(StatusCheck {
            tenant_id,
            idp_server_id: &provider.idp_server_id,
            leaf_x5t_s256: &x5t_s256,
            path: &verified.path,
            anchor: &verified.anchor,
            now,
        })
        .await?;

    Ok(SvidIdentity {
        spiffe_id: profile.spiffe_id().to_string(),
        trust_domain: profile.trust_domain().to_string(),
        idp_server_id: provider.idp_server_id,
        leaf_sha256: profile.leaf_sha256_hex(),
        x5t_s256,
        not_before: profile.not_before(),
        not_after: profile.not_after(),
        lifetime_s: profile.lifetime_s(),
        generation: bundle.generation,
        source: certificate.source(),
    })
}

/// webpki's time for `now` (no leeway).
fn unix_time(now: UtcDateTime) -> UnixTime {
    UnixTime::since_unix_epoch(Duration::from_secs(
        u64::try_from(now.unix_seconds()).unwrap_or(0),
    ))
}

/// Rule 11: build the path from the leaf through the presented
/// intermediates to one of `authorities`, for client authentication, at
/// `now`. An expired or not yet valid certificate of the path is
/// `certificate_validity`; every other webpki error (a parse error, an
/// unknown critical extension, a name constraint it cannot evaluate, an
/// unsupported or weak signature, a missing `clientAuth`) is
/// `certificate_chain_untrusted`.
fn verify_chain(
    authorities: &[Authority],
    chain: &PeerChain,
    now: UtcDateTime,
    tenant_id: &str,
    idp_server_id: &str,
    generation: Generation,
) -> Result<CachedVerification, CertRefusal> {
    let leaf =
        webpki::EndEntityCert::try_from(chain.leaf()).map_err(|_| CertRefusal::ChainUntrusted)?;
    let anchors: Vec<_> = authorities.iter().map(|a| a.anchor().clone()).collect();
    let provider = crypto_provider();
    let path = leaf
        .verify_for_usage(
            provider.signature_verification_algorithms.all,
            &anchors,
            chain.intermediates(),
            unix_time(now),
            webpki::KeyUsage::client_auth(),
            None,
            None,
        )
        .map_err(|error| match error {
            webpki::Error::CertExpired { .. } | webpki::Error::CertNotValidYet { .. } => {
                CertRefusal::Validity
            }
            _ => CertRefusal::ChainUntrusted,
        })?;
    let anchor = authorities
        .iter()
        .find(|a| a.is_anchor(path.anchor()))
        .cloned()
        .ok_or(CertRefusal::ChainUntrusted)?;
    let mut recheck_at = anchor.not_after();
    let mut used = vec![chain.leaf().clone()];
    for intermediate in path.intermediate_certificates() {
        let der = intermediate.der().into_owned();
        let not_after = Certificate::from_der(der.as_ref())
            .ok()
            .and_then(|c| to_utc(&c.tbs_certificate.validity.not_after))
            .ok_or(CertRefusal::ChainUntrusted)?;
        recheck_at = recheck_at.min(not_after);
        used.push(der);
    }
    Ok(CachedVerification {
        tenant_id: tenant_id.to_string(),
        idp_server_id: idp_server_id.to_string(),
        generation,
        recheck_at,
        anchor,
        path: used.into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mtls::TrustBundles;
    use proptest::prelude::*;

    #[test]
    fn a_certificate_is_refused_while_no_bundle_is_loaded() {
        let chain = PeerChain::new(vec![CertificateDer::from(vec![0x30, 0x00])]).expect("a leaf");
        assert_eq!(
            PresentedCertificate::new(CertificateSource::Envoy, chain, &HandshakeLimits::DEFAULT)
                .map(|_| ()),
            Err(CertRefusal::Malformed)
        );
    }

    #[tokio::test]
    async fn the_unloaded_bundles_refuse_at_rule_9() {
        let params = {
            let mut p = rcgen::CertificateParams::new(Vec::<String>::new()).expect("params");
            p.subject_alt_names = vec![rcgen::SanType::URI(
                "spiffe://example.org/w".try_into().expect("uri"),
            )];
            p.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
            p.not_before = rcgen::date_time_ymd(2026, 1, 1);
            p.not_after = p.not_before + time::Duration::minutes(30);
            p
        };
        let key = rcgen::KeyPair::generate().expect("key");
        let cert = params.self_signed(&key).expect("cert");
        let chain = PeerChain::new(vec![cert.der().clone()]).expect("leaf");
        let presented =
            PresentedCertificate::new(CertificateSource::Envoy, chain, &HandshakeLimits::DEFAULT)
                .expect("profile");
        assert_eq!(
            verify_for_tenant(
                &TrustBundles::new(),
                "default",
                &presented,
                UtcDateTime::now()
            )
            .await,
            Err(CertRefusal::TrustDomainUnknown)
        );
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(512))]

        /// Any bytes as a leaf (up to the 16 KiB a certificate may have, and
        /// beyond): no panic, an answer in bounded time.
        #[test]
        fn any_leaf_bytes_are_judged_without_panic(
            bytes in prop::collection::vec(any::<u8>(), 0..20_000),
        ) {
            let chain = PeerChain::new(vec![CertificateDer::from(bytes)]).expect("leaf");
            let started = std::time::Instant::now();
            let _ = profile(&chain, &HandshakeLimits::DEFAULT);
            prop_assert!(started.elapsed() < std::time::Duration::from_secs(1));
        }

        /// A DER prefix that looks like a certificate, then noise: the
        /// parser refuses without panic.
        #[test]
        fn a_truncated_or_noisy_certificate_is_refused_without_panic(
            cut in 0usize..600,
            noise in prop::collection::vec(any::<u8>(), 0..64),
        ) {
            let mut p = rcgen::CertificateParams::new(Vec::<String>::new()).expect("params");
            p.subject_alt_names = vec![rcgen::SanType::URI(
                "spiffe://example.org/w".try_into().expect("uri"),
            )];
            p.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
            let key = rcgen::KeyPair::generate().expect("key");
            let der = p.self_signed(&key).expect("cert").der().to_vec();
            let mut bytes = der[..cut.min(der.len())].to_vec();
            bytes.extend(noise);
            let chain = PeerChain::new(vec![CertificateDer::from(bytes)]).expect("leaf");
            let _ = profile(&chain, &HandshakeLimits::DEFAULT);
        }
    }
}
