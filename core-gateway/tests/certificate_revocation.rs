// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Revocation of client certificates (rules 12b to 12d): chains, CRLs and
//! OCSP responses minted at test time, served by local HTTP responders.
//!
//! OCSP: good, revoked, unknown (503), the responder down (503),
//! `thisUpdate` in the future, `nextUpdate` past, a SHA-256 `CertID`, a
//! delegated responder with and without `id-kp-OCSPSigning`, one not issued
//! directly by the issuer, a response for another certificate. CRL: a
//! revoked leaf, a revoked intermediate, a CRL past `nextUpdate` (503), one
//! signed by another key, a delta CRL, the size limit, the background
//! refresh from 75 % of its life. Both: OCSP failing then the CRL good;
//! revoked from either wins. Modes: `if_published` serves a SPIRE-shaped
//! leaf (no AIA, no CDP) without a fetch; `require` refuses it
//! (`certificate_revocation_unpublished`); an `ldap`-only CDP and a leaf
//! that names a delta CRL are `certificate_revocation_unsupported`. The
//! cache answers the next check without a fetch; one fetch serves
//! concurrent checks; a provider's caches go with a distrust; and nothing is
//! fetched in a TLS handshake (a responder that sleeps 10 s does not delay
//! one).

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use brutor_gateway_core::mtls::authority::Authority;
use brutor_gateway_core::mtls::bundles::RevocationMode;
use brutor_gateway_core::mtls::revocation::Revocation;
use brutor_gateway_core::mtls::{CertRefusal, StatusCheck};
use brutor_time::UtcDateTime;
use rcgen::{
    BasicConstraints, CertificateParams, CertificateRevocationListParams, CrlDistributionPoint,
    CustomExtension, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyIdMethod, KeyPair,
    KeyUsagePurpose, RevokedCertParams, SanType, SerialNumber, SigningKey,
};
use rustls::pki_types::CertificateDer;
use sha2::Digest as _;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use x509_cert::der::asn1::{BitString, Ia5String, Null, ObjectIdentifier, OctetString};
use x509_cert::der::{Decode, Encode};
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::{AccessDescription, AuthorityInfoAccessSyntax};
use x509_cert::spki::AlgorithmIdentifierOwned;

const ID: &str = "spiffe://example.org/ns/loans/sa/screener";
const IDP: &str = "idp-a";

fn now_time() -> time::OffsetDateTime {
    time::OffsetDateTime::now_utc()
}

// ── PKI ────────────────────────────────────────────────────────────────────

struct Ca {
    params: CertificateParams,
    key: KeyPair,
    der: CertificateDer<'static>,
}

impl Ca {
    fn root(name: &str) -> Self {
        let mut params = CertificateParams::new(Vec::<String>::new()).expect("params");
        params.distinguished_name.push(DnType::CommonName, name);
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        params.not_before = now_time() - time::Duration::hours(1);
        params.not_after = now_time() + time::Duration::days(30);
        let key = KeyPair::generate().expect("key");
        let der = params.self_signed(&key).expect("root").der().clone();
        Self { params, key, der }
    }

    fn issuer(&self) -> Issuer<'_, &KeyPair> {
        Issuer::from_params(&self.params, &self.key)
    }

    fn intermediate(&self, name: &str, sources: &Sources) -> Self {
        let mut params = CertificateParams::new(Vec::<String>::new()).expect("params");
        params.distinguished_name.push(DnType::CommonName, name);
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        params.not_before = now_time() - time::Duration::hours(1);
        params.not_after = now_time() + time::Duration::days(10);
        params.serial_number = Some(SerialNumber::from(0x4242u64));
        sources.apply(&mut params);
        let key = KeyPair::generate().expect("key");
        let der = params
            .signed_by(&key, &self.issuer())
            .expect("intermediate")
            .der()
            .clone();
        Self { params, key, der }
    }

    fn authority(&self) -> Authority {
        Authority::from_der(self.der.clone()).expect("authority")
    }

    /// A CRL of this CA revoking `serials`, valid `from`..`until` (seconds
    /// from now).
    fn crl(&self, serials: &[u64], from: i64, until: i64) -> Vec<u8> {
        CertificateRevocationListParams {
            this_update: now_time() + time::Duration::seconds(from),
            next_update: now_time() + time::Duration::seconds(until),
            crl_number: SerialNumber::from(1u64),
            issuing_distribution_point: None,
            revoked_certs: serials
                .iter()
                .map(|s| RevokedCertParams {
                    serial_number: SerialNumber::from(*s),
                    revocation_time: now_time() - time::Duration::minutes(5),
                    reason_code: None,
                    invalidity_date: None,
                })
                .collect(),
            key_identifier_method: KeyIdMethod::Sha256,
        }
        .signed_by(&self.issuer())
        .expect("crl")
        .der()
        .to_vec()
    }
}

/// What a certificate names for its revocation.
#[derive(Default, Clone)]
struct Sources {
    ocsp: Vec<String>,
    crls: Vec<String>,
    delta: Option<String>,
}

impl Sources {
    fn apply(&self, params: &mut CertificateParams) {
        if !self.ocsp.is_empty() {
            let aia = AuthorityInfoAccessSyntax(
                self.ocsp
                    .iter()
                    .map(|url| AccessDescription {
                        access_method: ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.48.1"),
                        access_location: GeneralName::UniformResourceIdentifier(
                            Ia5String::new(url).expect("ia5"),
                        ),
                    })
                    .collect(),
            );
            params
                .custom_extensions
                .push(CustomExtension::from_oid_content(
                    &[1, 3, 6, 1, 5, 5, 7, 1, 1],
                    aia.to_der().expect("aia"),
                ));
        }
        if !self.crls.is_empty() {
            params.crl_distribution_points = vec![CrlDistributionPoint {
                uris: self.crls.clone(),
            }];
        }
        if let Some(delta) = &self.delta {
            use x509_cert::ext::pkix::crl::dp::DistributionPoint;
            use x509_cert::ext::pkix::name::DistributionPointName;
            let point = DistributionPoint {
                distribution_point: Some(DistributionPointName::FullName(vec![
                    GeneralName::UniformResourceIdentifier(Ia5String::new(delta).expect("ia5")),
                ])),
                reasons: None,
                crl_issuer: None,
            };
            params
                .custom_extensions
                .push(CustomExtension::from_oid_content(
                    &[2, 5, 29, 46],
                    x509_cert::ext::pkix::FreshestCrl(vec![point])
                        .to_der()
                        .expect("freshest"),
                ));
        }
    }
}

/// An X.509-SVID leaf of `ca` with serial `serial` naming `sources`.
fn leaf(ca: &Ca, serial: u64, sources: &Sources) -> CertificateDer<'static> {
    let mut params = CertificateParams::new(Vec::<String>::new()).expect("params");
    params.subject_alt_names = vec![SanType::URI(ID.try_into().expect("uri"))];
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    params.not_before = now_time() - time::Duration::minutes(1);
    params.not_after = now_time() + time::Duration::minutes(30);
    params.serial_number = Some(SerialNumber::from(serial));
    sources.apply(&mut params);
    let key = KeyPair::generate().expect("key");
    params
        .signed_by(&key, &ca.issuer())
        .expect("leaf")
        .der()
        .clone()
}

// ── OCSP responses ─────────────────────────────────────────────────────────

#[derive(Clone, Copy)]
enum OcspStatus {
    Good,
    Revoked,
    Unknown,
}

/// What signs a response and how its CertID is hashed.
struct Signer<'a> {
    /// The key that signs; its certificate is included when `delegated`.
    key: &'a KeyPair,
    name_der: Vec<u8>,
    delegated: Option<CertificateDer<'static>>,
}

fn ocsp_response(
    issuer: &Ca,
    serial: u64,
    status: OcspStatus,
    signer: Signer<'_>,
    sha256: bool,
    this_update_s: i64,
    next_update_s: Option<i64>,
) -> Vec<u8> {
    use x509_ocsp::{
        BasicOcspResponse, CertId, CertStatus, OcspGeneralizedTime, OcspResponse,
        OcspResponseStatus, ResponderId, ResponseBytes, ResponseData, SingleResponse, Version,
    };
    let issuer_cert = x509_cert::Certificate::from_der(issuer.der.as_ref()).expect("issuer");
    let name = issuer_cert.tbs_certificate.subject.to_der().expect("name");
    let key = issuer_cert
        .tbs_certificate
        .subject_public_key_info
        .subject_public_key
        .raw_bytes()
        .to_vec();
    let (oid, name_hash, key_hash) = if sha256 {
        (
            "2.16.840.1.101.3.4.2.1",
            sha2::Sha256::digest(&name).to_vec(),
            sha2::Sha256::digest(&key).to_vec(),
        )
    } else {
        (
            "1.3.14.3.2.26",
            sha1::Sha1::digest(&name).to_vec(),
            sha1::Sha1::digest(&key).to_vec(),
        )
    };
    let time = |offset: i64| {
        let at = std::time::SystemTime::now() + Duration::from_secs(offset.max(0) as u64)
            - Duration::from_secs((-offset).max(0) as u64);
        OcspGeneralizedTime::from(
            x509_cert::der::asn1::GeneralizedTime::from_system_time(at).expect("time"),
        )
    };
    let single = SingleResponse {
        cert_id: CertId {
            hash_algorithm: AlgorithmIdentifierOwned {
                oid: ObjectIdentifier::new_unwrap(oid),
                parameters: Some(Null.into()),
            },
            issuer_name_hash: OctetString::new(name_hash).expect("octets"),
            issuer_key_hash: OctetString::new(key_hash).expect("octets"),
            serial_number: x509_cert::serial_number::SerialNumber::new(
                &SerialNumber::from(serial).to_bytes(),
            )
            .expect("serial"),
        },
        cert_status: match status {
            OcspStatus::Good => CertStatus::good(),
            OcspStatus::Revoked => CertStatus::Revoked(x509_ocsp::RevokedInfo {
                revocation_time: time(-300),
                revocation_reason: None,
            }),
            OcspStatus::Unknown => CertStatus::Unknown(Null),
        },
        this_update: time(this_update_s),
        next_update: next_update_s.map(time),
        single_extensions: None,
    };
    let data = ResponseData {
        version: Version::V1,
        responder_id: ResponderId::ByName(
            x509_cert::name::Name::from_der(&signer.name_der).expect("name"),
        ),
        produced_at: time(0),
        responses: vec![single],
        response_extensions: None,
    };
    let tbs = data.to_der().expect("tbs");
    let signature = signer.key.sign(&tbs).expect("signed");
    let basic = BasicOcspResponse {
        tbs_response_data: data,
        signature_algorithm: AlgorithmIdentifierOwned {
            oid: ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2"),
            parameters: None,
        },
        signature: BitString::from_bytes(&signature).expect("bits"),
        certs: signer
            .delegated
            .map(|der| vec![x509_cert::Certificate::from_der(der.as_ref()).expect("responder")]),
    };
    OcspResponse {
        response_status: OcspResponseStatus::Successful,
        response_bytes: Some(ResponseBytes {
            response_type: ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.48.1.1"),
            response: OctetString::new(basic.to_der().expect("basic")).expect("octets"),
        }),
    }
    .to_der()
    .expect("response")
}

fn issuer_signer(ca: &Ca) -> Signer<'_> {
    let cert = x509_cert::Certificate::from_der(ca.der.as_ref()).expect("ca");
    Signer {
        key: &ca.key,
        name_der: cert.tbs_certificate.subject.to_der().expect("name"),
        delegated: None,
    }
}

/// A delegated responder certificate issued by `by`, with or without
/// `id-kp-OCSPSigning`.
fn responder(by: &Ca, signing: bool) -> (KeyPair, CertificateDer<'static>, Vec<u8>) {
    let mut params = CertificateParams::new(Vec::<String>::new()).expect("params");
    params
        .distinguished_name
        .push(DnType::CommonName, "OCSP responder");
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = if signing {
        vec![ExtendedKeyUsagePurpose::OcspSigning]
    } else {
        vec![ExtendedKeyUsagePurpose::ClientAuth]
    };
    params.not_before = now_time() - time::Duration::hours(1);
    params.not_after = now_time() + time::Duration::days(1);
    let key = KeyPair::generate().expect("key");
    let der = params
        .signed_by(&key, &by.issuer())
        .expect("responder")
        .der()
        .clone();
    let name = x509_cert::Certificate::from_der(der.as_ref())
        .expect("responder")
        .tbs_certificate
        .subject
        .to_der()
        .expect("name");
    (key, der, name)
}

// ── a responder ────────────────────────────────────────────────────────────

#[derive(Clone)]
enum Reply {
    Body(Vec<u8>),
    Status(u16),
    Slow(Duration, Vec<u8>),
}

/// A plain-HTTP responder on loopback: each path answers its scripted
/// reply; it counts the requests.
struct Responder {
    addr: SocketAddr,
    replies: Arc<Mutex<std::collections::HashMap<String, Reply>>>,
    hits: Arc<AtomicUsize>,
}

impl Responder {
    async fn start() -> Self {
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = tcp.local_addr().expect("addr");
        let replies: Arc<Mutex<std::collections::HashMap<String, Reply>>> = Arc::default();
        let hits = Arc::new(AtomicUsize::new(0));
        let (r, h) = (replies.clone(), hits.clone());
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = tcp.accept().await else {
                    continue;
                };
                let (replies, hits) = (r.clone(), h.clone());
                tokio::spawn(async move {
                    let mut request = Vec::new();
                    let mut buf = [0u8; 8192];
                    let header_end = loop {
                        if let Some(at) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                            break at + 4;
                        }
                        match stream.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => request.extend_from_slice(&buf[..n]),
                        }
                    };
                    let head = String::from_utf8_lossy(&request[..header_end]).to_string();
                    let length: usize = head
                        .lines()
                        .find_map(|l| {
                            l.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .map(|v| v.trim().to_string())
                        })
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(0);
                    while request.len() < header_end + length {
                        match stream.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => request.extend_from_slice(&buf[..n]),
                        }
                    }
                    hits.fetch_add(1, Ordering::SeqCst);
                    let path = head.split_whitespace().nth(1).unwrap_or("/").to_string();
                    let reply = replies
                        .lock()
                        .expect("lock")
                        .get(&path)
                        .cloned()
                        .unwrap_or(Reply::Status(404));
                    let (status, body) = match reply {
                        Reply::Body(b) => (200, b),
                        Reply::Status(s) => (s, Vec::new()),
                        Reply::Slow(wait, b) => {
                            tokio::time::sleep(wait).await;
                            (200, b)
                        }
                    };
                    let head = format!(
                        "HTTP/1.1 {status} X\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(head.as_bytes()).await;
                    let _ = stream.write_all(&body).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        Self {
            addr,
            replies,
            hits,
        }
    }

    fn url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{path}", self.addr.port())
    }

    fn reply(&self, path: &str, reply: Reply) {
        self.replies
            .lock()
            .expect("lock")
            .insert(path.to_string(), reply);
    }

    fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }
}

// ── the check ──────────────────────────────────────────────────────────────

/// Rules 12d, 12b, 12c for `path` (leaf first) ending at `anchor`.
async fn check(
    revocation: &Revocation,
    mode: RevocationMode,
    path: &[CertificateDer<'static>],
    anchor: &Authority,
) -> Result<(), CertRefusal> {
    let x5t = brutor_gateway_core::mtls::denials::x5t_s256(path[0].as_ref());
    revocation
        .check(
            IDP,
            mode,
            &StatusCheck {
                tenant_id: "tenant-a",
                idp_server_id: IDP,
                leaf_x5t_s256: &x5t,
                path,
                anchor,
                now: UtcDateTime::now(),
            },
        )
        .await
}

fn ocsp_only(responder: &Responder) -> Sources {
    Sources {
        ocsp: vec![responder.url("/ocsp")],
        ..Sources::default()
    }
}

fn crl_only(responder: &Responder) -> Sources {
    Sources {
        crls: vec![responder.url("/ca.crl")],
        ..Sources::default()
    }
}

async fn ocsp_case(
    status: OcspStatus,
    sha256: bool,
    this: i64,
    next: Option<i64>,
) -> Result<(), CertRefusal> {
    let responder = Responder::start().await;
    let ca = Ca::root("root");
    let cert = leaf(&ca, 0x1001, &ocsp_only(&responder));
    responder.reply(
        "/ocsp",
        Reply::Body(ocsp_response(
            &ca,
            0x1001,
            status,
            issuer_signer(&ca),
            sha256,
            this,
            next,
        )),
    );
    check(
        &Revocation::new(),
        RevocationMode::IfPublished,
        &[cert],
        &ca.authority(),
    )
    .await
}

#[tokio::test]
async fn ocsp_good_revoked_and_unknown() {
    assert_eq!(
        ocsp_case(OcspStatus::Good, false, -60, Some(3600)).await,
        Ok(())
    );
    assert_eq!(
        ocsp_case(OcspStatus::Revoked, false, -60, Some(3600)).await,
        Err(CertRefusal::Revoked)
    );
    assert_eq!(
        ocsp_case(OcspStatus::Unknown, false, -60, Some(3600)).await,
        Err(CertRefusal::CertificateStatusUnavailable)
    );
    // A SHA-256 CertID.
    assert_eq!(
        ocsp_case(OcspStatus::Good, true, -60, Some(3600)).await,
        Ok(())
    );
}

#[tokio::test]
async fn an_ocsp_answer_that_is_not_fresh_is_no_status() {
    // thisUpdate beyond the 60 s skew.
    assert_eq!(
        ocsp_case(OcspStatus::Good, false, 600, Some(3600)).await,
        Err(CertRefusal::CertificateStatusUnavailable)
    );
    // nextUpdate past.
    assert_eq!(
        ocsp_case(OcspStatus::Good, false, -7200, Some(-60)).await,
        Err(CertRefusal::CertificateStatusUnavailable)
    );
    // No nextUpdate: fresh for 300 s after thisUpdate.
    assert_eq!(ocsp_case(OcspStatus::Good, false, -60, None).await, Ok(()));
    assert_eq!(
        ocsp_case(OcspStatus::Good, false, -400, None).await,
        Err(CertRefusal::CertificateStatusUnavailable)
    );
}

#[tokio::test]
async fn the_ocsp_responder_down_is_503() {
    let responder = Responder::start().await;
    let ca = Ca::root("root");
    let cert = leaf(&ca, 0x1001, &ocsp_only(&responder));
    responder.reply("/ocsp", Reply::Status(500));
    assert_eq!(
        check(
            &Revocation::new(),
            RevocationMode::IfPublished,
            std::slice::from_ref(&cert),
            &ca.authority()
        )
        .await,
        Err(CertRefusal::CertificateStatusUnavailable)
    );
    // Nobody listening at all.
    let gone = Sources {
        ocsp: vec!["http://127.0.0.1:9/ocsp".into()],
        ..Sources::default()
    };
    let cert = leaf(&ca, 0x1002, &gone);
    assert_eq!(
        check(
            &Revocation::new(),
            RevocationMode::IfPublished,
            &[cert],
            &ca.authority()
        )
        .await,
        Err(CertRefusal::CertificateStatusUnavailable)
    );
}

#[tokio::test]
async fn a_delegated_responder_needs_ocsp_signing_and_the_issuers_own_signature() {
    let responder = Responder::start().await;
    let ca = Ca::root("root");
    let cert = leaf(&ca, 0x1001, &ocsp_only(&responder));
    let run = |signer: Signer<'_>| {
        ocsp_response(
            &ca,
            0x1001,
            OcspStatus::Good,
            signer,
            false,
            -60,
            Some(3600),
        )
    };

    let (key, der, name) = responder_of(&ca, true);
    responder.reply(
        "/ocsp",
        Reply::Body(run(Signer {
            key: &key,
            name_der: name,
            delegated: Some(der),
        })),
    );
    assert_eq!(
        check(
            &Revocation::new(),
            RevocationMode::IfPublished,
            std::slice::from_ref(&cert),
            &ca.authority()
        )
        .await,
        Ok(())
    );

    // Without id-kp-OCSPSigning.
    let (key, der, name) = responder_of(&ca, false);
    responder.reply(
        "/ocsp",
        Reply::Body(run(Signer {
            key: &key,
            name_der: name,
            delegated: Some(der),
        })),
    );
    assert_eq!(
        check(
            &Revocation::new(),
            RevocationMode::IfPublished,
            std::slice::from_ref(&cert),
            &ca.authority()
        )
        .await,
        Err(CertRefusal::CertificateStatusUnavailable)
    );

    // With the EKU, but issued by another CA (not directly by the issuer).
    let other = Ca::root("someone else");
    let (key, der, name) = responder_of(&other, true);
    responder.reply(
        "/ocsp",
        Reply::Body(run(Signer {
            key: &key,
            name_der: name,
            delegated: Some(der),
        })),
    );
    assert_eq!(
        check(
            &Revocation::new(),
            RevocationMode::IfPublished,
            std::slice::from_ref(&cert),
            &ca.authority()
        )
        .await,
        Err(CertRefusal::CertificateStatusUnavailable)
    );

    // A responder that names itself but includes no certificate.
    let (key, _der, name) = responder_of(&ca, true);
    responder.reply(
        "/ocsp",
        Reply::Body(run(Signer {
            key: &key,
            name_der: name,
            delegated: None,
        })),
    );
    assert_eq!(
        check(
            &Revocation::new(),
            RevocationMode::IfPublished,
            &[cert],
            &ca.authority()
        )
        .await,
        Err(CertRefusal::CertificateStatusUnavailable)
    );
}

fn responder_of(by: &Ca, signing: bool) -> (KeyPair, CertificateDer<'static>, Vec<u8>) {
    responder(by, signing)
}

#[tokio::test]
async fn an_ocsp_answer_about_another_certificate_is_no_status() {
    let responder = Responder::start().await;
    let ca = Ca::root("root");
    let cert = leaf(&ca, 0x1001, &ocsp_only(&responder));
    responder.reply(
        "/ocsp",
        Reply::Body(ocsp_response(
            &ca,
            0x9999,
            OcspStatus::Good,
            issuer_signer(&ca),
            false,
            -60,
            Some(3600),
        )),
    );
    assert_eq!(
        check(
            &Revocation::new(),
            RevocationMode::IfPublished,
            &[cert],
            &ca.authority()
        )
        .await,
        Err(CertRefusal::CertificateStatusUnavailable)
    );
}

#[tokio::test]
async fn a_crl_revokes_a_leaf_and_an_intermediate() {
    let responder = Responder::start().await;
    let root = Ca::root("root");
    let intermediate = root.intermediate(
        "intermediate",
        &Sources {
            crls: vec![responder.url("/root.crl")],
            ..Sources::default()
        },
    );
    let cert = leaf(
        &intermediate,
        0x2002,
        &Sources {
            crls: vec![responder.url("/int.crl")],
            ..Sources::default()
        },
    );
    responder.reply("/root.crl", Reply::Body(root.crl(&[], -60, 3600)));
    responder.reply(
        "/int.crl",
        Reply::Body(intermediate.crl(&[0x2002], -60, 3600)),
    );
    let path = [cert.clone(), intermediate.der.clone()];
    assert_eq!(
        check(
            &Revocation::new(),
            RevocationMode::IfPublished,
            &path,
            &root.authority()
        )
        .await,
        Err(CertRefusal::Revoked)
    );
    // The leaf is good, the intermediate revoked.
    responder.reply("/int.crl", Reply::Body(intermediate.crl(&[], -60, 3600)));
    responder.reply("/root.crl", Reply::Body(root.crl(&[0x4242], -60, 3600)));
    assert_eq!(
        check(
            &Revocation::new(),
            RevocationMode::IfPublished,
            &path,
            &root.authority()
        )
        .await,
        Err(CertRefusal::Revoked)
    );
    // Both good.
    responder.reply("/root.crl", Reply::Body(root.crl(&[], -60, 3600)));
    assert_eq!(
        check(
            &Revocation::new(),
            RevocationMode::IfPublished,
            &path,
            &root.authority()
        )
        .await,
        Ok(())
    );
}

#[tokio::test]
async fn a_crl_past_next_update_or_signed_by_another_key_is_no_status() {
    let responder = Responder::start().await;
    let ca = Ca::root("root");
    let cert = leaf(&ca, 0x3003, &crl_only(&responder));
    responder.reply("/ca.crl", Reply::Body(ca.crl(&[], -7200, -60)));
    assert_eq!(
        check(
            &Revocation::new(),
            RevocationMode::IfPublished,
            std::slice::from_ref(&cert),
            &ca.authority()
        )
        .await,
        Err(CertRefusal::CertificateStatusUnavailable)
    );
    // The same issuer name under another key.
    let impostor = {
        let mut params = ca.params.clone();
        params.not_before = now_time() - time::Duration::hours(1);
        let key = KeyPair::generate().expect("key");
        let der = params.self_signed(&key).expect("impostor").der().clone();
        Ca { params, key, der }
    };
    responder.reply("/ca.crl", Reply::Body(impostor.crl(&[], -60, 3600)));
    assert_eq!(
        check(
            &Revocation::new(),
            RevocationMode::IfPublished,
            &[cert],
            &ca.authority()
        )
        .await,
        Err(CertRefusal::CertificateStatusUnavailable)
    );
}

#[tokio::test]
async fn a_crl_over_10_mib_is_not_read() {
    let responder = Responder::start().await;
    let ca = Ca::root("root");
    let cert = leaf(&ca, 0x3003, &crl_only(&responder));
    responder.reply("/ca.crl", Reply::Body(vec![0x30; 10 * 1024 * 1024 + 1]));
    assert_eq!(
        check(
            &Revocation::new(),
            RevocationMode::IfPublished,
            &[cert],
            &ca.authority()
        )
        .await,
        Err(CertRefusal::CertificateStatusUnavailable)
    );
}

#[tokio::test]
async fn ocsp_failing_then_the_crl_good_and_revoked_from_either_wins() {
    let responder = Responder::start().await;
    let ca = Ca::root("root");
    let both = Sources {
        ocsp: vec![responder.url("/ocsp")],
        crls: vec![responder.url("/ca.crl")],
        delta: None,
    };
    let cert = leaf(&ca, 0x5005, &both);
    responder.reply("/ocsp", Reply::Status(503));
    responder.reply("/ca.crl", Reply::Body(ca.crl(&[], -60, 3600)));
    let revocation = Revocation::new();
    assert_eq!(
        check(
            &revocation,
            RevocationMode::Require,
            std::slice::from_ref(&cert),
            &ca.authority()
        )
        .await,
        Ok(())
    );
    // OCSP good but the cached CRL says revoked: revoked.
    let revocation = Revocation::new();
    responder.reply("/ca.crl", Reply::Body(ca.crl(&[0x5005], -60, 3600)));
    responder.reply("/ocsp", Reply::Status(503));
    assert_eq!(
        check(
            &revocation,
            RevocationMode::Require,
            std::slice::from_ref(&cert),
            &ca.authority()
        )
        .await,
        Err(CertRefusal::Revoked)
    );
    responder.reply(
        "/ocsp",
        Reply::Body(ocsp_response(
            &ca,
            0x5005,
            OcspStatus::Good,
            issuer_signer(&ca),
            false,
            -60,
            Some(3600),
        )),
    );
    tokio::time::sleep(Duration::from_millis(10)).await;
    let fresh = leaf(&ca, 0x5005, &both);
    assert_eq!(
        check(
            &revocation,
            RevocationMode::Require,
            &[fresh],
            &ca.authority()
        )
        .await,
        Err(CertRefusal::Revoked)
    );
}

#[tokio::test]
async fn the_modes_and_unsupported_sources() {
    let ca = Ca::root("root");
    let spire_shaped = leaf(&ca, 0x6006, &Sources::default());
    assert_eq!(
        check(
            &Revocation::new(),
            RevocationMode::IfPublished,
            std::slice::from_ref(&spire_shaped),
            &ca.authority()
        )
        .await,
        Ok(())
    );
    assert_eq!(
        check(
            &Revocation::new(),
            RevocationMode::Require,
            &[spire_shaped],
            &ca.authority()
        )
        .await,
        Err(CertRefusal::RevocationUnpublished)
    );
    let ldap = leaf(
        &ca,
        0x6007,
        &Sources {
            crls: vec!["ldap://directory.example/cn=crl".into()],
            ..Sources::default()
        },
    );
    for mode in [RevocationMode::IfPublished, RevocationMode::Require] {
        assert_eq!(
            check(
                &Revocation::new(),
                mode,
                std::slice::from_ref(&ldap),
                &ca.authority()
            )
            .await,
            Err(CertRefusal::RevocationUnsupported)
        );
    }
    let delta = leaf(
        &ca,
        0x6008,
        &Sources {
            crls: vec!["http://127.0.0.1:9/base.crl".into()],
            delta: Some("http://127.0.0.1:9/delta.crl".into()),
            ..Sources::default()
        },
    );
    assert_eq!(
        check(
            &Revocation::new(),
            RevocationMode::IfPublished,
            &[delta],
            &ca.authority()
        )
        .await,
        Err(CertRefusal::RevocationUnsupported)
    );
}

#[tokio::test]
async fn the_cache_answers_without_a_fetch_and_one_fetch_serves_concurrent_checks() {
    let responder = Responder::start().await;
    let ca = Ca::root("root");
    let cert = leaf(&ca, 0x7007, &ocsp_only(&responder));
    let body = ocsp_response(
        &ca,
        0x7007,
        OcspStatus::Good,
        issuer_signer(&ca),
        false,
        -60,
        Some(3600),
    );
    responder.reply("/ocsp", Reply::Slow(Duration::from_millis(300), body));
    let revocation = Revocation::new();
    let authority = ca.authority();
    let checks: Vec<_> = (0..20)
        .map(|_| {
            let (revocation, path, authority) =
                (revocation.clone(), [cert.clone()], authority.clone());
            tokio::spawn(async move {
                check(&revocation, RevocationMode::IfPublished, &path, &authority).await
            })
        })
        .collect();
    for c in checks {
        assert_eq!(c.await.expect("joined"), Ok(()));
    }
    assert_eq!(responder.hits(), 1, "one fetch for twenty checks");
    let started = std::time::Instant::now();
    assert_eq!(
        check(
            &revocation,
            RevocationMode::IfPublished,
            std::slice::from_ref(&cert),
            &authority
        )
        .await,
        Ok(())
    );
    assert!(
        started.elapsed() < Duration::from_millis(100),
        "the cache answered"
    );
    assert_eq!(responder.hits(), 1);
    // A distrust discards the provider's caches: asked again.
    revocation.forget_idp(IDP);
    assert_eq!(
        check(
            &revocation,
            RevocationMode::IfPublished,
            &[cert],
            &authority
        )
        .await,
        Ok(())
    );
    assert_eq!(responder.hits(), 2);
    let status = revocation.status(IDP, RevocationMode::IfPublished, UtcDateTime::now());
    assert_eq!(status["ocsp"]["cached_responses"], 1);
    assert_eq!(status["ocsp"]["responders"], 1);
}

#[tokio::test]
async fn a_crl_is_refreshed_in_the_background_from_75_percent_of_its_life() {
    let responder = Responder::start().await;
    let ca = Ca::root("root");
    let cert = leaf(&ca, 0x8008, &crl_only(&responder));
    // 100 s of life, 80 s already gone.
    responder.reply("/ca.crl", Reply::Body(ca.crl(&[], -80, 20)));
    let revocation = Revocation::new();
    assert_eq!(
        check(
            &revocation,
            RevocationMode::IfPublished,
            std::slice::from_ref(&cert),
            &ca.authority()
        )
        .await,
        Ok(())
    );
    assert_eq!(responder.hits(), 1);
    // The next check is answered from the cache and starts a refresh.
    responder.reply("/ca.crl", Reply::Body(ca.crl(&[0x8008], -1, 3600)));
    assert_eq!(
        check(
            &revocation,
            RevocationMode::IfPublished,
            std::slice::from_ref(&cert),
            &ca.authority()
        )
        .await,
        Ok(())
    );
    let refreshed = tokio::time::timeout(Duration::from_secs(5), async {
        while responder.hits() < 2 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    assert!(refreshed.is_ok(), "no background refresh");
    tokio::time::sleep(Duration::from_millis(100)).await;
    // The refreshed list (which revokes it) is the one in force.
    assert_eq!(
        check(
            &revocation,
            RevocationMode::IfPublished,
            &[cert],
            &ca.authority()
        )
        .await,
        Err(CertRefusal::Revoked)
    );
    let status = revocation.status(IDP, RevocationMode::IfPublished, UtcDateTime::now());
    assert_eq!(status["crls"][0]["entries"], 1);
}

#[tokio::test]
async fn nothing_is_fetched_in_a_handshake() {
    use brutor_gateway_core::mtls::CertificateTrust;
    use brutor_gateway_core::mtls::bundles::{IdpConfig, SourceConfig, SourceKind, TrustBundles};
    let responder = Responder::start().await;
    let ca = Ca::root("root");
    let pem = {
        use base64::Engine as _;
        let b64 = base64::engine::general_purpose::STANDARD.encode(ca.der.as_ref());
        let lines: Vec<String> = b64
            .as_bytes()
            .chunks(64)
            .map(|c| String::from_utf8_lossy(c).to_string())
            .collect();
        format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            lines.join("\n")
        )
    };
    let bundles = TrustBundles::new();
    let mut config = IdpConfig::new(IDP, "tenant-a", "example.org");
    config.revocation_mode = RevocationMode::Require;
    bundles.apply(
        vec![(
            config,
            vec![SourceConfig {
                id: "tbsrc-pem".into(),
                kind: SourceKind::Pem,
                label: "pem".into(),
                url: None,
                endpoint_spiffe_id: None,
                bootstrap_pem: None,
                pem: Some(pem),
                updated_at: UtcDateTime::now(),
            }],
        )],
        UtcDateTime::now(),
    );
    responder.reply("/ocsp", Reply::Slow(Duration::from_secs(10), Vec::new()));
    let cert = leaf(&ca, 0x9009, &ocsp_only(&responder));
    // The handshake's own judgement (the union verifier, the deny list):
    // done in bounded time, with no request to the responder.
    let bundles: std::sync::Arc<dyn CertificateTrust> = std::sync::Arc::new(bundles);
    let verifier = brutor_gateway_core::mtls::client_verifier::UnionClientVerifier::new(
        &bundles.union(),
        bundles.clone(),
        brutor_gateway_core::mtls::HandshakeLimits::DEFAULT,
    );
    let started = std::time::Instant::now();
    assert_eq!(
        verifier.judge(&cert, &[], rustls::pki_types::UnixTime::now()),
        Ok(())
    );
    assert!(
        started.elapsed() < Duration::from_millis(500),
        "{:?}",
        started.elapsed()
    );
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(responder.hits(), 0, "the handshake asked the responder");
}
