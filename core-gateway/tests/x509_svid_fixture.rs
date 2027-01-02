// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The X.509-SVID profile and the per-tenant verification, held to the
//! shared cases in `tests/fixtures/x509_svid_cases.json` (the control plane
//! reads the same file): every `svid_cases` row, the certificate part of
//! every `agent_cases` row (the agent lookup itself is the authentication's
//! and is tested there), and the core's expectation of every
//! `pem_bundle_cases` row. The bundle documents and the bundle lifecycle are
//! the trust bundles' own tests.
//!
//! Each case runs on a fresh connection twice (the second answer comes from
//! the connection's verification cache and must be the same), and the
//! chain cases run again at non-default handshake limits.

use futures::executor::block_on;
use std::collections::BTreeMap;
use std::sync::Arc;

use brutor_gateway_core::mtls::authority::{Authority, PemBundleError, parse_pem_bundle};
use brutor_gateway_core::mtls::pem;
use brutor_gateway_core::mtls::{
    BundleRefusal, CertRefusal, CertificateSource, CertificateTrust, ConnectionState, Generation,
    HandshakeLimits, PeerChain, PresentedCertificate, StatusCheck, TenantAnchors,
    TrustDomainProvider, UnionAnchors, VerifiedPeer, VerifyingBundle, svid,
};
use brutor_time::UtcDateTime;
use rustls::pki_types::CertificateDer;
use serde_json::Value;
use sha2::{Digest, Sha256};

const FIXTURE: &str = include_str!("fixtures/x509_svid_cases.json");
const SHA256: &str = "3eb5e56a98841596a6dfa3d20c81e8a527d0a64a2a1e7d5215e7d48f2801c925";

fn fixture() -> Value {
    let fixture: Value = serde_json::from_str(FIXTURE).expect("the fixture is JSON");
    assert_eq!(fixture["schema"], "brutor/x509-svid-cases/1");
    fixture
}

fn time(raw: &Value) -> UtcDateTime {
    raw.as_str()
        .and_then(|t| UtcDateTime::parse_rfc3339(t).ok())
        .unwrap_or_else(|| panic!("not an RFC 3339 time: {raw}"))
}

/// Every named certificate, DER.
fn certificates(fixture: &Value) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    for (name, entry) in fixture["certificates"].as_object().expect("certificates") {
        let text = entry["pem"].as_str().expect("pem");
        let blocks = pem::decode(text).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_eq!(blocks.len(), 1, "{name}");
        assert_eq!(blocks[0].label, "CERTIFICATE", "{name}");
        let der = blocks[0].der.clone();
        assert_eq!(entry["der_length"], der.len(), "{name}: der_length");
        assert_eq!(
            entry["sha256"],
            hex::encode(Sha256::digest(&der)),
            "{name}: sha256"
        );
        out.insert(name.clone(), der);
    }
    out
}

/// The trust of one case's tenant: its providers by trust domain, every
/// bundle in `state`.
/// A provider of a case: its id, its ceiling and its bundle.
type CaseProvider = (String, Option<i64>, Arc<[Authority]>);

struct CaseTrust {
    providers: BTreeMap<String, CaseProvider>,
    state: String,
}

impl CertificateTrust for CaseTrust {
    fn identity_provider(
        &self,
        tenant_id: &str,
        trust_domain: &str,
    ) -> Option<TrustDomainProvider> {
        if tenant_id != "tenant-a" {
            return None;
        }
        self.providers
            .get(trust_domain)
            .map(|(id, max, _)| TrustDomainProvider {
                idp_server_id: id.clone(),
                max_token_lifetime_s: *max,
            })
    }

    fn authenticates(
        &self,
        idp_server_id: &str,
        _now: UtcDateTime,
    ) -> Result<VerifyingBundle, BundleRefusal> {
        let (_, _, authorities) = self
            .providers
            .values()
            .find(|(id, _, _)| id == idp_server_id)
            .expect("a provider of the case");
        match self.state.as_str() {
            "ok" | "grace" => Ok(VerifyingBundle {
                generation: Generation(1),
                authorities: authorities.clone(),
            }),
            "distrusted" | "awaiting_fetch" => Err(BundleRefusal::Distrusted),
            "stale" | "error" | "not_loaded" => Err(BundleRefusal::Unavailable),
            other => panic!("bundle_state {other}"),
        }
    }

    fn union(&self) -> Arc<UnionAnchors> {
        Arc::new(UnionAnchors::new(
            Generation(1),
            self.providers
                .values()
                .flat_map(|(_, _, a)| a.iter().cloned())
                .collect::<Vec<_>>(),
            self.providers.len(),
        ))
    }

    fn anchors_of(&self, _tenant_id: &str, _now: UtcDateTime) -> TenantAnchors {
        // The cases are asked by request, never in a handshake.
        TenantAnchors::default()
    }

    fn certificate_status<'a>(
        &'a self,
        _check: StatusCheck<'a>,
    ) -> futures::future::BoxFuture<'a, Result<(), CertRefusal>> {
        // The fixture has no deny list and no revocation source.
        Box::pin(std::future::ready(Ok(())))
    }

    fn denied_at_handshake(&self, _leaf: &CertificateDer<'_>) -> bool {
        false
    }

    fn denies(&self, _tenant_id: &str, _x5t_s256: &str) -> bool {
        // The fixture has no deny list.
        false
    }
}

struct Cases {
    fixture: Value,
    certificates: BTreeMap<String, Vec<u8>>,
    bundles: BTreeMap<String, Arc<[Authority]>>,
    now: UtcDateTime,
}

impl Cases {
    fn load() -> Self {
        let fixture = fixture();
        let certificates = certificates(&fixture);
        let mut bundles = BTreeMap::new();
        for (name, members) in fixture["bundles"].as_object().expect("bundles") {
            let authorities: Vec<Authority> = members
                .as_array()
                .expect("names")
                .iter()
                .map(|m| {
                    let der = certificates[m.as_str().expect("name")].clone();
                    Authority::from_der(CertificateDer::from(der)).expect("an authority")
                })
                .collect();
            bundles.insert(name.clone(), authorities.into());
        }
        let now = time(&fixture["now"]);
        Self {
            fixture,
            certificates,
            bundles,
            now,
        }
    }

    fn chain(&self, case: &Value) -> PeerChain {
        let certificates = case["chain"]
            .as_array()
            .expect("chain")
            .iter()
            .map(|n| CertificateDer::from(self.certificates[n.as_str().expect("name")].clone()))
            .collect();
        PeerChain::new(certificates).expect("a leaf")
    }

    fn trust(&self, case: &Value) -> CaseTrust {
        let max = case["idp_max_token_lifetime_s"].as_i64();
        let providers = case["tenant_trust_domains"]
            .as_object()
            .expect("tenant_trust_domains")
            .iter()
            .map(|(td, bundle)| {
                (
                    td.clone(),
                    (
                        format!("idp-{td}"),
                        max,
                        self.bundles[bundle.as_str().expect("bundle")].clone(),
                    ),
                )
            })
            .collect();
        CaseTrust {
            providers,
            state: case["bundle_state"].as_str().unwrap_or("ok").to_string(),
        }
    }

    fn now_of(&self, case: &Value) -> UtcDateTime {
        if case["now"].is_null() {
            self.now
        } else {
            time(&case["now"])
        }
    }
}

/// Judge `case` with `limits`: the profile as a direct connection's
/// handshake would (twice on the same connection, the second from its
/// cache), and as a forwarded chain.
fn judge(
    cases: &Cases,
    case: &Value,
    limits: &HandshakeLimits,
) -> Result<svid::SvidIdentity, CertRefusal> {
    let trust = cases.trust(case);
    let now = cases.now_of(case);
    let chain = cases.chain(case);
    let name = case["name"].as_str().expect("name");

    let forwarded = PresentedCertificate::new(CertificateSource::Envoy, chain.clone(), limits)
        .and_then(|presented| {
            block_on(svid::verify_for_tenant(&trust, "tenant-a", &presented, now))
        });

    let connection = Arc::new(ConnectionState::new());
    let peer = VerifiedPeer::from_handshake(chain.certificates(), limits, connection.clone());
    let direct = match &peer {
        VerifiedPeer::Refused(reason) => (Err(*reason), Err(*reason)),
        VerifiedPeer::Presented(presented) => (
            block_on(svid::verify_for_tenant(&trust, "tenant-a", presented, now)),
            block_on(svid::verify_for_tenant(&trust, "tenant-a", presented, now)),
        ),
    };
    assert_eq!(direct.0, direct.1, "{name}: the connection's second answer");
    let strip = |r: &Result<svid::SvidIdentity, CertRefusal>| {
        r.clone().map(|mut id| {
            id.source = CertificateSource::Direct;
            id
        })
    };
    assert_eq!(
        strip(&forwarded),
        strip(&direct.0),
        "{name}: forwarded and direct agree"
    );
    // Another tenant never learns anything: the same answer as nobody.
    if let VerifiedPeer::Presented(presented) = &peer {
        let elsewhere = block_on(svid::verify_for_tenant(&trust, "tenant-b", presented, now));
        if !matches!(
            direct.0,
            Err(CertRefusal::ChainTooLong
                | CertRefusal::Malformed
                | CertRefusal::Profile
                | CertRefusal::San
                | CertRefusal::SpiffeId
                | CertRefusal::Lifetime)
        ) {
            assert_eq!(
                elsewhere,
                Err(CertRefusal::TrustDomainUnknown),
                "{name}: no oracle"
            );
        }
    }
    direct.0
}

fn check(case: &Value, outcome: &Result<svid::SvidIdentity, CertRefusal>) {
    let name = case["name"].as_str().expect("name");
    let expect = &case["expect"];
    if expect["ok"] == true {
        let identity = outcome
            .as_ref()
            .unwrap_or_else(|r| panic!("{name}: refused {r}, expected ok"));
        assert_eq!(identity.spiffe_id, expect["spiffe_id"], "{name}");
        assert_eq!(identity.trust_domain, expect["trust_domain"], "{name}");
        assert_eq!(identity.credential_ref(), expect["ref"], "{name}");
        assert_eq!(identity.lifetime_s, expect["lifetime_s"], "{name}");
        return;
    }
    let refusal = outcome
        .as_ref()
        .err()
        .unwrap_or_else(|| panic!("{name}: accepted, expected {expect}"));
    assert_eq!(
        refusal.status().as_u16(),
        expect["status"],
        "{name}: {refusal}"
    );
    assert_eq!(refusal.error_code(), expect["code"], "{name}: {refusal}");
    if refusal.status().as_u16() == 401 {
        assert_eq!(refusal.code(), expect["reason"], "{name}");
    } else {
        assert!(
            expect["reason"].is_null(),
            "{name}: a 503 carries no reason"
        );
    }
}

#[test]
fn the_fixture_is_the_recorded_one() {
    assert_eq!(hex::encode(Sha256::digest(FIXTURE.as_bytes())), SHA256);
}

#[test]
fn the_fixtures_limits_are_the_defaults() {
    let fixture = fixture();
    let limits = &fixture["limits"];
    let defaults = HandshakeLimits::DEFAULT;
    assert_eq!(
        limits["chain_certificates"],
        defaults.max_chain_certificates
    );
    assert_eq!(
        limits["certificate_der_bytes"],
        defaults.max_certificate_bytes
    );
    assert_eq!(limits["chain_der_bytes"], defaults.max_chain_bytes);
    assert_eq!(limits["lifetime_ceiling_s"], svid::LIFETIME_CEILING_SECS);
    assert_eq!(limits["backdating_s"], svid::BACKDATING_SECS);
    assert_eq!(
        limits["credential_ref_chars"],
        svid::MAX_CREDENTIAL_REF_CHARS
    );
    assert_eq!(
        limits["pem_certificates"],
        serde_json::json!([
            1,
            brutor_gateway_core::mtls::authority::MAX_PEM_CERTIFICATES
        ])
    );
}

#[test]
fn every_certificate_reason_is_one_the_verification_answers() {
    let fixture = fixture();
    let answered: Vec<&str> = CertRefusal::ALL.iter().map(|r| r.code()).collect();
    let rule_13 = [
        "certificate_agent_unknown",
        "certificate_agent_requires_claims",
        "CREDENTIAL_BINDING_REQUIRED",
    ];
    for reason in fixture["reasons"].as_array().expect("reasons") {
        let reason = reason.as_str().expect("a reason");
        assert!(
            answered.contains(&reason) || rule_13.contains(&reason),
            "{reason} is answered by nothing"
        );
    }
}

#[test]
fn every_svid_case() {
    let cases = Cases::load();
    let rows = cases.fixture["svid_cases"].as_array().expect("svid_cases");
    assert!(rows.len() >= 90, "svid_cases: {}", rows.len());
    for case in rows {
        let outcome = judge(&cases, case, &HandshakeLimits::DEFAULT);
        check(case, &outcome);
    }
}

#[test]
fn every_svid_case_at_non_default_chain_limits() {
    // Three certificates of at most 8192 bytes, 16384 in all: a chain over
    // them is refused at rule 1, any other answers as at the defaults.
    let limits = HandshakeLimits {
        max_chain_certificates: 3,
        max_certificate_bytes: 8192,
        max_chain_bytes: 16_384,
        ..HandshakeLimits::DEFAULT
    };
    let cases = Cases::load();
    let mut refused_here = 0;
    for case in cases.fixture["svid_cases"].as_array().expect("svid_cases") {
        let chain = cases.chain(case);
        let sizes: Vec<usize> = chain.certificates().iter().map(|c| c.len()).collect();
        let over = sizes.len() > 3
            || sizes.iter().any(|s| *s > 8192)
            || sizes.iter().sum::<usize>() > 16_384;
        let outcome = judge(&cases, case, &limits);
        if over {
            refused_here += 1;
            assert_eq!(
                outcome.err(),
                Some(CertRefusal::ChainTooLong),
                "{}",
                case["name"]
            );
        } else {
            check(case, &outcome);
        }
    }
    assert!(
        refused_here >= 8,
        "the lower limits refused {refused_here} chains"
    );
}

#[test]
fn every_agent_case_passes_the_certificate_rules() {
    let cases = Cases::load();
    let rows = cases.fixture["agent_cases"]
        .as_array()
        .expect("agent_cases");
    assert!(!rows.is_empty());
    for case in rows {
        let name = case["name"].as_str().expect("name");
        let identity = judge(&cases, case, &HandshakeLimits::DEFAULT)
            .unwrap_or_else(|r| panic!("{name}: the certificate is refused: {r}"));
        if case["expect"]["ok"] == true {
            assert_eq!(identity.credential_ref(), case["expect"]["ref"], "{name}");
        }
        let subject = case["agent"]["idp_subject"].as_str();
        if let Some(subject) = subject.filter(|_| case["expect"]["ok"] == true) {
            assert_eq!(identity.spiffe_id, subject, "{name}");
        }
    }
}

#[test]
fn every_pem_bundle_case_loads_as_the_core_expects() {
    let cases = Cases::load();
    let name_of = |authority: &Authority| -> String {
        cases
            .certificates
            .iter()
            .find(|(_, der)| Sha256::digest(der).as_slice() == authority.sha256())
            .map(|(n, _)| n.clone())
            .expect("a named certificate")
    };
    let rows = cases.fixture["pem_bundle_cases"]
        .as_array()
        .expect("pem_bundle_cases");
    assert!(rows.len() >= 18);
    for case in rows {
        let name = case["name"].as_str().expect("name");
        let expect = &case["expect"]["core"];
        let loaded = parse_pem_bundle(case["pem"].as_str().expect("pem"), cases.now);
        if expect["ok"] == true {
            let loaded = loaded.unwrap_or_else(|e| panic!("{name}: {e:?}"));
            let names: Vec<String> = loaded.authorities.iter().map(name_of).collect();
            let dropped: Vec<String> = loaded.dropped_expired.iter().map(name_of).collect();
            assert_eq!(serde_json::json!(names), expect["authorities"], "{name}");
            assert_eq!(
                serde_json::json!(dropped),
                expect["dropped_expired"],
                "{name}"
            );
        } else {
            let error = loaded.err().unwrap_or_else(|| panic!("{name}: loaded"));
            assert_eq!(error.code(), expect["error"], "{name}");
            assert!(matches!(
                error,
                PemBundleError::Invalid | PemBundleError::NoAuthorities
            ));
        }
    }
}
