// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Authentication by an X.509-SVID presented in the mTLS handshake: the
//! certificate path from the handshake through `Caller` to the per-tenant
//! verification, over real TLS. The union confusion (a certificate naming
//! one trust domain and signed by another's authority passes the handshake
//! and is refused per request), the tenant mapping without an oracle, a
//! profile refusal on every request of its connection, and a denial that
//! refuses the next request and closes the connection.

use std::time::Duration;

use axum::http::StatusCode;
use brutor_gateway_core::mtls::HandshakeLimits;

use super::mtls_listener::mtls_pki::{self, Ca, P256};
use super::mtls_listener::{ID, TD, get1, get2, h1, h2, identity, pki, start};

#[tokio::test]
async fn a_certificate_of_one_trust_domain_signed_by_anothers_authority_is_refused() {
    let pki = pki();
    // Tenant B trusts partner.example's root: it is in the handshake's union.
    let partner = Ca::root("partner.example root", P256, 30);
    pki.trust.trust(
        "tenant-b",
        "partner.example",
        "idp-b",
        vec![partner.authority()],
    );
    let running = start(pki.trust.clone(), HandshakeLimits::DEFAULT).await;

    // A leaf naming example.org, issued by partner.example's root.
    let confused = mtls_pki::svid(&partner, ID);
    let mut sender = h1(&running, Some(identity(&confused, &[])))
        .await
        .expect("the union admits it to the handshake");
    let (status, body) = get1(&mut sender, "/v1/who", Some("tenant-a"))
        .await
        .expect("answered");
    assert_eq!(
        (status, body.as_str()),
        (StatusCode::UNAUTHORIZED, "certificate_chain_untrusted"),
        "tenant A must not accept example.org signed by partner.example's root"
    );
    // Tenant B has no provider for example.org: the same answer as nobody.
    let (status, body) = get1(&mut sender, "/v1/who", Some("tenant-b"))
        .await
        .expect("answered");
    assert_eq!(
        (status, body.as_str()),
        (StatusCode::UNAUTHORIZED, "certificate_trust_domain_unknown")
    );
    // The connection was never verified, so it stays: each request is judged.
    let (status, _) = get1(&mut sender, "/v1/who", Some("tenant-a"))
        .await
        .expect("answered");
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // The genuine certificate of example.org is served for tenant A only.
    let genuine = mtls_pki::svid(&pki.root, ID);
    let mut sender = h1(&running, Some(identity(&genuine, &[])))
        .await
        .expect("connects");
    let (status, body) = get1(&mut sender, "/v1/who", Some("tenant-a"))
        .await
        .expect("answered");
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = get1(&mut sender, "/v1/who", Some("tenant-b"))
        .await
        .expect("answered");
    assert_eq!(
        (status, body.as_str()),
        (StatusCode::UNAUTHORIZED, "certificate_trust_domain_unknown")
    );
    // One connection, two tenants: the second answer did not close it.
    let (status, _) = get1(&mut sender, "/v1/who", Some("tenant-a"))
        .await
        .expect("answered");
    assert_eq!(status, StatusCode::OK);
    running.shutdown.cancel();
}

#[tokio::test]
async fn a_certificate_that_fails_the_profile_is_refused_on_every_request_of_its_connection() {
    let pki = pki();
    let running = start(pki.trust.clone(), HandshakeLimits::DEFAULT).await;
    // Two URI SANs: chains (the handshake passes) and fails the profile.
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("params");
    params.subject_alt_names = vec![
        rcgen::SanType::URI(ID.try_into().expect("uri")),
        rcgen::SanType::URI("spiffe://example.org/other".try_into().expect("uri")),
    ];
    params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
    params.not_before = time::OffsetDateTime::now_utc() - time::Duration::minutes(1);
    params.not_after = params.not_before + time::Duration::minutes(30);
    let key = rcgen::KeyPair::generate().expect("key");
    let der = params
        .signed_by(&key, &pki.root.issuer())
        .expect("leaf")
        .der()
        .clone();
    let leaf = mtls_pki::Leaf { der, key };
    let mut sender = h1(&running, Some(identity(&leaf, &[])))
        .await
        .expect("connects");
    for _ in 0..3 {
        let (status, body) = get1(&mut sender, "/v1/who", None).await.expect("answered");
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(body.contains("certificate_san"), "{body}");
    }
    running.shutdown.cancel();
}

#[tokio::test]
async fn a_denied_certificate_refuses_the_next_request_and_closes_the_connection() {
    let pki = pki();
    let running = start(pki.trust.clone(), HandshakeLimits::DEFAULT).await;
    let leaf = mtls_pki::svid(&pki.root, ID);
    let mut sender = h2(&running, Some(identity(&leaf, &[])))
        .await
        .expect("connects");
    assert_eq!(
        get2(&mut sender, "/v1/who").await.expect("answered").0,
        StatusCode::OK
    );
    let x5t = {
        use base64::Engine as _;
        use sha2::Digest as _;
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sha2::Sha256::digest(&leaf.der))
    };
    pki.trust.deny("idp-a", &x5t);
    let (status, body) = get2(&mut sender, "/v1/who").await.expect("answered");
    assert_eq!(
        (status, body.as_str()),
        (StatusCode::UNAUTHORIZED, "certificate_denied")
    );
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        get2(&mut sender, "/v1/who").await.is_err(),
        "the connection stayed open"
    );
    running.shutdown.cancel();
}

#[tokio::test]
async fn a_certificate_presented_through_an_intermediate_is_verified_along_its_path() {
    let pki = pki();
    let running = start(pki.trust.clone(), HandshakeLimits::DEFAULT).await;
    let intermediate = pki.root.intermediate("example.org intermediate", P256);
    let leaf = mtls_pki::svid(&intermediate, ID);
    let mut sender = h1(&running, Some(identity(&leaf, &[&intermediate])))
        .await
        .expect("connects");
    let (status, body) = get1(&mut sender, "/v1/who", None).await.expect("answered");
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains(TD), "{body}");
    running.shutdown.cancel();
}

#[tokio::test]
async fn an_authority_with_a_uri_name_constraint_is_refused_by_webpki() {
    // webpki cannot evaluate URI name constraints and refuses them (fail
    // closed): a SPIFFE CA constrained to its trust domain by URI cannot be
    // used; the refusal is certificate_chain_untrusted.
    let pki = pki();
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("params");
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
    // nameConstraints, critical: permittedSubtrees [ uniformResourceIdentifier "example.org" ]
    let uri = b"example.org";
    let mut general_subtree = vec![0x86, uri.len() as u8];
    general_subtree.extend_from_slice(uri);
    let mut subtree = vec![0x30, general_subtree.len() as u8];
    subtree.extend(general_subtree);
    let mut permitted = vec![0xa0, subtree.len() as u8];
    permitted.extend(subtree);
    let mut value = vec![0x30, permitted.len() as u8];
    value.extend(permitted);
    let mut extension = rcgen::CustomExtension::from_oid_content(&[2, 5, 29, 30], value);
    extension.set_criticality(true);
    params.custom_extensions = vec![extension];
    params.not_before = time::OffsetDateTime::now_utc() - time::Duration::hours(1);
    params.not_after = time::OffsetDateTime::now_utc() + time::Duration::days(1);
    let key = rcgen::KeyPair::generate().expect("key");
    let der = params.self_signed(&key).expect("ca").der().clone();
    let constrained = Ca { params, key, der };
    pki.trust.rotate("idp-a", vec![constrained.authority()]);
    let leaf = mtls_pki::svid(&constrained, ID);
    let refusal = brutor_gateway_core::mtls::PresentedCertificate::new(
        brutor_gateway_core::mtls::CertificateSource::Envoy,
        brutor_gateway_core::mtls::PeerChain::new(vec![leaf.der.clone()]).expect("leaf"),
        &HandshakeLimits::DEFAULT,
    )
    .and_then(|presented| {
        futures::executor::block_on(brutor_gateway_core::mtls::svid::verify_for_tenant(
            &*pki.trust,
            "tenant-a",
            &presented,
            super::common::db_now(),
        ))
    });
    assert_eq!(
        refusal.err(),
        Some(brutor_gateway_core::mtls::CertRefusal::ChainUntrusted)
    );
}
