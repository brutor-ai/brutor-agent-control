// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Every row of the shared forwarded-certificate fixture
//! (`tests/fixtures/forwarded_certificate_cases.json`, copied byte for byte
//! from the contract's fixtures; its SHA-256 is pinned here) through the
//! gateway's forwarded-certificate rule (`trusted_proxies::forwarded_certificate`):
//! which requests are read and which ignored, and why, and what the Envoy
//! `X-Forwarded-Client-Cert` parser makes of the header (the chain, leaf
//! first, or the refusal).
//!
//! How the rows are read under the gateway's rules:
//!
//! * `listener: "plain"` with `peer_trusted: true` stands for the proxy
//!   listener with its hop authenticated (a pinned TLS peer from an address
//!   in `BRUTOR_TRUSTED_PROXIES`) and the self-test passed; `peer_trusted:
//!   false` for that hop not authenticated (`peer_not_trusted`);
//!   `listener: "mtls"` is the mTLS listener.
//! * The `aws_alb` forwarded mode does not exist (an ALB cannot authenticate
//!   its hop to the gateway): the rows of that mode are skipped, counted and
//!   asserted below. Rows of the other modes that carry ALB headers run.
//! * `expect.then` (the X.509-SVID rules on the parsed chain) is the
//!   certificate verification's, judged by its own fixture reader.

use axum::http::{HeaderMap, HeaderName, HeaderValue};
use brutor_gateway_core::config::tls::ForwardedClientCert;
use brutor_gateway_core::mtls::Listener;
use brutor_gateway_core::services::trusted_proxies::{self, Forwarded, Hop, TrustedProxies};
use serde_json::Value;
use sha2::{Digest, Sha256};

const FIXTURE: &str = include_str!("fixtures/forwarded_certificate_cases.json");
const FIXTURE_SHA256: &str = "5407274fc2abd11113aae0cad5aee225b36efe362aad28af59068dff43d84c28";

/// The rows skipped, and why.
const SKIP_REASON: &str = "the aws_alb forwarded mode does not exist";
const SKIPPED_ENVOY_ROWS: usize = 1;
const SKIPPED_ALB_ROWS: usize = 16;

fn fixture() -> Value {
    serde_json::from_str(FIXTURE).unwrap()
}

#[test]
fn the_fixture_is_the_contracts_byte_for_byte() {
    assert_eq!(
        hex::encode(Sha256::digest(FIXTURE.as_bytes())),
        FIXTURE_SHA256
    );
    assert_eq!(fixture()["schema"], "brutor/forwarded-certificate-cases/1");
}

// --- a leaf's URI SANs, for the `URI` check (DER, test-local) -------------

/// One TLV: (tag, content, rest).
fn tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 0x80 {
        (first as usize, rest)
    } else {
        let n = (first & 0x7f) as usize;
        if n == 0 || n > 4 || rest.len() < n {
            return None;
        }
        let len = rest[..n].iter().fold(0usize, |a, b| (a << 8) | *b as usize);
        (len, &rest[n..])
    };
    if rest.len() < len {
        return None;
    }
    Some((tag, &rest[..len], &rest[len..]))
}

/// The URI SANs of a DER certificate, read by this test's own DER walk (an
/// independent reading the gateway's is checked against); `None` when it
/// does not parse.
fn uri_sans(der: &[u8]) -> Option<Vec<String>> {
    const SAN_OID: &[u8] = &[0x55, 0x1d, 0x11];
    let (0x30, cert, []) = tlv(der)? else {
        return None;
    };
    let (0x30, mut tbs, _) = tlv(cert)? else {
        return None;
    };
    let mut out = Vec::new();
    while !tbs.is_empty() {
        let (tag, content, rest) = tlv(tbs)?;
        tbs = rest;
        if tag != 0xa3 {
            continue;
        }
        let (0x30, mut exts, _) = tlv(content)? else {
            return None;
        };
        while !exts.is_empty() {
            let (_, ext, rest) = tlv(exts)?;
            exts = rest;
            let (0x06, oid, mut after) = tlv(ext)? else {
                return None;
            };
            if oid != SAN_OID {
                continue;
            }
            if let Some((0x01, _, rest)) = tlv(after) {
                after = rest;
            }
            let (0x04, octets, _) = tlv(after)? else {
                return None;
            };
            let (0x30, mut names, _) = tlv(octets)? else {
                return None;
            };
            while !names.is_empty() {
                let (tag, value, rest) = tlv(names)?;
                names = rest;
                if tag == 0x86 {
                    out.push(String::from_utf8(value.to_vec()).ok()?);
                }
            }
        }
    }
    Some(out)
}

// --- the rows -------------------------------------------------------------

fn headers_of(fields: &[Value]) -> HeaderMap {
    let mut h = HeaderMap::new();
    for f in fields {
        let name = HeaderName::from_bytes(f["name"].as_str().unwrap().as_bytes()).unwrap();
        h.append(
            name,
            HeaderValue::from_bytes(f["value"].as_str().unwrap().as_bytes()).unwrap(),
        );
    }
    h
}

/// The fixture's certificate names, by the SHA-256 of their DER.
fn names_by_digest(f: &Value) -> std::collections::HashMap<String, String> {
    f["certificates"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(name, c)| (c["sha256"].as_str().unwrap().to_string(), name.clone()))
        .collect()
}

fn run(rows: &[Value], names: &std::collections::HashMap<String, String>) -> (usize, usize) {
    let proxy_peer: std::net::IpAddr = "10.0.0.5".parse().unwrap();
    let trusted = TrustedProxies::parse("10.0.0.0/8").unwrap();
    let (mut ran, mut skipped) = (0, 0);
    for row in rows {
        let name = row["name"].as_str().unwrap();
        let mode = match row["mode"].as_str().unwrap() {
            "off" => ForwardedClientCert::Off,
            "envoy" => ForwardedClientCert::Envoy,
            "aws_alb" => {
                // The variable admits exactly these two modes (the start
                // refuses aws_alb: config::tls's own tests).
                assert_eq!(
                    brutor_gateway_core::env_vars::BRUTOR_FORWARDED_CLIENT_CERT.accepted,
                    "off or envoy",
                    "{SKIP_REASON}"
                );
                skipped += 1;
                continue;
            }
            other => panic!("{name}: mode {other}"),
        };
        ran += 1;
        let hop = match (
            row["listener"].as_str().unwrap(),
            row["peer_trusted"] == true,
        ) {
            ("mtls", _) => Hop {
                listener: Listener::Mtls,
                proxy_tcp_peer: Some(proxy_peer),
            },
            ("plain", true) => Hop {
                listener: Listener::Proxy,
                proxy_tcp_peer: Some(proxy_peer),
            },
            ("plain", false) => Hop {
                listener: Listener::Proxy,
                proxy_tcp_peer: Some("203.0.113.9".parse().unwrap()),
            },
            (other, _) => panic!("{name}: listener {other}"),
        };
        let headers = headers_of(row["header_fields"].as_array().unwrap());
        let outcome = trusted_proxies::forwarded_certificate(
            &headers,
            hop,
            &trusted,
            mode,
            true,
            &trusted_proxies::leaf_uri_sans,
        );
        let expect = &row["expect"];
        match outcome {
            Forwarded::Absent => assert!(expect["chain"].is_null(), "{name}: {expect}"),
            Forwarded::Ignored(why) => {
                assert_eq!(expect["ignored"], why.code(), "{name}");
            }
            Forwarded::Chain(chain) => {
                let got: Vec<String> = chain
                    .iter()
                    .map(|der| {
                        let digest = hex::encode(Sha256::digest(der));
                        names
                            .get(&digest)
                            .cloned()
                            .unwrap_or_else(|| format!("unnamed:{digest}"))
                    })
                    .collect();
                let want: Vec<String> = expect["chain"]
                    .as_array()
                    .unwrap_or_else(|| panic!("{name}: read, but expected {expect}"))
                    .iter()
                    .map(|v| v.as_str().unwrap().to_string())
                    .collect();
                assert_eq!(got, want, "{name}");
                assert!(expect.get("then").is_some(), "{name}");
            }
            Forwarded::Refused(why) => {
                assert_eq!(expect["status"], 401, "{name}: {expect}");
                assert_eq!(expect["code"], "invalid_client_certificate", "{name}");
                assert_eq!(expect["reason"], why.code(), "{name}");
            }
            Forwarded::Unproven => panic!("{name}: the self-test passed here"),
        }
    }
    (ran, skipped)
}

/// The gateway's URI SAN reader agrees with this test's own on every
/// certificate of the fixture.
#[test]
fn the_uri_san_reader_agrees_with_an_independent_one() {
    let f = fixture();
    let certificates = f["certificates"].as_object().unwrap();
    assert!(!certificates.is_empty());
    for (name, c) in certificates {
        let ders = trusted_proxies::pem_certificates(c["pem"].as_str().unwrap())
            .unwrap_or_else(|| panic!("{name}: pem"));
        assert_eq!(ders.len(), 1, "{name}");
        let der = &ders[0];
        assert_eq!(trusted_proxies::leaf_uri_sans(der), uri_sans(der), "{name}");
    }
    assert_eq!(trusted_proxies::leaf_uri_sans(b"not a certificate"), None);
}

#[test]
fn every_envoy_case_judges_as_written() {
    let f = fixture();
    let rows = f["envoy_cases"].as_array().unwrap();
    let (ran, skipped) = run(rows, &names_by_digest(&f));
    eprintln!("envoy_cases: {ran} ran, {skipped} skipped ({SKIP_REASON})");
    assert_eq!(skipped, SKIPPED_ENVOY_ROWS, "{SKIP_REASON}");
    assert_eq!(ran + skipped, rows.len());
}

#[test]
fn every_alb_case_of_an_existing_mode_judges_as_written() {
    let f = fixture();
    let rows = f["alb_cases"].as_array().unwrap();
    let (ran, skipped) = run(rows, &names_by_digest(&f));
    eprintln!("alb_cases: {ran} ran, {skipped} skipped ({SKIP_REASON})");
    assert_eq!(skipped, SKIPPED_ALB_ROWS, "{SKIP_REASON}");
    assert_eq!(ran + skipped, rows.len());
}

/// The ignored reasons, in the fixture's order, are the rule's.
#[test]
fn the_ignored_reasons_are_the_rules() {
    use trusted_proxies::ForwardedIgnored::*;
    let codes: Vec<&str> = [
        ModeOff,
        MtlsListener,
        PeerNotTrusted,
        HeaderFamilyNotEnabled,
    ]
    .iter()
    .map(|r| r.code())
    .collect();
    let f = fixture();
    let want: Vec<&str> = f["ignored_reasons"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(codes, want);
    assert_eq!(
        f["limits"]["header_value_bytes"].as_u64(),
        Some(trusted_proxies::MAX_FORWARDED_VALUE_BYTES as u64)
    );
}

/// Until the self-test passes, a forwarded certificate on an authenticated
/// hop is never read as absent: it is unproven (503).
#[test]
fn an_unproven_hop_never_reads_as_no_certificate() {
    let f = fixture();
    let row = &f["envoy_cases"][0];
    let headers = headers_of(row["header_fields"].as_array().unwrap());
    let outcome = trusted_proxies::forwarded_certificate(
        &headers,
        Hop {
            listener: Listener::Proxy,
            proxy_tcp_peer: Some("10.0.0.5".parse().unwrap()),
        },
        &TrustedProxies::parse("10.0.0.0/8").unwrap(),
        ForwardedClientCert::Envoy,
        false,
        &trusted_proxies::leaf_uri_sans,
    );
    assert_eq!(outcome, Forwarded::Unproven);
}

/// The self-test's canary, through the real parser, can never authenticate.
#[test]
fn the_canary_is_malformed_as_a_certificate() {
    let (_, value) = trusted_proxies::canary_header(&[9u8; 32]);
    assert_eq!(
        trusted_proxies::parse_xfcc(&[value.as_bytes()], &trusted_proxies::leaf_uri_sans),
        Err(trusted_proxies::ForwardedRefusal::Malformed)
    );
}

mod prop {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(1024))]
        /// The XFCC splitter and parser never panic on any value up to 64 KiB.
        #[test]
        fn the_xfcc_parser_takes_any_input(s in "[ -~]{0,4000}") {
            let _ = trusted_proxies::parse_xfcc(&[s.as_bytes()], &trusted_proxies::leaf_uri_sans);
        }

        /// The strict percent decoder never panics, and decodes what it
        /// encodes.
        #[test]
        fn the_percent_decoder_takes_any_input(s in "\\PC{0,300}") {
            let _ = trusted_proxies::percent_decode_strict(&s);
            let encoded: String = s.bytes().map(|b| format!("%{b:02x}")).collect();
            if s.is_ascii() {
                prop_assert_eq!(trusted_proxies::percent_decode_strict(&encoded), Some(s.clone()));
            }
        }

        #[test]
        fn the_pem_reader_takes_any_input(s in "\\PC{0,500}") {
            let _ = trusted_proxies::pem_certificates(&s);
        }
    }
}
