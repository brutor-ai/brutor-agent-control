// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Every `bundle_lifecycle_cases` row of the shared X.509-SVID fixture
//! through the core's trust bundle lifecycle (`mtls::bundles::IdpBundles`),
//! under a controlled clock: the events in time order, each event at its own
//! instant, then the state at `probe_at`; the verdict it gives a
//! certificate, `stale_after`, `first_failure_at`, the grace in force and
//! the Assurance Inbox items the signals raise (an in-memory inbox with the
//! core's open-item dedup: a raise of an open item bumps it and clears its
//! recovery, a recovery is merged only into an open item). A case the
//! fixture marks invalid is rejected by this reader's validator; a grace
//! change the control plane refuses never reaches the core.
//!
//! The cases are one source with quorum 1 (no `degraded`); the multi-source
//! rules are the integration tests' (`trust_bundle_sources.rs`).

use std::collections::BTreeMap;

use brutor_gateway_core::mtls::bundle_fetch::{self, BundleDocument, FetchError};
use brutor_gateway_core::mtls::bundles::{
    BundleState, IdpBundles, IdpConfig, Signal, SignalKind, SourceConfig, SourceKind, VerifiedWith,
};
use brutor_time::UtcDateTime;
use serde_json::{Value, json};

const FIXTURE: &str = include_str!("fixtures/x509_svid_cases.json");
const IDP: &str = "idp-fixture";
const SOURCE: &str = "tbsrc-fixture";

fn fixture() -> Value {
    serde_json::from_str(FIXTURE).expect("the fixture is JSON")
}

fn at(raw: &Value) -> UtcDateTime {
    UtcDateTime::parse_rfc3339(raw.as_str().expect("an RFC 3339 time")).expect("an RFC 3339 time")
}

/// The fixture certificate `name`: its PEM, and its DER as base64.
fn certificate(fixture: &Value, name: &str) -> (String, String) {
    let pem = fixture["certificates"][name]["pem"]
        .as_str()
        .unwrap_or_else(|| panic!("certificate {name}"))
        .to_string();
    let b64: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    (pem, b64)
}

/// A bundle of `root_a` with the case's refresh hint, as fetched or as a PEM
/// source.
fn document(fixture: &Value, source: &str, hint: Option<i64>, now: UtcDateTime) -> BundleDocument {
    let (pem, b64) = certificate(fixture, "root_a");
    if source == "pem" {
        return BundleDocument::from_pem(&pem, now).expect("root_a as PEM");
    }
    let mut doc =
        json!({"keys": [{"use": "x509-svid", "kty": "EC", "crv": "P-256", "x5c": [b64]}]});
    if let Some(hint) = hint {
        doc["spiffe_refresh_hint"] = json!(hint);
    }
    bundle_fetch::parse_document(doc.to_string().as_bytes(), now).expect("a valid bundle")
}

/// The reader's case validator: what the core can never see.
fn invalid(case: &Value) -> Option<&'static str> {
    let pem = case["source"] == "pem";
    case["events"]
        .as_array()
        .expect("events")
        .iter()
        .any(|e| pem && e["kind"] == "fetch_failed")
        .then_some("fetch_failed on a pem source: PEM sources are not fetched")
}

/// One item of the in-memory inbox.
#[derive(Debug, Clone)]
struct Item {
    severity: &'static str,
    occurrences: u64,
    first_raised_at: UtcDateTime,
    recovered_at: Option<UtcDateTime>,
}

/// The core's open-item dedup, as `assurance_inbox::raise_item` and the
/// recovery merge do it.
#[derive(Debug, Default)]
struct Inbox {
    items: BTreeMap<String, Item>,
}

impl Inbox {
    fn raise(&mut self, fingerprint: String, severity: &'static str, at: UtcDateTime) {
        let item = self.items.entry(fingerprint).or_insert(Item {
            severity,
            occurrences: 0,
            first_raised_at: at,
            recovered_at: None,
        });
        item.occurrences += 1;
        item.recovered_at = None;
    }

    fn apply(&mut self, signals: Vec<Signal>) {
        for signal in signals {
            let idp = "<idp_server_id>";
            match signal.kind {
                SignalKind::RefreshFailed => self.raise(
                    format!("identity:trust_bundle_refresh_failed:{idp}"),
                    "critical",
                    signal.at,
                ),
                SignalKind::Stale => self.raise(
                    format!("identity:trust_bundle_stale:{idp}"),
                    "critical",
                    signal.at,
                ),
                SignalKind::SourceStale => panic!("a one-source provider raised a source warning"),
                SignalKind::Recovered => {
                    let mut fingerprints = Vec::new();
                    if signal.recovers_refresh_failed {
                        fingerprints.push(format!("identity:trust_bundle_refresh_failed:{idp}"));
                    }
                    if signal.recovers_stale {
                        fingerprints.push(format!("identity:trust_bundle_stale:{idp}"));
                    }
                    for fingerprint in fingerprints {
                        if let Some(item) = self.items.get_mut(&fingerprint) {
                            item.recovered_at = Some(signal.at);
                        }
                    }
                }
            }
        }
    }

    fn as_json(&self) -> Vec<Value> {
        self.items
            .iter()
            .map(|(fingerprint, item)| {
                let mut v = json!({
                    "fingerprint": fingerprint,
                    "severity": item.severity,
                    "occurrences": item.occurrences,
                    "first_raised_at": item.first_raised_at.to_rfc3339_opts(brutor_time::SecondsFormat::Secs, true),
                });
                if let Some(recovered) = item.recovered_at {
                    v["recovered_at"] =
                        json!(recovered.to_rfc3339_opts(brutor_time::SecondsFormat::Secs, true));
                }
                v
            })
            .collect()
    }
}

fn normalised(items: &Value) -> Vec<Value> {
    let mut items: Vec<Value> = items.as_array().cloned().unwrap_or_default();
    for item in &mut items {
        for key in ["first_raised_at", "recovered_at"] {
            if let Some(t) = item.get(key).filter(|v| !v.is_null()) {
                item[key] = json!(at(t).to_rfc3339_opts(brutor_time::SecondsFormat::Secs, true));
            }
        }
    }
    items.sort_by_key(|i| i["fingerprint"].as_str().unwrap_or_default().to_string());
    items
}

fn verdict(state: BundleState) -> Value {
    match state {
        s if s.authenticates() => json!("served"),
        BundleState::Distrusted | BundleState::AwaitingFetch => json!(401),
        _ => json!(503),
    }
}

/// Run one case; the outcome as the fixture states it.
fn run(fixture: &Value, case: &Value) {
    let name = case["name"].as_str().expect("name");
    let source = case["source"].as_str().expect("source");
    let hint = case["refresh_hint_s"].as_i64();
    let mut grace = case["grace_s"].as_i64().expect("grace_s");
    let kind = if source == "pem" {
        SourceKind::Pem
    } else {
        SourceKind::HttpsWeb
    };
    let mut config = IdpConfig::new(IDP, "tenant-a", "example.org");
    config.grace_s = grace;
    let source_config = SourceConfig {
        id: SOURCE.to_string(),
        kind,
        label: "the fixture's source".into(),
        url: (kind == SourceKind::HttpsWeb).then(|| "https://bundle.example.org/".to_string()),
        endpoint_spiffe_id: None,
        bootstrap_pem: None,
        pem: (kind == SourceKind::Pem).then(String::new),
        updated_at: UtcDateTime::from_unix(0, 0).expect("epoch"),
    };
    let mut idp = IdpBundles::new(config.clone(), vec![source_config]);
    let mut inbox = Inbox::default();
    let mut refusals = Vec::new();
    for event in case["events"].as_array().expect("events") {
        let when = at(&event["at"]);
        let signals = match event["kind"].as_str().expect("kind") {
            "fetch_ok" => idp.loaded(
                SOURCE,
                document(fixture, source, hint, when),
                if kind == SourceKind::Pem {
                    VerifiedWith::Pem
                } else {
                    VerifiedWith::Webpki
                },
                when,
            ),
            "fetch_failed" => idp.failed(SOURCE, FetchError::FetchFailed, when),
            "distrust" => {
                config.distrusted_at = Some(when);
                config.distrusted_by = Some("admin".into());
                config.distrust_reason = Some("the fixture".into());
                idp.set_config(config.clone(), when)
            }
            "retrust" => {
                config.distrusted_at = None;
                config.distrusted_by = None;
                config.distrust_reason = None;
                config.retrusted_at = Some(when);
                idp.set_config(config.clone(), when)
            }
            "grace_changed" => {
                let asked = event["grace_s"].as_i64().expect("grace_s");
                if (0..=86_400).contains(&asked) {
                    grace = asked;
                    config.grace_s = asked;
                    idp.set_config(config.clone(), when)
                } else {
                    // Control's 422: the core never sees it.
                    refusals.push(json!({
                        "at": event["at"],
                        "status": 422,
                        "code": "trust_bundle_invalid",
                        "problem": "grace_out_of_range",
                    }));
                    idp.advance(when)
                }
            }
            other => panic!("{name}: unknown event {other}"),
        };
        inbox.apply(signals);
    }
    let probe = at(&case["probe_at"]);
    inbox.apply(idp.advance(probe));
    let expect = &case["expect"];
    let state = idp.state(probe);
    assert_eq!(json!(state.as_str()), expect["state"], "{name}: state");
    assert_eq!(verdict(state), expect["verdict"], "{name}: verdict");
    assert_eq!(json!(grace), expect["grace_s"], "{name}: grace");
    if let Some(stale_after) = expect.get("stale_after") {
        assert_eq!(
            idp.stale_after(SOURCE),
            Some(at(stale_after)),
            "{name}: stale_after"
        );
    }
    if let Some(first) = expect.get("first_failure_at") {
        assert_eq!(
            idp.first_failure_at(SOURCE),
            Some(at(first)),
            "{name}: first_failure_at"
        );
    }
    assert_eq!(
        inbox.as_json(),
        normalised(&expect["inbox"]),
        "{name}: inbox"
    );
    let expected_refusals = expect
        .get("control_refusals")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    assert_eq!(refusals, expected_refusals, "{name}: control refusals");
}

#[test]
fn every_bundle_lifecycle_case() {
    let fixture = fixture();
    let cases = fixture["bundle_lifecycle_cases"]
        .as_array()
        .expect("bundle_lifecycle_cases");
    assert_eq!(cases.len(), 29, "the recorded case count");
    let mut ran = 0;
    let mut rejected = 0;
    for case in cases {
        match (invalid(case), case["expect"]["invalid_case"].as_str()) {
            (Some(reason), Some(expected)) => {
                assert_eq!(reason, expected, "{}", case["name"]);
                rejected += 1;
            }
            (None, None) => {
                run(&fixture, case);
                ran += 1;
            }
            (found, expected) => panic!(
                "{}: validator {found:?}, fixture {expected:?}",
                case["name"]
            ),
        }
    }
    assert_eq!((ran, rejected), (28, 1));
}

/// The cases' single-source providers never show `degraded`, and the
/// recorded fixture is the one these tests read.
#[test]
fn the_cases_are_single_source_with_quorum_one() {
    let fixture = fixture();
    for case in fixture["bundle_lifecycle_cases"].as_array().expect("cases") {
        assert_ne!(case["expect"]["state"], "degraded", "{}", case["name"]);
        assert!(matches!(case["source"].as_str(), Some("url" | "pem")));
    }
}

/// Every `bundle_document_cases` row through the core's document reader at
/// the fixture's `now`. The case "only jwt-svid entries" expects
/// `bundle_no_authorities` from the certificate path's view: the document
/// carries no X.509 authority (and, read whole, its JWT authorities).
#[test]
fn every_bundle_document_case() {
    let fixture = fixture();
    let now = at(&fixture["now"]);
    let names: BTreeMap<String, String> = fixture["certificates"]
        .as_object()
        .expect("certificates")
        .iter()
        .map(|(name, c)| {
            (
                c["sha256"].as_str().expect("sha256").to_string(),
                name.clone(),
            )
        })
        .collect();
    let cases = fixture["bundle_document_cases"].as_array().expect("cases");
    assert_eq!(cases.len(), 37);
    for case in cases {
        let name = case["name"].as_str().expect("name");
        let mut body = match &case["document"] {
            Value::String(text) => text.clone().into_bytes(),
            other => serde_json::to_vec(other).expect("serialised"),
        };
        if let Some(size) = case.get("size_bytes").and_then(Value::as_u64) {
            body.resize(usize::try_from(size).expect("fits"), b' ');
        }
        let expect = &case["expect"];
        let read = bundle_fetch::parse_document(&body, now);
        match expect.get("error").and_then(Value::as_str) {
            Some("bundle_no_authorities") => match read {
                Err(error) => assert_eq!(error.code(), "bundle_no_authorities", "{name}"),
                Ok(document) => {
                    assert!(
                        document.authorities.is_empty(),
                        "{name}: no X.509 authority"
                    );
                    assert!(
                        !document.jwt_authorities.is_empty(),
                        "{name}: its JWT authorities"
                    );
                }
            },
            Some(code) => assert_eq!(read.map(|_| ()).map_err(|e| e.code()), Err(code), "{name}"),
            None => {
                let document = read.unwrap_or_else(|e| panic!("{name}: {e}"));
                let named = |list: &[brutor_gateway_core::mtls::Authority]| -> Vec<String> {
                    list.iter()
                        .map(|a| names[&a.sha256_hex()].clone())
                        .collect()
                };
                assert_eq!(
                    json!(named(&document.authorities)),
                    expect["authorities"],
                    "{name}"
                );
                assert_eq!(
                    json!(named(&document.dropped_expired)),
                    expect["dropped_expired"],
                    "{name}"
                );
                assert_eq!(
                    json!(document.refresh_hint_s),
                    expect["refresh_hint_s"],
                    "{name}"
                );
                assert_eq!(json!(document.sequence), expect["sequence"], "{name}");
            }
        }
    }
}

/// The document of the first case carries a JWT authority: read, with its
/// RFC 7638 thumbprint.
#[test]
fn a_bundle_documents_jwt_authorities_are_read() {
    let fixture = fixture();
    let now = at(&fixture["now"]);
    let case = &fixture["bundle_document_cases"][0];
    let body = serde_json::to_vec(&case["document"]).expect("serialised");
    let document = bundle_fetch::parse_document(&body, now).expect("valid");
    assert_eq!(document.jwt_authorities.len(), 1);
    let jwt = &document.jwt_authorities[0];
    assert_eq!((jwt.kid.as_str(), jwt.kty), ("jwt-1", "EC"));
    assert_eq!(jwt.thumbprint.len(), 43);
    assert!(jwt.accepts(jsonwebtoken::Algorithm::ES256));
    assert!(!jwt.accepts(jsonwebtoken::Algorithm::ES384));
    assert!(!jwt.accepts(jsonwebtoken::Algorithm::RS256));
}
