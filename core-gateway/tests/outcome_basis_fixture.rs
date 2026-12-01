// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The shared outcome basis fixture (`tests/fixtures/outcome_basis_cases.json`,
//! a byte copy of the normative one), end to end through the gateway's own
//! code: the reply's carriers → `outcome_basis::parse` (with the card's
//! outcome-signing keys) → the catalogue → `run_outcome::judge` →
//! `outcome_basis::judge` → `outcome_basis::seal` under the fixture's
//! published key → the sealed object, the clear object and the caller text,
//! compared as JSON. Every sealed object reads back and re-judges to itself;
//! every `record_id_cases` / `raw_hmac_cases` entry is `record_id`'s; every
//! catalogue case declares exactly what it should.

use brutor_gateway_core::services::outcome_basis::{self, ReportedBasis};
use brutor_gateway_core::services::record_id::{
    self, FixedRecordIdKeys, KeyUnavailable, MatchResult, RecordIdKey, SealedRecordId,
};
use brutor_gateway_core::services::run_outcome::{self, Catalogue, conformance};
use serde_json::{Value, json};

const FIXTURE: &str = include_str!("fixtures/outcome_basis_cases.json");

fn fixture() -> Value {
    let v: Value = serde_json::from_str(FIXTURE).expect("the fixture is JSON");
    assert_eq!(v["schema"], "brutor/outcome-basis-cases/1");
    v
}

fn key_of(kid: &str, hex_key: &str) -> RecordIdKey {
    let bytes: [u8; 32] = hex::decode(hex_key).unwrap().try_into().unwrap();
    RecordIdKey::new(kid, bytes).unwrap()
}

fn fixture_key(f: &Value) -> RecordIdKey {
    let k = &f["record_id_key"];
    assert_eq!(k["test_only"], true);
    key_of(k["kid"].as_str().unwrap(), k["key_hex"].as_str().unwrap())
}

fn lines(v: &Value) -> Vec<Vec<u8>> {
    v.as_array()
        .map(|a| {
            a.iter()
                .map(|l| l.as_str().unwrap().as_bytes().to_vec())
                .collect()
        })
        .unwrap_or_default()
}

fn reported(case: &Value) -> ReportedBasis {
    match case["id_carrier"].as_str() {
        Some("header") => ReportedBasis::Header {
            basis: lines(&case["header_values"]),
            signature: lines(&case["signature_header_values"]),
        },
        Some("metadata") => ReportedBasis::Metadata {
            basis: case.get("metadata_value").cloned(),
            signature: case.get("signature_metadata_value").cloned(),
        },
        other => panic!("{}: carrier {other:?}", case["name"]),
    }
}

struct Got {
    outcome_conformance: &'static str,
    basis_conformance: Option<&'static str>,
    stored: Option<Value>,
    clear: Option<Value>,
    caller: Option<String>,
}

fn run_case(f: &Value, case: &Value) -> Got {
    let name = case["name"].as_str().unwrap();
    let catalogue = case["catalogue"]
        .as_str()
        .map(|c| Catalogue::from_section(Some(&f["catalogues"][c])).expect(name));
    let outcome_id = case["outcome_id"].as_str();
    let judged = run_outcome::judge(outcome_id, catalogue.as_ref());
    let Some(outcome_id) = outcome_id else {
        return Got {
            outcome_conformance: judged.conformance,
            basis_conformance: None,
            stored: None,
            clear: None,
            caller: None,
        };
    };
    let received_at = outcome_basis::parse_timestamp(
        case.get("received_at")
            .unwrap_or(&f["received_at"])
            .as_str()
            .unwrap(),
    )
    .unwrap();
    let jwks = match case.get("card_jwks") {
        Some(Value::Null) => None,
        Some(j) => Some(j.clone()),
        None => Some(f["outcome_signing_jwks"].clone()),
    };
    let parsed = outcome_basis::parse(&reported(case), outcome_id, jwks.as_ref(), received_at);
    let j = if judged.conformance == conformance::DECLARED {
        outcome_basis::judge(
            parsed,
            catalogue
                .as_ref()
                .unwrap()
                .basis_for(judged.outcome_id.as_deref().unwrap()),
        )
    } else {
        outcome_basis::unjudged(parsed)
    };
    let key = fixture_key(f);
    let unavailable = KeyUnavailable::Unavailable("the fixture says so".into());
    let sealed = if case.get("key").and_then(Value::as_str) == Some("unavailable") {
        outcome_basis::seal(&j, Err(&unavailable), "default")
    } else {
        outcome_basis::seal(&j, Ok(&key), "default")
    };
    Got {
        outcome_conformance: judged.conformance,
        basis_conformance: sealed.conformance,
        stored: sealed.stored,
        clear: sealed.clear,
        caller: sealed.caller_text,
    }
}

#[test]
fn every_case_is_what_the_fixture_expects() {
    let f = fixture();
    let cases = f["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 91);
    let mut failures = Vec::new();
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let e = &case["expect"];
        let got = run_case(&f, case);
        let checks = [
            (
                "outcome_conformance",
                json!(got.outcome_conformance),
                e["outcome_conformance"].clone(),
            ),
            (
                "basis_conformance",
                json!(got.basis_conformance),
                e["basis_conformance"].clone(),
            ),
            (
                "outcome_basis",
                json!(got.stored),
                e["outcome_basis"].clone(),
            ),
            (
                "outcome_basis_clear",
                json!(got.clear),
                e["outcome_basis_clear"].clone(),
            ),
            ("caller_basis", json!(got.caller), e["caller_basis"].clone()),
        ];
        for (what, g, want) in checks {
            if g != want {
                failures.push(format!("{name}.{what}: got {g}, want {want}"));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn every_sealed_object_reads_back_and_re_judges_to_itself() {
    let f = fixture();
    for case in f["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let e = &case["expect"];
        let Some(stored) = e["outcome_basis"]
            .as_object()
            .map(|o| Value::Object(o.clone()))
        else {
            continue;
        };
        let parsed = outcome_basis::from_stored(&stored);
        assert_ne!(
            parsed.problem(),
            Some(outcome_basis::problem::UNREADABLE),
            "{name}"
        );
        let j = if e["outcome_conformance"] == conformance::DECLARED {
            let catalogue = Catalogue::from_section(Some(
                &f["catalogues"][case["catalogue"].as_str().unwrap()],
            ))
            .unwrap();
            outcome_basis::judge(
                parsed,
                catalogue.basis_for(case["outcome_id"].as_str().unwrap()),
            )
        } else {
            outcome_basis::unjudged(parsed)
        };
        let again = outcome_basis::resealed(&j);
        assert_eq!(again.stored.as_ref(), Some(&stored), "{name}");
        assert_eq!(json!(again.conformance), e["basis_conformance"], "{name}");
        assert!(
            again.clear.is_none() && again.caller_text.is_none(),
            "{name}"
        );
    }
}

#[test]
fn no_sealed_object_holds_a_clear_record_id_or_the_raw_text() {
    let f = fixture();
    for case in f["cases"].as_array().unwrap() {
        let e = &case["expect"];
        let (Some(sealed), Some(clear)) = (
            e["outcome_basis"].as_object(),
            e["outcome_basis_clear"].as_object(),
        ) else {
            continue;
        };
        let text = Value::Object(sealed.clone()).to_string();
        if let Some(raw) = clear.get("raw").and_then(Value::as_str) {
            assert!(!text.contains(raw), "{}", case["name"]);
        }
        for r in clear
            .get("records")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let id = r["id"].as_str().unwrap();
            assert!(!text.contains(&format!("\"{id}\"")), "{}", case["name"]);
        }
    }
}

#[test]
fn every_record_id_case_is_the_gateways_hash_and_matches_only_itself() {
    let f = fixture();
    let fixture_hex = f["record_id_key"]["key_hex"].as_str().unwrap().to_owned();
    let cases = f["record_id_cases"].as_array().unwrap();
    assert_eq!(cases.len(), 7);
    let keys: Vec<RecordIdKey> = cases
        .iter()
        .map(|c| {
            key_of(
                c["kid"].as_str().unwrap(),
                c.get("key_hex")
                    .and_then(Value::as_str)
                    .unwrap_or(&fixture_hex),
            )
        })
        .collect();
    let mut by_kid: Vec<RecordIdKey> = Vec::new();
    for k in keys {
        if !by_kid.iter().any(|x| x.kid() == k.kid()) {
            by_kid.push(k);
        }
    }
    let store = FixedRecordIdKeys::new(by_kid.clone(), by_kid[0].kid());
    let byname = |n: &str| cases.iter().find(|c| c["name"] == n).unwrap();
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let k = by_kid
            .iter()
            .find(|k| k.kid() == c["kid"].as_str().unwrap())
            .unwrap();
        let (tenant, kind, id) = (
            c["tenant_id"].as_str().unwrap(),
            c["kind"].as_str().unwrap(),
            c["id"].as_str().unwrap(),
        );
        let got = record_id::seal_record(k, tenant, kind, id);
        assert_eq!(got.as_str(), c["id_hmac"].as_str().unwrap(), "{name}");
        assert_eq!(record_id::key_kid(got.as_str()), Some(k.kid()), "{name}");
        assert_eq!(
            record_id::matches(&store, tenant, kind, id, &got),
            MatchResult::Match,
            "{name}"
        );
        for other in c
            .get("differs_from")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let o = byname(other.as_str().unwrap());
            assert_ne!(o["id_hmac"], c["id_hmac"], "{name}");
            let sealed = SealedRecordId::parse(o["id_hmac"].as_str().unwrap()).unwrap();
            // Another tenant, kind or id never matches; the same record under
            // another key version still does (a rotation keeps it matching).
            let same_record = (
                o["tenant_id"].as_str(),
                o["kind"].as_str(),
                o["id"].as_str(),
            ) == (Some(tenant), Some(kind), Some(id));
            let want = if same_record {
                MatchResult::Match
            } else {
                MatchResult::NoMatch
            };
            assert_eq!(
                record_id::matches(&store, tenant, kind, id, &sealed),
                want,
                "{name} vs {other}"
            );
        }
    }
}

#[test]
fn every_raw_hmac_case_is_the_gateways_digest() {
    let f = fixture();
    let key = fixture_key(&f);
    let cases = f["raw_hmac_cases"].as_array().unwrap();
    assert_eq!(cases.len(), 3);
    for c in cases {
        assert_eq!(c["kid"], key.kid());
        let got = record_id::seal_raw(
            &key,
            c["tenant_id"].as_str().unwrap(),
            c["raw"].as_str().unwrap(),
        );
        assert_eq!(got, c["raw_hmac"].as_str().unwrap(), "{}", c["name"]);
    }
}

#[test]
fn every_catalogue_case_declares_exactly_what_it_should() {
    let f = fixture();
    for c in f["catalogue_cases"].as_array().unwrap() {
        let name = c["name"].as_str().unwrap();
        if !c["planes"].as_array().unwrap().contains(&json!("core")) {
            continue;
        }
        let catalogue = Catalogue::from_section(Some(&c["catalogue"])).unwrap();
        let judged = run_outcome::judge(Some("screening_completed.clear"), Some(&catalogue));
        if c["valid"] == false {
            assert_eq!(
                judged.conformance,
                conformance::UNDECLARED,
                "{name}: an unreadable basis declares nothing"
            );
            continue;
        }
        assert_eq!(judged.conformance, conformance::DECLARED, "{name}");
        let spec = catalogue.basis_for("screening_completed.clear");
        let want = &c["normalised"];
        match spec {
            None => assert!(want.is_null(), "{name}"),
            Some(s) => {
                let mut got =
                    json!({"require": s.require, "max_validity_seconds": s.max_validity_seconds});
                if s.require_signature {
                    got["require_signature"] = json!(true);
                }
                assert_eq!(&got, want, "{name}");
            }
        }
    }
    // Every catalogue of the file declares its outcome and its basis as written.
    for (name, cat) in f["catalogues"].as_object().unwrap() {
        let c = Catalogue::from_section(Some(cat)).unwrap();
        assert_eq!(
            run_outcome::judge(Some("screening_completed.hit"), Some(&c)).conformance,
            conformance::DECLARED,
            "{name}"
        );
        assert_eq!(
            c.basis_for("screening_completed.hit").is_some(),
            cat[0].get("basis").is_some(),
            "{name}"
        );
    }
}

#[test]
fn the_limits_are_the_gateways_constants() {
    let f = fixture();
    assert_eq!(
        f["limits"],
        json!({
            "max_basis_bytes": run_outcome::MAX_BASIS_BYTES,
            "max_records": run_outcome::MAX_BASIS_RECORDS,
            "max_record_kind": run_outcome::MAX_RECORD_KIND,
            "max_record_id": run_outcome::MAX_RECORD_ID,
            "max_record_version": run_outcome::MAX_RECORD_VERSION,
            "max_ruleset_name": run_outcome::MAX_RULESET_NAME,
            "max_ruleset_version": run_outcome::MAX_RULESET_VERSION,
            "as_of_future_skew_seconds": run_outcome::AS_OF_FUTURE_SKEW_SECONDS,
            "max_validity_seconds": run_outcome::MAX_VALIDITY_SECONDS,
            "max_basis_signature_bytes": run_outcome::MAX_BASIS_SIGNATURE_BYTES,
            "max_outcome_signing_keys": run_outcome::MAX_OUTCOME_SIGNING_KEYS,
        })
    );
}

/// The documents the chain vectors seal are this fixture's outputs.
#[test]
fn the_chain_vector_documents_are_fixture_outputs() {
    let f = fixture();
    let byname = |n: &str| {
        f["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == n)
            .unwrap()
            .clone()
    };
    for (case, jcs) in [
        (
            "ok_header",
            r#"{"as_of":"2026-11-18T10:02:11.000000Z","basis_signature":{"verdict":"absent"},"carrier":"header","expires_effective":"2026-11-18T10:17:11.000000Z","raw_hmac":"rraw1:kr-000000000001:582a71ab5cc9a80144b9735dffe7660dba7ab413f4af53749bb5485b8a9fb91e","received_at":"2026-11-18T10:02:12.000000Z","records":[{"id_hmac":"rid1:kr-000000000001:d9f22b621a734e223eaaccbd19c2a4530084e13991cfba78587f0a0eb38d260f","kind":"application","version":"14"}],"ruleset":"fc-rules@2026.11.3"}"#,
        ),
        (
            "newline_and_letter_in_metadata",
            r#"{"basis_signature":{"verdict":"absent"},"carrier":"metadata","problem":"not_ascii","raw_hmac":"rraw1:kr-000000000001:c71510452b1a50ece7519017902f349e9c269e9463e63b1cbcebfc6c2fd191df","received_at":"2026-11-18T10:02:12.000000Z"}"#,
        ),
    ] {
        let doc = &byname(case)["expect"]["outcome_basis"];
        let text = String::from_utf8(
            brutor_gateway_core::services::a2a_v1::jcs::canonicalize_value(doc).unwrap(),
        )
        .unwrap();
        assert_eq!(text, jcs, "{case}");
    }
}
