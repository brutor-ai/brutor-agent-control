// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The rules of the basis one by one. Every case of the shared fixture runs
//! end to end in `tests/outcome_basis_fixture.rs`; these pin the rules the
//! fixture cannot state on its own (precedence across stages, the
//! re-judgement, what never leaves memory, the signature's edges).

use super::*;
use crate::services::run_outcome::BasisSpec;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signer, SigningKey};

const OID: &str = "screening_completed.clear";
const REC: &str = "record=application:APP-20261118-0001@14";
const ASOF: &str = "as_of=2026-11-18T10:02:11Z";
const RSET: &str = "ruleset=fc-rules@2026.11.3";

fn at() -> UtcDateTime {
    parse_timestamp("2026-11-18T10:02:12Z").unwrap()
}

fn spec(require: &[&'static str], seconds: i64) -> BasisSpec {
    BasisSpec {
        require: require.to_vec(),
        max_validity_seconds: seconds,
        require_signature: false,
    }
}

fn s3() -> BasisSpec {
    spec(&["record", "as_of", "ruleset"], 900)
}

fn header(v: &str) -> ReportedBasis {
    ReportedBasis::Header {
        basis: vec![v.as_bytes().to_vec()],
        signature: vec![],
    }
}

fn signed_header(v: &str, token: &str) -> ReportedBasis {
    ReportedBasis::Header {
        basis: vec![v.as_bytes().to_vec()],
        signature: vec![token.as_bytes().to_vec()],
    }
}

fn key() -> RecordIdKey {
    let mut k = [0u8; 32];
    for (i, b) in k.iter_mut().enumerate() {
        *b = i as u8;
    }
    RecordIdKey::new("kr-000000000001", k).unwrap()
}

fn sealed(input: &ReportedBasis, s: Option<&BasisSpec>) -> SealedBasis {
    seal(
        &judge(parse(input, OID, None, at()), s),
        Ok(&key()),
        "default",
    )
}

fn stored(input: &ReportedBasis, s: Option<&BasisSpec>) -> Value {
    sealed(input, s).stored.unwrap()
}

// ---------------------------------------------------------------- the grammar

#[test]
fn timestamps_are_utc_rfc3339_only_and_truncated() {
    let t = parse_timestamp("2026-11-18T10:02:11.123456789Z").unwrap();
    assert_eq!(canonical(&t), "2026-11-18T10:02:11.123456Z");
    assert_eq!(
        canonical(&parse_timestamp("2026-11-18T10:02:11.9Z").unwrap()),
        "2026-11-18T10:02:11.900000Z"
    );
    for bad in [
        "2026-11-18T10:02:11+00:00",
        "2026-11-18T10:02:11z",
        "2026-11-18t10:02:11Z",
        "2026-11-18T10:02Z",
        "2026-02-30T10:02:11Z",
        "2026-11-18T23:59:60Z",
        "2026-11-18T24:00:00Z",
        "2026-11-18T10:02:11.1234567890Z",
        "2026-11-18T10:02:11.Z",
        "0000-11-18T10:02:11Z",
        "2026-11-18T10:02:11",
        "+2026-11-18T10:02:11Z",
        "２026-11-18T10:02:11Z",
    ] {
        assert!(parse_timestamp(bad).is_none(), "{bad}");
    }
    assert!(parse_timestamp("2028-02-29T00:00:00Z").is_some());
}

#[test]
fn the_problem_precedence_is_value_then_entries_then_clock_then_signature() {
    let p = |v: &str| parse(&header(v), OID, None, at()).problem();
    // Value level beats entries.
    assert_eq!(p(&format!("{REC}; foo=bar; é")), Some(problem::NOT_ASCII));
    // Entries left to right: the first broken entry wins.
    assert_eq!(
        p(&format!("{REC}; as_of=bad; foo=bar")),
        Some(problem::BAD_TIMESTAMP)
    );
    assert_eq!(
        p(&format!("{REC}; foo=bar; as_of=bad")),
        Some(problem::UNKNOWN_FIELD)
    );
    assert_eq!(
        p(&format!("{REC}; as_of; ruleset=x")),
        Some(problem::MALFORMED_ENTRY)
    );
    // Entries beat the clock.
    assert_eq!(
        p(&format!("{REC}; as_of=2026-11-18T11:00:00Z; ruleset=bad")),
        Some(problem::BAD_RULESET)
    );
    // The clock: the future first, then the order.
    assert_eq!(
        p("as_of=2026-11-18T11:00:00Z; expires=2026-11-18T10:00:00Z"),
        Some(problem::AS_OF_IN_FUTURE)
    );
    // A clock problem keeps the parsed members; an entry problem keeps none.
    let clock = stored(
        &header(&format!("{REC}; as_of=2026-11-18T10:03:13Z; {RSET}")),
        Some(&s3()),
    );
    assert!(clock.get("records").is_some() && clock.get("as_of").is_some());
    let entry = stored(&header(&format!("{REC}; as_of=bad")), Some(&s3()));
    assert!(entry.get("records").is_none() && entry.get("as_of").is_none());
    // The signature comes last: a broken basis keeps its own problem.
    let bad = signed_header(&format!("{REC}; as_of=bad"), "e30..AA");
    let p = parse(&bad, OID, None, at());
    assert_eq!(p.problem(), Some(problem::BAD_TIMESTAMP));
    assert_eq!(p.signature().unwrap().verdict, sig::INVALID);
}

#[test]
fn a_header_line_that_is_not_utf8_is_not_ascii_and_never_fails() {
    let input = ReportedBasis::Header {
        basis: vec![b"record=a:b@1; \xff\xfe".to_vec()],
        signature: vec![],
    };
    let p = parse(&input, OID, None, at());
    assert_eq!(p.problem(), Some(problem::NOT_ASCII));
}

#[test]
fn too_long_is_measured_on_the_trimmed_bytes_and_raw_is_cut() {
    let v = format!("{REC};{}", " ".repeat(2000));
    // Trailing blanks are trimmed: well within the limit.
    assert_eq!(parse(&header(&v), OID, None, at()).problem(), None);
    let long = format!("{REC};{}{ASOF}", " ".repeat(2000));
    let s = sealed(&header(&long), Some(&s3()));
    assert_eq!(s.stored.as_ref().unwrap()["problem"], problem::TOO_LONG);
    assert_eq!(
        s.clear.unwrap()["raw"].as_str().unwrap().chars().count(),
        MAX_BASIS_BYTES
    );
}

// ---------------------------------------------------------------- the judgement

#[test]
fn invalid_wins_over_missing_and_missing_lists_canonical_order() {
    let j = judge(
        parse(&header(&format!("{REC}; as_of=x")), OID, None, at()),
        Some(&s3()),
    );
    assert_eq!(j.conformance, Some(bc::INVALID));
    let j = judge(
        parse(&header(RSET), OID, None, at()),
        Some(&spec(&["record", "as_of", "ruleset", "expires"], 900)),
    );
    assert_eq!(j.conformance, Some(bc::MISSING));
    assert_eq!(j.missing, vec!["record", "as_of", "expires"]);
}

#[test]
fn the_cap_counts_from_receipt_when_as_of_is_absent() {
    let j = judge(
        parse(
            &header(&format!("{REC}; {RSET}; expires=2026-11-18T12:00:00Z")),
            OID,
            None,
            at(),
        ),
        Some(&spec(&["record", "ruleset"], 900)),
    );
    assert_eq!(j.conformance, Some(bc::CAPPED));
    assert_eq!(
        canonical(&j.expires_effective().unwrap()),
        "2026-11-18T10:17:12.000000Z"
    );
}

#[test]
fn an_outcome_without_a_basis_is_capped_at_a_run_lifetime() {
    let j = judge(
        parse(
            &header(&format!("{REC}; {ASOF}; expires=2026-11-20T00:00:00Z")),
            OID,
            None,
            at(),
        ),
        None,
    );
    assert_eq!(j.conformance, Some(bc::CAPPED));
    assert_eq!(
        canonical(&j.expires_effective().unwrap()),
        "2026-11-19T10:02:11.000000Z"
    );
    let none = judge(parse(&header("  "), OID, None, at()), None);
    assert_eq!(none.conformance, Some(bc::NONE));
}

#[test]
fn the_caller_text_is_built_from_the_parsed_form_never_the_raw_text() {
    let raw = format!("  {REC} ;{ASOF};;{RSET}; expires=2026-11-18T10:12:11.5Z ");
    let s = sealed(&header(&raw), Some(&s3()));
    assert_eq!(
        s.caller_text.as_deref(),
        Some(
            "record=application:APP-20261118-0001@14; as_of=2026-11-18T10:02:11.000000Z; \
             ruleset=fc-rules@2026.11.3; expires=2026-11-18T10:12:11.500000Z"
        )
    );
    // An invalid or a none basis hands the caller nothing.
    assert!(
        sealed(&header("as_of=bad"), Some(&s3()))
            .caller_text
            .is_none()
    );
    assert!(sealed(&header(""), None).caller_text.is_none());
}

// ---------------------------------------------------------------- sealing

#[test]
fn no_clear_record_id_or_raw_text_reaches_the_sealed_object() {
    let raw = format!("{REC}; record=case:emea:C0001@v14; {ASOF}; {RSET}");
    let s = sealed(&header(&raw), Some(&s3()));
    let text = s.stored.unwrap().to_string();
    assert!(
        !text.contains("APP-20261118-0001") && !text.contains("emea:C0001"),
        "{text}"
    );
    assert!(!text.contains(&raw));
    let clear = s.clear.unwrap();
    assert_eq!(clear["raw"], raw.as_str());
    assert_eq!(clear["records"][1]["id"], "emea:C0001");
}

#[test]
fn a_key_that_cannot_be_had_makes_the_basis_invalid_and_keeps_only_the_clock() {
    let input = signed_header(
        &format!("{REC}; {ASOF}; {RSET}"),
        &ed_token(&format!("{REC}; {ASOF}; {RSET}"), OID),
    );
    let j = judge(parse(&input, OID, Some(&ed_jwks()), at()), Some(&s3()));
    assert!(j.needs_key());
    let why = record_id::KeyUnavailable::Unavailable("test".into());
    let s = seal(&j, Err(&why), "default");
    assert_eq!(s.conformance, Some(bc::INVALID));
    let o = s.stored.unwrap();
    assert_eq!(
        o.as_object().unwrap().keys().collect::<Vec<_>>(),
        ["basis_signature", "carrier", "problem", "received_at"]
    );
    assert_eq!(o["problem"], problem::RECORD_KEY_UNAVAILABLE);
    assert_eq!(o["basis_signature"]["verdict"], sig::VERIFIED);
    assert!(s.caller_text.is_none());
    assert_eq!(s.clear.unwrap()["records"][0]["id"], "APP-20261118-0001");
    // Nothing received: no key needed.
    let none = judge(parse(&header(""), OID, None, at()), Some(&s3()));
    assert!(!none.needs_key());
}

#[test]
fn the_normal_form_prints_nothing_of_itself() {
    let p = parse(&header(&format!("{REC}; {ASOF}")), OID, None, at());
    let shown = format!("{p:?}");
    assert!(!shown.contains("APP-20261118-0001"), "{shown}");
    assert!(shown.contains("NormalForm(1 records, ..)"));
}

// ---------------------------------------------------------------- reading back

#[test]
fn a_stored_basis_round_trips_and_re_judges_without_a_key() {
    let v = stored(&header(&format!("{REC}; {ASOF}; {RSET}")), Some(&s3()));
    let again = resealed(&judge(from_stored(&v), Some(&s3())));
    assert_eq!(again.stored.as_ref(), Some(&v));
    assert_eq!(again.conformance, Some(bc::OK));
    assert!(again.clear.is_none() && again.caller_text.is_none());
    // A contract re-promoted with a shorter validity caps the segment; the
    // reported members are copied, only the derived ones move.
    let v = stored(
        &header(&format!(
            "{REC}; {ASOF}; {RSET}; expires=2026-11-18T10:12:11Z"
        )),
        Some(&s3()),
    );
    let shorter = resealed(&judge(
        from_stored(&v),
        Some(&spec(&["record", "as_of", "ruleset"], 300)),
    ));
    assert_eq!(shorter.conformance, Some(bc::CAPPED));
    let o = shorter.stored.unwrap();
    assert_eq!(o["expires_effective"], "2026-11-18T10:07:11.000000Z");
    assert_eq!(o["expires"], v["expires"]);
    assert_eq!(o["records"], v["records"]);
    assert_eq!(o["raw_hmac"], v["raw_hmac"]);
    // A contract that now requires the expiry: missing, re-listed.
    let v = stored(&header(&format!("{REC}; {ASOF}; {RSET}")), Some(&s3()));
    let more = resealed(&judge(
        from_stored(&v),
        Some(&spec(&["record", "as_of", "ruleset", "expires"], 900)),
    ));
    assert_eq!(more.conformance, Some(bc::MISSING));
    assert_eq!(more.stored.unwrap()["missing"], json!(["expires"]));
}

#[test]
fn a_required_signature_is_judged_again_from_the_stored_verdict() {
    let v = stored(&header(&format!("{REC}; {ASOF}; {RSET}")), Some(&s3()));
    assert_eq!(v["basis_signature"], json!({"verdict": "absent"}));
    let required = BasisSpec {
        require_signature: true,
        ..s3()
    };
    let j = resealed(&judge(from_stored(&v), Some(&required)));
    assert_eq!(j.conformance, Some(bc::INVALID));
    assert_eq!(
        j.stored.as_ref().unwrap()["problem"],
        problem::SIGNATURE_REQUIRED
    );
    // ... and released again when the contract no longer requires it.
    let back = resealed(&judge(from_stored(j.stored.as_ref().unwrap()), Some(&s3())));
    assert_eq!(back.conformance, Some(bc::OK));
    assert!(back.stored.unwrap().get("problem").is_none());
}

#[test]
fn anything_but_the_sealed_shape_reads_back_unreadable() {
    let good = stored(&header(&format!("{REC}; {ASOF}; {RSET}")), Some(&s3()));
    let with = |f: &dyn Fn(&mut Map<String, Value>)| {
        let mut o = good.as_object().unwrap().clone();
        f(&mut o);
        Value::Object(o)
    };
    let hex = "a".repeat(64);
    let bad: Vec<Value> = vec![
        with(&|o| {
            o.insert("raw".into(), json!("x"));
        }),
        with(&|o| {
            o["records"][0]["id"] = json!("APP-1");
        }),
        with(&|o| {
            o["records"][0]["id_hmac"] = json!(format!("rid1:k1:{hex}"));
        }),
        with(&|o| {
            o["records"][0]["id_hmac"] = json!(12);
        }),
        with(&|o| {
            o.insert(
                "raw_hmac".into(),
                json!(format!("rid1:kr-000000000001:{hex}")),
            );
        }),
        with(&|o| {
            o.insert("received_at".into(), json!("2026-11-18T10:02:12Z"));
        }),
        with(&|o| {
            o.insert("problem".into(), json!("mystery"));
        }),
        with(&|o| {
            o.insert("missing".into(), json!(["ruleset", "record"]));
        }),
        with(&|o| {
            o.insert("basis_signature".into(), json!({"verdict": "verified"}));
        }),
        with(&|o| {
            o.insert(
                "basis_signature".into(),
                json!({"verdict": "absent", "kid": "k"}),
            );
        }),
        with(&|o| {
            o.insert(
                "basis_signature".into(),
                json!({"verdict": "verified", "kid": "k", "jws": "x"}),
            );
        }),
        with(&|o| {
            o.insert("note".into(), json!("x"));
        }),
        json!(["carrier"]),
    ];
    for b in bad {
        let p = from_stored(&b);
        assert_eq!(p.problem(), Some(problem::UNREADABLE), "{b}");
        let j = judge(p, Some(&s3()));
        assert_eq!(j.conformance, Some(bc::INVALID), "{b}");
        let o = resealed(&j).stored.unwrap();
        assert!(!o.to_string().contains("APP-1"), "{o}");
    }
    // The carrier, clock and raw digest are kept when they read.
    let p = resealed(&judge(
        from_stored(&with(&|o| {
            o.insert("note".into(), json!("x"));
        })),
        None,
    ));
    let o = p.stored.unwrap();
    assert_eq!(o["carrier"], "header");
    assert_eq!(o["raw_hmac"], good["raw_hmac"]);
    assert_eq!(o["received_at"], good["received_at"]);
}

// ---------------------------------------------------------------- the signature

fn ed_seed() -> SigningKey {
    SigningKey::from_bytes(&[0x40; 32])
}

fn ed_jwks() -> Value {
    json!({"keys": [{"kty": "OKP", "crv": "Ed25519", "kid": "delegate-ed-1",
                     "x": URL_SAFE_NO_PAD.encode(ed_seed().verifying_key().as_bytes())}]})
}

fn token_with(header: &Value, payload: &str, signer: &SigningKey) -> String {
    let prot = URL_SAFE_NO_PAD.encode(serde_json::to_vec(header).unwrap());
    let input = format!("{prot}.{}", URL_SAFE_NO_PAD.encode(payload));
    let sig = signer.sign(input.as_bytes());
    format!("{prot}..{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()))
}

fn ed_token(payload: &str, oid: &str) -> String {
    token_with(
        &json!({"alg": "EdDSA", "kid": "delegate-ed-1", "typ": BASIS_SIGNATURE_TYP, "oid": oid}),
        payload,
        &ed_seed(),
    )
}

fn verdict(input: &ReportedBasis, jwks: Option<&Value>) -> Option<SignatureVerdict> {
    parse(input, OID, jwks, at()).signature().cloned()
}

#[test]
fn a_detached_signature_over_the_trimmed_value_verifies() {
    let v = format!("{REC}; {ASOF}; {RSET}");
    let got = verdict(
        &signed_header(&format!(" \t{v} "), &format!(" {} ", ed_token(&v, OID))),
        Some(&ed_jwks()),
    );
    assert_eq!(
        got,
        Some(SignatureVerdict {
            verdict: sig::VERIFIED,
            kid: Some("delegate-ed-1".into())
        })
    );
    // In metadata, the same.
    let meta = ReportedBasis::Metadata {
        basis: Some(json!(v)),
        signature: Some(json!(ed_token(&v, OID))),
    };
    assert_eq!(
        verdict(&meta, Some(&ed_jwks())).unwrap().verdict,
        sig::VERIFIED
    );
}

#[test]
fn every_way_a_signature_fails_is_invalid_and_names_only_a_registered_key() {
    let v = format!("{REC}; {ASOF}; {RSET}");
    let jwks = ed_jwks();
    let named = Some(SignatureVerdict::invalid(Some("delegate-ed-1")));
    let unnamed = Some(SignatureVerdict::invalid(None));
    let hdr = |extra: Value| {
        let mut h =
            json!({"alg": "EdDSA", "kid": "delegate-ed-1", "typ": BASIS_SIGNATURE_TYP, "oid": OID});
        for (k, x) in extra.as_object().unwrap() {
            if x.is_null() {
                h.as_object_mut().unwrap().remove(k);
            } else {
                h[k] = x.clone();
            }
        }
        h
    };
    let cases: Vec<(String, Option<SignatureVerdict>)> = vec![
        // The value was changed after signing.
        (ed_token(&format!("{v} "), OID), named.clone()),
        (ed_token("record=application:APP-2@14", OID), named.clone()),
        // Another key under the registered id.
        (
            token_with(&hdr(json!({})), &v, &SigningKey::from_bytes(&[0x41; 32])),
            named.clone(),
        ),
        // An unknown key id: not sealed.
        (
            token_with(&hdr(json!({"kid": "delegate-ed-9"})), &v, &ed_seed()),
            unnamed.clone(),
        ),
        (
            token_with(&hdr(json!({"alg": "none"})), &v, &ed_seed()),
            unnamed.clone(),
        ),
        (
            token_with(&hdr(json!({"alg": "HS256"})), &v, &ed_seed()),
            unnamed.clone(),
        ),
        (
            token_with(&hdr(json!({"alg": "ES256"})), &v, &ed_seed()),
            named.clone(),
        ),
        (
            token_with(&hdr(json!({"typ": "JWT"})), &v, &ed_seed()),
            unnamed.clone(),
        ),
        (
            token_with(&hdr(json!({"typ": null})), &v, &ed_seed()),
            unnamed.clone(),
        ),
        (
            token_with(
                &hdr(json!({"oid": "screening_completed.hit"})),
                &v,
                &ed_seed(),
            ),
            unnamed.clone(),
        ),
        (
            token_with(&hdr(json!({"crit": ["exp"]})), &v, &ed_seed()),
            unnamed.clone(),
        ),
        (
            token_with(&hdr(json!({"b64": false})), &v, &ed_seed()),
            unnamed.clone(),
        ),
        (
            token_with(&hdr(json!({"jwk": {"kty": "OKP"}})), &v, &ed_seed()),
            unnamed.clone(),
        ),
        // Not detached, not compact, padded, too long.
        (
            ed_token(&v, OID).replace("..", &format!(".{}.", URL_SAFE_NO_PAD.encode(&v))),
            unnamed.clone(),
        ),
        ("e30.AA".into(), unnamed.clone()),
        (format!("{}=", ed_token(&v, OID)), unnamed.clone()),
        (
            format!("{}..{}", "A".repeat(2000), "A".repeat(100)),
            unnamed.clone(),
        ),
    ];
    for (token, want) in cases {
        assert_eq!(
            verdict(&signed_header(&v, &token), Some(&jwks)),
            want,
            "{token}"
        );
    }
    // A duplicate protected member is refused.
    let prot = URL_SAFE_NO_PAD.encode(
        format!(r#"{{"alg":"EdDSA","kid":"delegate-ed-1","typ":"{BASIS_SIGNATURE_TYP}","oid":"{OID}","oid":"{OID}"}}"#),
    );
    let input = format!("{prot}.{}", URL_SAFE_NO_PAD.encode(&v));
    let token = format!(
        "{prot}..{}",
        URL_SAFE_NO_PAD.encode(ed_seed().sign(input.as_bytes()).to_bytes())
    );
    assert_eq!(verdict(&signed_header(&v, &token), Some(&jwks)), unnamed);
    // The card has no keys.
    assert_eq!(
        verdict(&signed_header(&v, &ed_token(&v, OID)), None),
        unnamed
    );
    // Two signature lines; a signature with no basis value.
    let two = ReportedBasis::Header {
        basis: vec![v.as_bytes().to_vec()],
        signature: vec![
            ed_token(&v, OID).into_bytes(),
            ed_token(&v, OID).into_bytes(),
        ],
    };
    assert_eq!(verdict(&two, Some(&jwks)), unnamed);
    let alone = ReportedBasis::Header {
        basis: vec![],
        signature: vec![ed_token(&v, OID).into_bytes()],
    };
    let p = parse(&alone, OID, Some(&jwks), at());
    assert_eq!(p.signature().cloned(), unnamed);
    assert_eq!(p.problem(), Some(problem::SIGNATURE_INVALID));
    // A non-string metadata signature.
    let meta = ReportedBasis::Metadata {
        basis: Some(json!(v)),
        signature: Some(json!({"alg": "EdDSA"})),
    };
    assert_eq!(verdict(&meta, Some(&jwks)), unnamed);
}

#[test]
fn an_absent_signature_is_fine_unless_the_catalogue_requires_one() {
    let v = format!("{REC}; {ASOF}; {RSET}");
    let required = BasisSpec {
        require_signature: true,
        ..s3()
    };
    assert_eq!(
        judge(parse(&header(&v), OID, None, at()), Some(&s3())).conformance,
        Some(bc::OK)
    );
    let j = judge(parse(&header(&v), OID, None, at()), Some(&required));
    assert_eq!(
        (j.conformance, j.problem()),
        (Some(bc::INVALID), Some(problem::SIGNATURE_REQUIRED))
    );
    let signed = signed_header(&v, &ed_token(&v, OID));
    let j = judge(parse(&signed, OID, Some(&ed_jwks()), at()), Some(&required));
    assert_eq!(j.conformance, Some(bc::OK));
    // Nothing reported at all: missing fields, as without the rule.
    let j = judge(parse(&header(""), OID, None, at()), Some(&required));
    assert_eq!(j.conformance, Some(bc::MISSING));
}

#[test]
fn an_undeclared_outcome_keeps_its_parse_stage_problems_and_verdict() {
    let v = format!("{REC}; {ASOF}; {RSET}");
    let j = unjudged(parse(
        &signed_header(&v, "e30..AA"),
        OID,
        Some(&ed_jwks()),
        at(),
    ));
    assert_eq!(j.conformance, None);
    let s = seal(&j, Ok(&key()), "default");
    assert_eq!(s.conformance, None);
    let o = s.stored.unwrap();
    assert_eq!(o["problem"], problem::SIGNATURE_INVALID);
    assert!(o.get("expires_effective").is_none() && o.get("missing").is_none());
    assert!(s.caller_text.is_none());
}
