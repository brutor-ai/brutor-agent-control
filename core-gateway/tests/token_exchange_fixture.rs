// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The token exchange's shared cases, `tests/fixtures/token_exchange_cases.json`:
//! the form, the signed AWS STS requests, the ARN normalisation and the
//! issued token's claims. The agent authentication SDK reads the same file
//! (its AWS signer must produce exactly the requests marked
//! `sdk_produces`), so one file holds both sides of the exchange.
//!
//! Here the file is held to its own rules; the exchange's tests run its
//! cases against the code.

use base64::Engine as _;
use serde_json::Value;

const FIXTURE: &str = include_str!("fixtures/token_exchange_cases.json");

fn fixture() -> Value {
    let fixture: Value = serde_json::from_str(FIXTURE).expect("the fixture is JSON");
    assert_eq!(
        fixture["schema"], "brutor/token-exchange-cases/1",
        "the fixture's schema"
    );
    fixture
}

fn section<'a>(fixture: &'a Value, name: &str) -> &'a Vec<Value> {
    let cases = fixture[name].as_array().expect("a list of cases");
    assert!(!cases.is_empty(), "{name} is empty");
    let mut names: Vec<&str> = cases.iter().filter_map(|c| c["name"].as_str()).collect();
    let total = names.len();
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), total, "{name}: names repeat");
    cases
}

/// `brutor_code` -> (status, OAuth error).
fn error_codes(fixture: &Value) -> std::collections::BTreeMap<String, (u64, String)> {
    let mut codes = std::collections::BTreeMap::new();
    for row in fixture["error_codes"].as_array().expect("error codes") {
        let code = row["brutor_code"].as_str().expect("a code").to_owned();
        let status = row["status"].as_u64().expect("a status");
        let error = row["error"].as_str().expect("an error").to_owned();
        assert!(
            codes.insert(code.clone(), (status, error)).is_none(),
            "{code} twice"
        );
    }
    codes
}

#[test]
fn every_refusal_names_a_listed_code_with_its_status_and_error() {
    let fixture = fixture();
    let codes = error_codes(&fixture);
    for (code, (status, error)) in &codes {
        let expected = match *status {
            400 => &[
                "invalid_request",
                "unsupported_grant_type",
                "invalid_target",
                "invalid_scope",
            ][..],
            403 => &["access_denied"][..],
            503 => &["temporarily_unavailable"][..],
            other => panic!("{code}: status {other}"),
        };
        assert!(
            expected.contains(&error.as_str()),
            "{code}: {status} {error}"
        );
    }
    for case in section(&fixture, "form_cases") {
        let name = case["name"].as_str().expect("a name");
        let expect = &case["expect"];
        if expect == "ok" {
            continue;
        }
        let code = expect["brutor_code"].as_str().expect("a code");
        let (status, error) = codes
            .get(code)
            .unwrap_or_else(|| panic!("{name}: {code} is not listed"));
        assert_eq!(expect["status"], *status, "{name}");
        assert_eq!(expect["error"], error.as_str(), "{name}");
    }
    for section_name in ["aws_request_cases", "arn_cases", "brutor_token_cases"] {
        for case in section(&fixture, section_name) {
            if let Some(code) = case["expect"]["brutor_code"].as_str() {
                assert!(
                    codes.contains_key(code),
                    "{section_name}: {code} is not listed"
                );
            }
        }
    }
}

#[test]
fn every_aws_subject_token_encodes_its_request() {
    let fixture = fixture();
    let mut signed_by_the_sdk = 0;
    for case in section(&fixture, "aws_request_cases") {
        let name = case["name"].as_str().expect("a name");
        let token = case["subject_token"].as_str().expect("a subject token");
        assert!(!token.contains('='), "{name}: padded");
        let Some(request) = case.get("request") else {
            assert!(
                base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(token)
                    .ok()
                    .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
                    .is_none(),
                "{name}: decodes"
            );
            continue;
        };
        let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(token)
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        let decoded: Value = serde_json::from_slice(&bytes).expect("JSON");
        assert_eq!(&decoded, request, "{name}");
        let expect = &case["expect"];
        if expect["ok"] == true {
            let url = expect["sts_url"].as_str().expect("an STS URL");
            assert!(
                url == "https://sts.amazonaws.com/"
                    || ((url.starts_with("https://sts.") || url.starts_with("https://sts-fips."))
                        && (url.ends_with(".amazonaws.com/")
                            || url.ends_with(".amazonaws.com.cn/"))),
                "{name}: {url}"
            );
        }
        if case["sdk_produces"] == true {
            signed_by_the_sdk += 1;
            let authorization = request["headers"]["Authorization"]
                .as_str()
                .expect("signed");
            assert!(
                authorization.starts_with("AWS4-HMAC-SHA256 ")
                    && authorization.contains("x-brutor-server-id"),
                "{name}"
            );
        }
    }
    assert!(signed_by_the_sdk >= 2, "the regional and global requests");
}

#[test]
fn every_issued_token_follows_the_lifetime_rule() {
    let fixture = fixture();
    for case in section(&fixture, "brutor_token_cases") {
        let name = case["name"].as_str().expect("a name");
        let now = case["now"].as_i64().expect("now");
        let mut lifetime = 900.min(
            case["policy_max_token_lifetime_s"]
                .as_i64()
                .expect("a policy"),
        );
        if let Some(parent_exp) = case["parent_exp"].as_i64() {
            lifetime = lifetime.min(parent_exp - now);
        }
        let expect = &case["expect"];
        if lifetime < 30 {
            assert_eq!(expect["brutor_code"], "subject_token_expiring", "{name}");
            continue;
        }
        if let Some(code) = expect["brutor_code"].as_str() {
            assert_eq!(code, "credential_ref_too_long", "{name}");
            continue;
        }
        let claims = &expect["claims"];
        assert_eq!(expect["header"]["typ"], "brutor-at+jwt", "{name}");
        assert_eq!(expect["header"]["alg"], "ES256", "{name}");
        let public = case["public_url"].as_str().expect("a public URL");
        assert_eq!(claims["iss"], public.trim_end_matches('/'), "{name}");
        assert_eq!(claims["aud"], claims["iss"], "{name}");
        assert_eq!(claims["iat"], now, "{name}");
        assert_eq!(claims["nbf"], now, "{name}");
        assert_eq!(claims["exp"], now + lifetime, "{name}");
        assert_eq!(expect["expires_in"], lifetime, "{name}");
        assert_eq!(claims["jti"].as_str().map(str::len), Some(22), "{name}");
        let reference = expect["credential_ref"].as_str().expect("a reference");
        assert_eq!(
            reference,
            format!(
                "brutor_token:{}\u{2190}{}",
                claims["jti"].as_str().expect("a jti"),
                claims["src"].as_str().expect("a parent")
            ),
            "{name}"
        );
        assert!(reference.chars().count() <= 512, "{name}");
    }
}

// ---------------------------------------------------------------------------
// The cases, run against the token service
// ---------------------------------------------------------------------------

use brutor_gateway_core::services::token_service::{arn, aws_sts, brutor_token, exchange};
use exchange::{Refusal, SubjectKind};

/// The refusal a case expects, held to the code's status and OAuth error.
fn expected_refusal(name: &str, expect: &Value) -> Refusal {
    let code = expect["brutor_code"].as_str().expect("a code");
    Refusal::parse(code).unwrap_or_else(|| panic!("{name}: the service has no refusal {code}"))
}

/// The exchange's refusals of a credential binding, which the shared DPoP
/// cases list (their `credential_binding` cells), not this fixture: both
/// `400 invalid_request`.
const BINDING_REFUSALS: [&str; 2] = ["dpop_proof_required", "credential_binding_mtls"];

#[test]
fn the_service_refuses_with_exactly_the_listed_codes() {
    let fixture = fixture();
    let mut codes = error_codes(&fixture);
    let dpop_cases = include_str!("fixtures/dpop_proof_cases.json");
    for code in BINDING_REFUSALS {
        assert!(
            dpop_cases.contains(&format!("\"{code}\"")),
            "{code} is listed by the DPoP cases"
        );
        assert!(!codes.contains_key(code), "{code} is listed once");
        codes.insert(code.to_string(), (400, "invalid_request".to_string()));
    }
    assert_eq!(
        codes.len(),
        Refusal::ALL.len(),
        "one refusal per listed code"
    );
    for (code, (status, error)) in &codes {
        let refusal = Refusal::parse(code).unwrap_or_else(|| panic!("{code} is not a refusal"));
        assert_eq!(u64::from(refusal.status().as_u16()), *status, "{code}");
        assert_eq!(refusal.error(), error, "{code}");
        assert_eq!(refusal.code(), code);
        assert!(
            refusal.description().starts_with(&format!("{code}: ")),
            "{code}: the description starts with the code"
        );
    }
}

fn param_value(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        Value::Object(o) => o["repeat"]
            .as_str()
            .expect("repeat")
            .repeat(usize::try_from(o["times"].as_u64().expect("times")).expect("fits")),
        other => panic!("a parameter value: {other}"),
    }
}

#[test]
fn every_form_case_holds() {
    let fixture = fixture();
    for case in section(&fixture, "form_cases") {
        let name = case["name"].as_str().expect("a name");
        let request = &case["request"];
        let mut body = url::form_urlencoded::Serializer::new(String::new());
        let mut subject_token_type = None;
        for pair in request["params"].as_array().expect("params") {
            let key = pair[0].as_str().expect("a key");
            let value = param_value(&pair[1]);
            if key == "subject_token_type" {
                subject_token_type = Some(value.clone());
            }
            body.append_pair(key, &value);
        }
        let body = body.finish();
        let authorization = request["headers"]
            .as_object()
            .expect("headers")
            .keys()
            .any(|k| k.eq_ignore_ascii_case("authorization"));
        let got = exchange::parse_form(
            request["content_type"].as_str(),
            authorization,
            body.as_bytes(),
        );
        if case["expect"] == "ok" {
            let form = got.unwrap_or_else(|r| panic!("{name}: refused {}", r.code()));
            let kind = if subject_token_type.as_deref() == Some("urn:brutor:aws-sts-signed-request")
            {
                SubjectKind::AwsSignedRequest
            } else {
                SubjectKind::Jwt
            };
            assert_eq!(form.subject_kind, kind, "{name}");
        } else {
            let expected = expected_refusal(name, &case["expect"]);
            assert_eq!(got.map(|_| ()), Err(expected), "{name}");
        }
    }
}

/// `2026-11-18T12:00:00Z` → epoch seconds.
fn epoch(rfc3339: &str) -> i64 {
    brutor_time::UtcDateTime::parse_rfc3339(rfc3339)
        .expect("an RFC 3339 clock")
        .unix_seconds()
}

/// The STS endpoints a case is checked against: its `endpoints`, or the
/// default (the commercial partition, any endpoint).
fn endpoints_of(case: &Value) -> aws_sts::StsEndpoints {
    let Some(endpoints) = case.get("endpoints") else {
        return aws_sts::StsEndpoints::default();
    };
    let partitions: Vec<aws_sts::Partition> = endpoints["partitions"]
        .as_array()
        .expect("partitions")
        .iter()
        .map(|p| aws_sts::Partition::parse(p.as_str().expect("a name")).expect("a partition"))
        .collect();
    aws_sts::StsEndpoints::new(&partitions, endpoints["fips"].as_bool().expect("fips"))
}

#[test]
fn every_aws_request_case_holds() {
    let fixture = fixture();
    for case in section(&fixture, "aws_request_cases") {
        let name = case["name"].as_str().expect("a name");
        let token = case["subject_token"].as_str().expect("a token");
        let known = case["server_id"].as_str().expect("the tenant's server id");
        let now = epoch(case["clock"].as_str().expect("a clock"));
        // The checks in their order: the request itself, then the tenant's
        // server id (the database), then the clock.
        let got = aws_sts::parse_for(token, &endpoints_of(case)).and_then(|request| {
            if request.server_id() != known {
                return Err(Refusal::AwsServerIdUnknown);
            }
            request.check_fresh(now)?;
            Ok(request.sts_url().to_owned())
        });
        let expect = &case["expect"];
        if expect["ok"] == true {
            assert_eq!(
                got.as_deref().map_err(|r| r.code()),
                Ok(expect["sts_url"].as_str().expect("an STS URL")),
                "{name}"
            );
        } else {
            assert_eq!(
                got.map(|_| ()),
                Err(expected_refusal(name, expect)),
                "{name}"
            );
        }
    }
}

#[test]
fn every_arn_case_holds() {
    let fixture = fixture();
    for case in section(&fixture, "arn_cases") {
        let name = case["name"].as_str().expect("a name");
        let (arn, account, user_id) = (
            case["arn"].as_str().expect("an ARN"),
            case["account"].as_str().expect("an account"),
            case["user_id"].as_str().expect("a user id"),
        );
        // A case may name the partition of the endpoint that answered.
        let got = match case.get("endpoint_partition").and_then(Value::as_str) {
            Some(endpoint) => arn::normalise_for(
                aws_sts::Partition::parse(endpoint).expect("a partition"),
                arn,
                account,
                user_id,
            ),
            None => arn::normalise(arn, account, user_id),
        };
        let expect = &case["expect"];
        if expect.get("brutor_code").is_some() {
            assert_eq!(got, Err(expected_refusal(name, expect)), "{name}");
            continue;
        }
        let caller = got.unwrap_or_else(|r| panic!("{name}: refused {}", r.code()));
        assert_eq!(caller.subject, expect["subject"], "{name}");
        assert_eq!(Value::Object(caller.claims), expect["claims"], "{name}");
    }
}

#[test]
fn every_brutor_token_case_holds() {
    let fixture = fixture();
    for case in section(&fixture, "brutor_token_cases") {
        let name = case["name"].as_str().expect("a name");
        let text = |k: &str| case[k].as_str().unwrap_or_else(|| panic!("{name}: {k}"));
        let grant = brutor_token::Grant {
            tenant_id: text("tenant_id"),
            agent_id: text("agent_id"),
            acting_group_id: text("acting_group_id"),
            idp_server_id: text("idp_server_id"),
            parent_subject: text("parent_subject"),
            parent_exp: case["parent_exp"].as_i64(),
            policy_max_token_lifetime_s: case["policy_max_token_lifetime_s"]
                .as_i64()
                .expect("a policy"),
        };
        let now = case["now"].as_i64().expect("now");
        let got = brutor_token::claims(text("public_url"), &grant, now, text("jti"));
        let expect = &case["expect"];
        if expect.get("brutor_code").is_some() {
            assert_eq!(
                got.map(|_| ()),
                Err(expected_refusal(name, expect)),
                "{name}"
            );
            continue;
        }
        let (claims, reference) = got.unwrap_or_else(|r| panic!("{name}: refused {}", r.code()));
        assert_eq!(
            serde_json::to_value(&claims).expect("claims"),
            expect["claims"],
            "{name}"
        );
        assert_eq!(
            claims.exp - claims.iat,
            expect["expires_in"].as_i64().expect("expires_in"),
            "{name}"
        );
        assert_eq!(reference, expect["credential_ref"], "{name}");
        assert_eq!(
            serde_json::to_value(brutor_token::header(text("kid"))).expect("a header"),
            expect["header"],
            "{name}: the header holds exactly alg, typ and kid"
        );
    }
}
