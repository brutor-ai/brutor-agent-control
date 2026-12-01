// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The identity-policy resolver, the judge and the policy validation, held
//! to the shared cases in `tests/fixtures/identity_policy_resolver.json`.
//! The control plane's resolver reads the same file from this repository,
//! so both planes resolve every case the same way.

use brutor_gateway_core::models::auth::{CredentialAssurance, CredentialKind};
use brutor_gateway_core::services::identity_policy::{
    ChainNode, IdentityPolicy, IdentityPolicyDefault, JudgedCredential, POLICY_FIELDS,
    ResolverInput, judge_credential, resolve,
};
use brutor_gateway_core::services::risk_tier::{HIGH_RISK_CLASSIFICATIONS, HIGH_RISK_TIERS};
use brutor_gateway_core::services::source_network::NetworkClass;
use serde_json::Value;

const FIXTURE: &str = include_str!("fixtures/identity_policy_resolver.json");

fn fixture() -> Value {
    let fixture: Value = serde_json::from_str(FIXTURE).expect("the fixture is JSON");
    assert_eq!(
        fixture["schema"], "brutor/identity-policy-resolver-cases/4",
        "the fixture's schema"
    );
    fixture
}

fn cases<'a>(fixture: &'a Value, name: &str) -> &'a Vec<Value> {
    let cases = fixture[name].as_array().expect("a list of cases");
    assert!(!cases.is_empty(), "{name} is empty");
    cases
}

fn policy(value: &Value) -> IdentityPolicy {
    IdentityPolicy::validate(value).unwrap_or_else(|e| panic!("{value}: {e:?}"))
}

/// An effective policy: as a stored one, except that an issuer list may be
/// empty (an intersection can leave none, which accepts no workload
/// credential).
fn effective_policy(value: &Value) -> IdentityPolicy {
    if value["allowed_issuers"]
        .as_array()
        .is_some_and(Vec::is_empty)
    {
        let mut stored = value.clone();
        stored["allowed_issuers"] = Value::Null;
        let mut policy = policy(&stored);
        policy.allowed_issuers = Some(Vec::new());
        return policy;
    }
    policy(value)
}

fn text(value: &Value) -> Option<String> {
    value.as_str().map(str::to_owned)
}

fn input(case: &Value) -> ResolverInput {
    let raw = &case["input"];
    ResolverInput {
        tenant_default: match &raw["tenant_default"] {
            Value::Null => None,
            value => Some(IdentityPolicyDefault::validate(value).expect("a tenant default")),
        },
        chain: raw["chain"]
            .as_array()
            .expect("a chain")
            .iter()
            .map(|node| ChainNode {
                id: text(&node["id"]).expect("an id"),
                is_ai_system: node["is_ai_system"].as_bool().expect("is_ai_system"),
                lifecycle_stage: text(&node["lifecycle_stage"]),
                risk_tier: text(&node["risk_tier"]),
                frameworks: node.get("frameworks").filter(|v| !v.is_null()).cloned(),
                identity_policy: match &node["identity_policy"] {
                    Value::Null => None,
                    value => Some(policy(value)),
                },
                gate_exception: node.get("gate_exception").is_some_and(|exception| {
                    exception["requirement"] == "workload_identity_enforced"
                }),
                run_continuity: None,
                skill_activation: None,
                skill_activation_ttl_secs: None,
            })
            .collect(),
        attributed_ai_system_id: raw.get("attributed_ai_system_id").and_then(text),
        network_bound_keys_in_production: raw
            .get("network_bound_keys_in_production")
            .is_some_and(|v| v.as_bool().expect("a boolean")),
    }
}

#[test]
fn the_fixture_names_this_crates_vocabulary() {
    let fixture = fixture();
    let ladder: Vec<&str> = CredentialAssurance::LADDER
        .iter()
        .map(|level| level.as_str())
        .collect();
    assert_eq!(fixture["ladder"], serde_json::json!(ladder));
    assert_eq!(fixture["policy_fields"], serde_json::json!(POLICY_FIELDS));
    assert_eq!(
        fixture["constants"]["development_default"],
        IdentityPolicy::development_default().to_json()
    );
    assert_eq!(
        fixture["constants"]["strictest"],
        IdentityPolicy::strictest().to_json(),
        "the fail-closed policy of both planes"
    );
    assert_eq!(
        fixture["constants"]["network_classes"],
        serde_json::json!(
            NetworkClass::ALL
                .iter()
                .map(|class| class.as_str())
                .collect::<Vec<_>>()
        ),
        "the classes a policy may refuse are the classifier's"
    );
    assert_eq!(
        fixture["constants"]["high_risk_tiers"],
        serde_json::json!(HIGH_RISK_TIERS)
    );
    let classifications: serde_json::Map<String, Value> = HIGH_RISK_CLASSIFICATIONS
        .iter()
        .map(|(framework, field, values)| {
            (
                (*framework).to_string(),
                serde_json::json!({"field": field, "values": values}),
            )
        })
        .collect();
    assert_eq!(
        fixture["constants"]["high_risk_classifications"],
        Value::Object(classifications)
    );
}

/// What the resolver makes of a case, in the fixture's `expect` shape.
fn resolved(case: &Value) -> Value {
    let resolved = resolve(&input(case));
    let sources: serde_json::Map<String, Value> = POLICY_FIELDS
        .iter()
        .zip(resolved.sources.iter())
        .map(|(field, source)| ((*field).to_string(), source.to_json()))
        .collect();
    serde_json::json!({
        "effective": resolved.effective.to_json(),
        "sources": sources,
        "inherited_floor": resolved.inherited_floor.to_json(),
        "max_user_key_ttl_days": resolved.max_user_key_ttl_days,
        "put_refused_fields": resolved.put_refused_fields,
    })
}

#[test]
fn every_resolver_case() {
    let fixture = fixture();
    let mut failures = Vec::new();
    for case in cases(&fixture, "resolver_cases") {
        let name = case["name"].as_str().expect("a name");
        let expect = &case["expect"];
        let got = resolved(case);
        if &got != expect {
            failures.push(format!("{name}:\n  expected {expect}\n  got      {got}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn every_judge_case() {
    let fixture = fixture();
    let mut failures = Vec::new();
    for case in cases(&fixture, "judge_cases") {
        let name = case["name"].as_str().expect("a name");
        let c = &case["credential"];
        let idp = text(&c["idp_server_id"]);
        let credential = JudgedCredential {
            kind: CredentialKind::parse(c["kind"].as_str().expect("a kind")).expect("a kind"),
            assurance: c["assurance"]
                .as_str()
                .map(|level| CredentialAssurance::parse(level).expect("a level")),
            is_user_key: c["is_user_key"].as_bool().expect("is_user_key"),
            idp_server_id: idp.as_deref(),
            token_lifetime_s: c["token_lifetime_s"].as_i64(),
        };
        let verdict = judge_credential(&credential, &effective_policy(&case["policy"]));
        let got = serde_json::json!({
            "outcome": verdict.outcome.as_str(),
            "reason": verdict.reason.map(|r| r.as_str()),
            "required": verdict.required.as_str(),
        });
        if got != case["expect"] {
            failures.push(format!("{name}: expected {} got {got}", case["expect"]));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn every_validation_case() {
    let fixture = fixture();
    let mut failures = Vec::new();
    for case in cases(&fixture, "validation_cases") {
        let name = case["name"].as_str().expect("a name");
        let valid = case["valid"].as_bool().expect("valid");
        match (IdentityPolicy::validate(&case["policy"]), valid) {
            (Ok(policy), true) => {
                // The writer's normalised form is what is stored and read back.
                if let Some(stored) = case.get("stored")
                    && &policy.to_json() != stored
                {
                    failures.push(format!(
                        "{name}: stored as {} not {stored}",
                        policy.to_json()
                    ));
                }
                if case.get("stored").is_none() {
                    failures.push(format!("{name}: an accepted case states its stored form"));
                }
            }
            (Err(invalid), false) if Some(invalid.field.as_str()) == case["field"].as_str() => {}
            (got, _) => failures.push(format!(
                "{name}: expected valid={valid} {} got {got:?}",
                case["field"]
            )),
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

// ---------------------------------------------------------------------------
// The bound-key sections: the level a key reaches, the CIDR lists the
// control plane writes, and the tenant setting. The level and the setting
// are run by the code that implements them; here the cases are held to
// their shape, and the CIDR reader to the lists the writer accepts.
// ---------------------------------------------------------------------------

const LEVELS: [&str; 4] = ["key", "bound_key", "workload", "workload_pop"];

fn names_are_unique(cases: &[Value], section: &str) {
    let mut names: Vec<&str> = cases
        .iter()
        .map(|c| c["name"].as_str().expect("a name"))
        .collect();
    let total = names.len();
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), total, "{section}: names repeat");
}

#[test]
fn the_fixture_states_the_bound_key_constants() {
    let fixture = fixture();
    let constants = &fixture["constants"];
    assert_eq!(constants["production_bound_key_ttl_days"], 90);
    assert_eq!(
        constants["bound_key_min_prefix"],
        serde_json::json!({"ipv4": 28, "ipv6": 64})
    );
}

/// The judge's lifetime allowance for an X.509-SVID's backdated `notBefore`
/// is the one the certificate verifier admits; the judge cases at and beyond
/// it are read by `every_judge_case`.
#[test]
fn the_fixture_states_the_certificate_verifiers_backdating_allowance() {
    let fixture = fixture();
    assert_eq!(
        fixture["constants"]["x509_svid_backdating_allowance_s"],
        serde_json::json!(brutor_gateway_core::mtls::svid::BACKDATING_SECS)
    );
    let names: Vec<&str> = cases(&fixture, "judge_cases")
        .iter()
        .filter_map(|c| c["name"].as_str())
        .collect();
    for name in [
        "x509_svid_backdated_by_exactly_the_allowance_meets_the_lifetime",
        "x509_svid_backdated_beyond_the_allowance_is_refused",
    ] {
        assert!(names.contains(&name), "the fixture carries {name}");
    }
}

#[test]
fn every_key_level_case_is_well_formed() {
    let fixture = fixture();
    let cases = cases(&fixture, "key_level_cases");
    names_are_unique(cases, "key_level_cases");
    for case in cases {
        let name = case["name"].as_str().expect("a name");
        let key = &case["key"];
        assert!(
            key["allowed_cidrs"].is_null() || key["allowed_cidrs"].is_array(),
            "{name}"
        );
        assert!(
            key["expires_in_days"].is_null() || key["expires_in_days"].is_u64(),
            "{name}"
        );
        assert!(key["personal"].is_boolean(), "{name}");
        assert!(
            case["client_ip"].is_null()
                || case["client_ip"]
                    .as_str()
                    .is_some_and(|ip| ip.parse::<std::net::IpAddr>().is_ok()),
            "{name}"
        );
        effective_policy(&case["effective"]);
        assert!(case["lowered"].is_boolean(), "{name}");
        assert!(case["min_prefix"]["ipv4"].is_u64() && case["min_prefix"]["ipv6"].is_u64());
        let expect = &case["expect"];
        let authenticates = expect["authenticates"].as_bool().expect("authenticates");
        if authenticates {
            assert!(expect["refusal"].is_null(), "{name}");
            assert!(
                LEVELS.contains(&expect["level_at_request"].as_str().expect("a level")),
                "{name}"
            );
        } else {
            assert_eq!(expect["refusal"], "API_KEY_NETWORK_NOT_ALLOWED", "{name}");
            assert!(expect["level_at_request"].is_null(), "{name}");
        }
        assert!(
            LEVELS.contains(&expect["reachable_level"].as_str().expect("a level")),
            "{name}"
        );
    }
}

/// The core's half of `key_level_cases`: the level a key reaches at
/// authentication, then once the call's policy is known.
#[test]
fn every_key_level_case() {
    use brutor_gateway_core::models::auth::KeyBinding;
    use brutor_gateway_core::services::identity_policy::{
        MinPrefix, final_key_level, provisional_key_level,
    };
    use brutor_gateway_core::services::trusted_proxies::Cidr;

    const NOW: i64 = 1_795_003_200;
    let fixture = fixture();
    let mut failures = Vec::new();
    for case in cases(&fixture, "key_level_cases") {
        let name = case["name"].as_str().expect("a name");
        let key = &case["key"];
        let binding = key["allowed_cidrs"].as_array().map(|cidrs| KeyBinding {
            allowed_cidrs: cidrs
                .iter()
                .map(|c| Cidr::parse(c.as_str().expect("a CIDR")).expect("a CIDR"))
                .collect(),
            expires_at: key["expires_in_days"]
                .as_i64()
                .map(|days| NOW + days * 86_400),
        });
        let client_ip = case["client_ip"]
            .as_str()
            .map(|ip| ip.parse().expect("an address"));
        let min_prefix = MinPrefix {
            ipv4: case["min_prefix"]["ipv4"].as_u64().expect("ipv4") as u8,
            ipv6: case["min_prefix"]["ipv6"].as_u64().expect("ipv6") as u8,
        };
        let effective = effective_policy(&case["effective"]);
        let lowered = case["lowered"].as_bool().expect("lowered");
        let got = match provisional_key_level(binding.as_ref(), client_ip) {
            Ok(provisional) => serde_json::json!({
                "authenticates": true,
                "refusal": null,
                "level_at_request": final_key_level(
                    provisional, binding.as_ref(), &effective, lowered, min_prefix, NOW
                ).as_str(),
            }),
            Err(_) => serde_json::json!({
                "authenticates": false,
                "refusal": "API_KEY_NETWORK_NOT_ALLOWED",
                "level_at_request": null,
            }),
        };
        let expect = &case["expect"];
        let expected = serde_json::json!({
            "authenticates": expect["authenticates"],
            "refusal": expect["refusal"],
            "level_at_request": expect["level_at_request"],
        });
        if got != expected {
            failures.push(format!("{name}: expected {expected} got {got}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn the_cidr_reader_reads_every_list_the_writer_accepts() {
    use brutor_gateway_core::services::trusted_proxies::TrustedProxies;

    let fixture = fixture();
    let cases = cases(&fixture, "allowed_cidrs_cases");
    names_are_unique(cases, "allowed_cidrs_cases");
    let mut read = 0;
    for case in cases {
        let name = case["name"].as_str().expect("a name");
        let expect = &case["expect"];
        let valid = expect["valid"].as_bool().expect("valid");
        assert_eq!(
            valid,
            expect["problems"].as_array().expect("problems").is_empty(),
            "{name}"
        );
        let entries: Vec<&str> = case["allowed_cidrs"]
            .as_array()
            .expect("a list")
            .iter()
            .map(|v| v.as_str().expect("a string"))
            .collect();
        let parsed = TrustedProxies::parse(&entries.join(","));
        match expect["core"].as_str() {
            Some("parses") => {
                assert!(
                    valid,
                    "{name}: the writer refuses what the reader must read"
                );
                assert!(
                    parsed.is_ok(),
                    "{name}: the CIDR reader refuses {entries:?}"
                );
                read += 1;
            }
            Some("refuses") => assert!(parsed.is_err(), "{name}: read {entries:?}"),
            Some(other) => panic!("{name}: core {other}"),
            None => assert!(
                !valid,
                "{name}: an accepted list says nothing of the reader"
            ),
        }
    }
    assert!(read > 0, "no list the reader must read");
}

#[test]
fn every_tenant_setting_case_is_well_formed() {
    let fixture = fixture();
    let cases = cases(&fixture, "tenant_setting_cases");
    names_are_unique(cases, "tenant_setting_cases");
    for case in cases {
        let name = case["name"].as_str().expect("a name");
        let expect = &case["expect"];
        if expect["valid"].as_bool().expect("valid") {
            assert!(
                expect["effective_min_prefix"].is_null() == case["value"].is_null(),
                "{name}"
            );
        } else {
            assert_eq!(expect["code"], "network_bound_setting_invalid", "{name}");
        }
    }
}
