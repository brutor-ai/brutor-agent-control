// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The refused network classes of API keys (the identity policy's
//! `key_refused_network_classes`), held to the shared cases in
//! `tests/fixtures/identity_policy_resolver.json`:
//!
//! * `key_network_class_cases`: the request-path decision, run through the
//!   gateway's own decision (`source_network::key_refusal::judge`) on a
//!   classification loaded from real range directories, for a call whose
//!   policy is resolved by the resolver from a tenant default carrying the
//!   case's mode and member. Each directory is first checked to report the
//!   status the case names, so the case and the files cannot drift apart.
//! * `range_age_cases`: how old a range file may be before the operator is
//!   warned, alerted, and before the rule fails closed.

use brutor_gateway_core::models::auth::{
    AuthContext, AuthType, CredentialAssurance, CredentialKind,
};
use brutor_gateway_core::services::identity_policy::{
    CallPolicy, GroupIdentity, IdentityPolicy, IdentityPolicyDefault,
};
use brutor_gateway_core::services::source_network::cloud_ranges::{
    self, AgeLevel, CRITICAL_AFTER_DAYS, FUTURE_SLACK_SECS, Provider, STALE_AFTER_DAYS,
    WARNING_AFTER_DAYS, age_level,
};
use brutor_gateway_core::services::source_network::key_refusal::{
    self, CODE_REFUSED, CODE_UNVERIFIED, REASON_REFUSED, REASON_UNVERIFIED,
};
use brutor_gateway_core::services::source_network::{NetworkClass, Settings, Snapshot};
use brutor_gateway_core::services::system_alerts::Severity;
use brutor_time::{SignedDuration, UtcDateTime};
use serde_json::{Value, json};
use std::path::PathBuf;

const RESOLVER: &str = include_str!("fixtures/identity_policy_resolver.json");
const NETWORK: &str = include_str!("fixtures/source_network_cases.json");

fn resolver() -> Value {
    serde_json::from_str(RESOLVER).expect("the resolver fixture is JSON")
}

fn network() -> Value {
    serde_json::from_str(NETWORK).expect("the source network fixture is JSON")
}

/// An authenticated plain key, as authentication leaves it.
fn key_context() -> AuthContext {
    AuthContext {
        credential_kind: CredentialKind::ApiKey,
        credential_assurance: Some(CredentialAssurance::Key),
        credential_ref: Some("api_key:k-1".into()),
        credential_detail: Default::default(),
        identity_verdict: None,
        auth_type: AuthType::ApiKey,
        tenant_id: "t".to_string(),
        gateway_user_id: None,
        gateway_username: None,
        gateway_tenant_id: None,
        idp_user_id: None,
        idp_username: None,
        idp_email: None,
        api_key_id: Some("k-1".into()),
        api_key_name: None,
        api_key_scope: None,
        api_key_group_id: None,
        api_key_is_platform: false,
        api_key_user_id: None,
        allowed_skill_ids: None,
        session_key: None,
        client_ip: None,
        resolved_group_id: None,
        actor_agent_id: None,
        session_token_type: None,
        agent_impl: Default::default(),
        admission_hold: None,
        fallback_admission: None,
    }
}

fn now() -> UtcDateTime {
    "2026-11-23T12:00:00Z".parse().unwrap()
}

#[test]
fn the_rule_constants_are_the_gateways() {
    let rule = &resolver()["constants"]["key_network_class_rule"];
    assert_eq!(rule["credential_kinds"], json!(["api_key"]));
    let without: Vec<&str> = NetworkClass::ALL
        .iter()
        .filter(|c| !c.needs_range_data())
        .map(|c| c.as_str())
        .collect();
    let with: Vec<&str> = NetworkClass::ALL
        .iter()
        .filter(|c| c.needs_range_data())
        .map(|c| c.as_str())
        .collect();
    assert_eq!(rule["classes_without_range_data"], json!(without));
    assert_eq!(rule["classes_needing_range_data"], json!(with));
    assert_eq!(rule["ranges_stale_after_days"], json!(STALE_AFTER_DAYS));
    assert_eq!(rule["ranges_warning_after_days"], json!(WARNING_AFTER_DAYS));
    assert_eq!(
        rule["ranges_critical_after_days"],
        json!(CRITICAL_AFTER_DAYS)
    );
    assert_eq!(
        rule["ranges_future_slack_seconds"],
        json!(FUTURE_SLACK_SECS)
    );
    assert_eq!(
        rule["codes"],
        json!({REASON_REFUSED: CODE_REFUSED, REASON_UNVERIFIED: CODE_UNVERIFIED})
    );
    assert_eq!(rule["status"], json!(403));
    assert_eq!(
        rule["outcomes"],
        json!({"enforce": "refused", "audit": "would_refuse"})
    );
}

// ---------------------------------------------------------------------------
// The classification a case names, as a directory the gateway loads
// ---------------------------------------------------------------------------

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "pc-key-refusal-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// The provider files of the source network fixture, by provider.
fn provider_file(provider: Provider) -> String {
    let network = network();
    network["cloud_range_files"][provider.file_name()]
        .as_str()
        .expect("a range file")
        .to_string()
}

/// A loaded classification whose ranges' status is `want` (the case's
/// `classification.cloud_ranges`): written as files, loaded by the gateway's
/// loader, its status checked against `want`.
fn snapshot_for(want: &Value, name: &str) -> (Snapshot, Option<PathBuf>) {
    let ranges = &want["cloud_ranges"];
    if ranges["configured"] == json!(false) {
        let snapshot = Snapshot::load(&Settings::default(), now());
        return (snapshot, None);
    }
    let dir = temp_dir(name);
    if ranges["error"] == json!("provenance_missing") {
        // A configured directory without its provenance.
    } else {
        assert!(ranges["error"].is_null(), "{name}: an unknown error");
        let mut files = Vec::new();
        for p in ranges["providers"].as_array().expect("providers") {
            let provider = Provider::parse(p["provider"].as_str().unwrap()).unwrap();
            let bytes = provider_file(provider);
            std::fs::write(dir.join(provider.file_name()), &bytes).unwrap();
            let mut sha = cloud_ranges::sha256_hex(bytes.as_bytes());
            if p["error"] == json!("sha256_mismatch") {
                sha = "0".repeat(64);
            }
            let fetched_at = if p["stale"] == json!(true) {
                now() - brutor_time::days(STALE_AFTER_DAYS) - SignedDuration::from_secs(1)
            } else {
                now() - brutor_time::days(1)
            };
            files.push(json!({
                "provider": provider.as_str(),
                "file": provider.file_name(),
                "source_url": "file:operator-supplied",
                "fetched_at": fetched_at.to_rfc3339(),
                "sha256": sha,
            }));
        }
        std::fs::write(
            dir.join(cloud_ranges::PROVENANCE_FILE),
            serde_json::to_vec(&json!({ "files": files })).unwrap(),
        )
        .unwrap();
    }
    let settings = Settings {
        ranges_dir: Some(dir.clone()),
        mmdb_paths: vec![],
    };
    let snapshot = Snapshot::load(&settings, now());
    let got = &snapshot.status_json(now())["cloud_ranges"];
    let subset = json!({
        "configured": got["configured"],
        "error": got["error"],
        "stale": got["stale"],
        "providers": got["providers"].as_array().unwrap().iter().map(|p| json!({
            "provider": p["provider"], "loaded": p["loaded"], "stale": p["stale"], "error": p["error"],
        })).collect::<Vec<_>>(),
    });
    assert_eq!(
        &subset, ranges,
        "{name}: the directory reports the case's status"
    );
    (snapshot, Some(dir))
}

/// An address of `class` under the fixture's ranges.
fn address_of(class: &str) -> &'static str {
    match class {
        "loopback" => "127.0.0.1",
        "private" => "10.1.2.3",
        "cgnat" => "100.64.1.1",
        "link_local" => "169.254.10.1",
        // Inside the AWS file's ranges (every case with range data loads AWS).
        "cloud" => "198.51.100.7",
        // Outside every special range and every published one.
        "other" => "8.8.8.8",
        other => panic!("unknown class {other}"),
    }
}

/// The call's policy: no group, a tenant default carrying the case's mode
/// and refused classes, resolved as on the request path.
fn call_policy(mode: &str, refused: &Value) -> CallPolicy {
    let mut default = IdentityPolicy::development_default().to_json();
    default["mode"] = json!(mode);
    default["key_refused_network_classes"] = refused.clone();
    default["max_user_key_ttl_days"] = json!(90);
    let default = IdentityPolicyDefault::validate(&default).expect("a tenant default");
    CallPolicy::of(Some(default), None, &GroupIdentity::default(), 0)
}

#[test]
fn every_key_network_class_case() {
    let fixture = resolver();
    let cases = fixture["key_network_class_cases"]
        .as_array()
        .expect("key_network_class_cases");
    assert_eq!(cases.len(), 40);
    let mut failures = Vec::new();
    let mut dirs = Vec::new();
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let (snapshot, dir) = snapshot_for(&case["classification"], name);
        dirs.extend(dir);
        let kind = CredentialKind::parse(case["credential_kind"].as_str().unwrap()).unwrap();
        let mut auth = key_context();
        auth.credential_kind = kind;
        auth.client_ip = case["network_class"]
            .as_str()
            .map(|class| address_of(class).to_string());
        // The address really is of the class the case names.
        if let Some(ip) = &auth.client_ip {
            assert_eq!(
                snapshot.facts(ip.parse().unwrap()).network_class.as_str(),
                case["network_class"].as_str().unwrap(),
                "{name}: the address's class"
            );
        }
        let call = call_policy(case["mode"].as_str().unwrap(), &case["refused_classes"]);
        let verdict = key_refusal::judge(&auth, &call, &snapshot, now());
        let got = match verdict {
            None => json!({"outcome": "allowed", "code": null, "reason": null}),
            Some(v) => json!({
                "outcome": if v.enforced() { "refused" } else { "would_refuse" },
                "code": v.code(),
                "reason": v.reason(),
            }),
        };
        if got != case["expect"] {
            failures.push(format!("{name}: expected {} got {got}", case["expect"]));
        }
    }
    for dir in dirs {
        std::fs::remove_dir_all(dir).ok();
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// The refusal a caller is told: 403, the code, the sentence naming the
/// subject and the class, and the `network_requirement` member.
#[test]
fn a_refusal_states_its_requirement() {
    let fixture = network();
    let dir = temp_dir("refusal");
    for (file, text) in fixture["cloud_range_files"].as_object().unwrap() {
        std::fs::write(dir.join(file), text.as_str().unwrap()).unwrap();
    }
    let settings = Settings {
        ranges_dir: Some(dir.clone()),
        mmdb_paths: vec![],
    };
    // The fixture's files carry fetched_at: 2026-11-20T00:00:00Z.
    let snapshot = Snapshot::load(&settings, now());
    let mut auth = key_context();
    auth.client_ip = Some("198.51.100.7".into());
    let call = call_policy("enforce", &json!(["cloud", "other"]));

    let verdict = key_refusal::judge(&auth, &call, &snapshot, now()).expect("refused");
    assert!(verdict.enforced());
    let refusal = verdict.refusal(&call);
    assert_eq!(refusal.status.as_u16(), 403);
    assert_eq!(refusal.code, CODE_REFUSED);
    assert_eq!(
        refusal.sentence,
        "This tenant's identity policy refuses API keys used from cloud networks"
    );
    assert_eq!(
        verdict.message(&call),
        format!("{CODE_REFUSED}: {}", refusal.sentence)
    );
    let (member, body) = refusal.member.clone().expect("a member");
    assert_eq!(member, "network_requirement");
    assert_eq!(
        body,
        json!({
            "ai_system_id": null,
            "ai_system_name": null,
            "group_id": null,
            "refused_classes": ["cloud", "other"],
            "presented_class": "cloud",
            "reason": REASON_REFUSED,
            "docs_url": "https://docs.brutor.ai/build-demo-system-agent/identity/errors/#api_key_network_class_refused",
        })
    );

    // Unverified: no address.
    auth.client_ip = None;
    let verdict = key_refusal::judge(&auth, &call, &snapshot, now()).expect("refused");
    let refusal = verdict.refusal(&call);
    assert_eq!(refusal.code, CODE_UNVERIFIED);
    assert_eq!(
        refusal.sentence,
        "This tenant's identity policy refuses API keys from networks whose class cannot be \
         verified: no client address, or the cloud IP ranges are missing, incomplete or older \
         than 30 days"
    );
    let (_, body) = refusal.member.clone().unwrap();
    assert_eq!(body["presented_class"], Value::Null);
    assert_eq!(body["reason"], REASON_UNVERIFIED);
    assert_eq!(
        body["docs_url"],
        "https://docs.brutor.ai/build-demo-system-agent/identity/errors/#api_key_network_class_unverified"
    );

    // An address that does not parse is not one: unverified, never a class.
    auth.client_ip = Some("not-an-address".into());
    let verdict = key_refusal::judge(&auth, &call, &snapshot, now()).expect("refused");
    assert_eq!(verdict.code(), CODE_UNVERIFIED);

    // The same files 31 days on: stale, so a cloud address is unverified.
    let later = now() + brutor_time::days(31);
    auth.client_ip = Some("198.51.100.7".into());
    let verdict = key_refusal::judge(&auth, &call, &snapshot, later).expect("refused");
    assert_eq!(verdict.code(), CODE_UNVERIFIED);
    std::fs::remove_dir_all(dir).ok();
}

/// The rule reads the policy the call is judged by, nothing else: a key
/// whose policy refuses nothing is never judged, whatever the address.
#[test]
fn an_empty_rule_reads_no_classification() {
    let snapshot = Snapshot::load(&Settings::default(), now());
    let mut auth = key_context();
    for ip in [None, Some("garbage"), Some("8.8.8.8"), Some("10.0.0.1")] {
        auth.client_ip = ip.map(str::to_string);
        for mode in ["audit", "enforce"] {
            assert!(
                key_refusal::judge(&auth, &call_policy(mode, &json!([])), &snapshot, now())
                    .is_none()
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Range age
// ---------------------------------------------------------------------------

#[test]
fn every_range_age_case() {
    let fixture = resolver();
    let cases = fixture["range_age_cases"]
        .as_array()
        .expect("range_age_cases");
    assert_eq!(cases.len(), 12);
    let mut failures = Vec::new();
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let age = case["age_seconds"].as_i64().unwrap();
        let level = age_level(now() - SignedDuration::from_secs(age), now());
        let got = json!({
            "level": level.as_str(),
            "usable": level.usable(),
            "alert_severity": level.alert_severity().map(|s| s.as_str()),
        });
        if got != case["expect"] {
            failures.push(format!("{name}: expected {} got {got}", case["expect"]));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn the_age_levels_escalate_in_order() {
    let levels = [
        AgeLevel::Fresh,
        AgeLevel::Warning,
        AgeLevel::Critical,
        AgeLevel::Stale,
    ];
    let gauges: Vec<f64> = levels.iter().map(|l| l.gauge()).collect();
    assert_eq!(gauges, vec![0.0, 1.0, 2.0, 3.0]);
    assert_eq!(AgeLevel::Warning.alert_severity(), Some(Severity::Medium));
    assert_eq!(
        AgeLevel::Critical.alert_severity(),
        Some(Severity::Critical)
    );
    assert!(levels.windows(2).all(|w| w[0] < w[1]));
}

/// A loaded file reports its age the way the rule reads it: a file within
/// 30 days is usable whatever its warning level; one past it is stale.
#[test]
fn the_status_and_the_rule_agree_on_staleness() {
    let fixture = network();
    let dir = temp_dir("age");
    for (file, text) in fixture["cloud_range_files"].as_object().unwrap() {
        std::fs::write(dir.join(file), text.as_str().unwrap()).unwrap();
    }
    let settings = Settings {
        ranges_dir: Some(dir.clone()),
        mmdb_paths: vec![],
    };
    // Fetched 2026-11-20T00:00:00Z.
    let fetched: UtcDateTime = "2026-11-20T00:00:00Z".parse().unwrap();
    let snapshot = Snapshot::load(&settings, fetched);
    for (age, usable) in [
        (brutor_time::days(20), true),
        (brutor_time::days(30), true),
        (brutor_time::days(30) + SignedDuration::from_secs(1), false),
        (-brutor_time::days(2), false),
    ] {
        let at = fetched + age;
        assert_eq!(snapshot.ranges_usable(at), usable, "age {age}");
        assert_eq!(
            snapshot.status_json(at)["cloud_ranges"]["stale"],
            json!(!usable),
            "age {age}"
        );
    }
    std::fs::remove_dir_all(dir).ok();
}

/// The status names each provider's age level beside `stale`, as the alert
/// and the rule judge it: every range age case, read through the status
/// route's JSON of a loaded directory. A provider that did not load has no
/// level.
#[test]
fn the_status_names_each_providers_age_level() {
    let fixture = network();
    let dir = temp_dir("level");
    for (file, text) in fixture["cloud_range_files"].as_object().unwrap() {
        std::fs::write(dir.join(file), text.as_str().unwrap()).unwrap();
    }
    let settings = Settings {
        ranges_dir: Some(dir.clone()),
        mmdb_paths: vec![],
    };
    let fetched: UtcDateTime = "2026-11-20T00:00:00Z".parse().unwrap();
    let snapshot = Snapshot::load(&settings, fetched);
    let mut failures = Vec::new();
    for case in resolver()["range_age_cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let at = fetched + SignedDuration::from_secs(case["age_seconds"].as_i64().unwrap());
        let status = snapshot.status_json(at);
        let providers = status["cloud_ranges"]["providers"].as_array().unwrap();
        assert_eq!(providers.len(), 3, "{name}");
        for p in providers {
            let got = json!({ "level": p["level"], "stale": p["stale"] });
            let want = json!({
                "level": case["expect"]["level"],
                "stale": case["expect"]["usable"] == json!(false),
            });
            if got != want {
                failures.push(format!(
                    "{name} {}: expected {want} got {got}",
                    p["provider"]
                ));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));

    // A provider whose file did not load: no level, never stale, and the
    // ranges are not usable.
    let provenance = dir.join(cloud_ranges::PROVENANCE_FILE);
    let mut listed: Value = serde_json::from_slice(&std::fs::read(&provenance).unwrap()).unwrap();
    listed["files"][0]["sha256"] = json!("0".repeat(64));
    std::fs::write(&provenance, serde_json::to_vec(&listed).unwrap()).unwrap();
    let snapshot = Snapshot::load(&settings, fetched);
    let status = snapshot.status_json(fetched + brutor_time::days(1));
    let first = &status["cloud_ranges"]["providers"][0];
    assert_eq!(first["loaded"], json!(false), "{status}");
    assert_eq!(first["level"], Value::Null, "{status}");
    assert_eq!(first["stale"], json!(false), "{status}");
    assert!(!snapshot.ranges_usable(fetched + brutor_time::days(1)));
    std::fs::remove_dir_all(dir).ok();
}
