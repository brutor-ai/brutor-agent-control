// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The release gate, the assurance documents, evidence bundles, keys and
//! reports, against a mock control plane; and offline verification against
//! the Core Gateway's evidence vectors: tampered bundles, wrong keys and
//! truncated chains are refused (exit 9), with no network.

mod common;

use std::path::{Path, PathBuf};

use brutor_cli::credentials::CredentialKind;
use common::{Ran, Server, TestHost, auth_info, run, version_doc};
use serde_json::{Value, json};
use wiremock::matchers::{method, path, query_param};
use wiremock::{Mock, ResponseTemplate};

const TOKEN: &str = "opaque-Session-Secret-5e1f0a9b8c";
const MINE: &str = env!("CARGO_PKG_VERSION");
const SYS: &str = "sys-1";
const GATE: &str = "/v1/admin/ai-systems/sys-1/assurance/gate";

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn ok(body: Value) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(body)
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn control_plane() -> Server {
    let s = Server::start();
    s.mount(
        Mock::given(method("GET"))
            .and(path("/auth/info"))
            .respond_with(ok(auth_info("community"))),
    );
    s.mount(
        Mock::given(method("GET"))
            .and(path("/version"))
            .respond_with(ok(version_doc(
                MINE,
                "community",
                brutor_api::control_plane::DOCUMENT_SHA256,
            ))),
    );
    s
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn signed_in(server: &Server) -> TestHost {
    let host = TestHost::new();
    host.write_config(&format!(
        "current = \"local\"\n[profiles.local]\ncontrol_plane = \"{}\"\n",
        server.uri()
    ));
    host.keychain().put(
        CredentialKind::Admin,
        &format!("local@{}", server.uri()),
        TOKEN,
    );
    host
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn body(r: &wiremock::Request) -> Value {
    serde_json::from_slice(&r.body).unwrap()
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn schema_valid(kind: &str, doc: &Value) {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../schemas/output");
    let text = std::fs::read_to_string(dir.join(format!("{kind}.json"))).unwrap();
    let v = jsonschema::validator_for(&serde_json::from_str::<Value>(&text).unwrap()).unwrap();
    let errors: Vec<String> = v.iter_errors(doc).map(|e| e.to_string()).collect();
    assert!(errors.is_empty(), "{kind}: {errors:?}\n{doc:#}");
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn cond(name: &str, passed: bool, observed: Value, required: Value, reference: &str) -> Value {
    json!({"condition": name, "passed": passed, "observed": observed, "required": required,
           "detail": format!("{name} detail"), "evidence_ref": reference})
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn gate_answer(passed: bool, snapshot: Option<&str>) -> Value {
    let status = cond(
        "assurance_status",
        passed,
        json!(if passed { "assured" } else { "violations" }),
        json!("assured_with_exceptions"),
        "/assurance_summary/status/code",
    );
    let mut lifecycle = cond(
        "lifecycle",
        true,
        json!("active"),
        json!("active"),
        "/identity/lifecycle_stage",
    );
    lifecycle["unmet_requirements"] = json!([]);
    let failures: Vec<Value> = if passed { vec![] } else { vec![status.clone()] };
    json!({
        "ai_system_id": SYS, "passed": passed, "status": if passed { "assured" } else { "violations" },
        "require": "assured_with_exceptions", "period_hours": 168,
        "generated_at": "2026-11-26T10:00:00+00:00",
        "failures": failures, "conditions": [status, lifecycle], "snapshot_id": snapshot
    })
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn mount_gate(s: &Server, answer: Value) {
    s.mount(
        Mock::given(method("POST"))
            .and(path(GATE))
            .respond_with(ok(answer)),
    );
}

// ------------------------------------------------------------------ the gate

#[test]
fn a_passed_gate_exits_0_with_its_conditions() {
    let s = control_plane();
    mount_gate(&s, gate_answer(true, None));
    let host = signed_in(&s);
    let r = run(
        &host,
        &[
            "--json",
            "assurance",
            "gate",
            SYS,
            "--require",
            "assured_with_exceptions",
            "--period",
            "7d",
            "--max-open-drift",
            "0",
            "--require-current-contract",
        ],
    );
    assert_eq!(r.code, 0, "{}", r.err);
    let doc = r.json();
    assert_eq!(doc["kind"], "GateResult");
    assert_eq!(doc["passed"], true);
    assert_eq!(
        doc["conditions"][0]["evidence_ref"],
        "/assurance_summary/status/code"
    );
    schema_valid("GateResult", &doc);
    let [req] = s.requests_to(GATE).try_into().unwrap();
    assert_eq!(
        body(&req),
        json!({"require": "assured_with_exceptions", "period_hours": 168, "max_open_drift": 0,
               "require_current_contract": true, "snapshot": false})
    );
    r.assert_hides(TOKEN);
}

#[test]
fn a_failed_gate_exits_9_with_the_reasons_on_stdout_and_no_error_document() {
    let s = control_plane();
    mount_gate(&s, gate_answer(false, None));
    let host = signed_in(&s);
    let r = run(
        &host,
        &[
            "--json",
            "assurance",
            "gate",
            SYS,
            "--require",
            "assured_with_exceptions",
        ],
    );
    assert_eq!(r.code, 9, "{}", r.err);
    let doc = r.json();
    assert_eq!(doc["passed"], false);
    let reasons: Vec<&str> = doc["failures"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["condition"].as_str().unwrap())
        .collect();
    assert_eq!(reasons, ["assurance_status"]);
    assert_eq!(doc["failures"][0]["observed"], "violations");
    // A verdict, not an error: no Error document on stderr.
    assert!(!r.err.contains("\"kind\""), "{}", r.err);
    schema_valid("GateResult", &doc);
}

#[test]
fn a_failed_gate_in_a_table_says_so_and_still_exits_9() {
    let s = control_plane();
    mount_gate(&s, gate_answer(false, None));
    let host = signed_in(&s);
    let r = run(&host, &["assurance", "gate", SYS, "--require", "assured"]);
    assert_eq!(r.code, 9);
    assert!(r.out.contains("FAILED (1 of 2 conditions)"), "{}", r.out);
    assert!(r.out.contains("[FAIL] assurance_status"), "{}", r.out);
    assert!(
        r.err.contains("the gate failed: assurance_status"),
        "{}",
        r.err
    );
}

#[test]
fn an_answer_that_contradicts_itself_is_never_a_pass() {
    let s = control_plane();
    let mut a = gate_answer(true, None);
    a["failures"] = json!([a["conditions"][0].clone()]);
    mount_gate(&s, a);
    let host = signed_in(&s);
    let r = run(
        &host,
        &["--json", "assurance", "gate", SYS, "--require", "assured"],
    );
    assert_eq!(r.code, 1, "{}", r.out);
    assert_eq!(r.error()["error"]["code"], "invalid_response");
    assert!(r.out.is_empty());
}

#[test]
fn the_server_refusals_map_to_their_exit_codes() {
    for (status, exit) in [(401u16, 3u8), (403, 4), (404, 5), (422, 7), (503, 11)] {
        let s = control_plane();
        s.mount(
            Mock::given(method("POST")).and(path(GATE)).respond_with(
                ResponseTemplate::new(status)
                    .set_body_json(json!({"detail": {"code": "refused_here", "message": "no"}})),
            ),
        );
        let host = signed_in(&s);
        let r = run(
            &host,
            &[
                "--json",
                "--timeout",
                "2s",
                "assurance",
                "gate",
                SYS,
                "--require",
                "assured",
            ],
        );
        assert_eq!(r.code, exit, "HTTP {status}: {}", r.err);
        assert!(r.out.is_empty(), "HTTP {status}: {}", r.out);
    }
}

#[test]
fn certificate_needs_snapshot_and_bad_flags_are_usage() {
    let host = TestHost::new();
    for args in [
        &[
            "assurance",
            "gate",
            SYS,
            "--require",
            "assured",
            "--certificate",
            "c.json",
        ][..],
        &["assurance", "gate", SYS, "--require", "violations"][..],
        &["assurance", "gate", SYS][..],
        &[
            "assurance",
            "gate",
            SYS,
            "--require",
            "assured",
            "--period",
            "0h",
        ][..],
        &[
            "assurance",
            "gate",
            SYS,
            "--require",
            "assured",
            "--max-open-drift",
            "-1",
        ][..],
    ] {
        let r = run(&host, args);
        assert_eq!(r.code, 2, "{args:?}: {}", r.err);
    }
}

#[test]
fn a_snapshot_gate_writes_the_certificate_whether_or_not_it_passed() {
    let s = control_plane();
    mount_gate(&s, gate_answer(false, Some("asr-01")));
    let cert = json!({"spec": "ai.brutor/ai-system-assurance-report", "spec_version": "1.14",
        "certificate": {"snapshot_id": "asr-01"}, "report": {"x": 1, "future_member": [1, 2]},
        "attestation": {"signed": true, "manifest": {"report_sha256": "ab"}}});
    s.mount(
        Mock::given(method("GET"))
            .and(path(
                "/v1/admin/ai-systems/sys-1/assurance/history/asr-01/export",
            ))
            .respond_with(ok(cert.clone())),
    );
    let host = signed_in(&s);
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("cert.json");
    let r = run(
        &host,
        &[
            "--json",
            "assurance",
            "gate",
            SYS,
            "--require",
            "assured",
            "--snapshot",
            "--certificate",
            file.to_str().unwrap(),
        ],
    );
    assert_eq!(r.code, 9, "{}", r.err);
    let doc = r.json();
    assert_eq!(doc["snapshot_id"], "asr-01");
    assert_eq!(doc["certificate_file"], file.to_str().unwrap());
    let written: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    // The certificate is written as the server sent it, every member kept.
    assert_eq!(written, cert);
    assert_eq!(body(&s.requests_to(GATE)[0])["snapshot"], true);
}

// ------------------------------------------------------------------ documents

#[test]
fn the_report_passes_through_every_member() {
    let s = control_plane();
    let report = json!({"spec": "ai.brutor/ai-system-assurance-report", "period_hours": 24,
        "assurance_summary": {"status": {"label": "Assured"}}, "a_member_this_cli_never_heard_of": {"k": 1}});
    s.mount(
        Mock::given(method("GET"))
            .and(path("/v1/admin/ai-systems/sys-1/assurance"))
            .and(query_param("period_hours", "24"))
            .respond_with(ok(report)),
    );
    let host = signed_in(&s);
    let r = run(
        &host,
        &["--json", "assurance", "report", SYS, "--period", "24h"],
    );
    assert_eq!(r.code, 0, "{}", r.err);
    let doc = r.json();
    assert_eq!(doc["kind"], "AssuranceReport");
    // The credential is used, never changed.
    assert_eq!(
        host.keychain()
            .get(CredentialKind::Admin, &format!("local@{}", s.uri()))
            .as_deref(),
        Some(TOKEN)
    );
    assert_eq!(doc["a_member_this_cli_never_heard_of"]["k"], 1);
    schema_valid("AssuranceReport", &doc);
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn summary(id: &str) -> Value {
    json!({"id": id, "ai_system_id": SYS, "period_hours": 720, "trigger": "manual", "signed": true,
           "verdict_status": "assured", "created_at": "2026-11-26T00:00:00+00:00"})
}

#[test]
fn history_pages_with_a_cursor_and_all_follows_every_page() {
    let s = control_plane();
    let hist = "/v1/admin/ai-systems/sys-1/assurance/history";
    s.mount(
        Mock::given(method("GET"))
            .and(path(hist))
            .and(query_param("offset", "0"))
            .respond_with(ok(json!({"reports": [summary("a"), summary("b")], "total": 3, "limit": 2, "offset": 0}))),
    );
    s.mount(
        Mock::given(method("GET"))
            .and(path(hist))
            .and(query_param("offset", "2"))
            .respond_with(ok(
                json!({"reports": [summary("c")], "total": 3, "limit": 2, "offset": 2}),
            )),
    );
    let host = signed_in(&s);
    let one = run(
        &host,
        &["--json", "assurance", "history", SYS, "--limit", "2"],
    );
    assert_eq!(one.code, 0, "{}", one.err);
    let doc = one.json();
    assert_eq!(doc["kind"], "AssuranceSnapshotList");
    assert_eq!(doc["items"].as_array().unwrap().len(), 2);
    assert_eq!(doc["next"], "2");
    schema_valid("AssuranceSnapshotList", &doc);
    let next = run(
        &host,
        &[
            "--json",
            "assurance",
            "history",
            SYS,
            "--limit",
            "2",
            "--cursor",
            "2",
        ],
    );
    assert_eq!(next.json()["items"][0]["id"], "c");
    assert_eq!(next.json()["next"], Value::Null);
    let all = run(
        &host,
        &[
            "--json",
            "assurance",
            "history",
            SYS,
            "--limit",
            "2",
            "--all",
        ],
    );
    let all = all.json();
    let ids: Vec<&str> = all["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, ["a", "b", "c"]);
    let bad = run(&host, &["assurance", "history", SYS, "--cursor", "x"]);
    assert_eq!(bad.code, 2);
}

// ------------------------------------------------------------------ offline verification

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn vectors() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../core-gateway/vectors")
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn vector(rel: &str) -> String {
    vectors().join(rel).to_str().unwrap().to_owned()
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn verify(file: &str, keys: &str, extra: &[&str]) -> Ran {
    // No profile, no server, no credential: offline means no network at all.
    // A line waits on stdin and the terminals are a person's: nothing is read
    // or asked, and nothing is stored or configured.
    let host = TestHost::new().interactive().with_stdin(&["unread"]);
    let mut args = vec![
        "--json",
        "evidence",
        "verify",
        file,
        "--offline",
        "--keys",
        keys,
    ];
    args.extend_from_slice(extra);
    let r = run(&host, &args);
    assert_eq!(
        host.stdin.lock().unwrap().len(),
        1,
        "offline verification read stdin"
    );
    assert!(
        host.keychain().is_empty(),
        "offline verification stored a credential"
    );
    assert!(
        host.config_text().is_empty(),
        "offline verification wrote a profile"
    );
    r
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn codes(r: &Ran) -> Vec<String> {
    r.json()["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["severity"] == "error")
        .map(|f| f["code"].as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn a_genuine_bundle_verifies_offline_against_pinned_keys() {
    for file in [
        "bundles/golden/run-contiguous.json",
        "bundles/golden/single-record.json",
        "bundles/golden/single-record-es256.json",
        "bundles/golden/producer-selected-closure.json",
    ] {
        let r = verify(&vector(file), &vector("keys/well-known.json"), &[]);
        assert_eq!(r.code, 0, "{file}: {}{}", r.out, r.err);
        let doc = r.json();
        assert_eq!(doc["kind"], "EvidenceVerification");
        assert_eq!(
            (doc["ok"].clone(), doc["mode"].clone()),
            (json!(true), json!("offline"))
        );
        assert!(doc["pinned_keys"].as_u64().unwrap() > 0);
        schema_valid("EvidenceVerification", &doc);
    }
}

#[test]
fn every_tampered_bundle_is_refused_with_its_code() {
    let index: Value =
        serde_json::from_slice(&std::fs::read(vectors().join("bundles/expect.json")).unwrap())
            .unwrap();
    let mut seen = 0;
    for c in index["cases"].as_array().unwrap() {
        let file = c["file"].as_str().unwrap();
        if !file.starts_with("tampered/") || c["keys"] != "keys/well-known.json" {
            continue;
        }
        let digest = c["expected_digest"].as_str().unwrap_or_default().to_owned();
        let witnesses: Vec<String> = c["witness_keys"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|w| w.as_str().unwrap().to_owned())
            .collect();
        let mut extra: Vec<&str> = vec![];
        if !digest.is_empty() {
            extra.extend(["--expected-digest", digest.as_str()]);
        }
        for w in &witnesses {
            extra.extend(["--witness-key", w.as_str()]);
        }
        let r = verify(
            &vector(&format!("bundles/{file}")),
            &vector("keys/well-known.json"),
            &extra,
        );
        assert_eq!(r.code, 9, "{file} was not refused: {}", r.out);
        let want: Vec<String> = c["expect"]["codes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_owned())
            .collect();
        for code in codes(&r) {
            assert!(want.contains(&code), "{file}: {code} not in {want:?}");
        }
        assert!(!codes(&r).is_empty(), "{file}: no error finding");
        seen += 1;
    }
    assert!(seen >= 14, "only {seen} tampered vectors exercised");
}

#[test]
fn a_bundle_signed_by_keys_the_auditor_did_not_pin_is_refused() {
    let r = verify(
        &vector("bundles/golden/run-contiguous.json"),
        &vector("keys/stranger.json"),
        &[],
    );
    assert_eq!(r.code, 9, "{}", r.out);
    assert!(
        codes(&r).iter().all(|c| c == "untrusted_kid"),
        "{:?}",
        codes(&r)
    );
    let key = run(
        &TestHost::new(),
        &[
            "--json",
            "evidence",
            "verify",
            &vector("bundles/golden/run-contiguous.json"),
            "--offline",
            "--key",
            "00".repeat(32).as_str(),
        ],
    );
    // An all-zero "key" is not a key at all: usage, never a pass.
    assert_ne!(key.code, 0);
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn truncated(edit: impl FnOnce(&mut Value)) -> (tempfile::TempDir, String) {
    let mut b: Value = serde_json::from_slice(
        &std::fs::read(vectors().join("bundles/golden/run-contiguous.json")).unwrap(),
    )
    .unwrap();
    edit(&mut b);
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("t.json");
    std::fs::write(&p, serde_json::to_vec(&b).unwrap()).unwrap();
    let s = p.to_str().unwrap().to_owned();
    (dir, s)
}

/// One way of cutting a chain short.
type Truncation = Box<dyn FnOnce(&mut Value)>;

#[test]
fn a_truncated_chain_is_refused() {
    let cases: Vec<(&str, Truncation)> = vec![
        (
            "the last record dropped",
            Box::new(|b: &mut Value| {
                b["records"].as_array_mut().unwrap().pop();
            }),
        ),
        (
            "the newest tree head dropped",
            Box::new(|b: &mut Value| {
                b["tree_heads"].as_array_mut().unwrap().pop();
            }),
        ),
        (
            "every tree head dropped",
            Box::new(|b: &mut Value| {
                b["tree_heads"] = json!([]);
            }),
        ),
        (
            "an inclusion proof dropped",
            Box::new(|b: &mut Value| {
                b["proofs"].as_array_mut().unwrap().pop();
            }),
        ),
        (
            "the consistency proofs dropped",
            Box::new(|b: &mut Value| {
                b["consistency"] = json!([]);
            }),
        ),
    ];
    for (what, edit) in cases {
        let (_dir, file) = truncated(edit);
        let r = verify(&file, &vector("keys/well-known.json"), &[]);
        assert_eq!(r.code, 9, "{what} was not refused: {}", r.out);
        assert_eq!(r.json()["ok"], false, "{what}");
    }
}

#[test]
fn offline_needs_pinned_keys_and_readable_inputs() {
    let host = TestHost::new();
    let golden = vector("bundles/golden/run-contiguous.json");
    let r = run(
        &host,
        &["--json", "evidence", "verify", &golden, "--offline"],
    );
    assert_eq!(r.code, 2, "{}", r.err);
    assert!(
        r.error()["error"]["message"]
            .as_str()
            .unwrap()
            .contains("--keys")
    );
    // Not JSON, not a bundle, keys that are not keys: exit 2, never a pass.
    let dir = tempfile::tempdir().unwrap();
    let junk = dir.path().join("junk.json");
    std::fs::write(&junk, b"not json").unwrap();
    let other = dir.path().join("other.json");
    std::fs::write(&other, b"{\"hello\": 1}").unwrap();
    let keys = vector("keys/well-known.json");
    for (file, k) in [
        (junk.to_str().unwrap(), keys.as_str()),
        (other.to_str().unwrap(), keys.as_str()),
        (golden.as_str(), other.to_str().unwrap()),
        (golden.as_str(), junk.to_str().unwrap()),
        ("/no/such/bundle.json", keys.as_str()),
    ] {
        let r = verify(file, k, &[]);
        assert_eq!(r.code, 2, "{file} {k}: {}{}", r.out, r.err);
    }
}

#[test]
fn a_wrong_expected_digest_is_refused() {
    let r = verify(
        &vector("bundles/golden/run-contiguous.json"),
        &vector("keys/well-known.json"),
        &["--expected-digest", &"ab".repeat(32)],
    );
    assert_eq!(r.code, 9, "{}", r.out);
    assert_eq!(r.json()["digest_matches"], false);
    assert!(codes(&r).contains(&"bundle_digest_mismatch".to_owned()));
}

// ------------------------------------------------------------------ bundle and keys round trip

#[test]
fn a_built_bundle_and_exported_keys_verify_offline() {
    let s = control_plane();
    let golden: Value = serde_json::from_slice(
        &std::fs::read(vectors().join("bundles/golden/run-contiguous.json")).unwrap(),
    )
    .unwrap();
    s.mount(
        Mock::given(method("POST"))
            .and(path("/v1/admin/evidence/bundles"))
            .respond_with(ok(
                json!({"bundle_id": "bdl-1", "bundle_digest": "d", "bundle": golden,
                                     "persisted": true}),
            )),
    );
    let well_known: Value =
        serde_json::from_slice(&std::fs::read(vectors().join("keys/well-known.json")).unwrap())
            .unwrap();
    let items: Vec<Value> = well_known["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| {
            json!({"kid": k["kid"], "scope": "deployment", "status": k["status"],
                   "source": "environment", "valid_until": k.get("valid_until").cloned().unwrap_or(Value::Null)})
        })
        .collect();
    let first = items[0]["kid"].clone();
    s.mount(
        Mock::given(method("GET"))
            .and(path("/v1/admin/evidence/keys"))
            .respond_with(ok(
                json!({"items": items[1..], "total": items.len() - 1, "limit": 200,
                                     "offset": 0, "log_kid": first}),
            )),
    );
    let host = signed_in(&s);
    let dir = tempfile::tempdir().unwrap();
    let bundle = dir.path().join("bundle.json");
    let keys = dir.path().join("keys.json");
    let b = run(
        &host,
        &[
            "--json",
            "evidence",
            "bundle",
            "--run",
            "task-1",
            "-o",
            bundle.to_str().unwrap(),
        ],
    );
    assert_eq!(b.code, 0, "{}", b.err);
    let doc = b.json();
    assert_eq!(doc["kind"], "ExportedFile");
    assert_eq!(doc["facts"]["bundle_id"], "bdl-1");
    schema_valid("ExportedFile", &doc);
    assert_eq!(
        body(&s.requests_to("/v1/admin/evidence/bundles")[0]),
        json!({"selector": {"root_task_id": "task-1"}})
    );
    let k = run(
        &host,
        &["--json", "evidence", "keys", "-o", keys.to_str().unwrap()],
    );
    assert_eq!(k.code, 0, "{}", k.err);
    // The log's key (the deployment key, which has no row) is in the file.
    let pinned: Value = serde_json::from_slice(&std::fs::read(&keys).unwrap()).unwrap();
    assert!(
        pinned["keys"]
            .as_array()
            .unwrap()
            .iter()
            .any(|k| k["kid"] == first)
    );
    // The wrapper's `bundle_digest` ("d") is the producer's claim: wrong here, so refused.
    let wrong = verify(bundle.to_str().unwrap(), keys.to_str().unwrap(), &[]);
    assert_eq!(wrong.code, 9);
    assert!(codes(&wrong).contains(&"bundle_digest_mismatch".to_owned()));
    // With the digest sealed by the producer, it verifies.
    let index: Value =
        serde_json::from_slice(&std::fs::read(vectors().join("bundles/expect.json")).unwrap())
            .unwrap();
    let digest = index["cases"][0]["expected_digest"]
        .as_str()
        .unwrap()
        .to_owned();
    let good = verify(
        bundle.to_str().unwrap(),
        keys.to_str().unwrap(),
        &["--expected-digest", &digest],
    );
    assert_eq!(good.code, 0, "{}", good.out);
}

/// The well-known vector's keys, with the key that signed the golden bundles
/// (the first, active) marked retired at `until` (`None`: no window).
#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn keys_retiring_the_signer(until: Option<&str>) -> (tempfile::TempDir, String) {
    let mut doc: Value =
        serde_json::from_slice(&std::fs::read(vectors().join("keys/well-known.json")).unwrap())
            .unwrap();
    let signer = &mut doc["keys"][0];
    signer["status"] = json!("retired");
    if let Some(t) = until {
        signer["valid_until"] = json!(t);
    }
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("keys.json");
    std::fs::write(&p, serde_json::to_vec(&doc).unwrap()).unwrap();
    let s = p.to_str().unwrap().to_owned();
    (dir, s)
}

#[test]
fn a_retired_key_verifies_what_it_signed_before_its_window_closed() {
    // The golden run's records are dated 2026-09-19T10:00, its heads soon after.
    let (_d, keys) = keys_retiring_the_signer(Some("2026-09-20T00:00:00Z"));
    let r = verify(&vector("bundles/golden/run-contiguous.json"), &keys, &[]);
    assert_eq!(r.code, 0, "{}", r.out);
    let doc = r.json();
    assert!(
        doc["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["code"] == "kid_retired" && f["severity"] == "info")
    );
}

#[test]
fn a_signature_dated_after_its_key_retired_is_refused_offline() {
    // A holder of a leaked retired key can sign anything; what is dated at
    // or after the key's retirement is not evidence.
    for until in ["2026-09-19T00:00:00Z", "2026-09-19T10:00:00.000Z"] {
        let (_d, keys) = keys_retiring_the_signer(Some(until));
        let r = verify(&vector("bundles/golden/run-contiguous.json"), &keys, &[]);
        assert_eq!(r.code, 9, "{until}: {}", r.out);
        assert!(
            codes(&r).contains(&"signed_after_key_retired".to_owned()),
            "{until}: {:?}",
            codes(&r)
        );
        assert_eq!(r.json()["ok"], false);
    }
}

#[test]
fn a_keys_file_with_a_retired_key_and_no_window_is_refused() {
    // A retired key with no window would be trusted for a signature dated
    // any time: the file is not a keys document, never a pass.
    let (_d, keys) = keys_retiring_the_signer(None);
    let r = verify(&vector("bundles/golden/run-contiguous.json"), &keys, &[]);
    assert_ne!(r.code, 0, "{}", r.out);
    assert_ne!(r.code, 9, "an unreadable pin is not a verdict: {}", r.out);
    assert!(r.err.contains("valid_until"), "{}", r.err);
}

#[test]
fn exported_keys_carry_the_windows_and_the_environments_keys() {
    let s = control_plane();
    s.mount(
        Mock::given(method("GET"))
            .and(path("/v1/admin/evidence/keys"))
            .respond_with(ok(json!({"items": [
                {"kid": "c1".repeat(32), "scope": "deployment", "status": "active", "source": "environment", "valid_until": null},
                {"kid": "c2".repeat(32), "scope": "deployment", "status": "retired", "source": "environment",
                 "valid_until": "2026-08-01T00:00:00.000Z"},
                {"kid": "e1".repeat(32), "scope": "tenant", "status": "retired", "source": "stored",
                 "valid_until": "2026-08-15T10:01:00.000Z", "created_at": "2026-07-01T00:00:00Z"}
            ], "total": 3, "limit": 500, "offset": 0, "log_kid": "c1".repeat(32)}))),
    );
    let host = signed_in(&s);
    let dir = tempfile::tempdir().unwrap();
    let keys = dir.path().join("keys.json");
    let k = run(
        &host,
        &["--json", "evidence", "keys", "-o", keys.to_str().unwrap()],
    );
    assert_eq!(k.code, 0, "{}", k.err);
    let pinned: Value = serde_json::from_slice(&std::fs::read(&keys).unwrap()).unwrap();
    assert_eq!(
        pinned,
        json!({"keys": [
            {"kid": "c1".repeat(32), "status": "active", "scope": "deployment"},
            {"kid": "c2".repeat(32), "status": "retired", "scope": "deployment", "valid_until": "2026-08-01T00:00:00.000Z"},
            {"kid": "e1".repeat(32), "status": "retired", "scope": "tenant", "valid_until": "2026-08-15T10:01:00.000Z"}
        ]}),
        "public material and the windows only"
    );
}

#[test]
fn the_keys_list_is_a_list_document() {
    let s = control_plane();
    s.mount(
        Mock::given(method("GET"))
            .and(path("/v1/admin/evidence/keys"))
            .respond_with(ok(
                json!({"items": [{"kid": "aa", "scope": "tenant", "status": "active", "source": "stored"}],
                                     "total": 1, "limit": 200, "offset": 0}),
            )),
    );
    let host = signed_in(&s).with_env("BRUTOR_OUTPUT", "json");
    let r = run(&host, &["evidence", "keys"]);
    assert_eq!(r.code, 0, "{}", r.err);
    assert_eq!(r.json()["kind"], "EvidenceKeyList");
    schema_valid("EvidenceKeyList", &r.json());
}

#[test]
fn server_verification_maps_its_verdict_to_the_exit_code() {
    for (verified, exit) in [(true, 0u8), (false, 9)] {
        let s = control_plane();
        s.mount(
            Mock::given(method("POST"))
                .and(path("/v1/admin/evidence/bundles/verify"))
                .respond_with(ok(
                    json!({"ok": verified, "missing": [], "bundle_digest": "dd",
                    "findings": if verified { json!([]) } else {
                        json!([{"code": "proof_invalid", "severity": "error", "detail": "x"}]) }}),
                )),
        );
        let host = signed_in(&s);
        let r = run(
            &host,
            &[
                "--json",
                "evidence",
                "verify",
                &vector("bundles/golden/single-record.json"),
            ],
        );
        assert_eq!(r.code, exit, "{}", r.err);
        assert_eq!(r.json()["mode"], "server");
        let sent = body(&s.requests_to("/v1/admin/evidence/bundles/verify")[0]);
        assert!(sent["bundle"]["manifest"].is_object());
    }
}

// ------------------------------------------------------------------ reports

#[test]
fn a_report_bundle_is_written_as_the_server_keeps_it() {
    let s = control_plane();
    let golden: Value = serde_json::from_slice(
        &std::fs::read(vectors().join("bundles/golden/single-record.json")).unwrap(),
    )
    .unwrap();
    s.mount(
        Mock::given(method("GET"))
            .and(path("/v1/admin/compliance/reports/rep-1/bundle"))
            .respond_with(ok(golden.clone())),
    );
    let host = signed_in(&s);
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("r.json");
    let r = run(
        &host,
        &[
            "--json",
            "reports",
            "bundle",
            "rep-1",
            "-o",
            f.to_str().unwrap(),
        ],
    );
    assert_eq!(r.code, 0, "{}", r.err);
    let written: Value = serde_json::from_slice(&std::fs::read(&f).unwrap()).unwrap();
    assert_eq!(written, golden);
    let v = verify(f.to_str().unwrap(), &vector("keys/well-known.json"), &[]);
    assert_eq!(v.code, 0, "{}", v.out);
}

// ------------------------------------------------------------------ records, show, proof

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn record_summary(id: &str, seq: i64) -> Value {
    json!({"record_id": id, "log_id": "log-1", "seq": seq, "ai_system_id": SYS, "root_task_id": "task-1",
           "verdict": "denied", "kind": "decide", "surface": "mcp", "timestamp": "2026-11-26T10:00:00Z"})
}

#[test]
fn records_filter_and_page_through_the_tenants_records() {
    let s = control_plane();
    s.mount(
        Mock::given(method("GET"))
            .and(path("/v1/admin/evidence/records"))
            .and(query_param("ai_system_id", SYS))
            .and(query_param("root_task_id", "task-1"))
            .and(query_param("verdict", "denied"))
            .and(query_param("kind", "decide"))
            .and(query_param("surface", "mcp"))
            .and(query_param("since", "2026-11-01T00:00:00Z"))
            .and(query_param("until", "2026-11-30T00:00:00Z"))
            .respond_with(ok(
                json!({"items": [record_summary("r2", 1), record_summary("r1", 0)],
                                    "total": 2, "limit": 200, "offset": 0}),
            )),
    );
    let host = signed_in(&s);
    let r = run(
        &host,
        &[
            "--json",
            "evidence",
            "records",
            "--system",
            SYS,
            "--run",
            "task-1",
            "--verdict",
            "denied",
            "--kind",
            "decide",
            "--surface",
            "mcp",
            "--since",
            "2026-11-01T00:00:00Z",
            "--until",
            "2026-11-30T00:00:00Z",
        ],
    );
    assert_eq!(r.code, 0, "{}", r.err);
    let doc = r.json();
    assert_eq!(doc["kind"], "EvidenceRecordList");
    assert_eq!(doc["items"][0]["record_id"], "r2");
    assert_eq!(doc["items"][0]["root_task_id"], "task-1");
    schema_valid("EvidenceRecordList", &doc);
    let bad = run(&host, &["evidence", "records", "--kind", "maybe"]);
    assert_eq!(bad.code, 2, "a kind off the vocabulary is usage");
}

#[test]
fn show_passes_the_record_and_its_statement_through_unaltered() {
    let s = control_plane();
    // The body is what the record id is the digest of: every member is kept,
    // including one this CLI's client does not know.
    let detail = json!({
        "record_id": "ab".repeat(32), "log_id": "log-1", "seq": 4, "verdict": "denied", "kind": "decide",
        "surface": "mcp", "timestamp": "2026-11-26T10:00:00Z", "kid": "cd".repeat(32),
        "statement_b64": "0oRYIaMBJwRYIM0=",
        "record": {"schema": "ai.brutor/action-record/v1", "context": {"score": 0.25, "nested": [1, "x", null]},
                   "a_member_from_a_newer_server": {"k": true}},
        "log": {"log_id": "log-1", "seq": 4, "tree_size_now": 9},
        "a_newer_top_level_member": "kept"
    });
    s.mount(
        Mock::given(method("GET"))
            .and(path(format!(
                "/v1/admin/evidence/records/{}",
                "ab".repeat(32)
            )))
            .respond_with(ok(detail.clone())),
    );
    let host = signed_in(&s);
    let r = run(&host, &["--json", "evidence", "show", &"ab".repeat(32)]);
    assert_eq!(r.code, 0, "{}", r.err);
    let doc = r.json();
    assert_eq!(doc["kind"], "EvidenceRecord");
    schema_valid("EvidenceRecord", &doc);
    // Member for member, the record's own `kind` included.
    assert_eq!(
        doc["sealed_record"], detail,
        "the server's document, member for member"
    );
    assert_eq!(doc["sealed_record"]["kind"], "decide");
    let table = run(&host, &["evidence", "show", &"ab".repeat(32)]);
    assert_eq!(table.code, 0, "{}", table.err);
    assert!(
        table.out.contains("leaf 4 (tree size now 9)"),
        "{}",
        table.out
    );
}

#[test]
fn proof_asks_for_the_tree_size_and_passes_the_hashes_through() {
    let s = control_plane();
    let proof = json!({"record_id": "r1", "log_id": "log-1", "leaf_index": 3, "tree_size": 5,
                       "root": "11".repeat(32), "path": ["22".repeat(32), "33".repeat(32)],
                       "leaf_hash": "44".repeat(32)});
    s.mount(
        Mock::given(method("GET"))
            .and(path("/v1/admin/evidence/records/r1/proof"))
            .and(query_param("tree_size", "5"))
            .respond_with(ok(proof.clone())),
    );
    s.mount(
        Mock::given(method("GET"))
            .and(path("/v1/admin/evidence/records/gone/proof"))
            .respond_with(
                ResponseTemplate::new(404).set_body_json(json!({"detail": "record not found"})),
            ),
    );
    let host = signed_in(&s);
    let r = run(
        &host,
        &["--json", "evidence", "proof", "r1", "--tree-size", "5"],
    );
    assert_eq!(r.code, 0, "{}", r.err);
    let doc = r.json();
    assert_eq!(doc["kind"], "EvidenceRecordProof");
    assert_eq!(doc["path"], proof["path"]);
    assert_eq!(doc["root"], proof["root"]);
    schema_valid("EvidenceRecordProof", &doc);
    assert_eq!(
        run(&host, &["evidence", "proof", "gone"]).code,
        5,
        "not found"
    );
    assert_eq!(
        run(&host, &["evidence", "proof", "r1", "--tree-size", "0"]).code,
        2
    );
}
