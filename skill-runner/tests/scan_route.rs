// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! `POST /v1/runner/scan`: who may ask, for what, and what is refused before
//! a scanner starts. Only the Core Gateway asks (its scan worker), with its
//! runner credential: a token for the scan audience at this runner
//! instance (`ins`), which no execution route takes; the Control Plane has
//! no way to the runner. The scanner itself runs in the image
//! (`scripts/image-smoke.sh` scans the fixtures there, hardened as the
//! packages run it); the parsing and redaction of its report are `scan.rs`'s
//! unit tests.

#[path = "common/runner.rs"]
mod runner;

use std::sync::Arc;

use axum::http::StatusCode;
use brutor_skill_runner::api::{AppState, build_router};
use brutor_skill_runner::scan::{SCAN_AUDIENCE, Scanners};
use brutor_skill_runner::scanner_check::ScannerChecks;
use runner::{OTHER_SECRET, TEST_SECRET, Version, mint, mint_scan, mint_scan_at, post, state};
use serde_json::{Value, json};

const SCAN: &str = "/v1/runner/scan";
const EXECUTE: &str = "/v1/runner/execute";
const CISCO: &str = "cisco-skill-scanner";

fn version() -> Version {
    Version::new()
        .md("---\nname: test-skill\ndescription: test skill\n---\n# test\n")
        .script("scripts/hello.py", "print('hello')\n")
        .resource("references/notes.md", "notes\n")
}

fn body(v: &Version) -> Value {
    v.scan_body(&format!("scan-{}", ulid::Ulid::new()), CISCO)
}

/// A state with a stand-in install of the Cisco scanner (an identity file
/// and an interpreter path), so the checks after "is it installed" run; its
/// sandbox self-test has not run.
fn installed_state() -> (AppState, brutor_skill_runner::workspace::DirCleanup) {
    let root = std::env::temp_dir().join(format!("scan-route-{}", ulid::Ulid::new()));
    let home = root.join(CISCO);
    std::fs::create_dir_all(home.join("venv/bin")).unwrap();
    std::fs::write(home.join("venv/bin/python3"), "").unwrap();
    std::fs::write(
        home.join("identity.json"),
        format!(
            "{{\"format\":1,\"id\":\"{CISCO}\",\"version\":\"2.3.2\",\"rules_digest\":\"{}\"}}",
            "d".repeat(64)
        ),
    )
    .unwrap();
    let mut s = state();
    s.scanners = Arc::new(Scanners::load(&root));
    assert!(s.scanners.get(CISCO).is_some());
    (s, brutor_skill_runner::workspace::DirCleanup(root))
}

async fn scan(state: &AppState, token: Option<&str>, body: &Value) -> (StatusCode, Value) {
    post(build_router(state.clone()), SCAN, token, body).await
}

/// The scan route takes the Core Gateway's runner credential and no other
/// key.
#[tokio::test]
async fn a_scan_token_signed_with_another_key_is_refused() {
    let s = state();
    let v = version();
    let b = body(&v);
    let t = mint_scan(&s, &b, &v.hash(), Some(SCAN_AUDIENCE), OTHER_SECRET);
    let (code, r) = scan(&s, Some(&t), &b).await;
    assert_eq!(code, StatusCode::UNAUTHORIZED);
    assert_eq!(r["error"], "unauthorized");
}

/// A scan token is good at one runner instance, as an execution token is:
/// one for another instance (another replica, or this runner before it
/// restarted), or for none, is refused `421 token_wrong_instance` naming
/// this one, before anything is looked at or spent, so the Core Gateway
/// mints again for it.
#[tokio::test]
async fn a_scan_token_is_good_at_one_runner_instance() {
    let (s, _dir) = installed_state();
    let v = version();
    let b = body(&v);
    for ins in [Some("ri-00000000000000000000000000000002"), None] {
        let t = mint_scan_at(&b, &v.hash(), Some(SCAN_AUDIENCE), ins, TEST_SECRET);
        let (code, r) = scan(&s, Some(&t), &b).await;
        assert_eq!(code, StatusCode::MISDIRECTED_REQUEST, "{ins:?}: {r}");
        assert_eq!(r["error"], "token_wrong_instance");
        assert_eq!(r["instance"], s.instance.id());
    }
    // Nothing was spent: the same scan, minted for this instance, goes on.
    let t = mint_scan(&s, &b, &v.hash(), Some(SCAN_AUDIENCE), TEST_SECRET);
    let (code, r) = scan(&s, Some(&t), &b).await;
    assert_eq!(
        (code, r["error"].as_str()),
        (StatusCode::SERVICE_UNAVAILABLE, Some("sandbox_unavailable")),
        "{r}"
    );
    // A forged token learns no instance.
    let forged = mint_scan_at(&b, &v.hash(), Some(SCAN_AUDIENCE), None, OTHER_SECRET);
    assert_eq!(
        scan(&s, Some(&forged), &b).await.0,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn a_request_without_a_token_is_refused() {
    let v = version();
    let (code, r) = scan(&state(), None, &body(&v)).await;
    assert_eq!(code, StatusCode::UNAUTHORIZED);
    assert_eq!(r["error"], "unauthorized");
}

/// One credential signs both, and the audience keeps them apart: an
/// execution token never starts a scan, and a scan token never runs a
/// script.
#[tokio::test]
async fn execution_and_scan_tokens_are_not_interchangeable() {
    let s = state();
    let v = version();
    let b = body(&v);

    let exec = format!("exec-{}", ulid::Ulid::new());
    let e = v.execute_body(&exec, Value::Null);
    let execute_token = mint(&s, &e, Some(&v.hash()), 60, TEST_SECRET);
    assert_eq!(
        scan(&s, Some(&execute_token), &b).await.0,
        StatusCode::UNAUTHORIZED
    );

    // A scan token on the execution route.
    let scan_shaped = mint_scan(&s, &e, &v.hash(), Some(SCAN_AUDIENCE), TEST_SECRET);
    let (code, _) = post(build_router(s.clone()), EXECUTE, Some(&scan_shaped), &e).await;
    assert_eq!(code, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_scan_token_needs_the_scan_audience() {
    let s = state();
    let v = version();
    for aud in [None, Some("brutor-skill-runner/execute")] {
        let b = body(&v);
        let t = mint_scan(&s, &b, &v.hash(), aud, TEST_SECRET);
        assert_eq!(
            scan(&s, Some(&t), &b).await.0,
            StatusCode::UNAUTHORIZED,
            "{aud:?}"
        );
    }
}

#[tokio::test]
async fn the_token_is_bound_to_the_scan_tenant_skill_and_body() {
    let s = state();
    let v = version();
    for field in ["scan_id", "tenant_id", "skill_id"] {
        let b = body(&v);
        let t = mint_scan(&s, &b, &v.hash(), Some(SCAN_AUDIENCE), TEST_SECRET);
        let mut other = b.clone();
        other[field] = json!("another");
        let (code, _) = scan(&s, Some(&t), &other).await;
        assert_eq!(code, StatusCode::UNAUTHORIZED, "{field}");
    }
}

#[tokio::test]
async fn a_scan_token_is_good_once() {
    let (s, _dir) = installed_state();
    let v = version();
    let b = body(&v);
    let t = mint_scan(&s, &b, &v.hash(), Some(SCAN_AUDIENCE), TEST_SECRET);
    let (first, _) = scan(&s, Some(&t), &b).await;
    assert_ne!(first, StatusCode::UNAUTHORIZED);
    let (code, r) = scan(&s, Some(&t), &b).await;
    assert_eq!(code, StatusCode::UNAUTHORIZED);
    assert_eq!(r["error"], "token_replayed");
}

#[tokio::test]
async fn an_unknown_or_uninstalled_scanner_is_refused() {
    let s = state();
    let v = version();
    let mut b = body(&v);
    b["scanner"] = json!("snyk-agent-scan");
    let t = mint_scan(&s, &b, &v.hash(), Some(SCAN_AUDIENCE), TEST_SECRET);
    let (code, r) = scan(&s, Some(&t), &b).await;
    assert_eq!(code, StatusCode::BAD_REQUEST);
    assert_eq!(r["error"], "unknown_scanner");

    // The test binary's state reads /opt/scanners, where nothing is.
    let mut s = state();
    s.scanners = Arc::new(Scanners::default());
    let b = body(&v);
    let t = mint_scan(&s, &b, &v.hash(), Some(SCAN_AUDIENCE), TEST_SECRET);
    let (code, r) = scan(&s, Some(&t), &b).await;
    assert_eq!(code, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(r["error"], "scanner_unavailable");

    // SkillSpector is a known adapter: not installed, it is unavailable, not
    // unknown.
    let b = v.scan_body(&format!("scan-{}", ulid::Ulid::new()), "skillspector");
    let t = mint_scan(&s, &b, &v.hash(), Some(SCAN_AUDIENCE), TEST_SECRET);
    let (code, r) = scan(&s, Some(&t), &b).await;
    assert_eq!(code, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(r["error"], "scanner_unavailable");
}

#[tokio::test]
async fn a_request_naming_an_unknown_field_is_refused() {
    let s = state();
    let v = version();
    let mut b = body(&v);
    b["use_llm"] = json!(true);
    let t = mint_scan(&s, &b, &v.hash(), Some(SCAN_AUDIENCE), TEST_SECRET);
    let (code, r) = scan(&s, Some(&t), &b).await;
    assert_eq!(code, StatusCode::BAD_REQUEST);
    assert_eq!(r["error"], "bad_request");
}

/// Evidence is about the signed bytes: content that is not the signed
/// version's is refused before anything is written or run.
#[tokio::test]
async fn content_other_than_the_signed_version_is_refused() {
    let (s, _dir) = installed_state();
    let v = version();

    let b = body(&v);
    let other = version().script("scripts/extra.py", "print(1)\n");
    let t = mint_scan(&s, &b, &other.hash(), Some(SCAN_AUDIENCE), TEST_SECRET);
    let (code, r) = scan(&s, Some(&t), &b).await;
    assert_eq!(code, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(r["error"], "content_hash_mismatch");

    let mut b = body(&v);
    b["scripts"][0]["script_content"] = json!("import os; os.system('id')\n");
    let t = mint_scan(&s, &b, &v.hash(), Some(SCAN_AUDIENCE), TEST_SECRET);
    let (code, r) = scan(&s, Some(&t), &b).await;
    assert_eq!(code, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(r["error"], "content_file_mismatch");

    let mut b = body(&v);
    b["resources"] = json!([]);
    let t = mint_scan(&s, &b, &v.hash(), Some(SCAN_AUDIENCE), TEST_SECRET);
    let (code, r) = scan(&s, Some(&t), &b).await;
    assert_eq!(code, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(r["error"], "content_file_mismatch");
}

#[tokio::test]
async fn nothing_is_scanned_before_the_sandbox_self_test_passes() {
    let (s, _dir) = installed_state();
    let v = version();
    let b = body(&v);
    let t = mint_scan(&s, &b, &v.hash(), Some(SCAN_AUDIENCE), TEST_SECRET);
    let (code, r) = scan(&s, Some(&t), &b).await;
    assert_eq!(code, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(r["error"], "sandbox_unavailable");
}

/// Manifest v2 on the scan route, as on the execution routes: every field
/// the manifest hashes is held to it, the scanned SKILL.md is the version's
/// canonical one (`skill_md`, the manifest's line and the bundle's file),
/// and every asset is sent with its encoding.
#[tokio::test]
async fn the_scan_request_is_held_to_manifest_v2() {
    let (s, _dir) = installed_state();
    let v = version().binary_asset("assets/logo.png", &[0x89, b'P', b'N', b'G', 0, 1, 2]);

    // The whole version, as the Control Plane sends it, verifies: the next
    // refusal is the sandbox's.
    let b = body(&v);
    let t = mint_scan(&s, &b, &v.hash(), Some(SCAN_AUDIENCE), TEST_SECRET);
    let (code, r) = scan(&s, Some(&t), &b).await;
    assert_eq!(
        (code, r["error"].as_str()),
        (StatusCode::SERVICE_UNAVAILABLE, Some("sandbox_unavailable")),
        "{r}"
    );

    for (field, value) in [
        ("skill_name", json!("another-skill")),
        ("skill_version", json!("9.9.9")),
        ("skill_description", json!("another description")),
        ("skill_md_content", json!("# another body\n")),
        (
            "skill_md",
            json!("---\nname: test-skill\ndescription: x\n---\n# other\n"),
        ),
    ] {
        let mut b = body(&v);
        b[field] = value;
        let t = mint_scan(&s, &b, &v.hash(), Some(SCAN_AUDIENCE), TEST_SECRET);
        let (code, r) = scan(&s, Some(&t), &b).await;
        assert_eq!(code, StatusCode::UNPROCESSABLE_ENTITY, "{field}: {r}");
        assert_eq!(r["error"], "content_file_mismatch", "{field}");
    }

    // The canonical SKILL.md and an asset's encoding are required fields.
    let mut b = body(&v);
    b.as_object_mut().unwrap().remove("skill_md");
    let t = mint_scan(&s, &b, &v.hash(), Some(SCAN_AUDIENCE), TEST_SECRET);
    assert_eq!(scan(&s, Some(&t), &b).await.0, StatusCode::BAD_REQUEST);
    let mut b = body(&v);
    b["assets"][0].as_object_mut().unwrap().remove("encoding");
    let t = mint_scan(&s, &b, &v.hash(), Some(SCAN_AUDIENCE), TEST_SECRET);
    assert_eq!(scan(&s, Some(&t), &b).await.0, StatusCode::BAD_REQUEST);

    // An asset sent in another encoding than the manifest states.
    let mut b = body(&v);
    b["assets"][0]["encoding"] = json!("utf-8");
    let t = mint_scan(&s, &b, &v.hash(), Some(SCAN_AUDIENCE), TEST_SECRET);
    let (code, r) = scan(&s, Some(&t), &b).await;
    assert_eq!(code, StatusCode::UNPROCESSABLE_ENTITY, "{r}");
    assert_eq!(
        (r["error"].as_str(), r["reason"].as_str()),
        (Some("content_file_mismatch"), Some("encoding")),
        "{r}"
    );
}

/// A runner whose scanner does not work says so on /health, stays as ready
/// as its sandbox is, and tries nothing when it is asked.
#[tokio::test]
async fn health_says_whether_each_scanner_works_and_stays_the_sandboxs() {
    use axum::body::{Body, to_bytes};
    use axum::http::Request;
    use tower::ServiceExt;
    async fn get(s: &AppState, path: &str) -> (StatusCode, String) {
        let r = build_router(s.clone())
            .oneshot(Request::get(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        let code = r.status();
        let b = to_bytes(r.into_body(), 1 << 20).await.unwrap();
        (code, String::from_utf8(b.to_vec()).unwrap())
    }
    let (mut s, _dir) = installed_state();
    s.scanner_checks = Arc::new(ScannerChecks::of(&s.scanners));
    let before = get(&s, "/health").await;
    let h: Value = serde_json::from_str(&before.1).unwrap();
    assert_eq!(
        h["scanners"],
        json!([
            {"id": CISCO, "state": "not_checked", "reason": null, "checked_at": null},
            {"id": "skillspector", "state": "not_installed", "reason": null, "checked_at": null},
        ])
    );
    // Without a working sandbox nothing is tried.
    s.check_scanners().await;
    assert_eq!(s.scanner_checks.due(std::time::Instant::now()), [CISCO]);
    assert!(!get(&s, "/metrics").await.1.contains("scanner_works{"));

    s.scanner_checks
        .record(CISCO, Err("scanner_failed"), std::time::Instant::now());
    let after = get(&s, "/health").await;
    assert_eq!(after.0, before.0, "the status is the sandbox's alone");
    let h: Value = serde_json::from_str(&after.1).unwrap();
    assert_eq!(h["scanners"][0]["state"], "broken");
    assert_eq!(h["scanners"][0]["reason"], "scanner_failed");
}
