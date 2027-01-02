// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! HTTP-level tests of the runner that need no sandbox: authentication, the
//! content checks (which run before the sandbox is even consulted), the
//! sandbox refusal, `/health` and `/metrics`. Mounts the real axum router
//! in-process via `tower::ServiceExt::oneshot`.
//!
//! The tests that run scripts are in `sandbox_exec.rs` (Linux).

#[path = "common/runner.rs"]
mod runner;

use std::collections::BTreeMap;

use axum::http::StatusCode;
use brutor_skill_runner::api::build_router;
use brutor_skill_runner::memcap::MemoryLimitStatus;
use brutor_skill_runner::sandbox::{Backend, NATIVE_CHECKS as CHECKS, SandboxStatus};
use runner::{
    Claims, TEST_SECRET, Version, body_hash, get, mint, now, post, session_key, sign, state,
};
use serde_json::{Value, json};

fn version() -> Version {
    Version::new()
        .md("# test\n\n[run](scripts/echo.py)\n")
        .script("scripts/echo.py", "print('hi')")
        .resource("references/policy.md", "policy")
        .asset("assets/logo.b64", "aGk=")
        .egress("host api.example.com 443")
}

/// A fresh execution id: every request carries its own (a token is spent
/// by its first use).
fn fresh() -> String {
    format!("exec-{}", ulid::Ulid::new())
}

const EXECUTE: &str = "/v1/runner/execute";
const RUN_SCRIPT: &str = "/v1/runner/run_script";

/// A status in which every check passed, for the tests that must get past
/// the sandbox check without starting a sandbox.
fn all_passed() -> SandboxStatus {
    SandboxStatus {
        backend: Backend::Native,
        memory_limit: MemoryLimitStatus::of(Backend::Native, &Err("not looked for".into())),
        checks: CHECKS
            .iter()
            .map(|c| (c.to_string(), "pass".to_string()))
            .collect(),
        checked_at: Some("2026-11-23T00:00:00Z".into()),
    }
}

#[tokio::test]
async fn health_answers_503_until_the_self_test_passed() {
    let state = state();
    let (code, body) = get(build_router(state.clone()), "/health").await;
    assert_eq!(code, StatusCode::SERVICE_UNAVAILABLE);
    let body: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(body["status"], "unavailable");
    // The pin: the status, the instance tokens must name (random at every
    // start), the sandbox's checks, which say why it is not ready, and
    // whether each scanner works (no scanner's version either);
    // nothing that fingerprints the build (no service name, no version).
    let mut keys: Vec<&str> = body
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        ["instance", "sandbox", "scanners", "status"],
        "{body}"
    );
    assert!(
        !body.to_string().contains(env!("CARGO_PKG_VERSION")),
        "{body}"
    );
    assert_eq!(body["sandbox"]["backend"], "native");
    for c in CHECKS {
        assert!(
            body["sandbox"]["checks"][c]
                .as_str()
                .unwrap()
                .starts_with("fail"),
            "{c}"
        );
    }

    state.set_sandbox_status(all_passed());
    let (code, body) = get(build_router(state.clone()), "/health").await;
    assert_eq!(code, StatusCode::OK);
    let body: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(body["status"], "ok");
    assert_eq!(body["sandbox"]["checked_at"], "2026-11-23T00:00:00Z");
    assert_eq!(body.as_object().unwrap().len(), 4, "{body}");
}

#[tokio::test]
async fn the_gauge_reports_each_check() {
    let state = state();
    let (code, text) = get(build_router(state.clone()), "/metrics").await;
    assert_eq!(code, StatusCode::OK);
    for c in CHECKS {
        assert!(
            text.contains(&format!("skill_runner_sandbox_ready{{check=\"{c}\"}} 0")),
            "{c}:\n{text}"
        );
    }
    let mut s = all_passed();
    s.checks
        .insert("landlock".into(), "fail: not enforced".into());
    state.set_sandbox_status(s);
    let (_, text) = get(build_router(state), "/metrics").await;
    assert!(
        text.contains("skill_runner_sandbox_ready{check=\"seccomp\"} 1"),
        "{text}"
    );
    assert!(
        text.contains("skill_runner_sandbox_ready{check=\"landlock\"} 0"),
        "{text}"
    );
}

#[tokio::test]
async fn without_a_token_or_with_a_bad_one_nothing_is_looked_at() {
    let v = version();
    let state = state();
    let body = v.execute_body("exec-1", json!({}));
    let (code, _) = post(build_router(state.clone()), EXECUTE, None, &body).await;
    assert_eq!(code, StatusCode::UNAUTHORIZED);
    let wrong = mint(
        &state,
        &body,
        Some(&v.hash()),
        60,
        "a-different-secret-of-32-characters!!",
    );
    let (code, b) = post(build_router(state.clone()), EXECUTE, Some(&wrong), &body).await;
    assert_eq!(
        (code, b["error"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("unauthorized"))
    );
    let other_exec = mint(
        &state,
        &v.execute_body("exec-2", json!({})),
        Some(&v.hash()),
        60,
        TEST_SECRET,
    );
    let (code, _) = post(
        build_router(state.clone()),
        EXECUTE,
        Some(&other_exec),
        &body,
    )
    .await;
    assert_eq!(code, StatusCode::UNAUTHORIZED);
    let rs = v.run_script_body("exec-1", &session_key("s"), "scripts/echo.py", json!({}));
    let (code, _) = post(build_router(state), RUN_SCRIPT, None, &rs).await;
    assert_eq!(code, StatusCode::UNAUTHORIZED);
}

/// A token captured on the runner's network authorises the one request
/// it was minted for, once. Rewriting the body's tenant, skill or session
/// (or its arguments), replaying it, or using an `execute` token on
/// `run_script` is refused before anything is looked at.
#[tokio::test]
async fn a_token_is_bound_to_its_request_and_used_once() {
    let v = version();
    let state = state();
    let exec = fresh();
    let body = v.run_script_body(&exec, &session_key("a"), "scripts/echo.py", json!({"n": 1}));
    let token = mint(&state, &body, Some(&v.hash()), 60, TEST_SECRET);

    for (field, value) in [
        ("tenant_id", json!("tenant-victim")),
        ("skill_id", json!("skill-other")),
        ("session_id", json!(session_key("victim"))),
        ("args", json!({"n": 2})),
    ] {
        let mut rewritten = body.clone();
        rewritten[field] = value;
        let (code, b) = post(
            build_router(state.clone()),
            RUN_SCRIPT,
            Some(&token),
            &rewritten,
        )
        .await;
        assert_eq!(code, StatusCode::UNAUTHORIZED, "{field}: {b}");
        assert_eq!(b["error"], "unauthorized", "{field}");
    }

    // The genuine request is let through authentication (refused later only
    // because no sandbox is ready here) ...
    let (code, b) = post(build_router(state.clone()), RUN_SCRIPT, Some(&token), &body).await;
    assert_eq!(code, StatusCode::SERVICE_UNAVAILABLE, "{b}");
    assert_eq!(b["error"], "sandbox_unavailable");
    // ... once.
    let (code, b) = post(build_router(state.clone()), RUN_SCRIPT, Some(&token), &body).await;
    assert_eq!(
        (code, b["error"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("token_replayed")),
        "{b}"
    );

    // A token whose claims disagree with its (signed) body: each binding is
    // checked on its own, not only through the body hash.
    let exec = fresh();
    let (sa, sb) = (session_key("a"), session_key("b"));
    let body = v.run_script_body(&exec, &sa, "scripts/echo.py", json!({}));
    let sha = v.hash();
    for (tnt, skl, ses, what) in [
        ("tenant-victim", "skill-test", Some(sa.as_str()), "tenant"),
        ("tenant-test", "skill-other", Some(sa.as_str()), "skill"),
        ("tenant-test", "skill-test", Some(sb.as_str()), "session"),
        ("tenant-test", "skill-test", None, "session"),
    ] {
        let token = sign(
            &Claims {
                exec: &exec,
                tnt,
                skl,
                ses,
                sha: Some(&sha),
                bdy: Some(body_hash(&body)),
                aud: Some(state.instance.id()),
                exp: now() + 60,
            },
            TEST_SECRET,
        );
        let (code, b) = post(build_router(state.clone()), RUN_SCRIPT, Some(&token), &body).await;
        assert_eq!(code, StatusCode::UNAUTHORIZED, "{what}: {b}");
        assert!(
            b["message"].as_str().unwrap_or_default().contains(what),
            "{what}: {b}"
        );
    }

    // An execute token (no session) does not open run_script, and a
    // token without a body hash or valid for too long is refused.
    let exec = fresh();
    let exec_body = v.execute_body(&exec, json!({}));
    for claims in [
        Claims {
            exec: &exec,
            tnt: "tenant-test",
            skl: "skill-test",
            ses: None,
            sha: Some(&sha),
            bdy: None,
            aud: Some(state.instance.id()),
            exp: now() + 60,
        },
        Claims {
            exec: &exec,
            tnt: "tenant-test",
            skl: "skill-test",
            ses: None,
            sha: Some(&sha),
            bdy: Some(body_hash(&exec_body)),
            aud: Some(state.instance.id()),
            exp: now() + 3600,
        },
    ] {
        let token = sign(&claims, TEST_SECRET);
        let (code, b) = post(
            build_router(state.clone()),
            EXECUTE,
            Some(&token),
            &exec_body,
        )
        .await;
        assert_eq!(code, StatusCode::UNAUTHORIZED, "{b}");
    }
    let exec_token = mint(&state, &exec_body, Some(&sha), 60, TEST_SECRET);
    let mut as_run = v.run_script_body(&exec, &sa, "scripts/echo.py", json!({}));
    as_run["session_id"] = json!(sa);
    let (code, _) = post(
        build_router(state.clone()),
        RUN_SCRIPT,
        Some(&exec_token),
        &as_run,
    )
    .await;
    assert_eq!(code, StatusCode::UNAUTHORIZED);
}

/// A token is good at the one runner instance it was minted for. Another
/// replica, or this runner after a restart (a new instance), has no record of
/// its use, so it refuses the token outright: `421 token_wrong_instance`,
/// naming the instance that answered, before the body is looked at or the
/// token spent. A captured token replays nowhere.
#[tokio::test]
async fn a_token_for_another_runner_instance_is_refused_421_and_nothing_is_spent() {
    let v = version();
    let replica_a = state();
    let replica_b = state();
    assert_ne!(replica_a.instance.id(), replica_b.instance.id());
    for s in [&replica_a, &replica_b] {
        s.set_sandbox_status(all_passed());
    }
    let exec = fresh();
    let body = v.execute_body(&exec, json!({}));
    let for_a = mint(&replica_a, &body, Some(&v.hash()), 60, TEST_SECRET);
    // Used at A ...
    let (code, b) = post(
        build_router(replica_a.clone()),
        EXECUTE,
        Some(&for_a),
        &body,
    )
    .await;
    assert_ne!(code, StatusCode::UNAUTHORIZED, "{b}");
    assert_ne!(code, StatusCode::MISDIRECTED_REQUEST, "{b}");
    // ... replayed at B (another replica, or A after a restart): refused.
    let (code, b) = post(
        build_router(replica_b.clone()),
        EXECUTE,
        Some(&for_a),
        &body,
    )
    .await;
    assert_eq!(code, StatusCode::MISDIRECTED_REQUEST, "{b}");
    assert_eq!(b["error"], "token_wrong_instance");
    assert_eq!(b["instance"], replica_b.instance.id());
    // The refusal spent nothing: a token minted for B, for the same
    // execution, is let through authentication.
    let for_b = mint(&replica_b, &body, Some(&v.hash()), 60, TEST_SECRET);
    let (code, b) = post(
        build_router(replica_b.clone()),
        EXECUTE,
        Some(&for_b),
        &body,
    )
    .await;
    assert_ne!(code, StatusCode::UNAUTHORIZED, "{b}");
    assert_ne!(code, StatusCode::MISDIRECTED_REQUEST, "{b}");
    // A runner states its instance on /health.
    let (_, health) = get(build_router(replica_b.clone()), "/health").await;
    let health: Value = serde_json::from_str(&health).unwrap();
    assert_eq!(health["instance"], replica_b.instance.id());
}

/// The session is the Core Gateway's workspace key, `ws-` and 64 lowercase
/// hex digits, or the request is refused: a longer or other id could
/// otherwise name a folder of its own choosing.
#[tokio::test]
async fn a_session_that_is_not_a_workspace_key_is_refused_400() {
    let v = version();
    let state = state();
    state.set_sandbox_status(all_passed());
    let long = "s".repeat(500);
    let upper = session_key("a").to_uppercase();
    for session in ["session-a", "", long.as_str(), upper.as_str()] {
        let body = v.run_script_body(&fresh(), session, "scripts/echo.py", json!({}));
        let token = mint(&state, &body, Some(&v.hash()), 60, TEST_SECRET);
        let (code, b) = post(build_router(state.clone()), RUN_SCRIPT, Some(&token), &body).await;
        assert_eq!(code, StatusCode::BAD_REQUEST, "{session:?}: {b}");
        assert_eq!(b["error"], "session_id_invalid", "{session:?}");
    }
}

#[tokio::test]
async fn a_token_without_the_content_hash_is_refused_401() {
    let v = version();
    let state = state();
    state.set_sandbox_status(all_passed());
    for (path, body) in [
        (EXECUTE, v.execute_body(&fresh(), json!({}))),
        (
            RUN_SCRIPT,
            v.run_script_body(&fresh(), &session_key("s"), "scripts/echo.py", json!({})),
        ),
    ] {
        let token = mint(&state, &body, None, 60, TEST_SECRET);
        let (code, b) = post(build_router(state.clone()), path, Some(&token), &body).await;
        assert_eq!(code, StatusCode::UNAUTHORIZED, "{path}");
        assert_eq!(b["error"], "content_hash_missing", "{path}: {b}");
    }
}

/// Manifest format 2 only, and every file checked over its raw bytes and its
/// length: a format 1 manifest signed for itself, an asset with one byte
/// flipped and an asset one byte longer are each refused before anything
/// runs.
#[tokio::test]
async fn format_1_and_a_changed_asset_byte_or_length_are_refused() {
    let state = state();
    let v = version().binary_asset("assets/logo.bin", b"\x89PNG\x00\x01");
    let token = |sha: &str, body: &Value| mint(&state, body, Some(sha), 60, TEST_SECRET);

    let mut body = v.execute_body(&fresh(), json!({}));
    let v1 = format!(
        "brutor-skill-manifest 1\nskill_md {}\ndescription {}\nrisk_classes undeclared\n",
        brutor_skill_runner::manifest::sha256_hex(b"# test"),
        brutor_skill_runner::manifest::sha256_hex(b"test skill")
    );
    body["content_manifest"] = json!(v1);
    let sha = brutor_skill_runner::manifest::sha256_hex(v1.as_bytes());
    let (code, b) = post(
        build_router(state.clone()),
        EXECUTE,
        Some(&token(&sha, &body)),
        &body,
    )
    .await;
    assert_eq!(code, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        (b["error"].as_str(), b["line"].as_i64()),
        (Some("content_manifest_invalid"), Some(1))
    );

    use base64::Engine as _;
    let b64 = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
    for (bytes, reason) in [
        (&b"\x89PNG\x00\x00"[..], "digest"),
        (&b"\x89PNG\x00\x01\x00"[..], "length"),
    ] {
        let mut body = v.execute_body(&fresh(), json!({}));
        let i = body["assets"]
            .as_array()
            .unwrap()
            .iter()
            .position(|a| a["filename"] == "assets/logo.bin")
            .unwrap();
        body["assets"][i]["content"] = json!(b64(bytes));
        let (code, b) = post(
            build_router(state.clone()),
            EXECUTE,
            Some(&token(&v.hash(), &body)),
            &body,
        )
        .await;
        assert_eq!(code, StatusCode::UNPROCESSABLE_ENTITY, "{b}");
        assert_eq!(
            (
                b["error"].as_str(),
                b["path"].as_str(),
                b["reason"].as_str()
            ),
            (
                Some("content_file_mismatch"),
                Some("assets/logo.bin"),
                Some(reason)
            )
        );
    }
}

/// Every content refusal: its status, code and own fields. The
/// content checks come before the sandbox check: these hold with no sandbox.
#[tokio::test]
async fn content_refusals_have_their_documented_shapes() {
    let v = version();
    let state = state();
    let token = |sha: &str, body: &Value| mint(&state, body, Some(sha), 60, TEST_SECRET);

    // Another hash than the manifest's.
    let body = v.execute_body(&fresh(), json!({}));
    let (code, b) = post(
        build_router(state.clone()),
        EXECUTE,
        Some(&token(&"0".repeat(64), &body)),
        &body,
    )
    .await;
    assert_eq!(code, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(b["error"], "content_hash_mismatch");
    assert_eq!(b["expected"], "0".repeat(64));
    assert_eq!(b["computed"], v.hash());
    assert!(b["message"].is_string());

    // A manifest that does not parse, signed for itself.
    let mut body = v.execute_body(&fresh(), json!({}));
    let bad = v.manifest().replace("egress host", "egress hots");
    body["content_manifest"] = json!(bad);
    let sha = brutor_skill_runner::manifest::sha256_hex(bad.as_bytes());
    let (code, b) = post(
        build_router(state.clone()),
        EXECUTE,
        Some(&token(&sha, &body)),
        &body,
    )
    .await;
    assert_eq!(
        (code, b["error"].as_str()),
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            Some("content_manifest_invalid")
        )
    );
    // Line 13: the egress line, after the header, the ten fields and the
    // risk classes.
    assert_eq!(b["line"], 13);

    // A file that differs.
    let mut body = v.execute_body(&fresh(), json!({}));
    body["resources"][0]["content"] = json!("POLICY");
    let (code, b) = post(
        build_router(state.clone()),
        EXECUTE,
        Some(&token(&v.hash(), &body)),
        &body,
    )
    .await;
    assert_eq!(
        (code, b["error"].as_str()),
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            Some("content_file_mismatch")
        )
    );
    assert_eq!(
        (b["path"].as_str(), b["kind"].as_str(), b["reason"].as_str()),
        (
            Some("references/policy.md"),
            Some("resource"),
            Some("digest")
        )
    );

    // A file left out of run_script.
    let mut body = v.run_script_body(&fresh(), &session_key("s"), "scripts/echo.py", json!({}));
    body["assets"] = json!([]);
    let (code, b) = post(
        build_router(state.clone()),
        RUN_SCRIPT,
        Some(&token(&v.hash(), &body)),
        &body,
    )
    .await;
    assert_eq!(
        (code, b["error"].as_str()),
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            Some("content_file_mismatch")
        )
    );
    assert_eq!(
        (b["kind"].as_str(), b["reason"].as_str()),
        (Some("asset"), Some("missing"))
    );

    // A path out of normal form.
    let mut body = v.execute_body(&fresh(), json!({}));
    body["scripts"][0]["filename"] = json!("scripts/../../etc/passwd");
    let (code, b) = post(
        build_router(state.clone()),
        EXECUTE,
        Some(&token(&v.hash(), &body)),
        &body,
    )
    .await;
    assert_eq!(
        (code, b["error"].as_str()),
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            Some("content_path_refused")
        )
    );
    assert_eq!(
        (b["path"].as_str(), b["reason"].as_str()),
        (Some("scripts/../../etc/passwd"), Some("parent_segment"))
    );

    // A request without a manifest at all is not a request.
    let mut body = v.execute_body(&fresh(), json!({}));
    body.as_object_mut().unwrap().remove("content_manifest");
    let (code, _) = post(
        build_router(state.clone()),
        EXECUTE,
        Some(&token(&v.hash(), &body)),
        &body,
    )
    .await;
    assert!(code.is_client_error(), "{code}");
}

#[tokio::test]
async fn a_verified_request_is_refused_503_while_the_sandbox_is_not_ready() {
    let v = version();
    let state = state();
    let mut s = all_passed();
    s.checks.insert(
        "egress_blocked".into(),
        "fail: connected to 1.1.1.1:443".into(),
    );
    state.set_sandbox_status(s);
    for (path, body) in [
        (EXECUTE, v.execute_body(&fresh(), json!({}))),
        (
            RUN_SCRIPT,
            v.run_script_body(&fresh(), &session_key("s"), "scripts/echo.py", json!({})),
        ),
    ] {
        let token = mint(&state, &body, Some(&v.hash()), 60, TEST_SECRET);
        let (code, b) = post(build_router(state.clone()), path, Some(&token), &body).await;
        assert_eq!(code, StatusCode::SERVICE_UNAVAILABLE, "{path}");
        assert_eq!(b["error"], "sandbox_unavailable");
        // The message names the cause, so the Core Gateway's refusal does.
        assert_eq!(
            b["message"],
            "the runner's sandbox self-test has not passed; nothing runs until it does \
             (egress_blocked: connected to 1.1.1.1:443)"
        );
        let failed: BTreeMap<String, String> = serde_json::from_value(b["checks"].clone()).unwrap();
        assert_eq!(failed.keys().collect::<Vec<_>>(), vec!["egress_blocked"]);
    }
    let (_, text) = get(build_router(state), "/metrics").await;
    assert!(
        text.contains("skill_runner_executions_total{outcome=\"sandbox_unavailable\"} 2"),
        "{text}"
    );
}

/// One tenant cannot take every run slot, and a request that finds none
/// free in time is refused `503 runner_busy` without running.
#[tokio::test]
async fn a_request_without_a_free_slot_is_refused_busy() {
    let v = version();
    let mut state = state();
    state.set_sandbox_status(all_passed());
    state.queue_wait = std::time::Duration::from_millis(50);
    let held: Vec<_> = futures_slots(&state, "tenant-test", 2).await;
    let body = v.run_script_body(&fresh(), &session_key("s"), "scripts/echo.py", json!({}));
    let token = mint(&state, &body, Some(&v.hash()), 60, TEST_SECRET);
    let (code, b) = post(build_router(state.clone()), RUN_SCRIPT, Some(&token), &body).await;
    assert_eq!(
        (code, b["error"].as_str()),
        (StatusCode::SERVICE_UNAVAILABLE, Some("runner_busy")),
        "{b}"
    );
    assert_eq!(state.admission.running(), 2, "the tenant's two slots");
    drop(held);
    assert_eq!(state.admission.running(), 0);
    let (_, text) = get(build_router(state), "/metrics").await;
    assert!(
        text.contains("skill_runner_executions_total{outcome=\"runner_busy\"} 1"),
        "{text}"
    );
}

async fn futures_slots(
    state: &brutor_skill_runner::api::AppState,
    tenant: &str,
    n: usize,
) -> Vec<brutor_skill_runner::admission::Slot> {
    let mut held = Vec::new();
    for _ in 0..n {
        held.push(
            state
                .admission
                .slot(tenant, std::time::Duration::ZERO)
                .await
                .expect("a free slot"),
        );
    }
    held
}
