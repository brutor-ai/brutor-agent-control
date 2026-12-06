// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! A skill runner whose sandbox self-test fails takes down skills, and
//! nothing else.
//!
//! The case: the first run of the Community package on a Mac whose Docker
//! Desktop kernel (6.10.11) has no Landlock. The runner's self-test failed
//! every check, `/health` answered 503, and the core gateway, which waited
//! for the runner's health, never started: no LLM, MCP or A2A traffic was
//! governed. The gateway now starts beside the runner, and with the runner
//! planted here (it answers as the real one does when its sandbox is not
//! ready):
//!
//! * a skill script is refused, fail-closed: `sandbox_unavailable`, 503,
//!   with the runner's cause and its remedy in the caller's text and on the
//!   execution's record;
//! * the gateway's health detail says `skill_runner: unavailable` with the
//!   cause, which the Control Plane shows;
//! * a runner that does not answer at all is `unreachable`.

use std::time::Duration;

use axum::http::StatusCode;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use brutor_gateway_core::constants::system_server::agent_skill;

use crate::common;

const T: &str = "t-runner-down";
const RG: &str = "rg-runner-down";

/// `BRUTOR_SKILL_RUNNER_URL` is process-wide.
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// The reason a runner on a kernel without Landlock gives for every check.
const NO_LANDLOCK: &str = "the self-test reported nothing (exit 125): sandbox confinement \
    failed: landlock: this kernel has no Landlock (or it is not enabled: add landlock to the \
    lsm= boot parameter), below the native backend's floor of ABI 3 (Linux 6.2): without it \
    truncate(2) is not confined and a script could truncate another run's or tenant's files; \
    run the runner on Linux 6.2 or later, or use the gvisor backend \
    (BRUTOR_SKILL_RUNNER_SANDBOX_BACKEND=gvisor)";

/// A runner whose sandbox is not ready: `/health` 503 with its checks, and
/// every execution refused `sandbox_unavailable`, as the runner answers.
async fn runner_without_a_sandbox() -> MockServer {
    let runner = MockServer::start().await;
    let checks = json!({
        "landlock": format!("fail: {NO_LANDLOCK}"),
        "filesystem_confined": format!("fail: {NO_LANDLOCK}"),
    });
    Mock::given(method("GET"))
        .and(path("/health"))
        .respond_with(ResponseTemplate::new(503).set_body_json(json!({
            "status": "unavailable",
            "instance": "ri-planted",
            "sandbox": {"backend": "native",
                        "memory_limit": {"mechanism": "rlimit", "detail": "read-only"},
                        "checks": checks, "checked_at": "2026-12-02T10:00:00Z"}
        })))
        .mount(&runner)
        .await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(503).set_body_json(json!({
            "error": "sandbox_unavailable",
            "message": format!(
                "the runner's sandbox self-test has not passed; nothing runs until it does \
                 (filesystem_confined, landlock: {NO_LANDLOCK})"
            ),
            "checks": checks,
        })))
        .mount(&runner)
        .await;
    point_at(&runner.uri());
    runner
}

fn point_at(url: &str) {
    // SAFETY: the tests of this module hold SERIAL while they set it.
    unsafe {
        std::env::set_var("BRUTOR_SKILL_RUNNER_URL", url);
        std::env::set_var(
            "BRUTOR_SKILL_RUNNER_JWT_SECRET",
            "runner-down-secret-32-characters-long",
        );
    }
    brutor_gateway_core::env_vars::reload_for_tests();
}

async fn topology(pool: &PgPool) -> String {
    common::seed_tenant(pool, T).await;
    common::seed_resource_group(pool, RG, T).await;
    common::seed_end_user(pool, 9410, T).await;
    common::add_direct_membership(pool, 9410, RG, T).await;
    common::seed_mcp_server_with_base_url(pool, "ms-skills-rd", T, "skills", agent_skill::BASE_URL)
        .await;
    common::seed_server_config(pool, "sc-skills-rd", T, "ms-skills-rd").await;
    common::bind_server_config_to_rg(pool, "sc-skills-rd", RG).await;
    common::seed_agent_skill_draft(pool, "sk-rd", T, "report-rd", "# report", "Reports").await;
    common::bind_skill_to_rg(pool, "sk-rd", RG).await;
    sqlx::query(
        "INSERT INTO agent_skill_scripts \
         (id, tenant_id, skill_id, filename, script_content, script_hash, language, execution_mode) \
         VALUES ('scr-rd', $1, 'sk-rd', 'report.py', 'print(1)', 'h', 'PYTHON', \
                 'SANDBOX'::scriptexecutionmode)",
    )
    .bind(T)
    .execute(pool)
    .await
    .expect("seed script");
    common::publish_seeded_skill(pool, "sk-rd").await;
    common::seed_api_key(pool, T, RG, Some(9410), "k-runner-down").await
}

async fn run_script(pool: &PgPool, key: &str) -> Value {
    let app = common::build_mcp_proxy_app(common::build_test_state(pool.clone()));
    let req = common::build_post_request(
        "/v1/proxy/mcp/ms-skills-rd",
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
               "params": {"name": agent_skill::TOOL_RUN_SCRIPT,
                          "arguments": {"skill_name": "report-rd", "script": "report.py",
                                        "args": {}}}}),
        Some(key),
        Some(T),
    );
    let resp = app.oneshot(req).await.expect("router call");
    assert_eq!(resp.status(), StatusCode::OK, "MCP transport answers 200");
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    serde_json::from_slice(&bytes).expect("json-rpc body")
}

async fn audit_status(pool: &PgPool) -> i32 {
    for _ in 0..100 {
        if let Some((status,)) = sqlx::query_as::<_, (i32,)>(
            "SELECT http_status_code FROM proxy_logs WHERE tenant_id = $1",
        )
        .bind(T)
        .fetch_optional(pool)
        .await
        .expect("proxy_logs")
        {
            return status;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("no audit row");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_script_is_refused_with_the_runner_s_cause_and_remedy(pool: PgPool) {
    let _serial = SERIAL.lock().await;
    let runner = runner_without_a_sandbox().await;
    let key = topology(&pool).await;

    let result = run_script(&pool, &key).await;
    assert_eq!(
        result.pointer("/result/isError"),
        Some(&Value::Bool(true)),
        "{result}"
    );
    let text = result
        .pointer("/result/content/0/text")
        .and_then(Value::as_str)
        .expect("the refusal's text");
    assert!(
        text.starts_with("Agent Skill scripts are refused (sandbox_unavailable), so nothing ran"),
        "{text}"
    );
    // Whole: the cause and both remedies, never cut before them.
    assert!(text.contains("Linux 6.2 or later"), "{text}");
    assert!(
        text.contains("(BRUTOR_SKILL_RUNNER_SANDBOX_BACKEND=gvisor)"),
        "{text}"
    );
    assert!(text.contains("System Operations, Overview"), "{text}");

    // The call reached the runner (the runner is the authority on its
    // sandbox) and nothing ran: the execution failed with the code.
    let posts = runner
        .received_requests()
        .await
        .unwrap_or_default()
        .iter()
        .filter(|r| r.method.as_str() == "POST")
        .count();
    assert_eq!(posts, 1);
    let (error_type, message): (String, String) = sqlx::query_as(
        "SELECT error_type, error_message FROM agent_skill_executions WHERE tenant_id = $1",
    )
    .bind(T)
    .fetch_one(&pool)
    .await
    .expect("the execution");
    assert_eq!(error_type, "sandbox_unavailable");
    assert!(
        message.contains("(BRUTOR_SKILL_RUNNER_SANDBOX_BACKEND=gvisor)"),
        "{message}"
    );
    // Unavailable, not a bad gateway.
    assert_eq!(audit_status(&pool).await, 503);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_health_detail_says_the_runner_is_unavailable_and_why(pool: PgPool) {
    let _serial = SERIAL.lock().await;
    let _runner = runner_without_a_sandbox().await;
    let state = common::build_test_state(pool.clone());
    let app = brutor_gateway_core::app::router(state.clone()).expect("router");

    let (status, health) = common::health_detail(&state, &app, "/health").await;
    assert_eq!(status, StatusCode::OK, "{health}");
    let runner = &health["components"]["skill_runner"];
    assert_eq!(runner["state"], "unavailable", "{health}");
    let detail = runner["detail"].as_str().expect("detail");
    // Every check of this runner fails for one reason: said once, not after
    // the name of every check.
    assert!(
        detail.starts_with("every check failed for one reason: the self-test reported nothing"),
        "one reason for every check, once: {detail}"
    );
    assert_eq!(detail.matches("Linux 6.2 or later").count(), 1, "{detail}");
    assert!(
        runner["effect"]
            .as_str()
            .expect("effect")
            .contains("LLM, MCP and A2A")
    );
    // The runner does not decide the gateway's own status.
    assert_ne!(health["status"], "unknown");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_runner_that_does_not_answer_is_unreachable_without_its_address(pool: PgPool) {
    let _serial = SERIAL.lock().await;
    let closed = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = closed.local_addr().expect("addr").port();
    drop(closed);
    point_at(&format!("http://127.0.0.1:{port}"));
    let state = common::build_test_state(pool.clone());
    let app = brutor_gateway_core::app::router(state.clone()).expect("router");

    let (_, health) = common::health_detail(&state, &app, "/health").await;
    let runner = &health["components"]["skill_runner"];
    assert_eq!(runner["state"], "unreachable", "{health}");
    assert!(!runner.to_string().contains(&port.to_string()), "{runner}");
}
