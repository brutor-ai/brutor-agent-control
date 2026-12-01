// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! An approval of a skill's script run is an approval of THAT script, of
//! that content (D-SEC-2).
//!
//! The skill's own hold (its execution mode, its argument band, an agent's
//! `skill_exec` grant) was bound to the skill and the script's arguments
//! only: `skills__run_script` did not tell the skill's gate which script it
//! runs. A person who approved `report.py {period: Q2}` therefore approved
//! `delete.py {period: Q2}` too. The hold now binds the script (as the
//! skill's manifest names it) and the version's content hash, and shows
//! both to the person who answers; the argument policy and an agent's grant
//! can name one script of a skill.

use axum::http::StatusCode;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use wiremock::matchers::method;
use wiremock::{Mock, MockServer};

use brutor_gateway_core::constants::system_server::agent_skill;

use crate::common;

const T: &str = "t-script-binding";
const RG: &str = "rg-script-binding";
const SKILL_ID: &str = "skill-script-binding";
const SKILL_NAME: &str = "ledger-script-binding";
const SERVER: &str = "ms-skills-script-binding";
const AGENT: &str = "agent-script-binding";

/// The runner's URL and secret are process state (`runner()` sets them):
/// each test holds this for its whole run, so `cargo test`, which runs one
/// binary's tests as threads of one process, never gives one test another's.
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn runner() -> MockServer {
    let runner = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(common::runner_answer(json!({
            "success": true, "output": "ran", "error": null, "script_results": {},
            "loaded_assets": {}, "loaded_resources": {}, "unresolved_refs": [],
            "duration_ms": 1.0
        })))
        .mount(&runner)
        .await;
    // SAFETY: nextest runs each test in its own process.
    unsafe {
        std::env::set_var("BRUTOR_SKILL_RUNNER_URL", runner.uri());
        std::env::set_var(
            "BRUTOR_SKILL_RUNNER_JWT_SECRET",
            "script-binding-runner-secret",
        );
    }
    brutor_gateway_core::env_vars::reload_for_tests();
    runner
}

/// The scripts the runner was asked to run, in order.
async fn ran(runner: &MockServer) -> Vec<String> {
    runner
        .received_requests()
        .await
        .unwrap_or_default()
        .iter()
        .filter_map(|r| serde_json::from_slice::<Value>(&r.body).ok())
        .map(|v| {
            v.pointer("/script/filename")
                .and_then(Value::as_str)
                .unwrap_or("?")
                .to_string()
        })
        .collect()
}

/// A published skill with two scripts. `approval` puts its runs on hold
/// for a person (the skill's own `approval_required`).
async fn topology(pool: &PgPool, approval: bool) -> String {
    common::seed_tenant(pool, T).await;
    common::seed_resource_group(pool, RG, T).await;
    common::seed_end_user(pool, 9861, T).await;
    common::add_direct_membership(pool, 9861, RG, T).await;
    common::seed_agent_skill_draft(
        pool,
        SKILL_ID,
        T,
        SKILL_NAME,
        "# Ledger\nKeeps books.",
        "Books",
    )
    .await;
    common::bind_skill_to_rg(pool, SKILL_ID, RG).await;
    if approval {
        common::require_approval_of_seeded_skill(pool, SKILL_ID).await;
    }
    for (id, file) in [
        ("scr-report", "scripts/report.py"),
        ("scr-delete", "scripts/delete.py"),
    ] {
        sqlx::query(
            "INSERT INTO agent_skill_scripts \
             (id, tenant_id, skill_id, filename, script_content, script_hash, language, \
              execution_mode) \
             VALUES ($1, $2, $3, $4, 'print(1)', 'h', 'PYTHON', 'SANDBOX'::scriptexecutionmode)",
        )
        .bind(id)
        .bind(T)
        .bind(SKILL_ID)
        .bind(file)
        .execute(pool)
        .await
        .expect("seed script");
    }
    common::publish_seeded_skill(pool, SKILL_ID).await;
    common::seed_mcp_server_with_base_url(pool, SERVER, T, "skills", agent_skill::BASE_URL).await;
    common::seed_server_config(pool, "sc-script-binding", T, SERVER).await;
    common::bind_server_config_to_rg(pool, "sc-script-binding", RG).await;
    common::seed_api_key(pool, T, RG, Some(9861), "k-script-binding").await
}

/// Whether a `skills__run_script` answer is the held answer (HTTP 200, a
/// tool result `skill_error_202: approval_required` with the envelope).
fn held(status: StatusCode, body: &Value) -> bool {
    status == StatusCode::OK
        && body["result"]["isError"] == json!(true)
        && body["result"]["content"][0]["text"]
            .as_str()
            .is_some_and(|t| t.starts_with("skill_error_202: approval_required"))
}

async fn content_hash(pool: &PgPool) -> String {
    sqlx::query_scalar("SELECT content_hash FROM agent_skills WHERE id = $1")
        .bind(SKILL_ID)
        .fetch_one(pool)
        .await
        .expect("content hash")
}

async fn run_script(
    pool: &PgPool,
    key: &str,
    script: &str,
    tokens: &[&str],
) -> (StatusCode, Value) {
    let app = common::build_mcp_proxy_app(common::build_test_state(pool.clone()));
    let mut req = common::build_post_request(
        &format!("/v1/proxy/mcp/{SERVER}"),
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
               "params": {"name": agent_skill::TOOL_RUN_SCRIPT, "arguments": {
                   "skill_name": SKILL_NAME, "script": script, "args": {"period": "Q2"}}}}),
        Some(key),
        Some(T),
    );
    for token in tokens {
        req.headers_mut()
            .append("X-Approval-Token", token.parse().expect("token"));
    }
    let resp = app.oneshot(req).await.expect("router call");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// The skill's held approvals: (id, status, call_arguments).
async fn skill_holds(pool: &PgPool) -> Vec<(String, String, Option<Value>)> {
    sqlx::query_as(
        "SELECT id, status, call_arguments FROM tool_approval_requests \
         WHERE tenant_id = $1 AND capability_type = 'skill_exec' ORDER BY created_at, id",
    )
    .bind(T)
    .fetch_all(pool)
    .await
    .expect("approvals")
}

async fn approve(pool: &PgPool, approval_id: &str, token: &str) {
    sqlx::query(
        "UPDATE tool_approval_requests \
         SET status = 'approved', approval_token = $2, resolved_at = now() WHERE id = $1",
    )
    .bind(approval_id)
    .bind(token)
    .execute(pool)
    .await
    .expect("approve");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_approval_of_one_script_does_not_run_another(pool: PgPool) {
    let _serial = SERIAL.lock().await;
    let runner = runner().await;
    let key = topology(&pool, true).await;

    let (status, body) = run_script(&pool, &key, "scripts/report.py", &[]).await;
    assert!(held(status, &body), "the run is held: {body}");
    let held = skill_holds(&pool).await;
    assert_eq!(held.len(), 1, "{held:?}");
    approve(&pool, &held[0].0, "tok-report").await;

    // The same skill, the same arguments, another script: not approved.
    let (status, body) = run_script(&pool, &key, "scripts/delete.py", &["tok-report"]).await;
    assert!(
        ran(&runner).await.is_empty(),
        "delete.py ran on report.py's approval: {body}"
    );
    assert!(
        status == StatusCode::OK && body["result"]["isError"] == json!(true),
        "delete.py was not refused: {body}"
    );
    let statuses: Vec<String> = skill_holds(&pool).await.into_iter().map(|h| h.1).collect();
    assert_eq!(
        statuses[0], "approved",
        "report.py's approval was spent: {statuses:?}"
    );

    // The approved script runs on it.
    let (status, body) = run_script(&pool, &key, "scripts/report.py", &["tok-report"]).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        ran(&runner).await,
        vec!["scripts/report.py".to_string()],
        "{body}"
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_person_asked_sees_the_script_and_the_content_hash(pool: PgPool) {
    let _serial = SERIAL.lock().await;
    let _runner = runner().await;
    let key = topology(&pool, true).await;
    let (status, body) = run_script(&pool, &key, "scripts/report.py", &[]).await;
    assert!(held(status, &body), "{body}");
    let held = skill_holds(&pool).await;
    let shown = held[0].2.clone().expect("the call a person is asked about");
    assert_eq!(shown["subject"]["script"], "scripts/report.py", "{shown}");
    assert_eq!(
        shown["subject"]["content_hash"],
        content_hash(&pool).await,
        "{shown}"
    );
    assert_eq!(shown["subject"]["skill_id"], SKILL_ID, "{shown}");
    assert_eq!(shown["subject"]["version"], "1.0.0", "{shown}");
    assert_eq!(shown["arguments"], json!({"period": "Q2"}), "{shown}");
}

/// A per-script rule: an agent allowed the skill is refused one of its
/// scripts by a grant on that script (strictest wins), and an argument
/// policy on that script holds it while the other script runs.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_grant_and_an_argument_policy_can_name_one_script(pool: PgPool) {
    let _serial = SERIAL.lock().await;
    let runner = runner().await;
    let key = topology(&pool, false).await;
    sqlx::query(
        "INSERT INTO agent_identities (id, tenant_id, name, source, enabled, status, default_deny) \
         VALUES ($1, $2, $1, 'manual', true, 'active', true)",
    )
    .bind(AGENT)
    .bind(T)
    .execute(&pool)
    .await
    .expect("agent");
    for (id, target, effect) in [
        ("g-skill", SKILL_ID.to_string(), "allow"),
        ("g-delete", format!("{SKILL_ID}/scripts/delete.py"), "deny"),
        ("g-mcp", format!("{SERVER}/*"), "allow"),
    ] {
        let action = if id == "g-mcp" {
            "mcp_tool"
        } else {
            "skill_exec"
        };
        sqlx::query(
            "INSERT INTO agent_grants (id, tenant_id, agent_id, action_type, target, effect, enabled) \
             VALUES ($1, $2, $3, $4, $5, $6, true)",
        )
        .bind(id)
        .bind(T)
        .bind(AGENT)
        .bind(action)
        .bind(target)
        .bind(effect)
        .execute(&pool)
        .await
        .expect("grant");
    }
    sqlx::query("UPDATE api_keys SET agent_id = $1 WHERE tenant_id = $2")
        .bind(AGENT)
        .bind(T)
        .execute(&pool)
        .await
        .expect("bind key");

    let (_, body) = run_script(&pool, &key, "scripts/delete.py", &[]).await;
    assert!(ran(&runner).await.is_empty(), "a denied script ran: {body}");
    let (status, body) = run_script(&pool, &key, "scripts/report.py", &[]).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(ran(&runner).await.len(), 1, "{body}");

    // An argument policy on report.py alone holds it.
    sqlx::query(
        "INSERT INTO argument_policies \
         (id, tenant_id, name, surface, target, argument_key, analyzer, analyzer_config, rules, \
          enabled, severity, created_at, updated_at) \
         VALUES ('ap-report', $1, 'ap-report', 'skill_input', $2, '*', 'json', NULL, $3::jsonb, \
                 true, 'warn', now(), now())",
    )
    .bind(T)
    .bind(format!("{SKILL_NAME}/scripts/report.py"))
    .bind(
        json!([{"deny_if": "field_present", "values": ["period"], "severity": "approval_required",
                "message": "report.py needs a person"}])
        .to_string(),
    )
    .execute(&pool)
    .await
    .expect("policy");
    sqlx::query(
        "INSERT INTO resource_group_argument_policies (resource_group_id, argument_policy_id) \
         VALUES ($1, 'ap-report')",
    )
    .bind(RG)
    .execute(&pool)
    .await
    .expect("bind policy");
    let (status, body) = run_script(&pool, &key, "scripts/report.py", &[]).await;
    assert!(held(status, &body), "report.py is held: {body}");
    assert_eq!(ran(&runner).await.len(), 1, "{body}");
}
