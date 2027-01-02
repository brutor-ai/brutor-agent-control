// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Skill evidence, skill content in the log, and the contract check, through
//! the real Agent Skills system server (ASSURE-01, BEH-03).
//!
//! * A `skills__read_resource` row used to store the whole resource as its
//!   response body, and a `skills__run_script` row the script's arguments.
//!   Skill content is now stored only when the tenant's retention policy
//!   says `store_skill_content: true`. The plant (a marker in the resource
//!   and the arguments) is found when the setting is on, so the "not found"
//!   default is not vacuous.
//! * Every row of a skill use carries the skill's typed facts (version,
//!   content hash, delivery, event, contract verdict).
//! * A version the AI System's active contract does not declare is flagged,
//!   and refused when the contract refuses undeclared versions.

use axum::body::Body;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use brutor_gateway_core::constants::system_server::agent_skill as ask;
use brutor_gateway_core::services::SharedState;

use super::common;

const T: &str = "t-skevi";
const SYS: &str = "sys-skevi";
const SKILL: &str = "sk-skevi";
const SKILL_NAME: &str = "skevi-skill";
const SERVER: &str = "system-agent-skill-server-t-skevi";
const PLANT: &str = "PLANTED-SKILL-CONTENT-4c9e";

/// An AI System with one published skill (a resource holding the plant,
/// a script) and the Agent Skills server, behind one key.
async fn topology(pool: &PgPool) -> String {
    common::seed_tenant(pool, T).await;
    common::seed_ai_system(pool, SYS, T, Some("agent")).await;
    common::seed_end_user(pool, 9911, T).await;
    common::add_direct_membership(pool, 9911, SYS, T).await;
    common::seed_agent_skill_draft(
        pool,
        SKILL,
        T,
        SKILL_NAME,
        "# Skill\nReads notes.",
        "A skill",
    )
    .await;
    sqlx::query(
        "INSERT INTO agent_skill_resources \
         (id, tenant_id, skill_id, resource_type, filename, content, content_hash) \
         VALUES ('res-skevi', $1, $2, 'REFERENCE'::skillresourcetype, 'notes.md', $3, 'h')",
    )
    .bind(T)
    .bind(SKILL)
    .bind(format!("The notes: {PLANT}"))
    .execute(pool)
    .await
    .expect("resource");
    sqlx::query(
        "INSERT INTO agent_skill_scripts \
         (id, tenant_id, skill_id, filename, script_content, script_hash, language, execution_mode) \
         VALUES ('scr-skevi', $1, $2, 'run.py', 'print(1)', 'h', 'PYTHON', \
                 'SANDBOX'::scriptexecutionmode)",
    )
    .bind(T)
    .bind(SKILL)
    .execute(pool)
    .await
    .expect("script");
    common::publish_seeded_skill(pool, SKILL).await;
    common::bind_skill_to_rg(pool, SKILL, SYS).await;
    common::seed_mcp_server_with_base_url(pool, SERVER, T, "skills", ask::BASE_URL).await;
    common::seed_server_config(pool, "sc-skevi", T, SERVER).await;
    common::bind_server_config_to_rg(pool, "sc-skevi", SYS).await;
    common::seed_api_key(pool, T, SYS, Some(9911), "skevi-key").await
}

async fn content_hash(pool: &PgPool) -> String {
    let (h,): (Option<String>,) =
        sqlx::query_as("SELECT content_hash FROM agent_skills WHERE id = $1")
            .bind(SKILL)
            .fetch_one(pool)
            .await
            .expect("skill");
    h.expect("a published skill has a content hash")
}

async fn set_retention(pool: &PgPool, policy: Value) {
    sqlx::query("UPDATE tenants SET data_retention = $2 WHERE id = $1")
        .bind(T)
        .bind(policy)
        .execute(pool)
        .await
        .expect("retention");
    brutor_gateway_core::services::data_retention::invalidate(T);
}

/// An active contract for the system whose skills section is `skills`.
async fn contract(pool: &PgPool, id: &str, skills: Value, enforce: bool) {
    let mut ai_system = json!({"id": SYS, "name": SYS});
    if enforce {
        ai_system["enforce_declared_skills"] = json!(true);
    }
    sqlx::query(
        "INSERT INTO ai_system_contracts \
         (id, tenant_id, ai_system_id, version, contract_hash, resolved_closure, status) \
         VALUES ($1, $2, $3, 1, $4, $5, 'active')",
    )
    .bind(id)
    .bind(T)
    .bind(SYS)
    .bind("ab".repeat(32))
    .bind(json!({"schema_version": 5, "ai_system": ai_system,
                 "composition": {"skills": skills}}))
    .execute(pool)
    .await
    .expect("contract");
}

fn call(tool: &str, arguments: Value, key: &str) -> axum::http::Request<Body> {
    common::build_post_request(
        &format!("/v1/proxy/mcp/{SERVER}"),
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
               "params": {"name": tool, "arguments": arguments}}),
        Some(key),
        Some(T),
    )
}

async fn send(state: &SharedState, req: axum::http::Request<Body>) -> String {
    let resp = common::build_mcp_proxy_app(state.clone())
        .oneshot(req)
        .await
        .expect("router call");
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    String::from_utf8_lossy(&bytes).to_string()
}

fn read(key: &str) -> axum::http::Request<Body> {
    call(
        ask::TOOL_READ_RESOURCE,
        json!({"skill_name": SKILL_NAME, "path": "notes.md"}),
        key,
    )
}

fn run(key: &str) -> axum::http::Request<Body> {
    call(
        ask::TOOL_RUN_SCRIPT,
        json!({"skill_name": SKILL_NAME, "script": "run.py", "args": {"note": PLANT}}),
        key,
    )
}

#[derive(Debug)]
struct Row {
    request: Option<String>,
    response: Option<String>,
    response_hash: Option<String>,
    subtype: Option<String>,
    status: Option<i32>,
    meta: Option<Value>,
}

/// request, response, response hash, subtype, status, custom_metadata.
type RowColumns = (
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<i32>,
    Option<Value>,
);

/// The row the call wrote (the one MCP row of a skill call).
async fn row(pool: &PgPool, tool: &str) -> Row {
    for _ in 0..100 {
        let r: Option<RowColumns> = sqlx::query_as(
            "SELECT request_body_preview, response_body_preview, response_content_hash, \
                    proxy_subtype, http_status_code, custom_metadata \
               FROM proxy_logs WHERE tenant_id = $1 AND mcp_capability_name = $2 \
              ORDER BY timestamp DESC LIMIT 1",
        )
        .bind(T)
        .bind(tool)
        .fetch_optional(pool)
        .await
        .expect("proxy_logs");
        if let Some((request, response, response_hash, subtype, status, meta)) = r {
            return Row {
                request,
                response,
                response_hash,
                subtype,
                status,
                meta,
            };
        }
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
    }
    panic!("the {tool} row never landed");
}

fn stored(r: &Row) -> String {
    format!(
        "{}{}",
        r.request.as_deref().unwrap_or(""),
        r.response.as_deref().unwrap_or("")
    )
}

// -- Skill content in the log: none by default ------------------------------

#[sqlx::test]
async fn a_read_resource_row_stores_no_skill_content_by_default(pool: PgPool) {
    let key = topology(&pool).await;
    let state = common::build_test_state(pool.clone());
    let body = send(&state, read(&key)).await;
    assert!(
        body.contains(PLANT),
        "the caller is served the resource: {body}"
    );
    let r = row(&pool, ask::TOOL_READ_RESOURCE).await;
    assert!(
        !stored(&r).contains(PLANT),
        "the resource's content was stored in the log: {r:?}"
    );
    assert_eq!(r.response, None);
    assert!(
        r.response_hash.is_some(),
        "the row still proves what it returned"
    );
}

#[sqlx::test]
async fn a_run_script_row_stores_no_script_arguments_by_default(pool: PgPool) {
    let key = topology(&pool).await;
    let state = common::build_test_state(pool.clone());
    send(&state, run(&key)).await;
    let r = row(&pool, ask::TOOL_RUN_SCRIPT).await;
    assert!(
        !stored(&r).contains(PLANT),
        "the script's arguments were stored in the log: {r:?}"
    );
    // Nor on the execution it recorded.
    let ctx: Vec<(Option<Value>, Option<String>)> = sqlx::query_as(
        "SELECT execution_context, skill_content_hash FROM agent_skill_executions \
          WHERE tenant_id = $1",
    )
    .bind(T)
    .fetch_all(&pool)
    .await
    .expect("executions");
    for (c, h) in &ctx {
        assert!(
            !c.as_ref()
                .map(Value::to_string)
                .unwrap_or_default()
                .contains(PLANT),
            "the execution recorded the arguments: {c:?}"
        );
        assert_eq!(h.as_deref(), Some(content_hash(&pool).await.as_str()));
    }
}

/// The plant is findable: with the setting on, the same rows hold it.
#[sqlx::test]
async fn with_store_skill_content_on_the_plant_is_stored(pool: PgPool) {
    let key = topology(&pool).await;
    set_retention(&pool, json!({"store_skill_content": true})).await;
    let state = common::build_test_state(pool.clone());
    send(&state, read(&key)).await;
    let r = row(&pool, ask::TOOL_READ_RESOURCE).await;
    assert!(stored(&r).contains(PLANT), "{r:?}");
    send(&state, run(&key)).await;
    let r = row(&pool, ask::TOOL_RUN_SCRIPT).await;
    assert!(r.request.as_deref().unwrap_or("").contains(PLANT), "{r:?}");
}

// -- ASSURE-01: the skill's facts on its row ---------------------------------

#[sqlx::test]
async fn a_skill_row_carries_the_version_digest_and_event(pool: PgPool) {
    let key = topology(&pool).await;
    let state = common::build_test_state(pool.clone());
    send(&state, read(&key)).await;
    let r = row(&pool, ask::TOOL_READ_RESOURCE).await;
    let s = &r.meta.as_ref().expect("custom_metadata")["skill"];
    assert_eq!(s["v"], 1);
    assert_eq!(s["skill_id"], SKILL);
    assert_eq!(s["version"], "1.0.0");
    assert_eq!(s["content_hash"], content_hash(&pool).await);
    assert_eq!(s["delivery_mode"], "remote_exec");
    assert_eq!(s["event"], "retrieval");
    // No contract governs the system yet.
    assert_eq!(s["conformance"], "not_governed");
    assert!(s.get("activation_id").is_none());
}

// -- BEH-03: the contract check ----------------------------------------------

/// Whichever read of the caller's group fails, the call is refused. Read as
/// "no group", the lookup before the contract skipped it, and the tool served
/// what the contract refuses.
#[sqlx::test]
async fn a_group_that_cannot_be_read_never_skips_the_contract(pool: PgPool) {
    let key = topology(&pool).await;
    contract(
        &pool,
        "ctr-skevi-lookup",
        json!([{"id": SKILL, "name": SKILL_NAME, "version": "1.0.0",
                "content_hash": "0".repeat(64)}]),
        true,
    )
    .await;
    for tool in [
        ask::TOOL_READ_RESOURCE,
        ask::TOOL_RUN_SCRIPT,
        ask::TOOL_LOAD,
    ] {
        let mut lookup_failed = false;
        for works in 0..12 {
            common::break_the_reads_of_a_keys_group(&pool, works).await;
            let state = common::build_test_state(pool.clone());
            let req = match tool {
                ask::TOOL_READ_RESOURCE => read(&key),
                ask::TOOL_RUN_SCRIPT => run(&key),
                _ => call(tool, json!({"skill_name": SKILL_NAME}), &key),
            };
            let body = send(&state, req).await;
            lookup_failed |= body.contains("The skills store could not be read; retry");
            assert!(
                // Refused by the read that failed, in the words of its gate,
                // or by the contract.
                body.contains("could not be read")
                    || body.contains("cannot be read right now")
                    || body.contains("not declared"),
                "{tool}, {works} reads work: {body}"
            );
            assert!(!body.contains(PLANT), "{tool}: content served: {body}");
        }
        assert!(lookup_failed, "{tool}: the lookup itself never failed");
    }
}

#[sqlx::test]
async fn a_declared_version_is_served_and_says_so(pool: PgPool) {
    let key = topology(&pool).await;
    let h = content_hash(&pool).await;
    contract(
        &pool,
        "ctr-skevi-ok",
        json!([{"id": SKILL, "name": SKILL_NAME, "version": "1.0.0", "content_hash": h}]),
        true,
    )
    .await;
    let state = common::build_test_state(pool.clone());
    let body = send(&state, read(&key)).await;
    assert!(body.contains(PLANT), "{body}");
    let r = row(&pool, ask::TOOL_READ_RESOURCE).await;
    assert_eq!(r.meta.as_ref().unwrap()["skill"]["conformance"], "declared");
}

#[sqlx::test]
async fn an_undeclared_version_is_flagged_and_served_when_not_enforced(pool: PgPool) {
    let key = topology(&pool).await;
    contract(
        &pool,
        "ctr-skevi-flag",
        json!([{"id": "sk-old", "name": SKILL_NAME, "version": "0.9.0",
                "content_hash": "0".repeat(64)}]),
        false,
    )
    .await;
    let state = common::build_test_state(pool.clone());
    let body = send(&state, read(&key)).await;
    assert!(body.contains(PLANT), "served: {body}");
    let r = row(&pool, ask::TOOL_READ_RESOURCE).await;
    let s = &r.meta.as_ref().unwrap()["skill"];
    assert_eq!(s["conformance"], "undeclared");
    assert_eq!(s["reason"], "version");
}

#[sqlx::test]
async fn an_undeclared_version_is_refused_when_the_contract_enforces(pool: PgPool) {
    let key = topology(&pool).await;
    contract(
        &pool,
        "ctr-skevi-enf",
        json!([{"id": SKILL, "name": SKILL_NAME, "version": "1.0.0",
                "content_hash": "0".repeat(64)}]),
        true,
    )
    .await;
    let state = common::build_test_state(pool.clone());
    for (tool, req) in [
        (ask::TOOL_READ_RESOURCE, read(&key)),
        (ask::TOOL_RUN_SCRIPT, run(&key)),
        (
            ask::TOOL_LOAD,
            call(ask::TOOL_LOAD, json!({"skill_name": SKILL_NAME}), &key),
        ),
    ] {
        let body = send(&state, req).await;
        assert!(!body.contains(PLANT), "{tool}: content served: {body}");
        assert!(body.contains("not declared"), "{tool}: {body}");
        let r = row(&pool, tool).await;
        assert_eq!(
            r.subtype.as_deref(),
            Some("skill_contract_undeclared"),
            "{tool}: {r:?}"
        );
        assert_eq!(r.status, Some(403), "{tool}");
        let s = &r.meta.as_ref().unwrap()["skill"];
        assert_eq!(s["conformance"], "undeclared", "{tool}");
        assert_eq!(s["reason"], "content_hash", "{tool}");
    }
    // Nothing ran.
    let (n,): (i64,) =
        sqlx::query_as("SELECT count(*) FROM agent_skill_executions WHERE tenant_id = $1")
            .bind(T)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(n, 0, "an undeclared version was executed");
}
