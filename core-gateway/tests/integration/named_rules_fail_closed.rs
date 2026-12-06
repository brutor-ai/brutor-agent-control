// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Rules that name what they govern by its name, through the real routes.
//!
//! * An envelope's per-action cap on `skill:<name>` counted one version's
//!   steps (its key resolved to one arbitrary version's id): a call of
//!   another version ran uncapped. It counts every version of the name.
//! * An envelope term or an enforced run policy naming an MCP server by a
//!   name the tenant no longer has (the server renamed) matched nothing,
//!   and the server's calls ran uncapped, unjudged. Such a rule now refuses
//!   (fail closed): the term every step of its surface, the policy every
//!   step of its family.
//! * An `llm_call` deny grant on a Model's name was matched against the
//!   provider model name only, so beside an allow of `*` the model was
//!   served. A grant on a Model's name now decides that Model.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::json;
use sqlx::PgPool;
use tower::ServiceExt;

use super::run_actions;
use super::run_controls_parity::{self as rc, Caller, SKILL, Surface, T};
use crate::common;

async fn grant(pool: &PgPool, id: &str, action_type: &str, target: &str, effect: &str) {
    sqlx::query(
        "INSERT INTO agent_grants (id, tenant_id, agent_id, action_type, target, effect, enabled) \
         VALUES ($1, $2, $3, $4, $5, $6, true)",
    )
    .bind(id)
    .bind(T)
    .bind(crate::run_controls_parity::agent())
    .bind(action_type)
    .bind(target)
    .bind(effect)
    .execute(pool)
    .await
    .expect("grant");
}

async fn send(pool: &PgPool, surface: Surface, req: Request<Body>) -> (StatusCode, String) {
    let state = run_actions::replica(pool).await;
    let resp = rc::app(&state, surface).oneshot(req).await.expect("router");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

fn skill_req(key: &str, id: &str, run: &str) -> Request<Body> {
    let mut req = common::build_post_request(
        "/v1/proxy/skills/execute",
        json!({"skill_id": id, "input_params": {"period": "Q2"}}),
        Some(key),
        Some(T),
    );
    req.headers_mut().insert(
        "x-brutor-run-id",
        common::process_run(run).parse().expect("run"),
    );
    req
}

async fn rename_server(pool: &PgPool) {
    sqlx::query("UPDATE mcp_servers SET name = 'renamedsrv' WHERE id = 'ms-rcpar'")
        .execute(pool)
        .await
        .expect("rename");
    brutor_gateway_core::services::run_budget::invalidate_call_caps();
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_skill_cap_counts_every_version_of_the_skill(pool: PgPool) {
    let up = run_actions::upstream(0).await;
    let key = run_actions::world(&pool, &up, Caller::ApiKey, "rg-nrf-skill").await;
    sqlx::query(
        "INSERT INTO agent_skills SELECT (jsonb_populate_record(NULL::agent_skills, \
           to_jsonb(s) || jsonb_build_object('id', 'sk-rcpar-v2', 'version', '2.0.0'))).* \
         FROM agent_skills s WHERE id = $1",
    )
    .bind(SKILL)
    .execute(&pool)
    .await
    .expect("a second version");
    common::bind_skill_to_rg(&pool, "sk-rcpar-v2", "rg-nrf-skill").await;
    common::set_rg_operating_envelope(
        &pool,
        "rg-nrf-skill",
        json!({"max_calls_per_action_per_run": {"skill:rcpar-skill": 1}}),
    )
    .await;
    let (first, body) = send(
        &pool,
        Surface::Skill,
        skill_req(&key, SKILL, "run-nrf-skill"),
    )
    .await;
    assert!(first.is_success(), "{first} {body}");
    let (second, body) = send(
        &pool,
        Surface::Skill,
        skill_req(&key, "sk-rcpar-v2", "run-nrf-skill"),
    )
    .await;
    assert_eq!(second, StatusCode::TOO_MANY_REQUESTS, "{body}");
    assert!(
        body.contains("max_calls_per_action_per_run[skill:rcpar-skill] (1) reached"),
        "{body}"
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_envelope_term_naming_a_server_the_tenant_no_longer_has_refuses(pool: PgPool) {
    let up = run_actions::upstream(0).await;
    let key = run_actions::world(&pool, &up, Caller::ApiKey, "rg-nrf-env").await;
    common::set_rg_operating_envelope(
        &pool,
        "rg-nrf-env",
        json!({"max_calls_per_action_per_run": {"mcp:rcparsrv/do_thing": 5}}),
    )
    .await;
    let (status, body) = send(
        &pool,
        Surface::Mcp,
        run_actions::request(Surface::Mcp, &key, "run-nrf-env-1"),
    )
    .await;
    assert!(
        status.is_success(),
        "named, the server is capped, not refused: {status} {body}"
    );
    rename_server(&pool).await;
    let (status, body) = send(
        &pool,
        Surface::Mcp,
        run_actions::request(Surface::Mcp, &key, "run-nrf-env-2"),
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
    assert!(
        body.contains("[mcp:rcparsrv/do_thing] names nothing in the tenant"),
        "{body}"
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_enforced_run_policy_naming_a_server_the_tenant_no_longer_has_refuses(pool: PgPool) {
    let up = run_actions::upstream(0).await;
    let key = run_actions::world(&pool, &up, Caller::ApiKey, "rg-nrf-rp").await;
    common::make_ai_system(&pool, "rg-nrf-rp", Some("agent")).await;
    rename_server(&pool).await;
    let rule = json!({
        "id": "verify-first", "kind": "requires",
        "applies_to": {"action": "mcp:rcparsrv/do_thing"},
        "event": {"action": "mcp:renamedsrv/verify", "phase": "response"},
        "effect": "deny", "mode": "enforce", "message": "Verify first."
    });
    let stored = brutor_gateway_core::services::run_policy::StoredPolicy::from_rule(&rule, 1, true);
    sqlx::query(
        "INSERT INTO run_policies (tenant_id, group_id, id, kind, definition, effect, mode, version, enabled) \
         VALUES ($1, 'rg-nrf-rp', $2, $3, $4, $5, $6, 1, true)",
    )
    .bind(T)
    .bind(&stored.id)
    .bind(&stored.kind)
    .bind(&stored.definition)
    .bind(&stored.effect)
    .bind(&stored.mode)
    .execute(&pool)
    .await
    .expect("policy");
    let (status, body) = send(
        &pool,
        Surface::Mcp,
        run_actions::request(Surface::Mcp, &key, "run-nrf-rp"),
    )
    .await;
    assert!(
        !status.is_success(),
        "the renamed server's call ran unjudged: {status} {body}"
    );
    assert!(body.contains("policy_unreadable"), "{status} {body}");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_llm_grant_on_a_models_name_decides_that_model(pool: PgPool) {
    let up = run_actions::upstream(0).await;
    let key = run_actions::world(&pool, &up, Caller::Agent, "rg-nrf-llm").await;
    sqlx::query("UPDATE llm_model SET name = 'support-chat' WHERE id = 'm-rcpar'")
        .execute(&pool)
        .await
        .expect("name");
    grant(&pool, "g-nrf-any", "llm_call", "*", "allow").await;
    grant(&pool, "g-nrf-name", "llm_call", "support-chat", "deny").await;
    let (status, body) = send(
        &pool,
        Surface::LlmChat,
        run_actions::request(Surface::LlmChat, &key, "run-nrf-llm-1"),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

    // A grant on the provider model the Model calls still decides it.
    sqlx::query("DELETE FROM agent_grants WHERE id = 'g-nrf-name'")
        .execute(&pool)
        .await
        .expect("drop");
    grant(&pool, "g-nrf-provider", "llm_call", "test-gpt", "deny").await;
    let (status, body) = send(
        &pool,
        Surface::LlmChat,
        run_actions::request(Surface::LlmChat, &key, "run-nrf-llm-2"),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

    // And an allow on the Model's name serves it under default deny.
    sqlx::query("DELETE FROM agent_grants WHERE tenant_id = $1")
        .bind(T)
        .execute(&pool)
        .await
        .expect("drop all");
    grant(&pool, "g-nrf-allow", "llm_call", "support-chat", "allow").await;
    let (status, body) = send(
        &pool,
        Surface::LlmChat,
        run_actions::request(Surface::LlmChat, &key, "run-nrf-llm-3"),
    )
    .await;
    assert!(status.is_success(), "{status} {body}");
}
