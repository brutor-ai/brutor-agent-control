// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! A `skill_exec` grant that names the skill by its name covers every version
//! of it, through the real skill execution route.
//!
//! A skill's call target is the id of the version that runs, and every
//! version has its own id. A grant naming the skill by its name (what
//! configuration as code writes: a skill's identity across its versions)
//! matched no version, so beside an allow of `*` a deny or a hold by name
//! was skipped and the skill ran (fail open). It now covers every version
//! of the name, one added after the grant included; a grant on one
//! version's id still covers that version only.

use http_body_util::BodyExt;
use serde_json::json;
use sqlx::PgPool;
use tower::ServiceExt;

use super::run_actions;
use super::run_controls_parity::{self as rc, Caller, SKILL, Surface, T};
use crate::common;

/// The topology's skill's name (`rc::SKILL` is its first version's id).
const NAME: &str = "rcpar-skill";
/// A second version of the skill: another id, the same name.
const V2: &str = "sk-rcpar-v2";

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

/// The topology with an agent caller, the grants its other steps need, and
/// a second version of the skill bound beside the first.
async fn world(pool: &PgPool, rg: &str) -> (String, wiremock::MockServer) {
    let up = run_actions::upstream(0).await;
    let key = run_actions::world(pool, &up, Caller::Agent, rg).await;
    grant(pool, "g-sgn-llm", "llm_call", "*", "allow").await;
    grant(pool, "g-sgn-mcp", "mcp_tool", "*/*", "allow").await;
    grant(pool, "g-sgn-a2a", "a2a_call", "*", "allow").await;
    sqlx::query(
        "INSERT INTO agent_skills SELECT (jsonb_populate_record(NULL::agent_skills, \
           to_jsonb(s) || jsonb_build_object('id', $1::text, 'version', '2.0.0'))).* \
         FROM agent_skills s WHERE id = $2",
    )
    .bind(V2)
    .bind(SKILL)
    .execute(pool)
    .await
    .expect("a second version");
    common::bind_skill_to_rg(pool, V2, rg).await;
    (key, up)
}

/// Whether running the version `skill_id` was refused by the agent's grants.
async fn refused(pool: &PgPool, key: &str, skill_id: &str) -> bool {
    let state = common::build_test_state(pool.clone());
    let req = common::build_post_request(
        "/v1/proxy/skills/execute",
        json!({"skill_id": skill_id, "input_params": {"period": "Q2"}}),
        Some(key),
        Some(T),
    );
    let resp = rc::app(&state, Surface::Skill)
        .oneshot(req)
        .await
        .expect("router");
    let status = resp.status();
    let body = resp.into_body().collect().await.expect("body").to_bytes();
    let body = String::from_utf8_lossy(&body);
    // Refused by the grant plane, or past it (the run itself may then fail
    // in this harness, which has no skill runner: never with this reason).
    status.is_client_error() && body.contains("agent_not_authorized")
}

/// The flaw: a deny by name beside an allow of `*` ran the skill.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_deny_by_the_skills_name_refuses_every_version(pool: PgPool) {
    let (key, _up) = world(&pool, "rg-sgn-deny").await;
    grant(&pool, "g-sgn-any", "skill_exec", "*", "allow").await;
    grant(&pool, "g-sgn-name", "skill_exec", NAME, "deny").await;
    assert!(refused(&pool, &key, SKILL).await, "the first version ran");
    assert!(refused(&pool, &key, V2).await, "the second version ran");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_allow_by_the_skills_name_serves_every_version_and_no_other_skill(pool: PgPool) {
    let (key, _up) = world(&pool, "rg-sgn-allow").await;
    grant(&pool, "g-sgn-name", "skill_exec", NAME, "allow").await;
    assert!(!refused(&pool, &key, SKILL).await);
    assert!(!refused(&pool, &key, V2).await);

    sqlx::query("DELETE FROM agent_grants WHERE id = 'g-sgn-name'")
        .execute(&pool)
        .await
        .expect("drop");
    grant(&pool, "g-sgn-other", "skill_exec", "another-skill", "allow").await;
    assert!(
        refused(&pool, &key, SKILL).await,
        "another skill's name served it"
    );
}

/// A version added after the grant is covered: the name is read at the
/// decision, never at the write.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_version_added_after_a_deny_by_name_is_refused(pool: PgPool) {
    let up = run_actions::upstream(0).await;
    let key = run_actions::world(&pool, &up, Caller::Agent, "rg-sgn-later").await;
    grant(&pool, "g-sgn-llm", "llm_call", "*", "allow").await;
    grant(&pool, "g-sgn-mcp", "mcp_tool", "*/*", "allow").await;
    grant(&pool, "g-sgn-any", "skill_exec", "*", "allow").await;
    grant(&pool, "g-sgn-name", "skill_exec", NAME, "deny").await;
    assert!(refused(&pool, &key, SKILL).await);
    sqlx::query(
        "INSERT INTO agent_skills SELECT (jsonb_populate_record(NULL::agent_skills, \
           to_jsonb(s) || jsonb_build_object('id', $1::text, 'version', '2.0.0'))).* \
         FROM agent_skills s WHERE id = $2",
    )
    .bind(V2)
    .bind(SKILL)
    .execute(&pool)
    .await
    .expect("a later version");
    common::bind_skill_to_rg(&pool, V2, "rg-sgn-later").await;
    assert!(refused(&pool, &key, V2).await, "the later version ran");
}

/// A grant on one version's id covers that version only.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_grant_on_a_versions_id_covers_that_version_only(pool: PgPool) {
    let (key, _up) = world(&pool, "rg-sgn-id").await;
    grant(&pool, "g-sgn-v1", "skill_exec", SKILL, "allow").await;
    assert!(!refused(&pool, &key, SKILL).await);
    assert!(
        refused(&pool, &key, V2).await,
        "a grant on one version served another"
    );
}
