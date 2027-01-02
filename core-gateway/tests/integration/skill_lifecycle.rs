// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The Agent Skill lifecycle in the gateway (LIFE-03).
//!
//! * **The version a name reaches** (`skill_orchestrator::resolve_skill_for_group`,
//!   the one place a name becomes a version): the group's own pin, else the
//!   nearest ancestor's pin, else the tenant's active version when it is
//!   assigned to the group, else the HIGHEST published version assigned to
//!   the group (never the newest created). A pin or a selection whose
//!   version cannot be served by name (revoked, deprecated, disabled) leaves
//!   the name unavailable: it never falls through to another version.
//! * **Revoked** is refused everywhere: by name, by id, at the contract
//!   check, at the runner dispatch; one check
//!   (`skill_lifecycle::ensure_not_revoked`) reads it fresh.
//! * **Deprecated** is not resolvable by name, and stays executable by id
//!   for a group it is assigned to.
//! * **In flight**: an execution cancelled while it ran (a revocation
//!   cancels them) is not completed afterwards.

use axum::body::Body;
use http_body_util::BodyExt;
use serde_json::json;
use sqlx::PgPool;
use tower::ServiceExt;

use brutor_gateway_core::services::{skill_lifecycle, skill_orchestrator};

use crate::common;

const T: &str = "t-skill-life";
const RG: &str = "rg-life";
const PARENT: &str = "rg-life-parent";
const CHILD: &str = "rg-life-child";

/// One seeded version of the skill `name`.
async fn version(pool: &PgPool, id: &str, name: &str, version: &str, age_days: i32) {
    let skill_md =
        format!("---\nname: \"{name}\"\ndescription: \"{name} {version}\"\n---\nBODY-{id}");
    sqlx::query(
        "INSERT INTO agent_skills \
         (id, tenant_id, name, description, skill_md_content, skill_md, skill_sidecar, \
          skill_md_hash, version, status, disclosure_mode, enabled, distribution_enabled, \
          execution_count, created_at, updated_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $9, 'deadbeef', $7, 'DRAFT'::skillstatus, \
                 'BOTH'::skilldisclosuremode, true, false, 0, \
                 now() - make_interval(days => $8), now())",
    )
    .bind(id)
    .bind(T)
    .bind(name)
    .bind(format!("{name} {version}"))
    .bind(format!("BODY-{id}"))
    .bind(skill_md)
    .bind(version)
    .bind(age_days)
    .bind(format!(
        "format: brutor.skill/1\nversion: \"{version}\"\ndisclosure_mode: progressive\n"
    ))
    .execute(pool)
    .await
    .expect("seed a version");
    common::publish_seeded_skill(pool, id).await;
}

async fn assign(pool: &PgPool, skill_id: &str, group: &str, pinned: bool) {
    common::bind_skill_to_rg(pool, skill_id, group).await;
    if pinned {
        sqlx::query(
            "UPDATE resource_group_agent_skills SET version_pinned = true \
             WHERE agent_skill_id = $1 AND resource_group_id = $2",
        )
        .bind(skill_id)
        .bind(group)
        .execute(pool)
        .await
        .expect("pin");
    }
}

async fn select_active(pool: &PgPool, name: &str, skill_id: &str) {
    sqlx::query(
        "INSERT INTO agent_skill_active_versions \
         (tenant_id, skill_name, agent_skill_id, selected_by, selected_at) \
         VALUES ($1, $2, $3, 'test', now()) \
         ON CONFLICT (tenant_id, skill_name) DO UPDATE SET agent_skill_id = EXCLUDED.agent_skill_id",
    )
    .bind(T)
    .bind(name)
    .bind(skill_id)
    .execute(pool)
    .await
    .expect("select active");
}

async fn revoke(pool: &PgPool, skill_id: &str) {
    sqlx::query(
        "UPDATE agent_skills SET status = 'REVOKED'::skillstatus, revoked_at = now(), \
         revoked_by = 'security', revocation_reason = 'CVE-2026-0001' WHERE id = $1",
    )
    .bind(skill_id)
    .execute(pool)
    .await
    .expect("revoke");
}

async fn set(pool: &PgPool, skill_id: &str, assignment: &str) {
    // The test's own SQL text.
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "UPDATE agent_skills SET {assignment} WHERE id = $1"
    )))
    .bind(skill_id)
    .execute(pool)
    .await
    .expect("update skill");
}

async fn world(pool: &PgPool) {
    common::seed_tenant(pool, T).await;
    common::seed_resource_group(pool, RG, T).await;
    common::seed_resource_group(pool, PARENT, T).await;
    common::seed_resource_group(pool, CHILD, T).await;
    sqlx::query(
        "UPDATE resource_groups SET hierarchy_path = $1, hierarchy_level = 0 WHERE id = $1",
    )
    .bind(PARENT)
    .execute(pool)
    .await
    .expect("root path");
    common::set_group_parent(pool, CHILD, PARENT, &format!("{PARENT}/{CHILD}"), 1).await;
}

/// The version `name` reaches in `group`, or None.
async fn reached(pool: &PgPool, name: &str, group: &str) -> Option<String> {
    skill_orchestrator::resolve_skill_for_group(pool, T, name, Some(group))
        .await
        .expect("resolution")
        .map(|s| s.version)
}

// ---------------------------------------------------------------------------
// Precedence
// ---------------------------------------------------------------------------

#[sqlx::test(migrations = "./tests/migrations")]
async fn without_pin_or_selection_the_highest_version_wins_not_the_newest_created(pool: PgPool) {
    world(&pool).await;
    // 1.10.0 was created before 1.9.0 (a backport published last).
    version(&pool, "sk-110", "report", "1.10.0", 5).await;
    version(&pool, "sk-19", "report", "1.9.0", 1).await;
    assign(&pool, "sk-110", RG, false).await;
    assign(&pool, "sk-19", RG, false).await;
    assert_eq!(
        reached(&pool, "report", RG).await.as_deref(),
        Some("1.10.0")
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_active_version_is_a_rollback(pool: PgPool) {
    world(&pool).await;
    version(&pool, "sk-1", "report", "1.0.0", 3).await;
    version(&pool, "sk-2", "report", "2.0.0", 1).await;
    assign(&pool, "sk-1", RG, false).await;
    assign(&pool, "sk-2", RG, false).await;
    assert_eq!(reached(&pool, "report", RG).await.as_deref(), Some("2.0.0"));
    select_active(&pool, "report", "sk-1").await;
    assert_eq!(reached(&pool, "report", RG).await.as_deref(), Some("1.0.0"));
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_active_version_not_assigned_to_the_group_does_not_reach_it(pool: PgPool) {
    world(&pool).await;
    version(&pool, "sk-1", "report", "1.0.0", 3).await;
    version(&pool, "sk-2", "report", "2.0.0", 1).await;
    assign(&pool, "sk-1", RG, false).await;
    assign(&pool, "sk-2", PARENT, false).await;
    select_active(&pool, "report", "sk-2").await;
    // The group keeps the version it is granted; the selection grants nothing.
    assert_eq!(reached(&pool, "report", RG).await.as_deref(), Some("1.0.0"));
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_pin_comes_before_the_active_version(pool: PgPool) {
    world(&pool).await;
    version(&pool, "sk-1", "report", "1.0.0", 3).await;
    version(&pool, "sk-2", "report", "2.0.0", 2).await;
    version(&pool, "sk-3", "report", "3.0.0", 1).await;
    assign(&pool, "sk-1", RG, true).await;
    assign(&pool, "sk-2", RG, false).await;
    assign(&pool, "sk-3", RG, false).await;
    select_active(&pool, "report", "sk-2").await;
    assert_eq!(reached(&pool, "report", RG).await.as_deref(), Some("1.0.0"));
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_inherited_pin_applies_and_the_groups_own_pin_comes_first(pool: PgPool) {
    world(&pool).await;
    version(&pool, "sk-1", "report", "1.0.0", 3).await;
    version(&pool, "sk-2", "report", "2.0.0", 1).await;
    assign(&pool, "sk-1", PARENT, true).await;
    assign(&pool, "sk-2", CHILD, false).await;
    // The parent's pin reaches the child, over the child's own unpinned 2.0.0.
    assert_eq!(
        reached(&pool, "report", CHILD).await.as_deref(),
        Some("1.0.0")
    );
    sqlx::query(
        "UPDATE resource_group_agent_skills SET version_pinned = true \
         WHERE agent_skill_id = 'sk-2' AND resource_group_id = $1",
    )
    .bind(CHILD)
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(
        reached(&pool, "report", CHILD).await.as_deref(),
        Some("2.0.0")
    );
    assert_eq!(
        reached(&pool, "report", PARENT).await.as_deref(),
        Some("1.0.0")
    );
}

// ---------------------------------------------------------------------------
// Adversarial: a pin or selection that cannot be served fails closed
// ---------------------------------------------------------------------------

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_pin_to_a_revoked_version_fails_closed(pool: PgPool) {
    world(&pool).await;
    version(&pool, "sk-1", "report", "1.0.0", 3).await;
    version(&pool, "sk-2", "report", "2.0.0", 1).await;
    assign(&pool, "sk-1", RG, true).await;
    assign(&pool, "sk-2", RG, false).await;
    revoke(&pool, "sk-1").await;
    assert_eq!(
        reached(&pool, "report", RG).await,
        None,
        "a revoked pin never falls through to 2.0.0"
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_pin_to_a_disabled_version_fails_closed(pool: PgPool) {
    world(&pool).await;
    version(&pool, "sk-1", "report", "1.0.0", 3).await;
    version(&pool, "sk-2", "report", "2.0.0", 1).await;
    assign(&pool, "sk-1", RG, true).await;
    assign(&pool, "sk-2", RG, false).await;
    set(&pool, "sk-1", "enabled = false").await;
    assert_eq!(reached(&pool, "report", RG).await, None);
}

/// What the Control Plane's `on_bad_rescan = switch_off` does to a version
/// (`agent_skill_admin.switch_off`: `enabled = false`, still published): the
/// gateway serves it by neither its name nor its id.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_published_version_switched_off_is_refused_by_name_and_by_id(pool: PgPool) {
    world(&pool).await;
    version(&pool, "sk-1", "report", "1.0.0", 3).await;
    assign(&pool, "sk-1", RG, false).await;
    assert_eq!(
        reached(&pool, "report", RG).await.as_deref(),
        Some("1.0.0"),
        "it was served"
    );
    skill_orchestrator::resolve_skill(&pool, T, Some("sk-1"), None)
        .await
        .expect("by id, while it is on");
    set(&pool, "sk-1", "enabled = false").await;
    assert_eq!(reached(&pool, "report", RG).await, None);
    let err = skill_orchestrator::resolve_skill(&pool, T, Some("sk-1"), None)
        .await
        .expect_err("switched off, by id");
    assert_eq!(err.status_code, 403, "{}", err.message);
    assert!(err.message.contains("disabled"), "{}", err.message);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_inherited_pin_to_a_revoked_version_fails_closed_too(pool: PgPool) {
    world(&pool).await;
    version(&pool, "sk-1", "report", "1.0.0", 3).await;
    version(&pool, "sk-2", "report", "2.0.0", 1).await;
    assign(&pool, "sk-1", PARENT, true).await;
    assign(&pool, "sk-2", CHILD, false).await;
    revoke(&pool, "sk-1").await;
    assert_eq!(reached(&pool, "report", CHILD).await, None);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_revoked_active_version_fails_closed(pool: PgPool) {
    world(&pool).await;
    version(&pool, "sk-1", "report", "1.0.0", 3).await;
    version(&pool, "sk-2", "report", "2.0.0", 1).await;
    assign(&pool, "sk-1", RG, false).await;
    assign(&pool, "sk-2", RG, false).await;
    select_active(&pool, "report", "sk-2").await;
    revoke(&pool, "sk-2").await;
    assert_eq!(
        reached(&pool, "report", RG).await,
        None,
        "a revoked selection never falls through to 1.0.0"
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn revoked_and_deprecated_versions_are_not_resolvable_by_name(pool: PgPool) {
    world(&pool).await;
    version(&pool, "sk-1", "report", "1.0.0", 3).await;
    version(&pool, "sk-2", "report", "2.0.0", 1).await;
    assign(&pool, "sk-1", RG, false).await;
    assign(&pool, "sk-2", RG, false).await;
    revoke(&pool, "sk-2").await;
    assert_eq!(reached(&pool, "report", RG).await.as_deref(), Some("1.0.0"));
    set(&pool, "sk-1", "status = 'DEPRECATED'::skillstatus").await;
    assert_eq!(reached(&pool, "report", RG).await, None);
}

// ---------------------------------------------------------------------------
// By id, the revocation check, the catalog
// ---------------------------------------------------------------------------

#[sqlx::test(migrations = "./tests/migrations")]
async fn by_id_a_revoked_version_is_refused_and_a_deprecated_one_is_served(pool: PgPool) {
    world(&pool).await;
    version(&pool, "sk-1", "report", "1.0.0", 3).await;
    version(&pool, "sk-2", "other", "1.0.0", 3).await;
    revoke(&pool, "sk-1").await;
    set(&pool, "sk-2", "status = 'DEPRECATED'::skillstatus").await;
    let err = skill_orchestrator::resolve_skill(&pool, T, Some("sk-1"), None)
        .await
        .expect_err("revoked by id");
    assert_eq!(err.status_code, 403);
    assert_eq!(
        err.refusal,
        Some(brutor_gateway_core::constants::proxy_subtype::SKILL_REVOKED)
    );
    assert!(err.message.contains("revoked"), "{}", err.message);
    assert!(err.message.contains("CVE-2026-0001"), "{}", err.message);
    let dep = skill_orchestrator::resolve_skill(&pool, T, Some("sk-2"), None)
        .await
        .expect("deprecated by id");
    assert_eq!(dep.status, "DEPRECATED");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_revocation_check_reads_the_row_fresh(pool: PgPool) {
    world(&pool).await;
    version(&pool, "sk-1", "report", "1.0.0", 3).await;
    skill_lifecycle::ensure_not_revoked(&pool, T, "sk-1")
        .await
        .expect("published");
    revoke(&pool, "sk-1").await;
    let err = skill_lifecycle::ensure_not_revoked(&pool, T, "sk-1")
        .await
        .expect_err("revoked");
    assert_eq!(err.status_code, 403);
    // Another tenant's id is not found, never "not revoked".
    let other = skill_lifecycle::ensure_not_revoked(&pool, "t-other", "sk-1")
        .await
        .expect_err("not this tenant's");
    assert_eq!(other.status_code, 404);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_runner_dispatch_refuses_a_revoked_version(pool: PgPool) {
    common::ok_skill_runner().await;
    world(&pool).await;
    version(&pool, "sk-1", "report", "1.0.0", 3).await;
    // Read before the revocation (the gates passed), dispatched after it.
    let skill = skill_orchestrator::resolve_skill(&pool, T, Some("sk-1"), None)
        .await
        .expect("published");
    revoke(&pool, "sk-1").await;
    let out =
        brutor_gateway_core::services::skill_runner_client::execute(&pool, &skill, None).await;
    assert!(!out.success);
    assert_eq!(
        out.refusal.as_deref(),
        Some("skill_revoked"),
        "{:?}",
        out.error
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_execution_cancelled_while_it_ran_is_not_completed(pool: PgPool) {
    world(&pool).await;
    version(&pool, "sk-1", "report", "1.0.0", 3).await;
    sqlx::query(
        "INSERT INTO agent_skill_executions (id, tenant_id, skill_id, request_id, \
         execution_status, approval_status, started_at, running_at) \
         VALUES ('ex-1', $1, 'sk-1', 'ex-1', 'RUNNING', 'NOT_REQUIRED', now(), now())",
    )
    .bind(T)
    .execute(&pool)
    .await
    .unwrap();
    // A revocation cancels it (the control plane's cancel of a running one).
    sqlx::query(
        "UPDATE agent_skill_executions SET execution_status = 'CANCELLED', \
         error_type = 'skill_revoked' WHERE id = 'ex-1'",
    )
    .execute(&pool)
    .await
    .unwrap();
    let completed = skill_orchestrator::complete_execution(&pool, "ex-1", T)
        .await
        .expect("db");
    assert!(!completed, "a cancelled execution is not completed");
    let failed = skill_orchestrator::fail_execution(&pool, "ex-1", T, "skill_execution_error", "x")
        .await
        .expect("db");
    assert!(!failed, "nor failed");
    let status: String = sqlx::query_scalar(
        "SELECT execution_status::text FROM agent_skill_executions WHERE id = 'ex-1'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(status, "CANCELLED");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn rest_execute_by_id_refuses_revoked_and_marks_deprecated(pool: PgPool) {
    common::ok_skill_runner().await;
    world(&pool).await;
    common::seed_end_user(&pool, 9901, T).await;
    common::add_direct_membership(&pool, 9901, RG, T).await;
    version(&pool, "sk-rev", "report", "1.0.0", 3).await;
    version(&pool, "sk-dep", "other", "1.0.0", 3).await;
    assign(&pool, "sk-rev", RG, false).await;
    assign(&pool, "sk-dep", RG, false).await;
    revoke(&pool, "sk-rev").await;
    set(&pool, "sk-dep", "status = 'DEPRECATED'::skillstatus").await;
    let key = common::seed_api_key(&pool, T, RG, Some(9901), "k-life").await;
    let app = common::build_multimodal_app(common::build_test_state(pool.clone()));

    let call = |id: &str| {
        common::build_post_request(
            "/v1/proxy/skills/execute",
            json!({"skill_id": id, "input_params": {}}),
            Some(&key),
            Some(T),
        )
    };
    let resp = app.clone().oneshot(call("sk-rev")).await.unwrap();
    let status = resp.status();
    let body = body_text(resp.into_body()).await;
    assert_eq!(status.as_u16(), 403, "{body}");
    assert!(body.contains("revoked"), "{body}");

    let resp = app.clone().oneshot(call("sk-dep")).await.unwrap();
    let status = resp.status();
    let deprecation = resp
        .headers()
        .get("deprecation")
        .map(|v| v.to_str().unwrap().to_owned());
    let body = body_text(resp.into_body()).await;
    assert!(status.is_success(), "{status} {body}");
    let deprecation = deprecation.expect("a deprecated version is answered with Deprecation");
    assert!(deprecation.starts_with('@'), "{deprecation}");
}

async fn body_text(body: Body) -> String {
    String::from_utf8_lossy(&body.collect().await.unwrap().to_bytes()).to_string()
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_catalog_lists_the_version_a_name_reaches(pool: PgPool) {
    world(&pool).await;
    common::seed_end_user(&pool, 9902, T).await;
    common::add_direct_membership(&pool, 9902, RG, T).await;
    version(&pool, "sk-1", "report", "1.0.0", 3).await;
    version(&pool, "sk-2", "report", "2.0.0", 1).await;
    assign(&pool, "sk-1", RG, true).await;
    assign(&pool, "sk-2", RG, false).await;
    let key = common::seed_api_key(&pool, T, RG, Some(9902), "k-life-cat").await;
    let app = common::build_multimodal_app(common::build_test_state(pool.clone()));
    let req = common::build_get_request("/v1/proxy/skills/catalog", Some(&key), Some(T));
    let resp = app.oneshot(req).await.unwrap();
    let body = body_text(resp.into_body()).await;
    let v: serde_json::Value = serde_json::from_str(&body).expect(&body);
    let ids: Vec<&str> = v["skills"]
        .as_array()
        .expect(&body)
        .iter()
        .filter_map(|s| s["id"].as_str())
        .collect();
    assert_eq!(
        ids,
        vec!["sk-1"],
        "one entry per name, the pinned version: {body}"
    );
}
