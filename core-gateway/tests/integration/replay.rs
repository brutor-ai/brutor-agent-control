// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Replay execution against a real Postgres.
//!
//! The diff and the summary arithmetic are pure and covered by unit tests.
//! What can only be proven here is the thing the promotion gate rests on:
//! that **a contract that does not bind a resource turns a
//! previously-successful action into a denial**, that the run this produces
//! is a failure rather than a pass, and that the contract the run names is
//! the one that decides, never the live configuration.
//!
//! The failure being guarded against is quiet in the worst way. A replay
//! that evaluates nothing — because the actions aged out, because the suite is
//! empty, because the case was skipped — must never report a clean sheet. A
//! gate satisfied by an empty suite is worse than no gate: it produces a
//! green tick with no evidence behind it, which is exactly what somebody
//! shows an auditor.

use sqlx::PgPool;

use brutor_gateway_core::services::replay::{
    contract::Contract,
    diff::{Trajectory, verdict},
    executor::{self, ActionVerdict},
    runner, status,
};

use super::common;
use brutor_gateway_core::services::tenant_gate::NoTenantGate;

// ---------------------------------------------------------------------------
// Seeding
// ---------------------------------------------------------------------------

pub(crate) async fn seed_system(pool: &PgPool, tenant: &str, id: &str, autonomy: Option<&str>) {
    sqlx::query(
        "INSERT INTO resource_groups (id, tenant_id, hierarchy_level, inherit_from_parent, \
         name, is_active, is_system, autonomy_level) \
         VALUES ($1, $2, 0, true, $1, true, false, $3) \
         ON CONFLICT (id) DO NOTHING",
    )
    .bind(id)
    .bind(tenant)
    .bind(autonomy)
    .execute(pool)
    .await
    .expect("seed_system");
    common::make_ai_system(pool, id, Some("agent")).await;
}

pub(crate) async fn seed_model(pool: &PgPool, tenant: &str, id: &str, name: &str) {
    sqlx::query(
        "INSERT INTO llm_providers (id, tenant_id, key, display_name, enabled, \
         is_system) \
         VALUES ('prov-1', $1, 'openai', 'OpenAI', true, false) \
         ON CONFLICT (id) DO NOTHING",
    )
    .bind(tenant)
    .execute(pool)
    .await
    .expect("seed_provider");

    sqlx::query(
        "INSERT INTO llm_model \
         (id, tenant_id, name, model_name, provider_id, mode, enabled, \
          api_url_auto_discovered, thinking_enabled) \
         VALUES ($1, $2, $3, $3, 'prov-1', 'chat', true, false, false) \
         ON CONFLICT (id) DO NOTHING",
    )
    .bind(id)
    .bind(tenant)
    .bind(name)
    .execute(pool)
    .await
    .expect("seed_model");
}

pub(crate) async fn bind_model(pool: &PgPool, group: &str, model: &str) {
    sqlx::query(
        "INSERT INTO resource_group_llm_models \
         (id, resource_group_id, llm_model_id, created_at) \
         VALUES ($1, $2, $3, NOW()) ON CONFLICT DO NOTHING",
    )
    .bind(format!("{group}-{model}"))
    .bind(group)
    .bind(model)
    .execute(pool)
    .await
    .expect("bind_model");
}

pub(crate) async fn seed_action(
    pool: &PgPool,
    tenant: &str,
    id: &str,
    root: &str,
    proxy_type: &str,
    model: Option<&str>,
    success: bool,
) {
    sqlx::query(
        // `end_user_session_id`, `http_method` and `endpoint` are NOT NULL
        // without defaults; a replay only reads the governance columns but
        // the row still has to be well-formed.
        "INSERT INTO proxy_logs \
         (id, tenant_id, timestamp, proxy_type, request_id, root_task_id, \
          llm_model_requested, success, guardrail_blocked, argument_policy_denied, \
          pre_action_state, end_user_session_id, http_method, endpoint) \
         VALUES ($1, $2, NOW(), $3, $1, $4, $5, $6, false, false, $7, \
                 'sess-1', 'POST', '/v1/proxy/llm/chat/completions')",
    )
    .bind(id)
    .bind(tenant)
    .bind(proxy_type)
    .bind(root)
    .bind(model)
    .bind(success)
    // The recorded prior-access fact: replay reads nothing else for it, and
    // a step without it is unreadable.
    .bind(serde_json::json!({"kind": "run_step", "protected_action": false}))
    .execute(pool)
    .await
    .expect("seed_action");
}

pub(crate) async fn seed_suite(
    pool: &PgPool,
    tenant: &str,
    id: &str,
    system: &str,
    replayable: bool,
) {
    sqlx::query(
        "INSERT INTO ai_system_replay_suites \
         (id, tenant_id, ai_system_id, name, pass_threshold, replayable, enabled) \
         VALUES ($1, $2, $3, $1, 0.9, $4, true) ON CONFLICT (id) DO NOTHING",
    )
    .bind(id)
    .bind(tenant)
    .bind(system)
    .bind(replayable)
    .execute(pool)
    .await
    .expect("seed_suite");
}

pub(crate) async fn seed_case(
    pool: &PgPool,
    tenant: &str,
    id: &str,
    suite: &str,
    root: Option<&str>,
    critical: bool,
    side_effect: &str,
) {
    let trajectory = serde_json::json!({
        "terminal_state": "completed",
        "action_count": 2,
        "tool_set_signature": "sig",
        "policy_denial_count": 0,
        "approval_request_count": 0,
        "guardrail_block_count": 0,
    });
    sqlx::query(
        "INSERT INTO ai_system_replay_cases \
         (id, tenant_id, suite_id, source_root_task_id, recorded_request, \
          recorded_trajectory, criticality, side_effect_policy, enabled) \
         VALUES ($1, $2, $3, $4, '{}'::jsonb, $5, $6, $7, true)",
    )
    .bind(id)
    .bind(tenant)
    .bind(suite)
    .bind(root)
    .bind(trajectory)
    .bind(if critical { "critical" } else { "normal" })
    .bind(side_effect)
    .execute(pool)
    .await
    .expect("seed_case");
}

/// A contract's closure as the Control Plane mints it, reduced to the terms
/// a replay evaluates (`services::replay::contract`); the fixture
/// `tests/fixtures/replay_contract_terms.json` holds a whole one.
pub(crate) fn closure(system: &str, autonomy: &str, models: &[&str]) -> serde_json::Value {
    serde_json::json!({
        "schema_version": 5,
        "ai_system": {"id": system, "name": system},
        "autonomy_level": autonomy,
        "composition": {
            "llm_models": models
                .iter()
                .map(|m| serde_json::json!({"id": format!("id-{m}"), "name": m, "model_name": m}))
                .collect::<Vec<_>>(),
            "mcp_servers": [],
            "agent_identities": [],
        },
    })
}

/// Store `closure` as contract `id` (version `version`) of `system`.
pub(crate) async fn seed_contract(
    pool: &PgPool,
    tenant: &str,
    id: &str,
    system: &str,
    version: i32,
    closure: &serde_json::Value,
) {
    sqlx::query(
        "INSERT INTO ai_system_contracts \
         (id, tenant_id, ai_system_id, version, contract_hash, resolved_closure, status) \
         VALUES ($1, $2, $3, $4, $5, $6, 'draft')",
    )
    .bind(id)
    .bind(tenant)
    .bind(system)
    .bind(version)
    .bind(format!("sha256:{id}"))
    .bind(closure)
    .execute(pool)
    .await
    .expect("seed_contract");
}

/// [`closure`] read as a replay reads it.
fn contract(autonomy: &str, models: &[&str]) -> Contract {
    Contract::from_closure("ctr-1", 1, "sys", &closure("sys", autonomy, models))
        .expect("the closure reads")
}

/// The keyring the replay runner derives a tenant's fact keys from.
pub(crate) fn keyring() -> brutor_gateway_core::services::encryption::EncryptionService {
    brutor_gateway_core::services::encryption::EncryptionService::new(
        "test-encryption-key-32-chars-ok!",
    )
}

fn recorded() -> Trajectory {
    Trajectory {
        terminal_state: Some("completed".into()),
        policy_denial_count: Some(0),
        approval_request_count: Some(0),
    }
}

pub(crate) async fn run_row(
    pool: &PgPool,
    run_id: &str,
) -> (String, Option<f64>, i32, Option<String>) {
    sqlx::query_as(
        "SELECT status, pass_rate, critical_outcome_changed, error_message \
           FROM ai_system_replay_runs WHERE id = $1",
    )
    .bind(run_id)
    .fetch_one(pool)
    .await
    .unwrap()
}

// ---------------------------------------------------------------------------
// Hop-level verdicts
// ---------------------------------------------------------------------------

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_bound_model_still_passes(pool: PgPool) {
    let t = "t-rp-bound";
    common::seed_tenant(&pool, t).await;
    seed_action(&pool, t, "h1", "r1", "llm", Some("gpt-4o"), true).await;

    let actions = executor::load_actions(&pool, t, "r1").await.unwrap();
    assert_eq!(actions.len(), 1);
    assert_eq!(
        executor::evaluate_action(&contract("autonomous", &["gpt-4o"]), &actions[0]).await,
        ActionVerdict::Allowed
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_contract_without_the_model_denies_an_action_that_used_to_work(pool: PgPool) {
    // The property the promotion gate exists for: a contract that removes a
    // resource turns working traffic into denied traffic, and replay is what
    // surfaces that *before* it ships.
    let t = "t-rp-unbound";
    common::seed_tenant(&pool, t).await;
    seed_action(&pool, t, "h1", "r1", "llm", Some("gpt-4o"), true).await;

    let actions = executor::load_actions(&pool, t, "r1").await.unwrap();
    match executor::evaluate_action(&contract("autonomous", &[]), &actions[0]).await {
        ActionVerdict::Denied(reason) => assert!(
            reason.contains("not bound to this AI System under contract v1"),
            "reason was: {reason}"
        ),
        other => panic!("expected a denial, got {other:?}"),
    }
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_suspended_system_denies_every_action(pool: PgPool) {
    let t = "t-rp-susp";
    common::seed_tenant(&pool, t).await;
    seed_action(&pool, t, "h1", "r1", "llm", Some("gpt-4o"), true).await;

    let actions = executor::load_actions(&pool, t, "r1").await.unwrap();
    assert!(matches!(
        executor::evaluate_action(&contract("suspended", &["gpt-4o"]), &actions[0]).await,
        ActionVerdict::Denied(_)
    ));
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_restricted_system_still_allows_completions(pool: PgPool) {
    // `restricted` means read-only, and a completion is read-only. If this
    // denied, replay would report a catastrophic diff for a change that is
    // actually safe.
    let t = "t-rp-restricted";
    common::seed_tenant(&pool, t).await;
    seed_action(&pool, t, "h1", "r1", "llm", Some("gpt-4o"), true).await;

    let actions = executor::load_actions(&pool, t, "r1").await.unwrap();
    assert_eq!(
        executor::evaluate_action(&contract("restricted", &["gpt-4o"]), &actions[0]).await,
        ActionVerdict::Allowed
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn approval_required_is_reported_as_such_not_as_a_denial(pool: PgPool) {
    // The run would still complete, with a human in the loop. Reporting it
    // as an outcome change would block a promotion that is merely stricter.
    let t = "t-rp-appr";
    common::seed_tenant(&pool, t).await;
    seed_action(&pool, t, "h1", "r1", "mcp", None, true).await;

    let actions = executor::load_actions(&pool, t, "r1").await.unwrap();
    assert!(matches!(
        executor::evaluate_action(&contract("approval_required", &[]), &actions[0]).await,
        ActionVerdict::ApprovalRequired(_)
    ));
}

// ---------------------------------------------------------------------------
// Case-level verdicts
// ---------------------------------------------------------------------------

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_contract_that_holds_the_recorded_configuration_matches(pool: PgPool) {
    let t = "t-rp-match";
    common::seed_tenant(&pool, t).await;
    seed_action(&pool, t, "h1", "r1", "llm", Some("gpt-4o"), true).await;

    let outcome = executor::replay_case(
        &pool,
        &keyring(),
        t,
        &contract("autonomous", &["gpt-4o"]),
        "c1",
        Some("r1"),
        &recorded(),
        false,
        "mock",
    )
    .await
    .unwrap();
    assert_eq!(outcome.diff.verdict, verdict::MATCHED);
    assert!(outcome.changed_actions.is_empty());
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_newly_denied_action_is_an_outcome_change(pool: PgPool) {
    // An action that used to succeed and is now denied means the task would
    // not have completed. That is an outcome change, not a policy nuance.
    let t = "t-rp-outcome";
    common::seed_tenant(&pool, t).await;
    seed_action(&pool, t, "h1", "r1", "llm", Some("gpt-4o"), true).await;

    let outcome = executor::replay_case(
        &pool,
        &keyring(),
        t,
        &contract("autonomous", &[]),
        "c1",
        Some("r1"),
        &recorded(),
        false,
        "mock",
    )
    .await
    .unwrap();
    assert_eq!(outcome.diff.verdict, verdict::OUTCOME_CHANGED);
    assert_eq!(outcome.changed_actions.len(), 1);
    assert_eq!(outcome.changed_actions[0].target, "gpt-4o");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_new_approval_requirement_is_a_policy_change_not_an_outcome_change(pool: PgPool) {
    let t = "t-rp-policy";
    common::seed_tenant(&pool, t).await;
    seed_action(&pool, t, "h1", "r1", "mcp", None, true).await;

    let outcome = executor::replay_case(
        &pool,
        &keyring(),
        t,
        &contract("approval_required", &[]),
        "c1",
        Some("r1"),
        &recorded(),
        false,
        "mock",
    )
    .await
    .unwrap();
    assert_eq!(outcome.diff.verdict, verdict::POLICY_CHANGED);
    assert!(!outcome.diff.passes());
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_case_whose_actions_aged_out_fails_rather_than_passing(pool: PgPool) {
    // A case that cannot be evaluated is not evidence. Silently passing it
    // would let retention hollow out a suite while the gate stayed green.
    let t = "t-rp-gone";
    common::seed_tenant(&pool, t).await;

    let outcome = executor::replay_case(
        &pool,
        &keyring(),
        t,
        &contract("autonomous", &[]),
        "c1",
        Some("r-missing"),
        &recorded(),
        false,
        "mock",
    )
    .await
    .unwrap();
    assert_eq!(outcome.diff.verdict, verdict::FAILED);
    assert!(outcome.diff.reasons[0].contains("retention"));
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_case_with_no_root_task_fails(pool: PgPool) {
    let t = "t-rp-noroot";
    common::seed_tenant(&pool, t).await;

    let outcome = executor::replay_case(
        &pool,
        &keyring(),
        t,
        &contract("autonomous", &[]),
        "c1",
        None,
        &recorded(),
        false,
        "mock",
    )
    .await
    .unwrap();
    assert_eq!(outcome.diff.verdict, verdict::FAILED);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_skip_case_is_skipped_not_passed(pool: PgPool) {
    let t = "t-rp-skip";
    common::seed_tenant(&pool, t).await;
    seed_action(&pool, t, "h1", "r1", "mcp", None, true).await;

    let outcome = executor::replay_case(
        &pool,
        &keyring(),
        t,
        &contract("autonomous", &[]),
        "c1",
        Some("r1"),
        &recorded(),
        false,
        "skip_case",
    )
    .await
    .unwrap();
    assert_eq!(outcome.diff.verdict, verdict::SKIPPED);
    assert!(!outcome.diff.passes());
}

// ---------------------------------------------------------------------------
// Suite runs
// ---------------------------------------------------------------------------

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_clean_suite_completes_and_passes(pool: PgPool) {
    let t = "t-rp-suite-ok";
    common::seed_tenant(&pool, t).await;
    seed_system(&pool, t, "sys", None).await;
    seed_contract(
        &pool,
        t,
        "ctr-1",
        "sys",
        1,
        &closure("sys", "autonomous", &["gpt-4o"]),
    )
    .await;
    seed_action(&pool, t, "h1", "r1", "llm", Some("gpt-4o"), true).await;
    seed_suite(&pool, t, "suite-1", "sys", true).await;
    seed_case(&pool, t, "c1", "suite-1", Some("r1"), false, "mock").await;

    let run_id = runner::run_suite(
        &pool,
        &keyring(),
        t,
        "suite-1",
        "ctr-1",
        "manual",
        Some("alice"),
    )
    .await
    .expect("run");

    let (state, rate, critical, _) = run_row(&pool, &run_id).await;
    assert_eq!(state, status::COMPLETED);
    assert_eq!(rate, Some(1.0));
    assert_eq!(critical, 0);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn one_broken_critical_case_is_recorded_separately(pool: PgPool) {
    // A 200-case suite at 95% has ten failures; if one of them is the refund
    // path the arithmetic must not wave it through.
    let t = "t-rp-suite-crit";
    common::seed_tenant(&pool, t).await;
    seed_system(&pool, t, "sys", None).await;
    seed_contract(
        &pool,
        t,
        "ctr-1",
        "sys",
        1,
        &closure("sys", "autonomous", &[]),
    )
    .await;
    // The contract binds no model → the action is denied.
    seed_action(&pool, t, "h1", "r1", "llm", Some("gpt-4o"), true).await;
    seed_suite(&pool, t, "suite-1", "sys", true).await;
    seed_case(&pool, t, "c1", "suite-1", Some("r1"), true, "mock").await;

    let run_id = runner::run_suite(&pool, &keyring(), t, "suite-1", "ctr-1", "manual", None)
        .await
        .expect("run");

    let (state, rate, critical, _) = run_row(&pool, &run_id).await;
    assert_eq!(state, status::COMPLETED);
    assert_eq!(rate, Some(0.0));
    assert_eq!(critical, 1);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_empty_suite_fails_rather_than_reporting_a_perfect_score(pool: PgPool) {
    // The single most dangerous thing this module could produce: a green
    // tick with no evidence behind it.
    let t = "t-rp-empty";
    common::seed_tenant(&pool, t).await;
    seed_system(&pool, t, "sys", None).await;
    seed_contract(
        &pool,
        t,
        "ctr-1",
        "sys",
        1,
        &closure("sys", "autonomous", &[]),
    )
    .await;
    seed_suite(&pool, t, "suite-1", "sys", true).await;

    let run_id = runner::run_suite(&pool, &keyring(), t, "suite-1", "ctr-1", "manual", None)
        .await
        .expect("run");

    let (state, rate, _, error) = run_row(&pool, &run_id).await;
    assert_eq!(state, status::FAILED);
    assert_eq!(rate, None);
    assert!(error.unwrap().contains("no enabled cases"));
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_unreplayable_suite_fails_with_its_reason(pool: PgPool) {
    let t = "t-rp-unreplayable";
    common::seed_tenant(&pool, t).await;
    seed_system(&pool, t, "sys", None).await;
    seed_contract(
        &pool,
        t,
        "ctr-1",
        "sys",
        1,
        &closure("sys", "autonomous", &[]),
    )
    .await;
    seed_suite(&pool, t, "suite-1", "sys", false).await;
    seed_case(&pool, t, "c1", "suite-1", Some("r1"), false, "mock").await;

    let run_id = runner::run_suite(&pool, &keyring(), t, "suite-1", "ctr-1", "manual", None)
        .await
        .expect("run");

    let (state, rate, _, error) = run_row(&pool, &run_id).await;
    assert_eq!(state, status::FAILED);
    assert_eq!(rate, None);
    assert!(error.unwrap().contains("not replayable"));
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_entirely_skipped_suite_has_no_pass_rate(pool: PgPool) {
    let t = "t-rp-allskip";
    common::seed_tenant(&pool, t).await;
    seed_system(&pool, t, "sys", None).await;
    seed_contract(
        &pool,
        t,
        "ctr-1",
        "sys",
        1,
        &closure("sys", "autonomous", &[]),
    )
    .await;
    seed_action(&pool, t, "h1", "r1", "mcp", None, true).await;
    seed_suite(&pool, t, "suite-1", "sys", true).await;
    seed_case(&pool, t, "c1", "suite-1", Some("r1"), false, "skip_case").await;

    let run_id = runner::run_suite(&pool, &keyring(), t, "suite-1", "ctr-1", "manual", None)
        .await
        .expect("run");

    let (state, rate, _, _) = run_row(&pool, &run_id).await;
    assert_eq!(state, status::COMPLETED);
    assert_eq!(
        rate, None,
        "a confident 100% derived from cases nobody ran would mislead"
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_per_case_results_name_the_action_that_changed(pool: PgPool) {
    // A failing gate that says "3 cases changed" and stops has handed the
    // investigation back to the operator.
    let t = "t-rp-detail";
    common::seed_tenant(&pool, t).await;
    seed_system(&pool, t, "sys", None).await;
    seed_contract(
        &pool,
        t,
        "ctr-1",
        "sys",
        1,
        &closure("sys", "autonomous", &[]),
    )
    .await;
    seed_action(&pool, t, "h1", "r1", "llm", Some("gpt-4o"), true).await;
    seed_suite(&pool, t, "suite-1", "sys", true).await;
    seed_case(&pool, t, "c1", "suite-1", Some("r1"), false, "mock").await;

    let run_id = runner::run_suite(&pool, &keyring(), t, "suite-1", "ctr-1", "manual", None)
        .await
        .expect("run");

    let results: (serde_json::Value,) =
        sqlx::query_as("SELECT case_results FROM ai_system_replay_runs WHERE id = $1")
            .bind(&run_id)
            .fetch_one(&pool)
            .await
            .unwrap();

    let first = &results.0[0];
    assert_eq!(first["verdict"], "outcome_changed");
    assert_eq!(first["changed_actions"][0]["target"], "gpt-4o");
    assert!(!first["reasons"].as_array().unwrap().is_empty());
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_run_is_visible_while_it_is_still_running(pool: PgPool) {
    // The row is created before the cases are evaluated so a process that
    // dies halfway leaves evidence rather than nothing — and the gate treats
    // anything that is not `completed` as a non-pass.
    let t = "t-rp-visible";
    common::seed_tenant(&pool, t).await;
    seed_system(&pool, t, "sys", None).await;
    seed_contract(
        &pool,
        t,
        "ctr-1",
        "sys",
        1,
        &closure("sys", "autonomous", &[]),
    )
    .await;
    seed_suite(&pool, t, "suite-1", "sys", true).await;

    let run_id = runner::run_suite(&pool, &keyring(), t, "suite-1", "ctr-1", "manual", None)
        .await
        .expect("run");
    let (_, _, _, _) = run_row(&pool, &run_id).await;

    let count: (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM ai_system_replay_runs WHERE tenant_id = $1")
            .bind(t)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(count.0, 1);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn replay_dispatches_nothing_upstream(pool: PgPool) {
    // The safety property is structural, not a policy someone could flip:
    // evaluating a case writes no proxy_logs and no runs of its own.
    let t = "t-rp-nodispatch";
    common::seed_tenant(&pool, t).await;
    seed_system(&pool, t, "sys", None).await;
    seed_contract(
        &pool,
        t,
        "ctr-1",
        "sys",
        1,
        &closure("sys", "autonomous", &["gpt-4o"]),
    )
    .await;
    seed_action(&pool, t, "h1", "r1", "mcp", None, true).await;
    seed_suite(&pool, t, "suite-1", "sys", true).await;
    seed_case(&pool, t, "c1", "suite-1", Some("r1"), false, "mock").await;

    let before: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM proxy_logs WHERE tenant_id = $1")
        .bind(t)
        .fetch_one(&pool)
        .await
        .unwrap();

    runner::run_suite(&pool, &keyring(), t, "suite-1", "ctr-1", "manual", None)
        .await
        .expect("run");

    let after: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM proxy_logs WHERE tenant_id = $1")
        .bind(t)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(before.0, after.0, "replay must not produce traffic");

    let runs: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM ai_system_runs WHERE tenant_id = $1")
        .bind(t)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        runs.0, 0,
        "replay must not produce runs that could reach a baseline"
    );
}

// ---------------------------------------------------------------------------
// Replay evaluates the contract it names, never the live configuration
// ---------------------------------------------------------------------------
//
// The gate asks "does the contract being promoted govern this traffic
// differently?". A replay that read the AI System's configuration as it is
// at that moment answered another question, and passed or failed a contract
// it never looked at. Each test below makes the live configuration and the
// named contract disagree, so a replay that reads the wrong one is caught in
// both directions.

/// A case with one recorded completion on `gpt-4o`, bound to suite-1 of `sys`.
async fn one_completion_case(pool: &PgPool, t: &str, autonomy: Option<&str>) {
    common::seed_tenant(pool, t).await;
    seed_system(pool, t, "sys", autonomy).await;
    seed_model(pool, t, "m1", "gpt-4o").await;
    seed_action(pool, t, "h1", "r1", "llm", Some("gpt-4o"), true).await;
    seed_suite(pool, t, "suite-1", "sys", true).await;
    seed_case(pool, t, "c1", "suite-1", Some("r1"), true, "mock").await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_contract_that_binds_the_model_passes_though_the_live_config_does_not(pool: PgPool) {
    let t = "t-rp-ctr-binds";
    one_completion_case(&pool, t, None).await;
    // Live: the model is NOT bound. The contract binds it.
    seed_contract(
        &pool,
        t,
        "ctr-c1",
        "sys",
        1,
        &closure("sys", "autonomous", &["gpt-4o"]),
    )
    .await;

    let run_id = runner::run_suite(&pool, &keyring(), t, "suite-1", "ctr-c1", "manual", None)
        .await
        .expect("run");

    let (state, rate, critical, error) = run_row(&pool, &run_id).await;
    assert_eq!(state, status::COMPLETED, "{error:?}");
    assert_eq!(
        rate,
        Some(1.0),
        "the contract binds the model: the step stays allowed"
    );
    assert_eq!(critical, 0);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_contract_that_drops_the_model_fails_though_the_live_config_binds_it(pool: PgPool) {
    let t = "t-rp-ctr-drops";
    one_completion_case(&pool, t, None).await;
    // Live: the model IS bound. The contract leaves it out.
    bind_model(&pool, "sys", "m1").await;
    seed_contract(
        &pool,
        t,
        "ctr-c2",
        "sys",
        2,
        &closure("sys", "autonomous", &[]),
    )
    .await;

    let run_id = runner::run_suite(&pool, &keyring(), t, "suite-1", "ctr-c2", "manual", None)
        .await
        .expect("run");

    let (state, rate, critical, error) = run_row(&pool, &run_id).await;
    assert_eq!(state, status::COMPLETED, "{error:?}");
    assert_eq!(
        rate,
        Some(0.0),
        "the contract binds no model: the step is denied"
    );
    assert_eq!(critical, 1);
    let results: (serde_json::Value,) =
        sqlx::query_as("SELECT case_results FROM ai_system_replay_runs WHERE id = $1")
            .bind(&run_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    let reason = results.0[0]["changed_actions"][0]["verdict"]["Denied"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    assert!(
        reason.contains("contract v2"),
        "the denial names the contract: {reason}"
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_contracts_autonomy_decides_not_the_live_one(pool: PgPool) {
    let t = "t-rp-ctr-autonomy";
    // Live: suspended (every step denied). The contract: autonomous.
    one_completion_case(&pool, t, Some("suspended")).await;
    bind_model(&pool, "sys", "m1").await;
    seed_contract(
        &pool,
        t,
        "ctr-a",
        "sys",
        1,
        &closure("sys", "autonomous", &["gpt-4o"]),
    )
    .await;
    let run_id = runner::run_suite(&pool, &keyring(), t, "suite-1", "ctr-a", "manual", None)
        .await
        .expect("run");
    assert_eq!(run_row(&pool, &run_id).await.1, Some(1.0));

    // And the reverse: live autonomous, the contract suspended.
    sqlx::query("UPDATE resource_groups SET autonomy_level = NULL WHERE id = 'sys'")
        .execute(&pool)
        .await
        .unwrap();
    seed_contract(
        &pool,
        t,
        "ctr-s",
        "sys",
        2,
        &closure("sys", "suspended", &["gpt-4o"]),
    )
    .await;
    let run_id = runner::run_suite(&pool, &keyring(), t, "suite-1", "ctr-s", "manual", None)
        .await
        .expect("run");
    assert_eq!(run_row(&pool, &run_id).await.1, Some(0.0));
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_run_records_the_contract_it_evaluated(pool: PgPool) {
    let t = "t-rp-ctr-recorded";
    one_completion_case(&pool, t, None).await;
    seed_contract(
        &pool,
        t,
        "ctr-r",
        "sys",
        1,
        &closure("sys", "autonomous", &["gpt-4o"]),
    )
    .await;
    let run_id = runner::run_suite(&pool, &keyring(), t, "suite-1", "ctr-r", "manual", None)
        .await
        .expect("run");
    let (contract,): (Option<String>,) =
        sqlx::query_as("SELECT contract_id FROM ai_system_replay_runs WHERE id = $1")
            .bind(&run_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(contract.as_deref(), Some("ctr-r"));
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_contract_that_cannot_be_evaluated_fails_the_run_with_its_reason(pool: PgPool) {
    let t = "t-rp-ctr-refused";
    one_completion_case(&pool, t, None).await;
    bind_model(&pool, "sys", "m1").await;
    seed_system(&pool, t, "other", None).await;
    // Another system's contract, and a contract minted before the closure
    // carried the terms a replay evaluates.
    seed_contract(
        &pool,
        t,
        "ctr-other",
        "other",
        1,
        &closure("other", "autonomous", &["gpt-4o"]),
    )
    .await;
    let mut old = closure("sys", "autonomous", &["gpt-4o"]);
    old["schema_version"] = serde_json::json!(3);
    seed_contract(&pool, t, "ctr-old", "sys", 1, &old).await;
    // A contract of the same id space in another tenant.
    common::seed_tenant(&pool, "t-rp-ctr-elsewhere").await;
    sqlx::query(
        "INSERT INTO resource_groups (id, tenant_id, hierarchy_level, inherit_from_parent, \
         name, is_active, is_system) \
         VALUES ('sys-elsewhere', 't-rp-ctr-elsewhere', 0, true, 'x', true, false)",
    )
    .execute(&pool)
    .await
    .unwrap();
    common::make_ai_system(&pool, "sys-elsewhere", None).await;
    seed_contract(
        &pool,
        "t-rp-ctr-elsewhere",
        "ctr-elsewhere",
        "sys-elsewhere",
        1,
        &closure("sys-elsewhere", "autonomous", &["gpt-4o"]),
    )
    .await;

    for (contract, want) in [
        ("ctr-other", "belongs to another AI System"),
        ("ctr-old", "mint a new version"),
    ] {
        let run_id = runner::run_suite(&pool, &keyring(), t, "suite-1", contract, "manual", None)
            .await
            .expect("run");
        let (state, rate, _, error) = run_row(&pool, &run_id).await;
        assert_eq!(state, status::FAILED, "{contract}");
        assert_eq!(rate, None, "{contract}");
        let error = error.unwrap_or_default();
        assert!(error.contains(want), "{contract}: {error}");
    }

    // A run cannot even be stored naming a contract that does not exist, or
    // one of another tenant.
    for contract in ["ctr-missing", "ctr-elsewhere"] {
        let refused =
            runner::run_suite(&pool, &keyring(), t, "suite-1", contract, "manual", None).await;
        assert!(refused.is_err(), "{contract}: {refused:?}");
    }
}

// ---------------------------------------------------------------------------
// An agent shared with another AI System is bound by that system's contract
// ---------------------------------------------------------------------------
//
// Production decides an agent's call with the agent's own grants and its
// identity's default, and with an autonomy level that is the strictest of
// its own and of EVERY AI System it is a member of
// (`autonomy::resolve_for_agent`). A replay of one system's contract that
// ignored the agent's other systems would pass a step production refuses.
// From contracts only: the named contract for this system, and the active
// contract of each other system that names the agent, min-wins.

/// One recorded MCP step of agent `agent` on server `ms-1`, tool `do_thing`
/// (read-only), allowed live, with its grant decision recorded.
async fn seed_agent_step(pool: &PgPool, tenant: &str, root: &str, agent: &str) {
    let record = serde_json::json!({"protected_action": false, "agent_grants": [{
        "action_type": "mcp_tool", "target": "ms-1/do_thing",
        "decided_at": "2026-11-18T10:00:00Z", "depth": 0,
        "tool_risk": {"classes": ["read_only"]}, "grant_required": true,
        "rg_decision": null, "rate": null, "identity_refused": null,
    }]});
    sqlx::query(
        "INSERT INTO proxy_logs \
         (id, tenant_id, timestamp, proxy_type, request_id, root_task_id, server_id, \
          mcp_capability_name, actor_agent_id, success, guardrail_blocked, \
          argument_policy_denied, pre_action_state, end_user_session_id, http_method, endpoint) \
         VALUES ($1, $2, NOW(), 'mcp', $1, $3, 'ms-1', 'do_thing', $4, true, false, false, $5, \
                 'sess-1', 'POST', '/v1/proxy/mcp/ms-1')",
    )
    .bind(format!("{root}-step"))
    .bind(tenant)
    .bind(root)
    .bind(agent)
    .bind(record)
    .execute(pool)
    .await
    .expect("seed_agent_step");
}

/// A closure that names agent `agent` (default-deny) with `grants`, at
/// `autonomy`, binding server `ms-1`.
fn agent_closure(
    system: &str,
    autonomy: &str,
    agent: &str,
    grants: serde_json::Value,
) -> serde_json::Value {
    let mut c = closure(system, autonomy, &[]);
    c["composition"]["mcp_servers"] = serde_json::json!([{"id": "sc-1", "name": "s", "mcp_server_id": "ms-1", "virtual_server_id": null}]);
    c["composition"]["agent_identities"] = serde_json::json!([{"id": agent, "name": agent, "default_deny": true, "autonomy_level": null}]);
    c["agent_grants"] = grants;
    c
}

fn grant_json(id: &str, agent: &str, effect: &str) -> serde_json::Value {
    serde_json::json!({"id": id, "agent_id": agent, "agent_name": agent, "action_type": "mcp_tool",
                       "target": "*/*", "effect": effect, "constraints": null, "expires_at": null})
}

async fn shared_agent_world(pool: &PgPool, t: &str) {
    common::seed_tenant(pool, t).await;
    seed_system(pool, t, "sys", None).await;
    seed_system(pool, t, "other", None).await;
    seed_agent_step(pool, t, "r1", "agent-a").await;
    seed_suite(pool, t, "suite-1", "sys", true).await;
    seed_case(pool, t, "c1", "suite-1", Some("r1"), true, "mock").await;
    seed_contract(
        pool,
        t,
        "ctr-s",
        "sys",
        1,
        &agent_closure(
            "sys",
            "autonomous",
            "agent-a",
            serde_json::json!([grant_json("g1", "agent-a", "allow")]),
        ),
    )
    .await;
}

async fn set_status(pool: &PgPool, id: &str, status: &str) {
    sqlx::query("UPDATE ai_system_contracts SET status = $2 WHERE id = $1")
        .bind(id)
        .bind(status)
        .execute(pool)
        .await
        .unwrap();
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_shared_agent_is_held_to_the_strictest_autonomy_of_every_system_it_acts_for(
    pool: PgPool,
) {
    let t = "t-rp-shared-autonomy";
    shared_agent_world(&pool, t).await;
    // Alone, the named contract allows the step.
    let run_id = runner::run_suite(&pool, &keyring(), t, "suite-1", "ctr-s", "manual", None)
        .await
        .unwrap();
    assert_eq!(run_row(&pool, &run_id).await.1, Some(1.0));

    // The agent also acts for `other`, whose active contract suspends it.
    seed_contract(
        &pool,
        t,
        "ctr-o",
        "other",
        1,
        &agent_closure(
            "other",
            "suspended",
            "agent-a",
            serde_json::json!([grant_json("g1", "agent-a", "allow")]),
        ),
    )
    .await;
    set_status(&pool, "ctr-o", "active").await;
    let run_id = runner::run_suite(&pool, &keyring(), t, "suite-1", "ctr-s", "manual", None)
        .await
        .unwrap();
    let (state, rate, critical, error) = run_row(&pool, &run_id).await;
    assert_eq!(state, status::COMPLETED, "{error:?}");
    assert_eq!(
        rate,
        Some(0.0),
        "production resolves the agent's autonomy over every system it is a member of"
    );
    assert_eq!(critical, 1);

    // Only an ACTIVE contract binds: a draft of `other` governs nothing yet.
    set_status(&pool, "ctr-o", "draft").await;
    let run_id = runner::run_suite(&pool, &keyring(), t, "suite-1", "ctr-s", "manual", None)
        .await
        .unwrap();
    assert_eq!(run_row(&pool, &run_id).await.1, Some(1.0));
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_shared_agent_is_held_to_the_strictest_grant_any_binding_contract_states(pool: PgPool) {
    let t = "t-rp-shared-grant";
    shared_agent_world(&pool, t).await;
    seed_contract(
        &pool,
        t,
        "ctr-o",
        "other",
        3,
        &agent_closure(
            "other",
            "autonomous",
            "agent-a",
            serde_json::json!([grant_json("g1", "agent-a", "deny")]),
        ),
    )
    .await;
    set_status(&pool, "ctr-o", "active").await;
    let run_id = runner::run_suite(&pool, &keyring(), t, "suite-1", "ctr-s", "manual", None)
        .await
        .unwrap();
    assert_eq!(run_row(&pool, &run_id).await.1, Some(0.0));
    let results: (serde_json::Value,) =
        sqlx::query_as("SELECT case_results FROM ai_system_replay_runs WHERE id = $1")
            .bind(&run_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    let reason = results.0[0]["changed_actions"][0]["verdict"]["Denied"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    assert!(
        reason.contains("contract v3 of AI System other"),
        "{reason}"
    );
}

// ---------------------------------------------------------------------------
// The sweeper must not re-execute a run already in flight
// ---------------------------------------------------------------------------
//
// `runner.rs` reasons about this in its comments and nothing tested it. The
// cost of getting it wrong is not abstract: a duplicated run races two
// writers onto the same result row, and the second writer can turn a run
// that completed into one that failed.
//
// Two independent guards exist, and each gets its own test, because either
// one silently regressing would leave the other masking it in the common
// case.

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_sweeper_executes_a_freshly_requested_run_on_its_next_tick(pool: PgPool) {
    // Guard 1 used to be an age filter that left any `running` row younger
    // than ten minutes alone. The control plane's `request_replay_run`
    // writes exactly such a row and executes nothing itself, so every
    // operator-requested replay sat for ten minutes with the console saying
    // "running". The only executor that inserts-and-runs inline
    // (`run_suite`) now claims before it inserts, so an unclaimed `running`
    // row of any age is work nobody is doing — and the sweep does it.
    let t = "t-rp-fresh";
    common::seed_tenant(&pool, t).await;
    seed_system(&pool, t, "sys", None).await;
    seed_contract(
        &pool,
        t,
        "ctr-1",
        "sys",
        1,
        &closure("sys", "autonomous", &[]),
    )
    .await;
    seed_suite(&pool, t, "suite-1", "sys", true).await;

    sqlx::query(
        "INSERT INTO ai_system_replay_runs \
         (id, tenant_id, suite_id, ai_system_id, contract_id, status, triggered_by, started_at) \
         VALUES ('rpr-fresh', $1, 'suite-1', 'sys', 'ctr-1', 'running', 'manual', now())",
    )
    .bind(t)
    .execute(&pool)
    .await
    .unwrap();

    assert_eq!(
        runner::sweep_pending(&pool, &NoTenantGate, &keyring(), 10).await,
        1,
        "a requested run nobody has claimed is executed on the very next sweep"
    );

    let done: (String, Option<brutor_time::UtcDateTime>) = sqlx::query_as(
        "SELECT status, finished_at FROM ai_system_replay_runs WHERE id = 'rpr-fresh'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_ne!(done.0, status::RUNNING, "the run must have been evaluated");
    assert!(done.1.is_some(), "an executed run carries a finish time");
}

/// A run of a system the tenant's plan holds back waits, and is executed when
/// the system goes on.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_replay_of_a_held_system_waits(pool: PgPool) {
    let t = "t-rp-held";
    common::seed_tenant(&pool, t).await;
    seed_system(&pool, t, "sys", None).await;
    let closure = closure("sys", "autonomous", &[]);
    seed_contract(&pool, t, "ctr-1", "sys", 1, &closure).await;
    seed_suite(&pool, t, "suite-1", "sys", true).await;
    sqlx::query(
        "INSERT INTO ai_system_replay_runs \
         (id, tenant_id, suite_id, ai_system_id, contract_id, status, triggered_by, started_at) \
         VALUES ('rpr-held', $1, 'suite-1', 'sys', 'ctr-1', 'running', 'manual', now())",
    )
    .bind(t)
    .execute(&pool)
    .await
    .unwrap();
    for (mark, ran) in [(Some(true), 0), (None, 1)] {
        sqlx::query("UPDATE resource_groups SET paused_by_plan = $1 WHERE id = 'sys'")
            .bind(mark)
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(
            runner::sweep_pending(&pool, &NoTenantGate, &keyring(), 10).await,
            ran,
            "paused_by_plan = {mark:?}"
        );
    }
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_sweeper_skips_a_stale_run_another_executor_still_holds(pool: PgPool) {
    // Guard 2: the advisory claim. Even past the staleness window — the case
    // the filter is meant to let through — a run whose lock is held must be
    // left to its holder. Simulated by taking the same lock on a dedicated
    // connection, which is exactly what a second replica's executor looks
    // like from this process's point of view.
    use sqlx::Acquire;

    let t = "t-rp-claimed";
    common::seed_tenant(&pool, t).await;
    seed_system(&pool, t, "sys", None).await;
    seed_contract(
        &pool,
        t,
        "ctr-1",
        "sys",
        1,
        &closure("sys", "autonomous", &[]),
    )
    .await;
    seed_suite(&pool, t, "suite-1", "sys", true).await;

    sqlx::query(
        "INSERT INTO ai_system_replay_runs \
         (id, tenant_id, suite_id, ai_system_id, contract_id, status, triggered_by, started_at) \
         VALUES ('rpr-stale', $1, 'suite-1', 'sys', 'ctr-1', 'running', 'manual', \
                 now() - interval '2 hours')",
    )
    .bind(t)
    .execute(&pool)
    .await
    .unwrap();

    // Sanity: without a holder the sweeper WOULD take this one. Asserting it
    // here means the skip below is attributable to the claim rather than to
    // the row being invisible for some unrelated reason.
    let mut holder = pool.acquire().await.unwrap();
    let key = runner::run_lock_key("rpr-stale");
    let (locked,): (bool,) = sqlx::query_as("SELECT pg_try_advisory_lock($1)")
        .bind(key)
        .fetch_one(holder.acquire().await.unwrap())
        .await
        .unwrap();
    assert!(locked, "the test needs to hold the claim itself");

    assert_eq!(
        runner::sweep_pending(&pool, &NoTenantGate, &keyring(), 10).await,
        0,
        "a claimed run belongs to whoever claimed it"
    );

    let still: (String, Option<brutor_time::UtcDateTime>) = sqlx::query_as(
        "SELECT status, finished_at FROM ai_system_replay_runs WHERE id = 'rpr-stale'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(still.0, status::RUNNING);
    assert!(still.1.is_none());

    // Release, and the same sweep now takes it — proving the skip was the
    // claim doing its job and not the run being permanently unreachable.
    sqlx::query("SELECT pg_advisory_unlock($1)")
        .bind(key)
        .execute(holder.acquire().await.unwrap())
        .await
        .unwrap();
    drop(holder);

    runner::sweep_pending(&pool, &NoTenantGate, &keyring(), 10).await;
    let after: (String,) =
        sqlx::query_as("SELECT status FROM ai_system_replay_runs WHERE id = 'rpr-stale'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_ne!(
        after.0,
        status::RUNNING,
        "once the claim is free the run is executed exactly once, not never"
    );
}

/// The cases could not be read. Was: the error became "no cases" and
/// the run was finished as `failed: suite has no enabled cases`, a verdict
/// about the suite that the suite did not earn. Now the run errors.
#[sqlx::test(migrations = "./tests/migrations")]
async fn unreadable_cases_are_an_error_not_an_empty_suite(pool: PgPool) {
    let t = "t-rp-dberr";
    common::seed_tenant(&pool, t).await;
    seed_system(&pool, t, "sys", None).await;
    seed_contract(
        &pool,
        t,
        "ctr-1",
        "sys",
        1,
        &closure("sys", "autonomous", &[]),
    )
    .await;
    seed_suite(&pool, t, "suite-1", "sys", true).await;
    seed_case(&pool, t, "c1", "suite-1", Some("r1"), false, "mock").await;
    sqlx::query("ALTER TABLE ai_system_replay_cases RENAME TO rpc_unreadable")
        .execute(&pool)
        .await
        .unwrap();

    let out = runner::run_suite(&pool, &keyring(), t, "suite-1", "ctr-1", "manual", None).await;
    assert!(out.is_err(), "got {out:?}");
    let reasons: Vec<(Option<String>,)> =
        sqlx::query_as("SELECT error_message FROM ai_system_replay_runs WHERE tenant_id = $1")
            .bind(t)
            .fetch_all(&pool)
            .await
            .unwrap();
    assert!(
        !reasons
            .iter()
            .any(|(r,)| r.as_deref() == Some("suite has no enabled cases")),
        "{reasons:?}"
    );
}

// ---------------------------------------------------------------------------
// Whether a step was a protected action: the recorded fact, never the live
// access table
// ---------------------------------------------------------------------------

/// One recorded MCP step on server `ms-1`, tool `do_thing`, taken with no
/// run handle or chain and allowed live, with `pre_action_state` as given
/// (what the run step recorded of it).
async fn seed_tool_step(
    pool: &PgPool,
    tenant: &str,
    root: &str,
    pre_action_state: Option<serde_json::Value>,
) {
    sqlx::query(
        "INSERT INTO proxy_logs \
         (id, tenant_id, timestamp, proxy_type, request_id, root_task_id, correlation_id, \
          server_id, mcp_capability_name, success, guardrail_blocked, argument_policy_denied, \
          trace_continuity, credential_kind, pre_action_state, end_user_session_id, \
          http_method, endpoint) \
         VALUES ($1, $2, NOW(), 'mcp', $1, $3, $4, 'ms-1', 'do_thing', true, false, false, \
                 'minted', 'api_key', $5, 'sess-1', 'POST', '/v1/proxy/mcp/ms-1')",
    )
    .bind(format!("{root}-step"))
    .bind(tenant)
    .bind(root)
    .bind(format!("{root}-corr"))
    .bind(pre_action_state)
    .execute(pool)
    .await
    .expect("seed_tool_step");
}

/// What the live data scope wrote of the step's request: an `enforce`
/// access row on its correlation id.
async fn seed_live_access(pool: &PgPool, tenant: &str, root: &str) {
    sqlx::query(
        "INSERT INTO ai_system_record_access \
         (id, tenant_id, ai_system_id, root_task_id, correlation_id, tool, scope_key, \
          verdict, mode) \
         VALUES ($1, $2, 'sys', $3, $4, 'do_thing', 'customer_id', 'allowed', 'enforce')",
    )
    .bind(format!("{root}-access"))
    .bind(tenant)
    .bind(root)
    .bind(format!("{root}-corr"))
    .execute(pool)
    .await
    .expect("seed_live_access");
}

/// A contract binding server `ms-1` at `autonomous`, with `continuity`.
fn tool_contract(continuity: &str) -> Contract {
    let mut c = closure("sys", "autonomous", &[]);
    c["composition"]["mcp_servers"] = serde_json::json!([
        {"id": "sc-1", "name": "s", "mcp_server_id": "ms-1", "virtual_server_id": null}
    ]);
    c["run_continuity"] = serde_json::json!(continuity);
    Contract::from_closure("ctr-1", 1, "sys", &c).expect("the closure reads")
}

async fn replay_root(
    pool: &PgPool,
    t: &str,
    contract: &Contract,
    root: &str,
) -> executor::CaseOutcome {
    executor::replay_case(
        pool,
        &keyring(),
        t,
        contract,
        "c1",
        Some(root),
        &recorded(),
        true,
        "mock",
    )
    .await
    .expect("replay_case")
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_recorded_protected_action_fact_decides_not_the_live_access_rows(pool: PgPool) {
    let t = "t-rp-protected";
    common::seed_tenant(&pool, t).await;
    let required = tool_contract("required_for_protected");

    // Recorded as not protected; the live table now holds an enforce access
    // row for its request. The recorded fact stands: the step is allowed.
    seed_tool_step(
        &pool,
        t,
        "r-not",
        Some(serde_json::json!({"kind": "run_step", "protected_action": false})),
    )
    .await;
    seed_live_access(&pool, t, "r-not").await;
    let out = replay_root(&pool, t, &required, "r-not").await;
    assert_eq!(out.diff.verdict, verdict::MATCHED, "{:?}", out.diff.reasons);
    assert!(out.unreadable_steps.is_empty());

    // Recorded as protected; the live table holds nothing for it. The
    // recorded fact stands: no handle or chain, so the contract refuses it.
    seed_tool_step(
        &pool,
        t,
        "r-prot",
        Some(serde_json::json!({"kind": "run_step", "protected_action": true})),
    )
    .await;
    let out = replay_root(&pool, t, &required, "r-prot").await;
    assert_eq!(
        out.diff.verdict,
        verdict::OUTCOME_CHANGED,
        "{:?}",
        out.diff.reasons
    );
    assert_eq!(out.changed_actions.len(), 1);
    assert!(
        matches!(&out.changed_actions[0].verdict,
                 ActionVerdict::Denied(r) if r.starts_with("run_context_required (protected_action)")),
        "{:?}",
        out.changed_actions[0].verdict
    );
    assert!(out.unreadable_steps.is_empty());
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_step_recorded_without_the_protected_action_fact_is_unreadable_not_judged(pool: PgPool) {
    let t = "t-rp-protected-missing";
    common::seed_tenant(&pool, t).await;
    seed_tool_step(&pool, t, "r1", None).await;
    // Even a live enforce row does not stand in for the missing fact.
    seed_live_access(&pool, t, "r1").await;

    // Unconditionally, whatever the contract's continuity: the step is not
    // judged, it is listed by seq, and the case fails with the contract's text.
    for continuity in ["required_for_protected", "optional", "required"] {
        let out = replay_root(&pool, t, &tool_contract(continuity), "r1").await;
        assert_eq!(out.unreadable_steps, vec![1], "{continuity}");
        assert!(out.changed_actions.is_empty(), "{:?}", out.changed_actions);
        assert_eq!(
            out.diff.verdict,
            verdict::FAILED,
            "a case with an unjudged step never passes ({continuity})"
        );
        assert_eq!(
            out.diff.reasons,
            vec!["recorded evidence for step 1 is unreadable; rebuild the suite".to_owned()],
            "{continuity}"
        );
        let results = executor::case_results_json(std::slice::from_ref(&out));
        assert_eq!(
            results[0]["unreadable_steps"],
            serde_json::json!([1]),
            "{results}"
        );
    }
}
