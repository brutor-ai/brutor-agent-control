// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! A change preview replays on the path a contract's replay takes, and never
//! reaches a live decision.
//!
//! A preview holds two closures the Control Plane built with its one
//! resolver: the AI System's configuration when the preview was made
//! (`base`) and the same with a drafted change (`draft`). A run names one
//! side instead of a contract, and the runner, the loader and the executor
//! are the contract's own (`services::replay::contract::load_named`). What
//! is proven here:
//!
//! * the run evaluates the side it names, never the live configuration and
//!   never the other side;
//! * a preview that has expired, or is another AI System's, fails the run
//!   with its reason;
//! * the gateway's live decisions (the agent's grants and default, the AI
//!   System's autonomy) read the configuration, not a permissive draft
//!   sitting in the table. `tests/replay_guard.rs` holds the same as a rule
//!   on the source: nothing but the replay loader names the table.

use sqlx::PgPool;

use brutor_gateway_core::services::agent_authz::{Counters, Decision, ToolRisk, decide_for_agent};
use brutor_gateway_core::services::autonomy::{self, Autonomy};
use brutor_gateway_core::services::replay::{
    contract::{Named, preview_side},
    runner, status,
};

use super::common;
use super::replay::{
    bind_model, closure, keyring, run_row, seed_action, seed_case, seed_model, seed_suite,
    seed_system,
};

async fn seed_preview(
    pool: &PgPool,
    tenant: &str,
    id: &str,
    system: &str,
    base: &serde_json::Value,
    draft: &serde_json::Value,
    expires_in: &str,
) {
    // The test's own SQL text.
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "INSERT INTO ai_system_change_previews \
         (id, tenant_id, ai_system_id, changes, base_closure, base_hash, draft_closure, \
          draft_hash, created_at, expires_at) \
         VALUES ($1, $2, $3, '[]'::jsonb, $4, 'sha256:base', $5, 'sha256:draft', \
                 now() - interval '8 days', now() + interval '{expires_in}')"
    )))
    .bind(id)
    .bind(tenant)
    .bind(system)
    .bind(base)
    .bind(draft)
    .execute(pool)
    .await
    .expect("seed_preview");
}

/// One completion of `gpt-4o`, allowed live, frozen as case `c1`.
async fn one_completion(pool: &PgPool, t: &str) {
    common::seed_tenant(pool, t).await;
    seed_system(pool, t, "sys", None).await;
    seed_model(pool, t, "m1", "gpt-4o").await;
    bind_model(pool, "sys", "m1").await;
    seed_action(pool, t, "h1", "r1", "llm", Some("gpt-4o"), true).await;
    seed_suite(pool, t, "suite-1", "sys", true).await;
    seed_case(pool, t, "c1", "suite-1", Some("r1"), true, "mock").await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn each_side_of_a_preview_is_evaluated_as_a_contract_is(pool: PgPool) {
    let t = "t-rp-preview-sides";
    one_completion(&pool, t).await;
    // The draft drops the model the recorded step used; the base keeps it.
    seed_preview(
        &pool,
        t,
        "cpv-1",
        "sys",
        &closure("sys", "autonomous", &["gpt-4o"]),
        &closure("sys", "autonomous", &[]),
        "1 day",
    )
    .await;

    let base = runner::run_named(
        &pool,
        &keyring(),
        t,
        "suite-1",
        Named::Preview {
            id: "cpv-1",
            side: preview_side::BASE,
        },
        "manual",
        None,
    )
    .await
    .expect("base run");
    let draft = runner::run_named(
        &pool,
        &keyring(),
        t,
        "suite-1",
        Named::Preview {
            id: "cpv-1",
            side: preview_side::DRAFT,
        },
        "manual",
        None,
    )
    .await
    .expect("draft run");

    let (s, rate, critical, error) = run_row(&pool, &base).await;
    assert_eq!(s, status::COMPLETED, "{error:?}");
    assert_eq!((rate, critical), (Some(1.0), 0), "the base binds the model");
    let (s, rate, critical, error) = run_row(&pool, &draft).await;
    assert_eq!(s, status::COMPLETED, "{error:?}");
    assert_eq!(
        (rate, critical),
        (Some(0.0), 1),
        "the draft does not: the step is denied, though the live configuration binds it"
    );

    let (contract, preview, side, results): (
        Option<String>,
        Option<String>,
        Option<String>,
        serde_json::Value,
    ) = sqlx::query_as(
        "SELECT contract_id, preview_id, preview_side, case_results \
           FROM ai_system_replay_runs WHERE id = $1",
    )
    .bind(&draft)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        (contract, preview.as_deref(), side.as_deref()),
        (None, Some("cpv-1"), Some("draft")),
        "a preview's run names no contract, so the gate never counts it"
    );
    let reason = results[0]["changed_actions"][0]["verdict"]["Denied"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    assert!(
        reason.contains("the previewed change"),
        "the denial names the draft: {reason}"
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_preview_that_cannot_be_evaluated_fails_the_run_with_its_reason(pool: PgPool) {
    let t = "t-rp-preview-refused";
    one_completion(&pool, t).await;
    seed_system(&pool, t, "other", None).await;
    let c = closure("sys", "autonomous", &["gpt-4o"]);
    seed_preview(&pool, t, "cpv-expired", "sys", &c, &c, "-1 second").await;
    let other = closure("other", "autonomous", &["gpt-4o"]);
    seed_preview(&pool, t, "cpv-other", "other", &other, &other, "1 day").await;

    for (id, want) in [
        ("cpv-expired", "has expired"),
        ("cpv-other", "belongs to another AI System"),
        ("cpv-missing", "does not exist in this tenant"),
    ] {
        // A run naming a missing preview cannot be stored (foreign key);
        // the loader's refusal is reached through the other two.
        let run = runner::run_named(
            &pool,
            &keyring(),
            t,
            "suite-1",
            Named::Preview {
                id,
                side: preview_side::DRAFT,
            },
            "manual",
            None,
        )
        .await;
        if id == "cpv-missing" {
            assert!(run.is_err(), "{run:?}");
            continue;
        }
        let (s, rate, _, error) = run_row(&pool, &run.expect("run")).await;
        assert_eq!(s, status::FAILED, "{id}");
        assert_eq!(rate, None, "{id}");
        let error = error.unwrap_or_default();
        assert!(error.contains(want), "{id}: {error}");
    }
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_live_decision_never_reads_a_draft(pool: PgPool) {
    let t = "t-rp-preview-live";
    common::seed_tenant(&pool, t).await;
    seed_system(&pool, t, "sys", Some("suspended")).await;
    // Live: the agent denies what no grant allows, and holds no grant.
    sqlx::query(
        "INSERT INTO agent_identities (id, tenant_id, name, source, enabled, status, default_deny) \
         VALUES ('agent-1', $1, 'agent-1', 'manual', true, 'active', true)",
    )
    .bind(t)
    .execute(&pool)
    .await
    .unwrap();
    // A draft that would let it do anything, under an autonomous system.
    let mut draft = closure("sys", "autonomous", &["gpt-4o"]);
    draft["composition"]["agent_identities"] = serde_json::json!([{
        "id": "agent-1", "name": "agent-1", "default_deny": false, "autonomy_level": "autonomous"
    }]);
    draft["agent_grants"] = serde_json::json!([{
        "id": "g-draft", "agent_id": "agent-1", "agent_name": "agent-1", "action_type": "llm_call",
        "target": "*", "effect": "allow", "constraints": null, "expires_at": null
    }]);
    let base = closure("sys", "suspended", &[]);
    seed_preview(&pool, t, "cpv-live", "sys", &base, &draft, "1 day").await;

    let out = decide_for_agent(
        &pool,
        t,
        "agent-1",
        "llm_call",
        "gpt-4o",
        None,
        0,
        Counters::Preview,
        &ToolRisk::NotATool,
    )
    .await
    .unwrap();
    assert_eq!(
        out.decision,
        Decision::Deny,
        "the live decision is the configuration's"
    );
    assert_eq!(out.matched_grant_id, None, "no grant of the draft matched");

    let resolution = autonomy::resolve_for_group(&pool, t, "sys").await;
    assert_eq!(
        resolution.level,
        Autonomy::Suspended,
        "the AI System's live autonomy is the configuration's, not the draft's"
    );
}
