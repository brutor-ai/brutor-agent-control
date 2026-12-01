// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! What one principal may start and hold open, on the shared Redis.
//!
//! A caller stays under every per-run ceiling by putting each step in a run
//! of its own: rotating its run ids. The principal ceilings bound that,
//! always on, whatever the system's run continuity: 200 new runs an hour and
//! 50 open runs by default, each overridable by the group's envelope. They
//! are dimensions of the run step's one admission, so two replicas on one
//! Redis see one count.

use std::sync::Arc;

use sqlx::PgPool;

use brutor_gateway_core::services::SharedState;
use brutor_gateway_core::services::autonomy::CallKind;
use brutor_gateway_core::services::run_budget::{
    self, BookingSurface, DEFAULT_MAX_NEW_RUNS_PER_WINDOW, DEFAULT_MAX_OPEN_RUNS_PER_PRINCIPAL,
};
use brutor_gateway_core::services::run_continuity::CallerClass;
use brutor_gateway_core::services::run_controls::{RunRefusal, RunScope, Step, StepKind};
use brutor_gateway_core::services::run_identity::Continuity;

use super::run_actions::replica;
use crate::common;

/// A tenant and a principal of this test's own: the Redis is shared.
fn names(test: &str) -> (String, String) {
    let id = ulid::Ulid::new().to_string().to_lowercase();
    (format!("t-ceil-{test}-{id}"), format!("agent:a-{id}"))
}

async fn seed_group(pool: &PgPool, tenant: &str, group: &str, envelope: serde_json::Value) {
    common::seed_tenant(pool, tenant).await;
    sqlx::query(
        "INSERT INTO resource_groups (id, tenant_id, hierarchy_level, inherit_from_parent, \
         name, is_active, is_system, group_type, operating_envelope) \
         VALUES ($1, $2, 0, true, 'Ceilings', true, false, 'TEAM', $3)",
    )
    .bind(group)
    .bind(tenant)
    .bind(envelope)
    .execute(pool)
    .await
    .expect("seed group");
}

fn scope(principal: &str, run: &str, starts_run: bool) -> RunScope {
    RunScope {
        run_id: run.to_owned(),
        parent_task_id: None,
        root_kind: None,
        depth: 0,
        depth_source: brutor_gateway_core::services::run_identity::DepthSource::Root,
        principal_ref: Some(principal.to_owned()),
        starts_run,
        continuity: if starts_run {
            Continuity::Asserted
        } else {
            Continuity::Handle
        },
        handle_ai_system_id: None,
        caller: CallerClass::Principal,
        opened_by: "first_call".into(),
        depth_binding: None,
    }
}

async fn step(
    state: &SharedState,
    tenant: &str,
    group: &str,
    run: &RunScope,
) -> Result<(), Box<RunRefusal>> {
    let action = run_budget::canonical_action(BookingSurface::Mcp, "srv-ceil", Some("lookup"));
    let admitted = crate::common::check_and_admit(
        state,
        Step {
            price: brutor_gateway_core::services::tool_pricing::StepPrice::NotPriceable,
            tenant_id: tenant,
            group_id: Some(group),
            run,
            kind: StepKind::Action,
            surface: Some(BookingSurface::Mcp),
            action: Some(&action),
            named_action: None,
            data_scope_name: Some("lookup"),
            call_kind: CallKind::ReadOnly,
        },
    )
    .await?;
    admitted.commit().await;
    Ok(())
}

/// Rotating run ids under the defaults: the 51st open run is refused, as
/// a run cap (429, `run_cap_reached`, `max_open_runs_per_principal`).
#[sqlx::test(migrations = "./tests/migrations")]
async fn rotating_run_ids_hits_the_open_runs_ceiling(pool: PgPool) {
    let (tenant, principal) = names("open");
    let group = "rg-ceil-open";
    seed_group(&pool, &tenant, group, serde_json::json!({})).await;
    let state = replica(&pool).await;
    for i in 0..DEFAULT_MAX_OPEN_RUNS_PER_PRINCIPAL {
        step(
            &state,
            &tenant,
            group,
            &scope(&principal, &format!("run-{i}"), true),
        )
        .await
        .unwrap_or_else(|r| panic!("run {i} is under the ceiling: {r:?}"));
    }
    let refused = step(&state, &tenant, group, &scope(&principal, "run-51", true))
        .await
        .expect_err("the 51st open run is refused");
    assert!(
        matches!(*refused, RunRefusal::TooManyOpenRuns(_)),
        "{refused:?}"
    );
    assert_eq!(refused.status().as_u16(), 429);
    assert_eq!(refused.subtype(), "run_cap_reached");
    assert!(
        refused.message().contains("max_open_runs_per_principal"),
        "{}",
        refused.message()
    );
    // A run it holds open continues, and one more step of an open run is
    // no new run.
    step(&state, &tenant, group, &scope(&principal, "run-7", false))
        .await
        .expect("an open run continues");
    step(&state, &tenant, group, &scope(&principal, "run-7", true))
        .await
        .expect("a root already open is admitted again");
    // Ending one frees its place.
    state
        .usage_state
        .close_open_run(&tenant, &principal, "run-3")
        .await
        .expect("close");
    step(&state, &tenant, group, &scope(&principal, "run-51", true))
        .await
        .expect("a freed place admits the next run");
    // A run no longer counted open (closed as idle, then continued by its
    // handle) is counted again, and refused at the ceiling: a run
    // continued is a run held.
    state
        .usage_state
        .close_open_run(&tenant, &principal, "run-9")
        .await
        .expect("close");
    step(&state, &tenant, group, &scope(&principal, "run-52", true))
        .await
        .expect("the freed place is taken");
    let refused = step(&state, &tenant, group, &scope(&principal, "run-9", false))
        .await
        .expect_err("continuing a closed run at the ceiling is refused");
    assert!(
        matches!(*refused, RunRefusal::TooManyOpenRuns(_)),
        "{refused:?}"
    );
}

/// Rotating run ids with the open-runs ceiling raised by the envelope and
/// the window shortened: the 201st new run in the window is refused, as a
/// rate (429, `rate_limit_credential`).
#[sqlx::test(migrations = "./tests/migrations")]
async fn rotating_run_ids_hits_the_new_runs_ceiling(pool: PgPool) {
    let (tenant, principal) = names("new");
    let group = "rg-ceil-new";
    seed_group(
        &pool,
        &tenant,
        group,
        serde_json::json!({"max_open_runs_per_principal": 1000, "new_runs_window_seconds": 60}),
    )
    .await;
    let state = replica(&pool).await;
    for i in 0..DEFAULT_MAX_NEW_RUNS_PER_WINDOW {
        step(
            &state,
            &tenant,
            group,
            &scope(&principal, &format!("run-{i}"), true),
        )
        .await
        .unwrap_or_else(|r| panic!("run {i} is under the ceiling: {r:?}"));
    }
    let refused = step(&state, &tenant, group, &scope(&principal, "run-201", true))
        .await
        .expect_err("the 201st new run is refused");
    assert!(
        matches!(*refused, RunRefusal::TooManyNewRuns(_)),
        "{refused:?}"
    );
    assert_eq!(refused.subtype(), "rate_limit_credential");
    let block = refused.rate_block().expect("a rate block");
    assert!((1..=60).contains(&block.retry_after_secs), "{block:?}");
    // Another principal is not counted with it.
    let (_, other) = names("other");
    step(&state, &tenant, group, &scope(&other, "run-201", true))
        .await
        .expect("another principal has its own ceiling");
}

/// 20 parallel new runs of one principal under a ceiling of 5, split over
/// two replicas of one Redis: exactly 5 are admitted.
#[sqlx::test(migrations = "./tests/migrations")]
async fn two_replicas_admit_exactly_the_open_runs_ceiling(pool: PgPool) {
    let (tenant, principal) = names("race");
    let group = "rg-ceil-race";
    seed_group(
        &pool,
        &tenant,
        group,
        serde_json::json!({"max_open_runs_per_principal": 5}),
    )
    .await;
    let replicas = [replica(&pool).await, replica(&pool).await];
    let tenant = Arc::new(tenant);
    let principal = Arc::new(principal);
    let mut tasks = Vec::new();
    for i in 0..20 {
        let state = replicas[i % 2].clone();
        let (tenant, principal) = (tenant.clone(), principal.clone());
        tasks.push(tokio::spawn(async move {
            step(
                &state,
                &tenant,
                group,
                &scope(&principal, &format!("race-{i}"), true),
            )
            .await
        }));
    }
    let mut admitted = 0;
    for task in tasks {
        match task.await.expect("task") {
            Ok(()) => admitted += 1,
            Err(r) if matches!(*r, RunRefusal::TooManyOpenRuns(_)) => {}
            Err(other) => panic!("only the open-runs ceiling refuses: {other:?}"),
        }
    }
    assert_eq!(admitted, 5, "exactly the ceiling, across two replicas");
    let open = replicas[0]
        .usage_state
        .open_runs_at(
            &tenant,
            &principal,
            brutor_gateway_core::services::cache::usage_state::now_ms_for_tests(),
        )
        .await
        .expect("read");
    assert_eq!(open, 5);
}
