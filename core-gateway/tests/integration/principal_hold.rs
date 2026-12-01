// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! An operator who aborts a run may also hold its principal: every
//! side-effecting step of that principal is then refused, in every run,
//! until a person restores it. Read-only steps proceed.
//!
//! Each replica caches the answer (30 s), and checks the tenant's hold epoch
//! in Redis on every hit: the control plane moves it after every hold and
//! restoration, so a change reaches a replica on its next step even when
//! the notification never arrived. A hold that cannot be read is held.

use sqlx::PgPool;

use brutor_gateway_core::services::SharedState;
use brutor_gateway_core::services::autonomy::CallKind;
use brutor_gateway_core::services::run_budget::{self, BookingSurface};
use brutor_gateway_core::services::run_continuity::CallerClass;
use brutor_gateway_core::services::run_controls::{RunRefusal, RunScope, Step, StepKind};
use brutor_gateway_core::services::run_identity::Continuity;
use brutor_gateway_core::services::run_intervention;

use super::run_actions::replica;
use crate::common;

fn names() -> (String, String) {
    let id = ulid::Ulid::new().to_string().to_lowercase();
    (format!("t-hold-{id}"), format!("agent:a-{id}"))
}

fn scope(principal: &str, run: &str) -> RunScope {
    RunScope {
        run_id: run.to_owned(),
        parent_task_id: None,
        root_kind: None,
        depth: 0,
        depth_source: brutor_gateway_core::services::run_identity::DepthSource::Root,
        principal_ref: Some(principal.to_owned()),
        starts_run: true,
        continuity: Continuity::Asserted,
        handle_ai_system_id: None,
        caller: CallerClass::Principal,
        opened_by: "first_call".into(),
        depth_binding: None,
    }
}

async fn take(
    state: &SharedState,
    tenant: &str,
    principal: &str,
    run: &str,
    kind: StepKind,
    call_kind: CallKind,
) -> Result<(), Box<RunRefusal>> {
    let action = run_budget::canonical_action(BookingSurface::Mcp, "srv-hold", Some("send"));
    let scope = scope(principal, run);
    let admitted = crate::common::check_and_admit(
        state,
        Step {
            price: brutor_gateway_core::services::tool_pricing::StepPrice::NotPriceable,
            tenant_id: tenant,
            group_id: None,
            run: &scope,
            kind,
            surface: (kind == StepKind::Action).then_some(BookingSurface::Mcp),
            action: (kind == StepKind::Action).then_some(action.as_str()),
            named_action: None,
            data_scope_name: None,
            call_kind,
        },
    )
    .await?;
    admitted.commit().await;
    Ok(())
}

async fn hold(pool: &PgPool, tenant: &str, principal: &str, id: &str) {
    sqlx::query(
        "INSERT INTO run_interventions (id, tenant_id, root_task_id, action, reason, status, \
         hold_principal, held_principal_ref) \
         VALUES ($1, $2, $3, 'abort', 'leaked key', 'effective', true, $4)",
    )
    .bind(id)
    .bind(tenant)
    .bind(format!("aborted-{id}"))
    .bind(principal)
    .execute(pool)
    .await
    .expect("hold");
}

async fn restore(pool: &PgPool, id: &str) {
    sqlx::query(
        "UPDATE run_interventions SET principal_restored_at = now(), \
         principal_restored_by = 'admin' WHERE id = $1",
    )
    .bind(id)
    .execute(pool)
    .await
    .expect("restore");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_held_principal_is_refused_side_effects_in_every_run_and_keeps_its_reads(pool: PgPool) {
    let (tenant, principal) = names();
    common::seed_tenant(&pool, &tenant).await;
    hold(&pool, &tenant, &principal, "ri-held").await;
    let state = replica(&pool).await;

    for run in ["run-a", "run-b"] {
        let refused = take(
            &state,
            &tenant,
            &principal,
            run,
            StepKind::Action,
            CallKind::SideEffecting,
        )
        .await
        .expect_err("a side-effecting step of a held principal");
        assert_eq!(*refused, RunRefusal::PrincipalHeld);
        assert_eq!(refused.status().as_u16(), 403);
        assert_eq!(refused.subtype(), "autonomy_block");
        assert_eq!(refused.error_type(), Some("principal_held"));
        assert_eq!(refused.message(), run_intervention::HELD_MESSAGE);
    }
    take(
        &state,
        &tenant,
        &principal,
        "run-a",
        StepKind::Action,
        CallKind::ReadOnly,
    )
    .await
    .expect("a read-only action proceeds");
    take(
        &state,
        &tenant,
        &principal,
        "run-a",
        StepKind::ModelCall,
        CallKind::ReadOnly,
    )
    .await
    .expect("a model call proceeds");
    // Another principal of the tenant is not held.
    let (_, other) = names();
    take(
        &state,
        &tenant,
        &other,
        "run-c",
        StepKind::Action,
        CallKind::SideEffecting,
    )
    .await
    .expect("another principal acts");
}

/// A replica that cached "not held" and never heard the notification sees
/// the hold on its next step once the epoch moved, and the restoration the
/// same way.
#[sqlx::test(migrations = "./tests/migrations")]
async fn the_epoch_carries_a_hold_and_a_restore_past_a_cached_answer(pool: PgPool) {
    let (tenant, principal) = names();
    common::seed_tenant(&pool, &tenant).await;
    let state = replica(&pool).await;
    take(
        &state,
        &tenant,
        &principal,
        "run-a",
        StepKind::Action,
        CallKind::SideEffecting,
    )
    .await
    .expect("not held yet: cached");

    hold(&pool, &tenant, &principal, "ri-epoch").await;
    state
        .usage_state
        .bump_principal_hold_epoch(&tenant)
        .await
        .expect("epoch");
    assert_eq!(
        take(
            &state,
            &tenant,
            &principal,
            "run-a",
            StepKind::Action,
            CallKind::SideEffecting
        )
        .await,
        Err(Box::new(RunRefusal::PrincipalHeld)),
        "the moved epoch makes the cached answer stale"
    );

    restore(&pool, "ri-epoch").await;
    state
        .usage_state
        .bump_principal_hold_epoch(&tenant)
        .await
        .expect("epoch");
    take(
        &state,
        &tenant,
        &principal,
        "run-a",
        StepKind::Action,
        CallKind::SideEffecting,
    )
    .await
    .expect("restored: acts again on the next step");
}

/// The notification drops the cached answer (`invalidate`), and the
/// sweeper's reconcile rebuilds every held principal at the current epoch.
#[sqlx::test(migrations = "./tests/migrations")]
async fn the_notification_and_the_reconcile_carry_a_hold(pool: PgPool) {
    let (tenant, principal) = names();
    common::seed_tenant(&pool, &tenant).await;
    let state = replica(&pool).await;
    take(
        &state,
        &tenant,
        &principal,
        "run-a",
        StepKind::Action,
        CallKind::SideEffecting,
    )
    .await
    .expect("not held yet: cached");
    hold(&pool, &tenant, &principal, "ri-notify").await;
    state.principal_hold_cache.invalidate(&tenant, &principal);
    assert_eq!(
        take(
            &state,
            &tenant,
            &principal,
            "run-a",
            StepKind::Action,
            CallKind::SideEffecting
        )
        .await,
        Err(Box::new(RunRefusal::PrincipalHeld))
    );
    run_intervention::reconcile_holds(&pool, &state.usage_state, &state.principal_hold_cache).await;
    assert_eq!(
        take(
            &state,
            &tenant,
            &principal,
            "run-b",
            StepKind::Action,
            CallKind::SideEffecting
        )
        .await,
        Err(Box::new(RunRefusal::PrincipalHeld))
    );
    assert_eq!(
        run_intervention::parse_hold_payload(&format!("{tenant}\t{principal}")),
        Some((tenant.clone(), principal.clone()))
    );
}

/// A hold that cannot be read is held: the side-effecting step is refused.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_hold_that_cannot_be_read_is_held(pool: PgPool) {
    let (tenant, principal) = names();
    common::seed_tenant(&pool, &tenant).await;
    let state = replica(&pool).await;
    sqlx::query("ALTER TABLE run_interventions RENAME COLUMN held_principal_ref TO gone")
        .execute(&pool)
        .await
        .expect("break the record");
    let held = run_intervention::principal_held(
        &pool,
        &state.usage_state,
        &state.principal_hold_cache,
        &tenant,
        &principal,
    )
    .await;
    assert!(
        held.is_err(),
        "an unreadable hold is an error, never `not held`"
    );
    let refused = take(
        &state,
        &tenant,
        &principal,
        "run-a",
        StepKind::Action,
        CallKind::SideEffecting,
    )
    .await
    .expect_err("refused");
    assert_eq!(*refused, RunRefusal::PrincipalHeld);
}
