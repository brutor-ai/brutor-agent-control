// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The A2A pending timeout sweep against a real Postgres and a real Redis: a
//! dispatched A2A step parked under its task is decided on the AI System's
//! timeout as it is set now, and stays parked under its task whatever the
//! sweep finds.
//!
//! * A timeout that cannot be read decides nothing: the step stays parked
//!   under its task, so the task's terminal state still completes it.
//! * A timeout lengthened since the step was parked parks it again to the new
//!   time under the same task.

use brutor_gateway_core::services::SharedState;
use brutor_gateway_core::services::run_controls::{self, PolicyAsk};
use brutor_gateway_core::services::run_facts::Relayed;
use brutor_gateway_core::services::run_history::{self, Answer, Reply, Surface};
use brutor_gateway_core::services::run_policy;
use serde_json::json;
use sqlx::PgPool;

/// The sweep takes every due entry of the one parked set, so the tests of
/// this module run one at a time (`.config/nextest.toml` too).
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

const ACTION: &str = "a2a:card-park-sweep";

fn scope_of(run: &str) -> run_controls::RunScope {
    run_controls::RunScope {
        run_id: run.to_owned(),
        parent_task_id: None,
        root_kind: None,
        depth: 0,
        depth_source: brutor_gateway_core::services::run_identity::DepthSource::Root,
        principal_ref: Some("agent:a1".into()),
        starts_run: true,
        continuity: brutor_gateway_core::services::run_identity::Continuity::Minted,
        handle_ai_system_id: None,
        caller: brutor_gateway_core::services::run_continuity::CallerClass::Principal,
        opened_by: "first_call".into(),
        depth_binding: None,
    }
}

/// The AI System's A2A pending timeout when its step is parked: the
/// shortest there is, so the step is due long before any step parked with the
/// default, which a sweep here leaves alone.
const PARKED_TIMEOUT_SECS: i64 = 60;

/// A tenant and an AI System that keeps a run history (an audited policy on
/// the A2A action), with an A2A pending timeout of [`PARKED_TIMEOUT_SECS`].
async fn seed_system(pool: &PgPool) -> (String, String) {
    let tenant = format!("t-{}", uuid::Uuid::new_v4().simple());
    let sys = format!("sys-{}", uuid::Uuid::new_v4().simple());
    crate::common::seed_tenant(pool, &tenant).await;
    crate::common::seed_resource_group(pool, &sys, &tenant).await;
    let rule = json!({
        "id": "a2a-cap", "kind": "at_most", "applies_to": {"action": ACTION},
        "event": {"action": ACTION, "phase": "request"}, "n": 100,
        "effect": "deny", "mode": "audit", "message": "At most 100 delegations."
    });
    let stored = run_policy::StoredPolicy::from_rule(&rule, 1, true);
    sqlx::query(
        "INSERT INTO run_policies (tenant_id, group_id, id, kind, definition, effect, mode, version, enabled) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, 1, true)",
    )
    .bind(&tenant)
    .bind(&sys)
    .bind(&stored.id)
    .bind(&stored.kind)
    .bind(&stored.definition)
    .bind(&stored.effect)
    .bind(&stored.mode)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE resource_groups SET a2a_pending_timeout_seconds = $3 WHERE tenant_id = $1 AND id = $2",
    )
    .bind(&tenant)
    .bind(&sys)
    .bind(PARKED_TIMEOUT_SECS as i32)
    .execute(pool)
    .await
    .unwrap();
    (tenant, sys)
}

/// A dispatched A2A step whose reply named task `task_id`, still working:
/// parked under that task. Returns when it was requested (ms).
async fn park_working_step(state: &SharedState, tenant: &str, sys: &str, task_id: &str) -> i64 {
    let run = format!("r-{}", uuid::Uuid::new_v4().simple());
    let scope = scope_of(&run);
    let ask = PolicyAsk {
        tenant_id: tenant,
        ai_system_id: Some(sys),
        run: &scope,
        action: ACTION,
        args: None,
        principal: None,
        chain: None,
        delegates: None,
        provenance: brutor_gateway_core::services::run_history::Provenance::GatewayObserved,
        scopes: &[],
    };
    let mut judged = run_controls::judge_step(state, &ask)
        .await
        .unwrap()
        .expect("a history-keeping system");
    let step = || run_controls::Step {
        price: brutor_gateway_core::services::tool_pricing::StepPrice::NotPriceable,
        tenant_id: tenant,
        group_id: Some(sys),
        run: &scope,
        kind: run_controls::StepKind::Action,
        surface: Some(brutor_gateway_core::services::run_budget::BookingSurface::A2a),
        action: Some(ACTION),
        named_action: Some(ACTION),
        data_scope_name: Some(ACTION),
        call_kind: brutor_gateway_core::services::autonomy::CallKind::ReadOnly,
    };
    let checked = run_controls::check(state, step()).await.expect("checked");
    let run_controls::StepAdmission::Admitted(admitted) =
        run_controls::admit_step(state, &checked, &step(), Some(&mut judged))
            .await
            .expect("admitted")
    else {
        panic!("the step is admitted");
    };
    let event = admitted.event.expect("the dispatched step's event");
    let requested = event.event().requested_at_ms;
    let working = json!({"result": {"id": task_id, "status": {"state": "working"}}});
    let replies = [Reply::A2aMessage(&working)];
    let record = run_history::complete(
        state,
        event,
        Answer {
            surface: Surface::A2a,
            replies: &replies,
            source: None,
            result: Relayed::NotJson,
            task_id: Some(task_id),
        },
    )
    .await;
    assert_eq!(
        record.phase, "request",
        "a working task's step is parked, still pending"
    );
    assert_eq!(record.action, ACTION);
    requested
}

/// The task's terminal state, relayed later: the parked step it completes.
async fn complete_by_task(
    state: &SharedState,
    tenant: &str,
    task_id: &str,
) -> Option<brutor_gateway_core::services::run_history_durable::RunEventRecord> {
    let done = json!({"result": {"id": task_id, "status": {"state": "completed"}}});
    run_history::resume_parked(state, tenant, task_id, &done, None).await
}

/// Was: the timeout read's error was taken for "the timeout as parked", so a
/// sweep that could not read the AI System's timeout timed the step out on a
/// value that may have been lengthened since, and its task's terminal state
/// then found nothing to complete.
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_unreadable_timeout_decides_nothing_and_the_step_stays_parked(pool: PgPool) {
    let _serial = SERIAL.lock().await;
    let (tenant, sys) = seed_system(&pool).await;
    let state = crate::common::build_test_state_with_redis(pool.clone()).await;
    let task_id = format!("task-{}", uuid::Uuid::new_v4().simple());
    let requested = park_working_step(&state, &tenant, &sys, &task_id).await;
    let past_due = requested + (PARKED_TIMEOUT_SECS + 60) * 1000;

    super::db_error_fail_closed::make_unreadable(&pool, "resource_groups").await;
    assert_eq!(
        run_history::sweep_parked(&state, past_due).await,
        0,
        "a sweep that cannot read the timeouts times nothing out"
    );
    sqlx::query("ALTER TABLE resource_groups_unreadable RENAME TO resource_groups")
        .execute(&pool)
        .await
        .unwrap();

    let completed = complete_by_task(&state, &tenant, &task_id)
        .await
        .expect("the step is still parked under its task");
    assert_eq!(
        completed.phase,
        "response",
        "{}",
        completed.final_reason.as_deref().unwrap_or("-")
    );
}

/// Was: a step whose AI System's timeout was lengthened since it was parked
/// was parked again under its log id, so its task's terminal state no longer
/// found it.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_lengthened_timeout_parks_the_step_again_under_its_task(pool: PgPool) {
    let _serial = SERIAL.lock().await;
    let (tenant, sys) = seed_system(&pool).await;
    let state = crate::common::build_test_state_with_redis(pool.clone()).await;
    let task_id = format!("task-{}", uuid::Uuid::new_v4().simple());
    let requested = park_working_step(&state, &tenant, &sys, &task_id).await;
    let past_parked = requested + (PARKED_TIMEOUT_SECS + 60) * 1000;

    sqlx::query(
        "UPDATE resource_groups SET a2a_pending_timeout_seconds = 86400 \
         WHERE tenant_id = $1 AND id = $2",
    )
    .bind(&tenant)
    .bind(&sys)
    .execute(&pool)
    .await
    .unwrap();
    run_history::sweep_parked(&state, past_parked).await;

    let completed = complete_by_task(&state, &tenant, &task_id)
        .await
        .expect("the step is parked again under its task");
    assert_eq!(
        completed.phase,
        "response",
        "{}",
        completed.final_reason.as_deref().unwrap_or("-")
    );
}

/// The timeout as it is set when the sweep runs is the one applied: a step
/// past it is final `error`, and its task's terminal state finds nothing.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_step_past_its_timeout_is_timed_out(pool: PgPool) {
    let _serial = SERIAL.lock().await;
    let (tenant, sys) = seed_system(&pool).await;
    let state = crate::common::build_test_state_with_redis(pool.clone()).await;
    let task_id = format!("task-{}", uuid::Uuid::new_v4().simple());
    let requested = park_working_step(&state, &tenant, &sys, &task_id).await;
    let past_due = requested + (PARKED_TIMEOUT_SECS + 60) * 1000;

    // At least this step: an entry another run of this module left due is
    // finished too.
    assert!(run_history::sweep_parked(&state, past_due).await >= 1);
    assert!(complete_by_task(&state, &tenant, &task_id).await.is_none());
    let (phase, reason): (String, Option<String>) = sqlx::query_as(
        "SELECT phase, final_reason FROM run_event_facts WHERE tenant_id = $1 AND action = $2",
    )
    .bind(&tenant)
    .bind(ACTION)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(phase, "error");
    assert_eq!(reason.as_deref(), Some("a2a_pending_timeout"));
}
