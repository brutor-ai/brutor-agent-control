// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! An approval is spent in the run it was asked in, by the principal that
//! asked it.
//!
//! A person who approves "refund order 4711" approves it for the run that
//! asked. The token used to name only the call: the same agent, in another
//! run (or a second agent process of the same identity, in its own run),
//! could spend it there. Now the question an approval answers names its
//! run (the hold's `originating_trace_root_id`): a token presented in
//! another run is refused and stays unspent; the same run, across a refresh
//! of the agent's credential (same principal, same run), redeems it; a hold
//! that names no run answers nothing.

use serde_json::json;
use sqlx::PgPool;

use brutor_gateway_core::services::agent_approval::validate_approval_token;

use crate::common;

const T: &str = "t-approval-run";
const RUN_A: &str = "01JRUNA000000000000000000A";
const RUN_B: &str = "01JRUNB000000000000000000B";

async fn seed(pool: &PgPool, id: &str, run: Option<&str>) -> String {
    let token = format!("apt_{id}");
    sqlx::query(
        "INSERT INTO tool_approval_requests \
         (originating_delegation_depth, id, tenant_id, server_name, capability_type, capability_name, requester_type, \
          requester_group_id, call_arguments, request_metadata, status, approval_token, \
          token_used, timeout_seconds, expires_at, resolved_at, created_at, \
          originating_trace_root_id) \
         VALUES (0, $1, $2, 'crm', 'tool', 'issue_refund', 'agent', 'g1', \
                 '{\"order_id\": \"4711\"}'::json, \
                 '{\"surface\": \"mcp\", \"agent_id\": \"agent-run\"}'::json, 'approved', \
                 $3, 'N', 300, now() + interval '1 hour', now(), now(), $4)",
    )
    .bind(id)
    .bind(T)
    .bind(&token)
    .bind(run)
    .execute(pool)
    .await
    .expect("seed approval");
    token
}

fn agent() -> brutor_gateway_core::models::auth::AuthContext {
    let mut c = crate::background_writer_chain::test_auth(T);
    c.actor_agent_id = Some("agent-run".into());
    c
}

async fn status_of(pool: &PgPool, id: &str) -> String {
    sqlx::query_scalar("SELECT status FROM tool_approval_requests WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("status")
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_approval_cannot_be_spent_in_another_run(pool: PgPool) {
    common::seed_tenant(&pool, T).await;
    let token = seed(&pool, "appr-run-a", Some(RUN_A)).await;
    let args = json!({"order_id": "4711"});
    let err = validate_approval_token(
        &pool,
        &token,
        T,
        &agent(),
        "crm",
        "tool",
        "issue_refund",
        Some(&args),
        RUN_B,
    )
    .await
    .expect_err("a token from run A is refused in run B");
    assert_eq!(err, "Token was issued for a different run");
    assert_eq!(
        status_of(&pool, "appr-run-a").await,
        "approved",
        "not spent"
    );

    // The same principal in the run that asked: redeemed (a refreshed
    // credential of the same agent is the same principal and keeps its
    // run by its handle).
    let mut refreshed = agent();
    refreshed.api_key_id = Some("another-token".into());
    validate_approval_token(
        &pool,
        &token,
        T,
        &refreshed,
        "crm",
        "tool",
        "issue_refund",
        Some(&args),
        RUN_A,
    )
    .await
    .expect("the run that asked redeems it");
    assert_eq!(status_of(&pool, "appr-run-a").await, "consumed");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_hold_that_names_no_run_answers_nothing(pool: PgPool) {
    common::seed_tenant(&pool, T).await;
    let token = seed(&pool, "appr-no-run", None).await;
    let err = validate_approval_token(
        &pool,
        &token,
        T,
        &agent(),
        "crm",
        "tool",
        "issue_refund",
        Some(&json!({"order_id": "4711"})),
        RUN_A,
    )
    .await
    .expect_err("no run, no answer");
    assert_eq!(err, "The approval names no run");
    assert_eq!(status_of(&pool, "appr-no-run").await, "approved");
}
