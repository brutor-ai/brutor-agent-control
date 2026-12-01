// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! A group's dollar budgets, its subtree's, its counters and a conversation's
//! cost ceiling count what its priced calls were charged (a tool call,
//! resource read, prompt, skill invocation or A2A task, as its audit row
//! records it) beside its model spend; and usage alerts fire at the
//! percentages the limits declare.
//!
//! The charge of a priced call is read from its audit row (`tool_cost_usd`):
//! the one record every charged call writes, whatever its answer. The MCP
//! usage row's cost is the same charge and is never counted again.

use serde_json::json;
use sqlx::PgPool;

use brutor_gateway_core::services::cache::usage_state::{QuotaWindow, UsageState};
use brutor_gateway_core::services::{session_budget, usage};

use crate::common;

const T: &str = "tenant-tool-spend";

/// How a priced call's audit row recorded its charge.
#[derive(Clone, Copy)]
enum Charge {
    /// Charged this many US dollars.
    Priced(f64),
    /// Charged on success and the answer was an error: nothing charged.
    Waived,
    /// Nothing prices the call.
    Unpriced,
}

/// One audit row of a priced call in `group`, in conversation `session`.
async fn insert_priced_row(pool: &PgPool, group: &str, session: &str, charge: Charge) {
    let (cost, unpriced, waived, list): (Option<f64>, Option<bool>, Option<bool>, bool) =
        match charge {
            Charge::Priced(usd) => (Some(usd), None, None, true),
            Charge::Waived => (None, None, Some(true), true),
            Charge::Unpriced => (None, Some(true), None, false),
        };
    sqlx::query(
        "INSERT INTO proxy_logs (
            id, tenant_id, timestamp, proxy_type, end_user_session_id, http_method, endpoint,
            success, resource_group_id, priced_kind, tool_cost_usd, tool_unpriced,
            tool_charge_waived, tool_list_currency, tool_list_price, tool_fx_rate
         ) VALUES (
            $1, $2, now(), 'mcp', $3, 'POST', '/v1/proxy/mcp/srv', true, $4, 'tool',
            CAST($5 AS numeric), $6, $7,
            CASE WHEN $8 THEN 'USD' END,
            CASE WHEN $8 THEN COALESCE(CAST($5 AS numeric), 1) END,
            CASE WHEN $8 THEN 1 END
         )",
    )
    .bind(format!("pl-{}", ulid::Ulid::new()))
    .bind(T)
    .bind(session)
    .bind(group)
    .bind(cost)
    .bind(unpriced)
    .bind(waived)
    .bind(list)
    .execute(pool)
    .await
    .expect("insert priced row");
}

/// One audit row of a model call in conversation `session`.
async fn insert_model_row(pool: &PgPool, group: &str, session: &str, usd: f64) {
    sqlx::query(
        "INSERT INTO proxy_logs (
            id, tenant_id, timestamp, proxy_type, end_user_session_id, http_method, endpoint,
            success, resource_group_id, llm_estimated_cost_usd
         ) VALUES ($1, $2, now(), 'llm', $3, 'POST', '/v1/chat/completions', true, $4, $5)",
    )
    .bind(format!("pl-{}", ulid::Ulid::new()))
    .bind(T)
    .bind(session)
    .bind(group)
    .bind(usd)
    .execute(pool)
    .await
    .expect("insert model row");
}

async fn model_usage(pool: &PgPool, group: &str, path: Option<&str>, usd: f64) {
    common::insert_usage_log(
        pool,
        T,
        group,
        path,
        "llm",
        "m1",
        100,
        usd,
        common::db_now(),
    )
    .await;
}

async fn budget_group(pool: &PgPool, id: &str, daily_usd: f64) {
    common::seed_resource_group(pool, id, T).await;
    common::set_llm_global_limits(pool, id, json!({"budget": {"daily_limit_usd": daily_usd}}))
        .await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_groups_daily_budget_counts_its_tool_spend(pool: PgPool) {
    common::seed_tenant(&pool, T).await;
    budget_group(&pool, "g1", 10.0).await;
    model_usage(&pool, "g1", None, 6.0).await;
    let g = common::load_resource_group(&pool, "g1").await;
    let r = usage::enforce_llm_quota(&pool, T, Some(&g), None, None, None).await;
    assert!(!r.blocked, "$6 of model spend fits a $10 budget");

    insert_priced_row(&pool, "g1", "s1", Charge::Priced(4.5)).await;
    let r = usage::enforce_llm_quota(&pool, T, Some(&g), None, None, None).await;
    assert!(
        r.blocked,
        "$6 of model spend and $4.50 of tool spend exhaust a $10 budget"
    );
    assert_eq!(r.limit_type.as_deref(), Some("daily_budget"));
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_waived_or_unpriced_call_spends_nothing(pool: PgPool) {
    common::seed_tenant(&pool, T).await;
    budget_group(&pool, "g1", 10.0).await;
    model_usage(&pool, "g1", None, 9.0).await;
    insert_priced_row(&pool, "g1", "s1", Charge::Waived).await;
    insert_priced_row(&pool, "g1", "s1", Charge::Unpriced).await;
    insert_priced_row(&pool, "g1", "s1", Charge::Priced(0.0)).await;
    let g = common::load_resource_group(&pool, "g1").await;
    let r = usage::enforce_llm_quota(&pool, T, Some(&g), None, None, None).await;
    assert!(
        !r.blocked,
        "a waived, an unpriced and a free call charge nothing"
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_charge_is_counted_once_not_again_from_its_usage_row(pool: PgPool) {
    common::seed_tenant(&pool, T).await;
    budget_group(&pool, "g1", 10.0).await;
    model_usage(&pool, "g1", None, 4.0).await;
    // The MCP usage row of a priced call carries the same charge as its
    // audit row.
    common::insert_usage_log(&pool, T, "g1", None, "mcp", "srv", 0, 5.0, common::db_now()).await;
    insert_priced_row(&pool, "g1", "s1", Charge::Priced(5.0)).await;
    let g = common::load_resource_group(&pool, "g1").await;
    let r = usage::enforce_llm_quota(&pool, T, Some(&g), None, None, None).await;
    assert!(
        !r.blocked,
        "$4 + $5 = $9 under $10: the charge is not counted twice"
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_ancestor_budget_counts_tool_spend_across_its_subtree(pool: PgPool) {
    common::seed_tenant(&pool, T).await;
    budget_group(&pool, "org", 10.0).await;
    common::seed_resource_group(&pool, "team-a", T).await;
    common::seed_resource_group(&pool, "team-b", T).await;
    common::seed_resource_group(&pool, "elsewhere", T).await;
    common::set_group_parent(&pool, "org", "org", "/org", 0).await;
    common::set_group_parent(&pool, "team-a", "org", "/org/team-a", 1).await;
    common::set_group_parent(&pool, "team-b", "org", "/org/team-b", 1).await;
    common::set_group_parent(&pool, "elsewhere", "elsewhere", "/organic", 0).await;
    model_usage(&pool, "team-a", Some("/org/team-a"), 4.0).await;
    // Outside the subtree (a path that merely starts with the same letters).
    insert_priced_row(&pool, "elsewhere", "s1", Charge::Priced(50.0)).await;
    // Read once: an ancestor's rollup is reused for a few seconds.
    insert_priced_row(&pool, "team-b", "s1", Charge::Priced(7.0)).await;
    let a = common::load_resource_group(&pool, "team-a").await;
    let r = usage::enforce_llm_quota(&pool, T, Some(&a), None, None, None).await;
    assert!(
        r.blocked,
        "$4 of model spend in one team and $7 of tool spend in another exhaust the org's $10"
    );
    assert_eq!(
        r.current_usage.as_deref(),
        Some("$11.00"),
        "the other tree's $50 is not the subtree's"
    );
    assert_eq!(r.limit_type.as_deref(), Some("daily_budget_ancestor"));
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_cost_counters_are_healed_and_backfilled_with_tool_spend(pool: PgPool) {
    common::seed_tenant(&pool, T).await;
    budget_group(&pool, "org", 100.0).await;
    common::seed_resource_group(&pool, "tools-only", T).await;
    common::set_group_parent(&pool, "org", "org", "/org", 0).await;
    common::set_group_parent(&pool, "tools-only", "org", "/org/tools-only", 1).await;
    model_usage(&pool, "org", Some("/org"), 1.25).await;
    // A group whose only spend is priced calls.
    insert_priced_row(&pool, "tools-only", "s1", Charge::Priced(2.5)).await;
    insert_priced_row(&pool, "tools-only", "s1", Charge::Priced(0.000001)).await;

    let us = UsageState::new(None);
    usage::reconcile_llm_shadow_counters(&pool, &us).await;
    assert_eq!(
        us.read_usage("cost:grp:tools-only", QuotaWindow::Day).await,
        2_500_001,
        "a group with only tool spend has its cost counter healed to it"
    );
    assert_eq!(
        us.read_usage("cost:grp:org", QuotaWindow::Month).await,
        1_250_000
    );
    assert_eq!(
        us.read_usage("cost:sub:org", QuotaWindow::Day).await,
        3_750_001,
        "the subtree counter is its model and tool spend"
    );
    assert_eq!(
        us.read_usage("tok:grp:tools-only", QuotaWindow::Day).await,
        0,
        "tool spend is spend, not tokens"
    );

    let fresh = UsageState::new(None);
    usage::backfill_llm_shadow_counters(&pool, &fresh).await;
    assert_eq!(
        fresh
            .read_usage("cost:grp:tools-only", QuotaWindow::Day)
            .await,
        2_500_001
    );
    assert_eq!(
        fresh.read_usage("cost:grp:org", QuotaWindow::Day).await,
        1_250_000
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_conversations_spend_is_its_model_and_tool_spend(pool: PgPool) {
    common::seed_tenant(&pool, T).await;
    common::seed_resource_group(&pool, "g1", T).await;
    insert_model_row(&pool, "g1", "chat-1", 1.5).await;
    insert_priced_row(&pool, "g1", "chat-1", Charge::Priced(2.25)).await;
    insert_priced_row(&pool, "g1", "chat-1", Charge::Waived).await;
    insert_priced_row(&pool, "g1", "chat-2", Charge::Priced(40.0)).await;
    let u = session_budget::usage_for_session(&pool, T, "chat-1")
        .await
        .expect("read");
    assert!(
        (u.cost_usd - 3.75).abs() < 1e-9,
        "model $1.50 + tool $2.25, got {}",
        u.cost_usd
    );
}

async fn alerts(pool: &PgPool, metric: &str) -> Vec<(String, i32)> {
    sqlx::query_as(
        "SELECT alert_type, threshold_pct FROM usage_alerts \
         WHERE tenant_id = $1 AND metric = $2 ORDER BY threshold_pct",
    )
    .bind(T)
    .bind(metric)
    .fetch_all(pool)
    .await
    .expect("alerts")
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_budget_alert_fires_on_tool_spend_after_a_priced_call(pool: PgPool) {
    common::seed_tenant(&pool, T).await;
    common::seed_resource_group(&pool, "g1", T).await;
    common::set_llm_global_limits(
        &pool,
        "g1",
        json!({"budget": {"daily_limit_usd": 10.0, "daily_warning_percent": 70}}),
    )
    .await;
    model_usage(&pool, "g1", None, 2.0).await;
    insert_priced_row(&pool, "g1", "s1", Charge::Priced(5.5)).await;
    let g = common::load_resource_group(&pool, "g1").await;
    // Evaluated after the priced call, as for a model call.
    usage::evaluate_and_alert(&pool, T, &g, "mcp", Some("req-1")).await;
    assert_eq!(
        alerts(&pool, "daily_budget").await,
        vec![("warning".to_owned(), 70)],
        "$7.50 of $10 crosses the declared 70%"
    );
    insert_priced_row(&pool, "g1", "s1", Charge::Priced(3.0)).await;
    usage::evaluate_and_alert(&pool, T, &g, "skill", Some("req-2")).await;
    assert_eq!(
        alerts(&pool, "daily_budget").await,
        vec![("warning".to_owned(), 70), ("hard_stop".to_owned(), 100)],
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_mcp_call_alert_fires_at_its_declared_percentage(pool: PgPool) {
    common::seed_tenant(&pool, T).await;
    common::seed_resource_group(&pool, "g1", T).await;
    common::set_mcp_global_limits(
        &pool,
        "g1",
        json!({"frequency": {"max_calls_per_day": 10, "daily_warning_percent": 50}}),
    )
    .await;
    for _ in 0..6 {
        common::insert_usage_log(&pool, T, "g1", None, "mcp", "srv", 0, 0.0, common::db_now())
            .await;
    }
    let g = common::load_resource_group(&pool, "g1").await;
    usage::evaluate_and_alert(&pool, T, &g, "mcp", None).await;
    assert_eq!(
        alerts(&pool, "daily_mcp_calls").await,
        vec![("warning".to_owned(), 50)],
        "6 of 10 calls crosses the declared 50%, not a fixed 80%"
    );
}

/// A subtree is its root's path and every path below it: a sibling tree
/// whose name merely starts with the same text ("Sales" and "Sales EMEA") is
/// not part of it, for tokens as for dollars.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_subtree_is_never_a_sibling_whose_name_shares_its_prefix(pool: PgPool) {
    common::seed_tenant(&pool, T).await;
    common::seed_resource_group(&pool, "sales", T).await;
    common::seed_resource_group(&pool, "sales-team", T).await;
    common::seed_resource_group(&pool, "sales-emea", T).await;
    common::set_llm_global_limits(&pool, "sales", json!({"tokens": {"daily_limit": 1000}})).await;
    common::set_group_parent(&pool, "sales", "sales", "Sales", 0).await;
    common::set_group_parent(&pool, "sales-team", "sales", "Sales/Team", 1).await;
    common::set_group_parent(&pool, "sales-emea", "sales-emea", "Sales EMEA", 0).await;
    common::insert_usage_log(
        &pool,
        T,
        "sales-emea",
        Some("Sales EMEA"),
        "llm",
        "m1",
        5000,
        0.0,
        common::db_now(),
    )
    .await;
    let team = common::load_resource_group(&pool, "sales-team").await;
    let r = usage::enforce_llm_quota(&pool, T, Some(&team), None, None, None).await;
    assert!(!r.blocked, "Sales EMEA's tokens are not Sales's: {r:?}");
}
