// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! A group that the tenant's plan holds back (`resource_groups.
//! paused_by_plan`), and every group below it: what waits in it is not taken,
//! and the sweeps pass it over. Without a mark nothing is held.

use sqlx::PgPool;

use brutor_gateway_core::services::tenant_gate::NoTenantGate;
use brutor_gateway_core::services::{drift, liveness, plan_pause, record_reach};

use crate::common;

const T: &str = "t-plan-pause";

async fn sql(pool: &PgPool, text: &str) {
    sqlx::query(sqlx::AssertSqlSafe(text.to_string()))
        .execute(pool)
        .await
        .unwrap_or_else(|e| panic!("{text}: {e}"));
}

/// `outer` > `team` > `inner`, and `beside`: systems but for the team.
async fn seed(pool: &PgPool) {
    common::seed_tenant(pool, T).await;
    for system in ["outer", "inner", "beside"] {
        common::seed_ai_system(pool, system, T, Some("agent")).await;
    }
    common::seed_resource_group(pool, "team", T).await;
    sql(
        pool,
        "UPDATE resource_groups SET parent_group_id = 'outer' WHERE id = 'team'",
    )
    .await;
    sql(
        pool,
        "UPDATE resource_groups SET parent_group_id = 'team' WHERE id = 'inner'",
    )
    .await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_group_is_held_with_everything_below_it(pool: PgPool) {
    seed(&pool).await;
    let held = async || {
        let mut found = Vec::new();
        for group in ["outer", "team", "inner", "beside"] {
            found.push(
                plan_pause::is_held(&pool, T, Some(group))
                    .await
                    .expect("read"),
            );
        }
        assert!(!plan_pause::is_held(&pool, T, None).await.expect("no group"));
        assert!(
            !plan_pause::is_held(&pool, "t-other", Some("outer"))
                .await
                .expect("read")
        );
        found
    };
    assert_eq!(held().await, [false; 4]);
    sql(
        &pool,
        "UPDATE resource_groups SET paused_by_plan = true WHERE id = 'outer'",
    )
    .await;
    assert_eq!(held().await, [true, true, true, false]);
    sql(
        &pool,
        "UPDATE resource_groups SET paused_by_plan = (id = 'team')",
    )
    .await;
    assert_eq!(held().await, [false, true, true, false]);
    // A tree that is a ring ends too.
    sql(
        &pool,
        "UPDATE resource_groups SET parent_group_id = 'inner' WHERE id = 'outer'",
    )
    .await;
    assert_eq!(held().await, [true, true, true, false]);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_sweeps_pass_over_a_held_system(pool: PgPool) {
    seed(&pool).await;
    for system in ["inner", "beside"] {
        sql(
            &pool,
            &format!(
                "INSERT INTO ai_system_liveness_expectations (id, tenant_id, ai_system_id, mode, \
                   expected_min_runs, window_seconds, grace_seconds, enabled) \
                 VALUES ('live-{system}', '{T}', '{system}', 'continuous', 1, 3600, 300, true)"
            ),
        )
        .await;
        sql(
            &pool,
            &format!(
                "INSERT INTO ai_system_reach_rules (id, tenant_id, ai_system_id, scope_key, \
                   group_by, window_hours, max_distinct, severity) \
                 VALUES ('reach-{system}', '{T}', '{system}', 'customer', 'subject', 24, 5, 'high')"
            ),
        )
        .await;
    }
    let swept = async || {
        let live = liveness::load_candidates(&pool, &NoTenantGate).await;
        let mut live: Vec<String> = live.into_iter().map(|c| c.ai_system_id).collect();
        live.sort();
        let drifting = drift::sweeper::load_candidates(&pool, &NoTenantGate, 7).await;
        let mut drifting: Vec<String> = drifting
            .into_iter()
            .map(|c| c.ai_system_id)
            .filter(|id| id != "outer")
            .collect();
        drifting.sort();
        let now = common::db_now();
        let (rules, _) = record_reach::sweep(&pool, &NoTenantGate, now).await;
        (live, drifting, rules)
    };
    let both = vec!["beside".to_string(), "inner".to_string()];
    assert_eq!(swept().await, (both.clone(), both, 2));
    sql(
        &pool,
        "UPDATE resource_groups SET paused_by_plan = true WHERE id = 'outer'",
    )
    .await;
    let one = vec!["beside".to_string()];
    assert_eq!(swept().await, (one.clone(), one, 1));
}
