// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The media and A2A limits' warning percentages raise alerts, a media
//! limit counts per month as well as per day, and a warning percentage of 0
//! means "no warning" (the limit itself still alerts).
//!
//! Alerts are judged on the counters the limits are admitted on, in the
//! shared REAL Redis (`TEST_REDIS_URL`); groups are this run's own.

use serde_json::json;
use sqlx::PgPool;

use brutor_gateway_core::models::db::ResourceGroup;
use brutor_gateway_core::services::cache::usage_state::{QuotaWindow, UsageState};
use brutor_gateway_core::services::{limits, usage};

use crate::common;

const T: &str = "t-limit-alerts";

async fn shared() -> std::sync::Arc<UsageState> {
    std::sync::Arc::new(UsageState::new(Some(
        super::run_actions::redis_conn().await,
    )))
}

async fn group(pool: &PgPool, column: &str, limits: serde_json::Value) -> ResourceGroup {
    let id = format!("rg-alerts-{}", ulid::Ulid::new().to_string().to_lowercase());
    common::seed_tenant(pool, T).await;
    common::seed_resource_group(pool, &id, T).await;
    // The test's own SQL text.
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "UPDATE resource_groups SET {column} = $2 WHERE id = $1"
    )))
    .bind(&id)
    .bind(limits)
    .execute(pool)
    .await
    .expect("limits");
    sqlx::query_as("SELECT *, group_type::text AS group_type FROM resource_groups WHERE id = $1")
        .bind(&id)
        .fetch_one(pool)
        .await
        .expect("group")
}

/// `(metric, alert_type, threshold)` of the group's alerts, once there are
/// `want` (they are written off the request path).
async fn alerts(pool: &PgPool, group: &str, want: usize) -> Vec<(String, String, i32)> {
    let mut rows = Vec::new();
    for _ in 0..60 {
        rows = sqlx::query_as(
            "SELECT metric, alert_type, threshold_pct FROM usage_alerts \
             WHERE group_id = $1 ORDER BY metric, threshold_pct",
        )
        .bind(group)
        .fetch_all(pool)
        .await
        .expect("usage_alerts");
        if rows.len() >= want {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    rows
}

async fn seed(us: &UsageState, key: &str, v: i64) {
    us.seed_key_if_absent(key, v, 3600).await.expect("seed");
}

/// An A2A group at 6 of its 10 daily invocations with a 50% warning: a
/// warning alert. A second group at 6 of 10 with a 0% warning: none (0 is
/// "no warning"); at 10 of 10 it still raises the limit's own alert.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a2a_invocation_caps_alert_at_their_warning_percentage(pool: PgPool) {
    let us = shared().await;
    let loud = group(
        &pool,
        "a2a_global_limits",
        json!({"invocations": {"daily_limit": 10, "daily_warning_percent": 50}}),
    )
    .await;
    let quiet = group(
        &pool,
        "a2a_global_limits",
        json!({"invocations": {"daily_limit": 10, "daily_warning_percent": 0}}),
    )
    .await;
    for (g, n) in [(&loud, 6), (&quiet, 6)] {
        seed(
            &us,
            &limits::freq_window_key(&format!("a2a:inv:g:{}", g.id), QuotaWindow::Day),
            n,
        )
        .await;
        usage::spawn_a2a_alert_evaluation(
            pool.clone(),
            us.clone(),
            T.into(),
            (*g).clone(),
            g.a2a_global_limits.clone(),
            None,
        );
    }
    assert_eq!(
        alerts(&pool, &loud.id, 1).await,
        [("daily_a2a_invocations".into(), "warning".into(), 50)]
    );
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert!(
        alerts(&pool, &quiet.id, 0).await.is_empty(),
        "0 is no warning"
    );
    us.delete_key(&limits::freq_window_key(
        &format!("a2a:inv:g:{}", quiet.id),
        QuotaWindow::Day,
    ))
    .await;
    seed(
        &us,
        &limits::freq_window_key(&format!("a2a:inv:g:{}", quiet.id), QuotaWindow::Day),
        10,
    )
    .await;
    usage::spawn_a2a_alert_evaluation(
        pool.clone(),
        us.clone(),
        T.into(),
        quiet.clone(),
        quiet.a2a_global_limits.clone(),
        None,
    );
    assert_eq!(
        alerts(&pool, &quiet.id, 1).await,
        [("daily_a2a_invocations".into(), "hard_stop".into(), 100)]
    );
}

/// A media mode's day and month limits alert at their warning percentages:
/// 4 of 10 requests today at a 30% warning, $0.60 of a $1.00 month at a 50%
/// warning.
#[sqlx::test(migrations = "./tests/migrations")]
async fn media_limits_alert_at_their_warning_percentages(pool: PgPool) {
    let us = shared().await;
    let g = group(
        &pool,
        "media_global_limits",
        json!({"image_generation": {
            "daily_requests": 10, "daily_warning_percent": 30,
            "monthly_budget_usd": 1.0, "monthly_warning_percent": 50
        }}),
    )
    .await;
    let scope = format!("media:image_generation:grp:{}", g.id);
    seed(
        &us,
        &UsageState::usage_key(&format!("{scope}:req"), QuotaWindow::Day),
        4,
    )
    .await;
    seed(
        &us,
        &UsageState::usage_key(&format!("{scope}:cost"), QuotaWindow::Month),
        600_000,
    )
    .await;
    usage::spawn_media_alert_evaluation(
        pool.clone(),
        us.clone(),
        T.into(),
        g.clone(),
        "image_generation".into(),
        "no-model-row".into(),
        None,
    );
    assert_eq!(
        alerts(&pool, &g.id, 2).await,
        [
            (
                "media_daily_requests:image_generation".into(),
                "warning".into(),
                30
            ),
            (
                "media_monthly_budget:image_generation".into(),
                "warning".into(),
                50
            ),
        ]
    );
}

/// A media mode's monthly cap is admitted beside its daily one: with
/// `monthly_requests: 2` (and no daily cap) the third image of the month is
/// refused as the month's.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_media_monthly_cap_is_admitted(pool: PgPool) {
    let us = shared().await;
    let g = group(
        &pool,
        "media_global_limits",
        json!({"image_generation": {"monthly_requests": 2}}),
    )
    .await;
    let charge = usage::MediaCharge {
        mode: "image_generation",
        model_id: "no-model-row",
        units: 1,
        cost_usd: 0.0,
    };
    for _ in 0..2 {
        usage::enforce_media_quota(&us, &pool, T, &g, &charge)
            .await
            .expect("admitted")
            .expect("counted");
    }
    let refused = usage::enforce_media_quota(&us, &pool, T, &g, &charge)
        .await
        .expect_err("the month is spent");
    assert!(!refused.unavailable);
    assert!(refused.message.contains("monthly"), "{}", refused.message);
}
