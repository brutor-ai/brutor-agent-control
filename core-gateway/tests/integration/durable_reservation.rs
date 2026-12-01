// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Durable reservations (`limits::admit_durable`) on the REAL Redis two
//! gateway states share: spend admitted at a batch job's submission and
//! settled, part by part, when its results arrive, on whichever replica,
//! after a restart and after a UTC midnight.
//!
//! * a burst of reservations on two states never reserves past a budget;
//! * a part settled on two replicas at once is settled once;
//! * a reservation outlives the state that made it (a restart);
//! * a part settled after midnight settles on the day it was admitted in.
//!
//! Needs `TEST_REDIS_URL`. Keys are this run's own; nothing is flushed.

use std::sync::Arc;

use brutor_gateway_core::services::cache::usage_state::{
    Dim, Measure, QuotaWindow, Settled, UsageState,
};
use brutor_gateway_core::services::limits::{self, DimRefusal, LimitDim, Unit};

use super::run_actions::redis_conn;

async fn replica() -> Arc<UsageState> {
    Arc::new(UsageState::new(Some(redis_conn().await)))
}

fn unique(name: &str) -> String {
    format!("{name}-{}", ulid::Ulid::new().to_string().to_lowercase())
}

/// The day counter of budget `scope` at window `idx` (today, or another day).
fn day_key(scope: &str, idx: i64) -> String {
    format!("brutor:uq:d:cost:{scope}:{idx}")
}

fn today() -> i64 {
    QuotaWindow::Day.index(crate::common::db_now())
}

fn budget(key: &str, limit_micros: i64) -> LimitDim {
    LimitDim {
        dim: Dim::counter(
            key.to_owned(),
            Some(limit_micros),
            QuotaWindow::Day.ttl_secs(),
            Measure::CostMicros,
        ),
        refusal: DimRefusal::Quota {
            owner_id: "g".into(),
            owner_name: "G".into(),
            limit_type: "daily_budget".into(),
            limit: limit_micros,
            unit: Unit::Micros,
        },
    }
}

async fn value(us: &UsageState, key: &str) -> i64 {
    us.counter_value(key).await.expect("read the counter")
}

/// Twenty jobs of $0.40 each, submitted together on two states under a
/// $2.00 budget: exactly five are held, and the counter holds $2.00.
#[tokio::test]
async fn a_burst_of_reservations_on_two_replicas_never_passes_the_budget() {
    let (a, b) = (replica().await, replica().await);
    let key = day_key(&unique("burst"), today());
    let tasks: Vec<_> = (0..20)
        .map(|i| {
            let us = if i % 2 == 0 { a.clone() } else { b.clone() };
            let key = key.clone();
            tokio::spawn(async move {
                limits::admit_durable(
                    &us,
                    &unique("brutor:batch:t:job"),
                    vec![budget(&key, 2_000_000)],
                    &[("only".to_string(), 400_000)],
                )
                .await
                .expect("store")
            })
        })
        .collect();
    let mut held = 0;
    for t in tasks {
        if t.await.unwrap().is_ok() {
            held += 1;
        }
    }
    assert_eq!(held, 5);
    assert_eq!(value(&a, &key).await, 2_000_000);
}

/// Both replicas fetch the same results and settle every part: each part
/// is settled once, and the counter ends at what the parts cost.
#[tokio::test]
async fn parts_settled_on_two_replicas_at_once_settle_once() {
    let (a, b) = (replica().await, replica().await);
    let key = day_key(&unique("twice"), today());
    let record = unique("brutor:batch:t:job");
    let shares: Vec<(String, i64)> = (0..50).map(|i| (format!("req-{i}"), 100_000)).collect();
    limits::admit_durable(&a, &record, vec![budget(&key, 10_000_000)], &shares)
        .await
        .expect("store")
        .expect("5.00 under 10.00");
    assert_eq!(value(&a, &key).await, 5_000_000);
    let settle = |us: Arc<UsageState>, record: String| {
        tokio::spawn(async move {
            let mut settled = 0;
            for i in 0..50 {
                if us
                    .durable_settle(&record, &format!("req-{i}"), 40_000)
                    .await
                    .expect("store")
                    == Settled::Settled
                {
                    settled += 1;
                }
            }
            settled
        })
    };
    let (x, y) = (
        settle(a.clone(), record.clone()),
        settle(b.clone(), record.clone()),
    );
    let (x, y) = (x.await.unwrap(), y.await.unwrap());
    assert_eq!(x + y, 50, "every part settled exactly once ({x} + {y})");
    assert_eq!(value(&a, &key).await, 2_000_000, "fifty parts at $0.04");
    let st = a.durable_state(&record).await.unwrap().expect("held");
    assert_eq!((st.remaining, st.settled, st.parts), (0, 2_000_000, 0));
    assert_eq!(b.durable_release(&record).await.unwrap(), Some(0));
    assert!(a.durable_state(&record).await.unwrap().is_none());
}

/// The state that made a reservation is gone (every replica restarted): a
/// new one settles its parts and gives back the rest.
#[tokio::test]
async fn a_reservation_outlives_the_replica_that_made_it() {
    let key = day_key(&unique("restart"), today());
    let record = unique("brutor:batch:t:job");
    {
        let before = replica().await;
        limits::admit_durable(
            &before,
            &record,
            vec![budget(&key, 2_000_000)],
            &[("a".to_string(), 600_000), ("b".to_string(), 600_000)],
        )
        .await
        .expect("store")
        .expect("fits");
    }
    let after = replica().await;
    assert_eq!(value(&after, &key).await, 1_200_000);
    assert_eq!(
        after.durable_settle(&record, "a", 250_000).await.unwrap(),
        Settled::Settled
    );
    assert_eq!(value(&after, &key).await, 850_000);
    assert_eq!(after.durable_release(&record).await.unwrap(), Some(600_000));
    assert_eq!(value(&after, &key).await, 250_000);
}

/// A job admitted yesterday whose results arrive today settles on
/// yesterday's counter: today's is not touched, by its settle or by the
/// give-back of what it did not use.
#[tokio::test]
async fn a_part_settled_after_midnight_settles_on_the_day_it_was_admitted() {
    let us = replica().await;
    let scope = unique("midnight");
    let (yesterday, now) = (day_key(&scope, today() - 1), day_key(&scope, today()));
    let record = unique("brutor:batch:t:job");
    limits::admit_durable(
        &us,
        &record,
        vec![budget(&yesterday, 2_000_000)],
        &[("a".to_string(), 500_000), ("b".to_string(), 500_000)],
    )
    .await
    .expect("store")
    .expect("fits");
    us.seed_key_if_absent(&now, 100_000, 3600)
        .await
        .expect("seed");
    us.durable_settle(&record, "a", 300_000).await.unwrap();
    us.durable_release(&record).await.unwrap();
    assert_eq!(value(&us, &yesterday).await, 300_000, "the admitting day");
    assert_eq!(value(&us, &now).await, 100_000, "today is untouched");
}

/// The audit writer's watermark across two replicas on the real Redis: the
/// lowest live one; a replica that stops publishing drops out when its
/// lease ends.
#[tokio::test]
async fn the_audit_watermark_is_the_lowest_live_replicas() {
    let (a, b) = (replica().await, replica().await);
    let (ra, rb) = (unique("wm-a"), unique("wm-b"));
    // Other suites' replicas may publish too: only ours are compared.
    let base = crate::common::db_now().unix_millis() - 10_000_000;
    a.publish_audit_watermark(&ra, base + 2_000, 100)
        .await
        .unwrap();
    b.publish_audit_watermark(&rb, base + 1_000, 100)
        .await
        .unwrap();
    let low = a.audit_watermark().await.unwrap().expect("two live");
    assert!(low <= base + 1_000, "{low}");
    // b stops publishing; a keeps on.
    for _ in 0..6 {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        a.publish_audit_watermark(&ra, base + 2_000, 100)
            .await
            .unwrap();
    }
    let mut c = redis_conn().await;
    let gone: Option<i64> = redis::cmd("GET")
        .arg(brutor_gateway_core::services::cache::usage_state::audit_watermark::watermark_key(&rb))
        .query_async(&mut c)
        .await
        .unwrap();
    assert_eq!(gone, None, "a replica that stopped drops out");
}
