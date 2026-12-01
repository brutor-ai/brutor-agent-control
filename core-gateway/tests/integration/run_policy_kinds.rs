// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The envelope's per-action and per-surface call ceilings against a REAL
//! Redis, from two gateway replicas (two connections to the shared
//! counters): parallel steps of one run are admitted exactly up to the cap,
//! never past it, and a step both terms refuse is reported against the
//! per-action term. Needs `TEST_REDIS_URL`.

use std::sync::Arc;

use brutor_gateway_core::services::cache::usage_state::{Shape, UsageState};
use brutor_gateway_core::services::limits::{self, DimRefusal, HoldId};
use brutor_gateway_core::services::run_budget::{
    self, BookedCallCaps, BookingSurface, TERM_MAX_CALLS_PER_ACTION_PER_RUN,
    TERM_MAX_CALLS_PER_SURFACE_PER_RUN,
};

async fn replica() -> Arc<UsageState> {
    let url = crate::common::test_redis_url();
    let client = redis::Client::open(url.as_str()).expect("redis url");
    let conn = redis::aio::ConnectionManager::new(client)
        .await
        .unwrap_or_else(|e| panic!("connect to the test Redis at {url} (set TEST_REDIS_URL): {e}"));
    Arc::new(UsageState::new(Some(conn)))
}

fn caps(per_action: i64, per_surface: Option<i64>) -> BookedCallCaps {
    let mut c = BookedCallCaps {
        complete: true,
        ..Default::default()
    };
    c.per_action.insert(
        "mcp:srv-1/bureau_get_report".into(),
        (
            per_action,
            "mcp:brutor-demo-credit-bureau/bureau_get_report".into(),
        ),
    );
    if let Some(s) = per_surface {
        c.per_surface.insert("mcp".into(), s);
    }
    c
}

/// Admit one step of `run` on `us`; commit its hold when admitted (the step
/// was dispatched). `Err(term)` when a map term refused it.
async fn step(
    us: &Arc<UsageState>,
    run: &str,
    action: &str,
    caps: &BookedCallCaps,
) -> Result<(), &'static str> {
    let dims =
        run_budget::booking_dims_with("t-kinds", run, BookingSurface::Mcp, action, caps).to_vec();
    let hold = HoldId::new("t-kinds", "run-action");
    match limits::admit(us, Some(&hold), dims, Shape::count())
        .await
        .expect("redis answers")
    {
        Ok(a) => {
            if let Some(h) = a.hold {
                us.adopt_hold(h).commit().await;
            }
            Ok(())
        }
        Err(r) => match r.refusal {
            DimRefusal::Run { term, .. } => Err(term),
            other => panic!("refused by {other:?}"),
        },
    }
}

#[tokio::test]
async fn parallel_calls_on_two_replicas_stop_exactly_at_the_per_action_cap() {
    let (a, b) = (replica().await, replica().await);
    let run = format!("run-{}", uuid::Uuid::new_v4().simple());
    let caps = Arc::new(caps(3, None));
    let tasks: Vec<_> = (0..20)
        .map(|i| {
            let us = if i % 2 == 0 { a.clone() } else { b.clone() };
            let (run, caps) = (run.clone(), caps.clone());
            tokio::spawn(async move { step(&us, &run, "mcp:srv-1/bureau_get_report", &caps).await })
        })
        .collect();
    let mut admitted = 0;
    for t in tasks {
        match t.await.unwrap() {
            Ok(()) => admitted += 1,
            Err(term) => assert_eq!(term, TERM_MAX_CALLS_PER_ACTION_PER_RUN),
        }
    }
    assert_eq!(admitted, 3, "the admission is the linearisation point");
    let r = caps
        .refusal(
            TERM_MAX_CALLS_PER_ACTION_PER_RUN,
            "mcp:srv-1/bureau_get_report",
            BookingSurface::Mcp,
        )
        .unwrap();
    assert_eq!(
        r.message(),
        "max_calls_per_action_per_run[mcp:brutor-demo-credit-bureau/bureau_get_report] (3) reached"
    );
    // Another run starts its own count.
    let other = format!("run-{}", uuid::Uuid::new_v4().simple());
    assert_eq!(
        step(&a, &other, "mcp:srv-1/bureau_get_report", &caps).await,
        Ok(())
    );
}

#[tokio::test]
async fn the_surface_cap_counts_every_action_of_its_surface_and_reports_per_action_first() {
    let (a, b) = (replica().await, replica().await);
    let run = format!("run-{}", uuid::Uuid::new_v4().simple());
    let caps = caps(2, Some(3));
    assert_eq!(
        step(&a, &run, "mcp:srv-1/bureau_get_report", &caps).await,
        Ok(())
    );
    assert_eq!(
        step(&b, &run, "mcp:srv-1/bureau_get_report", &caps).await,
        Ok(())
    );
    // Both terms would refuse a third report once the surface is also full.
    assert_eq!(step(&a, &run, "mcp:srv-1/other", &caps).await, Ok(()));
    assert_eq!(
        step(&b, &run, "mcp:srv-1/bureau_get_report", &caps).await,
        Err(TERM_MAX_CALLS_PER_ACTION_PER_RUN)
    );
    assert_eq!(
        step(&a, &run, "mcp:srv-1/other", &caps).await,
        Err(TERM_MAX_CALLS_PER_SURFACE_PER_RUN)
    );
}

#[tokio::test]
async fn a_refused_or_given_back_step_counts_nothing() {
    let us = replica().await;
    let run = format!("run-{}", uuid::Uuid::new_v4().simple());
    let caps = caps(1, None);
    // Admitted, then a later gate refuses it: the hold is dropped.
    let dims = run_budget::booking_dims_with(
        "t-kinds",
        &run,
        BookingSurface::Mcp,
        "mcp:srv-1/bureau_get_report",
        &caps,
    )
    .to_vec();
    let hold = HoldId::new("t-kinds", "run-action");
    let admitted = limits::admit(&us, Some(&hold), dims, Shape::count())
        .await
        .unwrap()
        .unwrap();
    if let Some(h) = admitted.hold {
        us.adopt_hold(h).release().await;
    }
    assert_eq!(
        step(&us, &run, "mcp:srv-1/bureau_get_report", &caps).await,
        Ok(())
    );
    assert_eq!(
        step(&us, &run, "mcp:srv-1/bureau_get_report", &caps).await,
        Err(TERM_MAX_CALLS_PER_ACTION_PER_RUN)
    );
}
