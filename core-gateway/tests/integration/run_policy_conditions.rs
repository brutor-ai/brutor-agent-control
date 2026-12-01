// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! A cap whose event condition decides what it counts holds on the real
//! Redis, across two replicas: only the events the condition holds for are
//! counted, and parallel steps cannot race past the cap.

use std::sync::Arc;

use brutor_gateway_core::services::run_policy::Acting;
use serde_json::{Value, json};

use crate::run_policies::{REPORT, compile, new_run, step, store};

/// At most two reports above 100 per applicant per run.
fn two_large() -> Value {
    json!({
        "id": "two-large-reports", "kind": "at_most", "applies_to": {"action": REPORT},
        "event": {"action": REPORT, "phase": "request", "condition": "event.inputs.amount > 100"},
        "n": 2,
        "correlate": {"event_input": "/applicant_id", "action_arg": "/applicant_id"},
        "effect": "deny", "mode": "enforce"
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn parallel_charges_under_a_conditioned_cap_count_exactly_n() {
    let replicas = [Arc::new(store().await), Arc::new(store().await)];
    let run = Arc::new(new_run());
    let pol = Arc::new(compile(&two_large(), "sys-loans"));
    // Small ones first: the condition does not hold for them, none counts.
    for i in 0..5 {
        let (acting, _) = step(
            &replicas[i % 2],
            &run,
            &[&pol],
            "sys-loans",
            REPORT,
            json!({"applicant_id": "A", "amount": 50}),
            None,
        )
        .await;
        assert_eq!(acting, Acting::Pass, "a small report is not counted");
    }
    let mut tasks = Vec::new();
    for i in 0..20 {
        let (store, run, pol) = (replicas[i % 2].clone(), run.clone(), pol.clone());
        tasks.push(tokio::spawn(async move {
            step(
                &store,
                &run,
                &[&pol],
                "sys-loans",
                REPORT,
                json!({"applicant_id": "A", "amount": 500}),
                None,
            )
            .await
            .0
        }));
    }
    let (mut passed, mut refused) = (0, 0);
    for t in tasks {
        match t.await.unwrap() {
            Acting::Pass => passed += 1,
            Acting::Deny(id) => {
                assert_eq!(id, "two-large-reports");
                refused += 1;
            }
            other => panic!("{other:?}"),
        }
    }
    assert_eq!((passed, refused), (2, 18));
    // A small one is still judged against the two counted: refused.
    let (acting, _) = step(
        &replicas[0],
        &run,
        &[&pol],
        "sys-loans",
        REPORT,
        json!({"applicant_id": "A", "amount": 50}),
        None,
    )
    .await;
    assert_eq!(acting, Acting::Deny("two-large-reports".into()));
}
