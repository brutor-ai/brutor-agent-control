// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Parallel steps of one run cannot race past a run policy, on one replica
//! or on two: the append carries what the judgement read and appends only
//! when none of it moved, atomically on the real Redis; a step whose read
//! moved is judged again on the events that moved it, in the same answer.

use std::sync::Arc;

use brutor_gateway_core::services::run_policy::Acting;
use serde_json::{Value, json};

use super::run_policies::{
    REPORT, VERIFY, at_most_rule, compile, kyc_rule, new_run, response, step, store,
};

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn twenty_parallel_calls_under_at_most_one_dispatch_exactly_one_across_two_replicas() {
    let replicas = [Arc::new(store().await), Arc::new(store().await)];
    let run = Arc::new(new_run());
    let pol = Arc::new(compile(&at_most_rule(1), "sys-loans"));
    let mut tasks = Vec::new();
    for i in 0..20 {
        let store = replicas[i % 2].clone();
        let run = run.clone();
        let pol = pol.clone();
        tasks.push(tokio::spawn(async move {
            // Dispatched and still in flight: a pending step counts.
            step(
                &store,
                &run,
                &[&pol],
                "sys-loans",
                REPORT,
                json!({"applicant_id": "A"}),
                None,
            )
            .await
            .0
        }));
    }
    let mut passed = 0;
    let mut refused = 0;
    for t in tasks {
        match t.await.unwrap() {
            Acting::Pass => passed += 1,
            Acting::Deny(id) => {
                assert_eq!(id, "one-report");
                refused += 1;
            }
            other => panic!("{other:?}"),
        }
    }
    assert_eq!((passed, refused), (1, 19));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn parallel_calls_for_different_applicants_do_not_contend() {
    let store = Arc::new(store().await);
    let run = Arc::new(new_run());
    let pol = Arc::new(compile(&at_most_rule(1), "sys-loans"));
    let mut tasks = Vec::new();
    for i in 0..10 {
        let (store, run, pol) = (store.clone(), run.clone(), pol.clone());
        tasks.push(tokio::spawn(async move {
            step(
                &store,
                &run,
                &[&pol],
                "sys-loans",
                REPORT,
                json!({"applicant_id": format!("APP-{i}")}),
                None,
            )
            .await
            .0
        }));
    }
    for t in tasks {
        assert_eq!(
            t.await.unwrap(),
            Acting::Pass,
            "one report per applicant each"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_report_judged_while_its_verification_is_in_flight_is_refused() {
    let store = Arc::new(store().await);
    let run = Arc::new(new_run());
    let pol = Arc::new(compile(&kyc_rule(), "sys-loans"));
    // The verification is decided first and is still in flight when the
    // report is judged: pending never satisfies a prerequisite.
    let (verify_store, verify_run, verify_pol) = (store.clone(), run.clone(), pol.clone());
    let verify = tokio::spawn(async move {
        step(
            &verify_store,
            &verify_run,
            &[&verify_pol],
            "sys-loans",
            VERIFY,
            Value::Null,
            None,
        )
        .await
    });
    verify.await.unwrap();
    let (acting, _) = step(
        &store,
        &run,
        &[&pol],
        "sys-loans",
        REPORT,
        json!({"applicant_id": "A"}),
        Some((response(), Default::default())),
    )
    .await;
    assert_eq!(acting, Acting::Deny("credit-report-after-kyc".into()));
}
