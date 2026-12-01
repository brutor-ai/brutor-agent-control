// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! A long run judged over the tiers (the hot window and the clause
//! summaries) gives the verdict a judgement over its whole history gives,
//! on a real Redis and Postgres:
//!
//! * a run of 5 000 events, compacted as it grows, judged at every 97th
//!   step against the whole history read back from `run_event_facts`;
//! * a policy added after 3 000 compacted events is backfilled from the
//!   durable rows and judged as over the whole history;
//! * a `requires` satisfied by an event compacted long ago and invalidated
//!   by a hot one is `invalidated`;
//! * an `at_most` with `within` counts across the fold boundary exactly.

use brutor_gateway_core::services::run_history::{ReadOutcome, RunEvent};
use brutor_gateway_core::services::run_history_durable as durable;
use serde_json::json;
use sqlx::PgPool;

use crate::run_history_rebuild::{
    comparable, judge, long_history, read, record, small_store, whole,
};
use crate::run_policies::{REPORT, at_most_rule, compile, kyc_rule, new_run, now_ms};

/// Fold everything beyond the window.
async fn compact_all(
    store: &brutor_gateway_core::services::run_history::HistoryStore,
    run: &brutor_gateway_core::services::run_history::RunRef,
    pols: &[&brutor_gateway_core::services::run_policy::CompiledPolicy],
) {
    let now = crate::common::db_now().unix_millis();
    while store.compact(run, pols, now).await.unwrap() > 0 {}
}

/// The whole history as the database holds it.
async fn durable_whole(
    pool: &PgPool,
    run: &brutor_gateway_core::services::run_history::RunRef,
) -> Vec<RunEvent> {
    durable::load_rows(
        pool,
        &run.tenant_id,
        &run.root_task_id,
        None,
        0,
        u32::MAX >> 1,
    )
    .await
    .unwrap()
    .iter()
    .map(|r| r.to_event().unwrap())
    .collect()
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn five_thousand_events_judged_over_the_tiers_as_over_the_whole_history(pool: PgPool) {
    let store = small_store(128, 4096, 100_000).await;
    let run = new_run();
    let mut day = kyc_rule();
    day["within"] = json!("PT24H");
    let kyc = compile(&day, "sys-loans");
    let mut hour = at_most_rule(40);
    hour["within"] = json!("PT1H");
    let at_most = compile(&hour, "sys-loans");
    let pols = [&kyc, &at_most];
    let all = long_history(5_000);
    let mut judged = 0;
    for (i, chunk) in all.chunks(97).enumerate() {
        let mut chunk = chunk.to_vec();
        record(&store, &pool, &run, &mut chunk).await;
        compact_all(&store, &run, &pols).await;
        let reference = durable_whole(&pool, &run).await;
        for who in ["A", "B"] {
            let ReadOutcome::Ready(h) = read(&store, &run, &pols, who).await else {
                panic!("ready at chunk {i}")
            };
            assert_eq!(
                comparable(&judge(&pols, &h, who)),
                comparable(&judge(&pols, &whole(&reference), who)),
                "chunk {i}, {who}"
            );
            judged += 1;
        }
    }
    assert_eq!(judged, 2 * 5_000usize.div_ceil(97));
    // A policy added after the events were compacted: backfilled, then the
    // reference verdict.
    let forbids = compile(
        &json!({"id": "no-repeat", "kind": "forbids_after", "applies_to": {"action": REPORT},
        "event": {"action": REPORT, "phase": "request"},
        "correlate": {"event_input": "/applicant_id", "action_arg": "/applicant_id"},
        "within": "PT2H", "effect": "deny", "mode": "enforce"}),
        "sys-loans",
    );
    let pols3 = [&kyc, &at_most, &forbids];
    let ReadOutcome::Behind(behind) = read(&store, &run, &pols3, "A").await else {
        panic!("behind")
    };
    store
        .backfill(&pool, &run, &pols3, &behind, &[], now_ms())
        .await
        .unwrap();
    let ReadOutcome::Ready(h) = read(&store, &run, &pols3, "A").await else {
        panic!("ready after backfill")
    };
    let reference = durable_whole(&pool, &run).await;
    assert_eq!(
        comparable(&judge(&pols3, &h, "A")),
        comparable(&judge(&pols3, &whole(&reference), "A"))
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_requirement_met_long_ago_and_invalidated_now_is_invalidated(pool: PgPool) {
    let store = small_store(64, 4096, 100_000).await;
    let run = new_run();
    let mut day = kyc_rule();
    day["within"] = json!("PT24H");
    let kyc = compile(&day, "sys-loans");
    let pols = [&kyc];
    // A verified A, then 4 000 reports (which the requirement does not
    // read), all compacted.
    let verified = long_history(4).pop().unwrap();
    let mut events: Vec<RunEvent> = std::iter::once(verified)
        .chain(
            long_history(4_400)
                .into_iter()
                .filter(|e| e.action == REPORT)
                .take(4_000),
        )
        .collect();
    record(&store, &pool, &run, &mut events).await;
    compact_all(&store, &run, &pols).await;
    let ReadOutcome::Ready(h) = read(&store, &run, &pols, "A").await else {
        panic!("ready")
    };
    assert!(h.compacted_through > 3_000);
    assert_eq!(judge(&pols, &h, "A").per_policy[0].verdict.as_str(), "pass");
    // A hot failed verification of A invalidates it.
    let mut failed = long_history(8).pop().unwrap();
    failed.facts = crate::run_policies::verified_facts("A", false);
    failed.facts_hmac_kid = brutor_gateway_core::services::run_facts::hmac_kid(
        &failed.facts,
        &crate::run_policies::keys(),
    );
    failed.requested_at_ms = now_ms();
    failed.completed_at_ms = Some(now_ms());
    let mut one = vec![failed];
    record(&store, &pool, &run, &mut one).await;
    let ReadOutcome::Ready(h) = read(&store, &run, &pols, "A").await else {
        panic!("ready")
    };
    let v = judge(&pols, &h, "A");
    assert_eq!(
        v.per_policy[0].reason.map(|r| r.as_str()),
        Some("invalidated")
    );
    let reference = durable_whole(&pool, &run).await;
    assert_eq!(
        comparable(&v),
        comparable(&judge(&pols, &whole(&reference), "A"))
    );
}
