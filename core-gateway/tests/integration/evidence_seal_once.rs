// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! One record per action: a seal of an `action_id` the tenant's log
//! already holds returns the record held, and seals nothing. A judged
//! result whose seal answer was lost is retried late (its context then
//! says `backfilled`); the late seal and the original, racing, land once.

use serde_json::{Value, json};
use sqlx::PgPool;
use ulid::Ulid;

use brutor_gateway_core::services::evidence::seal_api;

use crate::common;

const SEED: [u8; 32] = [0x42; 32];

fn enable_evidence() {
    // Process-global; the key cache re-reads the environment.
    unsafe {
        std::env::set_var("BRUTOR_EVIDENCE_SIGNING_KEY", hex::encode(SEED));
        std::env::set_var("BRUTOR_EVIDENCE_WITNESS_ENABLED", "off");
    }
    brutor_gateway_core::env_vars::reload_for_tests();
}

/// A judged result's seal request; `late` is the retry pass's copy.
fn assessment(tenant: &str, action_id: &str, late: bool) -> Value {
    let mut context = json!({"check_id": "chk-1", "framework_id": "eu-ai-act"});
    if late {
        context["backfilled"] = json!(true);
    }
    json!({
        "tenant_id": tenant,
        "records": [{
            "record_type": "ai.brutor.assessment",
            "action_id": action_id,
            "timestamp": "2026-11-24T09:00:00Z",
            "context": context,
            "payload": {"verdict": "met", "score": 0.93},
            "disposition": {"decision": "accept", "approver": "policy", "human_disposed": false},
        }],
    })
}

async fn held(pool: &PgPool, tenant: &str, action_id: &str) -> i64 {
    let (n,): (i64,) = sqlx::query_as(
        "SELECT count(*) FROM action_records WHERE tenant_id = $1 AND record->>'action_id' = $2",
    )
    .bind(tenant)
    .bind(action_id)
    .fetch_one(pool)
    .await
    .unwrap();
    n
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_late_seal_of_a_held_action_returns_the_record_held(pool: PgPool) {
    enable_evidence();
    let tenant = format!("tenant-once-{}", Ulid::new()).to_lowercase();
    common::seed_tenant(&pool, &tenant).await;
    let action = format!("ai.brutor.assessment/chk-1/{}", Ulid::new());

    let first = seal_api::seal(
        &pool,
        &seal_api::parse(assessment(&tenant, &action, false)).unwrap(),
    )
    .await
    .unwrap();
    let (first, _) = &first[0];
    assert!(!first.already_sealed);

    // The answer was lost; the retry pass seals it again, marked late.
    let late = seal_api::seal(
        &pool,
        &seal_api::parse(assessment(&tenant, &action, true)).unwrap(),
    )
    .await
    .unwrap();
    let (late, _) = &late[0];
    assert!(late.already_sealed, "the late seal adopted the record held");
    assert_eq!(late.record_id, first.record_id);
    assert_eq!(
        (late.log_id.as_str(), late.seq),
        (first.log_id.as_str(), first.seq)
    );
    assert_eq!(late.statement, first.statement);
    assert!(late.record["context"].get("backfilled").is_none());
    assert_eq!(held(&pool, &tenant, &action).await, 1);

    // Two records of one action in one request: the first wins.
    let other = format!("ai.brutor.assessment/chk-1/{}", Ulid::new());
    let mut both = assessment(&tenant, &other, false);
    let copy = assessment(&tenant, &other, true)["records"][0].clone();
    both["records"].as_array_mut().unwrap().push(copy);
    let r = seal_api::seal(&pool, &seal_api::parse(both).unwrap())
        .await
        .unwrap();
    assert_eq!(r.len(), 2);
    assert!(!r[0].0.already_sealed && r[1].0.already_sealed);
    assert_eq!(r[0].0.record_id, r[1].0.record_id);
    assert_eq!(held(&pool, &tenant, &other).await, 1);

    // Another tenant's record of the same action id is its own.
    let tenant_b = format!("tenant-once-{}", Ulid::new()).to_lowercase();
    common::seed_tenant(&pool, &tenant_b).await;
    let b = seal_api::seal(
        &pool,
        &seal_api::parse(assessment(&tenant_b, &action, false)).unwrap(),
    )
    .await
    .unwrap();
    assert!(!b[0].0.already_sealed);
    assert_eq!(held(&pool, &tenant_b, &action).await, 1);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn racing_seals_of_one_action_land_once(pool: PgPool) {
    enable_evidence();
    let tenant = format!("tenant-race-{}", Ulid::new()).to_lowercase();
    common::seed_tenant(&pool, &tenant).await;
    for round in 0..5 {
        let action = format!("ai.brutor.assessment/chk-race/{round}-{}", Ulid::new());
        // The original seal and its late retry, and a third copy, at once.
        let tasks: Vec<_> = (0..3)
            .map(|i| {
                let pool = pool.clone();
                let body = assessment(&tenant, &action, i > 0);
                tokio::spawn(async move {
                    seal_api::seal(&pool, &seal_api::parse(body).unwrap())
                        .await
                        .unwrap()
                        .remove(0)
                        .0
                })
            })
            .collect();
        let mut out = Vec::new();
        for t in tasks {
            out.push(t.await.unwrap());
        }
        assert_eq!(held(&pool, &tenant, &action).await, 1, "round {round}");
        assert_eq!(
            out.iter().filter(|s| !s.already_sealed).count(),
            1,
            "round {round}"
        );
        assert!(out.iter().all(|s| s.record_id == out[0].record_id));
    }
}
