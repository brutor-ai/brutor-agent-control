// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The gateway reads a stored threshold as the double the control plane
//! wrote.
//!
//! The control plane writes every JSON value with `stored_json.dumps`: a
//! float keeps its decimal point, so Postgres's jsonb `numeric` keeps it a
//! float; negative zero is written as zero; an integer as it is.
//! `tests/fixtures/stored_json_numbers.json` holds the exact text it binds
//! for each case (the control plane's `tests/test_stored_json_numbers.py`
//! checks its writer against the same file) and the double both sides read.
//! Here each text goes into `argument_policies.rules` as the control plane
//! sends it (a text parameter cast to jsonb), the policy is loaded the way
//! the hot path and the YAML export load it, and the threshold is compared:
//! the same double, and a call at exactly the threshold trips `field_gte`
//! but not `field_gt`.

use brutor_gateway_core::services::argument_policy::cache::ArgumentPolicyCache;
use brutor_gateway_core::services::argument_policy::{ArgKind, analyze, evaluator};
use serde_json::{Value, json};
use sqlx::PgPool;

use crate::common;

const T: &str = "tenant-stored-numbers";
const FIXTURE: &str = include_str!("../fixtures/stored_json_numbers.json");

struct Case {
    name: String,
    stored: String,
    bits: u64,
}

fn cases() -> Vec<Case> {
    let doc: Value = serde_json::from_str(FIXTURE).expect("fixture is JSON");
    let cases = doc["cases"].as_array().expect("cases");
    assert!(cases.len() >= 20, "the fixture lost its cases");
    cases
        .iter()
        .map(|c| Case {
            name: c["case"].as_str().expect("case").to_owned(),
            stored: c["stored"].as_str().expect("stored").to_owned(),
            bits: u64::from_str_radix(
                c["f64_bits"]
                    .as_str()
                    .expect("f64_bits")
                    .trim_start_matches("0x"),
                16,
            )
            .expect("hex bits"),
        })
        .collect()
}

/// The rules as the control plane binds them: the threshold is spliced in
/// as the stored text, never re-serialised here.
fn rules(predicate: &str, stored: &str) -> String {
    format!(
        r#"[{{"allow_only_if": "field_present", "values": ["amount"]}}, {{"deny_if": "{predicate}", "field": "amount", "value": {stored}}}]"#
    )
}

async fn seed(pool: &PgPool, id: &str, rules: &str) {
    sqlx::query(
        "INSERT INTO argument_policies \
         (id, tenant_id, name, surface, target, argument_key, analyzer, \
          analyzer_config, rules, enabled, severity, created_at, updated_at) \
         VALUES ($1, $2, $1, 'mcp_input', '*/transfer_funds', '*', 'json', \
                 NULL, $3::jsonb, true, 'deny', now(), now())",
    )
    .bind(id)
    .bind(T)
    .bind(rules)
    .execute(pool)
    .await
    .expect("seed policy");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_stored_threshold_is_read_as_the_double_the_control_plane_wrote(pool: PgPool) {
    common::seed_tenant(&pool, T).await;
    let cases = cases();
    for (i, case) in cases.iter().enumerate() {
        seed(
            &pool,
            &format!("gt-{i:02}"),
            &rules("field_gt", &case.stored),
        )
        .await;
        seed(
            &pool,
            &format!("gte-{i:02}"),
            &rules("field_gte", &case.stored),
        )
        .await;
    }

    let loaded = ArgumentPolicyCache::new(60)
        .list_all(T, &pool)
        .await
        .expect("every stored threshold loads");
    assert_eq!(loaded.len(), cases.len() * 2);

    for policy in &loaded {
        let (predicate, index) = policy.id.split_once('-').expect("id");
        let case = &cases[index.parse::<usize>().expect("index")];
        let threshold = policy.rules[1]
            .value
            .as_ref()
            .and_then(Value::as_f64)
            .unwrap_or_else(|| panic!("{}: no numeric threshold", case.name));
        assert_eq!(
            threshold.to_bits(),
            case.bits,
            "{}: the gateway read {threshold:e} from {}",
            case.name,
            case.stored
        );

        // A call at exactly the threshold: `>=` holds, `>` does not.
        let at = f64::from_bits(case.bits);
        let facts = analyze(&json!({ "amount": at }), ArgKind::Json, None);
        let tripped = evaluator::evaluate(policy, "transfer_funds", &facts).is_some();
        assert_eq!(
            tripped,
            predicate == "gte",
            "{}: {predicate} at {at:e}",
            case.name
        );
    }
}
