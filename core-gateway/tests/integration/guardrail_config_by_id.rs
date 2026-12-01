// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! `GuardrailsCache::config_by_id`: one of the tenant's guardrail
//! configurations by id, read with its provider secrets opened by the same
//! rule as every guardrail load (a sealed secret opens; a value sealed for
//! another row, or not sealed at all, is removed and its entry marked).

use serde_json::{Value, json};
use sqlx::PgPool;

use brutor_gateway_core::services::encryption::Row;
use brutor_gateway_core::services::guardrails::detector::UNREADABLE_SECRET_KEY;

use crate::common;

const T: &str = "tenant-gr-by-id";

async fn config(pool: &PgPool, tenant: &str, id: &str, enabled: bool, providers: Value) {
    sqlx::query(
        "INSERT INTO guardrail_configs (id, tenant_id, name, enabled, is_default, providers, \
         fail_open, max_check_timeout_ms, log_all_checks, streaming_output_mode) \
         VALUES ($1, $2, $1, $3, false, $4, false, 2000, false, 'auto')",
    )
    .bind(id)
    .bind(tenant)
    .bind(enabled)
    .bind(providers)
    .execute(pool)
    .await
    .expect("guardrail config");
}

fn sealed_for<'a>(id: &'a str, tenant: &'a str) -> Row<'a> {
    Row::new("guardrail_configs", "providers", id, Some(tenant))
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_configuration_by_id_has_its_secrets_opened(pool: PgPool) {
    common::seed_tenant(&pool, T).await;
    common::seed_tenant(&pool, "tenant-gr-by-id-other").await;
    let state = common::build_test_state(pool.clone());
    let enc = &state.encryption;
    let path = brutor_gateway_core::services::encryption::keyring::json_pointer(["0", "api_key"]);
    let mine = enc
        .encrypt_row(sealed_for("gc-mine", T).at(&path), "sk-made-up-mine")
        .unwrap();
    // Sealed for another row: copied here, it must not open.
    let foreign = enc
        .encrypt_row(sealed_for("gc-mine", T).at(&path), "sk-made-up-foreign")
        .unwrap();
    config(
        &pool,
        T,
        "gc-mine",
        false,
        json!([{"provider": "lakera", "enabled": true, "api_key": mine}]),
    )
    .await;
    config(
        &pool,
        T,
        "gc-copied",
        true,
        json!([{"provider": "lakera", "enabled": true, "api_key": foreign}]),
    )
    .await;
    config(
        &pool,
        T,
        "gc-clear",
        true,
        json!([{"provider": "lakera", "enabled": true, "api_key": "sk-in-clear"}]),
    )
    .await;
    config(&pool, "tenant-gr-by-id-other", "gc-theirs", true, json!([])).await;

    let cache = &state.guardrails_cache;
    let got = cache
        .config_by_id(T, "gc-mine", &pool)
        .await
        .unwrap()
        .expect("the tenant's configuration, disabled or not");
    assert!(!got.enabled);
    assert_eq!(got.revision, 1, "a new configuration is at revision 1");
    let entry = &got.providers.as_ref().unwrap()[0];
    assert_eq!(
        entry["api_key"], "sk-made-up-mine",
        "the sealed secret opens"
    );
    assert!(entry.get(UNREADABLE_SECRET_KEY).is_none());

    for id in ["gc-copied", "gc-clear"] {
        let got = cache.config_by_id(T, id, &pool).await.unwrap().unwrap();
        let entry = &got.providers.as_ref().unwrap()[0];
        assert!(
            entry.get("api_key").is_none(),
            "{id}: a value that does not open is never the secret: {entry}"
        );
        assert_eq!(entry[UNREADABLE_SECRET_KEY], "api_key", "{id}: marked");
    }

    assert!(
        cache
            .config_by_id(T, "gc-theirs", &pool)
            .await
            .unwrap()
            .is_none(),
        "another tenant's configuration is not this tenant's"
    );
    assert!(
        cache
            .config_by_id(T, "gc-none", &pool)
            .await
            .unwrap()
            .is_none()
    );

    sqlx::query("UPDATE guardrail_configs SET description = 'later' WHERE id = 'gc-mine'")
        .execute(&pool)
        .await
        .unwrap();
    let again = cache
        .config_by_id(T, "gc-mine", &pool)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        again.description.as_deref(),
        Some("later"),
        "read from the database, not kept"
    );

    sqlx::query("UPDATE guardrail_configs SET revision = 6 WHERE id = 'gc-mine'")
        .execute(&pool)
        .await
        .unwrap();
    let again = cache
        .config_by_id(T, "gc-mine", &pool)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(again.revision, 6, "the configuration's revision, as stored");
}

/// A database that cannot answer is an error, never "no configuration".
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_database_error_is_an_error(pool: PgPool) {
    let state = common::build_test_state(pool.clone());
    pool.close().await;
    assert!(
        state
            .guardrails_cache
            .config_by_id(T, "gc-any", &pool)
            .await
            .is_err()
    );
}
