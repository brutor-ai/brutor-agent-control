// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

// The network classification, wired into a built gateway.

//! A gateway built with `BRUTOR_CLOUD_IP_RANGES_DIR` (its configuration's
//! `network_classification`) has loaded the ranges before it serves: an
//! identity policy refusing API keys from `cloud` networks refuses a key
//! from a published cloud range with `API_KEY_NETWORK_CLASS_REFUSED`, and
//! serves one from any other public address. Built without the ranges, the
//! same rule fails closed (`API_KEY_NETWORK_CLASS_UNVERIFIED`). The
//! background task `network_classification` reloads files that change:
//! ranges that appear after the start are loaded by it, and the rule then
//! decides on them.

use std::path::{Path, PathBuf};

use brutor_gateway_core::builder::{Gateway, GatewayBuilder};
use brutor_gateway_core::services::identity_policy::Outcome;
use brutor_gateway_core::services::source_network::{Settings, cloud_ranges};
use brutor_gateway_core::tasks::{BACKGROUND_TASKS, TaskContext};
use serde_json::json;
use sqlx::PgPool;

use super::key_network_refusal::{T, judged, network_refusal, system_refusing};
use crate::common;

const FIXTURE: &str = include_str!("../fixtures/source_network_cases.json");

/// An address inside the fixture's AWS ranges, and one outside every range.
const CLOUD: &str = "198.51.100.7";
const OTHER: &str = "8.8.8.8";

fn scratch() -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "pc-net-class-wiring-{}-{}",
        std::process::id(),
        ulid::Ulid::new()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// The fixture's three range files, fetched a day ago, and their provenance.
fn write_ranges(dir: &Path) {
    let fixture: serde_json::Value = serde_json::from_str(FIXTURE).unwrap();
    let mut files = Vec::new();
    for provider in cloud_ranges::Provider::ALL {
        let text = fixture["cloud_range_files"][provider.file_name()]
            .as_str()
            .unwrap();
        std::fs::write(dir.join(provider.file_name()), text).unwrap();
        files.push(json!({
            "provider": provider.as_str(),
            "file": provider.file_name(),
            "source_url": "file:operator-supplied",
            "fetched_at": (crate::common::db_now() - brutor_time::days(1)).to_rfc3339(),
            "sha256": cloud_ranges::sha256_hex(text.as_bytes()),
        }));
    }
    std::fs::write(
        dir.join(cloud_ranges::PROVENANCE_FILE),
        serde_json::to_vec(&json!({ "files": files })).unwrap(),
    )
    .unwrap();
}

async fn built(pool: &PgPool, ranges_dir: Option<PathBuf>) -> Gateway {
    let mut config = common::connectable_config(pool);
    config.network_classification = Settings {
        ranges_dir,
        mmdb_paths: vec![],
    };
    GatewayBuilder::new(config)
        .instance_lease(common::test_lease())
        .build()
        .await
        .expect("the gateway builds")
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_built_gateway_has_loaded_the_ranges_before_it_serves(pool: PgPool) {
    common::seed_tenant(&pool, T).await;
    system_refusing(&pool, "rg-wired", "enforce", json!(["cloud"])).await;
    let dir = scratch();
    write_ranges(&dir);
    let gateway = built(&pool, Some(dir.clone())).await;
    let state = &gateway.state;

    // Loaded at build, before any task runs.
    let snapshot = state.network_classification.snapshot();
    assert!(snapshot.ranges_usable(crate::common::db_now()));
    let status = snapshot.status_json(crate::common::db_now());
    assert_eq!(status["cloud_ranges"]["configured"], true, "{status}");
    assert!(status["loaded_at"].is_string(), "{status}");

    // The rule decides on them: a key from a published cloud range is
    // refused as from a refused class, not as unverified.
    let (_, verdict) = judged(state, "rg-wired", Some(CLOUD)).await;
    let (code, _) = network_refusal(&verdict);
    assert_eq!(code, "API_KEY_NETWORK_CLASS_REFUSED");
    // Any other public address is `other`, which the rule does not name.
    let (_, verdict) = judged(state, "rg-wired", Some(OTHER)).await;
    let verdict = verdict.expect("a key from another network is served");
    assert_eq!(verdict.outcome, Outcome::Met);
    assert!(verdict.network.is_none());
    std::fs::remove_dir_all(dir).ok();
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn built_without_the_ranges_a_cloud_rule_fails_closed(pool: PgPool) {
    common::seed_tenant(&pool, T).await;
    system_refusing(&pool, "rg-unwired", "enforce", json!(["cloud"])).await;
    let gateway = built(&pool, None).await;
    let state = &gateway.state;
    let status = state
        .network_classification
        .snapshot()
        .status_json(crate::common::db_now());
    assert_eq!(status["cloud_ranges"]["configured"], false, "{status}");
    assert_eq!(status["loaded_at"], serde_json::Value::Null, "{status}");
    for ip in [CLOUD, OTHER] {
        let (_, verdict) = judged(state, "rg-unwired", Some(ip)).await;
        let (code, _) = network_refusal(&verdict);
        assert_eq!(code, "API_KEY_NETWORK_CLASS_UNVERIFIED", "{ip}");
    }
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_classification_task_loads_ranges_that_appear_after_the_start(pool: PgPool) {
    common::seed_tenant(&pool, T).await;
    system_refusing(&pool, "rg-later", "enforce", json!(["cloud"])).await;
    // Configured, but nothing there yet: the provenance is missing.
    let dir = scratch();
    let gateway = built(&pool, Some(dir.clone())).await;
    let state = &gateway.state;
    let status = state
        .network_classification
        .snapshot()
        .status_json(crate::common::db_now());
    assert_eq!(
        status["cloud_ranges"]["error"], "provenance_missing",
        "{status}"
    );
    let (_, verdict) = judged(state, "rg-later", Some(CLOUD)).await;
    assert_eq!(
        network_refusal(&verdict).0,
        "API_KEY_NETWORK_CLASS_UNVERIFIED"
    );

    // The operator's fetch lands; the gateway's task reloads what changed.
    write_ranges(&dir);
    let task = BACKGROUND_TASKS
        .iter()
        .find(|t| t.name == "network_classification")
        .expect("the classification task is listed");
    assert_eq!(task.feature, None, "a Community task");
    (task.start)(&TaskContext {
        state,
        config: &state.config,
    });
    let mut usable = false;
    for _ in 0..100 {
        if state
            .network_classification
            .snapshot()
            .ranges_usable(crate::common::db_now())
        {
            usable = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(usable, "the task loaded the ranges that appeared");
    let (_, verdict) = judged(state, "rg-later", Some(CLOUD)).await;
    assert_eq!(network_refusal(&verdict).0, "API_KEY_NETWORK_CLASS_REFUSED");

    // The task stops with the gateway.
    state.shutdown_token.cancel();
    std::fs::remove_dir_all(dir).ok();
}
