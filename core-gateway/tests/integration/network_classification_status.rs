// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

// The internal network classification status route.

//! `GET /v1/internal/identity/network-classification` (the platform service
//! key only) reports what the gateway classifies client addresses with: the
//! cloud range files (provider, fetch time, hash, prefixes, loaded or why
//! not, stale) and the IP intelligence databases. Never a path.

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use brutor_gateway_core::middleware;
use brutor_gateway_core::routes::identity_internal;
use brutor_gateway_core::services::SharedState;
use brutor_gateway_core::services::source_network::{Settings, Snapshot};
use http_body_util::BodyExt;
use serde_json::Value;
use sqlx::PgPool;
use tower::ServiceExt;

use crate::common;

const T: &str = "tenant-net-class";

fn app(state: SharedState) -> Router {
    Router::new()
        .merge(identity_internal::router())
        .layer(middleware::tenant::TenantLayer::new(state.clone()))
        .with_state(state)
}

async fn ask(state: &SharedState, key: Option<&str>) -> (StatusCode, Value) {
    let mut req = Request::builder()
        .method("GET")
        .uri(identity_internal::NETWORK_CLASSIFICATION_PATH)
        .header("X-Tenant-ID", T);
    if let Some(key) = key {
        req = req.header("authorization", format!("Bearer {key}"));
    }
    let mut req = req.body(Body::empty()).unwrap();
    req.extensions_mut().insert(axum::extract::ConnectInfo(
        "127.0.0.1:55555".parse::<std::net::SocketAddr>().unwrap(),
    ));
    let response = app(state.clone()).oneshot(req).await.unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

fn ranges_dir() -> std::path::PathBuf {
    let fixture: Value =
        serde_json::from_str(include_str!("../fixtures/source_network_cases.json")).unwrap();
    let dir = std::env::temp_dir().join(format!(
        "pc-net-class-status-{}-{}",
        std::process::id(),
        ulid::Ulid::new()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    for (file, text) in fixture["cloud_range_files"].as_object().unwrap() {
        std::fs::write(dir.join(file), text.as_str().unwrap()).unwrap();
    }
    dir
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_platform_key_reads_what_is_loaded_and_no_path(pool: PgPool) {
    common::seed_tenant(&pool, T).await;
    let platform = common::seed_key(&pool, T, None, true, "platform").await;
    let state = common::build_test_state(pool.clone());

    // Nothing configured.
    let (status, body) = ask(&state, Some(&platform)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["cloud_ranges"]["configured"], false);
    assert_eq!(body["mmdb"]["configured"], false);
    assert_eq!(body["loaded_at"], Value::Null);

    // The fixture's three providers, loaded.
    let dir = ranges_dir();
    let now = crate::common::db_now();
    state.network_classification.install(Snapshot::load(
        &Settings {
            ranges_dir: Some(dir.clone()),
            mmdb_paths: vec![dir.join("absent.mmdb")],
        },
        now,
    ));
    let (status, body) = ask(&state, Some(&platform)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let providers: Vec<(&str, bool)> = body["cloud_ranges"]["providers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| {
            (
                p["provider"].as_str().unwrap(),
                p["loaded"].as_bool().unwrap(),
            )
        })
        .collect();
    assert_eq!(providers, [("aws", true), ("gcp", true), ("azure", true)]);
    // The fixture's files were fetched in 2026-11; their age is judged at
    // the time of the request: each provider names its level beside
    // `stale`, and they agree.
    for p in body["cloud_ranges"]["providers"].as_array().unwrap() {
        let level = p["level"]
            .as_str()
            .unwrap_or_else(|| panic!("no level: {p}"));
        assert!(
            ["fresh", "warning", "critical", "stale"].contains(&level),
            "{p}"
        );
        assert_eq!(p["stale"].as_bool().unwrap(), level == "stale", "{p}");
    }
    assert_eq!(body["mmdb"]["files"][0]["error"], "missing");
    assert!(body["loaded_at"].is_string());
    assert!(
        !body.to_string().contains(dir.to_str().unwrap()),
        "a path in the status: {body}"
    );
    std::fs::remove_dir_all(dir).ok();
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn any_other_caller_is_refused(pool: PgPool) {
    common::seed_tenant(&pool, T).await;
    let ordinary = common::seed_key(&pool, T, None, false, "ordinary").await;
    let state = common::build_test_state(pool.clone());
    let (status, _) = ask(&state, None).await;
    assert!(status.is_client_error(), "{status}");
    let (status, body) = ask(&state, Some(&ordinary)).await;
    assert!(
        matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN),
        "{status} {body}"
    );
    assert!(body.get("cloud_ranges").is_none());
}
