// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! An extension says whether it can serve, and `/ready` says so too.
//!
//! Why it matters: an extension whose own machinery cannot run (a worker
//! process that cannot start or has died) refuses every request it judges,
//! fail closed. A gateway that still answers ready keeps receiving traffic it
//! can only refuse; the orchestrator should route around it instead. So the
//! builder asks each extension for its readiness check once it is installed,
//! and `/ready` answers 503 with the extension's reason while any check fails,
//! and ready again once it passes. Checked through the real assembly.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::Value;
use sqlx::PgPool;
use tower::ServiceExt;

use brutor_gateway_core::builder::{EXTENSION_INTERFACE_VERSION, Extension};
use brutor_gateway_core::services::readiness::Readiness;
use brutor_gateway_core::services::{AppState, SharedState};

use crate::common;

/// A check the test flips: not ready while `broken` is set.
struct Switch {
    broken: AtomicBool,
}

impl Readiness for Switch {
    fn not_ready(&self) -> Option<String> {
        self.broken
            .load(Ordering::Acquire)
            .then(|| "its workers cannot start".to_owned())
    }
}

/// An extension that hands the builder its check, or none.
struct Probed {
    name: &'static str,
    check: Option<Arc<Switch>>,
}

#[async_trait::async_trait]
impl Extension for Probed {
    fn name(&self) -> &'static str {
        self.name
    }
    fn interface_version(&self) -> u32 {
        EXTENSION_INTERFACE_VERSION
    }
    fn readiness(&self, _state: &AppState) -> Option<Arc<dyn Readiness>> {
        self.check.clone().map(|c| c as Arc<dyn Readiness>)
    }
}

async fn ready(state: &SharedState) -> (StatusCode, Value) {
    let app = brutor_gateway_core::app::router(state.clone()).expect("router");
    let resp = app
        .oneshot(Request::get("/ready").body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// A gateway whose Redis is ready, composed with `extensions`.
async fn assembled(pool: &PgPool, extensions: Vec<Box<dyn Extension>>) -> SharedState {
    let state = common::compose(common::new_state(pool.clone()), extensions).state;
    let client = redis::Client::open(common::test_redis_url()).unwrap();
    let mut conn = redis::aio::ConnectionManager::new(client).await.unwrap();
    state.redis_policy.check(&mut conn, pool).await;
    state
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_extension_that_cannot_serve_makes_the_gateway_not_ready(pool: PgPool) {
    let check = Arc::new(Switch {
        broken: AtomicBool::new(false),
    });
    let state = assembled(
        &pool,
        vec![
            Box::new(Probed {
                name: "no-check",
                check: None,
            }),
            Box::new(Probed {
                name: "worker-backed",
                check: Some(check.clone()),
            }),
        ],
    )
    .await;

    let (status, body) = ready(&state).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "ready");

    // The workers die: not ready, and the reason names the extension.
    check.broken.store(true, Ordering::Release);
    let (status, body) = ready(&state).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["status"], "not_ready");
    assert_eq!(body["reason"], "worker-backed: its workers cannot start");

    // They are back: ready again, with nothing cached from the failure.
    check.broken.store(false, Ordering::Release);
    let (status, body) = ready(&state).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "ready");
}

/// Every extension that cannot serve is named, in composition order, and
/// `/health` reports each extension's check (the gateway is degraded).
#[sqlx::test(migrations = "./tests/migrations")]
async fn every_extension_that_cannot_serve_is_named(pool: PgPool) {
    let check = Arc::new(Switch {
        broken: AtomicBool::new(true),
    });
    let other = Arc::new(Switch {
        broken: AtomicBool::new(true),
    });
    let state = assembled(
        &pool,
        vec![
            Box::new(Probed {
                name: "first",
                check: Some(check.clone()),
            }),
            Box::new(Probed {
                name: "second",
                check: Some(other.clone()),
            }),
        ],
    )
    .await;
    let (status, body) = ready(&state).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(
        body["reason"],
        "first: its workers cannot start; second: its workers cannot start"
    );
    let (_, health) = {
        let app = brutor_gateway_core::app::router(state.clone()).expect("router");
        common::health_detail(&state, &app, "/health").await
    };
    assert_eq!(health["status"], "degraded", "{health}");
    let extensions = &health["components"]["extensions"];
    assert_eq!(extensions["first"]["ready"], false, "{health}");
    assert_eq!(extensions["first"]["reason"], "its workers cannot start");
    assert_eq!(extensions["second"]["ready"], false, "{health}");
    other.broken.store(false, Ordering::Release);
    check.broken.store(false, Ordering::Release);
    let (status, _) = ready(&state).await;
    assert_eq!(status, StatusCode::OK);
}
