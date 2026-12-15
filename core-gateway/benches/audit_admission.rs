// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! What audit admission adds to a governed call (`services::audit_admission`).
//!
//! * `custody/admit_release`: take an audit slot and give it back (a call
//!   that ends without a row).
//! * `custody/admit_hand_off`: take a slot, hand it to a row inside the
//!   call's scope, then release the row's unit (a call and its row, without
//!   the database).
//! * `layer/without` and `layer/with`: one `POST` to a trivial handler on a
//!   governed path, through a router without and with the admission layer.
//!   The difference is the layer's whole cost per request: the admission,
//!   the task-local scope and the body wrapper that holds the slot.
//!
//! * `intent/one`: one admitted call's intent written to the intent log and
//!   flushed to the device, alone: the latency a call pays when nothing else
//!   is in flight (one `sync_data`).
//! * `intent/burst_64`: 64 calls admitted at once; the time until all 64
//!   intents are on the device. Group commit shares the flushes, so this
//!   is far less than 64 times `intent/one`.
//!
//! No database: the state's pool is lazy and never connected. The intent
//! log writes to a directory under the system's temporary directory, so the
//! figures are that device's.

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::Request;
use axum::routing::post;
use criterion::{Criterion, criterion_group, criterion_main};
use tower::ServiceExt;

use brutor_gateway_core::config::AppConfig;
use brutor_gateway_core::services::AppState;
use brutor_gateway_core::services::audit_admission::{
    AuditAdmissionLayer, Custody, LossPolicy, scope, take_scope_unit,
};
use brutor_gateway_core::services::telemetry::TelemetryState;

fn custody(c: &mut Criterion) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let custody = Arc::new(Custody::new(30_000, LossPolicy::FailClosed));
    let mut g = c.benchmark_group("custody");
    g.bench_function("admit_release", |b| {
        b.iter(|| {
            rt.block_on(async {
                let slot = custody.admit(Duration::from_secs(1)).await.unwrap();
                drop(slot);
            })
        })
    });
    g.bench_function("admit_hand_off", |b| {
        b.iter(|| {
            rt.block_on(async {
                let slot = custody.admit(Duration::from_secs(1)).await.unwrap();
                let moved = scope(slot.clone(), async { take_scope_unit() }).await;
                drop(slot);
                if moved {
                    custody.release(1);
                }
            })
        })
    });
    g.finish();
}

fn state() -> brutor_gateway_core::services::SharedState {
    let config = AppConfig::for_test("postgresql://bench:bench@127.0.0.1:1/bench".into());
    let pool = sqlx::postgres::PgPoolOptions::new()
        .connect_lazy(&config.database_url)
        .unwrap();
    Arc::new(AppState::new(
        config,
        pool,
        None,
        reqwest::Client::new(),
        brutor_gateway_core::services::upstream_send::ProviderClient::for_local_upstreams()
            .expect("a provider client"),
        TelemetryState {
            prometheus_handle: None,
        },
    ))
}

fn layer(c: &mut Criterion) {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let state = rt.block_on(async { state() });
    let handler = || async { "ok" };
    let without: Router = Router::new().route("/v1/proxy/llm/chat/completions", post(handler));
    let with: Router = Router::new()
        .route("/v1/proxy/llm/chat/completions", post(handler))
        .layer(AuditAdmissionLayer::new(state));
    let call = |app: Router| async move {
        let req = Request::post("/v1/proxy/llm/chat/completions")
            .body(Body::from("{}"))
            .unwrap();
        let res = app.oneshot(req).await.unwrap();
        let _ = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
    };
    let mut g = c.benchmark_group("layer");
    g.bench_function("without", |b| b.iter(|| rt.block_on(call(without.clone()))));
    g.bench_function("with", |b| b.iter(|| rt.block_on(call(with.clone()))));
    g.finish();
}

fn intent(c: &mut Criterion) {
    use brutor_gateway_core::services::audit_wal::{AuditWal, Intent, IntentLog};
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap();
    let dir = std::env::temp_dir().join(format!("brutor-bench-intents-{}", ulid::Ulid::new()));
    let wal = Arc::new(AuditWal::open(&dir, u64::MAX).unwrap());
    let log = IntentLog::open(wal).unwrap();
    let one = |n: u64| Intent {
        id: format!("intent-{n}"),
        tenant_id: Some("default".into()),
        method: "POST".into(),
        path: "/v1/proxy/llm/chat/completions".into(),
        client_ip: Some("127.0.0.1".into()),
        user_agent: Some("bench".into()),
        credential_kind: Some("bearer".into()),
        credential_digest: Some("0".repeat(64)),
        run_id: None,
        correlation_id: None,
        admitted_at: brutor_time::UtcDateTime::now(),
        proxy_type: "llm".into(),
        proxy_subtype: None,
    };
    let mut n = 0u64;
    let mut g = c.benchmark_group("intent");
    g.bench_function("one", |b| {
        b.iter(|| {
            n += 1;
            let file = rt.block_on(log.begin(&one(n))).unwrap();
            log.done(&format!("intent-{n}"), file);
        })
    });
    g.bench_function("burst_64", |b| {
        b.iter(|| {
            rt.block_on(async {
                let mut set = tokio::task::JoinSet::new();
                for _ in 0..64 {
                    n += 1;
                    let (log, i) = (log.clone(), one(n));
                    set.spawn(async move {
                        let file = log.begin(&i).await.unwrap();
                        log.done(&i.id, file);
                    });
                }
                while set.join_next().await.is_some() {}
            })
        })
    });
    g.finish();
    let _ = std::fs::remove_dir_all(dir);
}

criterion_group!(benches, custody, layer, intent);
criterion_main!(benches);
