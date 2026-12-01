// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The forwarded-certificate self-test in `/ready` and `/health`: only a
//! proxy proven to pass a client's forged header (`failed`) takes the
//! replica out of readiness. `bypassed` and `unreachable` are unproven, not
//! proven unsafe: ready, with the detail marked degraded. A pass, and the
//! time before the first answer, are not degraded.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::Value;
use sqlx::PgPool;
use tower::ServiceExt;

use brutor_gateway_core::config::tls::ForwardedClientCert;
use brutor_gateway_core::services::SharedState;
use brutor_gateway_core::services::dpop::PopServices;
use brutor_gateway_core::services::forwarded_self_test::{
    CanaryAnswer, ForwardedSelfTest, ProxyIdentity, Round,
};

use crate::common;

/// The self-test's own certificate's hash, as these cases record it.
const OURS: &str = "a1b2";

/// A round whose certificate request answered `verdict` on `listener` and
/// `hop`, forwarding the self-test's own certificate, the bare one refused.
fn answer(verdict: &str, listener: &str, hop: &str) -> Round {
    Round {
        presented: Ok(CanaryAnswer {
            verdict: verdict.into(),
            listener: listener.into(),
            hop: hop.into(),
            hashes: vec![OURS.into()],
            proxy: Some(ProxyIdentity {
                x5t_s256: "proxy-x5t".into(),
                address: "10.0.0.7".parse().unwrap(),
            }),
        }),
        bare: Err("connect".into()),
    }
}

/// What `/health` answers the platform: the detail.
async fn health_detail_of(state: &SharedState) -> (StatusCode, Value) {
    let app = brutor_gateway_core::app::router(state.clone()).expect("router");
    common::health_detail(state, &app, "/health").await
}

async fn get(state: &SharedState, path: &str) -> (StatusCode, Value) {
    let app = brutor_gateway_core::app::router(state.clone()).expect("router");
    let resp = app
        .oneshot(Request::get(path).body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// One readiness case: its name, the canary's answer (none: not run), the
/// readiness status, whether the self-test detail says degraded.
type ReadinessCase = (&'static str, Option<Round>, StatusCode, bool);

#[sqlx::test(migrations = "./tests/migrations")]
async fn only_a_failed_self_test_takes_the_replica_out_of_readiness(pool: PgPool) {
    let cases: [ReadinessCase; 6] = [
        ("not_run", None, StatusCode::OK, false),
        (
            "passed",
            Some(answer("replaced", "proxy", "authenticated")),
            StatusCode::OK,
            false,
        ),
        (
            "bypassed",
            Some(answer("replaced", "plain", "unauthenticated")),
            StatusCode::OK,
            true,
        ),
        // The proxy forwarded nothing for the self-test's certificate:
        // unproven, not proven unsafe.
        (
            "unproven",
            Some(answer("absent", "proxy", "authenticated")),
            StatusCode::OK,
            true,
        ),
        (
            "unreachable",
            Some(Round {
                presented: Err("connection refused".into()),
                bare: Err("connection refused".into()),
            }),
            StatusCode::OK,
            true,
        ),
        (
            "failed",
            Some(answer("intact", "proxy", "authenticated")),
            StatusCode::SERVICE_UNAVAILABLE,
            true,
        ),
    ];
    for (state_name, outcome, ready_status, degraded) in cases {
        let test = ForwardedSelfTest::new(ForwardedClientCert::Envoy, None);
        if let Some(outcome) = outcome {
            test.record(&[outcome], OURS, common::db_now());
        }
        let mut state = common::new_state(pool.clone());
        state.pop =
            Arc::new(PopServices::new(&state.config.public_url).with_forwarded_self_test(test));
        // A Redis that holds its limits: readiness is the self-test's alone.
        state.redis_policy.record(
            &brutor_gateway_core::services::redis_policy::Read::Policy("noeviction".into()).into(),
        );
        let state: SharedState = Arc::new(state);
        let (status, body) = get(&state, "/ready").await;
        assert_eq!(status, ready_status, "{state_name}: {body}");
        let detail = &body["forwarded_certificate_self_test"];
        assert_eq!(detail["state"], state_name, "{body}");
        assert_eq!(detail["degraded"], degraded, "{state_name}: {body}");
        let (_, health) = health_detail_of(&state).await;
        assert_eq!(
            health["forwarded_certificate_self_test"]["degraded"], degraded,
            "{state_name}: {health}"
        );
    }
}
