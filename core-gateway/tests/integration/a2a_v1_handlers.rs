// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! A message to an A2A v1 agent whose capability runs nothing is answered
//! `UnsupportedOperationError`, not left as a task that never moves.
//!
//! The gateway dispatches an inbound message to a local handler: a skill.
//! A card whose capability binds no handler (`noop`, none at all, or a type
//! this gateway does not run) got a task created and left `submitted` for
//! ever: a `message:send` answered a task no work would ever touch, and a
//! `message:stream` waited out its five minutes. Such a message is now
//! refused before any task exists. The built-in multi-turn demonstration
//! handler runs only where the installation enables demonstration handlers
//! (`BRUTOR_A2A_DEMO_HANDLERS_ENABLED`): never by default, so never in a
//! production installation that did not ask for it.

use axum::http::StatusCode;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use brutor_gateway_core::services::SharedState;

use crate::common;

const CARD_NAME: &str = "v1handlers-agent";

/// Tenant, group, card and key; the card's one capability is bound to
/// `handler` (`None`: the card declares no capability at all).
pub(crate) async fn topology(pool: &PgPool, n: i32, handler: Option<&str>) -> (String, String) {
    let t = format!("t-v1handlers-{n}");
    let (rg, card) = (format!("rg-v1handlers-{n}"), format!("card-v1handlers-{n}"));
    common::seed_tenant(pool, &t).await;
    common::seed_resource_group(pool, &rg, &t).await;
    common::seed_end_user(pool, 9970 + n, &t).await;
    common::add_direct_membership(pool, 9970 + n, &rg, &t).await;
    common::seed_agent_card(pool, &card, &t, CARD_NAME).await;
    common::bind_agent_card_to_rg(pool, &card, &rg).await;
    if let Some(handler) = handler {
        sqlx::query(
            "INSERT INTO agent_card_capabilities \
             (id, agent_card_id, capability_name, handler_type, handler_ref, enabled) \
             VALUES ($1, $2, 'echo', $3, 'ref', true)",
        )
        .bind(format!("cap-v1handlers-{n}"))
        .bind(&card)
        .bind(handler)
        .execute(pool)
        .await
        .expect("seed capability");
    }
    let key = common::seed_api_key(
        pool,
        &t,
        &rg,
        Some(9970 + n),
        &format!("v1handlers-key-{n}"),
    )
    .await;
    (t, key)
}

async fn post(state: SharedState, t: &str, key: &str, verb: &str) -> (StatusCode, String) {
    let req = common::build_post_request(
        &format!("/a2a/{t}/{CARD_NAME}/{verb}"),
        json!({"message": {"messageId": ulid::Ulid::new().to_string(), "role": "ROLE_USER",
                           "parts": [{"text": "hi"}]}}),
        Some(key),
        Some(t),
    );
    let resp = common::build_a2a_v1_app(state)
        .oneshot(req)
        .await
        .expect("router call");
    let status = resp.status();
    let bytes = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        resp.into_body().collect(),
    )
    .await
    .expect("the answer must end")
    .expect("collect")
    .to_bytes();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

/// A state with the default: no demonstration handler runs.
fn demo_off(pool: &PgPool) -> SharedState {
    common::build_test_state_with(pool.clone(), |c| c.a2a_demo_handlers_enabled = false)
}

pub(crate) async fn tasks(pool: &PgPool, t: &str) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM a2a_tasks WHERE tenant_id = $1")
        .bind(t)
        .fetch_one(pool)
        .await
        .expect("a2a_tasks")
}

fn assert_unsupported(label: &str, status: StatusCode, body: &str) {
    assert_eq!(status, StatusCode::BAD_REQUEST, "{label}: {body}");
    let v: Value = serde_json::from_str(body).unwrap_or_else(|_| panic!("{label}: {body}"));
    assert!(
        v.to_string().contains("UNSUPPORTED_OPERATION"),
        "{label}: an UnsupportedOperationError: {body}"
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_message_no_handler_runs_is_refused_before_a_task_exists(pool: PgPool) {
    for (n, label, handler) in [
        (1, "noop handler", Some("noop")),
        (2, "handler type this gateway does not run", Some("webhook")),
        (3, "no capability", None),
    ] {
        let (t, key) = topology(&pool, n, handler).await;
        for verb in ["message:send", "message:stream"] {
            let (status, body) = post(demo_off(&pool), &t, &key, verb).await;
            assert_unsupported(&format!("{label}, {verb}"), status, &body);
        }
        assert_eq!(tasks(&pool, &t).await, 0, "{label}: no task was created");
    }
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_demo_handler_runs_only_where_demonstration_handlers_are_enabled(pool: PgPool) {
    let (t, key) = topology(&pool, 4, Some("multi_turn_demo")).await;

    // The default: refused, no task.
    for verb in ["message:send", "message:stream"] {
        let (status, body) = post(demo_off(&pool), &t, &key, verb).await;
        assert_unsupported(&format!("default, {verb}"), status, &body);
    }
    assert_eq!(tasks(&pool, &t).await, 0);

    // Enabled: the demonstration asks its first question.
    let enabled = common::build_test_state_with(pool.clone(), |c| {
        c.a2a_demo_handlers_enabled = true;
    });
    let (status, body) = post(enabled, &t, &key, "message:send").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains("TASK_STATE_INPUT_REQUIRED"), "{body}");
    assert_eq!(tasks(&pool, &t).await, 1);
}

/// R2-rv3-1 on A2A. A message whose objects hold two keys a case-insensitive
/// reader takes for one (`parts` and `Parts`, a data part's `to` and `To`)
/// is judged on one and executed on the other by such a handler or peer:
/// refused before anything runs, like a key written twice.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_message_with_keys_in_two_cases_is_refused_before_a_task_exists(pool: PgPool) {
    let (t, key) = topology(&pool, 5, Some("multi_turn_demo")).await;
    let enabled = || {
        common::build_test_state_with(pool.clone(), |c| {
            c.a2a_demo_handlers_enabled = true;
        })
    };
    for body in [
        r#"{"message":{"messageId":"m-1","role":"ROLE_USER","parts":[{"text":"hi"}],"Parts":[{"text":"secret"}]}}"#,
        r#"{"message":{"messageId":"m-2","role":"ROLE_USER","parts":[{"data":{"to":"cfo","To":"everyone"}}]}}"#,
        r#"{"message":{"messageId":"m-3","role":"ROLE_USER","parts":[{"text":"hi"}]},"Message":{"messageId":"m-4","role":"ROLE_USER","parts":[{"text":"x"}]}}"#,
        r#"{"message":{"messageId":"m-5","role":"ROLE_USER","parts":[{"text":"hi"}],"metadata":{"scope":"a","ſcope":"b"}}}"#,
    ] {
        for verb in ["message:send", "message:stream"] {
            let mut req = common::build_post_request(
                &format!("/a2a/{t}/{CARD_NAME}/{verb}"),
                json!({}),
                Some(&key),
                Some(&t),
            );
            *req.body_mut() = axum::body::Body::from(body.to_owned());
            let resp = common::build_a2a_v1_app(enabled())
                .oneshot(req)
                .await
                .expect("router call");
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{verb}: {body}");
        }
    }
    assert_eq!(tasks(&pool, &t).await, 0, "nothing ran");
}
