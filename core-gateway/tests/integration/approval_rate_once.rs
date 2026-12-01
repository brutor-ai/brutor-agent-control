// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! An agent grant's `rate` counts each logical call once, approval or not.
//!
//! A call an `approval_required` grant holds is counted when it is first
//! admitted. Its approved retry, carrying the approval token, used to be
//! counted again: under a rate of one an hour the approved call could never
//! run (the hold had used the hour's one), and under any rate every approved
//! call cost two. The retry may come to another replica, and several retries
//! of one approval may race: of those, the call runs once and is counted
//! once.
//!
//! Every case runs on gateway states sharing one REAL Redis (the counters
//! and the credit a hold leaves live there), each its own replica.

use axum::body::Body;
use axum::http::{HeaderValue, Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use brutor_gateway_core::services::SharedState;

use super::run_actions;
use super::run_controls_parity::{self as rc, Caller, Surface, T};

const ACTION_TYPES: [&str; 4] = ["llm_call", "mcp_tool", "a2a_call", "skill_exec"];

fn action_type(surface: Surface) -> &'static str {
    match surface {
        Surface::Mcp => "mcp_tool",
        Surface::A2aOutbound => "a2a_call",
        Surface::Skill => "skill_exec",
        // A model call's grant that asks for a person holds it through the
        // same approvals as every other surface's.
        Surface::LlmChat | Surface::LlmResponses | Surface::LlmMessages => "llm_call",
        other => panic!("{other:?} is not a surface of this file"),
    }
}

async fn grant(pool: &PgPool, id: &str, action_type: &str, effect: &str, constraints: Value) {
    sqlx::query(
        "INSERT INTO agent_grants (id, tenant_id, agent_id, action_type, target, effect, enabled, constraints) \
         VALUES ($1, $2, $3, $4, CASE WHEN $4 = 'mcp_tool' THEN '*/*' ELSE '*' END, $5, true, $6)",
    )
    .bind(id)
    .bind(T)
    .bind(crate::run_controls_parity::agent())
    .bind(action_type)
    .bind(effect)
    .bind(constraints)
    .execute(pool)
    .await
    .expect("seed grant");
}

/// The world of `surface`: its grant holds every call for a person and
/// allows one an hour; the other action types are allowed (a skill run and
/// a hop make calls of their own). The grant id is the test's own: the
/// rate counter is keyed on it, in a Redis other runs share.
async fn world(pool: &PgPool, surface: Surface) -> String {
    let up = run_actions::upstream(0).await;
    let up = Box::leak(Box::new(up));
    let rg = format!("rg-aro-{surface:?}").to_lowercase();
    let key = run_actions::world(pool, up, Caller::Agent, &rg).await;
    let run = ulid::Ulid::new();
    for at in ACTION_TYPES {
        if at == action_type(surface) {
            grant(
                pool,
                &format!("g-aro-{at}-{run}"),
                at,
                "approval_required",
                json!({"rate": {"max": 1, "window": "hour"}}),
            )
            .await;
        } else {
            grant(pool, &format!("g-aro-{at}-{run}"), at, "allow", json!(null)).await;
        }
    }
    key
}

async fn call(
    state: &SharedState,
    surface: Surface,
    key: &str,
    token: Option<&str>,
) -> (StatusCode, String) {
    let mut req: Request<Body> = rc::request(surface, key);
    if let Some(token) = token {
        req.headers_mut()
            .insert("x-approval-token", HeaderValue::from_str(token).unwrap());
    }
    let resp = rc::app(state, surface)
        .oneshot(req)
        .await
        .expect("router call");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    (status, String::from_utf8_lossy(&bytes).to_string())
}

/// A person approves the call's hold: the token its retry carries.
async fn approve_latest(pool: &PgPool) -> String {
    let token = format!("tok-aro-{}", ulid::Ulid::new());
    let n = sqlx::query(
        "UPDATE tool_approval_requests SET status = 'approved', approval_token = $2, \
                resolved_at = now(), resolved_by = 'approver' \
          WHERE id = (SELECT id FROM tool_approval_requests WHERE tenant_id = $1 \
                       AND status = 'pending' ORDER BY created_at DESC LIMIT 1)",
    )
    .bind(T)
    .bind(&token)
    .execute(pool)
    .await
    .expect("approve")
    .rows_affected();
    assert_eq!(n, 1, "the call raised one hold");
    token
}

fn held(status: StatusCode) -> bool {
    status == StatusCode::ACCEPTED || status == StatusCode::PRECONDITION_REQUIRED
}

fn rate_refused(body: &str) -> bool {
    body.contains("rate limit 1/hour exceeded")
}

/// Held on one replica, approved, retried on another: the retry runs. A new
/// call after it is refused by the rate: the approved call was counted, once.
async fn the_approved_retry_is_not_counted_again(pool: PgPool, surface: Surface) {
    let key = world(&pool, surface).await;
    let (a, b) = (
        run_actions::replica(&pool).await,
        run_actions::replica(&pool).await,
    );

    let (status, body) = call(&a, surface, &key, None).await;
    assert!(
        held(status),
        "{surface:?}: the grant holds the call: {status} {body}"
    );
    let token = approve_latest(&pool).await;

    let (status, body) = call(&b, surface, &key, Some(&token)).await;
    assert!(
        !rate_refused(&body) && status.is_success() && !held(status),
        "{surface:?}: the approved retry runs on another replica, counted once with its hold: \
         {status} {body}"
    );

    let (status, body) = call(&a, surface, &key, None).await;
    assert!(
        rate_refused(&body) || {
            // A surface whose body carries only a code: the audit row says.
            tokio::time::sleep(std::time::Duration::from_millis(400)).await;
            sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM proxy_logs WHERE tenant_id = $1 \
                   AND error_message LIKE '%rate limit 1/hour exceeded%'",
            )
            .bind(T)
            .fetch_one(&pool)
            .await
            .unwrap()
                > 0
        },
        "{surface:?}: the next call is the hour's second: refused by the rate, not held: \
         {status} {body}"
    );
}

/// Two retries of one approval race on two replicas: the call runs once.
async fn racing_retries_run_the_call_once(pool: PgPool, surface: Surface) {
    let key = world(&pool, surface).await;
    let (a, b) = (
        run_actions::replica(&pool).await,
        run_actions::replica(&pool).await,
    );
    let (status, body) = call(&a, surface, &key, None).await;
    assert!(held(status), "{surface:?}: {status} {body}");
    let token = approve_latest(&pool).await;
    let (ra, rb) = tokio::join!(
        call(&a, surface, &key, Some(&token)),
        call(&b, surface, &key, Some(&token)),
    );
    let ran = [&ra, &rb]
        .iter()
        .filter(|(s, _)| s.is_success() && !held(*s))
        .count();
    assert_eq!(
        ran, 1,
        "{surface:?}: one of two racing retries runs the approved call: {ra:?} / {rb:?}"
    );
}

macro_rules! cases {
    ($($retry:ident, $race:ident => $s:ident),* $(,)?) => {$(
        #[sqlx::test(migrations = "./tests/migrations")]
        async fn $retry(pool: PgPool) {
            the_approved_retry_is_not_counted_again(pool, Surface::$s).await;
        }
        #[sqlx::test(migrations = "./tests/migrations")]
        async fn $race(pool: PgPool) {
            racing_retries_run_the_call_once(pool, Surface::$s).await;
        }
    )*};
}

cases! {
    an_approved_mcp_retry_counts_once, racing_mcp_retries_run_once => Mcp,
    an_approved_a2a_retry_counts_once, racing_a2a_retries_run_once => A2aOutbound,
    an_approved_skill_retry_counts_once, racing_skill_retries_run_once => Skill,
    an_approved_chat_retry_counts_once, racing_chat_retries_run_once => LlmChat,
    an_approved_responses_retry_counts_once, racing_responses_retries_run_once => LlmResponses,
    an_approved_messages_retry_counts_once, racing_messages_retries_run_once => LlmMessages,
}

/// A token that answers no approval of the agent is no retry: the call is a
/// new one and counts (here, past the rate), and the held call's credit is
/// untouched, so its own approved retry still runs.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_forged_token_counts_and_leaves_the_credit(pool: PgPool) {
    let surface = Surface::Mcp;
    let key = world(&pool, surface).await;
    let a = run_actions::replica(&pool).await;
    let (status, body) = call(&a, surface, &key, None).await;
    assert!(held(status), "{status} {body}");
    let token = approve_latest(&pool).await;

    let (status, body) = call(&a, surface, &key, Some("tok-nobody-issued")).await;
    assert!(
        rate_refused(&body),
        "a call with a token nobody issued is a new call: the hour's second: {status} {body}"
    );
    let (status, body) = call(&a, surface, &key, Some(&token)).await;
    assert!(
        status.is_success() && !held(status),
        "the approved retry still runs: {status} {body}"
    );
}
