// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! A model call's policy attachments and its run policies, in one action
//! gate decision, and a model call held for a person, end to end.
//!
//! With a scripted attachments seam installed (a Community gateway has
//! none), real Postgres and the real Redis the run history lives in:
//!
//! - the gate asks the attachments first, once per call: an attachment's
//!   refusal answers before any run policy is judged (and is recorded as
//!   the run's refused step);
//!   a transform is what the provider receives and the run policies judge
//!   the same call; a run policy refuses a call the attachments let through;
//! - a held model call answers the approvals response (`202`, the approval
//!   id and the poll URL); the agent polls `/v1/approvals/{id}/poll`, an
//!   administrator approves, and the identical call with the one-time
//!   `X-Approval-Token` is admitted once. The token is bound to the run and
//!   to the exact request: a replay, a changed request and a rejected
//!   approval are never forwarded;
//! - a streamed call is held before its stream starts: the approvals
//!   response is JSON, and the approved retry streams;
//! - a run policy's `approval_required` on a model call is bound to the
//!   request in the same way.

use std::sync::{Arc, Mutex};

use axum::Router;
use axum::http::{HeaderValue, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use wiremock::matchers::{method, path as wm_path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use brutor_gateway_core::services::run_history::Decision;
use brutor_gateway_core::services::run_policy;

use super::llm_run_policies::{
    CHAT, LLM_ACTION, events, insert_policy, mount, requires_verification, root, row_root,
    text_answer, topology,
};
use super::policy_attachments::{Asked, AskedCall, Script, Scripted};
use crate::common;

struct World {
    app: Router,
    pool: PgPool,
    tenant: String,
    key: String,
    platform_key: String,
    upstream: MockServer,
    asked: Asked,
}

/// A tenant of its own with an AI System, a model at the mock answering
/// `answer`, attachments answering `script`, and the edition's whole
/// application (the model routes, the approvals poll, the decision the
/// control plane delivers).
async fn world(pool: &PgPool, script: Script, answer: ResponseTemplate) -> World {
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .and(wm_path("/chat/completions"))
        .respond_with(answer)
        .mount(&upstream)
        .await;
    let (tenant, key) = topology(pool, &upstream.uri(), "development").await;
    let platform_key = common::seed_key(pool, &tenant, None, true, "system-health-check").await;
    let asked = Arc::new(Mutex::new(Vec::new()));
    let mut state = common::new_state_with_redis(pool.clone()).await;
    state.policy_attachments = Arc::new(Scripted {
        script,
        response: Script::Allow,
        asked: asked.clone(),
        responses: Arc::new(Mutex::new(Vec::new())),
    });
    let app = common::compose(state, crate::composition::extensions()).app;
    World {
        app,
        pool: pool.clone(),
        tenant,
        key,
        platform_key,
        upstream,
        asked,
    }
}

fn answered(body: Value) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(body)
}

fn streamed() -> ResponseTemplate {
    let chunk = json!({"id": "c", "object": "chat.completion.chunk", "created": 1,
        "model": "test-gpt", "choices": [{"index": 0, "delta": {"content": "hello"},
        "finish_reason": "stop"}]});
    ResponseTemplate::new(200)
        .insert_header("content-type", "text/event-stream")
        .set_body_string(format!("data: {chunk}\n\ndata: [DONE]\n\n"))
}

fn chat(content: &str) -> Value {
    json!({"model_id": "m-rp", "messages": [{"role": "user", "content": content}]})
}

struct Answer {
    status: StatusCode,
    content_type: String,
    warning: Option<String>,
    /// `Brutor-Arguments-Transformed`.
    transformed: Option<String>,
    body: Value,
    text: String,
}

/// One model call on run `root`, with the approval token when it has one.
async fn send(w: &World, root: &str, body: Value, token: Option<&str>) -> Answer {
    let mut req = common::build_post_request(CHAT, body, Some(&w.key), Some(&w.tenant));
    req.headers_mut()
        .insert("x-brutor-run-id", HeaderValue::from_str(root).unwrap());
    if let Some(t) = token {
        req.headers_mut()
            .insert("X-Approval-Token", t.parse().expect("token header"));
    }
    let resp = w.app.clone().oneshot(req).await.expect("router call");
    let status = resp.status();
    let header = |name: &str| {
        resp.headers()
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
    };
    let content_type = header("content-type").unwrap_or_default();
    let warning = header(run_policy::HEADER_WARNING);
    let transformed = header(brutor_gateway_core::services::policy_attachments::TRANSFORMED_HEADER);
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let text = String::from_utf8_lossy(&bytes).into_owned();
    Answer {
        status,
        content_type,
        warning,
        transformed,
        body: serde_json::from_str(&text).unwrap_or(Value::Null),
        text,
    }
}

async fn provider_calls(w: &World) -> Vec<Value> {
    w.upstream
        .received_requests()
        .await
        .unwrap_or_default()
        .iter()
        .filter_map(|r| serde_json::from_slice::<Value>(&r.body).ok())
        .collect()
}

fn asked(w: &World) -> Vec<AskedCall> {
    w.asked.lock().unwrap().clone()
}

async fn poll(w: &World, id: &str) -> Value {
    let req = common::build_get_request(
        &format!("/v1/approvals/{id}/poll"),
        Some(&w.key),
        Some(&w.tenant),
    );
    let resp = w.app.clone().oneshot(req).await.expect("router call");
    assert_eq!(resp.status(), StatusCode::OK, "the agent polls its hold");
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).expect("a JSON poll answer")
}

/// The administrator's decision, as the control plane delivers it.
async fn decide(w: &World, id: &str, decision: &str) {
    let req = common::build_post_request(
        "/v1/internal/approvals/decide",
        json!({
            "tenant_id": w.tenant,
            "approval_request_id": id,
            "decision": decision,
            "note": "checked the prompt",
            "approver": {"id": "17", "username": "olivia.admin"},
        }),
        Some(&w.platform_key),
        None,
    );
    let resp = w.app.clone().oneshot(req).await.expect("router call");
    assert_eq!(resp.status(), StatusCode::OK, "the decision is delivered");
}

async fn stored(w: &World, id: &str) -> (String, Option<String>, Value) {
    let (status, token, args): (String, Option<String>, Option<Value>) = sqlx::query_as(
        "SELECT status, approval_token, call_arguments::jsonb FROM tool_approval_requests \
          WHERE id = $1",
    )
    .bind(id)
    .fetch_one(&w.pool)
    .await
    .expect("the approval row");
    (status, token, args.unwrap_or(Value::Null))
}

/// The hold: `202`, the approval id and the Community poll URL; nothing
/// reached the provider.
fn held(a: &Answer) -> String {
    assert_eq!(
        a.status,
        StatusCode::ACCEPTED,
        "the call is held: {}",
        a.text
    );
    assert!(
        a.content_type.starts_with("application/json"),
        "the hold is the JSON approvals response: {}",
        a.content_type
    );
    assert_eq!(a.body["approval_required"], json!(true), "{}", a.text);
    let id = a.body["approval_request_id"]
        .as_str()
        .expect("approval_request_id")
        .to_owned();
    assert_eq!(
        a.body["poll_url"],
        json!(format!("/v1/approvals/{id}/poll")),
        "{}",
        a.text
    );
    id
}

/// Hold, approve, and the token the agent's poll hands it.
async fn approved_token(w: &World, root: &str, body: Value) -> (String, String) {
    let id = held(&send(w, root, body, None).await);
    assert_eq!(poll(w, &id).await["status"], "pending");
    decide(w, &id, "approve").await;
    let polled = poll(w, &id).await;
    assert_eq!(polled["status"], "approved", "{polled}");
    let token = polled["approval_token"]
        .as_str()
        .expect("the approved poll hands the token")
        .to_owned();
    (id, token)
}

// --- One gate decision: the attachments and the run policies ---------------

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_attachment_refusal_answers_before_any_run_policy_is_judged(pool: PgPool) {
    let w = world(&pool, Script::Refuse, answered(text_answer())).await;
    insert_policy(
        &pool,
        &w.tenant,
        &requires_verification("verify-before-model", LLM_ACTION, "deny", "enforce"),
    )
    .await;
    let root = root();
    let a = send(&w, &root, chat("hello"), None).await;
    assert_eq!(a.status, StatusCode::FORBIDDEN, "{}", a.text);
    assert_eq!(a.body["error"]["code"], "TEST_POLICY_DENIED", "{}", a.text);
    assert!(
        provider_calls(&w).await.is_empty(),
        "the provider was called"
    );
    assert_eq!(asked(&w).len(), 1, "the attachments are asked once");
    // The attachments' refusal is the answer, and the run step records it
    // as the run's refused step (every policy-attachment refusal is one).
    let run = row_root(&pool, &w.tenant).await;
    let hot = events(&w.tenant, &run, &[LLM_ACTION]).await;
    assert_eq!(hot.len(), 1, "{hot:?}");
    assert_eq!(hot[0].decision, Decision::Refused);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_transform_is_forwarded_and_the_run_policies_judge_the_same_call(pool: PgPool) {
    let w = world(
        &pool,
        Script::Transform(json!([{"role": "user", "content": "hello [X]"}])),
        answered(text_answer()),
    )
    .await;
    insert_policy(
        &pool,
        &w.tenant,
        &requires_verification("verify-warn", LLM_ACTION, "warn", "enforce"),
    )
    .await;
    let root = root();
    let a = send(&w, &root, chat("hello 4242"), None).await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.text);
    assert_eq!(a.warning.as_deref(), Some("verify-warn"));
    assert_eq!(
        a.transformed.as_deref(),
        Some("test:att:redact"),
        "the policy that transformed the forwarded call is named"
    );
    let asked = asked(&w);
    assert_eq!(asked.len(), 1, "one gate decision: {asked:?}");
    assert_eq!(asked[0].0, LLM_ACTION);
    assert_eq!(asked[0].1.as_ref().unwrap()[0]["content"], "hello 4242");
    let sent = provider_calls(&w).await;
    assert_eq!(sent.len(), 1);
    assert_eq!(
        sent[0]["messages"][0]["content"], "hello [X]",
        "{}",
        sent[0]
    );
    assert!(!sent[0].to_string().contains("4242"));
    let run = row_root(&pool, &w.tenant).await;
    let hot = events(&w.tenant, &run, &[LLM_ACTION]).await;
    assert_eq!(hot.len(), 1, "{hot:?}");
    assert_eq!(hot[0].decision, Decision::Allowed);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_run_policy_refuses_a_call_the_attachments_transformed(pool: PgPool) {
    let w = world(
        &pool,
        Script::Transform(json!([{"role": "user", "content": "hello [X]"}])),
        answered(text_answer()),
    )
    .await;
    insert_policy(
        &pool,
        &w.tenant,
        &requires_verification("verify-before-model", LLM_ACTION, "deny", "enforce"),
    )
    .await;
    let root = root();
    let a = send(&w, &root, chat("hello 4242"), None).await;
    assert_eq!(a.status, StatusCode::FORBIDDEN, "{}", a.text);
    assert_eq!(a.body["error"]["code"], "RUN_POLICY_DENIED", "{}", a.text);
    assert_eq!(
        a.transformed, None,
        "a call refused at the gate forwarded nothing, transformed or not"
    );
    assert_eq!(asked(&w).len(), 1, "the attachments were asked first, once");
    assert!(
        provider_calls(&w).await.is_empty(),
        "the provider was called"
    );
    let run = row_root(&pool, &w.tenant).await;
    let hot = events(&w.tenant, &run, &[LLM_ACTION]).await;
    assert_eq!(hot.len(), 1, "{hot:?}");
    assert_eq!(hot[0].decision, Decision::Refused);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_attachment_and_a_run_policy_that_ask_for_a_person_are_one_hold(pool: PgPool) {
    let w = world(&pool, Script::Hold, answered(text_answer())).await;
    insert_policy(
        &pool,
        &w.tenant,
        &requires_verification(
            "verify-approval",
            LLM_ACTION,
            "approval_required",
            "enforce",
        ),
    )
    .await;
    let root = root();
    let (id, token) = approved_token(&w, &root, chat("summarise")).await;
    let holds: Vec<(String, Value)> = sqlx::query_as(
        "SELECT id, request_metadata::jsonb FROM tool_approval_requests WHERE tenant_id = $1",
    )
    .bind(&w.tenant)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(holds.len(), 1, "one decision, one hold: {holds:?}");
    let metadata = &holds[0].1;
    assert_eq!(
        metadata["attachment_policy_refs"],
        json!(["test:att:hold"]),
        "{metadata}"
    );
    assert!(
        metadata.to_string().contains("verify-approval"),
        "the hold names the run policy too: {metadata}"
    );
    let a = send(&w, &root, chat("summarise"), Some(&token)).await;
    assert_eq!(
        a.status,
        StatusCode::OK,
        "one token answers both: {}",
        a.text
    );
    assert_eq!(provider_calls(&w).await.len(), 1);
    assert_eq!(stored(&w, &id).await.0, "consumed");
}

// --- A model call held for a person -----------------------------------------

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_held_model_call_is_admitted_once_after_approval(pool: PgPool) {
    let w = world(&pool, Script::Hold, answered(text_answer())).await;
    let root = root();
    let (id, token) = approved_token(&w, &root, chat("summarise the contract")).await;
    assert!(
        provider_calls(&w).await.is_empty(),
        "a held call reached the provider"
    );
    // The person was shown the call's messages.
    let (_, _, shown) = stored(&w, &id).await;
    assert_eq!(shown[0]["content"], "summarise the contract", "{shown}");

    let a = send(&w, &root, chat("summarise the contract"), Some(&token)).await;
    assert_eq!(
        a.status,
        StatusCode::OK,
        "the approved call runs: {}",
        a.text
    );
    assert_eq!(provider_calls(&w).await.len(), 1);
    let (status, token_after, _) = stored(&w, &id).await;
    assert_eq!(status, "consumed");
    assert!(token_after.is_none(), "the token is spent");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_spent_token_is_refused(pool: PgPool) {
    let w = world(&pool, Script::Hold, answered(text_answer())).await;
    let root = root();
    let (_, token) = approved_token(&w, &root, chat("summarise")).await;
    assert_eq!(
        send(&w, &root, chat("summarise"), Some(&token))
            .await
            .status,
        StatusCode::OK
    );
    let replay = send(&w, &root, chat("summarise"), Some(&token)).await;
    assert_eq!(replay.status, StatusCode::FORBIDDEN, "{}", replay.text);
    assert_eq!(provider_calls(&w).await.len(), 1, "a spent token ran again");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_token_is_refused_for_a_changed_request(pool: PgPool) {
    let w = world(&pool, Script::Hold, answered(text_answer())).await;
    let root = root();
    let (id, token) = approved_token(&w, &root, chat("summarise")).await;
    // Other messages, then the same messages with another parameter.
    let changed = send(&w, &root, chat("delete every record"), Some(&token)).await;
    assert_eq!(changed.status, StatusCode::FORBIDDEN, "{}", changed.text);
    let mut hotter = chat("summarise");
    hotter["temperature"] = json!(1.5);
    let changed = send(&w, &root, hotter, Some(&token)).await;
    assert_eq!(changed.status, StatusCode::FORBIDDEN, "{}", changed.text);
    assert!(provider_calls(&w).await.is_empty(), "a changed call ran");
    // Nothing is redeemed: the approved call still runs, once.
    assert_eq!(stored(&w, &id).await.0, "approved");
    let a = send(&w, &root, chat("summarise"), Some(&token)).await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.text);
    assert_eq!(provider_calls(&w).await.len(), 1);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_token_is_refused_in_another_run(pool: PgPool) {
    let w = world(&pool, Script::Hold, answered(text_answer())).await;
    let (id, token) = approved_token(&w, &root(), chat("summarise")).await;
    let other = send(&w, &root(), chat("summarise"), Some(&token)).await;
    assert_eq!(other.status, StatusCode::FORBIDDEN, "{}", other.text);
    assert!(provider_calls(&w).await.is_empty());
    assert_eq!(stored(&w, &id).await.0, "approved");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_rejected_model_call_is_never_forwarded(pool: PgPool) {
    let w = world(&pool, Script::Hold, answered(text_answer())).await;
    let root = root();
    let id = held(&send(&w, &root, chat("summarise"), None).await);
    decide(&w, &id, "reject").await;
    let polled = poll(&w, &id).await;
    assert_eq!(polled["status"], "rejected", "{polled}");
    assert!(polled.get("approval_token").is_none(), "{polled}");
    // A token nobody issued is refused; sent again with none, the call is
    // held anew. Neither reaches the provider.
    let made_up = send(&w, &root, chat("summarise"), Some("apt_made_up")).await;
    assert_eq!(made_up.status, StatusCode::FORBIDDEN, "{}", made_up.text);
    let again = held(&send(&w, &root, chat("summarise"), None).await);
    assert_ne!(again, id, "a new request for a person");
    assert!(provider_calls(&w).await.is_empty());
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_streamed_call_is_held_before_its_stream_starts(pool: PgPool) {
    let w = world(&pool, Script::Hold, streamed()).await;
    let root = root();
    let mut body = chat("stream me a summary");
    body["stream"] = json!(true);
    let (_, token) = approved_token(&w, &root, body.clone()).await;
    assert!(provider_calls(&w).await.is_empty());
    let a = send(&w, &root, body, Some(&token)).await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.text);
    assert!(
        a.content_type.starts_with("text/event-stream"),
        "the approved retry streams: {}",
        a.content_type
    );
    assert!(a.text.contains("hello"), "{}", a.text);
    assert_eq!(provider_calls(&w).await.len(), 1);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_run_policy_hold_on_a_model_call_is_bound_to_its_request(pool: PgPool) {
    let w = world(&pool, Script::Allow, answered(text_answer())).await;
    insert_policy(
        &pool,
        &w.tenant,
        &requires_verification(
            "verify-approval",
            LLM_ACTION,
            "approval_required",
            "enforce",
        ),
    )
    .await;
    let root = root();
    let (id, token) = approved_token(&w, &root, chat("summarise")).await;
    let changed = send(&w, &root, chat("delete every record"), Some(&token)).await;
    assert_eq!(changed.status, StatusCode::FORBIDDEN, "{}", changed.text);
    assert!(provider_calls(&w).await.is_empty(), "a changed call ran");
    assert_eq!(stored(&w, &id).await.0, "approved");
    let a = send(&w, &root, chat("summarise"), Some(&token)).await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.text);
    assert_eq!(provider_calls(&w).await.len(), 1);
}

// --- An agent's `llm_call` grant that asks for a person ---------------------

/// The world with its key an agent's, whose `llm_call` grant asks for a
/// person; the attachments allow.
async fn grant_world(pool: &PgPool) -> World {
    let w = world(pool, Script::Allow, answered(text_answer())).await;
    sqlx::query(
        "INSERT INTO agent_identities (id, tenant_id, name, source, enabled, status, default_deny) \
         VALUES ('agent-mch', $1, 'agent-mch', 'manual', true, 'active', true)",
    )
    .bind(&w.tenant)
    .execute(pool)
    .await
    .expect("agent identity");
    // The platform key stays the control plane's.
    sqlx::query(
        "UPDATE api_keys SET agent_id = 'agent-mch' \
          WHERE tenant_id = $1 AND name <> 'system-health-check'",
    )
    .bind(&w.tenant)
    .execute(pool)
    .await
    .expect("the key is the agent's");
    sqlx::query(
        "INSERT INTO agent_grants (id, tenant_id, agent_id, action_type, target, effect, enabled) \
         VALUES ($1, $2, 'agent-mch', 'llm_call', '*', 'approval_required', true)",
    )
    .bind(format!("g-mch-{}", w.tenant))
    .bind(&w.tenant)
    .execute(pool)
    .await
    .expect("the llm_call grant");
    w
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_llm_call_grant_that_asks_for_a_person_holds_through_the_approvals(pool: PgPool) {
    let w = grant_world(&pool).await;
    let root = root();
    let (id, token) = approved_token(&w, &root, chat("summarise the contract")).await;
    assert!(
        provider_calls(&w).await.is_empty(),
        "a held call reached the provider"
    );
    let capability: String =
        sqlx::query_scalar("SELECT capability_type FROM tool_approval_requests WHERE id = $1")
            .bind(&id)
            .fetch_one(&pool)
            .await
            .expect("the approval row");
    assert_eq!(capability, "llm_call");

    let a = send(&w, &root, chat("summarise the contract"), Some(&token)).await;
    assert_eq!(
        a.status,
        StatusCode::OK,
        "the approved call runs: {}",
        a.text
    );
    assert_eq!(provider_calls(&w).await.len(), 1);
    assert_eq!(stored(&w, &id).await.0, "consumed");
    let replay = send(&w, &root, chat("summarise the contract"), Some(&token)).await;
    assert_eq!(replay.status, StatusCode::FORBIDDEN, "{}", replay.text);
    assert_eq!(provider_calls(&w).await.len(), 1, "a spent token ran again");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_llm_call_grant_token_is_bound_to_its_run_and_its_request(pool: PgPool) {
    let w = grant_world(&pool).await;
    let root = root();
    let (id, token) = approved_token(&w, &root, chat("summarise")).await;
    let changed = send(&w, &root, chat("delete every record"), Some(&token)).await;
    assert_eq!(changed.status, StatusCode::FORBIDDEN, "{}", changed.text);
    let elsewhere = send(
        &w,
        &super::llm_run_policies::root(),
        chat("summarise"),
        Some(&token),
    )
    .await;
    assert_eq!(
        elsewhere.status,
        StatusCode::FORBIDDEN,
        "{}",
        elsewhere.text
    );
    assert!(provider_calls(&w).await.is_empty(), "a changed call ran");
    assert_eq!(stored(&w, &id).await.0, "approved", "nothing was redeemed");
    let a = send(&w, &root, chat("summarise"), Some(&token)).await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.text);
    assert_eq!(provider_calls(&w).await.len(), 1);
}

// `mount` is the run-policy suite's; a world mounts its own answer.
#[allow(dead_code)]
async fn _uses(m: &MockServer) {
    mount(m, text_answer()).await;
}
