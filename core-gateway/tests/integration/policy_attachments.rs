// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The policy attachments seam on gateway traffic, with a scripted
//! implementation installed in the state (a Community gateway has none):
//! an MCP `tools/call` through the real route, on a fresh database.
//!
//! - a refusal answers `403` with the extension's code and the
//!   `Brutor-Policy-Attachment` header, and nothing after it runs: the
//!   upstream is never called, no data-scope access is recorded;
//! - a transform is what the upstream receives, and every later step judges
//!   it (an argument policy refuses a transformed value it would refuse in
//!   the original);
//! - every surface that forwards a transformed call names the policies
//!   that transformed it in `Brutor-Arguments-Transformed` (and only those:
//!   not one that let it through unchanged, not one that only evaluated);
//!   a call nothing transformed, or that is refused, names none; a transform
//!   no policy names is refused (`503`, fail closed);
//! - attachments that cannot be judged refuse the call (`503`);
//! - the Community default is never asked;
//! - the response side: a tool result, a model response and an agent's
//!   reply are judged before the output guardrails; a transform is what the
//!   caller receives, a refusal is the surface's refusal with the code;
//! - every surface writes a transform back in its own format (a model
//!   call's messages, an agent message, its text parts), and one it cannot
//!   carry is refused `POLICY_TRANSFORM_UNSUPPORTED` (the Community default
//!   code; an extension names its own).

use std::sync::{Arc, Mutex};

use axum::http::StatusCode;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use wiremock::matchers::method;
use wiremock::{Mock, MockServer, ResponseTemplate};

use brutor_gateway_core::services::policy_attachments::{
    AttachmentQuestion, AttachmentRef, AttachmentRefusal, AttachmentUnavailable, AttachmentVerdict,
    PolicyAttachments, ResponseQuestion, ResponseVerdict, TRANSFORM_DECISION, TRANSFORMED_HEADER,
};
use brutor_gateway_core::services::{AppState, SharedState};

use crate::common;
use crate::run_controls_parity::{Caller, Surface, T, app, request, topology};

/// What the scripted attachments answer, and what they were asked.
#[derive(Clone)]
pub(crate) enum Script {
    Allow,
    Refuse,
    /// Transformed by `test:att:redact` (judged with a policy that let the
    /// call through unchanged and an evaluate-only one that would have
    /// transformed it: neither is named).
    Transform(Value),
    /// Transformed, judged by exactly these policies.
    TransformBy(Value, Vec<AttachmentRef>),
    /// Asks for a person (the request side only).
    Hold,
    Unavailable,
    /// A refusal whose code is not one a refusal may carry (a defect of the
    /// implementation: refused as policies that cannot be judged).
    Malformed,
    Silent,
    /// A script per point (`AttachmentPoint` / `ResponsePoint` by name);
    /// a point not listed is allowed.
    ByPoint(Vec<(&'static str, Script)>),
    /// The n-th script for the n-th question asked at the point (the last
    /// for every later one): a call whose preview is let through and whose
    /// execution is refused (the request side only).
    Nth(Vec<Script>),
}

impl Script {
    /// What this script answers at `point`.
    fn at(&self, point: &str) -> Script {
        match self {
            Script::ByPoint(scripts) => scripts
                .iter()
                .find(|(p, _)| *p == point)
                .map_or(Script::Allow, |(_, s)| s.clone()),
            other => other.clone(),
        }
    }
}

/// What the attachments were asked: the action, the arguments, whether
/// the surface can write a transform back, the messages, the point.
/// One ask the attachments service recorded.
pub(crate) type AskedCall = (String, Option<Value>, bool, Option<Value>, String);
pub(crate) type Asked = Arc<Mutex<Vec<AskedCall>>>;

/// What the response side was asked: the point and the value.
pub(crate) type Responses = Arc<Mutex<Vec<(String, Value, bool)>>>;

pub(crate) struct Scripted {
    pub(crate) script: Script,
    pub(crate) response: Script,
    pub(crate) asked: Asked,
    pub(crate) responses: Responses,
}

/// A policy that judged a call.
pub(crate) fn judged_by(policy_ref: &str, decision: &'static str, would_be: bool) -> AttachmentRef {
    AttachmentRef {
        id: format!("att-{policy_ref}"),
        version: 1,
        policy: "test-policy".to_owned(),
        decision,
        would_be,
        applied: !would_be,
        policy_ref: policy_ref.to_owned(),
    }
}

/// What [`Script::Transform`] is judged by.
fn transform_judged() -> Vec<AttachmentRef> {
    vec![
        judged_by("test:att:allow", "allow", false),
        judged_by("test:att:redact", TRANSFORM_DECISION, false),
        judged_by("test:att:shadow", TRANSFORM_DECISION, true),
    ]
}

/// The policies a response names as having transformed its call.
pub(crate) fn transformed_by(headers: &axum::http::HeaderMap) -> Option<String> {
    headers
        .get(TRANSFORMED_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
}

fn refusal(code: &'static str) -> AttachmentRefusal {
    AttachmentRefusal {
        code,
        sentence: "the test policy refuses this call".to_owned(),
        docs_path: "/governance/action-gate/",
        policy_ref: "test:att:deny".to_owned(),
        judged: Vec::new(),
    }
}

#[async_trait::async_trait]
impl PolicyAttachments for Scripted {
    fn asks(&self) -> bool {
        !matches!(self.script, Script::Silent)
    }

    async fn judge(
        &self,
        _state: &AppState,
        q: &AttachmentQuestion<'_>,
    ) -> Result<AttachmentVerdict, AttachmentUnavailable> {
        let point = format!("{:?}", q.point);
        let nth = {
            let mut asked = self.asked.lock().unwrap();
            asked.push((
                q.action.to_owned(),
                // A model call is asked about its messages.
                q.arguments.or(q.messages).cloned(),
                q.can_transform,
                q.messages.cloned(),
                point.clone(),
            ));
            asked.iter().filter(|a| a.4 == point).count()
        };
        let script = match self.script.at(&point) {
            Script::Nth(scripts) => scripts
                .get(nth - 1)
                .or(scripts.last())
                .cloned()
                .unwrap_or(Script::Allow),
            other => other,
        };
        match &script {
            Script::Allow => Ok(AttachmentVerdict::Proceed {
                transformed_arguments: None,
                warnings: Vec::new(),
                judged: Vec::new(),
            }),
            Script::Refuse => Ok(AttachmentVerdict::Refused(refusal("TEST_POLICY_DENIED"))),
            Script::Malformed => Ok(AttachmentVerdict::Refused(refusal("test_policy_denied"))),
            Script::Transform(v) => Ok(AttachmentVerdict::Proceed {
                transformed_arguments: Some(v.clone()),
                warnings: Vec::new(),
                judged: transform_judged(),
            }),
            Script::TransformBy(v, judged) => Ok(AttachmentVerdict::Proceed {
                transformed_arguments: Some(v.clone()),
                warnings: Vec::new(),
                judged: judged.clone(),
            }),
            Script::Hold => Ok(AttachmentVerdict::Hold {
                policy_ref: "test:att:hold".to_owned(),
                reason: "a person checks this call".to_owned(),
                transformed_arguments: None,
                judged: Vec::new(),
            }),
            Script::Unavailable => Err(AttachmentUnavailable),
            Script::Silent | Script::ByPoint(_) | Script::Nth(_) => {
                panic!("a seam that asks nothing is never asked")
            }
        }
    }

    async fn judge_response(
        &self,
        _state: &AppState,
        q: &ResponseQuestion<'_>,
    ) -> Result<ResponseVerdict, AttachmentUnavailable> {
        let point = format!("{:?}", q.point);
        self.responses
            .lock()
            .unwrap()
            .push((point.clone(), q.value.clone(), q.can_transform));
        match &self.response.at(&point) {
            Script::Allow => Ok(ResponseVerdict::Proceed {
                transformed: None,
                warnings: Vec::new(),
                judged: Vec::new(),
            }),
            Script::Refuse => Ok(ResponseVerdict::Refused(refusal("TEST_RESPONSE_DENIED"))),
            Script::Malformed => Ok(ResponseVerdict::Refused(refusal("test_response_denied"))),
            Script::Transform(v) | Script::TransformBy(v, _) => Ok(ResponseVerdict::Proceed {
                transformed: Some(v.clone()),
                warnings: Vec::new(),
                judged: Vec::new(),
            }),
            Script::Hold => panic!("the response side has no hold for a person"),
            Script::Unavailable => Err(AttachmentUnavailable),
            Script::Nth(_) => panic!("the response side answers one script"),
            Script::Silent | Script::ByPoint(_) => {
                panic!("a seam that asks nothing is never asked")
            }
        }
    }
}

pub(crate) struct World {
    pub(crate) state: SharedState,
    pub(crate) key: String,
    pub(crate) upstream: MockServer,
    pub(crate) asked: Asked,
    pub(crate) responses: Responses,
}

async fn world(pool: &PgPool, script: Script, rg: &str) -> World {
    world_answering(
        pool,
        script,
        Script::Allow,
        rg,
        json!({"jsonrpc": "2.0", "id": 1, "result": {"content": []}}),
    )
    .await
}

/// A world whose upstream answers every call with `answer`, and whose
/// attachments answer `script` on the request and `response` on the
/// response.
pub(crate) async fn world_answering(
    pool: &PgPool,
    script: Script,
    response: Script,
    rg: &str,
    answer: Value,
) -> World {
    world_serving(pool, script, response, rg, answer, None).await
}

/// A world on the shared store (`TEST_REDIS_URL`) whose AI System keeps a
/// run history (a run policy is declared for it, of an action no case
/// takes): a step the gate refuses is recorded in its run's history.
pub(crate) async fn world_keeping_history(pool: &PgPool, script: Script, rg: &str) -> World {
    world_keeping_history_answering(pool, script, Script::Allow, rg).await
}

/// [`world_keeping_history`], its attachments answering `response` on the
/// response.
pub(crate) async fn world_keeping_history_answering(
    pool: &PgPool,
    script: Script,
    response: Script,
    rg: &str,
) -> World {
    let mut state = common::new_state_with_redis(pool.clone()).await;
    state.config.a2a_demo_handlers_enabled = true;
    common::session_keys::install(state.credential_verifiers.session_keys());
    let w = world_on(
        pool,
        state,
        script,
        response,
        rg,
        json!({"jsonrpc": "2.0", "id": 1, "result": {"content": []}}),
        None,
    )
    .await;
    let rule = json!({
        "id": "rp-pa-history", "kind": "requires",
        "applies_to": {"action": "mcp:bank/transfer"},
        "event": {"action": "mcp:kyc/verify", "phase": "response"},
        "effect": "deny", "mode": "enforce",
        "message": "Verify the customer first."
    });
    let stored = brutor_gateway_core::services::run_policy::StoredPolicy::from_rule(&rule, 1, true);
    sqlx::query(
        "INSERT INTO run_policies (tenant_id, group_id, id, kind, definition, effect, mode, version, enabled) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, 1, true)",
    )
    .bind(T)
    .bind(rg)
    .bind(&stored.id)
    .bind(&stored.kind)
    .bind(&stored.definition)
    .bind(&stored.effect)
    .bind(&stored.mode)
    .execute(pool)
    .await
    .expect("the run policy that keeps the history");
    brutor_gateway_core::services::run_policy::sets().invalidate_all();
    w
}

/// [`world_answering`], its model of `mode` when one is given (a media
/// model: image generation, speech, transcription, video).
pub(crate) async fn world_serving(
    pool: &PgPool,
    script: Script,
    response: Script,
    rg: &str,
    answer: Value,
    mode: Option<&str>,
) -> World {
    world_on(
        pool,
        common::new_state(pool.clone()),
        script,
        response,
        rg,
        answer,
        mode,
    )
    .await
}

/// [`world_serving`] on `state`, not yet composed.
async fn world_on(
    pool: &PgPool,
    mut state: AppState,
    script: Script,
    response: Script,
    rg: &str,
    answer: Value,
    mode: Option<&str>,
) -> World {
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(answer))
        .mount(&upstream)
        .await;
    let key = topology(pool, &upstream.uri(), Caller::ApiKey, rg).await;
    if let Some(mode) = mode {
        common::set_model_mode(pool, "m-rcpar", mode).await;
        common::set_model_api_key(pool, "m-rcpar", "sk-test").await;
    }
    sqlx::query(
        "UPDATE resource_groups SET group_type = 'AI_SYSTEM', system_kind = 'agent' WHERE id = $1",
    )
    .bind(rg)
    .execute(pool)
    .await
    .expect("an AI System");
    let asked = Arc::new(Mutex::new(Vec::new()));
    let responses = Arc::new(Mutex::new(Vec::new()));
    state.policy_attachments = Arc::new(Scripted {
        script,
        response,
        asked: asked.clone(),
        responses: responses.clone(),
    });
    let state = common::compose(state, crate::composition::extensions()).state;
    World {
        state,
        key,
        upstream,
        asked,
        responses,
    }
}

/// A call to `surface` with `body` in place of the surface's default.
pub(crate) async fn send(
    w: &World,
    surface: Surface,
    body: Option<Value>,
) -> (StatusCode, axum::http::HeaderMap, Value) {
    let mut req = request(surface, &w.key);
    if let Some(b) = body {
        *req.body_mut() = axum::body::Body::from(b.to_string());
    }
    let resp = app(&w.state, surface)
        .oneshot(req)
        .await
        .expect("router call");
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    let body = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));
    (status, headers, body)
}

/// The bodies the upstream received.
pub(crate) async fn received(w: &World) -> Vec<Value> {
    w.upstream
        .received_requests()
        .await
        .unwrap_or_default()
        .iter()
        .filter_map(|r| serde_json::from_slice::<Value>(&r.body).ok())
        .collect()
}

/// The `error_type` of the tenant's refused rows.
async fn refused_rows(pool: &PgPool) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT error_type FROM proxy_logs WHERE tenant_id = $1 AND error_type IS NOT NULL ORDER BY created_at",
    )
    .bind(T)
    .fetch_all(pool)
    .await
    .expect("rows")
}

/// Whether a refused row with `code` is written (the writer is in the
/// background: polled for a few seconds).
pub(crate) async fn refused_row_written(pool: &PgPool, code: &str) -> bool {
    for _ in 0..50 {
        if refused_rows(pool).await.iter().any(|c| c == code) {
            return true;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    false
}

fn chat_answer(content: &str) -> Value {
    json!({"id": "c", "object": "chat.completion", "model": "test-gpt",
           "choices": [{"index": 0, "finish_reason": "stop",
                        "message": {"role": "assistant", "content": content}}],
           "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}})
}

async fn call(w: &World, arguments: Value) -> (StatusCode, axum::http::HeaderMap, Value) {
    let mut req = request(Surface::Mcp, &w.key);
    *req.body_mut() = axum::body::Body::from(
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
               "params": {"name": "do_thing", "arguments": arguments}})
        .to_string(),
    );
    let resp = app(&w.state, Surface::Mcp)
        .oneshot(req)
        .await
        .expect("router call");
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    let body = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));
    (status, headers, body)
}

/// What the upstream received as the call's arguments.
async fn forwarded(w: &World) -> Vec<Value> {
    w.upstream
        .received_requests()
        .await
        .unwrap_or_default()
        .iter()
        .filter_map(|r| serde_json::from_slice::<Value>(&r.body).ok())
        .map(|b| b["params"]["arguments"].clone())
        .collect()
}

async fn accesses(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM ai_system_record_access WHERE tenant_id = $1")
        .bind(T)
        .fetch_one(pool)
        .await
        .expect("accesses")
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_refusal_stops_the_call_before_any_other_step(pool: PgPool) {
    let w = world(&pool, Script::Refuse, "rg-pa-refuse").await;
    let (status, headers, body) = call(&w, json!({"customer_id": "C-1"})).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(
        body.to_string()
            .contains("TEST_POLICY_DENIED: the test policy refuses this call"),
        "{body}"
    );
    assert_eq!(
        headers
            .get("brutor-policy-attachment")
            .and_then(|v| v.to_str().ok()),
        Some("test:att:deny")
    );
    assert_eq!(transformed_by(&headers), None, "nothing was forwarded");
    assert!(forwarded(&w).await.is_empty(), "the upstream was called");
    assert_eq!(accesses(&pool).await, 0);
    let asked = w.asked.lock().unwrap().clone();
    assert_eq!(asked.len(), 1, "asked once: {asked:?}");
    assert_eq!(asked[0].1, Some(json!({"customer_id": "C-1"})));
    assert!(asked[0].2, "an MCP tool call can be transformed");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_transform_is_what_the_upstream_receives(pool: PgPool) {
    let w = world(
        &pool,
        Script::Transform(json!({"customer_id": "C-REDACTED"})),
        "rg-pa-transform",
    )
    .await;
    let (status, headers, body) = call(&w, json!({"customer_id": "C-1", "note": "x"})).await;
    assert!(status.is_success(), "{status} {body}");
    assert_eq!(
        forwarded(&w).await,
        vec![json!({"customer_id": "C-REDACTED"})]
    );
    assert_eq!(
        transformed_by(&headers).as_deref(),
        Some("test:att:redact"),
        "the policy that transformed the call, and only it"
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_call_nothing_transformed_names_no_policy(pool: PgPool) {
    let w = world(&pool, Script::Allow, "rg-pa-allow").await;
    let (status, headers, body) = call(&w, json!({"customer_id": "C-1"})).await;
    assert!(status.is_success(), "{status} {body}");
    assert_eq!(transformed_by(&headers), None);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn every_policy_that_transformed_the_call_is_named_once_and_safely(pool: PgPool) {
    let w = world(
        &pool,
        Script::TransformBy(
            json!({"customer_id": "C-REDACTED"}),
            vec![
                judged_by("test:att:first", TRANSFORM_DECISION, false),
                judged_by("test:att:a, b\r\nx", TRANSFORM_DECISION, false),
                judged_by("test:att:first", TRANSFORM_DECISION, false),
            ],
        ),
        "rg-pa-transform-many",
    )
    .await;
    let (status, headers, body) = call(&w, json!({"customer_id": "C-1"})).await;
    assert!(status.is_success(), "{status} {body}");
    assert_eq!(
        transformed_by(&headers).as_deref(),
        Some("test:att:first, test:att:a%2C%20b%0D%0Ax")
    );
}

/// A transform the implementation names no policy for, or names one
/// without a reference: refused, never forwarded unnamed.
async fn unnamed(pool: PgPool, rg: &str, judged: Vec<AttachmentRef>) {
    let w = world(
        &pool,
        Script::TransformBy(json!({"customer_id": "C-REDACTED"}), judged),
        rg,
    )
    .await;
    let (status, headers, body) = call(&w, json!({"customer_id": "C-1"})).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{rg}: {body}");
    assert!(
        body.to_string().contains("POLICY_ATTACHMENTS_UNAVAILABLE"),
        "{rg}: {body}"
    );
    assert_eq!(transformed_by(&headers), None, "{rg}");
    assert!(
        forwarded(&w).await.is_empty(),
        "{rg}: the upstream was called"
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_transform_no_policy_names_is_refused(pool: PgPool) {
    unnamed(pool, "rg-pa-unnamed", Vec::new()).await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_transform_named_only_by_an_evaluation_is_refused(pool: PgPool) {
    unnamed(
        pool,
        "rg-pa-unnamed-eval",
        vec![judged_by("test:att:shadow", TRANSFORM_DECISION, true)],
    )
    .await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_transforming_policy_without_a_reference_is_refused(pool: PgPool) {
    unnamed(
        pool,
        "rg-pa-unnamed-ref",
        vec![judged_by("", TRANSFORM_DECISION, false)],
    )
    .await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn every_later_step_judges_the_transformed_arguments(pool: PgPool) {
    let rg = "rg-pa-judged";
    let w = world(&pool, Script::Transform(json!({"amount": 5000})), rg).await;
    sqlx::query(
        "INSERT INTO argument_policies \
         (id, tenant_id, name, surface, target, argument_key, analyzer, \
          analyzer_config, rules, enabled, severity, created_at, updated_at) \
         VALUES ('ap-pa', $1, 'ap-pa', 'mcp_input', 'ms-rcpar/do_thing', '*', 'json', NULL, $2::jsonb, true, 'warn', now(), now())",
    )
    .bind(T)
    .bind(
        json!([{"deny_if": "field_gt", "field": "amount", "value": 1000, "severity": "deny",
                "message": "over the limit"}])
        .to_string(),
    )
    .execute(&pool)
    .await
    .expect("policy");
    sqlx::query(
        "INSERT INTO resource_group_argument_policies (resource_group_id, argument_policy_id) VALUES ($1, 'ap-pa')",
    )
    .bind(rg)
    .execute(&pool)
    .await
    .expect("bind policy");
    // The caller sent an amount the policy allows; the attachment raised it.
    let (status, _, body) = call(&w, json!({"amount": 10})).await;
    assert_ne!(
        status,
        StatusCode::OK,
        "the transformed amount is refused: {body}"
    );
    assert!(body.to_string().contains("over the limit"), "{body}");
    assert!(forwarded(&w).await.is_empty(), "the upstream was called");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn attachments_that_cannot_be_judged_refuse_the_call(pool: PgPool) {
    let w = world(&pool, Script::Unavailable, "rg-pa-unavailable").await;
    let (status, _, body) = call(&w, json!({})).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert!(
        body.to_string().contains("POLICY_ATTACHMENTS_UNAVAILABLE"),
        "{body}"
    );
    assert!(forwarded(&w).await.is_empty());
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_seam_that_asks_nothing_is_never_asked(pool: PgPool) {
    let w = world(&pool, Script::Silent, "rg-pa-silent").await;
    let (status, _, body) = call(&w, json!({"a": 1})).await;
    assert!(status.is_success(), "{status} {body}");
    assert_eq!(forwarded(&w).await, vec![json!({"a": 1})]);
    assert!(w.asked.lock().unwrap().is_empty());
}

// ─────────────────────────── the response side ───────────────────────────

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_tool_result_transform_is_what_the_caller_receives(pool: PgPool) {
    let w = world_answering(
        &pool,
        Script::Allow,
        Script::Transform(json!({"content": [{"type": "text", "text": "card [X]"}]})),
        "rg-pa-mcp-result",
        json!({"jsonrpc": "2.0", "id": 1,
               "result": {"content": [{"type": "text", "text": "card 4242"}]}}),
    )
    .await;
    let (status, _, body) = call(&w, json!({})).await;
    assert!(status.is_success(), "{status} {body}");
    assert_eq!(body["result"]["content"][0]["text"], "card [X]", "{body}");
    let asked = w.responses.lock().unwrap().clone();
    assert_eq!(asked.len(), 1, "{asked:?}");
    assert_eq!(asked[0].0, "PostToolCall");
    assert_eq!(asked[0].1["content"][0]["text"], "card 4242");
    assert!(asked[0].2, "a tool result can be transformed");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_refused_tool_result_is_the_output_refusal_with_the_code(pool: PgPool) {
    let w = world_answering(
        &pool,
        Script::Allow,
        Script::Refuse,
        "rg-pa-mcp-refuse",
        json!({"jsonrpc": "2.0", "id": 1,
               "result": {"content": [{"type": "text", "text": "card 4242"}]}}),
    )
    .await;
    let (status, headers, body) = call(&w, json!({})).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(!body.to_string().contains("4242"), "{body}");
    assert_eq!(
        body["error"]["data"]["code"], "TEST_RESPONSE_DENIED",
        "{body}"
    );
    assert_eq!(body["error"]["data"]["direction"], "output");
    assert_eq!(
        headers
            .get("brutor-policy-attachment")
            .and_then(|v| v.to_str().ok()),
        Some("test:att:deny")
    );
    assert!(
        refused_row_written(&pool, "TEST_RESPONSE_DENIED").await,
        "the refused row carries the code: {:?}",
        refused_rows(&pool).await
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_model_call_is_judged_on_its_messages_and_forwards_the_transform(pool: PgPool) {
    let w = world_answering(
        &pool,
        Script::Transform(json!([{"role": "user", "content": "hello [X]"}])),
        Script::Allow,
        "rg-pa-llm-transform",
        chat_answer("fine"),
    )
    .await;
    let (status, headers, body) = send(
        &w,
        Surface::LlmChat,
        Some(
            json!({"model_id": "m-rcpar", "messages": [{"role": "user", "content": "hello 4242"}]}),
        ),
    )
    .await;
    assert!(status.is_success(), "{status} {body}");
    assert_eq!(transformed_by(&headers).as_deref(), Some("test:att:redact"));
    let asked = w.asked.lock().unwrap().clone();
    assert_eq!(asked.len(), 1, "{asked:?}");
    assert_eq!(asked[0].0, "llm:test-gpt");
    let sent = received(&w).await;
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert_eq!(
        sent[0]["messages"][0]["content"], "hello [X]",
        "{}",
        sent[0]
    );
    assert!(!sent[0].to_string().contains("4242"));
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_refused_model_call_never_reaches_the_provider(pool: PgPool) {
    let w = world_answering(
        &pool,
        Script::Refuse,
        Script::Allow,
        "rg-pa-llm-refuse",
        chat_answer("fine"),
    )
    .await;
    let (status, headers, body) = send(&w, Surface::LlmChat, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"]["code"], "TEST_POLICY_DENIED", "{body}");
    assert_eq!(
        headers
            .get("brutor-policy-attachment")
            .and_then(|v| v.to_str().ok()),
        Some("test:att:deny")
    );
    assert!(received(&w).await.is_empty(), "the provider was called");
}

async fn not_carried(pool: PgPool, rg: &str, transform: Value, surface: Surface) {
    let w = world_answering(
        &pool,
        Script::Transform(transform),
        Script::Allow,
        rg,
        chat_answer("fine"),
    )
    .await;
    let (status, headers, body) = send(&w, surface, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{rg}: {body}");
    assert_eq!(
        transformed_by(&headers),
        None,
        "{rg}: a transform the surface cannot carry was never forwarded"
    );
    assert!(
        body.to_string().contains("POLICY_TRANSFORM_UNSUPPORTED"),
        "{rg}: {body}"
    );
    assert!(
        received(&w).await.is_empty(),
        "{rg}: the provider was called"
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_model_call_transform_with_an_unknown_role_is_refused(pool: PgPool) {
    not_carried(
        pool,
        "rg-pa-llm-robot",
        json!([{"role": "robot", "content": "x"}]),
        Surface::LlmChat,
    )
    .await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_late_system_message_on_messages_is_refused(pool: PgPool) {
    not_carried(
        pool,
        "rg-pa-llm-msgsys",
        json!([{"role": "user", "content": "hi"}, {"role": "system", "content": "late"}]),
        Surface::LlmMessages,
    )
    .await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_embedding_has_no_messages_to_carry_a_transform(pool: PgPool) {
    not_carried(
        pool,
        "rg-pa-llm-embed",
        json!([{"role": "user", "content": "x"}]),
        Surface::Embeddings,
    )
    .await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_model_response_transform_is_what_the_caller_receives(pool: PgPool) {
    let w = world_answering(
        &pool,
        Script::Allow,
        Script::Transform(
            json!({"content": "card [X]", "tool_calls": [], "finish_reason": "stop"}),
        ),
        "rg-pa-llm-resp",
        chat_answer("card 4242"),
    )
    .await;
    let (status, _, body) = send(&w, Surface::LlmChat, None).await;
    assert!(status.is_success(), "{status} {body}");
    assert_eq!(
        body["choices"][0]["message"]["content"], "card [X]",
        "{body}"
    );
    let asked = w.responses.lock().unwrap().clone();
    assert_eq!(asked[0].0, "PostModelCall");
    assert_eq!(
        asked[0].1,
        json!({"content": "card 4242", "tool_calls": [], "finish_reason": "stop"})
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_refused_model_response_never_reaches_the_caller(pool: PgPool) {
    let w = world_answering(
        &pool,
        Script::Allow,
        Script::Refuse,
        "rg-pa-llm-resp-refuse",
        chat_answer("card 4242"),
    )
    .await;
    let (status, _, body) = send(&w, Surface::LlmChat, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(!body.to_string().contains("4242"), "{body}");
    assert_eq!(body["error"]["code"], "TEST_RESPONSE_DENIED", "{body}");
    assert!(refused_row_written(&pool, "TEST_RESPONSE_DENIED").await);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_model_response_transform_never_adds_a_model_action(pool: PgPool) {
    let w = world_answering(
        &pool,
        Script::Allow,
        Script::Transform(json!({"content": "x", "finish_reason": "stop",
                                 "tool_calls": [{"name": "pay", "args": {}}]})),
        "rg-pa-llm-resp-added",
        chat_answer("card 4242"),
    )
    .await;
    let (status, _, body) = send(&w, Surface::LlmChat, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(
        body.to_string().contains("POLICY_TRANSFORM_UNSUPPORTED"),
        "{body}"
    );
    assert!(!body.to_string().contains("4242"), "{body}");
}

fn agent_reply(text: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": 1,
        "result": {"kind": "message", "role": "agent", "parts": [{"kind": "text", "text": text}]}})
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_agent_hop_relays_the_transformed_message_and_reply(pool: PgPool) {
    let w = world_answering(
        &pool,
        Script::Transform(json!({"message": {"text": "hi [X]"}})),
        Script::Transform(agent_reply("secret [X]")),
        "rg-pa-a2a-out",
        agent_reply("secret 4242"),
    )
    .await;
    let (status, headers, body) = send(&w, Surface::A2aOutbound, None).await;
    assert!(status.is_success(), "{status} {body}");
    assert_eq!(transformed_by(&headers).as_deref(), Some("test:att:redact"));
    let sent = received(&w).await;
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert!(sent[0].to_string().contains("hi [X]"), "{}", sent[0]);
    assert!(body.to_string().contains("secret [X]"), "{body}");
    assert!(!body.to_string().contains("4242"), "{body}");
    let asked = w.asked.lock().unwrap().clone();
    assert!(asked[0].2, "an agent hop can be transformed");
    let replies = w.responses.lock().unwrap().clone();
    assert_eq!(replies[0].0, "PostToolCall");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_reply_event_whose_kind_changed_is_not_relayed(pool: PgPool) {
    let w = world_answering(
        &pool,
        Script::Allow,
        Script::Transform(json!({"result": {"kind": "task"}})),
        "rg-pa-a2a-out-kind",
        agent_reply("secret 4242"),
    )
    .await;
    let (status, _, body) = send(&w, Surface::A2aOutbound, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(
        body.to_string().contains("POLICY_TRANSFORM_UNSUPPORTED"),
        "{body}"
    );
    assert!(!body.to_string().contains("4242"), "{body}");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_hop_whose_transform_is_not_a_message_never_leaves(pool: PgPool) {
    let w = world_answering(
        &pool,
        Script::Transform(json!({"text": "x"})),
        Script::Allow,
        "rg-pa-a2a-out-bad",
        agent_reply("r"),
    )
    .await;
    let (status, headers, body) = send(&w, Surface::A2aOutbound, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(
        body.to_string().contains("POLICY_TRANSFORM_UNSUPPORTED"),
        "{body}"
    );
    assert_eq!(transformed_by(&headers), None);
    assert!(received(&w).await.is_empty(), "the remote agent was called");
}

/// The remote agent of `w` answers the hop with an SSE stream of `frames`
/// (each one event's `data`, an `event:` line before it).
async fn streams(w: &World, frames: &[String]) {
    let sse: String = frames
        .iter()
        .map(|f| format!("event: update\ndata: {f}\n\n"))
        .collect();
    w.upstream.reset().await;
    Mock::given(method("POST"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_string(sse),
        )
        .mount(&w.upstream)
        .await;
}

/// The data of each event of a relayed stream, as JSON.
fn stream_events(body: &Value) -> Vec<Value> {
    let text = body.as_str().expect("a stream, not a JSON document");
    text.lines()
        .filter_map(|l| l.strip_prefix("data: "))
        .map(|d| serde_json::from_str(d).expect("each event is JSON"))
        .collect()
}

fn working_frame() -> Value {
    json!({"jsonrpc": "2.0", "id": 1,
        "result": {"kind": "status-update", "taskId": "t1", "final": false,
                   "status": {"state": "working"}}})
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_streamed_reply_is_judged_event_by_event_and_relayed(pool: PgPool) {
    let w = world(&pool, Script::Allow, "rg-pa-a2a-sse").await;
    streams(
        &w,
        &[
            working_frame().to_string(),
            agent_reply("all clear").to_string(),
        ],
    )
    .await;
    let (status, _, body) = send(&w, Surface::A2aOutbound, None).await;
    assert!(status.is_success(), "{status} {body}");
    let events = stream_events(&body);
    assert_eq!(events.len(), 2, "{body}");
    assert_eq!(events[0], working_frame());
    assert!(body.to_string().contains("event: update"), "{body}");
    assert!(events[1].to_string().contains("all clear"), "{body}");
    let replies = w.responses.lock().unwrap().clone();
    assert_eq!(
        replies
            .iter()
            .map(|r| (r.0.as_str(), r.1.clone()))
            .collect::<Vec<_>>(),
        vec![
            ("PostToolCall", working_frame()),
            ("PostToolCall", agent_reply("all clear")),
        ],
        "each event is judged, in order"
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_streamed_reply_carries_the_transformed_event(pool: PgPool) {
    let w = world_answering(
        &pool,
        Script::Allow,
        Script::Transform(agent_reply("secret [X]")),
        "rg-pa-a2a-sse-tf",
        json!({}),
    )
    .await;
    streams(&w, &[agent_reply("secret pan4242q").to_string()]).await;
    let (status, _, body) = send(&w, Surface::A2aOutbound, None).await;
    assert!(status.is_success(), "{status} {body}");
    let events = stream_events(&body);
    assert_eq!(events.len(), 1, "{body}");
    assert_eq!(
        events[0]["result"],
        agent_reply("secret [X]")["result"],
        "{body}"
    );
    assert!(!body.to_string().contains("pan4242q"), "{body}");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_refused_stream_event_refuses_the_whole_reply(pool: PgPool) {
    let w = world_answering(
        &pool,
        Script::Allow,
        Script::Refuse,
        "rg-pa-a2a-sse-refuse",
        json!({}),
    )
    .await;
    streams(
        &w,
        &[
            working_frame().to_string(),
            agent_reply("secret pan4242q").to_string(),
        ],
    )
    .await;
    let (status, _, body) = send(&w, Surface::A2aOutbound, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(body.to_string().contains("TEST_RESPONSE_DENIED"), "{body}");
    assert!(!body.to_string().contains("pan4242q"), "{body}");
    assert!(refused_row_written(&pool, "TEST_RESPONSE_DENIED").await);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_stream_event_that_is_not_json_cannot_be_judged_and_is_refused(pool: PgPool) {
    let w = world(&pool, Script::Allow, "rg-pa-a2a-sse-opaque").await;
    streams(
        &w,
        &[
            agent_reply("fine").to_string(),
            "secret pan4242q".to_owned(),
        ],
    )
    .await;
    let (status, _, body) = send(&w, Surface::A2aOutbound, None).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert!(
        body.to_string().contains("POLICY_ATTACHMENTS_UNAVAILABLE"),
        "{body}"
    );
    assert!(!body.to_string().contains("pan4242q"), "{body}");
}

/// The capability of the topology's card that runs its skill: the legacy
/// inbound route runs a skill and refuses a capability no handler runs.
const RUN_SKILL: &str = "run-skill";

/// A world whose card's capability [`RUN_SKILL`] runs the topology's skill
/// on the process's skill runner (`common::ok_skill_runner`).
async fn inbound_world(pool: &PgPool, script: Script, response: Script, rg: &str) -> World {
    // Named in the environment before the world's state reads it.
    common::ok_skill_runner().await;
    let w = world_answering(pool, script, response, rg, json!({})).await;
    sqlx::query(
        "INSERT INTO agent_card_capabilities \
         (id, agent_card_id, capability_name, handler_type, handler_ref, enabled) \
         VALUES ('cap-pa-skill', $1, $2, 'skill', $3, true)",
    )
    .bind(crate::run_controls_parity::CARD)
    .bind(RUN_SKILL)
    // By name: a `handler_ref` not of a skill id's shape is the skill's name.
    .bind("rcpar-skill")
    .execute(pool)
    .await
    .expect("a capability bound to the skill");
    w
}

/// An inbound task to [`RUN_SKILL`] carrying `text`.
fn inbound_task(text: &str) -> Value {
    json!({"target_card_id": crate::run_controls_parity::CARD, "capability": RUN_SKILL,
           "message": {"role": "user", "parts": [{"kind": "text", "text": text}]}})
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_inbound_task_is_handled_with_the_transformed_text(pool: PgPool) {
    let w = inbound_world(
        &pool,
        Script::Transform(json!([{"role": "external", "content": "hello [X]"}])),
        Script::Allow,
        "rg-pa-a2a-in",
    )
    .await;
    let (status, headers, body) =
        send(&w, Surface::A2aInbound, Some(inbound_task("hello 4242"))).await;
    assert!(status.is_success(), "{status} {body}");
    assert_eq!(transformed_by(&headers).as_deref(), Some("test:att:redact"));
    assert!(!body.to_string().contains("4242"), "{body}");
    // The skill the task runs receives the transformed text, never the
    // original.
    let sent: Vec<String> = common::ok_skill_runner()
        .await
        .received_requests()
        .await
        .unwrap_or_default()
        .iter()
        .map(|r| String::from_utf8_lossy(&r.body).into_owned())
        .collect();
    assert!(
        sent.iter().any(|b| b.contains("hello [X]")),
        "the skill receives the transformed text: {sent:?}"
    );
    assert!(
        !sent.iter().any(|b| b.contains("hello 4242")),
        "the skill never receives the original: {sent:?}"
    );
    let asked = w.asked.lock().unwrap().clone();
    assert!(asked[0].2, "an inbound message can be transformed");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_inbound_reply_is_judged_and_can_be_refused(pool: PgPool) {
    // The skill's output is let through; the reply the route relays is
    // refused.
    let w = inbound_world(
        &pool,
        Script::Allow,
        Script::ByPoint(vec![("Output", Script::Refuse)]),
        "rg-pa-a2a-in-refuse",
    )
    .await;
    let (status, headers, body) = send(&w, Surface::A2aInbound, Some(inbound_task("hi"))).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(
        headers
            .get("brutor-policy-attachment")
            .and_then(|v| v.to_str().ok()),
        Some("test:att:deny")
    );
    let points: Vec<String> = w
        .responses
        .lock()
        .unwrap()
        .iter()
        .map(|r| r.0.clone())
        .collect();
    assert_eq!(
        points,
        vec!["PostToolCall".to_owned(), "Output".to_owned()],
        "the skill's output, then the reply relayed to the caller"
    );
    assert!(refused_row_written(&pool, "TEST_RESPONSE_DENIED").await);
}

/// A call to `surface` the attachments transform into `transform`: it is
/// answered, and its response names the policy that transformed it.
async fn names_its_transform(
    pool: PgPool,
    surface: Surface,
    rg: &str,
    transform: Value,
    answer: Value,
) -> (World, Value) {
    let w = world_answering(
        &pool,
        Script::Transform(transform),
        Script::Allow,
        rg,
        answer,
    )
    .await;
    let (status, headers, body) = send(&w, surface, None).await;
    assert!(status.is_success(), "{surface:?}: {status} {body}");
    assert_eq!(
        transformed_by(&headers).as_deref(),
        Some("test:att:redact"),
        "{surface:?}: {body}"
    );
    assert_eq!(w.asked.lock().unwrap().len(), 1, "{surface:?}: asked once");
    (w, body)
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_system_server_tool_call_names_its_transform(pool: PgPool) {
    names_its_transform(
        pool,
        Surface::SearchServerWeb,
        "rg-pa-hdr-system",
        json!({"query": "lighthouses [X]"}),
        json!({"jsonrpc": "2.0", "id": 1, "result": {"content": []}}),
    )
    .await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_skill_execution_names_its_transform(pool: PgPool) {
    names_its_transform(
        pool,
        Surface::Skill,
        "rg-pa-hdr-skill",
        json!({"period": "Q3"}),
        json!({"jsonrpc": "2.0", "id": 1, "result": {"content": []}}),
    )
    .await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_a2a_v1_message_names_its_transform(pool: PgPool) {
    names_its_transform(
        pool,
        Surface::A2aV1,
        "rg-pa-hdr-a2a-v1",
        json!([{"role": "external", "content": "hi [X]"}]),
        json!({"jsonrpc": "2.0", "id": 1, "result": {"content": []}}),
    )
    .await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_responses_call_names_its_transform(pool: PgPool) {
    let (w, _) = names_its_transform(
        pool,
        Surface::LlmResponses,
        "rg-pa-hdr-responses",
        json!([{"role": "user", "content": "hi [X]"}]),
        chat_answer("fine"),
    )
    .await;
    assert!(received(&w).await[0].to_string().contains("hi [X]"));
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_messages_call_names_its_transform(pool: PgPool) {
    let (w, _) = names_its_transform(
        pool,
        Surface::LlmMessages,
        "rg-pa-hdr-messages",
        json!([{"role": "user", "content": "hi [X]"}]),
        chat_answer("fine"),
    )
    .await;
    assert!(received(&w).await[0].to_string().contains("hi [X]"));
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_media_call_names_its_transform(pool: PgPool) {
    // A media call is one user message (its prompt): a rewrite of the
    // prompt is what the provider receives, and the policy that made it is
    // named.
    let w = world_answering(
        &pool,
        Script::Transform(json!([{"role": "user", "content": "a lighthouse [X]"}])),
        Script::Allow,
        "rg-pa-hdr-images",
        json!({"created": 1, "data": [{"b64_json": "iVBORw0KGgo="}]}),
    )
    .await;
    common::set_model_mode(&pool, "m-rcpar", "image_generation").await;
    common::set_model_api_key(&pool, "m-rcpar", "sk-test").await;
    let (status, headers, body) = send(&w, Surface::Images, None).await;
    assert!(status.is_success(), "{status} {body}");
    assert_eq!(transformed_by(&headers).as_deref(), Some("test:att:redact"));
    let sent = received(&w).await;
    assert_eq!(sent.len(), 1, "the provider was called once");
    assert_eq!(sent[0]["prompt"], "a lighthouse [X]", "{}", sent[0]);
}
