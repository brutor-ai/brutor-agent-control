// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Streamed model responses held whole until the policy attachments judged
//! them, through the real routes, with a scripted implementation installed
//! in the state and a scripted streaming upstream for every provider shape
//! (OpenAI chat, the Responses API, Anthropic Messages, Gemini):
//!
//! - allowed, the client receives exactly what an unheld stream sends;
//! - refused, no content byte is ever released: the stream carries the
//!   refusal as its error event in the client's family, and ends without its
//!   terminal event; the row is refused with the code;
//! - transformed, the frames are rebuilt from the transformed response;
//! - past the hold's byte bound, the code the extension named, nothing
//!   released;
//! - a seam that holds nothing leaves the stream as it is, byte for byte.
//!
//! The hold's clock (keep-alive comments, the time bound, the process
//! budget, a client that leaves) is pinned by the driver's own tests.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::http::StatusCode;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use wiremock::matchers::{method, path as wm_path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use brutor_gateway_core::services::policy_attachments::{
    AttachmentQuestion, AttachmentRefusal, AttachmentUnavailable, AttachmentVerdict, HoldBudget,
    PolicyAttachments, ResponseHold, ResponseQuestion, ResponseScope, ResponseVerdict,
};
use brutor_gateway_core::services::{AppState, SharedState};

use crate::common;

const T: &str = "t-pahold";
const RG: &str = "rg-pahold";

#[derive(Clone)]
enum Verdict {
    Allow,
    Refuse,
    Transform(Value),
}

/// The scripted attachments: every request allowed, every response judged
/// by `verdict`, streams held within `hold` (or not held).
struct Scripted {
    verdict: Verdict,
    hold: Option<(u64, Arc<HoldBudget>)>,
    judged: Arc<Mutex<Vec<Value>>>,
}

#[async_trait::async_trait]
impl PolicyAttachments for Scripted {
    async fn judge(
        &self,
        _state: &AppState,
        _q: &AttachmentQuestion<'_>,
    ) -> Result<AttachmentVerdict, AttachmentUnavailable> {
        Ok(AttachmentVerdict::Proceed {
            transformed_arguments: None,
            warnings: Vec::new(),
            judged: Vec::new(),
        })
    }

    async fn judge_response(
        &self,
        _state: &AppState,
        q: &ResponseQuestion<'_>,
    ) -> Result<ResponseVerdict, AttachmentUnavailable> {
        self.judged.lock().unwrap().push(q.value.clone());
        Ok(match &self.verdict {
            Verdict::Allow => ResponseVerdict::Proceed {
                transformed: None,
                warnings: Vec::new(),
                judged: Vec::new(),
            },
            Verdict::Refuse => ResponseVerdict::Refused(AttachmentRefusal {
                code: "TEST_RESPONSE_DENIED",
                sentence: "the test policy refuses this response".to_owned(),
                docs_path: "/governance/action-gate/",
                policy_ref: "test:att:deny".to_owned(),
                judged: Vec::new(),
            }),
            Verdict::Transform(v) => ResponseVerdict::Proceed {
                transformed: Some(v.clone()),
                warnings: Vec::new(),
                judged: Vec::new(),
            },
        })
    }

    fn response_hold(&self, _q: &ResponseScope<'_>) -> Option<ResponseHold> {
        self.hold.as_ref().map(|(max_bytes, budget)| ResponseHold {
            max_bytes: *max_bytes,
            memory_bytes: *max_bytes,
            max_duration: Duration::from_secs(300),
            budget: budget.clone(),
            spill: None,
            tenants: std::sync::Arc::new(
                brutor_gateway_core::services::stream_guard::hold_store::TenantHolds::new(
                    u64::MAX,
                    u32::MAX,
                ),
            ),
            exceeded_code: "TEST_HOLD_EXCEEDED",
            unavailable_code: "TEST_HOLD_UNAVAILABLE",
            tenant_code: "TEST_HOLD_TENANT_LIMIT",
            tenant_limits: Default::default(),
        })
    }
}

/// A provider shape: the model's provider and name, the upstream path, the
/// stream it sends, the route and the request the client sends.
struct Shape {
    provider: &'static str,
    model: &'static str,
    upstream_path: &'static str,
    stream: String,
    route: &'static str,
    request: Value,
    app: fn(SharedState) -> axum::Router,
    /// What ends the client's stream when it is released whole.
    terminal: &'static str,
}

fn frame(event: Option<&str>, data: Value) -> String {
    match event {
        Some(e) => format!("event: {e}\ndata: {data}\n\n"),
        None => format!("data: {data}\n\n"),
    }
}

fn openai_chat() -> Shape {
    let chunk = |delta: Value, finish: Value| {
        frame(
            None,
            json!({"id": "c1", "object": "chat.completion.chunk", "created": 1, "model": "test-gpt",
                   "choices": [{"index": 0, "delta": delta, "finish_reason": finish}]}),
        )
    };
    Shape {
        provider: "openai",
        model: "test-gpt",
        upstream_path: "/chat/completions",
        stream: [
            chunk(json!({"role": "assistant", "content": ""}), Value::Null),
            chunk(json!({"content": "card "}), Value::Null),
            chunk(json!({"content": "4242"}), Value::Null),
            chunk(json!({}), json!("stop")),
            "data: [DONE]\n\n".to_owned(),
        ]
        .concat(),
        route: "/v1/proxy/llm/chat/completions",
        request: json!({"model_id": "m-hold", "stream": true,
                        "messages": [{"role": "user", "content": "hi"}]}),
        app: common::build_llm_app,
        terminal: "[DONE]",
    }
}

fn responses() -> Shape {
    let ev = |name: &str, data: Value| frame(Some(name), data);
    Shape {
        provider: "openai",
        model: "test-gpt",
        upstream_path: "/responses",
        stream: [
            ev("response.created", json!({"type": "response.created", "sequence_number": 0,
                "response": {"id": "r", "status": "in_progress", "output": []}})),
            ev("response.output_item.added", json!({"type": "response.output_item.added",
                "sequence_number": 1, "output_index": 0,
                "item": {"type": "message", "id": "m", "role": "assistant", "content": []}})),
            ev("response.output_text.delta", json!({"type": "response.output_text.delta",
                "sequence_number": 2, "output_index": 0, "content_index": 0, "item_id": "m",
                "delta": "card "})),
            ev("response.output_text.delta", json!({"type": "response.output_text.delta",
                "sequence_number": 3, "output_index": 0, "content_index": 0, "item_id": "m",
                "delta": "4242"})),
            ev("response.output_text.done", json!({"type": "response.output_text.done",
                "sequence_number": 4, "output_index": 0, "content_index": 0, "item_id": "m",
                "text": "card 4242"})),
            ev("response.completed", json!({"type": "response.completed", "sequence_number": 5,
                "response": {"id": "r", "status": "completed",
                    "output": [{"type": "message", "id": "m", "role": "assistant",
                        "content": [{"type": "output_text", "text": "card 4242", "annotations": []}]}],
                    "usage": {"input_tokens": 1, "output_tokens": 2, "total_tokens": 3}}})),
        ]
        .concat(),
        route: "/v1/proxy/llm/responses",
        request: json!({"model_id": "m-hold", "stream": true, "input": "hi"}),
        app: common::build_llm_app,
        terminal: "response.completed",
    }
}

fn anthropic() -> Shape {
    let ev = |name: &str, data: Value| frame(Some(name), data);
    Shape {
        provider: "anthropic",
        model: "claude-sonnet-4-5",
        upstream_path: "/messages",
        stream: [
            ev(
                "message_start",
                json!({"type": "message_start", "message": {"id": "msg",
                "type": "message", "role": "assistant", "model": "claude-sonnet-4-5",
                "content": [], "usage": {"input_tokens": 1, "output_tokens": 1}}}),
            ),
            ev(
                "content_block_start",
                json!({"type": "content_block_start", "index": 0,
                "content_block": {"type": "text", "text": ""}}),
            ),
            ev(
                "content_block_delta",
                json!({"type": "content_block_delta", "index": 0,
                "delta": {"type": "text_delta", "text": "card "}}),
            ),
            ev(
                "content_block_delta",
                json!({"type": "content_block_delta", "index": 0,
                "delta": {"type": "text_delta", "text": "4242"}}),
            ),
            ev(
                "content_block_stop",
                json!({"type": "content_block_stop", "index": 0}),
            ),
            ev(
                "message_delta",
                json!({"type": "message_delta",
                "delta": {"stop_reason": "end_turn"}, "usage": {"output_tokens": 2}}),
            ),
            ev("message_stop", json!({"type": "message_stop"})),
        ]
        .concat(),
        route: "/v1/messages",
        request: json!({"model": "m-hold", "max_tokens": 64, "stream": true,
                        "messages": [{"role": "user", "content": "hi"}]}),
        app: common::build_anthropic_app,
        terminal: "message_stop",
    }
}

fn gemini() -> Shape {
    Shape {
        provider: "gemini",
        model: "test-gem",
        upstream_path: "/v1beta/models/test-gem:streamGenerateContent",
        stream: [
            frame(None, json!({"candidates": [{"index": 0, "content": {"role": "model",
                "parts": [{"text": "card "}]}}]})),
            frame(None, json!({"candidates": [{"index": 0, "content": {"role": "model",
                "parts": [{"text": "4242"}]}, "finishReason": "STOP"}],
                "usageMetadata": {"promptTokenCount": 1, "candidatesTokenCount": 2, "totalTokenCount": 3}})),
        ]
        .concat(),
        route: "/v1beta/models/m-hold:streamGenerateContent?alt=sse",
        request: json!({"contents": [{"role": "user", "parts": [{"text": "hi"}]}]}),
        app: common::build_gemini_app,
        terminal: "STOP",
    }
}

/// One tenant, one AI System, one model of `shape` behind a key.
async fn seed(pool: &PgPool, upstream: &MockServer, shape: &Shape) -> String {
    Mock::given(method("POST"))
        .and(wm_path(shape.upstream_path))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_string(shape.stream.clone()),
        )
        .mount(upstream)
        .await;
    common::seed_tenant(pool, T).await;
    common::seed_resource_group(pool, RG, T).await;
    sqlx::query(
        "UPDATE resource_groups SET group_type = 'AI_SYSTEM', system_kind = 'agent' WHERE id = $1",
    )
    .bind(RG)
    .execute(pool)
    .await
    .expect("an AI System");
    common::seed_end_user(pool, 9871, T).await;
    common::add_direct_membership(pool, 9871, RG, T).await;
    common::seed_llm_provider(pool, "prov-hold", T, shape.provider).await;
    common::seed_llm_model_with_api_url(
        pool,
        "m-hold",
        T,
        "prov-hold",
        shape.model,
        &upstream.uri(),
    )
    .await;
    common::set_model_api_key(pool, "m-hold", "dummy-key").await;
    common::bind_llm_model_to_rg(pool, "m-hold", RG).await;
    common::seed_api_key(pool, T, RG, Some(9871), "hold-key").await
}

fn state_with(pool: &PgPool, seam: Option<Scripted>) -> SharedState {
    let mut state = common::new_state(pool.clone());
    if let Some(seam) = seam {
        state.policy_attachments = Arc::new(seam);
    }
    common::compose(state, crate::composition::extensions()).state
}

async fn stream(state: &SharedState, key: &str, shape: &Shape) -> (StatusCode, String) {
    let req = common::build_post_request(shape.route, shape.request.clone(), Some(key), Some(T));
    let resp = (shape.app)(state.clone())
        .oneshot(req)
        .await
        .expect("router call");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

fn scripted(verdict: Verdict, hold: Option<u64>) -> (Scripted, Arc<Mutex<Vec<Value>>>) {
    let judged = Arc::new(Mutex::new(Vec::new()));
    (
        Scripted {
            verdict,
            hold: hold.map(|b| (b, Arc::new(HoldBudget::new(1 << 28)))),
            judged: judged.clone(),
        },
        judged,
    )
}

async fn refused_codes(pool: &PgPool) -> Vec<String> {
    for _ in 0..50 {
        let codes: Vec<String> = sqlx::query_scalar(
            "SELECT error_type FROM proxy_logs WHERE tenant_id = $1 AND error_type IS NOT NULL",
        )
        .bind(T)
        .fetch_all(pool)
        .await
        .expect("rows");
        if !codes.is_empty() {
            return codes;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    Vec::new()
}

async fn an_allowed_held_stream_is_what_an_unheld_stream_sends(
    pool: PgPool,
    name: &str,
    make: fn() -> Shape,
) {
    let upstream = MockServer::start().await;
    let shape = make();
    let key = seed(&pool, &upstream, &shape).await;
    let (status, unheld) = stream(&state_with(&pool, None), &key, &shape).await;
    assert_eq!(status, StatusCode::OK, "{name}: {unheld}");
    assert!(unheld.contains("4242"), "{name}: {unheld}");
    let (seam, judged) = scripted(Verdict::Allow, Some(1 << 20));
    let (status, held) = stream(&state_with(&pool, Some(seam)), &key, &shape).await;
    assert_eq!(status, StatusCode::OK, "{name}: {held}");
    assert_eq!(
        held, unheld,
        "{name}: the released stream is the unheld one"
    );
    let judged = judged.lock().unwrap().clone();
    assert_eq!(judged.len(), 1, "{name}: judged once, whole: {judged:?}");
    assert_eq!(judged[0]["content"], "card 4242", "{name}: {judged:?}");
    assert_eq!(judged[0]["finish_reason"], "stop", "{name}: {judged:?}");
    sqlx::query("DELETE FROM proxy_logs WHERE tenant_id = $1")
        .bind(T)
        .execute(&pool)
        .await
        .ok();
}

async fn a_refused_held_stream_releases_no_content_byte(
    pool: PgPool,
    name: &str,
    make: fn() -> Shape,
) {
    let upstream = MockServer::start().await;
    let shape = make();
    let key = seed(&pool, &upstream, &shape).await;
    let (seam, _) = scripted(Verdict::Refuse, Some(1 << 20));
    let (status, body) = stream(&state_with(&pool, Some(seam)), &key, &shape).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "{name}: the headers went first: {body}"
    );
    assert!(!body.contains("4242"), "{name}: content released: {body}");
    assert!(!body.contains("card"), "{name}: content released: {body}");
    assert!(body.contains("TEST_RESPONSE_DENIED"), "{name}: {body}");
    if shape.terminal != "STOP" {
        assert!(
            !body.contains(shape.terminal),
            "{name}: the stream ended normally: {body}"
        );
    }
    assert!(
        refused_codes(&pool)
            .await
            .contains(&"TEST_RESPONSE_DENIED".to_owned()),
        "{name}: the row is refused with the code"
    );
    sqlx::query("DELETE FROM proxy_logs WHERE tenant_id = $1")
        .bind(T)
        .execute(&pool)
        .await
        .ok();
}

async fn a_transformed_held_stream_is_rebuilt_from_the_transformed_response(
    pool: PgPool,
    name: &str,
    make: fn() -> Shape,
) {
    let upstream = MockServer::start().await;
    let shape = make();
    let key = seed(&pool, &upstream, &shape).await;
    let (seam, _) = scripted(
        Verdict::Transform(
            json!({"content": "card [REDACTED]", "tool_calls": [], "finish_reason": "stop"}),
        ),
        Some(1 << 20),
    );
    let (status, body) = stream(&state_with(&pool, Some(seam)), &key, &shape).await;
    assert_eq!(status, StatusCode::OK, "{name}: {body}");
    assert!(body.contains("[REDACTED]"), "{name}: {body}");
    assert!(!body.contains("4242"), "{name}: {body}");
    assert!(
        body.contains(shape.terminal),
        "{name}: the stream ends normally: {body}"
    );

    // A transform the stream cannot carry (its finish reason changed).
    let (seam, _) = scripted(
        Verdict::Transform(json!({"content": "x", "tool_calls": [], "finish_reason": "length"})),
        Some(1 << 20),
    );
    let (_, body) = stream(&state_with(&pool, Some(seam)), &key, &shape).await;
    assert!(
        body.contains("POLICY_TRANSFORM_UNSUPPORTED"),
        "{name}: {body}"
    );
    assert!(!body.contains("4242"), "{name}: {body}");
}

async fn past_the_byte_bound_nothing_is_released(pool: PgPool, name: &str, make: fn() -> Shape) {
    let upstream = MockServer::start().await;
    let shape = make();
    let key = seed(&pool, &upstream, &shape).await;
    let (seam, judged) = scripted(Verdict::Allow, Some(16));
    let (status, body) = stream(&state_with(&pool, Some(seam)), &key, &shape).await;
    assert_eq!(status, StatusCode::OK, "{name}: {body}");
    assert!(body.contains("TEST_HOLD_EXCEEDED"), "{name}: {body}");
    assert!(!body.contains("4242"), "{name}: {body}");
    assert!(
        judged.lock().unwrap().is_empty(),
        "{name}: judged past the bound"
    );
}

async fn a_seam_that_holds_nothing_leaves_the_stream_as_it_is(
    pool: PgPool,
    name: &str,
    make: fn() -> Shape,
) {
    let upstream = MockServer::start().await;
    let shape = make();
    let key = seed(&pool, &upstream, &shape).await;
    let (_, unheld) = stream(&state_with(&pool, None), &key, &shape).await;
    let (seam, judged) = scripted(Verdict::Refuse, None);
    let (status, body) = stream(&state_with(&pool, Some(seam)), &key, &shape).await;
    assert_eq!(status, StatusCode::OK, "{name}: {body}");
    assert_eq!(body, unheld, "{name}: byte for byte");
    assert!(
        judged.lock().unwrap().is_empty(),
        "{name}: an unheld stream is not judged"
    );
}

/// Every case, for every provider shape, each on a fresh database.
macro_rules! every_shape {
    ($($shape:ident),*) => {
        $(
            mod $shape {
                use super::*;

                #[sqlx::test(migrations = "./tests/migrations")]
                async fn an_allowed_held_stream_is_what_an_unheld_stream_sends(pool: PgPool) {
                    super::an_allowed_held_stream_is_what_an_unheld_stream_sends(pool, stringify!($shape), super::$shape).await;
                }

                #[sqlx::test(migrations = "./tests/migrations")]
                async fn a_refused_held_stream_releases_no_content_byte(pool: PgPool) {
                    super::a_refused_held_stream_releases_no_content_byte(pool, stringify!($shape), super::$shape).await;
                }

                #[sqlx::test(migrations = "./tests/migrations")]
                async fn a_transformed_held_stream_is_rebuilt_from_the_transformed_response(pool: PgPool) {
                    super::a_transformed_held_stream_is_rebuilt_from_the_transformed_response(pool, stringify!($shape), super::$shape).await;
                }

                #[sqlx::test(migrations = "./tests/migrations")]
                async fn past_the_byte_bound_nothing_is_released(pool: PgPool) {
                    super::past_the_byte_bound_nothing_is_released(pool, stringify!($shape), super::$shape).await;
                }

                #[sqlx::test(migrations = "./tests/migrations")]
                async fn a_seam_that_holds_nothing_leaves_the_stream_as_it_is(pool: PgPool) {
                    super::a_seam_that_holds_nothing_leaves_the_stream_as_it_is(pool, stringify!($shape), super::$shape).await;
                }
            }
        )*
    };
}

every_shape!(openai_chat, responses, anthropic, gemini);
