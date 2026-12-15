// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! A step the action gate refuses for its policy attachments is a refused
//! step of its run: on a history-keeping AI System, every such refusal is
//! recorded in the run's history before the answer, as a refusal at any
//! later step is (and as an extension's own refusal is, `pre_tool_call`).
//! The gate gives the refusal once the run step has checked the step.
//!
//! Each case, with the scripted attachments of `policy_attachments.rs`,
//! through the real route, on a fresh database and the shared Redis:
//!
//! - the caller's answer is the one the refusal always gave (its status,
//!   its code, the `Brutor-Policy-Attachment` header), and nothing was
//!   forwarded;
//! - the run's history holds the refused step: its durable event is
//!   `refused`, and names the step's row, whose `error_type` is the
//!   refusal's code (the reason), whose message is its sentence, and whose
//!   `custom_metadata.attachment_policy_refs` names the policies that
//!   refused it (none for attachments that cannot be judged).
//!
//! The refusal kinds: a policy's refusal; attachments that cannot be
//! judged; a refusal with a malformed code; a transform the surface cannot
//! write back; a transform no policy is named for (on an MCP tool call),
//! and a policy's refusal on every other surface (a model call, an
//! outbound and an inbound agent hop, an A2A v1 message, a skill, a system
//! server's tool). A step its run refuses too is answered with the
//! attachments' refusal, as before. A gateway surface naming an
//! extension's hold or refusal (a defect, refused as attachments that
//! cannot be judged) is recorded the same way.
//!
//! An agent hop, an inbound task and an A2A v1 message whose transform the
//! surface finds it cannot write back once the gate let the step through
//! are refused steps too: the dispatched step's event is completed
//! `refused` (it never left), and the row names the policies whose
//! transform it could not carry. The skill an inbound task is bound to is
//! a step of the task's run with no row of its own: its event (`refused`
//! when its own gate refuses it) is written with the task's row, which
//! names the refusal. So is the skill an A2A v1 message is dispatched to:
//! its event rides on the message's row, or, on a streamed message (whose
//! opening row was written before the skill ran), on the row of the
//! skill's refusal, else it is written on its own.
//! So is the skill a `skills__run_script` call runs, with the tool call's row.
//!
//! A skill refusal the preview of the skill's gates foresees (asked when
//! the step's own gate holds for a person: an inbound task, a
//! `skills__run_script` call) refuses the step at its own gate: nothing is
//! held, and the refused step's row names the skill refusal's code and the
//! policies that would refuse it, as the skill's own refusal records them.

use axum::http::StatusCode;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use brutor_gateway_core::services::policy_attachments::{
    AttachmentRef, AttachmentRefusal, UNAVAILABLE_CODE,
};

use crate::common;
use crate::policy_attachments::{Script, World, judged_by, received, world_keeping_history};
use crate::run_controls_parity::{Surface, T, app, request, run_root_of};

const DENIED: &str = "TEST_POLICY_DENIED";
const DENIED_MESSAGE: &str = "TEST_POLICY_DENIED: the test policy refuses this call";
/// The policy the scripted refusal names.
const DENYING: &str = "test:att:deny";
/// The policy [`Script::Transform`] is named for.
const REDACTING: &str = "test:att:redact";

/// A run of this test alone (the shared Redis keeps every test's runs).
fn fresh_run() -> String {
    format!("run-pa-history-{}", uuid::Uuid::new_v4().simple())
}

/// A call to `surface` on `run`, with `body` in place of the surface's
/// default.
async fn send_on(
    w: &World,
    surface: Surface,
    run: &str,
    body: Option<Value>,
) -> (StatusCode, axum::http::HeaderMap, Value) {
    send_on_with(w, surface, run, body, None).await
}

/// [`send_on`], carrying `approval_token` (`X-Approval-Token`) when given.
async fn send_on_with(
    w: &World,
    surface: Surface,
    run: &str,
    body: Option<Value>,
    approval_token: Option<&str>,
) -> (StatusCode, axum::http::HeaderMap, Value) {
    let mut req = request(surface, &w.key);
    req.headers_mut().insert(
        "x-brutor-run-id",
        common::process_run(run).parse().expect("run header"),
    );
    if let Some(token) = approval_token {
        req.headers_mut()
            .insert("x-approval-token", token.parse().expect("token header"));
    }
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

/// The run's durable events: `(decision, proxy_log_id)`, polled (written
/// with the step's row, in the background).
async fn durable_events(pool: &PgPool, root: &str) -> Vec<(String, String)> {
    let mut rows = Vec::new();
    for _ in 0..100 {
        rows = sqlx::query_as(
            "SELECT decision, proxy_log_id FROM run_event_facts \
              WHERE tenant_id = $1 AND root_task_id = $2 ORDER BY seq",
        )
        .bind(T)
        .bind(root)
        .fetch_all(pool)
        .await
        .expect("the run's durable events");
        if !rows.is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    rows
}

/// The `(error_type, error_message, attachment_policy_refs)` of row `id`,
/// polled.
async fn row_of(pool: &PgPool, id: &str) -> (Option<String>, Option<String>, Option<Value>) {
    for _ in 0..100 {
        let row: Option<(Option<String>, Option<String>, Option<Value>)> = sqlx::query_as(
            "SELECT error_type, error_message, custom_metadata -> 'attachment_policy_refs' \
               FROM proxy_logs WHERE tenant_id = $1 AND id = $2",
        )
        .bind(T)
        .bind(id)
        .fetch_optional(pool)
        .await
        .expect("the step's row");
        if let Some(row) = row {
            return row;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("no row {id}: the refused step's event names a row nobody wrote")
}

/// The run's history holds one step, refused, whose row names `code`
/// (and, where the row carries it, the refusal's sentence) and the
/// policies that refused it (`refs`; none for attachments that cannot be
/// judged).
async fn assert_refused_step(w: &World, pool: &PgPool, run: &str, code: &str, refs: &[&str]) {
    let root = run_root_of(&w.state, &w.key, run).await;
    let events = durable_events(pool, &root).await;
    assert_eq!(events.len(), 1, "one refused step in the run: {events:?}");
    assert_eq!(events[0].0, "refused", "{events:?}");
    assert_refused_row(pool, &events[0].1, code, refs).await;
}

/// Row `id` names the refusal's `code` and the policies that refused the
/// step (`refs`).
async fn assert_refused_row(pool: &PgPool, id: &str, code: &str, refs: &[&str]) {
    let (error_type, message, named) = row_of(pool, id).await;
    assert_eq!(
        error_type.as_deref(),
        Some(code),
        "the row names the reason"
    );
    if let Some(m) = message {
        assert!(m.contains(code), "the row's message names the reason: {m}");
    }
    let expected = (!refs.is_empty()).then(|| json!(refs));
    assert_eq!(named, expected, "the row names the policies that refused");
}

fn policy_header(headers: &axum::http::HeaderMap) -> Option<&str> {
    headers
        .get("brutor-policy-attachment")
        .and_then(|v| v.to_str().ok())
}

// ---- The refusal kinds, on an MCP tool call ----

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_policys_refusal_is_a_refused_step_of_its_run(pool: PgPool) {
    let w = world_keeping_history(&pool, Script::Refuse, "rg-pah-refuse").await;
    let run = fresh_run();
    let (status, headers, body) = send_on(&w, Surface::Mcp, &run, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(body.to_string().contains(DENIED_MESSAGE), "{body}");
    assert_eq!(policy_header(&headers), Some("test:att:deny"));
    assert!(received(&w).await.is_empty(), "nothing was forwarded");
    assert_refused_step(&w, &pool, &run, DENIED, &[DENYING]).await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn attachments_that_cannot_be_judged_are_a_refused_step_of_its_run(pool: PgPool) {
    let w = world_keeping_history(&pool, Script::Unavailable, "rg-pah-unavailable").await;
    let run = fresh_run();
    let (status, headers, body) = send_on(&w, Surface::Mcp, &run, None).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert!(body.to_string().contains(UNAVAILABLE_CODE), "{body}");
    assert_eq!(policy_header(&headers), None);
    assert!(received(&w).await.is_empty(), "nothing was forwarded");
    assert_refused_step(&w, &pool, &run, UNAVAILABLE_CODE, &[]).await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_refusal_with_a_malformed_code_is_a_refused_step_of_its_run(pool: PgPool) {
    let w = world_keeping_history(&pool, Script::Malformed, "rg-pah-malformed").await;
    let run = fresh_run();
    let (status, _, body) = send_on(&w, Surface::Mcp, &run, None).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert!(body.to_string().contains(UNAVAILABLE_CODE), "{body}");
    assert!(
        !body.to_string().contains("test_policy_denied"),
        "a malformed code is never answered: {body}"
    );
    assert!(received(&w).await.is_empty(), "nothing was forwarded");
    assert_refused_step(&w, &pool, &run, UNAVAILABLE_CODE, &[]).await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_transform_the_surface_cannot_write_back_is_a_refused_step_of_its_run(pool: PgPool) {
    // A resource read cannot carry rewritten arguments.
    let w = world_keeping_history(
        &pool,
        Script::Transform(json!({"uri": "file:///other"})),
        "rg-pah-not-writable",
    )
    .await;
    let run = fresh_run();
    let (status, _, body) = send_on(
        &w,
        Surface::Mcp,
        &run,
        Some(
            json!({"jsonrpc": "2.0", "id": 1, "method": "resources/read",
                    "params": {"uri": "file:///notes.md"}}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert!(body.to_string().contains(UNAVAILABLE_CODE), "{body}");
    assert!(received(&w).await.is_empty(), "nothing was forwarded");
    assert_refused_step(&w, &pool, &run, UNAVAILABLE_CODE, &[]).await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_transform_no_policy_is_named_for_is_a_refused_step_of_its_run(pool: PgPool) {
    let unnamed: Vec<AttachmentRef> = vec![judged_by("test:att:allow", "allow", false)];
    let w = world_keeping_history(
        &pool,
        Script::TransformBy(json!({"customer_id": "C-REDACTED"}), unnamed),
        "rg-pah-unnamed",
    )
    .await;
    let run = fresh_run();
    let (status, headers, body) = send_on(&w, Surface::Mcp, &run, None).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert!(body.to_string().contains(UNAVAILABLE_CODE), "{body}");
    assert_eq!(
        crate::policy_attachments::transformed_by(&headers),
        None,
        "nothing was forwarded transformed"
    );
    assert!(received(&w).await.is_empty(), "nothing was forwarded");
    assert_refused_step(&w, &pool, &run, UNAVAILABLE_CODE, &[]).await;
}

/// A step its run refuses too (the run is aborted) is answered with the
/// attachments' refusal, as it always was: the run step's refusal is not
/// the answer, and the run did not let the step through, so nothing is
/// recorded (as for any step its run refuses).
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_step_its_run_refuses_too_is_answered_with_the_attachments_refusal(pool: PgPool) {
    let w = world_keeping_history(&pool, Script::Refuse, "rg-pah-aborted").await;
    let run = fresh_run();
    let root = run_root_of(&w.state, &w.key, &run).await;
    sqlx::query(
        "INSERT INTO run_interventions \
         (id, tenant_id, root_task_id, action, reason, status, requested_at, \
          steps_blocked, created_at, updated_at) \
         VALUES ('ri-pah', $1, $2, 'abort', 'runaway', 'requested', now(), 0, now(), now())",
    )
    .bind(T)
    .bind(&root)
    .execute(&pool)
    .await
    .expect("abort the run");
    let (status, headers, body) = send_on(&w, Surface::Mcp, &run, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(body.to_string().contains(DENIED_MESSAGE), "{body}");
    assert!(!body.to_string().contains("run_aborted"), "{body}");
    assert_eq!(policy_header(&headers), Some("test:att:deny"));
    assert!(received(&w).await.is_empty(), "nothing was forwarded");
}

// ---- A policy's refusal on every other surface ----

/// A policy's refusal of a `surface` call on a history-keeping system:
/// the caller's answer names the code, and the run holds the refused step.
async fn refused_on(pool: PgPool, surface: Surface, rg: &str) {
    let w = world_keeping_history(&pool, Script::Refuse, rg).await;
    let run = fresh_run();
    let (status, _, body) = send_on(&w, surface, &run, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{surface:?}: {body}");
    assert!(body.to_string().contains(DENIED), "{surface:?}: {body}");
    assert!(
        received(&w).await.is_empty(),
        "{surface:?}: nothing was forwarded"
    );
    assert_refused_step(&w, &pool, &run, DENIED, &[DENYING]).await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_refused_model_call_is_a_refused_step_of_its_run(pool: PgPool) {
    refused_on(pool, Surface::LlmChat, "rg-pah-llm").await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_refused_outbound_hop_is_a_refused_step_of_its_run(pool: PgPool) {
    refused_on(pool, Surface::A2aOutbound, "rg-pah-a2a-out").await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_refused_inbound_task_is_a_refused_step_of_its_run(pool: PgPool) {
    refused_on(pool, Surface::A2aInbound, "rg-pah-a2a-in").await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_refused_a2a_v1_message_is_a_refused_step_of_its_run(pool: PgPool) {
    refused_on(pool, Surface::A2aV1, "rg-pah-a2a-v1").await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_refused_skill_is_a_refused_step_of_its_run(pool: PgPool) {
    refused_on(pool, Surface::Skill, "rg-pah-skill").await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_refused_system_server_tool_is_a_refused_step_of_its_run(pool: PgPool) {
    refused_on(pool, Surface::SkillServerList, "rg-pah-system").await;
}

// ---- A transform the A2A surface cannot write back, once let through ----

/// A `surface` call the attachments transform into `transform`, which the
/// surface cannot write back into its message once the gate let the step
/// through: refused with the transform's code, never forwarded, and a
/// refused step of its run whose row names the policy whose transform it
/// could not carry.
async fn unwritable_on(pool: PgPool, surface: Surface, rg: &str, transform: Value) {
    use brutor_gateway_core::services::policy_attachments::TRANSFORM_UNSUPPORTED_CODE;
    let w = world_keeping_history(&pool, Script::Transform(transform), rg).await;
    let run = fresh_run();
    let (status, headers, body) = send_on(&w, surface, &run, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{surface:?}: {body}");
    assert!(
        body.to_string().contains(TRANSFORM_UNSUPPORTED_CODE),
        "{surface:?}: {body}"
    );
    assert_eq!(
        crate::policy_attachments::transformed_by(&headers),
        None,
        "{surface:?}: nothing was forwarded transformed"
    );
    assert!(
        received(&w).await.is_empty(),
        "{surface:?}: nothing was forwarded"
    );
    assert_refused_step(&w, &pool, &run, TRANSFORM_UNSUPPORTED_CODE, &[REDACTING]).await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_hop_whose_transform_cannot_be_written_back_is_a_refused_step_of_its_run(pool: PgPool) {
    // Not `{"message": …}`: no agent message to relay.
    unwritable_on(
        pool,
        Surface::A2aOutbound,
        "rg-pah-a2a-out-unwritable",
        json!({"text": "x"}),
    )
    .await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_inbound_task_whose_transform_cannot_be_written_back_is_a_refused_step_of_its_run(
    pool: PgPool,
) {
    // Not one message: no text to write into the task's text parts.
    unwritable_on(
        pool,
        Surface::A2aInbound,
        "rg-pah-a2a-in-unwritable",
        json!(42),
    )
    .await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_a2a_v1_message_whose_transform_cannot_be_written_back_is_a_refused_step_of_its_run(
    pool: PgPool,
) {
    unwritable_on(pool, Surface::A2aV1, "rg-pah-a2a-v1-unwritable", json!(42)).await;
}

// ---- A skill an inbound task is bound to ----

/// A world whose inbound task capability `run-skill` runs the skill, the
/// attachments answering `script` on the request and `response` on the
/// response. The skill runner (`common::ok_skill_runner`) runs the skill and
/// answers its output, so a skill let through completes and its output is
/// judged on the response.
async fn skill_world(pool: &PgPool, script: Script, response: Script, rg: &str) -> World {
    // Named in the environment before the world's state reads it.
    common::ok_skill_runner().await;
    let w = crate::policy_attachments::world_keeping_history_answering(pool, script, response, rg)
        .await;
    sqlx::query(
        "INSERT INTO agent_card_capabilities \
         (id, agent_card_id, capability_name, handler_type, handler_ref, enabled) \
         VALUES ('cap-pah-skill', $1, 'run-skill', 'skill', $2, true)",
    )
    .bind(crate::run_controls_parity::CARD)
    // By name: the route reads a `handler_ref` that is not a skill id's
    // shape (`skill-…`, `ask-…`, a ULID) as the skill's name.
    .bind("rcpar-skill")
    .execute(pool)
    .await
    .expect("a capability bound to the skill");
    w
}

/// An inbound task to `run-skill` on `run`.
async fn run_skill_task(w: &World, run: &str) -> (StatusCode, Value) {
    run_skill_task_with(w, run, None).await
}

/// [`run_skill_task`], carrying `approval_token` when given.
async fn run_skill_task_with(
    w: &World,
    run: &str,
    approval_token: Option<&str>,
) -> (StatusCode, Value) {
    let (status, _, body) = send_on_with(
        w,
        Surface::A2aInbound,
        run,
        Some(json!({"target_card_id": crate::run_controls_parity::CARD,
                    "capability": "run-skill",
                    "message": {"role": "user", "parts": [{"kind": "text", "text": "hi"}]}})),
        approval_token,
    )
    .await;
    (status, body)
}

/// The skill's preview runs where the step's own gate holds for a person
/// (`agent_approval::Downstream`): the task's gate held (`Input`), the
/// preview of the skill's gates (one `PreToolCall`) let it through, and one
/// hold is raised, which a person approves here. The questions asked so far
/// are checked and forgotten, so the request sent again with the returned
/// token is asked its own (the `Nth` scripts count from its first).
async fn approve_the_held_task(w: &World, pool: &PgPool) -> String {
    let asked: Vec<String> = w.asked.lock().unwrap().drain(..).map(|a| a.4).collect();
    assert_eq!(
        asked,
        ["Input", "PreToolCall"],
        "the task's gate holds, the skill's preview lets it through"
    );
    let held: Vec<String> = sqlx::query_scalar(
        "SELECT id FROM tool_approval_requests WHERE tenant_id = $1 AND status = 'pending'",
    )
    .bind(T)
    .fetch_all(pool)
    .await
    .expect("the holds");
    assert_eq!(held.len(), 1, "one hold, the task's: {held:?}");
    let token = format!("tok-pah-{}", uuid::Uuid::new_v4().simple());
    sqlx::query(
        "UPDATE tool_approval_requests \
         SET status = 'approved', approval_token = $2, resolved_at = now() WHERE id = $1",
    )
    .bind(&held[0])
    .bind(&token)
    .execute(pool)
    .await
    .expect("a person approves the task");
    token
}

/// The run's durable events once `n` are written: `(action, decision,
/// proxy_log_id)` in seq order.
async fn events_of(pool: &PgPool, root: &str, n: usize) -> Vec<(String, String, String)> {
    let mut rows = Vec::new();
    for _ in 0..100 {
        rows = sqlx::query_as(
            "SELECT action, decision, proxy_log_id FROM run_event_facts \
              WHERE tenant_id = $1 AND root_task_id = $2 ORDER BY seq",
        )
        .bind(T)
        .bind(root)
        .fetch_all(pool)
        .await
        .expect("the run's durable events");
        if rows.len() >= n {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    rows
}

/// The run of a task held for a person and sent again once approved: its
/// first step is the held task (the hold's own row), and the steps after it
/// are the approved task's, returned.
fn held_then(events: &[(String, String, String)]) -> &[(String, String, String)] {
    let first = events
        .first()
        .map(|e| (e.0.starts_with("skill:"), e.1.as_str()));
    assert_eq!(
        first,
        Some((false, "held")),
        "the held task's step first: {events:?}"
    );
    &events[1..]
}

/// The skill an inbound task runs is a step of the task's run with no row
/// of its own: its event is written with the task's row.
fn task_then_skill(events: &[(String, String, String)], skill_decision: &str) {
    let shape: Vec<(bool, &str)> = events
        .iter()
        .map(|e| (e.0.starts_with("skill:"), e.1.as_str()))
        .collect();
    assert_eq!(
        shape,
        [(false, "allowed"), (true, skill_decision)],
        "the task's step, then the skill's: {events:?}"
    );
}

/// The skill's own gate refuses its execution (its preview, asked by the
/// task's gate, was let through): the task is refused with the
/// attachments' code, and the run's history holds the skill's refused step
/// beside the task's, both written with the task's row, which names the
/// code and the policy that refused. The task's gate holds for a person,
/// so it asks the preview; the task is sent again once approved.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_skill_an_inbound_task_runs_that_its_gate_refuses_is_a_refused_step_of_its_run(
    pool: PgPool,
) {
    let w = skill_world(
        &pool,
        Script::ByPoint(vec![
            ("Input", Script::Hold),
            (
                "PreToolCall",
                Script::Nth(vec![Script::Allow, Script::Refuse]),
            ),
        ]),
        Script::Allow,
        "rg-pah-a2a-in-skill",
    )
    .await;
    let run = fresh_run();
    let (held, body) = run_skill_task(&w, &run).await;
    assert_eq!(held, StatusCode::ACCEPTED, "held for a person: {body}");
    let token = approve_the_held_task(&w, &pool).await;
    let (status, body) = run_skill_task_with(&w, &run, Some(&token)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(body.to_string().contains(DENIED), "{body}");
    let asked: Vec<String> = w
        .asked
        .lock()
        .unwrap()
        .iter()
        .map(|a| a.4.clone())
        .collect();
    assert_eq!(
        asked,
        ["Input", "PreToolCall", "PreToolCall"],
        "the task's gate, the skill's preview, the skill's gate"
    );
    let root = run_root_of(&w.state, &w.key, &run).await;
    let events = events_of(&pool, &root, 3).await;
    let events = held_then(&events);
    task_then_skill(events, "refused");
    assert_refused_row(&pool, &events[0].2, DENIED, &[DENYING]).await;
}

/// The skill ran and the policy attachments refused its output: nothing
/// leaves, and the skill's step (its execution's event) is in the run's
/// history beside the task's, written with the task's row, which names the
/// policy that refused.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_skill_an_inbound_task_runs_whose_output_is_refused_is_in_its_runs_history(pool: PgPool) {
    let w = skill_world(
        &pool,
        Script::Allow,
        Script::ByPoint(vec![("PostToolCall", Script::Refuse)]),
        "rg-pah-a2a-in-skill-out",
    )
    .await;
    let run = fresh_run();
    let (status, body) = run_skill_task(&w, &run).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(body.to_string().contains("TEST_RESPONSE_DENIED"), "{body}");
    let root = run_root_of(&w.state, &w.key, &run).await;
    let events = events_of(&pool, &root, 2).await;
    task_then_skill(&events, "allowed");
    assert_refused_row(&pool, &events[0].2, "TEST_RESPONSE_DENIED", &[DENYING]).await;
}

/// The skill ran and its answer is the task's: its step is in the run's
/// history beside the task's.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_skill_an_inbound_task_runs_is_in_its_runs_history(pool: PgPool) {
    let w = skill_world(
        &pool,
        Script::Allow,
        Script::Allow,
        "rg-pah-a2a-in-skill-ran",
    )
    .await;
    let run = fresh_run();
    let (status, body) = run_skill_task(&w, &run).await;
    assert!(status.is_success(), "{status} {body}");
    let root = run_root_of(&w.state, &w.key, &run).await;
    let events = events_of(&pool, &root, 2).await;
    task_then_skill(&events, "allowed");
}

/// The skill's own gate refuses the execution a `skills__run_script` call
/// asks for (the tool call's gate let it through): the tool answers with
/// the attachments' code, and the run's history holds the skill's refused
/// step beside the tool call's, both written with the tool call's row,
/// which names the code and the policy that refused.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_script_run_its_skills_gate_refuses_is_a_refused_step_of_its_run(pool: PgPool) {
    let w = world_keeping_history(
        &pool,
        Script::ByPoint(vec![(
            "PreToolCall",
            Script::Nth(vec![Script::Allow, Script::Refuse]),
        )]),
        "rg-pah-run-script",
    )
    .await;
    let run = fresh_run();
    let (_, _, body) = send_on(&w, Surface::SkillServerRunScript, &run, None).await;
    assert!(body.to_string().contains(DENIED), "{body}");
    let asked: Vec<String> = w
        .asked
        .lock()
        .unwrap()
        .iter()
        .map(|a| a.4.clone())
        .collect();
    assert_eq!(
        asked,
        ["PreToolCall", "PreToolCall"],
        "the tool call's gate, the skill's gate"
    );
    let root = run_root_of(&w.state, &w.key, &run).await;
    let events = events_of(&pool, &root, 2).await;
    task_then_skill(&events, "refused");
    assert_refused_row(&pool, &events[0].2, DENIED, &[DENYING]).await;
}

// ---- A skill refusal the preview foresees ----

/// The preview of the skill's gates (asked because the step's own gate
/// holds for a person) finds the skill would refuse it: the step is
/// refused at its own gate with the skill's answer, nothing held, and the
/// run's history holds the refused step, whose row names the code and the
/// policy that would refuse the skill.
async fn assert_foreseen_refusal(w: &World, pool: &PgPool, run: &str, asked: &[&str]) {
    let seen: Vec<String> = w
        .asked
        .lock()
        .unwrap()
        .iter()
        .map(|a| a.4.clone())
        .collect();
    assert_eq!(
        seen, asked,
        "the step's gate, then the skill's preview only"
    );
    let holds: i64 =
        sqlx::query_scalar("SELECT count(*) FROM tool_approval_requests WHERE tenant_id = $1")
            .bind(T)
            .fetch_one(pool)
            .await
            .expect("approvals");
    assert_eq!(holds, 0, "nothing is held for a call the skill refuses");
    assert_refused_step(w, pool, run, DENIED, &[DENYING]).await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_inbound_task_whose_skill_the_preview_refuses_is_a_refused_step_of_its_run(
    pool: PgPool,
) {
    let w = skill_world(
        &pool,
        Script::ByPoint(vec![
            ("Input", Script::Hold),
            ("PreToolCall", Script::Refuse),
        ]),
        Script::Allow,
        "rg-pah-a2a-in-preview",
    )
    .await;
    let run = fresh_run();
    let (status, body) = run_skill_task(&w, &run).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(body.to_string().contains(DENIED), "{body}");
    assert_foreseen_refusal(&w, &pool, &run, &["Input", "PreToolCall"]).await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_script_run_whose_skill_the_preview_refuses_is_a_refused_step_of_its_run(pool: PgPool) {
    let w = world_keeping_history(
        &pool,
        Script::ByPoint(vec![(
            "PreToolCall",
            Script::Nth(vec![Script::Hold, Script::Refuse]),
        )]),
        "rg-pah-run-script-preview",
    )
    .await;
    let run = fresh_run();
    let (status, _, body) = send_on(&w, Surface::SkillServerRunScript, &run, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(body.to_string().contains(DENIED), "{body}");
    assert_foreseen_refusal(&w, &pool, &run, &["PreToolCall", "PreToolCall"]).await;
}

// ---- A skill an A2A v1 message is dispatched to ----

/// An A2A v1 message to `run-skill` on `run`, on `verb` (`message:send` or
/// `message:stream`). The answer is the task either way; the stream's body
/// is read to its end (the task's terminal frame).
async fn run_skill_v1_message(w: &World, run: &str, verb: &str) -> (StatusCode, String) {
    run_skill_v1_message_with(w, run, verb, None).await
}

/// [`run_skill_v1_message`], carrying `approval_token` when given.
async fn run_skill_v1_message_with(
    w: &World,
    run: &str,
    verb: &str,
    approval_token: Option<&str>,
) -> (StatusCode, String) {
    let mut req = crate::run_controls_parity::request(Surface::A2aV1, &w.key);
    *req.uri_mut() = format!("/a2a/{T}/{}/{verb}", crate::run_controls_parity::CARD_NAME)
        .parse()
        .expect("uri");
    req.headers_mut().insert(
        "x-brutor-run-id",
        common::process_run(run).parse().expect("run header"),
    );
    if let Some(token) = approval_token {
        req.headers_mut()
            .insert("x-approval-token", token.parse().expect("token header"));
    }
    *req.body_mut() = axum::body::Body::from(
        json!({"message": {"messageId": format!("m-{}", uuid::Uuid::new_v4().simple()),
                           "role": "ROLE_USER",
                           "parts": [{"text": "hi"}],
                           "metadata": {"capability": "run-skill"}}})
        .to_string(),
    );
    let resp = app(&w.state, Surface::A2aV1)
        .oneshot(req)
        .await
        .expect("router call");
    let status = resp.status();
    let bytes = tokio::time::timeout(
        std::time::Duration::from_secs(60),
        resp.into_body().collect(),
    )
    .await
    .expect("the answer ends (a stream at its terminal frame)")
    .expect("body")
    .to_bytes();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

/// The skill's own gate refuses its execution (its preview, asked by the
/// message's gate, was let through). The answer is the failed task, as it
/// always was; the run's history holds the skill's refused step beside the
/// message's, both written with the message's row, which names the
/// attachments' code and the policy that refused. The message's gate holds
/// for a person, so it asks the preview; the message is sent again once
/// approved.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_skill_an_a2a_v1_message_runs_that_its_gate_refuses_is_a_refused_step_of_its_run(
    pool: PgPool,
) {
    let w = skill_world(
        &pool,
        Script::ByPoint(vec![
            ("Input", Script::Hold),
            (
                "PreToolCall",
                Script::Nth(vec![Script::Allow, Script::Refuse]),
            ),
        ]),
        Script::Allow,
        "rg-pah-a2a-v1-skill",
    )
    .await;
    let run = fresh_run();
    let (held, body) = run_skill_v1_message(&w, &run, "message:send").await;
    assert_eq!(held, StatusCode::FORBIDDEN, "held for a person: {body}");
    assert!(
        body.contains("approval_required"),
        "held for a person: {body}"
    );
    let token = approve_the_held_task(&w, &pool).await;
    let (status, body) = run_skill_v1_message_with(&w, &run, "message:send", Some(&token)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains("TASK_STATE_FAILED"), "{body}");
    let gates: Vec<String> = w
        .asked
        .lock()
        .unwrap()
        .iter()
        .map(|a| a.4.clone())
        .filter(|p| p == "PreToolCall")
        .collect();
    assert_eq!(
        gates.len(),
        2,
        "the skill's preview, then its gate: {gates:?}"
    );
    let root = run_root_of(&w.state, &w.key, &run).await;
    let events = events_of(&pool, &root, 3).await;
    let events = held_then(&events);
    task_then_skill(events, "refused");
    assert_refused_row(&pool, &events[0].2, DENIED, &[DENYING]).await;
}

/// The skill ran and the policy attachments refused its output: nothing
/// leaves (the task failed), and the skill's step (its execution's event)
/// is in the run's history beside the message's, written with the
/// message's row, which names the refusal's code and the policy.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_skill_an_a2a_v1_message_runs_whose_output_is_refused_is_in_its_runs_history(
    pool: PgPool,
) {
    let w = skill_world(
        &pool,
        Script::Allow,
        Script::ByPoint(vec![("PostToolCall", Script::Refuse)]),
        "rg-pah-a2a-v1-skill-out",
    )
    .await;
    let run = fresh_run();
    let (status, body) = run_skill_v1_message(&w, &run, "message:send").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains("TASK_STATE_FAILED"), "{body}");
    assert!(body.contains("TEST_RESPONSE_DENIED"), "{body}");
    let root = run_root_of(&w.state, &w.key, &run).await;
    let events = events_of(&pool, &root, 2).await;
    task_then_skill(&events, "allowed");
    assert_refused_row(&pool, &events[0].2, "TEST_RESPONSE_DENIED", &[DENYING]).await;
}

/// The skill ran and its answer is the task's: its step is in the run's
/// history beside the message's.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_skill_an_a2a_v1_message_runs_is_in_its_runs_history(pool: PgPool) {
    let w = skill_world(
        &pool,
        Script::Allow,
        Script::Allow,
        "rg-pah-a2a-v1-skill-ran",
    )
    .await;
    let run = fresh_run();
    let (status, body) = run_skill_v1_message(&w, &run, "message:send").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains("TASK_STATE_COMPLETED"), "{body}");
    let root = run_root_of(&w.state, &w.key, &run).await;
    let events = events_of(&pool, &root, 2).await;
    task_then_skill(&events, "allowed");
}

/// A streamed message whose skill its own gate refuses: the stream's
/// opening row was written before the skill ran, so the refusal's row is
/// the skill's own, and the skill's refused step names it; that row names
/// the attachments' code and the policy that refused. The message's gate
/// holds for a person, so it asks the preview; the message is sent again
/// once approved.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_skill_a_streamed_a2a_v1_message_runs_that_its_gate_refuses_is_a_refused_step_of_its_run(
    pool: PgPool,
) {
    let w = skill_world(
        &pool,
        Script::ByPoint(vec![
            ("Input", Script::Hold),
            (
                "PreToolCall",
                Script::Nth(vec![Script::Allow, Script::Refuse]),
            ),
        ]),
        Script::Allow,
        "rg-pah-a2a-v1-skill-stream",
    )
    .await;
    let run = fresh_run();
    let (held, body) = run_skill_v1_message(&w, &run, "message:stream").await;
    assert_eq!(held, StatusCode::FORBIDDEN, "held for a person: {body}");
    assert!(
        body.contains("approval_required"),
        "held for a person: {body}"
    );
    let token = approve_the_held_task(&w, &pool).await;
    let (status, body) = run_skill_v1_message_with(&w, &run, "message:stream", Some(&token)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains("TASK_STATE_FAILED"), "{body}");
    let root = run_root_of(&w.state, &w.key, &run).await;
    let events = events_of(&pool, &root, 3).await;
    let events = held_then(&events);
    task_then_skill(events, "refused");
    assert_refused_row(&pool, &events[1].2, DENIED, &[DENYING]).await;
}

/// A streamed message whose skill ran: no row is written after the
/// stream's opening one, and the skill's step is in the run's history
/// beside the message's all the same.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_skill_a_streamed_a2a_v1_message_runs_is_in_its_runs_history(pool: PgPool) {
    let w = skill_world(
        &pool,
        Script::Allow,
        Script::Allow,
        "rg-pah-a2a-v1-skill-stream-ran",
    )
    .await;
    let run = fresh_run();
    let (status, body) = run_skill_v1_message(&w, &run, "message:stream").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains("TASK_STATE_COMPLETED"), "{body}");
    let root = run_root_of(&w.state, &w.key, &run).await;
    let events = events_of(&pool, &root, 2).await;
    let skill: Vec<&str> = events
        .iter()
        .filter(|e| e.0.starts_with("skill:"))
        .map(|e| e.1.as_str())
        .collect();
    assert_eq!(skill, ["allowed"], "the skill's step: {events:?}");
}

// ---- A gateway surface naming an extension's hold or refusal ----

mod defects {
    use brutor_gateway_core::models::auth::{
        AuthContext, AuthType, CredentialAssurance, CredentialKind,
    };
    use brutor_gateway_core::services::action_gate::{
        self, Access, GateEffect, GateInput, GateOutcome, GateRefusal, GateSurface, HoldSpec,
        Judged, Pass,
    };
    use brutor_gateway_core::services::agent_approval::RequestApprovals;
    use brutor_gateway_core::services::autonomy::CallKind;
    use brutor_gateway_core::services::identity_policy::{IdentityVerdict, Outcome};
    use brutor_gateway_core::services::run_continuity::CallerClass;
    use brutor_gateway_core::services::run_controls::{RunScope, StepKind};
    use brutor_gateway_core::services::run_history::Provenance;
    use brutor_gateway_core::services::run_identity::{Continuity, DepthSource};

    use super::*;

    fn caller() -> AuthContext {
        AuthContext {
            credential_kind: CredentialKind::ApiKey,
            credential_assurance: Some(CredentialAssurance::Key),
            credential_ref: None,
            credential_detail: Default::default(),
            identity_verdict: Some(IdentityVerdict {
                outcome: Outcome::Met,
                reason: None,
                required: CredentialAssurance::Key,
                network: None,
            }),
            auth_type: AuthType::ApiKey,
            tenant_id: T.to_string(),
            gateway_user_id: None,
            gateway_username: None,
            gateway_tenant_id: None,
            idp_user_id: None,
            idp_username: None,
            idp_email: None,
            api_key_id: Some("key-pah".to_string()),
            api_key_name: None,
            api_key_scope: None,
            api_key_group_id: None,
            api_key_is_platform: false,
            api_key_user_id: None,
            allowed_skill_ids: None,
            session_key: None,
            client_ip: None,
            resolved_group_id: None,
            actor_agent_id: None,
            session_token_type: None,
            agent_impl: Default::default(),
            admission_hold: None,
            fallback_admission: None,
        }
    }

    /// An MCP step of `rg`'s AI System that names an extension's hold or
    /// refusal (no gateway surface does: a defect).
    async fn mcp_step(
        w: &World,
        rg: &str,
        run: &RunScope,
        hold: Option<(&str, &str)>,
        refusal: Option<&AttachmentRefusal>,
    ) -> GateOutcome {
        let auth = caller();
        let approvals = RequestApprovals::none();
        action_gate::decide(GateInput {
            state: &w.state,
            auth: Judged::of(&auth).expect("judged"),
            run: Some(run),
            step: Some(StepKind::Action),
            tenant_id: T,
            group_id: Some(rg),
            surface: GateSurface::Mcp,
            action: "mcp:rcparsrv/do_thing",
            action_name: "mcp:rcparsrv/do_thing",
            price: brutor_gateway_core::services::tool_pricing::StepPrice::NotPriceable,
            policy_args: None,
            data_scope_name: None,
            delegates: false,
            call_kind: CallKind::SideEffecting,
            grant: None,
            access: Access::None,
            attachment: None,
            argument: None,
            scope: None,
            approvals: &approvals,
            hold: HoldSpec {
                scope_ref: "ms-rcpar",
                capability_type: "tool",
                capability_name: "do_thing",
                groups: &[],
                call_arguments: None,
                binding: None,
                subject: None,
                run: run.clone(),
                downstream: None,
            },
            extension_hold: hold,
            extension_refusal: refusal,
            pass: Pass::Execute,
            correlation_id: "corr-pah",
            provenance: Provenance::GatewayObserved,
            effect: GateEffect::Enforce,
            activation: &brutor_gateway_core::services::skill_activation::NOT_PRESENTED,
        })
        .await
    }

    fn run_scope() -> RunScope {
        RunScope {
            depth_source: DepthSource::Root,
            run_id: super::fresh_run(),
            parent_task_id: None,
            root_kind: Some("api".into()),
            depth: 0,
            principal_ref: Some("api_key:key-pah".into()),
            starts_run: true,
            continuity: Continuity::Asserted,
            handle_ai_system_id: None,
            caller: CallerClass::Principal,
            opened_by: "api".into(),
            depth_binding: None,
        }
    }

    /// Refused as attachments that cannot be judged (the answer it always
    /// gave), and the refusal's record carries the refused step's event.
    fn assert_recorded(outcome: GateOutcome) {
        let GateOutcome::Refused {
            refusal: GateRefusal::PolicyAttachment(r),
            record,
            ..
        } = outcome
        else {
            panic!("refused at the policy attachments step");
        };
        assert_eq!(r, AttachmentRefusal::unavailable());
        assert!(record.log_id.is_some(), "the step's row id: {record:?}");
        assert_eq!(record.run_events.len(), 1, "{record:?}");
        assert_eq!(record.run_events[0].decision, "refused", "{record:?}");
        assert!(
            record.attachment_policy_refs.is_empty(),
            "no policy refused it: {record:?}"
        );
    }

    #[sqlx::test(migrations = "./tests/migrations")]
    async fn a_gateway_surface_naming_an_extensions_hold_is_a_refused_step(pool: PgPool) {
        let rg = "rg-pah-defect-hold";
        let w = world_keeping_history(&pool, Script::Allow, rg).await;
        let outcome = mcp_step(
            &w,
            rg,
            &run_scope(),
            Some(("acs:att:p", "needs_underwriter")),
            None,
        )
        .await;
        assert_recorded(outcome);
    }

    #[sqlx::test(migrations = "./tests/migrations")]
    async fn a_gateway_surface_naming_an_extensions_refusal_is_a_refused_step(pool: PgPool) {
        let rg = "rg-pah-defect-refusal";
        let w = world_keeping_history(&pool, Script::Allow, rg).await;
        let denied = AttachmentRefusal {
            code: "ACS_POLICY_DENIED",
            sentence: "A letter must not promise an outcome".to_owned(),
            docs_path: "/runtime-hooks/acs-policies#acs_policy_denied",
            policy_ref: "acs:att:p".to_owned(),
            judged: Vec::new(),
        };
        let outcome = mcp_step(&w, rg, &run_scope(), None, Some(&denied)).await;
        assert_recorded(outcome);
    }
}
