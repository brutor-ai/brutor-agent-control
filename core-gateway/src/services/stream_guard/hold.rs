// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The hold posture: a streamed model response held whole until the policy
//! attachments have judged it.
//!
//! The third posture beside sync buffer-and-release and async interrupt.
//! When the seam's `response_hold` answers for a step, the route sends its
//! headers at once and then only an SSE comment (`: brutor-hold`) every
//! 10 s, while the whole upstream stream is read and held: no content byte
//! reaches the client before the verdict. Each held byte is reserved from
//! the process's hold budget as it arrives; past the stream's memory bound
//! its bytes spill to a private file on the extension's spill disk, reserved
//! from the process's disk budget (`hold_store`). Every byte also counts
//! against the tenant's limits (bytes and streams held at once). Past the
//! stream's byte bound, past its time bound (from the first upstream byte),
//! when a budget cannot reserve, or past the tenant's limits, the upstream
//! is dropped (which cancels the request), nothing is released, and the
//! stream is refused with the code the extension named. A client that
//! leaves cancels the upstream and frees every reservation, its spill file
//! removed.
//!
//! At the end of the upstream stream the response is assembled into its
//! canonical view (one per choice), judged, and then:
//!
//! - allowed as it came: the upstream bytes are released to the route's
//!   loop exactly as they arrived, so the client sees what an unheld stream
//!   would have sent (the route's output guardrails run over them as
//!   today, with nothing yet released);
//! - transformed: the held frames are rebuilt from the transformed response
//!   in the frames' own shape, and those are released;
//! - refused, or a transform the shape cannot carry: nothing is released;
//!   the route sends the refusal as an SSE error event and ends the stream.

use std::pin::Pin;
use std::time::Duration;

use bytes::Bytes;
use futures::{Stream, StreamExt};
use serde_json::{Value, json};

use crate::services::llm_preflight::chat_view::{
    self, CanonicalCall, CanonicalResponse, ResponseEdit, Unsupported,
};
use crate::services::policy_attachments::{
    self, AttachmentRefusal, HOLD_KEEPALIVE_EVERY, ResponseHold, ResponseJudgement, ResponsePoint,
    StepScope,
};
use crate::services::stream_guard::hold_store::{HeldBytes, NotHeld};

/// A held stream's docs page.
pub const HOLD_DOCS_PATH: &str = "/governance/action-gate/#held-streams";

/// The shape of the frames a stream is held in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HoldShape {
    /// OpenAI chat completion chunks (every provider normalized to them).
    OpenAiChat,
    /// OpenAI Responses API events.
    OpenAiResponses,
    /// Anthropic Messages events.
    AnthropicMessages,
    /// Gemini `streamGenerateContent` chunks.
    Gemini,
}

/// What a stream is held for: the bounds the extension gave, the step the
/// response answers.
#[derive(Clone)]
pub struct HeldResponse {
    pub hold: ResponseHold,
    pub scope: StepScope,
    pub state: crate::services::SharedState,
}

impl HeldResponse {
    /// The hold of a step, when the seam holds its streamed responses.
    pub fn of(state: &crate::services::SharedState, scope: Option<&StepScope>) -> Option<Self> {
        let hold = policy_attachments::response_hold(state, scope)?;
        Some(Self {
            hold,
            scope: scope?.clone(),
            state: state.clone(),
        })
    }
}

/// How the held bytes are read into events.
pub enum Decode {
    /// SSE frames, read as they are.
    Sse,
    /// SSE frames whose data a normalizer turns into the held shape's
    /// (provider frames normalized to OpenAI chat chunks).
    Normalized(Box<dyn crate::services::llm_adapter::StreamNormalizer>),
    /// A provider's own framing (a binary event stream) a converter decodes
    /// into `(event, data)` pairs.
    Converted(Box<dyn FnMut(&[u8]) -> Vec<(String, String)> + Send>),
}

/// How a hold ended.
#[derive(Debug)]
pub enum HoldEnd {
    /// Release these upstream bytes to the route's loop. `rebuilt`: they are
    /// the frames rebuilt from a transformed response, in the held shape
    /// (already normalized where the stream was held normalized).
    Release { bytes: Bytes, rebuilt: bool },
    /// Refused: the route sends the refusal as an SSE error event and ends
    /// the stream; nothing of the response is released.
    Refused(AttachmentRefusal),
    /// The client left: the upstream is cancelled and nothing is released.
    Gone,
}

/// One SSE event of a held stream.
#[derive(Debug, Clone, PartialEq)]
pub struct HeldEvent {
    pub event: Option<String>,
    pub data: String,
}

fn unavailable_refusal(hold: &ResponseHold) -> AttachmentRefusal {
    bound_refusal(
        hold.unavailable_code,
        "The gateway cannot hold more responses for the policies attached to this AI System right now",
    )
}

fn tenant_refusal(hold: &ResponseHold) -> AttachmentRefusal {
    bound_refusal(
        hold.tenant_code,
        "This tenant's streamed responses already held for the policies attached to its AI Systems are at their limit",
    )
}

fn bound_refusal(code: &'static str, sentence: &str) -> AttachmentRefusal {
    AttachmentRefusal {
        code,
        sentence: sentence.to_owned(),
        docs_path: HOLD_DOCS_PATH,
        policy_ref: String::new(),
        judged: Vec::new(),
    }
}

/// Hold `upstream` whole and judge it. `keepalive` sends the hold's SSE
/// comment and answers `false` once the client has gone; `gone` resolves when
/// the client has gone. `decode` reads the held bytes into the held shape's
/// events. Frames rebuilt from a transformed response are SSE frames of the
/// held shape (after normalizing or decoding).
pub async fn hold_stream<S, E, K, KF, G>(
    held: &HeldResponse,
    upstream: S,
    shape: HoldShape,
    decode: Decode,
    keepalive: K,
    gone: G,
) -> HoldEnd
where
    S: Stream<Item = Result<Bytes, E>>,
    E: std::fmt::Display,
    K: FnMut() -> KF,
    KF: std::future::Future<Output = bool>,
    G: std::future::Future<Output = ()>,
{
    hold_stream_every(
        held,
        upstream,
        shape,
        decode,
        keepalive,
        gone,
        HOLD_KEEPALIVE_EVERY,
    )
    .await
}

/// [`hold_stream`] with the keep-alive comment every `every` (the clock the
/// tests inject).
pub async fn hold_stream_every<S, E, K, KF, G>(
    held: &HeldResponse,
    upstream: S,
    shape: HoldShape,
    decode: Decode,
    mut keepalive: K,
    gone: G,
    every: Duration,
) -> HoldEnd
where
    S: Stream<Item = Result<Bytes, E>>,
    E: std::fmt::Display,
    K: FnMut() -> KF,
    KF: std::future::Future<Output = bool>,
    G: std::future::Future<Output = ()>,
{
    let hold = &held.hold;
    let Some(slot) = hold
        .tenants
        .admit(&held.scope.tenant_id, hold.tenant_limits)
    else {
        metrics::counter!("brutor_stream_hold_refused_total", "why" => "tenant_streams")
            .increment(1);
        return HoldEnd::Refused(tenant_refusal(hold));
    };
    let mut kept = HeldBytes::new(hold.memory_bytes, &hold.budget, hold.spill.as_deref(), slot);
    let mut upstream = std::pin::pin!(upstream);
    let mut gone = std::pin::pin!(gone);
    let start = tokio::time::Instant::now();
    let mut ticks = tokio::time::interval_at(start + every, every);
    // Armed at the first upstream byte.
    let mut deadline: Option<tokio::time::Instant> = None;
    let far = start + Duration::from_secs(60 * 60 * 24 * 365);
    let exceeded = || {
        bound_refusal(
            hold.exceeded_code,
            "The response was held for the policies attached to this AI System past the hold's bound",
        )
    };
    loop {
        let sleep = tokio::time::sleep_until(deadline.unwrap_or(far));
        tokio::select! {
            biased;
            () = &mut gone => return HoldEnd::Gone,
            () = sleep, if deadline.is_some() => return HoldEnd::Refused(exceeded()),
            _ = ticks.tick() => {
                if !keepalive().await {
                    return HoldEnd::Gone;
                }
            }
            next = upstream.next() => match next {
                None => break,
                Some(Err(e)) => {
                    tracing::warn!(error = %e, "a held stream's upstream failed; refusing (fail closed)");
                    let mut r = AttachmentRefusal::unavailable();
                    r.sentence = "The response could not be read whole to be judged".to_owned();
                    return HoldEnd::Refused(r);
                }
                Some(Ok(chunk)) => {
                    if deadline.is_none() {
                        deadline = Some(tokio::time::Instant::now() + hold.max_duration);
                    }
                    let n = chunk.len() as u64;
                    if kept.len() + n > hold.max_bytes {
                        return HoldEnd::Refused(exceeded());
                    }
                    match kept.push(&chunk).await {
                        Ok(()) => {}
                        Err(NotHeld::Unavailable) => {
                            metrics::counter!("brutor_stream_hold_refused_total", "why" => "capacity")
                                .increment(1);
                            return HoldEnd::Refused(unavailable_refusal(hold));
                        }
                        Err(NotHeld::TenantLimit) => {
                            metrics::counter!("brutor_stream_hold_refused_total", "why" => "tenant_bytes")
                                .increment(1);
                            return HoldEnd::Refused(tenant_refusal(hold));
                        }
                    }
                }
            }
        }
    }
    // The whole response in memory for its judgement (read back from the
    // spill when it spilled), reserved until the hold ends.
    let (raw, _judging) = match kept.into_bytes().await {
        Ok(held) => held,
        Err(_) => return HoldEnd::Refused(unavailable_refusal(hold)),
    };
    let mut events = match decode {
        Decode::Sse => parse_events(&raw),
        Decode::Normalized(mut n) => parse_events(&raw)
            .into_iter()
            .flat_map(|e| n.convert(&e.data))
            .filter(|data| data != "[DONE]")
            .map(|data| HeldEvent { event: None, data })
            .chain(std::iter::once(HeldEvent {
                event: None,
                data: "[DONE]".to_owned(),
            }))
            .collect(),
        Decode::Converted(mut c) => c(&raw)
            .into_iter()
            .map(|(event, data)| HeldEvent {
                event: (!event.is_empty()).then_some(event),
                data,
            })
            .collect(),
    };
    let lanes = canonical(shape, &events);
    let mut edits = Vec::new();
    for (lane, view) in &lanes {
        match policy_attachments::judge_response(
            &held.state,
            Some(&held.scope),
            ResponsePoint::PostModelCall,
            &view.to_value(),
            false,
        )
        .await
        {
            ResponseJudgement::Unchanged => {}
            ResponseJudgement::Refused(r) => return HoldEnd::Refused(r),
            ResponseJudgement::Transformed(v) => match chat_view::plan_edit(view, &v) {
                Ok(edit) => edits.push((*lane, view.clone(), edit)),
                Err(Unsupported(detail)) => {
                    return HoldEnd::Refused(inexpressible(held, detail));
                }
            },
        }
    }
    if edits.is_empty() {
        return HoldEnd::Release {
            bytes: Bytes::from(raw),
            rebuilt: false,
        };
    }
    if let Err(Unsupported(detail)) = rebuild(shape, &mut events, &edits) {
        return HoldEnd::Refused(inexpressible(held, detail));
    }
    HoldEnd::Release {
        bytes: Bytes::from(serialize(&events)),
        rebuilt: true,
    }
}

fn inexpressible(held: &HeldResponse, detail: &str) -> AttachmentRefusal {
    policy_attachments::inexpressible(
        &held.state,
        held.scope.surface,
        ResponsePoint::PostModelCall.as_str(),
        "response",
        detail,
    )
}

/// The upstream bytes released after a hold, as the route's byte stream.
pub fn released<E: Send + 'static>(
    bytes: Bytes,
) -> Pin<Box<dyn Stream<Item = Result<Bytes, E>> + Send>> {
    Box::pin(futures::stream::once(async move { Ok(bytes) }))
}

/// The SSE events of a held body (comments dropped; an event's `data`
/// lines joined with `"\n"`).
pub fn parse_events(raw: &[u8]) -> Vec<HeldEvent> {
    let mut buf = crate::services::sse::SseByteBuffer::new();
    buf.push(raw);
    // A last event without its separator is still an event.
    buf.push(b"\n\n");
    let mut out = Vec::new();
    while let Some(body) = buf.next_event() {
        let mut event = None;
        let mut data: Vec<&str> = Vec::new();
        for line in body.lines() {
            if let Some(v) = crate::services::sse::sse_field(line, "event") {
                event = Some(v.to_owned());
            } else if let Some(v) = crate::services::sse::sse_field(line, "data") {
                data.push(v);
            }
        }
        if !data.is_empty() {
            out.push(HeldEvent {
                event,
                data: data.join("\n"),
            });
        }
    }
    out
}

/// The SSE bytes of held events.
pub fn serialize(events: &[HeldEvent]) -> Vec<u8> {
    let mut out = String::new();
    for e in events {
        if let Some(name) = &e.event {
            out.push_str("event: ");
            out.push_str(name);
            out.push('\n');
        }
        for line in e.data.split('\n') {
            out.push_str("data: ");
            out.push_str(line);
            out.push('\n');
        }
        out.push('\n');
    }
    out.into_bytes()
}

fn json_of(e: &HeldEvent) -> Option<Value> {
    serde_json::from_str(&e.data).ok()
}

/// The canonical view of a held response, per choice (candidate).
pub fn canonical(shape: HoldShape, events: &[HeldEvent]) -> Vec<(u64, CanonicalResponse)> {
    match shape {
        HoldShape::OpenAiChat => openai_canonical(events),
        HoldShape::OpenAiResponses => vec![(0, responses_canonical(events))],
        HoldShape::AnthropicMessages => vec![(0, anthropic_canonical(events))],
        HoldShape::Gemini => gemini_canonical(events),
    }
}

/// Rebuild held events from the edits of their lanes.
pub fn rebuild(
    shape: HoldShape,
    events: &mut Vec<HeldEvent>,
    edits: &[(u64, CanonicalResponse, ResponseEdit)],
) -> Result<(), Unsupported> {
    match shape {
        HoldShape::OpenAiChat => openai_rebuild(events, edits),
        HoldShape::OpenAiResponses => responses_rebuild(events, &edits[0].1, &edits[0].2),
        HoldShape::AnthropicMessages => anthropic_rebuild(events, &edits[0].1, &edits[0].2),
        HoldShape::Gemini => gemini_rebuild(events, edits),
    }
}

/// What a kept call becomes: `Some(new position, args)`, `None` removed.
fn call_plan(old: &CanonicalResponse, edit: &ResponseEdit) -> Vec<Option<(usize, Value)>> {
    let mut plan = vec![None; old.tool_calls.len()];
    for (p, (k, args)) in edit.calls.iter().enumerate() {
        plan[*k] = Some((p, args.clone()));
    }
    plan
}

// ─────────────────────────────── OpenAI chat ───────────────────────────────

fn choice_index(c: &Value) -> u64 {
    c.get("index").and_then(Value::as_u64).unwrap_or(0)
}

fn openai_canonical(events: &[HeldEvent]) -> Vec<(u64, CanonicalResponse)> {
    #[derive(Default)]
    struct Lane {
        content: String,
        calls: std::collections::BTreeMap<u64, (String, String)>,
        finish: Option<String>,
    }
    let mut lanes: std::collections::BTreeMap<u64, Lane> = Default::default();
    for v in events.iter().filter_map(json_of) {
        for c in v
            .get("choices")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let lane = lanes.entry(choice_index(c)).or_default();
            if let Some(t) = c.pointer("/delta/content").and_then(Value::as_str) {
                lane.content.push_str(t);
            }
            for tc in c
                .pointer("/delta/tool_calls")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let idx = tc.get("index").and_then(Value::as_u64).unwrap_or(0);
                let entry = lane.calls.entry(idx).or_default();
                if let Some(n) = tc.pointer("/function/name").and_then(Value::as_str) {
                    entry.0.push_str(n);
                }
                if let Some(a) = tc.pointer("/function/arguments").and_then(Value::as_str) {
                    entry.1.push_str(a);
                }
            }
            if let Some(f) = c.get("finish_reason").and_then(Value::as_str) {
                lane.finish = Some(f.to_owned());
            }
        }
    }
    lanes
        .into_iter()
        .map(|(i, l)| {
            (
                i,
                CanonicalResponse {
                    content: Some(l.content),
                    tool_calls: l
                        .calls
                        .into_values()
                        .map(|(name, args)| CanonicalCall {
                            name,
                            args: chat_view::args_of(&Value::String(args)),
                        })
                        .collect(),
                    finish_reason: l.finish,
                },
            )
        })
        .collect()
}

fn openai_rebuild(
    events: &mut Vec<HeldEvent>,
    edits: &[(u64, CanonicalResponse, ResponseEdit)],
) -> Result<(), Unsupported> {
    struct LaneEdit {
        content: Option<String>,
        content_written: bool,
        /// stream call index → its plan (by the canonical order).
        calls: Option<std::collections::BTreeMap<u64, Option<(usize, Value)>>>,
        call_written: std::collections::BTreeSet<u64>,
    }
    // The stream indices of each lane's calls, in canonical (ascending) order.
    let mut stream_calls: std::collections::BTreeMap<u64, std::collections::BTreeSet<u64>> =
        Default::default();
    for v in events.iter().filter_map(json_of) {
        for c in v
            .get("choices")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            for tc in c
                .pointer("/delta/tool_calls")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                stream_calls
                    .entry(choice_index(c))
                    .or_default()
                    .insert(tc.get("index").and_then(Value::as_u64).unwrap_or(0));
            }
        }
    }
    let mut lanes: std::collections::BTreeMap<u64, LaneEdit> = Default::default();
    for (lane, old, edit) in edits {
        let calls = edit.changes_calls(old).then(|| {
            let plan = call_plan(old, edit);
            stream_calls
                .get(lane)
                .into_iter()
                .flatten()
                .copied()
                .zip(plan)
                .collect()
        });
        lanes.insert(
            *lane,
            LaneEdit {
                content: edit.content.clone(),
                content_written: false,
                calls,
                call_written: Default::default(),
            },
        );
    }
    let mut out = Vec::with_capacity(events.len());
    for e in events.drain(..) {
        let Some(mut v) = json_of(&e) else {
            out.push(e);
            continue;
        };
        let mut touched = false;
        if let Some(choices) = v.get_mut("choices").and_then(Value::as_array_mut) {
            for c in choices.iter_mut() {
                let Some(lane) = lanes.get_mut(&choice_index(c)) else {
                    continue;
                };
                let Some(delta) = c.get_mut("delta").and_then(Value::as_object_mut) else {
                    continue;
                };
                if let Some(text) = &lane.content
                    && delta.get("content").is_some_and(Value::is_string)
                {
                    touched = true;
                    if lane.content_written {
                        delta.remove("content");
                    } else {
                        delta.insert("content".into(), Value::from(text.as_str()));
                        lane.content_written = true;
                    }
                }
                if let Some(plan) = &lane.calls
                    && let Some(Value::Array(tcs)) = delta.get_mut("tool_calls")
                {
                    touched = true;
                    let mut kept = Vec::new();
                    for mut tc in tcs.drain(..) {
                        let idx = tc.get("index").and_then(Value::as_u64).unwrap_or(0);
                        let Some(Some((p, args))) = plan.get(&idx) else {
                            continue;
                        };
                        if !lane.call_written.insert(idx) {
                            continue;
                        }
                        tc["index"] = Value::from(*p as u64);
                        if !tc.get("function").is_some_and(Value::is_object) {
                            tc["function"] = json!({});
                        }
                        tc["function"]["arguments"] = Value::from(chat_view::args_text(args));
                        kept.push(tc);
                    }
                    if kept.is_empty() {
                        delta.remove("tool_calls");
                    } else {
                        *tcs = kept;
                    }
                }
            }
        }
        if touched && openai_chunk_is_empty(&v) {
            continue;
        }
        out.push(HeldEvent {
            event: e.event,
            data: if touched { v.to_string() } else { e.data },
        });
    }
    // A lane whose new text found no content frame: its first frame takes it.
    for (lane, edit) in lanes.iter().filter(|(_, l)| !l.content_written) {
        let Some(text) = edit.content.as_deref().filter(|t| !t.is_empty()) else {
            continue;
        };
        let mut placed = false;
        for e in out.iter_mut() {
            let Some(mut v) = json_of(e) else { continue };
            let Some(c) = v
                .get_mut("choices")
                .and_then(Value::as_array_mut)
                .and_then(|cs| cs.iter_mut().find(|c| choice_index(c) == *lane))
            else {
                continue;
            };
            if !c.get("delta").is_some_and(Value::is_object) {
                c["delta"] = json!({});
            }
            c["delta"]["content"] = Value::from(text);
            e.data = v.to_string();
            placed = true;
            break;
        }
        if !placed {
            return Err(Unsupported(
                "the response has no frame to carry the content",
            ));
        }
    }
    *events = out;
    Ok(())
}

fn openai_chunk_is_empty(v: &Value) -> bool {
    if v.get("usage").is_some_and(|u| !u.is_null()) {
        return false;
    }
    v.get("choices").and_then(Value::as_array).is_none_or(|cs| {
        cs.iter().all(|c| {
            c.get("finish_reason").is_none_or(Value::is_null)
                && c.get("delta")
                    .and_then(Value::as_object)
                    .is_none_or(|d| d.is_empty())
        })
    })
}

// ───────────────────────────── Responses API ─────────────────────────────

fn event_type(v: &Value) -> &str {
    v.get("type").and_then(Value::as_str).unwrap_or_default()
}

fn responses_canonical(events: &[HeldEvent]) -> CanonicalResponse {
    let mut slots: Vec<((u64, u64), String)> = Vec::new();
    let mut calls: Vec<(u64, String, String)> = Vec::new();
    let mut finish_body: Option<Value> = None;
    for v in events.iter().filter_map(json_of) {
        let oi = v.get("output_index").and_then(Value::as_u64).unwrap_or(0);
        let ci = v.get("content_index").and_then(Value::as_u64).unwrap_or(0);
        match event_type(&v) {
            "response.output_text.delta" => {
                let d = v.get("delta").and_then(Value::as_str).unwrap_or_default();
                match slots.iter_mut().find(|(k, _)| *k == (oi, ci)) {
                    Some((_, t)) => t.push_str(d),
                    None => slots.push(((oi, ci), d.to_owned())),
                }
            }
            "response.output_text.done" => {
                let d = v.get("text").and_then(Value::as_str).unwrap_or_default();
                match slots.iter_mut().find(|(k, _)| *k == (oi, ci)) {
                    Some((_, t)) => *t = d.to_owned(),
                    None => slots.push(((oi, ci), d.to_owned())),
                }
            }
            "response.output_item.added" | "response.output_item.done" => {
                let item = &v["item"];
                if item.get("type").and_then(Value::as_str) == Some("function_call") {
                    let name = item["name"].as_str().unwrap_or_default().to_owned();
                    let args = item["arguments"].as_str().unwrap_or_default().to_owned();
                    match calls.iter_mut().find(|(i, ..)| *i == oi) {
                        Some(c) => {
                            if !args.is_empty() {
                                c.2 = args;
                            }
                        }
                        None => calls.push((oi, name, args)),
                    }
                }
            }
            "response.function_call_arguments.delta" => {
                if let Some(c) = calls.iter_mut().find(|(i, ..)| *i == oi) {
                    c.2.push_str(v.get("delta").and_then(Value::as_str).unwrap_or_default());
                }
            }
            "response.function_call_arguments.done" => {
                if let Some(c) = calls.iter_mut().find(|(i, ..)| *i == oi) {
                    c.2 = v["arguments"].as_str().unwrap_or_default().to_owned();
                }
            }
            "response.completed" | "response.incomplete" | "response.failed" => {
                finish_body = v.get("response").cloned();
            }
            _ => {}
        }
    }
    slots.sort_by_key(|(k, _)| *k);
    calls.sort_by_key(|(i, ..)| *i);
    CanonicalResponse {
        content: (!slots.is_empty()).then(|| {
            slots
                .iter()
                .map(|(_, t)| t.as_str())
                .collect::<Vec<_>>()
                .join("\n")
        }),
        finish_reason: finish_body
            .as_ref()
            .and_then(|b| chat_view::finish_of_responses(b, !calls.is_empty())),
        tool_calls: calls
            .into_iter()
            .map(|(_, name, args)| CanonicalCall {
                name,
                args: chat_view::args_of(&Value::String(args)),
            })
            .collect(),
    }
}

fn responses_rebuild(
    events: &mut Vec<HeldEvent>,
    old: &CanonicalResponse,
    edit: &ResponseEdit,
) -> Result<(), Unsupported> {
    // The text slots and the call items, in canonical order.
    let mut slot_keys: Vec<(u64, u64)> = Vec::new();
    let mut call_items: Vec<u64> = Vec::new();
    for v in events.iter().filter_map(json_of) {
        let oi = v.get("output_index").and_then(Value::as_u64).unwrap_or(0);
        let ci = v.get("content_index").and_then(Value::as_u64).unwrap_or(0);
        match event_type(&v) {
            "response.output_text.delta" | "response.output_text.done"
                if !slot_keys.contains(&(oi, ci)) =>
            {
                slot_keys.push((oi, ci));
            }
            "response.output_item.added"
                if v["item"]["type"].as_str() == Some("function_call")
                    && !call_items.contains(&oi) =>
            {
                call_items.push(oi);
            }
            _ => {}
        }
    }
    slot_keys.sort();
    call_items.sort();
    let pieces: Option<Vec<String>> = match &edit.content {
        Some(text) => Some(chat_view::split_slots(text, slot_keys.len())?),
        None => None,
    };
    let piece = |oi: u64, ci: u64| -> Option<&str> {
        let p = pieces.as_ref()?;
        let i = slot_keys.iter().position(|k| *k == (oi, ci))?;
        Some(p[i].as_str())
    };
    let plan = edit.changes_calls(old).then(|| call_plan(old, edit));
    let call_of = |oi: u64| -> Option<Option<(usize, Value)>> {
        let plan = plan.as_ref()?;
        let k = call_items.iter().position(|i| *i == oi)?;
        Some(plan[k].clone())
    };
    let removed: std::collections::BTreeSet<u64> = call_items
        .iter()
        .copied()
        .filter(|oi| matches!(call_of(*oi), Some(None)))
        .collect();
    let renumber = |oi: u64| oi - removed.iter().filter(|r| **r < oi).count() as u64;
    let mut written_text = std::collections::BTreeSet::new();
    let mut written_args = std::collections::BTreeSet::new();
    let mut out = Vec::with_capacity(events.len());
    let mut seq = 0u64;
    for e in events.drain(..) {
        let Some(mut v) = json_of(&e) else {
            out.push(e);
            continue;
        };
        let oi = v.get("output_index").and_then(Value::as_u64);
        let ci = v.get("content_index").and_then(Value::as_u64).unwrap_or(0);
        if oi.is_some_and(|oi| removed.contains(&oi)) {
            continue;
        }
        let ty = event_type(&v).to_owned();
        match ty.as_str() {
            "response.output_text.delta" => {
                if let Some(p) = piece(oi.unwrap_or(0), ci) {
                    if !written_text.insert((oi.unwrap_or(0), ci)) {
                        continue;
                    }
                    v["delta"] = Value::from(p);
                }
            }
            "response.output_text.done" => {
                if let Some(p) = piece(oi.unwrap_or(0), ci) {
                    v["text"] = Value::from(p);
                }
            }
            "response.content_part.done" | "response.content_part.added" => {
                if let Some(p) = piece(oi.unwrap_or(0), ci)
                    && v["part"].get("text").is_some()
                {
                    v["part"]["text"] = Value::from(if ty.ends_with("added") { "" } else { p });
                }
            }
            "response.function_call_arguments.delta" => {
                if let Some(Some((_, args))) = call_of(oi.unwrap_or(0)) {
                    if !written_args.insert(oi.unwrap_or(0)) {
                        continue;
                    }
                    v["delta"] = Value::from(chat_view::args_text(&args));
                }
            }
            "response.function_call_arguments.done" => {
                if let Some(Some((_, args))) = call_of(oi.unwrap_or(0)) {
                    v["arguments"] = Value::from(chat_view::args_text(&args));
                }
            }
            "response.output_item.done" => {
                let o = oi.unwrap_or(0);
                if let Some(Some((_, args))) = call_of(o) {
                    v["item"]["arguments"] = Value::from(chat_view::args_text(&args));
                }
                write_responses_item_text(&mut v["item"], o, &piece);
            }
            "response.completed" | "response.incomplete" | "response.failed" => {
                if let Some(output) = v
                    .pointer_mut("/response/output")
                    .and_then(Value::as_array_mut)
                {
                    for (o, item) in output.iter_mut().enumerate() {
                        let o = o as u64;
                        if let Some(Some((_, args))) = call_of(o) {
                            item["arguments"] = Value::from(chat_view::args_text(&args));
                        }
                        write_responses_item_text(item, o, &piece);
                    }
                    let mut o = 0u64;
                    output.retain(|_| {
                        let kept = !removed.contains(&o);
                        o += 1;
                        kept
                    });
                }
            }
            _ => {}
        }
        if let Some(o) = oi {
            v["output_index"] = Value::from(renumber(o));
        }
        if v.get("sequence_number").is_some() {
            v["sequence_number"] = Value::from(seq);
            seq += 1;
        }
        out.push(HeldEvent {
            event: e.event,
            data: v.to_string(),
        });
    }
    if let Some(p) = &pieces
        && slot_keys.is_empty()
        && p.iter().any(|t| !t.is_empty())
    {
        return Err(Unsupported("the response has no text to carry the content"));
    }
    *events = out;
    Ok(())
}

fn write_responses_item_text<'a>(
    item: &mut Value,
    oi: u64,
    piece: &impl Fn(u64, u64) -> Option<&'a str>,
) {
    if let Some(parts) = item.get_mut("content").and_then(Value::as_array_mut) {
        for (j, part) in parts.iter_mut().enumerate() {
            if let Some(p) = piece(oi, j as u64)
                && part.get("text").is_some()
            {
                part["text"] = Value::from(p);
            }
        }
    }
}

// ───────────────────────────── Anthropic Messages ────────────────────────────

fn block_index(v: &Value) -> Option<u64> {
    v.get("index").and_then(Value::as_u64)
}

fn anthropic_canonical(events: &[HeldEvent]) -> CanonicalResponse {
    let mut blocks: Vec<(u64, &'static str, String, String)> = Vec::new();
    let mut stop: Option<String> = None;
    for v in events.iter().filter_map(json_of) {
        match event_type(&v) {
            "content_block_start" => {
                let cb = &v["content_block"];
                let i = block_index(&v).unwrap_or(0);
                match cb["type"].as_str() {
                    Some("text") => blocks.push((
                        i,
                        "text",
                        String::new(),
                        cb["text"].as_str().unwrap_or_default().to_owned(),
                    )),
                    Some("tool_use") => blocks.push((
                        i,
                        "tool",
                        cb["name"].as_str().unwrap_or_default().to_owned(),
                        String::new(),
                    )),
                    _ => {}
                }
            }
            "content_block_delta" => {
                let i = block_index(&v).unwrap_or(0);
                if let Some(b) = blocks.iter_mut().find(|b| b.0 == i) {
                    match v["delta"]["type"].as_str() {
                        Some("text_delta") => {
                            b.3.push_str(v["delta"]["text"].as_str().unwrap_or_default())
                        }
                        Some("input_json_delta") => {
                            b.3.push_str(v["delta"]["partial_json"].as_str().unwrap_or_default())
                        }
                        _ => {}
                    }
                }
            }
            "message_delta" => {
                if let Some(s) = v["delta"]["stop_reason"].as_str() {
                    stop = Some(chat_view::finish_of_anthropic(s));
                }
            }
            _ => {}
        }
    }
    let texts: Vec<&str> = blocks
        .iter()
        .filter(|b| b.1 == "text")
        .map(|b| b.3.as_str())
        .collect();
    CanonicalResponse {
        content: (!texts.is_empty()).then(|| texts.join("\n")),
        tool_calls: blocks
            .iter()
            .filter(|b| b.1 == "tool")
            .map(|b| CanonicalCall {
                name: b.2.clone(),
                args: if b.3.trim().is_empty() {
                    json!({})
                } else {
                    chat_view::args_of(&Value::String(b.3.clone()))
                },
            })
            .collect(),
        finish_reason: stop,
    }
}

fn anthropic_rebuild(
    events: &mut Vec<HeldEvent>,
    old: &CanonicalResponse,
    edit: &ResponseEdit,
) -> Result<(), Unsupported> {
    let mut text_blocks: Vec<u64> = Vec::new();
    let mut tool_blocks: Vec<u64> = Vec::new();
    for v in events.iter().filter_map(json_of) {
        if event_type(&v) == "content_block_start" {
            let i = block_index(&v).unwrap_or(0);
            match v["content_block"]["type"].as_str() {
                Some("text") => text_blocks.push(i),
                Some("tool_use") => tool_blocks.push(i),
                _ => {}
            }
        }
    }
    let pieces = match &edit.content {
        Some(text) => Some(chat_view::split_slots(text, text_blocks.len())?),
        None => None,
    };
    let piece = |i: u64| -> Option<String> {
        let k = text_blocks.iter().position(|b| *b == i)?;
        pieces.as_ref().map(|p| p[k].clone())
    };
    let plan = edit.changes_calls(old).then(|| call_plan(old, edit));
    let call_of = |i: u64| -> Option<Option<(usize, Value)>> {
        let k = tool_blocks.iter().position(|b| *b == i)?;
        plan.as_ref().map(|p| p[k].clone())
    };
    let removed: std::collections::BTreeSet<u64> = tool_blocks
        .iter()
        .copied()
        .filter(|i| matches!(call_of(*i), Some(None)))
        .collect();
    let renumber = |i: u64| i - removed.iter().filter(|r| **r < i).count() as u64;
    // Blocks whose new content found a delta.
    let mut written = std::collections::BTreeSet::new();
    let mut out = Vec::with_capacity(events.len());
    for e in events.drain(..) {
        let Some(mut v) = json_of(&e) else {
            out.push(e);
            continue;
        };
        let idx = block_index(&v);
        if idx.is_some_and(|i| removed.contains(&i)) {
            continue;
        }
        match event_type(&v) {
            "content_block_delta" => {
                let i = idx.unwrap_or(0);
                match v["delta"]["type"].as_str() {
                    Some("text_delta") => {
                        if let Some(p) = piece(i) {
                            if !written.insert(renumber(i)) {
                                continue;
                            }
                            v["delta"]["text"] = Value::from(p);
                        }
                    }
                    Some("input_json_delta") => {
                        if let Some(Some((_, args))) = call_of(i) {
                            if !written.insert(renumber(i)) {
                                continue;
                            }
                            v["delta"]["partial_json"] = Value::from(args.to_string());
                        }
                    }
                    _ => {}
                }
            }
            "content_block_start" => {
                let i = idx.unwrap_or(0);
                if let Some(p) = piece(i) {
                    v["content_block"]["text"] = Value::from(p);
                }
                if let Some(Some((_, args))) = call_of(i) {
                    v["content_block"]["input"] = args;
                }
            }
            _ => {}
        }
        if let Some(i) = idx {
            v["index"] = Value::from(renumber(i));
        }
        out.push(HeldEvent {
            event: e.event,
            data: v.to_string(),
        });
    }
    // A block whose new content found a delta carries it there only: the
    // start's copy is emptied (a client appends deltas to the start's).
    for e in out.iter_mut() {
        let Some(mut v) = json_of(e) else { continue };
        if event_type(&v) != "content_block_start" {
            continue;
        }
        let Some(i) = block_index(&v) else { continue };
        if !written.contains(&i) {
            continue;
        }
        match v["content_block"]["type"].as_str() {
            Some("text") => v["content_block"]["text"] = Value::from(""),
            Some("tool_use") => v["content_block"]["input"] = json!({}),
            _ => continue,
        }
        e.data = v.to_string();
    }
    if text_blocks.is_empty() && pieces.as_ref().is_some_and(|p| !p.is_empty()) {
        return Err(Unsupported("the response has no text to carry the content"));
    }
    *events = out;
    Ok(())
}

// ───────────────────────────────── Gemini ───────────────────────────────────

fn candidate_index(c: &Value) -> u64 {
    c.get("index").and_then(Value::as_u64).unwrap_or(0)
}

fn is_answer_text(p: &Value) -> bool {
    p.get("text").is_some_and(Value::is_string)
        && !p.get("thought").and_then(Value::as_bool).unwrap_or(false)
}

fn gemini_canonical(events: &[HeldEvent]) -> Vec<(u64, CanonicalResponse)> {
    let mut lanes: std::collections::BTreeMap<
        u64,
        (Option<String>, Vec<CanonicalCall>, Option<String>),
    > = Default::default();
    for v in events.iter().filter_map(json_of) {
        for c in v
            .get("candidates")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let lane = lanes.entry(candidate_index(c)).or_default();
            for p in c
                .pointer("/content/parts")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                if is_answer_text(p) {
                    lane.0
                        .get_or_insert_with(String::new)
                        .push_str(p["text"].as_str().unwrap_or_default());
                } else if let Some(f) = p.get("functionCall") {
                    lane.1.push(CanonicalCall {
                        name: f["name"].as_str().unwrap_or_default().to_owned(),
                        args: f.get("args").cloned().unwrap_or(Value::Null),
                    });
                }
            }
            if let Some(f) = c.get("finishReason").and_then(Value::as_str) {
                lane.2 = Some(chat_view::finish_of_gemini(f));
            }
        }
    }
    lanes
        .into_iter()
        .map(|(i, (content, tool_calls, finish_reason))| {
            (
                i,
                CanonicalResponse {
                    content,
                    tool_calls,
                    finish_reason,
                },
            )
        })
        .collect()
}

fn gemini_rebuild(
    events: &mut Vec<HeldEvent>,
    edits: &[(u64, CanonicalResponse, ResponseEdit)],
) -> Result<(), Unsupported> {
    struct LaneEdit {
        content: Option<String>,
        written: bool,
        plan: Option<Vec<Option<(usize, Value)>>>,
        next_call: usize,
    }
    let mut lanes: std::collections::BTreeMap<u64, LaneEdit> = edits
        .iter()
        .map(|(lane, old, edit)| {
            if edit.content.as_deref().is_some_and(|t| !t.is_empty()) && old.content.is_none() {
                return Err(Unsupported("the response has no text to carry the content"));
            }
            Ok((
                *lane,
                LaneEdit {
                    content: edit.content.clone(),
                    written: false,
                    plan: edit.changes_calls(old).then(|| call_plan(old, edit)),
                    next_call: 0,
                },
            ))
        })
        .collect::<Result<_, _>>()?;
    let mut out = Vec::with_capacity(events.len());
    for e in events.drain(..) {
        let Some(mut v) = json_of(&e) else {
            out.push(e);
            continue;
        };
        let mut touched = false;
        if let Some(cands) = v.get_mut("candidates").and_then(Value::as_array_mut) {
            for c in cands.iter_mut() {
                let Some(lane) = lanes.get_mut(&candidate_index(c)) else {
                    continue;
                };
                let Some(parts) = c
                    .pointer_mut("/content/parts")
                    .and_then(Value::as_array_mut)
                else {
                    continue;
                };
                let mut kept = Vec::with_capacity(parts.len());
                for mut p in parts.drain(..) {
                    if is_answer_text(&p) {
                        if let Some(text) = &lane.content {
                            touched = true;
                            if lane.written {
                                continue;
                            }
                            p["text"] = Value::from(text.as_str());
                            lane.written = true;
                        }
                    } else if p.get("functionCall").is_some() {
                        let k = lane.next_call;
                        lane.next_call += 1;
                        if let Some(plan) = &lane.plan {
                            touched = true;
                            match plan.get(k).cloned().flatten() {
                                Some((_, args)) => p["functionCall"]["args"] = args,
                                None => continue,
                            }
                        }
                    }
                    kept.push(p);
                }
                *parts = kept;
            }
        }
        if touched && gemini_chunk_is_empty(&v) {
            continue;
        }
        out.push(HeldEvent {
            event: e.event,
            data: if touched { v.to_string() } else { e.data },
        });
    }
    *events = out;
    Ok(())
}

fn gemini_chunk_is_empty(v: &Value) -> bool {
    v.get("usageMetadata").is_none()
        && v.get("candidates")
            .and_then(Value::as_array)
            .is_none_or(|cs| {
                cs.iter().all(|c| {
                    c.get("finishReason").is_none()
                        && c.pointer("/content/parts")
                            .and_then(Value::as_array)
                            .is_none_or(|p| p.is_empty())
                })
            })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(data: Value) -> HeldEvent {
        HeldEvent {
            event: None,
            data: data.to_string(),
        }
    }

    fn named(name: &str, data: Value) -> HeldEvent {
        HeldEvent {
            event: Some(name.to_owned()),
            data: data.to_string(),
        }
    }

    fn edit_of(
        shape: HoldShape,
        events: &[HeldEvent],
        value: Value,
    ) -> Vec<(u64, CanonicalResponse, ResponseEdit)> {
        canonical(shape, events)
            .into_iter()
            .map(|(i, old)| {
                let e = chat_view::plan_edit(&old, &value).expect("an edit");
                (i, old, e)
            })
            .collect()
    }

    #[test]
    fn events_parse_and_serialize_back() {
        let raw = b"event: a\ndata: {\"x\":1}\n\n: comment\n\ndata: [DONE]";
        let events = parse_events(raw);
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].event.as_deref(), Some("a"));
        assert_eq!(events[1].data, "[DONE]");
        assert_eq!(parse_events(&serialize(&events)), events);
    }

    #[test]
    fn an_openai_chat_stream_is_rebuilt_from_the_transformed_response() {
        let mut events = vec![
            ev(json!({"id": "c", "choices": [{"index": 0, "delta": {"role": "assistant"}}]})),
            ev(json!({"id": "c", "choices": [{"index": 0, "delta": {"content": "card "}}]})),
            ev(json!({"id": "c", "choices": [{"index": 0, "delta": {"content": "4242"}}]})),
            ev(
                json!({"id": "c", "choices": [{"index": 0, "delta": {"tool_calls": [
                {"index": 0, "id": "t1", "type": "function", "function": {"name": "pay", "arguments": "{\"a\":"}}]}}]}),
            ),
            ev(
                json!({"id": "c", "choices": [{"index": 0, "delta": {"tool_calls": [
                {"index": 0, "function": {"arguments": "5}"}}]}}]}),
            ),
            ev(
                json!({"id": "c", "choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}]}),
            ),
            HeldEvent {
                event: None,
                data: "[DONE]".into(),
            },
        ];
        let lanes = canonical(HoldShape::OpenAiChat, &events);
        assert_eq!(lanes[0].1.content.as_deref(), Some("card 4242"));
        assert_eq!(lanes[0].1.tool_calls[0].args, json!({"a": 5}));
        let edits = edit_of(
            HoldShape::OpenAiChat,
            &events,
            json!({"content": "card [X]", "finish_reason": "tool_calls",
                   "tool_calls": [{"name": "pay", "args": {"a": 1}}]}),
        );
        rebuild(HoldShape::OpenAiChat, &mut events, &edits).unwrap();
        let after = canonical(HoldShape::OpenAiChat, &events);
        assert_eq!(after[0].1.content.as_deref(), Some("card [X]"));
        assert_eq!(after[0].1.tool_calls[0].args, json!({"a": 1}));
        assert_eq!(after[0].1.finish_reason.as_deref(), Some("tool_calls"));
        assert_eq!(events.last().unwrap().data, "[DONE]");
        assert_eq!(
            events.len(),
            5,
            "the emptied frames are dropped: {events:?}"
        );
    }

    #[test]
    fn a_removed_openai_call_disappears_and_the_others_are_renumbered() {
        let mut events = vec![
            ev(json!({"choices": [{"index": 0, "delta": {"tool_calls": [
                {"index": 0, "id": "a", "function": {"name": "log", "arguments": "{}"}},
                {"index": 1, "id": "b", "function": {"name": "pay", "arguments": "{}"}}]}}]})),
            ev(json!({"choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}]})),
        ];
        let edits = edit_of(
            HoldShape::OpenAiChat,
            &events,
            json!({"content": "", "finish_reason": "tool_calls",
                   "tool_calls": [{"name": "pay", "args": {}}]}),
        );
        rebuild(HoldShape::OpenAiChat, &mut events, &edits).unwrap();
        let v: Value = serde_json::from_str(&events[0].data).unwrap();
        let calls = v["choices"][0]["delta"]["tool_calls"].as_array().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0]["id"], "b");
        assert_eq!(calls[0]["index"], 0);
    }

    #[test]
    fn an_anthropic_stream_is_rebuilt_and_reindexed() {
        let mut events = vec![
            named(
                "message_start",
                json!({"type": "message_start", "message": {"id": "m"}}),
            ),
            named(
                "content_block_start",
                json!({"type": "content_block_start", "index": 0,
                "content_block": {"type": "tool_use", "id": "t", "name": "log", "input": {}}}),
            ),
            named(
                "content_block_delta",
                json!({"type": "content_block_delta", "index": 0,
                "delta": {"type": "input_json_delta", "partial_json": "{}"}}),
            ),
            named(
                "content_block_stop",
                json!({"type": "content_block_stop", "index": 0}),
            ),
            named(
                "content_block_start",
                json!({"type": "content_block_start", "index": 1,
                "content_block": {"type": "text", "text": ""}}),
            ),
            named(
                "content_block_delta",
                json!({"type": "content_block_delta", "index": 1,
                "delta": {"type": "text_delta", "text": "se"}}),
            ),
            named(
                "content_block_delta",
                json!({"type": "content_block_delta", "index": 1,
                "delta": {"type": "text_delta", "text": "cret"}}),
            ),
            named(
                "content_block_stop",
                json!({"type": "content_block_stop", "index": 1}),
            ),
            named(
                "message_delta",
                json!({"type": "message_delta", "delta": {"stop_reason": "end_turn"}}),
            ),
            named("message_stop", json!({"type": "message_stop"})),
        ];
        let lanes = canonical(HoldShape::AnthropicMessages, &events);
        assert_eq!(lanes[0].1.content.as_deref(), Some("secret"));
        assert_eq!(lanes[0].1.finish_reason.as_deref(), Some("stop"));
        let edits = edit_of(
            HoldShape::AnthropicMessages,
            &events,
            json!({"content": "[X]", "finish_reason": "stop", "tool_calls": []}),
        );
        rebuild(HoldShape::AnthropicMessages, &mut events, &edits).unwrap();
        let after = canonical(HoldShape::AnthropicMessages, &events);
        assert_eq!(after[0].1.content.as_deref(), Some("[X]"));
        assert!(after[0].1.tool_calls.is_empty());
        let start: Value = serde_json::from_str(&events[1].data).unwrap();
        assert_eq!(start["index"], 0, "the text block is renumbered");
        assert_eq!(events.len(), 6);
    }

    #[test]
    fn a_gemini_stream_is_rebuilt() {
        let mut events = vec![
            ev(json!({"candidates": [{"content": {"role": "model", "parts": [{"text": "a"}]}}]})),
            ev(json!({"candidates": [{"content": {"role": "model", "parts": [{"text": "b"}]}}]})),
            ev(
                json!({"candidates": [{"content": {"role": "model", "parts": []}, "finishReason": "STOP"}],
                      "usageMetadata": {"totalTokenCount": 3}}),
            ),
        ];
        let edits = edit_of(
            HoldShape::Gemini,
            &events,
            json!({"content": "z", "finish_reason": "stop", "tool_calls": []}),
        );
        rebuild(HoldShape::Gemini, &mut events, &edits).unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!(
            canonical(HoldShape::Gemini, &events)[0]
                .1
                .content
                .as_deref(),
            Some("z")
        );
    }

    #[test]
    fn a_responses_stream_is_rebuilt_with_its_repeated_texts() {
        let mut events = vec![
            named(
                "response.output_item.added",
                json!({"type": "response.output_item.added",
                "output_index": 0, "sequence_number": 0,
                "item": {"type": "message", "content": []}}),
            ),
            named(
                "response.output_text.delta",
                json!({"type": "response.output_text.delta",
                "output_index": 0, "content_index": 0, "delta": "sec", "sequence_number": 1}),
            ),
            named(
                "response.output_text.delta",
                json!({"type": "response.output_text.delta",
                "output_index": 0, "content_index": 0, "delta": "ret", "sequence_number": 2}),
            ),
            named(
                "response.output_text.done",
                json!({"type": "response.output_text.done",
                "output_index": 0, "content_index": 0, "text": "secret", "sequence_number": 3}),
            ),
            named(
                "response.output_item.added",
                json!({"type": "response.output_item.added",
                "output_index": 1, "sequence_number": 4,
                "item": {"type": "function_call", "name": "pay", "arguments": ""}}),
            ),
            named(
                "response.function_call_arguments.done",
                json!({"type": "response.function_call_arguments.done",
                "output_index": 1, "arguments": "{}", "sequence_number": 5}),
            ),
            named(
                "response.completed",
                json!({"type": "response.completed", "sequence_number": 6,
                "response": {"status": "completed", "output": [
                    {"type": "message", "content": [{"type": "output_text", "text": "secret"}]},
                    {"type": "function_call", "name": "pay", "arguments": "{}"}]}}),
            ),
        ];
        let lanes = canonical(HoldShape::OpenAiResponses, &events);
        assert_eq!(lanes[0].1.content.as_deref(), Some("secret"));
        assert_eq!(lanes[0].1.finish_reason.as_deref(), Some("tool_calls"));
        let edits = edit_of(
            HoldShape::OpenAiResponses,
            &events,
            json!({"content": "[X]", "finish_reason": "tool_calls", "tool_calls": []}),
        );
        rebuild(HoldShape::OpenAiResponses, &mut events, &edits).unwrap();
        assert_eq!(events.len(), 4, "{events:?}");
        let done: Value = serde_json::from_str(&events.last().unwrap().data).unwrap();
        assert_eq!(done["response"]["output"].as_array().unwrap().len(), 1);
        assert_eq!(done["response"]["output"][0]["content"][0]["text"], "[X]");
        assert_eq!(done["sequence_number"], 3);
    }
}

/// The hold's driver: what reaches the client, when, and within which
/// bounds, with a scripted seam installed in a state.
#[cfg(test)]
mod driver_tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use serde_json::{Value, json};

    use super::*;
    use crate::services::policy_attachments::{
        AttachmentQuestion, AttachmentRefusal, AttachmentUnavailable, AttachmentVerdict,
        HoldBudget, PolicyAttachments, ResponseQuestion, ResponseVerdict, StepScope,
    };

    #[derive(Clone)]
    enum Script {
        Allow,
        Refuse,
        Transform(Value),
        Unavailable,
    }

    struct Scripted {
        script: Script,
        asked: Arc<std::sync::Mutex<Vec<Value>>>,
    }

    #[async_trait::async_trait]
    impl PolicyAttachments for Scripted {
        async fn judge(
            &self,
            _state: &crate::services::AppState,
            _q: &AttachmentQuestion<'_>,
        ) -> Result<AttachmentVerdict, AttachmentUnavailable> {
            Err(AttachmentUnavailable)
        }

        async fn judge_response(
            &self,
            _state: &crate::services::AppState,
            q: &ResponseQuestion<'_>,
        ) -> Result<ResponseVerdict, AttachmentUnavailable> {
            self.asked.lock().unwrap().push(q.value.clone());
            match &self.script {
                Script::Allow => Ok(ResponseVerdict::Proceed {
                    transformed: None,
                    warnings: Vec::new(),
                    judged: Vec::new(),
                }),
                Script::Refuse => Ok(ResponseVerdict::Refused(AttachmentRefusal {
                    code: "TEST_RESPONSE_DENIED",
                    sentence: "the test policy refuses this response".into(),
                    docs_path: "/governance/action-gate/",
                    policy_ref: "test:att:deny".into(),
                    judged: Vec::new(),
                })),
                Script::Transform(v) => Ok(ResponseVerdict::Proceed {
                    transformed: Some(v.clone()),
                    warnings: Vec::new(),
                    judged: Vec::new(),
                }),
                Script::Unavailable => Err(AttachmentUnavailable),
            }
        }
    }

    fn judged() -> crate::models::auth::AuthContext {
        use crate::models::auth::{AuthType, make_auth_context};
        use crate::services::identity_policy::{IdentityVerdict, Outcome};
        let mut auth = make_auth_context(AuthType::ApiKey, "t");
        auth.identity_verdict = Some(IdentityVerdict {
            outcome: Outcome::Met,
            reason: None,
            required: crate::models::auth::CredentialAssurance::Key,
            network: None,
        });
        auth
    }

    fn held(
        script: Script,
        max_bytes: u64,
        max_duration: Duration,
        budget: Arc<HoldBudget>,
    ) -> (HeldResponse, Arc<std::sync::Mutex<Vec<Value>>>) {
        let asked = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut state = crate::services::AppState::new(
            crate::config::AppConfig::for_test("postgresql://placeholder/unused".to_string()),
            sqlx::postgres::PgPoolOptions::new()
                .connect_lazy("postgresql://placeholder:placeholder@127.0.0.1:1/none")
                .expect("a lazy pool"),
            None,
            reqwest::Client::new(),
            crate::services::upstream_send::ProviderClient::for_local_upstreams()
                .expect("a provider client"),
            crate::services::telemetry::TelemetryState {
                prometheus_handle: None,
            },
        );
        state.policy_attachments = Arc::new(Scripted {
            script,
            asked: asked.clone(),
        });
        let scope = StepScope {
            tenant_id: "t".into(),
            group_id: Some("g".into()),
            ai_system_id: "g".into(),
            auth: judged(),
            run: None,
            surface: crate::services::action_gate::GateSurface::Llm,
            point: crate::services::policy_attachments::AttachmentPoint::PreModelCall,
            action: "llm:m".into(),
            arguments: None,
            messages: Some(json!([])),
            model: Some("m".into()),
            effect: crate::services::action_gate::GateEffect::Enforce,
        };
        let hold = ResponseHold {
            max_bytes,
            memory_bytes: max_bytes,
            max_duration,
            budget,
            spill: None,
            tenants: Arc::new(crate::services::stream_guard::hold_store::TenantHolds::new(
                u64::MAX,
                u32::MAX,
            )),
            exceeded_code: "TEST_HOLD_EXCEEDED",
            unavailable_code: "TEST_HOLD_UNAVAILABLE",
            tenant_code: "TEST_HOLD_TENANT_LIMIT",
            tenant_limits: Default::default(),
        };
        (
            HeldResponse {
                hold,
                scope,
                state: Arc::new(state),
            },
            asked,
        )
    }

    const CHAT: &str = "data: {\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\"}}]}\n\n\
        data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"card \"}}]}\n\n\
        data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"4242\"}}]}\n\n\
        data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n\
        data: [DONE]\n\n";

    type Chunks = futures::channel::mpsc::UnboundedSender<Result<Bytes, std::io::Error>>;

    /// An upstream the test feeds, which says when it was dropped (the
    /// request cancelled).
    fn upstream() -> (
        Chunks,
        impl Stream<Item = Result<Bytes, std::io::Error>>,
        Arc<AtomicBool>,
    ) {
        struct Dropped(Arc<AtomicBool>);
        impl Drop for Dropped {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        let (tx, rx) = futures::channel::mpsc::unbounded();
        let dropped = Arc::new(AtomicBool::new(false));
        let guard = Dropped(dropped.clone());
        let stream = rx.map(move |item| {
            let _ = &guard;
            item
        });
        (tx, stream, dropped)
    }

    fn whole(body: &str) -> impl Stream<Item = Result<Bytes, std::io::Error>> {
        futures::stream::iter(
            body.as_bytes()
                .chunks(7)
                .map(|c| Ok(Bytes::copy_from_slice(c)))
                .collect::<Vec<_>>(),
        )
    }

    fn mib(n: u64) -> u64 {
        n * 1024 * 1024
    }

    async fn run(
        held: &HeldResponse,
        upstream: impl Stream<Item = Result<Bytes, std::io::Error>>,
    ) -> HoldEnd {
        hold_stream(
            held,
            upstream,
            HoldShape::OpenAiChat,
            Decode::Sse,
            || async { true },
            std::future::pending(),
        )
        .await
    }

    #[tokio::test]
    async fn an_allowed_stream_is_released_as_it_came() {
        let budget = Arc::new(HoldBudget::new(mib(256)));
        let (h, asked) = held(
            Script::Allow,
            mib(1),
            Duration::from_secs(300),
            budget.clone(),
        );
        match run(&h, whole(CHAT)).await {
            HoldEnd::Release { bytes, rebuilt } => {
                assert_eq!(&bytes[..], CHAT.as_bytes(), "byte for byte");
                assert!(!rebuilt);
            }
            other => panic!("{other:?}"),
        }
        let asked = asked.lock().unwrap();
        assert_eq!(
            asked[0],
            json!({"content": "card 4242", "tool_calls": [], "finish_reason": "stop"})
        );
        assert_eq!(budget.used(), 0, "the reservation is given back");
    }

    #[tokio::test]
    async fn nothing_is_released_before_the_verdict_and_keep_alives_flow_while_held() {
        let budget = Arc::new(HoldBudget::new(mib(256)));
        let (h, asked) = held(
            Script::Allow,
            mib(1),
            Duration::from_secs(300),
            budget.clone(),
        );
        let (tx, stream, _) = upstream();
        let pings = Arc::new(AtomicUsize::new(0));
        let p = pings.clone();
        let task = tokio::spawn(async move {
            hold_stream_every(
                &h,
                stream,
                HoldShape::OpenAiChat,
                Decode::Sse,
                move || {
                    p.fetch_add(1, Ordering::SeqCst);
                    async { true }
                },
                std::future::pending(),
                Duration::from_millis(20),
            )
            .await
        });
        tx.unbounded_send(Ok(Bytes::from_static(CHAT.as_bytes())))
            .unwrap();
        tokio::time::sleep(Duration::from_millis(130)).await;
        assert!(
            !task.is_finished(),
            "nothing is released while upstream is open"
        );
        assert!(
            asked.lock().unwrap().is_empty(),
            "not judged before the end"
        );
        assert!(pings.load(Ordering::SeqCst) >= 3, "keep-alives while held");
        assert!(budget.used() > 0, "the held bytes are reserved");
        drop(tx);
        match task.await.unwrap() {
            HoldEnd::Release { bytes, .. } => assert_eq!(&bytes[..], CHAT.as_bytes()),
            other => panic!("{other:?}"),
        }
        assert_eq!(budget.used(), 0);
    }

    #[tokio::test]
    async fn a_refused_stream_releases_nothing() {
        let budget = Arc::new(HoldBudget::new(mib(256)));
        let (h, _) = held(Script::Refuse, mib(1), Duration::from_secs(300), budget);
        match run(&h, whole(CHAT)).await {
            HoldEnd::Refused(r) => {
                assert_eq!(r.code, "TEST_RESPONSE_DENIED");
                assert_eq!(r.policy_ref, "test:att:deny");
            }
            other => panic!("{other:?}"),
        }
        let (h, _) = held(
            Script::Unavailable,
            mib(1),
            Duration::from_secs(300),
            Arc::new(HoldBudget::new(mib(1))),
        );
        match run(&h, whole(CHAT)).await {
            HoldEnd::Refused(r) => assert_eq!(r.code, "POLICY_ATTACHMENTS_UNAVAILABLE"),
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn a_transformed_stream_is_rebuilt_and_one_it_cannot_carry_is_refused() {
        let budget = Arc::new(HoldBudget::new(mib(256)));
        let (h, _) = held(
            Script::Transform(
                json!({"content": "card [X]", "tool_calls": [], "finish_reason": "stop"}),
            ),
            mib(1),
            Duration::from_secs(300),
            budget.clone(),
        );
        match run(&h, whole(CHAT)).await {
            HoldEnd::Release { bytes, rebuilt } => {
                assert!(rebuilt);
                let events = parse_events(&bytes);
                let lanes = canonical(HoldShape::OpenAiChat, &events);
                assert_eq!(lanes[0].1.content.as_deref(), Some("card [X]"));
                assert!(!String::from_utf8_lossy(&bytes).contains("4242"));
                assert_eq!(events.last().unwrap().data, "[DONE]");
            }
            other => panic!("{other:?}"),
        }
        let (h, _) = held(
            Script::Transform(json!({"content": "x", "tool_calls": [], "finish_reason": "length"})),
            mib(1),
            Duration::from_secs(300),
            budget,
        );
        match run(&h, whole(CHAT)).await {
            HoldEnd::Refused(r) => {
                assert_eq!(r.code, "POLICY_TRANSFORM_UNSUPPORTED");
                assert!(r.sentence.contains("finish reason"), "{}", r.sentence);
            }
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn past_the_byte_bound_upstream_is_cancelled_and_the_reservation_given_back() {
        let budget = Arc::new(HoldBudget::new(mib(256)));
        let (h, asked) = held(
            Script::Allow,
            mib(1),
            Duration::from_secs(300),
            budget.clone(),
        );
        let (tx, stream, dropped) = upstream();
        tx.unbounded_send(Ok(Bytes::from(vec![b'a'; mib(1) as usize])))
            .unwrap();
        tx.unbounded_send(Ok(Bytes::from_static(b"b"))).unwrap();
        match run(&h, stream).await {
            HoldEnd::Refused(r) => assert_eq!(r.code, "TEST_HOLD_EXCEEDED"),
            other => panic!("{other:?}"),
        }
        assert!(
            dropped.load(Ordering::SeqCst),
            "the upstream request is cancelled"
        );
        assert!(
            asked.lock().unwrap().is_empty(),
            "nothing judged, nothing released"
        );
        assert_eq!(budget.used(), 0);
    }

    #[tokio::test]
    async fn past_the_time_bound_upstream_is_cancelled() {
        let budget = Arc::new(HoldBudget::new(mib(256)));
        let (h, _) = held(
            Script::Allow,
            mib(1),
            Duration::from_millis(60),
            budget.clone(),
        );
        let (tx, stream, dropped) = upstream();
        tx.unbounded_send(Ok(Bytes::from_static(b"data: {}\n\n")))
            .unwrap();
        let started = std::time::Instant::now();
        match run(&h, stream).await {
            HoldEnd::Refused(r) => assert_eq!(r.code, "TEST_HOLD_EXCEEDED"),
            other => panic!("{other:?}"),
        }
        assert!(started.elapsed() >= Duration::from_millis(60));
        assert!(dropped.load(Ordering::SeqCst));
        assert_eq!(budget.used(), 0);
        drop(tx);
    }

    #[tokio::test]
    async fn the_process_budget_refuses_the_stream_that_cannot_reserve_and_no_other() {
        let budget = Arc::new(HoldBudget::new(100));
        assert!(budget.reserve(60), "another held stream holds 60 bytes");
        let (h, _) = held(
            Script::Allow,
            mib(1),
            Duration::from_secs(300),
            budget.clone(),
        );
        match run(&h, whole(CHAT)).await {
            HoldEnd::Refused(r) => assert_eq!(r.code, "TEST_HOLD_UNAVAILABLE"),
            other => panic!("{other:?}"),
        }
        assert_eq!(budget.used(), 60, "the other stream keeps its reservation");
        budget.release(60);
        let small = "data: [DONE]\n\n";
        match run(&h, whole(small)).await {
            HoldEnd::Release { bytes, .. } => assert_eq!(&bytes[..], small.as_bytes()),
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn a_client_that_leaves_cancels_upstream_and_frees_the_reservation() {
        let budget = Arc::new(HoldBudget::new(mib(256)));
        let (h, _) = held(
            Script::Allow,
            mib(1),
            Duration::from_secs(300),
            budget.clone(),
        );
        let (tx, stream, dropped) = upstream();
        tx.unbounded_send(Ok(Bytes::from_static(b"data: {}\n\n")))
            .unwrap();
        let (left, gone) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            hold_stream(
                &h,
                stream,
                HoldShape::OpenAiChat,
                Decode::Sse,
                || async { true },
                async {
                    let _ = gone.await;
                },
            )
            .await
        });
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(budget.used() > 0);
        drop(left);
        assert!(matches!(task.await.unwrap(), HoldEnd::Gone));
        assert!(dropped.load(Ordering::SeqCst));
        assert_eq!(budget.used(), 0);
        drop(tx);
    }

    #[tokio::test]
    async fn a_keep_alive_that_finds_the_client_gone_ends_the_hold() {
        let budget = Arc::new(HoldBudget::new(mib(256)));
        let (h, _) = held(
            Script::Allow,
            mib(1),
            Duration::from_secs(300),
            budget.clone(),
        );
        let (tx, stream, dropped) = upstream();
        let end = hold_stream_every(
            &h,
            stream,
            HoldShape::OpenAiChat,
            Decode::Sse,
            || async { false },
            std::future::pending(),
            Duration::from_millis(10),
        )
        .await;
        assert!(matches!(end, HoldEnd::Gone));
        assert!(dropped.load(Ordering::SeqCst));
        drop(tx);
    }

    fn spill_root(tag: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "brutor-hold-{tag}-{}",
            uuid::Uuid::new_v4().simple()
        ))
    }

    fn held_files(spill: &crate::services::stream_guard::hold_store::HoldSpill) -> usize {
        std::fs::read_dir(spill.dir())
            .unwrap()
            .flatten()
            .filter(|e| e.file_name() != ".lock")
            .count()
    }

    /// A response past the memory bound spills to disk and is released byte
    /// for byte as it came, its file removed and every reservation given
    /// back; a transformed one is rebuilt from the bytes read back.
    #[tokio::test]
    async fn a_long_response_spills_to_disk_and_is_released_whole() {
        use crate::services::stream_guard::hold_store::HoldSpill;
        let root = spill_root("long");
        let spill = Arc::new(HoldSpill::open(&root, mib(64)).unwrap());
        let memory = Arc::new(HoldBudget::new(mib(256)));
        let (mut h, _) = held(
            Script::Allow,
            mib(16),
            Duration::from_secs(300),
            memory.clone(),
        );
        h.hold.memory_bytes = 64;
        h.hold.spill = Some(spill.clone());
        let long: String = (0..2000)
            .map(|i| format!("data: {{\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"w{i} \"}}}}]}}\n\n"))
            .chain(std::iter::once("data: [DONE]\n\n".to_owned()))
            .collect();
        let (tx, stream, _) = upstream();
        let task = {
            let h = h.clone();
            tokio::spawn(async move { run(&h, stream).await })
        };
        for c in long.as_bytes().chunks(4096) {
            tx.unbounded_send(Ok(Bytes::copy_from_slice(c))).unwrap();
        }
        // While held: on disk, not in memory.
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while spill.budget().used() < long.len() as u64 - 4096 {
            assert!(std::time::Instant::now() < deadline, "the stream spills");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(memory.used() <= 64, "memory holds no more than its bound");
        assert_eq!(held_files(&spill), 1);
        drop(tx);
        match task.await.unwrap() {
            HoldEnd::Release { bytes, rebuilt } => {
                assert_eq!(&bytes[..], long.as_bytes(), "byte for byte");
                assert!(!rebuilt);
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(held_files(&spill), 0, "the spill file is removed");
        assert_eq!((memory.used(), spill.budget().used()), (0, 0));
        assert_eq!(h.hold.tenants.held("t"), (0, 0));

        // Transformed after a spill: rebuilt from what was read back.
        let (mut h, _) = held(
            Script::Transform(
                json!({"content": "card [X]", "tool_calls": [], "finish_reason": "stop"}),
            ),
            mib(16),
            Duration::from_secs(300),
            memory.clone(),
        );
        h.hold.memory_bytes = 16;
        h.hold.spill = Some(spill.clone());
        match run(&h, whole(CHAT)).await {
            HoldEnd::Release { bytes, rebuilt } => {
                assert!(rebuilt);
                assert!(!String::from_utf8_lossy(&bytes).contains("4242"));
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(held_files(&spill), 0);
        assert_eq!((memory.used(), spill.budget().used()), (0, 0));
        drop((h, spill));
        let _ = std::fs::remove_dir_all(root);
    }

    /// Past the memory bound with no spill, or past the disk budget: the
    /// stream is refused unavailable, upstream cancelled, nothing left behind.
    #[tokio::test]
    async fn a_stream_that_cannot_spill_is_refused_and_leaves_nothing() {
        use crate::services::stream_guard::hold_store::HoldSpill;
        let memory = Arc::new(HoldBudget::new(mib(256)));
        let (mut h, asked) = held(
            Script::Allow,
            mib(16),
            Duration::from_secs(300),
            memory.clone(),
        );
        h.hold.memory_bytes = 16;
        let (tx, stream, dropped) = upstream();
        tx.unbounded_send(Ok(Bytes::from_static(CHAT.as_bytes())))
            .unwrap();
        match run(&h, stream).await {
            HoldEnd::Refused(r) => assert_eq!(r.code, "TEST_HOLD_UNAVAILABLE"),
            other => panic!("{other:?}"),
        }
        assert!(dropped.load(Ordering::SeqCst));
        assert!(asked.lock().unwrap().is_empty());
        let root = spill_root("full");
        let spill = Arc::new(HoldSpill::open(&root, 32).unwrap());
        h.hold.spill = Some(spill.clone());
        match run(&h, whole(CHAT)).await {
            HoldEnd::Refused(r) => assert_eq!(r.code, "TEST_HOLD_UNAVAILABLE"),
            other => panic!("{other:?}"),
        }
        assert_eq!(held_files(&spill), 0);
        assert_eq!((memory.used(), spill.budget().used()), (0, 0));
        drop((tx, h, spill));
        let _ = std::fs::remove_dir_all(root);
    }

    /// A client that leaves while the stream is on disk: upstream cancelled,
    /// the file removed, every reservation given back.
    #[tokio::test]
    async fn a_client_that_leaves_a_spilled_stream_leaves_no_file() {
        use crate::services::stream_guard::hold_store::HoldSpill;
        let root = spill_root("gone");
        let spill = Arc::new(HoldSpill::open(&root, mib(64)).unwrap());
        let memory = Arc::new(HoldBudget::new(mib(256)));
        let (mut h, _) = held(
            Script::Allow,
            mib(16),
            Duration::from_secs(300),
            memory.clone(),
        );
        h.hold.memory_bytes = 16;
        h.hold.spill = Some(spill.clone());
        let (tx, stream, dropped) = upstream();
        let (leave, left) = tokio::sync::oneshot::channel::<()>();
        let task = {
            let h = h.clone();
            tokio::spawn(async move {
                hold_stream(
                    &h,
                    stream,
                    HoldShape::OpenAiChat,
                    Decode::Sse,
                    || async { true },
                    async {
                        let _ = left.await;
                    },
                )
                .await
            })
        };
        tx.unbounded_send(Ok(Bytes::from_static(CHAT.as_bytes())))
            .unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while held_files(&spill) == 0 {
            assert!(std::time::Instant::now() < deadline, "the stream spills");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        leave.send(()).unwrap();
        assert!(matches!(task.await.unwrap(), HoldEnd::Gone));
        assert!(dropped.load(Ordering::SeqCst));
        assert_eq!(held_files(&spill), 0);
        assert_eq!((memory.used(), spill.budget().used()), (0, 0));
        assert_eq!(h.hold.tenants.held("t"), (0, 0));
        drop((tx, h, spill));
        let _ = std::fs::remove_dir_all(root);
    }

    /// A tenant at its stream or byte limit: its next stream is refused with
    /// the tenant code; another tenant's stream is held as usual.
    #[tokio::test]
    async fn a_tenant_at_its_limits_is_refused_and_another_is_not() {
        use crate::services::stream_guard::hold_store::TenantHolds;
        let memory = Arc::new(HoldBudget::new(mib(256)));
        let tenants = Arc::new(TenantHolds::new(mib(1), 1));
        let (mut h, _) = held(
            Script::Allow,
            mib(1),
            Duration::from_secs(300),
            memory.clone(),
        );
        h.hold.tenants = tenants.clone();
        // One stream of tenant t held open.
        let (tx, stream, _) = upstream();
        let first = {
            let h = h.clone();
            tokio::spawn(async move { run(&h, stream).await })
        };
        tx.unbounded_send(Ok(Bytes::from_static(b"data: {}\n\n")))
            .unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while tenants.held("t").1 == 0 {
            assert!(std::time::Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        match run(&h, whole(CHAT)).await {
            HoldEnd::Refused(r) => assert_eq!(r.code, "TEST_HOLD_TENANT_LIMIT"),
            other => panic!("{other:?}"),
        }
        let mut other = h.clone();
        other.scope.tenant_id = "u".into();
        assert!(matches!(
            run(&other, whole(CHAT)).await,
            HoldEnd::Release { .. }
        ));
        drop(tx);
        assert!(matches!(first.await.unwrap(), HoldEnd::Release { .. }));
        assert_eq!(tenants.held("t"), (0, 0));
        // The tenant's bytes: two streams of 1 MiB together may not pass it.
        let tenants = Arc::new(TenantHolds::new(100, 8));
        h.hold.tenants = tenants.clone();
        match run(&h, whole(CHAT)).await {
            HoldEnd::Refused(r) => assert_eq!(r.code, "TEST_HOLD_TENANT_LIMIT"),
            other => panic!("{other:?}"),
        }
        assert_eq!(tenants.held("t"), (0, 0));
        assert_eq!(memory.used(), 0);
    }

    /// The tenant's own limit the extension hands in the hold replaces the
    /// installation's for its stream: lower, the stream that cannot reserve is
    /// refused with the tenant code while the process budget has room; higher,
    /// a stream past the installation's limit is held and released.
    #[tokio::test]
    async fn the_tenant_s_own_limit_in_the_hold_replaces_the_installation_s() {
        use crate::services::stream_guard::hold_store::{TenantHoldLimits, TenantHolds};
        let memory = Arc::new(HoldBudget::new(mib(256)));
        let len = CHAT.len() as u64;
        let (mut h, _) = held(
            Script::Allow,
            mib(1),
            Duration::from_secs(300),
            memory.clone(),
        );
        // The installation's limit holds the whole stream; the tenant's own
        // is one byte short of it.
        h.hold.tenants = Arc::new(TenantHolds::new(mib(1), 8));
        h.hold.tenant_limits = TenantHoldLimits {
            bytes: Some(len - 1),
            streams: None,
        };
        match run(&h, whole(CHAT)).await {
            HoldEnd::Refused(r) => assert_eq!(r.code, "TEST_HOLD_TENANT_LIMIT"),
            other => panic!("{other:?}"),
        }
        assert_eq!(memory.used(), 0);
        // The installation's limit is one byte short; the tenant's own holds it.
        h.hold.tenants = Arc::new(TenantHolds::new(len - 1, 8));
        match run(&h, whole(CHAT)).await {
            HoldEnd::Refused(r) => assert_eq!(r.code, "TEST_HOLD_TENANT_LIMIT"),
            other => panic!("{other:?}"),
        }
        h.hold.tenant_limits = TenantHoldLimits {
            bytes: Some(len),
            streams: None,
        };
        assert!(matches!(
            run(&h, whole(CHAT)).await,
            HoldEnd::Release { .. }
        ));
        assert_eq!(h.hold.tenants.held("t"), (0, 0));
        assert_eq!(memory.used(), 0);
    }

    #[tokio::test]
    async fn an_upstream_that_breaks_off_is_refused() {
        let budget = Arc::new(HoldBudget::new(mib(256)));
        let (h, _) = held(
            Script::Allow,
            mib(1),
            Duration::from_secs(300),
            budget.clone(),
        );
        let broken = futures::stream::iter(vec![
            Ok(Bytes::from_static(b"data: {}\n\n")),
            Err(std::io::Error::other("reset")),
        ]);
        match run(&h, broken).await {
            HoldEnd::Refused(r) => assert_eq!(r.code, "POLICY_ATTACHMENTS_UNAVAILABLE"),
            other => panic!("{other:?}"),
        }
        assert_eq!(budget.used(), 0);
    }
}
