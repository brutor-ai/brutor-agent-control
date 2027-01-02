// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Sync buffer-and-release output guardrails for **streamed** LLM
//! responses (the `chat_output` surface over SSE).
//!
//! `routes/llm.rs` has *async-interrupt* streaming: scan
//! the accumulated text on a debounce and **terminate** the stream on a
//! Block verdict. That stops future tokens but can't recall already-sent
//! ones, and can't *redact* — you can't un-send a token.
//!
//! This module adds the **sync buffer-and-release** posture
//! that the industry standard (AWS Bedrock "synchronous", NVIDIA NeMo
//! streaming output rails) uses for redaction: hold the output back in
//! small *segments*, run the full output orchestrator on each segment
//! *before* releasing it, and emit a **reconstructed** SSE chunk
//! carrying the clean-or-redacted text. The cost is ~one segment of
//! added latency; the payoff is that PII/secrets never reach the client.
//!
//! The hard logic — segmentation with an overlap hold-back so an entity
//! split across token frames (a card number arriving as `4242 ` then
//! `4242 4242 4242`) is never cut mid-entity, plus chunk reconstruction
//! — lives here as pure, unit-tested functions. [`StreamGuard::process`]
//! is the one entry point both SSE branches call, so the per-frame
//! policy lives in exactly one place.

use serde_json::{Value, json};

use crate::models::db::GuardrailConfig;

mod answer;
mod anthropic;
mod checker;
mod gemini;
pub mod hold;
pub mod hold_store;
mod responses;
mod tool_calls;

pub use anthropic::NativeEventAction;
pub use checker::OutputChecker;
pub use gemini::{ChunkAction, gemini_chunk_text};
pub use responses::ResponsesToolAction;
pub use tool_calls::{
    ArgumentShape, MAX_HELD_TOOL_ARGUMENT_BYTES, TOOL_ARGUMENTS_CHECK, TOOL_ARGUMENTS_TOO_LARGE,
    TOOL_ARGUMENTS_UNREDACTABLE,
};

/// Append the human-readable, on-the-wire text of one parsed OpenAI
/// streaming chunk — assistant `content` plus any tool-call name /
/// arguments — to `out`.
///
/// Shared by every streaming route so the proxy-log response body is
/// rebuilt from the **post-guard** frames actually sent to the client
/// (redacted where redaction fired), and therefore mirrors the wire
/// exactly instead of the unredacted upstream tokens. Centralised here
/// (rather than copied per route) so the renderers can't drift.
pub fn append_chunk_loggable_text_value(chunk: &Value, out: &mut String) {
    let delta = chunk
        .get("choices")
        .and_then(|c| c.get(0))
        .and_then(|c| c.get("delta"));

    if let Some(text) = delta
        .and_then(|d| d.get("content"))
        .and_then(|c| c.as_str())
    {
        out.push_str(text);
    }

    if let Some(tool_calls) = delta
        .and_then(|d| d.get("tool_calls"))
        .and_then(|t| t.as_array())
    {
        for tc in tool_calls {
            let func = tc.get("function");
            if let Some(name) = func.and_then(|f| f.get("name")).and_then(|n| n.as_str()) {
                out.push_str("[tool_call: ");
                out.push_str(name);
                out.push_str("] ");
            }
            if let Some(args) = func
                .and_then(|f| f.get("arguments"))
                .and_then(|a| a.as_str())
            {
                out.push_str(args);
            }
        }
    }
}

/// Render one already-serialized OpenAI SSE `data:` payload's loggable
/// text into `out` (parses then delegates to the value renderer).
pub fn append_chunk_loggable_text(data: &str, out: &mut String) {
    if let Ok(v) = serde_json::from_str::<Value>(data) {
        append_chunk_loggable_text_value(&v, out);
    }
}

/// Keep at least this many trailing characters buffered (un-emitted) so
/// a structured-PII entity (card ≤19, email, phone, SSN, IBAN — all
/// shorter than this) that straddles a segment boundary stays whole
/// until it's been checked. Larger = safer against boundary splits,
/// but adds latency; 48 comfortably covers every built-in PII category.
const OVERLAP_CHARS: usize = 48;

/// Release a segment once the emittable region reaches roughly this many
/// bytes (or a newline appears). Bounds the added "time to first
/// released token" to about one segment's worth of generation.
const SEGMENT_TARGET: usize = 200;

/// Pure text segmenter: accumulates streamed text deltas and yields
/// segments at safe boundaries, always holding back an `OVERLAP_CHARS`
/// trailing window so a boundary-spanning entity is never split before
/// it has been checked.
#[derive(Debug, Default)]
pub struct StreamSegmenter {
    pending: String,
}

impl StreamSegmenter {
    pub fn new() -> Self {
        Self {
            pending: String::new(),
        }
    }

    /// Push a text delta; return zero or more segments now safe to
    /// check + emit (the trailing overlap window is retained).
    pub fn push(&mut self, delta: &str) -> Vec<String> {
        if !delta.is_empty() {
            self.pending.push_str(delta);
        }
        let mut segments = Vec::new();
        while let Some(seg) = self.take_one() {
            segments.push(seg);
        }
        segments
    }

    /// At end-of-stream, return whatever remains (no hold-back — there
    /// is no more text coming, so the tail is safe to check + emit).
    pub fn flush(&mut self) -> Option<String> {
        if self.pending.is_empty() {
            None
        } else {
            Some(std::mem::take(&mut self.pending))
        }
    }

    fn take_one(&mut self) -> Option<String> {
        let char_count = self.pending.chars().count();
        if char_count <= OVERLAP_CHARS {
            return None;
        }
        // Byte index where the held-back overlap tail begins.
        let keep_from = self
            .pending
            .char_indices()
            .nth(char_count - OVERLAP_CHARS)
            .map(|(i, _)| i)
            .unwrap_or(self.pending.len());
        let emittable = &self.pending[..keep_from];
        let has_newline = emittable.contains('\n');
        // Only release once there's a worthwhile chunk OR a hard line
        // boundary (keeps latency low for short, chatty replies).
        if emittable.len() < SEGMENT_TARGET && !has_newline {
            return None;
        }
        // Cut at the last whitespace so we never split a word/entity in
        // the middle; include the whitespace char in the released
        // segment. If there's no whitespace (one very long token —
        // never a PII entity), release the whole emittable region.
        let cut = match emittable.rfind(|c: char| c.is_whitespace()) {
            Some(i) => {
                let ws_len = emittable[i..]
                    .chars()
                    .next()
                    .map(|c| c.len_utf8())
                    .unwrap_or(1);
                i + ws_len
            }
            None => emittable.len(),
        };
        if cut == 0 {
            return None;
        }
        let seg: String = self.pending[..cut].to_string();
        self.pending.drain(..cut);
        Some(seg)
    }
}

/// Stable header fields harvested from the first upstream chunk so
/// reconstructed content chunks carry the same `id` / `model` /
/// `created` the client already saw (some SDKs assert on a stable id).
#[derive(Debug, Clone)]
pub struct ChunkTemplate {
    pub id: String,
    pub created: i64,
    pub model: String,
}

impl ChunkTemplate {
    pub fn from_chunk(json: &str) -> Option<Self> {
        let v: Value = serde_json::from_str(json).ok()?;
        Some(Self {
            id: v
                .get("id")
                .and_then(|x| x.as_str())
                .unwrap_or("chatcmpl-stream")
                .to_string(),
            created: v.get("created").and_then(|x| x.as_i64()).unwrap_or(0),
            model: v
                .get("model")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
        })
    }

    fn fallback() -> Self {
        Self {
            id: "chatcmpl-stream".to_string(),
            created: 0,
            model: String::new(),
        }
    }
}

/// Build the SSE `data:` payload (JSON only — caller wraps in the SSE
/// event) for a reconstructed OpenAI `chat.completion.chunk` carrying
/// `text` as the content delta of choice `index`.
pub fn content_chunk(template: &ChunkTemplate, index: u64, text: &str) -> String {
    json!({
        "id": template.id,
        "object": "chat.completion.chunk",
        "created": template.created,
        "model": template.model,
        "choices": [{
            "index": index,
            "delta": { "content": text },
            "finish_reason": Value::Null,
        }],
    })
    .to_string()
}

/// What a single upstream chunk carries, for routing decisions.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ChunkParts {
    /// The `delta.content` text of each choice that carries some, by the
    /// choice's `index`, in the order the chunk lists them. A request with
    /// `n > 1` streams several choices; each is its own text.
    pub contents: Vec<(u64, String)>,
    /// The choices that end in this chunk (`finish_reason` set).
    pub finishing: Vec<u64>,
    /// The chunk streams tool-call deltas (`tool_calls`, or a legacy
    /// `function_call`). In sync mode they are assembled per call and held
    /// until the call is complete and checked.
    pub has_tool_calls: bool,
    /// The chunk carries structural fields that must be forwarded even
    /// in sync mode (finish_reason set, role delta, usage, an error).
    pub structural: bool,
}

/// Inspect an OpenAI-shaped chunk: every choice of it.
pub fn analyze_chunk(json: &str) -> ChunkParts {
    let v: Value = match serde_json::from_str(json) {
        Ok(v) => v,
        Err(_) => return ChunkParts::default(),
    };
    let choices: Vec<&Value> = v
        .get("choices")
        .and_then(|c| c.as_array())
        .into_iter()
        .flatten()
        .collect();
    let index_of =
        |pos: usize, c: &Value| c.get("index").and_then(Value::as_u64).unwrap_or(pos as u64);
    let contents: Vec<(u64, String)> = choices
        .iter()
        .enumerate()
        .filter_map(|(pos, c)| {
            let text = c.pointer("/delta/content").and_then(Value::as_str)?;
            (!text.is_empty()).then(|| (index_of(pos, c), text.to_string()))
        })
        .collect();
    let finishing: Vec<u64> = choices
        .iter()
        .enumerate()
        .filter(|(_, c)| c.get("finish_reason").is_some_and(|f| !f.is_null()))
        .map(|(pos, c)| index_of(pos, c))
        .collect();
    let has_tool_calls = v
        .get("choices")
        .and_then(|c| c.as_array())
        .into_iter()
        .flatten()
        .filter_map(|c| c.get("delta"))
        .any(|d| {
            d.get("tool_calls").is_some_and(|t| !t.is_null())
                || d.get("function_call").is_some_and(|f| !f.is_null())
        });
    let has_role = choices
        .iter()
        .any(|c| c.pointer("/delta/role").is_some_and(|r| !r.is_null()));
    let has_usage = v.get("usage").map(|u| !u.is_null()).unwrap_or(false);
    let has_error = v.get("error").map(|e| !e.is_null()).unwrap_or(false);
    let structural = has_role || !finishing.is_empty() || has_usage || has_error;
    ChunkParts {
        contents,
        finishing,
        has_tool_calls,
        structural,
    }
}

/// The text one async-mode scan lane has accumulated: a choice of an OpenAI
/// stream, a candidate of a Gemini one, or the one text of the other
/// formats. Lanes are scanned apart, so the deltas of two choices are never
/// interleaved into a text no check would recognise.
#[derive(Debug, Default)]
struct ScanLane {
    accumulated: String,
    /// Byte length of `accumulated` at the lane's last scan.
    last_check_len: usize,
}

/// Split an OpenAI chunk that carries a `finish_reason` into what goes
/// through the guard now and the finish a route holds for tool governance:
/// `(the chunk without its finish and usage — `None` when nothing is left —,
/// the finish with usage and without any guarded field)`. Text and tool-call
/// deltas that share a chunk with the finish must reach the guard; only the
/// finish waits.
pub fn split_finish(chunk: &Value) -> (Option<String>, String) {
    let mut body = chunk.clone();
    if let Some(obj) = body.as_object_mut() {
        obj.remove("usage");
    }
    let mut body_carries = false;
    if let Some(choices) = body.get_mut("choices").and_then(Value::as_array_mut) {
        for choice in choices.iter_mut() {
            if let Some(obj) = choice.as_object_mut() {
                obj.insert("finish_reason".into(), Value::Null);
            }
            body_carries |= choice
                .get("delta")
                .and_then(Value::as_object)
                .is_some_and(|d| d.iter().any(|(_, v)| !v.is_null()));
        }
    }
    let finish = tool_calls::strip_guarded(chunk).unwrap_or_else(|| chunk.to_string());
    (body_carries.then(|| body.to_string()), finish)
}

/// Remove reasoning (`reasoning_content`, `thinking_blocks`) from a chunk's
/// deltas. `None` when it carries none, which is nearly every chunk, so the
/// substring test keeps a token stream from parsing each one twice.
///
/// Thinking blocks with no readable text (`display: "omitted"`, redacted
/// thinking) are kept: the client cannot read them and needs them unchanged to
/// replay the turn in a tool loop.
///
/// The blocks of the provider's own tools (`server_tool_blocks`: web search
/// results, code output) and the citations over them (`annotations`) are
/// removed too: no output check reads them either.
pub fn strip_reasoning(json: &str) -> Option<String> {
    if !json.contains("reasoning_content")
        && !json.contains("thinking_blocks")
        && !json.contains(UNSCANNED_SERVER_TOOL_FIELDS[0])
        && !json.contains(UNSCANNED_SERVER_TOOL_FIELDS[1])
    {
        return None;
    }
    let mut v: Value = serde_json::from_str(json).ok()?;
    let mut found = false;
    for choice in v.get_mut("choices")?.as_array_mut()? {
        if let Some(delta) = choice.get_mut("delta").and_then(|d| d.as_object_mut()) {
            found |= delta.remove("reasoning_content").is_some();
            for field in UNSCANNED_SERVER_TOOL_FIELDS {
                found |= delta.remove(field).is_some();
            }
            if delta
                .get("thinking_blocks")
                .is_some_and(thinking_blocks_are_readable)
            {
                delta.remove("thinking_blocks");
                found = true;
            }
        }
    }
    found.then(|| v.to_string())
}

/// The fields of an OpenAI-shaped message (or delta) that carry what a
/// provider's own tools produced, which no output check reads: the server
/// tool blocks and the citations over them.
pub const UNSCANNED_SERVER_TOOL_FIELDS: [&str; 2] = ["server_tool_blocks", "annotations"];

/// Whether any of these Anthropic thinking blocks has readable text. A block
/// with empty text (`display: "omitted"`) or a `redacted_thinking` block
/// carries only what the client cannot read.
pub fn thinking_blocks_are_readable(blocks: &Value) -> bool {
    blocks.as_array().is_some_and(|blocks| {
        blocks.iter().any(|b| {
            b.get("thinking")
                .and_then(Value::as_str)
                .is_some_and(|t| !t.is_empty())
        })
    })
}

/// Responses API stream events whose payload is the model's reasoning
/// (`response.reasoning_summary_part.*`, `response.reasoning_summary_text.*`,
/// `response.reasoning_text.*`). Output checks never see them.
pub fn is_responses_reasoning_event(event_name: &str) -> bool {
    event_name.starts_with("response.reasoning")
}

/// Whether a Responses API body has a `reasoning` item with readable reasoning.
pub fn responses_carries_reasoning(body: &Value) -> bool {
    body.get("output")
        .and_then(Value::as_array)
        .is_some_and(|output| {
            output.iter().any(|item| {
                item.get("type").and_then(Value::as_str) == Some("reasoning")
                    && (item.get("content").is_some()
                        || item
                            .get("summary")
                            .and_then(Value::as_array)
                            .is_some_and(|s| !s.is_empty()))
            })
        })
}

/// Remove the readable reasoning from a Responses API value: a response body
/// (`output[]`), a stream event that carries the response (`response.output[]`)
/// or one output item (`item`). A `reasoning` item keeps its `id` and
/// `encrypted_content`, which the client cannot read and needs to send the
/// item back on the next turn; its `summary` becomes `[]` and its `content`
/// goes. A response that lost reasoning says so (`reasoning_withheld`).
/// Returns whether anything was removed.
pub fn strip_responses_reasoning(value: &mut Value) -> bool {
    fn strip_item(item: &mut Value) -> bool {
        let Some(item) = item.as_object_mut() else {
            return false;
        };
        if item.get("type").and_then(Value::as_str) != Some("reasoning") {
            return false;
        }
        let had_summary = item
            .get("summary")
            .and_then(Value::as_array)
            .is_some_and(|s| !s.is_empty());
        if had_summary {
            item.insert("summary".into(), Value::Array(Vec::new()));
        }
        let had_content = item.remove("content").is_some();
        had_summary || had_content
    }
    fn strip_response(response: &mut Value) -> bool {
        let Some(output) = response.get_mut("output").and_then(Value::as_array_mut) else {
            return false;
        };
        let mut found = false;
        for item in output.iter_mut() {
            found |= strip_item(item);
        }
        if found && let Some(obj) = response.as_object_mut() {
            obj.insert("reasoning_withheld".into(), Value::Bool(true));
        }
        found
    }
    let mut found = strip_response(value);
    if let Some(response) = value.get_mut("response") {
        found |= strip_response(response);
    }
    if let Some(item) = value.get_mut("item") {
        found |= strip_item(item);
    }
    found
}

/// The reasoning text a chunk carries, if any.
fn chunk_reasoning(json: &str) -> Option<String> {
    if !json.contains("reasoning_content") {
        return None;
    }
    let v: Value = serde_json::from_str(json).ok()?;
    v.pointer("/choices/0/delta/reasoning_content")?
        .as_str()
        .map(str::to_string)
}

/// Visit, in a fixed order, every place a Responses stream event repeats
/// the answer's text: the `text` of each `output_text` content part, at any
/// depth (`response.completed`, `output_item.done`, `content_part.done`),
/// and the top-level `text` of an `output_text.done` event.
fn visit_responses_repeated_texts(value: &mut Value, visit: &mut dyn FnMut(&mut String)) {
    match value {
        Value::Object(map) => {
            let kind = map.get("type").and_then(Value::as_str);
            let is_text_holder = matches!(kind, Some("output_text" | "response.output_text.done"));
            if is_text_holder && let Some(Value::String(text)) = map.get_mut("text") {
                visit(text);
            }
            for (_, child) in map.iter_mut() {
                visit_responses_repeated_texts(child, visit);
            }
        }
        Value::Array(items) => {
            for item in items.iter_mut() {
                visit_responses_repeated_texts(item, visit);
            }
        }
        _ => {}
    }
}

/// The answer texts a Responses stream event repeats, in visiting order.
/// Empty for an event that repeats none (the common case: a delta).
pub fn responses_repeated_texts(value: &Value) -> Vec<String> {
    let mut texts = Vec::new();
    // The visitor needs `&mut`; the clone is of one event that carries text.
    let mut scratch = value.clone();
    visit_responses_repeated_texts(&mut scratch, &mut |t| texts.push(t.clone()));
    texts
}

/// Put `replacements` where [`responses_repeated_texts`] found the texts,
/// in the same order. `false`, and the event is left untouched, when the
/// number does not match what the event holds.
pub fn replace_responses_repeated_texts(value: &mut Value, replacements: Vec<String>) -> bool {
    if responses_repeated_texts(value).len() != replacements.len() {
        return false;
    }
    let mut next = replacements.into_iter();
    visit_responses_repeated_texts(value, &mut |t| {
        if let Some(replacement) = next.next() {
            *t = replacement;
        }
    });
    true
}

/// Decide the streaming posture for the whole config set.
///
/// A config that can **withhold or modify** content on `chat_output` (any
/// block-OR-redact output check) ALWAYS runs sync — this is not
/// operator-overridable. Async-interrupt forwards each content chunk
/// verbatim and only scans on a 256-byte debounce (with no final flush
/// check), so a block-only check leaks the offending chunk — and never even
/// inspects content shorter than the debounce. A block that leaks is not a
/// block, so an explicit `streaming_output_mode: async` on such a config is
/// ignored (SECURITY: this was the downgrade path).
///
/// For configs with nothing to withhold, the per-config
/// `streaming_output_mode` selects the posture: `sync` forces
/// buffer-and-release; `async` / `auto` / None stay on the faster
/// async-interrupt path. The set runs sync if ANY config requires it.
pub fn needs_sync(configs: &[GuardrailConfig]) -> bool {
    configs.iter().any(|c| {
        // A config that can withhold or modify content on output MUST run
        // sync — async-interrupt forwards each chunk verbatim before the
        // verdict, so the offending token is already on the wire. A block
        // that leaks is not a block, so this is not operator-overridable:
        // an explicit `async` on a block/redact output check is ignored.
        let enforces_on_output =
            c.chat_output_enabled.unwrap_or(false) && config_enforces_on_output(c);
        if enforces_on_output {
            return true;
        }
        // Otherwise the mode selects the posture. `async` opts a warn-only
        // config out of buffering; `sync` forces it on; `auto`/None stay on
        // the faster async-interrupt path (nothing to withhold).
        matches!(c.streaming_output_mode.as_deref(), Some("sync"))
    })
}

/// True when the config has any output check that would **withhold (block)
/// or modify (redact)** content on `chat_output` — the cases that require
/// buffer-before-release in streaming. Warn-only checks don't alter the
/// stream, so they stay on the faster async-interrupt path.
fn config_enforces_on_output(c: &GuardrailConfig) -> bool {
    let nonempty = |v: &Option<serde_json::Value>| {
        v.as_ref()
            .and_then(|x| x.as_array())
            .is_some_and(|a| !a.is_empty())
    };
    let enforces = |a: &Option<String>| matches!(a.as_deref(), Some("block") | Some("redact"));

    // Inherently blocking checks (match = deny; no per-check action field).
    nonempty(&c.banned_words)
        || nonempty(&c.banned_patterns)
        || c.secrets_detection_enabled
        // Action-driven checks: only when set to block/redact (not warn).
        || (c.pii_detection_enabled && enforces(&c.pii_action))
        || (c.toxic_content_enabled && enforces(&c.toxic_content_action))
        || (c.prompt_injection_enabled && enforces(&c.prompt_injection_action))
        || (c.jailbreak_detection_enabled && enforces(&c.jailbreak_action))
}

/// What the caller should do with a processed chunk.
#[derive(Debug)]
pub enum StreamAction {
    /// Forward these `data:` payloads (already reconstructed where
    /// needed), in order, then continue.
    Emit(Vec<String>),
    /// A Block verdict fired — emit the guardrail error event + `[DONE]`
    /// and terminate the stream.
    Block(String),
}

/// Result of [`StreamGuard::process_text`] / [`StreamGuard::finish_text`]
/// for non-OpenAI wire formats — carries **plain text** segments (the
/// caller re-injects them into its own envelope) rather than
/// reconstructed OpenAI frames.
pub enum TextAction {
    /// Redacted text segments to emit (sync mode); empty in async mode,
    /// where the caller forwards the original event verbatim.
    Emit(Vec<String>),
    /// A Block verdict fired — terminate the stream.
    Block(String),
}

/// How a guarded stream ended, as its outcome row must record it.
#[derive(Debug, Clone, PartialEq)]
pub enum StreamOutcome {
    /// Ran to its end (or the client left): nothing to stamp.
    Completed,
    /// An operator stopped the run mid-stream.
    RunAborted,
    /// The stream's tenant was suspended or is being closed.
    TenantStopped(crate::services::tenant_gate::TenantBlock),
    /// An output guardrail stopped the content.
    GuardrailBlocked(crate::services::guardrails::GuardrailViolation),
    /// The policy attachments refused the held response, or a hold bound
    /// was exceeded: nothing of the response was released.
    HoldRefused(crate::services::policy_attachments::AttachmentRefusal),
}

impl StreamOutcome {
    /// Stamp the outcome on the stream's own outcome row — the row that
    /// names the run and step and carries the tokens billed before the
    /// stream stopped. An abort is `run_aborted` (sealed `denied`, the same
    /// subtype and verdict as the pre-flight abort); a guardrail block is the
    /// violation (sealed `blocked`).
    pub fn stamp(&self, log: &mut crate::models::db::ProxyLogInsert) {
        match self {
            StreamOutcome::Completed => {}
            StreamOutcome::RunAborted => {
                log.proxy_subtype = Some(crate::constants::proxy_subtype::RUN_ABORTED.to_string());
                log.success = false;
                log.http_status_code = Some(403);
                log.error_message =
                    Some(crate::services::run_intervention::ABORTED_MESSAGE.to_string());
            }
            StreamOutcome::TenantStopped(why) => {
                log.success = false;
                log.http_status_code = Some(403);
                log.error_type = Some(why.code.to_string());
                log.error_message = Some(why.message.clone());
            }
            StreamOutcome::GuardrailBlocked(v) => {
                crate::services::llm_refusal::stamp_guardrail_block(log, v)
            }
            StreamOutcome::HoldRefused(r) => {
                r.apply_to_row(log);
                log.success = false;
                log.http_status_code = Some(r.status().as_u16() as i32);
                log.error_message = Some(r.message());
            }
        }
    }
}

/// What a route's loop reads after the hold posture.
pub struct HeldUpstream {
    /// The upstream bytes: as they came, or rebuilt from a transformed
    /// response (or nothing, when the client left).
    pub stream:
        std::pin::Pin<Box<dyn futures::Stream<Item = Result<bytes::Bytes, reqwest::Error>> + Send>>,
    /// The bytes are frames rebuilt in the held shape, already normalized:
    /// a route that normalizes provider frames reads these as they are.
    pub rebuilt: bool,
    /// The client left while the stream was held: nothing to send.
    pub gone: bool,
}

/// A route's upstream after [`StreamGuard::hold_or_pass`].
pub struct Passed {
    pub stream:
        std::pin::Pin<Box<dyn futures::Stream<Item = Result<bytes::Bytes, reqwest::Error>> + Send>>,
    /// The bytes are frames rebuilt from a transformed response, already in
    /// the held (normalized) shape.
    pub rebuilt: bool,
    /// The hold refused the stream: its error event was sent; the route ends
    /// the stream without its terminal event and records the refusal
    /// ([`StreamGuard::stamp_outcome`]).
    pub refused: bool,
}

/// Per-stream output-guardrail state machine. One instance per streamed
/// response. OpenAI-shaped streams (native, and every provider normalized to
/// that shape) route each chunk through [`process`](Self::process); the
/// native Anthropic, Gemini and Responses formats use the text API
/// ([`process_text`](Self::process_text)) for answer text and their own entry
/// points for everything else (`process_anthropic_tool_event`,
/// `process_gemini_chunk`, `process_responses_tool_event`).
pub struct StreamGuard {
    /// The output checks, and what they did: the violation that stopped the
    /// stream (the stream's own outcome row is its block row, so the surface
    /// stamps it there, [`StreamOutcome::stamp`]), the surface every check
    /// runs on, and whether a PII check redacted something released.
    checker: OutputChecker,
    sync: bool,
    /// The text API's segmenter (native Anthropic, Responses).
    seg: StreamSegmenter,
    /// Sync mode: the segmenter of each choice of an OpenAI stream.
    choice_segs: std::collections::BTreeMap<u64, StreamSegmenter>,
    template: Option<ChunkTemplate>,
    /// OpenAI tool calls started and not yet released (sync mode).
    tool_calls: tool_calls::OpenAiToolCalls,
    /// Native Anthropic tool-use blocks being held (sync mode).
    anthropic: anthropic::HeldBlocks,
    /// Native Gemini per-candidate text segmenters (sync mode).
    gemini: gemini::GeminiState,
    /// Responses API tool-call arguments being assembled (sync mode).
    responses: responses::ResponsesState,
    /// Async mode: the text accumulated per lane (choice, candidate) and
    /// where each was last scanned (debounce so external detectors aren't
    /// called per token).
    lanes: std::collections::BTreeMap<u64, ScanLane>,
    /// `(tenant_id, root_task_id)` of the run this stream is a step of —
    /// armed by [`for_run`](Self::for_run). An operator can stop a run
    /// mid-stream; [`run_aborted`](Self::run_aborted) is the
    /// one poll every streaming surface asks.
    run: Option<(String, String)>,
    /// Events seen by [`run_aborted`](Self::run_aborted), for its cadence.
    abort_polls: usize,
    /// The run was aborted while this stream was open. Recorded on the
    /// stream's outcome row by [`stamp_outcome`](Self::stamp_outcome).
    aborted: bool,
    /// The stream among what its tenant has open.
    open: crate::services::open_work::Hold,
    /// The family of the client's stream, for its last event.
    family: crate::services::refusal_envelope::StreamFamily,
    /// Why the tenant was stopped, once the stream has seen it.
    stopped: Option<crate::services::tenant_gate::TenantBlock>,
    /// Reasoning text actually put on the wire, for the audit row. Kept apart
    /// from the answer: the answer also feeds the semantic cache.
    reasoning: String,
    /// Reasoning was removed because an output policy can block or redact.
    reasoning_withheld: bool,
    /// The hold posture: the stream is held whole until the policy
    /// attachments judged it ([`hold`]). `None`: today's stream, byte for
    /// byte.
    held: Option<hold::HeldResponse>,
    /// How the hold refused the stream, once it has.
    hold_refused: Option<crate::services::policy_attachments::AttachmentRefusal>,
}

/// How often the streaming loop asks whether the run has been aborted.
///
/// A token stream emits hundreds of chunks a second and the check is a
/// lock-free map read, so asking every chunk would be free but pointless.
/// Every 32 chunks bounds the delay to well under a second on any real
/// stream while keeping the cost invisible.
pub const ABORT_POLL_CHUNKS: usize = 32;

/// Async-mode debounce: re-scan after this many new bytes.
const ASYNC_CHECK_INTERVAL: usize = 256;

/// How much of the accumulated response one async-mode scan covers.
///
/// The debounce used to hand the detectors the *whole* accumulation every
/// 256 bytes, so an N-byte answer cost N/256 scans of ~N/2 bytes each —
/// quadratic, and for a Presidio/Bedrock/moderation config that is one
/// outbound HTTP call per scan carrying an ever-growing body. A 100 KB
/// answer shipped ~20 MB to the detector to look at 100 KB of text.
///
/// A response that fits in this window is still scanned exactly as before
/// (the window covers all of it), so nothing changes for the overwhelming
/// majority of completions. Past it, each scan sees the trailing 8 KB
/// instead of everything: an entity or phrase is still whole in some
/// window — see [`scan_window_start`] for the overlap that guarantees it —
/// but a detector that only fires on content correlated across more than
/// 8 KB of prose no longer sees both ends at once. That is the trade, and
/// it is the async posture only: the sync (block/redact) path segments
/// independently and is untouched.
const ASYNC_SCAN_WINDOW: usize = 8192;

/// Where the next async-mode scan should start in `text`.
///
/// Two floors, whichever reaches further back:
///
/// * `last_check_len - OVERLAP_CHARS×4` — the previous scan's tail, so a
///   pattern that straddles the boundary between two scans is whole in the
///   second one. `OVERLAP_CHARS` is the module's stated bound on a
///   structured entity (card, IBAN, SSN…); ×4 makes it a byte bound that
///   holds for multi-byte UTF-8. This is what bites when a single delta is
///   larger than the window.
/// * `len - ASYNC_SCAN_WINDOW` — keep enough preceding context that a
///   detector is judging prose rather than a 256-byte sliver.
///
/// The result is walked back to a char boundary so slicing is safe.
fn scan_window_start(text: &str, last_check_len: usize) -> usize {
    let overlap_floor = last_check_len.saturating_sub(OVERLAP_CHARS * 4);
    let window_floor = text.len().saturating_sub(ASYNC_SCAN_WINDOW);
    let mut start = overlap_floor.min(window_floor);
    while start > 0 && !text.is_char_boundary(start) {
        start -= 1;
    }
    start
}

impl StreamGuard {
    pub fn new(configs: Vec<GuardrailConfig>, http_client: reqwest::Client) -> Self {
        let sync = needs_sync(&configs);
        Self {
            checker: OutputChecker::new(configs, http_client),
            sync,
            seg: StreamSegmenter::new(),
            choice_segs: std::collections::BTreeMap::new(),
            template: None,
            tool_calls: tool_calls::OpenAiToolCalls::default(),
            anthropic: anthropic::HeldBlocks::default(),
            gemini: gemini::GeminiState::default(),
            responses: responses::ResponsesState::default(),
            lanes: std::collections::BTreeMap::new(),
            run: None,
            abort_polls: 0,
            aborted: false,
            open: Default::default(),
            family: crate::services::refusal_envelope::StreamFamily::OpenAiChat,
            stopped: None,
            reasoning: String::new(),
            reasoning_withheld: false,
            held: None,
            hold_refused: None,
        }
    }

    /// Enter the hold posture when the policy attachments hold this step's
    /// streamed responses (`policy_attachments::response_hold` answered).
    pub fn held(mut self, held: Option<hold::HeldResponse>) -> Self {
        self.held = held;
        self
    }

    /// Whether the stream is held whole until it is judged.
    pub fn holds(&self) -> bool {
        self.held.is_some()
    }

    /// Hold `upstream` whole, judge it, and answer what the route's loop
    /// reads in its place ([`hold::hold_stream`]): the bytes to release, or
    /// the refusal the route sends as its SSE error event (recorded on the
    /// stream's outcome row). While held, `tx` carries the hold's keep-alive
    /// comment; a closed `tx` is a client that left. Without a hold the
    /// upstream is the route's stream as it is.
    pub async fn hold_upstream<S>(
        &mut self,
        upstream: S,
        shape: hold::HoldShape,
        decode: hold::Decode,
        tx: &tokio::sync::mpsc::Sender<Result<axum::response::sse::Event, axum::Error>>,
    ) -> Result<HeldUpstream, crate::services::policy_attachments::AttachmentRefusal>
    where
        S: futures::Stream<Item = Result<bytes::Bytes, reqwest::Error>> + Send + 'static,
    {
        let Some(held) = self.held.clone() else {
            return Ok(HeldUpstream {
                stream: Box::pin(upstream),
                rebuilt: false,
                gone: false,
            });
        };
        let keepalive = move || async move {
            tx.send(Ok(axum::response::sse::Event::default()
                .comment(crate::services::policy_attachments::HOLD_KEEPALIVE)))
                .await
                .is_ok()
        };
        match hold::hold_stream(&held, upstream, shape, decode, keepalive, tx.closed()).await {
            hold::HoldEnd::Release { bytes, rebuilt } => Ok(HeldUpstream {
                stream: hold::released(bytes),
                rebuilt,
                gone: false,
            }),
            hold::HoldEnd::Gone => Ok(HeldUpstream {
                stream: Box::pin(futures::stream::empty()),
                rebuilt: false,
                gone: true,
            }),
            hold::HoldEnd::Refused(r) => {
                self.hold_refused = Some(r.clone());
                Err(r)
            }
        }
    }

    /// The route's upstream through the hold posture: today's stream as it
    /// is when the stream is not held; otherwise held, judged and released
    /// (or refused: the error event in the client's `family` is sent on `tx`
    /// and nothing is released). `decode` is asked only when held.
    pub async fn hold_or_pass<S>(
        &mut self,
        upstream: S,
        shape: hold::HoldShape,
        decode: impl FnOnce() -> hold::Decode,
        family: crate::services::refusal_envelope::StreamFamily,
        tx: &tokio::sync::mpsc::Sender<Result<axum::response::sse::Event, axum::Error>>,
    ) -> Passed
    where
        S: futures::Stream<Item = Result<bytes::Bytes, reqwest::Error>> + Send + 'static,
    {
        use futures::StreamExt;
        self.family = family;
        let upstream = crate::services::open_work::until_stopped(upstream, self.open.again());
        if !self.holds() {
            return Passed {
                stream: upstream.boxed(),
                rebuilt: false,
                refused: false,
            };
        }
        match self.hold_upstream(upstream, shape, decode(), tx).await {
            Ok(h) => Passed {
                stream: h.stream.boxed(),
                rebuilt: h.rebuilt,
                refused: false,
            },
            Err(r) => {
                tracing::warn!(code = r.code, "held stream refused; nothing released");
                let _ = tx.send(Ok(Self::hold_error_event(&r, family))).await;
                Passed {
                    stream: hold::released::<reqwest::Error>(bytes::Bytes::new())
                        .filter(|_| std::future::ready(false))
                        .boxed(),
                    rebuilt: false,
                    refused: true,
                }
            }
        }
    }

    /// The SSE error event a refused hold sends, in the client's family.
    pub fn hold_error_event(
        refusal: &crate::services::policy_attachments::AttachmentRefusal,
        family: crate::services::refusal_envelope::StreamFamily,
    ) -> axum::response::sse::Event {
        let (name, data) =
            crate::services::refusal_envelope::stream_error(&refusal.to_refusal(), family);
        let event = axum::response::sse::Event::default().data(data.to_string());
        match name {
            Some(n) => event.event(n),
            None => event,
        }
    }

    /// Run every check on `surface` instead of `chat_output` (batch results
    /// are judged on `batch_output`).
    pub fn on_surface(mut self, surface: &'static str) -> Self {
        self.checker = self.checker.on_surface(surface);
        self
    }

    /// Did a PII check redact something this guard released?
    pub fn redacted_pii(&self) -> bool {
        self.checker.redacted_pii()
    }

    /// What the audit row says about reasoning: the text that reached the
    /// client, or that it was withheld. Reasoning is not scanned, so where an
    /// output policy can block or redact it reaches neither the client nor the
    /// log, which mirrors the wire.
    pub fn reasoning_record(&self) -> (Option<&str>, bool) {
        (
            (!self.reasoning.is_empty()).then_some(self.reasoning.as_str()),
            self.reasoning_withheld,
        )
    }

    /// Arm the mid-stream abort poll for the run this stream is a step of.
    /// The stream is open work of its tenant from now on
    /// ([`tenant_stopped`](Self::tenant_stopped)).
    pub fn for_run(
        mut self,
        state: &crate::services::AppState,
        tenant_id: impl Into<String>,
        run_id: impl Into<String>,
    ) -> Self {
        let tenant_id = tenant_id.into();
        self.open = state
            .open_work
            .hold(state.tenant_gate.everywhere(), &tenant_id);
        self.run = Some((tenant_id, run_id.into()));
        self
    }

    /// Was the stream's tenant stopped while it was open
    /// (`services::open_work`)? Then the stream has just been ended on `tx`,
    /// in the client's own family. Ask once per chunk of the upstream, which
    /// wakes with an empty one when that happens
    /// ([`hold_or_pass`](Self::hold_or_pass)). The caller drops the upstream
    /// and records the outcome, as for an aborted run.
    pub async fn ended_with_tenant(
        &mut self,
        tx: &tokio::sync::mpsc::Sender<Result<axum::response::sse::Event, axum::Error>>,
    ) -> bool {
        use crate::services::refusal_envelope::{StreamFamily, stream_error};
        use axum::response::sse::Event;
        let Some(why) = self.open.why() else {
            return false;
        };
        let (name, data) = stream_error(&why.refusal(), self.family);
        let event = Event::default().data(data.to_string());
        let event = match name {
            Some(name) => event.event(name),
            None => event,
        };
        // A client that is gone needs no last event.
        if tx.send(Ok(event)).await.is_ok() && self.family == StreamFamily::OpenAiChat {
            let _ = tx.send(Ok(Event::default().data("[DONE]"))).await;
        }
        self.stopped = Some(why);
        true
    }

    /// Has an operator stopped this stream's run? Ask once per upstream
    /// event, before forwarding it. Polls on the first event (an abort that
    /// landed between the pre-flight check and the first byte) and then
    /// every [`ABORT_POLL_CHUNKS`] events. On a hit it records the block on
    /// the intervention ("it actually bit") — the same record a pre-flight
    /// abort makes — and stays `true`: the caller emits its terminal event
    /// and drops the upstream connection, which is what stops the provider
    /// generating, and billing.
    pub async fn run_aborted(&mut self, state: &crate::services::SharedState) -> bool {
        if self.aborted {
            return true;
        }
        let Some((tenant_id, run_id)) = self.run.as_ref() else {
            return false;
        };
        self.abort_polls += 1;
        if self.abort_polls != 1 && !self.should_poll_abort(self.abort_polls) {
            return false;
        }
        if crate::services::run_intervention::check(
            &state.db,
            Some(&state.run_abort_cache),
            tenant_id,
            run_id,
        )
        .await
        .is_some()
        {
            crate::services::run_intervention::record_block(&state.db, tenant_id, run_id).await;
            tracing::warn!(run = %run_id, "run aborted mid-stream — terminating");
            self.aborted = true;
        }
        self.aborted
    }

    /// How the guard ended the stream (see [`StreamOutcome`]).
    pub fn outcome(&self) -> StreamOutcome {
        if let Some(r) = &self.hold_refused {
            StreamOutcome::HoldRefused(r.clone())
        } else if let Some(why) = &self.stopped {
            StreamOutcome::TenantStopped(why.clone())
        } else if self.aborted {
            StreamOutcome::RunAborted
        } else if let Some(v) = self.checker.violation() {
            StreamOutcome::GuardrailBlocked(v.clone())
        } else {
            StreamOutcome::Completed
        }
    }

    /// Record how the guard ended the stream on the stream's own outcome row
    /// ([`StreamOutcome::stamp`]).
    pub fn stamp_outcome(&self, log: &mut crate::models::db::ProxyLogInsert) {
        self.outcome().stamp(log);
        if self.redacted_pii() {
            crate::services::proxy_logger::apply_pii_detected(log);
        }
    }

    /// Test-only constructor to force a posture regardless of config.
    #[cfg(test)]
    pub fn with_sync(
        sync: bool,
        configs: Vec<GuardrailConfig>,
        http_client: reqwest::Client,
    ) -> Self {
        let mut g = Self::new(configs, http_client);
        g.sync = sync;
        g
    }

    pub fn is_sync(&self) -> bool {
        self.sync
    }

    /// True when there are no output guardrails at all — the caller can
    /// skip the per-chunk machinery entirely and forward verbatim.
    pub fn is_noop(&self) -> bool {
        self.checker.configs.is_empty()
    }

    /// Process one OpenAI-shaped SSE chunk (`data:` JSON, never
    /// `[DONE]`). Returns the payloads to forward, or a Block.
    /// Has an operator stopped this run mid-stream?
    ///
    /// Polled from the streaming loop rather than checked per chunk: the
    /// lookup is a lock-free map read, but a token stream can emit hundreds
    /// of chunks a second and there is no value in asking that often. Every
    /// `ABORT_POLL_CHUNKS` chunks bounds the delay to a fraction of a
    /// second while keeping the cost invisible.
    ///
    /// On a trip the caller emits a terminal event and drops the upstream
    /// connection, which is what stops the provider generating — and
    /// billing. This is the one place abort *can* interrupt work already in
    /// flight, because a stream is a sequence of actions rather than one.
    pub fn should_poll_abort(&self, chunks_seen: usize) -> bool {
        chunks_seen > 0 && chunks_seen.is_multiple_of(ABORT_POLL_CHUNKS)
    }

    pub async fn process(&mut self, chunk_json: &str) -> StreamAction {
        // Reasoning is not scanned, and the verbatim branch below would
        // forward it past a policy that can block or redact the answer.
        let without_reasoning = if self.sync {
            strip_reasoning(chunk_json)
        } else {
            None
        };
        let chunk_json = match without_reasoning.as_deref() {
            Some(stripped) => {
                // What was removed may be the server tools' output alone.
                if chunk_reasoning(chunk_json).is_some() || chunk_json.contains("thinking_blocks") {
                    self.reasoning_withheld = true;
                }
                stripped
            }
            None => {
                if let Some(text) = chunk_reasoning(chunk_json) {
                    self.reasoning.push_str(&text);
                }
                chunk_json
            }
        };
        if self.template.is_none() {
            self.template = ChunkTemplate::from_chunk(chunk_json);
        }
        let parts = analyze_chunk(chunk_json);

        // Nothing to withhold or modify: async-interrupt — forward verbatim,
        // scan on a debounce (tool-call arguments too), Block to terminate.
        if !self.sync {
            let mut touched: Vec<u64> = Vec::new();
            for (index, text) in &parts.contents {
                self.lane(*index).accumulated.push_str(text);
                touched.push(*index);
            }
            if parts.has_tool_calls
                && let Ok(v) = serde_json::from_str::<Value>(chunk_json)
            {
                for (index, arguments) in tool_calls::delta_arguments_by_choice(&v) {
                    self.lane(index).accumulated.push_str(&arguments);
                    touched.push(index);
                }
            }
            for index in touched {
                if let Some(reason) = self.async_scan(index).await {
                    return StreamAction::Block(reason);
                }
            }
            return StreamAction::Emit(vec![chunk_json.to_string()]);
        }

        // Sync buffer-and-release: text by segments (each choice its own),
        // tool calls whole.
        let mut payloads = Vec::new();
        for (index, text) in &parts.contents {
            let segments = self.choice_segs.entry(*index).or_default().push(text);
            for seg in segments {
                match self.check(&seg).await {
                    CheckResult::Block(r) => return StreamAction::Block(r),
                    CheckResult::Text(t) => {
                        payloads.push(content_chunk(self.template_ref(), *index, &t))
                    }
                }
            }
        }
        if !parts.has_tool_calls && !parts.structural {
            return StreamAction::Emit(payloads);
        }
        let Ok(chunk) = serde_json::from_str::<Value>(chunk_json) else {
            return StreamAction::Emit(payloads);
        };
        if parts.has_tool_calls {
            let complete = match self.tool_calls.ingest(&chunk) {
                tool_calls::Ingested::TooLarge => {
                    return StreamAction::Block(self.refuse(TOOL_ARGUMENTS_TOO_LARGE));
                }
                tool_calls::Ingested::Complete(keys) => self.tool_calls.take(&keys),
            };
            if let Err(r) = self.release_tool_calls(complete, &mut payloads).await {
                return StreamAction::Block(r);
            }
        }
        // Structural frame (finish/role/usage/error): flush buffered content
        // and the finishing choices' tool calls first (so all of it precedes
        // the finish), then forward what is left of the frame.
        if parts.structural {
            // The choices that end here, or every choice on a frame that
            // ends the stream (usage, an error).
            let ends_all = chunk.get("usage").is_some_and(|u| !u.is_null())
                || chunk.get("error").is_some_and(|e| !e.is_null());
            let flushing: Vec<u64> = if ends_all {
                self.choice_segs.keys().copied().collect()
            } else {
                parts.finishing.clone()
            };
            if let Err(r) = self.flush_choices(&flushing, &mut payloads).await {
                return StreamAction::Block(r);
            }
            for choice in tool_calls::finishing_choices(&chunk) {
                let calls = self.tool_calls.take_choice(Some(choice));
                if let Err(r) = self.release_tool_calls(calls, &mut payloads).await {
                    return StreamAction::Block(r);
                }
            }
            if let Some(rest) = tool_calls::strip_guarded(&chunk) {
                payloads.push(rest);
            }
        }
        StreamAction::Emit(payloads)
    }

    /// Release the held-back text of `choices`, checked; `Err` carries the
    /// reason to stop.
    async fn flush_choices(
        &mut self,
        choices: &[u64],
        payloads: &mut Vec<String>,
    ) -> Result<(), String> {
        for index in choices {
            let Some(rem) = self
                .choice_segs
                .get_mut(index)
                .and_then(StreamSegmenter::flush)
            else {
                continue;
            };
            match self.check(&rem).await {
                CheckResult::Block(r) => return Err(r),
                CheckResult::Text(t) => {
                    payloads.push(content_chunk(self.template_ref(), *index, &t))
                }
            }
        }
        Ok(())
    }

    /// The async scan lane `index`.
    fn lane(&mut self, index: u64) -> &mut ScanLane {
        self.lanes.entry(index).or_default()
    }

    /// Check each complete tool call's arguments and add the chunk that
    /// releases it to `payloads`; `Err` carries the reason to stop.
    async fn release_tool_calls(
        &self,
        calls: Vec<(tool_calls::CallKey, tool_calls::HeldCall)>,
        payloads: &mut Vec<String>,
    ) -> Result<(), String> {
        for (key, call) in calls {
            let arguments = self
                .guard_arguments(call.arguments(), ArgumentShape::Json)
                .await?;
            payloads.push(call.release_chunk(self.template_ref(), key, &arguments));
        }
        Ok(())
    }

    /// Async mode's debounced scan of what lane `index` has accumulated
    /// since its last one; `Some` carries the reason to stop.
    async fn async_scan(&mut self, index: u64) -> Option<String> {
        if self.checker.configs.is_empty() {
            return None;
        }
        let window = {
            let lane = self.lane(index);
            if lane.accumulated.len().saturating_sub(lane.last_check_len) < ASYNC_CHECK_INTERVAL {
                return None;
            }
            let start = scan_window_start(&lane.accumulated, lane.last_check_len);
            lane.last_check_len = lane.accumulated.len();
            // At most the scan window (plus one delta): never the whole
            // response afresh on every debounce tick.
            lane.accumulated[start..].to_string()
        };
        match self.check(&window).await {
            CheckResult::Block(r) => Some(r),
            CheckResult::Text(_) => None,
        }
    }

    /// Flush the segmenter at end-of-stream (covers the held-back tail
    /// that never reached a boundary). Returns trailing payloads or a
    /// Block. Caller invokes this once after the upstream loop ends, in
    /// sync mode, before emitting the final `[DONE]`.
    pub async fn finish(&mut self) -> StreamAction {
        if !self.sync {
            if let CheckResult::Block(r) = self.check_unscanned_tail().await {
                return StreamAction::Block(r);
            }
            return StreamAction::Emit(vec![]);
        }
        let mut payloads = Vec::new();
        let every: Vec<u64> = self.choice_segs.keys().copied().collect();
        if let Err(r) = self.flush_choices(&every, &mut payloads).await {
            return StreamAction::Block(r);
        }
        // A stream that ends without a finish chunk (or whose finish chunk the
        // route holds for tool governance) still releases its calls: the end
        // of the stream completes them.
        let calls = self.tool_calls.take_choice(None);
        if let Err(r) = self.release_tool_calls(calls, &mut payloads).await {
            return StreamAction::Block(r);
        }
        StreamAction::Emit(payloads)
    }

    /// Text-level counterpart of [`process`](Self::process) for streaming
    /// wire formats that are **not** OpenAI-shaped — native Anthropic
    /// `content_block_delta.delta.text` and native Gemini
    /// `candidates[].content.parts[].text`. Feeds raw assistant text
    /// through the same segmenter + orchestrator and returns the
    /// **redacted** text segments for the caller to re-inject into its own
    /// envelope. In sync mode this redacts (held-back, segment-boundary);
    /// in async mode it forwards verbatim and scans on a debounce. Returns
    /// [`TextAction::Block`] to terminate.
    ///
    /// In **async** mode the returned `Emit` is empty — the caller already
    /// holds the original event and should forward it verbatim; this call
    /// exists only to drive Block detection. In **sync** mode the caller
    /// must emit one envelope per returned segment (and nothing when the
    /// segment list is empty, i.e. the text is being held back).
    pub async fn process_text(&mut self, text: &str) -> TextAction {
        // No redaction: async-interrupt. Caller forwards the original event
        // verbatim; we only scan to decide whether to Block.
        if !self.sync {
            self.lane(0).accumulated.push_str(text);
            if let Some(reason) = self.async_scan(0).await {
                return TextAction::Block(reason);
            }
            return TextAction::Emit(vec![]);
        }

        // Sync buffer-and-release: redact each released segment.
        let mut out = Vec::new();
        for seg in self.seg.push(text) {
            match self.check(&seg).await {
                CheckResult::Block(r) => return TextAction::Block(r),
                CheckResult::Text(t) => out.push(t),
            }
        }
        TextAction::Emit(out)
    }

    /// Flush the held-back tail for the text API (sync mode). Mirrors
    /// [`finish`](Self::finish) but returns plain text segments.
    pub async fn finish_text(&mut self) -> TextAction {
        if !self.sync {
            if let CheckResult::Block(r) = self.check_unscanned_tail().await {
                return TextAction::Block(r);
            }
            return TextAction::Emit(vec![]);
        }
        if let Some(rem) = self.seg.flush() {
            match self.check(&rem).await {
                CheckResult::Block(r) => return TextAction::Block(r),
                CheckResult::Text(t) => return TextAction::Emit(vec![t]),
            }
        }
        TextAction::Emit(vec![])
    }

    /// Check, whole, a text the upstream repeats outside the deltas.
    ///
    /// A Responses stream says the answer more than once: in the
    /// `output_text.delta` events, and again in `output_text.done`,
    /// `content_part.done`, `output_item.done` and `response.completed`.
    /// Where the deltas are being redacted (sync mode) the repeats must
    /// carry the same redactions, or the client receives the original text
    /// one event after its redacted form. Returns the text to send in its
    /// place, or `Block`. Outside sync mode the deltas go out verbatim, so
    /// the repeat does too.
    pub async fn check_repeated_text(&self, text: &str) -> TextAction {
        if !self.sync {
            return TextAction::Emit(vec![text.to_string()]);
        }
        match self.check(text).await {
            CheckResult::Block(r) => TextAction::Block(r),
            CheckResult::Text(t) => TextAction::Emit(vec![t]),
        }
    }

    fn template_ref(&self) -> &ChunkTemplate {
        // `process` sets `template` on the first chunk; this is only
        // reached after at least one chunk, but stay defensive.
        static FALLBACK: std::sync::OnceLock<ChunkTemplate> = std::sync::OnceLock::new();
        self.template
            .as_ref()
            .unwrap_or_else(|| FALLBACK.get_or_init(ChunkTemplate::fallback))
    }

    /// Async mode scans on a debounce: the text after the last scan has
    /// been forwarded but not checked. At the end of the stream it is, so a
    /// check that only warns sees the whole answer (and what it finds is
    /// recorded, `guardrails::flags`).
    async fn check_unscanned_tail(&mut self) -> CheckResult {
        if self.checker.configs.is_empty() {
            return CheckResult::Text(String::new());
        }
        let mut tails = Vec::new();
        for lane in self.lanes.values_mut() {
            if lane.accumulated.len() > lane.last_check_len {
                let start = scan_window_start(&lane.accumulated, lane.last_check_len);
                lane.last_check_len = lane.accumulated.len();
                tails.push(lane.accumulated[start..].to_string());
            }
        }
        for tail in tails {
            if let CheckResult::Block(r) = self.check(&tail).await {
                return CheckResult::Block(r);
            }
        }
        CheckResult::Text(String::new())
    }

    async fn check(&self, text: &str) -> CheckResult {
        self.checker.check(text).await
    }
}

enum CheckResult {
    /// Forward this (possibly redacted) text.
    Text(String),
    /// Terminate with this reason.
    Block(String),
}

/// Accumulates OpenAI streaming `tool_calls` deltas into complete tool calls
/// so the post-stream output governance (banned-argument patterns, argument
/// policies, tool-call rate counters) can run on STREAMED responses too.
///
/// Streaming previously bypassed all tool-call governance: `delta.tool_calls`
/// fragments were forwarded verbatim and never scanned/counted, so a client
/// could stream to evade per-group tool-call limits or banned-argument rules.
/// The caller ingests every chunk, then at finish reconstructs a
/// chat-completion response body via [`ToolCallAccumulator::to_response_body`]
/// and feeds it to the same `apply_response_governance` the non-streaming path
/// uses.
#[derive(Default)]
pub struct ToolCallAccumulator {
    /// Indexed by the OpenAI `tool_calls[].index`; grown as needed.
    calls: Vec<ToolCallParts>,
}

#[derive(Default, Clone)]
struct ToolCallParts {
    id: String,
    name: String,
    arguments: String,
}

impl ToolCallAccumulator {
    /// Merge one OpenAI streaming chunk's `delta.tool_calls` into the
    /// accumulator. Non-tool chunks (text deltas, usage, finish) are ignored.
    pub fn ingest_chunk_str(&mut self, data: &str) {
        let Ok(chunk) = serde_json::from_str::<Value>(data) else {
            return;
        };
        self.ingest_chunk(&chunk);
    }

    pub fn ingest_chunk(&mut self, chunk: &Value) {
        let Some(tool_calls) = chunk
            .get("choices")
            .and_then(|c| c.get(0))
            .and_then(|c| c.get("delta"))
            .and_then(|d| d.get("tool_calls"))
            .and_then(|t| t.as_array())
        else {
            return;
        };
        for (pos, tc) in tool_calls.iter().enumerate() {
            // `index` identifies the call across chunks; fall back to array
            // position if a provider omits it.
            let idx = tc
                .get("index")
                .and_then(|i| i.as_u64())
                .map(|i| i as usize)
                .unwrap_or(pos);
            if idx >= self.calls.len() {
                self.calls.resize(idx + 1, ToolCallParts::default());
            }
            let slot = &mut self.calls[idx];
            if let Some(id) = tc.get("id").and_then(|v| v.as_str())
                && !id.is_empty()
            {
                slot.id = id.to_string();
            }
            if let Some(name) = tc
                .get("function")
                .and_then(|f| f.get("name"))
                .and_then(|n| n.as_str())
                && !name.is_empty()
            {
                slot.name = name.to_string();
            }
            if let Some(args) = tc
                .get("function")
                .and_then(|f| f.get("arguments"))
                .and_then(|a| a.as_str())
            {
                slot.arguments.push_str(args);
            }
        }
    }

    pub fn is_empty(&self) -> bool {
        self.calls.is_empty()
    }

    /// Reconstruct a minimal OpenAI chat-completion response body carrying the
    /// accumulated tool calls, shaped exactly like the non-streaming response
    /// so `apply_response_governance` / `count_response_tool_calls` see the
    /// same structure.
    pub fn to_response_body(&self, finish_reason: Option<&str>) -> Value {
        let tool_calls: Vec<Value> = self
            .calls
            .iter()
            .enumerate()
            .map(|(i, c)| {
                json!({
                    "index": i,
                    "id": c.id,
                    "type": "function",
                    "function": { "name": c.name, "arguments": c.arguments },
                })
            })
            .collect();
        json!({
            "choices": [{
                "index": 0,
                "message": { "role": "assistant", "content": null, "tool_calls": tool_calls },
                "finish_reason": finish_reason.unwrap_or("tool_calls"),
            }]
        })
    }
}

#[cfg(test)]
mod tool_acc_tests {
    use super::*;

    #[test]
    fn empty_when_no_tool_calls() {
        let mut acc = ToolCallAccumulator::default();
        acc.ingest_chunk_str(r#"{"choices":[{"delta":{"content":"hi"}}]}"#);
        acc.ingest_chunk_str(r#"{"choices":[{"delta":{},"finish_reason":"stop"}]}"#);
        assert!(acc.is_empty());
    }

    #[test]
    fn accumulates_split_argument_fragments() {
        let mut acc = ToolCallAccumulator::default();
        // First delta carries id + name + partial args; later deltas append.
        acc.ingest_chunk_str(
            r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"id":"call_a","type":"function","function":{"name":"send_email","arguments":"{\"to\":"}}]}}]}"#,
        );
        acc.ingest_chunk_str(
            r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"arguments":"\"x@y.z\"}"}}]}}]}"#,
        );
        assert!(!acc.is_empty());
        let body = acc.to_response_body(Some("tool_calls"));
        let tc = &body["choices"][0]["message"]["tool_calls"][0];
        assert_eq!(tc["id"], "call_a");
        assert_eq!(tc["function"]["name"], "send_email");
        assert_eq!(tc["function"]["arguments"], "{\"to\":\"x@y.z\"}");
        assert_eq!(body["choices"][0]["finish_reason"], "tool_calls");
    }

    #[test]
    fn handles_parallel_tool_calls_by_index() {
        let mut acc = ToolCallAccumulator::default();
        acc.ingest_chunk_str(
            r#"{"choices":[{"delta":{"tool_calls":[
                {"index":0,"id":"a","type":"function","function":{"name":"f","arguments":"{}"}},
                {"index":1,"id":"b","type":"function","function":{"name":"g","arguments":"{}"}}
            ]}}]}"#,
        );
        let body = acc.to_response_body(Some("tool_calls"));
        let calls = body["choices"][0]["message"]["tool_calls"]
            .as_array()
            .unwrap();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0]["id"], "a");
        assert_eq!(calls[1]["id"], "b");
    }

    #[test]
    fn reconstructed_body_is_countable_by_governance() {
        // Shape must match what count_response_tool_calls / the banned-arg
        // check expect (choices[].message.tool_calls[].function.arguments).
        let mut acc = ToolCallAccumulator::default();
        acc.ingest_chunk_str(
            r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"id":"x","function":{"name":"t","arguments":"{\"a\":1}"}}]}}]}"#,
        );
        let body = acc.to_response_body(None);
        let args = body["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"]
            .as_str()
            .unwrap();
        assert_eq!(args, "{\"a\":1}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seg_all(deltas: &[&str]) -> (Vec<String>, Option<String>) {
        let mut s = StreamSegmenter::new();
        let mut out = Vec::new();
        for d in deltas {
            out.extend(s.push(d));
        }
        let tail = s.flush();
        (out, tail)
    }

    #[test]
    fn short_text_held_until_flush() {
        // Below the overlap threshold: nothing released until flush.
        let (segs, tail) = seg_all(&["Hi ", "there"]);
        assert!(segs.is_empty(), "short text should not release early");
        assert_eq!(tail.as_deref(), Some("Hi there"));
    }

    #[test]
    fn flush_reassembles_full_text() {
        let words: Vec<String> = (0..60).map(|i| format!("word{i} ")).collect();
        let refs: Vec<&str> = words.iter().map(|s| s.as_str()).collect();
        let (segs, tail) = seg_all(&refs);
        let mut joined = segs.concat();
        if let Some(t) = tail {
            joined.push_str(&t);
        }
        assert_eq!(joined, words.concat(), "no text may be lost or duplicated");
    }

    #[test]
    fn segments_cut_on_whitespace_not_mid_word() {
        let big = "alpha ".repeat(60); // > SEGMENT_TARGET
        let (segs, _tail) = seg_all(&[&big]);
        assert!(!segs.is_empty(), "long text must release segments");
        for s in &segs {
            // every released segment ends at a whitespace boundary
            assert!(
                s.ends_with(char::is_whitespace),
                "segment {s:?} was cut mid-token"
            );
        }
    }

    #[test]
    fn entity_split_across_deltas_is_not_cut() {
        // A card number arriving in two frames must end up whole in one
        // released unit (segment or flush tail), never split.
        let prefix = "Your card on file is ".to_string() + &"padding ".repeat(40);
        let mut s = StreamSegmenter::new();
        let mut released = String::new();
        for seg in s.push(&prefix) {
            released.push_str(&seg);
        }
        for seg in s.push("4242 4242 ") {
            released.push_str(&seg);
        }
        for seg in s.push("4242 4242 thanks") {
            released.push_str(&seg);
        }
        if let Some(t) = s.flush() {
            released.push_str(&t);
        }
        assert!(
            released.contains("4242 4242 4242 4242"),
            "the full card must survive intact, got: {released:?}"
        );
    }

    #[test]
    fn content_chunk_is_valid_openai_shape() {
        let t = ChunkTemplate {
            id: "chatcmpl-x".into(),
            created: 123,
            model: "claude-haiku".into(),
        };
        let s = content_chunk(&t, 0, "hello [REDACTED-EMAIL]");
        let v: Value = serde_json::from_str(&s).unwrap();
        assert_eq!(v["object"], "chat.completion.chunk");
        assert_eq!(v["id"], "chatcmpl-x");
        assert_eq!(
            v["choices"][0]["delta"]["content"],
            "hello [REDACTED-EMAIL]"
        );
        assert!(v["choices"][0]["finish_reason"].is_null());
    }

    #[test]
    fn analyze_chunk_extracts_content_and_flags() {
        let c = analyze_chunk(r#"{"choices":[{"delta":{"content":"hi"},"finish_reason":null}]}"#);
        assert_eq!(c.contents, [(0, "hi".to_string())]);
        assert!(!c.has_tool_calls);
        assert!(!c.structural);

        let f = analyze_chunk(r#"{"choices":[{"delta":{},"finish_reason":"stop"}]}"#);
        assert!(f.structural);
        assert!(f.contents.is_empty());
        assert_eq!(f.finishing, [0]);

        let tc = analyze_chunk(
            r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"arguments":"{"}}]},"finish_reason":null}]}"#,
        );
        assert!(tc.has_tool_calls);
        assert!(!tc.structural, "an argument delta is held, not forwarded");

        let err = analyze_chunk(r#"{"error":{"type":"x","message":"y"}}"#);
        assert!(err.structural, "an error frame is always forwarded");

        let role = analyze_chunk(r#"{"choices":[{"delta":{"role":"assistant"}}]}"#);
        assert!(role.structural);
    }

    #[test]
    fn strip_content_keeps_structure_drops_content() {
        let out = tool_calls::strip_guarded(
            &serde_json::from_str::<Value>(
                r#"{"id":"x","choices":[{"delta":{"content":"leak","role":"assistant"},"finish_reason":"stop"}]}"#,
            )
            .unwrap(),
        )
        .unwrap();
        let v: Value = serde_json::from_str(&out).unwrap();
        assert!(v["choices"][0]["delta"].get("content").is_none());
        assert_eq!(v["choices"][0]["delta"]["role"], "assistant");
        assert_eq!(v["choices"][0]["finish_reason"], "stop");
    }

    #[test]
    fn responses_reasoning_is_emptied_in_every_shape_it_arrives_in() {
        let item = || {
            serde_json::json!({"type": "reasoning", "id": "rs_1",
                "summary": [{"type": "summary_text", "text": "why"}],
                "content": [{"type": "reasoning_text", "text": "raw why"}],
                "encrypted_content": "blob"})
        };
        let message = serde_json::json!({"type": "message", "content": [{"text": "answer"}]});

        let mut body = serde_json::json!({"output": [item(), message.clone()]});
        assert!(responses_carries_reasoning(&body));
        assert!(strip_responses_reasoning(&mut body));
        assert!(!responses_carries_reasoning(&body));
        assert_eq!(body["output"][0]["summary"], serde_json::json!([]));
        assert!(body["output"][0].get("content").is_none());
        assert_eq!(body["output"][0]["encrypted_content"], "blob");
        assert_eq!(body["output"][0]["id"], "rs_1");
        assert_eq!(body["output"][1], message);
        assert_eq!(body["reasoning_withheld"], true);

        let mut completed = serde_json::json!({"type": "response.completed",
            "response": {"output": [item()]}});
        assert!(strip_responses_reasoning(&mut completed));
        assert_eq!(
            completed["response"]["output"][0]["summary"],
            serde_json::json!([])
        );
        assert_eq!(completed["response"]["reasoning_withheld"], true);

        let mut done = serde_json::json!({"type": "response.output_item.done", "item": item()});
        assert!(strip_responses_reasoning(&mut done));
        assert_eq!(done["item"]["summary"], serde_json::json!([]));

        // Nothing readable: untouched, no marker.
        let mut empty =
            serde_json::json!({"output": [{"type": "reasoning", "summary": []}, message]});
        let before = empty.clone();
        assert!(!strip_responses_reasoning(&mut empty));
        assert_eq!(empty, before);
    }

    #[test]
    fn every_responses_reasoning_event_is_recognised_and_answer_text_is_not() {
        for name in [
            "response.reasoning_summary_part.added",
            "response.reasoning_summary_part.done",
            "response.reasoning_summary_text.delta",
            "response.reasoning_summary_text.done",
            "response.reasoning_text.delta",
            "response.reasoning_text.done",
        ] {
            assert!(is_responses_reasoning_event(name), "{name}");
        }
        for name in [
            "response.output_text.delta",
            "response.output_item.done",
            "response.completed",
            "response.function_call_arguments.delta",
        ] {
            assert!(!is_responses_reasoning_event(name), "{name}");
        }
    }

    #[test]
    fn needs_sync_when_an_enforcing_output_check_is_active() {
        let mut c = GuardrailConfig::default();
        assert!(!needs_sync(std::slice::from_ref(&c)));

        // A block-capable check on chat_output MUST run sync — async-interrupt
        // leaks the offending chunk before the verdict (regression: banned
        // words / secrets / pii-block previously stayed async and leaked).
        c.chat_output_enabled = Some(true);
        c.pii_detection_enabled = true;
        c.pii_action = Some("block".into());
        assert!(
            needs_sync(std::slice::from_ref(&c)),
            "pii block on output now forces sync (was leaky on async)"
        );

        // Redact still forces sync.
        c.pii_action = Some("redact".into());
        assert!(needs_sync(std::slice::from_ref(&c)), "redact forces sync");

        // Warn-only doesn't alter the stream → stays on the faster async path.
        c.pii_action = Some("warn".into());
        assert!(
            !needs_sync(std::slice::from_ref(&c)),
            "warn-only stays async"
        );

        // Inherently-blocking checks force sync purely by being configured.
        let mut c = GuardrailConfig {
            chat_output_enabled: Some(true),
            banned_words: Some(serde_json::json!(["forbidden"])),
            ..Default::default()
        };
        assert!(
            needs_sync(std::slice::from_ref(&c)),
            "banned_words on output forces sync"
        );
        c.banned_words = None;
        c.secrets_detection_enabled = true;
        assert!(
            needs_sync(std::slice::from_ref(&c)),
            "secrets detection on output forces sync"
        );

        // Enforcement configured but output surface off → still async.
        c.chat_output_enabled = Some(false);
        assert!(!needs_sync(std::slice::from_ref(&c)));
    }

    #[test]
    fn streaming_output_mode_override_wins_over_auto_derivation() {
        // 'sync' forces sync even with no redact check configured.
        let mut c = GuardrailConfig {
            streaming_output_mode: Some("sync".into()),
            ..Default::default()
        };
        assert!(
            needs_sync(std::slice::from_ref(&c)),
            "explicit sync forces sync"
        );

        // 'async' opts a WARN-ONLY config out of buffering (nothing to
        // withhold, so no leak).
        c.streaming_output_mode = Some("async".into());
        c.chat_output_enabled = Some(true);
        c.pii_detection_enabled = true;
        c.pii_action = Some("warn".into());
        assert!(
            !needs_sync(std::slice::from_ref(&c)),
            "async opts a warn-only output check out of sync"
        );

        // 'auto' falls back to derivation (redact → sync).
        c.streaming_output_mode = Some("auto".into());
        c.pii_action = Some("redact".into());
        assert!(
            needs_sync(std::slice::from_ref(&c)),
            "auto derives sync from redact"
        );
    }

    #[test]
    fn async_override_cannot_downgrade_a_blocking_output_check() {
        // SECURITY REGRESSION GUARD: an explicit `streaming_output_mode:
        // async` MUST NOT be able to turn a block/redact output check into a
        // leaky async-interrupt check. A block that leaks is not a block.
        for action in ["block", "redact"] {
            let c = GuardrailConfig {
                streaming_output_mode: Some("async".into()),
                chat_output_enabled: Some(true),
                pii_detection_enabled: true,
                pii_action: Some(action.into()),
                ..Default::default()
            };
            assert!(
                needs_sync(std::slice::from_ref(&c)),
                "async override must be ignored for a {action} output check"
            );
        }

        // Same for the inherently-blocking checks (no action field).
        let c = GuardrailConfig {
            streaming_output_mode: Some("async".into()),
            chat_output_enabled: Some(true),
            secrets_detection_enabled: true,
            ..Default::default()
        };
        assert!(
            needs_sync(std::slice::from_ref(&c)),
            "async override must be ignored for secrets detection on output"
        );
    }

    #[tokio::test]
    async fn process_passthrough_when_no_configs() {
        let mut g = StreamGuard::new(vec![], reqwest::Client::new());
        assert!(g.is_noop());
        let chunk = r#"{"choices":[{"delta":{"content":"hello"},"finish_reason":null}]}"#;
        match g.process(chunk).await {
            StreamAction::Emit(p) => {
                assert_eq!(p.len(), 1);
                assert_eq!(p[0], chunk, "no-config path forwards verbatim");
            }
            StreamAction::Block(_) => panic!("must not block with no configs"),
        }
    }

    #[tokio::test]
    async fn sync_mode_reconstructs_content_and_forwards_finish() {
        // Forced sync, empty configs → check() is a Pass no-op, so this
        // exercises the buffer-and-release + reconstruction path without
        // any external detector.
        let mut g = StreamGuard::with_sync(true, vec![], reqwest::Client::new());
        let mut emitted = Vec::new();
        // Stream enough content to cross a segment boundary.
        let body = "lorem ipsum dolor sit amet ".repeat(20);
        let chunk = format!(
            r#"{{"id":"x","model":"m","choices":[{{"delta":{{"content":"{}"}},"finish_reason":null}}]}}"#,
            body.trim_end()
        );
        match g.process(&chunk).await {
            StreamAction::Emit(p) => emitted.extend(p),
            StreamAction::Block(_) => panic!(),
        }
        // finish chunk
        let fin = r#"{"id":"x","model":"m","choices":[{"delta":{},"finish_reason":"stop"}]}"#;
        match g.process(fin).await {
            StreamAction::Emit(p) => emitted.extend(p),
            StreamAction::Block(_) => panic!(),
        }
        match g.finish().await {
            StreamAction::Emit(p) => emitted.extend(p),
            StreamAction::Block(_) => panic!(),
        }
        // Reassemble all emitted content deltas → must equal the input
        // text (nothing lost), and a finish chunk must be present.
        let mut reassembled = String::new();
        let mut saw_finish = false;
        for payload in &emitted {
            let v: Value = serde_json::from_str(payload).unwrap();
            if let Some(t) = v["choices"][0]["delta"]["content"].as_str() {
                reassembled.push_str(t);
            }
            if v["choices"][0]["finish_reason"].as_str() == Some("stop") {
                saw_finish = true;
            }
        }
        assert_eq!(reassembled, body.trim_end(), "content must round-trip");
        assert!(saw_finish, "finish_reason must be forwarded");
    }

    #[tokio::test]
    async fn process_text_sync_roundtrips_without_loss() {
        // The text-level API (used by native Anthropic /v1/messages and
        // native Gemini, where the wire isn't OpenAI-shaped) must release
        // every input character exactly once across process_text + the
        // finish_text flush — no loss, no duplication.
        let mut g = StreamGuard::with_sync(true, vec![], reqwest::Client::new());
        let body = "lorem ipsum dolor sit amet consectetur ".repeat(20);

        let mut released = String::new();
        // Feed the body in a few deltas, as a real stream would.
        for piece in body.as_bytes().chunks(37) {
            let s = std::str::from_utf8(piece).unwrap();
            match g.process_text(s).await {
                TextAction::Emit(segs) => released.extend(segs),
                TextAction::Block(_) => panic!("must not block with no configs"),
            }
        }
        match g.finish_text().await {
            TextAction::Emit(segs) => released.extend(segs),
            TextAction::Block(_) => panic!(),
        }
        assert_eq!(released, body, "text must round-trip with no loss");
    }

    #[tokio::test]
    async fn process_text_async_passes_through_without_emitting() {
        // With no configs the guard is async/no-op: process_text returns an
        // empty Emit (the caller forwards the original event verbatim) and
        // never blocks.
        let mut g = StreamGuard::new(vec![], reqwest::Client::new());
        match g.process_text("hello world").await {
            TextAction::Emit(segs) => assert!(
                segs.is_empty(),
                "async/no-op must not re-emit text; caller forwards verbatim"
            ),
            TextAction::Block(_) => panic!("must not block with no configs"),
        }
        match g.finish_text().await {
            TextAction::Emit(segs) => assert!(segs.is_empty()),
            TextAction::Block(_) => panic!(),
        }
    }

    // --- End-to-end redaction/block with a REAL local detector ---------
    //
    // The tests above use empty configs (the orchestrator is a Pass no-op),
    // so they only prove the segmentation/plumbing. These drive StreamGuard
    // with the built-in PII detector — which redacts/blocks locally with no
    // network — so they prove the guard actually scrubs and terminates a
    // stream. This is the engine shared by every streaming route
    // (llm/anthropic/gemini/adapter via process/process_text), so it covers
    // the redaction behaviour of all of them at one deterministic point.

    /// A config that redacts PII on `chat_output` (built-in detector,
    /// local). `needs_sync` derives sync from the redact action.
    fn pii_redact_chat_output() -> GuardrailConfig {
        GuardrailConfig {
            chat_output_enabled: Some(true),
            pii_detection_enabled: true,
            pii_action: Some("redact".into()),
            placeholder_key: Some(crate::services::guardrails::pii::test_placeholder_key()),
            ..Default::default()
        }
    }

    /// A config that blocks PII on `chat_output` (built-in detector).
    /// Block-only ⇒ async posture.
    fn pii_block_chat_output() -> GuardrailConfig {
        GuardrailConfig {
            chat_output_enabled: Some(true),
            pii_detection_enabled: true,
            pii_action: Some("block".into()),
            ..Default::default()
        }
    }

    fn delta_content(payload: &str) -> Option<String> {
        let v: Value = serde_json::from_str(payload).ok()?;
        v["choices"][0]["delta"]["content"]
            .as_str()
            .map(String::from)
    }

    #[tokio::test]
    async fn sync_mode_actually_redacts_pii_on_the_stream() {
        let mut g = StreamGuard::new(vec![pii_redact_chat_output()], reqwest::Client::new());
        assert!(
            g.is_sync(),
            "a redact chat_output check must derive sync mode"
        );

        let mut emitted = Vec::new();
        let chunk = r#"{"id":"x","model":"m","choices":[{"delta":{"content":"please reach alice@example.com today"},"finish_reason":null}]}"#;
        if let StreamAction::Emit(p) = g.process(chunk).await {
            emitted.extend(p);
        }
        if let StreamAction::Emit(p) = g.finish().await {
            emitted.extend(p);
        }
        let content: String = emitted.iter().filter_map(|p| delta_content(p)).collect();
        assert!(
            content.contains("[REDACTED-EMAIL:"),
            "redaction must fire on the stream, got: {content:?}"
        );
        assert!(
            !content.contains("alice@example.com"),
            "raw PII must never reach the wire, got: {content:?}"
        );
    }

    #[tokio::test]
    async fn process_text_actually_redacts_pii_in_sync() {
        let mut g = StreamGuard::new(vec![pii_redact_chat_output()], reqwest::Client::new());
        assert!(g.is_sync());

        let mut released = String::new();
        if let TextAction::Emit(segs) = g.process_text("please reach alice@example.com today").await
        {
            released.extend(segs);
        }
        if let TextAction::Emit(segs) = g.finish_text().await {
            released.extend(segs);
        }
        assert!(
            released.contains("[REDACTED-EMAIL:"),
            "text-API redaction must fire (native Anthropic/Gemini paths), got: {released:?}"
        );
        assert!(
            !released.contains("alice@example.com"),
            "raw PII leaked: {released:?}"
        );
    }

    #[test]
    fn the_texts_a_responses_event_repeats_are_found_and_replaced_in_order() {
        let mut completed = serde_json::json!({
            "type": "response.completed",
            "response": {"output": [
                {"type": "reasoning", "summary": [{"type": "summary_text", "text": "not the answer"}]},
                {"type": "message", "content": [
                    {"type": "output_text", "text": "first"},
                    {"type": "refusal", "refusal": "no"},
                    {"type": "output_text", "text": "second"}
                ]}
            ]}
        });
        assert_eq!(responses_repeated_texts(&completed), ["first", "second"]);
        assert!(replace_responses_repeated_texts(
            &mut completed,
            vec!["FIRST".into(), "SECOND".into()]
        ));
        assert_eq!(responses_repeated_texts(&completed), ["FIRST", "SECOND"]);
        assert_eq!(
            completed["response"]["output"][0]["summary"][0]["text"],
            "not the answer"
        );

        let mut done = serde_json::json!({"type": "response.output_text.done", "text": "whole"});
        assert_eq!(responses_repeated_texts(&done), ["whole"]);
        assert!(replace_responses_repeated_texts(
            &mut done,
            vec!["WHOLE".into()]
        ));
        assert_eq!(done["text"], "WHOLE");

        let mut part = serde_json::json!({
            "type": "response.content_part.done",
            "part": {"type": "output_text", "text": "part"}
        });
        assert_eq!(responses_repeated_texts(&part), ["part"]);
        // The wrong number of replacements changes nothing.
        assert!(!replace_responses_repeated_texts(&mut part, vec![]));
        assert_eq!(part["part"]["text"], "part");

        let delta = serde_json::json!({"type": "response.output_text.delta", "delta": "x"});
        assert!(responses_repeated_texts(&delta).is_empty());
    }

    /// A held tool call is released with every field its deltas carried
    /// besides the guarded ones: a Gemini thought signature
    /// (`extra_content`) the next turn needs was dropped.
    #[tokio::test]
    async fn a_released_tool_call_keeps_its_extra_fields() {
        let mut g = StreamGuard::new(vec![pii_redact_chat_output()], reqwest::Client::new());
        let payloads = run_chunks(
            &mut g,
            &[
                r#"{"id":"x","model":"m","choices":[{"index":0,"delta":{"role":"assistant","tool_calls":[{"index":0,"id":"c1","type":"function","function":{"name":"get_weather","arguments":"{\"city\":\"Oslo\"}"},"extra_content":{"google":{"thought_signature":"sig-A"}}}]},"finish_reason":null}]}"#,
                r#"{"id":"x","model":"m","choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}"#,
            ],
        )
        .await;
        let call = payloads
            .iter()
            .find_map(|p| p["choices"][0]["delta"]["tool_calls"].get(0).cloned())
            .expect("the call is released");
        assert_eq!(
            call["extra_content"]["google"]["thought_signature"],
            "sig-A"
        );
        assert_eq!(call["function"]["arguments"], "{\"city\":\"Oslo\"}");
    }

    /// The server tools' blocks and the citations over them are withheld
    /// from a stream a policy can block or redact; they are not reasoning.
    #[tokio::test]
    async fn server_tool_output_is_withheld_from_a_sync_stream() {
        let mut g = StreamGuard::new(vec![pii_redact_chat_output()], reqwest::Client::new());
        let payloads = run_chunks(
            &mut g,
            &[
                r#"{"id":"x","model":"m","choices":[{"index":0,"delta":{"server_tool_blocks":[{"type":"web_search_tool_result","content":[{"title":"bob@example.org"}]}]},"finish_reason":null}]}"#,
                r#"{"id":"x","model":"m","choices":[{"index":0,"delta":{"annotations":[{"type":"url_citation"}]},"finish_reason":null}]}"#,
                r#"{"id":"x","model":"m","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}"#,
            ],
        )
        .await;
        let wire = serde_json::to_string(&payloads).unwrap();
        assert!(
            !wire.contains("server_tool_blocks") && !wire.contains("bob@"),
            "{wire}"
        );
        assert!(!wire.contains("annotations"), "{wire}");
        assert!(
            !g.reasoning_record().1,
            "nothing of the reasoning was withheld"
        );
    }

    /// Feed `chunks` through a guard and return every emitted payload,
    /// parsed, after the end-of-stream flush.
    async fn run_chunks(g: &mut StreamGuard, chunks: &[&str]) -> Vec<Value> {
        let mut out = Vec::new();
        for c in chunks {
            match g.process(c).await {
                StreamAction::Emit(p) => out.extend(p),
                StreamAction::Block(r) => panic!("blocked: {r}"),
            }
        }
        match g.finish().await {
            StreamAction::Emit(p) => out.extend(p),
            StreamAction::Block(r) => panic!("blocked: {r}"),
        }
        out.iter()
            .map(|p| serde_json::from_str(p).unwrap())
            .collect()
    }

    /// The content of choice `index` as a client reassembles it.
    fn choice_text(payloads: &[Value], index: u64) -> String {
        let mut text = String::new();
        for p in payloads {
            for c in p["choices"].as_array().into_iter().flatten() {
                if c["index"].as_u64() == Some(index)
                    && let Some(t) = c["delta"]["content"].as_str()
                {
                    text.push_str(t);
                }
            }
        }
        text
    }

    /// With `n > 1` every choice is redacted and released under its own
    /// index, and each choice's finish reaches the client: the others' content
    /// was dropped and only choice 0 was checked.
    #[tokio::test]
    async fn every_choice_of_a_sync_stream_is_redacted_and_kept() {
        let mut g = StreamGuard::new(vec![pii_redact_chat_output()], reqwest::Client::new());
        assert!(g.is_sync());
        let payloads = run_chunks(
            &mut g,
            &[
                r#"{"id":"x","model":"m","choices":[{"index":0,"delta":{"role":"assistant","content":""},"finish_reason":null},{"index":1,"delta":{"role":"assistant","content":""},"finish_reason":null}]}"#,
                r#"{"id":"x","model":"m","choices":[{"index":0,"delta":{"content":"write to alice@"},"finish_reason":null}]}"#,
                r#"{"id":"x","model":"m","choices":[{"index":1,"delta":{"content":"mail bob@example.org now"},"finish_reason":null}]}"#,
                r#"{"id":"x","model":"m","choices":[{"index":0,"delta":{"content":"example.com soon"},"finish_reason":null}]}"#,
                r#"{"id":"x","model":"m","choices":[{"index":1,"delta":{},"finish_reason":"stop"}]}"#,
                r#"{"id":"x","model":"m","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}"#,
            ],
        )
        .await;
        let zero = choice_text(&payloads, 0);
        let one = choice_text(&payloads, 1);
        let zero_ph = crate::services::guardrails::pii::placeholder(
            &crate::services::guardrails::pii::test_placeholder_key(),
            "email",
            "alice@example.com",
        );
        let one_ph = crate::services::guardrails::pii::placeholder(
            &crate::services::guardrails::pii::test_placeholder_key(),
            "email",
            "bob@example.org",
        );
        assert!(
            zero.contains(&zero_ph) && !zero.contains("alice@"),
            "{zero:?}"
        );
        assert!(zero.ends_with(" soon"), "{zero:?}");
        assert!(one.contains(&one_ph) && !one.contains("bob@"), "{one:?}");
        assert!(one.starts_with("mail ") && one.ends_with(" now"), "{one:?}");
        let finishes: Vec<u64> = payloads
            .iter()
            .flat_map(|p| p["choices"].as_array().cloned().unwrap_or_default())
            .filter(|c| c["finish_reason"] == "stop")
            .filter_map(|c| c["index"].as_u64())
            .collect();
        assert_eq!(finishes, [1, 0], "{payloads:?}");
    }

    /// Async mode watches every choice, each on its own: an entity split
    /// across one choice's deltas is still whole for the check.
    #[tokio::test]
    async fn async_mode_scans_every_choice_apart() {
        let mut g =
            StreamGuard::with_sync(false, vec![pii_block_chat_output()], reqwest::Client::new());
        let mut blocked = false;
        for c in [
            r#"{"choices":[{"index":0,"delta":{"content":"hello there "},"finish_reason":null}]}"#,
            r#"{"choices":[{"index":1,"delta":{"content":"write to carol@"},"finish_reason":null}]}"#,
            r#"{"choices":[{"index":0,"delta":{"content":"general text "},"finish_reason":null}]}"#,
            r#"{"choices":[{"index":1,"delta":{"content":"example.com today"},"finish_reason":null}]}"#,
        ] {
            if let StreamAction::Block(_) = g.process(c).await {
                blocked = true;
            }
        }
        if !blocked {
            blocked = matches!(g.finish().await, StreamAction::Block(_));
        }
        assert!(blocked, "the address in choice 1 was not seen whole");
    }

    #[tokio::test]
    async fn a_repeated_text_is_redacted_in_sync_and_untouched_otherwise() {
        let g = StreamGuard::new(vec![pii_redact_chat_output()], reqwest::Client::new());
        assert!(g.is_sync());
        match g.check_repeated_text("reach alice@example.com today").await {
            TextAction::Emit(t) => {
                assert_eq!(t.len(), 1);
                assert!(t[0].contains("[REDACTED-EMAIL:"), "{t:?}");
                assert!(!t[0].contains("alice@example.com"), "{t:?}");
            }
            TextAction::Block(r) => panic!("redact, not block: {r}"),
        }

        let blocking = StreamGuard::new(vec![pii_block_chat_output()], reqwest::Client::new());
        if blocking.is_sync() {
            assert!(matches!(
                blocking
                    .check_repeated_text("reach alice@example.com")
                    .await,
                TextAction::Block(_)
            ));
        }

        let none = StreamGuard::new(vec![], reqwest::Client::new());
        match none.check_repeated_text("reach alice@example.com").await {
            TextAction::Emit(t) => assert_eq!(t, ["reach alice@example.com"]),
            TextAction::Block(r) => panic!("no policy, no block: {r}"),
        }
    }

    #[tokio::test]
    async fn async_mode_blocks_the_stream_on_pii() {
        // Block-capable checks now auto-derive sync (the leak-safe default),
        // so to exercise the async-interrupt path we force it — the posture an
        // operator opts into explicitly via streaming_output_mode='async'
        // (lower latency, accepting that the triggering chunk may already be
        // in flight).
        let mut g =
            StreamGuard::with_sync(false, vec![pii_block_chat_output()], reqwest::Client::new());
        assert!(!g.is_sync(), "forced async posture");

        // Below ASYNC_CHECK_INTERVAL: the detector hasn't been run yet, so a
        // short clean delta is forwarded, not blocked.
        let short = format!(
            r#"{{"choices":[{{"delta":{{"content":"{}"}}}}]}}"#,
            "ok ".repeat(10)
        );
        match g.process(&short).await {
            StreamAction::Emit(_) => {}
            StreamAction::Block(_) => panic!("must not block before the debounce interval"),
        }

        // Cross the interval with PII in the accumulated text → Block.
        let big = format!(
            r#"{{"choices":[{{"delta":{{"content":"{} now email bob@example.com"}}}}]}}"#,
            "filler ".repeat(60)
        );
        match g.process(&big).await {
            StreamAction::Block(_) => {}
            StreamAction::Emit(_) => panic!("must block once PII is scanned past the interval"),
        }
    }

    #[tokio::test]
    async fn process_text_blocks_in_async_on_pii() {
        // Force the async-interrupt posture (block-capable checks otherwise
        // auto-derive sync now — see async_mode_blocks_the_stream_on_pii).
        let mut g =
            StreamGuard::with_sync(false, vec![pii_block_chat_output()], reqwest::Client::new());
        assert!(!g.is_sync());

        // One delta large enough to trip the debounce, carrying PII.
        let body = format!("{} contact carol@example.com", "filler ".repeat(60));
        match g.process_text(&body).await {
            TextAction::Block(_) => {}
            TextAction::Emit(_) => {
                panic!("text-API async path must block on PII past the interval")
            }
        }
    }

    #[test]
    fn a_response_that_fits_the_window_is_scanned_whole() {
        // The windowing must be invisible for ordinary completions: below
        // ASYNC_SCAN_WINDOW every scan still covers the entire response,
        // exactly as the full-rescan version did.
        let text = "a".repeat(ASYNC_SCAN_WINDOW);
        assert_eq!(scan_window_start(&text, 0), 0);
        assert_eq!(scan_window_start(&text, 4000), 0);
    }

    #[test]
    fn the_window_never_starts_mid_character() {
        // Slicing a String at a non-boundary panics, and a stream of CJK
        // or emoji lands on one routinely.
        let text = "é".repeat(ASYNC_SCAN_WINDOW); // 2 bytes each
        let start = scan_window_start(&text, text.len());
        assert!(text.is_char_boundary(start));
        let _ = &text[start..]; // must not panic
    }

    #[tokio::test]
    async fn async_scan_catches_pii_straddling_a_scan_boundary() {
        // The regression this windowing could have introduced: an entity
        // whose first half arrived before a scan and whose second half
        // arrives after it. The overlap floor is what keeps it whole, and
        // it only bites when a single delta is larger than the window —
        // hence the deliberately oversized deltas here.
        let mut g =
            StreamGuard::with_sync(false, vec![pii_block_chat_output()], reqwest::Client::new());

        // Scan 1: no PII — the address is cut short of a TLD, so nothing
        // matches yet.
        let head = format!("{}dave@exa", "filler ".repeat(3000));
        match g.process_text(&head).await {
            TextAction::Emit(_) => {}
            TextAction::Block(_) => panic!("half an address is not PII"),
        }

        // Scan 2: completes the address, then buries it under more than a
        // window's worth of prose. Without the overlap the next window
        // would begin after `dave@exa` and the address would never be seen
        // whole by any scan.
        let tail = format!("mple.com {}", "filler ".repeat(2000));
        match g.process_text(&tail).await {
            TextAction::Block(_) => {}
            TextAction::Emit(_) => {
                panic!("PII straddling a scan boundary must still block")
            }
        }
    }

    // ---- mid-stream abort polling --------------------

    #[test]
    fn the_abort_poll_fires_on_the_interval_and_never_on_the_first_chunk() {
        let g = StreamGuard::new(Vec::new(), reqwest::Client::new());
        // Nothing has streamed yet: an abort check before the first chunk
        // would duplicate the preflight gate that already ran.
        assert!(!g.should_poll_abort(0));
        assert!(!g.should_poll_abort(1));
        assert!(g.should_poll_abort(ABORT_POLL_CHUNKS));
        assert!(g.should_poll_abort(ABORT_POLL_CHUNKS * 3));
        assert!(!g.should_poll_abort(ABORT_POLL_CHUNKS + 1));
    }

    // Per-chunk would be free but pointless on a stream emitting hundreds
    // of chunks a second; too coarse and an operator watches a stopped run
    // keep talking. Checked at compile time — the bound is a constant.
    const _: () = assert!(ABORT_POLL_CHUNKS >= 8, "too chatty to be worth it");
    const _: () = assert!(ABORT_POLL_CHUNKS <= 128, "too coarse to feel responsive");

    // -- reasoning -----------------------------------------------------------

    #[test]
    fn reasoning_is_found_and_removed_only_where_it_exists() {
        let plain = r#"{"choices":[{"index":0,"delta":{"content":"hi"}}]}"#;
        assert_eq!(strip_reasoning(plain), None);
        assert_eq!(chunk_reasoning(plain), None);

        let reasoning = r#"{"choices":[{"index":0,"delta":{"reasoning_content":"why"}}]}"#;
        assert_eq!(chunk_reasoning(reasoning).as_deref(), Some("why"));
        let stripped = strip_reasoning(reasoning).unwrap();
        assert!(!stripped.contains("why"));

        let blocks = r#"{"choices":[{"index":0,"delta":{"thinking_blocks":[{"type":"thinking","thinking":"why","signature":"s"}]}}]}"#;
        assert!(!strip_reasoning(blocks).unwrap().contains("signature"));

        // Signed blocks with no readable text replay the turn; they stay.
        let omitted = r#"{"choices":[{"index":0,"delta":{"thinking_blocks":[{"type":"thinking","thinking":"","signature":"s"},{"type":"redacted_thinking","data":"d"}]}}]}"#;
        assert_eq!(strip_reasoning(omitted), None);

        // The words appearing in the answer are not reasoning.
        let answer = r#"{"choices":[{"index":0,"delta":{"content":"reasoning_content"}}]}"#;
        assert_eq!(strip_reasoning(answer), None);
    }

    #[tokio::test]
    async fn a_policy_that_can_block_keeps_reasoning_off_the_wire() {
        let mut guard = StreamGuard::with_sync(true, Vec::new(), reqwest::Client::new());
        let chunk = r#"{"id":"x","choices":[{"index":0,"delta":{"reasoning_content":"secret"}}]}"#;
        let StreamAction::Emit(out) = guard.process(chunk).await else {
            panic!("no block expected");
        };
        assert!(out.iter().all(|p| !p.contains("secret")), "{out:?}");
        assert_eq!(guard.reasoning_record(), (None, true));

        // Reasoning after a tool call is withheld too.
        let tool = r#"{"id":"x","choices":[{"index":0,"delta":{"tool_calls":[{"index":0}]}}]}"#;
        guard.process(tool).await;
        let StreamAction::Emit(out) = guard.process(chunk).await else {
            panic!("no block expected");
        };
        assert!(out.iter().all(|p| !p.contains("secret")), "{out:?}");
    }

    // -- streamed tool calls -------------------------------------------------

    /// Run `chunks` through `guard` and return every payload it emitted, or
    /// the block reason.
    async fn drive(guard: &mut StreamGuard, chunks: &[&str]) -> Result<Vec<String>, String> {
        let mut out = Vec::new();
        for chunk in chunks {
            match guard.process(chunk).await {
                StreamAction::Emit(p) => out.extend(p),
                StreamAction::Block(r) => return Err(r),
            }
        }
        match guard.finish().await {
            StreamAction::Emit(p) => out.extend(p),
            StreamAction::Block(r) => return Err(r),
        }
        Ok(out)
    }

    /// The arguments of tool call `index` as the client reassembles them.
    fn wire_arguments(payloads: &[String], index: u64) -> String {
        let mut args = String::new();
        for p in payloads {
            let v: Value = serde_json::from_str(p).unwrap();
            for tc in v["choices"][0]["delta"]["tool_calls"]
                .as_array()
                .into_iter()
                .flatten()
            {
                if tc["index"].as_u64() == Some(index) {
                    args.push_str(tc["function"]["arguments"].as_str().unwrap_or(""));
                }
            }
        }
        args
    }

    const TOOL_START: &str = r#"{"id":"c","model":"m","choices":[{"index":0,"delta":{"role":"assistant","content":null,"tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"send_email","arguments":"{\"to\":\"ali"}}]},"finish_reason":null}]}"#;
    const TOOL_MID: &str = r#"{"id":"c","model":"m","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"ce@example"}}]},"finish_reason":null}]}"#;
    const TOOL_END: &str = r#"{"id":"c","model":"m","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":".com\"}"}}]},"finish_reason":null}]}"#;
    const TOOL_FINISH: &str =
        r#"{"id":"c","model":"m","choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}"#;

    #[tokio::test]
    async fn streamed_tool_call_arguments_are_redacted_before_release() {
        let mut guard = StreamGuard::new(vec![pii_redact_chat_output()], reqwest::Client::new());
        let out = drive(&mut guard, &[TOOL_START, TOOL_MID, TOOL_END, TOOL_FINISH])
            .await
            .expect("redact, not block");
        let args = wire_arguments(&out, 0);
        assert!(!args.contains("alice@example.com"), "{args}");
        let parsed: Value = serde_json::from_str(&args).expect("still JSON");
        assert_eq!(
            parsed["to"],
            crate::services::guardrails::pii::placeholder(
                &crate::services::guardrails::pii::test_placeholder_key(),
                "email",
                "alice@example.com",
            )
        );
        assert!(
            out.iter().all(|p| !p.contains("alice@example.com")
                && !p.contains("ali\\\"")
                && !p.contains("ce@example")),
            "no fragment of the raw argument may reach the wire: {out:?}"
        );
        let finish_at = out
            .iter()
            .position(|p| {
                p.contains("\"tool_calls\"}") || p.contains("finish_reason\":\"tool_calls")
            })
            .unwrap();
        let args_at = out.iter().position(|p| p.contains("REDACTED")).unwrap();
        assert!(
            args_at < finish_at,
            "the call is released before the finish: {out:?}"
        );
    }

    #[tokio::test]
    async fn text_after_a_tool_call_is_still_redacted() {
        let mut guard = StreamGuard::new(vec![pii_redact_chat_output()], reqwest::Client::new());
        let text = r#"{"id":"c","model":"m","choices":[{"index":0,"delta":{"content":"write to bob@example.com later"},"finish_reason":null}]}"#;
        let out = drive(
            &mut guard,
            &[TOOL_START, TOOL_MID, TOOL_END, text, TOOL_FINISH],
        )
        .await
        .expect("redact, not block");
        let content: String = out.iter().filter_map(|p| delta_content(p)).collect();
        let expected = crate::services::guardrails::pii::placeholder(
            &crate::services::guardrails::pii::test_placeholder_key(),
            "email",
            "bob@example.com",
        );
        assert!(content.contains(&expected), "{content:?}");
        assert!(
            out.iter().all(|p| !p.contains("bob@example.com")),
            "{out:?}"
        );
    }

    #[tokio::test]
    async fn a_blocking_policy_stops_a_tool_call_before_any_argument_leaves() {
        let mut guard = StreamGuard::new(vec![pii_block_chat_output()], reqwest::Client::new());
        assert!(guard.is_sync());
        let mut sent = Vec::new();
        let mut blocked = false;
        for chunk in [TOOL_START, TOOL_MID, TOOL_END, TOOL_FINISH] {
            match guard.process(chunk).await {
                StreamAction::Emit(p) => sent.extend(p),
                StreamAction::Block(_) => {
                    blocked = true;
                    break;
                }
            }
        }
        if !blocked {
            blocked = matches!(guard.finish().await, StreamAction::Block(_));
        }
        assert!(blocked, "PII in the arguments blocks the stream");
        assert!(
            sent.iter()
                .all(|p| !p.contains("ali") && !p.contains("example")),
            "nothing of the argument went out before the verdict: {sent:?}"
        );
        assert!(matches!(
            guard.outcome(),
            StreamOutcome::GuardrailBlocked(_)
        ));
    }

    #[tokio::test]
    async fn without_such_a_policy_reasoning_passes_and_is_recorded() {
        let mut guard = StreamGuard::with_sync(false, Vec::new(), reqwest::Client::new());
        let chunk = r#"{"id":"x","choices":[{"index":0,"delta":{"reasoning_content":"why"}}]}"#;
        let StreamAction::Emit(out) = guard.process(chunk).await else {
            panic!("no block expected");
        };
        assert_eq!(out, vec![chunk.to_string()]);
        assert_eq!(guard.reasoning_record(), (Some("why"), false));
    }
}
