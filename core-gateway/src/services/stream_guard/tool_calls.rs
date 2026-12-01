// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Streamed tool calls under a policy that can block or redact.
//!
//! A model streams a tool call's arguments in fragments. Releasing a fragment
//! before the call is complete would put text on the wire that no check has
//! seen: the arguments are exactly where model output becomes tool input. So
//! in sync mode each call is assembled per `index`, held (and only the tool
//! calls are held — text keeps its segment-by-segment release), checked whole
//! once it is complete, and released as one delta carrying the checked
//! arguments.
//!
//! What is held is bounded by [`MAX_HELD_TOOL_ARGUMENT_BYTES`]; a stream whose
//! held arguments outgrow it is stopped with [`TOOL_ARGUMENTS_TOO_LARGE`].
//!
//! The same assembly serves every wire format: the OpenAI chunks here, and the
//! native Anthropic, Gemini and Responses formats in the sibling modules,
//! through [`StreamGuard::guard_arguments`].

use std::collections::BTreeMap;

use serde_json::{Map, Value, json};

use super::{ChunkTemplate, StreamGuard};

/// The most argument bytes the guard holds, across the tool calls of one
/// stream that are not yet complete. A call's arguments are released only
/// once checked whole, so they are held in memory meanwhile; this keeps that
/// memory bounded. 1 MiB holds the arguments of any realistic tool call
/// (a generated file of tens of thousands of lines) several times over.
pub const MAX_HELD_TOOL_ARGUMENT_BYTES: usize = 1024 * 1024;

/// Why a stream was stopped when its tool-call arguments outgrew
/// [`MAX_HELD_TOOL_ARGUMENT_BYTES`]. The arguments cannot be released
/// unchecked, and cannot be checked before they are complete.
pub const TOOL_ARGUMENTS_TOO_LARGE: &str =
    "tool-call arguments exceed the 1 MiB the output guardrails hold for checking";

/// Why a stream was stopped when a redaction could not be applied to tool-call
/// arguments without breaking their JSON (an entity that spans the JSON
/// structure itself).
pub const TOOL_ARGUMENTS_UNREDACTABLE: &str =
    "tool-call arguments needed a redaction that cannot be applied while keeping them valid JSON";

/// The check name a refusal of the guard's own (not a detector's) carries on
/// the stream's outcome row.
pub const TOOL_ARGUMENTS_CHECK: &str = "tool_call_arguments";

/// How a tool call's arguments are shaped, which decides how a redaction is
/// put back into them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArgumentShape {
    /// A JSON document (function arguments, a tool's input object). A
    /// redaction is applied leaf by leaf so the result stays valid JSON.
    Json,
    /// Free text (a custom tool's input, generated code).
    Text,
}

impl StreamGuard {
    /// Check one tool call's complete arguments
    /// ([`OutputChecker::guard_arguments`](super::OutputChecker::guard_arguments)).
    pub(crate) async fn guard_arguments(
        &self,
        raw: &str,
        shape: ArgumentShape,
    ) -> Result<String, String> {
        self.checker.guard_arguments(raw, shape).await
    }

    /// Stop the stream for a reason of the guard's own, recording it as the
    /// violation that stopped the stream
    /// ([`OutputChecker::refuse`](super::OutputChecker::refuse)). Returns the
    /// reason.
    pub(crate) fn refuse(&self, reason: &str) -> String {
        self.checker.refuse(reason)
    }
}

/// Argument bytes held across a stream's incomplete tool calls, against
/// [`MAX_HELD_TOOL_ARGUMENT_BYTES`].
#[derive(Debug, Default)]
pub(crate) struct HeldBytes(usize);

impl HeldBytes {
    /// Count `n` more bytes; `false` once the bound is exceeded.
    pub(crate) fn add(&mut self, n: usize) -> bool {
        self.0 = self.0.saturating_add(n);
        self.0 <= MAX_HELD_TOOL_ARGUMENT_BYTES
    }

    pub(crate) fn release(&mut self, n: usize) {
        self.0 = self.0.saturating_sub(n);
    }
}

/// Where a held OpenAI tool call sits: the choice, then the call's `index`
/// (a legacy `function_call` delta, which has no index, sorts last).
pub(crate) type CallKey = (u64, u64);

const LEGACY_FUNCTION_CALL: u64 = u64::MAX;

/// One OpenAI tool call being assembled from its deltas.
#[derive(Debug, Default, Clone)]
pub(crate) struct HeldCall {
    id: Option<String>,
    kind: Option<String>,
    name: String,
    arguments: String,
    /// The call's [`CARRIED_FIELDS`], as the deltas last carried them:
    /// released with the call.
    extra: Map<String, Value>,
}

/// The fields of a tool-call delta, besides those the guard assembles, that
/// are released with the call: `extra_content` holds Gemini's thought
/// signature (`google.thought_signature`), opaque, which the next turn of a
/// tool loop needs unchanged. Any other field is not released: it would
/// reach the client unchecked.
const CARRIED_FIELDS: [&str; 1] = ["extra_content"];

/// The tool calls of an OpenAI chat stream that have started and not yet been
/// released, by [`CallKey`].
#[derive(Debug, Default)]
pub(crate) struct OpenAiToolCalls {
    calls: BTreeMap<CallKey, HeldCall>,
    bytes: HeldBytes,
}

/// What ingesting a chunk's tool-call deltas found.
pub(crate) enum Ingested {
    /// These calls are complete (a later call of the same choice started).
    Complete(Vec<CallKey>),
    /// The held arguments outgrew the bound.
    TooLarge,
}

impl OpenAiToolCalls {
    /// Merge the tool-call deltas (and any legacy `function_call` delta) of
    /// every choice of `chunk`.
    pub(crate) fn ingest(&mut self, chunk: &Value) -> Ingested {
        let mut complete = Vec::new();
        let choices = chunk.get("choices").and_then(Value::as_array);
        for (pos, choice) in choices.into_iter().flatten().enumerate() {
            let choice_idx = choice
                .get("index")
                .and_then(Value::as_u64)
                .unwrap_or(pos as u64);
            let Some(delta) = choice.get("delta") else {
                continue;
            };
            for (pos, tc) in delta
                .get("tool_calls")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .enumerate()
            {
                let idx = tc
                    .get("index")
                    .and_then(Value::as_u64)
                    .unwrap_or(pos as u64);
                // A call of this choice with a higher index has started: the
                // ones before it are complete.
                complete.extend(
                    self.calls
                        .keys()
                        .filter(|(c, i)| *c == choice_idx && *i < idx)
                        .copied()
                        .filter(|k| !complete.contains(k))
                        .collect::<Vec<_>>(),
                );
                let call = self.calls.entry((choice_idx, idx)).or_default();
                if let Some(id) = tc
                    .get("id")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    call.id = Some(id.to_string());
                }
                if let Some(kind) = tc.get("type").and_then(Value::as_str) {
                    call.kind = Some(kind.to_string());
                }
                for (key, value) in tc.as_object().into_iter().flatten() {
                    if CARRIED_FIELDS.contains(&key.as_str()) && !value.is_null() {
                        call.extra.insert(key.clone(), value.clone());
                    }
                }
                let func = tc.get("function");
                if let Some(name) = func.and_then(|f| f.get("name")).and_then(Value::as_str) {
                    call.name.push_str(name);
                }
                if let Some(args) = func
                    .and_then(|f| f.get("arguments"))
                    .and_then(Value::as_str)
                {
                    call.arguments.push_str(args);
                    if !self.bytes.add(args.len()) {
                        return Ingested::TooLarge;
                    }
                }
            }
            if let Some(fc) = delta.get("function_call").filter(|f| f.is_object()) {
                let call = self
                    .calls
                    .entry((choice_idx, LEGACY_FUNCTION_CALL))
                    .or_default();
                if let Some(name) = fc.get("name").and_then(Value::as_str) {
                    call.name.push_str(name);
                }
                if let Some(args) = fc.get("arguments").and_then(Value::as_str) {
                    call.arguments.push_str(args);
                    if !self.bytes.add(args.len()) {
                        return Ingested::TooLarge;
                    }
                }
            }
        }
        // Released in a stable order whatever order the deltas came in.
        complete.sort_unstable();
        Ingested::Complete(complete)
    }

    /// Take the held calls of `choice` (every choice when `None`).
    pub(crate) fn take_choice(&mut self, choice: Option<u64>) -> Vec<(CallKey, HeldCall)> {
        let keys: Vec<CallKey> = self
            .calls
            .keys()
            .filter(|(c, _)| choice.is_none_or(|want| *c == want))
            .copied()
            .collect();
        self.take(&keys)
    }

    pub(crate) fn take(&mut self, keys: &[CallKey]) -> Vec<(CallKey, HeldCall)> {
        let mut out = Vec::with_capacity(keys.len());
        for key in keys {
            if let Some(call) = self.calls.remove(key) {
                self.bytes.release(call.arguments.len());
                out.push((*key, call));
            }
        }
        out
    }
}

impl HeldCall {
    pub(crate) fn arguments(&self) -> &str {
        &self.arguments
    }

    /// The chunk that releases this call, complete, with `arguments`.
    pub(crate) fn release_chunk(
        &self,
        template: &ChunkTemplate,
        (choice, index): CallKey,
        arguments: &str,
    ) -> String {
        let delta = if index == LEGACY_FUNCTION_CALL {
            json!({ "function_call": { "name": self.name, "arguments": arguments } })
        } else {
            let mut call = Map::new();
            call.insert("index".into(), json!(index));
            if let Some(id) = &self.id {
                call.insert("id".into(), json!(id));
            }
            call.insert(
                "type".into(),
                json!(self.kind.as_deref().unwrap_or("function")),
            );
            call.insert(
                "function".into(),
                json!({ "name": self.name, "arguments": arguments }),
            );
            for (key, value) in &self.extra {
                call.insert(key.clone(), value.clone());
            }
            json!({ "tool_calls": [Value::Object(call)] })
        };
        json!({
            "id": template.id,
            "object": "chat.completion.chunk",
            "created": template.created,
            "model": template.model,
            "choices": [{ "index": choice, "delta": delta, "finish_reason": Value::Null }],
        })
        .to_string()
    }
}

/// The chunk with every guarded field removed from its deltas — `content`,
/// `tool_calls` and a legacy `function_call` — so what remains (role,
/// `finish_reason`, usage, an error) can be forwarded. `None` when nothing is
/// left worth sending.
pub(crate) fn strip_guarded(chunk: &Value) -> Option<String> {
    let mut v = chunk.clone();
    let mut worth_sending = v.get("usage").is_some_and(|u| !u.is_null())
        || v.get("error").is_some_and(|e| !e.is_null());
    if let Some(choices) = v.get_mut("choices").and_then(Value::as_array_mut) {
        for choice in choices.iter_mut() {
            if choice.get("finish_reason").is_some_and(|f| !f.is_null()) {
                worth_sending = true;
            }
            if let Some(delta) = choice.get_mut("delta").and_then(Value::as_object_mut) {
                delta.remove("content");
                delta.remove("tool_calls");
                delta.remove("function_call");
                if delta.iter().any(|(_, v)| !v.is_null()) {
                    worth_sending = true;
                }
            }
        }
    }
    worth_sending.then(|| v.to_string())
}

/// The `finish_reason`-bearing choices of a chunk.
pub(crate) fn finishing_choices(chunk: &Value) -> Vec<u64> {
    chunk
        .get("choices")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .enumerate()
        .filter(|(_, c)| c.get("finish_reason").is_some_and(|f| !f.is_null()))
        .map(|(pos, c)| c.get("index").and_then(Value::as_u64).unwrap_or(pos as u64))
        .collect()
}

/// The argument text a chunk's tool-call deltas carry, per choice index,
/// for the async-mode scan (which forwards them verbatim and only watches).
pub(crate) fn delta_arguments_by_choice(chunk: &Value) -> Vec<(u64, String)> {
    chunk
        .get("choices")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .enumerate()
        .filter_map(|(pos, choice)| {
            let index = choice
                .get("index")
                .and_then(Value::as_u64)
                .unwrap_or(pos as u64);
            let one = json!({"choices": [choice]});
            let text = delta_arguments(&one);
            (!text.is_empty()).then_some((index, text))
        })
        .collect()
}

/// The argument text a chunk's tool-call deltas carry, for the async-mode
/// scan (which forwards them verbatim and only watches).
pub(crate) fn delta_arguments(chunk: &Value) -> String {
    let mut out = String::new();
    for choice in chunk
        .get("choices")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let Some(delta) = choice.get("delta") else {
            continue;
        };
        for tc in delta
            .get("tool_calls")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if let Some(a) = tc.pointer("/function/arguments").and_then(Value::as_str) {
                out.push_str(a);
            }
        }
        if let Some(a) = delta
            .pointer("/function_call/arguments")
            .and_then(Value::as_str)
        {
            out.push_str(a);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chunk(s: &str) -> Value {
        serde_json::from_str(s).unwrap()
    }

    #[test]
    fn parallel_calls_complete_when_a_later_index_starts() {
        let mut calls = OpenAiToolCalls::default();
        let a = chunk(
            r#"{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"a","function":{"name":"f","arguments":"{\"x\":"}}]}}]}"#,
        );
        assert!(matches!(calls.ingest(&a), Ingested::Complete(c) if c.is_empty()));
        let b = chunk(
            r#"{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"1}"}},{"index":1,"id":"b","function":{"name":"g","arguments":"{}"}}]}}]}"#,
        );
        match calls.ingest(&b) {
            Ingested::Complete(c) => assert_eq!(c, vec![(0, 0)]),
            Ingested::TooLarge => panic!(),
        }
        let taken = calls.take(&[(0, 0)]);
        assert_eq!(taken[0].1.arguments(), "{\"x\":1}");
        assert_eq!(taken[0].1.id.as_deref(), Some("a"));
        assert_eq!(calls.take_choice(None).len(), 1, "call 1 was still held");
        assert!(calls.take_choice(None).is_empty());
    }

    #[test]
    fn the_bound_counts_every_held_call_and_is_freed_on_release() {
        let mut calls = OpenAiToolCalls::default();
        let half = "a".repeat(MAX_HELD_TOOL_ARGUMENT_BYTES / 2);
        let delta = |idx: u64| json!({"choices":[{"index":0,"delta":{"tool_calls":[{"index":idx,"function":{"arguments":half}}]}}]});
        assert!(matches!(calls.ingest(&delta(0)), Ingested::Complete(_)));
        // Releasing call 0 frees its share: a second half fits again.
        calls.take(&[(0, 0)]);
        assert!(matches!(calls.ingest(&delta(1)), Ingested::Complete(_)));
        assert!(matches!(calls.ingest(&delta(2)), Ingested::Complete(_)));
        // A third half while two are held crosses the bound.
        assert!(matches!(calls.ingest(&delta(3)), Ingested::TooLarge));
    }

    #[test]
    fn a_legacy_function_call_is_assembled_and_released_in_its_own_shape() {
        let mut calls = OpenAiToolCalls::default();
        calls.ingest(&chunk(
            r#"{"choices":[{"index":0,"delta":{"function_call":{"name":"f","arguments":"{\"a\""}}}]}"#,
        ));
        calls.ingest(&chunk(
            r#"{"choices":[{"index":0,"delta":{"function_call":{"arguments":":1}"}}}]}"#,
        ));
        let (key, call) = calls.take_choice(Some(0)).remove(0);
        let t = ChunkTemplate {
            id: "x".into(),
            created: 1,
            model: "m".into(),
        };
        let out: Value =
            serde_json::from_str(&call.release_chunk(&t, key, call.arguments())).unwrap();
        assert_eq!(
            out["choices"][0]["delta"]["function_call"]["arguments"],
            "{\"a\":1}"
        );
        assert_eq!(out["choices"][0]["delta"]["function_call"]["name"], "f");
    }

    #[test]
    fn stripping_keeps_only_what_is_not_guarded() {
        let c = chunk(
            r#"{"id":"x","choices":[{"index":0,"delta":{"role":"assistant","content":"hi","tool_calls":[{"index":0}]},"finish_reason":null}]}"#,
        );
        let out: Value = serde_json::from_str(&strip_guarded(&c).unwrap()).unwrap();
        assert_eq!(out["choices"][0]["delta"], json!({"role": "assistant"}));

        let only_args = chunk(
            r#"{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"x"}}]},"finish_reason":null}]}"#,
        );
        assert_eq!(strip_guarded(&only_args), None, "nothing left to send");

        let error = chunk(r#"{"error":{"type":"x","message":"y"}}"#);
        assert!(
            strip_guarded(&error).is_some(),
            "an error is always forwarded"
        );
    }
}
