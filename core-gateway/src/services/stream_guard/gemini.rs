// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Native Gemini (`streamGenerateContent`) chunks under the stream guard.
//!
//! A Gemini chunk carries `candidates[].content.parts[]`, and a part is one
//! of several kinds ([`GeminiPartKind`]). In sync mode every kind that
//! carries text is checked: answer text through a per-candidate segmenter
//! (held back across chunks like every other stream), and each function
//! call's arguments, function response, generated code and code output whole,
//! as the part arrives complete. Thought text is withheld (output checks read
//! the answer only). Binary data (inline data, file references) is passed on.
//! A part of a kind the guard does not know stops the stream: it cannot be
//! checked, so it cannot be released.

use std::collections::BTreeMap;

use serde_json::{Value, json};

use super::tool_calls::ArgumentShape;
use super::{CheckResult, StreamGuard, StreamSegmenter};
use crate::services::llm_adapter::{GeminiPartKind, gemini_part_kind};

/// What to do with one native Gemini chunk.
#[derive(Debug)]
pub enum ChunkAction {
    /// Send these `data:` payloads, in order (none while text is held back).
    Emit(Vec<String>),
    /// Stop the stream with this reason.
    Block(String),
}

/// Why a stream was stopped on a frame that is not JSON.
pub const UNREADABLE_GEMINI_FRAME: &str =
    "the provider sent a stream frame the output guardrails cannot read";

/// Per-candidate text segmenters of a native Gemini stream.
#[derive(Debug, Default)]
pub(crate) struct GeminiState {
    segments: BTreeMap<u64, StreamSegmenter>,
}

/// The answer text of a native Gemini chunk (thoughts excluded), for the
/// audit row that mirrors the wire.
pub fn gemini_chunk_text(payload: &str) -> String {
    let Ok(v) = serde_json::from_str::<Value>(payload) else {
        return String::new();
    };
    let mut out = String::new();
    for cand in v
        .get("candidates")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        for part in cand
            .pointer("/content/parts")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if let GeminiPartKind::Text(t) = gemini_part_kind(part) {
                out.push_str(t);
            }
        }
    }
    out
}

fn text_chunk(candidate: u64, text: &str) -> String {
    json!({
        "candidates": [{
            "content": {"parts": [{"text": text}], "role": "model"},
            "index": candidate
        }]
    })
    .to_string()
}

impl StreamGuard {
    /// Route one native Gemini SSE `data:` payload through the guard.
    pub async fn process_gemini_chunk(&mut self, data: &str) -> ChunkAction {
        let Ok(mut chunk) = serde_json::from_str::<Value>(data) else {
            return if self.sync {
                ChunkAction::Block(self.refuse(UNREADABLE_GEMINI_FRAME))
            } else {
                ChunkAction::Emit(vec![data.to_string()])
            };
        };
        if !self.sync {
            // Forwarded verbatim; everything readable joins the async scan,
            // each candidate on its own lane.
            for (index, text) in readable_text(&chunk) {
                self.lane(index).accumulated.push_str(&text);
                if let Some(reason) = self.async_scan(index).await {
                    return ChunkAction::Block(reason);
                }
            }
            return ChunkAction::Emit(vec![data.to_string()]);
        }

        let mut candidates = match chunk.get_mut("candidates").map(Value::take) {
            Some(Value::Array(c)) => c,
            _ => Vec::new(),
        };
        let mut kept = Vec::with_capacity(candidates.len());
        for (pos, mut cand) in candidates.drain(..).enumerate() {
            let index = cand
                .get("index")
                .and_then(Value::as_u64)
                .unwrap_or(pos as u64);
            let parts = match cand.pointer_mut("/content/parts").map(Value::take) {
                Some(Value::Array(p)) => p,
                _ => Vec::new(),
            };
            let mut out = Vec::with_capacity(parts.len());
            for part in parts {
                if let Err(reason) = self.guard_gemini_part(index, part, &mut out).await {
                    return ChunkAction::Block(reason);
                }
            }
            // The candidate ends here: its held-back text goes first.
            if cand.get("finishReason").is_some()
                && let Err(reason) = self.flush_gemini_text(index, &mut out).await
            {
                return ChunkAction::Block(reason);
            }
            let has_envelope = cand
                .as_object()
                .is_some_and(|o| o.keys().any(|k| k != "content" && k != "index"));
            if out.is_empty() && !has_envelope {
                continue;
            }
            match cand.get_mut("content").and_then(Value::as_object_mut) {
                Some(content) => {
                    content.insert("parts".into(), Value::Array(out));
                }
                None => {
                    if let Some(obj) = cand.as_object_mut() {
                        obj.insert("content".into(), json!({"parts": out, "role": "model"}));
                    }
                }
            }
            kept.push(cand);
        }
        let worth_sending = !kept.is_empty()
            || chunk.get("usageMetadata").is_some()
            || chunk.get("promptFeedback").is_some();
        if !worth_sending {
            return ChunkAction::Emit(Vec::new());
        }
        if let Some(obj) = chunk.as_object_mut() {
            obj.insert("candidates".into(), Value::Array(kept));
        }
        ChunkAction::Emit(vec![chunk.to_string()])
    }

    /// End of a native Gemini stream: the text still held back, checked.
    pub async fn finish_gemini(&mut self) -> ChunkAction {
        if !self.sync {
            return match self.check_unscanned_tail().await {
                CheckResult::Block(r) => ChunkAction::Block(r),
                CheckResult::Text(_) => ChunkAction::Emit(Vec::new()),
            };
        }
        let mut payloads = Vec::new();
        let candidates: Vec<u64> = self.gemini.segments.keys().copied().collect();
        for index in candidates {
            let mut parts = Vec::new();
            if let Err(reason) = self.flush_gemini_text(index, &mut parts).await {
                return ChunkAction::Block(reason);
            }
            for part in parts {
                if let Some(text) = part.get("text").and_then(Value::as_str) {
                    payloads.push(text_chunk(index, text));
                }
            }
        }
        ChunkAction::Emit(payloads)
    }

    /// Check one part of candidate `index` and push what may be sent to
    /// `out` (answer text may be held back instead).
    async fn guard_gemini_part(
        &mut self,
        index: u64,
        mut part: Value,
        out: &mut Vec<Value>,
    ) -> Result<(), String> {
        let kind = match gemini_part_kind(&part) {
            GeminiPartKind::Text(t) => {
                let text = t.to_string();
                let segments = self.gemini.segments.entry(index).or_default().push(&text);
                for segment in segments {
                    match self.check(&segment).await {
                        CheckResult::Block(r) => return Err(r),
                        CheckResult::Text(t) => out.push(json!({ "text": t })),
                    }
                }
                // A signature on a text part is not text: it goes out now,
                // on an empty text part, whatever the segmenter holds.
                if let Some(sig) = signature(&part) {
                    out.push(json!({ "text": "", "thoughtSignature": sig }));
                }
                return Ok(());
            }
            GeminiPartKind::Thought(_) => {
                // Not scanned, so not released under a policy that can block
                // or redact; a signature still is (the client needs it to
                // replay the turn).
                self.reasoning_withheld = true;
                if let Some(sig) = signature(&part) {
                    out.push(json!({ "thought": true, "text": "", "thoughtSignature": sig }));
                }
                return Ok(());
            }
            GeminiPartKind::Unknown(key) => {
                return Err(self.refuse(&format!(
                    "the provider sent a response part the output guardrails cannot read ({key})"
                )));
            }
            other => part_input(&other),
        };
        // A non-text part follows the text before it: release that first.
        self.flush_gemini_text(index, out).await?;
        if let Some(input) = kind {
            guard_part_input(&self.checker, &mut part, input).await?;
        }
        out.push(part);
        Ok(())
    }

    async fn flush_gemini_text(&mut self, index: u64, out: &mut Vec<Value>) -> Result<(), String> {
        let Some(rest) = self
            .gemini
            .segments
            .get_mut(&index)
            .and_then(StreamSegmenter::flush)
        else {
            return Ok(());
        };
        match self.check(&rest).await {
            CheckResult::Block(r) => Err(r),
            CheckResult::Text(t) => {
                out.push(json!({ "text": t }));
                Ok(())
            }
        }
    }
}

/// Where the model-written input of a non-text part is: `(part key, field,
/// shape)`. Function-call arguments, a function response, generated code and
/// code output; `None` for a part that carries no text to judge.
pub(super) fn part_input(
    kind: &GeminiPartKind<'_>,
) -> Option<(&'static str, &'static str, ArgumentShape)> {
    match kind {
        GeminiPartKind::FunctionCall(_) => Some(("functionCall", "args", ArgumentShape::Json)),
        GeminiPartKind::FunctionResponse(_) => {
            Some(("functionResponse", "response", ArgumentShape::Json))
        }
        GeminiPartKind::ExecutableCode(_) => Some(("executableCode", "code", ArgumentShape::Text)),
        GeminiPartKind::CodeExecutionResult(_) => {
            Some(("codeExecutionResult", "output", ArgumentShape::Text))
        }
        _ => None,
    }
}

/// Check, in place, the input [`part_input`] located in `part` (the part key
/// in either spelling Gemini uses, camelCase or snake_case).
pub(super) async fn guard_part_input(
    guard: &super::OutputChecker,
    part: &mut Value,
    (data_key, field, shape): (&'static str, &'static str, ArgumentShape),
) -> Result<(), String> {
    let snake = snake_case(data_key);
    let value = match part.get_mut(data_key) {
        Some(v) => Some(v),
        None => part.get_mut(snake.as_str()),
    };
    if let Some(slot) = value.and_then(|v| v.get_mut(field)) {
        guard_field(guard, slot, shape).await?;
    }
    Ok(())
}

/// Check a part's text-carrying field in place.
pub(super) async fn guard_field(
    guard: &super::OutputChecker,
    slot: &mut Value,
    shape: ArgumentShape,
) -> Result<(), String> {
    match (shape, &*slot) {
        (ArgumentShape::Text, Value::String(text)) => {
            let checked = guard.guard_arguments(text, ArgumentShape::Text).await?;
            *slot = Value::String(checked);
        }
        (ArgumentShape::Json, value) if !value.is_null() => {
            let raw = value.to_string();
            let checked = guard.guard_arguments(&raw, ArgumentShape::Json).await?;
            if checked != raw {
                *slot = serde_json::from_str(&checked).unwrap_or(Value::String(checked));
            }
        }
        _ => {}
    }
    Ok(())
}

fn signature(part: &Value) -> Option<Value> {
    part.get("thoughtSignature")
        .or_else(|| part.get("thought_signature"))
        .cloned()
}

fn snake_case(camel: &str) -> String {
    let mut out = String::with_capacity(camel.len() + 4);
    for c in camel.chars() {
        if c.is_ascii_uppercase() {
            out.push('_');
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

/// Everything readable a chunk carries, for the async scan.
/// The readable text of each candidate of a chunk, by candidate index.
fn readable_text(chunk: &Value) -> Vec<(u64, String)> {
    let mut lanes = Vec::new();
    for (pos, cand) in chunk
        .get("candidates")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .enumerate()
    {
        let index = cand
            .get("index")
            .and_then(Value::as_u64)
            .unwrap_or(pos as u64);
        let mut out = String::new();
        for part in cand
            .pointer("/content/parts")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            match gemini_part_kind(part) {
                GeminiPartKind::Text(t) => out.push_str(t),
                GeminiPartKind::FunctionCall(v) | GeminiPartKind::FunctionResponse(v) => {
                    out.push_str(&v.to_string())
                }
                GeminiPartKind::ExecutableCode(v) => {
                    out.push_str(v.get("code").and_then(Value::as_str).unwrap_or(""))
                }
                GeminiPartKind::CodeExecutionResult(v) => {
                    out.push_str(v.get("output").and_then(Value::as_str).unwrap_or(""))
                }
                _ => {}
            }
        }
        lanes.push((index, out));
    }
    lanes
}

#[cfg(test)]
mod tests {
    use super::*;

    fn redacting() -> StreamGuard {
        StreamGuard::new(
            vec![crate::models::db::GuardrailConfig {
                chat_output_enabled: Some(true),
                pii_detection_enabled: true,
                pii_action: Some("redact".into()),
                placeholder_key: Some(crate::services::guardrails::pii::test_placeholder_key()),
                ..Default::default()
            }],
            reqwest::Client::new(),
        )
    }

    async fn run(g: &mut StreamGuard, chunks: &[&str]) -> Result<Vec<Value>, String> {
        let mut out = Vec::new();
        for c in chunks {
            match g.process_gemini_chunk(c).await {
                ChunkAction::Emit(p) => out.extend(p),
                ChunkAction::Block(r) => return Err(r),
            }
        }
        match g.finish_gemini().await {
            ChunkAction::Emit(p) => out.extend(p),
            ChunkAction::Block(r) => return Err(r),
        }
        Ok(out
            .iter()
            .map(|p| serde_json::from_str(p).unwrap())
            .collect())
    }

    fn parts(chunks: &[Value]) -> Vec<Value> {
        chunks
            .iter()
            .flat_map(|c| {
                c["candidates"]
                    .as_array()
                    .cloned()
                    .unwrap_or_default()
                    .into_iter()
                    .flat_map(|cand| {
                        cand["content"]["parts"]
                            .as_array()
                            .cloned()
                            .unwrap_or_default()
                    })
            })
            .collect()
    }

    #[tokio::test]
    async fn every_text_carrying_part_is_checked_and_kept_in_order() {
        let mut g = redacting();
        let out = run(
            &mut g,
            &[
                r#"{"candidates":[{"content":{"parts":[{"text":"Write to frank@example.com: "}],"role":"model"},"index":0}]}"#,
                r#"{"candidates":[{"content":{"parts":[{"functionCall":{"name":"send","args":{"to":"frank@example.com","n":1}}},{"executableCode":{"language":"PYTHON","code":"x='frank@example.com'"}},{"codeExecutionResult":{"outcome":"OUTCOME_OK","output":"frank@example.com"}},{"inlineData":{"mimeType":"image/png","data":"AAAA"}}],"role":"model"},"finishReason":"STOP","index":0}],"usageMetadata":{"totalTokenCount":3}}"#,
            ],
        )
        .await
        .unwrap();
        let all = serde_json::to_string(&out).unwrap();
        assert!(!all.contains("frank@example.com"), "{all}");
        let p = parts(&out);
        let ph = crate::services::guardrails::pii::placeholder(
            &crate::services::guardrails::pii::test_placeholder_key(),
            "email",
            "frank@example.com",
        );
        assert_eq!(
            p[0]["text"],
            format!("Write to {ph}: "),
            "text precedes the call"
        );
        assert_eq!(p[1]["functionCall"]["args"]["to"], ph);
        assert_eq!(p[1]["functionCall"]["args"]["n"], 1);
        assert!(
            p[2]["executableCode"]["code"]
                .as_str()
                .unwrap()
                .contains("REDACTED")
        );
        assert!(
            p[3]["codeExecutionResult"]["output"]
                .as_str()
                .unwrap()
                .contains("REDACTED")
        );
        assert_eq!(
            p[4]["inlineData"]["data"], "AAAA",
            "binary data is passed on"
        );
        assert_eq!(out.last().unwrap()["usageMetadata"]["totalTokenCount"], 3);
    }

    #[tokio::test]
    async fn thought_text_is_withheld_and_its_signature_kept() {
        let mut g = redacting();
        let out = run(
            &mut g,
            &[r#"{"candidates":[{"content":{"parts":[{"text":"secret plan","thought":true,"thoughtSignature":"sig"},{"text":"answer"}],"role":"model"},"finishReason":"STOP","index":0}]}"#],
        )
        .await
        .unwrap();
        let all = serde_json::to_string(&out).unwrap();
        assert!(!all.contains("secret plan"), "{all}");
        assert!(all.contains("sig") && all.contains("answer"), "{all}");
        assert!(g.reasoning_record().1);
    }

    #[tokio::test]
    async fn an_unknown_part_stops_the_stream() {
        let mut g = redacting();
        let err = run(
            &mut g,
            &[r#"{"candidates":[{"content":{"parts":[{"hologram":{"x":1}}],"role":"model"},"index":0}]}"#],
        )
        .await
        .unwrap_err();
        assert!(err.contains("hologram"), "{err}");
    }

    #[tokio::test]
    async fn every_candidate_is_redacted_not_only_the_first() {
        let mut g = redacting();
        let out = run(
            &mut g,
            &[r#"{"candidates":[{"content":{"parts":[{"text":"a gina@example.com"}],"role":"model"},"index":0},{"content":{"parts":[{"text":"b gina@example.com"}],"role":"model"},"index":1}]}"#],
        )
        .await
        .unwrap();
        let all = serde_json::to_string(&out).unwrap();
        assert!(!all.contains("gina@example.com"), "{all}");
        let ph = crate::services::guardrails::pii::placeholder(
            &crate::services::guardrails::pii::test_placeholder_key(),
            "email",
            "gina@example.com",
        );
        assert_eq!(all.matches(&ph).count(), 2, "{all}");
    }

    #[tokio::test]
    async fn async_mode_forwards_verbatim() {
        let mut g = StreamGuard::new(vec![], reqwest::Client::new());
        let chunk = r#"{"candidates":[{"content":{"parts":[{"hologram":{}}]},"index":0}]}"#;
        match g.process_gemini_chunk(chunk).await {
            ChunkAction::Emit(p) => assert_eq!(p, vec![chunk.to_string()]),
            ChunkAction::Block(r) => panic!("{r}"),
        }
    }

    #[test]
    fn the_audit_text_is_the_answer_only() {
        let p = r#"{"candidates":[{"content":{"parts":[{"text":"why","thought":true},{"text":"hi"}]}}]}"#;
        assert_eq!(gemini_chunk_text(p), "hi");
    }
}
