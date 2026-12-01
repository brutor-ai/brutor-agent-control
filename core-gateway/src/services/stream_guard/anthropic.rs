// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Native Anthropic (`/v1/messages`) tool-use blocks under the stream guard.
//!
//! Anthropic streams a tool call as a `content_block_start` (a `tool_use`,
//! `server_tool_use` or `mcp_tool_use` block with an empty `input`), then
//! `input_json_delta` fragments, then `content_block_stop`. In sync mode the
//! three are held, the input checked whole at the stop, and the block
//! re-sent as start, one delta carrying the checked input, and stop.

use std::collections::BTreeMap;

use serde_json::{Value, json};

use super::StreamGuard;
use super::tool_calls::{ArgumentShape, HeldBytes, TOOL_ARGUMENTS_TOO_LARGE};

/// The content blocks whose input is model output bound for a tool.
pub(super) const TOOL_BLOCK_TYPES: [&str; 3] = ["tool_use", "server_tool_use", "mcp_tool_use"];

/// Why a stream was stopped when a held tool block received a delta that is
/// not an input fragment (the guard cannot tell what it would release).
pub const UNEXPECTED_TOOL_BLOCK_DELTA: &str =
    "a tool-use block received a delta the output guardrails cannot read";

/// What to do with one native Anthropic event.
#[derive(Debug)]
pub enum NativeEventAction {
    /// Not part of a held tool block: the caller handles it as before.
    NotToolCall,
    /// Held: send nothing now.
    Held,
    /// Send these `(event type, data)` frames, in order, instead.
    Emit(Vec<(String, String)>),
    /// Stop the stream with this reason.
    Block(String),
}

/// One held tool-use block.
#[derive(Debug)]
struct HeldBlock {
    start: Value,
    partial_json: String,
}

/// The tool-use blocks of a native stream being held, by block index.
#[derive(Debug, Default)]
pub(crate) struct HeldBlocks {
    blocks: BTreeMap<i64, HeldBlock>,
    bytes: HeldBytes,
}

impl StreamGuard {
    /// Route one native Anthropic event (already parsed; `event_type` is its
    /// `type`) through the tool-use hold. Text deltas are not handled here
    /// (the caller sends them through [`process_text`](Self::process_text)).
    pub async fn process_anthropic_tool_event(
        &mut self,
        event_type: &str,
        event: &Value,
    ) -> NativeEventAction {
        let index = event.get("index").and_then(Value::as_i64);
        if !self.sync {
            // Forwarded verbatim; the arguments join the async scan.
            if event_type == "content_block_delta"
                && let Some(fragment) = event.pointer("/delta/partial_json").and_then(Value::as_str)
            {
                self.lane(0).accumulated.push_str(fragment);
                if let Some(reason) = self.async_scan(0).await {
                    return NativeEventAction::Block(reason);
                }
            }
            return NativeEventAction::NotToolCall;
        }
        match (event_type, index) {
            ("content_block_start", Some(index)) => {
                let kind = event.pointer("/content_block/type").and_then(Value::as_str);
                if !kind.is_some_and(|k| TOOL_BLOCK_TYPES.contains(&k)) {
                    return NativeEventAction::NotToolCall;
                }
                self.anthropic.blocks.insert(
                    index,
                    HeldBlock {
                        start: event.clone(),
                        partial_json: String::new(),
                    },
                );
                NativeEventAction::Held
            }
            ("content_block_delta", Some(index)) if self.anthropic.blocks.contains_key(&index) => {
                let Some(fragment) = event
                    .get("delta")
                    .filter(|d| d.get("type").and_then(Value::as_str) == Some("input_json_delta"))
                    .and_then(|d| d.get("partial_json"))
                    .and_then(Value::as_str)
                else {
                    return NativeEventAction::Block(self.refuse(UNEXPECTED_TOOL_BLOCK_DELTA));
                };
                if !self.anthropic.bytes.add(fragment.len()) {
                    return NativeEventAction::Block(self.refuse(TOOL_ARGUMENTS_TOO_LARGE));
                }
                if let Some(block) = self.anthropic.blocks.get_mut(&index) {
                    block.partial_json.push_str(fragment);
                }
                NativeEventAction::Held
            }
            ("content_block_stop", Some(index)) => {
                let Some(block) = self.anthropic.blocks.remove(&index) else {
                    return NativeEventAction::NotToolCall;
                };
                self.anthropic.bytes.release(block.partial_json.len());
                self.release_anthropic_block(index, block, event).await
            }
            _ => NativeEventAction::NotToolCall,
        }
    }

    async fn release_anthropic_block(
        &self,
        index: i64,
        block: HeldBlock,
        stop: &Value,
    ) -> NativeEventAction {
        let mut start = block.start;
        let streamed = !block.partial_json.is_empty();
        // An input that arrived whole on the start (no deltas) is checked
        // there; a streamed one is the concatenated fragments.
        let raw = if streamed {
            block.partial_json
        } else {
            start
                .pointer("/content_block/input")
                .filter(|i| i.as_object().is_some_and(|o| !o.is_empty()))
                .map(Value::to_string)
                .unwrap_or_default()
        };
        let checked = match self.guard_arguments(&raw, ArgumentShape::Json).await {
            Ok(checked) => checked,
            Err(reason) => return NativeEventAction::Block(reason),
        };
        let mut frames = Vec::with_capacity(3);
        if !streamed && !raw.is_empty() {
            let input = serde_json::from_str::<Value>(&checked).unwrap_or(Value::String(checked));
            if let Some(slot) = start.pointer_mut("/content_block/input") {
                *slot = input;
            }
            frames.push(("content_block_start".to_string(), start.to_string()));
        } else {
            frames.push(("content_block_start".to_string(), start.to_string()));
            if !checked.is_empty() {
                frames.push((
                    "content_block_delta".to_string(),
                    json!({
                        "type": "content_block_delta",
                        "index": index,
                        "delta": {"type": "input_json_delta", "partial_json": checked},
                    })
                    .to_string(),
                ));
            }
        }
        frames.push(("content_block_stop".to_string(), stop.to_string()));
        NativeEventAction::Emit(frames)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn guard() -> StreamGuard {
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

    fn ev(s: &str) -> (String, Value) {
        let v: Value = serde_json::from_str(s).unwrap();
        (v["type"].as_str().unwrap().to_string(), v)
    }

    async fn feed(g: &mut StreamGuard, events: &[&str]) -> Vec<NativeEventAction> {
        let mut out = Vec::new();
        for e in events {
            let (t, v) = ev(e);
            out.push(g.process_anthropic_tool_event(&t, &v).await);
        }
        out
    }

    #[tokio::test]
    async fn a_tool_block_is_held_until_its_stop_and_released_checked() {
        let mut g = guard();
        let out = feed(
            &mut g,
            &[
                r#"{"type":"content_block_start","index":2,"content_block":{"type":"tool_use","id":"t","name":"n","input":{}}}"#,
                r#"{"type":"content_block_delta","index":2,"delta":{"type":"input_json_delta","partial_json":"{\"to\":\"dan@exa"}}"#,
                r#"{"type":"content_block_delta","index":2,"delta":{"type":"input_json_delta","partial_json":"mple.com\"}"}}"#,
                r#"{"type":"content_block_stop","index":2}"#,
            ],
        )
        .await;
        assert!(matches!(out[0], NativeEventAction::Held));
        assert!(matches!(out[1], NativeEventAction::Held));
        assert!(matches!(out[2], NativeEventAction::Held));
        let NativeEventAction::Emit(frames) = &out[3] else {
            panic!("{:?}", out[3]);
        };
        assert_eq!(frames.len(), 3);
        assert_eq!(frames[0].0, "content_block_start");
        let delta: Value = serde_json::from_str(&frames[1].1).unwrap();
        let input: Value =
            serde_json::from_str(delta["delta"]["partial_json"].as_str().unwrap()).unwrap();
        // The keyed placeholder of the address under the fixture's key.
        let key = crate::services::guardrails::pii::test_placeholder_key();
        assert_eq!(
            input["to"],
            crate::services::guardrails::pii::placeholder(&key, "email", "dan@example.com")
        );
        assert_eq!(frames[2].0, "content_block_stop");
    }

    #[tokio::test]
    async fn text_blocks_and_other_events_are_not_touched() {
        let mut g = guard();
        let out = feed(
            &mut g,
            &[
                r#"{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}"#,
                r#"{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"hi"}}"#,
                r#"{"type":"content_block_stop","index":0}"#,
                r#"{"type":"message_delta","delta":{"stop_reason":"end_turn"}}"#,
            ],
        )
        .await;
        assert!(
            out.iter()
                .all(|a| matches!(a, NativeEventAction::NotToolCall))
        );
    }

    #[tokio::test]
    async fn an_input_that_arrives_whole_on_the_start_is_checked_there() {
        let mut g = guard();
        let out = feed(
            &mut g,
            &[
                r#"{"type":"content_block_start","index":0,"content_block":{"type":"server_tool_use","id":"s","name":"web_search","input":{"query":"erin@example.com"}}}"#,
                r#"{"type":"content_block_stop","index":0}"#,
            ],
        )
        .await;
        let NativeEventAction::Emit(frames) = &out[1] else {
            panic!("{:?}", out[1]);
        };
        assert_eq!(frames.len(), 2, "start carrying the input, then stop");
        assert!(!frames[0].1.contains("erin@example.com"), "{}", frames[0].1);
        assert!(frames[0].1.contains("REDACTED-EMAIL"));
    }

    #[tokio::test]
    async fn the_hold_is_bounded() {
        let mut g = guard();
        let (t, v) = ev(
            r#"{"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"t","name":"n","input":{}}}"#,
        );
        g.process_anthropic_tool_event(&t, &v).await;
        let big = "x".repeat(super::super::MAX_HELD_TOOL_ARGUMENT_BYTES + 1);
        let delta = json!({"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":big}});
        match g
            .process_anthropic_tool_event("content_block_delta", &delta)
            .await
        {
            NativeEventAction::Block(r) => assert_eq!(r, TOOL_ARGUMENTS_TOO_LARGE),
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            g.outcome(),
            super::super::StreamOutcome::GuardrailBlocked(v) if v.check == super::super::TOOL_ARGUMENTS_CHECK
        ));
    }

    #[tokio::test]
    async fn without_a_policy_that_can_withhold_nothing_is_held() {
        let mut g = StreamGuard::new(vec![], reqwest::Client::new());
        let (t, v) = ev(
            r#"{"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"t","name":"n","input":{}}}"#,
        );
        assert!(matches!(
            g.process_anthropic_tool_event(&t, &v).await,
            NativeEventAction::NotToolCall
        ));
    }
}
