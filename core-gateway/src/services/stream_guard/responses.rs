// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Responses API tool calls under the stream guard.
//!
//! The Responses stream sends a tool call's arguments as
//! `response.function_call_arguments.delta` fragments (and their custom-tool
//! and MCP counterparts), then the whole in a `.done` event, then repeats them
//! in `response.output_item.done` and in the final `response.completed`. In
//! sync mode the fragments are held, the arguments checked whole at the
//! `.done`, and released as one delta plus the `.done`; every repeat carries
//! the same checked arguments.

use std::collections::HashMap;

use serde_json::{Value, json};

use super::StreamGuard;
use super::tool_calls::{ArgumentShape, HeldBytes, TOOL_ARGUMENTS_TOO_LARGE};

/// What to do with one Responses stream event.
#[derive(Debug)]
pub enum ResponsesToolAction {
    /// Not a tool-call event: handled as before.
    NotToolEvent,
    /// The event was changed in place (checked arguments put in): send it.
    Replaced,
    /// Held: send nothing for this event.
    Drop,
    /// Send these `(event name, data)` frames instead of the event.
    Emit(Vec<(String, String)>),
    /// Stop the stream with this reason.
    Block(String),
}

/// An output item that carries model-written tool input, and the field it
/// is in.
pub(super) fn item_input_field(item_type: &str) -> Option<(&'static str, ArgumentShape)> {
    match item_type {
        "function_call" | "mcp_call" => Some(("arguments", ArgumentShape::Json)),
        "custom_tool_call" => Some(("input", ArgumentShape::Text)),
        _ => None,
    }
}

/// The stream events of a tool call's input: `(prefix, field of the done
/// event, shape)`; `<prefix>.delta` and `<prefix>.done`.
const INPUT_EVENTS: [(&str, &str, ArgumentShape); 3] = [
    (
        "response.function_call_arguments",
        "arguments",
        ArgumentShape::Json,
    ),
    (
        "response.mcp_call_arguments",
        "arguments",
        ArgumentShape::Json,
    ),
    (
        "response.custom_tool_call_input",
        "input",
        ArgumentShape::Text,
    ),
];

/// Tool-call input being assembled, and what each finished call was checked
/// to, by output item id.
#[derive(Debug, Default)]
pub(crate) struct ResponsesState {
    fragments: HashMap<String, String>,
    bytes: HeldBytes,
    /// item id → (input as the provider sent it, input as released).
    checked: HashMap<String, (String, String)>,
}

impl StreamGuard {
    /// Route one Responses stream event (its name from the `event:` line, or
    /// its `type`) through the tool-call hold.
    pub async fn process_responses_tool_event(
        &mut self,
        event_name: Option<&str>,
        event: &mut Value,
    ) -> ResponsesToolAction {
        let kind = event_name
            .map(str::to_string)
            .or_else(|| {
                event
                    .get("type")
                    .and_then(Value::as_str)
                    .map(str::to_string)
            })
            .unwrap_or_default();
        let input_event = INPUT_EVENTS.iter().find_map(|(prefix, field, shape)| {
            kind.strip_prefix(prefix)
                .map(|suffix| (*prefix, suffix, *field, *shape))
        });
        if !self.sync {
            // Forwarded verbatim; the input joins the async scan.
            if let Some((_, ".delta", _, _)) = input_event
                && let Some(fragment) = event.get("delta").and_then(Value::as_str)
            {
                self.lane(0).accumulated.push_str(fragment);
                if let Some(reason) = self.async_scan(0).await {
                    return ResponsesToolAction::Block(reason);
                }
            }
            return ResponsesToolAction::NotToolEvent;
        }
        match input_event {
            Some((_, ".delta", _, _)) => {
                let item = item_id(event);
                let fragment = event.get("delta").and_then(Value::as_str).unwrap_or("");
                if !self.responses.bytes.add(fragment.len()) {
                    return ResponsesToolAction::Block(self.refuse(TOOL_ARGUMENTS_TOO_LARGE));
                }
                self.responses
                    .fragments
                    .entry(item)
                    .or_default()
                    .push_str(fragment);
                ResponsesToolAction::Drop
            }
            Some((prefix, ".done", field, shape)) => {
                let item = item_id(event);
                let assembled = self.responses.fragments.remove(&item).unwrap_or_default();
                self.responses.bytes.release(assembled.len());
                // The done event carries the whole input; it is what is checked.
                let raw = event
                    .get(field)
                    .and_then(Value::as_str)
                    .map(str::to_string)
                    .unwrap_or(assembled);
                let checked = match self.checked_input(&item, &raw, shape).await {
                    Ok(c) => c,
                    Err(reason) => return ResponsesToolAction::Block(reason),
                };
                if let Some(obj) = event.as_object_mut() {
                    obj.insert(field.to_string(), Value::String(checked.clone()));
                }
                let mut delta = json!({
                    "type": format!("{prefix}.delta"),
                    "item_id": item,
                    "delta": checked,
                });
                for key in ["output_index", "content_index"] {
                    if let (Some(v), Some(obj)) = (event.get(key).cloned(), delta.as_object_mut()) {
                        obj.insert(key.to_string(), v);
                    }
                }
                ResponsesToolAction::Emit(vec![
                    (format!("{prefix}.delta"), delta.to_string()),
                    (kind.clone(), event.to_string()),
                ])
            }
            Some(_) => ResponsesToolAction::NotToolEvent,
            None => {
                let mut changed = false;
                if let Some(item) = event.get_mut("item") {
                    match self.check_item(item).await {
                        Ok(c) => changed |= c,
                        Err(reason) => return ResponsesToolAction::Block(reason),
                    }
                }
                if let Some(output) = event
                    .get_mut("response")
                    .and_then(|r| r.get_mut("output"))
                    .and_then(Value::as_array_mut)
                {
                    for item in output.iter_mut() {
                        match self.check_item(item).await {
                            Ok(c) => changed |= c,
                            Err(reason) => return ResponsesToolAction::Block(reason),
                        }
                    }
                }
                if changed {
                    ResponsesToolAction::Replaced
                } else {
                    ResponsesToolAction::NotToolEvent
                }
            }
        }
    }

    /// Put the checked input into one output item; `Ok(true)` when the item
    /// carries tool input (whether or not a redaction changed it).
    async fn check_item(&mut self, item: &mut Value) -> Result<bool, String> {
        let Some((field, shape)) = item
            .get("type")
            .and_then(Value::as_str)
            .and_then(item_input_field)
        else {
            return Ok(false);
        };
        let Some(raw) = item
            .get(field)
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
        else {
            return Ok(false);
        };
        let id = item
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let checked = self.checked_input(&id, &raw, shape).await?;
        if let Some(obj) = item.as_object_mut() {
            obj.insert(field.to_string(), Value::String(checked));
        }
        Ok(true)
    }

    /// The released form of item `id`'s input: what it was checked to when
    /// the same input was seen before, else checked now and remembered.
    async fn checked_input(
        &mut self,
        id: &str,
        raw: &str,
        shape: ArgumentShape,
    ) -> Result<String, String> {
        if let Some((seen, checked)) = self.responses.checked.get(id)
            && seen == raw
        {
            return Ok(checked.clone());
        }
        let checked = self.guard_arguments(raw, shape).await?;
        if !id.is_empty() {
            self.responses
                .checked
                .insert(id.to_string(), (raw.to_string(), checked.clone()));
        }
        Ok(checked)
    }
}

fn item_id(event: &Value) -> String {
    event
        .get("item_id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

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

    async fn send(g: &mut StreamGuard, mut event: Value) -> (ResponsesToolAction, Value) {
        let name = event["type"].as_str().map(str::to_string);
        let action = g
            .process_responses_tool_event(name.as_deref(), &mut event)
            .await;
        (action, event)
    }

    #[tokio::test]
    async fn function_call_arguments_are_held_checked_and_repeated_consistently() {
        let mut g = redacting();
        let (a, _) = send(
            &mut g,
            json!({"type":"response.output_item.added","output_index":0,"item":{"type":"function_call","id":"fc_1","call_id":"call_1","name":"send","arguments":""}}),
        )
        .await;
        assert!(matches!(a, ResponsesToolAction::NotToolEvent), "{a:?}");
        for d in ["{\"to\":\"hank@exa", "mple.com\"}"] {
            let (a, _) = send(
                &mut g,
                json!({"type":"response.function_call_arguments.delta","item_id":"fc_1","output_index":0,"delta":d}),
            )
            .await;
            assert!(
                matches!(a, ResponsesToolAction::Drop),
                "a fragment is held: {a:?}"
            );
        }
        let (a, _) = send(
            &mut g,
            json!({"type":"response.function_call_arguments.done","item_id":"fc_1","output_index":0,"arguments":"{\"to\":\"hank@example.com\"}"}),
        )
        .await;
        let ResponsesToolAction::Emit(frames) = a else {
            panic!("{a:?}");
        };
        assert_eq!(frames[0].0, "response.function_call_arguments.delta");
        assert_eq!(frames[1].0, "response.function_call_arguments.done");
        let all = format!("{frames:?}");
        let expected = crate::services::guardrails::pii::placeholder(
            &crate::services::guardrails::pii::test_placeholder_key(),
            "email",
            "hank@example.com",
        );
        assert!(
            !all.contains("hank@example.com") && all.contains(&expected),
            "{all}"
        );

        let (a, item_done) = send(
            &mut g,
            json!({"type":"response.output_item.done","output_index":0,"item":{"type":"function_call","id":"fc_1","call_id":"call_1","name":"send","arguments":"{\"to\":\"hank@example.com\"}"}}),
        )
        .await;
        assert!(matches!(a, ResponsesToolAction::Replaced), "{a:?}");
        assert!(!item_done.to_string().contains("hank@example.com"));

        let (a, completed) = send(
            &mut g,
            json!({"type":"response.completed","response":{"output":[{"type":"function_call","id":"fc_1","name":"send","arguments":"{\"to\":\"hank@example.com\"}"},{"type":"custom_tool_call","id":"ct_1","name":"shell","input":"mail ivy@example.com"}]}}),
        )
        .await;
        assert!(matches!(a, ResponsesToolAction::Replaced), "{a:?}");
        let s = completed.to_string();
        assert!(
            !s.contains("hank@example.com") && !s.contains("ivy@example.com"),
            "{s}"
        );
    }

    #[tokio::test]
    async fn a_blocking_policy_stops_the_call_at_its_done() {
        let mut g = StreamGuard::new(
            vec![crate::models::db::GuardrailConfig {
                chat_output_enabled: Some(true),
                pii_detection_enabled: true,
                pii_action: Some("block".into()),
                ..Default::default()
            }],
            reqwest::Client::new(),
        );
        let (a, _) = send(
            &mut g,
            json!({"type":"response.function_call_arguments.delta","item_id":"fc_1","delta":"{\"to\":\"jo@example.com\"}"}),
        )
        .await;
        assert!(matches!(a, ResponsesToolAction::Drop));
        let (a, _) = send(
            &mut g,
            json!({"type":"response.function_call_arguments.done","item_id":"fc_1","arguments":"{\"to\":\"jo@example.com\"}"}),
        )
        .await;
        assert!(matches!(a, ResponsesToolAction::Block(_)), "{a:?}");
    }

    #[tokio::test]
    async fn without_a_policy_that_can_withhold_events_pass() {
        let mut g = StreamGuard::new(vec![], reqwest::Client::new());
        let (a, _) = send(
            &mut g,
            json!({"type":"response.function_call_arguments.delta","item_id":"fc_1","delta":"{}"}),
        )
        .await;
        assert!(matches!(a, ResponsesToolAction::NotToolEvent));
    }
}
