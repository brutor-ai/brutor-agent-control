// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The tool calls of a complete (non-streamed) answer under the output
//! guardrails.
//!
//! A tool call's input is where model output becomes tool input, so a
//! complete answer's calls are judged exactly as a streamed answer's are:
//! each call's input whole, through [`OutputChecker::guard_arguments`] (the
//! checks a [`StreamGuard`](super::StreamGuard) runs, with no stream around
//! them: nothing to segment or hold, no run to watch), with the
//! same shapes (JSON arguments redacted leaf by leaf, free text as text), the
//! same refusal when a redaction cannot keep the JSON valid, and the same
//! violation recorded for the outcome row. Only the assembly differs: a
//! complete answer needs none.
//!
//! Every shape a provider returns is read: OpenAI-compatible `choices`
//! (function calls, custom tools, the legacy `function_call`), Responses
//! `output` items, native Anthropic `content` blocks, native Gemini
//! `candidates` parts and Bedrock Converse `output.message.content`.

use serde_json::Value;

use super::OutputChecker;
use super::tool_calls::ArgumentShape;
use crate::services::llm_adapter::gemini_part_kind;

impl OutputChecker {
    /// Judge every tool call's input in `body`, a complete answer in any
    /// provider shape, and put the checked input back in place. `Err` carries
    /// the reason the answer is refused; the violation is then the checker's
    /// [`violation`](Self::violation).
    pub async fn guard_answer_tool_inputs(&self, body: &mut Value) -> Result<(), String> {
        if self.configs.is_empty() {
            return Ok(());
        }
        // OpenAI-compatible chat completions.
        for choice in array_mut(body, "/choices") {
            let Some(message) = choice.get_mut("message") else {
                continue;
            };
            for call in array_mut(message, "/tool_calls") {
                if let Some(slot) = call.pointer_mut("/function/arguments") {
                    guard_string(self, slot, ArgumentShape::Json).await?;
                }
                if let Some(slot) = call.pointer_mut("/custom/input") {
                    guard_string(self, slot, ArgumentShape::Text).await?;
                }
            }
            if let Some(slot) = message.pointer_mut("/function_call/arguments") {
                guard_string(self, slot, ArgumentShape::Json).await?;
            }
        }
        // Responses API output items.
        for item in array_mut(body, "/output") {
            let Some((field, shape)) = item
                .get("type")
                .and_then(Value::as_str)
                .and_then(super::responses::item_input_field)
            else {
                continue;
            };
            if let Some(slot) = item.get_mut(field) {
                guard_string(self, slot, shape).await?;
            }
        }
        // Native Anthropic content blocks.
        for block in array_mut(body, "/content") {
            let is_tool = block
                .get("type")
                .and_then(Value::as_str)
                .is_some_and(|t| super::anthropic::TOOL_BLOCK_TYPES.contains(&t));
            if is_tool && let Some(slot) = block.get_mut("input") {
                super::gemini::guard_field(self, slot, ArgumentShape::Json).await?;
            }
        }
        // Native Gemini candidate parts.
        for candidate in array_mut(body, "/candidates") {
            for part in array_mut(candidate, "/content/parts") {
                let input = super::gemini::part_input(&gemini_part_kind(part));
                if let Some(input) = input {
                    super::gemini::guard_part_input(self, part, input).await?;
                }
            }
        }
        // Bedrock Converse.
        for block in array_mut(body, "/output/message/content") {
            if let Some(slot) = block.pointer_mut("/toolUse/input") {
                super::gemini::guard_field(self, slot, ArgumentShape::Json).await?;
            }
        }
        Ok(())
    }
}

/// The elements of the array at `pointer`, or none.
fn array_mut<'a>(value: &'a mut Value, pointer: &str) -> std::slice::IterMut<'a, Value> {
    match value.pointer_mut(pointer).and_then(Value::as_array_mut) {
        Some(items) => items.iter_mut(),
        None => <&mut [Value]>::default().iter_mut(),
    }
}

/// Judge a tool input carried as a string (JSON arguments are a string in the
/// OpenAI and Responses shapes) and put the checked string back.
async fn guard_string(
    guard: &OutputChecker,
    slot: &mut Value,
    shape: ArgumentShape,
) -> Result<(), String> {
    if let Value::String(raw) = &*slot {
        let checked = guard.guard_arguments(raw, shape).await?;
        *slot = Value::String(checked);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::{StreamAction, StreamGuard, StreamOutcome};
    use super::*;
    use crate::models::db::GuardrailConfig;
    use serde_json::json;

    fn pii(action: &str) -> GuardrailConfig {
        GuardrailConfig {
            id: "cfg-pii".into(),
            name: "PII".into(),
            chat_output_enabled: Some(true),
            pii_detection_enabled: true,
            pii_action: Some(action.into()),
            placeholder_key: Some(crate::services::guardrails::pii::test_placeholder_key()),
            ..Default::default()
        }
    }

    fn guard(action: &str) -> OutputChecker {
        OutputChecker::new(vec![pii(action)], reqwest::Client::new())
    }

    /// What a complete answer's check ended as, in a stream's terms.
    fn outcome(g: &OutputChecker) -> StreamOutcome {
        g.violation().map_or(StreamOutcome::Completed, |v| {
            StreamOutcome::GuardrailBlocked(v.clone())
        })
    }

    fn chat(arguments: &str) -> Value {
        json!({"id": "c1", "object": "chat.completion", "choices": [{"index": 0,
            "finish_reason": "tool_calls",
            "message": {"role": "assistant", "content": null, "tool_calls": [
                {"id": "call_1", "type": "function",
                 "function": {"name": "send_email", "arguments": arguments}}]}}]})
    }

    const EMAIL_ARGS: &str = r#"{"to":"hank@example.com","subject":"hi"}"#;

    #[tokio::test]
    async fn chat_function_arguments_are_redacted_and_stay_valid_json() {
        let g = guard("redact");
        let mut body = chat(EMAIL_ARGS);
        g.guard_answer_tool_inputs(&mut body).await.unwrap();
        let args = body["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"]
            .as_str()
            .unwrap();
        assert!(!args.contains("hank@example.com"), "{args}");
        let parsed: Value = serde_json::from_str(args).expect("still valid JSON");
        assert_eq!(parsed["subject"], "hi");
        assert!(g.redacted_pii(), "the outcome row is stamped pii_detected");
        assert_eq!(outcome(&g), StreamOutcome::Completed);
    }

    #[tokio::test]
    async fn chat_function_arguments_are_blocked_with_the_detector_violation() {
        let g = guard("block");
        let mut body = chat(EMAIL_ARGS);
        assert!(g.guard_answer_tool_inputs(&mut body).await.is_err());
        let Some(v) = g.violation() else {
            panic!("{:?}", outcome(&g));
        };
        assert_eq!(v.config_id, "cfg-pii");
        assert_eq!(v.check, "pii");
        assert_eq!(v.surface, "chat_output");
    }

    #[tokio::test]
    async fn a_warn_only_policy_leaves_the_arguments_and_records_nothing() {
        let g = guard("warn");
        let mut body = chat(EMAIL_ARGS);
        g.guard_answer_tool_inputs(&mut body).await.unwrap();
        assert_eq!(body, chat(EMAIL_ARGS));
        assert_eq!(outcome(&g), StreamOutcome::Completed);
        assert!(!g.redacted_pii());
    }

    #[tokio::test]
    async fn no_policy_is_a_no_op() {
        let g = OutputChecker::new(vec![], reqwest::Client::new());
        let mut body = chat(EMAIL_ARGS);
        g.guard_answer_tool_inputs(&mut body).await.unwrap();
        assert_eq!(body, chat(EMAIL_ARGS));
    }

    #[tokio::test]
    async fn arguments_that_are_not_json_are_redacted_as_text() {
        // A model can emit malformed arguments; they are still model output
        // bound for a tool, and are judged whole.
        let g = guard("redact");
        let mut body = chat("to=hank@example.com {");
        g.guard_answer_tool_inputs(&mut body).await.unwrap();
        let args = body["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"]
            .as_str()
            .unwrap();
        assert!(
            !args.contains("hank@example.com") && args.ends_with(" {"),
            "{args}"
        );
    }

    #[tokio::test]
    async fn custom_tools_and_the_legacy_function_call_are_judged() {
        let g = guard("redact");
        let mut body = json!({"choices": [
            {"index": 0, "message": {"role": "assistant", "tool_calls": [
                {"id": "c", "type": "custom", "custom": {"name": "shell", "input": "mail ivy@example.com"}}]}},
            {"index": 1, "message": {"role": "assistant",
                "function_call": {"name": "f", "arguments": "{\"to\":\"jo@example.com\"}"}}}]});
        g.guard_answer_tool_inputs(&mut body).await.unwrap();
        let s = body.to_string();
        assert!(
            !s.contains("ivy@example.com") && !s.contains("jo@example.com"),
            "{s}"
        );
    }

    #[tokio::test]
    async fn responses_items_are_judged_by_their_type() {
        let g = guard("redact");
        let mut body = json!({"object": "response", "output": [
            {"type": "function_call", "id": "fc_1", "name": "send", "arguments": EMAIL_ARGS},
            {"type": "mcp_call", "id": "mc_1", "name": "send", "arguments": "{\"to\":\"kim@example.com\"}"},
            {"type": "custom_tool_call", "id": "ct_1", "name": "shell", "input": "mail ivy@example.com"},
            {"type": "message", "content": [{"type": "output_text", "text": "left to the text check"}]}]});
        g.guard_answer_tool_inputs(&mut body).await.unwrap();
        let s = body.to_string();
        for leaked in ["hank@example.com", "kim@example.com", "ivy@example.com"] {
            assert!(!s.contains(leaked), "{s}");
        }
        assert_eq!(
            body["output"][3]["content"][0]["text"],
            "left to the text check"
        );
    }

    #[tokio::test]
    async fn native_anthropic_tool_blocks_are_judged() {
        let g = guard("redact");
        let mut body = json!({"type": "message", "content": [
            {"type": "text", "text": "sending"},
            {"type": "tool_use", "id": "toolu_1", "name": "send", "input": {"to": "hank@example.com", "n": 2}},
            {"type": "server_tool_use", "id": "srv_1", "name": "web_search", "input": {"query": "ivy@example.com"}}]});
        g.guard_answer_tool_inputs(&mut body).await.unwrap();
        let s = body.to_string();
        assert!(
            !s.contains("hank@example.com") && !s.contains("ivy@example.com"),
            "{s}"
        );
        assert!(
            body["content"][1]["input"].is_object(),
            "input stays an object"
        );
        assert_eq!(body["content"][1]["input"]["n"], 2);

        let blocking = guard("block");
        let mut again = json!({"content": [{"type": "tool_use", "id": "t", "name": "send", "input": {"to": "hank@example.com"}}]});
        assert!(blocking.guard_answer_tool_inputs(&mut again).await.is_err());
    }

    #[tokio::test]
    async fn native_gemini_parts_are_judged_in_either_spelling() {
        let g = guard("redact");
        let mut body = json!({"candidates": [{"index": 0, "content": {"role": "model", "parts": [
            {"text": "left to the text check"},
            {"functionCall": {"name": "send", "args": {"to": "hank@example.com"}}},
            {"executable_code": {"language": "PYTHON", "code": "mail('ivy@example.com')"}}]}}]});
        g.guard_answer_tool_inputs(&mut body).await.unwrap();
        let s = body.to_string();
        assert!(
            !s.contains("hank@example.com") && !s.contains("ivy@example.com"),
            "{s}"
        );
        assert_eq!(
            body["candidates"][0]["content"]["parts"][0]["text"],
            "left to the text check"
        );
    }

    #[tokio::test]
    async fn bedrock_converse_tool_use_is_judged() {
        let g = guard("block");
        let mut body = json!({"output": {"message": {"role": "assistant", "content": [
            {"toolUse": {"toolUseId": "t1", "name": "send", "input": {"to": "hank@example.com"}}}]}}});
        assert!(g.guard_answer_tool_inputs(&mut body).await.is_err());
    }

    #[tokio::test]
    async fn the_surface_is_the_one_the_guard_was_built_for() {
        // A config enabled on chat output only does not judge batch results.
        let g = guard("block").on_surface("batch_output");
        let mut body = chat(EMAIL_ARGS);
        g.guard_answer_tool_inputs(&mut body).await.unwrap();
        assert_eq!(body, chat(EMAIL_ARGS));

        let batch = OutputChecker::new(
            vec![GuardrailConfig {
                batch_output_enabled: Some(true),
                ..pii("block")
            }],
            reqwest::Client::new(),
        )
        .on_surface("batch_output");
        let mut body = chat(EMAIL_ARGS);
        assert!(batch.guard_answer_tool_inputs(&mut body).await.is_err());
        let Some(v) = batch.violation() else { panic!() };
        assert_eq!(v.surface, "batch_output");
    }

    /// The parity the module exists for: the same call, streamed and not,
    /// comes out with the same arguments and the same violation.
    #[tokio::test]
    async fn a_streamed_and_a_complete_answer_are_judged_alike() {
        for action in ["redact", "block", "warn"] {
            let mut streamed = StreamGuard::new(vec![pii(action)], reqwest::Client::new());
            let chunk = json!({"id": "c1", "created": 1, "model": "m", "choices": [{"index": 0,
                "delta": {"tool_calls": [{"index": 0, "id": "call_1", "type": "function",
                    "function": {"name": "send_email", "arguments": EMAIL_ARGS}}]},
                "finish_reason": null}]})
            .to_string();
            let mut wire = Vec::new();
            let mut stream_blocked = false;
            for action in [streamed.process(&chunk).await, streamed.finish().await] {
                match action {
                    StreamAction::Emit(p) => wire.extend(p),
                    StreamAction::Block(_) => stream_blocked = true,
                }
            }
            let complete = guard(action);
            let mut body = chat(EMAIL_ARGS);
            let complete_blocked = complete.guard_answer_tool_inputs(&mut body).await.is_err();
            assert_eq!(stream_blocked, complete_blocked, "{action}");
            assert_eq!(streamed.outcome(), outcome(&complete), "{action}");
            assert_eq!(streamed.redacted_pii(), complete.redacted_pii(), "{action}");
            if !complete_blocked {
                let released = wire
                    .iter()
                    .filter_map(|p| serde_json::from_str::<Value>(p).ok())
                    .filter_map(|v| {
                        v.pointer("/choices/0/delta/tool_calls/0/function/arguments")
                            .and_then(Value::as_str)
                            .map(str::to_string)
                    })
                    .collect::<String>();
                assert_eq!(
                    released,
                    body["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"]
                        .as_str()
                        .unwrap(),
                    "{action}"
                );
            }
        }
    }
}
