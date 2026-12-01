// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

use serde_json::Value;

use super::{LlmAdapter, strip_name_from_messages, strip_strict_from_tools};
use crate::models::db::LlmModel;

pub struct XaiAdapter;

/// The Grok models that reason: Grok 3 Mini, Grok 4 and later, Grok Code.
fn is_reasoning_model(model_name: &str) -> bool {
    let name = model_name.rsplit('/').next().unwrap_or_default();
    name.starts_with("grok-3-mini")
        || name.starts_with("grok-code")
        || name
            .strip_prefix("grok-")
            .and_then(|rest| rest.split(['-', '.']).next())
            .and_then(|major| major.parse::<u32>().ok())
            .is_some_and(|major| major >= 4)
}

impl LlmAdapter for XaiAdapter {
    fn provider_name(&self) -> &str {
        "xai"
    }

    fn translated_params(&self) -> &'static [(&'static str, &'static [&'static str])] {
        &[("max_completion_tokens", &["/max_tokens"])]
    }

    fn transform_request(
        &self,
        obj: &mut serde_json::Map<String, Value>,
        model: &LlmModel,
    ) -> Result<(), super::UnsupportedParameter> {
        // max_completion_tokens → max_tokens
        if let Some(mct) = obj.remove("max_completion_tokens")
            && !obj.contains_key("max_tokens")
        {
            obj.insert("max_tokens".into(), mct);
        }

        // Strip name from all messages
        strip_name_from_messages(obj);

        // Strip strict from tools
        strip_strict_from_tools(obj);

        // xAI's reasoning models answer `stop`, `presence_penalty` and
        // `frequency_penalty` with an error: a value the caller chose is
        // refused by name, one the model's defaults filled in is left out.
        if is_reasoning_model(&model.model_name) {
            for (param, is_inert) in [
                ("stop", super::inert::is_empty as fn(&Value) -> bool),
                ("presence_penalty", super::inert::is_zero),
                ("frequency_penalty", super::inert::is_zero),
            ] {
                super::drop_or_refuse(
                    obj,
                    param,
                    is_inert,
                    model,
                    "xAI's reasoning models take no stop sequences and no penalties",
                )?;
            }
        }
        Ok(())
    }

    fn normalize_response(&self, body: &mut Value) -> Result<(), super::UnmappableResponse> {
        // Fix empty finish_reason when tool_calls present
        if let Some(choices) = body.get_mut("choices").and_then(|c| c.as_array_mut()) {
            for choice in choices.iter_mut() {
                let has_tool_calls = choice
                    .get("message")
                    .and_then(|m| m.get("tool_calls"))
                    .and_then(|tc| tc.as_array())
                    .is_some_and(|a| !a.is_empty());

                if has_tool_calls {
                    let fr = choice.get("finish_reason");
                    let is_empty =
                        fr.is_none_or(|v| v.is_null() || v.as_str().is_some_and(|s| s.is_empty()));
                    if is_empty && let Some(obj) = choice.as_object_mut() {
                        obj.insert("finish_reason".into(), Value::String("tool_calls".into()));
                    }
                }
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::services::llm_adapter::make_test_model;
    use serde_json::json;

    #[test]
    fn xai_max_completion_tokens_to_max_tokens() {
        let model = make_test_model("xai", "grok-2");
        let adapter = XaiAdapter;
        let mut obj = serde_json::Map::new();
        obj.insert("max_completion_tokens".into(), json!(2048));

        adapter.transform_request(&mut obj, &model).unwrap();

        assert_eq!(obj.get("max_tokens"), Some(&json!(2048)));
        assert!(!obj.contains_key("max_completion_tokens"));
    }

    #[test]
    fn xai_strips_name_from_messages() {
        let model = make_test_model("xai", "grok-2");
        let adapter = XaiAdapter;
        let mut obj = serde_json::Map::new();
        obj.insert(
            "messages".into(),
            json!([
                {"role": "user", "content": "hi", "name": "alice"},
                {"role": "assistant", "content": "hello", "name": "bot"}
            ]),
        );

        adapter.transform_request(&mut obj, &model).unwrap();

        let msgs = obj.get("messages").unwrap().as_array().unwrap();
        for msg in msgs {
            assert!(!msg.as_object().unwrap().contains_key("name"));
        }
    }

    #[test]
    fn xai_strips_strict_from_tools() {
        let model = make_test_model("xai", "grok-2");
        let adapter = XaiAdapter;
        let mut obj = serde_json::Map::new();
        obj.insert(
            "tools".into(),
            json!([{
                "type": "function",
                "strict": true,
                "function": {
                    "name": "get_weather",
                    "strict": true,
                    "parameters": {"type": "object"}
                }
            }]),
        );

        adapter.transform_request(&mut obj, &model).unwrap();

        let tool = &obj.get("tools").unwrap().as_array().unwrap()[0];
        assert!(!tool.as_object().unwrap().contains_key("strict"));
        assert!(
            !tool
                .get("function")
                .unwrap()
                .as_object()
                .unwrap()
                .contains_key("strict")
        );
    }

    #[test]
    fn xai_finish_reason_fix_empty_string_with_tool_calls() {
        let adapter = XaiAdapter;
        let mut body = json!({
            "choices": [{
                "index": 0,
                "message": {
                    "role": "assistant",
                    "content": null,
                    "tool_calls": [{"id": "call_1", "type": "function", "function": {"name": "test", "arguments": "{}"}}]
                },
                "finish_reason": ""
            }]
        });

        adapter.normalize_response(&mut body).unwrap();

        assert_eq!(body["choices"][0]["finish_reason"], "tool_calls");
    }

    /// xAI's reasoning models refuse `stop` and the penalties: a value the
    /// caller chose is refused by name, one the model's defaults filled in
    /// is left out, and the other models are sent them.
    #[test]
    fn a_reasoning_model_refuses_stop_and_the_penalties() {
        let adapter = XaiAdapter;
        for name in ["grok-4", "grok-4.1-fast", "grok-3-mini", "grok-code-fast-1"] {
            let model = make_test_model("xai", name);
            for (param, value) in [
                ("stop", json!(["END"])),
                ("frequency_penalty", json!(0.5)),
                ("presence_penalty", json!(0.5)),
            ] {
                let mut obj = serde_json::Map::new();
                obj.insert(param.into(), value.clone());
                let e = adapter.transform_request(&mut obj, &model).unwrap_err();
                assert_eq!(e.param, param, "{name}");

                let mut obj = serde_json::Map::new();
                obj.insert(param.into(), value.clone());
                obj.insert(
                    crate::services::llm_adapter::INJECTED_PARAMS_MARKER.into(),
                    json!([param]),
                );
                adapter.transform_request(&mut obj, &model).unwrap();
                assert!(!obj.contains_key(param), "{name} {param}");
            }
        }
        let model = make_test_model("xai", "grok-3");
        let mut obj = serde_json::Map::new();
        obj.insert("stop".into(), json!(["END"]));
        adapter.transform_request(&mut obj, &model).unwrap();
        assert_eq!(obj["stop"], json!(["END"]));
    }
}
