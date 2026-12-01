// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

use serde_json::{Value, json};

use super::LlmAdapter;
use crate::models::db::LlmModel;

pub struct BedrockAdapter;

impl LlmAdapter for BedrockAdapter {
    fn provider_name(&self) -> &str {
        "bedrock"
    }

    fn translated_params(&self) -> &'static [(&'static str, &'static [&'static str])] {
        &[("reasoning_effort", &["/thinking"])]
    }

    fn transform_request(
        &self,
        obj: &mut serde_json::Map<String, Value>,
        model: &LlmModel,
    ) -> Result<(), super::UnsupportedParameter> {
        // A row served through Converse (not Claude): what Converse can
        // carry for the model, and nothing else.
        if crate::services::bedrock_runtime::serves_chat(model) {
            return crate::services::bedrock_runtime::converse::converse_parameters(obj, model);
        }
        // Claude on Bedrock: reasoning_effort → thinking parameter with budget
        if let Some(re) = obj.get("reasoning_effort").filter(|v| !v.is_null()) {
            let budget = match re.as_str() {
                Some("low" | "minimal") => 1024,
                Some("medium") => 10000,
                Some("high") => 15000,
                Some("none") => 0,
                _ => {
                    return Err(super::UnsupportedParameter::new(
                        "reasoning_effort",
                        model,
                        "it takes `none`, `minimal`, `low`, `medium` or `high`",
                    ));
                }
            };
            if obj.contains_key("thinking") {
                return Err(super::UnsupportedParameter::new(
                    "reasoning_effort",
                    model,
                    "the request also sets `thinking`, which says the same thing",
                ));
            }
            if budget > 0 {
                obj.insert(
                    "thinking".into(),
                    json!({
                        "type": "enabled",
                        "budget_tokens": budget
                    }),
                );
            }
        }
        obj.remove("reasoning_effort");

        // Clamp thinking budget_tokens to minimum 1024
        if let Some(thinking) = obj.get_mut("thinking")
            && let Some(budget) = thinking.get("budget_tokens").and_then(|b| b.as_i64())
            && budget < 1024
            && let Some(obj) = thinking.as_object_mut()
        {
            obj.insert("budget_tokens".into(), Value::from(1024));
        }
        Ok(())
    }

    // Provider-wide drop list migrated to
    // `llm_providers.additional_drop_params` — see the
    // bedrock / bedrock_converse entries in
    // `init_llm_providers.PROVIDER_SEED_CATALOG`.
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
    fn bedrock_reasoning_effort_low_to_thinking() {
        let model = make_test_model("bedrock", "anthropic.claude-3-5-sonnet");
        let adapter = BedrockAdapter;
        let mut obj = serde_json::Map::new();
        obj.insert("reasoning_effort".into(), json!("low"));

        adapter.transform_request(&mut obj, &model).unwrap();

        assert!(!obj.contains_key("reasoning_effort"));
        let thinking = obj.get("thinking").unwrap();
        assert_eq!(thinking.get("type").unwrap(), "enabled");
        assert_eq!(thinking.get("budget_tokens").unwrap(), 1024);
    }

    #[test]
    fn bedrock_reasoning_effort_high_to_thinking() {
        let model = make_test_model("bedrock", "anthropic.claude-3-5-sonnet");
        let adapter = BedrockAdapter;
        let mut obj = serde_json::Map::new();
        obj.insert("reasoning_effort".into(), json!("high"));

        adapter.transform_request(&mut obj, &model).unwrap();

        let thinking = obj.get("thinking").unwrap();
        assert_eq!(thinking.get("type").unwrap(), "enabled");
        assert_eq!(thinking.get("budget_tokens").unwrap(), 15000);
    }

    #[test]
    fn bedrock_clamps_budget_tokens_minimum() {
        let model = make_test_model("bedrock", "anthropic.claude-3-5-sonnet");
        let adapter = BedrockAdapter;
        let mut obj = serde_json::Map::new();
        obj.insert(
            "thinking".into(),
            json!({
                "type": "enabled",
                "budget_tokens": 500
            }),
        );

        adapter.transform_request(&mut obj, &model).unwrap();

        let thinking = obj.get("thinking").unwrap();
        assert_eq!(thinking.get("budget_tokens").unwrap(), 1024);
    }
}
