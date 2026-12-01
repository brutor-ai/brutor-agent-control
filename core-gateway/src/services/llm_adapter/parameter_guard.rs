// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Guard: no adapter drops a caller's parameter silently.
//!
//! Every adapter, for every provider name `get_adapter` knows, is given every
//! chat parameter the gateway knows, one at a time, at a value the caller
//! chose (not the parameter's no-effect default). The adapter must then
//!
//! - send it as it came (the key is still there), or
//! - translate it, and say where it went (`translated_params`: a JSON pointer
//!   the translated body has), or
//! - refuse it with `UnsupportedParameter` naming that parameter.
//!
//! Leaving it out is allowed only for the parameters that never change the
//! answer (`NO_EFFECT_PARAMS`). The same parameter filled in by the gateway
//! from the model's defaults must never fail a request.
//!
//! `tests/adapter_parameter_guard.rs` checks, from the source, that every
//! provider name `get_adapter` matches is listed in [`PROVIDERS`].

use serde_json::{Value, json};

use super::{INJECTED_PARAMS_MARKER, NO_EFFECT_PARAMS, get_adapter, make_test_model};

/// `(provider name, a model of it)`. Several models where an adapter's rules
/// depend on the model.
pub(crate) const PROVIDERS: &[(&str, &str)] = &[
    ("openai", "gpt-4.1"),
    ("openai", "o3"),
    ("openai", "gpt-6-luna"),
    ("azure", "azure/gpt-4.1"),
    ("azure", "azure/gpt-5.2"),
    ("azure_ai", "azure_ai/gpt-4.1"),
    ("anthropic", "claude-3-5-sonnet-20241022"),
    ("anthropic", "claude-sonnet-4-5"),
    ("anthropic", "claude-opus-4-7"),
    ("anthropic", "claude-opus-5-5"),
    ("gemini", "gemini-2.5-flash"),
    ("google_ai_studio", "gemini-2.5-pro"),
    ("vertex_ai", "gemini-2.5-flash"),
    ("vertex", "gemini-2.5-flash"),
    ("cohere", "command-r-plus"),
    ("perplexity", "sonar-pro"),
    ("deepseek", "deepseek-chat"),
    ("groq", "llama-3.3-70b-versatile"),
    ("together_ai", "meta-llama/Llama-3.3-70B-Instruct-Turbo"),
    (
        "fireworks_ai",
        "accounts/fireworks/models/llama-v3p1-70b-instruct",
    ),
    ("deepinfra", "meta-llama/Meta-Llama-3.1-70B-Instruct"),
    ("ollama", "llama3.2"),
    ("lm_studio", "qwen2.5-7b-instruct"),
    ("bedrock", "anthropic.claude-sonnet-4-5"),
    // The rows served through Converse: the adapter and then the Converse
    // translation are driven, and the Converse body is what is judged.
    ("bedrock", "bedrock/amazon.nova-pro-v1:0"),
    ("bedrock", "bedrock/amazon.nova-micro-v1:0"),
    ("bedrock", "bedrock/global.amazon.nova-2-lite-v1:0"),
    ("bedrock", "bedrock/mistral.mistral-large-3-675b-instruct"),
    ("bedrock", "bedrock/deepseek.v3.2"),
    (
        "bedrock_converse",
        "bedrock/converse/us.amazon.nova-pro-v1:0",
    ),
    ("mistral", "mistral-large-latest"),
    ("codestral", "codestral-latest"),
    ("xai", "grok-4"),
    ("moonshot", "kimi-k2"),
    ("minimax", "MiniMax-M2"),
    ("ai21", "jamba-large"),
    ("openrouter", "anthropic/claude-sonnet-4.5"),
    ("cloudflare", "@cf/meta/llama-3.1-8b-instruct"),
    ("replicate", "meta/llama-2-70b-chat"),
    ("databricks", "databricks-meta-llama-3-1-70b-instruct"),
    ("an_unknown_provider", "some-model"),
];

/// `(parameter, a value the caller chose, the request needs tools)`.
fn samples() -> Vec<(&'static str, Value, bool)> {
    let tools =
        json!([{"type": "function", "function": {"name": "f", "parameters": {"type": "object"}}}]);
    vec![
        ("temperature", json!(0.3), false),
        ("top_p", json!(0.5), false),
        ("top_k", json!(20), false),
        ("max_tokens", json!(64), false),
        ("max_completion_tokens", json!(64), false),
        ("n", json!(2), false),
        ("stop", json!(["END"]), false),
        ("seed", json!(7), false),
        ("presence_penalty", json!(0.5), false),
        ("frequency_penalty", json!(0.5), false),
        ("logprobs", json!(true), false),
        ("top_logprobs", json!(3), false),
        ("logit_bias", json!({"50256": -100}), false),
        ("response_format", json!({"type": "json_object"}), false),
        (
            "response_format",
            json!({"type": "json_schema", "json_schema": {"name": "s", "schema": {"type": "object", "properties": {"a": {"type": "string"}}}}}),
            false,
        ),
        ("user", json!("end-user-1"), false),
        ("stream_options", json!({"include_usage": true}), false),
        ("tools", tools, false),
        ("tool_choice", json!("required"), true),
        (
            "tool_choice",
            json!({"type": "function", "function": {"name": "f"}}),
            true,
        ),
        ("parallel_tool_calls", json!(false), true),
        ("reasoning_effort", json!("high"), false),
        ("metadata", json!({"k": "v"}), false),
        ("store", json!(true), false),
        ("service_tier", json!("flex"), false),
        ("modalities", json!(["text", "audio"]), false),
        ("audio", json!({"voice": "alloy", "format": "wav"}), false),
        (
            "prediction",
            json!({"type": "content", "content": "x"}),
            false,
        ),
        ("web_search_options", json!({}), false),
        ("verbosity", json!("low"), false),
        ("prompt_cache_key", json!("k"), false),
        ("safety_identifier", json!("s"), false),
        ("suffix", json!("x"), false),
        ("thinking_config", json!({"thinking_budget": 1024}), false),
        ("x_brutor_unknown_probe", json!(1), false),
    ]
}

fn base(model_name: &str, with_tools: bool) -> serde_json::Map<String, Value> {
    let mut obj = serde_json::Map::new();
    obj.insert("model".into(), json!(model_name));
    obj.insert(
        "messages".into(),
        json!([{"role": "user", "content": "hi"}]),
    );
    if with_tools {
        obj.insert(
            "tools".into(),
            json!([{"type": "function", "function": {"name": "f", "parameters": {"type": "object"}}}]),
        );
    }
    obj
}

/// What the adapter did with `param`, or why that is a silent drop.
fn judge(
    provider: &str,
    model_name: &str,
    param: &str,
    value: &Value,
    with_tools: bool,
    injected: bool,
) -> Result<(), String> {
    let adapter = get_adapter(provider);
    let model = make_test_model(provider, model_name);
    let mut obj = base(model_name, with_tools);
    obj.insert(param.into(), value.clone());
    if injected {
        obj.insert(INJECTED_PARAMS_MARKER.into(), json!([param]));
    }
    let case = format!("{provider}/{model_name} `{param}` = {value}");
    // A request whose own tools the model cannot take is refused for them,
    // whatever else it sets.
    let refuses_the_tools = |e: &super::UnsupportedParameter| with_tools && e.param == "tools";
    match adapter.transform_request(&mut obj, &model) {
        Err(e) if refuses_the_tools(&e) => Ok(()),
        Err(e) if injected => Err(format!(
            "{case}: a default the gateway filled in failed the request: {e}"
        )),
        Err(e) if e.param == param => Ok(()),
        Err(e) => Err(format!("{case}: refused for another parameter: {e}")),
        Ok(()) if crate::services::bedrock_runtime::serves_chat(&model) => {
            judge_converse(&case, &model, param, obj, with_tools, injected)
        }
        Ok(()) => {
            let translated = Value::Object(obj.clone());
            let sent = obj.contains_key(param);
            let mapped = adapter
                .translated_params()
                .iter()
                .filter(|(p, _)| *p == param)
                .flat_map(|(_, pointers)| pointers.iter())
                .any(|ptr| translated.pointer(ptr).is_some());
            if sent || mapped || NO_EFFECT_PARAMS.contains(&param) || injected {
                Ok(())
            } else {
                Err(format!(
                    "{case}: dropped silently (not sent, not translated, not refused)"
                ))
            }
        }
    }
}

/// A row served through Converse: what the adapter left is turned into the
/// Converse body, which has a field for the parameter (declared in
/// `converse::TRANSLATED`), or the translation refuses it by name.
fn judge_converse(
    case: &str,
    model: &crate::models::db::LlmModel,
    param: &str,
    mut obj: serde_json::Map<String, Value>,
    with_tools: bool,
    injected: bool,
) -> Result<(), String> {
    use crate::services::bedrock_runtime::converse;
    obj.remove(super::INJECTED_PARAMS_MARKER);
    match converse::to_converse(&Value::Object(obj), model, false) {
        Err(converse::ConverseError::Parameter(e)) if with_tools && e.param == "tools" => Ok(()),
        Err(converse::ConverseError::Parameter(e)) if injected => Err(format!(
            "{case}: a default the gateway filled in failed the Converse request: {e}"
        )),
        Err(converse::ConverseError::Parameter(e)) if e.param == param => Ok(()),
        Err(e) => Err(format!(
            "{case}: the Converse translation refused without naming the parameter: {e}"
        )),
        Ok(wire) => {
            let mapped = converse::TRANSLATED
                .iter()
                .filter(|(p, _)| *p == param)
                .flat_map(|(_, pointers)| pointers.iter())
                .any(|ptr| wire.pointer(ptr).is_some());
            if mapped || NO_EFFECT_PARAMS.contains(&param) || injected {
                Ok(())
            } else {
                Err(format!(
                    "{case}: dropped silently by the Converse translation (not in the Converse \
                     body, not refused): {wire}"
                ))
            }
        }
    }
}

#[test]
fn no_adapter_drops_a_callers_parameter_silently() {
    let mut failures = Vec::new();
    for (provider, model_name) in PROVIDERS {
        for (param, value, with_tools) in samples() {
            if let Err(f) = judge(provider, model_name, param, &value, with_tools, false) {
                failures.push(f);
            }
        }
    }
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
}

#[test]
fn a_default_the_gateway_filled_in_never_fails_a_request() {
    let mut failures = Vec::new();
    for (provider, model_name) in PROVIDERS {
        for (param, value, with_tools) in samples() {
            if let Err(f) = judge(provider, model_name, param, &value, with_tools, true) {
                failures.push(f);
            }
        }
    }
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
}

#[test]
fn a_translation_an_adapter_declares_is_one_it_makes() {
    // A declared pointer that the adapter never produces would let a drop
    // pass as a translation.
    let mut failures = Vec::new();
    for (provider, model_name) in PROVIDERS {
        let adapter = get_adapter(provider);
        // A row served through Converse: its translations are the Converse
        // body's (below), not the adapter's.
        if crate::services::bedrock_runtime::serves_chat(&make_test_model(provider, model_name)) {
            continue;
        }
        for (param, pointers) in adapter.translated_params() {
            let produced = samples().into_iter().filter(|(p, _, _)| p == param).any(
                |(_, value, with_tools)| {
                    let model = make_test_model(provider, model_name);
                    let mut obj = base(model_name, with_tools || *param == "parallel_tool_calls");
                    obj.insert((*param).into(), value);
                    // Translated where declared, or (for a model the rule
                    // does not apply to) sent as it came.
                    adapter.transform_request(&mut obj, &model).is_ok() && {
                        let sent = obj.contains_key(*param);
                        let v = Value::Object(obj);
                        sent || pointers.iter().any(|ptr| v.pointer(ptr).is_some())
                    }
                },
            );
            if !produced {
                failures.push(format!(
                    "{provider}/{model_name}: `{param}` → {pointers:?} never produced"
                ));
            }
        }
    }
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
}

#[test]
fn a_translation_converse_declares_is_one_it_makes() {
    use crate::services::bedrock_runtime::{converse, serves_chat};
    let rows: Vec<_> = PROVIDERS
        .iter()
        .map(|(provider, name)| make_test_model(provider, name))
        .filter(serves_chat)
        .collect();
    assert!(rows.len() >= 5, "the Converse rows are driven");
    let mut failures = Vec::new();
    for (param, pointers) in converse::TRANSLATED {
        let produced = rows.iter().any(|model| {
            samples()
                .into_iter()
                .filter(|(p, _, _)| p == param)
                .any(|(_, value, with_tools)| {
                    let mut obj = base(&model.model_name, with_tools);
                    obj.insert((*param).into(), value);
                    converse::to_converse(&Value::Object(obj), model, false)
                        .is_ok_and(|wire| pointers.iter().any(|ptr| wire.pointer(ptr).is_some()))
                })
        });
        if !produced {
            failures.push(format!("Converse: `{param}` → {pointers:?} never produced"));
        }
    }
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
}
