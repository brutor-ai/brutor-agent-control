// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//
// LLM provider adapter trait and implementations.
// Each adapter normalizes between OpenAI-compatible API format and
// a specific provider's native format (request transform, headers,
// URL routing, streaming, and response normalization).

use serde_json::{Value, json};

use crate::models::db::LlmModel;

mod ai21;
mod anthropic;
mod azure;
mod bedrock;
mod cloudflare;
mod cohere;
mod databricks;
mod deepseek;
pub(crate) mod drop_paths;
mod gemini;
mod groq;
mod minimax;
mod mistral;
mod moonshot;
mod ollama;
mod openai;
pub(crate) mod openai_family;
mod openrouter;
#[cfg(test)]
mod parameter_guard;
mod perplexity;
mod replicate;
mod together;
mod xai;

pub use anthropic::{AnthropicAdapter, AnthropicStreamNormalizer};
pub(crate) use gemini::{PartKind as GeminiPartKind, part_kind as gemini_part_kind};

// ---------------------------------------------------------------------------
// Traits
// ---------------------------------------------------------------------------

/// Adapter interface for LLM provider differences.
/// OpenAI format is the canonical wire format; adapters translate to/from
/// each provider's native format.
pub trait LlmAdapter: Send + Sync {
    /// Provider identifier (e.g. "openai", "anthropic").
    fn provider_name(&self) -> &str;

    /// Override the chat completions endpoint path.
    /// Default: returns the caller-supplied endpoint unchanged.
    ///
    /// `stream` indicates whether the caller is asking for a streamed
    /// response — most providers use the same URL for both (Anthropic
    /// /v1/messages, OpenAI /chat/completions), so the default impl
    /// ignores the flag. Gemini is the outlier: its native REST has
    /// distinct URL paths (`:generateContent` vs `:streamGenerateContent`).
    fn chat_endpoint(&self, _model: &LlmModel, default: &str, _stream: bool) -> String {
        default.to_string()
    }

    /// Authentication for a specific endpoint. Most providers authenticate
    /// every endpoint the same way; Gemini's OpenAI-compatible embeddings
    /// endpoint wants a Bearer key where its native API wants
    /// `x-goog-api-key`.
    fn auth_headers_for_endpoint(
        &self,
        model: &LlmModel,
        _endpoint: &str,
    ) -> Vec<(String, String)> {
        self.auth_headers(model)
    }

    /// Build provider-specific authentication and API version headers.
    fn auth_headers(&self, model: &LlmModel) -> Vec<(String, String)> {
        // Default: Bearer token
        let mut headers = Vec::new();
        if let Some(ref key) = model.api_key {
            headers.push(("Authorization".into(), format!("Bearer {key}")));
        }
        headers
    }

    /// Transform the request body from OpenAI format to the provider's native
    /// format. Called after model defaults and system prompt injection.
    ///
    /// A parameter is never removed silently: it is sent as it came,
    /// translated to the provider's own field (and declared in
    /// [`translated_params`](Self::translated_params)), left out because its
    /// value has no effect or the gateway itself filled it in
    /// ([`drop_or_refuse`]), or refused with [`UnsupportedParameter`].
    /// `tests/adapter_parameter_guard.rs` holds every adapter to this.
    fn transform_request(
        &self,
        _obj: &mut serde_json::Map<String, Value>,
        _model: &LlmModel,
    ) -> Result<(), UnsupportedParameter> {
        Ok(())
    }

    /// The caller parameters this adapter translates into the provider's own
    /// fields: `(parameter, JSON pointers in the translated body any of which
    /// carries it)`. Read by the parameter guard to tell a translation from a
    /// silent drop.
    fn translated_params(&self) -> &'static [(&'static str, &'static [&'static str])] {
        &[]
    }

    /// Whether streaming responses from this provider need normalization
    /// to OpenAI SSE format.
    fn needs_stream_normalization(&self) -> bool {
        false
    }

    /// Create a stateful stream normalizer for converting provider SSE events
    /// to OpenAI-compatible SSE format.
    fn create_stream_normalizer(&self) -> Box<dyn StreamNormalizer> {
        Box::new(NoopStreamNormalizer)
    }

    /// Normalize a non-streaming response body from the provider's native
    /// format to OpenAI chat completion format. No-op by default. An answer
    /// that carries something the OpenAI shape cannot hold is refused, never
    /// shortened.
    fn normalize_response(&self, _body: &mut Value) -> Result<(), UnmappableResponse> {
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Parameters a provider cannot take, and answers the OpenAI shape cannot hold
// ---------------------------------------------------------------------------

/// A request parameter the provider cannot honour. The request is answered
/// `400 unsupported_parameter` instead of being sent without it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub struct UnsupportedParameter {
    /// The parameter, as the caller named it.
    pub param: String,
    /// What the caller reads.
    pub message: String,
}

impl UnsupportedParameter {
    /// The provider refused `param` for `model`, saying `provider_message`.
    pub fn rejected_by_provider(param: &str, model: &LlmModel, provider_message: &str) -> Self {
        Self {
            param: param.to_string(),
            message: format!(
                "`{param}` was refused by the provider of model '{}' ({}): {provider_message} \
                 Remove it from the request, or ask an administrator to add it to the model's \
                 dropped parameters.",
                model.model_name, model.provider
            ),
        }
    }

    /// `param` cannot be sent to `model`, because `why`.
    pub fn new(param: &str, model: &LlmModel, why: &str) -> Self {
        Self {
            param: param.to_string(),
            message: format!(
                "`{param}` is not supported by model '{}' ({}): {why}. Remove it from the \
                 request, or ask an administrator to add it to the model's dropped parameters.",
                model.model_name, model.provider
            ),
        }
    }

    /// The `400` body, in the OpenAI error shape.
    pub fn body(&self) -> Value {
        json!({
            "error": {
                "type": "invalid_request_error",
                "code": "unsupported_parameter",
                "param": self.param,
                "message": self.message,
            }
        })
    }
}

/// A provider answer carrying something the OpenAI shape cannot hold.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("the provider's answer cannot be represented in the OpenAI shape: {0}")]
pub struct UnmappableResponse(pub String);

/// The OpenAI error code of a refused response part, in a stream.
pub const UNMAPPABLE_RESPONSE_CODE: &str = "unsupported_response_part";

/// Request-body note from `providers::prepare_request` to the adapters: the
/// top-level parameters the gateway filled in from the model row's defaults
/// (the caller did not send them). Removed before any send.
pub const INJECTED_PARAMS_MARKER: &str = "brutor_injected_params";

/// Whether the gateway, not the caller, put `param` into the body.
pub(crate) fn injected(obj: &serde_json::Map<String, Value>, param: &str) -> bool {
    obj.get(INJECTED_PARAMS_MARKER)
        .and_then(Value::as_array)
        .is_some_and(|names| names.iter().any(|n| n.as_str() == Some(param)))
}

/// Parameters that never change the answer — `user` identifies the end user
/// to the provider's abuse monitoring, `stream_options` asks for a usage
/// chunk the gateway reports anyway — and may be left out for a provider
/// with no such field.
pub const NO_EFFECT_PARAMS: [&str; 2] = ["user", "stream_options"];

/// Remove `param` where that loses nothing: its value has no effect
/// (`inert`), it is one of the [`NO_EFFECT_PARAMS`], or the gateway filled it
/// in from the model's defaults (the model's settings name a default the
/// model cannot take). A value the caller chose is refused with `why`.
pub fn drop_or_refuse(
    obj: &mut serde_json::Map<String, Value>,
    param: &str,
    inert: impl Fn(&Value) -> bool,
    model: &LlmModel,
    why: &str,
) -> Result<(), UnsupportedParameter> {
    let Some(value) = obj.get(param) else {
        return Ok(());
    };
    if value.is_null() || inert(value) || NO_EFFECT_PARAMS.contains(&param) {
        obj.remove(param);
        return Ok(());
    }
    if injected(obj, param) {
        // Deterministic for every request to this model, so `debug!`.
        tracing::debug!(
            model = %model.model_name,
            provider = %model.provider,
            param,
            "the model's default for this parameter is not sent: {why}"
        );
        obj.remove(param);
        return Ok(());
    }
    Err(UnsupportedParameter::new(param, model, why))
}

/// A text-completion parameter on a provider served through chat: removed
/// where its value has no effect, refused where the caller chose one.
pub(crate) fn unsupported_on_chat(
    obj: &mut serde_json::Map<String, Value>,
    param: &str,
    inert: impl Fn(&Value) -> bool,
    model: &LlmModel,
) -> Result<(), UnsupportedParameter> {
    drop_or_refuse(
        obj,
        param,
        inert,
        model,
        "this provider serves text completions through chat, which has no such field",
    )
}

/// The parameter a provider's `400` refuses, when its error says so.
///
/// The shapes recognised: OpenAI and the OpenAI-compatible APIs
/// (`error.code` `unsupported_parameter` / `unknown_parameter` /
/// `unsupported_value` with `error.param`, or "Unrecognized request argument
/// supplied: x" / "Unsupported parameter: 'x'"), Anthropic and other
/// Pydantic-validated APIs ("x: Extra inputs are not permitted", "`x` is
/// deprecated for this model"), and Google ("Unknown name \"x\""). Returns
/// `(parameter, the provider's message)`.
pub fn rejected_parameter(status: u16, body: &Value) -> Option<(String, String)> {
    if status != 400 && status != 422 {
        return None;
    }
    let error = body.get("error").unwrap_or(body);
    let message = error
        .get("message")
        .and_then(Value::as_str)
        .or_else(|| body.get("message").and_then(Value::as_str))
        .unwrap_or("")
        .to_string();
    let code = error.get("code").and_then(Value::as_str).unwrap_or("");
    if matches!(
        code,
        "unsupported_parameter" | "unknown_parameter" | "unsupported_value"
    ) && let Some(param) = error
        .get("param")
        .and_then(Value::as_str)
        .filter(|p| !p.is_empty())
    {
        return Some((param.to_string(), message));
    }
    let quoted_after = |marker: &str| -> Option<String> {
        let rest = &message[message.find(marker)? + marker.len()..];
        let rest = rest.trim_start();
        let (open, close) = match rest.chars().next()? {
            '\'' => ('\'', '\''),
            '"' => ('"', '"'),
            '`' => ('`', '`'),
            _ => {
                let name: String = rest
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '[' | ']'))
                    .collect();
                return (!name.is_empty()).then_some(name);
            }
        };
        let inner = rest.strip_prefix(open)?;
        Some(inner[..inner.find(close)?].to_string())
    };
    let param = quoted_after("Unrecognized request argument supplied:")
        .or_else(|| quoted_after("Unsupported parameter:"))
        .or_else(|| quoted_after("Unknown name"))
        .or_else(|| {
            // "x: Extra inputs are not permitted" / "x.y: Extra inputs …"
            let at = message.find(": Extra inputs are not permitted")?;
            let name = message[..at].rsplit([' ', '\n']).next()?;
            (!name.is_empty()).then(|| name.to_string())
        })
        .or_else(|| {
            // "`temperature` is deprecated for this model."
            let at = message.find("` is deprecated for this model")?;
            let name = &message[..at];
            Some(name[name.rfind('`')? + 1..].to_string())
        })?;
    // The top-level field is the parameter the caller sent.
    let param = param
        .split(['.', '['])
        .next()
        .unwrap_or(&param)
        .trim_matches(|c| c == '"' || c == '\'' || c == '`')
        .to_string();
    (!param.is_empty()).then_some((param, message))
}

/// `inert` predicates for [`drop_or_refuse`].
pub mod inert {
    use serde_json::Value;

    /// Any value: the parameter is only ever left out where it has no effect.
    pub fn never(_: &Value) -> bool {
        false
    }
    /// `false`.
    pub fn is_false(v: &Value) -> bool {
        v.as_bool() == Some(false)
    }
    /// `true`.
    pub fn is_true(v: &Value) -> bool {
        v.as_bool() == Some(true)
    }
    /// The number zero.
    pub fn is_zero(v: &Value) -> bool {
        v.as_f64() == Some(0.0)
    }
    /// The number one.
    pub fn is_one(v: &Value) -> bool {
        v.as_f64() == Some(1.0)
    }
    /// An empty object, array or string.
    pub fn is_empty(v: &Value) -> bool {
        match v {
            Value::Object(o) => o.is_empty(),
            Value::Array(a) => a.is_empty(),
            Value::String(s) => s.is_empty(),
            _ => false,
        }
    }
}

/// Stateful converter for streaming SSE events.
pub trait StreamNormalizer: Send {
    /// Convert a single provider SSE data payload to zero or more
    /// OpenAI-format SSE data strings. Return `["[DONE]"]` for end-of-stream.
    fn convert(&mut self, data: &str) -> Vec<String>;
}

/// No-op stream normalizer — passes data through unchanged.
struct NoopStreamNormalizer;

impl StreamNormalizer for NoopStreamNormalizer {
    fn convert(&mut self, data: &str) -> Vec<String> {
        vec![data.to_string()]
    }
}

// ---------------------------------------------------------------------------
// Adapter lookup
// ---------------------------------------------------------------------------

use ai21::Ai21Adapter;
// AnthropicAdapter is `pub use`-d above; no need to re-import here.
use azure::AzureAdapter;
use bedrock::BedrockAdapter;
use cloudflare::CloudflareAdapter;
use cohere::CohereAdapter;
use databricks::DatabricksAdapter;
use deepseek::DeepseekAdapter;
use gemini::GeminiAdapter;
use groq::GroqAdapter;
use minimax::MinimaxAdapter;
use mistral::MistralAdapter;
use moonshot::MoonshotAdapter;
use ollama::OllamaAdapter;
use openai::OpenAiAdapter;
use openrouter::OpenRouterAdapter;
use perplexity::PerplexityAdapter;
use replicate::ReplicateAdapter;
use together::TogetherFireworksAdapter;
use xai::XaiAdapter;

/// Look up the adapter for a provider name.
/// Returns the OpenAI adapter as the default for unknown providers.
pub fn get_adapter(provider: &str) -> &'static dyn LlmAdapter {
    match provider {
        "anthropic" => &AnthropicAdapter,
        "gemini" | "google_ai_studio" | "vertex_ai" | "vertex" => &GeminiAdapter,
        "cohere" => &CohereAdapter,
        "perplexity" => &PerplexityAdapter,
        "deepseek" => &DeepseekAdapter,
        "groq" => &GroqAdapter,
        "together_ai" | "fireworks_ai" | "deepinfra" => &TogetherFireworksAdapter,
        "ollama" | "lm_studio" => &OllamaAdapter,
        "bedrock" | "bedrock_converse" => &BedrockAdapter,
        "azure" | "azure_ai" => &AzureAdapter,
        "mistral" | "codestral" => &MistralAdapter,
        "xai" => &XaiAdapter,
        "moonshot" => &MoonshotAdapter,
        "minimax" => &MinimaxAdapter,
        "ai21" => &Ai21Adapter,
        "openrouter" => &OpenRouterAdapter,
        "cloudflare" => &CloudflareAdapter,
        "replicate" => &ReplicateAdapter,
        "databricks" => &DatabricksAdapter,
        _ => &OpenAiAdapter,
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Recursively strip JSON schema constraints unsupported by Anthropic.
/// Moves stripped constraints into the field's "description" for context.
pub(crate) fn filter_schema_constraints(schema: &mut Value) {
    const UNSUPPORTED: &[&str] = &[
        "minLength",
        "maxLength",
        "minItems",
        "maxItems",
        "minimum",
        "maximum",
        "exclusiveMinimum",
        "exclusiveMaximum",
    ];

    if let Some(obj) = schema.as_object_mut() {
        // Collect constraint descriptions
        let mut extras = Vec::new();
        for &key in UNSUPPORTED {
            if let Some(val) = obj.remove(key) {
                extras.push(format!("{key}={val}"));
            }
        }
        // Append to description
        if !extras.is_empty() {
            let desc = obj
                .get("description")
                .and_then(|d| d.as_str())
                .unwrap_or("")
                .to_string();
            let suffix = extras.join(", ");
            let new_desc = if desc.is_empty() {
                format!("Constraints: {suffix}")
            } else {
                format!("{desc} (Constraints: {suffix})")
            };
            obj.insert("description".into(), Value::String(new_desc));
        }

        // Recurse into properties
        if let Some(props) = obj.get_mut("properties")
            && let Some(props_obj) = props.as_object_mut()
        {
            for (_, v) in props_obj.iter_mut() {
                filter_schema_constraints(v);
            }
        }
        // Recurse into items
        if let Some(items) = obj.get_mut("items") {
            filter_schema_constraints(items);
        }
        // Recurse into $defs
        if let Some(defs) = obj.get_mut("$defs")
            && let Some(defs_obj) = defs.as_object_mut()
        {
            for (_, v) in defs_obj.iter_mut() {
                filter_schema_constraints(v);
            }
        }
        // Recurse into anyOf/allOf/oneOf
        for combo_key in ["anyOf", "allOf", "oneOf"] {
            if let Some(arr) = obj.get_mut(combo_key).and_then(|v| v.as_array_mut()) {
                for item in arr.iter_mut() {
                    filter_schema_constraints(item);
                }
            }
        }
    }
}

/// Strip `name` field from all messages (for providers that don't support it).
pub(crate) fn strip_name_from_messages(obj: &mut serde_json::Map<String, Value>) {
    if let Some(messages) = obj.get_mut("messages").and_then(|m| m.as_array_mut()) {
        for msg in messages.iter_mut() {
            if let Some(msg_obj) = msg.as_object_mut() {
                msg_obj.remove("name");
            }
        }
    }
}

/// Remove `strict` field from tool definitions.
pub(crate) fn strip_strict_from_tools(obj: &mut serde_json::Map<String, Value>) {
    if let Some(tools) = obj.get_mut("tools").and_then(|t| t.as_array_mut()) {
        for tool in tools.iter_mut() {
            if let Some(tool_obj) = tool.as_object_mut() {
                tool_obj.remove("strict");
                if let Some(func) = tool_obj.get_mut("function")
                    && let Some(func_obj) = func.as_object_mut()
                {
                    func_obj.remove("strict");
                }
            }
        }
    }
}

/// Normalize message content to an array of content blocks for merging.
pub(crate) fn content_to_blocks(content: Value) -> Vec<Value> {
    match content {
        Value::Array(arr) => arr,
        Value::String(s) => vec![json!({"type": "text", "text": s})],
        Value::Null => vec![],
        other => vec![json!({"type": "text", "text": other.to_string()})],
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// Note `names` as filled in by the gateway from the model's defaults, as
/// `providers::prepare_request` does.
#[cfg(test)]
pub(crate) fn mark_injected(obj: &mut serde_json::Map<String, Value>, names: &[&str]) {
    obj.insert(
        INJECTED_PARAMS_MARKER.into(),
        Value::Array(names.iter().map(|n| Value::String(n.to_string())).collect()),
    );
}

#[cfg(test)]
pub(crate) fn make_test_model(provider: &str, model_name: &str) -> LlmModel {
    LlmModel {
        id: "test-model-1".to_string(),
        tenant_id: "tenant-1".to_string(),
        name: "Test Model".to_string(),
        description: None,
        usage: None,
        provider_id: format!("prov-{provider}"),
        provider: provider.to_string(),
        provider_additional_drop_params: None,
        model_name: model_name.to_string(),
        mode: None,
        parameters: None,
        tags: None,
        api_url_auto_discovered: None,
        api_url: None,
        auth_type: None,
        api_key: Some("sk-test-key".to_string()),
        default_temperature: None,
        default_max_tokens: None,
        system_prompt: None,
        top_p: None,
        n: None,
        stop_sequences: None,
        seed: None,
        presence_penalty: None,
        frequency_penalty: None,
        logit_bias: None,
        response_format: None,
        logprobs: None,
        top_logprobs: None,
        stream_options: None,
        supports_streaming: None,
        supports_function_calling: None,
        supports_vision: None,
        tools: None,
        tool_choice: None,
        parallel_tool_calls: None,
        user_identifier: None,
        api_version: None,
        extra_headers: None,
        model_metadata: None,
        drop_params: None,
        additional_drop_params: None,
        thinking_enabled: None,
        routing_group_id: None,
        routed_via_group_id: None,
        routed_stream_timeout: None,
        routed_via_tier: None,
        routed_tier_signals: None,
        routing_weight: None,
        fallback_models: None,
        rate_limit_rpm: None,
        rate_limit_tpm: None,
        cost_per_input_token: None,
        cost_per_output_token: None,
        cost_per_image: None,
        supported_image_sizes: None,
        supported_image_qualities: None,
        max_images_per_request: None,
        cost_per_audio_char: None,
        supported_voices: None,
        supported_audio_formats: None,
        cost_per_audio_minute: None,
        max_audio_duration_seconds: None,
        supported_input_formats: None,
        supported_response_formats: None,
        cost_per_video_second: None,
        supported_video_resolutions: None,
        supported_video_durations: None,
        max_video_duration_seconds: None,
        timeout: None,
        max_concurrent_requests: None,
        allowed_fails: None,
        cooldown_time: None,
        enabled: true,
        capabilities: None,
        health_status: None,
        last_health_check: None,
        last_health_success: None,
        consecutive_health_failures: None,
        health_check_error: None,
        total_requests: None,
        failed_requests: None,
        total_tokens_consumed: None,
        avg_latency_ms: None,
        supports_batch: None,
        provider_config: None,
        credential_unreadable: false,
        credentials_opened: false,
        created_at: None,
        updated_at: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    // -----------------------------------------------------------------------
    // get_adapter tests
    // -----------------------------------------------------------------------

    #[test]
    fn get_adapter_anthropic() {
        assert_eq!(get_adapter("anthropic").provider_name(), "anthropic");
    }

    #[test]
    fn get_adapter_gemini_variants() {
        assert_eq!(get_adapter("gemini").provider_name(), "gemini");
        assert_eq!(get_adapter("google_ai_studio").provider_name(), "gemini");
        assert_eq!(get_adapter("vertex_ai").provider_name(), "gemini");
        assert_eq!(get_adapter("vertex").provider_name(), "gemini");
    }

    #[test]
    fn get_adapter_cohere() {
        assert_eq!(get_adapter("cohere").provider_name(), "cohere");
    }

    #[test]
    fn get_adapter_perplexity() {
        assert_eq!(get_adapter("perplexity").provider_name(), "perplexity");
    }

    #[test]
    fn get_adapter_deepseek() {
        assert_eq!(get_adapter("deepseek").provider_name(), "deepseek");
    }

    #[test]
    fn get_adapter_groq() {
        assert_eq!(get_adapter("groq").provider_name(), "groq");
    }

    #[test]
    fn get_adapter_together_fireworks_deepinfra() {
        assert_eq!(get_adapter("together_ai").provider_name(), "together_ai");
        assert_eq!(get_adapter("fireworks_ai").provider_name(), "together_ai");
        assert_eq!(get_adapter("deepinfra").provider_name(), "together_ai");
    }

    #[test]
    fn get_adapter_ollama_lm_studio() {
        assert_eq!(get_adapter("ollama").provider_name(), "ollama");
        assert_eq!(get_adapter("lm_studio").provider_name(), "ollama");
    }

    #[test]
    fn get_adapter_bedrock() {
        assert_eq!(get_adapter("bedrock").provider_name(), "bedrock");
    }

    #[test]
    fn get_adapter_unknown_falls_back_to_openai() {
        assert_eq!(get_adapter("unknown_provider").provider_name(), "openai");
        assert_eq!(get_adapter("openai").provider_name(), "openai");
        assert_eq!(get_adapter("azure").provider_name(), "azure");
    }

    #[test]
    fn get_adapter_azure() {
        assert_eq!(get_adapter("azure").provider_name(), "azure");
        assert_eq!(get_adapter("azure_ai").provider_name(), "azure");
    }

    #[test]
    fn get_adapter_mistral() {
        assert_eq!(get_adapter("mistral").provider_name(), "mistral");
        assert_eq!(get_adapter("codestral").provider_name(), "mistral");
    }

    #[test]
    fn get_adapter_xai() {
        assert_eq!(get_adapter("xai").provider_name(), "xai");
    }

    #[test]
    fn get_adapter_ai21() {
        assert_eq!(get_adapter("ai21").provider_name(), "ai21");
    }

    #[test]
    fn get_adapter_openrouter() {
        assert_eq!(get_adapter("openrouter").provider_name(), "openrouter");
    }

    #[test]
    fn get_adapter_cloudflare() {
        assert_eq!(get_adapter("cloudflare").provider_name(), "cloudflare");
    }

    #[test]
    fn get_adapter_replicate_databricks() {
        assert_eq!(get_adapter("replicate").provider_name(), "replicate");
        assert_eq!(get_adapter("databricks").provider_name(), "databricks");
    }

    // -----------------------------------------------------------------------
    // rejected_parameter: a provider's 400 that names a parameter
    // -----------------------------------------------------------------------

    #[test]
    fn a_providers_refusal_of_a_parameter_is_recognised_in_every_shape() {
        let cases = [
            // OpenAI: code + param.
            (
                json!({"error": {"message": "Unsupported parameter: 'temperature' is not supported with this model.", "type": "invalid_request_error", "param": "temperature", "code": "unsupported_parameter"}}),
                "temperature",
            ),
            (
                json!({"error": {"message": "Unsupported value: 'reasoning_effort' does not support 'xhigh'.", "param": "reasoning_effort", "code": "unsupported_value"}}),
                "reasoning_effort",
            ),
            // OpenAI-compatible without a code.
            (
                json!({"error": {"message": "Unrecognized request argument supplied: verbosity", "type": "invalid_request_error", "param": null, "code": null}}),
                "verbosity",
            ),
            // Anthropic (Pydantic).
            (
                json!({"type": "error", "error": {"type": "invalid_request_error", "message": "store: Extra inputs are not permitted"}}),
                "store",
            ),
            (
                json!({"type": "error", "error": {"type": "invalid_request_error", "message": "`temperature` is deprecated for this model."}}),
                "temperature",
            ),
            // Google.
            (
                json!({"error": {"code": 400, "message": "Invalid JSON payload received. Unknown name \"metadata\": Cannot find field.", "status": "INVALID_ARGUMENT"}}),
                "metadata",
            ),
            // A nested field names the top-level parameter.
            (
                json!({"error": {"message": "tools.0.custom.strict: Extra inputs are not permitted"}}),
                "tools",
            ),
        ];
        for (body, param) in cases {
            let (found, message) =
                rejected_parameter(400, &body).unwrap_or_else(|| panic!("{body}"));
            assert_eq!(found, param, "{body}");
            assert!(!message.is_empty());
        }
    }

    #[test]
    fn other_errors_are_not_taken_for_a_refused_parameter() {
        for (status, body) in [
            (
                400,
                json!({"error": {"message": "This model's maximum context length is 8192 tokens."}}),
            ),
            (
                400,
                json!({"error": {"message": "Your request was rejected by the safety system."}}),
            ),
            (
                429,
                json!({"error": {"message": "Rate limit", "param": "x", "code": "unsupported_parameter"}}),
            ),
            (
                500,
                json!({"error": {"message": "store: Extra inputs are not permitted"}}),
            ),
        ] {
            assert_eq!(rejected_parameter(status, &body), None, "{status} {body}");
        }
    }

    // -----------------------------------------------------------------------
    // content_to_blocks helper
    // -----------------------------------------------------------------------

    #[test]
    fn content_to_blocks_array_passthrough() {
        let input = json!([{"type": "text", "text": "hello"}, {"type": "image_url", "url": "x"}]);
        let blocks = content_to_blocks(input.clone());
        assert_eq!(blocks, input.as_array().unwrap().clone());
    }

    #[test]
    fn content_to_blocks_string_to_text_block() {
        let blocks = content_to_blocks(json!("hello world"));
        assert_eq!(blocks, vec![json!({"type": "text", "text": "hello world"})]);
    }

    #[test]
    fn content_to_blocks_null_to_empty_vec() {
        let blocks = content_to_blocks(Value::Null);
        assert!(blocks.is_empty());
    }

    #[test]
    fn content_to_blocks_number_to_text_block() {
        let blocks = content_to_blocks(json!(42));
        assert_eq!(blocks, vec![json!({"type": "text", "text": "42"})]);
    }

    // -----------------------------------------------------------------------
    // filter_schema_constraints helper
    // -----------------------------------------------------------------------

    #[test]
    fn filter_schema_constraints_removes_and_appends_to_description() {
        let mut schema = json!({
            "type": "string",
            "description": "A name",
            "minLength": 1,
            "maxLength": 100
        });

        filter_schema_constraints(&mut schema);

        assert!(!schema.as_object().unwrap().contains_key("minLength"));
        assert!(!schema.as_object().unwrap().contains_key("maxLength"));
        let desc = schema.get("description").unwrap().as_str().unwrap();
        assert!(desc.contains("minLength=1"));
        assert!(desc.contains("maxLength=100"));
        assert!(desc.starts_with("A name"));
    }

    #[test]
    fn filter_schema_constraints_recursively_filters_nested() {
        let mut schema = json!({
            "type": "object",
            "properties": {
                "age": {
                    "type": "integer",
                    "minimum": 0,
                    "maximum": 150
                },
                "name": {
                    "type": "string",
                    "minLength": 1
                }
            }
        });

        filter_schema_constraints(&mut schema);

        let age = schema.get("properties").unwrap().get("age").unwrap();
        assert!(!age.as_object().unwrap().contains_key("minimum"));
        assert!(!age.as_object().unwrap().contains_key("maximum"));
        let age_desc = age.get("description").unwrap().as_str().unwrap();
        assert!(age_desc.contains("minimum=0"));
        assert!(age_desc.contains("maximum=150"));

        let name = schema.get("properties").unwrap().get("name").unwrap();
        assert!(!name.as_object().unwrap().contains_key("minLength"));
        let name_desc = name.get("description").unwrap().as_str().unwrap();
        assert!(name_desc.contains("minLength=1"));
    }

    // -----------------------------------------------------------------------
    // strip_name_from_messages helper
    // -----------------------------------------------------------------------

    #[test]
    fn strip_name_from_messages_removes_name() {
        let mut obj = serde_json::Map::new();
        obj.insert(
            "messages".into(),
            json!([
                {"role": "user", "content": "hi", "name": "alice"},
                {"role": "assistant", "content": "hello", "name": "bot"}
            ]),
        );

        strip_name_from_messages(&mut obj);

        let msgs = obj.get("messages").unwrap().as_array().unwrap();
        for msg in msgs {
            assert!(!msg.as_object().unwrap().contains_key("name"));
        }
    }

    // -----------------------------------------------------------------------
    // strip_strict_from_tools helper
    // -----------------------------------------------------------------------

    #[test]
    fn strip_strict_from_tools_removes_strict() {
        let mut obj = serde_json::Map::new();
        obj.insert(
            "tools".into(),
            json!([{
                "type": "function",
                "strict": true,
                "function": {
                    "name": "test",
                    "strict": true,
                    "parameters": {"type": "object"}
                }
            }]),
        );

        strip_strict_from_tools(&mut obj);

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
}
