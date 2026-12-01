// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

use serde_json::{Value, json};

use super::{LlmAdapter, StreamNormalizer, content_to_blocks};
use crate::models::db::LlmModel;

// ---------------------------------------------------------------------------
// Anthropic adapter
// ---------------------------------------------------------------------------

pub struct AnthropicAdapter;

/// The tool a JSON-mode request is answered through, on a Claude model that
/// can be made to call one. Its input is the answer; the response side turns
/// the call back into `content`. The name is reserved: a caller tool may not
/// use it.
pub(crate) const JSON_OUTPUT_TOOL: &str = "brutor_json_output";

/// A content block the provider produced by running a tool itself (web
/// search, web fetch, code execution, an MCP server it called, a file it
/// put in the container): the call (`server_tool_use`, `mcp_tool_use`) and
/// its result (`*_tool_result`, `mcp_tool_result`, `container_upload`). The
/// OpenAI shape has no place for them: they travel, unchanged and in order,
/// in `server_tool_blocks` beside the answer, and come back from the client
/// the same way. They are not tool calls of the client's.
pub(crate) fn is_server_tool_block(block_type: &str) -> bool {
    matches!(
        block_type,
        "server_tool_use" | "mcp_tool_use" | "mcp_tool_result" | "container_upload"
    ) || (block_type.ends_with("_tool_result") && block_type != "tool_result")
}

/// The OpenAI annotation of one Anthropic citation over the answer text
/// `start..end` (characters): a web result is a `url_citation`; a citation of
/// another kind (a document, a search result the caller supplied) keeps its
/// own fields under `anthropic_citation`.
fn citation_annotation(citation: &Value, start: usize, end: usize) -> Value {
    let kind = citation.get("type").and_then(Value::as_str).unwrap_or("");
    match citation.get("url").and_then(Value::as_str) {
        Some(url)
            if kind == "web_search_result_location" || kind == "web_fetch_result_location" =>
        {
            json!({
                "type": "url_citation",
                "url_citation": {
                    "url": url,
                    "title": citation.get("title").cloned().unwrap_or(Value::Null),
                    "start_index": start,
                    "end_index": end,
                }
            })
        }
        _ => json!({
            "type": "anthropic_citation",
            "start_index": start,
            "end_index": end,
            "anthropic_citation": citation,
        }),
    }
}

/// Whether this Claude model accepts a forced `tool_choice` (`any` / `tool`).
/// Claude Fable and Mythos 5.1 and later, Opus 5.5 and later, Sonnet 5.5 and
/// later answer one with a 400; so does any model of a later major version
/// (the gateway does not assume what it cannot know).
fn accepts_forced_tool_choice(model_name: &str) -> bool {
    let Some(base) = crate::services::providers::claude_base_name(model_name) else {
        return false;
    };
    let mut segments = base.split('-').skip(1);
    let family = segments.next().unwrap_or("");
    let version: Vec<u32> = segments
        .filter_map(|s| s.parse::<u32>().ok())
        .take_while(|n| *n < 1000)
        .take(2)
        .collect();
    // Old-style ids (`claude-3-5-sonnet-…`) put the version first.
    if family.parse::<u32>().is_ok() {
        return true;
    }
    let (major, minor) = match version.as_slice() {
        [major, minor, ..] => (*major, *minor),
        [major] => (*major, 0),
        [] => return false,
    };
    if major >= 6 {
        return false;
    }
    if major < 5 {
        return true;
    }
    match family {
        "fable" | "mythos" => minor < 1,
        "opus" | "sonnet" => minor < 5,
        "haiku" => true,
        _ => false,
    }
}

/// Whether thinking is off in this (translated) request on this model: the
/// condition for a forced tool. Claude 5 runs adaptive thinking when the
/// request says nothing; earlier models think only when asked.
fn thinking_off(obj: &serde_json::Map<String, Value>, model_name: &str) -> bool {
    match obj
        .get("thinking")
        .and_then(|t| t.get("type"))
        .and_then(Value::as_str)
    {
        Some("disabled") => true,
        Some(_) => false,
        None => !crate::services::providers::claude_base_name(model_name).is_some_and(|base| {
            base.split('-')
                .filter_map(|s| s.parse::<u32>().ok())
                .find(|n| *n < 1000)
                .is_some_and(|major| major >= 5)
        }),
    }
}

impl LlmAdapter for AnthropicAdapter {
    fn provider_name(&self) -> &str {
        "anthropic"
    }

    fn chat_endpoint(&self, _model: &LlmModel, _default: &str, _stream: bool) -> String {
        "/messages".to_string()
    }

    fn auth_headers(&self, model: &LlmModel) -> Vec<(String, String)> {
        let mut headers = Vec::new();
        if let Some(ref key) = model.api_key {
            headers.push(("x-api-key".into(), key.clone()));
        }
        headers.push(("anthropic-version".into(), "2023-06-01".into()));
        headers
    }

    fn translated_params(&self) -> &'static [(&'static str, &'static [&'static str])] {
        &[
            ("max_completion_tokens", &["/max_tokens"]),
            ("stop", &["/stop_sequences"]),
            ("user", &["/metadata/user_id"]),
            (
                "response_format",
                &["/output_config/format", "/tool_choice"],
            ),
            ("tool_choice", &["/tool_choice"]),
            (
                "parallel_tool_calls",
                &["/tool_choice/disable_parallel_tool_use"],
            ),
        ]
    }

    fn transform_request(
        &self,
        obj: &mut serde_json::Map<String, Value>,
        model: &LlmModel,
    ) -> Result<(), super::UnsupportedParameter> {
        use super::{drop_or_refuse, inert};
        // Remove null values — Anthropic rejects null for most fields
        let null_keys: Vec<String> = obj
            .iter()
            .filter(|(_, v)| v.is_null())
            .map(|(k, _)| k.clone())
            .collect();
        for k in null_keys {
            obj.remove(&k);
        }

        // max_completion_tokens → max_tokens
        if let Some(mct) = obj.remove("max_completion_tokens") {
            obj.insert("max_tokens".into(), mct);
        }

        // Ensure max_tokens is set (Anthropic requires it). Prefer the
        // model's configured `default_max_tokens` over a blanket 4096 so
        // operators who set e.g. 512 on the model actually see it on the
        // wire — matches the batch path (batch/providers/anthropic.rs).
        match obj.get("max_tokens") {
            Some(v) if !v.is_null() && v.as_i64().unwrap_or(0) > 0 => {}
            _ => {
                let fallback = model.default_max_tokens.unwrap_or(4096);
                obj.insert("max_tokens".into(), Value::from(fallback));
            }
        }

        // stop → stop_sequences
        if let Some(stop) = obj.remove("stop")
            && !obj.contains_key("stop_sequences")
        {
            let sequences = match stop {
                Value::Array(_) => stop,
                Value::String(s) => Value::Array(vec![Value::String(s)]),
                _ => Value::Array(vec![]),
            };
            if let Some(arr) = sequences.as_array()
                && !arr.is_empty()
            {
                obj.insert("stop_sequences".into(), sequences);
            }
        }

        // user → metadata.user_id
        if let Some(user) = obj.remove("user")
            && !obj.contains_key("metadata")
            && let Some(user_str) = user.as_str()
            && !user_str.is_empty()
        {
            obj.insert("metadata".into(), json!({"user_id": user_str}));
        }

        // Extract system messages into the top-level `system` field as
        // an ARRAY of content blocks (one block per source message),
        // rather than concatenating them into a single string.
        //
        // ## Why array-of-blocks
        //
        // Anthropic accepts `system` as either a string OR an array of
        // content blocks. The array form lets the prompt-cache layer
        // attach a per-block `cache_control` marker — useful for fine-
        // grained caching when the operator's system prompt and the
        // caller's runtime instructions vary independently. The
        // single-string form collapses all sources into one cache
        // boundary; the array form preserves source granularity.
        //
        // ## Caller-supplied `cache_control` is stripped
        //
        // The Anthropic adapter is the authoritative emitter of cache
        // markers for its provider.
        // Any `cache_control` field a caller adds to a system message
        // gets dropped here so only the planner-driven markers survive.
        if let Some(messages) = obj.get_mut("messages")
            && let Some(msgs) = messages.as_array_mut()
        {
            let mut system_blocks: Vec<Value> = Vec::new();
            msgs.retain(|m| {
                if m.get("role").and_then(|r| r.as_str()) == Some("system") {
                    if let Some(content) = m.get("content").and_then(|c| c.as_str()) {
                        system_blocks.push(json!({
                            "type": "text",
                            "text": content,
                        }));
                    }
                    false
                } else {
                    true
                }
            });
            if !system_blocks.is_empty() && !obj.contains_key("system") {
                obj.insert("system".into(), Value::Array(system_blocks));
            }
        }

        // Strip caller-supplied `cache_control` keys from messages and
        // tools. The Anthropic-family cache adapter
        // (`llm_adapter::anthropic_cache`) is the authoritative emitter
        // of cache markers for this provider; allowing caller input to
        // persist would let an untrusted client either burn the
        // operator's cache budget or trigger 400s by placing markers
        // on positions Anthropic rejects.
        //
        // System-block stripping is handled implicitly above — we
        // rebuilt the `system` field from scratch with `{type, text}`
        // blocks only, so any caller cache_control on a system message
        // never makes it across.
        if let Some(msgs) = obj.get_mut("messages").and_then(|m| m.as_array_mut()) {
            for msg in msgs.iter_mut() {
                if let Some(mo) = msg.as_object_mut() {
                    mo.remove("cache_control");
                }
            }
        }
        if let Some(tools) = obj.get_mut("tools").and_then(|t| t.as_array_mut()) {
            for tool in tools.iter_mut() {
                if let Some(to) = tool.as_object_mut() {
                    to.remove("cache_control");
                }
            }
        }

        // The JSON-mode tool's name is the gateway's.
        if obj
            .get("tools")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .any(|t| {
                t.pointer("/function/name")
                    .or_else(|| t.get("name"))
                    .and_then(Value::as_str)
                    == Some(JSON_OUTPUT_TOOL)
            })
        {
            return Err(super::UnsupportedParameter::new(
                "tools",
                model,
                &format!("the tool name `{JSON_OUTPUT_TOOL}` is reserved by the gateway"),
            ));
        }

        // Transform tool_choice
        self.transform_tool_choice(obj, model)?;

        // Transform tools from OpenAI to Anthropic format
        self.transform_tools(obj);

        // `parallel_tool_calls: false` is `tool_choice.disable_parallel_tool_use`.
        if obj.get("parallel_tool_calls").and_then(Value::as_bool) == Some(false)
            && obj.get("tools").is_some()
        {
            obj.remove("parallel_tool_calls");
            let choice = obj
                .entry("tool_choice".to_string())
                .or_insert_with(|| json!({"type": "auto"}));
            if let Some(choice) = choice.as_object_mut() {
                choice.insert("disable_parallel_tool_use".into(), Value::Bool(true));
            }
        }

        // Remove empty tools array (Anthropic rejects tools: [])
        if let Some(tools) = obj.get("tools")
            && tools.as_array().is_some_and(|a| a.is_empty())
        {
            obj.remove("tools");
            obj.remove("tool_choice");
        }

        // Convert OpenAI message roles/format to Anthropic format
        self.transform_messages(obj);

        // The caller's response format is applied last, once thinking is
        // settled (a forced tool cannot be combined with thinking).
        let response_format = obj.remove("response_format").filter(|v| !v.is_null());
        let response_format_injected = super::injected(obj, "response_format");

        // Parameters the Messages API has no field for: left out where their
        // value has no effect, refused where the caller chose one.
        for (param, is_inert) in [
            ("n", inert::is_one as fn(&Value) -> bool),
            ("logprobs", inert::is_false),
            ("top_logprobs", inert::is_zero),
            ("logit_bias", inert::is_empty),
            ("frequency_penalty", inert::is_zero),
            ("presence_penalty", inert::is_zero),
            // With no tools left to call in parallel.
            ("parallel_tool_calls", |_: &Value| true),
            ("seed", inert::never),
            ("suffix", inert::is_empty),
            ("stream_options", inert::never),
        ] {
            drop_or_refuse(
                obj,
                param,
                is_inert,
                model,
                "the Messages API has no such field",
            )?;
        }

        // ── Claude 4.x sampling-parameter rules ───────────────────
        // Three overlapping contracts the adapter has to enforce, in
        // order. Each one mirrors a real Anthropic 400 we've observed
        // on the live API.
        //
        //   (A) claude-opus-4-7 deprecates `temperature` outright.
        //       Sending it returns
        //       ``invalid_request_error: \`temperature\` is deprecated
        //       for this model.`` Strip unconditionally — even
        //       without thinking on.
        //
        //   (B) Claude 4.x family rejects `temperature` + `top_p` set
        //       *together*: ``temperature and top_p cannot both be
        //       specified for this model``. When both are present we
        //       drop `top_p` (keep temperature; it's the more
        //       commonly-set knob and the one our seed defaults).
        //
        //   (C) When thinking is on, temperature must be 1.0 (or
        //       absent) and top_p must be absent. For pre-4.x
        //       thinking-capable models this is the *only* rule that
        //       applies; for Sonnet 4.6 / Haiku 4.5 / older Opus 4.x
        //       it's also active alongside (B); for Opus 4.7
        //       temperature is already stripped via (A).
        //
        // Older Claude 3.x models hit none of these and pass through
        // untouched. The model-name gates are anchored on the
        // canonical Anthropic IDs.
        let name = &model.model_name;
        // On the first-party form of the id, so a Bedrock or Vertex id
        // (`us.anthropic.claude-opus-4-7`, `claude-opus-4-7@…`) meets the
        // same rules.
        let base = crate::services::providers::claude_base_name(name).unwrap_or_default();
        let is_opus_4_7 = base.starts_with("claude-opus-4-7");
        let is_claude_4 = base.starts_with("claude-opus-4")
            || base.starts_with("claude-sonnet-4")
            || base.starts_with("claude-haiku-4");

        // Rule (A): Opus 4.7 — temperature deprecated.
        if is_opus_4_7 {
            drop_or_refuse(
                obj,
                "temperature",
                inert::never,
                model,
                "this model takes no `temperature`",
            )?;
        }
        // Rule (A'): from Claude 4.8 on (every Claude 5) `temperature` and
        // `top_p` are retired outright. For `provider = anthropic` the
        // request pipeline drops them after this adapter
        // (`providers::drop_unsupported_params`); a Claude model on another
        // platform (Bedrock, Vertex) reaches its upstream through this
        // adapter alone, and got both.
        if crate::services::providers::anthropic_sampling_params_retired(name) {
            for key in ["temperature", "top_p"] {
                drop_or_refuse(
                    obj,
                    key,
                    inert::never,
                    model,
                    "this model takes no sampling parameters",
                )?;
            }
        }

        // Rule (B): Claude 4.x — can't ship both temperature and top_p.
        // After (A), Opus 4.7 won't have temperature, so this is a
        // no-op for it. For the other 4.x models we keep temperature
        // and drop top_p.
        // The one the gateway filled in gives way to the caller's; two the
        // caller chose cannot both be sent.
        if is_claude_4 && obj.contains_key("temperature") && obj.contains_key("top_p") {
            if super::injected(obj, "top_p") || !super::injected(obj, "temperature") {
                drop_or_refuse(
                    obj,
                    "top_p",
                    inert::never,
                    model,
                    "this model takes `temperature` or `top_p`, not both",
                )?;
            } else {
                drop_or_refuse(
                    obj,
                    "temperature",
                    inert::never,
                    model,
                    "this model takes `temperature` or `top_p`, not both",
                )?;
            }
        }

        // Rule (C) ── Thinking ──────────────────────────────────────
        // When the model row's `thinking_enabled` is true, inject the
        // thinking block the model accepts. Whoever asked for it, the API
        // requires temperature == 1.0 (or absent), and no top_p or top_k.
        //
        // The caller may have asked for thinking itself, and in that case a
        // temperature injected from the model's defaults earlier in
        // `prepare_request` is not one the caller chose: leaving it in turned
        // their request into a 400.
        if model.thinking_enabled.unwrap_or(false) && !obj.contains_key("thinking") {
            let block = if !crate::services::providers::anthropic_uses_adaptive_thinking(name) {
                // 10 000 token budget is Anthropic's documented sweet spot for
                // the models that still take a fixed budget.
                json!({ "type": "enabled", "budget_tokens": 10_000 })
            } else if crate::services::providers::anthropic_thinking_summary_is_opt_in(name) {
                // Without this the thinking text comes back empty, and there
                // is nothing to return to the caller or keep as evidence.
                json!({ "type": "adaptive", "display": "summarized" })
            } else {
                json!({ "type": "adaptive" })
            };
            obj.insert("thinking".into(), block);
        }
        // Where an output policy applies the route says so; the policy reads
        // the answer only, so the thinking must not come back readable.
        if obj
            .remove(crate::services::providers::OMIT_REASONING_MARKER)
            .is_some_and(|v| v == Value::Bool(true))
        {
            crate::services::providers::withhold_anthropic_thinking(obj, name);
        }
        let thinking_on = obj
            .get("thinking")
            .and_then(|t| t.get("type"))
            .and_then(|t| t.as_str())
            .is_some_and(|t| t != "disabled");
        if thinking_on {
            // With thinking the API takes only the default temperature (1),
            // and no top_p or top_k.
            let why = "with thinking on, this model takes only the default sampling";
            drop_or_refuse(obj, "temperature", inert::is_one, model, why)?;
            drop_or_refuse(obj, "top_p", inert::never, model, why)?;
            drop_or_refuse(obj, "top_k", inert::never, model, why)?;
        }

        if let Some(rf) = response_format {
            self.apply_response_format(obj, model, rf, response_format_injected)?;
        }
        Ok(())
    }

    fn needs_stream_normalization(&self) -> bool {
        true
    }

    fn create_stream_normalizer(&self) -> Box<dyn StreamNormalizer> {
        Box::new(AnthropicStreamNormalizer::new())
    }

    fn normalize_response(&self, body: &mut Value) -> Result<(), super::UnmappableResponse> {
        // Convert Anthropic non-streaming response to OpenAI chat completion format
        //
        // Anthropic format:
        //   { "id": "msg_...", "type": "message", "role": "assistant",
        //     "content": [{"type": "text", "text": "..."}],
        //     "model": "...", "stop_reason": "end_turn",
        //     "usage": {"input_tokens": N, "output_tokens": M} }
        //
        // OpenAI format:
        //   { "id": "chatcmpl-...", "object": "chat.completion",
        //     "choices": [{"index": 0, "message": {"role": "assistant", "content": "..."},
        //                  "finish_reason": "stop"}],
        //     "model": "...",
        //     "usage": {"prompt_tokens": N, "completion_tokens": M, "total_tokens": N+M} }

        let msg_type = body.get("type").and_then(|t| t.as_str()).unwrap_or("");
        if msg_type != "message" {
            return Ok(()); // Not an Anthropic message response
        }

        let id = body
            .get("id")
            .and_then(|v| v.as_str())
            .unwrap_or("msg_proxy")
            .to_string();
        let model = body
            .get("model")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();

        // Extract text content and tool_calls from Anthropic content blocks
        let mut text_parts = Vec::new();
        let mut tool_calls = Vec::new();
        let mut reasoning_parts = Vec::new();
        let mut thinking_blocks = Vec::new();
        let mut server_tool_blocks = Vec::new();
        let mut annotations = Vec::new();
        // Characters of answer text so far: where a citation's text starts.
        let mut text_chars = 0usize;
        let mut json_answer = false;
        if let Some(content) = body.get("content").and_then(|c| c.as_array()) {
            for (idx, block) in content.iter().enumerate() {
                let block_type = block.get("type").and_then(|t| t.as_str()).unwrap_or("");
                match block_type {
                    "text" => {
                        if let Some(text) = block.get("text").and_then(|t| t.as_str()) {
                            let start = text_chars;
                            text_chars += text.chars().count();
                            for citation in block
                                .get("citations")
                                .and_then(Value::as_array)
                                .into_iter()
                                .flatten()
                            {
                                annotations.push(citation_annotation(citation, start, text_chars));
                            }
                            text_parts.push(text.to_string());
                        }
                    }
                    // A JSON-mode answer: the forced tool's input is the
                    // answer (see `apply_response_format`).
                    "tool_use"
                        if block.get("name").and_then(|v| v.as_str()) == Some(JSON_OUTPUT_TOOL) =>
                    {
                        json_answer = true;
                        let answer = block.get("input").cloned().unwrap_or(json!({})).to_string();
                        text_chars += answer.chars().count();
                        text_parts.push(answer);
                    }
                    "tool_use" => {
                        let tool_id = block.get("id").and_then(|v| v.as_str()).unwrap_or("");
                        let name = block.get("name").and_then(|v| v.as_str()).unwrap_or("");
                        let input = block.get("input").cloned().unwrap_or(json!({}));
                        tool_calls.push(json!({
                            "index": idx,
                            "id": tool_id,
                            "type": "function",
                            "function": {
                                "name": name,
                                "arguments": input.to_string()
                            }
                        }));
                    }
                    // `reasoning_content` is the field the rest of the proxy
                    // and OpenAI-shaped clients read. `thinking_blocks` keeps
                    // the signed originals, which a client must send back
                    // unchanged on the next turn of a tool loop.
                    "thinking" => {
                        if let Some(text) = block.get("thinking").and_then(|t| t.as_str())
                            && !text.is_empty()
                        {
                            reasoning_parts.push(text.to_string());
                        }
                        thinking_blocks.push(block.clone());
                    }
                    "redacted_thinking" => thinking_blocks.push(block.clone()),
                    t if is_server_tool_block(t) => server_tool_blocks.push(block.clone()),
                    // A block the gateway does not know is refused, never
                    // left out of the answer.
                    other => {
                        return Err(super::UnmappableResponse(format!(
                            "a content block of type {other:?}"
                        )));
                    }
                }
            }
        }

        // Build OpenAI message
        let mut message = serde_json::Map::new();
        message.insert("role".into(), Value::String("assistant".into()));
        let combined_text = text_parts.join("");
        if !combined_text.is_empty() || tool_calls.is_empty() {
            message.insert("content".into(), Value::String(combined_text));
        } else {
            message.insert("content".into(), Value::Null);
        }
        if !reasoning_parts.is_empty() {
            message.insert(
                "reasoning_content".into(),
                Value::String(reasoning_parts.join("")),
            );
        }
        if !thinking_blocks.is_empty() {
            message.insert("thinking_blocks".into(), Value::Array(thinking_blocks));
        }
        if !server_tool_blocks.is_empty() {
            message.insert(
                "server_tool_blocks".into(),
                Value::Array(server_tool_blocks),
            );
        }
        if !annotations.is_empty() {
            message.insert("annotations".into(), Value::Array(annotations));
        }
        if !tool_calls.is_empty() {
            message.insert("tool_calls".into(), Value::Array(tool_calls));
        }

        // Map stop_reason
        let stop_reason = body
            .get("stop_reason")
            .and_then(|r| r.as_str())
            .unwrap_or("stop");
        let finish_reason = match stop_reason {
            "end_turn" | "stop_sequence" => "stop",
            "max_tokens" => "length",
            "tool_use" if json_answer => "stop",
            "tool_use" => "tool_calls",
            other => other,
        };

        // Map usage. Preserve Anthropic's cache counters
        // (`cache_creation_input_tokens` / `cache_read_input_tokens`)
        // verbatim — the prompt-cache layer's `extract_usage` reads
        // them later from this same response, and an earlier version
        // of this function silently dropped them when it rebuilt the
        // body via `*body = json!(...)`. Result: every Anthropic
        // request would log `prompt_cache_*_tokens = NULL` even when
        // the cache had actually engaged, hiding cache-warming
        // behaviour and making the "is caching working?" question
        // unanswerable from `proxy_logs` alone.
        let usage = body.get("usage");
        let input_tokens = usage
            .and_then(|u| u.get("input_tokens"))
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        let output_tokens = usage
            .and_then(|u| u.get("output_tokens"))
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        let cache_creation_input_tokens = usage
            .and_then(|u| u.get("cache_creation_input_tokens"))
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        let cache_read_input_tokens = usage
            .and_then(|u| u.get("cache_read_input_tokens"))
            .and_then(|v| v.as_i64())
            .unwrap_or(0);

        let mut usage_out = serde_json::Map::new();
        usage_out.insert("prompt_tokens".into(), json!(input_tokens));
        usage_out.insert("completion_tokens".into(), json!(output_tokens));
        usage_out.insert("total_tokens".into(), json!(input_tokens + output_tokens));
        // Only emit cache counters when the upstream actually
        // returned them, so logs / dashboards can still distinguish
        // "cache disabled" from "cache engaged but missed".
        if cache_creation_input_tokens > 0 {
            usage_out.insert(
                "cache_creation_input_tokens".into(),
                json!(cache_creation_input_tokens),
            );
        }
        if cache_read_input_tokens > 0 {
            usage_out.insert(
                "cache_read_input_tokens".into(),
                json!(cache_read_input_tokens),
            );
        }

        *body = json!({
            "id": format!("chatcmpl-{id}"),
            "object": "chat.completion",
            "created": brutor_time::UtcDateTime::now().unix_seconds(),
            "model": model,
            "choices": [{
                "index": 0,
                "message": Value::Object(message),
                "finish_reason": finish_reason,
            }],
            "usage": Value::Object(usage_out),
        });
        Ok(())
    }
}

impl AnthropicAdapter {
    /// Apply the caller's `response_format`.
    ///
    /// - `json_schema` is the Messages API's structured output,
    ///   `output_config.format: {type: "json_schema", schema}`, with the
    ///   constraints the API does not take moved into descriptions
    ///   (`filter_schema_constraints`). A caller's own `output_config` (an
    ///   effort) is kept beside it.
    /// - `json_object` (any JSON object, no schema) has no structured-output
    ///   form: the API requires `additionalProperties: false` on every object,
    ///   so an object with no listed keys can only be `{}`. It is answered
    ///   through a forced tool whose input schema is any object
    ///   ([`JSON_OUTPUT_TOOL`]); the response side returns the tool's input
    ///   as the answer. A `json_schema` for a model whose row says it has no
    ///   structured output takes the same route, with the schema as the
    ///   tool's input schema.
    /// - A forced tool needs a model that accepts one
    ///   ([`accepts_forced_tool_choice`]), thinking off, and no tools of the
    ///   caller's. Without them the request is refused: nothing is sent that
    ///   would come back as unconstrained text.
    fn apply_response_format(
        &self,
        obj: &mut serde_json::Map<String, Value>,
        model: &LlmModel,
        rf: Value,
        injected: bool,
    ) -> Result<(), super::UnsupportedParameter> {
        let refuse = |why: &str| -> Result<(), super::UnsupportedParameter> {
            if injected {
                tracing::warn!(
                    model = %model.model_name,
                    "the model's default response_format is not sent: {why}"
                );
                return Ok(());
            }
            Err(super::UnsupportedParameter::new(
                "response_format",
                model,
                why,
            ))
        };
        let rf_type = rf.get("type").and_then(Value::as_str).unwrap_or("");
        let row_refuses_schema = model
            .capabilities
            .as_ref()
            .and_then(|c| c.get("supports_response_schema"))
            .and_then(Value::as_bool)
            == Some(false);
        let schema = match rf_type {
            "text" => return Ok(()),
            "json_schema" => {
                let Some(schema) = rf.pointer("/json_schema/schema").cloned() else {
                    return refuse("a `json_schema` response format needs `json_schema.schema`");
                };
                if !row_refuses_schema {
                    let mut filtered = schema;
                    super::filter_schema_constraints(&mut filtered);
                    let format = json!({"type": "json_schema", "schema": filtered});
                    match obj.get_mut("output_config").and_then(Value::as_object_mut) {
                        Some(config) if config.contains_key("format") => {
                            return refuse("the request also sets `output_config.format`");
                        }
                        Some(config) => {
                            config.insert("format".into(), format);
                        }
                        None => {
                            obj.insert("output_config".into(), json!({"format": format}));
                        }
                    }
                    return Ok(());
                }
                if schema.get("type").and_then(Value::as_str) != Some("object") {
                    return refuse(
                        "the model's settings say it has no structured output, and a schema whose \
                         root is not an object cannot be answered through a tool",
                    );
                }
                let mut filtered = schema;
                super::filter_schema_constraints(&mut filtered);
                filtered
            }
            "json_object" => json!({"type": "object"}),
            other => {
                return refuse(&format!(
                    "response format `{other}` has no Messages API form"
                ));
            }
        };
        if obj.get("tools").is_some() {
            return refuse(
                "JSON output on this model is answered through a tool, and the request has tools of its own",
            );
        }
        if !accepts_forced_tool_choice(&model.model_name) {
            return refuse(
                "this model has no schema-less JSON output and does not accept a forced tool; \
                 send a `json_schema` response format instead",
            );
        }
        if !thinking_off(obj, &model.model_name) {
            return refuse(
                "JSON output on this model is answered through a forced tool, which cannot be combined with thinking",
            );
        }
        obj.insert(
            "tools".into(),
            json!([{
                "name": JSON_OUTPUT_TOOL,
                "description": "Give the complete answer as this tool's input: one JSON object.",
                "input_schema": schema,
            }]),
        );
        obj.insert(
            "tool_choice".into(),
            json!({"type": "tool", "name": JSON_OUTPUT_TOOL}),
        );
        Ok(())
    }

    /// Transform OpenAI tool_choice format to Anthropic format.
    fn transform_tool_choice(
        &self,
        obj: &mut serde_json::Map<String, Value>,
        model: &LlmModel,
    ) -> Result<(), super::UnsupportedParameter> {
        let tc = match obj.get("tool_choice").cloned() {
            Some(tc) => tc,
            None => return Ok(()),
        };

        let transformed = match tc {
            Value::String(ref s) => match s.as_str() {
                "auto" => Some(json!({"type": "auto"})),
                "none" => {
                    obj.remove("tools");
                    obj.remove("tool_choice");
                    None
                }
                "required" => Some(json!({"type": "any"})),
                other => {
                    return Err(super::UnsupportedParameter::new(
                        "tool_choice",
                        model,
                        &format!(
                            "`{other}` is not a tool choice (auto, none, required or a function)"
                        ),
                    ));
                }
            },
            Value::Object(ref map) => {
                if let Some(name) = map
                    .get("function")
                    .and_then(|f| f.get("name"))
                    .and_then(|n| n.as_str())
                {
                    Some(json!({"type": "tool", "name": name}))
                } else if map.contains_key("type") && !map.contains_key("function") {
                    None // Already Anthropic format
                } else {
                    return Err(super::UnsupportedParameter::new(
                        "tool_choice",
                        model,
                        "a function tool choice needs `function.name`",
                    ));
                }
            }
            _ => {
                return Err(super::UnsupportedParameter::new(
                    "tool_choice",
                    model,
                    "it is a string or an object",
                ));
            }
        };

        if let Some(new_tc) = transformed {
            obj.insert("tool_choice".into(), new_tc);
        }
        Ok(())
    }

    /// Transform OpenAI-format tools to Anthropic format.
    fn transform_tools(&self, obj: &mut serde_json::Map<String, Value>) {
        let tools = match obj.get_mut("tools") {
            Some(t) => t,
            None => return,
        };
        let tools_arr = match tools.as_array_mut() {
            Some(a) => a,
            None => return,
        };

        let transformed: Vec<Value> = tools_arr
            .iter()
            .map(|tool| {
                if tool.get("type").and_then(|t| t.as_str()) == Some("function")
                    && let Some(func) = tool.get("function")
                {
                    let mut at = serde_json::Map::new();
                    if let Some(name) = func.get("name") {
                        at.insert("name".into(), name.clone());
                    }
                    if let Some(desc) = func.get("description") {
                        at.insert("description".into(), desc.clone());
                    }
                    // Strict tool use is a field of the Anthropic tool too.
                    if let Some(strict) = func.get("strict").filter(|v| !v.is_null()) {
                        at.insert("strict".into(), strict.clone());
                    }
                    if let Some(params) = func.get("parameters") {
                        at.insert("input_schema".into(), params.clone());
                    } else {
                        at.insert(
                            "input_schema".into(),
                            json!({"type": "object", "properties": {}}),
                        );
                    }
                    return Value::Object(at);
                }
                tool.clone()
            })
            .collect();
        *tools = Value::Array(transformed);
    }

    /// Convert OpenAI message format to Anthropic message format:
    /// 1. Assistant "tool_calls" → "tool_use" content blocks
    /// 2. "role": "tool" → "role": "user" with "tool_result" content blocks
    /// 3. Merge consecutive same-role messages (Anthropic requires alternating)
    fn transform_messages(&self, obj: &mut serde_json::Map<String, Value>) {
        let messages = match obj.get_mut("messages") {
            Some(m) => m,
            None => return,
        };
        let msgs = match messages.as_array_mut() {
            Some(a) => a,
            None => return,
        };

        // Transform individual messages
        for msg in msgs.iter_mut() {
            let role = msg.get("role").and_then(|r| r.as_str()).unwrap_or("");

            if role == "assistant" {
                // Thinking first, then the server tools' blocks, both
                // unchanged: the API checks the one and needs the other's
                // encrypted results for the citations that point at them.
                let mut thinking_blocks = take_thinking_blocks(msg);
                thinking_blocks.extend(take_server_tool_blocks(msg));
                if let Some(tool_calls) = msg.get("tool_calls").cloned() {
                    if let Some(calls) = tool_calls.as_array() {
                        // Thinking comes first, unchanged: the API checks it.
                        let mut content_blocks: Vec<Value> = thinking_blocks;

                        // Preserve existing text content
                        if let Some(text) = msg.get("content").and_then(|c| c.as_str()) {
                            if !text.is_empty() {
                                content_blocks.push(json!({"type": "text", "text": text}));
                            }
                        } else if let Some(arr) = msg.get("content").and_then(|c| c.as_array()) {
                            content_blocks.extend(arr.iter().cloned());
                        }

                        for call in calls {
                            let id = call.get("id").and_then(|v| v.as_str()).unwrap_or("");
                            if let Some(func) = call.get("function") {
                                let name = func.get("name").and_then(|v| v.as_str()).unwrap_or("");
                                let input = func
                                    .get("arguments")
                                    .and_then(|v| v.as_str())
                                    .and_then(|s| serde_json::from_str::<Value>(s).ok())
                                    .unwrap_or(json!({}));
                                content_blocks.push(json!({
                                    "type": "tool_use",
                                    "id": id,
                                    "name": name,
                                    "input": input
                                }));
                            }
                        }

                        if let Some(obj) = msg.as_object_mut() {
                            obj.remove("tool_calls");
                            obj.insert("content".into(), Value::Array(content_blocks));
                        }
                    }
                } else if !thinking_blocks.is_empty() {
                    let mut content_blocks = thinking_blocks;
                    match msg.get("content") {
                        Some(Value::String(text)) if !text.is_empty() => {
                            content_blocks.push(json!({"type": "text", "text": text}));
                        }
                        Some(Value::Array(arr)) => content_blocks.extend(arr.iter().cloned()),
                        _ => {}
                    }
                    if let Some(obj) = msg.as_object_mut() {
                        obj.insert("content".into(), Value::Array(content_blocks));
                    }
                }
            } else if role == "tool" {
                let tool_call_id = msg
                    .get("tool_call_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let content = msg
                    .get("content")
                    .cloned()
                    .unwrap_or(Value::String(String::new()));
                let tool_result_content = if let Some(s) = content.as_str() {
                    s.to_string()
                } else {
                    content.to_string()
                };

                let tool_result = json!({
                    "type": "tool_result",
                    "tool_use_id": tool_call_id,
                    "content": tool_result_content
                });

                if let Some(obj) = msg.as_object_mut() {
                    obj.insert("role".into(), Value::String("user".into()));
                    obj.insert("content".into(), Value::Array(vec![tool_result]));
                    obj.remove("tool_call_id");
                    obj.remove("name");
                }
            }
        }

        // Merge consecutive same-role messages
        let mut merged: Vec<Value> = Vec::new();
        for msg in msgs.drain(..) {
            let role = msg
                .get("role")
                .and_then(|r| r.as_str())
                .unwrap_or("")
                .to_string();
            let prev_role = merged
                .last()
                .and_then(|m: &Value| m.get("role"))
                .and_then(|r| r.as_str())
                .map(String::from);

            if Some(&role) == prev_role.as_ref() {
                if let Some(prev) = merged.last_mut() {
                    let prev_content = prev.get("content").cloned().unwrap_or(Value::Null);
                    let cur_content = msg.get("content").cloned().unwrap_or(Value::Null);
                    let mut blocks = content_to_blocks(prev_content);
                    blocks.extend(content_to_blocks(cur_content));
                    if let Some(obj) = prev.as_object_mut() {
                        obj.insert("content".into(), Value::Array(blocks));
                    }
                }
            } else {
                merged.push(msg);
            }
        }
        *msgs = merged;
    }
}

// ---------------------------------------------------------------------------
// Anthropic stream normalizer
// ---------------------------------------------------------------------------

/// Converts Anthropic streaming events to OpenAI-compatible SSE format.
/// Take the proxy's two reasoning fields off an assistant message and return
/// the thinking blocks to replay. Anthropic rejects both fields as unknown, and
/// only its own block types may be replayed as thinking.
fn take_thinking_blocks(msg: &mut Value) -> Vec<Value> {
    let Some(obj) = msg.as_object_mut() else {
        return Vec::new();
    };
    obj.remove("reasoning_content");
    match obj.remove("thinking_blocks") {
        Some(Value::Array(blocks)) => blocks
            .into_iter()
            .filter(|b| {
                matches!(
                    b.get("type").and_then(|t| t.as_str()),
                    Some("thinking" | "redacted_thinking")
                )
            })
            .collect(),
        _ => Vec::new(),
    }
}

/// Take `server_tool_blocks` off an assistant message and return the blocks
/// to replay: only blocks of the server tools' own types, so nothing else (a
/// client `tool_use`) is smuggled into the turn through the field.
fn take_server_tool_blocks(msg: &mut Value) -> Vec<Value> {
    let Some(obj) = msg.as_object_mut() else {
        return Vec::new();
    };
    match obj.remove("server_tool_blocks") {
        Some(Value::Array(blocks)) => blocks
            .into_iter()
            .filter(|b| {
                b.get("type")
                    .and_then(Value::as_str)
                    .is_some_and(is_server_tool_block)
            })
            .collect(),
        _ => Vec::new(),
    }
}

pub struct AnthropicStreamNormalizer {
    message_id: String,
    model: String,
    tool_index: i32,
    current_block_type: String,
    /// The thinking block being streamed, rebuilt so it can be returned whole
    /// when the block closes: the client has to replay it unchanged.
    thinking_block: Option<Value>,
    /// This turn is a JSON-mode answer: the forced tool's input streams as
    /// the answer's content and the turn ends with `stop`.
    json_answer: bool,
    /// The server tool block being streamed, its input assembled from the
    /// `input_json_delta`s; sent whole when the block closes.
    server_block: Option<(Value, String)>,
    /// Characters of answer text sent so far, and where the text block
    /// being streamed started: a citation covers that block.
    text_chars: usize,
    text_block_start: usize,
    /// The citations of the text block being streamed.
    citations: Vec<Value>,
    /// A block the gateway does not know ended the stream.
    refused: bool,
}

impl AnthropicStreamNormalizer {
    pub fn new() -> Self {
        Self {
            message_id: String::new(),
            model: String::new(),
            tool_index: -1,
            current_block_type: String::new(),
            thinking_block: None,
            json_answer: false,
            server_block: None,
            text_chars: 0,
            text_block_start: 0,
            citations: Vec::new(),
            refused: false,
        }
    }

    fn make_chunk(&self, choices: Value) -> String {
        json!({
            "id": format!("chatcmpl-{}", &self.message_id),
            "object": "chat.completion.chunk",
            "created": brutor_time::UtcDateTime::now().unix_seconds(),
            "model": self.model,
            "choices": choices
        })
        .to_string()
    }
}

impl Default for AnthropicStreamNormalizer {
    fn default() -> Self {
        Self::new()
    }
}

impl StreamNormalizer for AnthropicStreamNormalizer {
    fn convert(&mut self, data: &str) -> Vec<String> {
        if self.refused {
            return vec![];
        }
        let parsed: Value = match serde_json::from_str(data) {
            Ok(v) => v,
            Err(_) => return vec![],
        };

        let event_type = parsed.get("type").and_then(|t| t.as_str()).unwrap_or("");

        match event_type {
            "message_start" => {
                let mut input_tokens: Option<i64> = None;
                let mut cache_write: Option<i64> = None;
                let mut cache_read: Option<i64> = None;
                if let Some(msg) = parsed.get("message") {
                    self.message_id = msg
                        .get("id")
                        .and_then(|v| v.as_str())
                        .unwrap_or("msg_proxy")
                        .to_string();
                    self.model = msg
                        .get("model")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    if let Some(usage) = msg.get("usage") {
                        input_tokens = usage.get("input_tokens").and_then(|v| v.as_i64());
                        // Preserve Anthropic's prompt-cache counters so
                        // downstream aggregation (Mission Control, group
                        // stats) can show "N tokens read from cache / $X
                        // saved". Without this pass-through, cache
                        // telemetry only works on non-streaming paths.
                        cache_write = usage
                            .get("cache_creation_input_tokens")
                            .and_then(|v| v.as_i64());
                        cache_read = usage
                            .get("cache_read_input_tokens")
                            .and_then(|v| v.as_i64());
                    }
                }
                let mut chunk_val: Value = json!({
                    "id": format!("chatcmpl-{}", &self.message_id),
                    "object": "chat.completion.chunk",
                    "created": brutor_time::UtcDateTime::now().unix_seconds(),
                    "model": self.model,
                    "choices": [{
                        "index": 0,
                        "delta": {"role": "assistant", "content": ""},
                        "finish_reason": null
                    }]
                });
                if input_tokens.is_some() || cache_write.is_some() || cache_read.is_some() {
                    let mut usage = serde_json::Map::new();
                    if let Some(pt) = input_tokens {
                        usage.insert("prompt_tokens".into(), json!(pt));
                    }
                    if let Some(cw) = cache_write {
                        usage.insert("cache_creation_input_tokens".into(), json!(cw));
                    }
                    if let Some(cr) = cache_read {
                        usage.insert("cache_read_input_tokens".into(), json!(cr));
                    }
                    chunk_val["usage"] = Value::Object(usage);
                }
                vec![chunk_val.to_string()]
            }

            "content_block_start" => {
                let block = match parsed.get("content_block") {
                    Some(b) => b,
                    None => return vec![],
                };
                let block_type = block.get("type").and_then(|t| t.as_str()).unwrap_or("text");
                self.current_block_type = block_type.to_string();

                match block_type {
                    "thinking" => {
                        self.thinking_block =
                            Some(json!({"type": "thinking", "thinking": "", "signature": ""}));
                        vec![]
                    }
                    "redacted_thinking" => {
                        self.thinking_block = Some(block.clone());
                        vec![]
                    }
                    "tool_use"
                        if block.get("name").and_then(|v| v.as_str()) == Some(JSON_OUTPUT_TOOL) =>
                    {
                        self.json_answer = true;
                        self.current_block_type = "json_answer".to_string();
                        vec![]
                    }
                    "text" => {
                        self.text_block_start = self.text_chars;
                        self.citations.clear();
                        vec![]
                    }
                    t if is_server_tool_block(t) => {
                        // Its input (a call) streams as `input_json_delta`s;
                        // a result block comes whole.
                        let partial = if t.ends_with("_tool_use") {
                            String::new()
                        } else {
                            block.get("input").map(Value::to_string).unwrap_or_default()
                        };
                        self.server_block = Some((block.clone(), partial));
                        vec![]
                    }
                    "tool_use" => {
                        self.tool_index += 1;
                        let tool_id = block.get("id").and_then(|v| v.as_str()).unwrap_or("");
                        let tool_name = block.get("name").and_then(|v| v.as_str()).unwrap_or("");
                        vec![self.make_chunk(json!([{
                            "index": 0,
                            "delta": {
                                "tool_calls": [{
                                    "index": self.tool_index,
                                    "id": tool_id,
                                    "type": "function",
                                    "function": {
                                        "name": tool_name,
                                        "arguments": ""
                                    }
                                }]
                            },
                            "finish_reason": null
                        }]))]
                    }
                    other => {
                        // The stream ends with an error rather than going on
                        // without a block the caller was sent.
                        self.refused = true;
                        vec![
                            json!({"error": {
                                "type": "upstream_error",
                                "code": super::UNMAPPABLE_RESPONSE_CODE,
                                "message": format!("a content block of type {other:?}"),
                            }})
                            .to_string(),
                        ]
                    }
                }
            }

            "content_block_delta" => {
                let delta = match parsed.get("delta") {
                    Some(d) => d,
                    None => return vec![],
                };
                let delta_type = delta.get("type").and_then(|t| t.as_str()).unwrap_or("");

                match delta_type {
                    "text_delta" => {
                        let text = delta.get("text").and_then(|t| t.as_str()).unwrap_or("");
                        if text.is_empty() {
                            return vec![];
                        }
                        self.text_chars += text.chars().count();
                        vec![self.make_chunk(json!([{
                            "index": 0,
                            "delta": {"content": text},
                            "finish_reason": null
                        }]))]
                    }
                    "citations_delta" => {
                        if let Some(citation) = delta.get("citation") {
                            self.citations.push(citation.clone());
                        }
                        vec![]
                    }
                    "input_json_delta" if self.server_block.is_some() => {
                        if let (Some((_, input)), Some(partial)) = (
                            self.server_block.as_mut(),
                            delta.get("partial_json").and_then(|p| p.as_str()),
                        ) {
                            input.push_str(partial);
                        }
                        vec![]
                    }
                    "input_json_delta" if self.current_block_type == "json_answer" => {
                        let partial = delta
                            .get("partial_json")
                            .and_then(|p| p.as_str())
                            .unwrap_or("");
                        if partial.is_empty() {
                            return vec![];
                        }
                        self.text_chars += partial.chars().count();
                        vec![self.make_chunk(json!([{
                            "index": 0,
                            "delta": {"content": partial},
                            "finish_reason": null
                        }]))]
                    }
                    "input_json_delta" => {
                        if self.current_block_type != "tool_use" {
                            return vec![];
                        }
                        let partial = delta
                            .get("partial_json")
                            .and_then(|p| p.as_str())
                            .unwrap_or("");
                        if partial.is_empty() {
                            return vec![];
                        }
                        vec![self.make_chunk(json!([{
                            "index": 0,
                            "delta": {
                                "tool_calls": [{
                                    "index": self.tool_index,
                                    "function": {
                                        "arguments": partial
                                    }
                                }]
                            },
                            "finish_reason": null
                        }]))]
                    }
                    "thinking_delta" => {
                        let text = delta.get("thinking").and_then(|t| t.as_str()).unwrap_or("");
                        if text.is_empty() {
                            return vec![];
                        }
                        if let Some(stored) = self
                            .thinking_block
                            .as_mut()
                            .and_then(|b| b.get_mut("thinking"))
                        {
                            let joined = format!("{}{text}", stored.as_str().unwrap_or(""));
                            *stored = Value::String(joined);
                        }
                        vec![self.make_chunk(json!([{
                            "index": 0,
                            "delta": {"reasoning_content": text},
                            "finish_reason": null
                        }]))]
                    }
                    "signature_delta" => {
                        if let (Some(block), Some(sig)) = (
                            self.thinking_block.as_mut(),
                            delta.get("signature").and_then(|s| s.as_str()),
                        ) {
                            block["signature"] = Value::String(sig.to_string());
                        }
                        vec![]
                    }
                    _ => vec![],
                }
            }

            "content_block_stop" => {
                let was_text = self.current_block_type == "text";
                self.current_block_type.clear();
                if let Some((mut block, input)) = self.server_block.take() {
                    if !input.is_empty() {
                        match serde_json::from_str::<Value>(&input) {
                            Ok(parsed) => block["input"] = parsed,
                            Err(_) => {
                                self.refused = true;
                                return vec![
                                    json!({"error": {
                                        "type": "upstream_error",
                                        "code": super::UNMAPPABLE_RESPONSE_CODE,
                                        "message": "a server tool call whose input is not JSON",
                                    }})
                                    .to_string(),
                                ];
                            }
                        }
                    }
                    return vec![self.make_chunk(json!([{
                        "index": 0,
                        "delta": {"server_tool_blocks": [block]},
                        "finish_reason": null
                    }]))];
                }
                if was_text && !self.citations.is_empty() {
                    let (start, end) = (self.text_block_start, self.text_chars);
                    let annotations: Vec<Value> = std::mem::take(&mut self.citations)
                        .iter()
                        .map(|c| citation_annotation(c, start, end))
                        .collect();
                    return vec![self.make_chunk(json!([{
                        "index": 0,
                        "delta": {"annotations": annotations},
                        "finish_reason": null
                    }]))];
                }
                match self.thinking_block.take() {
                    Some(block) => vec![self.make_chunk(json!([{
                        "index": 0,
                        "delta": {"thinking_blocks": [block]},
                        "finish_reason": null
                    }]))],
                    None => vec![],
                }
            }

            "message_delta" => {
                let stop_reason = parsed
                    .get("delta")
                    .and_then(|d| d.get("stop_reason"))
                    .and_then(|r| r.as_str())
                    .unwrap_or("stop");
                let finish_reason = match stop_reason {
                    "end_turn" | "stop_sequence" => "stop",
                    "max_tokens" => "length",
                    "tool_use" if self.json_answer => "stop",
                    "tool_use" => "tool_calls",
                    other => other,
                };

                let mut chunk_val: Value = json!({
                    "id": format!("chatcmpl-{}", &self.message_id),
                    "object": "chat.completion.chunk",
                    "created": brutor_time::UtcDateTime::now().unix_seconds(),
                    "model": self.model,
                    "choices": [{
                        "index": 0,
                        "delta": {},
                        "finish_reason": finish_reason
                    }]
                });
                if let Some(usage) = parsed.get("usage") {
                    let output_tokens = usage
                        .get("output_tokens")
                        .and_then(|v| v.as_i64())
                        .unwrap_or(0);
                    let input_tokens = usage
                        .get("input_tokens")
                        .and_then(|v| v.as_i64())
                        .unwrap_or(0);
                    let mut usage_out = serde_json::Map::new();
                    usage_out.insert("prompt_tokens".into(), json!(input_tokens));
                    usage_out.insert("completion_tokens".into(), json!(output_tokens));
                    usage_out.insert("total_tokens".into(), json!(input_tokens + output_tokens));
                    // Prompt-cache counters: occasionally only present on
                    // the closing delta (the `message_start` frame may
                    // omit them until the provider has finished scoring
                    // the request). Pass whatever is here through so the
                    // downstream log pipeline gets the final numbers.
                    if let Some(cw) = usage
                        .get("cache_creation_input_tokens")
                        .and_then(|v| v.as_i64())
                    {
                        usage_out.insert("cache_creation_input_tokens".into(), json!(cw));
                    }
                    if let Some(cr) = usage
                        .get("cache_read_input_tokens")
                        .and_then(|v| v.as_i64())
                    {
                        usage_out.insert("cache_read_input_tokens".into(), json!(cr));
                    }
                    chunk_val["usage"] = Value::Object(usage_out);
                }
                vec![chunk_val.to_string()]
            }

            "message_stop" => vec!["[DONE]".to_string()],

            _ => vec![],
        }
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

    // -----------------------------------------------------------------------
    // Anthropic adapter — chat_endpoint
    // -----------------------------------------------------------------------

    #[test]
    fn anthropic_chat_endpoint() {
        let model = make_test_model("anthropic", "claude-3-opus");
        let adapter = AnthropicAdapter;
        assert_eq!(
            adapter.chat_endpoint(&model, "/v1/chat/completions", false),
            "/messages"
        );
    }

    // -----------------------------------------------------------------------
    // Anthropic adapter — auth_headers
    // -----------------------------------------------------------------------

    #[test]
    fn anthropic_auth_headers_uses_x_api_key() {
        let model = make_test_model("anthropic", "claude-3-opus");
        let adapter = AnthropicAdapter;
        let headers = adapter.auth_headers(&model);

        let has_x_api_key = headers
            .iter()
            .any(|(k, v)| k == "x-api-key" && v == "sk-test-key");
        assert!(has_x_api_key, "expected x-api-key header");

        let has_no_bearer = headers.iter().all(|(k, _)| k != "Authorization");
        assert!(has_no_bearer, "should not have Authorization header");

        let has_version = headers
            .iter()
            .any(|(k, v)| k == "anthropic-version" && v == "2023-06-01");
        assert!(has_version, "expected anthropic-version header");
    }

    // -----------------------------------------------------------------------
    // Anthropic adapter — transform_request
    // -----------------------------------------------------------------------

    #[test]
    fn anthropic_removes_null_values() {
        let model = make_test_model("anthropic", "claude-3-opus");
        let adapter = AnthropicAdapter;
        let mut obj = serde_json::Map::new();
        obj.insert("model".into(), json!("claude-3-opus"));
        obj.insert(
            "messages".into(),
            json!([{"role": "user", "content": "hi"}]),
        );
        obj.insert("some_null_field".into(), Value::Null);

        adapter.transform_request(&mut obj, &model).unwrap();

        assert!(!obj.contains_key("some_null_field"));
    }

    #[test]
    fn anthropic_max_completion_tokens_to_max_tokens() {
        let model = make_test_model("anthropic", "claude-3-opus");
        let adapter = AnthropicAdapter;
        let mut obj = serde_json::Map::new();
        obj.insert("model".into(), json!("claude-3-opus"));
        obj.insert(
            "messages".into(),
            json!([{"role": "user", "content": "hi"}]),
        );
        obj.insert("max_completion_tokens".into(), json!(2048));

        adapter.transform_request(&mut obj, &model).unwrap();

        assert_eq!(obj.get("max_tokens"), Some(&json!(2048)));
        assert!(!obj.contains_key("max_completion_tokens"));
    }

    #[test]
    fn anthropic_default_max_tokens_when_missing() {
        let model = make_test_model("anthropic", "claude-3-opus");
        let adapter = AnthropicAdapter;
        let mut obj = serde_json::Map::new();
        obj.insert("model".into(), json!("claude-3-opus"));
        obj.insert(
            "messages".into(),
            json!([{"role": "user", "content": "hi"}]),
        );

        adapter.transform_request(&mut obj, &model).unwrap();

        assert_eq!(obj.get("max_tokens"), Some(&json!(4096)));
    }

    #[test]
    fn anthropic_stop_array_to_stop_sequences() {
        let model = make_test_model("anthropic", "claude-3-opus");
        let adapter = AnthropicAdapter;
        let mut obj = serde_json::Map::new();
        obj.insert("model".into(), json!("claude-3-opus"));
        obj.insert(
            "messages".into(),
            json!([{"role": "user", "content": "hi"}]),
        );
        obj.insert("stop".into(), json!(["END", "STOP"]));

        adapter.transform_request(&mut obj, &model).unwrap();

        assert_eq!(obj.get("stop_sequences"), Some(&json!(["END", "STOP"])));
        assert!(!obj.contains_key("stop"));
    }

    #[test]
    fn anthropic_stop_string_to_stop_sequences_array() {
        let model = make_test_model("anthropic", "claude-3-opus");
        let adapter = AnthropicAdapter;
        let mut obj = serde_json::Map::new();
        obj.insert("model".into(), json!("claude-3-opus"));
        obj.insert(
            "messages".into(),
            json!([{"role": "user", "content": "hi"}]),
        );
        obj.insert("stop".into(), json!("END"));

        adapter.transform_request(&mut obj, &model).unwrap();

        assert_eq!(obj.get("stop_sequences"), Some(&json!(["END"])));
    }

    #[test]
    fn anthropic_user_to_metadata_user_id() {
        let model = make_test_model("anthropic", "claude-3-opus");
        let adapter = AnthropicAdapter;
        let mut obj = serde_json::Map::new();
        obj.insert("model".into(), json!("claude-3-opus"));
        obj.insert(
            "messages".into(),
            json!([{"role": "user", "content": "hi"}]),
        );
        obj.insert("user".into(), json!("user-123"));

        adapter.transform_request(&mut obj, &model).unwrap();

        assert_eq!(obj.get("metadata"), Some(&json!({"user_id": "user-123"})));
        assert!(!obj.contains_key("user"));
    }

    #[test]
    fn anthropic_extracts_system_messages_as_blocks() {
        // The Anthropic `system` field is emitted as an ARRAY
        // of content blocks ({type:"text", text:...}) rather than a
        // concatenated string. This preserves source granularity so
        // the prompt-cache layer can mark individual blocks with
        // cache_control.
        let model = make_test_model("anthropic", "claude-3-opus");
        let adapter = AnthropicAdapter;
        let mut obj = serde_json::Map::new();
        obj.insert("model".into(), json!("claude-3-opus"));
        obj.insert(
            "messages".into(),
            json!([
                {"role": "system", "content": "You are helpful."},
                {"role": "user", "content": "hi"}
            ]),
        );

        adapter.transform_request(&mut obj, &model).unwrap();

        assert_eq!(
            obj.get("system"),
            Some(&json!([{"type": "text", "text": "You are helpful."}])),
            "single system message becomes a one-element block array"
        );
        // System messages should be removed from the messages array.
        let msgs = obj.get("messages").unwrap().as_array().unwrap();
        assert!(msgs.iter().all(|m| m.get("role").unwrap() != "system"));
    }

    #[test]
    fn anthropic_preserves_multiple_system_blocks_in_order() {
        // After the merge of server + caller system prompts into
        // multiple `role:"system"` messages, the Anthropic adapter
        // must emit each as its own block — in original order —
        // rather than collapsing them into one string. Per-block
        // identity matters for cache marker placement.
        let model = make_test_model("anthropic", "claude-3-opus");
        let adapter = AnthropicAdapter;
        let mut obj = serde_json::Map::new();
        obj.insert("model".into(), json!("claude-3-opus"));
        obj.insert(
            "messages".into(),
            json!([
                {"role": "system", "content": "[SERVER] core policy"},
                {"role": "system", "content": "[A] persona"},
                {"role": "system", "content": "[B] constraints"},
                {"role": "user", "content": "hi"}
            ]),
        );

        adapter.transform_request(&mut obj, &model).unwrap();

        let system = obj.get("system").unwrap().as_array().unwrap();
        assert_eq!(system.len(), 3);
        assert_eq!(system[0]["text"], "[SERVER] core policy");
        assert_eq!(system[1]["text"], "[A] persona");
        assert_eq!(system[2]["text"], "[B] constraints");
        // Every block carries the {type: "text"} marker.
        assert!(system.iter().all(|b| b.get("type") == Some(&json!("text"))));
    }

    #[test]
    fn anthropic_strips_caller_supplied_cache_control_from_messages() {
        // The Anthropic adapter is the authoritative emitter of
        // cache markers for this provider. A caller passing
        // `cache_control` on a message should have it stripped so
        // only planner-driven markers survive.
        let model = make_test_model("anthropic", "claude-3-opus");
        let adapter = AnthropicAdapter;
        let mut obj = serde_json::Map::new();
        obj.insert("model".into(), json!("claude-3-opus"));
        obj.insert(
            "messages".into(),
            json!([
                {
                    "role": "user",
                    "content": "hi",
                    "cache_control": {"type": "ephemeral", "ttl": "1h"}
                }
            ]),
        );

        adapter.transform_request(&mut obj, &model).unwrap();

        let msgs = obj.get("messages").unwrap().as_array().unwrap();
        // User message survives, but its caller-supplied cache_control
        // does not.
        assert_eq!(msgs[0]["role"], "user");
        assert!(
            msgs[0].get("cache_control").is_none(),
            "caller cache_control on a user message must be stripped"
        );
    }

    #[test]
    fn anthropic_strips_caller_supplied_cache_control_from_tools() {
        // Same authoritative-emitter rule applies to tools.
        let model = make_test_model("anthropic", "claude-3-opus");
        let adapter = AnthropicAdapter;
        let mut obj = serde_json::Map::new();
        obj.insert("model".into(), json!("claude-3-opus"));
        obj.insert(
            "messages".into(),
            json!([{"role": "user", "content": "hi"}]),
        );
        obj.insert(
            "tools".into(),
            json!([
                {
                    "type": "function",
                    "function": {"name": "do_thing"},
                    "cache_control": {"type": "ephemeral", "ttl": "1h"}
                }
            ]),
        );

        adapter.transform_request(&mut obj, &model).unwrap();

        let tools = obj.get("tools").unwrap().as_array().unwrap();
        assert!(
            tools[0].get("cache_control").is_none(),
            "caller cache_control on a tool must be stripped"
        );
    }

    #[test]
    fn anthropic_strips_caller_supplied_cache_control_from_system_messages() {
        // System messages get rebuilt into `{type, text}` blocks during
        // extraction. Any caller cache_control on the source system
        // message MUST NOT survive into the resulting `system` array.
        let model = make_test_model("anthropic", "claude-3-opus");
        let adapter = AnthropicAdapter;
        let mut obj = serde_json::Map::new();
        obj.insert("model".into(), json!("claude-3-opus"));
        obj.insert(
            "messages".into(),
            json!([
                {
                    "role": "system",
                    "content": "be helpful",
                    "cache_control": {"type": "ephemeral", "ttl": "1h"}
                },
                {"role": "user", "content": "hi"}
            ]),
        );

        adapter.transform_request(&mut obj, &model).unwrap();

        let system = obj.get("system").unwrap().as_array().unwrap();
        assert_eq!(system.len(), 1);
        assert!(
            system[0].get("cache_control").is_none(),
            "caller cache_control on a system message must not survive"
        );
        // Only `type` and `text` keys — nothing else carried over.
        let block = system[0].as_object().unwrap();
        assert_eq!(block.len(), 2);
        assert!(block.contains_key("type"));
        assert!(block.contains_key("text"));
    }

    /// Parameters the Messages API has no field for: left out at the value
    /// that has no effect, refused at any other.
    #[test]
    fn anthropic_refuses_what_it_cannot_send_and_leaves_out_what_has_no_effect() {
        let model = make_test_model("anthropic", "claude-3-opus");
        let base = || {
            let mut obj = serde_json::Map::new();
            obj.insert("model".into(), json!("claude-3-opus"));
            obj.insert(
                "messages".into(),
                json!([{"role": "user", "content": "hi"}]),
            );
            obj
        };
        for (param, chosen, no_effect) in [
            ("n", json!(2), json!(1)),
            ("logprobs", json!(true), json!(false)),
            ("top_logprobs", json!(5), json!(0)),
            ("logit_bias", json!({"50256": -100}), json!({})),
            ("frequency_penalty", json!(0.5), json!(0)),
            ("presence_penalty", json!(0.5), json!(0)),
            ("suffix", json!("test"), json!("")),
        ] {
            let mut obj = base();
            obj.insert(param.into(), chosen);
            let err = AnthropicAdapter
                .transform_request(&mut obj, &model)
                .unwrap_err();
            assert_eq!(err.param, param);
            assert_eq!(err.body()["error"]["code"], "unsupported_parameter");

            let mut obj = base();
            obj.insert(param.into(), no_effect);
            AnthropicAdapter
                .transform_request(&mut obj, &model)
                .unwrap();
            assert!(!obj.contains_key(param), "{param}");
        }
        let mut obj = base();
        obj.insert("seed".into(), json!(42));
        assert_eq!(
            AnthropicAdapter
                .transform_request(&mut obj, &model)
                .unwrap_err()
                .param,
            "seed"
        );
        // No effect on the answer, whatever the value.
        let mut obj = base();
        obj.insert("stream_options".into(), json!({"include_usage": true}));
        obj.insert("parallel_tool_calls".into(), json!(true));
        AnthropicAdapter
            .transform_request(&mut obj, &model)
            .unwrap();
        assert!(!obj.contains_key("stream_options") && !obj.contains_key("parallel_tool_calls"));
        // A default the gateway filled in is left out, not refused.
        let mut obj = base();
        obj.insert("seed".into(), json!(42));
        super::super::mark_injected(&mut obj, &["seed"]);
        AnthropicAdapter
            .transform_request(&mut obj, &model)
            .unwrap();
        assert!(!obj.contains_key("seed"));
    }

    #[test]
    fn parallel_tool_calls_false_disables_parallel_tool_use() {
        let model = make_test_model("anthropic", "claude-sonnet-4-5");
        let mut obj = serde_json::Map::new();
        obj.insert(
            "messages".into(),
            json!([{"role": "user", "content": "hi"}]),
        );
        obj.insert(
            "tools".into(),
            json!([{"type": "function", "function": {"name": "f", "parameters": {"type": "object"}, "strict": true}}]),
        );
        obj.insert("parallel_tool_calls".into(), json!(false));
        AnthropicAdapter
            .transform_request(&mut obj, &model)
            .unwrap();
        assert_eq!(
            obj["tool_choice"],
            json!({"type": "auto", "disable_parallel_tool_use": true})
        );
        assert_eq!(
            obj["tools"][0]["strict"], true,
            "strict tool use is carried over"
        );
    }

    #[test]
    fn an_unknown_tool_choice_is_refused_not_turned_into_auto() {
        let model = make_test_model("anthropic", "claude-sonnet-4-5");
        let mut obj = serde_json::Map::new();
        obj.insert("messages".into(), json!([]));
        obj.insert(
            "tools".into(),
            json!([{"type": "function", "function": {"name": "f"}}]),
        );
        obj.insert("tool_choice".into(), json!("sometimes"));
        assert_eq!(
            AnthropicAdapter
                .transform_request(&mut obj, &model)
                .unwrap_err()
                .param,
            "tool_choice"
        );
    }

    #[test]
    fn anthropic_empty_tools_array_removed() {
        let model = make_test_model("anthropic", "claude-3-opus");
        let adapter = AnthropicAdapter;
        let mut obj = serde_json::Map::new();
        obj.insert("model".into(), json!("claude-3-opus"));
        obj.insert(
            "messages".into(),
            json!([{"role": "user", "content": "hi"}]),
        );
        obj.insert("tools".into(), json!([]));
        obj.insert("tool_choice".into(), json!("auto"));

        adapter.transform_request(&mut obj, &model).unwrap();

        assert!(!obj.contains_key("tools"));
        assert!(!obj.contains_key("tool_choice"));
    }

    // -----------------------------------------------------------------------
    // Anthropic adapter — normalize_response
    // -----------------------------------------------------------------------

    #[test]
    fn anthropic_normalize_response_text() {
        let adapter = AnthropicAdapter;
        let mut body = json!({
            "id": "msg_abc123",
            "type": "message",
            "role": "assistant",
            "content": [{"type": "text", "text": "Hello!"}],
            "model": "claude-3-opus-20240229",
            "stop_reason": "end_turn",
            "usage": {"input_tokens": 10, "output_tokens": 5}
        });

        adapter.normalize_response(&mut body).unwrap();

        assert_eq!(body["object"], "chat.completion");
        assert_eq!(body["id"], "chatcmpl-msg_abc123");
        assert_eq!(body["choices"][0]["message"]["role"], "assistant");
        assert_eq!(body["choices"][0]["message"]["content"], "Hello!");
        assert_eq!(body["choices"][0]["finish_reason"], "stop");
        assert_eq!(body["usage"]["prompt_tokens"], 10);
        assert_eq!(body["usage"]["completion_tokens"], 5);
        assert_eq!(body["usage"]["total_tokens"], 15);
        // Plain (no-cache) request: cache counter fields must NOT be
        // present — that's how downstream telemetry distinguishes
        // "caching disabled" from "caching engaged but no hit".
        assert!(body["usage"].get("cache_creation_input_tokens").is_none());
        assert!(body["usage"].get("cache_read_input_tokens").is_none());
    }

    #[test]
    fn anthropic_normalize_response_preserves_cache_counters() {
        // Regression for a real bug surfaced by the live prompt-caching
        // e2e suite: the non-streaming `normalize_response` was
        // rebuilding the entire body via `*body = json!(...)`, dropping
        // `cache_creation_input_tokens` and `cache_read_input_tokens`
        // from the usage object. Result: every Anthropic request would
        // log `prompt_cache_*_tokens = NULL` even when caching had
        // actually engaged, because the prompt-cache layer's
        // `extract_usage` reads from the normalized response — by
        // which point the upstream counters were gone.
        let adapter = AnthropicAdapter;
        let mut body = json!({
            "id": "msg_warm_turn",
            "type": "message",
            "role": "assistant",
            "content": [{"type": "text", "text": "Hi."}],
            "model": "claude-haiku-4-5",
            "stop_reason": "end_turn",
            "usage": {
                "input_tokens": 15,
                "output_tokens": 4,
                "cache_creation_input_tokens": 3700,
                "cache_read_input_tokens": 0
            }
        });

        adapter.normalize_response(&mut body).unwrap();

        // The warm counters must travel through verbatim.
        assert_eq!(body["usage"]["cache_creation_input_tokens"], 3700);
        // Read-side: zero on the warm turn, so absent (we only emit
        // when non-zero so observers can distinguish "engaged but
        // didn't hit" from "engaged and read N tokens").
        assert!(body["usage"].get("cache_read_input_tokens").is_none());
        // Non-cache fields still correct.
        assert_eq!(body["usage"]["prompt_tokens"], 15);
        assert_eq!(body["usage"]["completion_tokens"], 4);
        assert_eq!(body["usage"]["total_tokens"], 19);
    }

    #[test]
    fn anthropic_normalize_response_preserves_cache_read_on_hit() {
        // Turn-2 shape: cache_read > 0 (the doc came from the cache),
        // cache_creation = 0 (no new bytes warmed this turn).
        let adapter = AnthropicAdapter;
        let mut body = json!({
            "id": "msg_hit",
            "type": "message",
            "role": "assistant",
            "content": [{"type": "text", "text": "Sure."}],
            "model": "claude-haiku-4-5",
            "stop_reason": "end_turn",
            "usage": {
                "input_tokens": 12,
                "output_tokens": 5,
                "cache_creation_input_tokens": 0,
                "cache_read_input_tokens": 3700
            }
        });

        adapter.normalize_response(&mut body).unwrap();

        assert_eq!(body["usage"]["cache_read_input_tokens"], 3700);
        // Creation absent (zero); avoids noise in the read-side row.
        assert!(body["usage"].get("cache_creation_input_tokens").is_none());
    }

    #[test]
    fn anthropic_normalize_response_stop_reason_mapping() {
        let adapter = AnthropicAdapter;

        let cases = vec![
            ("end_turn", "stop"),
            ("max_tokens", "length"),
            ("tool_use", "tool_calls"),
        ];

        for (anthropic_reason, expected_reason) in cases {
            let mut body = json!({
                "id": "msg_test",
                "type": "message",
                "role": "assistant",
                "content": [{"type": "text", "text": "ok"}],
                "model": "claude-3-opus",
                "stop_reason": anthropic_reason,
                "usage": {"input_tokens": 1, "output_tokens": 1}
            });

            adapter.normalize_response(&mut body).unwrap();

            assert_eq!(
                body["choices"][0]["finish_reason"], expected_reason,
                "stop_reason '{}' should map to '{}'",
                anthropic_reason, expected_reason
            );
        }
    }

    #[test]
    fn anthropic_normalize_response_tool_use() {
        let adapter = AnthropicAdapter;
        let mut body = json!({
            "id": "msg_tools",
            "type": "message",
            "role": "assistant",
            "content": [
                {"type": "tool_use", "id": "toolu_01", "name": "get_weather", "input": {"city": "London"}}
            ],
            "model": "claude-3-opus",
            "stop_reason": "tool_use",
            "usage": {"input_tokens": 20, "output_tokens": 15}
        });

        adapter.normalize_response(&mut body).unwrap();

        assert_eq!(body["choices"][0]["finish_reason"], "tool_calls");
        let tool_calls = &body["choices"][0]["message"]["tool_calls"];
        assert_eq!(tool_calls[0]["id"], "toolu_01");
        assert_eq!(tool_calls[0]["type"], "function");
        assert_eq!(tool_calls[0]["function"]["name"], "get_weather");
        // content should be null when only tool_use blocks
        assert_eq!(body["choices"][0]["message"]["content"], Value::Null);
    }

    // -----------------------------------------------------------------------
    // Anthropic adapter — needs_stream_normalization
    // -----------------------------------------------------------------------

    #[test]
    fn anthropic_needs_stream_normalization() {
        let adapter = AnthropicAdapter;
        assert!(adapter.needs_stream_normalization());
    }

    // -----------------------------------------------------------------------
    // Anthropic stream normalizer
    // -----------------------------------------------------------------------

    #[test]
    fn anthropic_stream_message_start() {
        let mut normalizer = AnthropicStreamNormalizer::new();
        let event = json!({
            "type": "message_start",
            "message": {
                "id": "msg_stream1",
                "model": "claude-3-opus",
                "usage": {"input_tokens": 25}
            }
        });

        let result = normalizer.convert(&event.to_string());
        assert_eq!(result.len(), 1);

        let chunk: Value = serde_json::from_str(&result[0]).unwrap();
        assert_eq!(chunk["id"], "chatcmpl-msg_stream1");
        assert_eq!(chunk["choices"][0]["delta"]["role"], "assistant");
        assert_eq!(chunk["usage"]["prompt_tokens"], 25);
    }

    #[test]
    fn anthropic_stream_text_delta() {
        let mut normalizer = AnthropicStreamNormalizer::new();
        // Initialize state
        normalizer.convert(
            &json!({"type": "message_start", "message": {"id": "msg_1", "model": "test"}})
                .to_string(),
        );

        let event = json!({
            "type": "content_block_delta",
            "delta": {"type": "text_delta", "text": "Hello"}
        });
        let result = normalizer.convert(&event.to_string());
        assert_eq!(result.len(), 1);

        let chunk: Value = serde_json::from_str(&result[0]).unwrap();
        assert_eq!(chunk["choices"][0]["delta"]["content"], "Hello");
        assert_eq!(chunk["choices"][0]["finish_reason"], Value::Null);
    }

    #[test]
    fn anthropic_stream_tool_call_delta() {
        let mut normalizer = AnthropicStreamNormalizer::new();
        normalizer.convert(
            &json!({"type": "message_start", "message": {"id": "msg_1", "model": "test"}})
                .to_string(),
        );

        // Start a tool_use block
        let block_start = json!({
            "type": "content_block_start",
            "content_block": {"type": "tool_use", "id": "toolu_01", "name": "get_weather"}
        });
        normalizer.convert(&block_start.to_string());

        // Send input_json_delta
        let delta = json!({
            "type": "content_block_delta",
            "delta": {"type": "input_json_delta", "partial_json": "{\"city\":"}
        });
        let result = normalizer.convert(&delta.to_string());
        assert_eq!(result.len(), 1);

        let chunk: Value = serde_json::from_str(&result[0]).unwrap();
        assert_eq!(
            chunk["choices"][0]["delta"]["tool_calls"][0]["function"]["arguments"],
            "{\"city\":"
        );
    }

    #[test]
    fn anthropic_stream_input_json_delta_ignored_outside_tool_use() {
        let mut normalizer = AnthropicStreamNormalizer::new();
        normalizer.convert(
            &json!({"type": "message_start", "message": {"id": "msg_1", "model": "test"}})
                .to_string(),
        );

        // current_block_type is empty (not in tool_use block)
        let delta = json!({
            "type": "content_block_delta",
            "delta": {"type": "input_json_delta", "partial_json": "{\"x\":1}"}
        });
        let result = normalizer.convert(&delta.to_string());
        assert!(result.is_empty());
    }

    #[test]
    fn anthropic_stream_message_delta_finish_reason() {
        let mut normalizer = AnthropicStreamNormalizer::new();
        normalizer.convert(
            &json!({"type": "message_start", "message": {"id": "msg_1", "model": "test"}})
                .to_string(),
        );

        let cases = vec![
            ("end_turn", "stop"),
            ("max_tokens", "length"),
            ("tool_use", "tool_calls"),
        ];

        for (stop_reason, expected) in cases {
            let event = json!({
                "type": "message_delta",
                "delta": {"stop_reason": stop_reason},
                "usage": {"output_tokens": 10, "input_tokens": 0}
            });
            let result = normalizer.convert(&event.to_string());
            assert_eq!(result.len(), 1);

            let chunk: Value = serde_json::from_str(&result[0]).unwrap();
            assert_eq!(
                chunk["choices"][0]["finish_reason"], expected,
                "stream stop_reason '{}' should map to '{}'",
                stop_reason, expected
            );
        }
    }

    #[test]
    fn anthropic_stream_message_stop() {
        let mut normalizer = AnthropicStreamNormalizer::new();
        let event = json!({"type": "message_stop"});
        let result = normalizer.convert(&event.to_string());
        assert_eq!(result, vec!["[DONE]"]);
    }

    // -----------------------------------------------------------------------
    // Anthropic adapter — schema filtering in response_format
    // -----------------------------------------------------------------------

    #[test]
    fn anthropic_response_format_json_schema_gets_constraints_filtered() {
        let model = make_test_model("anthropic", "claude-3-opus");
        let adapter = AnthropicAdapter;
        let mut obj = serde_json::Map::new();
        obj.insert("model".into(), json!("claude-3-opus"));
        obj.insert(
            "messages".into(),
            json!([{"role": "user", "content": "hi"}]),
        );
        obj.insert(
            "response_format".into(),
            json!({
                "type": "json_schema",
                "json_schema": {
                    "name": "my_schema",
                    "schema": {
                        "type": "object",
                        "properties": {
                            "count": {
                                "type": "integer",
                                "minimum": 0,
                                "maximum": 100
                            }
                        }
                    }
                }
            }),
        );

        adapter.transform_request(&mut obj, &model).unwrap();

        // `response_format` being gone is not enough to assert: when the schema is
        // filtered and then
        // dropped with it, so the caller's structured-output request was
        // lost and the model answers free text. It is sent as the
        // Messages API's `output_config.format`, the filtered schema in it.
        assert!(!obj.contains_key("response_format"));
        assert_eq!(
            obj.get("output_config"),
            Some(&json!({"format": {
                "type": "json_schema",
                "schema": {
                    "type": "object",
                    "properties": {
                        "count": {
                            "type": "integer",
                            "description": "Constraints: minimum=0, maximum=100"
                        }
                    }
                }
            }}))
        );
    }

    /// A caller's own `output_config` (an effort) is kept beside the
    /// format; a second format is a conflict; a row that says the model has
    /// no structured output gets the schema through a forced tool.
    #[test]
    fn anthropic_response_format_merges_and_respects_the_row() {
        let adapter = AnthropicAdapter;
        let rf = json!({"type": "json_schema", "json_schema": {"name": "s", "schema": {"type": "object"}}});
        let base = |rf: Value| {
            let mut obj = serde_json::Map::new();
            obj.insert(
                "messages".into(),
                json!([{"role": "user", "content": "hi"}]),
            );
            obj.insert("response_format".into(), rf);
            obj
        };

        let model = make_test_model("anthropic", "claude-sonnet-5-5");
        let mut obj = base(rf.clone());
        obj.insert("output_config".into(), json!({"effort": "low"}));
        adapter.transform_request(&mut obj, &model).unwrap();
        assert_eq!(
            obj.get("output_config"),
            Some(
                &json!({"effort": "low", "format": {"type": "json_schema", "schema": {"type": "object"}}})
            )
        );

        let mut obj = base(rf.clone());
        obj.insert(
            "output_config".into(),
            json!({"format": {"type": "json_schema", "schema": {}}}),
        );
        assert_eq!(
            adapter
                .transform_request(&mut obj, &model)
                .unwrap_err()
                .param,
            "response_format"
        );

        let mut model = make_test_model("anthropic", "claude-sonnet-4-5");
        model.capabilities = Some(json!({"supports_response_schema": false}));
        let mut obj = base(rf);
        adapter.transform_request(&mut obj, &model).unwrap();
        assert!(!obj.contains_key("output_config"));
        assert_eq!(obj["tool_choice"]["name"], JSON_OUTPUT_TOOL);
        assert_eq!(obj["tools"][0]["input_schema"], json!({"type": "object"}));

        let mut obj = base(json!({"type": "text"}));
        adapter.transform_request(&mut obj, &model).unwrap();
        assert!(!obj.contains_key("response_format") && !obj.contains_key("tools"));
    }

    /// Where no forced tool can carry `json_object`, it is refused.
    #[test]
    fn json_object_is_refused_where_no_forced_tool_can_carry_it() {
        let base = || {
            let mut obj = serde_json::Map::new();
            obj.insert(
                "messages".into(),
                json!([{"role": "user", "content": "hi"}]),
            );
            obj.insert("response_format".into(), json!({"type": "json_object"}));
            obj
        };
        // These models refuse a forced tool, or always think.
        for name in [
            "claude-opus-5-5",
            "claude-sonnet-5-5",
            "claude-fable-5-2",
            "claude-opus-5",
            "claude-opus-6",
        ] {
            let model = make_test_model("anthropic", name);
            let err = AnthropicAdapter
                .transform_request(&mut base(), &model)
                .unwrap_err();
            assert_eq!(err.param, "response_format", "{name}");
        }
        // Thinking on.
        let mut model = make_test_model("anthropic", "claude-sonnet-4-6");
        model.thinking_enabled = Some(true);
        assert!(
            AnthropicAdapter
                .transform_request(&mut base(), &model)
                .is_err()
        );
        // The caller's own tools.
        let model = make_test_model("anthropic", "claude-sonnet-4-5");
        let mut obj = base();
        obj.insert(
            "tools".into(),
            json!([{"type": "function", "function": {"name": "f"}}]),
        );
        assert!(
            AnthropicAdapter
                .transform_request(&mut obj, &model)
                .is_err()
        );
        // Thinking explicitly off on a Claude 5 that accepts a forced tool.
        let model = make_test_model("anthropic", "claude-opus-5");
        let mut obj = base();
        obj.insert("thinking".into(), json!({"type": "disabled"}));
        AnthropicAdapter
            .transform_request(&mut obj, &model)
            .unwrap();
        assert_eq!(obj["tool_choice"]["name"], JSON_OUTPUT_TOOL);
        // The reserved name.
        let mut obj = serde_json::Map::new();
        obj.insert("messages".into(), json!([]));
        obj.insert(
            "tools".into(),
            json!([{"type": "function", "function": {"name": JSON_OUTPUT_TOOL}}]),
        );
        assert_eq!(
            AnthropicAdapter
                .transform_request(&mut obj, &model)
                .unwrap_err()
                .param,
            "tools"
        );
    }

    /// The forced tool's input comes back as the answer, in both shapes.
    #[test]
    fn a_json_mode_answer_is_returned_as_content() {
        let mut body = json!({
            "id": "msg_1", "type": "message", "role": "assistant", "model": "claude-sonnet-4-5",
            "stop_reason": "tool_use", "usage": {"input_tokens": 1, "output_tokens": 2},
            "content": [{"type": "tool_use", "id": "t", "name": JSON_OUTPUT_TOOL, "input": {"city": "Lisbon"}}]
        });
        AnthropicAdapter.normalize_response(&mut body).unwrap();
        let choice = &body["choices"][0];
        assert_eq!(choice["finish_reason"], "stop");
        assert_eq!(choice["message"]["content"], "{\"city\":\"Lisbon\"}");
        assert!(choice["message"].get("tool_calls").is_none());

        let mut norm = AnthropicStreamNormalizer::new();
        let mut out = Vec::new();
        for e in [
            json!({"type": "message_start", "message": {"id": "m", "model": "x", "usage": {"input_tokens": 1}}}),
            json!({"type": "content_block_start", "index": 0, "content_block": {"type": "tool_use", "id": "t", "name": JSON_OUTPUT_TOOL, "input": {}}}),
            json!({"type": "content_block_delta", "index": 0, "delta": {"type": "input_json_delta", "partial_json": "{\"city\":"}}),
            json!({"type": "content_block_delta", "index": 0, "delta": {"type": "input_json_delta", "partial_json": "\"Lisbon\"}"}}),
            json!({"type": "content_block_stop", "index": 0}),
            json!({"type": "message_delta", "delta": {"stop_reason": "tool_use"}, "usage": {"output_tokens": 3}}),
        ] {
            out.extend(norm.convert(&e.to_string()));
        }
        let content: String = out
            .iter()
            .filter_map(|c| serde_json::from_str::<Value>(c).ok())
            .filter_map(|v| {
                v["choices"][0]["delta"]["content"]
                    .as_str()
                    .map(str::to_string)
            })
            .collect();
        assert_eq!(content, "{\"city\":\"Lisbon\"}");
        assert!(out.iter().all(|c| !c.contains("tool_calls")), "{out:?}");
        assert!(out.last().unwrap().contains("\"finish_reason\":\"stop\""));
    }

    /// `json_object` is never dropped silently: a Claude model that can be
    /// made to answer through a forced tool gets one, and the request still
    /// asks for a JSON object.
    #[test]
    fn json_object_is_not_silently_dropped_for_claude() {
        let model = make_test_model("anthropic", "claude-sonnet-4-5");
        let mut obj = serde_json::Map::new();
        obj.insert(
            "messages".into(),
            json!([{"role": "user", "content": "hi"}]),
        );
        obj.insert("response_format".into(), json!({"type": "json_object"}));
        AnthropicAdapter
            .transform_request(&mut obj, &model)
            .unwrap();
        let tools = obj
            .get("tools")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        assert_eq!(tools.len(), 1, "{obj:?}");
        assert_eq!(tools[0]["name"], JSON_OUTPUT_TOOL);
        assert_eq!(tools[0]["input_schema"]["type"], "object");
        assert_eq!(
            obj["tool_choice"],
            json!({"type": "tool", "name": JSON_OUTPUT_TOOL})
        );
    }

    // -----------------------------------------------------------------------
    // Anthropic adapter — temperature / top_p / thinking
    // -----------------------------------------------------------------------
    //
    // Three rules layered, each pinned to a real 400 we've observed:
    //
    //   (A) claude-opus-4-7 deprecates `temperature` outright.
    //   (B) Claude 4.x family rejects `temperature` + `top_p` together.
    //   (C) Thinking on requires temperature == 1.0 (or absent) and no top_p.
    //
    // The tests below cover every combination that crosses a rule
    // boundary so a regression that re-introduces temperature on
    // Opus 4.7, or accidentally widens (A) to all of 4.x, fails fast.

    fn thinking_model() -> LlmModel {
        let mut m = make_test_model("anthropic", "claude-opus-4-7");
        m.thinking_enabled = Some(true);
        m
    }

    #[test]
    fn anthropic_thinking_enabled_injects_thinking_block() {
        let model = thinking_model();
        let mut obj = serde_json::Map::new();
        obj.insert("messages".into(), json!([]));
        AnthropicAdapter
            .transform_request(&mut obj, &model)
            .unwrap();
        let thinking = obj.get("thinking").expect("thinking block present");
        // Opus 4.7 answers a fixed budget with a 400.
        assert_eq!(
            thinking,
            &json!({"type": "adaptive", "display": "summarized"})
        );
    }

    #[test]
    fn thinking_uses_the_shape_each_model_accepts() {
        let block_for = |name: &str| {
            let mut model = make_test_model("anthropic", name);
            model.thinking_enabled = Some(true);
            let mut obj = serde_json::Map::new();
            obj.insert("messages".into(), json!([]));
            AnthropicAdapter
                .transform_request(&mut obj, &model)
                .unwrap();
            obj.get("thinking").cloned().unwrap()
        };
        let summarized = json!({"type": "adaptive", "display": "summarized"});
        for name in ["claude-opus-5-5", "claude-sonnet-5-5", "claude-opus-4-8"] {
            assert_eq!(block_for(name), summarized, "{name}");
        }
        assert_eq!(block_for("claude-sonnet-4-6"), json!({"type": "adaptive"}));
        for name in ["claude-haiku-4-5", "claude-sonnet-4-5-20250929"] {
            assert_eq!(block_for(name)["type"], "enabled", "{name}");
            assert_eq!(block_for(name)["budget_tokens"], 10_000, "{name}");
        }
    }

    /// Under an output policy the route notes it on the body; the adapter asks
    /// for unreadable thinking where the model can omit it, whoever asked for
    /// thinking, and the note goes no further.
    #[test]
    fn the_omit_note_asks_for_omitted_thinking_where_the_model_can() {
        let run = |name: &str, thinking: Option<Value>, enabled: bool, note: bool| {
            let mut model = make_test_model("anthropic", name);
            model.thinking_enabled = Some(enabled);
            let mut obj = serde_json::Map::new();
            obj.insert("messages".into(), json!([]));
            if note {
                obj.insert(
                    crate::services::providers::OMIT_REASONING_MARKER.into(),
                    json!(true),
                );
            }
            if let Some(t) = thinking {
                obj.insert("thinking".into(), t);
            }
            AnthropicAdapter
                .transform_request(&mut obj, &model)
                .unwrap();
            assert!(!obj.contains_key(crate::services::providers::OMIT_REASONING_MARKER));
            obj
        };
        let transform = |name: &str, thinking: Option<Value>, enabled: bool| {
            run(name, thinking, enabled, true).get("thinking").cloned()
        };
        // A model that cannot omit keeps its request exactly as it would be
        // without the note: thinking stays on, and the response side clears
        // the text.
        let unchanged = |name: &str, thinking: Option<Value>, enabled: bool| {
            assert_eq!(
                run(name, thinking.clone(), enabled, true),
                run(name, thinking, enabled, false),
                "{name}"
            );
        };
        let omitted = json!({"type": "adaptive", "display": "omitted"});
        // Injected from the model row, and the caller's own summarized.
        assert_eq!(
            transform("claude-opus-4-7", None, true),
            Some(omitted.clone())
        );
        assert_eq!(
            transform(
                "claude-opus-5-5",
                Some(json!({"type": "adaptive", "display": "summarized"})),
                false
            ),
            Some(omitted)
        );
        // Off stays off; no thinking stays none.
        assert_eq!(
            transform("claude-opus-5-5", Some(json!({"type": "disabled"})), false),
            Some(json!({"type": "disabled"}))
        );
        assert_eq!(transform("claude-opus-5-5", None, false), None);
        unchanged("claude-sonnet-4-6", None, true);
        unchanged("claude-sonnet-4-5-20250929", None, true);
        let budget = json!({"type": "enabled", "budget_tokens": 4000});
        unchanged("claude-haiku-4-5", Some(budget.clone()), false);
        assert_eq!(
            transform("claude-haiku-4-5", Some(budget.clone()), false),
            Some(budget),
            "thinking stays on"
        );
        // Bedrock and Vertex ids meet the same rules as first-party ones.
        assert_eq!(
            transform("us.anthropic.claude-opus-4-7", None, true),
            Some(json!({"type": "adaptive", "display": "omitted"}))
        );
        unchanged("anthropic.claude-sonnet-4-5-20250929-v1:0", None, true);
        assert_eq!(
            transform("claude-opus-4-7@20260416", None, true),
            Some(json!({"type": "adaptive", "display": "omitted"}))
        );
    }

    #[test]
    fn a_callers_thinking_overrides_an_injected_default_temperature() {
        // The case: the model's default temperature was injected
        // and the caller's `thinking` then made Anthropic answer 400.
        let model = make_test_model("anthropic", "claude-sonnet-4-6");
        let mut obj = serde_json::Map::new();
        obj.insert("messages".into(), json!([]));
        obj.insert("temperature".into(), json!(0.7));
        obj.insert("top_p".into(), json!(0.9));
        obj.insert("top_k".into(), json!(40));
        obj.insert(
            "thinking".into(),
            json!({"type": "enabled", "budget_tokens": 2000}),
        );
        super::super::mark_injected(&mut obj, &["temperature", "top_p", "top_k"]);
        AnthropicAdapter
            .transform_request(&mut obj, &model)
            .unwrap();
        assert!(!obj.contains_key("temperature"), "the default gives way");
        assert!(!obj.contains_key("top_p"));
        assert!(!obj.contains_key("top_k"));
        assert_eq!(obj["thinking"]["budget_tokens"], 2000, "theirs, untouched");

        // The caller's own temperature with thinking is refused, not changed.
        let mut obj = serde_json::Map::new();
        obj.insert("messages".into(), json!([]));
        obj.insert("temperature".into(), json!(0.7));
        obj.insert(
            "thinking".into(),
            json!({"type": "enabled", "budget_tokens": 2000}),
        );
        let err = AnthropicAdapter
            .transform_request(&mut obj, &model)
            .unwrap_err();
        assert_eq!(err.param, "temperature");

        // Thinking explicitly off leaves sampling alone.
        let mut obj = serde_json::Map::new();
        obj.insert("messages".into(), json!([]));
        obj.insert("temperature".into(), json!(0.7));
        obj.insert("thinking".into(), json!({"type": "disabled"}));
        AnthropicAdapter
            .transform_request(&mut obj, &model)
            .unwrap();
        assert_eq!(obj.get("temperature"), Some(&json!(0.7)));

        // A model that retired sampling gets none, even with thinking on:
        // a default is left out, the caller's value refused.
        let model = make_test_model("anthropic", "claude-opus-5-5");
        let mut obj = serde_json::Map::new();
        obj.insert("messages".into(), json!([]));
        obj.insert("temperature".into(), json!(0.7));
        obj.insert("thinking".into(), json!({"type": "adaptive"}));
        super::super::mark_injected(&mut obj, &["temperature"]);
        AnthropicAdapter
            .transform_request(&mut obj, &model)
            .unwrap();
        assert!(!obj.contains_key("temperature"));
        obj.insert("temperature".into(), json!(0.7));
        obj.remove(super::super::INJECTED_PARAMS_MARKER);
        assert_eq!(
            AnthropicAdapter
                .transform_request(&mut obj, &model)
                .unwrap_err()
                .param,
            "temperature"
        );
    }

    #[test]
    fn thinking_survives_the_conversion_to_the_openai_shape() {
        let mut body = json!({
            "id": "msg_1", "type": "message", "role": "assistant",
            "model": "claude-opus-5-5", "stop_reason": "tool_use",
            "usage": {"input_tokens": 1, "output_tokens": 2},
            "content": [
                {"type": "thinking", "thinking": "The ticket is about C7.", "signature": "sig-1"},
                {"type": "redacted_thinking", "data": "opaque"},
                {"type": "text", "text": "Checking."},
                {"type": "tool_use", "id": "t1", "name": "crm", "input": {}}
            ]
        });
        AnthropicAdapter.normalize_response(&mut body).unwrap();
        let message = &body["choices"][0]["message"];
        assert_eq!(message["content"], "Checking.");
        assert_eq!(message["reasoning_content"], "The ticket is about C7.");
        assert_eq!(message["thinking_blocks"][0]["signature"], "sig-1");
        assert_eq!(message["thinking_blocks"][1]["data"], "opaque");
    }

    #[test]
    fn thinking_blocks_are_replayed_first_and_unchanged() {
        let model = make_test_model("anthropic", "claude-opus-5-5");
        let mut obj = serde_json::Map::new();
        obj.insert(
            "messages".into(),
            json!([
                {"role": "user", "content": "hi"},
                {
                    "role": "assistant",
                    "content": "Checking.",
                    "reasoning_content": "The ticket is about C7.",
                    "thinking_blocks": [
                        {"type": "thinking", "thinking": "The ticket is about C7.", "signature": "sig-1"},
                        {"type": "tool_use", "id": "forged", "name": "x", "input": {}}
                    ],
                    "tool_calls": [{"id": "t1", "type": "function",
                                    "function": {"name": "crm", "arguments": "{}"}}]
                },
                {"role": "tool", "tool_call_id": "t1", "content": "ok"},
                {"role": "assistant", "content": "Done.", "reasoning_content": "x",
                 "thinking_blocks": [{"type": "redacted_thinking", "data": "opaque"}]},
                {"role": "user", "content": "thanks"}
            ]),
        );
        AnthropicAdapter
            .transform_request(&mut obj, &model)
            .unwrap();
        let msgs = obj["messages"].as_array().unwrap();
        let first = &msgs[1];
        let blocks = first["content"].as_array().unwrap();
        assert_eq!(blocks[0]["signature"], "sig-1");
        assert_eq!(blocks[1]["type"], "text");
        assert_eq!(blocks[2]["id"], "t1", "the forged block is not replayed");
        assert_eq!(blocks.len(), 3);
        let second = msgs.iter().rfind(|m| m["role"] == "assistant").unwrap();
        assert_eq!(second["content"][0]["type"], "redacted_thinking");
        assert_eq!(second["content"][1]["text"], "Done.");
        for m in msgs {
            let m = m.as_object().unwrap();
            assert!(!m.contains_key("reasoning_content"));
            assert!(!m.contains_key("thinking_blocks"));
        }
    }

    #[test]
    fn a_streamed_thinking_block_reaches_the_client_whole() {
        let mut n = AnthropicStreamNormalizer::new();
        n.convert(
            &json!({"type": "message_start", "message": {"id": "m", "model": "x"}}).to_string(),
        );
        let start = json!({"type": "content_block_start", "index": 0,
                           "content_block": {"type": "thinking", "thinking": "", "signature": ""}});
        assert!(n.convert(&start.to_string()).is_empty());
        let mut reasoning = String::new();
        for t in ["The ticket ", "is about C7."] {
            let e = json!({"type": "content_block_delta", "index": 0,
                           "delta": {"type": "thinking_delta", "thinking": t}});
            let out = n.convert(&e.to_string());
            let c: Value = serde_json::from_str(&out[0]).unwrap();
            reasoning.push_str(
                c["choices"][0]["delta"]["reasoning_content"]
                    .as_str()
                    .unwrap(),
            );
        }
        assert_eq!(reasoning, "The ticket is about C7.");
        let sig = json!({"type": "content_block_delta", "index": 0,
                         "delta": {"type": "signature_delta", "signature": "sig-1"}});
        assert!(n.convert(&sig.to_string()).is_empty());
        let out = n.convert(&json!({"type": "content_block_stop", "index": 0}).to_string());
        let c: Value = serde_json::from_str(&out[0]).unwrap();
        assert_eq!(
            c["choices"][0]["delta"]["thinking_blocks"][0],
            json!({"type": "thinking", "thinking": "The ticket is about C7.", "signature": "sig-1"})
        );
        // An ordinary text block closing emits nothing extra.
        n.convert(
            &json!({"type": "content_block_start", "index": 1,
                    "content_block": {"type": "text", "text": ""}})
            .to_string(),
        );
        assert!(
            n.convert(&json!({"type": "content_block_stop", "index": 1}).to_string())
                .is_empty()
        );
    }

    // Rule (A) — opus-4-7 strips temperature, regardless of thinking.

    #[test]
    fn anthropic_opus_4_7_strips_temperature_thinking_off() {
        let mut model = make_test_model("anthropic", "claude-opus-4-7");
        model.thinking_enabled = Some(false);
        let mut obj = serde_json::Map::new();
        obj.insert("messages".into(), json!([]));
        obj.insert("temperature".into(), json!(0.2));
        super::super::mark_injected(&mut obj, &["temperature"]);
        AnthropicAdapter
            .transform_request(&mut obj, &model)
            .unwrap();
        assert!(
            !obj.contains_key("temperature"),
            "Opus 4.7 deprecation: a default temperature is left out"
        );
        obj.insert("temperature".into(), json!(0.2));
        obj.remove(super::super::INJECTED_PARAMS_MARKER);
        assert_eq!(
            AnthropicAdapter
                .transform_request(&mut obj, &model)
                .unwrap_err()
                .param,
            "temperature",
            "the caller's temperature is refused"
        );
    }

    #[test]
    fn anthropic_opus_4_7_strips_temperature_thinking_on() {
        // Thinking on does NOT re-introduce temperature on Opus 4.7 —
        // rule (A) wins over rule (C)'s coerce-to-1.0 behaviour.
        let model = thinking_model();
        let mut obj = serde_json::Map::new();
        obj.insert("messages".into(), json!([]));
        obj.insert("temperature".into(), json!(0.2));
        super::super::mark_injected(&mut obj, &["temperature"]);
        AnthropicAdapter
            .transform_request(&mut obj, &model)
            .unwrap();
        assert!(
            !obj.contains_key("temperature"),
            "Opus 4.7: rule (A) strip wins over rule (C) coercion"
        );
    }

    // Rule (B) — Claude 4.x rejects temperature + top_p together.

    #[test]
    fn anthropic_sonnet_4_6_takes_temperature_or_top_p_not_both() {
        let mut model = make_test_model("anthropic", "claude-sonnet-4-6");
        model.thinking_enabled = Some(false);
        let both = |injected: &[&str]| {
            let mut obj = serde_json::Map::new();
            obj.insert("messages".into(), json!([]));
            obj.insert("temperature".into(), json!(0.2));
            obj.insert("top_p".into(), json!(0.9));
            super::super::mark_injected(&mut obj, injected);
            obj
        };
        // A default top_p gives way to the caller's temperature.
        let mut obj = both(&["top_p"]);
        AnthropicAdapter
            .transform_request(&mut obj, &model)
            .unwrap();
        assert_eq!(obj.get("temperature"), Some(&json!(0.2)));
        assert!(!obj.contains_key("top_p"));
        // A default temperature gives way to the caller's top_p.
        let mut obj = both(&["temperature"]);
        AnthropicAdapter
            .transform_request(&mut obj, &model)
            .unwrap();
        assert_eq!(obj.get("top_p"), Some(&json!(0.9)));
        assert!(!obj.contains_key("temperature"));
        // Both the caller's: refused, not one quietly chosen.
        let mut obj = both(&[]);
        let err = AnthropicAdapter
            .transform_request(&mut obj, &model)
            .unwrap_err();
        assert_eq!(err.param, "top_p");
    }

    #[test]
    fn anthropic_haiku_4_5_keeps_top_p_when_temperature_absent() {
        // Without temperature, top_p is fine on its own — rule (B)
        // only fires when both are present.
        let mut model = make_test_model("anthropic", "claude-haiku-4-5");
        model.thinking_enabled = Some(false);
        let mut obj = serde_json::Map::new();
        obj.insert("messages".into(), json!([]));
        obj.insert("top_p".into(), json!(0.9));
        AnthropicAdapter
            .transform_request(&mut obj, &model)
            .unwrap();
        assert_eq!(obj.get("top_p"), Some(&json!(0.9)));
    }

    // Rule (C) — thinking on coerces temperature to 1.0 + strips top_p.

    #[test]
    fn anthropic_sonnet_4_6_thinking_coerces_temperature() {
        // Sonnet 4.6 with thinking on: temperature is coerced to 1.0
        // (not stripped — Opus 4.7 is the only model where rule (A)
        // strips). top_p goes away regardless.
        let mut model = make_test_model("anthropic", "claude-sonnet-4-6");
        model.thinking_enabled = Some(true);
        let mut obj = serde_json::Map::new();
        obj.insert("messages".into(), json!([]));
        obj.insert("temperature".into(), json!(0.2));
        obj.insert("top_p".into(), json!(0.9));
        super::super::mark_injected(&mut obj, &["temperature", "top_p"]);
        AnthropicAdapter
            .transform_request(&mut obj, &model)
            .unwrap();
        assert!(
            !obj.contains_key("temperature"),
            "defaults give way to thinking"
        );
        assert!(!obj.contains_key("top_p"));

        // The caller's temperature of 1 is the default: left out.
        let mut obj = serde_json::Map::new();
        obj.insert("messages".into(), json!([]));
        obj.insert("temperature".into(), json!(1.0));
        AnthropicAdapter
            .transform_request(&mut obj, &model)
            .unwrap();
        assert!(!obj.contains_key("temperature"));
    }

    #[test]
    fn anthropic_thinking_enabled_strips_top_p() {
        let model = thinking_model();
        let mut obj = serde_json::Map::new();
        obj.insert("messages".into(), json!([]));
        obj.insert("top_p".into(), json!(0.9));
        assert_eq!(
            AnthropicAdapter
                .transform_request(&mut obj, &model)
                .unwrap_err()
                .param,
            "top_p",
            "the caller's top_p with thinking is refused"
        );
        let mut obj = serde_json::Map::new();
        obj.insert("messages".into(), json!([]));
        obj.insert("top_p".into(), json!(0.9));
        super::super::mark_injected(&mut obj, &["top_p"]);
        AnthropicAdapter
            .transform_request(&mut obj, &model)
            .unwrap();
        assert!(!obj.contains_key("top_p"));
    }

    // Negative tests — Claude 3.x and thinking-off paths must stay inert.

    #[test]
    fn anthropic_claude3_is_fully_inert() {
        // Claude 3.x predates all three rules. With thinking off,
        // temperature and top_p survive the adapter untouched.
        let mut model = make_test_model("anthropic", "claude-3-5-sonnet-20240620");
        model.thinking_enabled = Some(false);
        let mut obj = serde_json::Map::new();
        obj.insert("messages".into(), json!([]));
        obj.insert("temperature".into(), json!(0.2));
        obj.insert("top_p".into(), json!(0.9));
        AnthropicAdapter
            .transform_request(&mut obj, &model)
            .unwrap();
        assert_eq!(obj.get("temperature"), Some(&json!(0.2)));
        assert_eq!(obj.get("top_p"), Some(&json!(0.9)));
        assert!(!obj.contains_key("thinking"));
    }

    #[test]
    fn anthropic_thinking_disabled_does_not_inject_thinking_block() {
        // Even on Claude 4.x where rules (A)/(B) trigger, an off
        // thinking flag must NOT add the thinking block.
        let mut model = make_test_model("anthropic", "claude-opus-4-6");
        model.thinking_enabled = Some(false);
        let mut obj = serde_json::Map::new();
        obj.insert("messages".into(), json!([]));
        AnthropicAdapter
            .transform_request(&mut obj, &model)
            .unwrap();
        assert!(!obj.contains_key("thinking"));
    }

    #[test]
    fn anthropic_thinking_enabled_preserves_caller_thinking_block() {
        // If the caller already specified a `thinking` block (e.g. with a
        // custom budget_tokens), the adapter must not stomp on it — the
        // request body wins over the model-row default.
        let model = thinking_model();
        let mut obj = serde_json::Map::new();
        obj.insert("messages".into(), json!([]));
        obj.insert(
            "thinking".into(),
            json!({ "type": "enabled", "budget_tokens": 25_000 }),
        );
        AnthropicAdapter
            .transform_request(&mut obj, &model)
            .unwrap();
        assert_eq!(
            obj.get("thinking")
                .unwrap()
                .get("budget_tokens")
                .and_then(|v| v.as_i64()),
            Some(25_000),
        );
    }

    // -----------------------------------------------------------------------
    // Tool-result round-trip — agent skill / MCP-tool follow-up
    // -----------------------------------------------------------------------
    //
    // Skill execution from the portal goes:
    //   1. User asks LLM something
    //   2. LLM responds with `tool_calls` (assistant message)
    //   3. Portal executes the MCP tool / skill
    //   4. Portal sends a follow-up chat completion containing
    //      `[{role: "user"}, {role: "assistant", tool_calls: [...]},
    //        {role: "tool", tool_call_id: "...", content: "<result>"}]`
    //   5. LLM synthesises a final answer using the tool result
    //
    // Step 4 is where Anthropic differs hard from OpenAI: Anthropic
    // does not accept `role: "tool"` messages. The adapter must:
    //   * Convert `assistant.tool_calls` into a `tool_use` content
    //     block on the assistant message.
    //   * Convert `role: "tool"` into `role: "user"` with a
    //     `tool_result` content block carrying the *same*
    //     `tool_use_id` and the result text.
    //
    // If the conversion drops the tool_result content, the LLM never
    // sees the skill's output and either hangs or hallucinates a
    // response that ignores the data — exactly the symptom flagged in
    // the agent-skill follow-up regression. These tests pin the wire
    // shape so that regression can never reach prod silently.

    #[test]
    fn anthropic_tool_role_message_becomes_user_with_tool_result_block() {
        let model = make_test_model("anthropic", "claude-opus-4-7");
        let mut obj = serde_json::Map::new();
        obj.insert(
            "messages".into(),
            json!([
                { "role": "user", "content": "What's the weather in Stockholm?" },
                {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [{
                        "id": "call_abc123",
                        "type": "function",
                        "function": {
                            "name": "get_weather",
                            "arguments": "{\"city\":\"Stockholm\"}"
                        }
                    }]
                },
                {
                    "role": "tool",
                    "tool_call_id": "call_abc123",
                    "content": "[Server: weather-mcp]\n7°C, partly cloudy"
                },
            ]),
        );
        AnthropicAdapter
            .transform_request(&mut obj, &model)
            .unwrap();

        let msgs = obj
            .get("messages")
            .and_then(|m| m.as_array())
            .expect("messages still present after transform");

        // After the transform and the same-role merge, the
        // sequence is: user (original prompt) / assistant
        // (tool_use block) / user (tool_result block).
        assert_eq!(
            msgs.len(),
            3,
            "expected 3 messages after transform, got {msgs:#?}"
        );

        // Assistant message must carry the tool_use block with the
        // *original* call id — the tool_result references it later.
        let assistant = &msgs[1];
        assert_eq!(
            assistant.get("role").and_then(|r| r.as_str()),
            Some("assistant")
        );
        let assistant_blocks = assistant
            .get("content")
            .and_then(|c| c.as_array())
            .expect("assistant content must be a content-block array");
        let tool_use = assistant_blocks
            .iter()
            .find(|b| b.get("type").and_then(|t| t.as_str()) == Some("tool_use"))
            .expect("assistant must contain a tool_use block");
        assert_eq!(
            tool_use.get("id").and_then(|v| v.as_str()),
            Some("call_abc123")
        );
        assert_eq!(
            tool_use.get("name").and_then(|v| v.as_str()),
            Some("get_weather")
        );
        assert_eq!(
            tool_use.get("input"),
            Some(&json!({"city": "Stockholm"})),
            "tool_use.input must be the parsed arguments object",
        );

        // Tool message must have become a user message with a
        // tool_result block that:
        //   - references the same tool_use_id, AND
        //   - preserves the tool's output content verbatim. If either
        //     drops, the LLM can't tie the result back to the call
        //     and won't synthesise a response that uses the data.
        let tool_followup = &msgs[2];
        assert_eq!(
            tool_followup.get("role").and_then(|r| r.as_str()),
            Some("user"),
            "role:tool must be remapped to role:user for Anthropic",
        );
        let followup_blocks = tool_followup
            .get("content")
            .and_then(|c| c.as_array())
            .expect("user follow-up must have content-block array, not a string");
        let tool_result = followup_blocks
            .iter()
            .find(|b| b.get("type").and_then(|t| t.as_str()) == Some("tool_result"))
            .expect("follow-up must contain a tool_result block");
        assert_eq!(
            tool_result.get("tool_use_id").and_then(|v| v.as_str()),
            Some("call_abc123"),
            "tool_use_id must match the assistant's tool_use.id",
        );
        let result_text = tool_result
            .get("content")
            .and_then(|v| v.as_str())
            .expect("tool_result.content must be a string");
        assert!(
            result_text.contains("7°C, partly cloudy"),
            "tool result content must be preserved end-to-end; got: {result_text}",
        );
        assert!(
            result_text.contains("[Server: weather-mcp]"),
            "server attribution must survive the transform",
        );
    }

    #[test]
    fn anthropic_tool_result_content_object_serialises_verbatim() {
        // Some MCP tools return JSON; the portal flattens it before
        // sending, but as a defence the adapter should still preserve
        // whatever it gets — never drop the tool's output silently.
        let model = make_test_model("anthropic", "claude-sonnet-4-6");
        let mut obj = serde_json::Map::new();
        obj.insert(
            "messages".into(),
            json!([
                {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [{
                        "id": "call_xyz",
                        "type": "function",
                        "function": { "name": "lookup", "arguments": "{}" }
                    }]
                },
                {
                    "role": "tool",
                    "tool_call_id": "call_xyz",
                    "content": "{\"items\":[1,2,3]}"
                },
            ]),
        );
        AnthropicAdapter
            .transform_request(&mut obj, &model)
            .unwrap();

        let msgs = obj.get("messages").and_then(|m| m.as_array()).unwrap();
        let last = msgs.last().unwrap();
        let blocks = last.get("content").and_then(|c| c.as_array()).unwrap();
        let tool_result = blocks
            .iter()
            .find(|b| b.get("type").and_then(|t| t.as_str()) == Some("tool_result"))
            .expect("tool_result block missing");
        let s = tool_result
            .get("content")
            .and_then(|v| v.as_str())
            .expect("tool_result.content must be a string");
        assert!(
            s.contains("\"items\""),
            "JSON-shape tool result must survive verbatim; got: {s}",
        );
    }

    #[test]
    fn anthropic_tool_result_empty_content_does_not_crash() {
        // Edge case: tool returned no content (rare but observed when
        // a skill exits with success but empty stdout). We still want
        // a well-formed tool_result block referencing the tool_use_id
        // so the LLM can at least acknowledge the call.
        let model = make_test_model("anthropic", "claude-haiku-4-5");
        let mut obj = serde_json::Map::new();
        obj.insert(
            "messages".into(),
            json!([
                {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [{
                        "id": "call_empty",
                        "type": "function",
                        "function": { "name": "noop", "arguments": "{}" }
                    }]
                },
                {
                    "role": "tool",
                    "tool_call_id": "call_empty",
                    "content": ""
                },
            ]),
        );
        AnthropicAdapter
            .transform_request(&mut obj, &model)
            .unwrap();
        let msgs = obj.get("messages").and_then(|m| m.as_array()).unwrap();
        let last = msgs.last().unwrap();
        assert_eq!(last.get("role").and_then(|r| r.as_str()), Some("user"));
        let blocks = last.get("content").and_then(|c| c.as_array()).unwrap();
        let tool_result = blocks
            .iter()
            .find(|b| b.get("type").and_then(|t| t.as_str()) == Some("tool_result"))
            .expect("empty tool_result block must still exist");
        assert_eq!(
            tool_result.get("tool_use_id").and_then(|v| v.as_str()),
            Some("call_empty"),
        );
    }
}

// ===========================================================================
// OpenAI-compat shape conformance — Anthropic→OpenAI adapter
// ===========================================================================
//
// Every Claude response that reaches our `/v1/proxy/llm/chat/completions`
// endpoint passes through `normalize_response` (non-streaming) or
// `AnthropicStreamNormalizer::convert` (streaming). These are the
// highest-traffic OpenAI-shape emitters in the whole gateway.
//
// These tests pin the shape contract downstream SDKs rely on
// (openai-python, openai-node, LangChain). They sit alongside
// the happy-path tests above and exist specifically to catch silent
// drift — e.g., a field accidentally renamed to Anthropic's naming,
// snake_case → camelCase mixups, or streaming chunks that acquire a
// non-streaming `message` key.
//
// Reference: https://platform.openai.com/docs/api-reference/chat

#[cfg(test)]
mod openai_compat_conformance {
    use super::*;
    use serde_json::json;

    // ---- normalize_response (non-streaming) -------------------------------

    fn normalize(body: Value) -> Value {
        let adapter = AnthropicAdapter;
        let mut b = body;
        adapter.normalize_response(&mut b).unwrap();
        b
    }

    fn minimal_anthropic_response() -> Value {
        json!({
            "id": "msg_xyz",
            "type": "message",
            "role": "assistant",
            "content": [{"type": "text", "text": "hello"}],
            "model": "claude-3-opus-20240229",
            "stop_reason": "end_turn",
            "usage": {"input_tokens": 10, "output_tokens": 5}
        })
    }

    #[test]
    fn normalized_has_all_documented_top_level_fields() {
        let out = normalize(minimal_anthropic_response());
        for key in ["id", "object", "created", "model", "choices", "usage"] {
            assert!(
                out.get(key).is_some(),
                "missing top-level `{key}` in {out:#}"
            );
        }
    }

    #[test]
    fn normalized_object_field_is_literal_chat_completion() {
        // SDKs dispatch on this. Off-by-one letter breaks every SDK.
        let out = normalize(minimal_anthropic_response());
        assert_eq!(out["object"], "chat.completion");
    }

    #[test]
    fn normalized_id_carries_chatcmpl_prefix() {
        // Telemetry aggregators bucket by the `chatcmpl-` prefix. The
        // adapter re-wraps Anthropic's `msg_XXX` id as
        // `chatcmpl-msg_XXX` to keep that grouping honest.
        let out = normalize(minimal_anthropic_response());
        let id = out["id"].as_str().unwrap();
        assert!(
            id.starts_with("chatcmpl-"),
            "id `{id}` must start with `chatcmpl-`",
        );
    }

    #[test]
    fn normalized_created_is_unix_seconds_integer() {
        // OpenAI emits created as integer seconds. Not ms, not an
        // ISO string. Clients use it for latency accounting.
        let out = normalize(minimal_anthropic_response());
        let created = out["created"].as_i64().expect("created is integer");
        // Sanity: must be in the last decade, not in the future more
        // than a minute.
        let now = brutor_time::UtcDateTime::now().unix_seconds();
        assert!(
            created > 1_600_000_000 && created <= now + 60,
            "created `{created}` out of plausible range (now={now})",
        );
    }

    #[test]
    fn normalized_choice_has_all_documented_fields() {
        let out = normalize(minimal_anthropic_response());
        let choice = &out["choices"][0];
        for key in ["index", "message", "finish_reason"] {
            assert!(
                choice.get(key).is_some(),
                "missing choice.{key} in {choice:#}",
            );
        }
    }

    #[test]
    fn normalized_message_role_is_assistant() {
        let out = normalize(minimal_anthropic_response());
        assert_eq!(out["choices"][0]["message"]["role"], "assistant");
    }

    #[test]
    fn normalized_usage_uses_openai_token_field_names() {
        // Critical drift guard: adapter must rename
        // input_tokens→prompt_tokens, output_tokens→completion_tokens,
        // AND compute total_tokens. Leaking Anthropic names makes
        // billing dashboards read 0.
        let out = normalize(minimal_anthropic_response());
        let usage = &out["usage"];
        assert_eq!(usage["prompt_tokens"], 10);
        assert_eq!(usage["completion_tokens"], 5);
        assert_eq!(usage["total_tokens"], 15);
        assert!(
            usage.get("input_tokens").is_none(),
            "leaked Anthropic field"
        );
        assert!(
            usage.get("output_tokens").is_none(),
            "leaked Anthropic field"
        );
    }

    #[test]
    fn normalized_tool_use_emits_openai_tool_calls_shape() {
        // The tool_use → tool_calls conversion is the sharpest part
        // of this path. Fields that must be present and correctly named.
        let out = normalize(json!({
            "id": "msg_1",
            "type": "message",
            "role": "assistant",
            "content": [{
                "type": "tool_use",
                "id": "toolu_01ABC",
                "name": "get_weather",
                "input": {"city": "Oslo"}
            }],
            "model": "claude-3-opus",
            "stop_reason": "tool_use",
            "usage": {"input_tokens": 5, "output_tokens": 2}
        }));
        let msg = &out["choices"][0]["message"];
        let tool_calls = msg["tool_calls"].as_array().expect("tool_calls is array");
        assert_eq!(tool_calls.len(), 1);
        let tc = &tool_calls[0];
        assert_eq!(tc["id"], "toolu_01ABC");
        assert_eq!(tc["type"], "function");
        assert_eq!(tc["function"]["name"], "get_weather");
        // OpenAI spec: function.arguments is a JSON-encoded string
        // (not an object). Clients parse it themselves.
        let args = tc["function"]["arguments"]
            .as_str()
            .expect("arguments must be a string, not an object");
        let parsed: Value = serde_json::from_str(args).unwrap();
        assert_eq!(parsed, json!({"city": "Oslo"}));
    }

    #[test]
    fn normalized_tool_calls_index_is_sequential() {
        // Each tool_call carries an `index` that SDKs use to stitch
        // streamed chunks back together (even though this is the
        // non-streaming path, the field must be present).
        let out = normalize(json!({
            "id": "msg_1",
            "type": "message",
            "role": "assistant",
            "content": [
                {"type": "tool_use", "id": "t1", "name": "a", "input": {}},
                {"type": "tool_use", "id": "t2", "name": "b", "input": {}}
            ],
            "model": "claude-3-opus",
            "stop_reason": "tool_use",
            "usage": {"input_tokens": 1, "output_tokens": 1}
        }));
        let tcs = out["choices"][0]["message"]["tool_calls"]
            .as_array()
            .unwrap();
        assert_eq!(tcs[0]["index"], 0);
        assert_eq!(tcs[1]["index"], 1);
    }

    #[test]
    fn normalized_content_is_null_when_only_tool_calls() {
        // OpenAI spec: message.content is `null` (not empty string)
        // when the assistant returns only tool_calls. SDKs rely on
        // the null to know there's no textual reply.
        let out = normalize(json!({
            "id": "msg_1",
            "type": "message",
            "role": "assistant",
            "content": [{"type": "tool_use", "id": "t1", "name": "a", "input": {}}],
            "model": "claude-3-opus",
            "stop_reason": "tool_use",
            "usage": {"input_tokens": 1, "output_tokens": 1}
        }));
        assert_eq!(
            out["choices"][0]["message"]["content"],
            Value::Null,
            "pure tool_use replies must carry null content",
        );
    }

    #[test]
    fn normalized_no_snake_to_camel_drift() {
        let out = normalize(minimal_anthropic_response());
        let s = serde_json::to_string(&out).unwrap();
        for camel in [
            "finishReason",
            "promptTokens",
            "completionTokens",
            "totalTokens",
            "toolCalls",
        ] {
            assert!(
                !s.contains(camel),
                "response leaked camelCase `{camel}`: {s}"
            );
        }
    }

    #[test]
    fn normalized_no_anthropic_field_leakage() {
        // No top-level keys from the Anthropic shape should survive
        // (stop_reason, stop_sequence, content array, type, etc.).
        let out = normalize(minimal_anthropic_response());
        for leak in ["type", "stop_reason", "stop_sequence"] {
            assert!(
                out.get(leak).is_none(),
                "Anthropic field `{leak}` leaked into OpenAI-shape output: {out:#}",
            );
        }
        // And content must not be at the top level — it moved to
        // choices[].message.content.
        assert!(
            !out["content"].is_array(),
            "Anthropic top-level content leaked"
        );
    }

    #[test]
    fn normalize_is_no_op_for_non_message_bodies() {
        // If upstream returned an error body or a different type, we
        // must not mangle it. The adapter should see `type != "message"`
        // and return without mutation so the error can bubble up cleanly.
        let untouched = json!({
            "type": "error",
            "error": {"type": "invalid_request_error", "message": "bad"}
        });
        let out = normalize(untouched.clone());
        assert_eq!(out, untouched, "non-message body must not be transformed");
    }

    // ---- AnthropicStreamNormalizer ---------------------------------------
    //
    // The normalizer is stateful. Each test constructs a fresh one
    // and feeds it a realistic sequence of Anthropic SSE events.

    fn collect(norm: &mut AnthropicStreamNormalizer, events: &[&str]) -> Vec<Value> {
        let mut out = Vec::new();
        for e in events {
            for chunk_str in norm.convert(e) {
                out.push(serde_json::from_str(&chunk_str).unwrap());
            }
        }
        out
    }

    #[test]
    fn stream_message_start_chunk_has_all_openai_fields() {
        let mut n = AnthropicStreamNormalizer::new();
        let chunks = collect(
            &mut n,
            &[
                r#"{"type":"message_start","message":{"id":"msg_abc","model":"claude-3-opus","usage":{"input_tokens":10}}}"#,
            ],
        );
        assert_eq!(chunks.len(), 1);
        let c = &chunks[0];
        for key in ["id", "object", "created", "model", "choices"] {
            assert!(c.get(key).is_some(), "message_start missing `{key}`: {c}");
        }
        assert_eq!(c["object"], "chat.completion.chunk");
        assert_eq!(c["model"], "claude-3-opus");
    }

    #[test]
    fn stream_message_start_first_chunk_carries_role_delta() {
        // OpenAI convention: the first streaming chunk carries
        // `delta: {"role": "assistant", ...}` so SDKs know which
        // turn they're consuming. Subsequent chunks have no role.
        let mut n = AnthropicStreamNormalizer::new();
        let chunks = collect(
            &mut n,
            &[r#"{"type":"message_start","message":{"id":"m","model":"c"}}"#],
        );
        let delta = &chunks[0]["choices"][0]["delta"];
        assert_eq!(delta["role"], "assistant");
    }

    #[test]
    fn stream_chunk_carries_delta_not_message() {
        // Drift guard: streaming chunks never have `message`. If
        // someone copies the non-streaming shape into the stream path,
        // SDKs silently render nothing.
        let mut n = AnthropicStreamNormalizer::new();
        let chunks = collect(
            &mut n,
            &[r#"{"type":"message_start","message":{"id":"m","model":"c"}}"#],
        );
        let choice = &chunks[0]["choices"][0];
        assert!(choice.get("delta").is_some(), "chunk must have delta");
        assert!(
            choice.get("message").is_none(),
            "chunk must NOT have message (that's for non-streaming)",
        );
    }

    #[test]
    fn stream_text_delta_emits_content_chunk() {
        let mut n = AnthropicStreamNormalizer::new();
        // message_start to seed id/model, then a text delta
        let chunks = collect(
            &mut n,
            &[
                r#"{"type":"message_start","message":{"id":"m","model":"c"}}"#,
                r#"{"type":"content_block_delta","delta":{"type":"text_delta","text":"hello"}}"#,
            ],
        );
        // Second chunk carries the text in choices[0].delta.content.
        assert_eq!(chunks[1]["choices"][0]["delta"]["content"], "hello");
        assert_eq!(chunks[1]["object"], "chat.completion.chunk");
    }

    #[test]
    fn stream_message_delta_carries_finish_reason_and_usage() {
        // On message_delta we emit a chunk with finish_reason set,
        // plus usage. OpenAI streams the final usage on the terminal
        // chunk (with stream_options).
        let mut n = AnthropicStreamNormalizer::new();
        let chunks = collect(
            &mut n,
            &[
                r#"{"type":"message_start","message":{"id":"m","model":"c"}}"#,
                r#"{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"input_tokens":10,"output_tokens":5}}"#,
            ],
        );
        let last = chunks.last().unwrap();
        assert_eq!(last["choices"][0]["finish_reason"], "stop");
        let usage = &last["usage"];
        assert_eq!(usage["prompt_tokens"], 10);
        assert_eq!(usage["completion_tokens"], 5);
        assert_eq!(usage["total_tokens"], 15);
        // Must NOT leak Anthropic naming in the final usage chunk.
        assert!(usage.get("input_tokens").is_none());
        assert!(usage.get("output_tokens").is_none());
    }

    #[test]
    fn stream_stop_reason_mapping_matches_non_streaming_path() {
        // The mapping table must be identical to normalize_response.
        // Different mappings between paths would mean the same
        // Claude request, streamed or not, produces different
        // finish_reasons — a fun bug to debug.
        let cases = [
            ("end_turn", "stop"),
            ("stop_sequence", "stop"),
            ("max_tokens", "length"),
            ("tool_use", "tool_calls"),
        ];
        for (anthropic, openai) in cases {
            let mut n = AnthropicStreamNormalizer::new();
            let chunks = collect(
                &mut n,
                &[
                    r#"{"type":"message_start","message":{"id":"m","model":"c"}}"#,
                    &format!(
                        r#"{{"type":"message_delta","delta":{{"stop_reason":"{anthropic}"}}}}"#
                    ),
                ],
            );
            let last = chunks.last().unwrap();
            assert_eq!(
                last["choices"][0]["finish_reason"], openai,
                "`{anthropic}` must map to `{openai}`",
            );
        }
    }

    #[test]
    fn stream_tool_use_content_block_start_emits_tool_call_delta() {
        let mut n = AnthropicStreamNormalizer::new();
        let chunks = collect(
            &mut n,
            &[
                r#"{"type":"message_start","message":{"id":"m","model":"c"}}"#,
                r#"{"type":"content_block_start","content_block":{"type":"tool_use","id":"toolu_1","name":"weather"}}"#,
            ],
        );
        let tc_chunk = chunks.last().unwrap();
        let tool_calls = tc_chunk["choices"][0]["delta"]["tool_calls"]
            .as_array()
            .expect("tool_calls on delta");
        let tc = &tool_calls[0];
        assert_eq!(tc["index"], 0);
        assert_eq!(tc["id"], "toolu_1");
        assert_eq!(tc["type"], "function");
        assert_eq!(tc["function"]["name"], "weather");
        assert_eq!(tc["function"]["arguments"], "");
    }

    #[test]
    fn stream_input_json_delta_streams_argument_chunks() {
        // Streaming tool calls accumulate arguments via
        // `input_json_delta` — each chunk's `partial_json` is an
        // append-only string piece. SDKs stitch them together.
        //
        // Sequence expected:
        //   1. content_block_start  → `{arguments: ""}`  (init; SDK needs this)
        //   2. input_json_delta #1  → `{arguments: "{\"x\":"}`
        //   3. input_json_delta #2  → `{arguments: "1}"}`
        let mut n = AnthropicStreamNormalizer::new();
        let chunks = collect(
            &mut n,
            &[
                r#"{"type":"message_start","message":{"id":"m","model":"c"}}"#,
                r#"{"type":"content_block_start","content_block":{"type":"tool_use","id":"t","name":"f"}}"#,
                r#"{"type":"content_block_delta","delta":{"type":"input_json_delta","partial_json":"{\"x\":"}}"#,
                r#"{"type":"content_block_delta","delta":{"type":"input_json_delta","partial_json":"1}"}}"#,
            ],
        );
        // All chunks that carry a tool_calls arguments field.
        let arg_chunks: Vec<&Value> = chunks
            .iter()
            .filter(|c| {
                c["choices"][0]["delta"]["tool_calls"][0]["function"]
                    .get("arguments")
                    .is_some()
            })
            .collect();
        // Init chunk + two delta chunks = 3. Dropping the init breaks
        // openai-python's tool-call accumulator.
        assert_eq!(arg_chunks.len(), 3, "expected init + 2 delta chunks");
        assert_eq!(
            arg_chunks[0]["choices"][0]["delta"]["tool_calls"][0]["function"]["arguments"], "",
            "content_block_start must seed an empty arguments field",
        );
        assert_eq!(
            arg_chunks[1]["choices"][0]["delta"]["tool_calls"][0]["function"]["arguments"],
            "{\"x\":",
        );
        assert_eq!(
            arg_chunks[2]["choices"][0]["delta"]["tool_calls"][0]["function"]["arguments"],
            "1}",
        );
        // Concatenation yields valid JSON.
        let joined: String = arg_chunks
            .iter()
            .map(|c| {
                c["choices"][0]["delta"]["tool_calls"][0]["function"]["arguments"]
                    .as_str()
                    .unwrap()
                    .to_string()
            })
            .collect();
        let parsed: Value = serde_json::from_str(&joined).expect("concatenated args parse");
        assert_eq!(parsed, json!({"x": 1}));
    }

    #[test]
    fn stream_thinking_delta_is_reasoning_not_content() {
        // Thinking used to be dropped, which lost it for the client AND the
        // audit row. It travels as `reasoning_content`, the field
        // OpenAI-shaped clients and the rest of the proxy read for reasoning,
        // and never as `content`: it is not the answer.
        let mut n = AnthropicStreamNormalizer::new();
        let chunks = collect(
            &mut n,
            &[
                r#"{"type":"message_start","message":{"id":"m","model":"c"}}"#,
                r#"{"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":""}}"#,
                r#"{"type":"content_block_delta","delta":{"type":"thinking_delta","thinking":"hmm"}}"#,
            ],
        );
        assert_eq!(chunks.len(), 2);
        let delta = &chunks[1]["choices"][0]["delta"];
        assert_eq!(delta["reasoning_content"], "hmm");
        assert!(delta.get("content").is_none());
    }

    // ---- blocks the provider ran itself (server tools) ---------------------

    fn web_search_response() -> Value {
        json!({
            "id": "msg_ws",
            "type": "message",
            "role": "assistant",
            "model": "claude-opus-5-5",
            "content": [
                {"type": "server_tool_use", "id": "srvtoolu_1", "name": "web_search",
                 "input": {"query": "brutor"}},
                {"type": "web_search_tool_result", "tool_use_id": "srvtoolu_1",
                 "content": [{"type": "web_search_result", "url": "https://example.com/a",
                              "title": "A page", "encrypted_content": "enc-1", "page_age": null}]},
                {"type": "text", "text": "Brutor ",},
                {"type": "text", "text": "governs agents.",
                 "citations": [{"type": "web_search_result_location", "url": "https://example.com/a",
                                "title": "A page", "encrypted_index": "ei-1",
                                "cited_text": "Brutor governs agents"}]}
            ],
            "stop_reason": "end_turn",
            "usage": {"input_tokens": 10, "output_tokens": 5}
        })
    }

    /// The server tool's call and its result come back in the order the
    /// provider sent them, beside the answer, and are not client tool calls.
    #[test]
    fn server_tool_blocks_are_carried_not_dropped() {
        let out = normalize(web_search_response());
        let message = &out["choices"][0]["message"];
        assert_eq!(message["content"], "Brutor governs agents.");
        assert!(message.get("tool_calls").is_none(), "{message}");
        let blocks = message["server_tool_blocks"]
            .as_array()
            .expect("server_tool_blocks");
        assert_eq!(blocks.len(), 2);
        assert_eq!(blocks[0]["type"], "server_tool_use");
        assert_eq!(blocks[0]["input"]["query"], "brutor");
        assert_eq!(blocks[1]["type"], "web_search_tool_result");
        assert_eq!(blocks[1]["content"][0]["encrypted_content"], "enc-1");
        assert_eq!(out["choices"][0]["finish_reason"], "stop");
    }

    /// A citation is an annotation over the text it is attached to.
    #[test]
    fn text_citations_become_annotations() {
        let out = normalize(web_search_response());
        let annotations = out["choices"][0]["message"]["annotations"]
            .as_array()
            .expect("annotations");
        assert_eq!(annotations.len(), 1);
        let a = &annotations[0];
        assert_eq!(a["type"], "url_citation");
        assert_eq!(a["url_citation"]["url"], "https://example.com/a");
        assert_eq!(a["url_citation"]["title"], "A page");
        assert_eq!(a["url_citation"]["start_index"], 7);
        assert_eq!(a["url_citation"]["end_index"], 22);
    }

    /// A content block of a kind the gateway does not know is refused, never
    /// dropped from the answer.
    #[test]
    fn an_unknown_content_block_is_refused() {
        let mut body = minimal_anthropic_response();
        body["content"]
            .as_array_mut()
            .unwrap()
            .push(json!({"type": "some_future_block", "data": "x"}));
        let err = AnthropicAdapter.normalize_response(&mut body).unwrap_err();
        assert!(err.0.contains("some_future_block"), "{err}");
    }

    /// Streamed: the server tool's call is assembled and sent whole when its
    /// block ends, as a server tool block and never as a client tool call;
    /// its result block likewise.
    #[test]
    fn stream_server_tool_blocks_are_carried_not_tool_calls() {
        let mut n = AnthropicStreamNormalizer::new();
        let chunks = collect(
            &mut n,
            &[
                r#"{"type":"message_start","message":{"id":"m","model":"c"}}"#,
                r#"{"type":"content_block_start","index":0,"content_block":{"type":"server_tool_use","id":"srvtoolu_1","name":"web_search","input":{}}}"#,
                r#"{"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":"{\"query\":"}}"#,
                r#"{"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":"\"brutor\"}"}}"#,
                r#"{"type":"content_block_stop","index":0}"#,
                r#"{"type":"content_block_start","index":1,"content_block":{"type":"web_search_tool_result","tool_use_id":"srvtoolu_1","content":[{"type":"web_search_result","url":"https://example.com/a","title":"A page","encrypted_content":"enc-1"}]}}"#,
                r#"{"type":"content_block_stop","index":1}"#,
                r#"{"type":"content_block_start","index":2,"content_block":{"type":"text","text":""}}"#,
                r#"{"type":"content_block_delta","index":2,"delta":{"type":"citations_delta","citation":{"type":"web_search_result_location","url":"https://example.com/a","title":"A page","encrypted_index":"ei-1","cited_text":"x"}}}"#,
                r#"{"type":"content_block_delta","index":2,"delta":{"type":"text_delta","text":"Brutor governs."}}"#,
                r#"{"type":"content_block_stop","index":2}"#,
            ],
        );
        let all = serde_json::to_string(&chunks).unwrap();
        assert!(!all.contains("tool_calls"), "{all}");
        let blocks: Vec<&Value> = chunks
            .iter()
            .filter_map(|c| c["choices"][0]["delta"].get("server_tool_blocks"))
            .flat_map(|b| b.as_array().unwrap().iter())
            .collect();
        assert_eq!(blocks.len(), 2, "{all}");
        assert_eq!(blocks[0]["type"], "server_tool_use");
        assert_eq!(blocks[0]["input"], json!({"query": "brutor"}));
        assert_eq!(blocks[1]["type"], "web_search_tool_result");
        let annotations: Vec<&Value> = chunks
            .iter()
            .filter_map(|c| c["choices"][0]["delta"].get("annotations"))
            .flat_map(|b| b.as_array().unwrap().iter())
            .collect();
        assert_eq!(annotations.len(), 1, "{all}");
        assert_eq!(annotations[0]["url_citation"]["start_index"], 0);
        assert_eq!(annotations[0]["url_citation"]["end_index"], 15);
    }

    /// Streamed: a content block of a kind the gateway does not know ends the
    /// stream with an error.
    #[test]
    fn stream_unknown_content_block_is_refused() {
        let mut n = AnthropicStreamNormalizer::new();
        let chunks = collect(
            &mut n,
            &[
                r#"{"type":"message_start","message":{"id":"m","model":"c"}}"#,
                r#"{"type":"content_block_start","index":0,"content_block":{"type":"some_future_block"}}"#,
            ],
        );
        let last = chunks.last().unwrap();
        assert_eq!(
            last["error"]["code"],
            crate::services::llm_adapter::UNMAPPABLE_RESPONSE_CODE
        );
    }

    /// The blocks a client sends back go to the provider in the assistant
    /// turn, after its thinking and before its text.
    #[test]
    fn server_tool_blocks_are_replayed_into_the_assistant_turn() {
        let model = crate::services::llm_adapter::make_test_model("anthropic", "claude-opus-5-5");
        let mut obj = serde_json::Map::new();
        obj.insert("max_tokens".into(), json!(100));
        obj.insert(
            "messages".into(),
            json!([
                {"role": "user", "content": "search"},
                {"role": "assistant", "content": "Brutor governs agents.",
                 "server_tool_blocks": [
                    {"type": "server_tool_use", "id": "srvtoolu_1", "name": "web_search", "input": {"query": "b"}},
                    {"type": "web_search_tool_result", "tool_use_id": "srvtoolu_1", "content": []},
                    {"type": "tool_use", "id": "x", "name": "smuggled", "input": {}}
                 ]},
                {"role": "user", "content": "more"}
            ]),
        );
        AnthropicAdapter
            .transform_request(&mut obj, &model)
            .unwrap();
        let turn = &obj["messages"][1];
        assert!(turn.get("server_tool_blocks").is_none());
        let content = turn["content"].as_array().unwrap();
        let types: Vec<&str> = content
            .iter()
            .map(|b| b["type"].as_str().unwrap())
            .collect();
        assert_eq!(types, ["server_tool_use", "web_search_tool_result", "text"]);
    }

    #[test]
    fn stream_unknown_event_does_not_panic() {
        // New Anthropic event types roll out periodically; a stream
        // normalizer that panics on an unknown type takes down the
        // whole response. Silent drop is the correct behavior.
        let mut n = AnthropicStreamNormalizer::new();
        let chunks = collect(&mut n, &[r#"{"type":"some_future_event","details":{}}"#]);
        assert_eq!(chunks.len(), 0, "unknown event types must not yield output");
    }

    #[test]
    fn stream_no_snake_to_camel_drift_across_all_events() {
        let mut n = AnthropicStreamNormalizer::new();
        let chunks = collect(
            &mut n,
            &[
                r#"{"type":"message_start","message":{"id":"m","model":"c","usage":{"input_tokens":10}}}"#,
                r#"{"type":"content_block_start","content_block":{"type":"tool_use","id":"t","name":"f"}}"#,
                r#"{"type":"content_block_delta","delta":{"type":"input_json_delta","partial_json":"{}"}}"#,
                r#"{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"input_tokens":10,"output_tokens":5}}"#,
            ],
        );
        for c in chunks {
            let s = serde_json::to_string(&c).unwrap();
            for camel in [
                "finishReason",
                "promptTokens",
                "completionTokens",
                "totalTokens",
                "toolCalls",
            ] {
                assert!(
                    !s.contains(camel),
                    "streamed chunk leaked camelCase `{camel}`: {s}",
                );
            }
        }
    }
}
