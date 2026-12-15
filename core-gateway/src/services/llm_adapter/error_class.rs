// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # What a provider's answer means for routing
//!
//! One classifier for every provider answer the router acts on. The router, the streaming path and the non-chat fallback walk ask
//! it what an answer is, and act on the class, never on words they find in
//! a body themselves:
//!
//! | Class | What the router does |
//! |---|---|
//! | [`UpstreamClass::Refusal`] | No retry, no fallback, no breaker or cooldown, no health mark: the provider refused this request (content policy, permission, authentication, a malformed request). Routing round it to another model would get round a provider's refusal. |
//! | [`UpstreamClass::Billing`] | The same: spend, credit or hard usage limit at the provider. Another model is not a way round a bill. |
//! | [`UpstreamClass::ContextWindow`] | Only the routing group's context-window fallbacks may run. Not a health signal. |
//! | [`UpstreamClass::Throttle`] | Provider 429 or equivalent. Retried and falls over (the upstream quota rule will replace this). |
//! | [`UpstreamClass::Availability`] | 5xx, overload, a destination that does not serve the model, a transport failure: falls over. |
//!
//! Each provider family states its errors its own way, so the structured
//! fields are read first (`error.code`, `error.type`, Google's `status`,
//! Bedrock's error type), and a documented message prefix only where the
//! provider has no code for the case.

use serde_json::Value;

/// Why a provider refused a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefusalKind {
    /// Content policy or safety: a 4xx naming it, or a 2xx whose answer
    /// stopped for it (`finish_reason: content_filter` / `refusal`).
    ContentPolicy,
    /// The credential is not allowed to do this (403).
    Permission,
    /// The credential was not accepted (401).
    Authentication,
    /// The request itself is malformed for this provider (400, 422, 413).
    BadRequest,
}

/// The class of one upstream outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpstreamClass {
    Refusal(RefusalKind),
    Billing,
    ContextWindow,
    Throttle,
    Availability,
}

impl UpstreamClass {
    /// Whether another candidate may be tried after this outcome (the
    /// general fallback lists; the context-window list is separate).
    pub fn may_fall_over(self) -> bool {
        matches!(self, Self::Throttle | Self::Availability)
    }

    /// Whether the same model may be asked again.
    pub fn may_retry(self) -> bool {
        matches!(self, Self::Throttle | Self::Availability)
    }

    /// Whether the outcome says something about the model's health (breaker,
    /// cooldown, health status). A refusal, a bill and an oversized prompt
    /// are about the request or the account, and counting them would gate
    /// the model and so send later calls round the refusal.
    pub fn is_health_signal(self) -> bool {
        matches!(self, Self::Throttle | Self::Availability)
    }

    /// The stable code recorded on the audit row (`proxy_logs.error_type`).
    pub fn code(self) -> &'static str {
        match self {
            Self::Refusal(RefusalKind::ContentPolicy) => "upstream_refusal_content_policy",
            Self::Refusal(RefusalKind::Permission) => "upstream_refusal_permission",
            Self::Refusal(RefusalKind::Authentication) => "upstream_refusal_authentication",
            Self::Refusal(RefusalKind::BadRequest) => "upstream_refusal_bad_request",
            Self::Billing => "upstream_billing",
            Self::ContextWindow => "upstream_context_window",
            Self::Throttle => "upstream_throttle",
            Self::Availability => "upstream_availability",
        }
    }
}

/// The error object of an answer, in whichever shape the provider used:
/// `{"error": {...}}` (OpenAI, Azure, Anthropic, Google, and Bedrock after
/// `bedrock_runtime::error_body`), `{"error": "text"}`, or a bare object.
fn error_object(body: &Value) -> &Value {
    match body.get("error") {
        Some(e) if e.is_object() => e,
        _ => body,
    }
}

fn str_at<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or("")
}

fn message(body: &Value) -> String {
    let err = error_object(body);
    let m = err
        .get("message")
        .and_then(Value::as_str)
        .or_else(|| body.get("message").and_then(Value::as_str))
        .or_else(|| body.get("error").and_then(Value::as_str))
        .unwrap_or("");
    m.to_ascii_lowercase()
}

/// Codes (`error.code`, `error.type`, Azure's `innererror.code`, Google's
/// `status`, Bedrock's exception name) that name a content-policy refusal.
const CONTENT_POLICY_CODES: &[&str] = &[
    "content_policy_violation",
    "content_filter",
    "responsibleaipolicyviolation",
    "safety",
    "guardrail_intervened",
];

/// Codes that name a prompt longer than the model's context window.
const CONTEXT_WINDOW_CODES: &[&str] = &[
    "context_length_exceeded",
    "string_above_max_length",
    "request_too_large",
];

/// Codes that name a billing or hard-usage stop.
const BILLING_CODES: &[&str] = &[
    "insufficient_quota",
    "billing_hard_limit_reached",
    "billing_not_active",
    "account_deactivated",
    "payment_required",
];

/// Documented message prefixes for the providers that have no code for a
/// too-long prompt: Anthropic (`prompt is too long`), Google (`input token
/// count … exceeds the maximum`), Amazon Bedrock (`input is too long`,
/// `too many input tokens`), Mistral (`prompt contains … tokens, too large`).
const CONTEXT_WINDOW_MESSAGES: &[&str] = &[
    "prompt is too long",
    "exceeds the maximum number of tokens",
    "input is too long",
    "too many input tokens",
    "maximum context length",
    "too large for model with",
];

/// Documented message prefixes for billing stops without a code: Anthropic
/// answers `credit balance is too low` as an `invalid_request_error`.
const BILLING_MESSAGES: &[&str] = &["credit balance is too low"];

fn codes(body: &Value) -> Vec<String> {
    let err = error_object(body);
    let mut out = Vec::new();
    for key in ["code", "type", "status", "__type"] {
        if let Some(s) = err.get(key).and_then(Value::as_str) {
            out.push(s.to_ascii_lowercase());
        }
    }
    if let Some(inner) = err.pointer("/innererror/code").and_then(Value::as_str) {
        out.push(inner.to_ascii_lowercase());
    }
    // Google puts the reason in `error.details[].reason`.
    if let Some(details) = err.get("details").and_then(Value::as_array) {
        for d in details {
            if let Some(r) = d.get("reason").and_then(Value::as_str) {
                out.push(r.to_ascii_lowercase());
            }
        }
    }
    out
}

fn any_code(codes: &[String], table: &[&str]) -> bool {
    codes.iter().any(|c| table.iter().any(|t| c == t))
}

/// Classify a provider's non-2xx answer.
pub fn classify_error(status: u16, body: &Value) -> UpstreamClass {
    let codes = codes(body);
    let msg = message(body);
    if any_code(&codes, BILLING_CODES) || BILLING_MESSAGES.iter().any(|m| msg.contains(m)) {
        return UpstreamClass::Billing;
    }
    match status {
        400 | 413 | 422 => {
            if any_code(&codes, CONTENT_POLICY_CODES) {
                UpstreamClass::Refusal(RefusalKind::ContentPolicy)
            } else if any_code(&codes, CONTEXT_WINDOW_CODES)
                || CONTEXT_WINDOW_MESSAGES.iter().any(|m| msg.contains(m))
            {
                UpstreamClass::ContextWindow
            } else {
                UpstreamClass::Refusal(RefusalKind::BadRequest)
            }
        }
        401 => UpstreamClass::Refusal(RefusalKind::Authentication),
        402 => UpstreamClass::Billing,
        403 => {
            if any_code(&codes, CONTENT_POLICY_CODES) {
                UpstreamClass::Refusal(RefusalKind::ContentPolicy)
            } else {
                UpstreamClass::Refusal(RefusalKind::Permission)
            }
        }
        429 => UpstreamClass::Throttle,
        // A destination that does not serve the model, a timeout, a
        // conflict: another destination may serve it.
        404 | 408 | 409 => UpstreamClass::Availability,
        s if s >= 500 => UpstreamClass::Availability,
        // Any other 4xx is about the request.
        s if (400..500).contains(&s) => UpstreamClass::Refusal(RefusalKind::BadRequest),
        // A 1xx/3xx where an answer was expected: the destination did not
        // serve it.
        _ => UpstreamClass::Availability,
    }
}

/// Classify a provider's 2xx answer (OpenAI shape, after normalisation):
/// `Some(Refusal(ContentPolicy))` when a choice stopped for content policy
/// (`finish_reason` `content_filter`, or Anthropic's `refusal`), `None` for
/// an ordinary answer.
pub fn classify_success(body: &Value) -> Option<UpstreamClass> {
    let refused = body
        .get("choices")
        .and_then(Value::as_array)
        .is_some_and(|choices| {
            choices.iter().any(|c| {
                matches!(
                    c.get("finish_reason").and_then(Value::as_str),
                    Some("content_filter" | "refusal")
                )
            })
        })
        // The Responses API names it on the response.
        || str_at(body.get("incomplete_details").unwrap_or(&Value::Null), "reason")
            == "content_filter";
    refused.then_some(UpstreamClass::Refusal(RefusalKind::ContentPolicy))
}

/// Classify one outcome of the router: a 2xx is `None` unless it is a
/// content refusal.
pub fn classify(status: u16, body: &Value) -> Option<UpstreamClass> {
    if (200..300).contains(&status) {
        classify_success(body)
    } else {
        Some(classify_error(status, body))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn openai_content_policy_is_a_refusal_not_a_word_match() {
        let body = json!({"error": {"message": "Your request was rejected", "type": "invalid_request_error", "code": "content_policy_violation"}});
        assert_eq!(
            classify_error(400, &body),
            UpstreamClass::Refusal(RefusalKind::ContentPolicy)
        );
        // The words alone, with no code, are a bad request: the classifier
        // does not read prose for refusals.
        let words = json!({"error": {"message": "safety moderation content policy", "type": "invalid_request_error"}});
        assert_eq!(
            classify_error(400, &words),
            UpstreamClass::Refusal(RefusalKind::BadRequest)
        );
    }

    #[test]
    fn azure_content_filter_with_innererror() {
        let body = json!({"error": {"code": "content_filter", "message": "filtered", "innererror": {"code": "ResponsibleAIPolicyViolation"}}});
        assert_eq!(
            classify_error(400, &body),
            UpstreamClass::Refusal(RefusalKind::ContentPolicy)
        );
    }

    #[test]
    fn context_window_by_code_and_by_documented_message() {
        let openai = json!({"error": {"code": "context_length_exceeded", "message": "x"}});
        assert_eq!(classify_error(400, &openai), UpstreamClass::ContextWindow);
        let anthropic = json!({"type": "error", "error": {"type": "invalid_request_error", "message": "prompt is too long: 210000 tokens > 200000 maximum"}});
        assert_eq!(
            classify_error(400, &anthropic),
            UpstreamClass::ContextWindow
        );
        let gemini = json!({"error": {"status": "INVALID_ARGUMENT", "message": "The input token count (2000000) exceeds the maximum number of tokens allowed (1048576)."}});
        assert_eq!(classify_error(400, &gemini), UpstreamClass::ContextWindow);
    }

    #[test]
    fn billing_is_its_own_class() {
        let openai = json!({"error": {"code": "insufficient_quota", "message": "You exceeded your current quota"}});
        assert_eq!(classify_error(429, &openai), UpstreamClass::Billing);
        let anthropic = json!({"error": {"type": "invalid_request_error", "message": "Your credit balance is too low to access the Anthropic API."}});
        assert_eq!(classify_error(400, &anthropic), UpstreamClass::Billing);
        assert_eq!(classify_error(402, &json!({})), UpstreamClass::Billing);
    }

    #[test]
    fn status_classes() {
        assert_eq!(
            classify_error(401, &json!({})),
            UpstreamClass::Refusal(RefusalKind::Authentication)
        );
        assert_eq!(
            classify_error(403, &json!({"error": {"status": "PERMISSION_DENIED"}})),
            UpstreamClass::Refusal(RefusalKind::Permission)
        );
        assert_eq!(
            classify_error(429, &json!({"error": {"type": "rate_limit_error"}})),
            UpstreamClass::Throttle
        );
        for s in [500, 502, 503, 504, 529, 404, 408] {
            assert_eq!(
                classify_error(s, &json!({})),
                UpstreamClass::Availability,
                "{s}"
            );
        }
        assert_eq!(
            classify_error(422, &json!({})),
            UpstreamClass::Refusal(RefusalKind::BadRequest)
        );
    }

    #[test]
    fn a_2xx_that_stopped_for_content_is_a_refusal() {
        let filtered =
            json!({"choices": [{"finish_reason": "content_filter", "message": {"content": ""}}]});
        assert_eq!(
            classify(200, &filtered),
            Some(UpstreamClass::Refusal(RefusalKind::ContentPolicy))
        );
        let anthropic = json!({"choices": [{"finish_reason": "refusal"}]});
        assert_eq!(
            classify(200, &anthropic),
            Some(UpstreamClass::Refusal(RefusalKind::ContentPolicy))
        );
        assert_eq!(
            classify(200, &json!({"choices": [{"finish_reason": "stop"}]})),
            None
        );
    }

    #[test]
    fn only_throttle_and_availability_fall_over() {
        for c in [
            UpstreamClass::Refusal(RefusalKind::ContentPolicy),
            UpstreamClass::Refusal(RefusalKind::Permission),
            UpstreamClass::Refusal(RefusalKind::Authentication),
            UpstreamClass::Refusal(RefusalKind::BadRequest),
            UpstreamClass::Billing,
            UpstreamClass::ContextWindow,
        ] {
            assert!(
                !c.may_fall_over() && !c.may_retry() && !c.is_health_signal(),
                "{c:?}"
            );
        }
        for c in [UpstreamClass::Throttle, UpstreamClass::Availability] {
            assert!(
                c.may_fall_over() && c.may_retry() && c.is_health_signal(),
                "{c:?}"
            );
        }
    }
}
