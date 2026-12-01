// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # Refusal envelopes
//!
//! One generic way to put a coded refusal into every response family the
//! gateway answers in (OpenAI-shaped, coded, Anthropic, `google.rpc`, legacy
//! A2A, MCP): the code, the sentence, an optional structured member (the
//! credential requirement, the run context), and an optional response
//! header. The identity judge and the run refusals both use it, so a family
//! carries every refusal the same way.
//!
//! A surface builds its own envelope as it always does (the canonical
//! [`error_envelope`](crate::services::error_envelope) shape, an A2A v1
//! [`A2aError`](crate::services::a2a_v1::errors::A2aError), Anthropic's or
//! Gemini's) and hands it to [`respond`], which puts the refusal into it:
//!
//! * an OpenAI-shaped `{"error": {...}}`: `type`, `code` and the member
//!   inside `error`;
//! * Anthropic's `{"type": "error", "error": {...}}`: `type` and the member
//!   inside `error`;
//! * a `google.rpc` status (`error.status`, Gemini and A2A v1): `code` (the
//!   HTTP status), `status`, and the member appended to `details` with its
//!   `@type`;
//! * a coded refusal `{"error": "<sentence>"}`: `code` and the member beside
//!   it.

use axum::http::{HeaderName, HeaderValue, StatusCode};
use axum::response::Response;
use serde_json::{Map, Value};

/// A coded refusal, as every family carries it.
#[derive(Debug, Clone)]
pub struct Refusal<'a> {
    /// The status the refusal is answered with (403, 428, 503).
    pub status: StatusCode,
    /// The code: the message's first word.
    pub code: &'a str,
    /// The human sentence after `"<code>: "`.
    pub sentence: String,
    /// The structured member: its name and value.
    pub member: Option<(&'a str, Value)>,
    /// The member's `@type` in a `google.rpc` envelope's `details`.
    pub detail_type: Option<&'a str>,
    /// Members put beside the code, flat: in an OpenAI-shaped or
    /// Anthropic `error`, beside a coded refusal's `error`, and in the
    /// `google.rpc` detail (with the member's).
    pub fields: Vec<(&'a str, Value)>,
    /// A response header the refusal names its requirement in.
    pub header: Option<(HeaderName, HeaderValue)>,
}

impl Refusal<'_> {
    /// The message every envelope carries: the code, then the sentence.
    pub fn message(&self) -> String {
        format!("{}: {}", self.code, self.sentence)
    }

    /// The OpenAI-shaped `error.type` of this refusal's status.
    pub fn openai_type(&self) -> &'static str {
        openai_type(self.status)
    }

    /// The `google.rpc` status name of this refusal's status.
    pub fn google_status(&self) -> &'static str {
        google_status(self.status)
    }
}

/// The OpenAI-shaped `error.type` of a refusal answered with `status`.
pub fn openai_type(status: StatusCode) -> &'static str {
    match status {
        StatusCode::FORBIDDEN => "permission_error",
        StatusCode::UNAUTHORIZED => "authentication_error",
        StatusCode::TOO_MANY_REQUESTS => "rate_limit_error",
        s if s.is_server_error() => "api_error",
        _ => "invalid_request_error",
    }
}

/// The `google.rpc` status name of a refusal answered with `status`.
pub fn google_status(status: StatusCode) -> &'static str {
    match status {
        StatusCode::FORBIDDEN => "PERMISSION_DENIED",
        StatusCode::UNAUTHORIZED => "UNAUTHENTICATED",
        StatusCode::PRECONDITION_REQUIRED | StatusCode::PRECONDITION_FAILED => {
            "FAILED_PRECONDITION"
        }
        StatusCode::TOO_MANY_REQUESTS => "RESOURCE_EXHAUSTED",
        StatusCode::SERVICE_UNAVAILABLE => "UNAVAILABLE",
        StatusCode::NOT_FOUND => "NOT_FOUND",
        StatusCode::BAD_REQUEST => "INVALID_ARGUMENT",
        _ => "UNKNOWN",
    }
}

/// Put `refusal` into a refusal body, where the surface's envelope has room
/// for it (the module's list). A body of another shape is left as it is.
pub fn attach(body: &mut Value, refusal: &Refusal<'_>) {
    let Some(object) = body.as_object_mut() else {
        return;
    };
    let anthropic = object.get("type").and_then(Value::as_str) == Some("error");
    let jsonrpc = object.contains_key("jsonrpc");
    let member = refusal.member.clone();
    let fields = || {
        refusal
            .fields
            .iter()
            .map(|(name, value)| ((*name).to_owned(), value.clone()))
    };
    match object.get_mut("error") {
        Some(Value::Object(error)) if jsonrpc => {
            if !error.get("data").is_some_and(Value::is_object) {
                error.insert("data".into(), Value::Object(Map::new()));
            }
            let data = error["data"].as_object_mut().expect("data is an object");
            data.insert("code".into(), Value::from(refusal.code));
            data.insert("type".into(), Value::from(refusal.openai_type()));
            if let Some((name, value)) = member {
                data.insert(name.into(), value);
            }
        }
        Some(Value::Object(error)) if anthropic => {
            error.insert("type".into(), Value::from(refusal.openai_type()));
            if let Some((name, value)) = member {
                error.insert(name.into(), value);
            }
            error.extend(fields());
        }
        Some(Value::Object(error)) if error.get("status").is_some_and(Value::is_string) => {
            error.insert("code".into(), Value::from(refusal.status.as_u16()));
            error.insert("status".into(), Value::from(refusal.google_status()));
            if member.is_some() || !refusal.fields.is_empty() {
                let mut detail = Map::new();
                if let Some(detail_type) = refusal.detail_type {
                    detail.insert("@type".into(), Value::from(detail_type));
                }
                if let Some((_, Value::Object(members))) = member {
                    detail.extend(members);
                }
                detail.extend(fields());
                match error.get_mut("details") {
                    Some(Value::Array(details)) => details.push(Value::Object(detail)),
                    _ => {
                        error.insert("details".into(), Value::Array(vec![Value::Object(detail)]));
                    }
                }
            }
        }
        Some(Value::Object(error)) => {
            error.insert("type".into(), Value::from(refusal.openai_type()));
            error.insert("code".into(), Value::from(refusal.code));
            if let Some((name, value)) = member {
                error.insert(name.into(), value);
            }
            error.extend(fields());
        }
        Some(Value::String(_)) => {
            object.insert("code".into(), Value::from(refusal.code));
            if let Some((name, value)) = member {
                object.insert(name.into(), value);
            }
            object.extend(fields());
        }
        _ => {}
    }
}

/// The family of a streamed answer, for a refusal sent inside the stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamFamily {
    /// OpenAI chat completions (and legacy completions).
    OpenAiChat,
    /// The OpenAI Responses API.
    OpenAiResponses,
    /// Anthropic Messages.
    Anthropic,
    /// Gemini `streamGenerateContent`.
    Gemini,
}

/// The SSE error event a stream refused after its headers carries:
/// `(event name, data)`, in the stream's own family, with the refusal's code
/// and message. The stream ends after it, without its terminal event.
pub fn stream_error(refusal: &Refusal<'_>, family: StreamFamily) -> (Option<&'static str>, Value) {
    let message = refusal.message();
    match family {
        StreamFamily::OpenAiChat => (
            None,
            serde_json::json!({"error": {
                "message": message,
                "type": refusal.openai_type(),
                "code": refusal.code,
            }}),
        ),
        StreamFamily::OpenAiResponses => (
            Some("error"),
            serde_json::json!({
                "type": "error",
                "code": refusal.code,
                "message": message,
                "param": null,
            }),
        ),
        StreamFamily::Anthropic => (
            Some("error"),
            serde_json::json!({"type": "error", "error": {
                "type": refusal.openai_type(),
                "message": message,
            }}),
        ),
        StreamFamily::Gemini => (
            None,
            serde_json::json!({"error": {
                "code": refusal.status.as_u16(),
                "status": refusal.google_status(),
                "message": message,
            }}),
        ),
    }
}

/// Name the refusal's requirement in the response's header, if it has one.
pub fn attach_header(response: &mut Response, refusal: &Refusal<'_>) {
    if let Some((name, value)) = &refusal.header {
        response.headers_mut().insert(name.clone(), value.clone());
    }
}

/// The surface's own refusal `envelope` with `refusal` put into its body
/// and its header. A body that cannot be read is replaced by the canonical
/// envelope carrying the refusal's message: the caller is still refused,
/// and still told why.
pub async fn respond(refusal: &Refusal<'_>, envelope: Response) -> Response {
    let (mut parts, body) = envelope.into_parts();
    // A refusal body is a few hundred bytes the surface just built.
    let bytes = match axum::body::to_bytes(body, 1 << 20).await {
        Ok(bytes) => bytes,
        Err(e) => {
            tracing::error!(error = %e, "refusal body unreadable; answering with the canonical envelope");
            axum::body::Bytes::from(
                serde_json::json!({"error": {"message": refusal.message()}}).to_string(),
            )
        }
    };
    let body = match serde_json::from_slice::<Value>(&bytes) {
        Ok(mut value) => {
            attach(&mut value, refusal);
            parts.headers.remove(axum::http::header::CONTENT_LENGTH);
            axum::body::Body::from(serde_json::to_vec(&value).unwrap_or_else(|_| bytes.to_vec()))
        }
        Err(_) => axum::body::Body::from(bytes),
    };
    let mut response = Response::from_parts(parts, body);
    attach_header(&mut response, refusal);
    response
}

/// `refusal` in the canonical envelope
/// ([`canonical_error_response`](crate::services::error_envelope::canonical_error_response)):
/// the answer of a surface whose envelope is the canonical one (MCP and
/// VMCP over HTTP, the run routes).
pub fn canonical(refusal: &Refusal<'_>) -> Response {
    let mut body = serde_json::json!({"error": {"message": refusal.message()}});
    attach(&mut body, refusal);
    let mut response =
        axum::response::IntoResponse::into_response((refusal.status, axum::Json(body)));
    attach_header(&mut response, refusal);
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn refusal(status: StatusCode) -> Refusal<'static> {
        Refusal {
            status,
            code: "SOME_CODE",
            sentence: "Something was refused".into(),
            member: Some(("some_member", json!({"reason": "r"}))),
            detail_type: Some("type.brutor.ai/Some"),
            fields: Vec::new(),
            header: Some((
                HeaderName::from_static("brutor-some"),
                HeaderValue::from_static("v"),
            )),
        }
    }

    #[test]
    fn an_openai_envelope_carries_type_code_and_member() {
        let mut body = json!({"error": {"message": "SOME_CODE: Something was refused"}});
        attach(&mut body, &refusal(StatusCode::PRECONDITION_REQUIRED));
        assert_eq!(body["error"]["type"], "invalid_request_error");
        assert_eq!(body["error"]["code"], "SOME_CODE");
        assert_eq!(body["error"]["some_member"]["reason"], "r");
        let mut body = json!({"error": {"message": "x"}});
        attach(&mut body, &refusal(StatusCode::FORBIDDEN));
        assert_eq!(body["error"]["type"], "permission_error");
    }

    #[test]
    fn an_anthropic_envelope_carries_type_and_member() {
        let mut body = json!({"type": "error", "error": {"type": "x", "message": "m"}});
        attach(&mut body, &refusal(StatusCode::FORBIDDEN));
        assert_eq!(body["error"]["type"], "permission_error");
        assert_eq!(body["error"]["some_member"]["reason"], "r");
        assert!(body["error"].get("code").is_none());
    }

    #[test]
    fn a_google_rpc_envelope_appends_a_typed_detail() {
        let mut body = json!({"error": {"code": 400, "status": "INVALID_ARGUMENT", "message": "m",
            "details": [{"@type": "type.googleapis.com/google.rpc.ErrorInfo"}]}});
        attach(&mut body, &refusal(StatusCode::PRECONDITION_REQUIRED));
        assert_eq!(body["error"]["code"], 428);
        assert_eq!(body["error"]["status"], "FAILED_PRECONDITION");
        let details = body["error"]["details"].as_array().unwrap();
        assert_eq!(details.len(), 2);
        assert_eq!(details[1]["@type"], "type.brutor.ai/Some");
        assert_eq!(details[1]["reason"], "r");
    }

    #[test]
    fn a_coded_refusal_gets_code_and_member_beside_it() {
        let mut body = json!({"error": "Something was refused"});
        attach(&mut body, &refusal(StatusCode::FORBIDDEN));
        assert_eq!(body["code"], "SOME_CODE");
        assert_eq!(body["some_member"]["reason"], "r");
    }

    #[test]
    fn a_jsonrpc_error_keeps_its_numeric_code_and_carries_the_refusal_in_data() {
        let mut body = json!({"jsonrpc": "2.0", "id": 7,
            "error": {"code": -32001, "message": "SOME_CODE: Something was refused",
                      "data": {"direction": "output"}}});
        attach(&mut body, &refusal(StatusCode::FORBIDDEN));
        assert_eq!(body["error"]["code"], -32001);
        assert_eq!(body["error"]["data"]["code"], "SOME_CODE");
        assert_eq!(body["error"]["data"]["direction"], "output");
        assert_eq!(body["error"]["data"]["some_member"]["reason"], "r");
        let mut bare =
            json!({"jsonrpc": "2.0", "id": 1, "error": {"code": -32600, "message": "m"}});
        attach(&mut bare, &refusal(StatusCode::FORBIDDEN));
        assert_eq!(bare["error"]["data"]["code"], "SOME_CODE");
    }

    #[test]
    fn a_stream_error_is_in_the_stream_s_family() {
        let r = refusal(StatusCode::FORBIDDEN);
        let (name, data) = stream_error(&r, StreamFamily::OpenAiChat);
        assert_eq!(name, None);
        assert_eq!(data["error"]["code"], "SOME_CODE");
        let (name, data) = stream_error(&r, StreamFamily::OpenAiResponses);
        assert_eq!(name, Some("error"));
        assert_eq!(data["type"], "error");
        assert_eq!(data["code"], "SOME_CODE");
        let (name, data) = stream_error(&r, StreamFamily::Anthropic);
        assert_eq!(name, Some("error"));
        assert_eq!(data["error"]["type"], "permission_error");
        assert!(
            data["error"]["message"]
                .as_str()
                .unwrap()
                .starts_with("SOME_CODE: ")
        );
        let (_, data) = stream_error(&r, StreamFamily::Gemini);
        assert_eq!(data["error"]["status"], "PERMISSION_DENIED");
        assert_eq!(data["error"]["code"], 403);
    }

    #[test]
    fn a_refusal_without_a_member_adds_only_its_code() {
        let mut bare = refusal(StatusCode::SERVICE_UNAVAILABLE);
        bare.member = None;
        bare.header = None;
        let mut body = json!({"error": {"message": "m"}});
        attach(&mut body, &bare);
        assert_eq!(body["error"]["code"], "SOME_CODE");
        assert_eq!(body["error"]["type"], "api_error");
        assert_eq!(body["error"].as_object().unwrap().len(), 3);
    }

    #[tokio::test]
    async fn respond_puts_the_refusal_into_the_body_and_the_header() {
        let r = refusal(StatusCode::FORBIDDEN);
        let envelope = crate::services::error_envelope::canonical_error_response(
            StatusCode::FORBIDDEN,
            &r.message(),
        );
        let response = respond(&r, envelope).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(response.headers()["brutor-some"], "v");
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["error"]["code"], "SOME_CODE");
        assert_eq!(body["error"]["message"], "SOME_CODE: Something was refused");
    }

    #[test]
    fn canonical_is_the_canonical_envelope_with_the_refusal() {
        let response = canonical(&refusal(StatusCode::PRECONDITION_REQUIRED));
        assert_eq!(response.status(), StatusCode::PRECONDITION_REQUIRED);
        assert_eq!(response.headers()["brutor-some"], "v");
    }
}
