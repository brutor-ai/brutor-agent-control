// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! A minimal MCP client of a governed route, for the MCP Skills extension.
//!
//! `brutor skills available|install|update` speak to the Agent Skills
//! server through its governed route (`POST /v1/proxy/mcp/{server_id}`, the
//! URL `GET /v1/proxy/mcp` lists) exactly as a coding agent's MCP client
//! does, so the gateway decides and records every delivery as distribution
//! evidence. MCP is JSON-RPC, not a REST operation the API document types:
//! the route is classified in `cli/api-coverage.yaml` as MCP traffic, and
//! this module is the one place the CLI speaks it.
//!
//! The extension is defined on protocol revision 2026-07-28 (stateless: no
//! `initialize`; every request carries the revision in
//! `params._meta["io.modelcontextprotocol/protocolVersion"]` and the
//! `MCP-Protocol-Version` header). Streamable HTTP answers either a JSON
//! document or an SSE stream whose `data:` events carry it; both are read.
//! Pinned: modelcontextprotocol/ext-skills v0.1.0,
//! `specification/beta/skills.mdx`.

use std::cell::Cell;

use brutor_api::{Method, Operation, Request};
use serde_json::{Value, json};

use crate::error::{CliCode, CliError};
use crate::http::HttpTransport;
use crate::session::{Session, api_error};

/// The protocol revision the extension is defined on.
pub const PROTOCOL_VERSION: &str = "2026-07-28";
/// The request metadata key that names it.
pub const PROTOCOL_META: &str = "io.modelcontextprotocol/protocolVersion";

/// `POST /v1/proxy/mcp/{server_id}`: MCP traffic (classified excluded in the
/// ledger: JSON-RPC, answered as the upstream answers).
pub static MCP_RPC: Operation = Operation {
    method: Method::Post,
    path: "/v1/proxy/mcp/{server_id}",
    success: &[200],
    refusals: &[],
    pagination: None,
    marked_idempotent: false,
};

/// JSON-RPC `Invalid params`: the extension's one answer for anything not
/// served to this caller (an unknown name, a version not cleared for
/// distribution, another group's skill alike).
pub const INVALID_PARAMS: i64 = -32602;
/// JSON-RPC `Method not found`: the tenant has not switched the extension on.
pub const METHOD_NOT_FOUND: i64 = -32601;

/// A JSON-RPC error the server answered.
#[derive(Debug, Clone, PartialEq)]
pub struct RpcError {
    /// Its code.
    pub code: i64,
    /// Its message.
    pub message: String,
}

/// A client of one server's governed route.
pub struct McpClient<'s> {
    session: &'s Session<'s>,
    transport: HttpTransport,
    path: String,
    next_id: Cell<u64>,
}

impl std::fmt::Debug for McpClient<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("McpClient")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl<'s> McpClient<'s> {
    /// A client of server `server_id` over `transport` (the runtime key's).
    pub fn new(
        session: &'s Session<'s>,
        transport: HttpTransport,
        server_id: &str,
    ) -> Result<Self, CliError> {
        let segment = brutor_api::support::path_segment(&MCP_RPC, "server_id", server_id)
            .map_err(api_error)?;
        Ok(Self {
            session,
            transport,
            path: format!("/v1/proxy/mcp/{segment}"),
            next_id: Cell::new(1),
        })
    }

    /// Call `method` with `params`: its result, or the server's JSON-RPC error.
    pub fn call(&self, method: &str, params: Value) -> Result<Result<Value, RpcError>, CliError> {
        let id = self.next_id.get();
        self.next_id.set(id + 1);
        let body = request_body(id, method, params);
        let mut request = Request::new(
            &MCP_RPC,
            self.path.clone(),
            "application/json, text/event-stream",
        );
        request.headers = vec![("MCP-Protocol-Version".into(), PROTOCOL_VERSION.into())];
        request.body = brutor_api::support::json_body(&MCP_RPC, &body).map_err(api_error)?;
        let answer = self.session.run(async {
            let r = brutor_api::support::send(&self.transport, request).await?;
            brutor_api::support::decode_download(&MCP_RPC, r)
        })?;
        let answer = decode_answer(answer.content_type.as_deref(), &answer.data, id)?;
        Ok(split(answer, method))
    }
}

/// A request of the 2026-07-28 revision: its metadata in `params._meta`.
pub fn request_body(id: u64, method: &str, mut params: Value) -> Value {
    if !params.is_object() {
        params = json!({});
    }
    if let Some(p) = params.as_object_mut() {
        let meta = p.entry("_meta").or_insert_with(|| json!({}));
        if let Some(m) = meta.as_object_mut() {
            m.insert(PROTOCOL_META.into(), PROTOCOL_VERSION.into());
        }
    }
    json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params})
}

fn invalid(message: impl Into<String>) -> CliError {
    CliError::new(CliCode::InvalidResponse, message)
}

/// The JSON-RPC response to request `id` in an answer: a JSON document, or
/// the `data:` event of an SSE stream that carries it (notifications and
/// other events before it are skipped).
pub fn decode_answer(content_type: Option<&str>, body: &[u8], id: u64) -> Result<Value, CliError> {
    let sse = content_type.is_some_and(|c| {
        c.split(';')
            .next()
            .is_some_and(|m| m.trim().eq_ignore_ascii_case("text/event-stream"))
    });
    let text = std::str::from_utf8(body).map_err(|_| invalid("the MCP answer is not UTF-8"))?;
    if !sse {
        let v: Value = serde_json::from_str(text)
            .map_err(|e| invalid(format!("the MCP answer is not JSON: {e}")))?;
        return matching(v, id)
            .ok_or_else(|| invalid("the MCP answer is not the response to the request"));
    }
    // SSE: events are separated by a blank line; an event's data is its
    // `data:` lines joined by newlines.
    let normalized = text.replace("\r\n", "\n");
    for event in normalized.split("\n\n") {
        let data: Vec<&str> = event
            .lines()
            .filter_map(|l| l.strip_prefix("data:"))
            .map(|d| d.strip_prefix(' ').unwrap_or(d))
            .collect();
        if data.is_empty() {
            continue;
        }
        let Ok(v) = serde_json::from_str::<Value>(&data.join("\n")) else {
            continue;
        };
        if let Some(v) = matching(v, id) {
            return Ok(v);
        }
    }
    Err(invalid(
        "the MCP event stream ended without the response to the request",
    ))
}

/// `v` when it is the JSON-RPC response to `id`.
fn matching(v: Value, id: u64) -> Option<Value> {
    let is_response = v.get("result").is_some() || v.get("error").is_some();
    (is_response && v.get("id").and_then(Value::as_u64) == Some(id)).then_some(v)
}

fn split(answer: Value, method: &str) -> Result<Value, RpcError> {
    if let Some(e) = answer.get("error") {
        return Err(RpcError {
            code: e.get("code").and_then(Value::as_i64).unwrap_or(0),
            message: e
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("the server refused the request")
                .chars()
                .filter(|c| !c.is_control())
                .take(512)
                .collect(),
        });
    }
    match answer.get("result") {
        Some(r) if r.is_object() => Ok(r.clone()),
        _ => Err(RpcError {
            code: 0,
            message: format!("the answer to {method} has no result object"),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_request_carries_the_revision() {
        let b = request_body(7, "skills/list", json!({"cursor": "c"}));
        assert_eq!(b["jsonrpc"], "2.0");
        assert_eq!(b["id"], 7);
        assert_eq!(b["params"]["cursor"], "c");
        assert_eq!(b["params"]["_meta"][PROTOCOL_META], PROTOCOL_VERSION);
        let b = request_body(1, "skills/list", Value::Null);
        assert_eq!(b["params"]["_meta"][PROTOCOL_META], PROTOCOL_VERSION);
    }

    #[test]
    fn a_json_answer_is_read() {
        let body = br#"{"jsonrpc":"2.0","id":3,"result":{"skills":[]}}"#;
        let v = decode_answer(Some("application/json"), body, 3).unwrap();
        assert_eq!(split(v, "m").unwrap(), json!({"skills": []}));
        assert!(decode_answer(Some("application/json"), body, 4).is_err());
        assert!(decode_answer(None, b"not json", 3).is_err());
    }

    #[test]
    fn an_sse_answer_is_read_past_other_events() {
        let body = b"event: message\r\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}\r\n\r\ndata: {\"jsonrpc\":\"2.0\",\r\ndata: \"id\":2,\"error\":{\"code\":-32602,\"message\":\"No skill\"}}\r\n\r\n";
        let v = decode_answer(Some("text/event-stream; charset=utf-8"), body, 2).unwrap();
        assert_eq!(
            split(v, "skills/get").unwrap_err(),
            RpcError {
                code: INVALID_PARAMS,
                message: "No skill".into()
            }
        );
        assert!(decode_answer(Some("text/event-stream"), b"data: {}\n\n", 2).is_err());
    }

    #[test]
    fn a_message_is_bounded_and_without_control_characters() {
        let long = "x\u{1b}".repeat(600);
        let e = split(json!({"error": {"code": 1, "message": long}}), "m").unwrap_err();
        assert_eq!(e.message.len(), 512);
        assert!(!e.message.contains('\u{1b}'));
        assert!(split(json!({"result": 1}), "m").is_err());
    }
}
