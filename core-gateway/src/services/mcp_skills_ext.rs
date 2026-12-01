// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The MCP Skills extension (`io.modelcontextprotocol/skills`, ext-skills
//! v0.1.0, Beta) is not passed through the MCP proxy.
//!
//! An upstream server that implements the extension distributes Agent
//! Skills bundles: `skills/list` and `skills/get` describe them,
//! `resources/directory/read` lists their files and `resources/read` of a
//! `skill://` URI returns each file. Relayed as an ordinary server's
//! traffic, that content would reach a caller under the MCP server's
//! authorisation alone: no admission, no review, no skill grant, no
//! version or content binding. Until skills from an MCP server are imported
//! through the governed import (a quarantined draft that admission
//! reviews), the proxy:
//!
//! * removes the extension's declaration from the capabilities an upstream
//!   announces (`initialize`, and `server/discover` of 2026-07-28), so a
//!   client never learns to ask;
//! * removes `skill://` resources and templates from the lists it relays;
//! * refuses the extension's methods and every request on a `skill://` URI
//!   with a JSON-RPC error, before anything is sent upstream.
//!
//! Skills reach agents through Brutor's own Agent Skills server, where each
//! layer is governed.

use serde_json::{Value, json};

/// The extension's identifier (SEP-2133 `{reversed-domain}/{name}`).
pub const EXTENSION_ID: &str = "io.modelcontextprotocol/skills";

/// The URI scheme of a skill's files.
pub const SKILL_SCHEME: &str = "skill://";

/// The JSON-RPC error code of a refused method (`Method not found`): the
/// gateway does not offer it on a proxied server.
pub const METHOD_REFUSED: i64 = -32601;

/// The JSON-RPC error code of a refused `skill://` request (`Invalid
/// params`): the method exists, the resource is not served through the
/// proxy.
pub const URI_REFUSED: i64 = -32602;

/// The `error.data.reason` of every refusal.
pub const REASON: &str = "mcp_skills_extension_not_proxied";

/// Why a request is refused, when it is one of the extension's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// A `skills/*` method or `resources/directory/read`.
    Method(String),
    /// A request on a `skill://` URI (`resources/read`, a subscription).
    SkillUri(String),
}

impl Refusal {
    /// The JSON-RPC error response, with the request's `id`.
    pub fn response(&self, id: Option<&Value>) -> Value {
        let (code, message) = match self {
            Refusal::Method(method) => (
                METHOD_REFUSED,
                format!(
                    "Method not supported through the gateway: {method}. The MCP Skills \
                     extension ({EXTENSION_ID}) is not passed through to upstream servers; \
                     skills are served by the Brutor Agent Skills server"
                ),
            ),
            Refusal::SkillUri(uri) => (
                URI_REFUSED,
                format!(
                    "Resource not served through the gateway: {uri}. Skill files ({SKILL_SCHEME}) \
                     of an upstream server are not passed through; skills are served by the \
                     Brutor Agent Skills server"
                ),
            ),
        };
        json!({
            "jsonrpc": "2.0",
            "id": id.cloned().unwrap_or(Value::Null),
            "error": {"code": code, "message": message, "data": {"reason": REASON}},
        })
    }

    /// The audit row's message.
    pub fn message(&self) -> String {
        match self {
            Refusal::Method(m) => format!("{REASON}: method {m}"),
            Refusal::SkillUri(u) => format!("{REASON}: uri {u}"),
        }
    }
}

/// Whether `uri` names a skill file (`skill://`, the scheme compared
/// without case, as RFC 3986 compares schemes).
pub fn is_skill_uri(uri: &str) -> bool {
    uri.trim_start()
        .get(..SKILL_SCHEME.len())
        .is_some_and(|s| s.eq_ignore_ascii_case(SKILL_SCHEME))
}

/// The refusal of a JSON-RPC request `message` bound for an upstream
/// server, if it is one of the extension's: a `skills/` method (the
/// extension's `skills/list`, `skills/get` and any later one),
/// `resources/directory/read`, or any request whose `params.uri` is a
/// `skill://` URI. A response or a notification from the client passes.
pub fn refusal(message: &Value) -> Option<Refusal> {
    let method = message.get("method")?.as_str()?;
    if method.starts_with("skills/") || method == "resources/directory/read" {
        return Some(Refusal::Method(method.to_string()));
    }
    let uri = message.pointer("/params/uri").and_then(Value::as_str)?;
    is_skill_uri(uri).then(|| Refusal::SkillUri(uri.to_string()))
}

/// Whether the answer to a request of `method` is rewritten by
/// [`strip_response`]: the handshake results that announce capabilities
/// and the lists that can name `skill://` resources.
pub fn rewrites_answer(method: &str) -> bool {
    matches!(
        method,
        "initialize" | "server/discover" | "resources/list" | "resources/templates/list"
    )
}

/// Remove the extension from a JSON-RPC response `message`: its
/// declaration from `result.capabilities.extensions` (other extensions
/// stay), and `skill://` items from `result.resources` and
/// `result.resourceTemplates`. True when anything was removed.
pub fn strip_response(message: &mut Value) -> bool {
    let Some(result) = message.get_mut("result").and_then(Value::as_object_mut) else {
        return false;
    };
    let mut changed = false;
    if let Some(extensions) = result
        .get_mut("capabilities")
        .and_then(|c| c.get_mut("extensions"))
        .and_then(Value::as_object_mut)
    {
        changed |= extensions.remove(EXTENSION_ID).is_some();
    }
    for (key, field) in [("resources", "uri"), ("resourceTemplates", "uriTemplate")] {
        if let Some(items) = result.get_mut(key).and_then(Value::as_array_mut) {
            let before = items.len();
            items.retain(|item| {
                !item
                    .get(field)
                    .and_then(Value::as_str)
                    .is_some_and(is_skill_uri)
            });
            changed |= items.len() != before;
        }
    }
    changed
}

/// [`strip_response`] on a buffered JSON body. `None` when nothing changed
/// (or the body is not JSON): the caller relays the bytes it has.
pub fn strip_json_body(body: &[u8]) -> Option<Vec<u8>> {
    let mut message: Value = serde_json::from_slice(body).ok()?;
    strip_response(&mut message).then(|| serde_json::to_vec(&message).unwrap_or_default())
}

/// [`strip_response`] on every JSON `data:` line of a buffered SSE body;
/// every other line passes unchanged.
pub fn strip_sse_body(raw: &[u8]) -> Vec<u8> {
    let text = String::from_utf8_lossy(raw);
    let mut out = String::with_capacity(text.len());
    let mut lines = text.split('\n').peekable();
    while let Some(line) = lines.next() {
        let rewritten = line.strip_prefix("data:").and_then(|json| {
            let mut v: Value = serde_json::from_str(json.strip_prefix(' ').unwrap_or(json)).ok()?;
            if !strip_response(&mut v) {
                return None;
            }
            Some(format!("data: {}", serde_json::to_string(&v).ok()?))
        });
        out.push_str(rewritten.as_deref().unwrap_or(line));
        if lines.peek().is_some() {
            out.push('\n');
        }
    }
    out.into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_extensions_methods_are_refused() {
        for method in [
            "skills/list",
            "skills/get",
            "skills/anything-later",
            "resources/directory/read",
        ] {
            let m = json!({"jsonrpc": "2.0", "id": 7, "method": method, "params": {}});
            assert_eq!(
                refusal(&m),
                Some(Refusal::Method(method.into())),
                "{method}"
            );
        }
    }

    #[test]
    fn a_request_on_a_skill_uri_is_refused_whatever_its_method() {
        for (method, uri) in [
            ("resources/read", "skill://acme/report/SKILL.md"),
            ("resources/read", "SKILL://acme/report/scripts/run.py"),
            ("resources/subscribe", " skill://acme/report/SKILL.md"),
        ] {
            let m = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": {"uri": uri}});
            assert_eq!(
                refusal(&m),
                Some(Refusal::SkillUri(uri.into())),
                "{method} {uri}"
            );
        }
    }

    #[test]
    fn other_requests_pass() {
        for m in [
            json!({"jsonrpc": "2.0", "id": 1, "method": "resources/read", "params": {"uri": "file:///skill://x"}}),
            json!({"jsonrpc": "2.0", "id": 1, "method": "resources/read", "params": {"uri": "https://example.com/skills/x"}}),
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "skills"}}),
            json!({"jsonrpc": "2.0", "id": 1, "method": "skills"}),
            json!({"jsonrpc": "2.0", "id": 1, "result": {}}),
        ] {
            assert_eq!(refusal(&m), None, "{m}");
        }
    }

    #[test]
    fn the_refusal_is_a_json_rpc_error_with_the_requests_id() {
        let r = Refusal::Method("skills/list".into()).response(Some(&json!("abc")));
        assert_eq!(r["id"], "abc");
        assert_eq!(r["error"]["code"], METHOD_REFUSED);
        assert_eq!(r["error"]["data"]["reason"], REASON);
        let r = Refusal::SkillUri("skill://a/b".into()).response(None);
        assert_eq!(r["id"], Value::Null);
        assert_eq!(r["error"]["code"], URI_REFUSED);
    }

    #[test]
    fn the_declaration_is_removed_and_other_extensions_stay() {
        // initialize (legacy era) and server/discover (2026-07-28) both
        // carry the server's capabilities under `result.capabilities`.
        for mut m in [
            json!({"jsonrpc": "2.0", "id": 1, "result": {
                "protocolVersion": "2025-06-18",
                "capabilities": {"resources": {}, "extensions": {
                    EXTENSION_ID: {"directoryRead": true}, "com.example/other": {}}}}}),
            json!({"jsonrpc": "2.0", "id": 1, "result": {
                "supportedVersions": ["2026-07-28"],
                "capabilities": {"resources": {}, "extensions": {
                    EXTENSION_ID: {}, "com.example/other": {}}}}}),
        ] {
            assert!(strip_response(&mut m));
            assert_eq!(
                m["result"]["capabilities"]["extensions"],
                json!({"com.example/other": {}})
            );
            assert_eq!(m["result"]["capabilities"]["resources"], json!({}));
            assert!(!strip_response(&mut m), "a second pass changes nothing");
        }
    }

    #[test]
    fn skill_resources_are_removed_from_lists() {
        let mut m = json!({"jsonrpc": "2.0", "id": 1, "result": {"resources": [
            {"uri": "skill://acme/report/SKILL.md", "name": "SKILL.md"},
            {"uri": "file:///readme.md", "name": "readme"}]}});
        assert!(strip_response(&mut m));
        assert_eq!(m["result"]["resources"].as_array().unwrap().len(), 1);
        let mut m = json!({"jsonrpc": "2.0", "id": 1, "result": {"resourceTemplates": [
            {"uriTemplate": "skill://{name}/SKILL.md"}, {"uriTemplate": "db://{table}"}]}});
        assert!(strip_response(&mut m));
        assert_eq!(
            m["result"]["resourceTemplates"],
            json!([{"uriTemplate": "db://{table}"}])
        );
    }

    #[test]
    fn an_sse_body_is_rewritten_line_by_line() {
        let body = format!(
            "event: message\ndata: {}\n\n",
            json!({"jsonrpc": "2.0", "id": 1, "result": {"capabilities": {"extensions": {EXTENSION_ID: {}}}}})
        );
        let out = String::from_utf8(strip_sse_body(body.as_bytes())).unwrap();
        assert!(!out.contains(EXTENSION_ID), "{out}");
        assert!(out.starts_with("event: message\ndata: {"), "{out}");
        assert!(out.ends_with("\n\n"), "{out:?}");
        let untouched = "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\n\n";
        assert_eq!(strip_sse_body(untouched.as_bytes()), untouched.as_bytes());
    }

    #[test]
    fn a_json_body_is_rewritten_only_when_it_changes() {
        let body = serde_json::to_vec(&json!({"jsonrpc": "2.0", "id": 1, "result": {
            "capabilities": {"extensions": {EXTENSION_ID: {}}}}}))
        .unwrap();
        let out: Value = serde_json::from_slice(&strip_json_body(&body).unwrap()).unwrap();
        assert_eq!(out["result"]["capabilities"]["extensions"], json!({}));
        assert_eq!(
            strip_json_body(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}"),
            None
        );
        assert_eq!(strip_json_body(b"not json"), None);
    }
}
