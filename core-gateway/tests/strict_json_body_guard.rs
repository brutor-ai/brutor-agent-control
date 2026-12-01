// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Guard: an A2A or vMCP request body is read by `strict_json`, never by
//! `axum::Json`.
//!
//! Why it matters (R2-rv3-1): `axum::Json` keeps the last of a key written
//! twice and reads `"parts"` and `"Parts"` as two members. The gateway judges
//! one; a peer or handler whose JSON reader is case-insensitive (Go's
//! `encoding/json`, `System.Text.Json` with web defaults) or first-wins acts
//! on the other. `strict_json::StrictJson` refuses both shapes before a body
//! is deserialised, as `jsonrpc_body::read` does for MCP.

use std::fs;

/// A handler parameter that extracts the body with `axum::Json`.
fn json_extractors(code: &str) -> Vec<&str> {
    code.lines()
        .map(str::trim)
        .filter(|l| !l.starts_with("//"))
        .filter(|l| {
            let l = l.trim_start_matches("axum::");
            (l.starts_with("Json(") || l.starts_with("extract::Json("))
                && l.contains("): ")
                && (l.contains(": Json<") || l.contains(": axum::Json<"))
        })
        .collect()
}

#[test]
fn the_guard_sees_the_shape_it_forbids() {
    let planted = "pub async fn h(\n    headers: HeaderMap,\n    Json(mut req): Json<SendMessageRequest>,\n) {}\n    axum::Json(body): axum::Json<Value>,\n";
    assert_eq!(json_extractors(planted).len(), 2);
    assert!(json_extractors("    StrictJson(req): StrictJson<SendMessageRequest>,\n").is_empty());
}

#[test]
fn a2a_and_vmcp_bodies_are_read_strictly() {
    for file in [
        "src/routes/a2a.rs",
        "src/routes/a2a_v1.rs",
        "src/routes/vmcp.rs",
    ] {
        let code = fs::read_to_string(file).unwrap_or_else(|e| panic!("read {file}: {e}"));
        let code = code.split("#[cfg(test)]").next().unwrap_or(&code);
        let found = json_extractors(code);
        assert!(
            found.is_empty(),
            "{file} extracts a request body with axum::Json; use strict_json::StrictJson:\n{}",
            found.join("\n")
        );
    }
}

#[test]
fn the_mcp_proxy_reads_through_jsonrpc_body() {
    let mcp = fs::read_to_string("src/routes/mcp.rs").expect("read mcp.rs");
    assert!(
        mcp.matches("jsonrpc_body::RpcBody::Invalid(").count() >= 2,
        "both MCP readings must refuse a message the gate cannot judge"
    );
    let reader = fs::read_to_string("src/services/jsonrpc_body.rs").expect("read jsonrpc_body.rs");
    assert!(
        reader.contains("strict_json::parse(") && !reader.contains("HashSet<String>"),
        "jsonrpc_body must parse with strict_json (case-folded keys), not its own exact-key set"
    );
}
