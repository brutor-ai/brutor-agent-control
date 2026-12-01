// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Guard: the proxied surfaces cross the boundary through
//! `services::proxy_headers`, in both directions.
//!
//! Why it matters: the MCP proxy once copied every inbound header except a
//! deny-list, and the deny-list missed `Cookie`: every Portal tool call sent
//! the user's session to the MCP server's operator. It also relayed every
//! upstream response header, `Set-Cookie` included, onto the gateway's
//! origin. A deny-list fails open on the first name nobody listed; the
//! allow-lists in `proxy_headers` fail closed. This guard keeps the MCP and
//! A2A routes on them and stops a header-copy loop from coming back.

use std::fs;

/// The routes that send a caller's request to an upstream and relay its
/// answer.
const SURFACES: &[&str] = &["src/routes/mcp.rs", "src/routes/a2a.rs"];

/// A file without its test section.
fn production(src: &str) -> &str {
    src.split("#[cfg(test)]").next().unwrap_or(src)
}

/// The code lines (comments dropped), whitespace removed, so a reformatted
/// copy loop is still found.
fn squeezed(src: &str) -> String {
    production(src)
        .lines()
        .map(str::trim)
        .filter(|l| !l.starts_with("//"))
        .collect::<Vec<_>>()
        .join("")
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect()
}

/// The shapes of a header copy that bypasses the allow-lists: a loop over
/// the caller's or the upstream's header map, and the inserts such a loop
/// makes.
const COPY_SHAPES: &[&str] = &[
    "in headers.iter()",
    "in resp_headers.iter()",
    "in upstream_resp.headers().iter()",
    "in upstream.headers().iter()",
    "upstream_headers.extend(headers",
    ".headers(headers.clone())",
    "response.header(key.as_str(),value",
    "response.header(key,value",
];

fn violations(path: &str, src: &str) -> Vec<String> {
    let code = squeezed(src);
    COPY_SHAPES
        .iter()
        .filter(|shape| {
            let shape: String = shape.chars().filter(|c| !c.is_whitespace()).collect();
            code.contains(&shape)
        })
        .map(|shape| format!("{path}: `{shape}`"))
        .collect()
}

#[test]
fn no_proxied_surface_copies_headers_around_the_allow_lists() {
    let mut found = Vec::new();
    for path in SURFACES {
        let src = fs::read_to_string(path).unwrap_or_else(|e| panic!("read {path}: {e}"));
        found.extend(violations(path, &src));
    }
    assert!(
        found.is_empty(),
        "a header copy outside services::proxy_headers: {found:#?}"
    );
}

#[test]
fn each_surface_asks_the_allow_lists() {
    let mcp = squeezed(&fs::read_to_string("src/routes/mcp.rs").unwrap());
    assert_eq!(
        mcp.matches("proxy_headers::caller_headers_for_upstream(")
            .count(),
        1,
        "the MCP route builds its upstream request from the allow-list, once"
    );
    // The buffered answer and the event stream.
    assert_eq!(
        mcp.matches("proxy_headers::relay_response_headers(")
            .count(),
        2,
        "both MCP answers (buffered and streamed) are relayed through the allow-list"
    );
    let a2a = squeezed(&fs::read_to_string("src/routes/a2a.rs").unwrap());
    assert_eq!(
        a2a.matches("proxy_headers::caller_headers_for_upstream(")
            .count(),
        1,
        "A2A outbound takes the caller's headers from the allow-list"
    );
    assert!(
        a2a.contains("caller_headers_for_upstream(crate::services::proxy_headers::Surface::A2a,"),
        "A2A outbound asks the A2A surface's list"
    );
}

#[test]
fn the_guard_catches_what_it_guards() {
    for plant in [
        "fn f() {\n    for (key, value) in headers.iter() {\n        upstream_headers.insert(key, value);\n    }\n}",
        "fn f() {\n    for (key, value) in resp_headers.iter() {\n        response = response.header(key.as_str(), value);\n    }\n}",
        "fn f() { for (k, v) in upstream_resp.headers().iter() {} }",
        "fn f() { let r = client.post(u).headers(headers.clone()); }",
        "fn f() {\n    response = response.header(\n        key.as_str(),\n        value,\n    );\n}",
    ] {
        assert!(
            !violations("plant.rs", plant).is_empty(),
            "not caught: {plant}"
        );
    }
    // A comment that names the shape, and the test section, are not code.
    let quiet = "// for (key, value) in headers.iter()\nfn f() {}\n#[cfg(test)]\nmod t { fn g() { for (k, v) in headers.iter() {} } }";
    assert!(violations("quiet.rs", quiet).is_empty());
}
