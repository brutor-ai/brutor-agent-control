// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! A virtual MCP server treats resources and prompts as it treats tools.
//!
//! It mapped tools only: a resource or a prompt was listed under its upstream
//! name (no exposed name, no description override), and `resources/read` /
//! `prompts/get` were routed through the tools' map, so a resource or prompt
//! was "not found" unless a tool of the same name existed, and then went to
//! that tool's server.
//!
//! Held here, over a real loopback (the gateway serves on a port and the
//! virtual server delegates to its own `/v1/proxy/mcp/{id}`):
//! - each kind is listed under its exposed names, with its overrides;
//! - each call goes to the server its kind's map names, under the upstream's
//!   own name, and a read answer names the exposed URI;
//! - an exposed name of one kind is nothing to another kind, and an
//!   upstream's own name is not an exposed one.

use serde_json::{Value, json};
use sqlx::PgPool;
use wiremock::matchers::{body_partial_json, method};
use wiremock::{Mock, MockServer, ResponseTemplate};

use crate::common;

const T: &str = "tenant-vmcp-kinds";
const RG: &str = "rg-vmcp-kinds";
const A: &str = "ms-kinds-a";
const B: &str = "ms-kinds-b";
const VS: &str = "vs-kinds";

/// An upstream that answers every list empty and the calls this test makes.
async fn upstream(server: &str) -> MockServer {
    let mock = MockServer::start().await;
    Mock::given(method("POST"))
        .and(body_partial_json(
            json!({"method": "resources/read", "params": {"uri": "file:///readme"}}),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0", "id": 1,
            "result": {"contents": [{"uri": "file:///readme", "text": format!("readme of {server}")}]}
        })))
        .mount(&mock)
        .await;
    Mock::given(method("POST"))
        .and(body_partial_json(
            json!({"method": "prompts/get", "params": {"name": "summarise"}}),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0", "id": 1,
            "result": {"messages": [{"role": "user", "content": {"type": "text", "text": format!("prompt of {server}")}}]}
        })))
        .mount(&mock)
        .await;
    Mock::given(method("POST"))
        .and(body_partial_json(json!({"method": "tools/call"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0", "id": 1,
            "result": {"content": [{"type": "text", "text": format!("tool of {server}")}]}
        })))
        .mount(&mock)
        .await;
    mock
}

fn capabilities() -> Value {
    json!({
        "tools": [
            {"server_id": A, "capability_name": "summarise", "exposed_name": "summarise",
             "tool_def": {"name": "summarise", "inputSchema": {"type": "object"}}},
        ],
        "resources": [
            {"server_id": A, "capability_name": "file:///readme", "exposed_name": "file:///vmcp/a/readme",
             "description_override": "The readme of A.",
             "def": {"uri": "file:///readme", "name": "readme", "mimeType": "text/markdown"}},
            {"server_id": B, "capability_name": "file:///readme", "exposed_name": "file:///readme",
             "def": {"uri": "file:///readme", "name": "readme"}},
        ],
        "prompts": [
            {"server_id": B, "capability_name": "summarise", "exposed_name": "acme_summarise",
             "description_override": "Summarise for the support team.",
             "def": {"name": "summarise", "description": "upstream", "arguments": [{"name": "text"}]}},
        ],
        "name_prefix": "acme_",
        "mappings": {
            "tools": {"summarise": {"server_id": A, "capability_name": "summarise"}},
            "resources": {
                "file:///vmcp/a/readme": {"server_id": A, "capability_name": "file:///readme"},
                "file:///readme": {"server_id": B, "capability_name": "file:///readme"},
            },
            "prompts": {"acme_summarise": {"server_id": B, "capability_name": "summarise"}},
        },
    })
}

struct World {
    base: String,
    key: String,
    _a: MockServer,
    _b: MockServer,
}

async fn world(pool: PgPool) -> World {
    common::seed_tenant(&pool, T).await;
    common::seed_resource_group(&pool, RG, T).await;
    let (a, b) = (upstream(A).await, upstream(B).await);
    for (server, mock) in [(A, &a), (B, &b)] {
        common::seed_mcp_server_with_base_url(&pool, server, T, server, &mock.uri()).await;
        common::seed_server_config(&pool, &format!("sc-{server}"), T, server).await;
        common::bind_server_config_to_rg(&pool, &format!("sc-{server}"), RG).await;
    }
    sqlx::query(
        "INSERT INTO virtual_servers (id, tenant_id, name, capabilities, owner, enabled) \
         VALUES ($1, $2, $1, $3, 'tenant', true)",
    )
    .bind(VS)
    .bind(T)
    .bind(sqlx::types::Json(capabilities()))
    .execute(&pool)
    .await
    .expect("the virtual server");
    sqlx::query(
        "INSERT INTO server_configs (id, tenant_id, name, priority, is_default, enabled, \
         usage_count, virtual_server_id) VALUES ($1, $2, $1, 0, false, true, 0, $3)",
    )
    .bind(format!("sc-{VS}"))
    .bind(T)
    .bind(VS)
    .execute(&pool)
    .await
    .expect("the virtual server's configuration");
    common::bind_server_config_to_rg(&pool, &format!("sc-{VS}"), RG).await;
    let key = common::seed_api_key(&pool, T, RG, None, "kinds").await;

    // The virtual server delegates over the loopback to the port the gateway
    // listens on: serve the composition on a real one.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("a port");
    let addr = listener.local_addr().expect("the port");
    let mut state = common::new_state(pool);
    state.config.listen_addr = addr.to_string();
    let app = common::compose(state, crate::composition::extensions()).app;
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await
        .expect("serve");
    });
    World {
        base: format!("http://{addr}"),
        key,
        _a: a,
        _b: b,
    }
}

async fn rpc(w: &World, method: &str, params: Value) -> Value {
    let resp = reqwest::Client::new()
        .post(format!("{}/v1/proxy/vmcp/{VS}", w.base))
        .header("authorization", format!("Bearer {}", w.key))
        .header("x-tenant-id", T)
        .header("accept", "application/json")
        .json(&json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}))
        .send()
        .await
        .expect("the gateway answers");
    let status = resp.status();
    let body: Value = resp.json().await.expect("a JSON answer");
    assert!(status.is_success(), "{method}: {status} {body}");
    body
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn resources_and_prompts_are_listed_under_their_exposed_names(pool: PgPool) {
    let w = world(pool).await;
    let resources = rpc(&w, "resources/list", json!({})).await;
    let listed = resources["result"]["resources"].as_array().expect("a list");
    assert_eq!(listed.len(), 2, "{resources}");
    assert_eq!(listed[0]["uri"], "file:///vmcp/a/readme");
    assert_eq!(listed[0]["description"], "The readme of A.");
    assert_eq!(listed[0]["mimeType"], "text/markdown");
    assert_eq!(listed[1]["uri"], "file:///readme");

    let prompts = rpc(&w, "prompts/list", json!({})).await;
    let listed = prompts["result"]["prompts"].as_array().expect("a list");
    assert_eq!(listed.len(), 1, "{prompts}");
    assert_eq!(listed[0]["name"], "acme_summarise");
    assert_eq!(listed[0]["description"], "Summarise for the support team.");
    assert_eq!(listed[0]["arguments"][0]["name"], "text");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn each_call_goes_where_its_kinds_map_says_under_the_upstreams_name(pool: PgPool) {
    let w = world(pool).await;
    let read = rpc(
        &w,
        "resources/read",
        json!({"uri": "file:///vmcp/a/readme"}),
    )
    .await;
    assert_eq!(
        read["result"]["contents"][0]["text"],
        format!("readme of {A}"),
        "{read}"
    );
    assert_eq!(
        read["result"]["contents"][0]["uri"], "file:///vmcp/a/readme",
        "the answer names the URI the caller asked for"
    );
    let read = rpc(&w, "resources/read", json!({"uri": "file:///readme"})).await;
    assert_eq!(
        read["result"]["contents"][0]["text"],
        format!("readme of {B}"),
        "{read}"
    );

    let prompt = rpc(
        &w,
        "prompts/get",
        json!({"name": "acme_summarise", "arguments": {"text": "x"}}),
    )
    .await;
    assert_eq!(
        prompt["result"]["messages"][0]["content"]["text"],
        format!("prompt of {B}"),
        "the prompt goes to B, not to A, whose tool has the prompt's upstream name: {prompt}"
    );
    let tool = rpc(
        &w,
        "tools/call",
        json!({"name": "summarise", "arguments": {}}),
    )
    .await;
    assert_eq!(
        tool["result"]["content"][0]["text"],
        format!("tool of {A}"),
        "{tool}"
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_name_of_another_kind_or_an_upstream_name_is_not_found(pool: PgPool) {
    let w = world(pool).await;
    for (method, params) in [
        (
            "tools/call",
            json!({"name": "acme_summarise", "arguments": {}}),
        ),
        ("prompts/get", json!({"name": "summarise"})),
        ("resources/read", json!({"uri": "file:///vmcp/b/readme"})),
    ] {
        let answer = rpc(&w, method, params).await;
        assert_eq!(answer["error"]["code"], -32601, "{method}: {answer}");
    }
}
