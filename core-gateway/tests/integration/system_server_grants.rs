// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The tools of the built-in system MCP servers (Agent Skills, Web Search,
//! any other) are MCP tools like any other: an agent calls one only under an
//! `mcp_tool` grant whose target matches the tool's name, and an agent with
//! no such grant is refused (default deny). A list shows an agent only the
//! system tools its grants serve. A caller that is not an agent is judged by
//! the autonomy of the AI System it calls in, as on an external server.
//!
//! A grant names the server whose tool it governs (`<server id>/<tool>`):
//! a grant on a system tool names the tenant's system server, and a grant
//! of the same name on an external server ([`EXTERNAL`]) never reaches it.

use axum::body::Body;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use wiremock::MockServer;

use brutor_gateway_core::constants::system_server::agent_skill as ask;

use brutor_gateway_core::services::SharedState;

use super::common;
use super::run_controls_parity::{Caller, RUN, Surface, T, app, request, topology};

const SYSTEM_SURFACES: [Surface; 6] = [
    Surface::SkillServerList,
    Surface::SkillServerLoad,
    Surface::SkillServerReadResource,
    Surface::SkillServerRenderTemplate,
    Surface::SkillServerRunScript,
    Surface::SearchServerWeb,
];

/// The topology's external server.
const EXTERNAL: &str = "ms-rcpar";

/// The target of a grant on `tool` of `server`.
fn on(server: &str, tool: &str) -> String {
    format!("{server}/{tool}")
}

async fn grant(pool: &PgPool, id: &str, target: &str) {
    sqlx::query(
        "INSERT INTO agent_grants (id, tenant_id, agent_id, action_type, target, effect, enabled) \
         VALUES ($1, $2, $4, 'mcp_tool', $3, 'allow', true)",
    )
    .bind(id)
    .bind(T)
    .bind(target)
    .bind(crate::run_controls_parity::agent())
    .execute(pool)
    .await
    .expect("agent grant");
}

/// The topology of the parity matrix behind one key, with the agent's grants.
async fn setup(
    pool: &PgPool,
    rg: &str,
    caller: Caller,
    grants: &[String],
) -> (SharedState, String) {
    let upstream = MockServer::start().await;
    let key = topology(pool, &upstream.uri(), caller, rg).await;
    for (i, target) in grants.iter().enumerate() {
        grant(pool, &format!("g-sysgrant-{i}"), target).await;
    }
    (common::build_test_state(pool.clone()), key)
}

async fn send(
    state: &SharedState,
    req: axum::http::Request<Body>,
) -> (axum::http::StatusCode, String) {
    let resp = app(state, Surface::SkillServerList)
        .oneshot(req)
        .await
        .expect("router call");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    (status, String::from_utf8_lossy(&bytes).to_string())
}

async fn call(
    pool: &PgPool,
    rg: &str,
    caller: Caller,
    grants: &[String],
    req: impl FnOnce(&str) -> axum::http::Request<Body>,
) -> (axum::http::StatusCode, String) {
    let (state, key) = setup(pool, rg, caller, grants).await;
    send(&state, req(&key)).await
}

fn refused_by_grants(body: &str) -> bool {
    body.contains("agent_not_authorized")
}

/// A `tools/list` (or any JSON-RPC method) on the Agent Skills server.
fn rpc(server: &str, method: &str, params: Value, key: &str) -> axum::http::Request<Body> {
    let mut req = common::build_post_request(
        &format!("/v1/proxy/mcp/{server}"),
        json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}),
        Some(key),
        Some(T),
    );
    req.headers_mut().insert(
        "x-brutor-run-id",
        common::process_run(RUN).parse().expect("run header"),
    );
    req
}

const SKILL_SERVER: &str = "system-agent-skill-server-t-rcpar";

#[sqlx::test]
async fn an_agent_without_a_grant_is_refused_every_system_tool(pool: PgPool) {
    let (state, key) = setup(&pool, "rg-sysgrant-none", Caller::Agent, &[]).await;
    for surface in SYSTEM_SURFACES {
        let (status, body) = send(&state, request(surface, &key)).await;
        assert_eq!(
            status,
            axum::http::StatusCode::FORBIDDEN,
            "{surface:?}: an agent with no grant reached a system tool: {body}"
        );
        assert!(
            refused_by_grants(&body),
            "{surface:?}: not refused by the grants: {body}"
        );
        assert!(
            !body.contains("\"result\""),
            "{surface:?}: the tool answered: {body}"
        );
    }
}

#[sqlx::test]
async fn a_grant_for_one_system_tool_serves_that_tool_and_no_other(pool: PgPool) {
    let (status, body) = call(
        &pool,
        "rg-sysgrant-one",
        Caller::Agent,
        &[on(SKILL_SERVER, ask::TOOL_LIST)],
        |k| request(Surface::SkillServerList, k),
    )
    .await;
    assert!(
        status.is_success() && !refused_by_grants(&body),
        "the granted tool was refused ({status}): {body}"
    );
}

#[sqlx::test]
async fn a_grant_for_one_system_tool_does_not_reach_another(pool: PgPool) {
    let (status, body) = call(
        &pool,
        "rg-sysgrant-other",
        Caller::Agent,
        &[on(SKILL_SERVER, ask::TOOL_LIST)],
        |k| request(Surface::SkillServerRunScript, k),
    )
    .await;
    assert_eq!(status, axum::http::StatusCode::FORBIDDEN, "{body}");
    assert!(refused_by_grants(&body), "{body}");
}

#[sqlx::test]
async fn grants_for_external_tools_do_not_reach_system_tools(pool: PgPool) {
    let (status, body) = call(
        &pool,
        "rg-sysgrant-external",
        Caller::Agent,
        &[
            on(EXTERNAL, "do_thing"),
            on(EXTERNAL, "web_*"),
            on(EXTERNAL, "search"),
            // A system tool's name, granted on another server.
            on(EXTERNAL, "search__web"),
            on(EXTERNAL, "*"),
        ],
        |k| request(Surface::SearchServerWeb, k),
    )
    .await;
    assert_eq!(status, axum::http::StatusCode::FORBIDDEN, "{body}");
    assert!(refused_by_grants(&body), "{body}");
}

#[sqlx::test]
async fn a_glob_grant_reaches_the_system_tools_it_matches(pool: PgPool) {
    let (state, key) = setup(
        &pool,
        "rg-sysgrant-glob",
        Caller::Agent,
        &[on(SKILL_SERVER, "skills__*")],
    )
    .await;
    let (status, body) = send(&state, request(Surface::SkillServerList, &key)).await;
    assert!(
        status.is_success() && !refused_by_grants(&body),
        "({status}) {body}"
    );
    let (status, body) = send(&state, request(Surface::SearchServerWeb, &key)).await;
    assert_eq!(status, axum::http::StatusCode::FORBIDDEN, "{body}");
    assert!(refused_by_grants(&body), "{body}");
}

/// A `tools/call` that names no tool is refused for an agent before any
/// grant is asked: the gateway cannot judge a call it cannot name (`400`,
/// JSON-RPC `-32600`, `params.name` named), so nothing is run.
#[sqlx::test]
async fn a_tools_call_that_names_no_tool_is_refused_for_an_agent(pool: PgPool) {
    let (status, body) = call(
        &pool,
        "rg-sysgrant-noname",
        Caller::Agent,
        &[on(SKILL_SERVER, "skills__*")],
        |k| rpc(SKILL_SERVER, "tools/call", json!({"arguments": {}}), k),
    )
    .await;
    assert_eq!(status, axum::http::StatusCode::BAD_REQUEST, "{body}");
    let body: Value = serde_json::from_str(&body).expect("a JSON-RPC answer");
    assert_eq!(body["error"]["code"], -32600, "{body}");
    assert!(
        body["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("`params.name`")),
        "{body}"
    );
    assert!(body.get("result").is_none(), "{body}");
}

#[sqlx::test]
async fn a_list_shows_an_agent_only_the_system_tools_its_grants_serve(pool: PgPool) {
    let (status, body) = call(
        &pool,
        "rg-sysgrant-list",
        Caller::Agent,
        &[on(SKILL_SERVER, ask::TOOL_LIST)],
        |k| rpc(SKILL_SERVER, "tools/list", json!({}), k),
    )
    .await;
    assert!(status.is_success(), "({status}) {body}");
    let v: Value = serde_json::from_str(&body).expect("json-rpc body");
    let names: Vec<&str> = v
        .pointer("/result/tools")
        .and_then(Value::as_array)
        .expect("a tools list")
        .iter()
        .filter_map(|t| t.get("name").and_then(Value::as_str))
        .collect();
    assert_eq!(names, vec![ask::TOOL_LIST], "{body}");
}

#[sqlx::test]
async fn a_list_shows_an_agent_with_no_grant_no_system_tool(pool: PgPool) {
    let (status, body) = call(&pool, "rg-sysgrant-list-none", Caller::Agent, &[], |k| {
        rpc(SKILL_SERVER, "tools/list", json!({}), k)
    })
    .await;
    assert!(status.is_success(), "({status}) {body}");
    let v: Value = serde_json::from_str(&body).expect("json-rpc body");
    let tools = v
        .pointer("/result/tools")
        .and_then(Value::as_array)
        .expect("a tools list");
    assert!(tools.is_empty(), "{body}");
}

/// The list is rewritten after the system server answers it (the caller's
/// view, and every tool's price stamped), so it grows: the answer's
/// `Content-Length` is the body it sends. It once kept the server's own
/// length, and a client (the Portal, curl) got the list cut off there, as
/// JSON that does not parse.
#[sqlx::test]
async fn a_listed_answer_carries_the_length_of_the_body_it_sends(pool: PgPool) {
    let (state, key) = setup(&pool, "rg-sysgrant-length", Caller::ApiKey, &[]).await;
    let resp = app(&state, Surface::SkillServerList)
        .oneshot(rpc(SKILL_SERVER, "tools/list", json!({}), &key))
        .await
        .expect("router call");
    assert!(resp.status().is_success(), "{}", resp.status());
    let declared = resp
        .headers()
        .get(axum::http::header::CONTENT_LENGTH)
        .map(|v| {
            v.to_str()
                .expect("ascii")
                .parse::<usize>()
                .expect("a length")
        });
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    if let Some(declared) = declared {
        assert_eq!(
            declared,
            bytes.len(),
            "Content-Length is not the body's length"
        );
    }
    let v: Value = serde_json::from_slice(&bytes).expect("a whole JSON-RPC answer");
    assert!(
        v.pointer("/result/tools/0/_meta/brutor~1price").is_some(),
        "{v}"
    );
}

#[sqlx::test]
async fn a_caller_that_is_not_an_agent_needs_no_grant(pool: PgPool) {
    let (status, body) = call(&pool, "rg-sysgrant-key", Caller::ApiKey, &[], |k| {
        request(Surface::SkillServerList, k)
    })
    .await;
    assert!(
        status.is_success() && !refused_by_grants(&body),
        "({status}) {body}"
    );
}
