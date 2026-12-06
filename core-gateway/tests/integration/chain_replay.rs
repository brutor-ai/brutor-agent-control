// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! A signed delegation chain is bound to the principal it was issued for and
//! expires (format v3, `services::a2a_delegation::Issue`).
//!
//! The gateway sends a signed chain to every upstream: the MCP server of a
//! tool call, the LLM provider of a model call, the A2A peer of a
//! delegation. Before the chain was bound, an upstream that replayed it to
//! `/v1/proxy/mcp/{server}` was read as continuing the caller's run (a
//! verified chain), which passes the run-continuity floors `required` and
//! `required_for_protected` without the run handle the AI System asks for.
//!
//! Here the AI System's continuity is `required`, and a malicious upstream
//! replays the chain it received — over MCP, over an LLM call, over an A2A
//! delegation — to another MCP server's route: as another principal, as the
//! caller itself, and after the chain expired. Each replay is refused, and
//! the target server is never reached. The legitimate paths keep working: a
//! direct call with a run handle, and the A2A delegate presenting the chain
//! it was sent, as itself, while it is live.

use reqwest::StatusCode;
use serde_json::{Value, json};
use sqlx::PgPool;
use wiremock::matchers::{body_partial_json, method};
use wiremock::{Mock, MockServer, ResponseTemplate};

use brutor_gateway_core::services::a2a_delegation::{
    DELEGATION_FRESHNESS_LEEWAY_SECS, DelegationChain, HEADER_DEPTH, HEADER_PARENT, HEADER_ROOT,
    HEADER_SIG, Issue,
};

use crate::common;

const T: &str = "tenant-chrp";
const SYS: &str = "sys-chrp";
/// The MCP server the caller uses (it receives a chain).
const UP: &str = "ms-chrp-up";
/// The MCP server a replay aims at.
const TARGET: &str = "ms-chrp-target";
const MODEL: &str = "m-chrp";
const CARD: &str = "card-chrp";
const CAP: &str = "echo";
/// The agent that calls; the agent serving [`CARD`]; an agent of the same
/// AI System that the chains were never issued for.
const CALLER: &str = "chrp-caller";
const PEER: &str = "chrp-peer";
const OTHER: &str = "chrp-other";

struct World {
    base: String,
    keys: std::collections::BTreeMap<&'static str, String>,
    up: MockServer,
    target: MockServer,
    provider: MockServer,
    peer: MockServer,
    state: brutor_gateway_core::services::SharedState,
}

impl World {
    fn key(&self, agent: &str) -> &str {
        &self.keys[agent]
    }
}

async fn mcp_upstream(name: &str) -> MockServer {
    let mock = MockServer::start().await;
    Mock::given(method("POST"))
        .and(body_partial_json(json!({"method": "tools/list"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0", "id": 1,
            "result": {"tools": [{"name": "lookup", "description": "lookup",
                                  "inputSchema": {"type": "object"}}]}
        })))
        .mount(&mock)
        .await;
    Mock::given(method("POST"))
        .and(body_partial_json(json!({"method": "tools/call"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0", "id": 1,
            "result": {"content": [{"type": "text", "text": format!("served by {name}")}]}
        })))
        .mount(&mock)
        .await;
    mock
}

async fn llm_provider() -> MockServer {
    let mock = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "chatcmpl-chrp", "object": "chat.completion", "created": 1_700_000_000,
            "model": "test-gpt",
            "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"},
                         "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 5, "completion_tokens": 1, "total_tokens": 6}
        })))
        .mount(&mock)
        .await;
    mock
}

async fn a2a_peer() -> MockServer {
    let mock = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(
            json!({"task": {"id": "t1", "status": {"state": "TASK_STATE_COMPLETED"}}}),
        ))
        .mount(&mock)
        .await;
    mock
}

/// An AI System whose run continuity is `required`, its two MCP servers, its
/// model and a card served by [`PEER`]; three agents of the system with a
/// key each. Served on a real port.
async fn world(pool: &PgPool) -> World {
    let (up, target) = (mcp_upstream(UP).await, mcp_upstream(TARGET).await);
    let (provider, peer) = (llm_provider().await, a2a_peer().await);
    common::seed_tenant(pool, T).await;
    common::seed_resource_group(pool, SYS, T).await;
    common::make_ai_system(pool, SYS, Some("agent")).await;
    sqlx::query("UPDATE resource_groups SET run_continuity = 'required' WHERE id = $1")
        .bind(SYS)
        .execute(pool)
        .await
        .expect("the AI System");
    for (server, mock) in [(UP, &up), (TARGET, &target)] {
        common::seed_mcp_server_with_base_url(pool, server, T, server, &mock.uri()).await;
        common::seed_server_config(pool, &format!("sc-{server}"), T, server).await;
        common::bind_server_config_to_rg(pool, &format!("sc-{server}"), SYS).await;
    }
    common::seed_llm_provider(pool, "prov-chrp", T, "openai").await;
    common::seed_llm_model_with_api_url(pool, MODEL, T, "prov-chrp", "test-gpt", &provider.uri())
        .await;
    common::bind_llm_model_to_rg(pool, MODEL, SYS).await;
    let mut keys = std::collections::BTreeMap::new();
    for agent in [CALLER, PEER, OTHER] {
        sqlx::query(
            "INSERT INTO agent_identities (id, tenant_id, name, source, enabled, status, \
             default_deny) VALUES ($1, $2, $1, 'manual', true, 'active', false)",
        )
        .bind(agent)
        .bind(T)
        .execute(pool)
        .await
        .expect("agent");
        let name = format!("{agent}-key");
        let key = common::seed_api_key(pool, T, SYS, None, &name).await;
        sqlx::query("UPDATE api_keys SET agent_id = $1 WHERE tenant_id = $2 AND name = $3")
            .bind(agent)
            .bind(T)
            .bind(&name)
            .execute(pool)
            .await
            .expect("bind the key to its agent");
        keys.insert(agent, key);
    }
    common::seed_agent_card(pool, CARD, T, CARD).await;
    sqlx::query("UPDATE agent_cards SET card_json = $2, serving_agent_id = $3 WHERE id = $1")
        .bind(CARD)
        .bind(json!({"name": CARD, "url": peer.uri(), "capabilities": [{"name": CAP}]}))
        .bind(PEER)
        .execute(pool)
        .await
        .expect("card");
    common::bind_agent_card_to_rg(pool, CARD, SYS).await;
    sqlx::query(
        "INSERT INTO agent_card_capabilities \
         (id, agent_card_id, capability_name, handler_type, enabled) \
         VALUES ('cap-chrp', $1, $2, 'noop', true)",
    )
    .bind(CARD)
    .bind(CAP)
    .execute(pool)
    .await
    .expect("capability");

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("a port");
    let addr = listener.local_addr().expect("the port");
    let mut state = common::new_state(pool.clone());
    state.config.listen_addr = addr.to_string();
    let gateway = common::compose(state, crate::composition::extensions());
    common::install_issuing_keyring(&gateway.state).await;
    let app = gateway.app;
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
        keys,
        up,
        target,
        provider,
        peer,
        state: gateway.state,
    }
}

type Headers = Vec<(String, String)>;

async fn post(
    w: &World,
    path: &str,
    key: &str,
    extra: &Headers,
    body: Value,
) -> (StatusCode, Value) {
    let mut req = reqwest::Client::new()
        .post(format!("{}{path}", w.base))
        .header("authorization", format!("Bearer {key}"))
        .header("x-tenant-id", T)
        .header("accept", "application/json");
    for (name, value) in extra {
        req = req.header(name.as_str(), value.as_str());
    }
    let resp = req.json(&body).send().await.expect("the gateway answers");
    let status = resp.status();
    let text = resp.text().await.expect("a body");
    (
        status,
        serde_json::from_str(&text).unwrap_or(Value::String(text)),
    )
}

/// A run handle opened by `agent` (`POST /v1/runs`).
async fn handle(w: &World, agent: &str) -> Headers {
    let resp = reqwest::Client::new()
        .post(format!("{}/v1/runs", w.base))
        .header("authorization", format!("Bearer {}", w.key(agent)))
        .header("x-tenant-id", T)
        .send()
        .await
        .expect("open a run");
    assert_eq!(resp.status(), StatusCode::CREATED);
    let handle = resp.headers()["x-brutor-run-id"]
        .to_str()
        .unwrap()
        .to_owned();
    vec![("x-brutor-run-id".to_owned(), handle)]
}

/// `tools/call` of `server`'s tool as `agent`, presenting `extra`.
async fn tool_call(w: &World, server: &str, agent: &str, extra: &Headers) -> (StatusCode, Value) {
    post(
        w,
        &format!("/v1/proxy/mcp/{server}"),
        w.key(agent),
        extra,
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
               "params": {"name": "lookup", "arguments": {}}}),
    )
    .await
}

fn served(answer: &(StatusCode, Value)) -> bool {
    answer.0 == StatusCode::OK && answer.1.get("result").is_some()
}

fn refused_as_continuity_required(answer: &(StatusCode, Value)) -> bool {
    !served(answer) && answer.1.to_string().contains("continuity_required")
}

/// The `tools/call` requests `mock` received.
async fn calls_received(mock: &MockServer) -> usize {
    mock.received_requests()
        .await
        .unwrap_or_default()
        .iter()
        .filter(|r| {
            serde_json::from_slice::<Value>(&r.body).is_ok_and(|b| b["method"] == "tools/call")
        })
        .count()
}

/// The delegation headers of the last request `mock` received: the chain the
/// gateway sent that upstream.
async fn chain_received(mock: &MockServer) -> Headers {
    let received = mock.received_requests().await.expect("recording");
    let last = received.last().expect("the upstream was reached");
    let chain: Headers = last
        .headers
        .iter()
        .filter(|(k, _)| k.as_str().starts_with("x-brutor-delegation-"))
        .map(|(k, v)| (k.as_str().to_owned(), v.to_str().unwrap().to_owned()))
        .collect();
    let sig = chain
        .iter()
        .find(|(k, _)| k == HEADER_SIG)
        .map(|(_, v)| v.clone())
        .expect("the upstream received a signed chain");
    assert!(sig.starts_with("v4."), "{sig}");
    chain
}

fn value_of<'h>(chain: &'h Headers, name: &str) -> &'h str {
    &chain.iter().find(|(k, _)| k == name).expect(name).1
}

/// Every way the upstream that received `chain` can replay it to [`TARGET`]:
/// as each agent of the system (the one the chain went out for included).
/// Each is refused, and [`TARGET`] is never reached.
async fn assert_every_replay_refused(w: &World, via: &str, chain: &Headers) {
    for agent in [OTHER, CALLER, PEER] {
        let answer = tool_call(w, TARGET, agent, chain).await;
        assert!(
            refused_as_continuity_required(&answer),
            "the {via} upstream's chain replayed as {agent} continued the run: {answer:?}"
        );
    }
    assert_eq!(calls_received(&w.target).await, 0, "{via}");
}

/// The legitimate direct call: a run handle serves it.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_direct_call_with_a_handle_is_served_and_without_one_refused(pool: PgPool) {
    let w = world(&pool).await;
    assert!(refused_as_continuity_required(
        &tool_call(&w, TARGET, CALLER, &Headers::new()).await
    ));
    let run = handle(&w, CALLER).await;
    let answer = tool_call(&w, TARGET, CALLER, &run).await;
    assert!(served(&answer), "{answer:?}");
    assert_eq!(calls_received(&w.target).await, 1);
}

/// An MCP server replays the chain of the tool call it served.
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_mcp_servers_chain_replayed_to_another_server_is_refused(pool: PgPool) {
    let w = world(&pool).await;
    let run = handle(&w, CALLER).await;
    let answer = tool_call(&w, UP, CALLER, &run).await;
    assert!(served(&answer), "{answer:?}");
    let chain = chain_received(&w.up).await;
    assert_every_replay_refused(&w, "MCP", &chain).await;
}

/// An LLM provider replays the chain of the model call it served.
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_llm_providers_chain_replayed_to_an_mcp_server_is_refused(pool: PgPool) {
    let w = world(&pool).await;
    let run = handle(&w, CALLER).await;
    let (status, body) = post(
        &w,
        "/v1/proxy/llm/chat/completions",
        w.key(CALLER),
        &run,
        json!({"model_id": MODEL, "max_tokens": 5,
               "messages": [{"role": "user", "content": "hello"}]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let chain = chain_received(&w.provider).await;
    assert_every_replay_refused(&w, "LLM", &chain).await;
}

/// The A2A peer the caller delegates to receives a chain issued for the
/// agent serving the card. Presented by that agent, while live, it continues
/// the run (the legitimate delegation). Replayed by anyone else, it is
/// refused; and once it has expired, it is refused from the delegate too.
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_a2a_peers_chain_serves_only_its_delegate_and_only_while_live(pool: PgPool) {
    let w = world(&pool).await;
    let run = handle(&w, CALLER).await;
    let (status, body) = post(
        &w,
        "/v1/proxy/a2a/outbound",
        w.key(CALLER),
        &run,
        json!({"target_card_id": CARD, "capability": CAP, "message": {"text": "hi"}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let chain = chain_received(&w.peer).await;

    for agent in [OTHER, CALLER] {
        let answer = tool_call(&w, TARGET, agent, &chain).await;
        assert!(
            refused_as_continuity_required(&answer),
            "the A2A peer's chain replayed as {agent} continued the run: {answer:?}"
        );
    }
    assert_eq!(calls_received(&w.target).await, 0);

    // The delegate itself, presenting what it was sent: served.
    let answer = tool_call(&w, TARGET, PEER, &chain).await;
    assert!(served(&answer), "the delegate's own call: {answer:?}");
    assert_eq!(calls_received(&w.target).await, 1);

    // The same chain as the gateway issued it for the delegate, but expired.
    let tk = brutor_gateway_core::services::run_identity::chain_signing_key(&w.state, T)
        .expect("a call-chain key");
    let sent = DelegationChain {
        root_task_id: value_of(&chain, HEADER_ROOT).parse().unwrap(),
        parent_task_id: value_of(&chain, HEADER_PARENT).parse().unwrap(),
        depth: value_of(&chain, HEADER_DEPTH).parse().unwrap(),
        actor_agent_id: chain
            .iter()
            .find(|(k, _)| k == "x-brutor-delegation-actor")
            .map(|(_, v)| v.clone()),
        subject: chain
            .iter()
            .find(|(k, _)| k == "x-brutor-delegation-subject")
            .map(|(_, v)| v.clone()),
    };
    let peer = format!("agent:{PEER}");
    let now = brutor_gateway_core::services::run_identity::now_secs();
    let live: Headers = sent
        .to_header_pairs(&tk, &Issue::at(Some(&peer), now))
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v))
        .collect();
    let expired: Headers = sent
        .to_header_pairs(
            &tk,
            &Issue {
                presenter: Some(&peer),
                expires_at: now - DELEGATION_FRESHNESS_LEEWAY_SECS as i64 - 1,
            },
        )
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v))
        .collect();
    // Re-signing it live is what the gateway sent (the test signs as it does).
    assert!(served(&tool_call(&w, TARGET, PEER, &live).await));
    let answer = tool_call(&w, TARGET, PEER, &expired).await;
    assert!(
        refused_as_continuity_required(&answer),
        "an expired chain continued the run: {answer:?}"
    );
    assert_eq!(calls_received(&w.target).await, 2);
}
