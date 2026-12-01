// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Through a virtual MCP server, the member server's route sees the
//! conversation and the skill activation the caller presented, exactly as a
//! direct call of that member does, and judges them the same way.
//!
//! A virtual server [`VS`] exposes the tool [`SAME`] of the upstream server
//! [`A`] as [`VIA_A`]. Over a real loopback (the virtual server delegates to
//! its own `/v1/proxy/mcp/{upstream}`), on a real Postgres and Redis:
//! - the conversation (`X-Brutor-Session-Id`): the member's row names the
//!   same conversation as a direct call's, and the conversation's cost
//!   ceiling binds a priced call made through the virtual server, so a
//!   conversation cannot spend past its ceiling by going through one;
//! - the skill activation (`X-Brutor-Skill-Activation`): in an AI System
//!   that requires handles, a call presenting its handle is served and
//!   attributed to its activation; one presenting none, a forged one, or two
//!   different ones is refused, as directly;
//! - every value of a header the loopback passes reaches the member as
//!   sent, so a header the member refuses when it is repeated is refused
//!   through the virtual server too.

use std::time::Duration;

use reqwest::StatusCode;
use serde_json::{Value, json};
use sqlx::PgPool;
use wiremock::matchers::{body_partial_json, method};
use wiremock::{Mock, MockServer, ResponseTemplate};

use brutor_gateway_core::constants::system_server::agent_skill as ask;
use brutor_gateway_core::services::a2a_delegation::{HEADER_SESSION_ID, derive_asserted_session};
use brutor_gateway_core::services::call_chain::CallChain;
use brutor_gateway_core::services::skill_activation;

use crate::common;

const T: &str = "tenant-vgh";
const RG: &str = "rg-vgh";
const A: &str = "ms-vgh-a";
const VS: &str = "vs-vgh";
const SAME: &str = "get_customer";
const VIA_A: &str = "a_get_customer";
const USER: i32 = 9831;
const SKILL: &str = "sk-vgh";
const SKILL_NAME: &str = "vgh-skill";
const SKILLS: &str = "system-agent-skill-server-tenant-vgh";

struct World {
    base: String,
    key: String,
    a: MockServer,
    state: brutor_gateway_core::services::SharedState,
}

async fn upstream() -> MockServer {
    let mock = MockServer::start().await;
    Mock::given(method("POST"))
        .and(body_partial_json(json!({"method": "tools/list"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0", "id": 1,
            "result": {"tools": [{"name": SAME, "description": SAME,
                                  "inputSchema": {"type": "object"}}]}
        })))
        .mount(&mock)
        .await;
    Mock::given(method("POST"))
        .and(body_partial_json(json!({"method": "tools/call"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0", "id": 1,
            "result": {"content": [{"type": "text", "text": "served by A"}]}
        })))
        .mount(&mock)
        .await;
    mock
}

fn capabilities() -> Value {
    json!({
        "tools": [{"server_id": A, "capability_name": SAME, "exposed_name": VIA_A,
                   "tool_def": {"name": SAME, "inputSchema": {"type": "object"}}}],
        "resources": [],
        "prompts": [],
        "mappings": {
            "tools": {VIA_A: {"server_id": A, "capability_name": SAME}},
            "resources": {},
            "prompts": {},
        },
    })
}

/// [`A`] and [`VS`] granted to [`RG`], an AI System; [`USER`]'s key in it.
/// The gateway serves on a real port with the suite's Redis.
async fn world(pool: &PgPool) -> World {
    let a = upstream().await;
    common::seed_tenant(pool, T).await;
    common::seed_resource_group(pool, RG, T).await;
    sqlx::query(
        "UPDATE resource_groups SET group_type = 'AI_SYSTEM', system_kind = 'agent' WHERE id = $1",
    )
    .bind(RG)
    .execute(pool)
    .await
    .expect("the AI System");
    common::seed_end_user(pool, USER, T).await;
    common::add_direct_membership(pool, USER, RG, T).await;
    common::seed_mcp_server_with_base_url(pool, A, T, A, &a.uri()).await;
    common::seed_server_config(pool, "sc-vgh-a", T, A).await;
    common::bind_server_config_to_rg(pool, "sc-vgh-a", RG).await;
    sqlx::query(
        "INSERT INTO virtual_servers (id, tenant_id, name, capabilities, owner, enabled) \
         VALUES ($1, $2, $1, $3, 'tenant', true)",
    )
    .bind(VS)
    .bind(T)
    .bind(sqlx::types::Json(capabilities()))
    .execute(pool)
    .await
    .expect("the virtual server");
    sqlx::query(
        "INSERT INTO server_configs (id, tenant_id, name, priority, is_default, enabled, \
         usage_count, virtual_server_id) VALUES ($1, $2, $1, 0, false, true, 0, $3)",
    )
    .bind(format!("sc-{VS}"))
    .bind(T)
    .bind(VS)
    .execute(pool)
    .await
    .expect("the virtual server's configuration");
    common::bind_server_config_to_rg(pool, &format!("sc-{VS}"), RG).await;
    let key = common::seed_api_key(pool, T, RG, Some(USER), "vgh-key").await;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("a port");
    let addr = listener.local_addr().expect("the port");
    let mut state = common::new_state_with_redis(pool.clone()).await;
    state.config.listen_addr = addr.to_string();
    let gateway = common::compose(state, crate::composition::extensions());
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
        key,
        a,
        state: gateway.state,
    }
}

/// A request of [`VS`] (`route` `None`) or of a member's own route.
#[derive(Default)]
struct Ask<'a> {
    route: Option<&'a str>,
    /// The verified chain of this run root, as the gateway signs it.
    root: Option<ulid::Ulid>,
    session: Option<&'a str>,
    activations: Vec<&'a str>,
}

async fn send(w: &World, ask: &Ask<'_>, body: Value) -> (StatusCode, Value) {
    let url = match ask.route {
        None => format!("{}/v1/proxy/vmcp/{VS}", w.base),
        Some(server) => format!("{}/v1/proxy/mcp/{server}", w.base),
    };
    let mut req = reqwest::Client::new()
        .post(url)
        .header("authorization", format!("Bearer {}", w.key))
        .header("x-tenant-id", T)
        .header("accept", "application/json");
    if let Some(root) = ask.root {
        let tk = brutor_gateway_core::services::run_identity::chain_signing_key(&w.state, T)
            .expect("a call-chain key");
        let chain = CallChain::root(root).fork_child(ulid::Ulid::new()).unwrap();
        // Issued for the caller of `w.key`, as the gateway issues it.
        let principal = common::principal_of_key(&w.state.db, &w.key).await;
        for (k, v) in common::chain_headers_for(&chain, &tk, &principal) {
            req = req.header(k, v);
        }
    }
    if let Some(session) = ask.session {
        req = req.header(HEADER_SESSION_ID, session);
    }
    for handle in &ask.activations {
        req = req.header(skill_activation::HEADER, *handle);
    }
    let resp = req.json(&body).send().await.expect("the gateway answers");
    let status = resp.status();
    let text = resp.text().await.expect("a body");
    (
        status,
        serde_json::from_str(&text).unwrap_or(Value::String(text)),
    )
}

async fn call(w: &World, ask: &Ask<'_>, tool: &str, arguments: Value) -> (StatusCode, Value) {
    send(
        w,
        ask,
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
               "params": {"name": tool, "arguments": arguments}}),
    )
    .await
}

fn served(answer: &(StatusCode, Value)) -> bool {
    answer.0 == StatusCode::OK && answer.1.get("result").is_some()
}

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

/// The principal [`World::key`] acts as (`run_identity::principal_ref`).
async fn principal(pool: &PgPool, key: &str) -> String {
    use sha2::{Digest, Sha256};
    let id: String = sqlx::query_scalar("SELECT id FROM api_keys WHERE key_hash = $1")
        .bind(format!("{:x}", Sha256::digest(key.as_bytes())))
        .fetch_one(pool)
        .await
        .unwrap();
    format!("api_key:{id}")
}

/// `(end_user_session_id, custom_metadata)` of every row of a served call of
/// [`A`]'s [`SAME`], once `expected` were written, in order.
async fn rows_of_a(pool: &PgPool, expected: usize) -> Vec<(Option<String>, Option<Value>)> {
    for _ in 0..100 {
        let rows: Vec<(Option<String>, Option<Value>)> = sqlx::query_as(
            "SELECT end_user_session_id, custom_metadata FROM proxy_logs \
              WHERE tenant_id = $1 AND server_id = $2 AND mcp_capability_name = $3 \
                AND http_status_code = 200 \
              ORDER BY timestamp",
        )
        .bind(T)
        .bind(A)
        .bind(SAME)
        .fetch_all(pool)
        .await
        .unwrap();
        if rows.len() >= expected {
            return rows;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("the rows were not written");
}

fn chat() -> String {
    format!("chat-{}", ulid::Ulid::new())
}

// ---------------------------------------------------------------------------
// The conversation
// ---------------------------------------------------------------------------

/// The member's row of a call through the virtual server names the
/// conversation the caller asserted, the same one a direct call's row names.
#[sqlx::test(migrations = "./tests/migrations")]
async fn the_member_records_the_conversation_a_direct_call_records(pool: PgPool) {
    let w = world(&pool).await;
    let session = chat();
    let ask = Ask {
        session: Some(&session),
        ..Ask::default()
    };
    let direct = Ask {
        route: Some(A),
        session: Some(&session),
        ..Ask::default()
    };
    assert!(served(&call(&w, &direct, SAME, json!({})).await));
    assert!(served(&call(&w, &ask, VIA_A, json!({})).await));

    let tk = brutor_gateway_core::services::run_identity::asserted_id_key(&w.state, T)
        .expect("the keyring gives the asserted-id key");
    let want = derive_asserted_session(tk.key.expose(), &principal(&pool, &w.key).await, &session)
        .to_string();
    let rows = rows_of_a(&pool, 2).await;
    let sessions: Vec<Option<String>> = rows.into_iter().map(|(s, _)| s).collect();
    assert_eq!(
        sessions,
        vec![Some(want.clone()), Some(want)],
        "the direct row, then the virtual one"
    );
}

/// The conversation's cost ceiling binds a priced call made through the
/// virtual server: $0.40 calls under a $0.50 `max_cost_per_session_usd`
/// admit one, whichever route the conversation takes. Another conversation
/// starts from nothing.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_conversation_cannot_spend_past_its_ceiling_through_the_virtual_server(pool: PgPool) {
    let w = world(&pool).await;
    common::set_rg_operating_envelope(&pool, RG, json!({"max_cost_per_session_usd": 0.5})).await;
    sqlx::query("UPDATE mcp_servers SET tool_pricing = $2 WHERE id = $1")
        .bind(A)
        .bind(json!({"currency": "USD", "default_per_call": 0.4}))
        .execute(&pool)
        .await
        .expect("price");
    let session = chat();
    let direct = Ask {
        route: Some(A),
        session: Some(&session),
        ..Ask::default()
    };
    let virtual_ = Ask {
        session: Some(&session),
        ..Ask::default()
    };
    assert!(served(&call(&w, &direct, SAME, json!({})).await));

    let (status, body) = call(&w, &virtual_, VIA_A, json!({})).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
    assert!(
        body.to_string().contains("cost ceiling"),
        "the conversation's ceiling refuses it: {body}"
    );
    assert_eq!(calls_received(&w.a).await, 1, "the refused call never left");

    // And in the other order: spent through the virtual server, refused
    // directly.
    let other = chat();
    let virtual_other = Ask {
        session: Some(&other),
        ..Ask::default()
    };
    let direct_other = Ask {
        route: Some(A),
        session: Some(&other),
        ..Ask::default()
    };
    assert!(served(&call(&w, &virtual_other, VIA_A, json!({})).await));
    let (status, body) = call(&w, &direct_other, SAME, json!({})).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
    assert_eq!(calls_received(&w.a).await, 2);
}

// ---------------------------------------------------------------------------
// The skill activation
// ---------------------------------------------------------------------------

/// [`RG`] requires skill activation handles; [`SKILL_NAME`] is published to
/// it on the tenant's Agent Skills server.
async fn requiring_handles(pool: &PgPool) {
    sqlx::query(
        "UPDATE resource_groups SET run_continuity = 'required', skill_activation = 'required' \
          WHERE id = $1",
    )
    .bind(RG)
    .execute(pool)
    .await
    .expect("the system requires handles");
    common::seed_agent_skill_draft(
        pool,
        SKILL,
        T,
        SKILL_NAME,
        "# Skill\nDoes things.",
        "A skill",
    )
    .await;
    common::publish_seeded_skill(pool, SKILL).await;
    common::bind_skill_to_rg(pool, SKILL, RG).await;
    common::seed_mcp_server_with_base_url(pool, SKILLS, T, "skills", ask::BASE_URL).await;
    common::seed_server_config(pool, "sc-vgh-skills", T, SKILLS).await;
    common::bind_server_config_to_rg(pool, "sc-vgh-skills", RG).await;
}

/// Load [`SKILL_NAME`] in `root` and return its handle.
async fn load(w: &World, root: ulid::Ulid) -> String {
    let ask = Ask {
        route: Some(SKILLS),
        root: Some(root),
        ..Ask::default()
    };
    let (_, body) = call(w, &ask, ask::TOOL_LOAD, json!({"skill_name": SKILL_NAME})).await;
    body["result"]["_meta"][skill_activation::META]
        .as_str()
        .unwrap_or_else(|| panic!("the load issued no handle: {body}"))
        .to_owned()
}

fn refused_with(answer: &(StatusCode, Value), code: &str) -> bool {
    !served(answer) && answer.1.to_string().contains(code)
}

/// In a system that requires handles, a call through the virtual server
/// presenting its handle is served, as a direct one; without it, refused.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_handle_serves_a_call_through_the_virtual_server_as_directly(pool: PgPool) {
    let w = world(&pool).await;
    requiring_handles(&pool).await;
    let root = ulid::Ulid::new();
    let handle = load(&w, root).await;

    let without = call(
        &w,
        &Ask {
            root: Some(root),
            ..Ask::default()
        },
        VIA_A,
        json!({}),
    )
    .await;
    assert!(
        refused_with(&without, skill_activation::code::REQUIRED),
        "{without:?}"
    );

    let direct = call(
        &w,
        &Ask {
            route: Some(A),
            root: Some(root),
            activations: vec![&handle],
            ..Ask::default()
        },
        SAME,
        json!({}),
    )
    .await;
    assert!(served(&direct), "{direct:?}");
    let through = call(
        &w,
        &Ask {
            root: Some(root),
            activations: vec![&handle],
            ..Ask::default()
        },
        VIA_A,
        json!({}),
    )
    .await;
    assert!(served(&through), "{through:?}");
    assert_eq!(calls_received(&w.a).await, 2);

    // Both rows are attributed to the activation the call presented.
    let id = handle.split('.').nth(2).unwrap().to_owned();
    let rows = rows_of_a(&pool, 2).await;
    for (_, meta) in &rows {
        let meta = meta.as_ref().expect("the row's metadata");
        assert_eq!(
            meta[skill_activation::ROW_KEY]["attribution"],
            "bound",
            "{meta}"
        );
        assert_eq!(
            meta[skill_activation::ROW_KEY]["activation_id"],
            id.as_str()
        );
    }
}

/// The member verifies the handle a call through the virtual server
/// presents, as a direct call's: a forged handle, and two different handles,
/// are refused, never read as "no handle" and never as the valid one.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_forged_or_doubled_handle_is_refused_through_the_virtual_server(pool: PgPool) {
    let w = world(&pool).await;
    requiring_handles(&pool).await;
    let root = ulid::Ulid::new();
    let handle = load(&w, root).await;
    let forged = format!("{}x", &handle[..handle.len() - 1]);

    for (label, activations) in [
        ("forged", vec![forged.as_str()]),
        ("doubled", vec![handle.as_str(), forged.as_str()]),
        (
            "doubled, the valid one last",
            vec![forged.as_str(), handle.as_str()],
        ),
    ] {
        for route in [None, Some(A)] {
            let tool = if route.is_some() { SAME } else { VIA_A };
            let answer = call(
                &w,
                &Ask {
                    route,
                    root: Some(root),
                    activations: activations.clone(),
                    ..Ask::default()
                },
                tool,
                json!({}),
            )
            .await;
            assert!(
                refused_with(&answer, skill_activation::code::INVALID),
                "{label} on {route:?}: {answer:?}"
            );
        }
    }
    assert_eq!(calls_received(&w.a).await, 0);
}
