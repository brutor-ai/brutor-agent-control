// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! An agent's `mcp_tool` grants and a group's `mcp_input` argument policies
//! govern one server's tools, never a tool of the same name on another.
//!
//! The grant plane and the argument policies once matched an MCP call by the
//! tool's name alone: two servers that each offer a tool named
//! [`SAME`] were one target, so an allow written for the tool of server
//! [`A`] allowed the tool of server [`B`] too, and a deny, a hold or an
//! argument policy written for [`A`] fell on [`B`]. A target now names its
//! server (`<server id>/<tool>`), matched part by part, and a stored target
//! that names no server cannot say what it governs: a grant on one denies the
//! tool on every server, a policy on one refuses the tool's calls on every
//! server (fail closed).

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use wiremock::matchers::{body_partial_json, method};
use wiremock::{Mock, MockServer, ResponseTemplate};

use super::workload_identity as wl;
use crate::common;

const T: &str = "tenant-mgs";
const RG: &str = "rg-mgs";
const A: &str = "ms-mgs-a";
const B: &str = "ms-mgs-b";
/// A tool both servers offer.
const SAME: &str = "delete_record";
const READ: &str = "read_record";
const AGENT: &str = "agent-mgs";
const SUB: &str = "spiffe://mgs.example/agent";
const ISSUER: &str = "https://idp.mgs.example/";
const KID: &str = "kid-mgs";

struct World {
    app: Router,
    _a: MockServer,
    _b: MockServer,
    _jwks: MockServer,
}

async fn upstream() -> MockServer {
    let mock = MockServer::start().await;
    let listed: Vec<Value> = [SAME, READ]
        .iter()
        .map(|t| json!({"name": t, "description": t, "inputSchema": {"type": "object"}}))
        .collect();
    Mock::given(method("POST"))
        .and(body_partial_json(json!({"method": "tools/list"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0", "id": 1, "result": {"tools": listed}
        })))
        .mount(&mock)
        .await;
    Mock::given(method("POST"))
        .and(body_partial_json(json!({"method": "tools/call"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0", "id": 1,
            "result": {"content": [{"type": "text", "text": "done"}]}
        })))
        .mount(&mock)
        .await;
    mock
}

/// Two servers offering the same tools, both in [`RG`]; a default-deny
/// agent member of [`RG`] holding `grants` (`(target, effect)`).
async fn world(pool: &PgPool, grants: &[(&str, &str)]) -> World {
    let (a, b) = (upstream().await, upstream().await);
    common::seed_tenant(pool, T).await;
    common::seed_resource_group(pool, RG, T).await;
    for (server, uri) in [(A, a.uri()), (B, b.uri())] {
        common::seed_mcp_server_with_base_url(pool, server, T, server, &uri).await;
        common::seed_server_config(pool, &format!("sc-{server}"), T, server).await;
        common::bind_server_config_to_rg(pool, &format!("sc-{server}"), RG).await;
    }
    let jwks = wl::mock_jwks(KID).await;
    wl::seed_idp(pool, "idp-mgs", T, ISSUER, &format!("{}/jwks", jwks.uri())).await;
    wl::seed_agent_with_idp(pool, AGENT, T, "idp-mgs", SUB).await;
    sqlx::query(
        "INSERT INTO resource_group_agent_members (tenant_id, agent_id, group_id, joined_at) \
         VALUES ($1, $2, $3, clock_timestamp())",
    )
    .bind(T)
    .bind(AGENT)
    .bind(RG)
    .execute(pool)
    .await
    .expect("membership");
    for (i, (target, effect)) in grants.iter().enumerate() {
        grant(pool, &format!("g-mgs-{i}"), target, effect).await;
    }
    World {
        app: common::edition_app(pool.clone()),
        _a: a,
        _b: b,
        _jwks: jwks,
    }
}

async fn grant(pool: &PgPool, id: &str, target: &str, effect: &str) {
    sqlx::query(
        "INSERT INTO agent_grants (id, tenant_id, agent_id, action_type, target, effect, enabled) \
         VALUES ($1, $2, $3, 'mcp_tool', $4, $5, true)",
    )
    .bind(id)
    .bind(T)
    .bind(AGENT)
    .bind(target)
    .bind(effect)
    .execute(pool)
    .await
    .expect("grant");
}

/// An `mcp_input` policy on `target` in [`RG`]: refuses an `amount` over 10.
async fn policy(pool: &PgPool, id: &str, target: &str) {
    sqlx::query(
        "INSERT INTO argument_policies \
         (id, tenant_id, name, surface, target, argument_key, analyzer, \
          analyzer_config, rules, enabled, severity, created_at, updated_at) \
         VALUES ($1, $2, $1, 'mcp_input', $3, '*', 'json', NULL, $4::jsonb, true, 'deny', now(), now())",
    )
    .bind(id)
    .bind(T)
    .bind(target)
    .bind(
        json!([{"deny_if": "field_gt", "field": "amount", "value": 10,
                "message": "amount over the limit"}])
        .to_string(),
    )
    .execute(pool)
    .await
    .expect("policy");
    sqlx::query(
        "INSERT INTO resource_group_argument_policies (resource_group_id, argument_policy_id) \
         VALUES ($1, $2)",
    )
    .bind(RG)
    .bind(id)
    .execute(pool)
    .await
    .expect("bind the policy");
}

fn agent_token() -> String {
    wl::mint_token(
        ISSUER,
        SUB,
        KID,
        (common::db_now().unix_seconds() + 3600) as usize,
    )
}

fn rpc(server: &str, bearer: &str, body: Value) -> Request<Body> {
    let mut req = common::build_post_request(
        &format!("/v1/proxy/mcp/{server}"),
        body,
        Some(bearer),
        Some(T),
    );
    req.headers_mut()
        .insert("accept", "application/json".parse().expect("accept"));
    req
}

async fn send(app: &Router, req: Request<Body>) -> (StatusCode, Value) {
    let resp = app.clone().oneshot(req).await.expect("router");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    (
        status,
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned())),
    )
}

#[derive(Debug, PartialEq, Eq)]
enum Served {
    /// Answered by the upstream.
    Now,
    /// Held for a person (428 / 202).
    Held,
    /// Refused.
    Refused,
}

async fn call(w: &World, bearer: &str, server: &str, tool: &str, arguments: Value) -> Served {
    let (status, body) = send(
        &w.app,
        rpc(
            server,
            bearer,
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                   "params": {"name": tool, "arguments": arguments}}),
        ),
    )
    .await;
    if status == StatusCode::OK && body.get("result").is_some() {
        Served::Now
    } else if status == StatusCode::PRECONDITION_REQUIRED || status == StatusCode::ACCEPTED {
        Served::Held
    } else {
        Served::Refused
    }
}

async fn listed(w: &World, bearer: &str, server: &str) -> Vec<String> {
    let (status, body) = send(
        &w.app,
        rpc(
            server,
            bearer,
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{server}: {body}");
    let mut names: Vec<String> = body["result"]["tools"]
        .as_array()
        .unwrap_or_else(|| panic!("no tools in {body}"))
        .iter()
        .map(|t| t["name"].as_str().expect("a name").to_string())
        .collect();
    names.sort();
    names
}

fn on(server: &str, tool: &str) -> String {
    format!("{server}/{tool}")
}

/// The flaw: an allow for the tool of [`A`] allowed the tool of the same
/// name on [`B`], on the call and in the list.
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_allow_on_one_servers_tool_does_not_allow_the_same_name_on_another(pool: PgPool) {
    let w = world(&pool, &[(&on(A, SAME), "allow")]).await;
    let token = agent_token();
    assert_eq!(call(&w, &token, A, SAME, json!({})).await, Served::Now);
    assert_eq!(
        call(&w, &token, B, SAME, json!({})).await,
        Served::Refused,
        "the allow written for {A} served {B}'s tool of the same name"
    );
    assert_eq!(listed(&w, &token, A).await, vec![SAME.to_string()]);
    assert!(listed(&w, &token, B).await.is_empty(), "B lists A's grant");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_deny_on_one_servers_tool_does_not_block_another(pool: PgPool) {
    let w = world(&pool, &[(&on("*", SAME), "allow"), (&on(A, SAME), "deny")]).await;
    let token = agent_token();
    assert_eq!(call(&w, &token, A, SAME, json!({})).await, Served::Refused);
    assert_eq!(
        call(&w, &token, B, SAME, json!({})).await,
        Served::Now,
        "the deny written for {A} blocked {B}"
    );
    assert!(listed(&w, &token, A).await.is_empty());
    assert_eq!(listed(&w, &token, B).await, vec![SAME.to_string()]);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_approval_on_one_servers_tool_holds_only_that_server(pool: PgPool) {
    let w = world(
        &pool,
        &[
            (&on("*", "*"), "allow"),
            (&on(A, SAME), "approval_required"),
        ],
    )
    .await;
    let token = agent_token();
    assert_eq!(call(&w, &token, A, SAME, json!({})).await, Served::Held);
    assert_eq!(call(&w, &token, B, SAME, json!({})).await, Served::Now);
    assert_eq!(call(&w, &token, A, READ, json!({})).await, Served::Now);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_grants_globs_match_the_server_and_the_tool_each_on_its_own(pool: PgPool) {
    let w = world(&pool, &[(&on(A, "read_*"), "allow")]).await;
    let token = agent_token();
    assert_eq!(call(&w, &token, A, READ, json!({})).await, Served::Now);
    assert_eq!(call(&w, &token, A, SAME, json!({})).await, Served::Refused);
    assert_eq!(call(&w, &token, B, READ, json!({})).await, Served::Refused);

    sqlx::query("DELETE FROM agent_grants WHERE agent_id = $1")
        .bind(AGENT)
        .execute(&pool)
        .await
        .expect("drop the grants");
    grant(&pool, "g-mgs-star", &on(A, "*"), "allow").await;
    assert_eq!(call(&w, &token, A, SAME, json!({})).await, Served::Now);
    assert_eq!(call(&w, &token, A, READ, json!({})).await, Served::Now);
    assert_eq!(call(&w, &token, B, SAME, json!({})).await, Served::Refused);
    assert_eq!(call(&w, &token, B, READ, json!({})).await, Served::Refused);
}

/// A stored grant that names no server (none can be written: the Control
/// Plane refuses it) cannot say which server's tool it governs: it denies
/// the tool on every server, and an allow beside it does not lift that.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_stored_grant_that_names_no_server_denies_the_tool_on_every_server(pool: PgPool) {
    let w = world(&pool, &[(&on("*", "*"), "allow")]).await;
    sqlx::query("ALTER TABLE agent_grants DROP CONSTRAINT IF EXISTS ck_agent_grants_mcp_target")
        .execute(&pool)
        .await
        .expect("plant a row the schema refuses");
    grant(&pool, "g-mgs-bare", SAME, "allow").await;
    let token = agent_token();
    assert_eq!(call(&w, &token, A, SAME, json!({})).await, Served::Refused);
    assert_eq!(call(&w, &token, B, SAME, json!({})).await, Served::Refused);
    // What it did not name is untouched.
    assert_eq!(call(&w, &token, B, READ, json!({})).await, Served::Now);
    assert_eq!(listed(&w, &token, B).await, vec![READ.to_string()]);
}

/// A policy on one server's tool judges that server's calls only.
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_argument_policy_on_one_servers_tool_judges_only_that_server(pool: PgPool) {
    let w = world(&pool, &[(&on("*", "*"), "allow")]).await;
    policy(&pool, "ap-mgs-a", &on(A, SAME)).await;
    let token = agent_token();
    let big = json!({"amount": 500});
    assert_eq!(
        call(&w, &token, A, SAME, big.clone()).await,
        Served::Refused
    );
    assert_eq!(
        call(&w, &token, A, SAME, json!({"amount": 5})).await,
        Served::Now
    );
    assert_eq!(
        call(&w, &token, B, SAME, big.clone()).await,
        Served::Now,
        "the policy written for {A} judged {B}'s tool of the same name"
    );
    // A policy on every server's tool of that name judges both (a fresh
    // gateway: the policies of a group are cached).
    policy(&pool, "ap-mgs-any", &on("*", SAME)).await;
    let w = World {
        app: common::edition_app(pool.clone()),
        ..w
    };
    let key = common::seed_api_key(&pool, T, RG, None, "key-mgs").await;
    assert_eq!(call(&w, &key, B, SAME, big.clone()).await, Served::Refused);
    assert_eq!(call(&w, &key, B, READ, big).await, Served::Now);
}

/// A stored `mcp_input` policy that names no server cannot say which
/// server's tool it judges: every call of the tool is refused, on every
/// server, whatever its arguments.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_stored_argument_policy_that_names_no_server_refuses_the_tool_on_every_server(
    pool: PgPool,
) {
    let w = world(&pool, &[]).await;
    sqlx::query(
        "ALTER TABLE argument_policies DROP CONSTRAINT IF EXISTS ck_argument_policies_mcp_target",
    )
    .execute(&pool)
    .await
    .expect("plant a row the schema refuses");
    policy(&pool, "ap-mgs-bare", SAME).await;
    let key = common::seed_api_key(&pool, T, RG, None, "key-mgs-bare").await;
    for server in [A, B] {
        assert_eq!(
            call(&w, &key, server, SAME, json!({"amount": 1})).await,
            Served::Refused,
            "{server}"
        );
        assert_eq!(
            call(&w, &key, server, READ, json!({"amount": 500})).await,
            Served::Now,
            "{server}"
        );
    }
}
