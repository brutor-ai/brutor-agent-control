// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Through a virtual MCP server, every rule judges the call by the upstream
//! server that serves it, never by the virtual server and never by the tool's
//! name alone.
//!
//! A virtual server [`VS`] aggregates two upstream servers [`A`] and [`B`]
//! that each offer a tool named [`SAME`], exposed as [`VIA_A`] and [`VIA_B`].
//! Over a real loopback (the virtual server delegates to its own
//! `/v1/proxy/mcp/{upstream}`), each plane is held in both directions, with
//! a rule on one upstream only:
//! - a data-scope rule judges (refuses, records) the call of its server's
//!   tool, never the other's, and the scope the caller declares reaches it;
//! - an `mcp_tool` allow, or deny, governs its server's tool only, so a deny
//!   on one server is not bypassed through the virtual server;
//! - run continuity: a protected action reached through the virtual server
//!   asks the same proof of its run as a direct call, so going through the
//!   virtual server never turns a run without a handle into a verified
//!   chain;
//! - the rows of the calls (what the run-continuity floor counts) name the
//!   upstream server and tool, with the continuity the caller presented, and
//!   no row of a call that ran names the virtual server.

use std::time::Duration;

use reqwest::StatusCode;
use serde_json::{Value, json};
use sqlx::PgPool;
use wiremock::matchers::{body_partial_json, method};
use wiremock::{Mock, MockServer, ResponseTemplate};

use brutor_gateway_core::services::data_scope;

use super::workload_identity as wl;
use crate::common;

const T: &str = "tenant-vss";
const RG: &str = "rg-vss";
const A: &str = "ms-vss-a";
const B: &str = "ms-vss-b";
const VS: &str = "vs-vss";
/// A tool both upstream servers offer.
const SAME: &str = "get_customer";
/// [`A`]'s [`SAME`], as the virtual server exposes it.
const VIA_A: &str = "a_get_customer";
/// [`B`]'s [`SAME`], as the virtual server exposes it.
const VIA_B: &str = "b_get_customer";
const USER: i32 = 9821;
const AGENT: &str = "agent-vss";
const SUB: &str = "spiffe://vss.example/agent";
const ISSUER: &str = "https://idp.vss.example/";
const KID: &str = "kid-vss";

struct World {
    base: String,
    /// An API key of [`USER`] in [`RG`].
    key: String,
    a: MockServer,
    b: MockServer,
    state: brutor_gateway_core::services::SharedState,
    _jwks: MockServer,
}

async fn upstream(server: &str) -> MockServer {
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
            "result": {"content": [{"type": "text", "text": format!("served by {server}")}]}
        })))
        .mount(&mock)
        .await;
    mock
}

fn capabilities() -> Value {
    let tool = |server: &str, exposed: &str| {
        json!({"server_id": server, "capability_name": SAME, "exposed_name": exposed,
               "tool_def": {"name": SAME, "inputSchema": {"type": "object"}}})
    };
    json!({
        "tools": [tool(A, VIA_A), tool(B, VIA_B)],
        "resources": [],
        "prompts": [],
        "mappings": {
            "tools": {
                VIA_A: {"server_id": A, "capability_name": SAME},
                VIA_B: {"server_id": B, "capability_name": SAME},
            },
            "resources": {},
            "prompts": {},
        },
    })
}

/// [`A`], [`B`] and [`VS`] granted to [`RG`]; [`USER`]'s key and a
/// default-deny agent in [`RG`], the agent holding `grants`
/// (`(target, effect)`). With `system`, [`RG`] is an AI System whose run
/// continuity is `continuity`.
async fn world(pool: &PgPool, system: Option<&str>, grants: &[(&str, &str)]) -> World {
    let (a, b) = (upstream(A).await, upstream(B).await);
    common::seed_tenant(pool, T).await;
    common::seed_resource_group(pool, RG, T).await;
    if let Some(continuity) = system {
        sqlx::query(
            "UPDATE resource_groups SET group_type = 'AI_SYSTEM', system_kind = 'agent', \
             run_continuity = $2 WHERE id = $1",
        )
        .bind(RG)
        .bind(continuity)
        .execute(pool)
        .await
        .expect("the AI System");
    }
    common::seed_end_user(pool, USER, T).await;
    common::add_direct_membership(pool, USER, RG, T).await;
    for (server, mock) in [(A, &a), (B, &b)] {
        common::seed_mcp_server_with_base_url(pool, server, T, server, &mock.uri()).await;
        common::seed_server_config(pool, &format!("sc-{server}"), T, server).await;
        common::bind_server_config_to_rg(pool, &format!("sc-{server}"), RG).await;
    }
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
    let key = common::seed_api_key(pool, T, RG, Some(USER), "vss-key").await;

    let jwks = wl::mock_jwks(KID).await;
    wl::seed_idp(pool, "idp-vss", T, ISSUER, &format!("{}/jwks", jwks.uri())).await;
    wl::seed_agent_with_idp(pool, AGENT, T, "idp-vss", SUB).await;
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
        sqlx::query(
            "INSERT INTO agent_grants (id, tenant_id, agent_id, action_type, target, effect, \
             enabled) VALUES ($1, $2, $3, 'mcp_tool', $4, $5, true)",
        )
        .bind(format!("g-vss-{i}"))
        .bind(T)
        .bind(AGENT)
        .bind(target)
        .bind(effect)
        .execute(pool)
        .await
        .expect("grant");
    }

    // The virtual server delegates over the loopback to the port the gateway
    // listens on: serve the composition on a real one.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("a port");
    let addr = listener.local_addr().expect("the port");
    let mut state = common::new_state(pool.clone());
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
        b,
        state: gateway.state,
        _jwks: jwks,
    }
}

fn on(server: &str, tool: &str) -> String {
    data_scope::mcp_name(server, tool)
}

fn agent_token() -> String {
    wl::mint_token(
        ISSUER,
        SUB,
        KID,
        (common::db_now().unix_seconds() + 3600) as usize,
    )
}

/// The system's data scope: key `customer`, declared, with `rules`.
async fn configure(pool: &PgPool, rules: Value) {
    data_scope::invalidate_all();
    sqlx::query(
        "INSERT INTO ai_system_data_scopes \
            (id, tenant_id, ai_system_id, mode, on_unbound, keys, rules, unscoped_tools) \
         VALUES ('ds-vss', $1, $2, 'enforce', 'deny', $3, $4, '[]'::jsonb) \
         ON CONFLICT (tenant_id, ai_system_id) DO UPDATE SET rules = EXCLUDED.rules",
    )
    .bind(T)
    .bind(RG)
    .bind(json!([{"key": "customer", "source": "declared"}]))
    .bind(rules)
    .execute(pool)
    .await
    .expect("seed data scope");
}

fn customer_rule(server: &str) -> Value {
    json!({"tool": on(server, SAME), "argument": "customer_id", "key": "customer"})
}

/// A request of [`VS`] (`path` `None`) or of an upstream's own route.
struct Ask<'a> {
    bearer: &'a str,
    route: Option<&'a str>,
    run: Option<&'a str>,
    scope: Option<&'a str>,
}

impl<'a> Ask<'a> {
    fn vmcp(bearer: &'a str) -> Self {
        Self {
            bearer,
            route: None,
            run: None,
            scope: None,
        }
    }
    fn direct(bearer: &'a str, server: &'a str) -> Self {
        Self {
            route: Some(server),
            ..Self::vmcp(bearer)
        }
    }
    fn run(mut self, run: &'a str) -> Self {
        self.run = Some(run);
        self
    }
    fn scope(mut self, scope: &'a str) -> Self {
        self.scope = Some(scope);
        self
    }
}

async fn send(w: &World, ask: &Ask<'_>, body: Value) -> (StatusCode, Value) {
    let url = match ask.route {
        None => format!("{}/v1/proxy/vmcp/{VS}", w.base),
        Some(server) => format!("{}/v1/proxy/mcp/{server}", w.base),
    };
    let mut req = reqwest::Client::new()
        .post(url)
        .header("authorization", format!("Bearer {}", ask.bearer))
        .header("x-tenant-id", T)
        .header("accept", "application/json");
    if let Some(run) = ask.run {
        req = req.header("x-brutor-run-id", run);
    }
    if let Some(scope) = ask.scope {
        req = req.header(data_scope::SCOPE_HEADER, scope);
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

async fn listed(w: &World, bearer: &str) -> Vec<String> {
    let (status, body) = send(
        w,
        &Ask::vmcp(bearer),
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let mut names: Vec<String> = body["result"]["tools"]
        .as_array()
        .unwrap_or_else(|| panic!("no tools in {body}"))
        .iter()
        .map(|t| t["name"].as_str().expect("a name").to_string())
        .collect();
    names.sort();
    names
}

/// The `tools/call` requests an upstream received.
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

fn verdict(body: &Value) -> &Value {
    &body["error"]["data"]["data_scope"]["verdict"]
}

/// `(tool, verdict)` of every access recorded in [`T`], in order.
async fn accesses(pool: &PgPool) -> Vec<(String, String)> {
    sqlx::query_as(
        "SELECT tool, verdict FROM ai_system_record_access WHERE tenant_id = $1 \
          ORDER BY accessed_at, id",
    )
    .bind(T)
    .fetch_all(pool)
    .await
    .unwrap()
}

fn run_id() -> String {
    ulid::Ulid::new().to_string()
}

// ---------------------------------------------------------------------------
// Data scope
// ---------------------------------------------------------------------------

/// A rule on [`A`]'s tool judges [`VIA_A`] only, and a rule on [`B`]'s tool
/// judges [`VIA_B`] only: through the virtual server, as directly.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_data_scope_rule_judges_its_own_upstreams_tool_through_the_virtual_server(pool: PgPool) {
    let w = world(&pool, None, &[]).await;
    for (ruled, unruled, via_ruled, via_unruled) in [(A, B, VIA_A, VIA_B), (B, A, VIA_B, VIA_A)] {
        sqlx::query("DELETE FROM ai_system_record_access WHERE tenant_id = $1")
            .bind(T)
            .execute(&pool)
            .await
            .unwrap();
        configure(&pool, json!([customer_rule(ruled)])).await;
        let run = run_id();
        let someone_else = json!({"customer_id": "C0002"});

        // The run's own customer is in scope, and the scope the caller
        // declares reaches the upstream's route.
        let answer = call(
            &w,
            &Ask::vmcp(&w.key).run(&run).scope("customer=C0001"),
            via_ruled,
            json!({"customer_id": "C0001"}),
        )
        .await;
        assert!(served(&answer), "{via_ruled} in scope: {answer:?}");

        let (status, body) = call(
            &w,
            &Ask::vmcp(&w.key).run(&run),
            via_ruled,
            someone_else.clone(),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(verdict(&body), "out_of_scope", "{body}");
        assert_eq!(
            body["error"]["data"]["data_scope"]["tool"],
            on(ruled, SAME),
            "the refusal names the upstream's tool, not the virtual server's: {body}"
        );

        let answer = call(&w, &Ask::vmcp(&w.key).run(&run), via_unruled, someone_else).await;
        assert!(
            served(&answer),
            "the rule written for {ruled} judged {unruled}'s tool through {VS}: {answer:?}"
        );
        assert_eq!(
            accesses(&pool).await,
            vec![
                (on(ruled, SAME), "in_scope".to_string()),
                (on(ruled, SAME), "out_of_scope".to_string()),
            ],
            "the accesses are the ruled upstream's, by its own name"
        );
    }
    assert_eq!(calls_received(&w.a).await, 2, "A: in scope, then unruled");
    assert_eq!(calls_received(&w.b).await, 2, "B: unruled, then in scope");
}

// ---------------------------------------------------------------------------
// Grants
// ---------------------------------------------------------------------------

/// An allow on one upstream's tool serves that upstream's tool through the
/// virtual server, never the other's of the same name; both directions.
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_allow_on_one_upstreams_tool_does_not_allow_the_other_through_the_virtual_server(
    pool: PgPool,
) {
    let w = world(&pool, None, &[]).await;
    for (allowed, via_allowed, via_other) in [(A, VIA_A, VIA_B), (B, VIA_B, VIA_A)] {
        sqlx::query("DELETE FROM agent_grants WHERE tenant_id = $1")
            .bind(T)
            .execute(&pool)
            .await
            .expect("drop the grants");
        sqlx::query(
            "INSERT INTO agent_grants (id, tenant_id, agent_id, action_type, target, effect, \
             enabled) VALUES ($1, $2, $3, 'mcp_tool', $4, 'allow', true)",
        )
        .bind(format!("g-vss-allow-{allowed}"))
        .bind(T)
        .bind(AGENT)
        .bind(on(allowed, SAME))
        .execute(&pool)
        .await
        .expect("grant");
        let token = agent_token();
        let ask = Ask::vmcp(&token);
        assert!(served(&call(&w, &ask, via_allowed, json!({})).await));
        let answer = call(&w, &ask, via_other, json!({})).await;
        assert!(
            !served(&answer),
            "the allow written for {allowed} served the other upstream through {VS}: {answer:?}"
        );
        assert_eq!(listed(&w, &token).await, vec![via_allowed.to_string()]);
    }
    // Each upstream was reached once: by its own allow, never by the other's.
    assert_eq!(calls_received(&w.a).await, 1);
    assert_eq!(calls_received(&w.b).await, 1);
}

/// A deny on one upstream's tool is not bypassed through the virtual server,
/// and does not block the other upstream's tool of the same name.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_deny_on_one_upstreams_tool_holds_through_the_virtual_server(pool: PgPool) {
    let w = world(
        &pool,
        None,
        &[(&on("*", SAME), "allow"), (&on(A, SAME), "deny")],
    )
    .await;
    let token = agent_token();
    let ask = Ask::vmcp(&token);
    assert!(
        !served(&call(&w, &ask, VIA_A, json!({})).await),
        "the deny on A was bypassed"
    );
    assert!(!served(
        &call(&w, &Ask::direct(&token, A), SAME, json!({})).await
    ));
    assert!(
        served(&call(&w, &ask, VIA_B, json!({})).await),
        "the deny on A blocked B"
    );
    assert_eq!(listed(&w, &token).await, vec![VIA_B.to_string()]);
    assert_eq!(calls_received(&w.a).await, 0, "A's denied tool reached A");
    assert_eq!(calls_received(&w.b).await, 1);

    // The other direction.
    sqlx::query("UPDATE agent_grants SET target = $2 WHERE tenant_id = $1 AND effect = 'deny'")
        .bind(T)
        .bind(on(B, SAME))
        .execute(&pool)
        .await
        .unwrap();
    assert!(
        served(&call(&w, &ask, VIA_A, json!({})).await),
        "the deny on B blocked A"
    );
    assert!(
        !served(&call(&w, &ask, VIA_B, json!({})).await),
        "the deny on B was bypassed"
    );
    assert_eq!(listed(&w, &token).await, vec![VIA_A.to_string()]);
    assert_eq!(calls_received(&w.a).await, 1);
    assert_eq!(calls_received(&w.b).await, 1, "B's denied tool reached B");
}

// ---------------------------------------------------------------------------
// Run continuity and the floor's rows
// ---------------------------------------------------------------------------

fn refused_as_protected(answer: &(StatusCode, Value)) -> bool {
    !served(answer) && answer.1.to_string().contains("protected_action")
}

/// A protected action of [`A`] needs a run handle or a verified chain
/// through the virtual server as it does directly: a run the caller merely
/// asserts, or none at all, is refused, and never becomes a verified chain
/// by passing through [`VS`]. [`B`]'s tool of the same name is no protected
/// action. Both directions.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_protected_action_asks_the_same_continuity_through_the_virtual_server(pool: PgPool) {
    let w = world(&pool, Some("required_for_protected"), &[]).await;
    for (ruled, via_ruled, via_other) in [(A, VIA_A, VIA_B), (B, VIA_B, VIA_A)] {
        configure(&pool, json!([customer_rule(ruled)])).await;
        let run = run_id();
        let args = json!({"customer_id": "C0001"});

        let direct = call(
            &w,
            &Ask::direct(&w.key, ruled).scope("customer=C0001"),
            SAME,
            args.clone(),
        )
        .await;
        assert!(refused_as_protected(&direct), "directly: {direct:?}");
        let minted = call(
            &w,
            &Ask::vmcp(&w.key).scope("customer=C0001"),
            via_ruled,
            args.clone(),
        )
        .await;
        assert!(
            refused_as_protected(&minted),
            "a call without a run became a verified chain through {VS}: {minted:?}"
        );
        let asserted = call(
            &w,
            &Ask::vmcp(&w.key).run(&run).scope("customer=C0001"),
            via_ruled,
            args.clone(),
        )
        .await;
        assert!(
            refused_as_protected(&asserted),
            "an asserted run became a verified chain through {VS}: {asserted:?}"
        );
        // The other upstream's tool of the same name is no protected action.
        let other = call(&w, &Ask::vmcp(&w.key), via_other, args).await;
        assert!(served(&other), "{via_other}: {other:?}");
    }
    assert_eq!(calls_received(&w.a).await, 1, "A: only as the unruled tool");
    assert_eq!(calls_received(&w.b).await, 1, "B: only as the unruled tool");
}

/// With a run handle, the protected action is served through the virtual
/// server: the handle reaches the upstream's route as what it is.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_run_handle_serves_the_protected_action_through_the_virtual_server(pool: PgPool) {
    let w = world(&pool, Some("required_for_protected"), &[]).await;
    common::install_issuing_keyring(&w.state).await;
    configure(&pool, json!([customer_rule(A)])).await;
    let resp = reqwest::Client::new()
        .post(format!("{}/v1/runs", w.base))
        .header("authorization", format!("Bearer {}", w.key))
        .header("x-tenant-id", T)
        .send()
        .await
        .expect("open a run");
    assert_eq!(resp.status(), StatusCode::CREATED);
    let handle = resp.headers()["x-brutor-run-id"]
        .to_str()
        .unwrap()
        .to_owned();
    let answer = call(
        &w,
        &Ask::vmcp(&w.key).run(&handle).scope("customer=C0001"),
        VIA_A,
        json!({"customer_id": "C0001"}),
    )
    .await;
    assert!(served(&answer), "{answer:?}");
    assert_eq!(calls_received(&w.a).await, 1);
}

type Row = (
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
);

/// Every row of [`T`] naming a capability, once `expected` were written:
/// `(proxy_type, server_id, mcp_capability_name, trace_continuity,
/// resource_group_id)`.
async fn capability_rows(pool: &PgPool, expected: usize) -> Vec<Row> {
    for _ in 0..100 {
        let rows: Vec<Row> = sqlx::query_as(
            "SELECT proxy_type, server_id, mcp_capability_name, trace_continuity, \
                    resource_group_id \
               FROM proxy_logs WHERE tenant_id = $1 AND mcp_capability_name IS NOT NULL \
              ORDER BY timestamp",
        )
        .bind(T)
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

/// The rows the run-continuity floor counts: a call through the virtual
/// server is recorded on the upstream server that served it, under the
/// upstream's own tool name, in the AI System's group, with the continuity
/// the caller presented (an asserted run is `client_asserted`, no run
/// `minted`): never as a verified chain, and never on the virtual server.
#[sqlx::test(migrations = "./tests/migrations")]
async fn the_floors_rows_of_a_virtual_call_name_the_upstream_and_the_callers_continuity(
    pool: PgPool,
) {
    let w = world(&pool, Some("optional"), &[]).await;
    configure(&pool, json!([customer_rule(A)])).await;
    let run = run_id();
    let args = json!({"customer_id": "C0001"});
    let first = call(
        &w,
        &Ask::vmcp(&w.key).run(&run).scope("customer=C0001"),
        VIA_A,
        args.clone(),
    )
    .await;
    assert!(served(&first), "{first:?}");
    assert!(served(&call(&w, &Ask::vmcp(&w.key), VIA_B, args).await));

    let rows = capability_rows(&pool, 2).await;
    let mut seen: Vec<(String, String, String, String)> = rows
        .iter()
        .map(|(kind, server, name, continuity, group)| {
            assert_ne!(
                server.as_deref(),
                Some(VS),
                "a row names the virtual server: {rows:?}"
            );
            assert_eq!(group.as_deref(), Some(RG), "{rows:?}");
            (
                kind.clone(),
                server.clone().unwrap_or_default(),
                name.clone().unwrap_or_default(),
                continuity.clone().unwrap_or_default(),
            )
        })
        .collect();
    seen.sort();
    assert_eq!(
        seen,
        vec![
            (
                "mcp".into(),
                A.into(),
                SAME.into(),
                "client_asserted".into()
            ),
            ("mcp".into(), B.into(), SAME.into(), "minted".into()),
        ],
        "{rows:?}"
    );
}
