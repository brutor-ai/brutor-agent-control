// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! A data-scope rule and an unscoped entry govern one server's tool, never a
//! tool of the same name on another.
//!
//! The data scope once keyed a rule by the MCP tool's name alone: two
//! servers that each offer a tool named [`SAME`] were one name, so a rule
//! written for the tool of server [`A`] judged (recorded, or refused) the
//! tool of server [`B`] too, and an unscoped entry for one refused the other.
//! A rule now names its server (`<server id>/<tool>`), matched on the server
//! and the tool, and a stored rule that names no server cannot say what it
//! governs: every call of that tool, on every server, is refused (fail
//! closed), in audit too.

use axum::http::{HeaderValue, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use wiremock::matchers::method;
use wiremock::{Mock, MockServer, ResponseTemplate};

use brutor_gateway_core::services::data_scope;

use crate::common;

const T: &str = "tenant-dss";
const RG: &str = "rg-dss";
const A: &str = "ms-dss-a";
const B: &str = "ms-dss-b";
/// A tool both servers offer.
const SAME: &str = "get_customer";
/// A list tool both servers offer.
const LIST: &str = "list_customers";
/// A tool neither rule names.
const OTHER: &str = "get_weather";

struct World {
    key: String,
    a: MockServer,
    b: MockServer,
}

/// An upstream answering every call, expecting `calls` of them.
async fn upstream(calls: u64) -> MockServer {
    let mock = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"jsonrpc": "2.0", "id": 1, "result": {"content": []}})),
        )
        .expect(calls)
        .mount(&mock)
        .await;
    mock
}

/// Two servers in [`RG`], each expecting the calls it is told of.
async fn world(pool: &PgPool, a_calls: u64, b_calls: u64) -> World {
    let (a, b) = (upstream(a_calls).await, upstream(b_calls).await);
    common::seed_tenant(pool, T).await;
    common::seed_resource_group(pool, RG, T).await;
    common::seed_end_user(pool, 9811, T).await;
    common::add_direct_membership(pool, 9811, RG, T).await;
    for (server, uri) in [(A, a.uri()), (B, b.uri())] {
        common::seed_mcp_server_with_base_url(pool, server, T, server, &uri).await;
        common::seed_server_config(pool, &format!("sc-{server}"), T, server).await;
        common::bind_server_config_to_rg(pool, &format!("sc-{server}"), RG).await;
    }
    let key = common::seed_api_key(pool, T, RG, Some(9811), "dss-key").await;
    World { key, a, b }
}

fn on(server: &str, tool: &str) -> String {
    data_scope::mcp_name(server, tool)
}

/// The system's data scope: keys `customer` and `account`, declared.
async fn configure(pool: &PgPool, mode: &str, rules: Value, unscoped: Value) {
    data_scope::invalidate_all();
    sqlx::query(
        "INSERT INTO ai_system_data_scopes \
            (id, tenant_id, ai_system_id, mode, on_unbound, keys, rules, unscoped_tools) \
         VALUES ('ds-dss', $1, $2, $3, 'deny', $4, $5, $6) \
         ON CONFLICT (tenant_id, ai_system_id) DO UPDATE SET mode = EXCLUDED.mode, \
            rules = EXCLUDED.rules, unscoped_tools = EXCLUDED.unscoped_tools",
    )
    .bind(T)
    .bind(RG)
    .bind(mode)
    .bind(json!([
        {"key": "customer", "source": "declared"},
        {"key": "account", "source": "declared"}
    ]))
    .bind(rules)
    .bind(unscoped)
    .execute(pool)
    .await
    .expect("seed data scope");
}

/// Plant a row the Control Plane and the schema refuse: drop the check.
async fn allow_unqualified_rows(pool: &PgPool) {
    sqlx::query(
        "ALTER TABLE ai_system_data_scopes DROP CONSTRAINT IF EXISTS ck_data_scope_mcp_names",
    )
    .execute(pool)
    .await
    .expect("plant a row the schema refuses");
}

fn customer_rule(server: &str) -> Value {
    json!({"tool": on(server, SAME), "argument": "customer_id", "key": "customer"})
}

fn tool_call(tool: &str, arguments: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
           "params": {"name": tool, "arguments": arguments}})
}

async fn call(
    pool: &PgPool,
    w: &World,
    run: &str,
    scope: Option<&str>,
    server: &str,
    body: Value,
) -> (StatusCode, Value) {
    let app = common::build_mcp_proxy_app(common::build_test_state(pool.clone()));
    let mut req = common::build_post_request(
        &format!("/v1/proxy/mcp/{server}"),
        body,
        Some(&w.key),
        Some(T),
    );
    req.headers_mut()
        .insert("x-brutor-run-id", HeaderValue::from_str(run).unwrap());
    if let Some(s) = scope {
        req.headers_mut()
            .insert(data_scope::SCOPE_HEADER, HeaderValue::from_str(s).unwrap());
    }
    let resp = app.oneshot(req).await.expect("router call");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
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

/// The flaw: a rule written for [`A`]'s tool refused [`B`]'s tool of the
/// same name, and recorded its calls as [`A`]'s rule's accesses.
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_enforced_rule_on_one_servers_tool_does_not_judge_the_same_name_on_another(
    pool: PgPool,
) {
    let w = world(&pool, 0, 2).await;
    configure(&pool, "enforce", json!([customer_rule(A)]), json!([])).await;
    let run = run_id();
    let elsewhere = tool_call(SAME, json!({"customer_id": "C0002"}));

    let (status, body) = call(
        &pool,
        &w,
        &run,
        Some("customer=C0001"),
        A,
        elsewhere.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(verdict(&body), "out_of_scope");
    assert_eq!(
        body["error"]["data"]["data_scope"]["tool"],
        on(A, SAME),
        "the refusal names the server's tool: {body}"
    );

    let (status, body) = call(&pool, &w, &run, None, B, elsewhere).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the rule written for {A} refused {B}'s tool of the same name: {body}"
    );
    // A missing argument is not B's question either.
    let (status, body) = call(&pool, &w, &run, None, B, tool_call(SAME, json!({}))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        accesses(&pool).await,
        vec![(on(A, SAME), "out_of_scope".to_string())],
        "B's calls are no access of A's rule"
    );
    w.a.verify().await;
    w.b.verify().await;
}

/// In audit, a rule on [`A`]'s tool records [`A`]'s calls only.
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_audited_rule_records_only_its_own_servers_calls(pool: PgPool) {
    let w = world(&pool, 1, 1).await;
    configure(&pool, "audit", json!([customer_rule(A)]), json!([])).await;
    let run = run_id();
    let elsewhere = tool_call(SAME, json!({"customer_id": "C0002"}));
    let (status, _) = call(
        &pool,
        &w,
        &run,
        Some("customer=C0001"),
        A,
        elsewhere.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = call(&pool, &w, &run, None, B, elsewhere).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        accesses(&pool).await,
        vec![(on(A, SAME), "out_of_scope".to_string())]
    );
    let (violations,): (i64,) = sqlx::query_as(
        "SELECT count(*) FROM assurance_inbox_items WHERE tenant_id = $1 AND category = 'scope_violation'",
    )
    .bind(T)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(violations, 1, "one violation, A's");
    w.a.verify().await;
    w.b.verify().await;
}

/// An unscoped entry (a list tool refused inside a scoped run) for [`A`]'s
/// tool does not refuse [`B`]'s.
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_unscoped_entry_on_one_servers_tool_does_not_refuse_another(pool: PgPool) {
    let w = world(&pool, 0, 1).await;
    configure(
        &pool,
        "enforce",
        json!([customer_rule(A)]),
        json!([on(A, LIST)]),
    )
    .await;
    let run = run_id();
    let list = tool_call(LIST, json!({"limit": 5}));
    let (status, body) = call(&pool, &w, &run, Some("customer=C0001"), A, list.clone()).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(verdict(&body), "unscoped_tool");
    let (status, body) = call(&pool, &w, &run, None, B, list).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the unscoped entry written for {A} refused {B}'s list tool: {body}"
    );
    w.a.verify().await;
    w.b.verify().await;
}

/// The same tool name on two servers, each with its own rule: each call is
/// judged by its own server's rule only, so what one lets through the other
/// refuses, and the reverse.
#[sqlx::test(migrations = "./tests/migrations")]
async fn the_same_tool_name_on_two_servers_keeps_each_servers_rules(pool: PgPool) {
    let w = world(&pool, 1, 1).await;
    configure(
        &pool,
        "enforce",
        json!([
            customer_rule(A),
            {"tool": on(B, SAME), "argument": "account_id", "key": "account"}
        ]),
        json!([]),
    )
    .await;
    let run = run_id();
    let declared = "customer=C0001;account=ACC1";
    // The run's own customer, someone else's account.
    let own_customer = tool_call(SAME, json!({"customer_id": "C0001", "account_id": "ACC9"}));
    let (status, body) = call(&pool, &w, &run, Some(declared), A, own_customer.clone()).await;
    assert_eq!(status, StatusCode::OK, "A judges the customer only: {body}");
    let (status, body) = call(&pool, &w, &run, None, B, own_customer).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "B judges the account: {body}"
    );
    assert_eq!(verdict(&body), "out_of_scope");
    assert_eq!(body["error"]["data"]["data_scope"]["key"], "account");
    // Someone else's customer, the run's own account.
    let own_account = tool_call(SAME, json!({"customer_id": "C0009", "account_id": "ACC1"}));
    let (status, body) = call(&pool, &w, &run, None, B, own_account.clone()).await;
    assert_eq!(status, StatusCode::OK, "B judges the account only: {body}");
    let (status, body) = call(&pool, &w, &run, None, A, own_account).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "A judges the customer: {body}"
    );
    assert_eq!(body["error"]["data"]["data_scope"]["key"], "customer");
    assert_eq!(
        accesses(&pool).await,
        vec![
            (on(A, SAME), "in_scope".to_string()),
            (on(B, SAME), "out_of_scope".to_string()),
            (on(B, SAME), "in_scope".to_string()),
            (on(A, SAME), "out_of_scope".to_string()),
        ]
    );
    w.a.verify().await;
    w.b.verify().await;
}

/// A rule is matched on its server and its tool exactly: another case of
/// the server's id, or of the tool's name, is another name.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_rule_matches_its_server_and_tool_exactly(pool: PgPool) {
    let w = world(&pool, 1, 0).await;
    configure(
        &pool,
        "enforce",
        json!([{"tool": on(&A.to_uppercase(), SAME), "argument": "customer_id", "key": "customer"}]),
        json!([]),
    )
    .await;
    let run = run_id();
    let (status, body) = call(
        &pool,
        &w,
        &run,
        Some("customer=C0001"),
        A,
        tool_call(SAME, json!({"customer_id": "C0002"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(accesses(&pool).await.is_empty());
    w.a.verify().await;
}

/// A stored rule that names no server (none can be written: the Control
/// Plane refuses it, the schema refuses it besides) cannot say which
/// server's tool it governs: every call of the tool, on every server, is
/// refused, in audit too, and what it does not name is untouched. Off is
/// off.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_stored_rule_that_names_no_server_refuses_the_tool_on_every_server(pool: PgPool) {
    let w = world(&pool, 2, 2).await;
    allow_unqualified_rows(&pool).await;
    configure(
        &pool,
        "audit",
        json!([{"tool": SAME, "argument": "customer_id", "key": "customer"}]),
        json!([]),
    )
    .await;
    let run = run_id();
    let own = tool_call(SAME, json!({"customer_id": "C0001"}));
    for server in [A, B] {
        let (status, body) =
            call(&pool, &w, &run, Some("customer=C0001"), server, own.clone()).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{server}: {body}");
        assert_eq!(verdict(&body), data_scope::RULE_UNREADABLE, "{server}");
        let (status, body) = call(&pool, &w, &run, None, server, tool_call(OTHER, json!({}))).await;
        assert_eq!(status, StatusCode::OK, "{server}: {body}");
    }
    assert!(
        accesses(&pool).await.is_empty(),
        "nothing is recorded as judged"
    );
    let (body,): (String,) = sqlx::query_as(
        "SELECT COALESCE(string_agg(details::text, ' '), '') FROM audit_logs WHERE tenant_id = $1",
    )
    .bind(T)
    .fetch_one(&pool)
    .await
    .unwrap_or((String::new(),));
    assert!(!body.contains("C0001"), "the refusal records no value");

    configure(
        &pool,
        "off",
        json!([{"tool": SAME, "argument": "customer_id", "key": "customer"}]),
        json!([]),
    )
    .await;
    for server in [A, B] {
        let (status, body) = call(&pool, &w, &run, None, server, own.clone()).await;
        assert_eq!(status, StatusCode::OK, "off: {server}: {body}");
    }
    w.a.verify().await;
    w.b.verify().await;
}

/// The same for a stored unscoped entry, and for every shape that names no
/// server: an empty server, an empty tool, spaces, a doubled `/`.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_stored_unscoped_entry_that_names_no_server_refuses_on_every_server(pool: PgPool) {
    let w = world(&pool, 0, 0).await;
    allow_unqualified_rows(&pool).await;
    let run = run_id();
    for entry in [
        json!(LIST),
        json!(format!("/{LIST}")),
        json!(format!(" {LIST} ")),
        json!(format!("*/{LIST}")),
    ] {
        configure(&pool, "enforce", json!([]), json!([entry.clone()])).await;
        for server in [A, B] {
            let (status, body) =
                call(&pool, &w, &run, None, server, tool_call(LIST, json!({}))).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{entry} on {server}: {body}");
            assert_eq!(verdict(&body), data_scope::RULE_UNREADABLE, "{entry}");
        }
    }
    // A server with no tool named: every tool of that server.
    configure(&pool, "enforce", json!([]), json!([format!("{A}/")])).await;
    let (status, body) = call(&pool, &w, &run, None, A, tool_call(OTHER, json!({}))).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(verdict(&body), data_scope::RULE_UNREADABLE);
    configure(&pool, "enforce", json!([]), json!([format!("{A}//{LIST}")])).await;
    let (status, body) = call(&pool, &w, &run, None, A, tool_call(LIST, json!({}))).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    w.a.verify().await;
    w.b.verify().await;
}

/// A system server's tool is judged by its server-qualified name too: a
/// rule on another server's tool of the same name does not judge it.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_system_tool_is_judged_by_its_own_servers_rule_only(pool: PgPool) {
    use brutor_gateway_core::constants::system_server::agent_skill as ask;
    let w = world(&pool, 0, 0).await;
    let skills = "ms-dss-skills";
    common::seed_mcp_server_with_base_url(&pool, skills, T, "skills", ask::BASE_URL).await;
    common::seed_server_config(&pool, "sc-dss-skills", T, skills).await;
    common::bind_server_config_to_rg(&pool, "sc-dss-skills", RG).await;
    let load = |name: &str| tool_call(ask::TOOL_LOAD, json!({"skill_name": name}));
    let run = run_id();

    // A rule on another server's tool of the system tool's name.
    configure(
        &pool,
        "enforce",
        json!([{"tool": on(A, ask::TOOL_LOAD), "argument": "skill_name", "key": "customer"}]),
        json!([]),
    )
    .await;
    let (status, body) = call(
        &pool,
        &w,
        &run,
        Some("customer=C0001"),
        skills,
        load("C0002"),
    )
    .await;
    assert_ne!(
        verdict(&body),
        "out_of_scope",
        "A's rule judged the system server's tool: {status} {body}"
    );
    assert!(accesses(&pool).await.is_empty());

    // Its own rule judges it.
    configure(
        &pool,
        "enforce",
        json!([{"tool": on(skills, ask::TOOL_LOAD), "argument": "skill_name", "key": "customer"}]),
        json!([]),
    )
    .await;
    let (status, body) = call(&pool, &w, &run, None, skills, load("C0002")).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(verdict(&body), "out_of_scope");
    assert_eq!(
        accesses(&pool).await,
        vec![(on(skills, ask::TOOL_LOAD), "out_of_scope".to_string())]
    );
}
