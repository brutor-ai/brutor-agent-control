// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Declared prices, through the HTTP surfaces, on gateway states whose run
//! counters live in one REAL Redis.
//!
//! A call that is not a model call costs what its operator declared: an MCP
//! server's tool call, resource read or prompt get, a skill invocation, an
//! A2A task. The price is one more dimension of the call's ONE admission on
//! its run, against the run's cost ceiling, so:
//!
//! * a burst of priced calls of every kind on two gateway states never
//!   spends past the ceiling (exactly the calls that fit are dispatched);
//! * a price charged on dispatch stays whatever the upstream answers; one
//!   charged on success is given back on an error answer, a JSON-RPC
//!   `isError` result, or an SSE stream whose response is an error;
//! * a call any later gate refuses is never charged;
//! * an unpriced call is refused only under a requirement covering its kind,
//!   and the requirement follows the run;
//! * Brutor's own tools are declared free; an A2A message on an existing task
//!   is not charged;
//! * a listing advertises the price the call is charged.
//!
//! Needs `TEST_REDIS_URL` (CI provides a service container).

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use wiremock::matchers::{body_partial_json, method};
use wiremock::{Mock, MockServer, ResponseTemplate};

use brutor_gateway_core::services::SharedState;
use brutor_gateway_core::services::cache::usage_state::UsageState;
use brutor_gateway_core::services::tool_pricing::KindSet;

use super::run_actions::{replica, upstream, world};
use super::run_controls_parity::{self as rc, Caller, Surface, T};
use crate::common;

const COST_TERM: &str = "max_cost_per_run_usd";

fn cost_key(root: &str) -> String {
    UsageState::run_counter_key(T, root, "cost")
}

/// What the run's cost counter holds, micro-USD (0 when it does not exist).
async fn spent(state: &SharedState, root: &str) -> i64 {
    state
        .usage_state
        .counter_value(&cost_key(root))
        .await
        .expect("read the cost counter")
}

/// The counter once it has settled at `want` (a hold given back, or a
/// price settled on its answer, lands off the request path).
async fn spent_settles_at(state: &SharedState, root: &str, want: i64) -> i64 {
    let mut seen = -1;
    for _ in 0..150 {
        seen = spent(state, root).await;
        if seen == want {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    seen
}

async fn set_server_prices(pool: &PgPool, table: Value) {
    sqlx::query("UPDATE mcp_servers SET tool_pricing = $2 WHERE id = $1")
        .bind("ms-rcpar")
        .bind(table)
        .execute(pool)
        .await
        .expect("server prices");
}

async fn set_skill_price(pool: &PgPool, table: Value) {
    sqlx::query("UPDATE agent_skills SET pricing = $2 WHERE id = $1")
        .bind(rc::SKILL)
        .bind(table)
        .execute(pool)
        .await
        .expect("skill price");
}

async fn set_task_price(pool: &PgPool, table: Value) {
    sqlx::query("UPDATE agent_cards SET task_pricing = $2 WHERE id = $1")
        .bind(rc::CARD)
        .bind(table)
        .execute(pool)
        .await
        .expect("task price");
}

/// `body` to the MCP proxy, in the run the caller asserts as `run`.
fn mcp_request(key: &str, run: &str, body: Value) -> Request<Body> {
    let mut req = common::build_post_request("/v1/proxy/mcp/ms-rcpar", body, Some(key), Some(T));
    req.headers_mut().insert(
        "x-brutor-run-id",
        common::process_run(run).parse().expect("run header"),
    );
    req
}

async fn answer(resp: axum::response::Response) -> (StatusCode, Value) {
    let status = resp.status();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    let body = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).to_string()));
    (status, body)
}

async fn mcp(state: &SharedState, key: &str, run: &str, body: Value) -> (StatusCode, Value) {
    answer(
        common::build_mcp_proxy_app(state.clone())
            .oneshot(mcp_request(key, run, body))
            .await
            .expect("router call"),
    )
    .await
}

async fn send(state: &SharedState, surface: Surface, key: &str, run: &str) -> (StatusCode, Value) {
    answer(
        rc::app(state, surface)
            .oneshot(super::run_actions::request(surface, key, run))
            .await
            .expect("router call"),
    )
    .await
}

fn tool_call(name: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
           "params": {"name": name, "arguments": {}}})
}

fn resource_read(uri: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": 1, "method": "resources/read", "params": {"uri": uri}})
}

/// Proxy rows of the tenant with `subtype`, once there are `want`.
async fn rows_with_subtype(pool: &PgPool, subtype: &str, want: usize) -> Vec<Option<String>> {
    let mut rows: Vec<(Option<String>,)> = Vec::new();
    for _ in 0..80 {
        rows = sqlx::query_as(
            "SELECT mcp_capability_name FROM proxy_logs \
             WHERE tenant_id = $1 AND proxy_subtype = $2 ORDER BY timestamp",
        )
        .bind(T)
        .bind(subtype)
        .fetch_all(pool)
        .await
        .expect("proxy_logs query");
        if rows.len() >= want {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    rows.into_iter().map(|r| r.0).collect()
}

type PriceRow = (
    Option<f64>,
    Option<bool>,
    Option<bool>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
);

/// The price columns of the tenant's rows for `capability` (with `subtype`
/// when given), once there are `want`: `(tool_cost_usd, tool_unpriced,
/// tool_charge_waived, priced_kind, tool_list_currency, tool_list_price,
/// tool_fx_rate)`, the decimals as text without trailing zeros.
async fn price_rows(
    pool: &PgPool,
    capability: &str,
    subtype: Option<&str>,
    want: usize,
) -> Vec<PriceRow> {
    let mut rows: Vec<PriceRow> = Vec::new();
    for _ in 0..100 {
        rows = sqlx::query_as(
            "SELECT tool_cost_usd::float8, tool_unpriced, tool_charge_waived, priced_kind, \
                    tool_list_currency, trim_scale(tool_list_price)::text, \
                    trim_scale(tool_fx_rate)::text \
               FROM proxy_logs \
              WHERE tenant_id = $1 AND mcp_capability_name = $2 \
                AND ($3::text IS NULL OR proxy_subtype = $3) \
              ORDER BY timestamp",
        )
        .bind(T)
        .bind(capability)
        .bind(subtype)
        .fetch_all(pool)
        .await
        .expect("proxy_logs query");
        if rows.len() >= want {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    rows
}

/// A tool row charged `cost` USD, declared in USD as `list`.
fn usd(cost: f64, list: &str) -> PriceRow {
    (
        Some(cost),
        None,
        None,
        Some("tool".into()),
        Some("USD".into()),
        Some(list.into()),
        Some("1".into()),
    )
}

// ---------------------------------------------------------------------------
// The race: exactly the calls that fit the ceiling are dispatched
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
enum Kind {
    Tool,
    Resource,
    Skill,
    A2aTask,
}

/// Prices `kind` at $0.40 a call; the surface its calls are sent to.
async fn price_at_forty_cents(pool: &PgPool, kind: Kind) -> Surface {
    match kind {
        Kind::Tool => {
            set_server_prices(pool, json!({"currency": "USD", "default_per_call": 0.4})).await;
            Surface::Mcp
        }
        Kind::Resource => {
            set_server_prices(
                pool,
                json!({"currency": "USD", "resources": {"default_per_read": 0.4}}),
            )
            .await;
            Surface::Mcp
        }
        Kind::Skill => {
            set_skill_price(pool, json!({"currency": "USD", "per_invocation": 0.4})).await;
            Surface::Skill
        }
        Kind::A2aTask => {
            set_task_price(pool, json!({"currency": "USD", "default_per_task": 0.4})).await;
            Surface::A2aOutbound
        }
    }
}

/// One priced call of `kind` in the run `run`.
async fn priced_call(
    state: &SharedState,
    kind: Kind,
    surface: Surface,
    key: &str,
    run: &str,
) -> (StatusCode, Value) {
    match kind {
        Kind::Resource => mcp(state, key, run, resource_read("file:///notes.md")).await,
        _ => send(state, surface, key, run).await,
    }
}

/// Twenty calls of one run at $0.40 under a $2.00 ceiling arrive together on
/// two gateway states that share the counters, against an upstream slow
/// enough that none completes before all have been judged: exactly five are
/// admitted, the rest refused at the ceiling with the price named, and the
/// run has spent exactly $2.00.
async fn twenty_priced_calls_fit_five(pool: PgPool, kind: Kind) {
    let up = upstream(400).await;
    let rg = format!("rg-price-race-{kind:?}").to_lowercase();
    let key = world(&pool, &up, Caller::ApiKey, &rg).await;
    let (a, b) = (replica(&pool).await, replica(&pool).await);
    common::set_rg_operating_envelope(&pool, &rg, json!({"max_cost_per_run_usd": 2.0})).await;
    let surface = price_at_forty_cents(&pool, kind).await;
    let run = format!("run-race-{kind:?}");
    let root = rc::run_root_of(&a, &key, &run).await;

    let tasks: Vec<_> = (0..20)
        .map(|i| {
            let state = if i % 2 == 0 { a.clone() } else { b.clone() };
            let (key, run) = (key.clone(), run.clone());
            tokio::spawn(async move { priced_call(&state, kind, surface, &key, &run).await })
        })
        .collect();
    let mut refused = 0;
    for t in tasks {
        let (status, body) = t.await.unwrap();
        if body.to_string().contains(COST_TERM) {
            assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{kind:?}: {body}");
            assert!(
                body.to_string().contains("priced at $0.400000"),
                "{kind:?}: the refusal names the price: {body}"
            );
            refused += 1;
        }
    }
    assert_eq!(
        refused, 15,
        "{kind:?}: a $2.00 ceiling at $0.40 admits five"
    );
    assert_eq!(
        spent_settles_at(&a, &root, 2_000_000).await,
        2_000_000,
        "{kind:?}: the run spent exactly its ceiling"
    );
    assert_eq!(spent(&b, &root).await, 2_000_000, "one counter, two states");
    assert_eq!(
        rows_with_subtype(&pool, "run_cap_reached", 15).await.len(),
        15
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn twenty_priced_tool_calls_under_a_two_dollar_ceiling_dispatch_five(pool: PgPool) {
    twenty_priced_calls_fit_five(pool, Kind::Tool).await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn twenty_priced_resource_reads_under_a_two_dollar_ceiling_dispatch_five(pool: PgPool) {
    twenty_priced_calls_fit_five(pool, Kind::Resource).await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn twenty_priced_skill_invocations_under_a_two_dollar_ceiling_run_five(pool: PgPool) {
    twenty_priced_calls_fit_five(pool, Kind::Skill).await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn twenty_priced_a2a_tasks_under_a_two_dollar_ceiling_dispatch_five(pool: PgPool) {
    twenty_priced_calls_fit_five(pool, Kind::A2aTask).await;
}

/// A priced call of a run whose spend has already reached its ceiling is
/// refused by the run's caps before its price is admitted. That refusal is
/// the one the admission of its price gives (in the race above, which of the
/// two refuses a call depends only on whether the calls before it were
/// counted when it was read): it names the term, the spend and the price.
async fn a_priced_call_at_a_spent_ceiling_names_its_price(pool: PgPool, kind: Kind) {
    let up = upstream(0).await;
    let rg = format!("rg-price-spent-{kind:?}").to_lowercase();
    let key = world(&pool, &up, Caller::ApiKey, &rg).await;
    let state = replica(&pool).await;
    common::set_rg_operating_envelope(&pool, &rg, json!({"max_cost_per_run_usd": 0.8})).await;
    let surface = price_at_forty_cents(&pool, kind).await;
    let run = format!("run-price-spent-{kind:?}");
    let root = rc::run_root_of(&state, &key, &run).await;
    for _ in 0..2 {
        let (status, body) = priced_call(&state, kind, surface, &key, &run).await;
        assert_eq!(status, StatusCode::OK, "{kind:?}: {body}");
    }
    assert_eq!(
        spent_settles_at(&state, &root, 800_000).await,
        800_000,
        "{kind:?}: the run spent its ceiling"
    );
    let (status, body) = priced_call(&state, kind, surface, &key, &run).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{kind:?}: {body}");
    let message = body["error"]["message"].as_str().unwrap_or_default();
    assert_eq!(
        message,
        format!(
            "Refused: this run has spent $0.800000 of its $0.800000 cost ceiling \
             ({COST_TERM}), and this {} is priced at $0.400000",
            match kind {
                Kind::Tool => "tool call",
                Kind::Resource => "resource read",
                Kind::Skill => "skill invocation",
                Kind::A2aTask => "A2A task",
            }
        ),
        "{kind:?}: {body}"
    );
    assert_eq!(
        spent(&state, &root).await,
        800_000,
        "{kind:?}: nothing more"
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_tool_call_at_a_spent_ceiling_names_its_price(pool: PgPool) {
    a_priced_call_at_a_spent_ceiling_names_its_price(pool, Kind::Tool).await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_resource_read_at_a_spent_ceiling_names_its_price(pool: PgPool) {
    a_priced_call_at_a_spent_ceiling_names_its_price(pool, Kind::Resource).await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_skill_invocation_at_a_spent_ceiling_names_its_price(pool: PgPool) {
    a_priced_call_at_a_spent_ceiling_names_its_price(pool, Kind::Skill).await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_a2a_task_at_a_spent_ceiling_names_its_price(pool: PgPool) {
    a_priced_call_at_a_spent_ceiling_names_its_price(pool, Kind::A2aTask).await;
}

// ---------------------------------------------------------------------------
// Charged on dispatch, or on success
// ---------------------------------------------------------------------------

/// An upstream that answers `tools/call` of `name` with `status` and `body`.
async fn answers(server: &MockServer, name: &str, status: u16, body: Value) {
    Mock::given(method("POST"))
        .and(body_partial_json(json!({"params": {"name": name}})))
        .respond_with(ResponseTemplate::new(status).set_body_json(body))
        .mount(server)
        .await;
}

/// The price of a dispatched call stays on the run whatever the upstream
/// answers, unless its entry charges on success: then an error answer (a
/// 500, a JSON-RPC error, an `isError` result) gives it back. A success
/// keeps it either way.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_price_is_settled_on_the_answer_as_its_entry_says(pool: PgPool) {
    let up = MockServer::start().await;
    let ok =
        json!({"jsonrpc": "2.0", "id": 1, "result": {"content": [{"type": "text", "text": "ok"}]}});
    let is_error = json!({"jsonrpc": "2.0", "id": 1,
                          "result": {"isError": true, "content": [{"type": "text", "text": "no"}]}});
    let rpc_error = json!({"jsonrpc": "2.0", "id": 1, "error": {"code": -32000, "message": "no"}});
    for (name, status, body) in [
        ("d_500", 500, json!({"error": "boom"})),
        ("d_is_error", 200, is_error.clone()),
        ("s_ok", 200, ok.clone()),
        ("s_500", 500, json!({"error": "boom"})),
        ("s_is_error", 200, is_error.clone()),
        ("s_rpc_error", 200, rpc_error.clone()),
    ] {
        answers(&up, name, status, body).await;
    }
    let rg = "rg-price-settle";
    let key = world(&pool, &up, Caller::ApiKey, rg).await;
    let state = replica(&pool).await;
    set_server_prices(
        &pool,
        json!({"currency": "USD", "tools": {
            "d_500": {"per_call": 0.3},
            "d_is_error": {"per_call": 0.3},
            "s_ok": {"per_call": 0.3, "charge_on": "success"},
            "s_500": {"per_call": 0.3, "charge_on": "success"},
            "s_is_error": {"per_call": 0.3, "charge_on": "success"},
            "s_rpc_error": {"per_call": 0.3, "charge_on": "success"},
        }}),
    )
    .await;
    for (name, kept) in [
        ("d_500", 300_000),
        ("d_is_error", 300_000),
        ("s_ok", 300_000),
        ("s_500", 0),
        ("s_is_error", 0),
        ("s_rpc_error", 0),
    ] {
        let run = format!("run-settle-{name}");
        let root = rc::run_root_of(&state, &key, &run).await;
        let (status, body) = mcp(&state, &key, &run, tool_call(name)).await;
        assert!(
            !body.to_string().contains(COST_TERM),
            "{name}: {status} {body}"
        );
        assert_eq!(
            spent_settles_at(&state, &root, kept).await,
            kept,
            "{name}: the run keeps {kept} after a {status} answer"
        );
    }
    // The rows: charged at the price, or waived; what it was declared as
    // either way. The CHECKs accept every one (the writer wrote them).
    for name in ["d_500", "d_is_error", "s_ok"] {
        assert_eq!(
            price_rows(&pool, name, None, 1).await,
            [usd(0.3, "0.3")],
            "{name}"
        );
    }
    for name in ["s_500", "s_is_error", "s_rpc_error"] {
        let waived: PriceRow = (
            None,
            None,
            Some(true),
            Some("tool".into()),
            Some("USD".into()),
            Some("0.3".into()),
            Some("1".into()),
        );
        assert_eq!(price_rows(&pool, name, None, 1).await, [waived], "{name}");
    }
}

/// A price charged on success is settled in the relay task of an SSE answer,
/// on the response the stream carries for the request.
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_sse_answer_settles_a_price_charged_on_success(pool: PgPool) {
    let up = MockServer::start().await;
    for (name, result) in [
        (
            "sse_ok",
            json!({"content": [{"type": "text", "text": "ok"}]}),
        ),
        (
            "sse_err",
            json!({"isError": true, "content": [{"type": "text", "text": "no"}]}),
        ),
    ] {
        let frame = format!(
            "event: message\ndata: {}\n\n",
            json!({"jsonrpc": "2.0", "id": 1, "result": result})
        );
        Mock::given(method("POST"))
            .and(body_partial_json(json!({"params": {"name": name}})))
            .respond_with(ResponseTemplate::new(200).set_body_raw(frame, "text/event-stream"))
            .mount(&up)
            .await;
    }
    let rg = "rg-price-sse";
    let key = world(&pool, &up, Caller::ApiKey, rg).await;
    let state = replica(&pool).await;
    set_server_prices(
        &pool,
        json!({"currency": "USD", "tools": {
            "sse_ok": {"per_call": 0.25, "charge_on": "success"},
            "sse_err": {"per_call": 0.25, "charge_on": "success"},
        }}),
    )
    .await;
    for (name, kept) in [("sse_ok", 250_000), ("sse_err", 0)] {
        let run = format!("run-sse-{name}");
        let root = rc::run_root_of(&state, &key, &run).await;
        let (status, _) = mcp(&state, &key, &run, tool_call(name)).await;
        assert_eq!(status, StatusCode::OK, "{name}");
        assert_eq!(spent_settles_at(&state, &root, kept).await, kept, "{name}");
    }
}

// ---------------------------------------------------------------------------
// A call that never ran is never charged
// ---------------------------------------------------------------------------

/// An agent with no grant is refused by authorization, after the run step
/// admitted the price: on every priced surface the hold goes back, and the
/// run has spent nothing.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_call_a_later_gate_refuses_is_never_charged(pool: PgPool) {
    let up = upstream(0).await;
    let rg = "rg-price-later-gate";
    let key = world(&pool, &up, Caller::Agent, rg).await;
    let state = replica(&pool).await;
    common::set_rg_operating_envelope(&pool, rg, json!({"max_cost_per_run_usd": 5.0})).await;
    set_server_prices(&pool, json!({"currency": "USD", "default_per_call": 0.4})).await;
    set_skill_price(&pool, json!({"currency": "USD", "per_invocation": 0.4})).await;
    set_task_price(&pool, json!({"currency": "USD", "default_per_task": 0.4})).await;
    for surface in [Surface::Mcp, Surface::A2aOutbound, Surface::Skill] {
        let run = format!("run-price-later-{surface:?}");
        let root = rc::run_root_of(&state, &key, &run).await;
        for _ in 0..3 {
            let (status, body) = send(&state, surface, &key, &run).await;
            assert!(
                status.is_client_error() && !body.to_string().contains(COST_TERM),
                "{surface:?}: refused by authorization, not by the ceiling: {status} {body}"
            );
        }
        assert_eq!(
            spent_settles_at(&state, &root, 0).await,
            0,
            "{surface:?}: a price was charged for a call that never ran"
        );
    }
    assert_eq!(up.received_requests().await.unwrap().len(), 0);
}

// ---------------------------------------------------------------------------
// The requirement
// ---------------------------------------------------------------------------

/// Under `require_tool_prices`, an unpriced tool call is refused before
/// anything is admitted, with the coded body and a sealed row naming the
/// tool; a resource read, which that flag does not cover, passes, until
/// `require_resource_prices` covers it too. A declared free tool passes.
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_unpriced_call_is_refused_only_under_a_requirement_covering_its_kind(pool: PgPool) {
    let up = upstream(0).await;
    let rg = "rg-price-required";
    let key = world(&pool, &up, Caller::ApiKey, rg).await;
    let state = replica(&pool).await;
    set_server_prices(
        &pool,
        json!({"currency": "USD", "tools": {"free_tool": {"per_call": 0}}}),
    )
    .await;
    common::set_rg_operating_envelope(&pool, rg, json!({"require_tool_prices": true})).await;

    let (status, body) = mcp(&state, &key, "run-req-1", tool_call("do_thing")).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let error = &body["error"];
    assert_eq!(error["code"], "TOOL_PRICE_REQUIRED", "{body}");
    assert_eq!(error["type"], "permission_error", "{body}");
    assert_eq!(error["price_kind"], "tool", "{body}");
    assert_eq!(error["target_id"], "ms-rcpar", "{body}");
    assert_eq!(error["item"], "do_thing", "{body}");
    assert!(
        error["message"]
            .as_str()
            .unwrap_or_default()
            .contains("requires a declared price for every tool call (require_tool_prices)"),
        "{body}"
    );
    assert_eq!(
        rows_with_subtype(&pool, "tool_price_required", 1).await,
        [Some("do_thing".to_string())]
    );

    // The refused row records no price.
    assert_eq!(
        price_rows(&pool, "do_thing", Some("tool_price_required"), 1).await,
        [(None, None, None, None, None, None, None)]
    );
    let (status, body) = mcp(&state, &key, "run-req-1", tool_call("free_tool")).await;
    assert!(
        status.is_success(),
        "a declared free tool passes: {status} {body}"
    );
    assert_eq!(
        price_rows(&pool, "free_tool", None, 1).await,
        [usd(0.0, "0")]
    );
    let (status, body) = mcp(&state, &key, "run-req-1", resource_read("file:///notes.md")).await;
    assert!(
        status.is_success(),
        "a resource read is not covered: {status} {body}"
    );

    common::set_rg_operating_envelope(
        &pool,
        rg,
        json!({"require_tool_prices": true, "require_resource_prices": true}),
    )
    .await;
    brutor_gateway_core::services::run_budget::invalidate_all();
    let (status, body) = mcp(&state, &key, "run-req-2", resource_read("file:///notes.md")).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"]["price_kind"], "resource", "{body}");
    // Two refused calls reached no upstream.
    assert_eq!(up.received_requests().await.unwrap().len(), 2);
}

/// A declared price above the tenant's maximum price per call is refused
/// before anything is admitted or sent (a table written around the control
/// plane, or a maximum lowered by hand); one at the maximum is dispatched.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_price_above_the_tenants_maximum_is_refused_before_the_upstream(pool: PgPool) {
    let up = upstream(0).await;
    let rg = "rg-price-limit";
    let key = world(&pool, &up, Caller::ApiKey, rg).await;
    let state = replica(&pool).await;
    set_server_prices(
        &pool,
        json!({"currency": "USD", "tools": {"dear": {"per_call": 50.000001}, "at_limit": {"per_call": 50}}}),
    )
    .await;
    sqlx::query("UPDATE tenants SET max_price_per_call_micros = 50000000")
        .execute(&pool)
        .await
        .unwrap();
    state.tenant_cache.invalidate_all_tenants();

    let (status, body) = mcp(&state, &key, "run-limit-1", tool_call("dear")).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let error = &body["error"];
    assert_eq!(error["code"], "TOOL_PRICE_ABOVE_LIMIT", "{body}");
    assert_eq!(error["price_kind"], "tool", "{body}");
    assert_eq!(error["item"], "dear", "{body}");
    assert_eq!(error["price_usd"], "50.000001", "{body}");
    assert_eq!(error["limit_usd"], "50", "{body}");
    assert_eq!(
        rows_with_subtype(&pool, "tool_price_above_limit", 1).await,
        [Some("dear".to_string())]
    );
    assert_eq!(
        spent(&state, "run-limit-1").await,
        0,
        "nothing was admitted"
    );

    let (status, body) = mcp(&state, &key, "run-limit-1", tool_call("at_limit")).await;
    assert!(
        status.is_success(),
        "a price at the maximum passes: {status} {body}"
    );
    // Only the call at the maximum reached the upstream.
    assert_eq!(up.received_requests().await.unwrap().len(), 1);
}

/// The refusal's `item` is the name the price table prices, as
/// `TOOL_PRICE_REQUIRED` names it: a skill's name and a task's skill, never
/// the name the data scope knows the step by (`skill:<name>`,
/// `a2a:<card>`, an MCP tool's `<server id>/<tool>`).
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_refusal_above_the_maximum_names_the_priced_item(pool: PgPool) {
    let up = upstream(0).await;
    let rg = "rg-price-limit-item";
    let key = world(&pool, &up, Caller::ApiKey, rg).await;
    let state = replica(&pool).await;
    set_skill_price(&pool, json!({"currency": "USD", "per_invocation": 60})).await;
    set_task_price(&pool, json!({"currency": "USD", "default_per_task": 60})).await;
    sqlx::query("UPDATE tenants SET max_price_per_call_micros = 50000000")
        .execute(&pool)
        .await
        .unwrap();
    state.tenant_cache.invalidate_all_tenants();

    for (surface, kind, item) in [
        (Surface::Skill, "skill", "rcpar-skill"),
        (Surface::A2aOutbound, "a2a_task", "default"),
    ] {
        let run = format!("run-limit-item-{surface:?}");
        let (status, body) = send(&state, surface, &key, &run).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{surface:?}: {body}");
        let error = &body["error"];
        assert_eq!(
            error["code"], "TOOL_PRICE_ABOVE_LIMIT",
            "{surface:?}: {body}"
        );
        assert_eq!(error["price_kind"], kind, "{surface:?}: {body}");
        assert_eq!(error["item"], item, "{surface:?}: {body}");
    }
    assert_eq!(
        rows_with_subtype(&pool, "tool_price_above_limit", 2).await,
        [Some("rcpar-skill".to_string()), Some("default".to_string())]
    );
    assert_eq!(
        up.received_requests().await.unwrap().len(),
        0,
        "nothing reached the upstream"
    );
}

/// The tenant's maximum cannot be read: a priced call is refused (fail
/// closed), a free one is not judged.
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_unreadable_maximum_refuses_a_priced_call(pool: PgPool) {
    let up = upstream(0).await;
    let rg = "rg-price-limit-gone";
    let key = world(&pool, &up, Caller::ApiKey, rg).await;
    let state = replica(&pool).await;
    set_server_prices(
        &pool,
        json!({"currency": "USD", "tools": {"cheap": {"per_call": 0.1}, "free": {"per_call": 0}}}),
    )
    .await;
    sqlx::query("ALTER TABLE tenants RENAME COLUMN max_price_per_call_micros TO max_price_gone")
        .execute(&pool)
        .await
        .unwrap();
    state.tenant_cache.invalidate_all_tenants();
    let (status, body) = mcp(&state, &key, "run-limit-2", tool_call("cheap")).await;
    assert!(!status.is_success(), "{status} {body}");
    assert_eq!(
        up.received_requests().await.unwrap().len(),
        0,
        "nothing reached the upstream"
    );
}

/// The requirement follows the run: once a system that requires prices has
/// taken a step, a later step of the run from a system that declares none is
/// held to it.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_price_requirement_follows_the_run(pool: PgPool) {
    let up = upstream(0).await;
    let rg = "rg-price-follows";
    let key = world(&pool, &up, Caller::ApiKey, rg).await;
    let state = replica(&pool).await;
    let root = rc::run_root_of(&state, &key, "run-follows").await;
    // A step of another system of this run declared the requirement.
    state
        .usage_state
        .run_strictest(T, &root, None, KindSet::TOOL_PRICES)
        .await
        .expect("mark the run");
    let (status, body) = mcp(&state, &key, "run-follows", tool_call("do_thing")).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"]["code"], "TOOL_PRICE_REQUIRED", "{body}");
    // Another run of the same caller is not.
    let (status, body) = mcp(&state, &key, "run-free", tool_call("do_thing")).await;
    assert!(status.is_success(), "{status} {body}");
}

// ---------------------------------------------------------------------------
// Declared free, not priceable
// ---------------------------------------------------------------------------

/// Brutor's own tools are declared free by the platform: a call costs the
/// run nothing, and is never refused for a missing price.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_system_server_tool_is_declared_free(pool: PgPool) {
    let up = upstream(0).await;
    let rg = "rg-price-system";
    let key = world(&pool, &up, Caller::ApiKey, rg).await;
    let state = replica(&pool).await;
    common::set_rg_operating_envelope(
        &pool,
        rg,
        json!({"require_tool_prices": true, "max_cost_per_run_usd": 0.000001}),
    )
    .await;
    let root = rc::run_root_of(&state, &key, "run-system").await;
    let (status, body) = send(&state, Surface::SkillServerList, &key, "run-system").await;
    assert!(
        !body.to_string().contains("TOOL_PRICE_REQUIRED") && !body.to_string().contains(COST_TERM),
        "{status} {body}"
    );
    assert_eq!(spent(&state, &root).await, 0);
}

/// An A2A message on an existing task creates none: it is not priceable,
/// costs the run nothing, and is not refused under the requirement.
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_a2a_follow_up_on_an_existing_task_is_not_charged(pool: PgPool) {
    let up = upstream(0).await;
    let rg = "rg-price-follow-up";
    let key = world(&pool, &up, Caller::ApiKey, rg).await;
    let state = replica(&pool).await;
    set_task_price(&pool, json!({"currency": "USD", "default_per_task": 0.5})).await;
    common::set_rg_operating_envelope(&pool, rg, json!({"max_cost_per_run_usd": 5.0})).await;
    let root = rc::run_root_of(&state, &key, "run-a2a").await;
    let mut req = common::build_post_request(
        "/v1/proxy/a2a/outbound",
        json!({"target_card_id": rc::CARD, "capability": "echo",
               "message": {"taskId": "task-1", "text": "and also"}}),
        Some(&key),
        Some(T),
    );
    req.headers_mut().insert(
        "x-brutor-run-id",
        common::process_run("run-a2a").parse().unwrap(),
    );
    let (status, body) = answer(
        rc::app(&state, Surface::A2aOutbound)
            .oneshot(req)
            .await
            .unwrap(),
    )
    .await;
    assert!(status.is_success(), "{status} {body}");
    assert_eq!(spent(&state, &root).await, 0, "a follow-up is not charged");
    // The task-creating message is.
    let (status, body) = send(&state, Surface::A2aOutbound, &key, "run-a2a").await;
    assert!(status.is_success(), "{status} {body}");
    assert_eq!(spent_settles_at(&state, &root, 500_000).await, 500_000);
}

// ---------------------------------------------------------------------------
// The listing advertises the price the call is charged
// ---------------------------------------------------------------------------

/// `tools/list` through the proxy carries each tool's price as its call is
/// charged; an unpriced tool carries none and an upstream `brutor/price` is
/// removed. A call of a listed tool takes exactly the advertised amount.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_listed_price_is_the_price_the_call_is_charged(pool: PgPool) {
    let up = MockServer::start().await;
    Mock::given(method("POST"))
        .and(body_partial_json(json!({"method": "tools/list"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0", "id": 1, "result": {"tools": [
                {"name": "screen_entity", "inputSchema": {"type": "object"}},
                {"name": "lookup", "inputSchema": {"type": "object"},
                 "_meta": {"brutor/price": {"amount": "0"}, "vendor.example/tier": "gold"}},
                {"name": "health_probe", "inputSchema": {"type": "object"}}
            ]}
        })))
        .mount(&up)
        .await;
    answers(
        &up,
        "screen_entity",
        200,
        json!({"jsonrpc": "2.0", "id": 1, "result": {"content": []}}),
    )
    .await;
    let rg = "rg-price-listing";
    let key = world(&pool, &up, Caller::ApiKey, rg).await;
    let state = replica(&pool).await;
    set_server_prices(
        &pool,
        json!({"currency": "USD", "default_per_call": 0.1,
               "tools": {"screen_entity": {"per_call": 0.4}, "health_probe": {}}}),
    )
    .await;
    let (status, body) = mcp(
        &state,
        &key,
        "run-list",
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let tools = body["result"]["tools"].as_array().expect("tools");
    let price = |name: &str| {
        tools
            .iter()
            .find(|t| t["name"] == name)
            .map(|t| t["_meta"]["brutor/price"].clone())
            .unwrap_or(Value::Null)
    };
    assert_eq!(
        price("screen_entity"),
        json!({"currency": "USD", "amount": "0.4", "amount_micros": 400000, "per": "call",
               "charge_on": "dispatch"})
    );
    assert_eq!(
        price("lookup")["amount"],
        "0.1",
        "the default, never the upstream's word"
    );
    assert_eq!(
        tools.iter().find(|t| t["name"] == "lookup").unwrap()["_meta"]["vendor.example/tier"],
        "gold"
    );
    assert_eq!(price("health_probe"), Value::Null, "unpriced: no key");

    let root = rc::run_root_of(&state, &key, "run-list").await;
    let before = spent(&state, &root).await;
    let (status, body) = mcp(&state, &key, "run-list", tool_call("screen_entity")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        spent_settles_at(&state, &root, before + 400_000).await - before,
        price("screen_entity")["amount_micros"].as_i64().unwrap()
    );
}

/// A price declared in another currency is charged in US dollars, as the
/// stored table's body says; its row and its listing say what it was
/// declared as.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_price_declared_in_another_currency_is_charged_in_dollars(pool: PgPool) {
    let up = MockServer::start().await;
    Mock::given(method("POST"))
        .and(body_partial_json(json!({"method": "tools/list"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0", "id": 1,
            "result": {"tools": [{"name": "screen_entity", "inputSchema": {"type": "object"}}]}
        })))
        .mount(&up)
        .await;
    answers(
        &up,
        "screen_entity",
        200,
        json!({"jsonrpc": "2.0", "id": 1, "result": {"content": []}}),
    )
    .await;
    let rg = "rg-price-eur";
    let key = world(&pool, &up, Caller::ApiKey, rg).await;
    let state = replica(&pool).await;
    set_server_prices(
        &pool,
        json!({"currency": "USD", "tools": {"screen_entity": {"per_call": 0.400451}},
               "declared": {"currency": "EUR",
                            "rate": {"id": "3f0c9a0e-6d3c-4c1e-9a55-0b8d2f9e4a11",
                                     "usd_per_unit": "1.0823",
                                     "effective_at": "2026-11-23T10:15:00.123456Z"},
                            "tools": {"screen_entity": "0.37"}}}),
    )
    .await;
    let (status, body) = mcp(
        &state,
        &key,
        "run-eur",
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["result"]["tools"][0]["_meta"]["brutor/price"],
        json!({"currency": "USD", "amount": "0.400451", "amount_micros": 400451, "per": "call",
               "charge_on": "dispatch",
               "list": {"currency": "EUR", "amount": "0.37", "usd_per_unit": "1.0823"}})
    );
    let root = rc::run_root_of(&state, &key, "run-eur").await;
    let (status, body) = mcp(&state, &key, "run-eur", tool_call("screen_entity")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(spent_settles_at(&state, &root, 400_451).await, 400_451);
    assert_eq!(
        price_rows(&pool, "screen_entity", None, 1).await,
        [(
            Some(0.400451),
            None,
            None,
            Some("tool".into()),
            Some("EUR".into()),
            Some("0.37".into()),
            Some("1.0823".into())
        )]
    );
}
