// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! A priced call's price is admitted against its group's dollar budgets and
//! its conversation's cost ceiling, in the call's ONE admission, on gateway
//! states whose counters live in one REAL Redis.
//!
//! A group's dollar spend is its model spend and the charge of its priced
//! calls. The price is reserved, with the run's cost ceiling, on the group's
//! daily and monthly budget counters, every budgeted ancestor's subtree
//! counter and, in a conversation, the conversation's counter; never read
//! and compared. So:
//!
//! * a burst of priced calls of every kind on two gateway states never
//!   spends past the group's daily budget, an ancestor's subtree budget or
//!   the conversation's ceiling: exactly the calls that fit are dispatched,
//!   the rest refused `429` naming the limit, the spend and the price;
//! * a price charged on success is given back to every one of them on an
//!   error answer;
//! * a call the run's ceiling refuses reserves nothing on the budget.
//!
//! Needs `TEST_REDIS_URL` (CI provides a service container).

use axum::http::StatusCode;
use serde_json::{Value, json};
use sqlx::PgPool;
use wiremock::matchers::{body_partial_json, method};
use wiremock::{Mock, MockServer, ResponseTemplate};

use brutor_gateway_core::services::SharedState;
use brutor_gateway_core::services::cache::usage_state::{QuotaWindow, UsageState};

use super::run_actions::{replica, upstream, world};
use super::run_controls_parity::{self as rc, Caller, Surface, T};
use crate::common;

/// A group id of this run of the suite: the day's budget counters live in
/// the shared Redis across runs, so each run's groups are its own.
fn group(name: &str) -> String {
    format!(
        "rg-spend-{name}-{}",
        ulid::Ulid::new().to_string().to_lowercase()
    )
}

/// What `scope`'s (`grp:{g}` or `sub:{g}`) dollar counter of today holds.
async fn spent_today(state: &SharedState, scope: &str) -> i64 {
    state
        .usage_state
        .counter_value(&UsageState::usage_key(
            &format!("cost:{scope}"),
            QuotaWindow::Day,
        ))
        .await
        .expect("read the budget counter")
}

/// The counter once it has settled at `want` (a price given back on its
/// answer lands off the request path).
async fn spent_today_settles_at(state: &SharedState, scope: &str, want: i64) -> i64 {
    let mut seen = -1;
    for _ in 0..150 {
        seen = spent_today(state, scope).await;
        if seen == want {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    seen
}

async fn set_llm_limits(pool: &PgPool, rg: &str, limits: Value) {
    sqlx::query("UPDATE resource_groups SET llm_global_limits = $2 WHERE id = $1")
        .bind(rg)
        .bind(limits)
        .execute(pool)
        .await
        .expect("group budget");
}

#[derive(Clone, Copy, Debug)]
enum Kind {
    Tool,
    Skill,
    A2aTask,
}

impl Kind {
    fn surface(self) -> Surface {
        match self {
            Kind::Tool => Surface::Mcp,
            Kind::Skill => Surface::Skill,
            Kind::A2aTask => Surface::A2aOutbound,
        }
    }

    fn noun(self) -> &'static str {
        match self {
            Kind::Tool => "tool call",
            Kind::Skill => "skill invocation",
            Kind::A2aTask => "A2A task",
        }
    }

    /// Price every call of this kind at `usd`, `charge_on` as given.
    async fn price(self, pool: &PgPool, usd: f64) {
        let (sql, id, table) = match self {
            Kind::Tool => (
                "UPDATE mcp_servers SET tool_pricing = $2 WHERE id = $1",
                "ms-rcpar",
                json!({"currency": "USD", "default_per_call": usd}),
            ),
            Kind::Skill => (
                "UPDATE agent_skills SET pricing = $2 WHERE id = $1",
                rc::SKILL,
                json!({"currency": "USD", "per_invocation": usd}),
            ),
            Kind::A2aTask => (
                "UPDATE agent_cards SET task_pricing = $2 WHERE id = $1",
                rc::CARD,
                json!({"currency": "USD", "default_per_task": usd}),
            ),
        };
        sqlx::query(sql)
            .bind(id)
            .bind(table)
            .execute(pool)
            .await
            .expect("price");
    }
}

/// `surface`'s request in run `run`, in conversation `session` when given.
async fn send(
    state: &SharedState,
    surface: Surface,
    key: &str,
    run: &str,
    session: Option<&str>,
) -> (StatusCode, Value) {
    use http_body_util::BodyExt;
    use tower::ServiceExt;
    let mut req = super::run_actions::request(surface, key, run);
    if let Some(s) = session {
        req.headers_mut().insert(
            brutor_gateway_core::services::a2a_delegation::HEADER_SESSION_ID,
            s.parse().expect("session header"),
        );
    }
    let resp = rc::app(state, surface)
        .oneshot(req)
        .await
        .expect("router call");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    let body = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).to_string()));
    (status, body)
}

/// The `proxy_subtype` and `error_type` of the tenant's refused rows with
/// `subtype`, once there are `want`.
async fn refused_rows(pool: &PgPool, subtype: &str, want: usize) -> Vec<Option<String>> {
    let mut rows: Vec<(Option<String>,)> = Vec::new();
    for _ in 0..80 {
        rows = sqlx::query_as(
            "SELECT error_type FROM proxy_logs WHERE tenant_id = $1 AND proxy_subtype = $2",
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

/// Twenty calls, spread over two gateway states sharing the counters and
/// over separate runs (no run ceiling binds), arrive together against an
/// upstream slow enough that none completes before all have been judged.
/// Returns the bodies of the calls `limit` refused.
async fn twenty_calls(
    (a, b): (&SharedState, &SharedState),
    surface: Surface,
    key: &str,
    session: Option<&str>,
    limit: &str,
) -> Vec<(StatusCode, Value)> {
    let tasks: Vec<_> = (0..20)
        .map(|i| {
            let state = if i % 2 == 0 { a.clone() } else { b.clone() };
            let key = key.to_owned();
            let session = session.map(str::to_owned);
            tokio::spawn(async move {
                send(
                    &state,
                    surface,
                    &key,
                    &format!("run-spend-{i}-{}", ulid::Ulid::new()),
                    session.as_deref(),
                )
                .await
            })
        })
        .collect();
    let mut refused = Vec::new();
    for t in tasks {
        let (status, body) = t.await.unwrap();
        if body.to_string().contains(limit) {
            refused.push((status, body));
        }
    }
    refused
}

/// Twenty $0.40 calls of one kind under a group's $2.00 daily budget, on two
/// replicas: exactly five are dispatched, fifteen refused `429` at the
/// budget with the spend, the budget and the price named, and the group's
/// day counter holds exactly $2.00.
async fn twenty_priced_calls_fit_a_daily_budget(pool: PgPool, kind: Kind) {
    let up = upstream(400).await;
    let rg = group(&format!("{kind:?}").to_lowercase());
    let key = world(&pool, &up, Caller::ApiKey, &rg).await;
    let (a, b) = (replica(&pool).await, replica(&pool).await);
    set_llm_limits(&pool, &rg, json!({"budget": {"daily_limit_usd": 2.0}})).await;
    kind.price(&pool, 0.4).await;

    let refused = twenty_calls((&a, &b), kind.surface(), &key, None, "daily_budget").await;
    for (status, body) in &refused {
        assert_eq!(*status, StatusCode::TOO_MANY_REQUESTS, "{kind:?}: {body}");
        let text = body.to_string();
        assert!(
            text.contains("$2.000000 daily budget")
                && text.contains(&format!("this {} is priced at $0.400000", kind.noun())),
            "{kind:?}: the refusal names the budget and the price: {body}"
        );
    }
    assert_eq!(
        refused.len(),
        15,
        "{kind:?}: a $2.00 budget at $0.40 admits five"
    );
    assert_eq!(
        spent_today(&a, &format!("grp:{rg}")).await,
        2_000_000,
        "{kind:?}: the group spent exactly its budget"
    );
    assert_eq!(
        spent_today(&b, &format!("grp:{rg}")).await,
        2_000_000,
        "one counter, two states"
    );
    let rows = refused_rows(&pool, "rate_limit_quota", 15).await;
    assert_eq!(rows.len(), 15, "{kind:?}: one denied row per refusal");
    assert!(
        rows.iter()
            .all(|e| e.as_deref() == Some("budget:daily_budget")),
        "{kind:?}: {rows:?}"
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn twenty_priced_tool_calls_under_a_two_dollar_daily_budget_dispatch_five(pool: PgPool) {
    twenty_priced_calls_fit_a_daily_budget(pool, Kind::Tool).await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn twenty_priced_skill_invocations_under_a_two_dollar_daily_budget_run_five(pool: PgPool) {
    twenty_priced_calls_fit_a_daily_budget(pool, Kind::Skill).await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn twenty_priced_a2a_tasks_under_a_two_dollar_daily_budget_dispatch_five(pool: PgPool) {
    twenty_priced_calls_fit_a_daily_budget(pool, Kind::A2aTask).await;
}

/// An ancestor's subtree budget binds its descendants' priced calls: a
/// sibling has already spent $1.20 of the organisation's $2.00 day, so of
/// twenty $0.40 tool calls of a team (whose own inherited $2.00 is untouched)
/// two are dispatched and eighteen refused as the ancestor's; the
/// organisation's subtree counter holds exactly $2.00.
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_ancestor_budget_binds_its_descendants_priced_calls(pool: PgPool) {
    let up = upstream(400).await;
    let team = group("team");
    let key = world(&pool, &up, Caller::ApiKey, &team).await;
    let org = group("org");
    common::seed_resource_group(&pool, &org, T).await;
    // The organisation is a root: no parent, at the top of its path.
    sqlx::query(
        "UPDATE resource_groups SET parent_group_id = NULL, hierarchy_path = $2, \
         hierarchy_level = 0 WHERE id = $1",
    )
    .bind(&org)
    .bind(format!("/{org}"))
    .execute(&pool)
    .await
    .expect("the organisation is a root");
    common::set_group_parent(&pool, &team, &org, &format!("/{org}/{team}"), 1).await;
    set_llm_limits(&pool, &org, json!({"budget": {"daily_limit_usd": 2.0}})).await;
    Kind::Tool.price(&pool, 0.4).await;
    let (a, b) = (replica(&pool).await, replica(&pool).await);
    a.usage_state
        .seed_key_if_absent(
            &UsageState::usage_key(&format!("cost:sub:{org}"), QuotaWindow::Day),
            1_200_000,
            QuotaWindow::Day.ttl_secs(),
        )
        .await
        .expect("a sibling's spend");

    let refused = twenty_calls((&a, &b), Surface::Mcp, &key, None, "daily_budget_ancestor").await;
    assert_eq!(
        refused.len(),
        18,
        "the organisation's last $0.80 admits two"
    );
    for (status, body) in &refused {
        assert_eq!(*status, StatusCode::TOO_MANY_REQUESTS, "{body}");
        assert!(
            body.to_string()
                .contains("and its subtree have spent $2.000000"),
            "the ancestor is named: {body}"
        );
    }
    assert_eq!(spent_today(&a, &format!("sub:{org}")).await, 2_000_000);
    assert_eq!(
        spent_today(&a, &format!("grp:{team}")).await,
        800_000,
        "the team's own day counter accounts what it spent"
    );
}

/// A conversation's cost ceiling binds its priced calls across runs and
/// replicas: twenty $0.40 tool calls of one conversation under its system's
/// $2.00 `max_cost_per_session_usd` dispatch five.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_conversation_ceiling_binds_its_priced_calls(pool: PgPool) {
    let up = upstream(400).await;
    let rg = group("session");
    let key = world(&pool, &up, Caller::ApiKey, &rg).await;
    common::set_rg_operating_envelope(&pool, &rg, json!({"max_cost_per_session_usd": 2.0})).await;
    Kind::Tool.price(&pool, 0.4).await;
    let (a, b) = (replica(&pool).await, replica(&pool).await);
    let session = format!("chat-{}", ulid::Ulid::new());

    let refused = twenty_calls(
        (&a, &b),
        Surface::Mcp,
        &key,
        Some(&session),
        "max_cost_per_session_usd",
    )
    .await;
    assert_eq!(
        refused.len(),
        15,
        "a $2.00 conversation at $0.40 admits five"
    );
    for (status, body) in &refused {
        assert_eq!(*status, StatusCode::TOO_MANY_REQUESTS, "{body}");
        assert!(
            body.to_string()
                .contains("this conversation has spent $2.000000 of its $2.000000 cost ceiling"),
            "{body}"
        );
    }
    let rows = refused_rows(&pool, "rate_limit_session", 15).await;
    assert_eq!(rows.len(), 15);
    // Another conversation of the same system starts from nothing.
    let (status, body) = send(&a, Surface::Mcp, &key, "run-other-chat", Some("chat-other")).await;
    assert!(
        !body.to_string().contains("max_cost_per_session_usd"),
        "{status} {body}"
    );
}

/// A price charged on success is given back to the group's budget (and the
/// conversation's ceiling) on an error answer, and kept on a success.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_price_charged_on_success_gives_the_budget_back_on_an_error(pool: PgPool) {
    let up = MockServer::start().await;
    for (name, body) in [
        (
            "ok",
            json!({"jsonrpc": "2.0", "id": 1, "result": {"content": [{"type": "text", "text": "ok"}]}}),
        ),
        (
            "fails",
            json!({"jsonrpc": "2.0", "id": 1, "result": {"isError": true, "content": []}}),
        ),
    ] {
        Mock::given(method("POST"))
            .and(body_partial_json(json!({"params": {"name": name}})))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .mount(&up)
            .await;
    }
    let rg = group("settle");
    let key = world(&pool, &up, Caller::ApiKey, &rg).await;
    set_llm_limits(&pool, &rg, json!({"budget": {"daily_limit_usd": 2.0}})).await;
    sqlx::query("UPDATE mcp_servers SET tool_pricing = $1 WHERE id = 'ms-rcpar'")
        .bind(json!({"currency": "USD", "tools": {
            "ok": {"per_call": 0.3, "charge_on": "success"},
            "fails": {"per_call": 0.3, "charge_on": "success"},
        }}))
        .execute(&pool)
        .await
        .expect("prices");
    let state = replica(&pool).await;
    let scope = format!("grp:{rg}");
    for (name, want) in [("fails", 0), ("ok", 300_000), ("fails", 300_000)] {
        let req = common::build_post_request(
            "/v1/proxy/mcp/ms-rcpar",
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                   "params": {"name": name, "arguments": {}}}),
            Some(&key),
            Some(T),
        );
        let resp = tower::ServiceExt::oneshot(common::build_mcp_proxy_app(state.clone()), req)
            .await
            .expect("router call");
        assert!(resp.status().is_success(), "{name}: {}", resp.status());
        assert_eq!(
            spent_today_settles_at(&state, &scope, want).await,
            want,
            "{name}: the group's day keeps {want}"
        );
    }
}

/// A priced call the run's cost ceiling refuses reserves nothing on its
/// group's budget: the one admission refuses as a whole.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_call_the_run_ceiling_refuses_spends_no_budget(pool: PgPool) {
    let up = upstream(0).await;
    let rg = group("ceiling");
    let key = world(&pool, &up, Caller::ApiKey, &rg).await;
    set_llm_limits(&pool, &rg, json!({"budget": {"daily_limit_usd": 10.0}})).await;
    common::set_rg_operating_envelope(&pool, &rg, json!({"max_cost_per_run_usd": 0.5})).await;
    Kind::Tool.price(&pool, 0.4).await;
    let state = replica(&pool).await;
    let run = format!("run-ceiling-{}", ulid::Ulid::new());
    let (first, _) = send(&state, Surface::Mcp, &key, &run, None).await;
    assert!(first.is_success(), "{first}");
    let (second, body) = send(&state, Surface::Mcp, &key, &run, None).await;
    assert_eq!(second, StatusCode::TOO_MANY_REQUESTS, "{body}");
    assert!(body.to_string().contains("max_cost_per_run_usd"), "{body}");
    assert_eq!(
        spent_today(&state, &format!("grp:{rg}")).await,
        400_000,
        "only the dispatched call is on the budget"
    );
}
