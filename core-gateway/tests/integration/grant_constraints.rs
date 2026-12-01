// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! An agent grant's `constraints`, through the HTTP surfaces.
//!
//! * `max_delegation_depth` is enforced on every surface a grant is for: an
//!   agent whose `llm_call`, `mcp_tool`, `a2a_call` or `skill_exec` grant
//!   caps the depth at 2 is refused when its call presents a verified
//!   delegation chain at depth 3, and served at depth 2. Every surface used
//!   to pass no depth, so the cap was never applied anywhere.
//! * `rate` is enforced on skill executions (the skill surface passed no
//!   counter store, so the rate was skipped), atomically on shared counters.
//! * A constraint the gateway cannot read refuses the grant it is on: it
//!   used to read as "no constraint" (`max_delegation_depth: "2"`, a
//!   negative depth, `rate.max: 0`, the documented-but-wrong `max_depth`,
//!   `deny_tool_risk` on a grant whose targets have no risk classes).
//!
//! A2A v1 carries no delegation chain (a v1 call is at depth 0), so it has no
//! depth case here; the call-site guard (`tests/grant_constraint_guard.rs`)
//! holds that it passes the depth of its run.

use axum::body::Body;
use axum::http::{HeaderValue, Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use brutor_gateway_core::services::SharedState;
use brutor_gateway_core::services::call_chain::CallChain;

use super::run_actions;
use super::run_controls_parity::{self as rc, Caller, Surface, T};
use crate::common;

async fn grant(pool: &PgPool, id: &str, action_type: &str, constraints: Value) {
    sqlx::query(
        "INSERT INTO agent_grants (id, tenant_id, agent_id, action_type, target, effect, enabled, constraints) \
         VALUES ($1, $2, $3, $4, CASE WHEN $4 = 'mcp_tool' THEN '*/*' ELSE '*' END, 'allow', true, $5)",
    )
    .bind(id)
    .bind(T)
    .bind(crate::run_controls_parity::agent())
    .bind(action_type)
    .bind(constraints)
    .execute(pool)
    .await
    .expect("seed grant");
}

/// The grants every surface's call needs besides the one under test, so
/// that only the constrained grant can refuse it (a skill run is an
/// execution; an MCP call to a system server is a tool call).
const ACTION_TYPES: [&str; 4] = ["llm_call", "mcp_tool", "a2a_call", "skill_exec"];

fn action_type(surface: Surface) -> &'static str {
    match surface {
        Surface::LlmChat | Surface::LlmResponses | Surface::LlmMessages => "llm_call",
        Surface::Mcp => "mcp_tool",
        Surface::A2aOutbound | Surface::A2aInbound | Surface::A2aV1 => "a2a_call",
        Surface::Skill => "skill_exec",
        other => panic!("{other:?} is not a surface of this file"),
    }
}

/// A verified chain whose step is at `depth`, as the gateway signed it.
fn chain_at(state: &SharedState, depth: u32, principal: &str) -> Vec<(&'static str, String)> {
    let tk = brutor_gateway_core::services::run_identity::chain_signing_key(state, T)
        .expect("a call-chain key");
    let mut chain: CallChain =
        brutor_gateway_core::services::run_identity::RunResolution::root_for_tests(T).chain;
    while chain.depth < depth {
        chain = chain.fork_child(ulid::Ulid::new()).expect("below the cap");
    }
    common::chain_headers_for(&chain, &tk, principal)
}

fn with_chain(mut req: Request<Body>, chain: &[(&'static str, String)]) -> Request<Body> {
    // A signed chain outranks an asserted run; send the chain alone.
    req.headers_mut().remove("x-brutor-run-id");
    for (k, v) in chain {
        req.headers_mut()
            .insert(*k, HeaderValue::from_str(v).expect("header value"));
    }
    req
}

async fn call(state: &SharedState, req: Request<Body>, surface: Surface) -> (StatusCode, String) {
    let resp = rc::app(state, surface)
        .oneshot(req)
        .await
        .expect("router call");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    (status, String::from_utf8_lossy(&bytes).to_string())
}

/// The agent-authorization row the call left, if any: its decision and reason.
async fn authz_rows(pool: &PgPool) -> Vec<(Option<String>, Option<String>)> {
    // The writer is batched; give it a moment.
    tokio::time::sleep(std::time::Duration::from_millis(400)).await;
    sqlx::query_as(
        "SELECT agent_authz_decision, error_message FROM proxy_logs \
         WHERE tenant_id = $1 AND actor_agent_id = $2 ORDER BY timestamp",
    )
    .bind(T)
    .bind(crate::run_controls_parity::agent())
    .fetch_all(pool)
    .await
    .expect("proxy_logs")
}

/// Whether the call was refused by the grant constraint `needle` names: the
/// response says so, or (a surface whose body carries only a code) the
/// call's audit row does.
async fn refused_by(pool: &PgPool, status: StatusCode, body: &str, needle: &str) -> bool {
    if !status.is_client_error() {
        return false;
    }
    if body.contains(needle) {
        return true;
    }
    authz_rows(pool)
        .await
        .iter()
        .any(|(_, msg)| msg.as_deref().is_some_and(|m| m.contains(needle)))
}

async fn depth_case(pool: PgPool, surface: Surface) {
    let up = run_actions::upstream(0).await;
    let rg = format!("rg-gc-depth-{surface:?}").to_lowercase();
    let key = run_actions::world(&pool, &up, Caller::Agent, &rg).await;
    for at in ACTION_TYPES {
        let constraints = if at == action_type(surface) {
            json!({"max_delegation_depth": 2})
        } else {
            json!(null)
        };
        grant(&pool, &format!("g-gc-{at}"), at, constraints).await;
    }
    let state = common::build_test_state(pool.clone());
    let principal = common::principal_of_key(&pool, &key).await;
    let needle = "delegation depth 3 exceeds cap 2";

    // Within the cap first: the call at depth 2 is admitted, and its
    // admission binds the agent's delegated floor at 2 for that run, so
    // every later call of the agent is judged at least that deep while it
    // lasts.
    let (status, body) = call(
        &state,
        with_chain(rc::request(surface, &key), &chain_at(&state, 2, &principal)),
        surface,
    )
    .await;
    assert!(
        !body.contains("exceeds cap") && !body.contains("agent_not_authorized"),
        "{surface:?}: a call at depth 2 is within the cap of 2; got {status} {body}"
    );

    let (status, body) = call(
        &state,
        with_chain(rc::request(surface, &key), &chain_at(&state, 3, &principal)),
        surface,
    )
    .await;
    assert!(
        refused_by(&pool, status, &body, needle).await,
        "{surface:?}: a call at depth 3 under a grant capped at 2 is refused by that cap; \
         got {status} {body}"
    );

    // The refused depth-3 call raised nothing: its chain dropped, the agent
    // acts at the floor its admitted depth-2 call bound, within the cap.
    let (status, body) = call(&state, rc::request(surface, &key), surface).await;
    assert!(
        !body.contains("exceeds cap") && !body.contains("agent_not_authorized"),
        "{surface:?}: a refused call never raises the floor; the chain-dropped call is at \
         depth 2; got {status} {body}"
    );

    // And the floor holds: under a cap of 1, the chain-dropped call is
    // still judged at depth 2. An outbound hop here is to a card served by
    // no agent identity, so under a depth limit no hop was ever admitted
    // (each was refused as unbound after its gate) and none bound a floor:
    // the chain-dropped hop is at depth 0, refused as unbound, not by the
    // cap.
    if matches!(surface, Surface::A2aOutbound) {
        let (status, body) = call(&state, rc::request(surface, &key), surface).await;
        assert!(
            body.contains("DELEGATION_TARGET_UNBOUND") && !body.contains("exceeds cap"),
            "{surface:?}: no hop was admitted, so none bound a floor; got {status} {body}"
        );
        return;
    }
    sqlx::query("UPDATE agent_grants SET constraints = $2 WHERE id = $1")
        .bind(format!("g-gc-{}", action_type(surface)))
        .bind(json!({"max_delegation_depth": 1}))
        .execute(&pool)
        .await
        .expect("lower the cap");
    let (status, body) = call(&state, rc::request(surface, &key), surface).await;
    assert!(
        refused_by(&pool, status, &body, "delegation depth 2 exceeds cap 1").await,
        "{surface:?}: the admitted depth-2 delegation binds the agent; dropping the chain \
         keeps it at 2; got {status} {body}"
    );
}

macro_rules! depth_cases {
    ($($name:ident => $s:ident),* $(,)?) => {$(
        #[sqlx::test(migrations = "./tests/migrations")]
        async fn $name(pool: PgPool) {
            depth_case(pool, Surface::$s).await;
        }
    )*};
}

depth_cases! {
    the_depth_cap_applies_to_a_model_call => LlmChat,
    the_depth_cap_applies_to_an_mcp_tool_call => Mcp,
    the_depth_cap_applies_to_an_a2a_outbound_hop => A2aOutbound,
    the_depth_cap_applies_to_an_a2a_inbound_task => A2aInbound,
    the_depth_cap_applies_to_a_skill_execution => Skill,
}

/// The second execution inside a `skill_exec` grant's rate of one an hour is
/// refused; the first runs.
#[sqlx::test(migrations = "./tests/migrations")]
async fn the_rate_applies_to_a_skill_execution(pool: PgPool) {
    let up = run_actions::upstream(0).await;
    let key = run_actions::world(&pool, &up, Caller::Agent, "rg-gc-skill-rate").await;
    grant(
        &pool,
        "g-gc-skill-rate",
        "skill_exec",
        json!({"rate": {"max": 1, "window": "hour"}}),
    )
    .await;
    let state = common::build_test_state(pool.clone());
    let (first, body1) = call(&state, rc::request(Surface::Skill, &key), Surface::Skill).await;
    assert!(
        !body1.contains("rate limit"),
        "the first execution is within the rate: {first} {body1}"
    );
    let (second, body2) = call(&state, rc::request(Surface::Skill, &key), Surface::Skill).await;
    assert!(
        refused_by(&pool, second, &body2, "rate limit 1/hour exceeded").await,
        "the second execution inside the hour is refused by the grant's rate: {second} {body2}"
    );
}

/// Two executions arrive together on two gateway states sharing one REAL
/// Redis: the rate of one admits exactly one.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_skill_rate_admits_one_of_two_concurrent_executions(pool: PgPool) {
    let up = run_actions::upstream(0).await;
    let key = run_actions::world(&pool, &up, Caller::Agent, "rg-gc-skill-race").await;
    // A grant id of its own: the rate counter is keyed on it, in a Redis
    // other runs of this suite share.
    let grant_id = format!("g-gc-race-{}", ulid::Ulid::new());
    grant(
        &pool,
        &grant_id,
        "skill_exec",
        json!({"rate": {"max": 1, "window": "hour"}}),
    )
    .await;
    let (a, b) = (
        run_actions::replica(&pool).await,
        run_actions::replica(&pool).await,
    );
    let (ra, rb) = tokio::join!(
        call(&a, rc::request(Surface::Skill, &key), Surface::Skill),
        call(&b, rc::request(Surface::Skill, &key), Surface::Skill),
    );
    let refused = [&ra, &rb]
        .iter()
        .filter(|(_, body)| body.contains("rate limit 1/hour exceeded"))
        .count();
    assert_eq!(
        refused, 1,
        "exactly one of two concurrent executions is refused: {ra:?} / {rb:?}"
    );
}

/// A stored constraint the gateway cannot read refuses the grant it is on,
/// on the surface the grant is for; it used to read as "no constraint".
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_constraint_the_gateway_cannot_read_refuses(pool: PgPool) {
    let up = run_actions::upstream(0).await;
    let key = run_actions::world(&pool, &up, Caller::Agent, "rg-gc-unreadable").await;
    let state = common::build_test_state(pool.clone());
    for (n, constraints) in [
        json!({"max_delegation_depth": "2"}),
        json!({"max_delegation_depth": -1}),
        json!({"rate": {"max": 0}}),
        json!({"rate": {"max": -5, "window": "hour"}}),
        json!({"max_depth": 2}),
        json!({"deny_tool_risk": ["destructive"]}),
    ]
    .into_iter()
    .enumerate()
    {
        sqlx::query("DELETE FROM agent_grants WHERE tenant_id = $1")
            .bind(T)
            .execute(&pool)
            .await
            .unwrap();
        grant(
            &pool,
            &format!("g-gc-unreadable-{n}"),
            "llm_call",
            constraints.clone(),
        )
        .await;
        let (status, body) = call(
            &state,
            rc::request(Surface::LlmChat, &key),
            Surface::LlmChat,
        )
        .await;
        assert!(
            refused_by(&pool, status, &body, "agent grant constraints unreadable").await,
            "an llm_call grant with {constraints} is refused, not served unconstrained: \
             {status} {body}"
        );
    }
}
