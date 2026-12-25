// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! A replay re-decides a recorded step exactly as the live call decided it.
//!
//! The promotion gate's replay re-judges every recorded step's agent grant
//! under the contract a run names. Under a contract that holds the
//! configuration the call ran with, it must reach the live decision for
//! every grant constraint, or the gate reports changes nobody made (and
//! misses ones somebody did):
//!
//! * `deny_tool_risk`: the live MCP call judged the tool's risk classes; the
//!   replay passed none, so a grant that refused a destructive tool let the
//!   replayed step through.
//! * `time_window`: the live call was judged when it was made; the replay
//!   judged "now", so a step taken inside the window replayed outside it.
//! * `rate`: the live call was judged against the grant's counter; the
//!   replay ignored the rate, so a step the rate refused replayed as allowed.
//! * `max_delegation_depth`: judged against the step's recorded depth.
//!
//! Each case drives the real MCP route for an agent whose one grant carries
//! the constraint, lets the audit writer record the call, mints a contract
//! of the configuration (as the Control Plane's closure states it), then
//! replays every recorded step under that contract and compares the verdict
//! with what the live call did.

use axum::body::Body;
use axum::http::{HeaderValue, Request};
use brutor_time::SignedDuration;
use brutor_time::UtcDateTime;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use brutor_gateway_core::services::SharedState;
use brutor_gateway_core::services::call_chain::CallChain;
use brutor_gateway_core::services::replay::contract::Contract;
use brutor_gateway_core::services::replay::executor::{self, ActionVerdict};

use super::run_actions;
use super::run_controls_parity::{self as rc, Caller, Surface, T};
use crate::common;

const SYSTEM: &str = "rg-rp-parity";

async fn grant(pool: &PgPool, id: &str, effect: &str, constraints: Value) {
    sqlx::query(
        "INSERT INTO agent_grants (id, tenant_id, agent_id, action_type, target, effect, enabled, constraints) \
         VALUES ($1, $2, $3, 'mcp_tool', '*/*', $4, true, $5)",
    )
    .bind(id)
    .bind(T)
    .bind(crate::run_controls_parity::agent())
    .bind(effect)
    .bind(constraints)
    .execute(pool)
    .await
    .expect("seed grant");
}

/// The discovered capabilities of the parity MCP server: its one tool with
/// these annotation hints.
async fn annotate_tool(pool: &PgPool, annotations: Value) {
    sqlx::query("UPDATE mcp_servers SET capabilities = $2 WHERE id = $1")
        .bind("ms-rcpar")
        .bind(json!({"tools": [{"name": "do_thing", "annotations": annotations}]}))
        .execute(pool)
        .await
        .expect("annotate the tool");
}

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

async fn call_mcp(state: &SharedState, key: &str, depth: Option<u32>) -> u16 {
    let mut req: Request<Body> = rc::request(Surface::Mcp, key);
    if let Some(depth) = depth {
        req.headers_mut().remove("x-brutor-run-id");
        let principal = common::principal_of_key(&state.db, key).await;
        for (k, v) in chain_at(state, depth, &principal) {
            req.headers_mut()
                .insert(k, HeaderValue::from_str(&v).expect("header value"));
        }
    }
    let resp = rc::app(state, Surface::Mcp)
        .oneshot(req)
        .await
        .expect("router call");
    resp.status().as_u16()
}

/// What the live call did, read from its audit row as the replay reads it.
fn live_verdict(step: &executor::RecordedAction, subtype: Option<&str>) -> &'static str {
    if subtype == Some("approval_required") {
        "approval_required"
    } else if step.was_allowed() {
        "allowed"
    } else {
        "denied"
    }
}

fn replay_verdict(v: &ActionVerdict) -> &'static str {
    match v {
        ActionVerdict::Allowed => "allowed",
        ActionVerdict::ApprovalRequired(_) => "approval_required",
        ActionVerdict::Denied(_) => "denied",
        ActionVerdict::Unreadable(_) => "unreadable",
    }
}

/// `agent_grants` as the closure reads it: id, agent, action type, target,
/// effect, constraints, expiry.
type GrantRow = (
    String,
    String,
    String,
    String,
    String,
    Option<Value>,
    Option<UtcDateTime>,
);

/// A contract of the system's configuration as it stands, with the terms a
/// replay reads, in the shape the Control Plane's closure gives them
/// (`tests/fixtures/replay_contract_terms.json`). The parity system has no
/// parent, so its own rows are its whole chain.
pub(crate) async fn mint_from_live(pool: &PgPool, system: &str, version: i32) -> Contract {
    let closure = closure_from_live(pool, system).await;
    Contract::from_closure("ctr-parity", version, system, &closure).expect("the closure reads")
}

/// The closure of `system`'s configuration as it stands (see [`mint_from_live`]).
pub(crate) async fn closure_from_live(pool: &PgPool, system: &str) -> Value {
    let autonomy: (Option<String>,) =
        sqlx::query_as("SELECT autonomy_level FROM resource_groups WHERE id = $1")
            .bind(system)
            .fetch_one(pool)
            .await
            .expect("system");
    let models: Vec<(String, String)> = sqlx::query_as(
        "SELECT m.name, m.model_name FROM resource_group_llm_models b \
           JOIN llm_model m ON m.id = b.llm_model_id WHERE b.resource_group_id = $1",
    )
    .bind(system)
    .fetch_all(pool)
    .await
    .expect("models");
    let servers: Vec<(Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT sc.mcp_server_id, sc.virtual_server_id FROM resource_group_server_configs b \
           JOIN server_configs sc ON sc.id = b.server_config_id WHERE b.resource_group_id = $1",
    )
    .bind(system)
    .fetch_all(pool)
    .await
    .expect("servers");
    let agents: Vec<(String, bool, Option<String>)> = sqlx::query_as(
        "SELECT a.id, a.default_deny, a.autonomy_level FROM resource_group_agent_members m \
           JOIN agent_identities a ON a.id = m.agent_id WHERE m.group_id = $1",
    )
    .bind(system)
    .fetch_all(pool)
    .await
    .expect("agents");
    let grants: Vec<GrantRow> = sqlx::query_as(
        "SELECT g.id, g.agent_id, g.action_type, g.target, g.effect, g.constraints, g.expires_at \
               FROM agent_grants g JOIN resource_group_agent_members m ON m.agent_id = g.agent_id \
              WHERE m.group_id = $1 AND g.enabled",
    )
    .bind(system)
    .fetch_all(pool)
    .await
    .expect("grants");
    let mut closure = json!({
        "schema_version": 5,
        "ai_system": {"id": system},
        "autonomy_level": autonomy.0.unwrap_or_else(|| "autonomous".into()),
        "composition": {
            "llm_models": models.iter().map(|(n, m)| json!({"name": n, "model_name": m})).collect::<Vec<_>>(),
            "mcp_servers": servers.iter().map(|(m, v)| json!({"mcp_server_id": m, "virtual_server_id": v})).collect::<Vec<_>>(),
            "agent_identities": agents.iter().map(|(id, dd, al)| json!({"id": id, "default_deny": dd, "autonomy_level": al})).collect::<Vec<_>>(),
        },
    });
    if !grants.is_empty() {
        closure["agent_grants"] = grants
            .iter()
            .map(|(id, agent, at, target, effect, constraints, exp)| {
                json!({"id": id, "agent_id": agent, "action_type": at, "target": target,
                       "effect": effect, "constraints": constraints,
                       "expires_at": exp.map(|e| e.to_rfc3339())})
            })
            .collect();
    }
    closure
}

/// Every recorded step of the agent, replayed under a contract of the
/// configuration as it stands: `(live, replayed, reason)`.
async fn replay_every_step(pool: &PgPool) -> Vec<(&'static str, &'static str, String)> {
    let contract = mint_from_live(pool, SYSTEM, 1).await;
    replay_every_step_under(pool, &contract).await
}

/// The writer is batched, and slow on a busy machine: wait until the agent has
/// recorded steps and no more came for half a second.
async fn steps_are_written(pool: &PgPool) {
    let mut before = 0_i64;
    for _ in 0..60 {
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        let now: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM proxy_logs \
              WHERE tenant_id = $1 AND actor_agent_id = $2 AND root_task_id IS NOT NULL",
        )
        .bind(T)
        .bind(crate::run_controls_parity::agent())
        .fetch_one(pool)
        .await
        .expect("count the steps");
        if now > 0 && now == before {
            return;
        }
        before = now;
    }
    panic!("no step was recorded within 30 seconds, or they never stopped");
}

/// Every recorded step of the agent, replayed under `contract`.
async fn replay_every_step_under(
    pool: &PgPool,
    contract: &Contract,
) -> Vec<(&'static str, &'static str, String)> {
    steps_are_written(pool).await;
    // This world runs no run step, which is what records a step's
    // prior-access fact; a step without it is unreadable. Record what the
    // run step would have: none of these calls touched a protected scope.
    sqlx::query(
        "UPDATE proxy_logs \
            SET pre_action_state = COALESCE(pre_action_state, '{}'::jsonb) \
                                   || '{\"protected_action\": false}'::jsonb \
          WHERE tenant_id = $1 AND proxy_type <> 'llm' \
            AND NOT COALESCE(pre_action_state ? 'protected_action', false)",
    )
    .bind(T)
    .execute(pool)
    .await
    .expect("record the prior-access fact");
    let roots: Vec<(String, UtcDateTime)> = sqlx::query_as(
        "SELECT root_task_id, min(timestamp) FROM proxy_logs \
          WHERE tenant_id = $1 AND actor_agent_id = $2 AND root_task_id IS NOT NULL \
          GROUP BY root_task_id ORDER BY 2",
    )
    .bind(T)
    .bind(crate::run_controls_parity::agent())
    .fetch_all(pool)
    .await
    .expect("roots");
    let mut out = Vec::new();
    for (root, _) in roots {
        let subtypes: Vec<(Option<String>,)> = sqlx::query_as(
            "SELECT proxy_subtype FROM proxy_logs WHERE tenant_id = $1 AND root_task_id = $2 \
             ORDER BY timestamp ASC, id ASC",
        )
        .bind(T)
        .bind(&root)
        .fetch_all(pool)
        .await
        .expect("subtypes");
        let steps = executor::load_actions(pool, T, &root)
            .await
            .expect("load steps");
        assert_eq!(steps.len(), subtypes.len());
        for (step, (subtype,)) in steps.iter().zip(subtypes) {
            let verdict = executor::evaluate_action(contract, step).await;
            let reason = match &verdict {
                ActionVerdict::Allowed => String::new(),
                ActionVerdict::ApprovalRequired(r)
                | ActionVerdict::Denied(r)
                | ActionVerdict::Unreadable(r) => r.clone(),
            };
            out.push((
                live_verdict(step, subtype.as_deref()),
                replay_verdict(&verdict),
                reason,
            ));
        }
    }
    out
}

async fn world(pool: &PgPool) -> (SharedState, String) {
    let up = run_actions::upstream(0).await;
    // The mock outlives the test body only through the leaked handle: the
    // live calls must reach it.
    let up = Box::leak(Box::new(up));
    let key = run_actions::world(pool, up, Caller::Agent, SYSTEM).await;
    add_member(pool, crate::run_controls_parity::agent(), SYSTEM).await;
    (common::build_test_state(pool.clone()), key)
}

/// The agent acts as the AI System: it is one of its identities, so the
/// system's contract states its terms.
pub(crate) async fn add_member(pool: &PgPool, agent: &str, system: &str) {
    sqlx::query(
        "INSERT INTO resource_group_agent_members (tenant_id, agent_id, group_id) \
         VALUES ($1, $2, $3)",
    )
    .bind(T)
    .bind(agent)
    .bind(system)
    .execute(pool)
    .await
    .expect("membership");
}

fn assert_parity(steps: &[(&'static str, &'static str, String)], want_live: &[&str]) {
    let live: Vec<&str> = steps.iter().map(|(l, _, _)| *l).collect();
    assert_eq!(live, want_live, "the live calls: {steps:?}");
    for (n, (live, replayed, reason)) in steps.iter().enumerate() {
        assert_eq!(
            live, replayed,
            "step {n}: the replay must reach the live decision ({reason}); all: {steps:?}"
        );
    }
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_tool_the_risk_constraint_refused_replays_refused(pool: PgPool) {
    let (state, key) = world(&pool).await;
    annotate_tool(&pool, json!({"destructiveHint": true})).await;
    grant(
        &pool,
        "g-rp-risk",
        "allow",
        json!({"deny_tool_risk": ["destructive"]}),
    )
    .await;
    assert_eq!(call_mcp(&state, &key, None).await, 403);
    assert_parity(&replay_every_step(&pool).await, &["denied"]);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_tool_outside_the_risk_constraint_replays_allowed(pool: PgPool) {
    let (state, key) = world(&pool).await;
    annotate_tool(&pool, json!({"readOnlyHint": true})).await;
    grant(
        &pool,
        "g-rp-risk-ok",
        "allow",
        json!({"deny_tool_risk": ["destructive"]}),
    )
    .await;
    assert_eq!(call_mcp(&state, &key, None).await, 200);
    assert_parity(&replay_every_step(&pool).await, &["allowed"]);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_call_the_rate_refused_replays_refused(pool: PgPool) {
    let (state, key) = world(&pool).await;
    annotate_tool(&pool, json!({"readOnlyHint": true})).await;
    grant(
        &pool,
        "g-rp-rate",
        "allow",
        json!({"rate": {"max": 1, "window": "hour"}}),
    )
    .await;
    assert_eq!(call_mcp(&state, &key, None).await, 200);
    assert_eq!(call_mcp(&state, &key, None).await, 403);
    assert_parity(&replay_every_step(&pool).await, &["allowed", "denied"]);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_call_over_the_depth_cap_replays_refused(pool: PgPool) {
    let (state, key) = world(&pool).await;
    annotate_tool(&pool, json!({"readOnlyHint": true})).await;
    grant(
        &pool,
        "g-rp-depth",
        "allow",
        json!({"max_delegation_depth": 2}),
    )
    .await;
    assert_eq!(call_mcp(&state, &key, Some(3)).await, 403);
    assert_ne!(call_mcp(&state, &key, Some(2)).await, 403);
    assert_parity(&replay_every_step(&pool).await, &["denied", "allowed"]);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_call_inside_the_time_window_replays_allowed(pool: PgPool) {
    let (state, key) = world(&pool).await;
    annotate_tool(&pool, json!({"readOnlyHint": true})).await;
    grant(
        &pool,
        "g-rp-window",
        "allow",
        json!({"time_window": {"days": [0, 1, 2, 3, 4, 5, 6], "start": "00:00", "end": "23:59"}}),
    )
    .await;
    let status = call_mcp(&state, &key, None).await;
    let steps = replay_every_step(&pool).await;
    let want = if status == 200 { "allowed" } else { "denied" };
    assert_parity(&steps, &[want]);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_approval_required_call_replays_approval_required(pool: PgPool) {
    let (state, key) = world(&pool).await;
    annotate_tool(&pool, json!({"readOnlyHint": true})).await;
    grant(&pool, "g-rp-approval", "approval_required", json!(null)).await;
    assert_eq!(call_mcp(&state, &key, None).await, 202);
    assert_parity(&replay_every_step(&pool).await, &["approval_required"]);
}

/// The step was taken inside a one-minute window on a past day; replayed
/// now (outside it), it is still judged at the time it was taken.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_step_is_judged_at_the_time_it_was_taken(pool: PgPool) {
    let (state, key) = world(&pool).await;
    annotate_tool(&pool, json!({"readOnlyHint": true})).await;
    // A window of the current minute: the live call is inside it.
    let now = common::db_now();
    let start = now.format("%H:%M").to_string();
    let end = (now + SignedDuration::from_mins(2))
        .format("%H:%M")
        .to_string();
    let today = now.days_from_sunday();
    grant(
        &pool,
        "g-rp-minute",
        "allow",
        json!({"time_window": {"days": [today], "start": start, "end": end}}),
    )
    .await;
    assert_eq!(call_mcp(&state, &key, None).await, 200);
    // Replayed a day later: the window is shut, the day is another. The
    // recorded step is moved a day into the past, as a replay of an old run
    // sees it (every time it holds moves with it).
    steps_are_written(&pool).await;
    move_steps_back(&pool, brutor_time::days(1)).await;
    grant_window_to(&pool, "g-rp-minute", (today + 6) % 7, &start, &end).await;
    assert_parity(&replay_every_step(&pool).await, &["allowed"]);
}

/// Shift every recorded time of the agent's steps (the row's own and the
/// decision's) back by `by`.
async fn move_steps_back(pool: &PgPool, by: SignedDuration) {
    let rows: Vec<(String, Option<Value>, UtcDateTime)> = sqlx::query_as(
        "SELECT id, pre_action_state, timestamp FROM proxy_logs \
          WHERE tenant_id = $1 AND actor_agent_id = $2",
    )
    .bind(T)
    .bind(crate::run_controls_parity::agent())
    .fetch_all(pool)
    .await
    .expect("steps");
    for (id, state, ts) in rows {
        let state = state.map(|mut s| {
            if let Some(decisions) = s.get_mut("agent_grants").and_then(Value::as_array_mut) {
                for d in decisions {
                    let at = d["decided_at"]
                        .as_str()
                        .and_then(|t| UtcDateTime::parse_rfc3339(t).ok())
                        .expect("a decision time");
                    d["decided_at"] =
                        json!((at - by).to_rfc3339_opts(brutor_time::SecondsFormat::Secs, true));
                }
            }
            s
        });
        sqlx::query("UPDATE proxy_logs SET pre_action_state = $2, timestamp = $3 WHERE id = $1")
            .bind(&id)
            .bind(state)
            .bind(ts - by)
            .execute(pool)
            .await
            .expect("move the step");
    }
}

/// The grant's window, on `day` only (the day the moved step fell on).
async fn grant_window_to(pool: &PgPool, id: &str, day: u32, start: &str, end: &str) {
    sqlx::query("UPDATE agent_grants SET constraints = $2 WHERE id = $1")
        .bind(id)
        .bind(json!({"time_window": {"days": [day], "start": start, "end": end}}))
        .execute(pool)
        .await
        .expect("window");
}

/// The contract decides, never the grants as they are when the replay runs:
/// a grant turned to `deny` after the contract was minted does not change
/// that contract's verdict, and a contract minted after it does.
#[sqlx::test(migrations = "./tests/migrations")]
async fn the_named_contracts_grants_decide_not_the_live_ones(pool: PgPool) {
    let (state, key) = world(&pool).await;
    annotate_tool(&pool, json!({"readOnlyHint": true})).await;
    grant(&pool, "g-rp-ctr", "allow", json!(null)).await;
    assert_eq!(call_mcp(&state, &key, None).await, 200);
    steps_are_written(&pool).await;
    let c1 = mint_from_live(&pool, SYSTEM, 1).await;

    sqlx::query("UPDATE agent_grants SET effect = 'deny' WHERE id = 'g-rp-ctr'")
        .execute(&pool)
        .await
        .expect("deny");
    // Under C1 (allow) the step stays allowed, whatever the grant says now.
    assert_parity(&replay_every_step_under(&pool, &c1).await, &["allowed"]);
    // Under a contract of the configuration now (deny), it is denied.
    let c2 = mint_from_live(&pool, SYSTEM, 2).await;
    let steps = replay_every_step_under(&pool, &c2).await;
    assert_eq!(steps.len(), 1, "{steps:?}");
    assert_eq!((steps[0].0, steps[0].1), ("allowed", "denied"), "{steps:?}");

    // And the reverse: a contract that no longer names the agent denies its
    // steps, though the agent is still a member now.
    let c3 = Contract::from_closure(
        "ctr-parity-3",
        3,
        SYSTEM,
        &json!({"schema_version": 5, "ai_system": {"id": SYSTEM}, "autonomy_level": "autonomous",
                "composition": {"llm_models": [], "agent_identities": [],
                                "mcp_servers": [{"mcp_server_id": "ms-rcpar", "virtual_server_id": null}]}}),
    )
    .expect("the closure reads");
    let steps = replay_every_step_under(&pool, &c3).await;
    assert_eq!(steps[0].1, "denied", "{steps:?}");
    assert!(
        steps[0]
            .2
            .contains("not an identity of this AI System under contract v3"),
        "{steps:?}"
    );
}

/// An agent that also acts for another AI System is held to that system's
/// autonomy in production (`autonomy::resolve_for_agent`, every group it is a
/// member of); the replay of this system's contract reaches the same
/// refusal by reading the other system's active contract.
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_agent_shared_with_a_suspended_system_replays_as_production_decided(pool: PgPool) {
    let (state, key) = world(&pool).await;
    annotate_tool(&pool, json!({"readOnlyHint": true})).await;
    grant(&pool, "g-rp-shared", "allow", json!(null)).await;
    common::seed_resource_group(&pool, "rg-rp-other", T).await;
    common::make_ai_system(&pool, "rg-rp-other", None).await;
    sqlx::query("UPDATE resource_groups SET autonomy_level = 'suspended' WHERE id = 'rg-rp-other'")
        .execute(&pool)
        .await
        .expect("other system");
    add_member(&pool, crate::run_controls_parity::agent(), "rg-rp-other").await;
    assert_eq!(
        call_mcp(&state, &key, None).await,
        403,
        "production refuses: the other system is suspended"
    );

    for (id, system, status) in [
        ("ctr-p-own", SYSTEM, "draft"),
        ("ctr-p-other", "rg-rp-other", "active"),
    ] {
        let closure = closure_from_live(&pool, system).await;
        sqlx::query(
            "INSERT INTO ai_system_contracts (id, tenant_id, ai_system_id, version, contract_hash, \
             resolved_closure, status) VALUES ($1, $2, $3, 1, 'sha256:x', $4, $5)",
        )
        .bind(id)
        .bind(T)
        .bind(system)
        .bind(closure)
        .bind(status)
        .execute(&pool)
        .await
        .expect("store the contract");
    }
    let contract =
        brutor_gateway_core::services::replay::contract::load(&pool, T, SYSTEM, "ctr-p-own")
            .await
            .expect("db")
            .expect("the contract reads");
    let steps = replay_every_step_under(&pool, &contract).await;
    assert_parity(&steps, &["denied"]);
}
