// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! An evaluation of a call (`action_gate::GateEffect::Evaluate`) answers
//! what the enforced call would get, and acts on nothing.
//!
//! For each case of the matrix, on a fresh database and a real Redis:
//!
//! 1. the evaluation's answer is the class, step and refusal the enforced
//!    call gets on the same state (the evaluation wrote nothing, so the
//!    enforced call that follows it sees the state the evaluation saw);
//! 2. 100 evaluations leave Redis byte-identical (`DBSIZE`, and a `SCAN` +
//!    `DUMP` digest of every key, no expiry extended) and the row count of
//!    every table unchanged (the audit rows, the approval queue, the data
//!    scope's records, the run's interventions);
//! 3. an approval token presented to an evaluation is neither read nor
//!    redeemed: the enforced call redeems it afterwards.
//!
//! The gate is asked directly, as every surface asks it; the surfaces' own
//! answers to its outcomes are `action_gate_parity`'s.

use std::collections::BTreeMap;

use serde_json::{Value, json};
use sqlx::PgPool;

use brutor_gateway_core::models::auth::{
    AuthContext, AuthType, CredentialAssurance, CredentialKind,
};
use brutor_gateway_core::models::db::ResourceGroup;
use brutor_gateway_core::services::SharedState;
use brutor_gateway_core::services::action_gate::{
    self, Access, ArgumentAsk, GateEffect, GateInput, GateOutcome, GateRefusal, GateStep,
    GateSurface, GrantAsk, HoldReason, HoldSpec, Judged, Pass, ScopeAsk, WouldBe,
};
use brutor_gateway_core::services::agent_approval::RequestApprovals;
use brutor_gateway_core::services::agent_authz::ToolRisk;
use brutor_gateway_core::services::argument_policy;
use brutor_gateway_core::services::autonomy::CallKind;
use brutor_gateway_core::services::identity_policy::{IdentityVerdict, Outcome};
use brutor_gateway_core::services::run_continuity::CallerClass;
use brutor_gateway_core::services::run_controls::{RunScope, StepKind};
use brutor_gateway_core::services::run_identity::Continuity;

use crate::common;

const T: &str = "t-gate-eval";
const SERVER: &str = "ms-gate-eval";
const TOOL: &str = "transfer_funds";
/// The Redis databases this suite owns, one per test (nextest runs them
/// at once): the keyspace each digests is its own.
const DB_MATRIX: u32 = 10;
const DB_RATE: u32 = 11;
const DB_TOKEN: u32 = 12;
const EVALUATIONS: usize = 100;

fn redis_url(db: u32) -> String {
    let base = common::test_redis_url();
    let root = match base.rsplit_once('/') {
        Some((root, db)) if db.chars().all(|c| c.is_ascii_digit()) => root.to_owned(),
        _ => base,
    };
    format!("{root}/{db}")
}

async fn redis(db: u32) -> redis::aio::ConnectionManager {
    let url = redis_url(db);
    let client = redis::Client::open(url.as_str()).expect("redis url");
    redis::aio::ConnectionManager::new(client)
        .await
        .unwrap_or_else(|e| panic!("connect to the test Redis at {url} (set TEST_REDIS_URL): {e}"))
}

/// A gateway state whose counters, holds and run state live in this
/// suite's Redis database.
async fn state(pool: &PgPool, db: u32) -> SharedState {
    std::sync::Arc::new(brutor_gateway_core::services::AppState::new(
        brutor_gateway_core::config::AppConfig::for_test(
            "postgresql://placeholder/replaced".to_string(),
        ),
        pool.clone(),
        Some(redis(db).await),
        reqwest::Client::new(),
        brutor_gateway_core::services::upstream_send::ProviderClient::for_local_upstreams()
            .expect("a provider client"),
        brutor_gateway_core::services::telemetry::TelemetryState {
            prometheus_handle: None,
        },
    ))
}

/// Every key with its serialized value and its remaining life.
#[derive(Debug, PartialEq)]
struct Keyspace {
    size: i64,
    keys: BTreeMap<String, (Vec<u8>, i64)>,
}

async fn keyspace(db: u32) -> Keyspace {
    let mut conn = redis(db).await;
    let size: i64 = redis::cmd("DBSIZE")
        .query_async(&mut conn)
        .await
        .expect("DBSIZE");
    let mut keys = BTreeMap::new();
    let mut cursor: u64 = 0;
    loop {
        let (next, batch): (u64, Vec<String>) = redis::cmd("SCAN")
            .arg(cursor)
            .arg("COUNT")
            .arg(500)
            .query_async(&mut conn)
            .await
            .expect("SCAN");
        for k in batch {
            let dump: Vec<u8> = redis::cmd("DUMP")
                .arg(&k)
                .query_async(&mut conn)
                .await
                .expect("DUMP");
            let ttl: i64 = redis::cmd("PTTL")
                .arg(&k)
                .query_async(&mut conn)
                .await
                .expect("PTTL");
            keys.insert(k, (dump, ttl));
        }
        if next == 0 {
            break;
        }
        cursor = next;
    }
    Keyspace { size, keys }
}

/// Nothing written: the same keys, the same bytes, no expiry extended (a
/// remaining life may only have run down).
fn assert_untouched(case: &str, before: &Keyspace, after: &Keyspace) {
    let added: Vec<&String> = after
        .keys
        .keys()
        .filter(|k| !before.keys.contains_key(*k))
        .collect();
    assert_eq!(
        before.size, after.size,
        "{case}: DBSIZE moved; keys added: {added:?}"
    );
    assert_eq!(
        before.keys.keys().collect::<Vec<_>>(),
        after.keys.keys().collect::<Vec<_>>(),
        "{case}: the keys moved"
    );
    for (k, (dump, ttl)) in &before.keys {
        let (dump_after, ttl_after) = &after.keys[k];
        assert_eq!(dump, dump_after, "{case}: {k} was written");
        if *ttl < 0 {
            assert_eq!(ttl, ttl_after, "{case}: {k}'s expiry changed");
        } else {
            assert!(ttl_after <= ttl, "{case}: {k}'s expiry was extended");
        }
    }
}

async fn row_counts(pool: &PgPool) -> BTreeMap<String, i64> {
    let tables: Vec<(String,)> = sqlx::query_as(
        "SELECT table_name::text FROM information_schema.tables \
         WHERE table_schema = 'public' AND table_type = 'BASE TABLE' ORDER BY 1",
    )
    .fetch_all(pool)
    .await
    .expect("tables");
    let mut out = BTreeMap::new();
    for (t,) in tables {
        // The test's own SQL text.
        let (n,): (i64,) =
            sqlx::query_as(sqlx::AssertSqlSafe(format!("SELECT count(*) FROM \"{t}\"")))
                .fetch_one(pool)
                .await
                .expect("count");
        out.insert(t, n);
    }
    out
}

/// What one case sets up.
#[derive(Clone, Copy, Debug, Default)]
struct Setup {
    /// The agent's grant: `None` for none (the agent is default-deny).
    grant: Option<&'static str>,
    /// The grant's constraints.
    rate_max: Option<i64>,
    autonomy: Option<&'static str>,
    /// An argument policy on the tool's `amount`, with this severity.
    argument: Option<&'static str>,
    data_scope: bool,
    abort: bool,
}

struct Case {
    name: &'static str,
    setup: Setup,
    /// Enforced calls made first (a rate's counter brought to its limit).
    before: usize,
}

struct World {
    agent: String,
    rg: String,
    run: RunScope,
    groups: Vec<ResourceGroup>,
}

async fn world(pool: &PgPool, case: &Case) -> World {
    let slug = case.name.replace('_', "-");
    let rg = format!("rg-ev-{slug}");
    let agent = format!("agent-ev-{slug}");
    common::seed_resource_group(pool, &rg, T).await;
    sqlx::query(
        "INSERT INTO agent_identities \
         (id, tenant_id, name, source, enabled, status, default_deny, enforcement_mode, autonomy_level) \
         VALUES ($1, $2, $1, 'manual', true, 'active', true, 'enforce', $3)",
    )
    .bind(&agent)
    .bind(T)
    .bind(case.setup.autonomy)
    .execute(pool)
    .await
    .expect("agent identity");
    if let Some(effect) = case.setup.grant {
        let constraints = case
            .setup
            .rate_max
            .map(|max| json!({"rate": {"max": max, "window": "hour"}}));
        sqlx::query(
            "INSERT INTO agent_grants (id, tenant_id, agent_id, action_type, target, effect, constraints, enabled) \
             VALUES ($1, $2, $3, 'mcp_tool', '*/*', $4, $5, true)",
        )
        .bind(format!("g-{agent}"))
        .bind(T)
        .bind(&agent)
        .bind(effect)
        .bind(constraints)
        .execute(pool)
        .await
        .expect("agent grant");
    }
    if let Some(severity) = case.setup.argument {
        let id = format!("ap-{slug}");
        sqlx::query(
            "INSERT INTO argument_policies \
             (id, tenant_id, name, surface, target, argument_key, analyzer, \
              analyzer_config, rules, enabled, severity, created_at, updated_at) \
             VALUES ($1, $2, $1, 'mcp_input', $3, '*', 'json', NULL, $4::jsonb, true, 'warn', now(), now())",
        )
        .bind(&id)
        .bind(T)
        .bind(format!("{SERVER}/{TOOL}"))
        .bind(
            json!([{"deny_if": "field_gt", "field": "amount", "value": 1000,
                    "severity": severity, "message": "Transfers over 1,000"}])
            .to_string(),
        )
        .execute(pool)
        .await
        .expect("argument policy");
        sqlx::query(
            "INSERT INTO resource_group_argument_policies (resource_group_id, argument_policy_id) \
             VALUES ($1, $2)",
        )
        .bind(&rg)
        .bind(&id)
        .execute(pool)
        .await
        .expect("bind the policy");
    }
    if case.setup.data_scope {
        brutor_gateway_core::services::data_scope::invalidate_all();
        sqlx::query(
            "INSERT INTO ai_system_data_scopes \
                (id, tenant_id, ai_system_id, mode, on_unbound, keys, rules, unscoped_tools) \
             VALUES ($1, $2, $3, 'enforce', 'deny', $4, $5, '[]'::jsonb)",
        )
        .bind(format!("ds-{slug}"))
        .bind(T)
        .bind(&rg)
        .bind(json!([{"key": "customer", "source": "declared"}]))
        .bind(json!([{"tool": format!("{SERVER}/{TOOL}"), "argument": "customer_id", "key": "customer"}]))
        .execute(pool)
        .await
        .expect("data scope");
    }
    let run = RunScope {
        depth_source: brutor_gateway_core::services::run_identity::DepthSource::Root,
        run_id: format!("root-ev-{slug}"),
        parent_task_id: Some(format!("task-ev-{slug}")),
        root_kind: Some("api".to_owned()),
        depth: 0,
        principal_ref: Some(format!("agent:{agent}")),
        starts_run: true,
        continuity: Continuity::Asserted,
        handle_ai_system_id: None,
        caller: CallerClass::Principal,
        opened_by: "api".to_owned(),
        depth_binding: None,
    };
    if case.setup.abort {
        sqlx::query(
            "INSERT INTO run_interventions \
             (id, tenant_id, root_task_id, action, reason, status, requested_at, steps_blocked, \
              created_at, updated_at) \
             VALUES ($1, $2, $3, 'abort', 'runaway', 'requested', now(), 0, now(), now())",
        )
        .bind(format!("ri-{slug}"))
        .bind(T)
        .bind(&run.run_id)
        .execute(pool)
        .await
        .expect("abort");
    }
    let groups = vec![common::load_resource_group(pool, &rg).await];
    World {
        agent,
        rg,
        run,
        groups,
    }
}

fn caller(agent: &str) -> AuthContext {
    AuthContext {
        credential_kind: CredentialKind::ApiKey,
        credential_assurance: Some(CredentialAssurance::Key),
        credential_ref: None,
        credential_detail: Default::default(),
        identity_verdict: Some(IdentityVerdict {
            outcome: Outcome::Met,
            reason: None,
            required: CredentialAssurance::Key,
            network: None,
        }),
        auth_type: AuthType::ApiKey,
        tenant_id: T.to_string(),
        gateway_user_id: None,
        gateway_username: None,
        gateway_tenant_id: None,
        idp_user_id: None,
        idp_username: None,
        idp_email: None,
        api_key_id: Some(format!("key-{agent}")),
        api_key_name: None,
        api_key_scope: None,
        api_key_group_id: None,
        api_key_is_platform: false,
        api_key_user_id: None,
        allowed_skill_ids: None,
        session_key: None,
        client_ip: None,
        resolved_group_id: None,
        actor_agent_id: Some(agent.to_string()),
        session_token_type: None,
        agent_impl: Default::default(),
        admission_hold: None,
        fallback_admission: None,
    }
}

/// The call: an MCP tool call that moves money, with its arguments.
fn arguments() -> Value {
    json!({"amount": 5000, "customer_id": "C-1"})
}

async fn ask(
    state: &SharedState,
    w: &World,
    effect: GateEffect,
    token: Option<&str>,
) -> GateOutcome {
    let auth = caller(&w.agent);
    let args = arguments();
    let risk = ToolRisk::Classes(vec!["destructive".to_owned()]);
    let approvals = RequestApprovals::none().with(token);
    let scope_args = [&args];
    let action = format!("mcp:{SERVER}/{TOOL}");
    let scope_name = brutor_gateway_core::services::data_scope::mcp_name(SERVER, TOOL);
    action_gate::decide(GateInput {
        state,
        auth: Judged::of(&auth).expect("judged"),
        run: Some(&w.run),
        step: Some(StepKind::Action),
        tenant_id: T,
        group_id: Some(&w.rg),
        surface: GateSurface::Mcp,
        action: &action,
        action_name: &action,
        price: brutor_gateway_core::services::tool_pricing::StepPrice::NotPriceable,
        policy_args: None,
        data_scope_name: Some(&scope_name),
        delegates: false,
        call_kind: CallKind::SideEffecting,
        grant: Some(GrantAsk {
            action_type: "mcp_tool",
            target: TOOL,
            server_id: Some(SERVER),
            tool_risk: &risk,
            autonomy_group: Some(&w.rg),
        }),
        access: Access::None,
        attachment: None,
        argument: Some(ArgumentAsk {
            surface: argument_policy::policy::Surface::McpInput,
            group_id: &w.rg,
            target: TOOL,
            server_id: Some(SERVER),
            arguments: argument_policy::Arguments::Whole(&args),
        }),
        scope: Some(ScopeAsk {
            group_id: &w.rg,
            arguments: &scope_args,
            conflicts: &[],
        }),
        approvals: &approvals,
        hold: HoldSpec {
            scope_ref: SERVER,
            capability_type: "tool",
            capability_name: TOOL,
            groups: &w.groups,
            call_arguments: Some(&args),
            binding: None,
            subject: None,
            run: w.run.clone(),
            downstream: None,
        },
        extension_hold: None,
        extension_refusal: None,
        pass: Pass::Execute,
        correlation_id: "corr-gate-eval",
        provenance: brutor_gateway_core::services::run_history::Provenance::GatewayObserved,
        effect,
        activation: &brutor_gateway_core::services::skill_activation::NOT_PRESENTED,
    })
    .await
}

/// The class of an answer, as the fixture names them, with its step and
/// detail.
#[derive(Debug, PartialEq)]
enum Class {
    Proceed,
    Refused {
        step: GateStep,
        detail: String,
    },
    Hold {
        steps: Vec<GateStep>,
    },
    Undetermined {
        step: GateStep,
        reason: &'static str,
    },
}

fn refused(r: &GateRefusal) -> Class {
    Class::Refused {
        step: r.step(),
        detail: format!("{r:?}"),
    }
}

fn of_enforced(o: &GateOutcome) -> Class {
    match o {
        GateOutcome::Proceed(_) => Class::Proceed,
        GateOutcome::Refused { refusal, .. } => refused(refusal),
        GateOutcome::Held { hold, .. } => {
            let mut steps = Vec::new();
            if hold.grant.is_some() {
                steps.push(GateStep::AutonomyAndGrants);
            }
            if hold.band.is_some() {
                steps.push(GateStep::ArgumentPolicy);
            }
            Class::Hold { steps }
        }
        GateOutcome::WouldHold(_) => panic!("an executed call is never a preview"),
        GateOutcome::Evaluated(_) => panic!("an enforced call is never answered as an evaluation"),
    }
}

fn of_evaluated(o: &GateOutcome) -> (Class, Vec<GateStep>) {
    let GateOutcome::Evaluated(e) = o else {
        panic!("an evaluation is answered as one");
    };
    let class = match &e.would {
        WouldBe::Proceed => Class::Proceed,
        WouldBe::Refused(r) => refused(r),
        WouldBe::Hold { reasons } => Class::Hold {
            steps: reasons.iter().map(HoldReason::step).collect(),
        },
        WouldBe::Undetermined { step, reason } => Class::Undetermined {
            step: *step,
            reason,
        },
    };
    (class, e.holds.iter().map(HoldReason::step).collect())
}

fn step_of(c: &Class) -> Option<GateStep> {
    match c {
        Class::Proceed => None,
        Class::Refused { step, .. } | Class::Undetermined { step, .. } => Some(*step),
        Class::Hold { .. } => Some(GateStep::Approval),
    }
}

/// Evaluate 100 times, proving nothing moved; then enforce on the same
/// state. Returns both answers.
async fn evaluate_then_enforce(
    db: u32,
    pool: &PgPool,
    state: &SharedState,
    w: &World,
    case: &str,
    token: Option<&str>,
) -> ((Class, Vec<GateStep>), GateOutcome) {
    let (redis_before, rows_before) = (keyspace(db).await, row_counts(pool).await);
    let blocked_before = interventions(pool).await;
    let first = of_evaluated(&ask(state, w, GateEffect::Evaluate, token).await);
    for _ in 1..EVALUATIONS {
        let again = of_evaluated(&ask(state, w, GateEffect::Evaluate, token).await);
        assert_eq!(
            again, first,
            "{case}: an evaluation answered differently on the same state"
        );
    }
    assert_untouched(case, &redis_before, &keyspace(db).await);
    assert_eq!(
        rows_before,
        row_counts(pool).await,
        "{case}: a row was written"
    );
    assert_eq!(
        blocked_before,
        interventions(pool).await,
        "{case}: an evaluation recorded a blocked step on a run's intervention"
    );
    let enforced = ask(state, w, GateEffect::Enforce, token).await;
    (first, enforced)
}

const CASES: [Case; 10] = [
    Case {
        name: "allowed",
        setup: Setup {
            grant: Some("allow"),
            rate_max: None,
            autonomy: None,
            argument: None,
            data_scope: false,
            abort: false,
        },
        before: 0,
    },
    Case {
        name: "grant_missing",
        setup: Setup {
            grant: None,
            rate_max: None,
            autonomy: None,
            argument: None,
            data_scope: false,
            abort: false,
        },
        before: 0,
    },
    Case {
        name: "autonomy_restricted",
        setup: Setup {
            grant: Some("allow"),
            rate_max: None,
            autonomy: Some("restricted"),
            argument: None,
            data_scope: false,
            abort: false,
        },
        before: 0,
    },
    Case {
        name: "autonomy_approval_required",
        setup: Setup {
            grant: Some("allow"),
            rate_max: None,
            autonomy: Some("approval_required"),
            argument: None,
            data_scope: false,
            abort: false,
        },
        before: 0,
    },
    Case {
        name: "argument_policy_deny",
        setup: Setup {
            grant: Some("allow"),
            rate_max: None,
            autonomy: None,
            argument: Some("deny"),
            data_scope: false,
            abort: false,
        },
        before: 0,
    },
    Case {
        name: "argument_band_is_a_hold",
        setup: Setup {
            grant: Some("allow"),
            rate_max: None,
            autonomy: None,
            argument: Some("approval_required"),
            data_scope: false,
            abort: false,
        },
        before: 0,
    },
    Case {
        name: "data_scope_deny",
        setup: Setup {
            grant: Some("allow"),
            rate_max: None,
            autonomy: None,
            argument: None,
            data_scope: true,
            abort: false,
        },
        before: 0,
    },
    Case {
        name: "first_refusal_stops_evaluation",
        setup: Setup {
            grant: Some("allow"),
            rate_max: None,
            autonomy: None,
            argument: Some("approval_required"),
            data_scope: true,
            abort: false,
        },
        before: 0,
    },
    Case {
        name: "grant_rate_at_its_limit",
        setup: Setup {
            grant: Some("allow"),
            rate_max: Some(2),
            autonomy: None,
            argument: None,
            data_scope: false,
            abort: false,
        },
        before: 2,
    },
    Case {
        name: "run_aborted",
        setup: Setup {
            grant: Some("allow"),
            rate_max: None,
            autonomy: None,
            argument: None,
            data_scope: false,
            abort: true,
        },
        before: 0,
    },
];

/// What each case is expected to be: the class's step, and the steps that
/// asked for a person before it stopped.
fn expected(name: &str) -> (Option<GateStep>, Vec<GateStep>) {
    use GateStep::*;
    match name {
        "allowed" => (None, vec![]),
        "grant_missing" | "autonomy_restricted" | "grant_rate_at_its_limit" => {
            (Some(AutonomyAndGrants), vec![])
        }
        "autonomy_approval_required" => (Some(Approval), vec![AutonomyAndGrants]),
        "argument_policy_deny" => (Some(ArgumentPolicy), vec![]),
        "argument_band_is_a_hold" => (Some(Approval), vec![ArgumentPolicy]),
        "data_scope_deny" => (Some(DataScope), vec![]),
        "first_refusal_stops_evaluation" => (Some(DataScope), vec![ArgumentPolicy]),
        "run_aborted" => (Some(Run), vec![]),
        other => panic!("no expectation for {other}"),
    }
}

/// What the run step records on an aborted run's intervention, over every
/// intervention: an update, which no row count shows.
async fn interventions(pool: &PgPool) -> (i64, i64) {
    sqlx::query_as(
        "SELECT coalesce(sum(steps_blocked), 0)::bigint, count(first_blocked_at) FROM run_interventions",
    )
    .fetch_one(pool)
    .await
    .expect("interventions")
}

async fn steps_blocked(pool: &PgPool, root: &str) -> Option<i32> {
    sqlx::query_scalar("SELECT steps_blocked FROM run_interventions WHERE root_task_id = $1")
        .bind(root)
        .fetch_optional(pool)
        .await
        .expect("intervention")
}

#[sqlx::test]
async fn an_evaluation_is_the_enforced_answer_and_acts_on_nothing(pool: PgPool) {
    let mut conn = redis(DB_MATRIX).await;
    let _: () = redis::cmd("FLUSHDB")
        .query_async(&mut conn)
        .await
        .expect("FLUSHDB");
    common::seed_tenant(&pool, T).await;
    let state = state(&pool, DB_MATRIX).await;
    for case in &CASES {
        let w = world(&pool, case).await;
        for _ in 0..case.before {
            let o = ask(&state, &w, GateEffect::Enforce, None).await;
            let GateOutcome::Proceed(p) = o else {
                panic!("{}: a call below the rate proceeds", case.name);
            };
            p.admitted.commit().await;
        }
        let ((would, holds), enforced) =
            evaluate_then_enforce(DB_MATRIX, &pool, &state, &w, case.name, None).await;
        if case.setup.abort {
            // The enforced call that followed the evaluations records the
            // block; the evaluations did not (checked inside).
            assert_eq!(steps_blocked(&pool, &w.run.run_id).await, Some(1));
        }
        let (step, expected_holds) = expected(case.name);
        assert_eq!(step_of(&would), step, "{}: {would:?}", case.name);
        assert_eq!(holds, expected_holds, "{}: the holds reported", case.name);
        assert_eq!(
            would,
            of_enforced(&enforced),
            "{}: the evaluation is not what the enforced call got",
            case.name
        );
        if let GateOutcome::Proceed(p) = enforced {
            p.admitted.commit().await;
        }
    }
}

/// A rate below its limit: the evaluation counts nothing, the enforced
/// call counts one.
#[sqlx::test]
async fn an_evaluation_charges_no_rate(pool: PgPool) {
    let mut conn = redis(DB_RATE).await;
    let _: () = redis::cmd("FLUSHDB")
        .query_async(&mut conn)
        .await
        .expect("FLUSHDB");
    common::seed_tenant(&pool, T).await;
    let state = state(&pool, DB_RATE).await;
    let case = Case {
        name: "grant_rate_below_its_limit",
        setup: Setup {
            grant: Some("allow"),
            rate_max: Some(1),
            ..Setup::default()
        },
        before: 0,
    };
    let w = world(&pool, &case).await;
    let ((would, _), enforced) =
        evaluate_then_enforce(DB_RATE, &pool, &state, &w, case.name, None).await;
    assert_eq!(would, Class::Proceed);
    let GateOutcome::Proceed(p) = enforced else {
        panic!("the enforced call is within its rate");
    };
    p.admitted.commit().await;
    // The rate is now spent: both answers say so.
    let ((would, _), enforced) =
        evaluate_then_enforce(DB_RATE, &pool, &state, &w, "rate spent", None).await;
    assert_eq!(would, of_enforced(&enforced));
    assert_eq!(step_of(&would), Some(GateStep::AutonomyAndGrants));
}

/// An approval token is not read by an evaluation: the call would still be
/// held, the approval stays unredeemed, and the enforced call redeems it.
#[sqlx::test]
async fn an_approval_token_survives_an_evaluation(pool: PgPool) {
    let mut conn = redis(DB_TOKEN).await;
    let _: () = redis::cmd("FLUSHDB")
        .query_async(&mut conn)
        .await
        .expect("FLUSHDB");
    common::seed_tenant(&pool, T).await;
    let state = state(&pool, DB_TOKEN).await;
    let case = Case {
        name: "approval_token_is_not_redeemed",
        setup: Setup {
            grant: Some("allow"),
            argument: Some("approval_required"),
            ..Setup::default()
        },
        before: 0,
    };
    let w = world(&pool, &case).await;
    let GateOutcome::Held { hold, .. } = ask(&state, &w, GateEffect::Enforce, None).await else {
        panic!("the band holds the call");
    };
    let approval_id = hold.envelope["approval_request_id"]
        .as_str()
        .or_else(|| hold.envelope["approvals"][0]["approval_request_id"].as_str())
        .unwrap_or_else(|| panic!("the hold names its approval: {}", hold.envelope))
        .to_owned();
    let token = "tok-gate-eval-approved";
    sqlx::query(
        "UPDATE tool_approval_requests \
         SET status = 'approved', approval_token = $2, resolved_at = now() WHERE id = $1",
    )
    .bind(&approval_id)
    .bind(token)
    .execute(&pool)
    .await
    .expect("approve");
    let approval = || async {
        sqlx::query_as::<_, (String, Option<String>)>(
            "SELECT status, approval_token FROM tool_approval_requests WHERE id = $1",
        )
        .bind(&approval_id)
        .fetch_one(&pool)
        .await
        .expect("approval")
    };
    let approved = approval().await;
    let ((would, holds), enforced) =
        evaluate_then_enforce(DB_TOKEN, &pool, &state, &w, case.name, Some(token)).await;
    assert_eq!(
        would,
        Class::Hold {
            steps: vec![GateStep::ArgumentPolicy]
        },
        "an evaluation does not read the token: the call would be held"
    );
    assert_eq!(holds, vec![GateStep::ArgumentPolicy]);
    // The 100 evaluations left the approval as it was; the enforced call
    // that followed them redeemed it.
    let GateOutcome::Proceed(p) = enforced else {
        panic!("the approved call proceeds once its token is redeemed");
    };
    assert!(p.approved, "the enforced call redeemed the token");
    assert_ne!(
        approval().await,
        approved,
        "the redemption is recorded on the approval"
    );
    p.admitted.commit().await;
}

const DB_GRANT: u32 = 13;

/// The grant the gate's answer names: the agent grant the call passed the
/// grant step on, on every answer after that step, in both effects (the
/// same in an evaluation as in the enforced call that follows it); none for
/// a call stopped at or before the grant step.
#[sqlx::test]
async fn every_answer_after_the_grant_step_names_the_matched_grant(pool: PgPool) {
    use brutor_gateway_core::services::action_gate::MatchedGrant;
    use brutor_gateway_core::services::agent_authz::Decision;
    common::seed_tenant(&pool, T).await;
    let state = state(&pool, DB_GRANT).await;
    let named = |o: &GateOutcome| -> Option<MatchedGrant> {
        match o {
            GateOutcome::Proceed(p) => p.grant.clone(),
            GateOutcome::Refused { grant, .. } => grant.clone(),
            GateOutcome::Held { hold, .. } => hold.matched.clone(),
            GateOutcome::Evaluated(e) => e.grant.clone(),
            GateOutcome::WouldHold(_) => panic!("no preview here"),
        }
    };
    for case in CASES.iter().filter(|c| c.setup.rate_max.is_none()) {
        let w = world(&pool, case).await;
        let expected = match case.name {
            // Stopped at the run step (before the grants) or at the grant
            // step itself: no grant is named as matched.
            "grant_missing" | "autonomy_restricted" | "run_aborted" => None,
            // The grant matched; the autonomy its decision ends with asks
            // for a person.
            "autonomy_approval_required" => Some(MatchedGrant {
                id: format!("g-{}", w.agent),
                revision: Some(1),
                decision: Decision::ApprovalRequired,
            }),
            _ => Some(MatchedGrant {
                id: format!("g-{}", w.agent),
                revision: Some(1),
                decision: Decision::Allow,
            }),
        };
        let evaluated = ask(&state, &w, GateEffect::Evaluate, None).await;
        assert!(
            matches!(evaluated, GateOutcome::Evaluated(_)),
            "{}",
            case.name
        );
        assert_eq!(named(&evaluated), expected, "{}: evaluated", case.name);
        let enforced = ask(&state, &w, GateEffect::Enforce, None).await;
        assert_eq!(named(&enforced), expected, "{}: enforced", case.name);
        // A refusal of a later step still names the grant that let the
        // call past its grants.
        if case.name == "argument_policy_deny" || case.name == "data_scope_deny" {
            assert!(
                matches!(enforced, GateOutcome::Refused { .. }),
                "{}",
                case.name
            );
        }
        if let GateOutcome::Proceed(p) = enforced {
            p.admitted.commit().await;
        }
    }
}

const DB_REVISION: u32 = 14;

/// The revisions that judged: the answer names the matched grant at its
/// revision and every argument policy that judged the call at its own, in
/// both effects, read with the rows (here after two edits of the grant and
/// six of the policy).
#[sqlx::test]
async fn the_answer_names_the_revision_of_the_grant_and_every_judging_policy(pool: PgPool) {
    use brutor_gateway_core::services::argument_policy::{JudgingPolicy, Severity};
    common::seed_tenant(&pool, T).await;
    let state = state(&pool, DB_REVISION).await;
    let named = |o: &GateOutcome| -> (Option<Option<i32>>, Vec<JudgingPolicy>) {
        match o {
            GateOutcome::Proceed(p) => (
                p.grant.as_ref().map(|g| g.revision),
                p.argument_policies.clone(),
            ),
            GateOutcome::Refused {
                grant,
                argument_policies,
                ..
            } => (
                grant.as_ref().map(|g| g.revision),
                argument_policies.clone(),
            ),
            GateOutcome::Held { hold, .. } => (
                hold.matched.as_ref().map(|g| g.revision),
                hold.argument_policies.clone(),
            ),
            GateOutcome::Evaluated(e) => (
                e.grant.as_ref().map(|g| g.revision),
                e.argument_policies.clone(),
            ),
            GateOutcome::WouldHold(_) => panic!("no preview here"),
        }
    };
    for (name, found) in [
        ("argument_policy_deny", Some(Severity::Deny)),
        ("argument_band_is_a_hold", Some(Severity::ApprovalRequired)),
        ("allowed", None),
    ] {
        let case = CASES.iter().find(|c| c.name == name).expect("the case");
        let w = world(&pool, case).await;
        sqlx::query("UPDATE agent_grants SET revision = 3 WHERE agent_id = $1")
            .bind(&w.agent)
            .execute(&pool)
            .await
            .expect("grant revision");
        let slug = name.replace('_', "-");
        // A second policy on the tool that finds nothing still judged it.
        sqlx::query(
            "INSERT INTO argument_policies \
             (id, tenant_id, name, surface, target, argument_key, analyzer, \
              analyzer_config, rules, enabled, severity, revision, created_at, updated_at) \
             VALUES ($1, $2, $1, 'mcp_input', $3, '*', 'json', NULL, $4::jsonb, true, 'deny', 2, now(), now())",
        )
        .bind(format!("ap-quiet-{slug}"))
        .bind(T)
        .bind(format!("{SERVER}/{TOOL}"))
        .bind(json!([{"deny_if": "field_gt", "field": "amount", "value": 1_000_000}]).to_string())
        .execute(&pool)
        .await
        .expect("a quiet policy");
        sqlx::query(
            "INSERT INTO resource_group_argument_policies (resource_group_id, argument_policy_id) \
             VALUES ($1, $2)",
        )
        .bind(&w.rg)
        .bind(format!("ap-quiet-{slug}"))
        .execute(&pool)
        .await
        .expect("bind the quiet policy");
        sqlx::query("UPDATE argument_policies SET revision = 7 WHERE id = $1")
            .bind(format!("ap-{slug}"))
            .execute(&pool)
            .await
            .expect("policy revision");
        let mut expected = Vec::new();
        if found.is_some() {
            expected.push(JudgingPolicy {
                id: format!("ap-{slug}"),
                revision: 7,
                found,
            });
        }
        expected.push(JudgingPolicy {
            id: format!("ap-quiet-{slug}"),
            revision: 2,
            found: None,
        });
        expected.sort_by(|a, b| a.id.cmp(&b.id));
        for effect in [GateEffect::Evaluate, GateEffect::Enforce] {
            let answer = ask(&state, &w, effect, None).await;
            let (grant, mut judged) = named(&answer);
            judged.sort_by(|a, b| a.id.cmp(&b.id));
            assert_eq!(grant, Some(Some(3)), "{name}: the grant at its revision");
            assert_eq!(
                judged, expected,
                "{name}: every policy that judged, at its revision"
            );
            if let GateOutcome::Proceed(p) = answer {
                p.admitted.commit().await;
            }
        }
    }
}
