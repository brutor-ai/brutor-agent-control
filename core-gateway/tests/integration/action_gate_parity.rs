// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Every surface governs a call in the same order, and so refuses, holds or
//! lets through the same call the same way: the action gate
//! (`services::action_gate::decide`) composes the steps for MCP, the system
//! servers, skills and both A2A protocol versions.
//!
//! The matrix: each surface × {API key, agent key} × {a step refusing}, on a
//! fresh database, with the same topology the run-controls parity suite uses
//! (`run_controls_parity::topology`). Every case asserts the refusal's audit
//! subtype, the subtype of each step a later step would have recorded is
//! absent, and each family answers in its own envelope (MCP JSON-RPC or its
//! error body, the skill REST body, A2A's `PolicyBlocked`).
//!
//! The precedence the gate fixes: the run step first (a stopped run cannot
//! even be judged by its grants), the grants and autonomy before the data
//! scope (a data-scope access is recorded only for a call the grants allow).
//! MCP judged the argument policy and the data scope before the run and the
//! grants: those cases are what changed.

use axum::http::StatusCode;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use wiremock::matchers::method;
use wiremock::{Mock, MockServer, ResponseTemplate};

use super::common;
use super::run_controls_parity::{Caller, Surface, T, app, request, run_root, serve, topology};

/// The surfaces the gate governs. The system server has no grant plane of
/// its own (what runs behind it, a skill, has one): it is in the run cases.
const GOVERNED: [Surface; 5] = [
    Surface::Mcp,
    Surface::Skill,
    Surface::A2aOutbound,
    Surface::A2aInbound,
    Surface::A2aV1,
];

const RUN_ONLY: [Surface; 2] = [Surface::SearchServerWeb, Surface::SkillServerRunScript];

/// The rule name each surface's call is judged under by the data scope.
fn scope_rule(surface: Surface) -> Option<&'static str> {
    match surface {
        // The MCP tool by its server and its name.
        Surface::Mcp => Some("ms-rcpar/do_thing"),
        Surface::Skill => Some("skill:rcpar-skill"),
        Surface::A2aOutbound | Surface::A2aV1 => Some("a2a:rcpar-agent"),
        _ => None,
    }
}

/// What a case sets up before the call.
#[derive(Clone, Copy, Debug)]
struct Setup {
    abort: bool,
    suspend: bool,
    scope: bool,
}

const NOTHING: Setup = Setup {
    abort: false,
    suspend: false,
    scope: false,
};

struct Answer {
    status: StatusCode,
    body: String,
    subtypes: Vec<String>,
    accesses: i64,
}

async fn upstream() -> MockServer {
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0", "id": 1, "result": {"content": []}
        })))
        .mount(&upstream)
        .await;
    upstream
}

/// The subtypes of this tenant's rows, once the batched writer has written
/// at least one.
async fn subtypes(pool: &PgPool) -> Vec<String> {
    for _ in 0..60 {
        let rows: Vec<(Option<String>,)> = sqlx::query_as(
            "SELECT proxy_subtype FROM proxy_logs WHERE tenant_id = $1 ORDER BY timestamp",
        )
        .bind(T)
        .fetch_all(pool)
        .await
        .expect("proxy_logs");
        if !rows.is_empty() {
            // One more beat for a second row of the same request.
            tokio::time::sleep(std::time::Duration::from_millis(150)).await;
            let rows: Vec<(Option<String>,)> = sqlx::query_as(
                "SELECT proxy_subtype FROM proxy_logs WHERE tenant_id = $1 ORDER BY timestamp",
            )
            .bind(T)
            .fetch_all(pool)
            .await
            .expect("proxy_logs");
            return rows.into_iter().filter_map(|(s,)| s).collect();
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    Vec::new()
}

async fn call(pool: &PgPool, surface: Surface, caller: Caller, setup: Setup) -> Answer {
    let upstream = upstream().await;
    let rg = format!("rg-gate-{surface:?}-{caller:?}").to_lowercase();
    let key = topology(pool, &upstream.uri(), caller, &rg).await;
    serve(pool, surface).await;
    let state = common::build_test_state(pool.clone());
    let root = run_root(&state, &key).await;
    if setup.abort {
        sqlx::query(
            "INSERT INTO run_interventions \
             (id, tenant_id, root_task_id, action, reason, status, requested_at, \
              steps_blocked, created_at, updated_at) \
             VALUES ('ri-gate', $1, $2, 'abort', 'runaway', 'requested', now(), 0, now(), now())",
        )
        .bind(T)
        .bind(&root)
        .execute(pool)
        .await
        .expect("abort the run");
    }
    if setup.suspend {
        sqlx::query(
            "UPDATE resource_groups SET group_type = 'AI_SYSTEM', system_kind = 'agent', \
             autonomy_level = 'suspended' WHERE id = $1",
        )
        .bind(&rg)
        .execute(pool)
        .await
        .expect("suspend the system");
    }
    if setup.scope {
        brutor_gateway_core::services::data_scope::invalidate_all();
        let rule = scope_rule(surface).expect("a surface the data scope judges");
        sqlx::query(
            "INSERT INTO ai_system_data_scopes \
                (id, tenant_id, ai_system_id, mode, on_unbound, keys, rules, unscoped_tools) \
             VALUES ($1, $2, $3, 'enforce', 'deny', $4, $5, '[]'::jsonb)",
        )
        .bind(format!("ds-{rg}"))
        .bind(T)
        .bind(&rg)
        .bind(json!([{"key": "customer", "source": "declared"}]))
        .bind(json!([{"tool": rule, "argument": "customer_id", "key": "customer"}]))
        .execute(pool)
        .await
        .expect("seed data scope");
    }
    let resp = app(&state, surface)
        .oneshot(request(surface, &key))
        .await
        .expect("router call");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    let body = String::from_utf8_lossy(&bytes).to_string();
    let subtypes = subtypes(pool).await;
    let (accesses,): (i64,) =
        sqlx::query_as("SELECT count(*) FROM ai_system_record_access WHERE tenant_id = $1")
            .bind(T)
            .fetch_one(pool)
            .await
            .expect("record access");
    Answer {
        status,
        body,
        subtypes,
        accesses,
    }
}

fn has(a: &Answer, subtype: &str) -> bool {
    a.subtypes.iter().any(|s| s == subtype)
}

/// Each family's envelope for a refusal: what a client of that surface reads.
fn assert_envelope(surface: Surface, a: &Answer, case: &str) {
    let json: Value = serde_json::from_str(&a.body).unwrap_or(Value::Null);
    match surface {
        Surface::A2aV1 => assert!(
            a.body.contains("PERMISSION_DENIED") || a.body.contains("error"),
            "{case}: an A2A v1.0 error envelope: {}",
            a.body
        ),
        _ => assert!(
            json.get("error").is_some() || json.get("detail").is_some(),
            "{case}: the surface's error body: {}",
            a.body
        ),
    }
}

async fn run_refusal_comes_first(pool: PgPool, surface: Surface, caller: Caller) {
    // A refusing grant plane on the same call: the agent is default-deny with
    // no grants; a key's AI System is suspended.
    let setup = Setup {
        abort: true,
        suspend: matches!(caller, Caller::ApiKey),
        scope: false,
    };
    let a = call(&pool, surface, caller, setup).await;
    let case = format!("{surface:?} × {caller:?} × aborted and refused by its grants");
    assert!(a.status.is_client_error(), "{case}: {}", a.status);
    assert!(has(&a, "run_aborted"), "{case}: {:?}", a.subtypes);
    assert!(
        !has(&a, "agent_authz_block") && !has(&a, "autonomy_block"),
        "{case}: the grant plane judged a stopped run: {:?}",
        a.subtypes
    );
    assert_envelope(surface, &a, &case);
}

async fn grants_refuse(pool: PgPool, surface: Surface) {
    let a = call(&pool, surface, Caller::Agent, NOTHING).await;
    let case = format!("{surface:?} × agent without a grant");
    assert_eq!(a.status, StatusCode::FORBIDDEN, "{case}: {}", a.body);
    assert!(has(&a, "agent_authz_block"), "{case}: {:?}", a.subtypes);
    assert_envelope(surface, &a, &case);
}

async fn autonomy_refuses_a_key(pool: PgPool, surface: Surface) {
    let setup = Setup {
        suspend: true,
        ..NOTHING
    };
    let a = call(&pool, surface, Caller::ApiKey, setup).await;
    let case = format!("{surface:?} × key of a suspended system");
    assert_eq!(a.status, StatusCode::FORBIDDEN, "{case}: {}", a.body);
    assert!(has(&a, "autonomy_block"), "{case}: {:?}", a.subtypes);
    assert_envelope(surface, &a, &case);
}

async fn grants_precede_the_data_scope(pool: PgPool, surface: Surface) {
    let setup = Setup {
        scope: true,
        ..NOTHING
    };
    let a = call(&pool, surface, Caller::Agent, setup).await;
    let case = format!("{surface:?} × agent without a grant × out of its data scope");
    assert_eq!(a.status, StatusCode::FORBIDDEN, "{case}: {}", a.body);
    assert!(has(&a, "agent_authz_block"), "{case}: {:?}", a.subtypes);
    assert_eq!(
        a.accesses, 0,
        "{case}: a data-scope access was recorded for a call the grants refused"
    );
    assert!(
        !a.body.contains("data_scope") && !a.body.contains("Data scope"),
        "{case}: answered by the data scope: {}",
        a.body
    );
}

async fn the_data_scope_refuses_a_key(pool: PgPool, surface: Surface) {
    let setup = Setup {
        scope: true,
        ..NOTHING
    };
    let a = call(&pool, surface, Caller::ApiKey, setup).await;
    let case = format!("{surface:?} × key × out of its data scope");
    assert_eq!(a.status, StatusCode::FORBIDDEN, "{case}: {}", a.body);
    assert!(
        a.body.contains("data_scope") || a.body.contains("Data scope"),
        "{case}: answered by the data scope: {}",
        a.body
    );
    assert!(a.accesses > 0, "{case}: the refused access is recorded");
}

async fn proceeds(pool: PgPool, surface: Surface) {
    let a = call(&pool, surface, Caller::ApiKey, NOTHING).await;
    let case = format!("{surface:?} × key × nothing refuses");
    assert!(
        a.status.is_success(),
        "{case}: the gate let nothing through: {} {}",
        a.status,
        a.body
    );
    for refused in [
        "run_aborted",
        "run_cap_reached",
        "agent_authz_block",
        "autonomy_block",
        "access_denied",
        "approval_required",
    ] {
        assert!(!has(&a, refused), "{case}: {:?}", a.subtypes);
    }
}

macro_rules! matrix {
    ($($name:ident: $body:expr;)*) => {
        $(
            #[sqlx::test]
            async fn $name(pool: PgPool) {
                ($body)(pool).await
            }
        )*
    };
}

matrix! {
    mcp_key_run_first: |p| run_refusal_comes_first(p, GOVERNED[0], Caller::ApiKey);
    mcp_agent_run_first: |p| run_refusal_comes_first(p, GOVERNED[0], Caller::Agent);
    skill_key_run_first: |p| run_refusal_comes_first(p, GOVERNED[1], Caller::ApiKey);
    skill_agent_run_first: |p| run_refusal_comes_first(p, GOVERNED[1], Caller::Agent);
    a2a_outbound_key_run_first: |p| run_refusal_comes_first(p, GOVERNED[2], Caller::ApiKey);
    a2a_outbound_agent_run_first: |p| run_refusal_comes_first(p, GOVERNED[2], Caller::Agent);
    a2a_inbound_key_run_first: |p| run_refusal_comes_first(p, GOVERNED[3], Caller::ApiKey);
    a2a_inbound_agent_run_first: |p| run_refusal_comes_first(p, GOVERNED[3], Caller::Agent);
    a2a_v1_key_run_first: |p| run_refusal_comes_first(p, GOVERNED[4], Caller::ApiKey);
    a2a_v1_agent_run_first: |p| run_refusal_comes_first(p, GOVERNED[4], Caller::Agent);
    search_server_key_run_first: |p| run_refusal_comes_first(p, RUN_ONLY[0], Caller::ApiKey);
    run_script_agent_run_first: |p| run_refusal_comes_first(p, RUN_ONLY[1], Caller::Agent);

    mcp_grants_refuse: |p| grants_refuse(p, GOVERNED[0]);
    skill_grants_refuse: |p| grants_refuse(p, GOVERNED[1]);
    a2a_outbound_grants_refuse: |p| grants_refuse(p, GOVERNED[2]);
    a2a_inbound_grants_refuse: |p| grants_refuse(p, GOVERNED[3]);
    a2a_v1_grants_refuse: |p| grants_refuse(p, GOVERNED[4]);

    mcp_autonomy_refuses_a_key: |p| autonomy_refuses_a_key(p, GOVERNED[0]);
    skill_autonomy_refuses_a_key: |p| autonomy_refuses_a_key(p, GOVERNED[1]);
    a2a_outbound_autonomy_refuses_a_key: |p| autonomy_refuses_a_key(p, GOVERNED[2]);
    a2a_inbound_autonomy_refuses_a_key: |p| autonomy_refuses_a_key(p, GOVERNED[3]);
    a2a_v1_autonomy_refuses_a_key: |p| autonomy_refuses_a_key(p, GOVERNED[4]);

    mcp_grants_precede_the_data_scope: |p| grants_precede_the_data_scope(p, GOVERNED[0]);
    skill_grants_precede_the_data_scope: |p| grants_precede_the_data_scope(p, GOVERNED[1]);
    a2a_outbound_grants_precede_the_data_scope: |p| grants_precede_the_data_scope(p, GOVERNED[2]);
    a2a_v1_grants_precede_the_data_scope: |p| grants_precede_the_data_scope(p, GOVERNED[4]);

    mcp_data_scope_refuses_a_key: |p| the_data_scope_refuses_a_key(p, GOVERNED[0]);
    skill_data_scope_refuses_a_key: |p| the_data_scope_refuses_a_key(p, GOVERNED[1]);
    a2a_outbound_data_scope_refuses_a_key: |p| the_data_scope_refuses_a_key(p, GOVERNED[2]);
    a2a_v1_data_scope_refuses_a_key: |p| the_data_scope_refuses_a_key(p, GOVERNED[4]);

    mcp_proceeds: |p| proceeds(p, GOVERNED[0]);
    a2a_inbound_proceeds: |p| proceeds(p, GOVERNED[3]);
    a2a_v1_proceeds: |p| proceeds(p, GOVERNED[4]);
}

// ---------------------------------------------------------------------------
// Run policies: the gate's run-policy step on every surface
// ---------------------------------------------------------------------------

/// The action family a surface's step is in.
fn family(surface: Surface) -> &'static str {
    match surface {
        Surface::Mcp => "mcp:*",
        Surface::Skill => "skill:*",
        Surface::A2aOutbound | Surface::A2aInbound | Surface::A2aV1 => "a2a:*",
        _ => "system:*",
    }
}

/// The caller's group is an AI System whose run policy `mode` requires a
/// verification nobody made in the run before any step of the surface's
/// family.
async fn seed_requirement(pool: &PgPool, rg: &str, surface: Surface, mode: &str) {
    sqlx::query(
        "UPDATE resource_groups SET group_type = 'AI_SYSTEM', system_kind = 'agent' WHERE id = $1",
    )
    .bind(rg)
    .execute(pool)
    .await
    .expect("an AI System");
    let rule = json!({
        "id": "verify-first", "kind": "requires",
        "applies_to": {"action": family(surface)},
        "event": {"action": "mcp:verify-srv/verify", "phase": "response"},
        "effect": "deny", "mode": mode,
        "message": "Verify the applicant first."
    });
    let stored = brutor_gateway_core::services::run_policy::StoredPolicy::from_rule(&rule, 1, true);
    sqlx::query(
        "INSERT INTO run_policies (tenant_id, group_id, id, kind, definition, effect, mode, version, enabled) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, 1, true)",
    )
    .bind(T)
    .bind(rg)
    .bind(&stored.id)
    .bind(&stored.kind)
    .bind(&stored.definition)
    .bind(&stored.effect)
    .bind(&stored.mode)
    .execute(pool)
    .await
    .expect("seed the run policy");
}

struct PolicyAnswer {
    status: StatusCode,
    body: Value,
    requirement: Option<String>,
    retry_after: Option<String>,
    /// `(proxy_subtype, error_type, run_policy_decisions)` of the rows.
    rows: Vec<(Option<String>, Option<String>, Option<Value>)>,
}

async fn policy_call(
    pool: &PgPool,
    surface: Surface,
    mode: &str,
    shared_store: bool,
) -> PolicyAnswer {
    let upstream = upstream().await;
    let rg = format!("rg-rp-{surface:?}").to_lowercase();
    let key = topology(pool, &upstream.uri(), Caller::ApiKey, &rg).await;
    seed_requirement(pool, &rg, surface, mode).await;
    serve(pool, surface).await;
    let state = if shared_store {
        common::build_test_state_with_redis(pool.clone()).await
    } else {
        common::build_test_state(pool.clone())
    };
    run_root(&state, &key).await;
    let resp = app(&state, surface)
        .oneshot(request(surface, &key))
        .await
        .expect("router call");
    let status = resp.status();
    let header = |n: &str| {
        resp.headers()
            .get(n)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
    };
    let (requirement, retry_after) = (header("brutor-run-requirement"), header("retry-after"));
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    let mut rows = Vec::new();
    for _ in 0..60 {
        rows = sqlx::query_as(
            "SELECT proxy_subtype, error_type, run_policy_decisions FROM proxy_logs \
             WHERE tenant_id = $1 ORDER BY timestamp",
        )
        .bind(T)
        .fetch_all(pool)
        .await
        .expect("proxy_logs");
        if !rows.is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    PolicyAnswer {
        status,
        body,
        requirement,
        retry_after,
        rows,
    }
}

/// An enforced requirement nobody met refuses the step `RUN_POLICY_DENIED`
/// on every surface: on MCP as a tool result the model reads (HTTP 200,
/// `isError`), elsewhere in the surface's envelope; the refused row is
/// `access_denied` / `run_policy` and carries the sealed decision.
async fn a_run_policy_denies(pool: PgPool, surface: Surface) {
    let a = policy_call(&pool, surface, "enforce", true).await;
    let case = format!("{surface:?} × enforce requires, unmet");
    let text = a.body.to_string();
    assert!(
        text.contains("RUN_POLICY_DENIED"),
        "{case}: {} {text}",
        a.status
    );
    assert!(
        text.contains("run_requirement") || text.contains("RunRequirement"),
        "{case}: {text}"
    );
    assert!(text.contains("verify-first"), "{case}: {text}");
    match surface {
        Surface::Mcp | Surface::SearchServerWeb => {
            assert_eq!(a.status, StatusCode::OK, "{case}: a tool result");
            assert_eq!(a.body["result"]["isError"], true, "{case}: {text}");
            assert_eq!(
                a.body["result"]["structuredContent"]["run_requirement"]["missing"],
                "mcp:verify-srv/verify",
                "{case}"
            );
        }
        _ => assert_eq!(a.status, StatusCode::FORBIDDEN, "{case}"),
    }
    assert_eq!(a.requirement.as_deref(), Some("verify-first"), "{case}");
    let refused = a
        .rows
        .iter()
        .find(|(_, e, _)| e.as_deref() == Some("run_policy"))
        .unwrap_or_else(|| panic!("{case}: the refused row: {:?}", a.rows));
    assert_eq!(refused.0.as_deref(), Some("access_denied"), "{case}");
    let decisions = refused.2.as_ref().expect("the sealed decisions");
    assert_eq!(
        decisions[0]["policy_id"], "verify-first",
        "{case}: {decisions}"
    );
    assert_eq!(decisions[0]["verdict"], "deny", "{case}");
    assert_eq!(decisions[0]["reason"], "no_event", "{case}");
    assert_eq!(decisions[0]["mode"], "enforce", "{case}");
    assert!(
        decisions[0]["seq"].as_u64().is_some_and(|s| s >= 1),
        "{case}: recorded first"
    );
}

/// The same requirement in audit mode never acts: the step proceeds.
async fn an_audit_policy_never_acts(pool: PgPool, surface: Surface) {
    let a = policy_call(&pool, surface, "audit", true).await;
    let case = format!("{surface:?} × audit requires, unmet");
    assert!(a.status.is_success(), "{case}: {} {}", a.status, a.body);
    assert!(!a.body.to_string().contains("RUN_POLICY_DENIED"), "{case}");
    assert!(
        a.rows
            .iter()
            .all(|(_, e, _)| e.as_deref() != Some("run_policy")),
        "{case}: {:?}",
        a.rows
    );
}

/// With no shared store the run's history cannot be read: a step an
/// enforced policy applies to is refused `503 RUN_HISTORY_UNAVAILABLE` with
/// `Retry-After` (a retry, on MCP too), never judged on an empty history.
async fn an_unreadable_history_refuses_an_enforced_step(pool: PgPool, surface: Surface) {
    let a = policy_call(&pool, surface, "enforce", false).await;
    let case = format!("{surface:?} × enforce requires, no shared store");
    assert_eq!(
        a.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{case}: {}",
        a.body
    );
    assert!(
        a.body.to_string().contains("RUN_HISTORY_UNAVAILABLE"),
        "{case}: {}",
        a.body
    );
    assert_eq!(a.retry_after.as_deref(), Some("1"), "{case}");
    assert!(
        a.rows
            .iter()
            .any(|(_, e, _)| e.as_deref() == Some("run_history")),
        "{case}: {:?}",
        a.rows
    );
}

matrix! {
    mcp_run_policy_denies: |p| a_run_policy_denies(p, GOVERNED[0]);
    skill_run_policy_denies: |p| a_run_policy_denies(p, GOVERNED[1]);
    a2a_outbound_run_policy_denies: |p| a_run_policy_denies(p, GOVERNED[2]);
    a2a_inbound_run_policy_denies: |p| a_run_policy_denies(p, GOVERNED[3]);
    a2a_v1_run_policy_denies: |p| a_run_policy_denies(p, GOVERNED[4]);
    search_server_run_policy_denies: |p| a_run_policy_denies(p, RUN_ONLY[0]);

    mcp_audit_policy_never_acts: |p| an_audit_policy_never_acts(p, GOVERNED[0]);
    a2a_inbound_audit_policy_never_acts: |p| an_audit_policy_never_acts(p, GOVERNED[3]);

    mcp_unreadable_history_refuses: |p| an_unreadable_history_refuses_an_enforced_step(p, GOVERNED[0]);
    skill_unreadable_history_refuses: |p| an_unreadable_history_refuses_an_enforced_step(p, GOVERNED[1]);
    a2a_v1_unreadable_history_refuses: |p| an_unreadable_history_refuses_an_enforced_step(p, GOVERNED[4]);
}
