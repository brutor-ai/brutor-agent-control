// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The core decides tool approvals, also when an administrator decides in
//! the Admin Console.
//!
//! Why it matters: the decision row the core writes is what mints the
//! `resolved` evidence record with a human disposition, what the run ledger
//! reads, and what the compliance resolvers count. The control plane used to
//! update the request itself and write only its own admin audit log, so an
//! approval decided there had an `awaiting_human` record no human verdict
//! ever answered. `POST /v1/internal/approvals/decide` runs the same
//! `decide` the portal handlers run; these tests drive it through the real
//! assembly, as the control plane does, with the platform service key.

use std::net::SocketAddr;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use ulid::Ulid;

use brutor_gateway_core::builder::GatewayBuilder;
use brutor_gateway_core::config::AppConfig;
use brutor_gateway_core::services::AppState;
use brutor_gateway_core::services::telemetry::TelemetryState;

use crate::common;

const PATH: &str = "/v1/internal/approvals/decide";
const GROUP: &str = "rg-decide";

struct Env {
    app: Router,
    tenant: String,
    platform_key: String,
    tenant_key: String,
}

async fn setup(pool: &PgPool) -> Env {
    unsafe {
        std::env::set_var("BRUTOR_EVIDENCE_SIGNING_KEY", hex::encode([0x42u8; 32]));
        std::env::set_var("BRUTOR_EVIDENCE_WITNESS_ENABLED", "off");
    }
    brutor_gateway_core::env_vars::reload_for_tests();
    let tenant = format!("tenant-decide-{}", Ulid::new()).to_lowercase();
    common::seed_tenant(pool, &tenant).await;
    common::seed_resource_group(pool, GROUP, &tenant).await;
    let platform_key = common::seed_key(pool, &tenant, None, true, "system-health-check").await;
    let tenant_key = common::seed_api_key(pool, &tenant, GROUP, None, "an-agent").await;
    let state = AppState::new(
        AppConfig::for_test("postgresql://placeholder/replaced".to_string()),
        pool.clone(),
        None,
        reqwest::Client::new(),
        brutor_gateway_core::services::upstream_send::ProviderClient::for_local_upstreams()
            .expect("a provider client"),
        TelemetryState {
            prometheus_handle: None,
        },
    );
    let gateway = GatewayBuilder::assemble(state, vec![]).expect("assemble");
    Env {
        app: gateway.app,
        tenant,
        platform_key,
        tenant_key,
    }
}

async fn post(env: &Env, bearer: Option<&str>, body: Value) -> (StatusCode, Value) {
    let mut b = Request::builder()
        .method("POST")
        .uri(PATH)
        .header("content-type", "application/json");
    if let Some(k) = bearer {
        b = b.header("authorization", format!("Bearer {k}"));
    }
    let mut req = b.body(Body::from(body.to_string())).expect("request");
    let peer: SocketAddr = "127.0.0.1:55555".parse().expect("peer");
    req.extensions_mut().insert(ConnectInfo(peer));
    let resp = env.app.clone().oneshot(req).await.expect("router");
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .expect("body");
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn seed_approval(pool: &PgPool, tenant: &str, lapsed: bool) -> String {
    seed_approval_of(pool, tenant, lapsed, None, 0).await
}

/// The run and step a hold was raised by: `(root, parent)`.
type Origin<'a> = Option<(&'a str, &'a str)>;

/// A pending request raised by a step at `depth`, of the run `origin`
/// names (if any).
async fn seed_approval_of(
    pool: &PgPool,
    tenant: &str,
    lapsed: bool,
    origin: Origin<'_>,
    depth: i32,
) -> String {
    let id = format!("apr-{}", Ulid::new()).to_lowercase();
    let expires = if lapsed {
        "NOW() - INTERVAL '5 minutes'"
    } else {
        "NOW() + INTERVAL '5 minutes'"
    };
    // The test's own SQL text.
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "INSERT INTO tool_approval_requests \
         (id, tenant_id, server_config_id, server_name, capability_type, capability_name, \
          requester_type, requester_group_id, status, timeout_seconds, expires_at, created_at, \
          originating_trace_root_id, originating_parent_task_id, originating_delegation_depth) \
         VALUES ($1, $2, 'srv-1', 'payments', 'tool', 'send_payment', 'agent', $3, \
                 'pending', 60, {expires}, NOW() - INTERVAL '6 minutes', $4, $5, $6)"
    )))
    .bind(&id)
    .bind(tenant)
    .bind(GROUP)
    .bind(origin.map(|(root, _)| root))
    .bind(origin.map(|(_, parent)| parent))
    .bind(depth)
    .execute(pool)
    .await
    .expect("seed approval");
    id
}

fn decide_body(env: &Env, id: &str, decision: &str) -> Value {
    json!({
        "tenant_id": env.tenant,
        "approval_request_id": id,
        "decision": decision,
        "note": "checked the amount",
        "approver": {"id": "17", "username": "olivia.admin"},
    })
}

async fn stored(pool: &PgPool, id: &str) -> (String, Option<String>, Option<String>) {
    sqlx::query_as(
        "SELECT status, approval_token, resolved_by FROM tool_approval_requests WHERE id = $1",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .expect("approval row")
}

/// The decision row, once the background writer has written it:
/// `(proxy_subtype, gateway_user_id, gateway_username)`.
async fn decision_row(pool: &PgPool, tenant: &str) -> (String, Option<String>, Option<String>) {
    for _ in 0..120 {
        let row: Option<(String, Option<String>, Option<String>)> = sqlx::query_as(
            "SELECT proxy_subtype, gateway_user_id, gateway_user_username FROM proxy_logs \
             WHERE tenant_id = $1 AND proxy_subtype LIKE 'approval\\_%' ESCAPE '\\' \
               AND proxy_subtype <> 'approval_required'",
        )
        .bind(tenant)
        .fetch_optional(pool)
        .await
        .expect("proxy logs");
        if let Some(r) = row {
            return r;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("no decision row was written for {tenant}");
}

/// The tenant's decision rows, once `want` have landed (the writer places
/// them off the request path; within ten seconds), and after the writer had
/// time for more: a count above `want` is seen, one below it is waited for.
async fn decision_rows(pool: &PgPool, tenant: &str, want: i64) -> i64 {
    let count = async || -> i64 {
        sqlx::query_scalar(
            "SELECT COUNT(*) FROM proxy_logs WHERE tenant_id = $1 \
               AND proxy_subtype IN ('approval_approved', 'approval_rejected')",
        )
        .bind(tenant)
        .fetch_one(pool)
        .await
        .expect("count")
    };
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while count().await < want && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    // let the writer drain what else it has
    tokio::time::sleep(Duration::from_millis(400)).await;
    count().await
}

async fn verdicts(pool: &PgPool, tenant: &str, verdict: &str) -> i64 {
    for _ in 0..60 {
        let n: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM action_records WHERE tenant_id = $1 AND verdict = $2",
        )
        .bind(tenant)
        .bind(verdict)
        .fetch_one(pool)
        .await
        .expect("records");
        if n > 0 {
            return n;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    0
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_administrators_approval_is_recorded_as_the_cores_own(pool: PgPool) {
    let env = setup(&pool).await;
    let id = seed_approval(&pool, &env.tenant, false).await;

    let (status, v) = post(
        &env,
        Some(&env.platform_key),
        decide_body(&env, &id, "approve"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["outcome"], "approved");
    assert_eq!(v["status"], "approved");
    assert_eq!(v["resolved_by"], "admin:17");
    let token = v["approval_token"]
        .as_str()
        .expect("a token for the agent to poll");

    let (stored_status, stored_token, resolved_by) = stored(&pool, &id).await;
    assert_eq!(stored_status, "approved");
    assert_eq!(stored_token.as_deref(), Some(token));
    // An administrator's id never reads as an end user's.
    assert_eq!(resolved_by.as_deref(), Some("admin:17"));

    // The decision row: what the run ledger, the evidence mint and the
    // compliance resolvers read.
    let (subtype, user_id, username) = decision_row(&pool, &env.tenant).await;
    assert_eq!(subtype, "approval_approved");
    assert_eq!(user_id.as_deref(), Some("admin:17"));
    assert_eq!(username.as_deref(), Some("olivia.admin"));
    assert_eq!(
        verdicts(&pool, &env.tenant, "resolved").await,
        1,
        "the human verdict is sealed"
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_administrators_rejection_is_recorded_too(pool: PgPool) {
    let env = setup(&pool).await;
    let id = seed_approval(&pool, &env.tenant, false).await;

    let (status, v) = post(
        &env,
        Some(&env.platform_key),
        decide_body(&env, &id, "reject"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["outcome"], "rejected");
    assert_eq!(v["status"], "rejected");
    assert!(v.get("approval_token").is_none_or(Value::is_null));

    let (stored_status, stored_token, resolved_by) = stored(&pool, &id).await;
    assert_eq!(stored_status, "rejected");
    assert_eq!(stored_token, None);
    assert_eq!(resolved_by.as_deref(), Some("admin:17"));
    let (subtype, _, username) = decision_row(&pool, &env.tenant).await;
    assert_eq!(subtype, "approval_rejected");
    assert_eq!(username.as_deref(), Some("olivia.admin"));
}

/// Approving past the deadline is refused, and the core expires the
/// request and seals `expired` — once.
#[sqlx::test(migrations = "./tests/migrations")]
async fn approving_a_lapsed_request_expires_it_and_seals_once(pool: PgPool) {
    let env = setup(&pool).await;
    let id = seed_approval(&pool, &env.tenant, true).await;

    let (status, v) = post(
        &env,
        Some(&env.platform_key),
        decide_body(&env, &id, "approve"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["outcome"], "expired", "refused: nothing was approved");
    assert!(v.get("approval_token").is_none_or(Value::is_null));
    assert_eq!(stored(&pool, &id).await.0, "expired");
    assert_eq!(verdicts(&pool, &env.tenant, "expired").await, 1);

    // Asked again: the request is resolved; nothing more is sealed or logged.
    let (_, v) = post(
        &env,
        Some(&env.platform_key),
        decide_body(&env, &id, "approve"),
    )
    .await;
    assert_eq!(v["outcome"], "already_resolved", "{v}");
    assert_eq!(v["status"], "expired");
    assert_eq!(verdicts(&pool, &env.tenant, "expired").await, 1);
    assert_eq!(decision_rows(&pool, &env.tenant, 0).await, 0);
}

/// A decision is made once. A second decision — the opposite one
/// included — is refused and changes nothing.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_decided_request_cannot_be_decided_again(pool: PgPool) {
    let env = setup(&pool).await;
    let id = seed_approval(&pool, &env.tenant, false).await;

    let (status, v) = post(
        &env,
        Some(&env.platform_key),
        decide_body(&env, &id, "approve"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let before = stored(&pool, &id).await;

    for decision in ["reject", "approve"] {
        let (status, v) = post(
            &env,
            Some(&env.platform_key),
            decide_body(&env, &id, decision),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{decision}: {v}");
        assert_eq!(v["outcome"], "already_resolved", "{decision}: {v}");
        assert_eq!(v["status"], "approved");
    }
    assert_eq!(
        stored(&pool, &id).await,
        before,
        "the first decision stands"
    );
    assert_eq!(decision_rows(&pool, &env.tenant, 1).await, 1);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn only_the_platform_key_may_decide_and_only_for_a_request_that_exists(pool: PgPool) {
    let env = setup(&pool).await;
    let id = seed_approval(&pool, &env.tenant, false).await;

    // No credential; a tenant's own key (an agent could otherwise approve
    // its own call).
    let (status, _) = post(&env, None, decide_body(&env, &id, "approve")).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = post(
        &env,
        Some(&env.tenant_key),
        decide_body(&env, &id, "approve"),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Unknown id; the right id under another tenant.
    let (_, v) = post(
        &env,
        Some(&env.platform_key),
        decide_body(&env, "apr-nope", "approve"),
    )
    .await;
    assert_eq!(v["outcome"], "not_found", "{v}");
    let mut other = decide_body(&env, &id, "approve");
    other["tenant_id"] = json!("some-other-tenant");
    let (_, v) = post(&env, Some(&env.platform_key), other).await;
    assert_eq!(v["outcome"], "not_found", "{v}");

    // A decision that is not one, and a decision nobody made.
    let (status, _) = post(
        &env,
        Some(&env.platform_key),
        decide_body(&env, &id, "maybe"),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let mut anonymous = decide_body(&env, &id, "approve");
    anonymous["approver"] = json!({"id": "", "username": ""});
    let (status, _) = post(&env, Some(&env.platform_key), anonymous).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    assert_eq!(
        stored(&pool, &id).await.0,
        "pending",
        "none of that decided anything"
    );
    assert_eq!(decision_rows(&pool, &env.tenant, 0).await, 0);
}

/// The race itself: an approval and a rejection of the same request
/// arrive together. One is made; the other is told so; one decision row.
#[sqlx::test(migrations = "./tests/migrations")]
async fn two_decisions_at_once_make_one(pool: PgPool) {
    let env = setup(&pool).await;
    let mut made = 0;
    for _ in 0..4 {
        let id = seed_approval(&pool, &env.tenant, false).await;
        let (a, b) = tokio::join!(
            post(
                &env,
                Some(&env.platform_key),
                decide_body(&env, &id, "approve")
            ),
            post(
                &env,
                Some(&env.platform_key),
                decide_body(&env, &id, "reject")
            ),
        );
        let outcomes = [
            a.1["outcome"].as_str().unwrap_or("?").to_string(),
            b.1["outcome"].as_str().unwrap_or("?").to_string(),
        ];
        let decided: Vec<&String> = outcomes
            .iter()
            .filter(|o| *o == "approved" || *o == "rejected")
            .collect();
        assert_eq!(
            decided.len(),
            1,
            "exactly one decision is made: {outcomes:?}"
        );
        assert!(
            outcomes
                .iter()
                .any(|o| o == "no_longer_pending" || o == "already_resolved"),
            "the other is refused: {outcomes:?}"
        );
        assert_eq!(
            &stored(&pool, &id).await.0,
            decided[0],
            "the row is the decision made"
        );
        made += 1;
    }
    assert_eq!(decision_rows(&pool, &env.tenant, made).await, made);
}

/// The decision row's place in its run, once written:
/// `(root_task_id, parent_task_id, delegation_depth)`.
async fn decision_place(
    pool: &PgPool,
    tenant: &str,
) -> (Option<String>, Option<String>, Option<i32>) {
    decision_row(pool, tenant).await;
    sqlx::query_as(
        "SELECT root_task_id, parent_task_id, delegation_depth FROM proxy_logs \
         WHERE tenant_id = $1 AND proxy_subtype IN ('approval_approved', 'approval_rejected')",
    )
    .bind(tenant)
    .fetch_one(pool)
    .await
    .expect("decision row")
}

/// The decision row sits one below the depth the hold stored when it was
/// raised: the request carries it, so the decision reads no other row. An
/// audit row of the originating step that says something else (here: a
/// depth the step never acted at) is not consulted.
#[sqlx::test(migrations = "./tests/migrations")]
async fn the_decision_sits_one_below_the_depth_stored_at_enqueue(pool: PgPool) {
    let env = setup(&pool).await;
    let root = Ulid::new().to_string().to_lowercase();
    let step = Ulid::new().to_string().to_lowercase();
    // The originating step's own row, with a depth that disagrees with the
    // one its hold stored.
    sqlx::query(
        "INSERT INTO proxy_logs \
         (id, tenant_id, timestamp, proxy_type, end_user_session_id, http_method, endpoint, \
          success, proxy_subtype, root_task_id, current_task_id, delegation_depth) \
         VALUES ($1, $2, NOW() - INTERVAL '6 minutes', 'mcp', 'sess', 'POST', '/x', true, \
                 'approval_required', $3, $4, 7)",
    )
    .bind(format!("pl-{}", Ulid::new()).to_lowercase())
    .bind(&env.tenant)
    .bind(&root)
    .bind(&step)
    .execute(&pool)
    .await
    .expect("seed the originating step's row");
    let id = seed_approval_of(&pool, &env.tenant, false, Some((&root, &step)), 2).await;

    let (status, v) = post(
        &env,
        Some(&env.platform_key),
        decide_body(&env, &id, "approve"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let (decision_root, decision_parent, depth) = decision_place(&pool, &env.tenant).await;
    assert_eq!(decision_root.as_deref(), Some(root.as_str()));
    assert_eq!(decision_parent.as_deref(), Some(step.as_str()));
    assert_eq!(
        depth,
        Some(3),
        "the decision is one below the depth its hold was raised at (2), never \
         the depth another row states"
    );
}

/// The decision row has its depth when no row of the originating step can
/// be found (erased, or never written by a writer that lost it): the depth
/// is the request's own, so the chain is never left without one.
#[sqlx::test(migrations = "./tests/migrations")]
async fn the_decision_has_its_depth_without_the_originating_steps_row(pool: PgPool) {
    let env = setup(&pool).await;
    let root = Ulid::new().to_string().to_lowercase();
    let step = Ulid::new().to_string().to_lowercase();
    let id = seed_approval_of(&pool, &env.tenant, false, Some((&root, &step)), 4).await;

    let (status, v) = post(
        &env,
        Some(&env.platform_key),
        decide_body(&env, &id, "reject"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let (decision_root, decision_parent, depth) = decision_place(&pool, &env.tenant).await;
    assert_eq!(decision_root.as_deref(), Some(root.as_str()));
    assert_eq!(decision_parent.as_deref(), Some(step.as_str()));
    assert_eq!(depth, Some(5), "one below the stored depth (4)");
}

/// A request cannot be stored without the depth of the step that raised
/// it, nor with a negative one.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_request_without_a_depth_cannot_be_stored(pool: PgPool) {
    let tenant = format!("tenant-decide-{}", Ulid::new()).to_lowercase();
    let without = sqlx::query(
        "INSERT INTO tool_approval_requests \
         (id, tenant_id, capability_type, capability_name, requester_type, requester_group_id, \
          status, timeout_seconds, expires_at) \
         VALUES ('apr-nodepth', $1, 'tool', 'x', 'agent', 'rg', 'pending', 60, NOW())",
    )
    .bind(&tenant)
    .execute(&pool)
    .await
    .expect_err("a request without a depth is refused");
    assert!(
        without.to_string().contains("originating_delegation_depth"),
        "{without}"
    );
    let negative = seed_approval_of_raw(&pool, &tenant, -1)
        .await
        .expect_err("a negative depth is refused");
    assert!(
        negative
            .to_string()
            .contains("ck_tool_approval_requests_delegation_depth"),
        "{negative}"
    );
}

async fn seed_approval_of_raw(
    pool: &PgPool,
    tenant: &str,
    depth: i32,
) -> Result<sqlx::postgres::PgQueryResult, sqlx::Error> {
    sqlx::query(
        "INSERT INTO tool_approval_requests \
         (id, tenant_id, capability_type, capability_name, requester_type, requester_group_id, \
          status, timeout_seconds, expires_at, originating_delegation_depth) \
         VALUES ('apr-negative', $1, 'tool', 'x', 'agent', 'rg', 'pending', 60, NOW(), $2)",
    )
    .bind(tenant)
    .bind(depth)
    .execute(pool)
    .await
}

// ---------------------------------------------------------------------------
// Separation of duties: whoever raised a hold never approves it
// ---------------------------------------------------------------------------

/// A pending request raised by the principal `requester` records:
/// `(requester_type, requester_user_id, requester_api_key_id, metadata)`.
async fn seed_raised_by(
    pool: &PgPool,
    tenant: &str,
    kind: &str,
    user_id: Option<&str>,
    api_key_id: Option<&str>,
    metadata: Value,
) -> String {
    let id = format!("apr-{}", Ulid::new()).to_lowercase();
    sqlx::query(
        "INSERT INTO tool_approval_requests \
         (id, tenant_id, server_config_id, server_name, capability_type, capability_name, \
          requester_type, requester_user_id, requester_api_key_id, requester_group_id, \
          request_metadata, status, timeout_seconds, expires_at, created_at, \
          originating_delegation_depth) \
         VALUES ($1, $2, 'srv-1', 'payments', 'tool', 'send_payment', $3, $4, $5, $6, $7, \
                 'pending', 60, NOW() + INTERVAL '5 minutes', NOW(), 0)",
    )
    .bind(&id)
    .bind(tenant)
    .bind(kind)
    .bind(user_id)
    .bind(api_key_id)
    .bind(GROUP)
    .bind(metadata)
    .execute(pool)
    .await
    .expect("seed approval");
    id
}

/// An administrator who raised a hold with their own Admin Console session
/// cannot approve it through the control plane: the core refuses, and the
/// request stays pending with no token. Withdrawing it (a rejection) is
/// theirs to do.
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_administrator_cannot_approve_a_hold_they_raised(pool: PgPool) {
    let env = setup(&pool).await;
    let id = seed_raised_by(
        &pool,
        &env.tenant,
        "portal_user",
        Some("17"),
        None,
        json!({"surface": "mcp", "requester_session_type": "admin"}),
    )
    .await;

    let (status, v) = post(
        &env,
        Some(&env.platform_key),
        decide_body(&env, &id, "approve"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["outcome"], "self_approval_refused", "{v}");
    assert!(v.get("approval_token").is_none(), "{v}");
    let (stored_status, token, resolved_by) = stored(&pool, &id).await;
    assert_eq!(stored_status, "pending");
    assert!(token.is_none() && resolved_by.is_none());
    assert_eq!(
        decision_rows(&pool, &env.tenant, 0).await,
        0,
        "nothing was decided"
    );

    let (_, v) = post(
        &env,
        Some(&env.platform_key),
        decide_body(&env, &id, "reject"),
    )
    .await;
    assert_eq!(v["outcome"], "rejected", "a requester may withdraw: {v}");
}

/// An end user and an administrator are two id spaces: the administrator
/// with id 17 is not the end user with id 17, and approves their hold.
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_end_user_with_the_administrators_id_is_someone_else(pool: PgPool) {
    let env = setup(&pool).await;
    let id = seed_raised_by(
        &pool,
        &env.tenant,
        "portal_user",
        Some("17"),
        None,
        json!({"surface": "mcp", "requester_session_type": "portal"}),
    )
    .await;
    let (_, v) = post(
        &env,
        Some(&env.platform_key),
        decide_body(&env, &id, "approve"),
    )
    .await;
    assert_eq!(v["outcome"], "approved", "{v}");
}

/// An agent's hold, raised with the agent's own key, is approved by an
/// administrator: a person distinct from the agent's principal.
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_administrator_approves_an_agents_hold(pool: PgPool) {
    let env = setup(&pool).await;
    let id = seed_raised_by(
        &pool,
        &env.tenant,
        "agent",
        Some(GROUP),
        Some("key-decide-agent"),
        json!({"surface": "mcp", "agent_id": "agent-decide-1"}),
    )
    .await;
    let (_, v) = post(
        &env,
        Some(&env.platform_key),
        decide_body(&env, &id, "approve"),
    )
    .await;
    assert_eq!(v["outcome"], "approved", "{v}");
    assert!(v["approval_token"].is_string(), "{v}");
    assert_eq!(v["approver_is_agent_owner"], json!(false), "{v}");
}

/// The decision row's response preview, once the background writer has
/// written it.
async fn decision_preview(pool: &PgPool, tenant: &str) -> Value {
    let _ = decision_row(pool, tenant).await;
    let preview: Option<String> = sqlx::query_scalar(
        "SELECT response_body_preview FROM proxy_logs \
         WHERE tenant_id = $1 AND proxy_subtype = 'approval_approved'",
    )
    .bind(tenant)
    .fetch_one(pool)
    .await
    .expect("decision row");
    serde_json::from_str(preview.as_deref().unwrap_or("null")).expect("the preview is JSON")
}

/// An agent's owner is not the agent: the administrator
/// who is the agent's owner (the same IdP identity as the owning end user)
/// approves the agent's hold, and the decision names them as its owner.
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_administrator_who_owns_the_agent_approves_its_hold_as_its_owner(pool: PgPool) {
    let env = setup(&pool).await;
    seed_one_person_two_accounts(&pool, &env.tenant).await;
    sqlx::query(
        "INSERT INTO agent_identities \
         (id, tenant_id, name, owner_user_id, source, enabled, status, default_deny) \
         VALUES ('agent-owned-by-olivia', $1, 'a', 4711, 'manual', true, 'active', false)",
    )
    .bind(&env.tenant)
    .execute(&pool)
    .await
    .expect("agent");
    let id = seed_raised_by(
        &pool,
        &env.tenant,
        "agent",
        Some(GROUP),
        Some("key-of-the-agent"),
        json!({"surface": "mcp", "agent_id": "agent-owned-by-olivia"}),
    )
    .await;

    let (_, v) = post(
        &env,
        Some(&env.platform_key),
        decide_body(&env, &id, "approve"),
    )
    .await;
    assert_eq!(v["outcome"], "approved", "{v}");
    assert_eq!(v["resolved_by"], "admin:17", "{v}");
    assert_eq!(v["approver_is_agent_owner"], json!(true), "{v}");
    let preview = decision_preview(&pool, &env.tenant).await;
    assert_eq!(preview["approver_user_id"], "admin:17", "{preview}");
    assert_eq!(preview["approver_is_agent_owner"], json!(true), "{preview}");
}

/// One person, two accounts: end user 4711 and administrator 17 (the
/// approver of [`decide_body`]) sign in as the same IdP identity.
async fn seed_one_person_two_accounts(pool: &PgPool, tenant: &str) {
    common::seed_idp(pool, "idp-decide", tenant, None, None).await;
    common::seed_end_user(pool, 4711, tenant).await;
    common::seed_idp_link(pool, tenant, 4711, "idp-decide", "sub-olivia").await;
    sqlx::query(
        "INSERT INTO tenant_roles (id, tenant_id, name, is_system) VALUES ('role-decide', $1, 'r', false)",
    )
    .bind(tenant)
    .execute(pool)
    .await
    .expect("role");
    sqlx::query(
        "INSERT INTO tenant_admins (id, tenant_id, role_id, username, email, password_hash, \
          is_active, failed_login_attempts, totp_enabled, idp_server_id, idp_subject) \
         VALUES ('17', $1, 'role-decide', 'olivia.admin', 'o@test.local', 'x', true, 0, false, \
                 'idp-decide', 'sub-olivia')",
    )
    .bind(tenant)
    .execute(pool)
    .await
    .expect("tenant admin");
}

/// One person, two accounts: an administrator who signs in as the same IdP
/// identity as the end user who raised a hold is that end user, and cannot
/// approve it in the Admin Console. Another administrator can.
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_administrator_who_is_the_requesting_end_user_cannot_approve(pool: PgPool) {
    let env = setup(&pool).await;
    seed_one_person_two_accounts(&pool, &env.tenant).await;
    let id = seed_raised_by(
        &pool,
        &env.tenant,
        "portal_user",
        Some("4711"),
        None,
        json!({"surface": "mcp", "requester_session_type": "portal"}),
    )
    .await;

    let (_, v) = post(
        &env,
        Some(&env.platform_key),
        decide_body(&env, &id, "approve"),
    )
    .await;
    assert_eq!(v["outcome"], "self_approval_refused", "{v}");
    assert_eq!(stored(&pool, &id).await.0, "pending");

    let mut other = decide_body(&env, &id, "approve");
    other["approver"] = json!({"id": "18", "username": "omar.admin"});
    let (_, v) = post(&env, Some(&env.platform_key), other).await;
    assert_eq!(v["outcome"], "approved", "{v}");
}
