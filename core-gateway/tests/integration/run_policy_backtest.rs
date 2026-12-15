// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Run-policy backtest jobs, the proposer and replay's run-policy step,
//! end to end over a real Postgres and Redis: the routes the control plane
//! calls, the runs and their durable history as the gateway records them,
//! the retained bodies with their sealed digests.
//!
//! What is defended:
//!
//! * the fixture's backtest cases give the fixture's result, job view and
//!   sample pages through the routes (the in-memory decision of every case
//!   is `tests/run_policy_backtest_cases.rs`);
//! * the job bounds: 4 queued-or-running jobs per tenant and 16 per process
//!   answer `429` with `Retry-After: 5`; a job whose replica died is failed
//!   (`backtest_failed`) by the next start or read, on any replica;
//! * a cancelled job stays cancelled; a job of another tenant, an unknown
//!   id and an id outside the grammar are `404 backtest_job_not_found`;
//! * an erased or redacted body is an unreadable step, never a pass;
//! * the proposer's drafts and backtests over recorded calls;
//! * replay re-decides the contract's run policies deterministically, says
//!   when a run had no history and fails a case whose history is gone;
//! * every new statement prepares against the schema;
//! * a full window (2 000 runs) is read in a bounded number of batched
//!   reads (its time is the benchmark `backtest/window_2000x25`).

use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Body as HttpBody;
use axum::http::{HeaderMap, Request, StatusCode};
use brutor_gateway_core::middleware;
use brutor_gateway_core::routes;
use brutor_gateway_core::services::SharedState;
use brutor_gateway_core::services::replay::contract::Contract;
use brutor_gateway_core::services::replay::diff::Trajectory;
use brutor_gateway_core::services::replay::executor;
use brutor_gateway_core::services::run_history::{
    Decision, FactsState, Phase, Provenance, RunEvent, Scalar, State,
};
use brutor_gateway_core::services::run_history_durable::{self as durable, RunEventRecord};
use brutor_gateway_core::services::run_policy::backtest::{self, JobStore};
use serde_json::{Value, json};
use sha2::Digest as _;
use sqlx::PgPool;
use tower::ServiceExt as _;

use super::common;

const FIXTURE: &str = include_str!("../fixtures/run_policy_complete_cases.json");
const SYS: &str = "sys-loans";

fn fixture() -> Value {
    serde_json::from_str(FIXTURE).unwrap()
}

fn case(f: &Value, section: &str, name: &str) -> Value {
    f[section]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == name)
        .unwrap_or_else(|| panic!("no case {name}"))
        .clone()
}

async fn redis() -> redis::aio::ConnectionManager {
    let url = common::test_redis_url();
    let client = redis::Client::open(url.as_str()).expect("redis url");
    redis::aio::ConnectionManager::new(client)
        .await
        .unwrap_or_else(|e| panic!("connect to the test Redis at {url} (set TEST_REDIS_URL): {e}"))
}

async fn state(pool: &PgPool) -> SharedState {
    std::sync::Arc::new(brutor_gateway_core::services::AppState::new(
        brutor_gateway_core::config::AppConfig::for_test(
            "postgresql://placeholder/replaced".to_string(),
        ),
        pool.clone(),
        Some(redis().await),
        reqwest::Client::new(),
        brutor_gateway_core::services::upstream_send::ProviderClient::for_local_upstreams()
            .expect("a provider client"),
        brutor_gateway_core::services::telemetry::TelemetryState {
            prometheus_handle: None,
        },
    ))
}

fn app(state: SharedState) -> Router {
    Router::new()
        .nest(
            "/v1/assurance",
            routes::assurance_checks::router().merge(routes::run_policy_assurance::router()),
        )
        .layer(middleware::tenant::TenantLayer::new(state.clone()))
        .with_state(state)
}

/// A tenant of its own (the Redis keys are the tenant's), its AI System and
/// the control plane's service key.
async fn tenant(pool: &PgPool, name: &str) -> (String, String) {
    let t = format!("{name}-{}", ulid::Ulid::new().to_string().to_lowercase());
    common::seed_tenant(pool, &t).await;
    common::seed_resource_group(pool, &format!("{t}-{SYS}"), &t).await;
    let key = common::seed_key(pool, &t, None, true, "system-health-check").await;
    // The fact extractors the fixture's rules name.
    for (i, e) in fixture()["kind_cases"][0]["extractors"]
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
    {
        common::seed_run_fact_extractor(
            pool,
            &t,
            &sys(&t),
            &format!("extractor-{i}"),
            e["action"].as_str().unwrap(),
            e["phase"].as_str().unwrap(),
            &e["facts"],
        )
        .await;
    }
    (t, key)
}

fn sys(t: &str) -> String {
    format!("{t}-{SYS}")
}

async fn send(
    app: &Router,
    method: &str,
    path: &str,
    key: &str,
    t: &str,
    body: Option<Value>,
) -> (StatusCode, HeaderMap, Value) {
    let req = Request::builder()
        .method(method)
        .uri(path)
        .header("authorization", format!("Bearer {key}"))
        .header("x-tenant-id", t);
    let mut req = match body {
        Some(v) => req
            .header("content-type", "application/json")
            .body(HttpBody::from(v.to_string()))
            .unwrap(),
        None => req.body(HttpBody::empty()).unwrap(),
    };
    req.extensions_mut()
        .insert(axum::extract::ConnectInfo(std::net::SocketAddr::from((
            [127, 0, 0, 1],
            0,
        ))));
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 24)
        .await
        .unwrap();
    (
        status,
        headers,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

const JOBS: &str = "/v1/assurance/run-policies/backtest-jobs";

/// Poll a job until it is final.
async fn finished(app: &Router, key: &str, t: &str, id: &str) -> Value {
    let deadline = Instant::now() + Duration::from_secs(240);
    loop {
        let (s, _, job) = send(app, "GET", &format!("{JOBS}/{id}"), key, t, None).await;
        assert_eq!(s, StatusCode::OK, "{job}");
        if ["succeeded", "failed", "cancelled"].contains(&job["state"].as_str().unwrap()) {
            return job;
        }
        assert!(Instant::now() < deadline, "the job did not finish: {job}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// The fixture's clock moved to now: every recorded time keeps its distance
/// from the clock.
fn shift(f: &Value) -> i64 {
    // Two seconds ahead: the backtest's own clock reads later than this one,
    // and a run the fixture starts exactly a window ago stays in it.
    crate::common::db_now().unix_millis() + 2000 - f["constants"]["clock_ms"].as_i64().unwrap()
}

fn scalars(m: &Value) -> std::collections::BTreeMap<String, Scalar> {
    m.as_object()
        .map(|o| {
            o.iter()
                .map(|(k, v)| (k.clone(), Scalar::from_json(v).unwrap()))
                .collect()
        })
        .unwrap_or_default()
}

fn event(v: &Value, root: &str, dt: i64) -> RunEvent {
    RunEvent {
        seq: v["seq"].as_u64().unwrap() as u32,
        action: v["action"].as_str().unwrap().into(),
        ai_system_id: v["ai_system_id"].as_str().unwrap().into(),
        decision: Decision::parse(v["decision"].as_str().unwrap()).unwrap(),
        phase: Phase::parse(v["phase"].as_str().unwrap()).unwrap(),
        state: State::parse(v["state"].as_str().unwrap()).unwrap(),
        provenance: Provenance::parse(v["provenance"].as_str().unwrap()).unwrap(),
        requested_at_ms: v["requested_at_ms"].as_i64().unwrap() + dt,
        completed_at_ms: v["completed_at_ms"].as_i64().map(|c| c + dt),
        inputs: scalars(&v["inputs"]),
        facts: scalars(&v["facts"]),
        facts_state: FactsState::parse(v["facts_state"].as_str().unwrap()).unwrap(),
        proxy_log_id: format!("{root}-{}", v["proxy_log_id"].as_str().unwrap()),
        inputs_hmac_kid: None,
        facts_hmac_kid: None,
        final_reason: None,
        activation_ids: Vec::new(),
    }
}

/// The arguments the recording names, each pointer's value at its place.
fn args_of_inputs(inputs: &Value) -> Value {
    let mut out = json!({});
    for (ptr, v) in inputs.as_object().into_iter().flatten() {
        out[ptr.trim_start_matches('/')] = v.clone();
    }
    out
}

/// What a retained body is stored as.
#[derive(Clone, Copy, PartialEq)]
enum Kept {
    Whole,
    Erased,
    Redacted,
}

/// One recorded step's audit row.
struct Log<'a> {
    id: &'a str,
    root: &'a str,
    action: &'a str,
    args: &'a Value,
    at_ms: i64,
}

async fn seed_log(pool: &PgPool, t: &str, log: Log<'_>, kept: Kept) {
    let Log {
        id,
        root,
        action,
        args,
        at_ms,
    } = log;
    let (server, tool) = action
        .strip_prefix("mcp:")
        .and_then(|r| r.split_once('/'))
        .unwrap_or(("srv", "tool"));
    let body = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": tool, "arguments": args}})
    .to_string();
    let digest = hex::encode(sha2::Sha256::digest(body.as_bytes()));
    let preview = match kept {
        Kept::Whole => Some(body),
        Kept::Erased => None,
        Kept::Redacted => Some(body.replace("ACC-1", "[REDACTED_ACCOUNT]")),
    };
    sqlx::query(
        "INSERT INTO proxy_logs \
         (id, tenant_id, timestamp, proxy_type, request_id, root_task_id, server_id, \
          mcp_method, mcp_capability_name, success, guardrail_blocked, argument_policy_denied, \
          pre_action_state, end_user_session_id, http_method, endpoint, request_body_preview, \
          request_content_hash) \
         VALUES ($1, $2, to_timestamp($3 / 1000.0), 'mcp', $1, $4, $5, 'tools/call', $6, true, \
                 false, false, '{\"kind\": \"run_step\", \"protected_action\": false}'::jsonb, \
                 'sess-1', 'POST', '/v1/proxy/mcp', $7, $8)",
    )
    .bind(id)
    .bind(t)
    .bind(at_ms as f64)
    .bind(root)
    .bind(server)
    .bind(tool)
    .bind(preview)
    .bind(digest)
    .execute(pool)
    .await
    .expect("seed proxy_logs");
}

async fn seed_run_row(pool: &PgPool, t: &str, root: &str, started_ms: i64, cost_usd: f64) {
    sqlx::query(
        "INSERT INTO ai_system_runs \
            (id, tenant_id, root_task_id, ai_system_id, started_at, ended_at, \
             terminal_state, finalized_by, chain_integrity, action_count, \
             llm_call_count, tool_call_count, skill_call_count, \
             a2a_call_count, turn_count, total_cost_usd) \
         VALUES ($6, $1, $2, $3, to_timestamp($4 / 1000.0), to_timestamp($4 / 1000.0), \
                 'completed', 'explicit', 'intact', 1, 0, 1, 0, 0, 1, $5)",
    )
    .bind(t)
    .bind(root)
    .bind(sys(t))
    .bind(started_ms as f64)
    .bind(cost_usd)
    .bind(format!("run-{}", ulid::Ulid::new()))
    .execute(pool)
    .await
    .expect("seed ai_system_runs");
}

/// Seed a fixture run: its row, its durable history (an unreadable one with
/// a lost row) and every gateway step's retained body.
async fn seed_fixture_run(
    pool: &PgPool,
    t: &str,
    run: &Value,
    dt: i64,
    kept: &dyn Fn(u32) -> Kept,
) {
    let root = format!("{t}-{}", run["root_task_id"].as_str().unwrap());
    seed_run_row(
        pool,
        t,
        &root,
        run["started_at_ms"].as_i64().unwrap() + dt,
        0.0,
    )
    .await;
    let readable = run["history"] == "ok";
    let mut events: Vec<RunEvent> = run["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            let mut ev = event(e, &root, dt);
            ev.ai_system_id = sys(t);
            ev
        })
        .collect();
    if !readable {
        // A lost row: the history cannot be rebuilt.
        events.retain(|e| e.seq != 1);
        if events.is_empty() {
            let mut e = event(&run_template(), &root, dt);
            e.seq = 2;
            e.ai_system_id = sys(t);
            events.push(e);
        }
    }
    let step_args = run.get("step_args").and_then(Value::as_object);
    let raw = run["events"].as_array().unwrap();
    for e in &events {
        if e.provenance == Provenance::GatewayObserved {
            let rawe = raw.iter().find(|r| r["seq"] == e.seq);
            let args = step_args
                .and_then(|a| a.get(&e.seq.to_string()))
                .cloned()
                .or_else(|| rawe.map(|r| args_of_inputs(&r["inputs"])))
                .unwrap_or(json!({}));
            seed_log(
                pool,
                t,
                Log {
                    id: &e.proxy_log_id,
                    root: &root,
                    action: &e.action,
                    args: &args,
                    at_ms: e.requested_at_ms,
                },
                kept(e.seq),
            )
            .await;
        }
    }
    let rows: Vec<RunEventRecord> = events
        .iter()
        .map(|e| RunEventRecord::of(t, &root, e, durable::SYNC))
        .collect();
    if !rows.is_empty() {
        durable::append_sync(pool, &rows)
            .await
            .expect("seed run_event_facts");
    }
}

fn run_template() -> Value {
    json!({"seq": 1, "action": "mcp:payments/transfer_funds", "ai_system_id": SYS,
        "decision": "allowed", "phase": "request", "state": "final",
        "provenance": "gateway_observed", "requested_at_ms": 1794910200000_i64,
        "completed_at_ms": 1794910200300_i64, "inputs": {"/account_id": "ACC-1", "/amount": 1},
        "facts": {}, "facts_state": "none", "proxy_log_id": "log-00001"})
}

/// A sample as the fixture writes it, its run renamed to the seeded one.
fn renamed(v: &Value, t: &str, dt: i64) -> Value {
    let mut v = v.clone();
    if let Some(r) = v.get("root_task_id").and_then(Value::as_str) {
        v["root_task_id"] = json!(format!("{t}-{r}"));
    }
    if let Some(ts) = v.get("requested_at").and_then(Value::as_str) {
        let ms = brutor_time::UtcDateTime::parse_rfc3339(ts)
            .unwrap()
            .unix_millis();
        v["requested_at"] = json!(backtest::micros_time(ms + dt));
    }
    v
}

fn renamed_result(r: &Value, t: &str, dt: i64) -> Value {
    let mut r = r.clone();
    let o = r.as_object_mut().unwrap();
    o.remove("console_sentence");
    o.insert("unreadable_steps".into(), json!(0));
    if let Some(s) = o.get_mut("samples").and_then(Value::as_array_mut) {
        for x in s.iter_mut() {
            *x = renamed(x, t, dt);
        }
    }
    r
}

async fn start(app: &Router, key: &str, t: &str, definition: &Value, window_days: i64) -> Value {
    let (s, _, job) = send(
        app,
        "POST",
        JOBS,
        key,
        t,
        Some(json!({"ai_system_id": sys(t), "definition": definition, "window_days": window_days})),
    )
    .await;
    assert_eq!(s, StatusCode::ACCEPTED, "{job}");
    assert_eq!(job["state"], "queued");
    assert!(job["job_id"].as_str().unwrap().starts_with("rpbj_"));
    job
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_fixture_backtests_end_to_end(pool: PgPool) {
    let f = fixture();
    let st = state(&pool).await;
    let app = app(st);
    for name in [
        "sum_at_most_counterfactual_refused_step_does_not_count",
        "once_per_counterfactual_and_a_live_refusal",
        "approval_required_candidate_holds",
        "warn_candidate_warns",
        "audit_candidate_is_judged_as_enforce",
        "unreadable_runs_never_pass",
        "window_of_one_day",
        "samples_at_most_twenty_one_per_reason_first",
        "an_event_completed_after_the_step_is_judged_pending",
    ] {
        let c = case(&f, "backtest_cases", name);
        let (t, key) = tenant(&pool, "bt").await;
        let dt = shift(&f);
        for run in c["runs"].as_array().unwrap() {
            seed_fixture_run(&pool, &t, run, dt, &|_| Kept::Whole).await;
        }
        let began = Instant::now();
        let job = start(
            &app,
            &key,
            &t,
            &c["candidate"],
            c["window_days"].as_i64().unwrap(),
        )
        .await;
        let id = job["job_id"].as_str().unwrap();
        let done = finished(&app, &key, &t, id).await;
        eprintln!("backtest {name}: {:?}", began.elapsed());
        assert_eq!(done["state"], "succeeded", "{name}: {done}");
        let want = renamed_result(&c["expect"], &t, dt);
        assert_eq!(done["result"], want, "{name}: result");
        assert_eq!(
            done["progress"], c["expect_job"]["progress"],
            "{name}: progress"
        );
        assert!(done["finished_at"].is_string() && done["error"].is_null());
        // Every refused step, five to a page.
        let es = &c["expect_samples"];
        let mut after: Option<String> = None;
        for (i, page) in es["pages"].as_array().unwrap().iter().enumerate() {
            let q = match &after {
                Some(a) => format!("{JOBS}/{id}/samples?limit=5&after={a}"),
                None => format!("{JOBS}/{id}/samples?limit=5"),
            };
            let (s, _, got) = send(&app, "GET", &q, &key, &t, None).await;
            assert_eq!(s, StatusCode::OK, "{name}: page {i}");
            let want: Vec<Value> = page["samples"]
                .as_array()
                .unwrap()
                .iter()
                .map(|x| renamed(x, &t, dt))
                .collect();
            assert_eq!(got["samples"], Value::from(want), "{name}: page {i}");
            assert_eq!(got["total"], page["total"], "{name}: total");
            assert_eq!(
                got["next"].is_string(),
                page["has_next"].as_bool().unwrap(),
                "{name}: next"
            );
            after = got["next"].as_str().map(str::to_owned);
        }
    }
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_window_of_more_than_two_thousand_runs_is_truncated(pool: PgPool) {
    let f = fixture();
    let c = case(&f, "backtest_cases", "truncated_at_2000_runs");
    let st = state(&pool).await;
    let app = app(st);
    let (t, key) = tenant(&pool, "bt-trunc").await;
    sqlx::query(
        "INSERT INTO ai_system_runs \
            (id, tenant_id, root_task_id, ai_system_id, started_at, ended_at, terminal_state, \
             finalized_by, chain_integrity, action_count, llm_call_count, tool_call_count, \
             skill_call_count, a2a_call_count, turn_count, total_cost_usd) \
         SELECT 'run-' || $1 || '-' || g, $1, $1 || '-root-' || g, $2, \
                NOW() - interval '1 hour' - g * interval '1 second', NOW(), 'completed', \
                'explicit', 'intact', 0, 0, 0, 0, 0, 0, 0 \
           FROM generate_series(1, 2001) g",
    )
    .bind(&t)
    .bind(sys(&t))
    .execute(&pool)
    .await
    .unwrap();
    let job = start(&app, &key, &t, &c["candidate"], 2).await;
    let done = finished(&app, &key, &t, job["job_id"].as_str().unwrap()).await;
    assert_eq!(done["result"], renamed_result(&c["expect"], &t, 0));
    assert_eq!(
        done["progress"],
        json!({"runs_done": 2000, "runs_total": 2000})
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_full_window_is_backtested_within_its_bound(pool: PgPool) {
    let f = fixture();
    let c = case(
        &f,
        "backtest_cases",
        "sum_at_most_counterfactual_refused_step_does_not_count",
    );
    let st = state(&pool).await;
    let app = app(st);
    let (t, key) = tenant(&pool, "bt-wall").await;
    // 2 000 runs of 25 transfers each, every one with its retained body.
    let (runs, steps) = (2000, 25);
    sqlx::query(
        "INSERT INTO ai_system_runs \
            (id, tenant_id, root_task_id, ai_system_id, started_at, ended_at, terminal_state, \
             finalized_by, chain_integrity, action_count, llm_call_count, tool_call_count, \
             skill_call_count, a2a_call_count, turn_count, total_cost_usd) \
         SELECT 'run-' || $1 || '-' || g, $1, $1 || '-root-' || g, $2, \
                NOW() - interval '2 hours' - g * interval '1 second', NOW(), 'completed', \
                'explicit', 'intact', 0, 0, 0, 0, 0, 0, 0 \
           FROM generate_series(1, $3) g",
    )
    .bind(&t)
    .bind(sys(&t))
    .bind(runs)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO run_event_facts \
            (tenant_id, root_task_id, seq, proxy_log_id, decided_at, durability, ai_system_id, \
             action, decision, phase, provenance, occurred_at, inputs, facts, facts_state) \
         SELECT $1, $1 || '-root-' || g, s, $1 || '-' || g || '-' || s, \
                NOW() - interval '2 hours' + s * interval '1 second', 'sync', $2, \
                'mcp:payments/transfer_funds', 'allowed', 'request', 'gateway_observed', \
                NOW() - interval '2 hours' + s * interval '1 second' + interval '300 milliseconds', \
                jsonb_build_object('/account_id', 'ACC-' || (s % 3), '/amount', 1000 + (s % 7) * 1500), \
                NULL, 'none' \
           FROM generate_series(1, $3) g, generate_series(1, $4) s",
    )
    .bind(&t)
    .bind(sys(&t))
    .bind(runs)
    .bind(steps)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO proxy_logs \
         (id, tenant_id, timestamp, proxy_type, request_id, root_task_id, server_id, mcp_method, \
          mcp_capability_name, success, guardrail_blocked, argument_policy_denied, \
          end_user_session_id, http_method, endpoint, request_body_preview, request_content_hash) \
         SELECT id, $1, NOW(), 'mcp', id, root, 'payments', 'tools/call', 'transfer_funds', true, \
                false, false, 'sess-1', 'POST', '/v1/proxy/mcp', body, \
                encode(sha256(convert_to(body, 'UTF8')), 'hex') \
           FROM (SELECT $1 || '-' || g || '-' || s AS id, $1 || '-root-' || g AS root, \
                        '{\"jsonrpc\":\"2.0\",\"method\":\"tools/call\",\"params\":{\"name\":\"transfer_funds\",' || \
                        '\"arguments\":{\"account_id\":\"ACC-' || (s % 3) || '\",\"amount\":' || \
                        (1000 + (s % 7) * 1500) || '}}}' AS body \
                   FROM generate_series(1, $2) g, generate_series(1, $3) s) b",
    )
    .bind(&t)
    .bind(runs)
    .bind(steps)
    .execute(&pool)
    .await
    .unwrap();
    let job = start(&app, &key, &t, &c["candidate"], 1).await;
    let id = job["job_id"].as_str().unwrap();
    let done = finished(&app, &key, &t, id).await;
    assert_eq!(done["state"], "succeeded", "{done}");
    let r = &done["result"];
    assert_eq!(r["evaluated_runs"], runs);
    assert_eq!(r["evaluated_steps"], runs * steps);
    assert_eq!(r["unreadable_steps"], 0);
    assert!(r["would_refuse"]["steps"].as_u64().unwrap() > 0);
    // The bound is on the work, not on the time a machine takes (C-23 bounds
    // the window and the concurrency): one read of the window, one of each
    // run's history, and each run's bodies in one batch of its steps, never
    // a read per step. The time is the `backtest/window_2000x25` benchmark
    // (`benches/run_policy.rs`).
    let (runs, steps) = (runs as u64, steps as u64);
    assert_eq!(
        backtest::reads_of(id),
        Some(backtest::WindowReads {
            window: 1,
            histories: runs,
            body_batches: runs,
            largest_body_batch: steps,
            bodies: runs * steps,
        }),
        "the reads of a full window"
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_tenant_and_process_bounds_answer_429_and_a_dead_job_goes_stale(pool: PgPool) {
    let f = fixture();
    let c = case(
        &f,
        "backtest_cases",
        "sum_at_most_counterfactual_refused_step_does_not_count",
    );
    let st = state(&pool).await;
    let app = app(st);
    let (t, key) = tenant(&pool, "bt-bounds").await;
    let store = JobStore::new(
        brutor_gateway_core::services::cache::usage_state::store::StoreConn::standalone(
            redis().await,
        ),
    );
    let now = crate::common::db_now().unix_millis();
    // Four queued jobs of the tenant, held by a replica (no runner here).
    let mut held = Vec::new();
    for _ in 0..backtest::RUN_POLICY_BACKTEST_MAX_JOBS_PER_TENANT {
        let id = backtest::new_job_id();
        store
            .create(&t, &id, &sys(&t), "transfer-total", 7, now)
            .await
            .unwrap()
            .unwrap();
        held.push(id);
    }
    let body = json!({"ai_system_id": sys(&t), "definition": c["candidate"], "window_days": 7});
    let (s, h, detail) = send(&app, "POST", JOBS, &key, &t, Some(body.clone())).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS, "{detail}");
    assert_eq!(h["retry-after"], "5");
    // Another tenant is not held by this one's bound.
    let (t2, key2) = tenant(&pool, "bt-bounds-other").await;
    let body2 = json!({"ai_system_id": sys(&t2), "definition": c["candidate"], "window_days": 7});
    let (s, _, _) = send(&app, "POST", JOBS, &key2, &t2, Some(body2)).await;
    assert_eq!(s, StatusCode::ACCEPTED);
    // The replica that held them dies: no sign of life for 61 s.
    let mut conn = redis().await;
    for id in &held {
        let _: () = redis::cmd("HSET")
            .arg(format!("brutor:rpbacktest:{{{t}}}:job:{id}"))
            .arg("beat")
            .arg(now - 61_000)
            .query_async(&mut conn)
            .await
            .unwrap();
    }
    let (s, _, job) = send(&app, "POST", JOBS, &key, &t, Some(body.clone())).await;
    assert_eq!(s, StatusCode::ACCEPTED, "{job}");
    for id in &held {
        let (s, _, j) = send(&app, "GET", &format!("{JOBS}/{id}"), &key, &t, None).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(j["state"], "failed", "{j}");
        assert_eq!(j["error"]["code"], "backtest_failed");
        assert!(j["finished_at"].is_string() && j["result"].is_null());
    }
    // Every key the jobs wrote has a TTL. The job just accepted runs here
    // and, when it finishes, removes its own keys (the last member of
    // `active` takes the set with it): it is waited for, so the keys read
    // are the keys that stay, not ones it may delete between KEYS and TTL.
    let accepted = job["job_id"].as_str().expect("a job id");
    let done = finished(&app, &key, &t, accepted).await;
    assert_eq!(done["state"], "succeeded", "{done}");
    let keys: Vec<String> = redis::cmd("KEYS")
        .arg(format!("brutor:rpbacktest:{{{t}}}:*"))
        .query_async(&mut conn)
        .await
        .unwrap();
    assert!(!keys.is_empty());
    for k in keys {
        let ttl: i64 = redis::cmd("TTL")
            .arg(&k)
            .query_async(&mut conn)
            .await
            .unwrap();
        assert!(ttl > 0 && ttl <= 86_400, "{k} has TTL {ttl}");
    }
    // The process bound: every one of this process's 16 job slots taken.
    let slots = backtest::slots().jobs.clone();
    let taken = slots
        .clone()
        .acquire_many_owned(slots.available_permits() as u32)
        .await
        .unwrap();
    let (t3, key3) = tenant(&pool, "bt-bounds-proc").await;
    let body3 = json!({"ai_system_id": sys(&t3), "definition": c["candidate"], "window_days": 7});
    let (s, h, _) = send(&app, "POST", JOBS, &key3, &t3, Some(body3)).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(h["retry-after"], "5");
    drop(taken);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn cancel_not_found_and_not_finished(pool: PgPool) {
    let st = state(&pool).await;
    let app = app(st);
    let (t, key) = tenant(&pool, "bt-cancel").await;
    let (t2, key2) = tenant(&pool, "bt-cancel-other").await;
    let store = JobStore::new(
        brutor_gateway_core::services::cache::usage_state::store::StoreConn::standalone(
            redis().await,
        ),
    );
    let id = backtest::new_job_id();
    let now = crate::common::db_now().unix_millis();
    store
        .create(&t, &id, &sys(&t), "transfer-total", 7, now)
        .await
        .unwrap()
        .unwrap();
    let (s, _, body) = send(&app, "GET", &format!("{JOBS}/{id}/samples"), &key, &t, None).await;
    assert_eq!(s, StatusCode::CONFLICT);
    assert_eq!(body, json!({"detail": {"code": "backtest_not_finished"}}));
    let (s, _, job) = send(&app, "DELETE", &format!("{JOBS}/{id}"), &key, &t, None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(job["state"], "cancelled");
    assert!(job["finished_at"].is_string() && job["result"].is_null() && job["error"].is_null());
    // A finished job is returned as it is.
    let (_, _, again) = send(&app, "DELETE", &format!("{JOBS}/{id}"), &key, &t, None).await;
    assert_eq!(again, job);
    let (_, _, read) = send(&app, "GET", &format!("{JOBS}/{id}"), &key, &t, None).await;
    assert_eq!(read, job);
    let not_found = json!({"detail": {"code": "backtest_job_not_found"}});
    for (path, k, tt) in [
        (format!("{JOBS}/{id}"), &key2, &t2),
        (format!("{JOBS}/rpbj_UNKNOWN"), &key, &t),
        (format!("{JOBS}/{}", "x".repeat(65)), &key, &t),
        (format!("{JOBS}/bad%20id"), &key, &t),
    ] {
        for method in ["GET", "DELETE"] {
            let (s, _, b) = send(&app, method, &path, k, tt, None).await;
            assert_eq!(s, StatusCode::NOT_FOUND, "{method} {path}");
            assert_eq!(b, not_found);
        }
    }
    let (s, _, _) = send(
        &app,
        "GET",
        &format!("{JOBS}/{id}/samples"),
        &key2,
        &t2,
        None,
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND, "another tenant's samples");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_erased_or_redacted_body_is_an_unreadable_step(pool: PgPool) {
    let f = fixture();
    let c = case(
        &f,
        "backtest_cases",
        "sum_at_most_counterfactual_refused_step_does_not_count",
    );
    let st = state(&pool).await;
    let app = app(st);
    let (t, key) = tenant(&pool, "bt-erased").await;
    let dt = shift(&f);
    // The live policies named nothing: the history holds no inputs, so the
    // candidate reads every step's retained body. Run A's second body was
    // erased; run B's first was redacted after its digest was sealed.
    for (i, run) in c["runs"].as_array().unwrap().iter().enumerate() {
        let mut run = run.clone();
        for e in run["events"].as_array_mut().unwrap() {
            let args = e["inputs"].clone();
            e["inputs"] = json!({});
            e["_args"] = args;
        }
        let root = format!("{t}-{}", run["root_task_id"].as_str().unwrap());
        seed_run_row(
            &pool,
            &t,
            &root,
            run["started_at_ms"].as_i64().unwrap() + dt,
            0.0,
        )
        .await;
        let mut rows = Vec::new();
        for raw in run["events"].as_array().unwrap() {
            let mut e = event(raw, &root, dt);
            e.ai_system_id = sys(&t);
            let kept = match (i, e.seq) {
                (0, 2) => Kept::Erased,
                (1, 1) => Kept::Redacted,
                _ => Kept::Whole,
            };
            seed_log(
                &pool,
                &t,
                Log {
                    id: &e.proxy_log_id,
                    root: &root,
                    action: &e.action,
                    args: &args_of_inputs(&raw["_args"]),
                    at_ms: e.requested_at_ms,
                },
                kept,
            )
            .await;
            rows.push(RunEventRecord::of(&t, &root, &e, durable::SYNC));
        }
        durable::append_sync(&pool, &rows).await.unwrap();
    }
    let job = start(&app, &key, &t, &c["candidate"], 7).await;
    let done = finished(&app, &key, &t, job["job_id"].as_str().unwrap()).await;
    let r = &done["result"];
    // A: step 1 judged, step 2 unreadable, 3 and 4 rest on it. B: every step
    // rests on the redacted first.
    assert_eq!(r["unreadable_steps"], 5, "{r}");
    assert_eq!(r["evaluated_steps"], 6);
    assert_eq!(
        r["would_refuse"],
        json!({"steps": 0, "runs": 0}),
        "never a pass, never a guess"
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_invalid_start_is_a_coded_422(pool: PgPool) {
    let f = fixture();
    let c = case(
        &f,
        "backtest_cases",
        "sum_at_most_counterfactual_refused_step_does_not_count",
    );
    let st = state(&pool).await;
    let app = app(st);
    let (t, key) = tenant(&pool, "bt-422").await;
    let mut bad = c["candidate"].clone();
    bad["within"] = json!("P2D");
    let (s, _, b) = send(
        &app,
        "POST",
        JOBS,
        &key,
        &t,
        Some(json!({"ai_system_id": sys(&t), "definition": bad, "window_days": 7})),
    )
    .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(b["detail"]["code"], "run_policy_invalid", "{b}");
    assert!(!b["detail"]["problems"].as_array().unwrap().is_empty());
    for wd in [0, 31] {
        let (s, _, b) = send(
            &app,
            "POST",
            JOBS,
            &key,
            &t,
            Some(json!({"ai_system_id": sys(&t), "definition": c["candidate"], "window_days": wd})),
        )
        .await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(b["detail"]["code"], "backtest_window_invalid");
    }
    let (s, _, b) = send(&app, "POST", JOBS, &key, &t,
        Some(json!({"ai_system_id": sys(&t), "definition": c["candidate"], "window_days": 7, "x": 1}))).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(b["detail"]["code"], "backtest_request_invalid");
    let (s, _, b) = send(&app, "POST", JOBS, &key, &t,
        Some(json!({"ai_system_id": sys(&t), "policy_id": "other", "definition": c["candidate"], "window_days": 7}))).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(b["detail"]["code"], "backtest_policy_id_mismatch");
    // No credential: the tenant header alone is not one.
    let req = Request::builder()
        .method("POST")
        .uri(JOBS)
        .header("x-tenant-id", &t)
        .header("content-type", "application/json")
        .body(HttpBody::from("{}"))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(req).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
}

/// A proposal case's run: its row, history and calls.
async fn seed_observed(pool: &PgPool, t: &str, run: &Value, dt: i64) {
    let root = format!("{t}-{}", run["root_task_id"].as_str().unwrap());
    let started = run["started_at_ms"].as_i64().unwrap() + dt;
    seed_run_row(
        pool,
        t,
        &root,
        started,
        run["cost_cents"].as_f64().unwrap() / 100.0,
    )
    .await;
    let rows: Vec<RunEventRecord> = run["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            let mut ev = event(e, &root, dt);
            ev.ai_system_id = sys(t);
            RunEventRecord::of(t, &root, &ev, durable::SYNC)
        })
        .collect();
    if !rows.is_empty() {
        durable::append_sync(pool, &rows).await.unwrap();
    }
    for (i, call) in run["calls"].as_array().unwrap().iter().enumerate() {
        let call = call.as_str().unwrap();
        let id = format!("{root}-call-{i}");
        let at = started + i as i64;
        let (pt, server, cap, skill) = if let Some(rest) = call.strip_prefix("mcp:") {
            let (s, c) = rest.split_once('/').unwrap();
            ("mcp", Some(s.to_owned()), Some(c.to_owned()), None)
        } else if let Some(s) = call.strip_prefix("skill:") {
            ("skill", None, None, Some(s.to_owned()))
        } else if let Some(c) = call.strip_prefix("a2a:") {
            ("a2a", Some(c.to_owned()), None, None)
        } else {
            ("llm", None, None, None)
        };
        sqlx::query(
            "INSERT INTO proxy_logs \
             (id, tenant_id, timestamp, proxy_type, request_id, root_task_id, server_id, \
              mcp_method, mcp_capability_name, skill_id, success, guardrail_blocked, \
              argument_policy_denied, end_user_session_id, http_method, endpoint) \
             VALUES ($1, $2, to_timestamp($3 / 1000.0), $4, $1, $5, $6, $7, $8, $9, true, false, \
                     false, 'sess-1', 'POST', '/v1/proxy')",
        )
        .bind(&id)
        .bind(t)
        .bind(at as f64)
        .bind(pt)
        .bind(&root)
        .bind(server)
        .bind((pt == "mcp").then_some("tools/call"))
        .bind(cap)
        .bind(skill)
        .execute(pool)
        .await
        .unwrap();
    }
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_proposer_end_to_end(pool: PgPool) {
    let f = fixture();
    let st = state(&pool).await;
    let app = app(st);
    for name in [
        "tool_call_count_top_five_by_share",
        "cost_per_run_is_an_envelope_draft",
        "forty_nine_runs_is_not_enough",
        "other_metric_not_proposable",
    ] {
        let c = case(&f, "propose_cases", name);
        let (t, key) = tenant(&pool, "prop").await;
        let dt = shift(&f);
        for run in c["runs"].as_array().unwrap() {
            seed_observed(&pool, &t, run, dt).await;
        }
        let (s, _, got) = send(
            &app,
            "POST",
            "/v1/assurance/run-policies/propose",
            &key,
            &t,
            Some(
                json!({"ai_system_id": sys(&t), "metric_key": c["metric_key"],
                "window_days": c["window_days"], "margin": c["margin"]}),
            ),
        )
        .await;
        let e = &c["expect"];
        assert_eq!(
            s.as_u16(),
            e["status"].as_u64().unwrap() as u16,
            "{name}: {got}"
        );
        if s != StatusCode::OK {
            assert_eq!(got["detail"], e["detail"], "{name}");
            continue;
        }
        let mut want = e.clone();
        want.as_object_mut().unwrap().remove("status");
        if let Some(drafts) = want.get_mut("drafts").and_then(Value::as_array_mut) {
            for d in drafts {
                let o = d["backtest"].as_object_mut().unwrap();
                o.retain(|k, _| !k.starts_with('_'));
                o.insert("unreadable_steps".into(), json!(0));
            }
        }
        assert_eq!(got, want, "{name}");
    }
}

/// A contract of `sys` holding `policies` and the standard fact extractors.
async fn seed_contract(
    pool: &PgPool,
    t: &str,
    id: &str,
    version: i32,
    f: &Value,
    policies: &Value,
) {
    let mut closure = super::replay::closure(&sys(t), "autonomous", &[]);
    closure["composition"]["mcp_servers"] = json!(
        ["payments", "bank", "underwriter"]
            .iter()
            .map(|s| json!({"mcp_server_id": s, "virtual_server_id": null}))
            .collect::<Vec<_>>()
    );
    closure["run_policies"] = policies.clone();
    closure["fact_extractors"] = f["kind_cases"][0]["extractors"].clone();
    super::replay::seed_contract(pool, t, id, &sys(t), version, &closure).await;
}

/// Seed a replay case's recorded run: its steps (with their bodies) and,
/// when kept, its history.
async fn seed_recorded(pool: &PgPool, t: &str, root: &str, c: &Value, dt: i64) {
    let run = &c["recorded_run"];
    for s in run["steps"].as_array().unwrap() {
        let id = format!("{root}-{}", s["id"].as_str().unwrap());
        seed_log(
            pool,
            t,
            Log {
                id: &id,
                root,
                action: s["action"].as_str().unwrap(),
                args: &s["args"],
                at_ms: s["requested_at_ms"].as_i64().unwrap() + dt,
            },
            Kept::Whole,
        )
        .await;
        // The recorded prior-access fact, as the case gives it: `null` is a
        // recording that predates the fact (no `pre_action_state` at all).
        if let Some(fact) = s.get("protected_action") {
            sqlx::query("UPDATE proxy_logs SET pre_action_state = $2 WHERE id = $1")
                .bind(&id)
                .bind(
                    fact.as_bool()
                        .map(|b| json!({"kind": "run_step", "protected_action": b})),
                )
                .execute(pool)
                .await
                .unwrap();
        }
    }
    let rows: Vec<RunEventRecord> = run["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            let mut ev = event(e, root, dt);
            ev.ai_system_id = sys(t);
            RunEventRecord::of(t, root, &ev, durable::SYNC)
        })
        .collect();
    if !rows.is_empty() {
        durable::append_sync(pool, &rows).await.unwrap();
    }
}

fn keyring() -> brutor_gateway_core::services::encryption::EncryptionService {
    brutor_gateway_core::services::encryption::EncryptionService::new(
        "test-encryption-key-32-chars-ok!",
    )
}

async fn replay(pool: &PgPool, t: &str, contract: &Contract, root: &str) -> executor::CaseOutcome {
    executor::replay_case(
        pool,
        &keyring(),
        t,
        contract,
        "case-1",
        Some(root),
        &Trajectory {
            terminal_state: Some("completed".into()),
            policy_denial_count: Some(0),
            approval_request_count: Some(0),
        },
        false,
        "mock",
    )
    .await
    .unwrap()
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn replay_re_decides_the_contracts_run_policies(pool: PgPool) {
    let f = fixture();
    let dt = shift(&f);
    let (t, _) = tenant(&pool, "rp").await;
    // The candidate sum refuses step 3, and step 4 then passes.
    let c = case(
        &f,
        "replay_cases",
        "candidate_sum_denies_with_the_counterfactual",
    );
    seed_contract(&pool, &t, "ctr-rp", 1, &f, &c["closure_run_policies"]).await;
    let contract =
        brutor_gateway_core::services::replay::contract::load(&pool, &t, &sys(&t), "ctr-rp")
            .await
            .unwrap()
            .unwrap();
    let root = format!("{t}-root-1");
    seed_recorded(&pool, &t, &root, &c, dt).await;
    let one = replay(&pool, &t, &contract, &root).await;
    let two = replay(&pool, &t, &contract, &root).await;
    let (a, b) = (
        executor::case_results_json(std::slice::from_ref(&one)).to_string(),
        executor::case_results_json(&[two]).to_string(),
    );
    assert_eq!(a, b, "two replays of one case are byte-equal");
    let changed: Vec<(usize, String)> = one
        .changed_actions
        .iter()
        .map(|x| (x.index, format!("{:?}", x.verdict)))
        .collect();
    assert_eq!(
        changed,
        vec![(
            2,
            "Denied(\"run policy 'transfer-total': limit_reached\")".to_owned()
        )]
    );
    assert_eq!(one.run_policy_audit_hits, 0);
    assert_eq!(one.run_policy_history, None);

    // Audit and warn hits are counted and change nothing.
    let c = case(&f, "replay_cases", "audit_and_warn_hits_are_counted");
    seed_contract(&pool, &t, "ctr-audit", 2, &f, &c["closure_run_policies"]).await;
    let contract =
        brutor_gateway_core::services::replay::contract::load(&pool, &t, &sys(&t), "ctr-audit")
            .await
            .unwrap()
            .unwrap();
    let out = replay(&pool, &t, &contract, &root).await;
    assert_eq!(out.run_policy_audit_hits, 5);
    assert!(out.changed_actions.is_empty());

    // A run of a system that kept no history: judged against none.
    let c = case(
        &f,
        "replay_cases",
        "run_not_history_keeping_judged_against_an_empty_history",
    );
    seed_contract(&pool, &t, "ctr-none", 3, &f, &c["closure_run_policies"]).await;
    let contract =
        brutor_gateway_core::services::replay::contract::load(&pool, &t, &sys(&t), "ctr-none")
            .await
            .unwrap()
            .unwrap();
    let none_root = format!("{t}-root-none");
    seed_recorded(&pool, &t, &none_root, &c, dt).await;
    let out = replay(&pool, &t, &contract, &none_root).await;
    assert_eq!(out.run_policy_history, Some("none"));
    assert_eq!(
        format!("{:?}", out.changed_actions[0].verdict),
        "Denied(\"run policy 'one-wire-per-approval': no_enabling_event\")"
    );
    let j = executor::case_results_json(&[out]);
    assert_eq!(j[0]["run_policy_history"], "none");

    // A run whose history was kept and is gone fails the case.
    let lost_root = format!("{t}-root-lost");
    seed_recorded(&pool, &t, &lost_root, &c, dt).await;
    sqlx::query(
        "INSERT INTO run_policy_decisions (tenant_id, proxy_log_id, root_task_id, seq, \
         ai_system_id, policy_id, policy_version, kind, mode, verdict, reason, relied_on_seqs, \
         decided_at) \
         VALUES ($1, $2, $3, 1, $4, 'one-wire-per-approval', 1, 'once_per', 'enforce', 'pass', \
                 NULL, '{}', NOW())",
    )
    .bind(&t)
    .bind(format!("{lost_root}-log-00001"))
    .bind(&lost_root)
    .bind(sys(&t))
    .execute(&pool)
    .await
    .expect("seed run_policy_decisions");
    let out = replay(&pool, &t, &contract, &lost_root).await;
    assert_eq!(out.diff.verdict, "failed");
    assert_eq!(out.diff.reasons, vec![executor::HISTORY_LOST.to_owned()]);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn every_new_read_prepares_against_the_schema(pool: PgPool) {
    use sqlx::Executor as _;
    for sql in backtest::READS {
        pool.prepare(sqlx::SqlSafeStr::into_sql_str(*sql))
            .await
            .unwrap_or_else(|e| panic!("{sql}\n does not prepare: {e}"));
    }
}

/// A recorded step with no prior-access fact is unreadable
/// whatever the contract, the case result lists its seq in `unreadable_steps`
/// (a list), and the case fails with the contract's text.
#[sqlx::test(migrations = "./tests/migrations")]
async fn replay_fails_a_step_without_the_recorded_prior_access_fact(pool: PgPool) {
    let f = fixture();
    let dt = shift(&f);
    let (t, _) = tenant(&pool, "rp-unreadable").await;
    let c = case(
        &f,
        "replay_cases",
        "step_without_the_recorded_prior_access_fact_is_unreadable_and_fails",
    );
    seed_contract(&pool, &t, "ctr-rp", 1, &f, &c["closure_run_policies"]).await;
    let contract =
        brutor_gateway_core::services::replay::contract::load(&pool, &t, &sys(&t), "ctr-rp")
            .await
            .unwrap()
            .unwrap();
    let root = format!("{t}-root-1");
    seed_recorded(&pool, &t, &root, &c, dt).await;
    let out = replay(&pool, &t, &contract, &root).await;
    let expect = &c["expect"];
    assert_eq!(expect["failed"], true);
    assert_eq!(
        serde_json::json!(out.unreadable_steps),
        expect["unreadable_steps"],
        "{:?}",
        out.diff.reasons
    );
    assert_eq!(out.diff.verdict, "failed", "never a pass");
    assert_eq!(
        out.diff.reasons,
        vec![expect["message"].as_str().unwrap().to_owned()]
    );
    let results = executor::case_results_json(std::slice::from_ref(&out));
    assert_eq!(results[0]["unreadable_steps"], expect["unreadable_steps"]);
}
