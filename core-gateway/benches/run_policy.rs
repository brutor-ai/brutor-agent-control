// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Run-policy and run-history benchmarks.
//!
//! Pure (always):
//! * `skip`: a step no policy applies to (the set lookup only);
//! * `judge_1024_tiered`: `judge_step` with 50 policies of 3 correlated
//!   pairs over a full hot window (1 024 events) plus their summaries.
//!
//! Against a real Redis (`BENCH_REDIS_URL`) and Postgres
//! (`BENCH_DATABASE_URL`, a throwaway database migrated to the gateway's
//! schema, e.g. a copy of the test template built from
//! `tests/migrations/00000000000000_schema.sql`):
//! * `read_tiered`: one read of the lists and the summaries; `read_hot`: the
//!   same lists alone (the tiered read's budget is over it);
//! * `compact_256`: one compaction pass of 256 events into 50 clauses;
//! * `durable_append`, `durable_complete`: one synchronous commit each;
//! * `backfill_100k`, `rebuild_100k`: a clause backfill and a cold rebuild
//!   of a 100 000-event run whose steps answered; `rebuild_100k_pending`:
//!   the same run with every event still pending (all hot; no budget);
//! * `backtest/window_2000x25`: one backtest job over a full window (C-23's
//!   2 000 runs) of 25 transfers each, from its start to its result, as the
//!   backtest route starts it (`run_policy::backtest::start_job`), the
//!   fixture's `sum_at_most` candidate. Its reads are pinned by the
//!   integration test `a_full_window_is_backtested_within_its_bound`; its
//!   time is measured here.
//!
//! The datastore groups run only when their variable is set; each says so
//! on stderr when it is not.

use std::collections::BTreeMap;
use std::time::Duration;

use criterion::{Criterion, criterion_group, criterion_main};
use serde_json::{Value, json};

use brutor_gateway_core::services::run_facts::{Extractor, FactsKey, FactsKeys};
use brutor_gateway_core::services::run_history::{
    self, AppendPlan, ClauseRead, Decision, FactsState, HistoryStore, Phase, Provenance, ReadPlan,
    RunEvent, RunHistory, RunRef, Scalar, State,
};
use brutor_gateway_core::services::run_history_durable::{self as durable, RunEventRecord, SYNC};
use brutor_gateway_core::services::run_policy::{
    self, CompiledPolicy, CompiledSet, HistoryState, StepCtx, StoredPolicy,
};

const NOW: i64 = 1_796_126_400_000;

fn keys() -> FactsKeys {
    FactsKeys::single(FactsKey::from_bytes("bench", [9u8; 32]))
}

/// 50 policies over 10 actions, each correlated on three arguments, every
/// kind, half with a window.
fn policies() -> Vec<CompiledPolicy> {
    let exs: Vec<Extractor> = Vec::new();
    (0..50)
        .map(|i| {
            let ev = format!("mcp:bench/tool_{}", i % 10);
            let pairs = json!([
                {"event_input": "/a", "action_arg": "/a"},
                {"event_input": "/b", "action_arg": "/b", "sensitive": true},
                {"event_input": "/c", "action_arg": "/c"}
            ]);
            let mut rule = json!({
                "id": format!("policy-{i:02}"), "applies_to": {"action": "mcp:bench/step"},
                "event": {"action": ev, "phase": "request"}, "correlate": pairs,
                "effect": "deny", "mode": "enforce",
            });
            match i % 3 {
                0 => rule["kind"] = json!("requires"),
                1 => rule["kind"] = json!("forbids_after"),
                _ => {
                    rule["kind"] = json!("at_most");
                    rule["n"] = json!(1000);
                }
            }
            if i % 2 == 0 {
                rule["within"] = json!("PT1H");
            }
            run_policy::compile(
                &StoredPolicy::from_rule(&rule, 1, true),
                &exs,
                &[],
                "sys",
                &keys(),
                &Default::default(),
            )
            .unwrap()
        })
        .collect()
}

fn args(i: u32) -> Value {
    json!({"a": format!("a{}", i % 7), "b": format!("b{}", i % 5), "c": i % 3})
}

fn events(n: u32, from: u32) -> Vec<RunEvent> {
    let k = keys();
    (from..from + n)
        .map(|i| {
            let a = args(i);
            let mut inputs = BTreeMap::new();
            inputs.insert("/a".into(), Scalar::Str(a["a"].as_str().unwrap().into()));
            inputs.insert(
                "/b".into(),
                k.seal(&Scalar::Str(a["b"].as_str().unwrap().into()))
                    .unwrap(),
            );
            inputs.insert("/c".into(), Scalar::Int(a["c"].as_i64().unwrap()));
            let kid = brutor_gateway_core::services::run_facts::hmac_kid(&inputs, &k);
            RunEvent {
                seq: i,
                action: format!("mcp:bench/tool_{}", i % 10),
                ai_system_id: "sys".into(),
                decision: Decision::Allowed,
                phase: Phase::Request,
                state: State::Final,
                provenance: Provenance::GatewayObserved,
                requested_at_ms: NOW - i64::from(from + n - i) * 1000,
                completed_at_ms: Some(NOW - i64::from(from + n - i) * 1000 + 10),
                inputs,
                facts: BTreeMap::new(),
                facts_state: FactsState::None,
                proxy_log_id: format!("log-{i}"),
                inputs_hmac_kid: kid,
                facts_hmac_kid: None,
                final_reason: None,
                activation_ids: Vec::new(),
            }
        })
        .collect()
}

fn pure(c: &mut Criterion) {
    let pols = policies();
    let refs: Vec<&CompiledPolicy> = pols.iter().collect();
    let k = keys();
    let set = CompiledSet::compile(
        "t",
        "sys",
        &[],
        Vec::new(),
        Vec::new(),
        &[],
        &k,
        &Default::default(),
        0,
    );
    c.bench_function("skip", |b| {
        b.iter(|| std::hint::black_box(set.applicable("mcp:bench/other").unwrap().is_empty()))
    });
    // 4 096 events: the newest 1 024 hot, the rest folded.
    let all = events(4096, 1);
    let clauses: Vec<(&CompiledPolicy, &str)> = pols.iter().map(|p| (p, "sys")).collect();
    let t = run_history::tiers(&all, 4096 - 1024, &clauses, i64::MIN).unwrap();
    let step_args = args(3);
    let history = RunHistory {
        hot: t.hot.clone(),
        summaries: pols
            .iter()
            .map(|p| {
                let ck = run_policy::step_ckeys(
                    p,
                    &brutor_gateway_core::services::run_policy::StepCtx {
                        action: &p.applies_to,
                        ai_system_id: &p.ai_system_id,
                        args: Some(&step_args),
                        now_ms: 0,
                        keys: &k,
                        records: brutor_gateway_core::services::run_policy::RecordKeys {
                            keys:
                                &brutor_gateway_core::services::record_id::UnavailableRecordIdKeys,
                            tenant_id: "default",
                        },
                        live: &[],
                    },
                );
                (p.cfp.clone(), ClauseRead::of(&t.summaries[&p.cfp], &ck))
            })
            .collect(),
        compacted_through: t.compacted_through,
        ..RunHistory::default()
    };
    let ctx = StepCtx {
        action: "mcp:bench/step",
        ai_system_id: "sys",
        args: Some(&step_args),
        now_ms: NOW,
        keys: &k,
        records: brutor_gateway_core::services::run_policy::RecordKeys {
            keys: &brutor_gateway_core::services::record_id::UnavailableRecordIdKeys,
            tenant_id: "default",
        },
        live: &[],
    };
    c.bench_function("judge_1024_tiered", |b| {
        b.iter(|| {
            std::hint::black_box(run_policy::judge_step(
                &ctx,
                &history,
                &refs,
                HistoryState::Ok,
            ))
        })
    });
    // The p99 over single calls, against the 1 ms budget.
    let mut samples: Vec<Duration> = (0..2000)
        .map(|_| {
            let s = std::time::Instant::now();
            std::hint::black_box(run_policy::judge_step(
                &ctx,
                &history,
                &refs,
                HistoryState::Ok,
            ));
            s.elapsed()
        })
        .collect();
    samples.sort();
    eprintln!(
        "judge_1024_tiered p99: {:?} (budget 1 ms)",
        samples[samples.len() * 99 / 100]
    );
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap()
}

async fn redis() -> Option<redis::aio::ConnectionManager> {
    let url = std::env::var("BENCH_REDIS_URL").ok()?;
    let client = redis::Client::open(url.as_str()).ok()?;
    Some(
        redis::aio::ConnectionManager::new(client)
            .await
            .expect("BENCH_REDIS_URL answers"),
    )
}

async fn postgres() -> Option<sqlx::PgPool> {
    let url = std::env::var("BENCH_DATABASE_URL").ok()?;
    let pool = sqlx::PgPool::connect(&url)
        .await
        .expect("BENCH_DATABASE_URL answers");
    Some(pool)
}

fn fresh_run() -> RunRef {
    RunRef::new(format!("bench-{}", uuid::Uuid::new_v4().simple()), "root")
}

async fn fill(store: &HistoryStore, run: &RunRef, evs: &[RunEvent]) {
    for chunk in evs.chunks(64) {
        let plan = AppendPlan {
            events: chunk.to_vec(),
            read_set: BTreeMap::new(),
            epoch: None,
            policy_applies: false,
        };
        store.append(run, "bench:epoch", &plan).await.unwrap();
    }
}

fn datastores(c: &mut Criterion) {
    let rt = runtime();
    let pols = policies();
    let refs: Vec<&CompiledPolicy> = pols.iter().collect();
    let k = keys();
    let Some(conn) = rt.block_on(redis()) else {
        eprintln!(
            "SKIPPED: read_tiered, compact_256, backfill_100k, rebuild_100k (set BENCH_REDIS_URL)"
        );
        return;
    };
    let store = HistoryStore::new(
        brutor_gateway_core::services::cache::usage_state::store::StoreConn::standalone(conn),
    );
    // read_tiered: a run past the window, compacted, then one read.
    let run = fresh_run();
    rt.block_on(async {
        fill(&store, &run, &events(2048, 1)).await;
        while store.compact(&run, &refs, i64::MIN).await.unwrap() > 0 {}
    });
    let step_args = args(3);
    let app: Vec<&CompiledPolicy> = refs.clone();
    let plan = ReadPlan {
        actions: CompiledSet::referenced_actions(&app),
        clauses: app
            .iter()
            .map(|p| {
                (
                    p.cfp.clone(),
                    p.kind,
                    run_policy::step_ckeys(
                        p,
                        &brutor_gateway_core::services::run_policy::StepCtx {
                            action: &p.applies_to,
                            ai_system_id: &p.ai_system_id,
                            args: Some(&step_args),
                            now_ms: 0,
                            keys: &k,
                            records: brutor_gateway_core::services::run_policy::RecordKeys {
                                keys: &brutor_gateway_core::services::record_id::UnavailableRecordIdKeys,
                                tenant_id: "default",
                            },
                            live: &[],
                        },
                    ),
                )
            })
            .collect(),
    };
    c.bench_function("read_tiered", |b| {
        b.iter(|| rt.block_on(store.read(&run, "bench:epoch", &plan)).unwrap())
    });
    // read_hot: the same lists without the summaries, the base the tiered
    // read's budget is measured over (`read_tiered` - `read_hot` <= 0.3 ms).
    let hot_plan = ReadPlan {
        actions: plan.actions.clone(),
        clauses: Vec::new(),
    };
    c.bench_function("read_hot", |b| {
        b.iter(|| {
            rt.block_on(store.read(&run, "bench:epoch", &hot_plan))
                .unwrap()
        })
    });
    // compact_256: a window of 1 024 plus 256 to fold, re-filled per pass.
    let mut group = c.benchmark_group("history");
    group.sample_size(20);
    group.bench_function("compact_256", |b| {
        b.iter_batched(
            || {
                let run = fresh_run();
                rt.block_on(fill(&store, &run, &events(1024 + 256, 1)));
                run
            },
            |run| rt.block_on(store.compact(&run, &refs, i64::MIN)).unwrap(),
            criterion::BatchSize::PerIteration,
        )
    });
    // complete: one dispatched step's outcome on a run with a full window
    // (the reply path's one round trip), the append outside the timing.
    group.bench_function("complete", |b| {
        let mut run = fresh_run();
        rt.block_on(fill(&store, &run, &events(1024, 1)));
        let mut added = 0u32;
        let epoch_key = "bench:epoch";
        b.iter_custom(|iters| {
            let mut total = Duration::ZERO;
            for _ in 0..iters {
                // Below the hard bound: a fresh full window now and then.
                added += 1;
                if added > 2_000 {
                    run = fresh_run();
                    rt.block_on(fill(&store, &run, &events(1024, 1)));
                    added = 0;
                }
                let mut e = events(1, 1).remove(0);
                e.state = State::Pending;
                e.completed_at_ms = None;
                let plan = brutor_gateway_core::services::run_history::AppendPlan {
                    events: vec![e],
                    read_set: BTreeMap::new(),
                    epoch: None,
                    policy_applies: false,
                };
                let first = match rt.block_on(store.append(&run, epoch_key, &plan)).unwrap() {
                    brutor_gateway_core::services::run_history::Appended::Stored {
                        first_seq,
                        ..
                    } => first_seq,
                    other => panic!("append {other:?}"),
                };
                let step = plan.stored(&run, first, false).remove(0);
                let mut done = step.event().clone();
                done.state = State::Final;
                done.phase = Phase::Response;
                done.completed_at_ms = Some(NOW);
                let t = std::time::Instant::now();
                rt.block_on(store.complete(step, &done)).unwrap();
                total += t.elapsed();
            }
            total
        })
    });
    let Some(pool) = rt.block_on(postgres()) else {
        eprintln!(
            "SKIPPED: durable_append, durable_complete, backfill_100k, rebuild_100k (set BENCH_DATABASE_URL)"
        );
        return;
    };
    let mut seq = 0i32;
    let tenant = format!("bench-{}", uuid::Uuid::new_v4().simple());
    group.bench_function("durable_append", |b| {
        b.iter(|| {
            seq += 1;
            let mut e = events(1, 1).remove(0);
            e.seq = seq as u32;
            e.state = State::Pending;
            let row = RunEventRecord::of(&tenant, "durable", &e, SYNC);
            rt.block_on(durable::append_sync(&pool, &[row])).unwrap()
        })
    });
    group.bench_function("durable_complete", |b| {
        b.iter(|| {
            let e = events(1, 1).remove(0);
            let row = RunEventRecord::of(&tenant, "durable", &e, SYNC);
            rt.block_on(durable::complete_sync(&pool, std::slice::from_ref(&row)))
                .unwrap()
        })
    });
    // A 100 000-event run, durable, for the backfill and the rebuild: its
    // steps answered (`response`), as a run's events are once their
    // outcomes are recorded. (An allowed event still at `request` is
    // pending, and every pending event stays hot: `rebuild_100k_pending`.)
    let seed = |run: &RunRef, phase: Phase| {
        let rows: Vec<RunEventRecord> = events(100_000, 1)
            .into_iter()
            .map(|mut e| {
                e.phase = phase;
                RunEventRecord::of(&run.tenant_id, &run.root_task_id, &e, SYNC)
            })
            .collect();
        rt.block_on(async {
            // Seeding only: chunks small enough to commit within the deadline.
            for chunk in rows.chunks(100) {
                durable::append_sync(&pool, chunk).await.unwrap();
            }
        });
    };
    let big = RunRef::new(tenant.clone(), "big");
    seed(&big, Phase::Response);
    let pending = RunRef::new(tenant.clone(), "big-pending");
    seed(&pending, Phase::Request);
    group.sample_size(10);
    group.measurement_time(Duration::from_secs(30));
    group.bench_function("rebuild_100k", |b| {
        b.iter(|| {
            rt.block_on(store.rebuild(&pool, &big, &refs, &[], NOW))
                .unwrap()
        })
    });
    // Every one of the 100 000 still pending: all of them hot (no budget;
    // a run's outcomes complete its events).
    group.bench_function("rebuild_100k_pending", |b| {
        b.iter(|| {
            rt.block_on(store.rebuild(&pool, &pending, &refs, &[], NOW))
                .unwrap()
        })
    });
    // backfill_100k: one clause behind everything that was folded.
    let extra = {
        let rule = json!({"id": "late", "kind": "forbids_after", "applies_to": {"action": "mcp:bench/step"},
            "event": {"action": "mcp:bench/tool_1", "phase": "request"},
            "correlate": {"event_input": "/a", "action_arg": "/a"}, "effect": "deny", "mode": "enforce"});
        run_policy::compile(
            &StoredPolicy::from_rule(&rule, 1, true),
            &[],
            &[],
            "sys",
            &k,
            &Default::default(),
        )
        .unwrap()
    };
    let mut with_extra = refs.clone();
    with_extra.push(&extra);
    group.bench_function("backfill_100k", |b| {
        b.iter_batched(
            || {
                rt.block_on(store.rebuild(&pool, &big, &refs, &[], NOW))
                    .unwrap()
            },
            |_| {
                rt.block_on(store.backfill(
                    &pool,
                    &big,
                    &with_extra,
                    std::slice::from_ref(&extra.cfp),
                    &[],
                    NOW,
                ))
                .unwrap()
            },
            criterion::BatchSize::PerIteration,
        )
    });
    group.finish();
}

const FIXTURE: &str = include_str!("../tests/fixtures/run_policy_complete_cases.json");

/// A tenant of its own with its AI System (`<tenant>-sys`) and the fixture's
/// fact extractors, and a full window of `runs` runs of `steps` transfers,
/// each with its retained body: the integration test's window.
async fn seed_window(
    pool: &sqlx::PgPool,
    fixture: &Value,
    runs: i32,
    steps: i32,
) -> (String, String) {
    let t = format!("bench-bt-{}", uuid::Uuid::new_v4().simple());
    let sys = format!("{t}-sys");
    sqlx::query(
        "INSERT INTO tenants (id, name, display_name, primary_contact_email, \
         is_active, is_default, is_trial, suspended, features, settings) \
         VALUES ($1, $1, $1, 'admin@bench.local', true, false, false, false, '{}'::json, '{}'::json)",
    )
    .bind(&t)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO resource_groups (id, tenant_id, hierarchy_level, inherit_from_parent, name, \
         is_active, is_system) VALUES ($1, $2, 0, false, $1, true, false)",
    )
    .bind(&sys)
    .bind(&t)
    .execute(pool)
    .await
    .unwrap();
    for (i, e) in fixture["kind_cases"][0]["extractors"]
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
    {
        sqlx::query(
            "INSERT INTO run_fact_extractors (id, tenant_id, group_id, name, action, phase, facts) \
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(format!("rfx_{t}_{i}"))
        .bind(&t)
        .bind(&sys)
        .bind(format!("extractor-{i}"))
        .bind(e["action"].as_str().unwrap())
        .bind(e["phase"].as_str().unwrap())
        .bind(&e["facts"])
        .execute(pool)
        .await
        .unwrap();
    }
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
    .bind(&sys)
    .bind(runs)
    .execute(pool)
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
    .bind(&sys)
    .bind(runs)
    .bind(steps)
    .execute(pool)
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
    .execute(pool)
    .await
    .unwrap();
    (t, sys)
}

fn backtest_window(c: &mut Criterion) {
    use brutor_gateway_core::services::encryption::EncryptionService;
    use brutor_gateway_core::services::run_facts;
    use brutor_gateway_core::services::run_policy::backtest::{self, JobSpec, JobStore};

    let rt = runtime();
    let (Some(conn), Some(pool)) = (rt.block_on(redis()), rt.block_on(postgres())) else {
        eprintln!("SKIPPED: backtest/window_2000x25 (set BENCH_REDIS_URL and BENCH_DATABASE_URL)");
        return;
    };
    let fixture: Value = serde_json::from_str(FIXTURE).unwrap();
    let definition = fixture["backtest_cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "sum_at_most_counterfactual_refused_step_does_not_count")
        .unwrap()["candidate"]
        .clone();
    let (runs, steps) = (2000, 25);
    let (tenant, sys) = rt.block_on(seed_window(&pool, &fixture, runs, steps));
    let encryption = EncryptionService::new("bench-backtest-master-key-of-32-chars!!");
    let keys = run_facts::facts_keys(&encryption, &tenant).unwrap();
    let provenances = run_policy::Provenances::community();
    let (extractors, cards) = rt
        .block_on(backtest::system_terms(
            &pool,
            &tenant,
            &sys,
            provenances.as_slice(),
        ))
        .unwrap();
    let candidate = backtest::candidate(
        &definition,
        &extractors,
        provenances.as_slice(),
        &sys,
        &keys,
        &cards,
    )
    .unwrap();
    let store = JobStore::new(
        brutor_gateway_core::services::cache::usage_state::store::StoreConn::standalone(conn),
    );

    let mut group = c.benchmark_group("backtest");
    group.sample_size(10);
    group.measurement_time(Duration::from_secs(120));
    group.bench_function("window_2000x25", |b| {
        b.iter(|| {
            rt.block_on(async {
                let spec = JobSpec {
                    tenant_id: tenant.clone(),
                    job_id: backtest::new_job_id(),
                    ai_system_id: sys.clone(),
                    window_days: 1,
                    candidate: candidate.clone(),
                    keys: keys.clone(),
                    encryption: encryption.clone(),
                };
                let id = spec.job_id.clone();
                backtest::start_job(
                    &store,
                    &pool,
                    spec,
                    brutor_gateway_core::services::tenant_limits::Shares::unlimited(),
                )
                .await
                .expect("the job starts");
                // The job runs on its own task; its end is in the store.
                let mut tick = tokio::time::interval(Duration::from_millis(20));
                loop {
                    tick.tick().await;
                    let job = store.get(&tenant, &id).await.unwrap().expect("the job");
                    match job["state"].as_str() {
                        Some("queued" | "running") => continue,
                        Some("succeeded") => {
                            assert_eq!(job["result"]["evaluated_steps"], runs * steps);
                            return;
                        }
                        other => panic!("the job ended {other:?}: {job}"),
                    }
                }
            })
        })
    });
    group.finish();
}

criterion_group!(benches, pure, datastores, backtest_window);
criterion_main!(benches);
