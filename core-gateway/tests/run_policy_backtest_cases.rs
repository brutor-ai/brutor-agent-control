// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The shared fixture's backtest, replay and propose cases, decided by the
//! gateway's own backtest, replay re-decision and proposer, in memory.
//!
//! A recorded step's retained request body is the step's `step_args` when
//! the case writes them, else the arguments its recorded inputs name (each
//! pointer's value at its place): the case's recording is the body the
//! gateway captured. The end-to-end path over Postgres and Redis is
//! `tests/integration/run_policy_backtest.rs`.

use std::collections::BTreeMap;

use brutor_gateway_core::services::record_id::{FixedRecordIdKeys, RecordIdKey};
use brutor_gateway_core::services::replay::executor::{
    self, ActionVerdict, HISTORY_LOST, ReplayStep,
};
use brutor_gateway_core::services::run_facts::{Extractor, FactsKey, FactsKeys};
use brutor_gateway_core::services::run_history::{
    Decision, FactsState, Phase, Provenance, RunEvent, Scalar, State,
};
use brutor_gateway_core::services::run_policy::backtest::{
    self, Body, Judging, ReplayHistory, RunRead, Sample,
};
use brutor_gateway_core::services::run_policy::propose::{self, ObservedRun};
use brutor_gateway_core::services::run_policy::{CompiledSet, RecordKeys};
use serde_json::{Value, json};

const FIXTURE: &str = include_str!("fixtures/run_policy_complete_cases.json");

fn fixture() -> Value {
    serde_json::from_str(FIXTURE).expect("the fixture is JSON")
}

fn cases<'a>(f: &'a Value, name: &str) -> &'a Vec<Value> {
    let c = f[name].as_array().expect("a list of cases");
    assert!(!c.is_empty(), "{name} is empty");
    c
}

fn facts_keys(f: &Value) -> FactsKeys {
    let mut k = [0u8; 32];
    hex::decode_to_slice(f["constants"]["facts_key_hex"].as_str().unwrap(), &mut k).unwrap();
    FactsKeys::single(FactsKey::from_bytes("fixture", k))
}

/// The fixture's record-id keyring: the versions available unless stated,
/// named by their keyring key ids; the newest seals.
fn record_keys(f: &Value) -> FixedRecordIdKeys {
    let all = &f["constants"]["record_id_keys"]["versions"];
    let avail: Vec<String> = f["constants"]["record_id_keys"]["available_unless_stated"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect();
    let keys = avail
        .iter()
        .map(|kid| {
            let mut k = [0u8; 32];
            hex::decode_to_slice(all[kid.as_str()].as_str().unwrap(), &mut k).unwrap();
            RecordIdKey::new(kid, k).unwrap()
        })
        .collect();
    FixedRecordIdKeys::new(keys, avail.last().map_or("", String::as_str))
}

fn extractors(f: &Value) -> Vec<Extractor> {
    cases(f, "kind_cases")[0]["extractors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| Extractor::from_json(e).expect("an extractor"))
        .collect()
}

fn cards(c: &Value) -> BTreeMap<String, String> {
    c["cards"]
        .as_object()
        .map(|o| {
            o.iter()
                .map(|(k, v)| (k.clone(), v.as_str().unwrap().to_owned()))
                .collect()
        })
        .unwrap_or_default()
}

fn scalars(m: &Value) -> BTreeMap<String, Scalar> {
    m.as_object()
        .map(|o| {
            o.iter()
                .map(|(k, v)| (k.clone(), Scalar::from_json(v).expect("a recorded value")))
                .collect()
        })
        .unwrap_or_default()
}

fn event(v: &Value) -> RunEvent {
    RunEvent {
        seq: v["seq"].as_u64().unwrap() as u32,
        action: v["action"].as_str().unwrap().into(),
        ai_system_id: v["ai_system_id"].as_str().unwrap().into(),
        decision: Decision::parse(v["decision"].as_str().unwrap()).unwrap(),
        phase: Phase::parse(v["phase"].as_str().unwrap()).unwrap(),
        state: State::parse(v["state"].as_str().unwrap()).unwrap(),
        provenance: Provenance::parse(v["provenance"].as_str().unwrap()).unwrap(),
        requested_at_ms: v["requested_at_ms"].as_i64().unwrap(),
        completed_at_ms: v["completed_at_ms"].as_i64(),
        inputs: scalars(&v["inputs"]),
        facts: scalars(&v["facts"]),
        facts_state: FactsState::parse(v["facts_state"].as_str().unwrap()).unwrap(),
        proxy_log_id: v["proxy_log_id"].as_str().unwrap().into(),
        inputs_hmac_kid: None,
        facts_hmac_kid: None,
        final_reason: None,
        activation_ids: Vec::new(),
    }
}

/// The arguments a recording names: each input pointer's value at its place.
fn args_of_inputs(inputs: &Value) -> Value {
    let mut out = json!({});
    for (ptr, v) in inputs.as_object().into_iter().flatten() {
        let mut at = &mut out;
        let tokens: Vec<&str> = ptr.trim_start_matches('/').split('/').collect();
        for (i, t) in tokens.iter().enumerate() {
            if i + 1 == tokens.len() {
                at[*t] = v.clone();
            } else {
                if at.get(*t).is_none() {
                    at[*t] = json!({});
                }
                at = at.get_mut(*t).unwrap();
            }
        }
    }
    out
}

/// A run's bodies by seq.
fn run_bodies(run: &Value) -> BTreeMap<u32, Body> {
    let step_args = run.get("step_args").and_then(Value::as_object);
    let gone: Vec<u64> = run
        .get("unreadable_steps")
        .and_then(Value::as_array)
        .map(|a| a.iter().map(|s| s.as_u64().unwrap()).collect())
        .unwrap_or_default();
    run["events"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|e| {
            let seq = e["seq"].as_u64().unwrap() as u32;
            if gone.contains(&u64::from(seq)) {
                return (seq, Body::Unreadable);
            }
            let args = step_args
                .and_then(|a| a.get(&seq.to_string()))
                .cloned()
                .unwrap_or_else(|| args_of_inputs(&e["inputs"]));
            (seq, Body::Args(Some(args)))
        })
        .collect()
}

/// The window's runs, newest first, as the backtest selects them.
fn window(c: &Value) -> (Vec<&Value>, bool) {
    let now = c["now_ms"].as_i64().unwrap();
    let since = now - c["window_days"].as_i64().unwrap() * 86_400_000;
    let mut runs: Vec<&Value> = c["runs"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| {
            let t = r["started_at_ms"].as_i64().unwrap();
            t >= since && t <= now
        })
        .collect();
    runs.sort_by(|a, b| {
        b["started_at_ms"]
            .as_i64()
            .cmp(&a["started_at_ms"].as_i64())
            .then_with(|| b["root_task_id"].as_str().cmp(&a["root_task_id"].as_str()))
    });
    let truncated = runs.len() > backtest::RUN_POLICY_BACKTEST_MAX_RUNS;
    runs.truncate(backtest::RUN_POLICY_BACKTEST_MAX_RUNS);
    (runs, truncated)
}

fn read(run: &Value) -> RunRead {
    match run["history"].as_str().unwrap() {
        "ok" => RunRead::Events(
            run["events"]
                .as_array()
                .unwrap()
                .iter()
                .map(event)
                .collect(),
        ),
        _ => RunRead::Unreadable,
    }
}

/// Backtest `runs` under `j`: the result body and every refused step.
fn run_backtest(
    j: &Judging<'_>,
    sys: &str,
    window_days: i64,
    runs: &[&Value],
    truncated: bool,
) -> (Value, Vec<Sample>) {
    let mut all = Vec::new();
    let mut tally = backtest::Tally::new(&j.policies[0].id, window_days, truncated);
    for r in runs {
        let bodies = run_bodies(r);
        match read(r) {
            RunRead::Unreadable => tally.add_unreadable(),
            RunRead::Events(events) => {
                let mut body =
                    |e: &RunEvent| bodies.get(&e.seq).cloned().unwrap_or(Body::Unreadable);
                let t = backtest::backtest_run(
                    j,
                    sys,
                    r["root_task_id"].as_str().unwrap(),
                    &events,
                    &mut body,
                )
                .expect("the run folds");
                tally.add(&t).expect("within the bound");
                all.extend(t.refused);
            }
        }
    }
    (tally.result(), all)
}

fn strip_aids(mut v: Value) -> Value {
    if let Some(o) = v.as_object_mut() {
        o.retain(|k, _| !k.starts_with('_') && k != "console_sentence");
    }
    v
}

#[test]
fn backtest_cases() {
    let f = fixture();
    let fk = facts_keys(&f);
    let exs = extractors(&f);
    let none = record_keys(&f);
    let tenant = f["constants"]["tenant"].as_str().unwrap();
    for c in cases(&f, "backtest_cases") {
        let name = c["name"].as_str().unwrap();
        let sys = c["ai_system_id"].as_str().unwrap();
        let cand = backtest::candidate(&c["candidate"], &exs, &[], sys, &fk, &cards(c))
            .unwrap_or_else(|d| panic!("{name}: the candidate is refused: {d}"));
        let j = Judging {
            policies: vec![&cand],
            keys: &fk,
            records: RecordKeys {
                keys: &none,
                tenant_id: tenant,
            },
        };
        let (runs, truncated) = window(c);
        let wd = c["window_days"].as_i64().unwrap();
        let (result, all) = run_backtest(&j, sys, wd, &runs, truncated);
        assert_eq!(result, strip_aids(c["expect"].clone()), "{name}: result");
        // The job's final view: its result and its progress.
        let job = &c["expect_job"];
        assert_eq!(result, job["result"], "{name}: the job's result");
        assert_eq!(job["state"], "succeeded");
        assert_eq!(
            job["progress"]["runs_total"],
            json!(runs.len()),
            "{name}: runs_total"
        );
        assert_eq!(
            job["progress"]["runs_done"],
            json!(runs.len()),
            "{name}: runs_done"
        );
        // Every refused step, in the samples route's order, and its pages.
        let all: Vec<Value> = all.iter().map(Sample::to_json).collect();
        let es = &c["expect_samples"];
        assert_eq!(
            Value::from(all.clone()),
            es["all"],
            "{name}: every refused step"
        );
        let limit = es["page_limit"].as_u64().unwrap() as usize;
        let pages: Vec<&[Value]> = if all.is_empty() {
            vec![&[]]
        } else {
            all.chunks(limit).collect()
        };
        let want = es["pages"].as_array().unwrap();
        assert_eq!(pages.len(), want.len(), "{name}: page count");
        for (i, (got, w)) in pages.iter().zip(want).enumerate() {
            assert_eq!(Value::from(got.to_vec()), w["samples"], "{name}: page {i}");
            assert_eq!(
                i + 1 < pages.len(),
                w["has_next"].as_bool().unwrap(),
                "{name}: next {i}"
            );
            assert_eq!(json!(all.len()), w["total"], "{name}: total {i}");
        }
    }
}

fn verdict_text(v: &ActionVerdict) -> String {
    match v {
        ActionVerdict::Allowed => "Allowed".into(),
        ActionVerdict::ApprovalRequired(_) => "ApprovalRequired".into(),
        ActionVerdict::Denied(r) => format!("Denied({r})"),
        ActionVerdict::Unreadable(r) => format!("Unreadable({r})"),
    }
}

fn existing(s: &str) -> ActionVerdict {
    match s {
        "Allowed" => ActionVerdict::Allowed,
        "ApprovalRequired" => ActionVerdict::ApprovalRequired(String::new()),
        d => ActionVerdict::Denied(
            d.strip_prefix("Denied(")
                .and_then(|x| x.strip_suffix(')'))
                .unwrap()
                .into(),
        ),
    }
}

#[test]
fn replay_cases() {
    let f = fixture();
    let fk = facts_keys(&f);
    let exs = extractors(&f);
    let tenant = f["constants"]["tenant"].as_str().unwrap();
    let rk = record_keys(&f);
    for c in cases(&f, "replay_cases") {
        let name = c["name"].as_str().unwrap();
        let sys = c["ai_system_id"].as_str().unwrap();
        let stored = backtest::closure_policies(Some(&c["closure_run_policies"]));
        let set = CompiledSet::compile(
            tenant,
            sys,
            &stored,
            exs.clone(),
            Vec::new(),
            &[],
            &fk,
            &cards(c),
            0,
        );
        assert!(set.unreadable.is_empty(), "{name}: the closure compiles");
        let run = &c["recorded_run"];
        let history = match run["history"].as_str().unwrap() {
            "ok" => ReplayHistory::Events(
                run["events"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(event)
                    .collect(),
            ),
            "none" => ReplayHistory::None,
            _ => ReplayHistory::Lost,
        };
        let raw_steps = run["steps"].as_array().unwrap();
        let steps: Vec<ReplayStep> = raw_steps
            .iter()
            .map(|s| ReplayStep {
                id: s["id"].as_str().unwrap().into(),
                action: Some(s["action"].as_str().unwrap().into()),
                body: Body::Args(Some(s["args"].clone())),
                requested_at_ms: s["requested_at_ms"].as_i64().unwrap(),
            })
            .collect();
        let mut verdicts: Vec<ActionVerdict> = raw_steps
            .iter()
            .map(|s| existing(s["existing"].as_str().unwrap()))
            .collect();
        let e = &c["expect"];
        // Twice: the re-decision is deterministic.
        let mut again = verdicts.clone();
        let out = executor::redecide_run_policies(
            &set,
            &fk,
            &rk,
            tenant,
            &history,
            &steps,
            &mut verdicts,
        );
        let out2 =
            executor::redecide_run_policies(&set, &fk, &rk, tenant, &history, &steps, &mut again);
        assert_eq!(
            format!("{out:?}"),
            format!("{out2:?}"),
            "{name}: deterministic"
        );
        let unreadable_steps = e
            .get("unreadable_steps")
            .and_then(Value::as_array)
            .is_some_and(|s| !s.is_empty());
        if e["failed"] == true && unreadable_steps {
            // The case fails on a step's recorded evidence, read before the
            // run policies (tests/integration/run_policy_backtest.rs replays
            // it whole): the history itself is readable, so the re-decision
            // over it never fails, and only a step the case names lacks it.
            assert!(out.is_ok(), "{name}: the history is readable: {out:?}");
            let named: Vec<u64> = e["unreadable_steps"]
                .as_array()
                .unwrap()
                .iter()
                .map(|s| s.as_u64().unwrap())
                .collect();
            let lacking: Vec<u64> = raw_steps
                .iter()
                .filter(|s| !s["protected_action"].is_boolean())
                .map(|s| s["seq"].as_u64().unwrap())
                .collect();
            assert_eq!(
                named, lacking,
                "{name}: the unreadable steps are the ones without the fact"
            );
            assert_eq!(
                e["message"],
                format!(
                    "recorded evidence for step {} is unreadable; rebuild the suite",
                    named[0]
                ),
                "{name}"
            );
            continue;
        }
        if e["failed"] == true {
            assert_eq!(out.unwrap_err(), e["message"].as_str().unwrap(), "{name}");
            assert_eq!(e["message"], HISTORY_LOST);
            continue;
        }
        let out = out.unwrap_or_else(|m| panic!("{name}: {m}"));
        let got: Vec<Value> = steps
            .iter()
            .zip(&verdicts)
            .zip(&out.per_step)
            .map(|((s, v), per)| {
                json!({"id": s.id, "verdict": verdict_text(v), "run_policy": per.iter().map(|p| json!({
                    "policy_id": p.policy_id, "verdict": p.verdict.as_str(),
                    "reason": p.reason.map(|r| r.as_str())})).collect::<Vec<_>>()})
            })
            .collect();
        assert_eq!(Value::from(got.clone()), e["steps"], "{name}: steps");
        assert_eq!(
            json!(out.audit_hits),
            e["run_policy_audit_hits"],
            "{name}: audit hits"
        );
        assert_eq!(
            out.history_none,
            e.get("run_policy_history") == Some(&json!("none")),
            "{name}: history"
        );
        // A seeded run under the contract it was recorded with re-decides
        // every recorded decision identically.
        if let Some(rec) = c.get("recorded_decisions").filter(|r| !r.is_null()) {
            let by_seq: Vec<Value> = raw_steps
                .iter()
                .zip(&got)
                .flat_map(|(s, g)| {
                    g["run_policy"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|p| {
                            json!({"seq": s["seq"], "policy_id": p["policy_id"],
                                "verdict": p["verdict"], "reason": p["reason"]})
                        })
                        .collect::<Vec<_>>()
                })
                .collect();
            assert_eq!(
                Value::from(by_seq),
                *rec,
                "{name}: redecides the recorded decisions"
            );
        }
    }
}

#[test]
fn propose_cases() {
    let f = fixture();
    let fk = facts_keys(&f);
    let exs = extractors(&f);
    let none = record_keys(&f);
    let tenant = f["constants"]["tenant"].as_str().unwrap();
    for c in cases(&f, "propose_cases") {
        let name = c["name"].as_str().unwrap();
        let sys = c["ai_system_id"].as_str().unwrap();
        let wd = c["window_days"].as_i64().unwrap();
        let margin = c["margin"].as_f64().unwrap();
        let e = &c["expect"];
        let metric = match propose::check_request(c["metric_key"].as_str().unwrap(), wd, margin) {
            Ok(m) => m,
            Err(detail) => {
                assert_eq!(e["status"], 422, "{name}");
                assert_eq!(detail, e["detail"], "{name}");
                continue;
            }
        };
        let (runs, truncated) = window(c);
        let observed: Vec<ObservedRun> = runs
            .iter()
            .map(|r| ObservedRun {
                root_task_id: r["root_task_id"].as_str().unwrap().into(),
                calls: r["calls"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|a| a.as_str().unwrap().to_owned())
                    .collect(),
                cost_cents: r["cost_cents"].as_i64().unwrap(),
            })
            .collect();
        let effects: Vec<&str> = c["side_effecting"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a.as_str().unwrap())
            .collect();
        let is_effect = |a: &str| effects.contains(&a);
        let drafted = match propose::drafts(metric, &observed, &is_effect, margin) {
            Err(detail) => {
                assert_eq!(e["status"], 422, "{name}");
                assert_eq!(detail, e["detail"], "{name}");
                continue;
            }
            Ok(d) => d,
        };
        assert_eq!(e["status"], 200, "{name}");
        let answer = match drafted {
            Err(envelope) => propose::answer(wd, observed.len(), Err(envelope)),
            Ok(list) => {
                let with_bt = list
                    .into_iter()
                    .map(|d| {
                        let p = backtest::candidate(&d.definition, &exs, &[], sys, &fk, &cards(c))
                            .unwrap_or_else(|x| panic!("{name}: a draft is refused: {x}"));
                        let j = Judging {
                            policies: vec![&p],
                            keys: &fk,
                            records: RecordKeys {
                                keys: &none,
                                tenant_id: tenant,
                            },
                        };
                        let (bt, _) = run_backtest(&j, sys, wd, &runs, truncated);
                        (d, bt)
                    })
                    .collect();
                propose::answer(wd, observed.len(), Ok(with_bt))
            }
        };
        let mut want = e.clone();
        let wo = want.as_object_mut().unwrap();
        wo.remove("status");
        if let Some(drafts) = wo.get_mut("drafts").and_then(Value::as_array_mut) {
            for d in drafts {
                d["backtest"] = strip_aids(d["backtest"].clone());
            }
        }
        assert_eq!(answer, want, "{name}");
    }
}

#[test]
fn nearest_rank_is_the_fixture_formula() {
    // sorted[ceil(p/100 × N) − 1], at N where rounding would differ.
    let v: Vec<i64> = (1..=100).collect();
    assert_eq!(propose::p99(&v), 99);
    let v: Vec<i64> = (1..=200).collect();
    assert_eq!(propose::p99(&v), 198);
    assert_eq!(propose::p99(&[7]), 7);
    let mut v: Vec<i64> = vec![0; 59];
    v.push(10);
    assert_eq!(propose::p99(&v), 10);
}

// ---------------------------------------------------------------------------
// Beyond the fixture
// ---------------------------------------------------------------------------

fn transfer(seq: u32, t: i64, account: &str, amount: i64, recorded: bool) -> RunEvent {
    let mut inputs = BTreeMap::new();
    if recorded {
        inputs.insert("/account_id".into(), Scalar::Str(account.into()));
        inputs.insert("/amount".into(), Scalar::Int(amount));
    }
    RunEvent {
        seq,
        action: "mcp:payments/transfer_funds".into(),
        ai_system_id: "sys-loans".into(),
        decision: Decision::Allowed,
        phase: Phase::Request,
        state: State::Final,
        provenance: Provenance::GatewayObserved,
        requested_at_ms: t,
        completed_at_ms: Some(t + 300),
        inputs,
        facts: BTreeMap::new(),
        facts_state: FactsState::None,
        proxy_log_id: format!("log-{seq:05}"),
        inputs_hmac_kid: None,
        facts_hmac_kid: None,
        final_reason: None,
        activation_ids: Vec::new(),
    }
}

fn sum_candidate(f: &Value) -> Value {
    let c = cases(f, "backtest_cases")
        .iter()
        .find(|c| c["name"] == "sum_at_most_counterfactual_refused_step_does_not_count")
        .unwrap();
    c["candidate"].clone()
}

/// The judgement over the whole history, the counterfactual applied: what
/// the tiered re-decision must equal.
fn whole_history_refusals(
    j: &Judging<'_>,
    events: &[RunEvent],
    args: &dyn Fn(&RunEvent) -> Value,
) -> Vec<(u32, String)> {
    use brutor_gateway_core::services::run_history::RunHistory;
    use brutor_gateway_core::services::run_policy::{self, HistoryState, StepCtx, Verdict};
    let mut refused: Vec<u32> = Vec::new();
    let mut out = Vec::new();
    for (i, e) in events.iter().enumerate() {
        let hot: Vec<RunEvent> = events[..i]
            .iter()
            .map(|p| {
                if refused.contains(&p.seq) {
                    backtest::refused_event(p)
                } else {
                    backtest::as_seen_at(p, e.requested_at_ms)
                }
            })
            .collect();
        let a = args(e);
        let ctx = StepCtx {
            action: &e.action,
            ai_system_id: &e.ai_system_id,
            args: Some(&a),
            now_ms: e.requested_at_ms,
            keys: j.keys,
            records: j.records,
            live: &[],
        };
        let h = RunHistory {
            hot,
            ..RunHistory::default()
        };
        let v = run_policy::judge_step(&ctx, &h, &j.policies, HistoryState::Ok);
        if let Some(p) = v.per_policy.first().filter(|p| p.verdict == Verdict::Deny) {
            refused.push(e.seq);
            out.push((e.seq, p.reason.unwrap().as_str().to_owned()));
        }
    }
    out
}

#[test]
fn a_long_run_is_judged_as_over_its_whole_history() {
    let f = fixture();
    let fk = facts_keys(&f);
    let rk = record_keys(&f);
    let p = backtest::candidate(
        &sum_candidate(&f),
        &extractors(&f),
        &[],
        "sys-loans",
        &fk,
        &BTreeMap::new(),
    )
    .unwrap();
    let j = Judging {
        policies: vec![&p],
        keys: &fk,
        records: RecordKeys {
            keys: &rk,
            tenant_id: "default",
        },
    };
    // 1 500 transfers over three accounts, spread over two days so the 24 h
    // window drops old ones; some with an outcome recorded long after the
    // next steps were decided.
    let events: Vec<RunEvent> = (1..=1500u32)
        .map(|s| {
            let t = 1_794_900_000_000 + i64::from(s) * 97_000;
            let mut e = transfer(
                s,
                t,
                ["A", "B", "C"][s as usize % 3],
                700 + i64::from(s % 11) * 300,
                true,
            );
            if s % 17 == 0 {
                e.completed_at_ms = Some(t + 2_000_000);
            }
            e
        })
        .collect();
    let args = |e: &RunEvent| json!({"account_id": e.inputs["/account_id"].to_json(), "amount": e.inputs["/amount"].to_json()});
    let want = whole_history_refusals(&j, &events, &args);
    assert!(want.len() > 100, "the case refuses enough steps to matter");
    let mut body = |e: &RunEvent| Body::Args(Some(args(e)));
    let t = backtest::backtest_run(&j, "sys-loans", "run-long", &events, &mut body).unwrap();
    let got: Vec<(u32, String)> = t
        .refused
        .iter()
        .map(|s| (s.seq, s.reason.clone()))
        .collect();
    assert_eq!(got, want);
    assert_eq!(t.steps, 1500);
    assert_eq!(t.unreadable_steps, 0);
}

#[test]
fn an_erased_body_is_never_a_pass() {
    let f = fixture();
    let fk = facts_keys(&f);
    let rk = record_keys(&f);
    let p = backtest::candidate(
        &sum_candidate(&f),
        &extractors(&f),
        &[],
        "sys-loans",
        &fk,
        &BTreeMap::new(),
    )
    .unwrap();
    let j = Judging {
        policies: vec![&p],
        keys: &fk,
        records: RecordKeys {
            keys: &rk,
            tenant_id: "default",
        },
    };
    // Recorded under no policy: the inputs were never kept, so every
    // judgement reads the retained bodies. Step 2's body was erased.
    let events: Vec<RunEvent> = (1..=4u32)
        .map(|s| {
            transfer(
                s,
                1_794_900_000_000 + i64::from(s) * 1000,
                "A",
                10_000,
                false,
            )
        })
        .collect();
    let mut body = |e: &RunEvent| {
        if e.seq == 2 {
            Body::Unreadable
        } else {
            Body::Args(Some(json!({"account_id": "A", "amount": 10_000})))
        }
    };
    let t = backtest::backtest_run(&j, "sys-loans", "run-erased", &events, &mut body).unwrap();
    // Step 2 cannot be judged, and every later step rests on its amount.
    assert_eq!(t.unreadable_steps, 3);
    assert!(
        t.refused.is_empty(),
        "nothing is refused on an incomplete history"
    );
    assert_eq!(t.steps, 4);
    let mut tally = backtest::Tally::new("transfer-total", 7, false);
    tally.add(&t).unwrap();
    let r = tally.result();
    assert_eq!(r["unreadable_steps"], 3);
    assert_eq!(r["would_refuse"]["steps"], 0);
    // With every body readable the same run refuses steps 3 and 4 (3 is
    // refused, so 4 sees 20 000 before its own 10 000).
    let mut all = |_: &RunEvent| Body::Args(Some(json!({"account_id": "A", "amount": 10_000})));
    let t = backtest::backtest_run(&j, "sys-loans", "run-whole", &events, &mut all).unwrap();
    assert_eq!(
        t.refused.iter().map(|s| s.seq).collect::<Vec<_>>(),
        vec![3, 4]
    );
    assert_eq!(t.unreadable_steps, 0);
}

#[test]
fn a_body_is_read_only_when_it_is_the_one_the_gateway_captured() {
    use sha2::Digest as _;
    let digest = |s: &str| hex::encode(sha2::Sha256::digest(s.as_bytes()));
    let mcp =
        r#"{"jsonrpc":"2.0","method":"tools/call","params":{"name":"t","arguments":{"amount":5}}}"#;
    assert_eq!(
        backtest::body_of_row("mcp", Some(mcp), Some(&digest(mcp))),
        Body::Args(Some(json!({"amount": 5})))
    );
    // Redacted (or otherwise altered) after its digest was sealed.
    let redacted = mcp.replace("5", "[REDACTED]");
    assert_eq!(
        backtest::body_of_row("mcp", Some(&redacted), Some(&digest(mcp))),
        Body::Unreadable
    );
    // Erased, never stored, or without its digest.
    assert_eq!(
        backtest::body_of_row("mcp", None, Some(&digest(mcp))),
        Body::Unreadable
    );
    assert_eq!(
        backtest::body_of_row("mcp", Some(mcp), None),
        Body::Unreadable
    );
    // Cut by the store policy.
    let cut = format!("{}{}", &mcp[..20], "…[truncated by store policy]");
    assert_eq!(
        backtest::body_of_row("mcp", Some(&cut), Some(&digest(&cut))),
        Body::Unreadable
    );
    // A skill's input, an A2A message's data part; several parts are not one
    // argument object.
    let skill = r#"{"skill_id":"s","input_params":{"x":1}}"#;
    assert_eq!(
        backtest::body_of_row("skill", Some(skill), Some(&digest(skill))),
        Body::Args(Some(json!({"x": 1})))
    );
    let one = r#"{"message":{"parts":[{"data":{"id":"A-1"}}]}}"#;
    assert_eq!(
        backtest::body_of_row("a2a", Some(one), Some(&digest(one))),
        Body::Args(Some(json!({"id": "A-1"})))
    );
    let two = r#"{"message":{"parts":[{"data":{"id":"A-1"}},{"data":{"id":"A-2"}}]}}"#;
    assert_eq!(
        backtest::body_of_row("a2a", Some(two), Some(&digest(two))),
        Body::Unreadable
    );
}

#[test]
fn a_cursor_names_one_offset_of_one_job() {
    let c = backtest::cursor("rpbj_A", 15);
    assert!(
        c.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    );
    assert_eq!(backtest::cursor_offset("rpbj_A", &c), Some(15));
    assert_eq!(
        backtest::cursor_offset("rpbj_B", &c),
        None,
        "another job's cursor"
    );
    let forged = backtest::cursor("rpbj_A", 15).replace('M', "N");
    assert_ne!(backtest::cursor_offset("rpbj_A", &forged), Some(15));
    assert_eq!(backtest::cursor_offset("rpbj_A", "not a cursor"), None);
    assert!(backtest::job_id_ok(&backtest::new_job_id()));
    assert!(backtest::new_job_id().starts_with("rpbj_"));
    assert_eq!(backtest::new_job_id().len(), 31);
}

#[test]
fn the_published_bounds_are_the_fixtures() {
    let f = fixture();
    let c = &f["constants"];
    let j = &c["backtest_job"];
    assert_eq!(
        c["backtest_max_runs"],
        json!(backtest::RUN_POLICY_BACKTEST_MAX_RUNS)
    );
    assert_eq!(
        c["backtest_samples"],
        json!(backtest::RUN_POLICY_BACKTEST_SAMPLES)
    );
    assert_eq!(
        c["backtest_concurrency"],
        json!(backtest::BACKTEST_CONCURRENCY)
    );
    assert_eq!(
        c["backtest_window_days"],
        json!([
            backtest::BACKTEST_MIN_WINDOW_DAYS,
            backtest::BACKTEST_MAX_WINDOW_DAYS
        ])
    );
    assert_eq!(
        j["max_jobs_per_tenant"],
        json!(backtest::RUN_POLICY_BACKTEST_MAX_JOBS_PER_TENANT)
    );
    assert_eq!(
        j["max_jobs_per_process"],
        json!(backtest::RUN_POLICY_BACKTEST_MAX_JOBS_PER_PROCESS)
    );
    assert_eq!(
        j["start_retry_after_secs"],
        json!(backtest::BACKTEST_START_RETRY_AFTER_SECS)
    );
    assert_eq!(
        j["max_refused_steps"],
        json!(backtest::RUN_POLICY_BACKTEST_MAX_REFUSED_STEPS)
    );
    assert_eq!(
        j["job_ttl_secs"],
        json!(backtest::RUN_POLICY_BACKTEST_JOB_TTL_SECS)
    );
    assert_eq!(
        j["stale_after_secs"],
        json!(backtest::BACKTEST_STALE_AFTER_SECS)
    );
    assert_eq!(j["samples_page_max"], json!(backtest::SAMPLES_PAGE_MAX));
    assert_eq!(
        j["samples_page_default"],
        json!(backtest::SAMPLES_PAGE_DEFAULT)
    );
    assert_eq!(j["job_id_prefix"], backtest::JOB_ID_PREFIX);
    assert_eq!(j["codes"]["not_found"], backtest::codes::NOT_FOUND);
    assert_eq!(j["codes"]["not_finished"], backtest::codes::NOT_FINISHED);
    assert_eq!(j["codes"]["unavailable"], backtest::codes::UNAVAILABLE);
    assert_eq!(j["codes"]["failed"], backtest::codes::FAILED);
    assert_eq!(j["codes"]["too_large"], backtest::codes::TOO_LARGE);
    assert_eq!(c["propose_min_runs"], json!(propose::PROPOSE_MIN_RUNS));
    assert_eq!(
        c["propose_window_days"],
        json!([
            propose::PROPOSE_MIN_WINDOW_DAYS,
            propose::PROPOSE_MAX_WINDOW_DAYS
        ])
    );
    assert_eq!(
        c["propose_default_window_days"],
        json!(propose::PROPOSE_DEFAULT_WINDOW_DAYS)
    );
    assert_eq!(c["propose_top"], json!(propose::PROPOSE_TOP));
}

#[test]
fn the_tally_fails_past_the_refused_step_bound() {
    let mut tally = backtest::Tally::new("p", 30, false);
    let sample = |seq| Sample {
        root_task_id: "r".into(),
        seq,
        action: "mcp:a/b".into(),
        reason: "limit_reached".into(),
        relied_on_seqs: Vec::new(),
        requested_at_ms: 0,
        newly: true,
    };
    let run = |n: u32| backtest::RunTally {
        steps: u64::from(n),
        refused: (1..=n).map(sample).collect(),
        ..Default::default()
    };
    tally.add(&run(60_000)).unwrap();
    tally.add(&run(40_000)).unwrap();
    assert_eq!(tally.refused_steps(), 100_000);
    assert!(tally.add(&run(1)).is_err(), "the 100 001st refused step");
}
