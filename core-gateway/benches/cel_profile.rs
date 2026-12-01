// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! What a run-policy condition costs, and what its cost units are worth.
//!
//! * `compile/4KiB`: compiling a 4 KiB condition (author time; the budget
//!   is 5 ms).
//! * `scope/step`: building one decision's step context.
//! * `rule/simple`: one rule condition (`has(...) && amount > 10000`).
//! * `rule/matches` against `rule/startsWith`: `matches` on a literal
//!   pattern beside a comparison of the same strength without a regex.
//! * a comprehension over the ledger profile's longest list fact.
//! * `matcher/1024_cheap`: one decision-time matcher over 1,024 candidate
//!   events of which none matches (the whole budget's walk).
//!
//! After the criterion groups it prints, for each expression, its estimated
//! cost and the measured nanoseconds per cost unit, and the worst case of a
//! decision at the published limits (every rule with event conditions
//! spending its whole matcher budget), against the 1 ms budget of
//! `judge_step`.

use std::hint::black_box;
use std::time::Instant;

use criterion::{Criterion, criterion_group, criterion_main};
use serde_json::{Value, json};

use brutor_gateway_core::services::cel_profile::{
    self, CompileInput, Compiled, EventInput, Matcher, MatcherBudget, MatcherRole, StepInput,
    StepScope, Timing,
};

fn rule(src: &str) -> Compiled {
    cel_profile::compile(&cel_profile::RUN_POLICY_RULE, src).expect("compiles")
}

fn event(src: &str) -> Compiled {
    cel_profile::compile_with(
        &cel_profile::RUN_POLICY_EVENT,
        src,
        &CompileInput {
            matcher: Some(Matcher {
                role: MatcherRole::Requires,
                timing: Timing::Decision,
            }),
            ..Default::default()
        },
    )
    .expect("compiles")
}

fn args() -> Value {
    json!({
        "amount": 20000,
        "customer_id": "c-1",
        "name": "transfer-to-supplier-0042",
        "items": (0..500).map(|_| 1).collect::<Vec<_>>(),
    })
}

fn step(args: &Value) -> StepInput<'_> {
    StepInput {
        action: "mcp:payments/transfer_funds",
        surface: "mcp",
        args: Some(args),
        principal: None,
        chain: Some((0, "handle")),
        unix: cel_profile::SAMPLE_UNIX,
    }
}

fn facts(limit: i64) -> serde_json::Map<String, Value> {
    json!({"limit_eur": limit, "status": "approved", "customer_id": "c-1"})
        .as_object()
        .unwrap()
        .clone()
}

fn candidates(fs: &[serde_json::Map<String, Value>]) -> Vec<EventInput<'_>> {
    fs.iter()
        .enumerate()
        .rev()
        .map(|(i, f)| EventInput {
            seq: i as u64 + 1,
            action: "mcp:risk/credit_limit",
            phase: "response",
            decision: "allow",
            provenance: "gateway_observed",
            ts: cel_profile::SAMPLE_UNIX - 60,
            facts: Some(f),
            inputs: None,
        })
        .collect()
}

const SIMPLE: &str = "has(action.args.amount) && action.args.amount > 10000";
const MATCHES: &str = "action.args.name.matches(\"^transfer-to-[a-z]+-[0-9]{4}$\")";
const STARTS: &str = "action.args.name.startsWith(\"transfer-to-\")";
const CHEAP_EVENT: &str = "event.facts.limit_eur >= action.args.amount";

fn four_kib() -> String {
    let mut s = String::from("has(action.args.amount)");
    let mut i = 0;
    while s.len() < 4000 {
        s.push_str(&format!(" && action.args.name != \"n{i:04}\""));
        i += 1;
    }
    s
}

fn bench(c: &mut Criterion) {
    let a = args();
    let src = four_kib();
    c.bench_function("compile/4KiB", |b| {
        b.iter(|| black_box(cel_profile::compile(&cel_profile::RUN_POLICY_RULE, &src).is_ok()))
    });
    let simple = rule(SIMPLE);
    c.bench_function("scope/step", |b| {
        b.iter(|| black_box(StepScope::new(&step(&a), &simple.refs)))
    });
    for (name, src) in [
        ("rule/simple", SIMPLE),
        ("rule/matches", MATCHES),
        ("rule/startsWith", STARTS),
    ] {
        let c1 = rule(src);
        let scope = StepScope::new(&step(&a), &c1.refs);
        c.bench_function(name, |b| {
            b.iter(|| black_box(cel_profile::evaluate_bool(&c1, scope.context())))
        });
    }
    let ev = event(CHEAP_EVENT);
    let fs: Vec<_> = (0..1024).map(|_| facts(1)).collect();
    let scope = StepScope::new(&step(&a), &ev.refs);
    c.bench_function("matcher/1024_cheap", |b| {
        b.iter(|| {
            let mut budget = MatcherBudget::new(u64::MAX);
            black_box(cel_profile::judge_matcher(
                &ev,
                MatcherRole::Requires,
                &scope,
                candidates(&fs),
                &mut budget,
            ))
        })
    });
}

/// Nanoseconds per evaluation of `c` in `scope`, the median of 21 runs.
fn ns_per_eval(c: &Compiled, ctx: &cel::Context<'_>) -> f64 {
    let mut runs: Vec<f64> = (0..21)
        .map(|_| {
            let n = 2_000;
            let t = Instant::now();
            for _ in 0..n {
                black_box(cel_profile::evaluate_bool(c, ctx).ok());
            }
            t.elapsed().as_nanos() as f64 / f64::from(n)
        })
        .collect();
    runs.sort_by(f64::total_cmp);
    runs[10]
}

fn calibration() {
    let a = args();
    println!("\nexpression | cost units | ns per evaluation | ns per unit");
    let mut worst_ns_per_unit = 0f64;
    // A comprehension: through the ledger profile (no cost cap), against the
    // same facts read without one.
    let ledger_facts = json!({
        "tools": (0..cel_profile::LEDGER_MAX_RANGE).map(|_| 1).collect::<Vec<_>>(),
        "llm_call_count": 1
    });
    for src in ["run.tools.all(i, i > 0)", "run.llm_call_count > 0"] {
        let c = cel_profile::compile(&cel_profile::LEDGER, src).expect("compiles");
        let t = Instant::now();
        for _ in 0..2_000 {
            black_box(cel_profile::evaluate(&c, &ledger_facts).ok());
        }
        println!(
            "ledger {src} ({} items) | {} | {:.0} | -",
            cel_profile::LEDGER_MAX_RANGE,
            c.cost,
            t.elapsed().as_nanos() as f64 / 2_000.0
        );
    }
    for src in [SIMPLE, MATCHES, STARTS] {
        let c = rule(src);
        let scope = StepScope::new(&step(&a), &c.refs);
        let ns = ns_per_eval(&c, scope.context());
        let per_unit = ns / c.cost as f64;
        worst_ns_per_unit = worst_ns_per_unit.max(per_unit);
        println!("{src} | {} | {ns:.0} | {per_unit:.2}", c.cost);
    }
    let ev = event(CHEAP_EVENT);
    let f = facts(1);
    let one = candidates(std::slice::from_ref(&f)).remove(0);
    let scope = StepScope::new(&step(&a), &ev.refs);
    let ctx = scope.with_event(&one);
    let ns = ns_per_eval(&ev, &ctx);
    // The event context is built per candidate: measure that too.
    let t = Instant::now();
    for _ in 0..2_000 {
        black_box(scope.with_event(&one));
    }
    let build = t.elapsed().as_nanos() as f64 / 2_000.0;
    let per_unit = (ns + build) / ev.candidate_cost() as f64;
    worst_ns_per_unit = worst_ns_per_unit.max(per_unit);
    println!(
        "{CHEAP_EVENT} | {} (+{} per candidate) | {ns:.0} (+{build:.0} event context) | {per_unit:.2}",
        ev.cost,
        ev.candidate_cost() - ev.cost
    );
    let units =
        cel_profile::DECISION_EVENT_COST_BUDGET + cel_profile::MAX_RULE_CONDITION_COST_PER_SYSTEM;
    println!(
        "\nworst case of one decision's conditions: {units} units x {worst_ns_per_unit:.2} ns = \
         {:.3} ms (judge_step budget 1 ms)",
        units as f64 * worst_ns_per_unit / 1e6
    );
}

fn all(c: &mut Criterion) {
    bench(c);
    calibration();
}

criterion_group!(benches, all);
criterion_main!(benches);
