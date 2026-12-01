// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! What a declared price adds to a call.
//!
//! * `resolve/tool`: a tool's price from a compiled table of 500 tools
//!   (one map lookup).
//! * `resolve/resource_500`: a resource read's price against 500 compiled
//!   URI patterns (templates and exact URIs), the read matching a template
//!   near the end of the scan; `resolve/resource_500_miss` a read no
//!   pattern matches (the default prices it).
//! * `compile/500_patterns`: compiling such a table (once per table).
//! * `admission/action` against `admission/priced`: one run step's
//!   admission on the in-memory twin without and with the price dimension
//!   (`run_controls::step_dims`'s dimensions, `Shape::count().priced`).
//!
//! After the criterion groups the p50 and p99 of `admission/action` and
//! `admission/priced` over 50 000 interleaved single calls are printed.

use std::time::Instant;

use criterion::{Criterion, criterion_group, criterion_main};
use serde_json::{Value, json};

use brutor_gateway_core::services::cache::usage_state::{Shape, UsageState};
use brutor_gateway_core::services::limits;
use brutor_gateway_core::services::run_budget::{self, RunCaps};
use brutor_gateway_core::services::tool_pricing::compile;

fn table_500() -> Value {
    let tools: serde_json::Map<String, Value> = (0..500)
        .map(|i| (format!("tool_{i:03}"), json!({"per_call": 0.01})))
        .collect();
    let uris: Vec<Value> = (0..500)
        .map(|i| match i % 3 {
            0 => json!({"pattern": format!("bureau://reports{i:03}/{{report_id}}"), "per_read": 0.05}),
            1 => json!({"pattern": format!("bureau://files{i:03}/{{+path}}"), "per_read": 0.03}),
            _ => json!({"pattern": format!("bureau://status/{i:03}"), "per_read": 0}),
        })
        .collect();
    json!({"currency": "USD", "default_per_call": 0.1, "tools": tools,
           "resources": {"default_per_read": 0.001, "uris": uris}})
}

fn caps() -> RunCaps {
    RunCaps::default().with_run_cost_ceiling(Some(i64::MAX / 4))
}

fn dims(price: i64, run: &str) -> Vec<limits::LimitDim> {
    let caps = caps();
    let mut d = vec![run_budget::action_dim_for(&caps, "t", run)];
    d.extend(run_budget::booking_dims_for(
        "t",
        run,
        run_budget::BookingSurface::Mcp,
        "mcp:srv/tool_001",
    ));
    d.extend(run_budget::price_dim_for(&caps, "t", run, price));
    d
}

fn bench(c: &mut Criterion) {
    let table = table_500();
    let pricing = compile(Some(&table));
    assert!(!pricing.is_malformed());
    let mut g = c.benchmark_group("resolve");
    g.bench_function("tool", |b| b.iter(|| pricing.tool("tool_250")));
    g.bench_function("resource_500", |b| {
        b.iter(|| pricing.resource("bureau://files496/2026/11/ledger.csv"))
    });
    g.bench_function("resource_500_miss", |b| {
        b.iter(|| pricing.resource("ledger://entries/1"))
    });
    g.finish();
    c.bench_function("compile/500_patterns", |b| b.iter(|| compile(Some(&table))));

    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let us = UsageState::new(None);
    let mut g = c.benchmark_group("admission");
    for (name, price) in [("action", 0), ("priced", 400_000)] {
        g.bench_function(name, |b| {
            b.iter(|| {
                rt.block_on(limits::admit(
                    &us,
                    None,
                    dims(price, "run-b"),
                    Shape::count().priced(price),
                ))
                .unwrap()
                .is_ok()
            })
        });
    }
    g.finish();

    // Interleaved p50 / p99.
    let mut samples: [Vec<u128>; 2] = [Vec::new(), Vec::new()];
    for i in 0..100_000usize {
        let k = i % 2;
        let price = if k == 0 { 0 } else { 400_000 };
        let t = Instant::now();
        let _ = rt.block_on(limits::admit(
            &us,
            None,
            dims(price, "run-p"),
            Shape::count().priced(price),
        ));
        samples[k].push(t.elapsed().as_nanos());
    }
    for (k, name) in ["admission/action", "admission/priced"].iter().enumerate() {
        let s = &mut samples[k];
        s.sort_unstable();
        let at = |q: f64| s[((s.len() as f64 - 1.0) * q) as usize] as f64 / 1000.0;
        println!(
            "{name}: p50 {:.2} µs, p99 {:.2} µs ({} calls)",
            at(0.5),
            at(0.99),
            s.len()
        );
    }
}

criterion_group!(benches, bench);
criterion_main!(benches);
