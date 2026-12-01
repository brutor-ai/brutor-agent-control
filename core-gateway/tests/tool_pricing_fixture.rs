// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Declared prices against the shared cases.
//!
//! `tests/fixtures/tool_pricing_cases.json` is the one statement of what a
//! price table may hold and what each call it prices costs. The Control
//! Plane validates and normalises a table at save with its normalise cases;
//! the gateway reads a stored table with the same rules and resolves every
//! tool call, resource read, prompt get, skill invocation and A2A task with
//! the resolution cases, advertises the listing cases, and admits the
//! admission cases. Every core section is read here; a section that grows a
//! case the gateway does not answer fails.

use brutor_gateway_core::services::cache::usage_state::{Shape, UsageState};
use brutor_gateway_core::services::limits;
use brutor_gateway_core::services::run_budget::{self, RunCaps};
use brutor_gateway_core::services::tool_pricing::{
    self, ChargeOn, Dec, ListKind, ListPrice, Price, ToolPrice, compile, compile_task,
    resolve_skill, resolve_task, stamp_item, stamp_list, stamp_skill, task_skill_id,
};
use serde_json::{Value, json};

const SCHEMA: &str = "brutor/tool-pricing-cases/1";

fn cases() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/tool_pricing_cases.json"
    );
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    assert_eq!(v["schema"], SCHEMA);
    v
}

fn section<'a>(v: &'a Value, name: &str) -> &'a Vec<Value> {
    let s = v[name]
        .as_array()
        .unwrap_or_else(|| panic!("section {name}"));
    assert!(!s.is_empty(), "section {name} is empty");
    s
}

fn table(case: &Value) -> Option<&Value> {
    case.get("table").filter(|t| !t.is_null())
}

/// The fixture's expectation as a price: `{"priced": micros, "charge_on"}`
/// or `"unpriced"`.
fn expected(expect: &Value) -> ToolPrice {
    if expect == "unpriced" {
        return ToolPrice::Unpriced;
    }
    let micros = expect["priced"].as_i64().expect("priced micros");
    let charge_on = match expect["charge_on"].as_str() {
        Some("dispatch") => ChargeOn::Dispatch,
        Some("success") => ChargeOn::Success,
        other => panic!("charge_on {other:?}"),
    };
    // What the price was declared as: the case's `list`, or US dollars.
    let list = match expect.get("list") {
        Some(l) => ListPrice::new(
            l["currency"].as_str().expect("list currency"),
            Dec::parse(l["amount"].as_str().expect("list amount"), 8).expect("amount"),
            Dec::parse(l["usd_per_unit"].as_str().expect("rate"), 18).expect("rate"),
        )
        .expect("a currency code"),
        None => ListPrice::usd(micros),
    };
    ToolPrice::Priced(Price {
        micros,
        charge_on,
        list,
    })
}

#[test]
fn every_tool_resolves_as_the_cases_say() {
    let v = cases();
    for c in section(&v, "resolve_cases") {
        let got = compile(table(c)).tool(c["tool"].as_str().unwrap());
        assert_eq!(got, expected(&c["expect"]), "{}", c["name"]);
    }
}

#[test]
fn every_resource_resolves_as_the_cases_say() {
    let v = cases();
    for c in section(&v, "resource_resolve_cases") {
        let got = compile(table(c)).resource_match(c["uri"].as_str().unwrap());
        assert_eq!(got.price, expected(&c["expect"]), "{}", c["name"]);
        if c["expect"] != "unpriced" {
            assert_eq!(
                got.pattern.as_deref(),
                c["expect"]["pattern"].as_str(),
                "{}: the winning pattern",
                c["name"]
            );
        }
    }
}

#[test]
fn every_prompt_resolves_as_the_cases_say() {
    let v = cases();
    for c in section(&v, "prompt_resolve_cases") {
        let got = compile(table(c)).prompt(c["prompt"].as_str().unwrap());
        assert_eq!(got, expected(&c["expect"]), "{}", c["name"]);
    }
}

#[test]
fn every_skill_resolves_as_the_cases_say() {
    let v = cases();
    for c in section(&v, "skill_resolve_cases") {
        assert_eq!(
            resolve_skill(table(c)),
            expected(&c["expect"]),
            "{}",
            c["name"]
        );
    }
}

#[test]
fn every_task_resolves_as_the_cases_say() {
    let v = cases();
    for c in section(&v, "task_resolve_cases") {
        let card_skills: Vec<&str> = c["card_skills"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s.as_str().unwrap())
            .collect();
        let skill = task_skill_id(c["request_skill_id"].as_str(), &card_skills);
        assert_eq!(
            resolve_task(table(c), skill),
            expected(&c["expect"]),
            "{}",
            c["name"]
        );
        assert_eq!(
            compile_task(table(c)).task(skill),
            expected(&c["expect"]),
            "{}: compiled once",
            c["name"]
        );
    }
}

#[test]
fn a_table_the_gateway_cannot_read_prices_nothing() {
    let v = cases();
    for c in section(&v, "malformed_core_cases") {
        assert_eq!(c["expect"], "unpriced");
        let pricing = compile(table(c));
        assert!(pricing.is_malformed(), "{}: read as a table", c["name"]);
        for probe in c["probes"].as_array().unwrap() {
            let item = probe["item"].as_str().unwrap();
            let got = match probe["kind"].as_str().unwrap() {
                "tool" => pricing.tool(item),
                "resource" => pricing.resource(item),
                "prompt" => pricing.prompt(item),
                k => panic!("probe kind {k}"),
            };
            assert_eq!(got, ToolPrice::Unpriced, "{}: {probe}", c["name"]);
            // And nothing is advertised either.
            assert_eq!(pricing.resource_template(item), None, "{}", c["name"]);
        }
    }
}

/// What the control plane stores, the gateway reads; what it refuses, the
/// gateway cannot read (a table written around the control plane prices
/// nothing).
#[test]
fn the_gateway_reads_exactly_what_the_control_plane_stores() {
    let v = cases();
    for c in section(&v, "normalise_cases") {
        let Some(input) = c.get("input") else {
            continue; // `input_text`: not JSON a table can hold
        };
        let expect = &c["expect"];
        if let Some(stored) = expect.get("stored") {
            assert!(
                !compile(Some(stored)).is_malformed(),
                "{}: stored",
                c["name"]
            );
            // A table declared in US dollars is stored as declared; one
            // declared in another currency is stored converted, and the
            // unconverted body, written around the control plane, would
            // charge its amounts as dollars: the gateway cannot read it.
            let in_usd = declared_in_usd(input);
            if !input.is_null() {
                assert_eq!(
                    compile(Some(input)).is_malformed(),
                    !in_usd,
                    "{}: input",
                    c["name"]
                );
            }
        } else if refused_by_a_limit(c) {
            // A limit is the tenant's and the installation's, judged at save
            // and at the admission (`price_limit_cases`), never at reading:
            // the gateway reads the table, priced.
            assert!(
                !compile(Some(input)).is_malformed(),
                "{}: a price above a limit is read, priced",
                c["name"]
            );
        } else {
            assert!(
                compile(Some(input)).is_malformed(),
                "{}: refused at save, read by the gateway",
                c["name"]
            );
        }
    }
    for c in section(&v, "normalise_skill_cases") {
        let Some(input) = c.get("input") else {
            continue;
        };
        if let Some(stored) = c["expect"].get("stored") {
            if !stored.is_null() {
                assert!(
                    matches!(resolve_skill(Some(stored)), ToolPrice::Priced(_)),
                    "{}",
                    c["name"]
                );
                if !declared_in_usd(input) {
                    assert_eq!(
                        resolve_skill(Some(input)),
                        ToolPrice::Unpriced,
                        "{}: an unconverted body",
                        c["name"]
                    );
                }
            }
        } else if refused_by_a_limit(c) {
            assert!(
                matches!(resolve_skill(Some(input)), ToolPrice::Priced(_)),
                "{}: a price above a limit is read, priced",
                c["name"]
            );
        } else {
            assert_eq!(
                resolve_skill(Some(input)),
                ToolPrice::Unpriced,
                "{}",
                c["name"]
            );
        }
    }
    for c in section(&v, "normalise_task_cases") {
        let Some(input) = c.get("input") else {
            continue;
        };
        if let Some(stored) = c["expect"].get("stored") {
            assert!(!compile_task(Some(stored)).is_malformed(), "{}", c["name"]);
            if !input.is_null() {
                assert_eq!(
                    compile_task(Some(input)).is_malformed(),
                    !declared_in_usd(input),
                    "{}: input",
                    c["name"]
                );
            }
        } else if refused_by_a_limit(c) {
            assert!(!compile_task(Some(input)).is_malformed(), "{}", c["name"]);
        } else {
            assert!(compile_task(Some(input)).is_malformed(), "{}", c["name"]);
        }
    }
    // A rate change re-stores a table: the gateway reads it before and
    // after, and the US-dollar price it charges follows the new rate while
    // the declared amount stays.
    for c in section(&v, "renormalise_cases") {
        let (before, after) = (&c["expect"]["before"], &c["expect"]["after"]);
        if after.get("refused").is_some() {
            // The control plane refuses the new rate and keeps the table as
            // stored before it: the gateway reads that one.
            assert!(
                !compile(Some(before)).is_malformed() || !compile_task(Some(before)).is_malformed(),
                "{}: before",
                c["name"]
            );
            continue;
        }
        match c["kind"].as_str() {
            Some("mcp_server") => {
                assert!(
                    !compile(Some(before)).is_malformed(),
                    "{}: before",
                    c["name"]
                );
                assert!(!compile(Some(after)).is_malformed(), "{}: after", c["name"]);
            }
            Some("skill") => {
                let (ToolPrice::Priced(b), ToolPrice::Priced(a)) =
                    (resolve_skill(Some(before)), resolve_skill(Some(after)))
                else {
                    panic!("{}: a skill price before and after", c["name"]);
                };
                assert_eq!(b.list.amount, a.list.amount, "{}: declared", c["name"]);
                assert_ne!(b.micros, a.micros, "{}: charged", c["name"]);
            }
            Some("task") => {
                assert!(
                    !compile_task(Some(before)).is_malformed(),
                    "{}: before",
                    c["name"]
                );
                assert!(
                    !compile_task(Some(after)).is_malformed(),
                    "{}: after",
                    c["name"]
                );
            }
            k => panic!("renormalise kind {k:?}"),
        }
    }
}

/// Whether a request body declares its prices in US dollars (the default).
/// A case refused only because a price is above the tenant's maximum or the
/// installation's ceiling (not negative, not malformed), declared in US
/// dollars (a body in another currency is never the gateway's to read).
fn refused_by_a_limit(c: &Value) -> bool {
    let problem = c["expect"]["refused"]["problem"].as_str();
    declared_in_usd(&c["input"])
        && (problem == Some("above_price_limit")
            || (problem == Some("out_of_range")
                && c.get("ceiling_micros")
                    .or(c.get("price_limit_micros"))
                    .is_some()))
}

fn declared_in_usd(input: &Value) -> bool {
    input
        .get("currency")
        .and_then(Value::as_str)
        .is_none_or(|c| c == "USD")
}

#[test]
fn every_listing_is_stamped_as_the_cases_say() {
    let v = cases();
    for c in section(&v, "listing_cases") {
        let mut items: Vec<Value> = c["items"].as_array().unwrap().clone();
        let kind = c["kind"].as_str().unwrap();
        if kind == "skill" {
            let price = resolve_skill(table(c));
            for item in &mut items {
                stamp_skill(item, price);
            }
        } else if c["system_server"] == true {
            stamp_list(
                ListKind::Tools,
                &mut items,
                &tool_pricing::CompiledPricing::system_server(),
            );
        } else if let Some(backing) = c.get("backing") {
            // A virtual server's member, priced by its backing server's table
            // under its original name.
            let pricing = compile(backing.get("table"));
            for item in &mut items {
                let virtual_name = item["name"].as_str().unwrap().to_owned();
                let original = backing["original_names"][&virtual_name].as_str().unwrap();
                stamp_item(item, ListKind::Tools.price(&pricing, original), "call");
            }
        } else {
            let list_kind = match kind {
                "tool" => ListKind::Tools,
                "resource" => ListKind::Resources,
                "resource_template" => ListKind::ResourceTemplates,
                "prompt" => ListKind::Prompts,
                k => panic!("listing kind {k}"),
            };
            stamp_list(list_kind, &mut items, &compile(table(c)));
        }
        assert_eq!(Value::Array(items), c["expect"], "{}", c["name"]);
    }
}

/// One priced call on a run: the run's ceiling is read (the read check),
/// then the price is admitted against it in one atomic step.
#[tokio::test]
async fn every_admission_is_decided_as_the_cases_say() {
    let v = cases();
    for c in section(&v, "admission_cases") {
        let us = UsageState::new(None);
        let run = format!("run-{}", c["name"].as_str().unwrap().replace(' ', "-"));
        let spent = c["spent_micros"].as_i64().unwrap();
        let price = c["price_micros"].as_i64().unwrap();
        let ceiling = c["ceiling_micros"].as_i64();
        let caps = RunCaps::default().with_run_cost_ceiling(ceiling);
        // What the run has spent so far.
        if spent > 0 {
            us.run_commit("t", &run, 0, spent as f64 / 1e6).await;
        }
        let usage = us.run_usage("t", &run).await.unwrap();
        let read_refused = run_budget::evaluate(&caps, &usage, 0).is_some();
        let dims: Vec<_> = run_budget::price_dim_for(&caps, "t", &run, price)
            .into_iter()
            .collect();
        let outcome = if read_refused {
            ("refused", json!("read_check"))
        } else {
            let admitted =
                limits::admit(&us, None, dims.clone(), Shape::count().priced(price)).await;
            match admitted.unwrap() {
                Ok(_) => ("admitted", json!(!dims.is_empty())),
                Err(_) => ("refused", json!("admission")),
            }
        };
        let want = (
            c["expect"].as_str().unwrap(),
            c.get("refused_by")
                .or(c.get("price_dimension"))
                .cloned()
                .unwrap(),
        );
        assert_eq!(outcome, want, "{}", c["name"]);
    }
}

/// One priced call against the tenant's maximum price per call and the
/// installation's ceiling: the lower of the two binds.
#[test]
fn every_price_limit_is_decided_as_the_cases_say() {
    let v = cases();
    let cases = section(&v, "price_limit_cases");
    assert!(!cases.is_empty());
    for c in cases {
        let limit = brutor_gateway_core::services::tool_pricing::PriceLimit {
            tenant_micros: c["price_limit_micros"].as_i64().unwrap(),
            ceiling_micros: c["ceiling_micros"].as_i64().unwrap(),
        };
        let price = c["price_micros"].as_i64().unwrap();
        assert_eq!(
            limit.admits(price),
            c["expect"] == "admitted",
            "{}",
            c["name"]
        );
    }
}

/// A stored price no ceiling could have let through is read saturated, so
/// the admission refuses it rather than letting it through unpriced.
#[test]
fn a_price_beyond_every_bound_is_read_saturated() {
    use brutor_gateway_core::services::tool_pricing::price_micros;
    assert_eq!(price_micros(&json!(1000.5)), Some(1_000_500_000));
    assert_eq!(price_micros(&json!(100000)), Some(100_000_000_000));
    assert_eq!(price_micros(&json!(1e15)), Some(i64::MAX));
    assert_eq!(price_micros(&json!(u64::MAX)), Some(i64::MAX));
    assert_eq!(price_micros(&json!(-0.000001)), None);
    assert_eq!(price_micros(&json!(0.0000001)), None);
}
