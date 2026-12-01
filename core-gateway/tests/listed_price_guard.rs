// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Guard: the price a listing advertises is the price the call is charged.
//!
//! Every authenticated listing the gateway serves for a priceable kind
//! (`tools/list`, `resources/list`, `resources/templates/list`,
//! `prompts/list` on the MCP proxy, its stream relay and a virtual server;
//! the system server's tools; the skills catalogue) carries each item's
//! price under `_meta["brutor/price"]` (`price` on a skill). The bug classes:
//!
//! * a list path that serves items without stamping them (an agent sees no
//!   price, or an upstream server's own `brutor/price`, and plans on it);
//! * a stamp that reads the table differently from the admission (the
//!   default where the admission reads an override), so the listed price is
//!   not the charged one.
//!
//! The first is a source scan of every list path; the second drives, for
//! every listing case of `tests/fixtures/tool_pricing_cases.json`, the stamp
//! and the admission's own resolution (`tool_pricing::capability_step_price`,
//! the function the MCP route passes to `run_controls::check`) and requires
//! them to agree. `tests/integration/tool_prices.rs` drives both through the
//! real route. Proven against two plants (logs of this stream).

#[path = "support/roots.rs"]
mod roots;

use std::fs;

use brutor_gateway_core::services::tool_pricing::{
    self, ListKind, PriceKind, StepPrice, compile, resolve_skill, stamp_list, stamp_skill,
};
use serde_json::Value;

fn cases() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/tool_pricing_cases.json"
    );
    serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap()
}

/// The price a call of `name` is admitted with (`None`: unpriced).
fn charged(pricing: &tool_pricing::CompiledPricing, cap: &str, name: &str) -> Option<i64> {
    match tool_pricing::capability_step_price(pricing, cap, name, "srv", "Server") {
        StepPrice::Priced { price, .. } => Some(price.micros),
        _ => None,
    }
}

/// For every listed tool, resource and prompt of every listing case, the
/// stamped price is the price its call is admitted with, and an unpriced
/// item carries no key.
#[test]
fn a_listed_price_is_the_admitted_price() {
    let v = cases();
    let mut checked = 0;
    for c in v["listing_cases"].as_array().unwrap() {
        let (cap, kind) = match c["kind"].as_str().unwrap() {
            "tool" if c.get("backing").is_none() && c["system_server"] != true => {
                ("tool", ListKind::Tools)
            }
            "resource" => ("resource", ListKind::Resources),
            "prompt" => ("prompt", ListKind::Prompts),
            _ => continue,
        };
        let pricing = compile(c.get("table").filter(|t| !t.is_null()));
        let mut items = c["items"].as_array().unwrap().clone();
        stamp_list(kind, &mut items, &pricing);
        for item in &items {
            let name = item[kind.name_field()].as_str().unwrap();
            let listed = item
                .pointer("/_meta/brutor~1price/amount_micros")
                .and_then(Value::as_i64);
            assert_eq!(
                listed,
                charged(&pricing, cap, name),
                "{}: {name} is listed at {listed:?}",
                c["name"]
            );
            checked += 1;
        }
    }
    assert!(
        checked >= 15,
        "the listing cases cover every kind ({checked})"
    );
}

/// A skill's listed price is the price its invocation is admitted with.
#[test]
fn a_listed_skill_price_is_the_admitted_price() {
    let v = cases();
    for c in v["listing_cases"].as_array().unwrap() {
        if c["kind"] != "skill" {
            continue;
        }
        let table = c.get("table").filter(|t| !t.is_null());
        let mut item = c["items"][0].clone();
        stamp_skill(&mut item, resolve_skill(table));
        let admitted = match StepPrice::of(PriceKind::Skill, resolve_skill(table), "s", "s", "s") {
            StepPrice::Priced { price, .. } => Some(price.micros),
            _ => None,
        };
        assert_eq!(
            item.pointer("/price/amount_micros").and_then(Value::as_i64),
            admitted,
            "{}",
            c["name"]
        );
    }
}

/// Every place a listing is served stamps it: the MCP proxy's JSON and
/// stream list paths, a virtual server's served lists, the system
/// server's `tools/list`, and the skills catalogue.
/// `(file, anchor, the stamp the anchor's function must call, how many
/// anchors)`; `|` separates stamps any one of which serves (the stream
/// relay stamps in `filter_sse_data`, which its own entry pins).
const STAMPED: &[(&str, &str, &str, usize)] = &[
    (
        "src/routes/mcp.rs",
        "mcp_listing::list_spec(",
        "tool_pricing::stamp_list_result(|filter_sse_data(",
        2,
    ),
    (
        "src/routes/mcp.rs",
        "fn filter_sse_data(",
        "tool_pricing::stamp_list_result(",
        1,
    ),
    (
        "src/routes/mcp.rs",
        "Some(\"tools/list\")",
        "tool_pricing::stamp_list_result(",
        1,
    ),
    // A virtual server's lists: every method's and the Portal's description
    // serve `served(`, whose builder completes every item it serves, and the
    // virtual server's completion stamps the price of the item's backing call
    // (the trait's default completion stamps nothing, so it must be this one).
    (
        "src/routes/vmcp.rs",
        "\"tools/list\" | \"resources/list\" | \"prompts/list\" =>",
        "served(",
        1,
    ),
    (
        "src/routes/vmcp.rs",
        "pub async fn caller_lists(",
        "served(",
        1,
    ),
    (
        "src/routes/vmcp.rs",
        "async fn served(",
        "vmcp_catalog::served_list(",
        1,
    ),
    (
        "src/services/vmcp_catalog.rs",
        "pub fn served_list(",
        "shown.complete(",
        1,
    ),
    (
        "src/routes/vmcp.rs",
        "fn complete(",
        "tool_pricing::stamp_item(",
        1,
    ),
    (
        "src/services/skill_orchestrator.rs",
        "to_catalog_json()",
        "tool_pricing::stamp_skill(",
        1,
    ),
];

/// The problems of one tree's list paths: each anchor must be followed by
/// its stamp within the same function.
fn stamping_problems(read: impl Fn(&str) -> String) -> Vec<String> {
    let mut problems = Vec::new();
    for (file, anchor, stamp, n) in STAMPED {
        let code = production(&read(file));
        let found = code.matches(anchor).count();
        if found < *n {
            problems.push(format!("{file}: {found} `{anchor}`, expected {n}"));
            continue;
        }
        for (at, _) in code.match_indices(anchor) {
            // The rest of the enclosing function: up to the next top-level
            // item.
            let rest = &code[at..];
            let end = rest.find("\n}\n").unwrap_or(rest.len());
            if !stamp.split('|').any(|s| rest[..end].contains(s)) {
                problems.push(format!(
                    "{file}: a list path at `{anchor}` serves items without `{stamp}`"
                ));
            }
        }
    }
    problems
}

/// Production code only: the file without its test modules (an inline
/// `#[cfg(test)] mod … { … }` is skipped up to its closing brace at column
/// 0; a `#[cfg(test)] mod …;` line is skipped).
fn production(src: &str) -> String {
    let lines: Vec<&str> = src.lines().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i];
        if line.starts_with("#[cfg(test)]")
            && lines
                .get(i + 1)
                .is_some_and(|next| next.starts_with("mod ") || next.starts_with("pub mod "))
        {
            let header = lines[i + 1];
            i += 2;
            if header.trim_end().ends_with('{') {
                while i < lines.len() && lines[i] != "}" {
                    i += 1;
                }
                i += 1;
            }
            continue;
        }
        out.push_str(line);
        out.push('\n');
        i += 1;
    }
    out
}

#[test]
fn every_list_path_stamps_its_items() {
    let community = roots::tree("community").expect("the Community tree");
    let problems =
        stamping_problems(|file| fs::read_to_string(community.join(file)).unwrap_or_default());
    assert!(
        problems.is_empty(),
        "a listing served without the price its calls are charged:\n{}",
        problems.join("\n")
    );
}

/// The plants: a virtual server whose completion skips the stamp, and a
/// served-list builder that skips the completion, are each caught.
#[test]
fn the_scan_catches_a_list_path_that_skips_the_stamp() {
    let community = roots::tree("community").expect("the Community tree");
    for (planted, from, to) in [
        (
            "src/routes/vmcp.rs",
            "tool_pricing::stamp_item(",
            "let _ = (",
        ),
        (
            "src/services/vmcp_catalog.rs",
            "shown.complete(",
            "let _ = (",
        ),
        (
            "src/routes/vmcp.rs",
            "vmcp_catalog::served_list(",
            "Vec::from((",
        ),
    ] {
        let problems = stamping_problems(|file| {
            let code = fs::read_to_string(community.join(file)).unwrap_or_default();
            if file == planted {
                code.replacen(from, to, 1)
            } else {
                code
            }
        });
        assert!(
            problems
                .iter()
                .any(|p| p.starts_with(planted) && p.contains("without")),
            "{planted} without `{from}`: {problems:?}"
        );
    }
}
