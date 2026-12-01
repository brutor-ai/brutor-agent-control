// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Guard: an A2A agent card is denied by default, and an error never opens it.
//!
//! The bug class, found on all three routes that call a card (the outbound
//! and inbound proxy routes, A2A v1 `message:send`):
//!
//! 1. "a group with no card binding may call every card": the check ran only
//!    when the group's set of cards was not empty;
//! 2. a failed lookup of the caller's group read as "no group", and a caller
//!    with no group skipped the check: `usage::resolve_target_group` turns a
//!    database error into `None`, the reading for a caller to whom no group
//!    means nothing to check;
//! 3. a missing binding table, or missing A2A settings columns, read as "no
//!    binding" / "no A2A rule" in the group load.
//!
//! This guard pins, in production code: the A2A routes resolve the caller's
//! group with `resolve_target_group_checked` and never with the unchecked
//! reading, and never ask whether the card set is empty; the group load
//! special-cases no missing table or column. Behaviour is pinned by
//! `tests/integration/a2a_default_deny.rs`.
#[path = "support/roots.rs"]
mod roots;

use std::path::Path;

/// The source without comment lines and without the trailing test module.
fn production(src: &str) -> String {
    let mut out = String::new();
    let lines: Vec<&str> = src.lines().collect();
    for (i, line) in lines.iter().enumerate() {
        if line.starts_with("#[cfg(test)]")
            && lines
                .get(i + 1)
                .is_some_and(|next| next.trim_start().starts_with("mod "))
        {
            break;
        }
        if line.trim_start().starts_with("//") {
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

fn read(root: &Path, rel: &str) -> String {
    production(
        &std::fs::read_to_string(root.join(rel)).unwrap_or_else(|e| panic!("read {rel}: {e}")),
    )
}

const A2A_ROUTES: [&str; 2] = ["src/routes/a2a.rs", "src/routes/a2a_v1.rs"];

#[test]
fn the_a2a_routes_resolve_the_callers_group_with_the_checked_reading() {
    let root = roots::tree("community").expect("the Community tree");
    for file in A2A_ROUTES {
        let src = read(&root, file);
        assert!(
            !src.contains("resolve_target_group("),
            "{file} resolves the caller's group with `usage::resolve_target_group`, which reads a \
             database error as \"no group\"; use `resolve_target_group_checked` and refuse the error"
        );
        assert!(
            src.contains("resolve_target_group_checked("),
            "{file} no longer resolves the caller's group at all"
        );
    }
}

#[test]
fn no_a2a_route_reads_an_empty_card_set_as_every_card() {
    let root = roots::tree("community").expect("the Community tree");
    for file in A2A_ROUTES {
        let src = read(&root, file);
        assert!(
            !src.contains("effective_agent_card_ids.is_empty()"),
            "{file} asks whether the caller's card set is empty: a group with no card binding \
             reaches no card"
        );
    }
}

#[test]
fn the_group_load_reads_no_missing_table_or_column_as_empty() {
    let root = roots::tree("community").expect("the Community tree");
    let src = read(&root, "src/services/cache/group_cache.rs");
    for code in ["\"42P01\"", "\"42703\"", "ColumnNotFound"] {
        assert!(
            !src.contains(code),
            "group_cache.rs special-cases {code}: a table or column that cannot be read fails the \
             load, it never reads as \"no binding\" or \"no rule\""
        );
    }
}
