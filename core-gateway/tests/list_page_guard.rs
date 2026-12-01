// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Guard: no Community gateway route takes a page size without a position.
//!
//! A list that takes a `limit` and nothing else cuts the list where the limit
//! falls and says nothing: the caller shows the first page as if it were
//! everything. Every route query of `src/routes` that takes a size takes
//! `offset` (or `page`) too, and its answer carries the total, or it is
//! listed below with the reason it is not a page of a list. The scan is
//! `tests/support/list_page_scan.rs`; the Enterprise workspace holds its own
//! routes to it (`enterprise/tests/list_page_guard.rs`).

#[path = "support/list_page_scan.rs"]
mod scan;

use std::path::Path;

/// `(file, struct or function, reason)`.
const EXEMPT: &[(&str, &str, &str)] = &[
    (
        "src/routes/runs.rs",
        "EventsPage",
        "a cursor stream: `after_seq` with the `next_after_seq` the answer carries reaches every event in seq order",
    ),
    (
        "src/routes/audit.rs",
        "VerifyQuery",
        "a verification walk in batches, not a list: `from_seq` and `limit` bound one pass, and the report says \
         `truncated` when the pass stopped at the limit",
    ),
    (
        "src/routes/a2a_v1.rs",
        "ListTasksQuery",
        "the A2A v1.0.0 ListTasks contract: `pageSize` with the `nextPageToken` the answer carries (a cursor)",
    ),
    (
        "src/routes/a2a_v1.rs",
        "ListPushConfigsQuery",
        "the A2A v1.0.0 push-config list: `pageSize` with the `nextPageToken` the answer carries (a cursor)",
    ),
    (
        "src/routes/run_policy_assurance.rs",
        "samples",
        "a cursor stream: `after` with the `next` cursor (and the total) the answer carries reaches every sample",
    ),
];

fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

#[test]
fn every_route_query_that_takes_a_size_takes_a_position() {
    let found = scan::scan(root(), &["src/routes"], EXEMPT);
    assert!(
        found.is_empty(),
        "route queries that take a size and no offset (they cut the list silently):\n{}",
        found.join("\n")
    );
}

#[test]
fn every_exemption_names_a_struct_or_function_that_exists() {
    for (file, name, reason) in EXEMPT {
        assert!(!reason.trim().is_empty(), "{file}::{name} has no reason");
        let src = std::fs::read_to_string(root().join(file)).expect("read");
        assert!(
            src.contains(&format!("struct {name} ")) || src.contains(&format!("fn {name}(")),
            "{file}::{name} is exempt but is not there"
        );
    }
}

#[test]
fn the_scan_names_a_planted_limit_only_query_and_map_reader() {
    let planted = r#"
#[derive(Debug, Deserialize)]
pub struct PlantedQuery {
    pub status: Option<String>,
    pub limit: Option<i64>,
}

#[derive(Debug, Deserialize)]
pub struct PagedQuery {
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

async fn planted_map(Query(q): Query<HashMap<String, String>>) -> Response {
    let limit = q.get("limit");
    todo!()
}

async fn paged_map(Query(q): Query<HashMap<String, String>>) -> Response {
    let limit = q.get("limit");
    let offset = q.get("offset");
    todo!()
}
"#;
    assert_eq!(
        scan::violations("src/routes/planted.rs", planted, &[]),
        [
            "src/routes/planted.rs::PlantedQuery",
            "src/routes/planted.rs::planted_map"
        ]
    );
    let exempt = [("src/routes/planted.rs", "PlantedQuery", "a reason")];
    assert_eq!(
        scan::violations("src/routes/planted.rs", planted, &exempt),
        ["src/routes/planted.rs::planted_map"]
    );
}

// ---------------------------------------------------------------------------
// Silent caps: nothing is cut where a cap falls and the answer says nothing
// ---------------------------------------------------------------------------

/// `(file, function, reason)` of the literal SQL caps (`LIMIT <n>` with `n`
/// 3 or more, `LIMIT {CONST}`) of `src/` and `crates/`. `LIMIT 1` (a one-row
/// probe) and `LIMIT 2` (a uniqueness check) are fine by rule; anything
/// else that shapes an answer pages it, says it is truncated with the total,
/// or refuses.
const SQL_CAPS: &[(&str, &str, &str)] = &[
    (
        "src/services/edition_guard.rs",
        "direct_checks",
        "the edition check counts a table's rows up to ROW_CAP and its answer says `1000 or more rows` at the cap \
         (`rows`): a bound it states, and any row at all is the finding",
    ),
    (
        "src/services/edition_guard.rs",
        "value_check_sql",
        "the edition check counts the rows that hold a value up to ROW_CAP and its answer says `1000 or more rows` \
         at the cap (`rows`): a bound it states, and any row at all is the finding",
    ),
    (
        "src/services/record_reach.rs",
        "prune",
        "internal retention, never an answer: deletes in batches of PRUNE_BATCH until a batch is short, so every \
         row past retention goes in the sweep",
    ),
];

/// `(file, function, reason)` of the route statements that bind a window
/// name with `.clamp(`, `.min(` or `.max(`: none. A window out of range is
/// refused (400, coded, the bound named), never clamped.
const CLAMPS: &[(&str, &str, &str)] = &[];

/// `(file, function, reason)` of the literal `.take(n)` calls of the routes:
/// none.
const TAKES: &[(&str, &str, &str)] = &[];

#[test]
fn no_sql_text_caps_an_answer_silently() {
    let found = scan::scan_with(
        root(),
        &["src", "crates"],
        SQL_CAPS,
        scan::sql_limit_violations,
    );
    assert!(
        found.is_empty(),
        "literal SQL caps (page, state the truncation, or refuse; or list it with its reason):\n{}",
        found.join("\n")
    );
}

#[test]
fn no_route_clamps_a_window() {
    let found = scan::scan_with(root(), &["src/routes"], CLAMPS, scan::clamp_violations);
    assert!(
        found.is_empty(),
        "route windows clamped instead of refused:\n{}",
        found.join("\n")
    );
}

#[test]
fn no_route_cuts_an_iterator_at_a_literal_count() {
    let found = scan::scan_with(root(), &["src/routes"], TAKES, scan::take_violations);
    assert!(
        found.is_empty(),
        "literal .take(n) in routes (refuse more than the limit instead):\n{}",
        found.join("\n")
    );
}

#[test]
fn every_cap_exemption_names_a_function_that_exists_and_says_why() {
    for exempt in [SQL_CAPS, CLAMPS, TAKES] {
        scan::check_exemptions(root(), exempt);
    }
}

#[test]
fn the_cap_scans_name_a_planted_cap_clamp_and_take() {
    let planted = r##"
const MAX_ROWS: i64 = 50;

async fn planted_list(db: &PgPool) {
    sqlx::query("SELECT * FROM t ORDER BY id LIMIT 500").fetch_all(db).await;
    let q = format!("SELECT * FROM t LIMIT {MAX_ROWS}");
    let raw = r#"SELECT * FROM t
        LIMIT 25"#;
}

async fn fine(db: &PgPool) {
    // LIMIT 900 in a comment is no query.
    sqlx::query("SELECT 1 FROM t WHERE id = $1 LIMIT 1").fetch_optional(db).await;
    sqlx::query("SELECT id FROM t WHERE name = $1 LIMIT 2").fetch_all(db).await;
    sqlx::query("SELECT * FROM t LIMIT $1 OFFSET $2").fetch_all(db).await;
    let c = '"';
    let s = "LIMITS 300 and RATE_LIMIT 40 are words";
}

async fn planted_route(Query(params): Query<ListQuery>) -> Response {
    let page = params.page.unwrap_or(1).max(1);
    let page_size: i64 = params.page_size.unwrap_or(50).clamp(1, 200);
    let (limit, offset) = if let Some(p) = params.page {
        let ps = params.page_size.unwrap_or(20).min(100);
        (ps, (p - 1) * ps)
    } else {
        (20, 0)
    };
    let ids: Vec<String> = params.ids.split(',').take(200).map(String::from).collect();
    let short: String = params.name.chars().take(300).collect();
    let total = rows.len().min(10);
    todo!()
}

#[cfg(test)]
mod tests {
    fn in_a_test() {
        let limit = 5.min(3);
        let q = "SELECT * FROM t LIMIT 99";
        let v: Vec<_> = it.take(7).collect();
    }
}
"##;
    let file = "src/routes/planted.rs";
    assert_eq!(
        scan::sql_limit_violations(file, planted, &[]),
        [
            "src/routes/planted.rs::planted_list: LIMIT 500",
            "src/routes/planted.rs::planted_list: LIMIT {MAX_ROWS}",
            "src/routes/planted.rs::planted_list: LIMIT 25",
        ]
    );
    assert_eq!(
        scan::clamp_violations(file, planted, &[]),
        [
            "src/routes/planted.rs::planted_route: let page",
            "src/routes/planted.rs::planted_route: let page_size: i64",
            "src/routes/planted.rs::planted_route: let (limit, offset)",
        ]
    );
    assert_eq!(
        scan::take_violations(file, planted, &[]),
        ["src/routes/planted.rs::planted_route: .take(200)"]
    );
    let exempt = [
        (file, "planted_list", "a reason"),
        (file, "planted_route", "a reason"),
    ];
    assert!(scan::sql_limit_violations(file, planted, &exempt).is_empty());
    assert!(scan::clamp_violations(file, planted, &exempt).is_empty());
    assert!(scan::take_violations(file, planted, &exempt).is_empty());
}
