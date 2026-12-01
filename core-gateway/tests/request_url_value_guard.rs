// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Guard: a request's path parameters and query string are read by
//! `services::url_params`, never by axum's own extractors.
//!
//! axum's `Path` and `Query` answer a parameter they cannot read with
//! serde's message, which quotes the value (`Cannot parse `id` with value
//! `hunter2` to a `u32``, `unknown variant `hunter2``): a secret pasted
//! into a URL came back in the answer. `url_params::{Path, Query}` answer
//! the same statuses and text with every submitted value cut out. They keep
//! axum's names (the OpenAPI generator recognises a parameter by its
//! extractor's name), so what this guard reads is where a name comes from.
//!
//! What fails, in `src/` and the Enterprise workspace's `src/` (but
//! `services/url_params.rs`, which wraps axum's `Path`, and its tests,
//! which hold axum's answers beside its own):
//! - a `use` of axum that names `Path`, `Query` or `Form` (also inside
//!   braces, over several lines, renamed with `as`), a glob of
//!   `axum::extract` or of `axum`, or `axum::extract` itself renamed;
//! - the path `extract::Path`, `extract::Query`, `extract::Form` or
//!   `axum::Form` anywhere in code (a parameter, a call to `try_from_uri`);
//! - a parameter typed `Path<..>` or `Query<..>` (also `Option<..>`) in a
//!   file that does not import that name from `url_params`.
//!
//! `Form` is axum's urlencoded body, refused for the same reason; no route
//! reads one today, so it has no replacement until one does.

#[path = "support/roots.rs"]
mod roots;

use std::fs;
use std::path::{Path, PathBuf};

const EXTRACTORS: [&str; 3] = ["Path", "Query", "Form"];
const WRAPPER: &str = "url_params.rs";
const WRAPPER_TESTS: &str = "url_params_tests.rs";

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() {
            if p.file_name().is_some_and(|n| n == "target") {
                continue;
            }
            rust_files(&p, out);
        } else if p.extension().and_then(|s| s.to_str()) == Some("rs") {
            out.push(p);
        }
    }
}

/// `text` without `//` comments (line by line, so line numbers hold).
fn code_lines(text: &str) -> Vec<&str> {
    text.lines()
        .map(|l| l.split("//").next().unwrap_or(""))
        .collect()
}

fn is_ident_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// Whether `word` occurs in `code` as a whole identifier.
fn has_word(code: &str, word: &str) -> bool {
    code.match_indices(word).any(|(at, _)| {
        let before = code[..at].chars().next_back();
        let after = code[at + word.len()..].chars().next();
        !before.is_some_and(is_ident_char) && !after.is_some_and(is_ident_char)
    })
}

/// Every `use` statement rooted at axum, with the lines it starts and ends
/// on, joined into one line when it spans several.
fn axum_uses(lines: &[&str]) -> Vec<(usize, usize, String)> {
    let mut out = Vec::new();
    let mut open: Option<(usize, String)> = None;
    for (i, line) in lines.iter().enumerate() {
        let t = line.trim();
        if open.is_none() {
            let rest = t
                .strip_prefix("pub use ")
                .or_else(|| t.strip_prefix("pub(crate) use "))
                .or_else(|| t.strip_prefix("use "));
            let Some(rest) = rest else {
                continue;
            };
            let rest = rest.trim_start_matches("::");
            if !(rest.starts_with("axum::") || rest.starts_with("axum;") || rest == "axum") {
                continue;
            }
            open = Some((i + 1, String::new()));
        }
        if let Some((_, buf)) = open.as_mut() {
            buf.push(' ');
            buf.push_str(t);
            if t.contains(';') {
                let (start, stmt) = open.take().unwrap();
                out.push((start, i + 1, stmt));
            }
        }
    }
    out
}

/// The parameter type a line declares, if it is `Path<..>` or `Query<..>`
/// unqualified (also inside `Option<..>`): `Path((a, b)): Path<(String,
/// String)>,` gives `Path`.
fn typed_parameter(code: &str) -> Option<&'static str> {
    let (pattern, ty) = code.trim().split_once(": ")?;
    if pattern.is_empty() || pattern.starts_with("pub ") || pattern.contains("let ") {
        return None;
    }
    let ty = ty.strip_prefix("Option<").unwrap_or(ty);
    ["Path", "Query"]
        .into_iter()
        .find(|name| ty.strip_prefix(name).is_some_and(|r| r.starts_with('<')))
}

/// Every offence in one file's text, as `name:line: text`.
fn offences(name: &str, text: &str) -> Vec<String> {
    let lines = code_lines(text);
    let mut found = Vec::new();
    let mut flag = |line: usize, why: &str| {
        found.push(format!(
            "{name}:{line}: {why}: {}",
            text.lines().nth(line - 1).unwrap_or("").trim()
        ));
    };
    let uses = axum_uses(&lines);
    for (line, _, stmt) in &uses {
        let line = *line;
        let named = EXTRACTORS.iter().any(|w| has_word(stmt, w));
        let glob = stmt.contains("extract::*") || stmt.contains("axum::*");
        let renamed = stmt.contains("extract as ");
        if named || glob || renamed {
            flag(line, "axum's extractor imported");
        }
    }
    let in_use = |line: usize| uses.iter().any(|(s, e, _)| (*s..=*e).contains(&line));
    for (i, code) in lines.iter().enumerate() {
        if in_use(i + 1) {
            continue;
        }
        let qualified = [
            "extract::Path",
            "extract::Query",
            "extract::Form",
            "axum::Form",
        ]
        .iter()
        .any(|p| has_word(code, p.rsplit("::").next().unwrap()) && contains_path(code, p));
        if qualified {
            flag(i + 1, "axum's extractor named");
        }
    }
    let imports: Vec<&str> = lines
        .iter()
        .copied()
        .filter(|l| l.contains("url_params::"))
        .collect();
    for (i, code) in lines.iter().enumerate() {
        let Some(ty) = typed_parameter(code) else {
            continue;
        };
        if !imports.iter().any(|l| has_word(l, ty)) {
            flag(i + 1, "a parameter not read by url_params");
        }
    }
    found.sort();
    found.dedup();
    found
}

/// Whether `code` holds the path `p` (`extract::Query`) followed by no more
/// identifier characters (`extract::QueryRejection` is not it).
fn contains_path(code: &str, p: &str) -> bool {
    code.match_indices(p).any(|(at, _)| {
        !code[at + p.len()..]
            .chars()
            .next()
            .is_some_and(is_ident_char)
    })
}

fn scanned_files() -> Vec<PathBuf> {
    let community = roots::tree("community").expect("the Community root");
    let mut files = Vec::new();
    rust_files(&community.join("src"), &mut files);
    if let Some(ent) = roots::tree("enterprise") {
        rust_files(&ent.join("src"), &mut files);
    }
    files
}

#[test]
fn no_handler_reads_the_url_with_axums_extractors() {
    let files = scanned_files();
    assert!(
        files.len() > 100,
        "the scan read the sources: {}",
        files.len()
    );
    assert!(
        files
            .iter()
            .any(|f| f.ends_with(format!("services/{WRAPPER}"))),
        "the wrapper is where the guard expects it"
    );
    let mut found = Vec::new();
    for f in files
        .iter()
        .filter(|f| !f.ends_with(WRAPPER) && !f.ends_with(WRAPPER_TESTS))
    {
        let name = f.display().to_string();
        let text = fs::read_to_string(f).unwrap();
        found.extend(offences(&name, &text));
    }
    assert!(
        found.is_empty(),
        "axum's Path/Query/Form repeat the value they refuse; import \
         Path and Query from services::url_params:\n{}",
        found.join("\n")
    );
}

/// The guard catches each shape it forbids, and lets the shapes the code
/// base writes with `url_params` pass.
#[test]
fn the_guard_catches_axums_url_extractors() {
    for (planted, why) in [
        ("use axum::extract::{Path, State};\n", "imported"),
        ("use axum::extract::Query;\n", "imported"),
        ("use ::axum::extract::Path as P;\n", "imported"),
        (
            "use axum::{\n    Router,\n    extract::{Query, State},\n};\n",
            "imported",
        ),
        ("use axum::Form;\n", "imported"),
        ("use axum::extract::*;\n", "imported"),
        ("use axum::extract as ex;\n", "imported"),
        ("pub use axum::extract::Path;\n", "imported"),
        (
            "    axum::extract::Query(page): axum::extract::Query<EventsPage>,\n",
            "named",
        ),
        (
            "    let q = axum::extract::Query::<Filters>::try_from_uri(&uri);\n",
            "named",
        ),
        ("    axum::Form(f): axum::Form<Login>,\n", "named"),
        ("    Path(id): Path<String>,\n", "not read by url_params"),
        (
            "    Query(q): Query<ListQuery>,\n",
            "not read by url_params",
        ),
        ("    id: Path<String>,\n", "not read by url_params"),
        (
            "    Path((a, b)): Path<(String, String)>,\n",
            "not read by url_params",
        ),
        (
            "    q: Option<Query<ListQuery>>,\n",
            "not read by url_params",
        ),
    ] {
        let found = offences("src/routes/other.rs", planted);
        assert_eq!(found.len(), 1, "{planted:?} -> {found:?}");
        assert!(found[0].contains(why), "{planted:?} -> {found:?}");
    }

    let allowed = r#"
use axum::extract::{Multipart, State};
use axum::extract::rejection::QueryRejection;
use axum::http::uri::PathAndQuery;
use axum::extract::MatchedPath;
use crate::services::url_params::{Path, Query};
use std::path::Path as FsPath;
    Path(id): Path<String>,
    Path((a, b)): Path<(String, String)>,
    Query(q): Query<ListQuery>,
    q: Option<Query<ListQuery>>,
    fn q<'q>() -> sqlx::query::Query<'q, sqlx::Postgres, sqlx::postgres::PgArguments> {}
    // use axum::extract::Path;
    // Query(q): axum::extract::Query<X>,
    params(("server_id" = String, Path, description = "id")),
"#;
    let found = offences("src/routes/other.rs", allowed);
    assert!(found.is_empty(), "{found:?}");
    let enterprise =
        "use brutor_gateway_core::services::url_params::Query;\n    Query(q): Query<X>,\n";
    assert!(offences("enterprise/src/routes/x.rs", enterprise).is_empty());
}

// ---------------------------------------------------------------------------
// What the refusal itself may repeat: a closed vocabulary's members only
// ---------------------------------------------------------------------------

#[derive(serde::Deserialize, Debug)]
#[serde(rename_all = "kebab-case")]
enum Grade {
    AlphaGrade,
    BetaGrade,
}

#[derive(serde::Deserialize, Debug)]
struct Filter {
    #[serde(default, rename = "first")]
    _first: Option<Grade>,
    #[serde(default, rename = "second")]
    _second: Option<Grade>,
    #[serde(default, rename = "name")]
    _name: Option<String>,
}

/// (query, what may never come back): a near miss of a member, and a
/// member's word sent as free text, are never repeated.
const URL_CASES: &[(&str, &[&str])] = &[
    ("first=alpha-grade&second=Alpha-grade", &["Alpha-grade"]),
    (
        "first=alpha-grade&second=alpha-grade%E2%80%8B",
        &["alpha-grade\u{200b}"],
    ),
    (
        "name=alpha-grade&second=gamma-free-1",
        &["alpha-grade", "gamma-free-1"],
    ),
    (
        "first=alpha-grade&name=alpha-grade&second=gamma-free-2",
        &["alpha-grade"],
    ),
];

fn url_echoes(sanitise: impl Fn(&str, &str) -> String) -> Vec<String> {
    URL_CASES
        .iter()
        .flat_map(|(query, forbidden)| {
            let raw = serde_urlencoded::from_str::<Filter>(query)
                .unwrap_err()
                .to_string();
            let text = sanitise(&raw, query);
            forbidden
                .iter()
                .filter(|f| text.contains(**f))
                .map(|f| format!("{query}: {f:?} in {text:?}"))
                .collect::<Vec<_>>()
        })
        .collect()
}

fn real_query_refusal(query: &str) -> String {
    brutor_gateway_core::services::url_params::from_query::<Filter>(query)
        .unwrap_err()
        .text()
        .to_owned()
}

fn sent_values(query: &str) -> serde_json::Value {
    serde_json::Value::Array(
        url::form_urlencoded::parse(query.as_bytes())
            .map(|(_, v)| serde_json::Value::String(v.into_owned()))
            .collect(),
    )
}

/// `Query`'s refusal keeps a member where it was sent and nothing else.
#[test]
fn a_query_refusal_repeats_no_value_but_a_member() {
    let found = url_echoes(|_, query| real_query_refusal(query));
    assert!(found.is_empty(), "{}", found.join("\n"));
    let kept = real_query_refusal("first=alpha-grade&second=gamma-free-3");
    assert!(
        kept.contains("expected `alpha-grade` or `beta-grade`"),
        "{kept}"
    );
}

/// Plants: an exception that spares every value sent (a near miss among
/// them) and one that spares the vocabulary's words wherever they were
/// sent are both caught.
#[test]
fn the_check_catches_a_query_refusal_that_echoes() {
    use brutor_gateway_core::services::json_body::cut_except;
    let every = url_echoes(|raw, query| {
        let all = url::form_urlencoded::parse(query.as_bytes())
            .map(|(_, v)| v.into_owned())
            .collect();
        cut_except(raw, &sent_values(query), &all)
    });
    assert!(every.iter().any(|e| e.contains("Alpha-grade")), "{every:?}");
    let vocabulary = url_echoes(|raw, query| {
        let words = ["alpha-grade", "beta-grade"].map(str::to_owned).into();
        cut_except(raw, &sent_values(query), &words)
    });
    assert!(
        vocabulary.iter().any(|e| e.contains("name=alpha-grade")),
        "{vocabulary:?}"
    );
}
