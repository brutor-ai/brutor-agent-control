// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Replay re-decides recorded steps under the contract it names, and that is
//! all it does.
//!
//! Two promises rest on that, and each was broken once without a test
//! noticing:
//!
//! * **Nothing is sent upstream.** No model, MCP server, agent or skill is
//!   called; no token is spent. The code never had such a path, but its
//!   comments said it did ("dispatch judge and LLM work", "replays hit live
//!   providers", "re-runs recorded production requests"), and a comment
//!   like that is how the next change adds one.
//! * **The named contract decides, never the live configuration.** The
//!   runner stored the run's `contract_id` and then evaluated every step
//!   against the AI System's configuration as it stood at that moment, so a
//!   replay "of the candidate contract" judged something else.
//!
//! The guard holds the class, on the production code of
//! `src/services/replay/` (`#[cfg(test)]` modules and comments removed):
//!
//! 1. no identifier of an upstream call path (an HTTP client, the gateway's
//!    shared state, a provider adapter, the routes, the live counters);
//! 2. no function that reads the live configuration for a decision
//!    (`decide_for_agent*`, the autonomy resolvers, the group cache);
//! 3. every table its SQL names is a replay table, the recorded steps or the
//!    contracts ([`TABLES`]);
//! 4. the functions that take a database handle are exactly [`POOL_FNS`]:
//!    the per-step decision takes the contract and the step, nothing else,
//!    so it cannot read anything live.
//!
//! And on the replay code of both planes, comments and docstrings included,
//! no wording that says replay sends, re-runs or bills anything
//! ([`STALE_WORDING`]).
//!
//! A third promise came with change previews: **a draft never reaches live
//! traffic.** A preview's closure is read by the replay contract loader and
//! by nothing else in the gateway: no file of the Core Gateway's source
//! (both editions) but `src/services/replay/contract.rs` names its table or
//! the run columns that point at it ([`PREVIEW_NAMES`], [`PREVIEW_READERS`]).
//! `tests/integration/replay_preview.rs` proves the same from behaviour: a
//! live decision on a configuration with a permissive preview decides as
//! the configuration does.
#[path = "support/roots.rs"]
mod roots;

use std::fs;
use std::path::Path;

use regex_lite::Regex;

/// Identifiers of a path that leaves the process. Any of them in replay code
/// is a way to send something upstream.
const UPSTREAM: &[&str] = &[
    "reqwest",
    "hyper::",
    "client_builder",
    "outbound_policy",
    "SharedState",
    "AppState",
    "http_client",
    "crate::routes",
    "llm_adapter",
    "anthropic_adapter",
    "providers::",
    "mcp_client",
    "a2a_client",
    "skill_runner",
    "guardrails::",
    "UsageState",
    "usage_state",
    "Counters::Live",
];

/// Functions that decide from the live configuration. Replay decides from
/// the contract it names.
const LIVE_DECISIONS: &[&str] = &[
    "decide_for_agent",
    "resolve_for_agent",
    "resolve_for_group",
    "enforce_for_group",
    "group_cache",
    "GroupCache",
];

/// The tables replay code may name: its own, the recorded steps, and the
/// contracts it evaluates.
const TABLES: &[&str] = &[
    "ai_system_replay_suites",
    "ai_system_replay_cases",
    "ai_system_replay_runs",
    "proxy_logs",
    "ai_system_contracts",
    "ai_system_change_previews",
];

/// What names a change preview's closure, or the run columns that point at
/// one.
const PREVIEW_NAMES: &[&str] = &["ai_system_change_previews", "preview_id", "preview_side"];

/// The only files of the gateway's source that may name them: the replay
/// contract loader, which evaluates a preview exactly as a contract, and the
/// runner, which reads which one a run names.
const PREVIEW_READERS: &[&str] = &["services/replay/contract.rs", "services/replay/runner.rs"];

/// `(file, the functions in it that take a database handle)`. The per-step
/// decision (`executor::evaluate_action`) is not among them.
const POOL_FNS: &[(&str, &[&str])] = &[
    (
        "contract.rs",
        &["load", "load_named", "read_contract", "read_preview"],
    ),
    ("executor.rs", &["load_actions", "replay_case"]),
    (
        "runner.rs",
        &[
            "load_suite",
            "load_cases",
            "execute_run",
            "with_run_claim",
            "sweep_pending",
            "run_suite",
            "run_named",
            "execute_into",
            "finish_failed",
            "run_replay_loop",
            // Whose runs wait, and one tenant's sweep: they pick, and judge nothing.
            "tenants_with_pending",
            "sweep_of",
        ],
    ),
    ("diff.rs", &[]),
    ("mod.rs", &[]),
];

/// Claims that replay sends, re-runs or bills something. Case-insensitive.
const STALE_WORDING: &[&str] = &[
    r"live providers?",
    r"dispatch(es)? judge",
    r"real money",
    r"same guardrails",
    r"trajectory replay",
    r"replays? hits?\b",
    r"re-?runs? (the )?(recorded|production|request)",
    r"real gateway path",
    r"replay real traffic",
    r"billed twice",
    r"re-?issu(e|es|ing) (the )?(root|recorded|first) request",
    r"provider latency",
];

/// The replay files of the control plane, relative to its root.
const CONTROL_FILES: &[&str] = &[
    "app/database/models/ai_system_replay.py",
    "app/services/ai_system_replay_service.py",
    "app/services/ai_system_lifecycle_gate.py",
    "app/api/v1/endpoints/admin/ai_system_response.py",
    "app/api/v1/endpoints/admin/ai_system_change_previews.py",
    "app/services/ai_system_change_preview.py",
    "app/services/ai_system_change_ops.py",
    "app/services/replay_data.py",
    "tests/test_ai_system_replay_sampling.py",
    "tests/test_ai_system_replay_contract.py",
];

/// The source with `#[cfg(test)] mod … { … }` blocks blanked (line numbers
/// kept) and line comments removed.
fn production(src: &str) -> String {
    let lines: Vec<&str> = src.lines().collect();
    let mut out = Vec::with_capacity(lines.len());
    let mut i = 0;
    while i < lines.len() {
        let is_test_mod = lines[i].trim() == "#[cfg(test)]"
            && lines
                .get(i + 1)
                .is_some_and(|n| n.trim_start().starts_with("mod ") && n.contains('{'));
        if is_test_mod {
            let mut depth = 0i64;
            let mut j = i + 1;
            out.push(String::new());
            loop {
                depth += lines[j].matches('{').count() as i64;
                depth -= lines[j].matches('}').count() as i64;
                out.push(String::new());
                j += 1;
                if depth <= 0 || j >= lines.len() {
                    break;
                }
            }
            i = j;
            continue;
        }
        let l = lines[i];
        let code = match l.find("//") {
            Some(p) if !l[..p].contains('"') => &l[..p],
            _ => l,
        };
        out.push(code.to_string());
        i += 1;
    }
    out.join("\n")
}

fn line_of(src: &str, at: usize) -> usize {
    src[..at].matches('\n').count() + 1
}

/// What is wrong with the replay module's production code: `files` are
/// `(file name in src/services/replay/, source)`.
fn code_problems(files: &[(String, String)]) -> Vec<String> {
    let table = Regex::new(r"(?i)\b(?:from|join|into|update)\s+([a-z_][a-z0-9_]*)").unwrap();
    let pool_fn = Regex::new(r"fn\s+([a-z_][a-z0-9_]*)\s*(?:<[^>]*>)?\s*\(([^)]*)\)").unwrap();
    let mut out = Vec::new();
    for (name, src) in files {
        let code = production(src);
        for needle in UPSTREAM {
            for (at, _) in code.match_indices(needle) {
                out.push(format!(
                    "{name}:{}: names `{needle}`, an upstream call path; replay sends nothing",
                    line_of(&code, at)
                ));
            }
        }
        for needle in LIVE_DECISIONS {
            for (at, _) in code.match_indices(needle) {
                out.push(format!(
                    "{name}:{}: calls `{needle}`, which decides from the live configuration; \
                     replay decides from the contract it names",
                    line_of(&code, at)
                ));
            }
        }
        for cap in table.captures_iter(&code) {
            let t = cap.get(1).unwrap();
            if !TABLES.contains(&t.as_str()) {
                out.push(format!(
                    "{name}:{}: reads table `{}`; replay reads only {TABLES:?}",
                    line_of(&code, t.start()),
                    t.as_str()
                ));
            }
        }
        let allowed: &[&str] = POOL_FNS
            .iter()
            .find(|(f, _)| f == name)
            .map(|(_, fns)| *fns)
            .unwrap_or(&[]);
        if !POOL_FNS.iter().any(|(f, _)| f == name) {
            out.push(format!(
                "{name}: a replay file this guard does not list; add it to POOL_FNS"
            ));
        }
        let mut seen = Vec::new();
        for cap in pool_fn.captures_iter(&code) {
            let (f, params) = (cap.get(1).unwrap().as_str(), cap.get(2).unwrap().as_str());
            if params.contains("PgPool") || params.contains("PgConnection") {
                seen.push(f.to_string());
                if !allowed.contains(&f) {
                    out.push(format!(
                        "{name}:{}: `{f}` takes a database handle; only {allowed:?} may (the \
                         per-step decision is given the contract and the step)",
                        line_of(&code, cap.get(0).unwrap().start())
                    ));
                }
            }
        }
        for f in allowed {
            if !seen.iter().any(|s| s == f) {
                out.push(format!(
                    "{name}: `{f}` is listed as taking a database handle and no longer does; \
                     remove it from POOL_FNS"
                ));
            }
        }
    }
    out
}

/// Files of `files` (`(path relative to the source root, source)`) that name
/// a change preview without being a [`PREVIEW_READERS`] file. Comments and
/// test modules are not read: only code that runs can reach a preview.
fn preview_problems(files: &[(String, String)]) -> Vec<String> {
    let mut out = Vec::new();
    for (path, src) in files {
        if PREVIEW_READERS.iter().any(|r| path.ends_with(r)) {
            continue;
        }
        let code = production(src);
        for needle in PREVIEW_NAMES {
            for (at, _) in code.match_indices(needle) {
                out.push(format!(
                    "{path}:{}: names `{needle}`; only {PREVIEW_READERS:?} may read a change \
                     preview, so no live decision can see a draft",
                    line_of(&code, at)
                ));
            }
        }
    }
    out
}

/// Every `.rs` file under `dir`, recursively, as `(path relative to dir, source)`.
fn walk_rs(dir: &Path, prefix: &str, out: &mut Vec<(String, String)>) {
    for entry in fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .flatten()
    {
        let p = entry.path();
        let name = p.file_name().unwrap().to_string_lossy().to_string();
        let rel = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}/{name}")
        };
        if p.is_dir() {
            walk_rs(&p, &rel, out);
        } else if p.extension().and_then(|s| s.to_str()) == Some("rs") {
            out.push((rel, fs::read_to_string(&p).unwrap()));
        }
    }
}

/// Stale wording in `files` (`(path, text)`), comments included.
fn wording_problems(files: &[(String, String)]) -> Vec<String> {
    let patterns: Vec<Regex> = STALE_WORDING
        .iter()
        .map(|p| Regex::new(&format!("(?i){p}")).unwrap())
        .collect();
    let mut out = Vec::new();
    for (path, text) in files {
        // A phrase may wrap across a comment line.
        let joined = Regex::new(r"\s*\n\s*(?://[/!]?|#)?\s*")
            .unwrap()
            .replace_all(text, " ");
        for p in &patterns {
            for m in p.find_iter(&joined) {
                out.push(format!(
                    "{path}: says \"{}\"; replay re-decides recorded steps under a contract and \
                     sends, re-runs and bills nothing",
                    m.as_str()
                ));
            }
        }
    }
    out
}

fn read_dir_rs(dir: &Path) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("rs"))
        .map(|p| {
            (
                p.file_name().unwrap().to_string_lossy().to_string(),
                fs::read_to_string(&p).unwrap(),
            )
        })
        .collect();
    out.sort();
    out
}

#[test]
fn replay_code_sends_nothing_and_decides_from_the_named_contract() {
    let root = roots::tree("community").expect("the Community root");
    let files = read_dir_rs(&root.join("src/services/replay"));
    assert!(files.len() >= 4, "read {} replay files", files.len());
    let problems = code_problems(&files);
    assert!(problems.is_empty(), "{problems:#?}");
}

#[test]
fn replay_code_and_its_comments_never_say_it_sends_or_re_runs_anything() {
    let root = roots::tree("community").expect("the Community root");
    let mut files: Vec<(String, String)> = read_dir_rs(&root.join("src/services/replay"))
        .into_iter()
        .map(|(n, s)| (format!("src/services/replay/{n}"), s))
        .collect();
    for test in [
        "tests/integration/replay.rs",
        "tests/integration/replay_parity.rs",
    ] {
        files.push((test.into(), fs::read_to_string(root.join(test)).unwrap()));
    }
    if let Some(control) = roots::tree("control-plane") {
        for f in CONTROL_FILES {
            let text = fs::read_to_string(control.join(f))
                .unwrap_or_else(|e| panic!("control-plane/{f}: {e}"));
            files.push((format!("control-plane/{f}"), text));
        }
    }
    let problems = wording_problems(&files);
    assert!(problems.is_empty(), "{problems:#?}");
}

#[test]
fn no_live_code_of_the_gateway_reads_a_change_preview() {
    let mut files = Vec::new();
    let root = roots::tree("community").expect("the Community root");
    walk_rs(&root.join("src"), "src", &mut files);
    for crate_dir in fs::read_dir(root.join("crates"))
        .into_iter()
        .flatten()
        .flatten()
    {
        let src = crate_dir.path().join("src");
        if src.is_dir() {
            walk_rs(
                &src,
                &format!("crates/{}", crate_dir.file_name().to_string_lossy()),
                &mut files,
            );
        }
    }
    if let Some(enterprise) = roots::tree("enterprise") {
        walk_rs(&enterprise.join("src"), "enterprise/src", &mut files);
    }
    assert!(files.len() > 100, "read {} source files", files.len());
    assert!(
        files
            .iter()
            .any(|(p, _)| p == "src/services/replay/contract.rs"),
        "the loader is among the files read"
    );
    let problems = preview_problems(&files);
    assert!(problems.is_empty(), "{problems:#?}");
}

#[test]
fn the_preview_guard_catches_a_live_reader() {
    let live = r#"
pub async fn decide(db: &PgPool) {
    let draft: Option<(Value,)> = sqlx::query_as("SELECT draft_closure FROM ai_system_change_previews")
        .fetch_optional(db).await.unwrap();
}
"#;
    let commented = "// ai_system_change_previews is read by replay only
pub fn f() {}
";
    let p = preview_problems(&[
        ("src/services/agent_authz.rs".into(), live.into()),
        ("src/routes/x.rs".into(), commented.into()),
        ("src/services/replay/contract.rs".into(), live.into()),
    ]);
    assert_eq!(p.len(), 1, "{p:#?}");
    assert!(
        p[0].starts_with("src/services/agent_authz.rs:3: names `ai_system_change_previews`"),
        "{p:#?}"
    );
}

/// The guard catches what shipped, and each shape it forbids.
#[test]
fn the_guard_catches_what_shipped() {
    // The executor as it shipped: decided every step from the live
    // configuration, with the database handle in the per-step decision.
    let shipped_executor = r#"
pub async fn evaluate_action(
    db: &PgPool,
    tenant_id: &str,
    ai_system_id: &str,
    step: &RecordedAction,
) -> Result<ActionVerdict, sqlx::Error> {
    const SQL: &str = "WITH RECURSIVE chain AS (SELECT id FROM resource_groups WHERE id = $2) \
        SELECT EXISTS (SELECT 1 FROM resource_group_llm_models b JOIN llm_model m ON m.id = b.llm_model_id)";
    let outcome = crate::services::agent_authz::decide_for_agent_with(db, t, a, x, y, None, 0, c, r, g).await?;
    let r = crate::services::autonomy::resolve_for_group(db, t, s).await;
}
"#;
    let upstream = r#"
pub async fn replay_case(db: &PgPool, state: &SharedState) {
    let c = reqwest::Client::new();
    let _ = crate::services::providers::send(&c).await;
}
"#;
    let unlisted = "pub fn helper(pool: &sqlx::PgPool) {}\n";
    let test_only = r#"
#[cfg(test)]
mod tests {
    fn t() { let _ = reqwest::Client::new(); }
}
"#;
    let p = code_problems(&[
        ("executor.rs".into(), shipped_executor.into()),
        ("runner.rs".into(), upstream.into()),
        ("new.rs".into(), unlisted.into()),
        ("diff.rs".into(), test_only.into()),
    ]);
    let has = |needle: &str| p.iter().any(|m| m.contains(needle));
    assert!(
        has("executor.rs:8: reads table `resource_groups`"),
        "{p:#?}"
    );
    assert!(has("reads table `resource_group_llm_models`"), "{p:#?}");
    assert!(has("reads table `llm_model`"), "{p:#?}");
    assert!(has("executor.rs:10: calls `decide_for_agent`"), "{p:#?}");
    assert!(has("executor.rs:11: calls `resolve_for_group`"), "{p:#?}");
    assert!(
        has("executor.rs:2: `evaluate_action` takes a database handle"),
        "{p:#?}"
    );
    assert!(has("executor.rs: `load_actions` is listed"), "{p:#?}");
    assert!(has("runner.rs:2: names `SharedState`"), "{p:#?}");
    assert!(has("runner.rs:3: names `reqwest`"), "{p:#?}");
    assert!(has("runner.rs:4: names `providers::`"), "{p:#?}");
    assert!(
        has("new.rs: a replay file this guard does not list"),
        "{p:#?}"
    );
    assert!(has("new.rs:1: `helper` takes a database handle"), "{p:#?}");
    // A test module is not production code.
    assert!(!p.iter().any(|m| m.starts_with("diff.rs")), "{p:#?}");

    // The wording as it shipped, a comment wrapped across lines included.
    let shipped_runner = "/// more on every replica. The suite's cases dispatch judge and LLM work, so a\n\
                          /// duplicate run costs real money and races two writers onto the same result\n";
    let shipped_diff = "/// How far cost may move before it is worth reporting. Replays hit live\n\
                        /// providers whose token accounting is not bit-identical between calls, so\n";
    let shipped_model = "Replay re-runs recorded production requests through the **real gateway\n\
                         path** under a candidate contract — same enforcement, same guardrails, same\n";
    let shipped_mod = "//! Re-runs recorded production requests under a candidate contract and\n";
    let honest = "/// Replay re-decides recorded steps; it does not re-run your agent.\n";
    let w = wording_problems(&[
        ("runner.rs".into(), shipped_runner.into()),
        ("diff.rs".into(), shipped_diff.into()),
        ("ai_system_replay.py".into(), shipped_model.into()),
        ("mod.rs".into(), shipped_mod.into()),
        ("honest.rs".into(), honest.into()),
    ]);
    let says = |file: &str, phrase: &str| {
        w.iter()
            .any(|m| m.starts_with(file) && m.contains(&format!("says \"{phrase}\"")))
    };
    assert!(says("runner.rs", "dispatch judge"), "{w:#?}");
    assert!(says("runner.rs", "real money"), "{w:#?}");
    assert!(says("diff.rs", "Replays hit"), "{w:#?}");
    assert!(says("diff.rs", "live providers"), "{w:#?}");
    assert!(says("ai_system_replay.py", "re-runs recorded"), "{w:#?}");
    assert!(says("ai_system_replay.py", "real gateway path"), "{w:#?}");
    assert!(says("ai_system_replay.py", "same guardrails"), "{w:#?}");
    assert!(says("mod.rs", "Re-runs recorded"), "{w:#?}");
    assert!(!w.iter().any(|m| m.starts_with("honest.rs")), "{w:#?}");
}

// ---------------------------------------------------------------------------
// Names of things replay does not do
// ---------------------------------------------------------------------------

/// Names of things replay cannot do or produce: a run marked as a replay
/// (replay writes no run at all), and the verdict for a run that took
/// another route (replay re-decides the recorded steps, so the route is
/// always the recorded one). Deleted; a word for them in any code is a
/// reader told something that cannot happen.
const DELETED_NAMES: &[&str] = &["is_replay", "shape_changed", "SHAPE_CHANGED"];

fn deleted_name_problems(files: &[(String, String)]) -> Vec<String> {
    let mut out = Vec::new();
    for name in DELETED_NAMES {
        let re = Regex::new(&format!(r"\b{name}\b")).unwrap();
        for (path, text) in files {
            for m in re.find_iter(text) {
                out.push(format!(
                    "{path}:{}: names `{name}`, deleted: replay cannot do or produce it",
                    line_of(text, m.start())
                ));
            }
        }
    }
    out
}

fn walk(
    dir: &std::path::Path,
    exts: &[&str],
    skip: &[&str],
    out: &mut Vec<(String, String)>,
    base: &std::path::Path,
) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        let name = e.file_name().to_string_lossy().to_string();
        if p.is_dir() {
            if !matches!(
                name.as_str(),
                "target" | "node_modules" | ".venv" | "__pycache__" | "dist"
            ) {
                walk(&p, exts, skip, out, base);
            }
        } else if p
            .extension()
            .and_then(|x| x.to_str())
            .is_some_and(|x| exts.contains(&x))
        {
            let rel = p
                .strip_prefix(base)
                .unwrap_or(&p)
                .to_string_lossy()
                .to_string();
            if !skip.iter().any(|s| rel.contains(s)) {
                // An unreadable file is a failure, never a file not scanned.
                let text = fs::read_to_string(&p).unwrap_or_else(|e| panic!("{rel}: {e}"));
                out.push((rel, text));
            }
        }
    }
}

#[test]
fn no_code_names_a_deleted_replay_column() {
    let root = roots::tree("community").expect("the Community root");
    let mut files = Vec::new();
    // This guard spells the names; the schema fixtures are generated.
    walk(
        &root,
        &["rs"],
        &["tests/replay_guard.rs"],
        &mut files,
        &root,
    );
    if let Some(ent) = roots::tree("enterprise") {
        walk(&ent, &["rs"], &[], &mut files, &ent);
    }
    if let Some(control) = roots::tree("control-plane") {
        // The migrations are the schema's history: the baseline created the
        // column, a later revision drops it.
        walk(
            &control,
            &["py"],
            &["alembic/versions/"],
            &mut files,
            &control,
        );
    }
    assert!(files.len() > 500, "read {} files", files.len());
    let p = deleted_name_problems(&files);
    assert!(p.is_empty(), "{p:#?}");
}

#[test]
fn the_deleted_name_scan_catches_what_shipped() {
    let shipped = "    AND NOT r.is_replay\n    is_replay = Column(Boolean)\n";
    let p = deleted_name_problems(&[("ai_system_run.py".into(), shipped.into())]);
    assert_eq!(p.len(), 2, "{p:#?}");
    let shipped_verdict = "        matches!(self.verdict, verdict::MATCHED | verdict::SHAPE_CHANGED)\n\
                           VERDICT_SHAPE = \"shape_changed\"\n";
    let v = deleted_name_problems(&[("diff.rs".into(), shipped_verdict.into())]);
    assert!(
        v.iter()
            .any(|m| m.starts_with("diff.rs:1: names `SHAPE_CHANGED`")),
        "{v:#?}"
    );
    assert!(
        v.iter()
            .any(|m| m.starts_with("diff.rs:2: names `shape_changed`")),
        "{v:#?}"
    );
    assert!(
        p[0].starts_with("ai_system_run.py:1: names `is_replay`"),
        "{p:#?}"
    );
    // A longer word is not the name.
    assert!(deleted_name_problems(&[("x".into(), "this_is_replayable".into())]).is_empty());
}

#[test]
fn a_contract_has_no_replay_run_column() {
    let root = roots::tree("community").expect("the Community root");
    let schema = fs::read_to_string(root.join("tests/schema/schema.sql")).unwrap();
    let start = schema
        .find("CREATE TABLE public.ai_system_contracts (")
        .expect("the table");
    let table = &schema[start..start + schema[start..].find(");").unwrap()];
    assert!(!table.contains("replay_run_id"), "{table}");
    let runs = schema
        .find("CREATE TABLE public.ai_system_runs (")
        .expect("the table");
    let runs = &schema[runs..runs + schema[runs..].find(");").unwrap()];
    assert!(!runs.contains("is_replay"), "{runs}");
}
