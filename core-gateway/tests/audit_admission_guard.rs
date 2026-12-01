// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Guard: every route that writes an audit row is admitted through the
//! audit writer's custody.
//!
//! The admission layer (`services::audit_admission`) refuses a governed call
//! before its upstream when the writer has no room for its evidence. It
//! skips a short list of paths that are not governed calls (probes, the
//! audit and evidence readers, public documents, media links). A route that
//! writes a proxy_logs row and is mounted under one of those would serve
//! calls with no place for their evidence: the defect this layer exists to
//! close. This scans the application assembly and fails on that shape.

#[path = "support/roots.rs"]
mod roots;

use std::fs;
use std::path::{Path, PathBuf};

use axum::http::Method;
use brutor_gateway_core::services::audit_admission::{NOT_GOVERNED, is_governed};

fn root() -> PathBuf {
    roots::tree("community").expect("the Community root")
}

/// `(mount prefix, route module)` for every `.nest("…", routes::m::…)` and
/// every `.merge(routes::m::…)` (mounted at `/`) in the assembly.
fn mounts(app: &str) -> Vec<(String, String)> {
    let nest = regex_lite::Regex::new(r#"\.nest\(\s*"([^"]+)",\s*routes::(\w+)::"#).unwrap();
    let merge = regex_lite::Regex::new(r#"\.merge\(\s*routes::(\w+)::"#).unwrap();
    let mut out: Vec<(String, String)> = nest
        .captures_iter(app)
        .map(|c| (c[1].to_string(), c[2].to_string()))
        .collect();
    out.extend(
        merge
            .captures_iter(app)
            .map(|c| (String::from("/"), c[1].to_string())),
    );
    out
}

/// The route paths a module declares (`.route("…", …)`).
fn route_paths(module: &str) -> Vec<String> {
    let re = regex_lite::Regex::new(r#"\.route\(\s*"([^"]+)""#).unwrap();
    re.captures_iter(module).map(|c| c[1].to_string()).collect()
}

/// Every mount whose module writes an audit row and serves a path the layer
/// does not admit, as `prefix + path (module)`.
fn ungoverned_writers(app: &str, module_text: &dyn Fn(&str) -> Option<String>) -> Vec<String> {
    let mut found = Vec::new();
    for (prefix, module) in mounts(app) {
        let Some(text) = module_text(&module) else {
            continue;
        };
        if !text.contains("write_proxy_log") {
            continue;
        }
        let base = prefix.trim_end_matches('/');
        for path in route_paths(&text) {
            let full = format!("{base}{path}");
            if !is_governed(&Method::POST, &full) {
                found.push(format!("{full} ({module})"));
            }
        }
    }
    found
}

fn module_file(root: &Path, module: &str) -> Option<String> {
    fs::read_to_string(root.join(format!("src/routes/{module}.rs"))).ok()
}

#[test]
fn every_route_that_writes_an_audit_row_is_admitted() {
    let root = root();
    let app = fs::read_to_string(root.join("src/app.rs")).unwrap();
    assert!(
        app.contains("AuditAdmissionLayer::new("),
        "the admission layer is not installed in the application assembly"
    );
    let mounts = mounts(&app);
    assert!(
        mounts.iter().any(|(_, m)| m == "llm") && mounts.iter().any(|(_, m)| m == "mcp"),
        "the scan no longer reads the assembly: {mounts:?}"
    );
    let found = ungoverned_writers(&app, &|m| module_file(&root, m));
    assert!(
        found.is_empty(),
        "routes that write audit rows are served without an audit slot \
         (audit_admission::NOT_GOVERNED): {found:?}"
    );
}

/// The guard catches the shape it forbids: a route that writes an audit row
/// mounted under a path the layer skips.
#[test]
fn the_guard_catches_a_writer_mounted_where_calls_are_not_admitted() {
    let app = r#"Router::new()
        .nest("/v1/proxy/llm", routes::llm::router())
        .nest(
            "/v1/audit",
            routes::planted::router(),
        )"#;
    let texts = |m: &str| -> Option<String> {
        match m {
            "llm" => Some(r#".route("/chat/completions", post(x)) write_proxy_log"#.into()),
            "planted" => Some(r#".route("/chains/{id}/replay", post(y)) write_proxy_log"#.into()),
            _ => None,
        }
    };
    assert_eq!(
        ungoverned_writers(app, &texts),
        vec!["/v1/audit/chains/{id}/replay (planted)".to_string()]
    );
    // And a module that writes nothing is not flagged wherever it is.
    let quiet = |_: &str| -> Option<String> { Some(r#".route("/x", get(z))"#.into()) };
    assert!(ungoverned_writers(app, &quiet).is_empty());
}

/// The skipped paths are readers and probes only: none is a proxy surface.
#[test]
fn no_proxy_surface_is_skipped() {
    for p in NOT_GOVERNED {
        for surface in [
            "/v1/proxy",
            "/a2a",
            "/v1/messages",
            "/v1beta",
            "/v1/portal",
            "/v1/approvals",
        ] {
            assert!(
                !p.starts_with(surface),
                "{p} would skip admission for the {surface} surface"
            );
        }
    }
}

/// Files that write audit rows, and the bare `tokio::spawn`s in them. The
/// writer's own tasks are not part of any call.
fn bare_spawns(files: &[(String, String)]) -> Vec<String> {
    let mut found = Vec::new();
    for (name, text) in files {
        if name.ends_with("services/background_writer.rs") || !text.contains("write_proxy_log(") {
            continue;
        }
        for (i, line) in text.lines().enumerate() {
            if line.contains("tokio::spawn(") {
                found.push(format!("{name}:{}", i + 1));
            }
        }
    }
    found
}

fn sources(dir: &Path, out: &mut Vec<(String, String)>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() {
            sources(&p, out);
        } else if p.extension().and_then(|s| s.to_str()) == Some("rs") {
            out.push((p.display().to_string(), fs::read_to_string(&p).unwrap()));
        }
    }
}

/// A task a request spawns builds rows outside the request's scope unless it
/// is spawned as part of the call (`audit_admission::spawn_in_call`): its rows
/// would carry no intent, and the call could complete while a row of it is
/// still to be written.
#[test]
fn a_task_that_may_write_audit_rows_is_spawned_as_part_of_its_call() {
    let root = root();
    let mut files = Vec::new();
    sources(&root.join("src"), &mut files);
    if let Some(ent) = roots::tree("enterprise") {
        sources(&ent.join("src"), &mut files);
    }
    assert!(
        files.iter().any(|(n, _)| n.ends_with("routes/llm.rs")),
        "the scan read src"
    );
    let found = bare_spawns(&files);
    assert!(
        found.is_empty(),
        "spawn with audit_admission::spawn_in_call in a file that writes audit rows: {found:?}"
    );
}

#[test]
fn the_spawn_guard_catches_a_bare_spawn() {
    let files = vec![
        (
            "src/routes/planted.rs".to_string(),
            "fn h() { tokio::spawn(async move { w.write_proxy_log(db, log) }); }".to_string(),
        ),
        (
            "src/routes/quiet.rs".to_string(),
            "fn h() { tokio::spawn(async move { tick().await }); }".to_string(),
        ),
        (
            "src/routes/fine.rs".to_string(),
            "fn h() { spawn_in_call(async move { w.write_proxy_log(db, log) }); }".to_string(),
        ),
    ];
    assert_eq!(
        bare_spawns(&files),
        vec!["src/routes/planted.rs:1".to_string()]
    );
}
