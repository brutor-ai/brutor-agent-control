// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Guard: the run admission hook is built in the Community Edition, asks
//! nothing there, and is asked only where a run is admitted.
//!
//! The hook (`services::run_admission`) lets an edition extension refuse a
//! governed step by who opened its run. The Community Edition installs
//! `NoRunAdmission`, which does not ask and admits every run. What this
//! guard holds:
//!
//! 1. The trait, its question, its refusal and the Community default are
//!    declared in the hook's own module, and nowhere else in the Community
//!    crate; the default is the only implementation there.
//! 2. A state assembled without an extension holds the default: it does not
//!    ask, and it admits. `AppState::new` installs it and nothing else.
//! 3. The hook is asked (`run_admission.admit(`) only in the run step
//!    (`run_controls::verdicts`, for every governed step, enforced or
//!    evaluated) and in the run
//!    opening (`run_identity::open_run`): a third place would ask the
//!    question of some steps twice or of a path the run step never sees. In
//!    either edition, nothing else reaches the installed hook other than to
//!    install it or to ask whether it asks.
//! 4. No Community file names the Enterprise implementation.
//!
//! And, beside it, the other names the Community Edition keeps for the
//! Enterprise runtime hooks (the host surfaces and the host values of
//! `proxy_logs`) are named where they are defined and used nowhere else in
//! the Community crate: nothing observable changes in the Community Edition.
//!
//! Proven against the shapes it forbids
//! ([`the_scan_catches_the_shapes_it_forbids`]).

#[path = "support/roots.rs"]
mod roots;

use std::fs;
use std::path::{Path, PathBuf};

use brutor_gateway_core::services::run_admission::{AdmissionQuestion, AdmissionRefusal};
use brutor_gateway_core::services::run_continuity::CallerClass;
use brutor_gateway_core::services::run_controls::StepKind;
use brutor_gateway_core::services::run_identity::Continuity;

/// The hook's own module.
const MODULE: &str = "src/services/run_admission.rs";

/// The state, where the field is declared and its default installed.
const STATE: &str = "src/services/mod.rs";

/// Where the hook is asked: `(file, function, fewest calls, most calls,
/// why)`. A function is a top-level `fn` of the file.
///
/// Each asks it exactly once.
const ASKED_IN: [(&str, &str, usize, usize, &str); 3] = [
    (
        "src/services/run_controls.rs",
        "verdicts",
        1,
        1,
        "the run step's verdicts (`check`, and `peek` for an evaluation): every governed step, \
         of every continuity, before it joins its run",
    ),
    (
        "src/services/run_identity.rs",
        "open",
        1,
        1,
        "the run opening: POST /v1/runs and an extension's opening (`open_run`) both open \
         through it",
    ),
    (
        "src/services/run_identity.rs",
        "join_chain",
        1,
        1,
        "an extension's join of a delegated run: the join is an opening presenting the chain",
    ),
];

/// The Enterprise implementation's name, spelled so that this file does not
/// name it.
fn enterprise_impl() -> String {
    ["Hooked", "RunAdmission"].concat()
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("read dir").flatten() {
        let path = entry.path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// Production code only: the file without its top-level test modules
/// (`#[cfg(test)]` then `mod …`, up to the `}` that closes it in the first
/// column), and without comment lines. Code after a test module is
/// production code too.
fn production(src: &str) -> String {
    let mut out = String::new();
    let lines: Vec<&str> = src.lines().collect();
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i];
        if line.starts_with("#[cfg(test)]")
            && lines
                .get(i + 1)
                .is_some_and(|next| next.starts_with("mod ") || next.starts_with("pub mod "))
        {
            let opens = lines[i + 1];
            i += 2;
            if !opens.trim_end().ends_with(';') {
                while i < lines.len() && !lines[i].starts_with('}') {
                    i += 1;
                }
                i += 1; // the closing brace
            }
            continue;
        }
        if !line.trim_start().starts_with("//") {
            out.push_str(line);
            out.push('\n');
        }
        i += 1;
    }
    out
}

/// The name a line declares a function under, when it declares one.
fn declared_fn(line: &str) -> Option<String> {
    let trimmed = line.trim_start();
    let at = trimmed.find("fn ")?;
    let qualifiers = &trimmed[..at];
    let only_qualifiers = qualifiers.split_whitespace().all(|w| {
        matches!(w, "pub" | "async" | "const" | "unsafe" | "extern" | "\"C\"")
            || w.starts_with("pub(")
    });
    if !only_qualifiers {
        return None;
    }
    let name: String = trimmed[at + 3..]
        .chars()
        .take_while(|c| c.is_alphanumeric() || *c == '_')
        .collect();
    (!name.is_empty()).then_some(name)
}

/// The code of `src` cut by the function it is in: `(function, code)`, the
/// function as `name` for a top-level `fn`, `<item>::name` for one inside
/// an item (an `impl`, a trait, a module), `outer::inner` for one inside
/// another, and `""` outside every function. The code of each piece has no
/// whitespace, so a call rustfmt broke over lines reads as one.
fn by_function(src: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    // (name, indentation of its `fn` line)
    let mut stack: Vec<(String, usize)> = Vec::new();
    let key = |stack: &[(String, usize)]| -> String {
        match stack.first() {
            None => String::new(),
            Some((_, indent)) => {
                let names: Vec<&str> = stack.iter().map(|(n, _)| n.as_str()).collect();
                let path = names.join("::");
                if *indent == 0 {
                    path
                } else {
                    format!("<item>::{path}")
                }
            }
        }
    };
    let mut push = |function: String, line: &str| {
        let squashed: String = line.chars().filter(|c| !c.is_whitespace()).collect();
        match out.last_mut() {
            Some((f, code)) if *f == function => code.push_str(&squashed),
            _ => out.push((function, squashed)),
        }
    };
    let mut pending: Option<(String, usize)> = None;
    for line in src.lines() {
        let indent = line.len() - line.trim_start().len();
        let trimmed = line.trim();
        if let Some(name) = declared_fn(line) {
            let mut inner = stack.clone();
            inner.push((name.clone(), indent));
            let function = key(&inner);
            push(function, line);
            if trimmed.ends_with(';') {
                continue; // a declaration without a body
            }
            if trimmed.contains('{') && trimmed.ends_with('}') {
                continue; // a function on one line
            }
            if trimmed.ends_with('{') {
                stack.push((name, indent));
            } else {
                // The signature goes on; the body opens on a later line.
                pending = Some((name, indent));
            }
            continue;
        }
        if let Some((name, at)) = pending.take() {
            stack.push((name, at));
            let function = key(&stack);
            push(function, line);
            if !(trimmed.ends_with('{') || trimmed == "{") {
                // still the signature (or a `where` clause): keep it pending
                let top = stack.pop().expect("just pushed");
                pending = Some(top);
            }
            continue;
        }
        let function = key(&stack);
        push(function, line);
        if let Some((_, at)) = stack.last()
            && indent == *at
            && trimmed.starts_with('}')
        {
            stack.pop();
        }
    }
    out
}

/// What one piece of code does with the installed hook.
#[derive(Debug, PartialEq, Eq)]
enum Reach {
    /// `.run_admission.admit(`: asks it.
    Asks,
    /// Anything that is not asking it, installing it or asking whether it
    /// asks: an alias, a clone, a borrow, a call through the trait's path.
    Other(String),
}

/// Every way `code` (no whitespace) reaches the installed hook, other than
/// installing it (`run_admission = `), declaring or initialising the field
/// (`run_admission: `, judged by the caller), naming the module
/// (`run_admission::`) or asking whether it asks (`run_admission.asks()`).
fn reaches(code: &str) -> Vec<Reach> {
    let mut out = Vec::new();
    for (at, _) in code.match_indices("run_admission") {
        let before = &code[..at];
        let after = &code[at + "run_admission".len()..];
        let in_ident = before
            .chars()
            .last()
            .is_some_and(|c| c.is_alphanumeric() || c == '_')
            && !before.ends_with("mod")
            && !before.ends_with("pub");
        if in_ident
            || after
                .chars()
                .next()
                .is_some_and(|c| c.is_alphanumeric() || c == '_')
        {
            continue; // part of another name
        }
        if before.ends_with("mod") || after.starts_with("::") {
            continue; // the module
        }
        if after.starts_with(".asks()") {
            continue;
        }
        if before.ends_with('"') && after.starts_with('"') {
            continue; // a string value (the refused row's `error_type`), no reach
        }
        if after.starts_with('=') && !after.starts_with("==") {
            continue; // installed
        }
        if after.starts_with(':') {
            continue; // the field (judged where it is declared)
        }
        if after.starts_with(".admit(") {
            out.push(Reach::Asks);
            continue;
        }
        let shown: String = code[at.saturating_sub(24)..]
            .chars()
            .take(24 + "run_admission".len() + 24)
            .collect();
        out.push(Reach::Other(shown));
    }
    for path in ["RunAdmission::admit", "RunAdmission>::admit"] {
        for _ in code.matches(path) {
            out.push(Reach::Other(path.to_string()));
        }
    }
    out
}

/// Where `files` reach the installed hook: `(file, function) -> asks`, and
/// every other reach as a line.
fn scan(files: &[(String, String)]) -> (Vec<(String, String, usize)>, Vec<String>) {
    let mut asked: Vec<(String, String, usize)> = Vec::new();
    let mut other = Vec::new();
    for (file, src) in files {
        for (function, code) in by_function(&production(src)) {
            for reach in reaches(&code) {
                match reach {
                    Reach::Asks => match asked
                        .iter_mut()
                        .find(|(f, n, _)| f == file && *n == function)
                    {
                        Some((_, _, count)) => *count += 1,
                        None => asked.push((file.clone(), function.clone(), 1)),
                    },
                    Reach::Other(shown) => {
                        other.push(format!("{file} in fn {function:?}: {shown}"));
                    }
                }
            }
        }
    }
    (asked, other)
}

/// What the scan finds wrong with `files`: a call outside [`ASKED_IN`], a
/// listed place that asks too often or too seldom, any other reach.
fn violations(files: &[(String, String)]) -> Vec<String> {
    let (asked, other) = scan(files);
    let mut out = other;
    for (file, function, count) in &asked {
        if !ASKED_IN.iter().any(|(f, n, ..)| f == file && n == function) {
            out.push(format!(
                "{file} in fn {function:?} asks the run admission ({count} call(s)); it is \
                 asked only in {:?}",
                ASKED_IN
                    .iter()
                    .map(|(f, n, ..)| format!("{f}::{n}"))
                    .collect::<Vec<_>>()
            ));
        }
    }
    for (file, function, fewest, most, why) in ASKED_IN {
        let count = asked
            .iter()
            .find(|(f, n, _)| f == file && n == function)
            .map_or(0, |(.., c)| *c);
        if count < fewest || count > most {
            out.push(format!(
                "{file}::{function} asks the run admission {count} time(s), expected \
                 {fewest}..={most} ({why})"
            ));
        }
    }
    out
}

fn community_root() -> PathBuf {
    roots::tree("community").expect("the Community root")
}

/// The production sources of the Community crate and, where this run has
/// it, of the Enterprise workspace, as `(path as listed, text)`.
fn sources() -> Vec<(String, String)> {
    let root = community_root();
    let mut files = Vec::new();
    rust_files(&root.join("src"), &mut files);
    let mut out: Vec<(String, String)> = files
        .iter()
        .map(|p| {
            (
                p.strip_prefix(&root)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/"),
                fs::read_to_string(p).unwrap(),
            )
        })
        .collect();
    if let Some(enterprise) = roots::tree("enterprise") {
        let enterprise = root.join(enterprise);
        let mut files = Vec::new();
        rust_files(&enterprise.join("src"), &mut files);
        assert!(files.len() > 20, "the Enterprise sources");
        out.extend(files.iter().map(|p| {
            (
                format!(
                    "enterprise/{}",
                    p.strip_prefix(&enterprise)
                        .unwrap()
                        .to_string_lossy()
                        .replace('\\', "/")
                ),
                fs::read_to_string(p).unwrap(),
            )
        }));
    }
    out.sort();
    out
}

#[test]
fn the_hook_and_its_default_are_declared_in_its_own_module_only() {
    let all = sources();
    let community: Vec<&(String, String)> = all
        .iter()
        .filter(|(f, _)| !f.starts_with("enterprise/"))
        .collect();
    assert!(community.len() > 100, "the Community sources");
    let declarations = [
        "pub trait RunAdmission",
        "pub struct AdmissionQuestion",
        "pub enum AdmissionRefusal",
        "pub struct NoRunAdmission",
        "impl RunAdmission for NoRunAdmission",
    ];
    let module = production(
        &community
            .iter()
            .find(|(f, _)| f == MODULE)
            .unwrap_or_else(|| panic!("{MODULE} is there"))
            .1,
    );
    for declaration in declarations {
        assert_eq!(
            module.matches(declaration).count(),
            1,
            "{MODULE} declares `{declaration}` once"
        );
    }
    // Without whitespace, so that a path (`impl run_admission::RunAdmission
    // for`) or a line break does not hide an implementation.
    let squash = |code: &str| -> String { code.chars().filter(|c| !c.is_whitespace()).collect() };
    let shapes = [
        "traitRunAdmission",
        "structAdmissionQuestion",
        "enumAdmissionRefusal",
        "structNoRunAdmission",
        "RunAdmissionfor",
    ];
    assert_eq!(
        squash(&module).matches("RunAdmissionfor").count(),
        1,
        "{MODULE}: the Community default is the only implementation"
    );
    let mut elsewhere = Vec::new();
    for (file, src) in community.iter().filter(|(f, _)| f != MODULE) {
        let code = squash(&production(src));
        for shape in shapes {
            if code.contains(shape) {
                elsewhere.push(format!("{file}: {shape}"));
            }
        }
    }
    assert!(
        elsewhere.is_empty(),
        "the run admission hook is declared and implemented in {MODULE} only in the \
         Community crate:\n{}",
        elsewhere.join("\n")
    );
}

/// `AppState::new` installs the Community default, and only there is the
/// field initialised.
#[test]
fn the_state_installs_the_community_default() {
    let path = community_root().join(STATE);
    let code = production(&fs::read_to_string(&path).expect("services/mod.rs"));
    let squashed: String = code.chars().filter(|c| !c.is_whitespace()).collect();
    let state = &squashed[squashed.find("pubstructAppState{").expect("AppState")..];
    let state = &state[..state.find('}').expect("end of AppState")];
    assert_eq!(
        state.matches("pubrun_admission:").count(),
        1,
        "AppState declares the field once"
    );
    assert!(
        state.contains("pubrun_admission:std::sync::Arc<dynrun_admission::RunAdmission>,"),
        "AppState holds the hook as `Arc<dyn RunAdmission>`"
    );
    let new_fn = &squashed[squashed.find("pubfnnew(").expect("AppState::new")..];
    assert_eq!(
        squashed.matches("run_admission:Arc::new(").count(),
        1,
        "{STATE} initialises the hook once"
    );
    assert!(
        new_fn.contains("run_admission:Arc::new(run_admission::NoRunAdmission),"),
        "AppState::new installs the Community default, NoRunAdmission"
    );
}

/// A state built and assembled without an extension does not ask, and
/// admits every question, an opening included.
#[tokio::test]
async fn a_state_assembled_without_an_extension_asks_nothing_and_admits() {
    use brutor_gateway_core::builder::GatewayBuilder;
    use brutor_gateway_core::config::AppConfig;
    use brutor_gateway_core::services::AppState;
    use brutor_gateway_core::services::telemetry::TelemetryState;

    let state = AppState::new(
        AppConfig::for_test("postgresql://placeholder/unused".to_string()),
        sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgresql://placeholder:placeholder@127.0.0.1:1/none")
            .expect("a lazy pool"),
        None,
        reqwest::Client::new(),
        brutor_gateway_core::services::upstream_send::ProviderClient::for_local_upstreams()
            .expect("a provider client"),
        TelemetryState {
            prometheus_handle: None,
        },
    );
    assert!(!state.run_admission.asks(), "AppState::new asks nothing");
    let gateway = GatewayBuilder::assemble(state, Vec::new()).expect("a Community assembly");
    let state = gateway.state;
    assert!(
        !state.run_admission.asks(),
        "a state assembled without an extension asks nothing"
    );
    for (opening, kind, continuity) in [
        (true, StepKind::Action, Continuity::Minted),
        (false, StepKind::Action, Continuity::Handle),
        (false, StepKind::ModelCall, Continuity::Chain),
        (false, StepKind::ModelCall, Continuity::Asserted),
    ] {
        let question = AdmissionQuestion {
            tenant_id: "default",
            group_id: Some("g"),
            ai_system_id: Some("s"),
            principal_ref: Some("agent:a"),
            caller: CallerClass::Principal,
            root_task_id: "root",
            continuity,
            opened_by: "api",
            opening,
            kind,
        };
        let answer: Result<(), AdmissionRefusal> =
            state.run_admission.admit(&state, &question).await;
        assert_eq!(answer, Ok(()), "{question:?}");
    }
}

#[test]
fn the_hook_is_asked_only_where_a_run_is_admitted() {
    let files = sources();
    let found = violations(&files);
    assert!(
        found.is_empty(),
        "the run admission is asked in the run step and the run opening only, and \
         nothing else reaches the installed hook but to install it or to ask whether \
         it asks:\n{}",
        found.join("\n")
    );
    // Each listed place is a function of its file, once it exists: a listed
    // place that is renamed would otherwise pass with no call at all.
    for (file, function, fewest, ..) in ASKED_IN {
        let src = &files
            .iter()
            .find(|(f, _)| f == file)
            .unwrap_or_else(|| panic!("{file} is there"))
            .1;
        let declared = by_function(&production(src))
            .iter()
            .any(|(f, _)| f == function);
        assert!(
            declared || fewest == 0,
            "{file} declares no top-level fn {function}"
        );
    }
}

/// Every file of the Community tree (sources, tests, benches, scripts,
/// documents), not the Enterprise workspace.
fn community_files(dir: &Path, enterprise: Option<&Path>, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("read dir").flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if path.is_dir() {
            if name == "target" || name.starts_with('.') || Some(path.as_path()) == enterprise {
                continue;
            }
            community_files(&path, enterprise, out);
        } else {
            out.push(path);
        }
    }
}

#[test]
fn no_community_file_names_the_enterprise_admission() {
    let root = community_root();
    let enterprise = root.join("enterprise");
    let mut files = Vec::new();
    community_files(&root, Some(&enterprise), &mut files);
    assert!(files.len() > 300, "the Community tree: {}", files.len());
    let name = enterprise_impl();
    let naming: Vec<String> = files
        .iter()
        .filter(|p| {
            fs::read(p)
                .map(|bytes| String::from_utf8_lossy(&bytes).contains(&name))
                .unwrap_or(false)
        })
        .map(|p| p.strip_prefix(&root).unwrap().display().to_string())
        .collect();
    assert!(
        naming.is_empty(),
        "the Enterprise run admission is the Enterprise workspace's; these Community files \
         name it:\n{}",
        naming.join("\n")
    );
}

/// The names the Community crate keeps for the Enterprise runtime hooks, and
/// the files each may appear in. `host_input` and `host_output` are both a
/// guardrail surface and a `proxy_subtype` value. The edition guard spells
/// the values a Community start refuses (its value checks, the
/// edition-install contract's text), and nothing else of them.
const POLICY: &str = "src/services/argument_policy/policy.rs";
const GUARDRAIL_SURFACES: &str = "src/services/guardrails/per_surface.rs";
const CONSTANTS: &str = "src/constants.rs";
const EDITION_GUARD: &str = "src/services/edition_guard.rs";
const HOST_NAMES: &[(&str, &[&str])] = &[
    ("HostToolInput", &[POLICY]),
    ("\"host_tool_input\"", &[POLICY, EDITION_GUARD]),
    ("HOST_SURFACE_TOKENS", &[GUARDRAIL_SURFACES]),
    (
        "\"host_input\"",
        &[GUARDRAIL_SURFACES, CONSTANTS, EDITION_GUARD],
    ),
    (
        "\"host_output\"",
        &[GUARDRAIL_SURFACES, CONSTANTS, EDITION_GUARD],
    ),
    ("\"host_tool_output\"", &[GUARDRAIL_SURFACES, EDITION_GUARD]),
    ("\"host_tool\"", &[CONSTANTS, EDITION_GUARD]),
    ("\"host_model\"", &[CONSTANTS]),
    ("HOOKS", &[CONSTANTS]),
    ("proxy::HOST", &[CONSTANTS]),
    ("HOST_INPUT", &[CONSTANTS]),
    ("HOST_TOOL", &[CONSTANTS]),
    ("HOST_OUTPUT", &[CONSTANTS]),
    ("HOST_MODEL", &[CONSTANTS]),
];

/// Whether `code` holds `name` as a whole name (`HOST_TOOL` is not in
/// `HOST_TOOL_X`).
fn names(code: &str, name: &str) -> bool {
    code.match_indices(name).any(|(at, _)| {
        let ident = |c: char| c.is_alphanumeric() || c == '_';
        let before = code[..at].chars().last();
        let after = code[at + name.len()..].chars().next();
        (name.starts_with('"') || !before.is_some_and(ident))
            && (name.ends_with('"') || !after.is_some_and(ident))
    })
}

#[test]
fn the_enterprise_hook_vocabulary_is_named_and_unused_in_the_community_crate() {
    let community: Vec<(String, String)> = sources()
        .into_iter()
        .filter(|(f, _)| !f.starts_with("enterprise/"))
        .collect();
    let mut used = Vec::new();
    for (name, homes) in HOST_NAMES {
        for home in *homes {
            let src = &community
                .iter()
                .find(|(f, _)| f == home)
                .unwrap_or_else(|| panic!("{home} is there"))
                .1;
            assert!(names(src, name), "{home} names {name}");
        }
        for (file, src) in &community {
            if !homes.contains(&file.as_str()) && names(&production(src), name) {
                used.push(format!("{file}: {name} (named in {homes:?} only)"));
            }
        }
    }
    assert!(
        used.is_empty(),
        "the Community Edition names the Enterprise runtime hooks' values and never uses \
         them:\n{}",
        used.join("\n")
    );
}

/// The findings of a one-file scan, without the asks the other allowed
/// functions (absent from it) are missing.
fn beside_the_missing_asks(found: Vec<String>) -> Vec<String> {
    found
        .into_iter()
        .filter(|f| !f.contains(" 0 time(s), expected 1..=1"))
        .collect()
}

#[test]
fn the_scan_catches_the_shapes_it_forbids() {
    let file = |path: &str, code: &str| (path.to_string(), code.to_string());
    let run_controls = "async fn verdicts(state: &AppState) -> Result<(), R> {\n    \
                        state\n        .run_admission\n        .admit(state, &q)\n        \
                        .await?;\n    Ok(())\n}\n";
    let open_run = "pub async fn open(\n    state: &AppState,\n) -> Result<(), R>\nwhere\n    \
                    R: Send,\n{\n    state.run_admission.admit(state, &q).await\n}\n\
                    pub mod error_types {\n    pub const RUN_ADMISSION: &str = \"run_admission\";\n}\n\
                    pub async fn join_chain(state: &AppState) -> Result<(), R> {\n    \
                    state.run_admission.admit(state, &q).await\n}\n";
    // The allowed set, each asked once: clean.
    let clean = vec![
        file("src/services/run_controls.rs", run_controls),
        file("src/services/run_identity.rs", open_run),
        file(
            "enterprise/src/hooks.rs",
            "pub fn install(state: &mut AppState) {\n    assert!(!state.run_admission.asks());\n    \
             state.run_admission = Arc::new(X);\n}\n",
        ),
    ];
    assert_eq!(violations(&clean), Vec::<String>::new());
    // Not asked where it must be: each missing ask is found.
    let missing = violations(&clean[2..]);
    assert_eq!(missing.len(), 3, "{missing:?}");
    assert!(
        missing.iter().all(|m| m.contains("0 time(s)")),
        "{missing:?}"
    );

    // A third call site, rustfmt-broken over lines.
    let third = file(
        "src/routes/mcp.rs",
        "async fn handler(state: S) {\n    let r = state\n        .run_admission\n        \
         .admit(&state, &q)\n        .await;\n}\n",
    );
    let found = violations(&[clean.clone(), vec![third]].concat());
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(
        found[0].contains("src/routes/mcp.rs in fn \"handler\""),
        "{found:?}"
    );

    // A helper inside the run step's file, not the run step.
    let helper = file(
        "src/services/run_controls.rs",
        "async fn verdicts(state: &AppState) {\n    ask(state).await;\n}\n\nasync fn ask(state: \
         &AppState) {\n    state.run_admission.admit(state, &q).await;\n}\n",
    );
    let found = beside_the_missing_asks(violations(&[helper]));
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].contains("fn \"ask\""), "{found:?}");

    // A method named like the run step, inside an impl, is not the run step.
    let method = file(
        "src/services/run_controls.rs",
        "impl X {\n    pub async fn verdicts(&self, state: &AppState) {\n        \
         state.run_admission.admit(state, &q).await;\n    }\n}\n",
    );
    let found = beside_the_missing_asks(violations(&[method]));
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].contains("<item>::verdicts"), "{found:?}");

    // The run step asking twice.
    let twice = file(
        "src/services/run_controls.rs",
        "async fn verdicts(state: &AppState) {\n    state.run_admission.admit(state, \
         &q).await;\n    state.run_admission.admit(state, &q).await;\n}\n",
    );
    let found = beside_the_missing_asks(violations(&[twice]));
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].contains("2 time(s)"), "{found:?}");

    // Reaching the hook other than by asking it: an alias, a clone, the
    // trait's path; anywhere, the allowed functions included.
    for (code, what) in [
        (
            "fn f(state: &AppState) {\n    let a = &state.run_admission;\n}\n",
            "a borrow",
        ),
        (
            "async fn verdicts(state: &AppState) {\n    let a = \
             state.run_admission.clone();\n    a.admit(state, &q).await;\n}\n",
            "a clone",
        ),
        (
            "fn f(state: &AppState) {\n    RunAdmission::admit(&*x, state, &q);\n}\n",
            "the trait's path",
        ),
    ] {
        let found =
            beside_the_missing_asks(violations(&[file("src/services/run_controls.rs", code)]));
        assert_eq!(found.len(), 1, "{what}: {found:?}");
    }

    // What is not a reach: the module, the field, a comment, a test module.
    let not_reaches = file(
        "src/services/mod.rs",
        "pub mod run_admission;\nuse crate::services::run_admission::RunAdmission;\npub struct \
         AppState {\n    pub run_admission: Arc<dyn run_admission::RunAdmission>,\n}\nfn \
         new() -> AppState {\n    AppState { run_admission: Arc::new(NoRunAdmission) }\n}\n// \
         state.run_admission.admit(\n#[cfg(test)]\nmod tests {\n    fn t() { \
         s.run_admission.admit(&s, &q); }\n}\n",
    );
    assert_eq!(
        beside_the_missing_asks(violations(&[not_reaches])),
        Vec::<String>::new()
    );

    // Code after a test module is production code.
    let after_tests = file(
        "src/services/run_ledger.rs",
        "fn a() {}\n#[cfg(test)]\nmod tests {\n    fn t() {}\n}\n\npub async fn \
         planted(state: &AppState) {\n    state.run_admission.admit(state, &q).await;\n}\n",
    );
    let found = beside_the_missing_asks(violations(&[after_tests]));
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].contains("fn \"planted\""), "{found:?}");

    // Whole names only, for the vocabulary scan.
    assert!(names("proxy_subtype::HOST_TOOL,", "HOST_TOOL"));
    assert!(!names("proxy_subtype::HOST_TOOL_X,", "HOST_TOOL"));
    assert!(!names("SOURCE_HOOKS_X", "HOOKS"));
    assert!(names("Surface::HostToolInput =>", "HostToolInput"));
    assert!(names("\"host_input\",", "\"host_input\""));
}
