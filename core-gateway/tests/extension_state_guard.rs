// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Guard: `AppState.extensions` holds state an extension owns,
//! and nothing built in puts anything there or reads anything
//! from it.
//!
//! Why it matters: the map exists so a second distribution can carry state
//! the built-in gateway does not know by name. Built-in code that inserted
//! into it, or read from it, would make the built-in gateway depend on the
//! map's contents, which is what the named fields are for.
//!
//! Some features ARE extensions,
//! in `enterprise/`. An extension's own
//! module keeps its own state in the map, which is what the map is for:
//! those modules are listed in [`EXTENSION_MODULES`], and a listed module
//! must really be one (`impl Extension for`). Everything else under `src/`
//! is built in and is held to the rule as before.

#[path = "support/roots.rs"]
mod roots;

use std::fs;
use std::path::Path;

/// Is `file` one this run has? A file of the Enterprise workspace is not, in
/// a Community tree alone (`tests/support/roots.rs`); what this guard holds
/// about it is held where the workspace is.
fn here(file: &str) -> bool {
    !file.starts_with("enterprise/") || roots::tree("enterprise").is_some()
}

fn rust_files(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    for entry in fs::read_dir(dir).expect("read src") {
        let path = entry.expect("entry").path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// The modules that are extensions and keep state in the extension state
/// (`editions.yaml`, `core_gateway.extensions_built`): all of the
/// Enterprise workspace. Add one only with the step that makes
/// the feature an extension.
const EXTENSION_MODULES: &[&str] = &[
    "enterprise/src/licence.rs",
    "enterprise/src/prompt_cache.rs",
    "enterprise/src/semantic_response_cache.rs",
    "enterprise/src/knowledge_base.rs",
    // The name an instance replies under in the statistics
    // fan-out.
    "enterprise/src/clustering.rs",
    // The runtime hooks' settings, coverage and ACS seams (editions.yaml
    // `extensions_built.runtime_hooks.module`); its other modules reach
    // them through this one.
    "enterprise/src/runtime_hooks/mod.rs",
    // The gate of the installation whose tenants are customers with a
    // document (`enterprise/src/cloud`, which reaches it through this one).
    "enterprise/src/system_admin.rs",
];

// (The system administrators' session verifier is an extension that keeps
// nothing in the extension state: it registers a verifier.)

#[test]
fn a_module_listed_as_an_extension_is_one() {
    for module in EXTENSION_MODULES.iter().filter(|m| here(m)) {
        let text = fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(module))
            .unwrap_or_else(|e| panic!("{module}: {e}"));
        assert!(
            text.contains("\nimpl Extension for "),
            "{module} is listed as an extension and implements none: it is built-in code \
             and may not touch the extension state"
        );
    }
}

#[test]
fn nothing_built_in_inserts_into_or_reads_the_extension_state() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    rust_files(&root, &mut files);
    // The Enterprise workspace too, where this repository carries it.
    // There the rule reads: only a
    // module that IS an extension keeps state in the extension state; a
    // helper module of a feature reaches it through its extension's module.
    if let Some(enterprise) = roots::tree("enterprise") {
        let enterprise = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join(enterprise)
            .join("src");
        let before = files.len();
        rust_files(&enterprise, &mut files);
        assert!(files.len() > before + 20, "the Enterprise sources");
    }
    files.sort();
    let module = root.join("services").join("extension_state.rs");

    let mut offenders = Vec::new();
    for path in &files {
        if *path == module {
            continue; // the map's own definition and unit tests
        }
        if EXTENSION_MODULES
            .iter()
            .any(|m| *path == Path::new(env!("CARGO_MANIFEST_DIR")).join(m))
        {
            continue; // an extension's own state
        }
        let text = fs::read_to_string(path).expect("read file");
        for (line, reach) in extension_state_reaches(&text) {
            offenders.push(format!("{}:{line}: {reach}", path.display()));
        }
    }
    assert!(
        offenders.is_empty(),
        "built-in code touches the extension state; it is for extensions only:\n{}",
        offenders.join("\n")
    );
}

#[test]
fn app_state_carries_exactly_one_extension_state_field() {
    let text =
        fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/services/mod.rs"))
            .expect("read services/mod.rs");
    let state = &text[text.find("pub struct AppState {").expect("AppState")..];
    let state = &state[..state.find("\n}").expect("end of struct")];
    let fields: Vec<&str> = state
        .lines()
        .filter(|l| l.contains("ExtensionState"))
        .collect();
    assert_eq!(
        fields,
        vec!["    pub extensions: extension_state::ExtensionState,"],
        "AppState holds the extension state as the one field `extensions`"
    );
    // and new() starts it empty: the field is initialised from `new()`, not from a value
    let new_fn = &text[text.find("    pub fn new(").expect("new")..];
    assert!(
        new_fn.contains("extensions: extension_state::ExtensionState::new(),"),
        "AppState::new initialises `extensions` empty"
    );
}

/// The methods of a map that put state in it or read state from it.
const MAP_METHODS: &[&str] = &["insert", "get", "get_mut", "contains", "remove"];

/// The source without its comments (line comments and doc comments), line
/// numbers kept.
fn without_comments(text: &str) -> String {
    text.lines()
        .map(|line| match line.find("//") {
            Some(at) if !line[..at].contains('"') => &line[..at],
            _ => line,
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// The names `text` binds to an HTTP request's or response's `Parts`
/// (`parts: &mut Parts`, `head: http::request::Parts`, `let (parts, body) =
/// request.into_parts()`): their `.extensions` is the message's own
/// `http::Extensions`, not `AppState.extensions`.
fn parts_bindings(text: &str) -> Vec<String> {
    let typed = regex_lite::Regex::new(
        r"\b([a-z_][a-z0-9_]*)\s*:\s*&?\s*(?:mut\s+)?(?:[A-Za-z_][A-Za-z0-9_]*::)*Parts\b",
    )
    .expect("regex");
    let split = regex_lite::Regex::new(
        r"let\s*\(\s*(?:mut\s+)?([a-z_][a-z0-9_]*)\s*,[^)]*\)\s*=\s*[A-Za-z0-9_.()]+\.into_parts\(\)",
    )
    .expect("regex");
    typed
        .captures_iter(text)
        .chain(split.captures_iter(text))
        .map(|c| c[1].to_string())
        .collect()
}

/// `(line, what)` of every reach into a map named `extensions` with one of
/// [`MAP_METHODS`] (across lines and whitespace, with or without a
/// turbofish) whose receiver is not an HTTP message's `Parts` binding of
/// the same file. `request.extensions()` / `extensions_mut()` (the HTTP
/// message's accessors) are not a field and never match.
fn extension_state_reaches(text: &str) -> Vec<(usize, String)> {
    let code = without_comments(text);
    let parts = parts_bindings(&code);
    let reach = regex_lite::Regex::new(r"\.\s*extensions\s*\.\s*([a-z_]+)\b").expect("regex");
    let mut found = Vec::new();
    for m in reach.captures_iter(&code) {
        let method = m.get(1).expect("method").as_str();
        if !MAP_METHODS.contains(&method) {
            continue;
        }
        let start = m.get(0).expect("match").start();
        let before = code[..start].trim_end();
        let receiver: String = before
            .chars()
            .rev()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        if !receiver.is_empty() && parts.contains(&receiver) {
            continue;
        }
        let line = code[..start].matches('\n').count() + 1;
        let end = m.get(0).expect("match").end();
        let shown = format!(
            "{receiver}{}",
            code[start..end].split_whitespace().collect::<String>()
        );
        found.push((line, shown));
    }
    found
}

#[test]
fn the_guard_sees_every_reach_into_the_extension_state_and_nothing_else() {
    for reach in [
        "        app_state.extensions.insert(Reports::default())?;",
        "    let r = state.extensions.get::<Reports>();",
        "    let r: Option<&Reports> = state.extensions.get();",
        "    let r = state\n        .extensions\n        .get::<Reports>();",
        "    if self.state.extensions.contains::<Reports>() {}",
        "    let r = (*state).extensions.get_mut::<Reports>();",
    ] {
        assert_eq!(extension_state_reaches(reach).len(), 1, "{reach}");
    }
    for not_a_reach in [
        "        // app_state.extensions.insert(...) is for extensions",
        "    /// `state.extensions.get::<T>()` is an extension's",
        "    req.extensions_mut().insert(ctx);",
        "    let c = request.extensions().get::<ConnectInfo<SocketAddr>>();",
        "    let e = tbs.extensions.as_deref();",
        "fn f(parts: &mut Parts) { let c = parts\n    .extensions\n    .get::<ConnectInfo<SocketAddr>>(); }",
        "fn f(head: &http::request::Parts) { let c = head.extensions.get::<OriginalUri>(); }",
        "fn f(r: Request) { let (mut parts, body) = r.into_parts(); parts.extensions.insert(x); }",
    ] {
        assert!(
            extension_state_reaches(not_a_reach).is_empty(),
            "{not_a_reach}: {:?}",
            extension_state_reaches(not_a_reach)
        );
    }
    // A `parts` that is not an HTTP message's is not exempt.
    assert_eq!(
        extension_state_reaches("fn f(parts: &SharedState) { parts.extensions.get::<R>(); }").len(),
        1
    );
}
