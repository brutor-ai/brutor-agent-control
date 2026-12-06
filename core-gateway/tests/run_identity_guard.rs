// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Guard: run identity is decided in one place.
//!
//! The bug classes: a surface that decides its run itself (from the raw
//! credential, before authentication, or from a client's assertion), so a
//! run splits at every token refresh or a caller names another principal's
//! run; and a second place that seals, opens or splits a run handle, so the
//! handle's guarantees hold in one place and not the other.
//!
//! * Rule 1: no production code decides a run itself. The old entry points
//!   (the run read from the raw credential and the headers before
//!   authentication, a principal of the surface's own, a hand-set run
//!   header) and the run identity's test and injected-key entry points
//!   appear nowhere under `src/` or `enterprise/src/` outside
//!   `src/services/run_identity.rs` (and the derivations' definitions in
//!   `a2a_delegation.rs`).
//! * Rule 2: every function in `FILES` that acts on a step of a run (the run
//!   step, the action gate, the LLM or media preflight) does it on the run
//!   the run identity resolved: it calls `run_identity::resolve`, receives a
//!   `RunResolution`, gets it from a preflight that resolves it, or is in
//!   `EXEMPT` with its reason.
//! * Rule 4: a step's delegation depth comes from verified state only:
//!   the run identity's resolution, which carries the effective depth (a
//!   verified chain's or a handle's, raised to the principal's delegated
//!   floor) on its chain. No production code outside
//!   `src/services/run_identity.rs` and the chain's own definitions builds
//!   a chain of its own (`CallChain::root(`, `DelegationChain::root(`),
//!   reads a depth off a chain (`<chain>.depth`), or hands a limit, a row
//!   or a fork a literal depth (`depth: 0`, `request_depth: 0`,
//!   `delegation_depth = Some(<n>)`); every depth is
//!   `RunResolution::depth()` or a value taken from it. The two readers of
//!   the resolution's own chain (the row writer and the run attribution)
//!   are listed with their reason.
//! * Rule 5: the handle is sealed and opened only in
//!   `src/services/run_identity.rs`: no other production code names the
//!   AEAD, the keyring's run-handle purpose, the sealing or opening
//!   function, or reads a value as a handle (`"brr_"`, outside the run
//!   identity, the constants and the tenant path registry). The Enterprise
//!   workspace's sources are scanned too.
//! * Rule 6: a delegated run is joined only through
//!   `run_identity::join_chain`, which issues its handle only after the
//!   chain verified (`DelegationChain::parse_and_verify`, and fresh), after
//!   the delegation's target binding names the caller
//!   (`depth_floor_binding`), and only for an extension's opener (never
//!   `api` or `first_call`). No Community route or service calls it: an
//!   extension does.

#[path = "support/run_identity_scan.rs"]
mod scan;

#[path = "support/fn_scan.rs"]
mod surfaces;

use std::fs;
use std::path::Path;

/// The files with governed surfaces: the identity-policy surface guard's
/// list, and the services that act on a run's steps for them.
const FILES: [&str; 28] = [
    "src/services/llm_preflight.rs",
    "src/services/multimodal_pipeline.rs",
    "src/services/service_auth.rs",
    "src/routes/llm.rs",
    "src/routes/anthropic.rs",
    "src/routes/gemini.rs",
    "src/routes/mcp.rs",
    "src/routes/vmcp.rs",
    "src/routes/mcp_catalog.rs",
    "src/routes/skills.rs",
    "src/routes/a2a.rs",
    "src/routes/a2a_v1.rs",
    "src/routes/request.rs",
    "src/routes/otel_ingest.rs",
    "src/routes/runs.rs",
    "src/routes/approvals.rs",
    "src/routes/oauth.rs",
    "src/routes/files.rs",
    "src/routes/images.rs",
    "src/routes/audio_speech.rs",
    "src/routes/audio_transcribe.rs",
    "src/routes/video.rs",
    "src/routes/gateway.rs",
    "src/services/skill_orchestrator.rs",
    "src/services/a2a_governance.rs",
    "src/services/action_gate.rs",
    "src/services/system_server.rs",
    "src/services/run_controls.rs",
];

/// `(file, function, why it acts on a step without a resolution of its
/// own)`.
const EXEMPT: [(&str, &str, &str); 2] = [
    (
        "src/services/skill_orchestrator.rs",
        "gate_execution",
        "receives the run as the RunScope its caller built from its RunResolution \
         (RunResolution::run_scope): the skill route and the system server resolve, and the \
         orchestrator's execute_skill passes the scope on",
    ),
    (
        "src/services/action_gate.rs",
        "check_run",
        "receives the run in the GateInput every surface builds from the RunResolution it \
         resolved (RunResolution::run_scope)",
    ),
];

#[test]
fn rule_1_no_production_code_decides_a_run_itself() {
    let mut found = Vec::new();
    for dir in ["src", "enterprise/src"] {
        for (file, code) in scan::sources(Path::new("."), dir) {
            if file == RUN_IDENTITY {
                continue;
            }
            found.extend(scan::rule_1_hits(&file, &code));
        }
    }
    assert!(
        found.is_empty(),
        "a run is decided outside {RUN_IDENTITY}; resolve it with run_identity::resolve after \
         authentication and the identity judge, and stamp it with run_identity::stamp:\n{}",
        found.join("\n")
    );
}

#[test]
fn rule_2_every_step_is_taken_on_the_resolved_run() {
    let mut found = Vec::new();
    for file in FILES {
        let src = fs::read_to_string(file).unwrap_or_else(|e| panic!("{file}: {e}"));
        let functions = surfaces::functions(&scan::running_code(&src));
        found.extend(scan::rule_2_violations(file, &functions, &EXEMPT));
    }
    assert!(
        found.is_empty(),
        "these act on a step of a run without the run the run identity resolved; call \
         run_identity::resolve after authentication and the judge, take the RunResolution \
         as a parameter, or add an EXEMPT entry saying why:\n{}",
        found.join("\n")
    );
}

#[test]
fn rule_2_covers_every_governed_surface() {
    // The identity-policy surface guard's files are this guard's too: a
    // surface added there cannot escape this one.
    let src = fs::read_to_string("tests/identity_policy_surface_guard.rs").unwrap();
    let list = &src[src.find("const FILES").expect("its FILES")..];
    let list = &list[..list.find("];").expect("the end of FILES")];
    for file in list.split('"').skip(1).step_by(2) {
        assert!(FILES.contains(&file), "{file} is not in this guard's FILES");
    }
    for (file, name, why) in EXEMPT {
        assert!(!why.is_empty());
        let src = fs::read_to_string(file).unwrap();
        assert!(
            surfaces::functions(&src)
                .iter()
                .any(|(n, body)| n == name && scan::RULE_2_ACTS.iter().any(|a| body.contains(a))),
            "stale exemption {file}::{name}"
        );
    }
}

/// The preflights a caller gets its run from resolve it themselves.
#[test]
fn rule_2_the_preflights_resolve_the_run() {
    for (file, name, needle) in [
        (
            "src/services/llm_preflight.rs",
            "run_preflight",
            "run_identity::resolve(",
        ),
        (
            "src/services/multimodal_pipeline.rs",
            "multimodal_preflight",
            "run_preflight(",
        ),
    ] {
        let src = fs::read_to_string(file).unwrap();
        let body = surfaces::functions(&src)
            .into_iter()
            .find(|(n, _)| n == name)
            .unwrap_or_else(|| panic!("{file}::{name} is gone"))
            .1;
        assert!(
            body.contains(needle),
            "{file}::{name} no longer resolves the run"
        );
    }
}

#[test]
fn rule_2_catches_a_step_on_a_run_of_its_own() {
    let minted = r#"
pub(crate) async fn proxy(state: S, headers: HeaderMap) -> Response {
    let chain = CallChain::root(Ulid::new());
    let step = run_controls::check(&state, step_of(&chain)).await;
    serve(step).await
}
"#;
    let functions = surfaces::functions(minted);
    assert_eq!(
        scan::rule_2_violations("x.rs", &functions, &[]),
        vec!["x.rs::proxy"]
    );
    let resolved = minted.replace(
        "    let chain = CallChain::root(Ulid::new());",
        "    let run = run_identity::resolve(&state, &auth, &headers, t).await?;",
    );
    assert!(scan::rule_2_violations("x.rs", &surfaces::functions(&resolved), &[]).is_empty());
    let received = minted.replace("headers: HeaderMap)", "run: &RunResolution)");
    assert!(scan::rule_2_violations("x.rs", &surfaces::functions(&received), &[]).is_empty());
    let exempt = [("x.rs", "proxy", "a reason")];
    assert!(scan::rule_2_violations("x.rs", &functions, &exempt).is_empty());
}

#[test]
fn rule_1_catches_a_run_decided_by_the_surface() {
    let code = scan::running_code(
        "fn a() { let (c, t, k) = parse_or_mint(get, &key); }\n\
         fn b() { h.insert(crate::constants::headers::X_BRUTOR_RUN_ID, v); }\n\
         // parse_or_mint( in a comment\n",
    );
    let hits = scan::rule_1_hits("src/routes/x.rs", &code);
    assert_eq!(hits.len(), 2, "{hits:?}");
    let definition = "pub fn derive_asserted_root(k: &[u8], p: &str, r: &str) -> Ulid {";
    assert!(scan::rule_1_hits("src/services/a2a_delegation.rs", definition).is_empty());
    // Outside its definition the line holds two needles (the derivation,
    // and the old asserted-root entry point it contains).
    assert_eq!(scan::rule_1_hits("src/routes/x.rs", definition).len(), 2);
}

// ---------------------------------------------------------------------------
// Rule 4: depth from verified state
// ---------------------------------------------------------------------------

/// Where a chain may be built and its depth read: the run identity, which
/// puts the effective depth on the resolution's chain, and the chain's own
/// definitions.
const DEPTH_HOME: &[&str] = &[RUN_IDENTITY, "src/services/a2a_delegation.rs"];

/// `(file, the line, why it may read the depth off a chain)`: each reads
/// the resolution's own chain, whose depth is the effective one.
const DEPTH_READERS: &[(&str, &str, &str)] = &[
    (
        "src/services/proxy_logger.rs",
        "log.parent_task_id = if chain_depth && chain.depth > 0 {",
        "the row writer of the resolution's chain: it names a parent only for a step whose depth \
         a verified chain gives (a verified chain's, or a self-call's carried at its caller's \
         continuity, depth source `chain`)",
    ),
    (
        "src/services/proxy_logger.rs",
        "log.delegation_depth = Some(chain.depth as i32);",
        "the row writer of the resolution's chain, which carries the effective depth \
         (RunResolution::depth reads the same field)",
    ),
    (
        "src/services/llm_refusal.rs",
        "proxy_logger::root_kind_for_auth(&auth.auth_type, chain.depth == 0),",
        "the run attribution of the resolution's chain (RunResolution::run_attribution): a root \
         step is one at effective depth 0",
    ),
];

/// The shapes rule 4 forbids, as `(pattern, what it is)`.
fn rule_4_patterns() -> Vec<(regex_lite::Regex, &'static str)> {
    [
        (
            r"\b(CallChain|DelegationChain)::root\(",
            "a chain built outside the run identity",
        ),
        (r"\b\w*chain\w*\.depth\b", "a depth read off a chain"),
        (r"\b(request_)?depth: *[0-9]+\b", "a literal depth"),
        (
            r"\bdelegation_depth *= *Some\( *[0-9]",
            "a literal sealed depth",
        ),
        (r"\bfork_child\( *[^)]*\)", "a fork outside the resolution"),
    ]
    .into_iter()
    .map(|(p, what)| (regex_lite::Regex::new(p).expect("pattern"), what))
    .collect()
}

/// `file:line: what` for every rule 4 shape in `code`, leaving out the
/// listed readers.
fn rule_4_hits(file: &str, code: &str) -> Vec<String> {
    let patterns = rule_4_patterns();
    let mut out = Vec::new();
    for (i, line) in code.lines().enumerate() {
        let listed = DEPTH_READERS
            .iter()
            .any(|(f, l, _)| *f == file && line.trim() == *l);
        if listed {
            continue;
        }
        for (pattern, what) in &patterns {
            if *what == "a fork outside the resolution" {
                // A fork of the resolution's chain (its depth is the
                // effective one) is the resolution's; any other is not.
                if pattern.is_match(line)
                    && !line.contains("run.chain.fork_child(")
                    && !line.contains("call_chain.fork_child(")
                {
                    out.push(format!("{file}:{}: {what}: {}", i + 1, line.trim()));
                }
                continue;
            }
            if pattern.is_match(line) {
                out.push(format!("{file}:{}: {what}: {}", i + 1, line.trim()));
            }
        }
    }
    out
}

fn rule_4_violations(root: &Path, dirs: &[&str]) -> Vec<String> {
    let mut found = Vec::new();
    for dir in dirs {
        for (file, code) in scan::sources(root, dir) {
            if DEPTH_HOME.contains(&file.as_str()) {
                continue;
            }
            found.extend(rule_4_hits(&file, &code));
        }
    }
    found
}

#[test]
fn rule_4_every_depth_is_the_resolutions() {
    let found = rule_4_violations(Path::new("."), &["src", "enterprise/src"]);
    assert!(
        found.is_empty(),
        "a delegation depth is taken from something other than the run identity's resolution; \
         read RunResolution::depth() (forwarded_depth, outgoing_chain, child_chain_in for a \
         delegation), never a chain's depth, a chain of your own or a literal:\n{}",
        found.join("\n")
    );
}

#[test]
fn rule_4_readers_are_still_there() {
    for (file, line, why) in DEPTH_READERS {
        assert!(!why.is_empty());
        let code = scan::running_code(&fs::read_to_string(file).unwrap());
        assert!(
            code.lines().any(|l| l.trim() == *line),
            "stale rule 4 reader {file}: {line}"
        );
    }
    // The run identity itself still carries the depth on its chain.
    let code = scan::running_code(&fs::read_to_string(RUN_IDENTITY).unwrap());
    assert!(code.contains("pub fn depth(&self) -> u32 {\n        self.chain.depth"));
}

#[test]
fn rule_4_catches_each_shape() {
    let code = scan::running_code(
        "fn a() { let d = run.chain.depth; }\n\
         fn b() { gate.decide(GrantAsk { request_depth: 0, x }); }\n\
         fn c() { log.delegation_depth = Some(1); }\n\
         fn d() { let c = DelegationChain::root(r).fork_child(s); }\n\
         fn e() { if (outgoing_chain.depth as i32) > max {} }\n\
         fn f() { let x = run.depth(); log.delegation_depth = Some(x as i32); }\n\
         // fn g() { chain.depth } in a comment\n",
    );
    let hits = rule_4_hits("src/routes/x.rs", &code);
    let lines: Vec<&str> = hits.iter().map(|h| h.split(':').nth(1).unwrap()).collect();
    assert_eq!(lines, ["1", "2", "3", "4", "4", "5"], "{hits:?}");
}

#[test]
fn rule_4_a_reader_is_its_file_and_its_exact_line() {
    // The listed parent line passes where it is listed, and only there.
    let listed = "log.parent_task_id = if chain_depth && chain.depth > 0 {";
    assert!(rule_4_hits("src/services/proxy_logger.rs", listed).is_empty());
    assert_eq!(rule_4_hits("src/services/other_logger.rs", listed).len(), 1);
    assert_eq!(
        rule_4_hits("enterprise/src/proxy_logger.rs", listed).len(),
        1
    );
    // A lookalike in the listed file is still a depth read off a chain.
    for lookalike in [
        "log.parent_task_id = if chain.depth > 0 {",
        "log.parent_task_id = if chain_depth && chain.depth > 1 {",
        "log.parent_task_id = if chain_depth || chain.depth > 0 {",
        "log.parent_task_id = if continuity == TraceContinuity::Verified && chain.depth > 0 {",
        "let parent = if chain_depth && chain.depth > 0 {",
    ] {
        assert_eq!(
            rule_4_hits("src/services/proxy_logger.rs", lookalike).len(),
            1,
            "not caught: {lookalike}"
        );
    }
}

/// Where the handle is sealed and opened.
const RUN_IDENTITY: &str = "src/services/run_identity.rs";

/// Where the handle's prefix may be spelled out besides the run identity.
const PREFIX_ALLOWED: &[&str] = &["src/constants.rs", "src/services/tenant_paths.rs"];

fn rule_5_violations(root: &Path, dirs: &[&str]) -> Vec<String> {
    let mut found = Vec::new();
    for dir in dirs {
        for (file, code) in scan::sources(root, dir) {
            if file == RUN_IDENTITY {
                continue;
            }
            let needles: Vec<&str> = scan::RULE_5_NEEDLES
                .iter()
                .copied()
                .filter(|n| !(*n == "\"brr_" && PREFIX_ALLOWED.contains(&file.as_str())))
                .collect();
            found.extend(scan::hits(&file, &code, &needles));
        }
    }
    found
}

#[test]
fn rule_5_the_handle_is_sealed_and_opened_in_one_place() {
    let found = rule_5_violations(Path::new("."), &["src", "enterprise/src"]);
    assert!(
        found.is_empty(),
        "a run handle is sealed, opened or read outside {RUN_IDENTITY}; use \
         run_identity::verify / issue / resolve / run_path:\n{}",
        found.join("\n")
    );
}

#[test]
fn rule_5_holds_in_the_run_identity_itself() {
    // The scan reads the file it exempts: the needles are there, so a
    // rename of the module or of a needle cannot make the rule vacuous.
    let code = scan::running_code(&std::fs::read_to_string(RUN_IDENTITY).unwrap());
    for needle in [
        "XChaCha20Poly1305",
        "Purpose::RunHandle",
        "issue_with(",
        "open_handle(",
        "\"brr_",
    ] {
        assert!(
            code.contains(needle),
            "{needle} is no longer in {RUN_IDENTITY}"
        );
    }
}

#[test]
fn the_scan_reads_running_code_only() {
    let src = "fn a() { open_handle(x); }\n\
               // open_handle(comment)\n\
               fn b() {} // issue_with(trailing)\n\
               #[cfg(test)]\n\
               mod tests { fn c() { XChaCha20Poly1305::new(k); } }\n\
               #[cfg(test)]\n\
               use chacha20poly1305::aead;\n\
               fn d() { let p = \"brr_\"; }\n";
    let code = scan::running_code(src);
    let hits = scan::hits("f.rs", &code, scan::RULE_5_NEEDLES);
    assert_eq!(hits.len(), 2, "{hits:?}");
    assert!(hits[0].ends_with("open_handle("));
    assert!(hits[1].ends_with("\"brr_"));
}

// ---------------------------------------------------------------------------
// Rule 6: the chain join
// ---------------------------------------------------------------------------

/// The breaches of rule 6 in `sources` (`(file, text)`, the Community
/// crate's).
fn rule_6_violations(sources: &[(String, String)]) -> Vec<String> {
    let mut found = Vec::new();
    let Some((_, identity)) = sources.iter().find(|(f, _)| f == RUN_IDENTITY) else {
        return vec![format!("{RUN_IDENTITY} is missing")];
    };
    let code = scan::running_code(identity);
    match surfaces::functions(&code)
        .into_iter()
        .find(|(name, _)| name == "join_chain")
    {
        None => found.push(format!("{RUN_IDENTITY}: join_chain is missing")),
        Some((_, body)) => {
            let at = |needle: &str| body.find(needle);
            let opener = at("extension_may_open_as(opened_by)");
            let verify = at("DelegationChain::parse_and_verify(");
            let fresh = at(".check_fresh(");
            let target = at(".depth_floor_binding(");
            let issue = at("issue(");
            match (opener, verify, fresh, target, issue) {
                (Some(o), Some(v), Some(f), Some(t), Some(i))
                    if o < v && v < f && f < t && t < i => {}
                _ => found.push(format!(
                    "{RUN_IDENTITY}: join_chain must refuse a non-extension opener, verify the \
                     chain and its freshness, then check the target binding, before it issues a \
                     handle (opener {opener:?}, verify {verify:?}, fresh {fresh:?}, target \
                     {target:?}, issue {issue:?})"
                )),
            }
            if body.matches("issue(").count() != 1 {
                found.push(format!(
                    "{RUN_IDENTITY}: join_chain issues one handle, at its end"
                ));
            }
        }
    }
    for (file, text) in sources {
        if file == RUN_IDENTITY {
            continue;
        }
        if scan::running_code(text).contains("join_chain(") {
            found.push(format!(
                "{file}: calls join_chain (only an extension joins a delegated run)"
            ));
        }
    }
    found
}

#[test]
fn rule_6_a_chain_join_is_verified_and_an_extensions() {
    let sources = scan::sources(Path::new("."), "src");
    assert!(sources.len() > 100, "the Community sources");
    let found = rule_6_violations(&sources);
    assert!(found.is_empty(), "{}", found.join("\n"));
}

#[test]
fn rule_6_catches_each_shape() {
    let clean = scan::sources(Path::new("."), "src");
    assert!(rule_6_violations(&clean).is_empty());
    let identity = clean
        .iter()
        .find(|(f, _)| f == RUN_IDENTITY)
        .map(|(_, t)| t.clone())
        .unwrap();
    let with_identity = |text: String| {
        let mut files = clean.clone();
        files.retain(|(f, _)| f != RUN_IDENTITY);
        files.push((RUN_IDENTITY.to_owned(), text));
        files
    };
    // A join that skips the target check.
    let skips = identity.replacen(".depth_floor_binding(", ".depth_floor_step_skipped(", 1);
    assert_ne!(skips, identity);
    assert!(!rule_6_violations(&with_identity(skips)).is_empty());
    // A join that skips the signature.
    let unsigned = identity.replacen(
        "DelegationChain::parse_and_verify(",
        "DelegationChain::parse_unverified(",
        1,
    );
    assert!(!rule_6_violations(&with_identity(unsigned)).is_empty());
    // A join that admits any opener.
    let any = identity.replacen(
        "    if !extension_may_open_as(opened_by) || opening_source(opened_by).is_none() {\n        return Err(JoinChainRefusal",
        "    if false {\n        return Err(JoinChainRefusal",
        1,
    );
    assert_ne!(any, identity);
    assert!(!rule_6_violations(&with_identity(any)).is_empty());
    // A Community route calling it.
    let mut files = clean.clone();
    files.push((
        "src/routes/join.rs".to_owned(),
        "pub async fn join(s: &AppState, a: &AuthContext, h: &HeaderMap) { \
         let _ = run_identity::join_chain(s, a, None, h, \"runtime_hooks\").await; }"
            .to_owned(),
    ));
    assert!(!rule_6_violations(&files).is_empty());
}
