// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Guard: a run's history is written in one place, through its scripts, and
//! facts come only from trusted sources.
//!
//! A run policy is only as sound as the history it reads. So, in the
//! production sources of both editions:
//!
//! 1. the hot copy's keys (`brutor:runhist:`) and its list writes (`RPUSH`,
//!    `LSET`) appear only in `services/run_history.rs` (its scripts) and the
//!    admission (`services/cache/usage_state/admission.rs`, where the
//!    append is a dimension of the step's one admission);
//! 2. `INSERT INTO run_event_facts` only in the background writer and
//!    `services/run_history_durable.rs`; `INSERT INTO run_policy_decisions`
//!    only in the background writer; `synchronous_commit` only in
//!    `run_history_durable.rs`, and only as `= on`;
//! 3. a summary is written only by the `compact` and `load` scripts, and
//!    folded only by `run_history::fold`; every kind the compiler accepts
//!    has a summary definition (a later kind cannot be enabled without
//!    one);
//! 4. every dispatch path of a named step calls `append_sync(` before it
//!    forwards (the surfaces' dispatch functions, [`NAMED_DISPATCH`]);
//! 5. a `TrustedSource` is made only in `services/run_facts.rs`, by three
//!    constructors that read `trusted_fact_source` (and, for an MCP tool,
//!    its override), and `run_facts::extract(` is given one;
//! 6. outside `run_history.rs` the Community gateway writes no
//!    `Provenance::DelegateReported` or `Provenance::HostReported`: a
//!    delegate's outcome has one writer, the run history's delegate
//!    placeholder (`run_history::delegate_placeholder`, reached only from the
//!    outbound A2A route; `tests/consumes_origin_guard.rs` holds that);
//! 7. `StepEvent` is `#[must_use]`, not `Clone`, and is made only in
//!    `run_history.rs`.
//!
//! Each rule is proven against the shape it forbids
//! ([`the_scan_catches_every_planted_shape`]).

#[path = "support/roots.rs"]
mod roots;

use std::fs;
use std::path::{Path, PathBuf};

/// The functions that let a named step act or answer: each must call
/// `append_sync(` before it forwards. Every surface's step is admitted by
/// the action gate's dispatch step (`tests/action_gate_order_guard.rs`,
/// `run_policy_surface_guard.rs`), whose admission paths hand the admitted
/// event to `durable_decision` ([`NAMED_DECISION_PATHS`]), so its decision
/// is durable there, before the surface sends the call; a refused or held
/// step is recorded by `record_stopped` before its answer. `(file,
/// function)`.
const NAMED_DISPATCH: &[(&str, &str)] = &[
    ("src/services/action_gate.rs", "durable_decision"),
    ("src/services/run_controls.rs", "record_stopped"),
];

/// The dispatch step's admission paths (an action's, and a model call's
/// after its own admission): each hands its admitted event to the durable
/// decision. `(file, function, the call it makes)`.
const NAMED_DECISION_PATHS: &[(&str, &str, &str)] = &[
    (
        "src/services/action_gate.rs",
        "admit_and_record",
        "durable_decision(",
    ),
    (
        "src/services/action_gate.rs",
        "model_recorded",
        "durable_decision(",
    ),
];

const HISTORY: &str = "src/services/run_history.rs";
const DURABLE: &str = "src/services/run_history_durable.rs";
const ADMISSION: &str = "src/services/cache/usage_state/admission.rs";
/// The admission's in-process twin: its lists are the history dimension's.
const MEM_KV: &str = "src/services/cache/usage_state/mem_kv.rs";
/// The usage and audit spools: their own lists (`brutor:spool:`), pushed in
/// bounded scripts and claimed onto per-worker lists. They push lists that
/// are not the run history's, so `RPUSH` and `LSET` are let through there and
/// nothing else: a run-history key in either file is still caught by the key
/// needle.
const SPOOLS: &[&str] = &["src/services/usage_spool.rs", "src/services/spool_claim.rs"];
const WRITER: &str = "src/services/background_writer.rs";
const FACTS: &str = "src/services/run_facts.rs";
const POLICY: &str = "src/services/run_policy.rs";

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|x| x == "rs") {
            out.push(path);
        }
    }
}

/// `(relative path, text)` of every production file of both editions, the
/// `#[cfg(test)]` modules cut off.
fn sources() -> Vec<(String, String)> {
    let community = roots::tree("community").expect("the Community tree");
    let mut trees = vec![("", community.join("src"))];
    if let Some(e) = roots::tree("enterprise") {
        trees.push(("enterprise/", e.join("src")));
    }
    let mut out = Vec::new();
    for (prefix, dir) in trees {
        let mut files = Vec::new();
        rust_files(&dir, &mut files);
        assert!(
            files.len() > 10,
            "{} is not where the guard looks",
            dir.display()
        );
        let base = dir.parent().unwrap();
        for f in files {
            let rel = format!("{prefix}{}", f.strip_prefix(base).unwrap().display());
            let text = fs::read_to_string(&f).unwrap();
            out.push((rel, production(&text).to_owned()));
        }
    }
    out
}

/// The text before the file's test module.
fn production(text: &str) -> &str {
    match text.find("#[cfg(test)]\nmod tests") {
        Some(i) => &text[..i],
        None => text,
    }
}

/// Every rule's violations in `(path, text)` sources.
fn violations(files: &[(String, String)]) -> Vec<String> {
    let mut v = Vec::new();
    let find = |rel: &str| {
        files
            .iter()
            .find(|(r, _)| r == rel)
            .map(|(_, t)| t.as_str())
    };
    for (rel, text) in files {
        let community_rel = rel.strip_prefix("enterprise/").map_or(rel.as_str(), |_| "");
        // 1. Hot-copy keys and list writes.
        for needle in ["brutor:runhist:", "RPUSH", "LSET"] {
            let spool_list_write = needle != "brutor:runhist:" && SPOOLS.contains(&community_rel);
            if text.contains(needle)
                && community_rel != HISTORY
                && community_rel != ADMISSION
                && community_rel != MEM_KV
                && !spool_list_write
            {
                v.push(format!(
                    "{rel}: `{needle}` outside the run history's scripts"
                ));
            }
        }
        // 2. The durable record's writers.
        if text.contains("INSERT INTO run_event_facts")
            && community_rel != WRITER
            && community_rel != DURABLE
        {
            v.push(format!(
                "{rel}: writes run_event_facts outside the writer and the durable append"
            ));
        }
        if text.contains("INSERT INTO run_policy_decisions") && community_rel != WRITER {
            v.push(format!(
                "{rel}: writes run_policy_decisions outside the writer"
            ));
        }
        if text.contains("synchronous_commit") {
            if community_rel != DURABLE {
                v.push(format!(
                    "{rel}: sets synchronous_commit outside the durable append"
                ));
            }
            for (i, line) in text.lines().enumerate() {
                if line.contains("synchronous_commit") && !line.contains("synchronous_commit = on")
                {
                    v.push(format!(
                        "{rel}:{}: synchronous_commit other than `= on`",
                        i + 1
                    ));
                }
            }
        }
        // 2b. The listed writer lands every event a row carries, the
        // delegate event of an outbound delegation with the step's, in the
        // row's transaction.
        if community_rel == WRITER
            && !text.contains("log.run_events.iter().chain(log.delegate_event.iter())")
        {
            v.push(format!(
                "{rel}: the writer does not land a row's delegate event with its run events"
            ));
        }
        // 3. Summaries folded only by `fold`.
        if community_rel != HISTORY
            && (text.contains("entries.entry(") || text.contains("Entry::Requires {"))
            && text.contains("ClauseSummary")
        {
            v.push(format!(
                "{rel}: folds a run-history summary outside run_history::fold"
            ));
        }
        // 5. Trusted sources.
        if community_rel != FACTS && text.contains("TrustedSource {") {
            v.push(format!("{rel}: makes a TrustedSource outside run_facts.rs"));
        }
        // 5b. A host's results are trusted only by the extension that
        // receives host reports: no Community surface makes a host source.
        if !rel.starts_with("enterprise/")
            && community_rel != FACTS
            && text.contains("TrustedSource::from_host(")
        {
            v.push(format!(
                "{rel}: makes a host fact source; only an extension receives host reports"
            ));
        }
        // 5c. Only an extension registers a provenance for the run
        // policies: a Community surface records none beyond its two.
        if !rel.starts_with("enterprise/") && text.contains("run_provenances.register(") {
            v.push(format!(
                "{rel}: registers a run-policy provenance; only an extension does"
            ));
        }
        // 6. Provenances the Community gateway never writes.
        if !rel.starts_with("enterprise/") && community_rel != HISTORY {
            for p in ["Provenance::DelegateReported", "Provenance::HostReported"] {
                if text.contains(p) {
                    v.push(format!("{rel}: writes `{p}`"));
                }
            }
        }
        // 7. StepEvent is made only by the history.
        if community_rel != HISTORY && text.contains("StepEvent {") {
            v.push(format!("{rel}: makes a StepEvent outside run_history.rs"));
        }
    }
    // 3. Summary writes only in the compact and load scripts.
    if let Some(h) = find(HISTORY) {
        for (name, body) in lua_constants(h) {
            let writes_sum = body
                .lines()
                .any(|l| l.contains("HSET") && l.contains("key"))
                && body.contains("'sum:'");
            if writes_sum && name != "COMPACT_LUA" && name != "LOAD_LUA" {
                v.push(format!("{HISTORY}: script {name} writes a summary"));
            }
        }
        let fold_body = function_body(h, "pub fn fold_clauses<'a>(").unwrap_or_default();
        let outside: String = h.replace(&fold_body, "");
        if outside.contains("entries\n                                .entry(")
            || outside.contains(".entries.entry(")
            || outside.contains("summary.entries\n")
        {
            v.push(format!("{HISTORY}: a summary entry is folded outside fold"));
        }
    } else {
        v.push(format!("{HISTORY} is missing"));
    }
    // 3. Every compiled kind has a summary definition.
    if let (Some(p), Some(h)) = (find(POLICY), find(HISTORY)) {
        let kinds = vocabulary_variants(p, "Kind {");
        assert!(!kinds.is_empty(), "the Kind vocabulary was not found");
        let entry = function_body(h, "pub enum Entry {").unwrap_or_default();
        // The kinds that read no history (`Kind::reads_history` false) are
        // never folded: exactly `Confines`, judged on the step alone. A new
        // one needs this list changed, so the exemption cannot widen.
        let history_free = history_free_kinds(p);
        if history_free != HISTORY_FREE_KINDS {
            v.push(format!(
                "the kinds that read no history are {history_free:?}, not {HISTORY_FREE_KINDS:?}"
            ));
        }
        for k in kinds {
            if HISTORY_FREE_KINDS.contains(&k.as_str()) && history_free.contains(&k) {
                continue;
            }
            if !entry.contains(&format!("    {k} {{")) && !entry.contains(&format!("    {k}(")) {
                v.push(format!(
                    "kind {k} has no summary definition in run_history::Entry"
                ));
            }
        }
    }
    // 4. Named steps are durable before they act.
    v.extend(named_dispatch_violations(files, NAMED_DISPATCH));
    v.extend(decision_path_violations(files, NAMED_DECISION_PATHS));
    // 5. The three constructors read the trust flag.
    if let Some(f) = find(FACTS) {
        for (ctor, needles) in [
            (
                "pub fn from_mcp(",
                &["trusted_fact_source", "tool_fact_trust"][..],
            ),
            ("pub fn from_skill(", &["trusted_fact_source"][..]),
            ("pub fn from_card(", &["trusted_fact_source"][..]),
        ] {
            match function_body(f, ctor) {
                None => v.push(format!("{FACTS}: {ctor} is missing")),
                Some(b) => {
                    for n in needles {
                        if !b.contains(n) {
                            v.push(format!("{FACTS}: {ctor} does not read {n}"));
                        }
                    }
                }
            }
        }
        if !f.contains("pub fn extract(\n    source: &TrustedSource,") {
            v.push(format!("{FACTS}: extract does not take a TrustedSource"));
        }
    }
    // 7. StepEvent's shape.
    if let Some(h) = find(HISTORY) {
        match h.find("pub struct StepEvent {") {
            None => v.push(format!("{HISTORY}: StepEvent is missing")),
            Some(at) => {
                let head = &h[h[..at].rfind("\n\n").unwrap_or(0)..at];
                if !head.contains("#[must_use") {
                    v.push("StepEvent is not #[must_use]".into());
                }
                if head
                    .lines()
                    .any(|l| l.trim_start().starts_with("#[derive") && l.contains("Clone"))
                {
                    v.push("StepEvent is Clone".into());
                }
                let body = function_body(h, "pub struct StepEvent {").unwrap_or_default();
                if body.lines().any(|l| l.trim_start().starts_with("pub ")) {
                    v.push(
                        "StepEvent has a public field (a constructor outside run_history.rs)"
                            .into(),
                    );
                }
            }
        }
    }
    v
}

/// Rule 4 over the dispatch step's admission paths: each calls the durable
/// decision.
fn decision_path_violations(
    files: &[(String, String)],
    paths: &[(&str, &str, &str)],
) -> Vec<String> {
    let mut v = Vec::new();
    for (file, func, call) in paths {
        let body = files
            .iter()
            .find(|(r, _)| r == file)
            .and_then(|(_, t)| function_body(t, &format!("fn {func}(")));
        match body {
            None => v.push(format!("{file}: {func} not found")),
            Some(b) if !b.contains(call) => v.push(format!(
                "{file}: {func} admits a step without {call}: a named step would act before its decision is durable"
            )),
            Some(_) => {}
        }
    }
    v
}

/// Rule 4 over `dispatch`: each function calls `append_sync(` before it
/// forwards.
fn named_dispatch_violations(files: &[(String, String)], dispatch: &[(&str, &str)]) -> Vec<String> {
    let mut v = Vec::new();
    for (file, func) in dispatch {
        let text = files
            .iter()
            .find(|(r, _)| r == file)
            .map(|(_, t)| t.as_str());
        match text.and_then(|t| function_body(t, &format!("fn {func}("))) {
            None => v.push(format!("{file}: {func} not found")),
            Some(body) => {
                let append = body.find("append_sync(");
                let forward = ["send(", ".forward(", "dispatch("]
                    .iter()
                    .filter_map(|n| body.find(n))
                    .min();
                match (append, forward) {
                    (None, _) => v.push(format!(
                        "{file}: {func} forwards a named step without append_sync"
                    )),
                    (Some(a), Some(f)) if f < a => {
                        v.push(format!("{file}: {func} forwards before append_sync"))
                    }
                    _ => {}
                }
            }
        }
    }
    v
}

/// `(name, body)` of every `const X: &str = r#"..."#;` in `text`.
fn lua_constants(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(i) = rest.find("const ") {
        rest = &rest[i + 6..];
        let Some(colon) = rest.find(':') else { break };
        let name = rest[..colon].trim().to_owned();
        let Some(open) = rest.find("r#\"") else { break };
        if rest[..open].contains(';') {
            continue;
        }
        let body_start = open + 3;
        let Some(close) = rest[body_start..].find("\"#") else {
            break;
        };
        out.push((name, rest[body_start..body_start + close].to_owned()));
        rest = &rest[body_start + close..];
    }
    out
}

/// The text of the braces that follow `head` in `text`.
fn function_body(text: &str, head: &str) -> Option<String> {
    let start = text.find(head)?;
    let open = start + text[start..].find('{')?;
    let mut depth = 0usize;
    for (i, c) in text[open..].char_indices() {
        match c {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(text[open..=open + i].to_owned());
                }
            }
            _ => {}
        }
    }
    None
}

/// The variants of a `vocabulary!` enum: `Name { A => "a", B => "b" }`.
fn vocabulary_variants(text: &str, head: &str) -> Vec<String> {
    let Some(start) = text.find(head) else {
        return Vec::new();
    };
    let body = &text[start + head.len()..];
    let end = body.find('}').unwrap_or(0);
    body[..end]
        .split(',')
        .filter_map(|part| part.split("=>").next())
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect()
}

#[test]
fn the_history_is_written_in_one_place_and_facts_come_from_trusted_sources() {
    let v = violations(&sources());
    assert!(v.is_empty(), "run history guard:\n{}", v.join("\n"));
}

/// Every rule fails on the shape it forbids.
#[test]
fn the_scan_catches_every_planted_shape() {
    let clean = sources();
    assert!(violations(&clean).is_empty());
    let with = |rel: &str, text: &str| {
        let mut files = clean.clone();
        match files.iter_mut().find(|(r, _)| r == rel) {
            Some(f) => f.1.push_str(text),
            None => files.push((rel.to_owned(), text.to_owned())),
        }
        violations(&files)
    };
    let replace = |rel: &str, from: &str, to: &str| {
        let mut files = clean.clone();
        let f = files.iter_mut().find(|(r, _)| r == rel).unwrap();
        assert!(f.1.contains(from), "{rel} has no `{from}` to plant over");
        f.1 = f.1.replacen(from, to, 1);
        violations(&files)
    };
    // A spool that pushes onto the run history's hot copy, in either file.
    for spool in SPOOLS {
        let found = with(spool, "const K: &str = \"brutor:runhist:a:\";");
        assert_eq!(
            found,
            [format!(
                "{spool}: `brutor:runhist:` outside the run history's scripts"
            )]
        );
        // Its own list writes are let through.
        assert!(with(spool, "redis.call('LSET', KEYS[1], 0, 'x')").is_empty());
    }
    // A list write in any other file, the same names in the Enterprise
    // workspace included.
    for other in [
        "src/services/usage_log.rs",
        "src/services/usage_spool_v2.rs",
        "enterprise/src/services/usage_spool.rs",
    ] {
        for write in ["RPUSH", "LSET"] {
            assert!(
                !with(other, &format!("fn x() {{ redis::cmd(\"{write}\"); }}")).is_empty(),
                "{other}: {write}"
            );
        }
    }
    // The writer that drops a row's delegate event.
    assert!(
        !replace(
            WRITER,
            "log.run_events.iter().chain(log.delegate_event.iter())",
            "log.run_events.iter()",
        )
        .is_empty()
    );
    // A route writing a hot-copy key.
    assert!(
        !with(
            "src/routes/mcp.rs",
            "fn x() { let _ = \"brutor:runhist:{t:r}:meta\"; }"
        )
        .is_empty()
    );
    assert!(!with("src/routes/mcp.rs", "fn x() { redis::cmd(\"RPUSH\"); }").is_empty());
    // The durable record written elsewhere, or not durably.
    assert!(
        !with(
            "src/routes/runs.rs",
            "const Q: &str = \"INSERT INTO run_event_facts (seq)\";"
        )
        .is_empty()
    );
    assert!(
        !with(
            DURABLE,
            "const Q: &str = \"SET LOCAL synchronous_commit = off\";"
        )
        .is_empty()
    );
    assert!(
        !with(
            "src/routes/runs.rs",
            "const Q: &str = \"INSERT INTO run_policy_decisions\";"
        )
        .is_empty()
    );
    // An extraction from an untrusted MCP server or skill: a TrustedSource
    // made without its flag.
    assert!(
        !with(
            "src/routes/mcp.rs",
            "fn x() { let _ = TrustedSource { kind: Mcp }; }"
        )
        .is_empty()
    );
    assert!(
        !replace(
            FACTS,
            "let trusted = tool_fact_trust.unwrap_or(trusted_fact_source);",
            "let trusted = true;"
        )
        .is_empty()
    );
    assert!(
        !replace(
            FACTS,
            "trusted_fact_source.then_some(Self {\n            kind: SourceKind::Skill",
            "true.then_some(Self {\n            kind: SourceKind::Skill"
        )
        .is_empty()
    );
    // A summary written outside compact and load.
    assert!(!with(HISTORY, "const SNEAK_LUA: &str = r#\"\nlocal key = spec.prefix .. 'sum:' .. cfp\nredis.call('HSET', key, 'x', 'y')\n\"#;\n").is_empty());
    assert!(
        !with(
            "src/services/run_controls.rs",
            "fn x(s: &mut ClauseSummary) { s.entries.entry(k); }"
        )
        .is_empty()
    );
    // A kind without a summary definition.
    assert!(
        !replace(
            POLICY,
            "        Consumes => \"consumes\",\n",
            "        Consumes => \"consumes\",\n        Approves => \"approves\",\n"
        )
        .is_empty()
    );
    // A named step dispatched before append_sync, and one without it.
    {
        let mut files = clean.clone();
        files.push((
            "src/routes/plant.rs".into(),
            "fn dispatch_named() { upstream.send(req); run_history_durable::append_sync(pool, &rows); }\n\
             fn never_durable() { upstream.send(req); }"
                .into(),
        ));
        let list = [
            ("src/routes/plant.rs", "dispatch_named"),
            ("src/routes/plant.rs", "never_durable"),
        ];
        assert_eq!(named_dispatch_violations(&files, &list).len(), 2);
    }
    // An admission path of the dispatch step that skips the durable decision.
    for func in ["admit_and_record", "model_recorded"] {
        let mut files = clean.clone();
        let f = files
            .iter_mut()
            .find(|(r, _)| r == "src/services/action_gate.rs")
            .unwrap();
        let body = function_body(&f.1, &format!("fn {func}(")).expect("the path");
        assert!(
            body.contains("durable_decision("),
            "{func}: the plant applies"
        );
        f.1 = f.1.replacen(
            &body,
            &body.replace("durable_decision(", "skip_decision("),
            1,
        );
        assert!(
            violations(&files)
                .iter()
                .any(|v| v.contains(&format!("{func} admits a step without durable_decision("))),
            "{func}"
        );
    }
    // A host fact source made by a Community surface.
    assert!(
        !with(
            "src/routes/mcp.rs",
            "fn x() { let _ = TrustedSource::from_host(true); }"
        )
        .is_empty()
    );
    // A run-policy provenance registered by a Community surface.
    assert!(
        !with(
            "src/builder.rs",
            "fn x(state: &mut AppState) { state.run_provenances.register(\"host_reported\"); }"
        )
        .is_empty()
    );
    // Delegate or host provenance written by the Community gateway.
    assert!(
        !with(
            "src/routes/a2a.rs",
            "fn x() { let _ = Provenance::DelegateReported; }"
        )
        .is_empty()
    );
    // A StepEvent made outside the history, or made Clone.
    assert!(
        !with(
            "src/routes/mcp.rs",
            "fn x() { let _ = StepEvent { run, event, named }; }"
        )
        .is_empty()
    );
    assert!(
        !replace(
            HISTORY,
            "#[derive(Debug)]\npub struct StepEvent {",
            "#[derive(Debug, Clone)]\npub struct StepEvent {"
        )
        .is_empty()
    );
}

/// The kinds that read no history, by `Kind::reads_history`.
const HISTORY_FREE_KINDS: [&str; 1] = ["Confines"];

/// The variants `Kind::reads_history` names as reading no history: the
/// `self != Self::X` (or `matches!(self, Self::X | ..)` negated) of its body.
fn history_free_kinds(policy: &str) -> Vec<String> {
    let Some(at) = policy.find("pub fn reads_history(self) -> bool {") else {
        return Vec::new();
    };
    let body = &policy[at..];
    let body = &body[..body.find("\n    }").unwrap_or(body.len())];
    body.split("Self::")
        .skip(1)
        .map(|t| {
            t.chars()
                .take_while(|c| c.is_ascii_alphanumeric())
                .collect()
        })
        .collect()
}

#[test]
fn a_history_free_kind_is_exempt_only_when_it_is_the_one_listed() {
    let clean = sources();
    let replace = |rel: &str, from: &str, to: &str| {
        let mut files = clean.clone();
        let f = files.iter_mut().find(|(r, _)| r == rel).unwrap();
        assert!(f.1.contains(from), "{rel} has no `{from}` to plant over");
        f.1 = f.1.replacen(from, to, 1);
        violations(&files)
    };
    // A history-reading kind with no summary still fails.
    let found = replace(
        POLICY,
        "        Confines => \"confines\",",
        "        Confines => \"confines\",\n        Gauges => \"gauges\",",
    );
    assert!(
        found
            .iter()
            .any(|v| v.contains("kind Gauges has no summary definition")),
        "{found:?}"
    );
    // Another kind declared history-free: the exemption cannot widen.
    let found = replace(
        POLICY,
        "self != Self::Confines",
        "self != Self::Confines && self != Self::AtMost",
    );
    assert!(
        found
            .iter()
            .any(|v| v.contains("the kinds that read no history")),
        "{found:?}"
    );
}
