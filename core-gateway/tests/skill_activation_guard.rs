// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The skill activation context (BEH-01) has one home, and its controls are
//! not dropped silently.
//!
//! * Rule 1: the handle is made and opened only in
//!   `src/services/skill_activation.rs`: no other production code names its
//!   prefix (`"bsa_`) or the keyring's `SkillActivation` purpose (beside the
//!   keyring's own registry). A second maker would be a handle the
//!   verification never sees.
//! * Rule 2: the restrictions follow a delegation (A2): the outbound A2A
//!   route binds the delegate into the run's lineage
//!   (`skill_activation::bind_delegate`) after the delegation target is
//!   bound, and refuses when it cannot.
//! * Rule 3: the end of a run ends its activations: every run release in
//!   `run_identity` calls `skill_activation::end_run`.
//! * Rule 4: a revoked skill stops its run through the lifecycle's one
//!   revocation check: `skill_activation.rs` calls
//!   `skill_lifecycle::ensure_not_revoked` exactly once, and nothing in it
//!   reads the revoked status another way.
//!
//! Each rule is proven against the shape it forbids (the `plant_*` tests).

#[path = "support/fn_scan.rs"]
mod fns;
#[path = "support/roots.rs"]
mod roots;

use std::fs;
use std::path::{Path, PathBuf};

const HOME: &str = "src/services/skill_activation.rs";
const A2A: &str = "src/routes/a2a.rs";
const IDENTITY: &str = "src/services/run_identity.rs";

/// The production text of a Rust file: no unit-test module, no comment line.
fn production(text: &str) -> String {
    let text = match text.find("#[cfg(test)]\nmod ") {
        Some(at) => &text[..at],
        None => text,
    };
    text.lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n")
}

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
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

/// `(relative path, production text)` of every production Rust file of
/// the Community crate, its evidence crates and the Enterprise crate.
fn sources() -> Vec<(String, String)> {
    let root = roots::tree("community").expect("the Community tree");
    let mut files = Vec::new();
    rust_files(&root.join("src"), &mut files);
    rust_files(&root.join("crates"), &mut files);
    if let Some(e) = roots::tree("enterprise") {
        rust_files(&e.join("src"), &mut files);
    }
    let mut out = Vec::new();
    for f in files {
        let rel = f
            .strip_prefix(&root)
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .unwrap_or_else(|_| format!("enterprise/{}", f.display()));
        if rel.contains("/tests/") || rel.contains("/benches/") {
            continue;
        }
        let text = fs::read_to_string(&f).unwrap_or_default();
        out.push((rel, production(&text)));
    }
    assert!(out.len() > 100, "the scan read the trees");
    out
}

fn read(rel: &str) -> String {
    let root = roots::tree("community").expect("the Community tree");
    production(&fs::read_to_string(root.join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}")))
}

/// Rule 1 over `files`: the offending `(file, what)`.
fn rule_1(files: &[(String, String)]) -> Vec<(String, &'static str)> {
    let mut bad = Vec::new();
    for (rel, text) in files {
        if rel == HOME {
            continue;
        }
        if text.contains("\"bsa_") {
            bad.push((rel.clone(), "the handle's prefix"));
        }
        let registry = rel == "crates/brutor-keyring/src/purpose.rs";
        if !registry && text.contains("SkillActivation") && text.contains("Purpose") {
            let named = text
                .match_indices("SkillActivation")
                .any(|(i, _)| text[..i].ends_with("Purpose::"));
            if named {
                bad.push((rel.clone(), "the keyring purpose"));
            }
        }
    }
    bad
}

/// Rule 2 over the A2A route's text: `None` when it holds.
fn rule_2(a2a: &str) -> Option<&'static str> {
    let Some(target) = a2a.rfind("run_identity::bind_delegation_target(") else {
        return Some("the delegation target is not bound");
    };
    let Some(bind) = a2a.find("skill_activation::bind_delegate(") else {
        return Some("the delegate is not bound into the run's lineage");
    };
    if bind < target {
        return Some("the lineage is bound before the delegation target");
    }
    // Its refusal answers the call.
    let after = &a2a[bind..];
    let tail = &after[..after.len().min(1200)];
    let before = &a2a[bind.saturating_sub(120)..bind];
    if !before.contains("if let Err(") {
        return Some("the lineage's refusal is not answered");
    }
    if !tail.contains("return ") {
        return Some("the lineage's refusal does not stop the delegation");
    }
    None
}

/// Rule 3 over the run identity's text: the release functions that do not
/// end the run's activations.
fn rule_3(identity: &str) -> Vec<String> {
    fns::functions(identity)
        .into_iter()
        .filter(|(name, _)| name == "release_open_run" || name == "release_ended_run")
        .filter(|(_, body)| !body.contains("skill_activation::end_run("))
        .map(|(name, _)| name)
        .collect()
}

/// Rule 4 over the home's text: `None` when it holds.
fn rule_4(home: &str) -> Option<&'static str> {
    if home.matches("skill_lifecycle::ensure_not_revoked(").count() != 1 {
        return Some("the lifecycle's revocation check is not called exactly once");
    }
    if home.contains("'REVOKED'") || home.contains("status::REVOKED") {
        return Some("the revoked status is read another way");
    }
    None
}

#[test]
fn rule_1_the_handle_has_one_home() {
    let bad = rule_1(&sources());
    assert!(bad.is_empty(), "named outside {HOME}: {bad:?}");
    let home = read(HOME);
    assert!(home.contains("\"bsa_v1.\""), "the home makes the handle");
    assert!(
        home.contains("Purpose::SkillActivation"),
        "the home names its purpose"
    );
}

#[test]
fn rule_2_restrictions_follow_a_delegation() {
    assert_eq!(rule_2(&read(A2A)), None);
}

#[test]
fn rule_3_a_run_end_ends_its_activations() {
    assert_eq!(rule_3(&read(IDENTITY)), Vec::<String>::new());
}

#[test]
fn rule_4_a_revocation_is_the_lifecycles() {
    assert_eq!(rule_4(&read(HOME)), None);
}

#[test]
fn plant_rule_1() {
    let files = vec![
        (
            "src/routes/mcp.rs".to_owned(),
            "let h = format!(\"bsa_v1.{kid}\");".to_owned(),
        ),
        (
            "src/services/other.rs".to_owned(),
            "keys.derive(brutor_keyring::Purpose::SkillActivation, b\"\")".to_owned(),
        ),
        (
            HOME.to_owned(),
            "\"bsa_v1.\" Purpose::SkillActivation".to_owned(),
        ),
        (
            "crates/brutor-keyring/src/purpose.rs".to_owned(),
            "Purpose::SkillActivation => 30,".to_owned(),
        ),
    ];
    let bad = rule_1(&files);
    assert_eq!(bad.len(), 2, "{bad:?}");
    assert!(bad.iter().any(|(f, _)| f == "src/routes/mcp.rs"));
    assert!(bad.iter().any(|(f, _)| f == "src/services/other.rs"));
}

#[test]
fn plant_rule_2() {
    let good = "run_identity::bind_delegation_target(x).await;\n\
                if let Err(refusal) = crate::services::skill_activation::bind_delegate(a).await {\n\
                    return respond(refusal);\n}";
    assert_eq!(rule_2(good), None);
    // Dropped.
    assert!(rule_2("run_identity::bind_delegation_target(x).await;").is_some());
    // Before the target is bound.
    let early =
        "skill_activation::bind_delegate(a).await;\nrun_identity::bind_delegation_target(x);";
    assert!(rule_2(early).is_some());
    // Its refusal ignored.
    let ignored = "run_identity::bind_delegation_target(x).await;\n\
                   let _ = skill_activation::bind_delegate(a).await;";
    assert!(rule_2(ignored).is_some());
}

#[test]
fn plant_rule_3() {
    let src = "pub async fn release_open_run(db: &PgPool) {\n    release_depth_floors().await;\n}\n\
               pub async fn release_ended_run(db: &PgPool) {\n    crate::services::skill_activation::end_run(db).await;\n}\n";
    assert_eq!(rule_3(src), vec!["release_open_run".to_owned()]);
}

#[test]
fn plant_rule_4() {
    assert!(rule_4("fn x() {}").is_some());
    assert!(
        rule_4("skill_lifecycle::ensure_not_revoked(a); skill_lifecycle::ensure_not_revoked(b);")
            .is_some()
    );
    assert!(
        rule_4("skill_lifecycle::ensure_not_revoked(a); WHERE status::text = 'REVOKED'").is_some()
    );
    assert_eq!(
        rule_4("crate::services::skill_lifecycle::ensure_not_revoked(a)"),
        None
    );
}
