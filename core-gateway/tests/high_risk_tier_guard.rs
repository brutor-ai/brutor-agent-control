// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Which AI Systems are high risk, decided in one place for the whole core.
//!
//! `unacceptable` is stricter than `high` in the law, and Korea's AI Basic
//! Act classification `high_impact` counts the same, so every high-risk
//! decision of the core applies to all of them: the identity policy's
//! floors, the evidence options' high-risk default (`two_phase_actions`,
//! `inference_records`, `salt_digests`) and the drift severity's risk
//! weight. The decision is `HELPER`, which reads the EU tier and the
//! system's profile framework blocks (where Korea's classification lives);
//! this guard holds every product file of the Community workspace, its
//! crates and the Enterprise workspace to it: outside tests, no file names a
//! tier (`"high"` next to a risk tier, `"unacceptable"` or `"high_impact"`
//! anywhere), writes a tier comparison into a query, reads
//! `HIGH_RISK_TIERS` or `HIGH_RISK_CLASSIFICATIONS`, or calls the helper
//! with `None` for the framework blocks.

#[path = "support/roots.rs"]
mod roots;

use std::fs;
use std::path::{Path, PathBuf};

use brutor_gateway_core::services::drift::detect::{ImpactContext, grade};
use brutor_gateway_core::services::risk_tier::{
    HIGH_RISK_CLASSIFICATIONS, HIGH_RISK_TIERS, high_risk_classification, is_high_risk_tier,
};
use serde_json::json;

/// The module that decides, relative to the core's root.
const HELPER_HOME: &str = "src/services/risk_tier.rs";
const HELPER: &str = "risk_tier::is_high_risk_tier";

/// How many lines either side of a `"high"` say what it is about.
const CONTEXT: usize = 2;

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("a source directory") {
        let path = entry.expect("an entry").path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// The product source directories: the Community crate, its member crates
/// and the Enterprise workspace's crate.
fn product_dirs(root: &Path) -> Vec<PathBuf> {
    let mut dirs = vec![root.join("src")];
    for entry in fs::read_dir(root.join("crates")).expect("crates/") {
        let src = entry.expect("an entry").path().join("src");
        if src.is_dir() {
            dirs.push(src);
        }
    }
    if let Some(enterprise) = roots::tree("enterprise") {
        dirs.push(enterprise.join("src"));
    }
    dirs.sort();
    dirs
}

/// The non-test, non-comment lines of a file, numbered: a top-level
/// `#[cfg(test)] mod … { … }` is left out up to its closing `}` in column 0,
/// and whatever follows it is read again.
fn product_lines(text: &str) -> Vec<(usize, &str)> {
    let lines: Vec<&str> = text.lines().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i];
        let test_module = line.starts_with("#[cfg(test)]")
            && lines
                .get(i + 1)
                .is_some_and(|next| next.starts_with("mod ") && next.ends_with('{'));
        if test_module {
            i += 2;
            while i < lines.len() && lines[i] != "}" {
                i += 1;
            }
        } else if !line.trim_start().starts_with("//") {
            out.push((i + 1, line));
        }
        i += 1;
    }
    out
}

fn about_risk(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    lower.contains("tier") || lower.contains("risk")
}

/// A tier comparison written into SQL or a condition string.
fn tier_in_text(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    [
        "risk_tier = '",
        "risk_tier == '",
        "risk_tier in ('",
        "risk_tier <> '",
    ]
    .iter()
    .any(|shape| {
        lower.match_indices(shape).any(|(at, _)| {
            let rest = &lower[at + shape.len()..];
            rest.starts_with("high'") || rest.starts_with("unacceptable'")
        })
    })
}

/// The helper's functions: each reads the EU tier and the framework blocks.
const HELPER_FUNCTIONS: [&str; 2] = ["is_high_risk_tier(", "high_risk_classification("];

/// The lines (index into `lines`) where a call of the helper starts whose
/// second argument, the framework blocks, is `None`: it would decide on the
/// EU tier alone. The call may span lines.
fn calls_without_frameworks(lines: &[(usize, &str)]) -> Vec<usize> {
    let mut out = Vec::new();
    for (k, &(_, line)) in lines.iter().enumerate() {
        for function in HELPER_FUNCTIONS {
            for (at, _) in line.match_indices(function) {
                if line[..at].ends_with("fn ") {
                    continue;
                }
                // The call's text up to its closing parenthesis.
                let mut text: String = line[at + function.len()..].to_string();
                for &(_, more) in &lines[k + 1..(k + 8).min(lines.len())] {
                    text.push(' ');
                    text.push_str(more);
                }
                let mut depth = 0usize;
                let mut args = vec![String::new()];
                for c in text.chars() {
                    match c {
                        '(' | '[' | '{' => depth += 1,
                        ')' | ']' | '}' if depth == 0 => break,
                        ')' | ']' | '}' => depth -= 1,
                        ',' if depth == 0 => {
                            args.push(String::new());
                            continue;
                        }
                        _ => {}
                    }
                    if let Some(arg) = args.last_mut() {
                        arg.push(c);
                    }
                }
                if args.get(1).is_some_and(|arg| arg.trim() == "None") {
                    out.push(k);
                }
            }
        }
    }
    out
}

/// Hand-written high-risk decisions in `text` (a file at `name`).
fn offences(name: &str, text: &str) -> Vec<String> {
    if name == HELPER_HOME {
        return Vec::new();
    }
    let lines = product_lines(text);
    let without = calls_without_frameworks(&lines);
    let mut out = Vec::new();
    for (k, &(n, line)) in lines.iter().enumerate() {
        let near = &lines[k.saturating_sub(CONTEXT)..(k + CONTEXT + 1).min(lines.len())];
        let high_about_risk = line.contains("\"high\"") && near.iter().any(|(_, l)| about_risk(l));
        if line.contains("\"unacceptable\"")
            || line.contains("\"high_impact\"")
            || high_about_risk
            || tier_in_text(line)
            || line.contains("HIGH_RISK_TIERS")
            || line.contains("HIGH_RISK_CLASSIFICATIONS")
            || without.contains(&k)
        {
            out.push(format!("{name}:{n}: {}", line.trim()));
        }
    }
    out
}

#[test]
fn high_and_unacceptable_are_high_risk() {
    assert_eq!(HIGH_RISK_TIERS, ["high", "unacceptable"]);
    assert!(is_high_risk_tier(Some("high"), None));
    assert!(is_high_risk_tier(Some("unacceptable"), None));
    let not_high_impact = json!({"korea": {"classification": "not_high_impact"}});
    for lower in [Some("minimal"), Some("limited"), None] {
        assert!(!is_high_risk_tier(lower, None), "{lower:?}");
        assert!(
            !is_high_risk_tier(lower, Some(&not_high_impact)),
            "{lower:?}"
        );
    }
}

#[test]
fn koreas_high_impact_is_high_risk_whatever_the_eu_tier() {
    assert_eq!(
        HIGH_RISK_CLASSIFICATIONS,
        [("korea", "classification", ["high_impact"].as_slice())]
    );
    for value in ["high_impact", "HIGH_IMPACT"] {
        let frameworks =
            json!({"eu-ai-act": {"risk_tier": "limited"}, "korea": {"classification": value}});
        for tier in [Some("minimal"), Some("limited"), None] {
            assert!(
                is_high_risk_tier(tier, Some(&frameworks)),
                "{value} {tier:?}"
            );
            assert_eq!(
                high_risk_classification(tier, Some(&frameworks)),
                Some("high_impact")
            );
        }
    }
    assert_eq!(
        high_risk_classification(
            Some("unacceptable"),
            Some(&json!({"korea": {"classification": "high_impact"}}))
        ),
        Some("unacceptable")
    );
    for frameworks in [
        json!({}),
        json!({"korea": null}),
        json!({"korea": "high_impact"}),
        json!({"korea": {"classification": null}}),
        json!({"korea": {"risk_tier": "high_impact"}}),
        json!({"colorado-sb-24-205": {"classification": "high_impact"}}),
    ] {
        assert!(!is_high_risk_tier(None, Some(&frameworks)), "{frameworks}");
    }
}

#[test]
fn the_drift_severity_weighs_every_high_risk_classification_alike() {
    let at = |tier: Option<&str>, frameworks: Option<serde_json::Value>| {
        let impact = ImpactContext {
            observed_runs: 50,
            risk_tier: tier.map(str::to_string),
            frameworks,
            ..Default::default()
        };
        grade(4.0, "latency_p95_ms", &impact)
    };
    let korea = |value: &str| Some(json!({"korea": {"classification": value}}));
    assert_eq!(at(Some("unacceptable"), None), at(Some("high"), None));
    assert_eq!(
        at(Some("limited"), korea("high_impact")),
        at(Some("high"), None)
    );
    assert_ne!(at(Some("high"), None), at(Some("limited"), None));
    assert_eq!(
        at(Some("limited"), korea("not_high_impact")),
        at(Some("limited"), None)
    );
}

#[test]
fn no_code_decides_high_risk_by_hand() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    for dir in product_dirs(root) {
        rust_files(&dir, &mut files);
    }
    files.sort();
    let mut found = Vec::new();
    for path in &files {
        let text = fs::read_to_string(path).expect("a source file");
        let name = path
            .strip_prefix(root)
            .unwrap_or(path)
            .display()
            .to_string();
        found.extend(offences(&name, &text));
    }
    assert!(
        found.is_empty(),
        "decide high risk with {HELPER}, not by hand:\n{}",
        found.join("\n")
    );
}

#[test]
fn the_guard_reads_every_workspace() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let dirs = product_dirs(root);
    assert!(dirs.contains(&root.join("src")));
    assert!(dirs.contains(&root.join("crates/brutor-evidence/src")));
    if let Some(enterprise) = roots::tree("enterprise") {
        assert!(dirs.contains(&enterprise.join("src")));
    }
}

#[test]
fn the_guard_sees_a_hand_written_decision() {
    let shapes = [
        "fn f(tier: Option<&str>) -> bool {\n    tier == Some(\"high\")\n}\n",
        "fn g(tier: &str) -> bool {\n    HIGH_RISK_TIERS.contains(&tier)\n}\n",
        "fn h(legacy_eu_risk_tier: Option<&str>) -> bool {\n    legacy_eu_risk_tier\n        .map(|t| t.eq_ignore_ascii_case(\"high\"))\n        .unwrap_or(false)\n}\n",
        "fn k(t: Option<&str>) -> bool {\n    matches!(t, Some(\"unacceptable\"))\n}\n",
        "const Q: &str = \"SELECT id FROM resource_groups WHERE eu_ai_act_risk_tier = 'high'\";\n",
        "fn k(fw: &Value) -> bool {\n    fw[\"korea\"][\"classification\"] == \"high_impact\"\n}\n",
        "fn c() -> usize {\n    HIGH_RISK_CLASSIFICATIONS.len()\n}\n",
        "fn n(t: Option<&str>) -> bool {\n    is_high_risk_tier(t, None)\n}\n",
        "fn m(t: Option<&str>) -> bool {\n    risk_tier::is_high_risk_tier(\n        t.map(|s| s.trim()),\n        None,\n    )\n}\n",
        "fn r(t: Option<&str>) -> Option<&'static str> {\n    high_risk_classification(t, None)\n}\n",
    ];
    for shape in shapes {
        assert_eq!(
            offences("src/services/drift/planted.rs", shape).len(),
            1,
            "{shape}"
        );
    }
    let after_tests = "#[cfg(test)]\nmod tests {\n    \
                       fn t(tier: &str) -> bool {\n        tier == \"high\"\n    }\n}\n\
                       fn f(tier: Option<&str>) -> bool {\n    tier == Some(\"unacceptable\")\n}\n";
    assert_eq!(
        offences("enterprise/src/planted.rs", after_tests),
        ["enterprise/src/planted.rs:8: tier == Some(\"unacceptable\")"]
    );
}

#[test]
fn the_guard_leaves_other_highs_alone() {
    let fine = [
        "fn s(x: &str) -> u8 {\n    match x {\n        \"critical\" => 4,\n        \"high\" => 3,\n        _ => 1,\n    }\n}\n",
        "fn e(obj: &mut Map) {\n    obj.insert(\"reasoning_effort\".into(), json!(\"high\"));\n}\n",
        "fn d(t: Option<&str>, fw: Option<&Value>) -> bool {\n    is_high_risk_tier(t, fw)\n}\n",
        "fn e(i: &Inputs) -> bool {\n    is_high_risk_tier(\n        i.tier.as_deref(),\n        i.frameworks.as_ref(),\n    )\n}\n",
        "fn g(t: Option<&str>, fw: Option<&Value>) -> bool {\n    is_high_risk_tier(t.or(None), fw)\n}\n",
    ];
    for shape in fine {
        assert!(
            offences("src/services/planted.rs", shape).is_empty(),
            "{shape}"
        );
    }
}
