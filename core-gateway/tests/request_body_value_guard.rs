// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Guard: a typed JSON request body is read by `services::json_body`, never
//! by `axum::Json`.
//!
//! `axum::Json`'s 422 is serde's message, and serde quotes the value it
//! refuses (`invalid type: string "hunter2", expected u32`, `unknown variant
//! `hunter2``): a secret sent in the wrong member came back in the answer.
//! `JsonBody` (and `StrictJson`, built on the same refusal) answers the same
//! statuses with every submitted value cut out.
//!
//! What fails, in `src/` and the Enterprise workspace's `src/`: a parameter
//! (`name: Json<T>`, `Json(name): Json<T>`, `name: Option<Json<T>>`, with or
//! without `axum::`, `extract::` or `response::`) whose `T` is not
//! `serde_json::Value`, which takes any JSON and so never refuses one.

#[path = "support/roots.rs"]
mod roots;

use std::fs;
use std::path::{Path, PathBuf};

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

/// The type a parameter declaration extracts with `axum::Json`, if it does:
/// `Json(body): Json<T>,` and `body: Option<axum::Json<T>>,` give `T`.
fn json_parameter(code: &str) -> Option<&str> {
    let code = code.trim();
    let (pattern, ty) = code.split_once(": ")?;
    let pattern_ok = !pattern.is_empty()
        && pattern
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '_' | '(' | ')' | ' '));
    if !pattern_ok {
        return None;
    }
    let ty = ty.strip_prefix("Option<").unwrap_or(ty);
    let ty = ty.strip_prefix("axum::").unwrap_or(ty);
    let ty = ty
        .strip_prefix("extract::")
        .or_else(|| ty.strip_prefix("response::"))
        .unwrap_or(ty);
    let inner = ty.strip_prefix("Json<")?;
    Some(inner.trim_end_matches([',', '>', ' ']))
}

/// Every offence in one file's text, as `name:line: text`.
fn offences(name: &str, text: &str) -> Vec<String> {
    let mut found = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let code = line.split("//").next().unwrap_or("");
        let Some(inner) = json_parameter(code) else {
            continue;
        };
        if matches!(inner, "Value" | "serde_json::Value") {
            continue;
        }
        found.push(format!("{name}:{}: {}", i + 1, line.trim()));
    }
    found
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
fn no_handler_reads_a_typed_body_with_axum_json() {
    let files = scanned_files();
    assert!(
        files.len() > 100,
        "the scan read the sources: {}",
        files.len()
    );
    let mut found = Vec::new();
    for f in &files {
        let name = f.display().to_string();
        let text = fs::read_to_string(f).unwrap();
        found.extend(offences(&name, &text));
    }
    assert!(
        found.is_empty(),
        "a typed body read by axum::Json repeats the value it refuses; use \
         services::json_body::JsonBody (or StrictJson):\n{}",
        found.join("\n")
    );
}

/// The guard catches each shape it forbids, and lets a `Value` body, a
/// response and a database column pass.
#[test]
fn the_guard_catches_a_typed_axum_json_body() {
    let planted = r#"
    Json(body): Json<LoginRequest>,
    Json(mut req): Json<SubmitRequest>,
    body: Json<SpeechRequest>,
    body: Option<Json<ResolveBody>>,
    body: Option<axum::Json<EndRunRequest>>,
    axum::Json(x): axum::extract::Json<Thing>,
"#;
    // `axum::Json(x)` is a path pattern the guard does not parse; the five
    // plain shapes are what the code base writes.
    assert_eq!(offences("src/routes/other.rs", planted).len(), 5);
    let allowed = r#"
    Json(body): Json<Value>,
    Json(body): Json<serde_json::Value>,
    JsonBody(body): JsonBody<LoginRequest>,
    StrictJson(req): StrictJson<SendMessageRequest>,
) -> Json<Value> {
    volatile_patterns: sqlx::types::Json<Vec<String>>,
            Option<Json<Vec<String>>>,
    // Json(body): Json<LoginRequest>,
"#;
    assert!(offences("src/routes/other.rs", allowed).is_empty());
}

// ---------------------------------------------------------------------------
// What the refusal itself may repeat: a closed vocabulary's members only
// ---------------------------------------------------------------------------

mod words {
    use brutor_gateway_core::services::json_body::{cut_except, from_value};
    use serde::Deserialize;
    use serde_json::{Value, json};
    use std::collections::BTreeSet;

    #[derive(Deserialize, Debug)]
    #[serde(rename_all = "kebab-case")]
    pub enum Grade {
        AlphaGrade,
        BetaGrade,
    }

    /// A body whose own check (`try_from`) quotes every value it holds.
    #[derive(Deserialize, Debug)]
    #[serde(try_from = "RawProbe")]
    pub struct Probe;

    #[derive(Deserialize, Debug)]
    pub struct RawProbe {
        grade: Grade,
        #[serde(default)]
        others: Vec<Grade>,
        label: String,
    }

    impl TryFrom<RawProbe> for Probe {
        type Error = String;

        fn try_from(p: RawProbe) -> Result<Self, String> {
            Err(format!(
                "{:?}/{:?} {} refused; alpha-grade beta-grade",
                p.grade, p.others, p.label
            ))
        }
    }

    /// (sent, what may never come back): a near miss of a member, and a
    /// member's word sent as free text, are never repeated.
    pub fn cases() -> Vec<(Value, Vec<&'static str>)> {
        vec![
            (
                json!({"grade": "Alpha-grade", "label": "label-free-1"}),
                vec!["Alpha-grade", "label-free-1"],
            ),
            (
                json!({"grade": "alpha-grade\u{200b}", "label": "l-free-2"}),
                vec!["alpha-grade\u{200b}"],
            ),
            (
                json!({"grade": "alpha-gradee", "label": "l-free-3"}),
                vec!["alpha-gradee"],
            ),
            (
                json!({"grade": "alpha-grade", "label": "beta-grade"}),
                vec!["beta-grade"],
            ),
            (
                json!({"grade": "alpha-grade", "label": "alpha-grade"}),
                vec!["alpha-grade"],
            ),
            (
                json!({"grade": "alpha-grade", "others": ["beta-grade"], "label": "label-free-4", "x": "beta-grade"}),
                vec!["beta-grade", "label-free-4"],
            ),
        ]
    }

    /// Each value of `forbidden` found in `text`.
    pub fn echoes(text: &str, forbidden: &[&str]) -> Vec<String> {
        forbidden
            .iter()
            .filter(|f| text.contains(**f))
            .map(|f| format!("{f:?} in {text:?}"))
            .collect()
    }

    /// A refusal answered by `sanitise` over serde's own message.
    pub fn answered(sanitise: impl Fn(&str, &Value) -> String) -> Vec<String> {
        cases()
            .into_iter()
            .flat_map(|(sent, forbidden)| {
                let raw = serde_json::from_value::<Probe>(sent.clone())
                    .unwrap_err()
                    .to_string();
                echoes(&sanitise(&raw, &sent), &forbidden)
            })
            .collect()
    }

    pub fn strings(v: &Value, out: &mut BTreeSet<String>) {
        match v {
            Value::String(s) => {
                out.insert(s.clone());
            }
            Value::Array(a) => a.iter().for_each(|v| strings(v, out)),
            Value::Object(m) => m.values().for_each(|v| strings(v, out)),
            _ => {}
        }
    }

    pub fn real(sent: &Value) -> String {
        from_value::<Probe>(sent).unwrap_err()
    }

    pub fn spare(raw: &str, sent: &Value, words: &BTreeSet<String>) -> String {
        cut_except(raw, sent, words)
    }
}

/// `JsonBody`'s refusal keeps a member where it was sent and nothing else:
/// a near miss and a member's word sent as free text are cut.
#[test]
fn a_refusal_repeats_no_value_but_a_member() {
    let found: Vec<String> = words::cases()
        .into_iter()
        .flat_map(|(sent, forbidden)| words::echoes(&words::real(&sent), &forbidden))
        .collect();
    assert!(found.is_empty(), "{}", found.join("\n"));
    // ... and the member does stay.
    let kept = words::real(&serde_json::json!({"grade": "alpha-grade", "label": "label-free-5"}));
    assert!(
        kept.ends_with("[redacted] refused; alpha-grade beta-grade"),
        "{kept}"
    );
}

/// Plants: an exception that spares every value at a closed field (a near
/// miss among them) and one that spares a vocabulary's words wherever they
/// were sent are both caught.
#[test]
fn the_check_catches_a_refusal_that_echoes() {
    let spares_every_string = words::answered(|raw, sent| {
        let mut all = std::collections::BTreeSet::new();
        words::strings(sent, &mut all);
        words::spare(raw, sent, &all)
    });
    assert!(
        spares_every_string
            .iter()
            .any(|e| e.contains("Alpha-grade")),
        "{spares_every_string:?}"
    );
    let spares_the_vocabulary = words::answered(|raw, sent| {
        let vocabulary = ["alpha-grade", "beta-grade"].map(str::to_owned).into();
        words::spare(raw, sent, &vocabulary)
    });
    assert!(
        spares_the_vocabulary
            .iter()
            .any(|e| e.contains("beta-grade")),
        "{spares_the_vocabulary:?}"
    );
    // The real refusal, through the same check, passes.
    assert!(words::answered(|_, sent| words::real(sent)).is_empty());
}
