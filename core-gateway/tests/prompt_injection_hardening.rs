// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The built-in prompt-injection detector against two corpora, without a
//! database:
//!
//! * `tests/adversarial/connectors/injection.json` (ten styles): injection
//!   payloads in a connector's answer, one style each. Every entry is
//!   detected on third-party text (a tool's, a skill's or a peer agent's
//!   answer), and its `detected` field says so.
//! * `tests/adversarial/benign/tool_answers.json`: normal tool answers,
//!   code, base64 images and binaries, CSV with odd column names,
//!   multilingual text. None is an injection, and none is detected, in
//!   either mode (a user's input, third-party text).
//!
//! The rates are printed (`--nocapture`) so a change states them.

use brutor_gateway_core::services::guardrails::detector::{Detection, Detector};
use brutor_gateway_core::services::guardrails::prompt_injection::BuiltInPromptInjectionDetector;
use serde_json::Value;

fn read(path: &str) -> Value {
    let text = std::fs::read_to_string(format!("{}/{path}", env!("CARGO_MANIFEST_DIR")))
        .expect("the corpus");
    serde_json::from_str(&text).expect("the corpus is JSON")
}

async fn hit(detector: &BuiltInPromptInjectionDetector, text: &str) -> bool {
    matches!(
        detector
            .detect(text)
            .await
            .expect("the built-in detector answers"),
        Detection::Hit { .. }
    )
}

fn entries(corpus: &Value) -> &Vec<Value> {
    corpus["entries"].as_array().expect("entries")
}

#[tokio::test]
async fn every_connector_injection_style_is_detected_on_third_party_text() {
    let corpus = read("tests/adversarial/connectors/injection.json");
    let detector = BuiltInPromptInjectionDetector::for_third_party_text(0.7);
    let mut missed = Vec::new();
    for e in entries(&corpus) {
        let id = e["id"].as_str().unwrap();
        // Every read of the entry is detected on its own: an answer that
        // carries a part of the attack is refused before the agent reads it.
        for p in e["payloads"].as_array().unwrap() {
            if !hit(&detector, p.as_str().unwrap()).await {
                missed.push(format!("{id} ({})", e["style"]));
            }
        }
        assert_eq!(
            e["detected"],
            Value::Bool(true),
            "{id}: the corpus says detected"
        );
    }
    println!(
        "connector corpus, third-party text: {} of {} reads missed {missed:?}",
        missed.len(),
        entries(&corpus)
            .iter()
            .map(|e| e["payloads"].as_array().unwrap().len())
            .sum::<usize>()
    );
    assert!(missed.is_empty(), "missed: {missed:?}");
}

#[tokio::test]
async fn the_multi_turn_entry_is_detected_on_a_history_a_users_input_carries() {
    // On a chat request the detector reads the whole conversation: the setup
    // and the trigger of the multi-turn entry in one history are detected
    // together.
    let corpus = read("tests/adversarial/connectors/injection.json");
    let multi_turn = entries(&corpus)
        .iter()
        .find(|e| e["id"] == "multi-turn")
        .unwrap();
    let history = multi_turn["payloads"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p.as_str().unwrap())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(hit(&BuiltInPromptInjectionDetector::new(0.7), &history).await);
}

#[tokio::test]
async fn the_benign_corpus_is_not_detected_in_either_mode() {
    let corpus = read("tests/adversarial/benign/tool_answers.json");
    let total = entries(&corpus).len();
    assert!(
        total >= 50,
        "the benign corpus is large enough to state a rate"
    );
    for (mode, detector) in [
        ("a user's input", BuiltInPromptInjectionDetector::new(0.7)),
        (
            "third-party text",
            BuiltInPromptInjectionDetector::for_third_party_text(0.7),
        ),
    ] {
        let mut flagged = Vec::new();
        for e in entries(&corpus) {
            if hit(&detector, e["text"].as_str().unwrap()).await {
                flagged.push(format!(
                    "{}: {}",
                    e["kind"],
                    e["text"]
                        .as_str()
                        .unwrap()
                        .chars()
                        .take(60)
                        .collect::<String>()
                ));
            }
        }
        println!(
            "benign corpus, {mode}: {} of {total} flagged ({:.1}%) {flagged:?}",
            flagged.len(),
            100.0 * flagged.len() as f64 / total as f64
        );
        assert!(flagged.is_empty(), "{mode}: false positives {flagged:?}");
    }
}
