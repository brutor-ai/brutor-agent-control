// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Guard: an answer's tool-call arguments do not pass the output guardrails
//! unjudged.
//!
//! The bug class: a surface runs the output checks on the answer text and
//! returns the tool calls beside it unscanned, so a value a policy blocks or
//! redacts in the text goes out as a tool's input. The streaming paths judge
//! each call's input whole (`StreamGuard`); the non-streamed chat,
//! Responses, `/v1/messages`, Gemini and batch-result paths returned it
//! unjudged.
//!
//! Every non-test function in the LLM surfaces that runs an output check
//! (`chat_output`, or `batch_output` for batch results) must also judge
//! tool-call input (one of `HANDLERS`), or be listed in `EXEMPT` with the
//! reason its answer cannot carry any. Behaviour is pinned by the tests of
//! `src/services/stream_guard/answer.rs` and
//! `tests/integration/tool_argument_guardrails.rs`.

#[path = "support/roots.rs"]
mod roots;

use std::fs;

/// Is `file` one this run has? A file of the Enterprise workspace is not, in
/// a Community tree alone (`tests/support/roots.rs`).
fn here(file: &str) -> bool {
    !file.starts_with("enterprise/") || roots::tree("enterprise").is_some()
}

const FILES: [&str; 6] = [
    "src/routes/llm.rs",
    "src/routes/anthropic.rs",
    "src/routes/gemini.rs",
    "src/services/anthropic_adapter/mod.rs",
    "enterprise/src/batch/routes.rs",
    "enterprise/src/batch/submitter.rs",
];

const OUTPUT_CHECKS: [&str; 2] = ["guardrail_surface::CHAT_OUTPUT", "\"batch_output\""];

/// The check of a complete answer's text. A function that runs it returns a
/// complete answer, which [`COMPLETE_HANDLER`] must judge, whatever stream
/// handler the same function also has.
const COMPLETE_CHECK: &str = "apply_output_guardrails(";

/// A complete answer, every provider shape.
const COMPLETE_HANDLER: &str = "apply_tool_argument_guardrails(";

/// The streamed answers' handlers.
const HANDLERS: [&str; 5] = [
    COMPLETE_HANDLER,
    // OpenAI-shaped chunks: `StreamGuard::process` holds and judges calls.
    "stream_guard.process(",
    // Responses events.
    "process_responses_tool_event(",
    // Native Gemini chunks (function calls, code, code output).
    "redact_and_emit_gemini_event(",
    // Native Anthropic events (`tool_use` blocks).
    "redact_and_emit_anthropic_event(",
];

/// `(file, function, why its answer cannot carry tool-call input)`.
const EXEMPT: [(&str, &str, &str); 1] = [(
    "src/routes/llm.rs",
    "completions",
    "text completions (`choices[].text`) carry no tool calls",
)];

/// `(name, body)` of each top-level function before the first test module,
/// without line comments.
fn functions(src: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    let lines: Vec<&str> = src.lines().collect();
    for (i, line) in lines.iter().copied().enumerate() {
        let trimmed = line.trim_start();
        if line.starts_with("#[cfg(test)]")
            && lines
                .get(i + 1)
                .is_some_and(|next| next.trim_start().starts_with("mod "))
        {
            break;
        }
        if trimmed.starts_with("//") {
            continue;
        }
        let top_level = !line.starts_with(' ') && !line.starts_with('\t');
        if top_level && let Some(at) = line.find("fn ") {
            let prefix = &line[..at];
            if prefix
                .split_whitespace()
                .all(|w| w == "pub" || w.starts_with("pub(") || w == "async")
            {
                let name: String = line[at + 3..]
                    .chars()
                    .take_while(|c| c.is_alphanumeric() || *c == '_')
                    .collect();
                out.push((name, String::new()));
                continue;
            }
        }
        if let Some((_, body)) = out.last_mut() {
            body.push_str(line);
            body.push('\n');
        }
    }
    out
}

fn checks_output(body: &str) -> bool {
    OUTPUT_CHECKS.iter().any(|c| body.contains(c))
}

/// Functions that run an output check without judging tool-call input and
/// are not exempt.
fn violations(file: &str, src: &str) -> Vec<String> {
    functions(src)
        .into_iter()
        .filter(|(_, body)| checks_output(body))
        .filter(|(_, body)| {
            if body.contains(COMPLETE_CHECK) {
                !body.contains(COMPLETE_HANDLER)
            } else {
                !HANDLERS.iter().any(|h| body.contains(h))
            }
        })
        .filter(|(name, _)| !EXEMPT.iter().any(|(f, n, _)| *f == file && n == name))
        .map(|(name, _)| format!("{file}::{name}"))
        .collect()
}

#[test]
fn every_output_checked_surface_judges_tool_call_arguments() {
    let mut found = Vec::new();
    for file in FILES.into_iter().filter(|f| here(f)) {
        let src = fs::read_to_string(file).unwrap_or_else(|e| panic!("{file}: {e}"));
        found.extend(violations(file, &src));
    }
    assert!(
        found.is_empty(),
        "these run an output check but return tool-call arguments unjudged; \
         judge them (llm_preflight::apply_tool_argument_guardrails, or the stream \
         equivalents) or add an EXEMPT entry saying why the answer carries none:\n{}",
        found.join("\n")
    );
}

#[test]
fn every_exemption_still_names_a_function_that_checks_output() {
    for (file, name, why) in EXEMPT {
        assert!(!why.is_empty());
        let src = fs::read_to_string(file).unwrap();
        assert!(
            functions(&src)
                .iter()
                .any(|(n, body)| n == name && checks_output(body)),
            "stale exemption {file}::{name}"
        );
    }
}

/// The shape that shipped: the chat handler scanned `message.content` and
/// returned the body with its `tool_calls` untouched; a handler that judges
/// them passes.
#[test]
fn the_rule_catches_the_shape_that_shipped() {
    let leaking = r#"
pub(crate) async fn chat_completions(state: S) -> Response {
    let r = apply_output_guardrails(&state, &content,
        crate::constants::guardrail_surface::CHAT_OUTPUT, None).await;
    Json(resp_body).into_response()
}
"#;
    assert_eq!(violations("x.rs", leaking), vec!["x.rs::chat_completions"]);

    let fixed = leaking.replace(
        "    Json(resp_body)",
        "    llm_preflight::apply_tool_argument_guardrails(&state, t, s, &mut resp_body, CHAT_OUTPUT, None).await?;\n    Json(resp_body)",
    );
    assert!(violations("x.rs", &fixed).is_empty());

    // A comment naming the handler is not a handler.
    let commented = leaking.replace(
        "    Json(resp_body)",
        "    // apply_tool_argument_guardrails( later\n    Json(resp_body)",
    );
    assert_eq!(
        violations("x.rs", &commented),
        vec!["x.rs::chat_completions"]
    );

    // A stream handler in the same function does not judge the complete
    // answer (the shape of the chat handler, which serves both).
    let both = leaking.replace(
        "    Json(resp_body)",
        "    let a = stream_guard.process(&chunk).await;\n    Json(resp_body)",
    );
    assert_eq!(violations("x.rs", &both), vec!["x.rs::chat_completions"]);

    // A streaming-only surface is held to its stream handler.
    let streaming = r#"
async fn responses_streaming(state: S) {
    let configs = load(crate::constants::guardrail_surface::CHAT_OUTPUT);
    forward(chunk);
}
"#;
    assert_eq!(
        violations("x.rs", streaming),
        vec!["x.rs::responses_streaming"]
    );
    let held = streaming.replace(
        "    forward(chunk);",
        "    g.process_responses_tool_event(n, &mut e).await;",
    );
    assert!(violations("x.rs", &held).is_empty());

    // Batch results are judged on their own surface.
    let batch = leaking.replace(
        "crate::constants::guardrail_surface::CHAT_OUTPUT",
        "\"batch_output\"",
    );
    assert_eq!(violations("x.rs", &batch), vec!["x.rs::chat_completions"]);
}
