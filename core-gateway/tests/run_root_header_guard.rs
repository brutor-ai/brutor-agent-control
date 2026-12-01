// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Every governed response returns the run it belongs to (`x-brutor-run-id`):
//! a freshly issued run handle for a caller with a principal, the raw root
//! for one without.
//!
//! An agent learns its run only from this header, and needs it to continue
//! the run on its next call, close it (`POST /v1/runs/{run}/end`) or
//! attribute feedback. It was set by hand at each response site, and sites
//! forgot: native Anthropic `/v1/messages` (both paths), the Responses API
//! streaming path (both) and embeddings, and Gemini, MCP, VMCP, skills and
//! both A2A surfaces stamped nothing. The class: a governed response that
//! leaves without its run. Two scans pin it:
//!
//! * every surface function that has a resolved run (it resolves one, gets
//!   it from the LLM preflight, or receives it) stamps it with
//!   `run_identity::stamp`, or is in `EXEMPT` (its caller stamps the
//!   response it returns);
//! * on the surfaces that stamp each response where it is built (the LLM
//!   routes), every response given a correlation id is stamped within the
//!   next lines.

#[path = "support/fn_scan.rs"]
mod surfaces;

use std::fs;

/// The governed surfaces.
const SURFACES: &[&str] = &[
    "src/routes/llm.rs",
    "src/routes/anthropic.rs",
    "src/routes/gemini.rs",
    "src/routes/mcp.rs",
    "src/routes/vmcp.rs",
    "src/routes/skills.rs",
    "src/routes/a2a.rs",
    "src/routes/a2a_v1.rs",
    "src/routes/images.rs",
    "src/routes/audio_transcribe.rs",
    "src/routes/audio_speech.rs",
    "src/routes/video.rs",
];

/// The surfaces that stamp each response where it is built.
const PER_RESPONSE: &[&str] = &["src/routes/llm.rs", "src/routes/anthropic.rs"];

/// The stamp.
const STAMP: &str = "run_identity::stamp(";

/// What gives a function a resolved run.
const HAS_A_RUN: &[&str] = &[
    "run_identity::resolve(",
    "llm_preflight::run_preflight(",
    "resolve_request(",
    "multimodal_preflight(",
];

/// `(file, function, the function that stamps what it returns, why it does
/// not stamp)`. The stamping function must call the exempt one and stamp.
const EXEMPT: &[(&str, &str, &str, &str)] = &[
    (
        "src/routes/mcp.rs",
        "handle_system_server",
        "proxy_request",
        "returns its response to proxy_request, which stamps every response it returns",
    ),
    (
        "src/routes/images.rs",
        "generate_in_run",
        "generate",
        "returns its response and its resolved run to generate, which stamps it",
    ),
    (
        "src/routes/audio_transcribe.rs",
        "transcribe_in_run",
        "transcribe",
        "returns its response and its resolved run to transcribe, which stamps it",
    ),
    (
        "src/routes/audio_speech.rs",
        "speech_in_run",
        "speech",
        "returns its response and its resolved run to speech, which stamps it",
    ),
    (
        "src/routes/video.rs",
        "submit_job_in_run",
        "submit_job",
        "returns its response and its resolved run to submit_job, which stamps it",
    ),
];

/// How far after the correlation header the run must be stamped.
const WINDOW: usize = 12;

/// Line numbers (1-based) of correlation-header inserts with no stamp
/// within the next `WINDOW` lines.
fn unstamped(src: &str) -> Vec<usize> {
    let lines: Vec<&str> = src.lines().collect();
    lines
        .iter()
        .enumerate()
        .filter(|(_, l)| l.contains("headers::X_CORRELATION_ID"))
        .filter(|(i, _)| {
            !lines[*i..(*i + WINDOW).min(lines.len())]
                .iter()
                .any(|l| l.contains(STAMP))
        })
        .map(|(i, _)| i + 1)
        .collect()
}

/// `file::function` of each function of `src` that has a run and does not
/// stamp it.
fn functions_that_do_not_stamp(file: &str, src: &str) -> Vec<String> {
    surfaces::functions(src)
        .into_iter()
        .filter(|(_, body)| {
            let receives = body
                .find("{\n")
                .is_some_and(|at| body[..at].contains("RunResolution"));
            receives || HAS_A_RUN.iter().any(|n| body.contains(n))
        })
        .filter(|(_, body)| !body.contains(STAMP))
        .filter(|(name, _)| !EXEMPT.iter().any(|(f, n, _, _)| *f == file && n == name))
        .map(|(name, _)| format!("{file}::{name}"))
        .collect()
}

fn running(path: &str) -> String {
    let src = fs::read_to_string(path).unwrap_or_else(|e| panic!("{path}: {e}"));
    src.split("#[cfg(test)]").next().unwrap_or(&src).to_string()
}

#[test]
fn every_surface_function_with_a_run_stamps_it() {
    let mut found = Vec::new();
    for path in SURFACES {
        found.extend(functions_that_do_not_stamp(path, &running(path)));
    }
    assert!(
        found.is_empty(),
        "these have a resolved run and return a response without it; call \
         run_identity::stamp(&state, response.headers_mut(), &run, acting_group) on every \
         response they return:\n{}",
        found.join("\n")
    );
}

/// An exempt function's response is stamped by the function it names: that
/// function calls it and stamps.
#[test]
fn every_exempt_function_is_stamped_by_its_caller() {
    let mut found = Vec::new();
    for (file, exempt, stamper, why) in EXEMPT {
        assert!(why.len() > 20, "{file}::{exempt}: no reason");
        let src = running(file);
        let functions = surfaces::functions(&src);
        match functions.iter().find(|(name, _)| name == stamper) {
            Some((_, body)) if body.contains(&format!("{exempt}(")) && body.contains(STAMP) => {}
            Some(_) => found.push(format!(
                "{file}::{stamper} does not call {exempt} and stamp what it returns"
            )),
            None => found.push(format!("{file}: no function {stamper}")),
        }
    }
    assert!(found.is_empty(), "{}", found.join("\n"));
}

#[test]
fn every_llm_response_with_a_correlation_id_returns_its_run() {
    for path in PER_RESPONSE {
        let missing = unstamped(&running(path));
        assert!(
            missing.is_empty(),
            "{path}: response(s) at line(s) {missing:?} set X_CORRELATION_ID but not the run \
             — call run_identity::stamp(&state, response.headers_mut(), &run, acting_group)"
        );
    }
}

#[test]
fn every_exemption_still_names_a_function_with_a_run() {
    for (file, name, _, why) in EXEMPT {
        assert!(!why.is_empty());
        assert!(
            surfaces::functions(&running(file))
                .iter()
                .any(|(n, _)| n == name),
            "stale exemption {file}::{name}"
        );
    }
}

#[test]
fn the_scans_catch_the_shapes_they_forbid() {
    let forgot = "let mut response = body.into_response();\n\
                  response.headers_mut().insert(\n    crate::constants::headers::X_CORRELATION_ID,\n    id,\n);\n\
                  response\n";
    assert_eq!(unstamped(forgot), vec![3]);
    let stamped = format!(
        "{forgot}crate::services::run_identity::stamp(&state, response.headers_mut(), &run, None)\n    .await;\n"
    );
    assert!(unstamped(&stamped).is_empty());

    let surface = r#"
pub(crate) async fn proxy(state: S, headers: HeaderMap) -> Response {
    let run = match run_identity::resolve(&state, &auth, &headers, t).await {
        Ok(run) => run,
        Err(refused) => return refused.canonical(),
    };
    serve(run).await
}
"#;
    assert_eq!(
        functions_that_do_not_stamp("x.rs", surface),
        vec!["x.rs::proxy"]
    );
    let stamping = surface.replace(
        "    serve(run).await\n",
        "    let mut response = serve(&run).await;\n    run_identity::stamp(&state, response.headers_mut(), &run, None).await;\n    response\n",
    );
    assert!(functions_that_do_not_stamp("x.rs", &stamping).is_empty());
    let receiving = "fn step(run: &RunResolution) -> Response {\n    serve(run)\n}\n";
    assert_eq!(
        functions_that_do_not_stamp("x.rs", receiving),
        vec!["x.rs::step"]
    );
}
