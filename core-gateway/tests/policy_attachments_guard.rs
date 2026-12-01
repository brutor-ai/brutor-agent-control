// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Guard: the policy attachments seam is judged in one place, defaults to
//! nothing in Community, names no Enterprise product, and a surface that
//! can forward a transform forwards it.
//!
//! The bug classes: a second place asking the seam (a call judged twice, or
//! judged outside the gate's order); a Community build that judges
//! something by default; a surface whose attachments transform its call
//! while it forwards the original (the policy is reported as applied and is
//! not).
//!
//! Rules:
//! 1. `src/services/policy_attachments.rs` defines the trait and
//!    `NoPolicyAttachments`, whose `asks()` is false, and `AppState::new`
//!    installs `NoPolicyAttachments`.
//! 2. `policy_attachments.judge(` (through the state) is called in exactly
//!    one production place, the action gate's attachments step, and no other
//!    Community file asks the state's seam anything but `asks()`,
//!    `judge_response(` and `response_hold(`.
//! 3. No Community file of the seam names `acs` or `agent_control`.
//! 4. Each surface that asks with `can_transform: true` reads
//!    `transformed_arguments` from the gate's outcome (`FORWARDING`), and
//!    no surface asks with `can_transform: false`.
//! 5. Every model route that hands the preflight its request's messages
//!    (`.chat_view(`) writes a transform back through its own writer
//!    (`chat_view::write_`), and every other preflight call is one listed
//!    as having no messages (`MODEL_ROUTES`).
//! 6. Every response path (`RESPONSE_PATHS`) asks the seam's response side
//!    as often as listed, before its output guardrails and its response
//!    governance; `policy_attachments::judge_response(` is called only by
//!    the listed helpers (`JUDGE_RESPONSE`).
//! 7. Every streamed model response enters the hold posture when the seam
//!    holds it: each `StreamGuard::new(` of a route is given the step's
//!    hold (`.held(`, from `HeldResponse::of(`) and its upstream passes
//!    `.hold_or_pass(` before the route's loop reads it.
//! 8. Every surface that forwards a transformed call names the policies
//!    that transformed it: each file that reads `transformed_arguments` from
//!    the gate's outcome (and the model preflight, for every model route)
//!    calls `policy_attachments::name_transform(` with the outcome's
//!    `transformed_by` as often as listed (`NAMING`); the seam's
//!    `name_transform` keeps them for the request's response
//!    (`run_end::add_transformed_by(`), the request's end writes them in
//!    `TRANSFORMED_HEADER`, and the gate checks the refs a transform names
//!    (`transform_refs(`).
//! 9. Every media route (a caller of `multimodal_preflight(`, `MEDIA_ROUTES`)
//!    hands the preflight its request by `&mut` (the preflight writes a
//!    transform and a redaction back into it) and asks the response side
//!    through `judge_model_response(` once, after the preflight and before
//!    its output guardrails and anything it stores or queues.
//!
//! Proven against plants (`logs/` of the stream): a second call site; a
//! surface that drops `transformed_arguments`; a response path that runs
//! its output guardrail before the attachments; a stream route that ignores
//! the hold; a model route that drops the transformed messages; a media
//! route that skips the response side, or judges after it stores; an A2A
//! v1 send path that skips `judge_outcome`, judges twice, or judges after
//! it stores (`apply_dispatch_outcome(`).

#[path = "support/roots.rs"]
mod roots;

#[path = "support/fn_scan.rs"]
mod fns;

use std::fs;
use std::path::{Path, PathBuf};

const SEAM: &str = "src/services/policy_attachments.rs";
const GATE: &str = "src/services/action_gate.rs";

/// `(file, outcome reads of transformed_arguments)`: every surface that
/// asks with `can_transform: true`.
const FORWARDING: [(&str, usize); 4] = [
    // `proxy_request` and `handle_system_server`.
    ("src/routes/mcp.rs", 2),
    // `gate_execution`.
    ("src/services/skill_orchestrator.rs", 1),
    // `outbound` (the relayed message) and `inbound` (its text parts).
    ("src/routes/a2a.rs", 2),
    // `resolve_request` (a message's text parts).
    ("src/routes/a2a_v1.rs", 1),
];

/// `(file, name_transform calls)`: every place a transformed call is
/// written into what its surface forwards. The model routes forward what
/// the preflight let through, so the preflight names it once for all of
/// them (chat, Responses, completions, Messages, Gemini, embeddings,
/// media).
const NAMING: [(&str, usize); 5] = [
    // `proxy_request` and `handle_system_server`.
    ("src/routes/mcp.rs", 2),
    // `execute_skill` (the gate's answer comes from `gate_execution`).
    ("src/services/skill_orchestrator.rs", 1),
    ("src/routes/a2a.rs", 2),
    ("src/routes/a2a_v1.rs", 1),
    ("src/services/llm_preflight.rs", 1),
];

const RUN_END: &str = "src/middleware/run_end.rs";

/// `(file, preflight calls with the request's messages, preflight calls of
/// a call without messages)`: every Community caller of `run_preflight(`.
const MODEL_ROUTES: [(&str, usize, usize); 4] = [
    // Chat completions, Responses, completions; embeddings has none.
    ("src/routes/llm.rs", 3, 1),
    ("src/routes/anthropic.rs", 1, 0),
    // generateContent and streamGenerateContent.
    ("src/routes/gemini.rs", 2, 0),
    // Images, speech, transcription, video: the request's prompt and
    // parameters (`ChatView::Media`), written back by `chat_view::write_media`.
    ("src/services/multimodal_pipeline.rs", 1, 0),
];

/// `(file, function, the response side's call, how many, the calls it must
/// come before)`: every response path of the surfaces.
const RESPONSE_PATHS: [(&str, &str, &str, usize, &[&str]); 15] = [
    (
        "src/routes/mcp.rs",
        "proxy_request",
        "judge_tool_result(",
        1,
        &["guardrails::check_output("],
    ),
    (
        "src/routes/mcp.rs",
        "handle_sse_stream",
        "judge_tool_result(",
        1,
        &["guardrails::check_output("],
    ),
    (
        "src/routes/mcp.rs",
        "handle_system_server",
        "judge_tool_result(",
        1,
        &[],
    ),
    (
        "src/services/skill_orchestrator.rs",
        "run_and_govern",
        "policy_attachments::judge_response(",
        1,
        &["guardrails::check_output("],
    ),
    (
        "src/routes/a2a.rs",
        "outbound",
        // The hop's reply, one JSON event or every event of an SSE stream,
        // is judged event by event (`judge_hop_reply` -> `judge_hop_event`).
        "judge_hop_reply(",
        1,
        &["a2a_guardrail::check_output("],
    ),
    (
        "src/routes/a2a.rs",
        "inbound",
        "policy_attachments::judge_response(",
        1,
        &["a2a_guardrail::check_output("],
    ),
    // A v1 handler's answer (message:send and message:stream), judged
    // before it is stored; every frame and read serves the stored answer.
    (
        "src/routes/a2a_v1.rs",
        "judge_outcome",
        "judge_reply(",
        1,
        &["a2a_guardrail::check_output("],
    ),
    (
        "src/routes/llm.rs",
        "chat_completions",
        "judge_model_response(",
        1,
        &["apply_response_governance(", "apply_output_guardrails("],
    ),
    (
        "src/routes/llm.rs",
        "responses",
        "judge_model_response(",
        1,
        &["apply_response_governance(", "apply_output_guardrails("],
    ),
    (
        "src/routes/llm.rs",
        "completions",
        "judge_model_response(",
        1,
        &["apply_output_guardrails("],
    ),
    (
        "src/routes/llm.rs",
        "embeddings",
        "judge_model_response(",
        1,
        &[],
    ),
    (
        "src/routes/anthropic.rs",
        "messages",
        "judge_model_response(",
        1,
        &["apply_response_governance(", "apply_output_guardrails("],
    ),
    (
        "src/services/anthropic_adapter/mod.rs",
        "forward_native_non_streaming",
        "judge_model_response(",
        1,
        &["apply_response_governance(", "apply_output_guardrails("],
    ),
    (
        "src/routes/gemini.rs",
        "generate_content",
        "judge_model_response(",
        1,
        &["apply_response_governance(", "apply_output_guardrails("],
    ),
    (
        "src/routes/gemini.rs",
        "forward_via_openai_surface",
        "judge_model_response(",
        1,
        &["apply_output_guardrails("],
    ),
];

/// `(file, entry, helper)`: a response path of `RESPONSE_PATHS` judged in
/// `helper`, which the execution's entry calls once: the skill execution's
/// output is judged in `run_and_govern`, the run and settle of
/// `run_and_settle`. The last field lists the calls the helper's must come
/// before (each present in the entry): an A2A v1 answer is judged before
/// it is stored (`apply_dispatch_outcome(`).
const REACHED_THROUGH: [(&str, &str, &str, &[&str]); 3] = [
    (
        "src/services/skill_orchestrator.rs",
        "run_and_settle",
        "run_and_govern",
        &[],
    ),
    (
        "src/routes/a2a_v1.rs",
        "send_message",
        "judge_outcome",
        &["apply_dispatch_outcome("],
    ),
    (
        "src/routes/a2a_v1.rs",
        "send_streaming_message",
        "judge_outcome",
        &["apply_dispatch_outcome("],
    ),
];

/// `(file, function)`: the only callers of
/// `policy_attachments::judge_response(`, once each.
const JUDGE_RESPONSE: [(&str, &str); 7] = [
    ("src/services/llm_preflight.rs", "judge_model_response"),
    ("src/services/stream_guard/hold.rs", "hold_stream_every"),
    ("src/routes/mcp.rs", "judge_tool_result"),
    ("src/services/skill_orchestrator.rs", "run_and_govern"),
    ("src/routes/a2a.rs", "judge_hop_event"),
    ("src/routes/a2a.rs", "inbound"),
    ("src/routes/a2a_v1.rs", "judge_reply"),
];

/// `(file, streamed model responses)`: every route that builds a stream
/// guard for a model's stream.
const STREAMS: [(&str, usize); 4] = [
    // Chat completions, Responses.
    ("src/routes/llm.rs", 2),
    ("src/routes/anthropic.rs", 1),
    // The Vertex bridge, streamGenerateContent.
    ("src/routes/gemini.rs", 2),
    ("src/services/anthropic_adapter/mod.rs", 1),
];

/// `(file, function, what the response side must come before)`: every
/// media route, by the function that runs it in its run (the route's own
/// handler stamps the run on whatever that answers).
const MEDIA_ROUTES: [(&str, &str, &[&str]); 4] = [
    (
        "src/routes/images.rs",
        "generate_in_run",
        &["media_storage", "apply_output_guardrails("],
    ),
    (
        "src/routes/audio_speech.rs",
        "speech_in_run",
        &["media_storage"],
    ),
    (
        "src/routes/audio_transcribe.rs",
        "transcribe_in_run",
        &["apply_output_guardrails("],
    ),
    (
        "src/routes/video.rs",
        "submit_job_in_run",
        &["INSERT INTO video_generation_jobs"],
    ),
];

fn production(src: &str) -> String {
    let mut out = String::new();
    let lines: Vec<&str> = src.lines().collect();
    for (i, line) in lines.iter().enumerate() {
        if line.starts_with("#[cfg(test)]")
            && lines
                .get(i + 1)
                .is_some_and(|n| n.trim_start().starts_with("mod "))
        {
            break;
        }
        if line.trim_start().starts_with("//") {
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() {
            rust_files(&p, out);
        } else if p.extension().and_then(|s| s.to_str()) == Some("rs") {
            out.push(p);
        }
    }
}

fn sources() -> Vec<(String, String)> {
    let community = roots::tree("community").expect("the Community tree");
    let mut files = Vec::new();
    rust_files(&community.join("src"), &mut files);
    files
        .into_iter()
        .map(|f| {
            let rel = f
                .strip_prefix(&community)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            (rel, production(&fs::read_to_string(&f).unwrap()))
        })
        .collect()
}

fn rule_1_violations(seam: &str, state: &str) -> Vec<String> {
    let mut out = Vec::new();
    if !seam.contains("pub trait PolicyAttachments: Send + Sync {") {
        out.push(format!("{SEAM}: the trait is not defined here"));
    }
    let default = seam
        .find("impl PolicyAttachments for NoPolicyAttachments {")
        .map(|at| &seam[at..]);
    match default {
        Some(d) if d.contains("fn asks(&self) -> bool {\n        false\n    }") => {}
        _ => out.push(format!(
            "{SEAM}: NoPolicyAttachments does not answer asks() == false"
        )),
    }
    if !state.contains("policy_attachments: Arc::new(policy_attachments::NoPolicyAttachments)") {
        out.push("src/services/mod.rs: AppState::new does not install NoPolicyAttachments".into());
    }
    out
}

/// The state's seam asked anything: `(file, line)` for each ask that is not
/// `asks()`, `judge_response(` or `response_hold(`.
fn seam_asks(code: &str) -> Vec<String> {
    // A method chain broken over lines reads as one line.
    let mut joined = String::with_capacity(code.len());
    for line in code.lines() {
        if line.trim_start().starts_with('.') {
            joined.push_str(line.trim_start());
        } else {
            joined.push('\n');
            joined.push_str(line);
        }
    }
    joined
        .lines()
        .map(str::to_owned)
        .filter(|l| l.contains("policy_attachments.") || l.contains("seam."))
        .filter(|l| !l.contains("policy_attachments::"))
        .filter(|l| {
            l.contains("judge(")
                || l.contains("judge_response(")
                || l.contains("response_hold(")
                || l.contains(".asks()")
        })
        .collect()
}

fn rule_2_violations(files: &[(String, String)]) -> Vec<String> {
    let mut out = Vec::new();
    let mut judged = 0;
    for (rel, code) in files {
        for l in seam_asks(code) {
            if l.contains("judge(") && !l.contains("judge_response(") {
                if rel == GATE {
                    judged += 1;
                } else {
                    out.push(format!(
                        "{rel}: asks the policy attachments outside the gate: {}",
                        l.trim()
                    ));
                }
            }
        }
    }
    if judged != 1 {
        out.push(format!(
            "{GATE}: the attachments are judged {judged} times, not once"
        ));
    }
    out
}

fn rule_3_violations(files: &[(String, String)]) -> Vec<String> {
    let mut out = Vec::new();
    for (rel, code) in files {
        if rel != SEAM {
            continue;
        }
        let lower = code.to_ascii_lowercase();
        for word in ["acs", "agent_control"] {
            let named = lower.match_indices(word).any(|(at, _)| {
                let before = lower[..at]
                    .chars()
                    .last()
                    .is_none_or(|c| !c.is_ascii_alphanumeric());
                let after = lower[at + word.len()..]
                    .chars()
                    .next()
                    .is_none_or(|c| !c.is_ascii_alphanumeric());
                before && after
            });
            if named {
                out.push(format!("{rel}: names `{word}`"));
            }
        }
    }
    out
}

fn rule_4_violations(files: &[(String, String)]) -> Vec<String> {
    let mut out = Vec::new();
    for (rel, code) in files {
        if code.contains("can_transform: false") {
            out.push(format!(
                "{rel}: asks the attachments with can_transform: false"
            ));
        }
    }
    for (file, expected) in FORWARDING {
        let Some((_, code)) = files.iter().find(|(r, _)| r == file) else {
            out.push(format!("{file}: not found"));
            continue;
        };
        let n = code.matches(".transformed_arguments").count();
        if n != expected {
            out.push(format!(
                "{file}: reads transformed_arguments {n} time(s), {expected} forwarding site(s) listed"
            ));
        }
    }
    out
}

fn count(code: &str, needle: &str) -> usize {
    code.matches(needle).count()
}

fn rule_5_violations(files: &[(String, String)]) -> Vec<String> {
    let mut out = Vec::new();
    for (rel, code) in files {
        let preflights = count(code, "run_preflight(") - count(code, "fn run_preflight(");
        if preflights == 0 {
            continue;
        }
        let Some((_, with, without)) = MODEL_ROUTES.iter().find(|(f, ..)| f == rel) else {
            out.push(format!(
                "{rel}: calls run_preflight and is not in MODEL_ROUTES"
            ));
            continue;
        };
        let views = count(code, ".chat_view(");
        let writes = count(code, "chat_view::write_");
        if views != *with || writes != *with || preflights != with + without {
            out.push(format!(
                "{rel}: {preflights} preflight call(s), {views} with messages, {writes} write-back(s); \
                 listed {with} with messages and {without} without"
            ));
        }
    }
    out
}

fn rule_8_violations(files: &[(String, String)]) -> Vec<String> {
    let mut out = Vec::new();
    let get = |p: &str| files.iter().find(|(r, _)| r == p).map(|(_, c)| c.as_str());
    for (rel, code) in files {
        if rel == GATE || rel == SEAM {
            continue;
        }
        let reads = count(code, ".transformed_arguments");
        let listed = NAMING.iter().find(|(f, _)| f == rel);
        if reads > 0 && listed.is_none() {
            out.push(format!(
                "{rel}: forwards a transformed call and is not in NAMING"
            ));
        }
        let calls: Vec<&str> = code
            .match_indices("name_transform(")
            .filter(|(i, _)| !code[..*i].ends_with("fn "))
            .map(|(i, _)| {
                let rest = &code[i..];
                &rest[..rest.find(')').map_or(rest.len(), |e| e + 1)]
            })
            .collect();
        for c in &calls {
            if !c.contains("transformed_by") {
                out.push(format!(
                    "{rel}: `{c}` names something other than the outcome's transformed_by"
                ));
            }
        }
        if let Some((_, expected)) = listed
            && calls.len() != *expected
        {
            out.push(format!(
                "{rel}: names a transform {} time(s), {expected} forwarding site(s) listed",
                calls.len()
            ));
        }
        if listed.is_none() && !calls.is_empty() {
            out.push(format!("{rel}: names a transform and is not in NAMING"));
        }
    }
    match get(SEAM) {
        Some(seam) => {
            let body = seam
                .find("pub fn name_transform(")
                .map(|i| &seam[i..seam[i..].find("\n}\n").map_or(seam.len(), |e| i + e)]);
            if !body.is_some_and(|b| b.contains("run_end::add_transformed_by(")) {
                out.push(format!(
                    "{SEAM}: name_transform does not keep the policies for the response"
                ));
            }
        }
        None => out.push(format!("{SEAM}: not found")),
    }
    match get(RUN_END) {
        Some(code)
            if code.contains("policy_attachments::TRANSFORMED_HEADER")
                && code.contains("policy_attachments::transformed_header(") => {}
        _ => out.push(format!(
            "{RUN_END}: the request's end does not write TRANSFORMED_HEADER"
        )),
    }
    if !get(GATE).is_some_and(|g| g.contains("transform_refs(")) {
        out.push(format!("{GATE}: does not check the refs a transform names"));
    }
    out
}

fn function<'a>(fns: &'a [(String, String)], name: &str) -> Option<&'a str> {
    fns.iter()
        .find(|(n, _)| n == name)
        .map(|(_, body)| body.as_str())
}

fn rule_6_violations(files: &[(String, String)]) -> Vec<String> {
    let mut out = Vec::new();
    for (file, name, call, expected, before) in RESPONSE_PATHS {
        let Some((_, code)) = files.iter().find(|(r, _)| r == file) else {
            out.push(format!("{file}: not found"));
            continue;
        };
        let fns = fns::functions(code);
        let Some(body) = function(&fns, name) else {
            out.push(format!("{file}: no function `{name}`"));
            continue;
        };
        let n = count(body, call);
        if n != expected {
            out.push(format!(
                "{file}::{name}: asks `{call}` {n} time(s), {expected} listed"
            ));
            continue;
        }
        let first = body.find(call).unwrap_or(usize::MAX);
        for later in before {
            if let Some(at) = body.find(later)
                && at < first
            {
                out.push(format!("{file}::{name}: `{later}` runs before `{call}`"));
            }
        }
    }
    // A response path judged in a helper is reached from the execution's
    // one entry: the helper is called there, once.
    for (file, entry, helper, before) in REACHED_THROUGH {
        let Some((_, code)) = files.iter().find(|(r, _)| r == file) else {
            out.push(format!("{file}: not found"));
            continue;
        };
        let fns = fns::functions(code);
        let call = format!("{helper}(");
        let body = function(&fns, entry).unwrap_or("");
        let n = count(body, &call);
        if n != 1 {
            out.push(format!(
                "{file}::{entry}: calls `{helper}` {n} time(s), where its response is judged; 1 \
                 expected"
            ));
            continue;
        }
        let at = body.find(&call).unwrap_or(usize::MAX);
        for later in before {
            match body.find(later) {
                None => out.push(format!(
                    "{file}::{entry}: no `{later}`, listed after `{helper}`"
                )),
                Some(store) if store < at => {
                    out.push(format!("{file}::{entry}: `{later}` runs before `{helper}`"));
                }
                Some(_) => {}
            }
        }
    }
    let judge = "policy_attachments::judge_response(";
    for (rel, code) in files {
        let fns = fns::functions(code);
        for (name, body) in &fns {
            let n = count(body, judge);
            if n == 0 {
                continue;
            }
            let listed = JUDGE_RESPONSE
                .iter()
                .any(|(f, fname)| f == rel && fname == name);
            if !listed || n != 1 {
                out.push(format!(
                    "{rel}::{name}: calls {judge} {n} time(s){}",
                    if listed { "" } else { ", and is not listed" }
                ));
            }
        }
    }
    out
}

fn rule_7_violations(files: &[(String, String)]) -> Vec<String> {
    let mut out = Vec::new();
    for (rel, code) in files {
        let guards = count(code, "StreamGuard::new(");
        let expected = STREAMS.iter().find(|(f, _)| f == rel).map(|(_, n)| *n);
        if guards == 0 && expected.is_none() {
            continue;
        }
        let Some(expected) = expected else {
            out.push(format!(
                "{rel}: builds a stream guard and is not in STREAMS"
            ));
            continue;
        };
        let held = count(code, ".held(");
        let of = count(code, "HeldResponse::of(");
        let passed = count(code, ".hold_or_pass(");
        if guards < expected || held != expected || of != expected || passed != expected {
            out.push(format!(
                "{rel}: {guards} stream guard(s), {held} given the hold, {of} hold(s) asked, \
                 {passed} upstream(s) through the hold; {expected} listed"
            ));
        }
        for (name, body) in fns::functions(code) {
            if !body.contains(".held(") {
                continue;
            }
            let pass = body.find(".hold_or_pass(");
            let loop_reads = body.find("pin_mut!(byte_stream)");
            match (pass, loop_reads) {
                (Some(p), Some(l)) if p < l => {}
                _ => out.push(format!(
                    "{rel}::{name}: the upstream is read before it passes the hold"
                )),
            }
        }
    }
    out
}

fn rule_9_violations(files: &[(String, String)]) -> Vec<String> {
    const PREFLIGHT: &str = "multimodal_preflight(";
    const JUDGE: &str = "judge_model_response(";
    let mut out = Vec::new();
    for (rel, code) in files {
        let calls = count(code, PREFLIGHT).saturating_sub(count(code, "fn multimodal_preflight("));
        if calls == 0 {
            continue;
        }
        let Some((_, name, before)) = MEDIA_ROUTES.iter().find(|(f, ..)| f == rel) else {
            out.push(format!(
                "{rel}: calls {PREFLIGHT} and is not in MEDIA_ROUTES"
            ));
            continue;
        };
        let fns = fns::functions(code);
        let Some(body) = function(&fns, name) else {
            out.push(format!("{rel}: no function `{name}`"));
            continue;
        };
        if calls != 1 || count(body, PREFLIGHT) != 1 {
            out.push(format!(
                "{rel}: {calls} preflight call(s); one, in `{name}`, listed"
            ));
            continue;
        }
        let at = body.find(PREFLIGHT).unwrap_or_default();
        // The call's arguments: up to the `.await` that ends it.
        let args = &body[at..body[at..].find(".await").map_or(body.len(), |e| at + e)];
        if !args.contains("&mut ") || args.contains(".clone()") {
            out.push(format!(
                "{rel}::{name}: the preflight is not handed the request by `&mut` \
                 (a transform would not be what the route forwards)"
            ));
        }
        let judged = count(body, JUDGE);
        if judged != 1 {
            out.push(format!(
                "{rel}::{name}: asks `{JUDGE}` {judged} time(s), once listed"
            ));
            continue;
        }
        let judge_at = body.find(JUDGE).unwrap_or_default();
        if judge_at < at {
            out.push(format!(
                "{rel}::{name}: `{JUDGE}` runs before the preflight"
            ));
        }
        for later in *before {
            if let Some(l) = body.find(later)
                && l < judge_at
            {
                out.push(format!("{rel}::{name}: `{later}` runs before `{JUDGE}`"));
            }
        }
    }
    out
}

#[test]
fn every_media_route_writes_back_and_judges_its_answer_before_it_keeps_it() {
    let found = rule_9_violations(&sources());
    assert!(found.is_empty(), "{}", found.join("\n"));
}

#[test]
fn the_media_rule_catches_what_it_forbids() {
    let route = |body: &str| {
        vec![(
            "src/routes/audio_speech.rs".to_owned(),
            format!("async fn speech_in_run() {{\n{body}\n}}\n"),
        )]
    };
    let good = "    let pre = multimodal_preflight(s, &mut req, c).await;\n    \
                llm_preflight::judge_model_response(s, a).await;\n    state.media_storage.put(k);";
    assert!(rule_9_violations(&route(good)).is_empty());
    // A media route that skips the response side.
    let skipped = "    let pre = multimodal_preflight(s, &mut req, c).await;\n    state.media_storage.put(k);";
    assert!(
        rule_9_violations(&route(skipped))
            .iter()
            .any(|f| f.contains("0 time(s)"))
    );
    // One that stores before it judges.
    let late = "    let pre = multimodal_preflight(s, &mut req, c).await;\n    state.media_storage.put(k);\n    \
                llm_preflight::judge_model_response(s, a).await;";
    assert!(
        rule_9_violations(&route(late))
            .iter()
            .any(|f| f.contains("runs before"))
    );
    // One that hands the preflight a copy of its request.
    let copy = "    let pre = multimodal_preflight(s, &mut req.clone(), c).await;\n    \
                llm_preflight::judge_model_response(s, a).await;";
    assert!(
        rule_9_violations(&route(copy))
            .iter()
            .any(|f| f.contains("&mut"))
    );
    // A new media route nobody listed.
    let unlisted = vec![(
        "src/routes/music.rs".to_owned(),
        "async fn compose() {\n    multimodal_preflight(s, &mut req, c).await;\n}\n".to_owned(),
    )];
    assert!(
        rule_9_violations(&unlisted)
            .iter()
            .any(|f| f.contains("not in MEDIA_ROUTES"))
    );
}

#[test]
fn the_seam_is_judged_once_defaults_to_nothing_and_is_forwarded() {
    let files = sources();
    let get = |p: &str| {
        files
            .iter()
            .find(|(r, _)| r == p)
            .map(|(_, c)| c.clone())
            .unwrap()
    };
    let mut found = rule_1_violations(&get(SEAM), &get("src/services/mod.rs"));
    found.extend(rule_2_violations(&files));
    found.extend(rule_3_violations(&files));
    found.extend(rule_4_violations(&files));
    assert!(found.is_empty(), "{}", found.join("\n"));
}

#[test]
fn every_surface_that_forwards_a_transform_names_its_policies() {
    let found = rule_8_violations(&sources());
    assert!(found.is_empty(), "{}", found.join("\n"));
}

#[test]
fn the_naming_rule_catches_what_it_forbids() {
    let mut files = sources();
    let unnamed = |files: &mut Vec<(String, String)>, file: &str| {
        let (_, code) = files.iter_mut().find(|(r, _)| r == file).unwrap();
        *code = code.replacen(
            "policy_attachments::name_transform(",
            "policy_attachments::forget(",
            1,
        );
    };
    // A surface that forwards a transform without naming it.
    unnamed(&mut files, "src/routes/a2a_v1.rs");
    let found = rule_8_violations(&files);
    assert!(
        found.iter().any(|f| f.starts_with("src/routes/a2a_v1.rs")),
        "{found:?}"
    );
    // A new surface that forwards a transform.
    let new_surface = (
        "src/routes/new_surface.rs".to_owned(),
        "if let Some(a) = proceed.transformed_arguments { forward(a); }\n".to_owned(),
    );
    assert!(
        rule_8_violations(std::slice::from_ref(&new_surface))
            .iter()
            .any(|f| f.contains("not in NAMING"))
    );
    // Naming something other than the outcome's policies.
    let wrong = (
        "src/routes/mcp.rs".to_owned(),
        "policy_attachments::name_transform(&judged);\n".to_owned(),
    );
    assert!(
        rule_8_violations(std::slice::from_ref(&wrong))
            .iter()
            .any(|f| f.contains("other than"))
    );
    // A request's end that drops the header, a seam that keeps nothing.
    let files: Vec<_> = sources()
        .into_iter()
        .map(|(r, c)| {
            let c = match r.as_str() {
                RUN_END => c.replace("policy_attachments::TRANSFORMED_HEADER", "X"),
                SEAM => c.replace("run_end::add_transformed_by(", "drop("),
                _ => c,
            };
            (r, c)
        })
        .collect();
    let found = rule_8_violations(&files);
    assert!(found.iter().any(|f| f.starts_with(RUN_END)), "{found:?}");
    assert!(found.iter().any(|f| f.starts_with(SEAM)), "{found:?}");
}

#[test]
fn every_model_route_writes_back_and_every_response_path_is_judged_and_held() {
    let files = sources();
    let mut found = rule_5_violations(&files);
    found.extend(rule_6_violations(&files));
    found.extend(rule_7_violations(&files));
    assert!(found.is_empty(), "{}", found.join("\n"));
}

#[test]
fn the_response_rules_catch_what_they_forbid() {
    // A response path that runs its output guardrail before the attachments.
    let late = (
        "src/routes/mcp.rs".to_owned(),
        "async fn proxy_request() {\n    guardrails::check_output(x);\n    judge_tool_result(y);\n}\n"
            .to_owned(),
    );
    assert!(
        rule_6_violations(std::slice::from_ref(&late))
            .iter()
            .any(|f| f.contains("runs before")),
        "an output guardrail before the attachments is caught"
    );
    // A second caller of the response side.
    let stray = (
        "src/routes/admin.rs".to_owned(),
        "fn reply() {\n    policy_attachments::judge_response(s, q);\n}\n".to_owned(),
    );
    assert!(
        rule_6_violations(std::slice::from_ref(&stray))
            .iter()
            .any(|f| f.contains("not listed"))
    );
    // A stream route that ignores the hold.
    let ignored = (
        "src/routes/anthropic.rs".to_owned(),
        "async fn messages() {\n    let g = StreamGuard::new(c, h);\n    let held = HeldResponse::of(s, a);\n    futures::pin_mut!(byte_stream);\n}\n"
            .to_owned(),
    );
    assert!(!rule_7_violations(std::slice::from_ref(&ignored)).is_empty());
    let read_first = (
        "src/routes/anthropic.rs".to_owned(),
        "async fn messages() {\n    let g = StreamGuard::new(c, h).held(x);\n    let held = HeldResponse::of(s, a);\n    futures::pin_mut!(byte_stream);\n    let p = g.hold_or_pass(b);\n}\n"
            .to_owned(),
    );
    assert!(
        rule_7_violations(std::slice::from_ref(&read_first))
            .iter()
            .any(|f| f.contains("before it passes the hold"))
    );
    // A model route that hands over its messages and drops the transform.
    let dropped = (
        "src/routes/anthropic.rs".to_owned(),
        "fn messages() {\n    run_preflight(a, &o.chat_view(v));\n}\n".to_owned(),
    );
    assert!(!rule_5_violations(std::slice::from_ref(&dropped)).is_empty());
    let unlisted = (
        "src/routes/new_model.rs".to_owned(),
        "fn call() {\n    run_preflight(a);\n}\n".to_owned(),
    );
    assert!(!rule_5_violations(std::slice::from_ref(&unlisted)).is_empty());
    // A surface that asks and cannot write back.
    let cannot = (
        "src/routes/mcp.rs".to_owned(),
        "can_transform: false,\n".to_owned(),
    );
    assert!(
        rule_4_violations(std::slice::from_ref(&cannot))
            .iter()
            .any(|f| f.contains("can_transform: false"))
    );
}

/// The A2A v1 send paths (`message:send`, `message:stream`) judge the
/// handler's answer in `judge_outcome`, once, before they store it. Plants
/// made from the real `a2a_v1.rs`: the call removed, made twice, or moved
/// after the store.
#[test]
fn the_a2a_send_rule_catches_a_path_that_skips_or_misplaces_the_judgement() {
    const FILE: &str = "src/routes/a2a_v1.rs";
    const SEND: &str = "let (outcome, refused) = judge_outcome(";
    const STREAM: &str = "let (outcome, output_refusal) = judge_outcome(";
    let real = sources()
        .into_iter()
        .find(|(r, _)| r == FILE)
        .expect("a2a_v1.rs")
        .1;
    for at in [SEND, STREAM] {
        assert_eq!(real.matches(at).count(), 1, "the plant's anchor `{at}`");
    }
    let found = |code: String| -> Vec<String> {
        rule_6_violations(&[(FILE.to_owned(), code)])
            .into_iter()
            .filter(|f| f.starts_with(&format!("{FILE}::send_")))
            .collect()
    };
    let flags = |found: &[String], entry: &str, what: &str| {
        found
            .iter()
            .any(|f| f.starts_with(&format!("{FILE}::{entry}:")) && f.contains(what))
    };
    // The real file passes: the plants below are what make it fail.
    assert!(found(real.clone()).is_empty(), "{:?}", found(real.clone()));
    for (anchor, entry) in [(SEND, "send_message"), (STREAM, "send_streaming_message")] {
        let skipped = real.replace(anchor, &anchor.replace("judge_outcome(", "unjudged("));
        let got = found(skipped);
        assert!(
            flags(&got, entry, "`judge_outcome` 0 time(s)"),
            "{entry} skips: {got:?}"
        );

        let twice = real.replace(
            anchor,
            &format!("let _ = judge_outcome(&state, x).await;\n{anchor}"),
        );
        let got = found(twice);
        assert!(
            flags(&got, entry, "`judge_outcome` 2 time(s)"),
            "{entry} twice: {got:?}"
        );

        let after_store = real.replace(
            anchor,
            &format!("apply_dispatch_outcome(&state.db, t, id, outcome).await;\n{anchor}"),
        );
        let got = found(after_store);
        assert!(
            flags(
                &got,
                entry,
                "`apply_dispatch_outcome(` runs before `judge_outcome`"
            ),
            "{entry} stores first: {got:?}"
        );
    }
    // An entry that no longer stores through the listed call is caught,
    // not passed: the order check never goes vacuous.
    let renamed = real.replace("apply_dispatch_outcome(", "persist_outcome(");
    let got = found(renamed);
    for entry in ["send_message", "send_streaming_message"] {
        assert!(
            flags(&got, entry, "no `apply_dispatch_outcome(`"),
            "{got:?}"
        );
    }
}

#[test]
fn the_rules_catch_what_they_forbid() {
    let gate = (
        GATE.to_owned(),
        "let verdict = seam.judge(input.state, &q).await;\n".to_owned(),
    );
    let second = (
        "src/routes/mcp.rs".to_owned(),
        "let v = state.policy_attachments.judge(&state, &q).await;\n".to_owned(),
    );
    assert!(rule_2_violations(std::slice::from_ref(&gate)).is_empty());
    let found = rule_2_violations(&[gate.clone(), second]);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(rule_2_violations(&[]).iter().any(|f| f.contains("0 times")));
    let named = (SEAM.to_owned(), "// fine\nlet acs = 1;\n".to_owned());
    assert_eq!(rule_3_violations(&[named]).len(), 1);
    let fine = (
        SEAM.to_owned(),
        "let facts = 1; let access = 2;\n".to_owned(),
    );
    assert!(rule_3_violations(&[fine]).is_empty());
    let dropped = vec![
        (
            "src/routes/mcp.rs".to_owned(),
            "if let Some(a) = proceed.transformed_arguments {}\n".to_owned(),
        ),
        (
            "src/services/skill_orchestrator.rs".to_owned(),
            "proceed.transformed_arguments".to_owned(),
        ),
    ];
    let found = rule_4_violations(&dropped);
    assert_eq!(
        found
            .iter()
            .filter(|f| f.starts_with("src/routes/mcp.rs"))
            .count(),
        1,
        "mcp.rs reads it once of two: {found:?}"
    );
    assert!(
        !found
            .iter()
            .any(|f| f.starts_with("src/services/skill_orchestrator.rs")),
        "{found:?}"
    );
}
