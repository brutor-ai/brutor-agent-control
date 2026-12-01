// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The policy attachments seam on the media routes, on skill output and on
//! A2A v1 replies, with the scripted implementation of
//! `policy_attachments.rs`, through the real routes, on a fresh database.
//!
//! Media (image generation, speech, transcription, video): the request is
//! judged on its prompt and parameters, and a transform is what the
//! provider receives (or the job queues); a transform the request cannot
//! carry is refused before the provider is called. The answer is judged
//! before it is stored, queued or returned: a refused one stores nothing,
//! a rewritten revised prompt or transcript is what the caller receives,
//! and an answer with no text takes no text.
//!
//! Skills and A2A v1 (a card capability bound to a skill, run by a local
//! skill runner): a refused request never runs the skill; a transformed one
//! is what the runner receives; the skill's output and the reply relayed to
//! the caller are judged, rewritten or refused.

use serde_json::{Value, json};
use sqlx::PgPool;
use wiremock::matchers::{method, path as wm_path};
use wiremock::{Mock, MockServer};

use crate::common;
use crate::policy_attachments::{
    Script, World, received, refused_row_written, send, world_answering, world_serving,
};
use crate::run_controls_parity::{CARD, Surface, T};

const UNSUPPORTED: &str = "POLICY_TRANSFORM_UNSUPPORTED";

/// The original text a policy rewrites or refuses: no answer may carry it.
/// It contains letters outside hex and Crockford base32 (`p`, `n`, `q`,
/// lowercase), so it never occurs in a correlation UUID, a ULID or a hash
/// the gateway adds to the body; a bare number such as `4242` can.
const SECRET: &str = "pan4242q";

/// `BRUTOR_SKILL_RUNNER_URL` is process-wide (see `a2a_skill_settle`): every
/// test of this file takes the lock, as the harness requires.
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// What the request side was asked about the model call: its messages.
fn asked_messages(w: &World) -> Vec<Value> {
    w.asked
        .lock()
        .unwrap()
        .iter()
        .filter(|a| a.4 == "PreModelCall")
        .filter_map(|a| a.3.clone())
        .collect()
}

fn image_answer(revised: &str) -> Value {
    // `iVBORw0KGgo=` is the PNG signature (the stored type is read from it).
    json!({"data": [{"b64_json": "iVBORw0KGgo=", "revised_prompt": revised}]})
}

async fn stored_images(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM media_files WHERE tenant_id = $1")
        .bind(T)
        .fetch_one(pool)
        .await
        .expect("media files")
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_image_request_is_judged_on_its_prompt_and_parameters_and_forwards_the_transform(
    pool: PgPool,
) {
    let _serial = SERIAL.lock().await;
    let w = world_serving(
        &pool,
        Script::Transform(json!([{"role": "user", "content": "a lighthouse [X]",
                                  "parameters": {"n": 1, "size": "512x512"}}])),
        Script::Transform(json!({"content": "a painted lighthouse [X]",
                                 "tool_calls": [], "finish_reason": null})),
        "rg-pa-img",
        image_answer(&format!("a painted lighthouse {SECRET}")),
        Some("image_generation"),
    )
    .await;
    let (status, _, body) = send(
        &w,
        Surface::Images,
        Some(json!({"model": "test-gpt", "prompt": format!("a lighthouse {SECRET}"), "style": "vivid"})),
    )
    .await;
    assert!(status.is_success(), "{status} {body}");
    assert_eq!(
        asked_messages(&w),
        // The size is the gateway's default, not the caller's: not in the
        // view (`routes/images/params.rs`).
        vec![
            json!([{"role": "user", "content": format!("a lighthouse {SECRET}"),
                     "parameters": {"n": 1, "style": "vivid"}}])
        ],
        "the view is the prompt and the parameters the request sets"
    );
    let sent = received(&w).await;
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert_eq!(sent[0]["prompt"], "a lighthouse [X]", "{}", sent[0]);
    assert_eq!(sent[0]["size"], "512x512", "{}", sent[0]);
    assert!(
        sent[0].get("style").is_none(),
        "the parameter the transform left out takes the default: {}",
        sent[0]
    );
    assert_eq!(
        body["data"][0]["revised_prompt"],
        "a painted lighthouse [X]"
    );
    assert!(!body.to_string().contains(SECRET), "{body}");
    let responses = w.responses.lock().unwrap().clone();
    assert_eq!(responses[0].0, "PostModelCall");
    assert_eq!(
        responses[0].1,
        json!({"content": format!("a painted lighthouse {SECRET}"), "tool_calls": [], "finish_reason": null})
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_refused_image_answer_stores_nothing(pool: PgPool) {
    let _serial = SERIAL.lock().await;
    let w = world_serving(
        &pool,
        Script::Allow,
        Script::Refuse,
        "rg-pa-img-refuse",
        image_answer(&format!("a lighthouse {SECRET}")),
        Some("image_generation"),
    )
    .await;
    let (status, headers, body) = send(&w, Surface::Images, None).await;
    assert_eq!(status.as_u16(), 403, "{body}");
    assert!(body.to_string().contains("TEST_RESPONSE_DENIED"), "{body}");
    assert!(!body.to_string().contains(SECRET), "{body}");
    assert_eq!(
        headers
            .get("brutor-policy-attachment")
            .and_then(|v| v.to_str().ok()),
        Some("test:att:deny")
    );
    assert_eq!(
        stored_images(&pool).await,
        0,
        "a refused image is not stored"
    );
    assert!(refused_row_written(&pool, "TEST_RESPONSE_DENIED").await);
}

/// A media request whose transform it cannot carry is refused before the
/// provider is called.
async fn media_not_carried(pool: PgPool, rg: &str, transform: Value, surface: Surface, mode: &str) {
    let w = world_serving(
        &pool,
        Script::Transform(transform),
        Script::Allow,
        rg,
        image_answer("r"),
        Some(mode),
    )
    .await;
    let (status, _, body) = send(&w, surface, None).await;
    assert_eq!(status.as_u16(), 403, "{rg}: {body}");
    assert!(body.to_string().contains(UNSUPPORTED), "{rg}: {body}");
    assert!(
        received(&w).await.is_empty(),
        "{rg}: the provider was called"
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_image_transform_naming_a_parameter_the_call_lacks_is_refused(pool: PgPool) {
    let _serial = SERIAL.lock().await;
    media_not_carried(
        pool,
        "rg-pa-img-param",
        json!([{"role": "user", "content": "x", "parameters": {"model": "other"}}]),
        Surface::Images,
        "image_generation",
    )
    .await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_image_transform_of_the_wrong_type_is_refused(pool: PgPool) {
    let _serial = SERIAL.lock().await;
    media_not_carried(
        pool,
        "rg-pa-img-type",
        json!([{"role": "user", "content": "x", "parameters": {"n": "many"}}]),
        Surface::Images,
        "image_generation",
    )
    .await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_speech_transform_with_a_second_message_is_refused(pool: PgPool) {
    let _serial = SERIAL.lock().await;
    media_not_carried(
        pool,
        "rg-pa-tts-two",
        json!([{"role": "system", "content": "x"}, {"role": "user", "content": "y"}]),
        Surface::Speech,
        "audio_speech",
    )
    .await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn speech_speaks_the_transformed_text_and_its_answer_takes_no_text(pool: PgPool) {
    let _serial = SERIAL.lock().await;
    let w = world_serving(
        &pool,
        Script::Transform(json!([{"role": "user", "content": "hello [X]",
                                  "parameters": {"voice": "nova"}}])),
        Script::Transform(json!({"content": "words", "tool_calls": [], "finish_reason": null})),
        "rg-pa-tts",
        json!({"audio": "bytes"}),
        Some("audio_speech"),
    )
    .await;
    let (status, _, body) = send(
        &w,
        Surface::Speech,
        Some(json!({"model": "test-gpt", "voice": "alloy", "input": format!("hello {SECRET}")})),
    )
    .await;
    let sent = received(&w).await;
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert_eq!(sent[0]["input"], "hello [X]", "{}", sent[0]);
    assert_eq!(sent[0]["voice"], "nova", "{}", sent[0]);
    // The answer is audio: a transform giving it text cannot be carried.
    assert_eq!(status.as_u16(), 403, "{body}");
    assert!(body.to_string().contains(UNSUPPORTED), "{body}");
    let responses = w.responses.lock().unwrap().clone();
    assert_eq!(
        responses[0].1,
        json!({"content": null, "tool_calls": [], "finish_reason": null})
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_transcript_is_judged_and_the_caller_receives_the_rewrite(pool: PgPool) {
    let _serial = SERIAL.lock().await;
    let w = world_serving(
        &pool,
        Script::Allow,
        Script::Transform(json!({"content": "my card is [X]", "tool_calls": [],
                                 "finish_reason": null})),
        "rg-pa-stt",
        json!({"text": format!("my card is {SECRET}"), "duration": 1.0,
               "segments": [{"id": 0, "start": 0.0, "end": 1.0, "text": format!(" my card is {SECRET}")}],
               "words": [{"word": SECRET, "start": 0.0, "end": 0.5}]}),
        Some("audio_transcription"),
    )
    .await;
    let (status, _, body) = send(&w, Surface::Transcription, None).await;
    assert!(status.is_success(), "{status} {body}");
    assert_eq!(body["text"], "my card is [X]", "{body}");
    // The transcript stays consistent: segments and words are rewritten by
    // the same change, their timing kept (never dropped).
    assert_eq!(body["segments"][0]["text"], " my card is [X]", "{body}");
    assert_eq!(body["segments"][0]["end"], 1.0, "{body}");
    assert_eq!(body["words"][0]["word"], "[X]", "{body}");
    assert_eq!(body["words"][0]["end"], 0.5, "{body}");
    assert!(
        !body.to_string().contains(SECRET),
        "the words carried the original: {body}"
    );
    assert_eq!(
        asked_messages(&w),
        vec![json!([{"role": "user", "content": "", "parameters": {"languages": []}}])],
        "a transcription without a prompt is judged on its parameters"
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_transcript_rewrite_its_words_cannot_carry_is_refused_as_inexpressible(pool: PgPool) {
    let _serial = SERIAL.lock().await;
    // The rewrite replaces two words by one: no per-word rewrite says the
    // same, so the answer is refused (never returned with stale words).
    let w = world_serving(
        &pool,
        Script::Allow,
        Script::Transform(json!({"content": "call [X] now", "tool_calls": [],
                                 "finish_reason": null})),
        "rg-pa-stt-straddle",
        json!({"text": "call bob smith now", "duration": 1.0,
               "words": [{"word": "call"}, {"word": "bob"}, {"word": "smith"},
                         {"word": "now"}]}),
        Some("audio_transcription"),
    )
    .await;
    let (status, _, body) = send(&w, Surface::Transcription, None).await;
    assert_eq!(status.as_u16(), 403, "{body}");
    assert!(body.to_string().contains(UNSUPPORTED), "{body}");
    assert!(!body.to_string().contains("smith"), "{body}");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_refused_transcription_never_reaches_the_provider(pool: PgPool) {
    let _serial = SERIAL.lock().await;
    let w = world_serving(
        &pool,
        Script::Refuse,
        Script::Allow,
        "rg-pa-stt-refuse",
        json!({"text": "t", "duration": 1.0}),
        Some("audio_transcription"),
    )
    .await;
    let (status, _, body) = send(&w, Surface::Transcription, None).await;
    assert_eq!(status.as_u16(), 403, "{body}");
    assert!(body.to_string().contains("TEST_POLICY_DENIED"), "{body}");
    assert!(
        w.upstream
            .received_requests()
            .await
            .unwrap_or_default()
            .is_empty(),
        "the provider was called"
    );
}

async fn video_jobs(pool: &PgPool) -> Vec<(String, Option<i32>)> {
    sqlx::query_as(
        "SELECT prompt, duration_seconds FROM video_generation_jobs WHERE tenant_id = $1",
    )
    .bind(T)
    .fetch_all(pool)
    .await
    .expect("video jobs")
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_video_job_queues_the_transformed_prompt(pool: PgPool) {
    let _serial = SERIAL.lock().await;
    let w = world_serving(
        &pool,
        Script::Transform(json!([{"role": "user", "content": "a lighthouse [X]",
                                  "parameters": {"duration_seconds": 4}}])),
        Script::Allow,
        "rg-pa-video",
        json!({}),
        Some("video_generation"),
    )
    .await;
    let (status, _, body) = send(
        &w,
        Surface::Video,
        Some(json!({"model": "test-gpt", "prompt": format!("a lighthouse {SECRET}"), "duration_seconds": 8})),
    )
    .await;
    assert!(status.is_success(), "{status} {body}");
    assert_eq!(
        video_jobs(&pool).await,
        vec![("a lighthouse [X]".to_owned(), Some(4))]
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_refused_video_job_is_never_queued(pool: PgPool) {
    let _serial = SERIAL.lock().await;
    let w = world_serving(
        &pool,
        Script::Allow,
        Script::Refuse,
        "rg-pa-video-refuse",
        json!({}),
        Some("video_generation"),
    )
    .await;
    let (status, _, body) = send(&w, Surface::Video, None).await;
    assert_eq!(status.as_u16(), 403, "{body}");
    assert!(body.to_string().contains("TEST_RESPONSE_DENIED"), "{body}");
    assert!(video_jobs(&pool).await.is_empty(), "the job was queued");
}

// ───────────────────────────── skills and A2A v1 ─────────────────────────

/// The skill prints [`SECRET`].
const STDOUT: &str = "revenue pan4242q";

/// A local skill runner that runs the skill's script and prints [`STDOUT`].
async fn runner() -> MockServer {
    let runner = MockServer::start().await;
    Mock::given(method("POST"))
        .and(wm_path("/v1/runner/execute"))
        // The runner's answer echoes the content hash it verified, as the
        // real runner does (`common::runner_answer`).
        .respond_with(common::runner_answer(json!({
            "success": true,
            "output": "# Skill\nDoes a thing.",
            "error": null,
            "script_results": {"run.py": {
                "success": true, "stdout": format!("{STDOUT}\n"), "stderr": "",
                "exit_code": 0, "duration_ms": 1.0, "error": null,
                "language": "python", "execution_mode": "sandbox"}},
            "loaded_assets": {}, "loaded_resources": {}, "unresolved_refs": [],
            "duration_ms": 2.0
        })))
        .mount(&runner)
        .await;
    unsafe {
        std::env::set_var("BRUTOR_SKILL_RUNNER_URL", runner.uri());
        std::env::set_var(
            "BRUTOR_SKILL_RUNNER_JWT_SECRET",
            "pa-surfaces-runner-secret",
        );
    }
    brutor_gateway_core::env_vars::reload_for_tests();
    runner
}

/// The bodies the skill runner received.
async fn ran(runner: &MockServer) -> Vec<Value> {
    runner
        .received_requests()
        .await
        .unwrap_or_default()
        .iter()
        .filter_map(|r| serde_json::from_slice::<Value>(&r.body).ok())
        .collect()
}

/// A world whose card binds a capability to the topology's skill: an A2A v1
/// message to the card runs it.
async fn skill_world(pool: &PgPool, script: Script, response: Script, rg: &str) -> World {
    let w = world_answering(pool, script, response, rg, json!({})).await;
    sqlx::query(
        "INSERT INTO agent_card_capabilities \
         (id, agent_card_id, capability_name, handler_type, handler_ref, enabled) \
         VALUES ('cap-pa-skill', $1, 'report', 'skill', 'rcpar-skill', true)",
    )
    .bind(CARD)
    .execute(pool)
    .await
    .expect("a capability bound to the skill");
    w
}

async fn executions(pool: &PgPool) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT execution_status::text FROM agent_skill_executions WHERE tenant_id = $1",
    )
    .bind(T)
    .fetch_all(pool)
    .await
    .expect("executions")
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_refused_skill_never_runs(pool: PgPool) {
    let _serial = SERIAL.lock().await;
    let runner = runner().await;
    let w = skill_world(&pool, Script::Refuse, Script::Allow, "rg-pa-skill-refuse").await;
    let (status, _, body) = send(&w, Surface::Skill, None).await;
    assert_eq!(status.as_u16(), 403, "{body}");
    assert!(body.to_string().contains("TEST_POLICY_DENIED"), "{body}");
    assert!(ran(&runner).await.is_empty(), "the skill ran");
    assert!(
        !executions(&pool)
            .await
            .iter()
            .any(|s| s == "RUNNING" || s == "COMPLETED"),
        "a refused skill has no execution that ran"
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_skill_runs_the_transformed_input_and_returns_the_rewritten_output(pool: PgPool) {
    let _serial = SERIAL.lock().await;
    let runner = runner().await;
    let w = skill_world(
        &pool,
        Script::Transform(json!({"period": "Q3"})),
        Script::Transform(json!("revenue [X]")),
        "rg-pa-skill",
    )
    .await;
    let (status, _, body) = send(&w, Surface::Skill, None).await;
    assert!(status.is_success(), "{status} {body}");
    let calls = ran(&runner).await;
    assert_eq!(calls.len(), 1, "{calls:?}");
    assert_eq!(
        calls[0]["input_params"],
        json!({"period": "Q3"}),
        "{}",
        calls[0]
    );
    assert!(body.to_string().contains("revenue [X]"), "{body}");
    assert!(!body.to_string().contains(SECRET), "{body}");
    let responses = w.responses.lock().unwrap().clone();
    assert_eq!(responses[0].0, "PostToolCall");
    assert!(
        responses[0].1.as_str().is_some_and(|o| o.contains(STDOUT)),
        "the skill's output is judged: {responses:?}"
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_refused_skill_output_never_reaches_the_caller(pool: PgPool) {
    let _serial = SERIAL.lock().await;
    let _runner = runner().await;
    let w = skill_world(&pool, Script::Allow, Script::Refuse, "rg-pa-skill-out").await;
    let (status, _, body) = send(&w, Surface::Skill, None).await;
    assert_eq!(status.as_u16(), 403, "{body}");
    assert!(body.to_string().contains("TEST_RESPONSE_DENIED"), "{body}");
    assert!(!body.to_string().contains(SECRET), "{body}");
    // The skill ran (its execution is settled as it ran); its output never
    // left, and the refusal is recorded with the code.
    assert!(refused_row_written(&pool, "TEST_RESPONSE_DENIED").await);
}

fn v1_message(text: &str) -> Value {
    json!({"message": {"messageId": ulid::Ulid::new().to_string(), "role": "ROLE_USER",
                       "parts": [{"text": text}]}})
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_refused_v1_message_never_runs_its_handler(pool: PgPool) {
    let _serial = SERIAL.lock().await;
    let runner = runner().await;
    let w = skill_world(&pool, Script::Refuse, Script::Allow, "rg-pa-v1-refuse").await;
    let (status, headers, body) = send(&w, Surface::A2aV1, Some(v1_message("hello"))).await;
    assert_eq!(status.as_u16(), 403, "{body}");
    assert!(body.to_string().contains("TEST_POLICY_DENIED"), "{body}");
    assert_eq!(
        headers
            .get("brutor-policy-attachment")
            .and_then(|v| v.to_str().ok()),
        Some("test:att:deny")
    );
    assert!(ran(&runner).await.is_empty(), "the handler ran");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_v1_handler_runs_the_transformed_text_and_the_reply_is_rewritten(pool: PgPool) {
    let _serial = SERIAL.lock().await;
    let runner = runner().await;
    let w = skill_world(
        &pool,
        Script::ByPoint(vec![(
            "Input",
            Script::Transform(json!([{"role": "external", "content": "report for [X]"}])),
        )]),
        Script::ByPoint(vec![(
            "Output",
            // The reply's two text parts, the artifact and the status
            // message: one line each.
            Script::Transform(json!({"content": "revenue [X]\ndone"})),
        )]),
        "rg-pa-v1",
    )
    .await;
    let (status, _, body) = send(
        &w,
        Surface::A2aV1,
        Some(v1_message(&format!("report for {SECRET}"))),
    )
    .await;
    assert!(status.is_success(), "{status} {body}");
    let calls = ran(&runner).await;
    assert_eq!(calls.len(), 1, "{calls:?}");
    let sent = calls[0].to_string();
    assert!(
        sent.contains("report for [X]") && !sent.contains(SECRET),
        "the handler receives the transformed text: {sent}"
    );
    assert!(body.to_string().contains("revenue [X]"), "{body}");
    assert_eq!(
        body["task"]["status"]["message"]["parts"][0]["text"], "done",
        "{body}"
    );
    assert!(!body.to_string().contains(SECRET), "{body}");
    let points: Vec<String> = w
        .responses
        .lock()
        .unwrap()
        .iter()
        .map(|r| r.0.clone())
        .collect();
    assert_eq!(
        points,
        vec!["PostToolCall".to_owned(), "Output".to_owned()],
        "the skill's output, then the reply relayed to the caller"
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_v1_reply_from_a_rewritten_skill_output_carries_the_rewrite(pool: PgPool) {
    let _serial = SERIAL.lock().await;
    let _runner = runner().await;
    let w = skill_world(
        &pool,
        Script::Allow,
        Script::ByPoint(vec![(
            "PostToolCall",
            Script::Transform(json!("revenue [X]")),
        )]),
        "rg-pa-v1-skill-out",
    )
    .await;
    let (status, _, body) = send(&w, Surface::A2aV1, Some(v1_message("report"))).await;
    assert!(status.is_success(), "{status} {body}");
    assert!(body.to_string().contains("revenue [X]"), "{body}");
    assert!(!body.to_string().contains(SECRET), "{body}");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_refused_v1_reply_never_reaches_the_caller(pool: PgPool) {
    let _serial = SERIAL.lock().await;
    let _runner = runner().await;
    let w = skill_world(
        &pool,
        Script::Allow,
        Script::ByPoint(vec![("Output", Script::Refuse)]),
        "rg-pa-v1-out",
    )
    .await;
    let (status, headers, body) = send(&w, Surface::A2aV1, Some(v1_message("report"))).await;
    assert_eq!(status.as_u16(), 403, "{body}");
    assert!(body.to_string().contains("TEST_RESPONSE_DENIED"), "{body}");
    assert!(!body.to_string().contains(SECRET), "{body}");
    assert_eq!(
        headers
            .get("brutor-policy-attachment")
            .and_then(|v| v.to_str().ok()),
        Some("test:att:deny")
    );
    assert!(refused_row_written(&pool, "TEST_RESPONSE_DENIED").await);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_v1_reply_transform_that_does_not_fit_its_text_parts_is_refused(pool: PgPool) {
    let _serial = SERIAL.lock().await;
    let _runner = runner().await;
    let w = skill_world(
        &pool,
        Script::Allow,
        Script::ByPoint(vec![("Output", Script::Transform(json!({"content": 7})))]),
        "rg-pa-v1-out-bad",
    )
    .await;
    let (status, _, body) = send(&w, Surface::A2aV1, Some(v1_message("report"))).await;
    assert_eq!(status.as_u16(), 403, "{body}");
    assert!(body.to_string().contains(UNSUPPORTED), "{body}");
    assert!(!body.to_string().contains(SECRET), "{body}");
}
