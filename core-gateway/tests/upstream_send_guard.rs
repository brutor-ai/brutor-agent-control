// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Guard: every request the Community gateway sends with a model's
//! credential goes through ONE function, `services::upstream_send::send`,
//! the only place that attaches the provider's authentication, the model's
//! filtered extra headers and the call-chain headers, reports the response
//! to the run, and sends on the provider client, which follows no redirect.
//!
//! The call sites are enumerated below, by file and function: a site that
//! appears or disappears without this list being updated fails, and so does
//! any other send in a provider file, a `.bearer_auth(` / `.basic_auth(`
//! outside the files named, the adapter's authentication headers taken
//! outside the final send, and the provider client's inner client used for
//! anything but a token endpoint. The scanner is
//! `support/upstream_send_scan.rs` (shared with the Enterprise workspace's
//! guard over its own files), proven here against each shape it forbids.

#[path = "support/roots.rs"]
mod roots;
#[path = "support/upstream_send_scan.rs"]
mod scan;

/// `(file, function, calls)`: every call of the final send.
const CALLERS: &[(&str, &str, usize)] = &[
    // Chat: the router's send, its streaming send (the first-chunk deadline
    // and without), and the non-chat routes' candidate send.
    (
        "src/services/llm_router.rs",
        "forward_chat_completion_impl",
        1,
    ),
    (
        "src/services/llm_router.rs",
        "forward_chat_completion_streaming",
        2,
    ),
    ("src/services/llm_router.rs", "send_candidate", 1),
    // The OpenAI surface outside the router.
    ("src/routes/llm.rs", "responses", 1),
    ("src/routes/llm.rs", "responses_streaming", 1),
    ("src/routes/llm.rs", "completions", 1),
    // Native Gemini, and Gemini on the OpenAI surface.
    ("src/routes/gemini.rs", "generate_content", 1),
    ("src/routes/gemini.rs", "stream_generate_content", 1),
    ("src/routes/gemini.rs", "forward_via_openai_surface", 1),
    // Native Anthropic Messages, and its token count.
    (
        "src/services/anthropic_adapter/mod.rs",
        "forward_native_streaming",
        1,
    ),
    (
        "src/services/anthropic_adapter/mod.rs",
        "forward_native_non_streaming",
        1,
    ),
    ("src/routes/anthropic.rs", "count_tokens", 1),
    // Bedrock embeddings (one InvokeModel per text).
    ("src/services/bedrock_runtime/embeddings.rs", "invoke", 1),
    // Images.
    ("src/routes/images.rs", "call_openai_images", 1),
    ("src/routes/images.rs", "call_fal_images", 1),
    ("src/routes/images.rs", "call_replicate_images", 2),
    ("src/routes/images.rs", "call_stability_images", 1),
    ("src/routes/images.rs", "call_google_images", 1),
    // Speech.
    ("src/routes/audio_speech.rs", "openai_speech_single", 1),
    ("src/routes/audio_speech.rs", "call_elevenlabs_speech", 1),
    ("src/routes/audio_speech.rs", "call_google_tts", 1),
    // Transcription (multipart bodies included).
    (
        "src/routes/audio_transcribe.rs",
        "call_openai_transcribe",
        1,
    ),
    (
        "src/routes/audio_transcribe.rs",
        "call_deepgram_transcribe",
        1,
    ),
    (
        "src/routes/audio_transcribe.rs",
        "call_assemblyai_transcribe",
        3,
    ),
    (
        "src/routes/audio_transcribe.rs",
        "call_elevenlabs_transcribe",
        1,
    ),
    ("src/routes/audio_transcribe.rs", "google_transcribe", 1),
    (
        "src/routes/audio_transcribe.rs",
        "google_transcribe_long",
        2,
    ),
    ("src/routes/audio_transcribe.rs", "google_recognize_uri", 2),
    // Video (fal).
    ("src/services/video_pipeline.rs", "submit", 1),
    ("src/services/video_pipeline.rs", "find_submitted", 1),
    ("src/services/video_pipeline.rs", "poll", 3),
    ("src/services/video_pipeline.rs", "cancel", 1),
    // The catalog probe (a provider's model listing, with the key).
    ("src/services/catalog_probe.rs", "run", 1),
];

/// Files that send with a model's credential.
const PROVIDER_FILES: &[&str] = &[
    "src/services/llm_router.rs",
    "src/routes/llm.rs",
    "src/routes/gemini.rs",
    "src/routes/anthropic.rs",
    "src/services/anthropic_adapter/mod.rs",
    "src/routes/images.rs",
    "src/routes/audio_speech.rs",
    "src/routes/audio_transcribe.rs",
    "src/services/video_pipeline.rs",
    "src/services/bedrock_runtime/embeddings.rs",
    "src/services/catalog_probe.rs",
    "src/services/providers.rs",
    "src/services/cloud_batch.rs",
];

/// `(file, function, sends, reason)`: the sends of a provider file that do
/// not carry a model's credential.
const OTHER_SENDS: &[(&str, &str, usize, &str)] = &[
    (
        "src/routes/images.rs",
        "fetch_image_bytes",
        1,
        "the image URL a provider answered with, fetched with the public client and no credential",
    ),
    (
        "src/services/video_pipeline.rs",
        "poll",
        1,
        "the finished video's public CDN URL, fetched with the public client and no credential",
    ),
];

/// `(file, reason)`: the files that may call `.bearer_auth(` / `.basic_auth(`.
const BEARER_ALLOWED: &[(&str, &str)] = &[
    (
        "src/services/skill_runner_client.rs",
        "the skill runner's own service token, to the operator's skill runner",
    ),
    (
        "src/services/skill_scan_worker.rs",
        "the skill runner's own service token, to the operator's skill runner",
    ),
];

/// `(file, function)`: the callers of `ProviderClient::token_client`.
const TOKEN_CLIENT_CALLERS: &[(&str, &str)] = &[("src/services/providers.rs", "authorize")];

/// `(file, function, reason)`: the sites that build a request with no model row.
const NO_ROW: &[(&str, &str, &str)] = &[(
    "src/services/catalog_probe.rs",
    "run",
    "a provider's model listing, checked with a key before any model row uses it",
)];

/// `(file, reason)`: files under `src/` compiled for tests only.
const TEST_SUPPORT: &[(&str, &str)] = &[(
    "src/services/cache/invalidation_rig.rs",
    "the cache tests' rig: `#[cfg(any(test, feature = \"db-tests\"))]` in `services/cache/mod.rs`",
)];

fn rules() -> scan::Rules<'static> {
    scan::Rules {
        callers: CALLERS,
        provider_files: PROVIDER_FILES,
        other_sends: OTHER_SENDS,
        bearer_allowed: BEARER_ALLOWED,
        token_client_callers: TOKEN_CLIENT_CALLERS,
        no_row: NO_ROW,
        test_support: TEST_SUPPORT,
    }
}

#[test]
fn every_send_with_a_models_credential_goes_through_the_final_send() {
    let root = roots::tree("community").expect("the Community root");
    let files = scan::sources(&root);
    assert!(
        files.len() > 300,
        "the scan read only {} files",
        files.len()
    );
    let failures = scan::check(&files, &rules());
    assert!(
        failures.is_empty(),
        "{} failure(s):\n{}",
        failures.len(),
        failures.join("\n")
    );
}

#[test]
fn the_scan_fails_on_each_shape_it_forbids() {
    scan::check_the_scanner();
}

/// The final send reports every response and sends on the provider client:
/// what the call sites no longer do themselves.
#[test]
fn the_final_send_reports_every_response_and_takes_the_provider_client() {
    let root = roots::tree("community").expect("the Community root");
    let src = scan::production(
        &std::fs::read_to_string(root.join("src/services/upstream_send.rs")).unwrap(),
    );
    let send = &src[src
        .find("pub async fn send(")
        .expect("upstream_send::send is there")..];
    let send = &send[..send.find("\n}").expect("its body ends")];
    assert!(send.contains("client: &ProviderClient,"), "{send}");
    assert!(
        send.contains("crate::middleware::run_end::record_upstream_response("),
        "the final send reports every response to the run: {send}"
    );
}
