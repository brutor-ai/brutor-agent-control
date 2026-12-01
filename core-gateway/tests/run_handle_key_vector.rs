// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The run-handle key the gateway derives from the keyring's published
//! vector document (`crates/brutor-keyring/vectors/keyring-v2.json`),
//! version `kr-0123456789ab`, for the tenant `t-fixture`. The control plane
//! pins the same literal (`tests/test_run_handle.py`): a change to the
//! derivation, its purpose or its context on either side fails both, so the
//! two planes always open each other's handles.

use std::sync::Arc;

use brutor_gateway_core::services::run_identity::handle_key_context;
use brutor_keyring::{Backends, Keyring, KeyringDocument, LocalBackend, MemorySink, Purpose};
use serde_json::Value;

const VECTORS: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/crates/brutor-keyring/vectors/keyring-v2.json"
);

/// The handle key both planes derive for that version and tenant.
const VECTOR_HANDLE_KEY_HEX: &str =
    "f74efe3e7144599d849a425b6c358b426971c3e08d336a76e0ad9bcee4138166";

#[tokio::test]
async fn the_handle_key_of_the_published_keyring_is_the_one_both_planes_pin() {
    let vectors: Value =
        serde_json::from_str(&std::fs::read_to_string(VECTORS).expect("the vectors file"))
            .expect("JSON");
    let doc: KeyringDocument =
        serde_json::from_value(vectors["document"].clone()).expect("the document");
    let master = vectors["master"].as_str().expect("master").as_bytes();
    let sink = MemorySink::new();
    let ring = Keyring::load(
        &doc,
        &Backends::new().with(Arc::new(LocalBackend::new(master).expect("backend"))),
        "run-handle-vector",
        &sink,
    )
    .await
    .expect("the published keyring loads");
    let derived = ring
        .derive_with(
            "kr-0123456789ab",
            Purpose::RunHandle,
            &handle_key_context("t-fixture"),
        )
        .expect("the version derives");
    let got: String = derived
        .key
        .expose()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(got, VECTOR_HANDLE_KEY_HEX);
    // Another tenant has another key.
    let other = ring
        .derive_with(
            "kr-0123456789ab",
            Purpose::RunHandle,
            &handle_key_context("t-other"),
        )
        .expect("the version derives");
    assert_ne!(other.key.expose(), derived.key.expose());
}
