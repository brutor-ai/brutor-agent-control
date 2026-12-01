// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//
//! Cross-language crypto interop — Python ↔ Rust.
//!
//! Mirror image of
//! `brutor-gateway-control/tests/test_crypto_interop_python_rust.py`.
//! Both files load the same fixture
//! (`brutor-gateway-control/tests/fixtures/crypto_interop_v1.json`) and
//! cross-check each other:
//!
//! * Rust opens keyring envelopes the control plane sealed, and its own.
//! * Rust verifies Ed25519 signatures produced by Python.
//! * Rust's own Ed25519 signature over the fixture message is
//!   byte-identical to Python's (per RFC 8032 determinism).
//!
//! Fixture lives in the Python tree because that's where the
//! interop pair tests run against it most often (pytest is the
//! default workflow for that codebase). The relative path here
//! climbs out of `gateway-core/tests/` → repo root → into the
//! gateway-control side: this file needs the control plane's repository
//! (see [`load_fixture`] for what happens where it is absent).

#[path = "support/roots.rs"]
mod roots;

use std::fs;

use brutor_gateway_core::services::encryption::{EncryptionService, Row};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde_json::Value;

/// The shared fixture, read from the control plane's tree
/// (`tests/support/roots.rs`: `BRUTOR_CONTROL_REPO`, else the control plane
/// checked out beside this repository).
///
/// **This test needs a sibling repository.** Where the control plane is not
/// there, the run fails, unless it said that sibling repositories are
/// optional (`BRUTOR_TEST_SIBLINGS=optional`, as
/// `scripts/ci-community-alone.sh` does): then every test of this file is
/// skipped, the skip is written to stderr and to the skip log, and the
/// script's summary lists it. `None` means skipped.
fn load_fixture() -> Option<Value> {
    let control = roots::tree("control-plane")?;
    let path = control
        .join("tests")
        .join("fixtures")
        .join("crypto_interop_v1.json");
    let text = fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!(
            "Failed to read interop fixture at {}: {}. The control plane is there and the \
             fixture is not.",
            path.display(),
            e,
        )
    });
    Some(serde_json::from_str(&text).expect("fixture must be valid JSON"))
}

// ---------------------------------------------------------------------------
// Keyring envelopes — each side opens what the other sealed
// ---------------------------------------------------------------------------

/// The row a case's envelope is sealed for (`rows` of the fixture).
fn row_of<'a>(fixture: &'a Value, case_name: &str) -> Row<'a> {
    let row = &fixture["rows"][case_name];
    Row::new(
        row["table"].as_str().expect("table"),
        row["column"].as_str().expect("column"),
        row["key"].as_str().expect("key"),
        row["tenant"].as_str(),
    )
}

/// Open every envelope of `section` (made under the bootstrap version of the
/// fixture's master secret, each for its case's row) and compare it with its
/// plaintext; under any other row it does not open.
fn opens_every_envelope_of(fixture: &Value, section: &str) {
    assert_eq!(fixture["format_version"], 3);
    let master_key = fixture["master_key"].as_str().expect("master_key string");
    let svc = EncryptionService::new(master_key);
    let cases = fixture[section].as_object().expect("an object of cases");
    assert!(
        !cases.is_empty(),
        "expected at least one envelope in {section}"
    );
    for (case_name, entry) in cases {
        let expected = entry["plaintext"].as_str().expect("plaintext is string");
        let envelope = entry["ciphertext"].as_str().expect("ciphertext is string");
        assert!(envelope.starts_with("bk1."), "{section}/{case_name}");
        let row = row_of(fixture, case_name);
        assert!(
            svc.decrypt_row(
                Row {
                    key: "another-row",
                    ..row
                },
                envelope
            )
            .is_err(),
            "{section}/{case_name} opened under another row"
        );
        let got = svc.decrypt_row(row, envelope).unwrap_or_else(|e| {
            panic!(
                "Rust did not open the envelope of {section}/{case_name}: {e}. The two \
                 keyrings differ: compare crates/brutor-keyring with \
                 app/services/keyring/ (their published vectors pin both)."
            )
        });
        assert_eq!(got, expected, "{section}/{case_name}");
    }
}

#[test]
fn rust_opens_every_envelope_the_control_plane_sealed() {
    let Some(fixture) = load_fixture() else {
        return; // skipped, and said so: the control plane is not here
    };
    opens_every_envelope_of(&fixture, "tokens_from_python");
}

#[test]
fn rust_opens_its_own_recorded_envelopes() {
    let Some(fixture) = load_fixture() else {
        return; // skipped, and said so: the control plane is not here
    };
    opens_every_envelope_of(&fixture, "tokens_from_rust");
}

/// Prints `tokens_from_rust` for the fixture: run with `--ignored
/// --nocapture` and paste the output (only when the fixture's cases change).
#[test]
#[ignore = "prints the Rust half of the fixture"]
fn print_rust_envelopes() {
    let Some(fixture) = load_fixture() else {
        return;
    };
    let svc = EncryptionService::new(fixture["master_key"].as_str().unwrap());
    let mut out = serde_json::Map::new();
    for (case_name, entry) in fixture["tokens_from_python"].as_object().unwrap() {
        let plain = entry["plaintext"].as_str().unwrap();
        out.insert(
            case_name.clone(),
            serde_json::json!({
                "plaintext": plain,
                "ciphertext": svc.encrypt_row(row_of(&fixture, case_name), plain).unwrap(),
            }),
        );
    }
    println!(
        "{}",
        serde_json::to_string_pretty(&Value::Object(out)).unwrap()
    );
}

// ---------------------------------------------------------------------------
// Ed25519 — RFC 8032 determinism across implementations
// ---------------------------------------------------------------------------

#[test]
fn rust_ed25519_signature_byte_identical_to_python() {
    // Ed25519 is fully deterministic per RFC 8032 §5.1. For the same
    // (private key, message) pair, every conformant implementation must
    // produce the same 64-byte signature. If Python and Rust ever differ,
    // ONE of them has stopped being RFC-conformant — a serious bug.
    let Some(fixture) = load_fixture() else {
        return; // skipped, and said so: the control plane is not here
    };
    let ed = &fixture["ed25519"];

    let seed_hex = ed["private_key_hex_seed"].as_str().unwrap();
    let message = ed["message_utf8"].as_str().unwrap().as_bytes();

    let seed: [u8; 32] = hex::decode(seed_hex).unwrap().try_into().unwrap();
    let signing = SigningKey::from_bytes(&seed);
    let rust_sig = signing.sign(message);

    let recorded_rust = ed["signature_hex_from_rust"].as_str().unwrap();
    let recorded_python = ed["signature_hex_from_python"].as_str().unwrap();

    assert_eq!(
        hex::encode(rust_sig.to_bytes()),
        recorded_rust,
        "Rust regenerated its own signature differently from the fixture. \
         ed25519-dalek output drift?"
    );
    assert_eq!(
        recorded_python, recorded_rust,
        "Python and Rust Ed25519 signatures over the same (seed, message) \
         differ. One library has stopped honouring RFC 8032 determinism."
    );
}

#[test]
fn rust_verifies_python_produced_signature() {
    // The card-signing flow has Python sign and (in some cases) Rust verify
    // — and vice versa, with the A2A delegation chain. Exercise the
    // verifier directly here so a regression in the verifier itself
    // (not the signer) gets caught.
    let Some(fixture) = load_fixture() else {
        return; // skipped, and said so: the control plane is not here
    };
    let ed = &fixture["ed25519"];

    let pub_hex = ed["public_key_hex"].as_str().unwrap();
    let pub_bytes: [u8; 32] = hex::decode(pub_hex).unwrap().try_into().unwrap();
    let verifying = VerifyingKey::from_bytes(&pub_bytes).expect("valid Ed25519 public key");

    let sig_hex = ed["signature_hex_from_python"].as_str().unwrap();
    let sig_bytes: [u8; 64] = hex::decode(sig_hex).unwrap().try_into().unwrap();
    let sig = Signature::from_bytes(&sig_bytes);

    let message = ed["message_utf8"].as_str().unwrap().as_bytes();

    verifying
        .verify(message, &sig)
        .expect("Rust must verify the Python-produced signature");
}

#[test]
fn rust_rejects_tampered_python_signature() {
    // Defensive: flip a byte in the Python signature and confirm Rust
    // refuses it. Catches a (theoretical) over-permissive verifier
    // that would accept arbitrary 64 bytes.
    let Some(fixture) = load_fixture() else {
        return; // skipped, and said so: the control plane is not here
    };
    let ed = &fixture["ed25519"];
    let pub_bytes: [u8; 32] = hex::decode(ed["public_key_hex"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let verifying = VerifyingKey::from_bytes(&pub_bytes).unwrap();

    let mut sig_bytes: [u8; 64] = hex::decode(ed["signature_hex_from_python"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    sig_bytes[10] ^= 0x42;
    let bad_sig = Signature::from_bytes(&sig_bytes);
    let message = ed["message_utf8"].as_str().unwrap().as_bytes();

    assert!(verifying.verify(message, &bad_sig).is_err());
}
