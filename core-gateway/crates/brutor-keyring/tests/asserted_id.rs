// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The `asserted-id` purpose: the per-tenant key of the run ids and session
//! ids a client asserts (`X-Brutor-Run-Id`, `X-Brutor-Session-Id`). The
//! gateway derives a run's root and a session's id from the asserted value
//! under it and keeps no key id beside them, so the key must not change
//! while clients assert their ids: it does not rotate. It is the key of the
//! keyring's keying version (the oldest version that is active or decrypts
//! only), which a rotation (stage, activate, re-encrypt, retire the versions
//! after it) leaves in place. Only an explicit retirement of that version,
//! acknowledged as splitting every asserted run and session, moves it.

use std::sync::Arc;

use brutor_keyring::rotation::{self, RetirementCheck};
use brutor_keyring::{
    Backends, KeyEvent, Keyring, KeyringDocument, KeyringError, LocalBackend, MemorySink, Purpose,
    PurposeKind, VersionState,
};
use serde_json::Value;

const MASTER: &[u8] = b"asserted-id-test-master-secret-0123456789abcdef";
const VECTORS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/vectors/keyring-v2.json");

fn asserted_id() -> Purpose {
    Purpose::from_label("asserted-id").expect("the asserted-id purpose is registered")
}

fn local() -> LocalBackend {
    LocalBackend::new(MASTER).unwrap()
}

async fn load(doc: &KeyringDocument) -> Keyring {
    let backends = Backends::new().with(Arc::new(local()));
    Keyring::load(doc, &backends, "test", &MemorySink::new())
        .await
        .unwrap()
}

fn context(tenant: &str) -> Vec<u8> {
    format!("asserted-ids/{}:{tenant}", tenant.len()).into_bytes()
}

/// Stage a version at `now` and activate it at its activation time; returns
/// its key id and that time.
async fn rotate(doc: &mut KeyringDocument, now: i64, sink: &MemorySink) -> (String, i64) {
    let b = local();
    let delay = rotation::ACTIVATION_FLOOR_SECS;
    let kid = rotation::stage(doc, &b, b.key_ref(), now, delay, sink)
        .await
        .unwrap();
    rotation::activate(doc, now + delay, sink).unwrap();
    (kid, now + delay)
}

fn clear() -> RetirementCheck {
    RetirementCheck {
        decrypt_only_since: 0,
        remaining: 0,
        citations: 0,
        split_asserted_ids: false,
    }
}

#[test]
fn asserted_id_is_a_per_tenant_derive_purpose_that_does_not_rotate() {
    let p = asserted_id();
    assert_eq!((p.code(), p.label()), (32, "asserted-id"));
    assert_eq!(Purpose::from_code(32), Some(p));
    assert_eq!(p.kind(), PurposeKind::Derive);
    assert!(!p.rotates());
    // Kept by the keying version, not by time or citation: it lengthens no
    // other version's wait.
    assert!(!p.cited());
    assert_eq!(p.min_decrypt_only_secs(), 0);
    // Every other purpose rotates with the keyring.
    for q in Purpose::ALL.iter().filter(|q| **q != p) {
        assert!(q.rotates(), "{q}");
    }
}

#[test]
fn the_published_vectors_carry_the_asserted_id_purpose() {
    let v: Value = serde_json::from_str(&std::fs::read_to_string(VECTORS).unwrap()).unwrap();
    assert_eq!(
        v["purposes"]["asserted-id"],
        serde_json::json!({"cited": false, "min_decrypt_only_secs": 0, "rotates": false})
    );
    let ids = v["asserted_ids"].as_array().expect("asserted_ids");
    // The key of two tenants under the document's keying version (the
    // bootstrap version, the oldest that decrypts), never the encrypting one.
    assert!(ids.len() >= 2);
    let boot = v["bootstrap"]["kid"].as_str().unwrap();
    for id in ids {
        assert_eq!(id["kid"], boot, "{id}");
        assert_ne!(id["kid"], v["version"]["kid"]);
    }
}

#[tokio::test]
async fn the_key_is_the_keying_versions_and_stays_through_a_rotation() {
    let sink = MemorySink::new();
    let b = local();
    let mut doc = rotation::init(&b, b.key_ref(), 1_000, &sink).await.unwrap();
    let first = doc.versions[0].kid.clone();
    let ring = load(&doc).await;
    let before = ring.derive_stable(asserted_id(), &context("t1")).unwrap();
    assert_eq!(before.kid, first);
    assert_eq!(ring.keying_kid(), first);
    let chain_before = ring.derive(Purpose::CallChain, b"t1", 1_000).unwrap();

    // Stage: the staged version is not the keying one.
    let delay = rotation::ACTIVATION_FLOOR_SECS;
    let staged = rotation::stage(&mut doc, &b, b.key_ref(), 2_000, delay, &sink)
        .await
        .unwrap();
    assert_eq!(doc.keying_version().unwrap().kid, first);
    let ring = load(&doc).await;
    // Past its activation time, by the clock alone, it encrypts: the
    // rotating purposes move, the asserted ids do not.
    let live = 2_000 + delay;
    assert_eq!(ring.encrypting_kid(live), staged);
    assert_eq!(ring.keying_kid(), first);
    assert_eq!(
        ring.derive_stable(asserted_id(), &context("t1"))
            .unwrap()
            .key,
        before.key
    );
    rotation::activate(&mut doc, live, &sink).unwrap();
    let ring = load(&doc).await;
    let chain_after = ring.derive(Purpose::CallChain, b"t1", live).unwrap();
    assert_eq!(chain_after.kid, staged);
    assert_ne!(chain_after.key, chain_before.key);
    let after = ring.derive_stable(asserted_id(), &context("t1")).unwrap();
    assert_eq!(
        (after.kid.as_str(), &after.key),
        (first.as_str(), &before.key)
    );

    // A second rotation, and the retirement of the version between: still
    // the first version's key.
    let (third, at) = rotate(&mut doc, live + 10, &sink).await;
    let wait = rotation::retirement_wait_secs();
    rotation::retire(
        &mut doc,
        &staged,
        RetirementCheck {
            decrypt_only_since: at,
            ..clear()
        },
        at + wait,
        &sink,
    )
    .unwrap();
    let ring = load(&doc).await;
    assert_eq!(ring.encrypting_kid(at + wait), third);
    let kept = ring.derive_stable(asserted_id(), &context("t1")).unwrap();
    assert_eq!(
        (kept.kid.as_str(), &kept.key),
        (first.as_str(), &before.key)
    );
}

#[tokio::test]
async fn a_restart_derives_the_same_key() {
    let sink = MemorySink::new();
    let b = local();
    let mut doc = rotation::init(&b, b.key_ref(), 1_000, &sink).await.unwrap();
    rotate(&mut doc, 2_000, &sink).await;
    // The document as the key table stores it, read back by a fresh process.
    let reread = KeyringDocument::from_json(&doc.to_json().unwrap()).unwrap();
    let one = load(&doc).await;
    let two = load(&reread).await;
    for tenant in ["t1", "t2", ""] {
        let a = one.derive_stable(asserted_id(), &context(tenant)).unwrap();
        let b = two.derive_stable(asserted_id(), &context(tenant)).unwrap();
        assert_eq!((a.kid, a.key), (b.kid, b.key), "{tenant:?}");
    }
}

#[tokio::test]
async fn each_tenant_has_its_own_key_and_no_other_purpose_shares_it() {
    let sink = MemorySink::new();
    let b = local();
    let doc = rotation::init(&b, b.key_ref(), 1_000, &sink).await.unwrap();
    let ring = load(&doc).await;
    let kid = ring.keying_kid().to_owned();
    let mine = ring.derive_stable(asserted_id(), &context("t1")).unwrap();
    for other in ["t2", "t1 ", "T1", ""] {
        assert_ne!(
            ring.derive_stable(asserted_id(), &context(other))
                .unwrap()
                .key,
            mine.key,
            "{other:?}"
        );
    }
    // The length prefix keeps a tenant id from running into the label.
    assert_ne!(context("a:b"), b"asserted-ids/1:a:b".to_vec());
    for p in Purpose::ALL
        .iter()
        .filter(|p| p.kind() == PurposeKind::Derive && p.rotates())
    {
        assert_ne!(
            ring.derive_with(&kid, *p, &context("t1")).unwrap().key,
            mine.key,
            "{p}"
        );
    }
}

#[tokio::test]
async fn the_rotating_derivations_refuse_it_and_the_stable_one_refuses_the_others() {
    let sink = MemorySink::new();
    let b = local();
    let doc = rotation::init(&b, b.key_ref(), 1_000, &sink).await.unwrap();
    let ring = load(&doc).await;
    // From the encrypting version, or every version, the key would move at
    // the next rotation: refused, never handed out.
    assert!(matches!(
        ring.derive(asserted_id(), &context("t1"), 1_000),
        Err(KeyringError::WrongPurpose(_))
    ));
    assert!(matches!(
        ring.derive_all(asserted_id(), &context("t1"), 1_000),
        Err(KeyringError::WrongPurpose(_))
    ));
    // A rotating purpose never comes from the keying version.
    assert!(matches!(
        ring.derive_stable(Purpose::CallChain, b"t1"),
        Err(KeyringError::WrongPurpose(_))
    ));
    assert!(matches!(
        ring.derive_stable(Purpose::AtRest, b"t1"),
        Err(KeyringError::WrongPurpose(_))
    ));
}

#[tokio::test]
async fn the_keying_version_is_retired_only_as_an_acknowledged_split() {
    let sink = MemorySink::new();
    let b = local();
    let mut doc = rotation::init(&b, b.key_ref(), 1_000, &sink).await.unwrap();
    let first = doc.versions[0].kid.clone();
    let before = load(&doc)
        .await
        .derive_stable(asserted_id(), &context("t1"))
        .unwrap();
    let (second, at) = rotate(&mut doc, 2_000, &sink).await;
    let wait = rotation::retirement_wait_secs();
    let ready = RetirementCheck {
        decrypt_only_since: at,
        ..clear()
    };

    // Everything else allows it: refused by name, the document unchanged.
    let unchanged = doc.clone();
    let err = rotation::retire(&mut doc, &first, ready, at + wait, &sink).unwrap_err();
    let KeyringError::Refused(why) = err else {
        panic!("not a refusal: {err:?}")
    };
    assert!(why.contains(&first), "{why}");
    assert!(why.contains("asserted"), "{why}");
    assert!(why.contains("split_asserted_ids"), "{why}");
    assert_eq!(doc, unchanged);

    // The other rules still come first: an acknowledged split is no
    // exemption from the wait, the re-encryption or a citation.
    for check in [
        RetirementCheck {
            decrypt_only_since: at + 1,
            split_asserted_ids: true,
            ..clear()
        },
        RetirementCheck {
            remaining: 1,
            split_asserted_ids: true,
            ..ready
        },
        RetirementCheck {
            citations: 1,
            split_asserted_ids: true,
            ..ready
        },
    ] {
        assert!(rotation::retire(&mut doc, &first, check, at + wait, &sink).is_err());
        assert_eq!(doc, unchanged);
    }

    // Acknowledged: retired, and the asserted ids are now keyed by the next
    // version, a new key for every tenant.
    let split = MemorySink::new();
    rotation::retire(
        &mut doc,
        &first,
        RetirementCheck {
            split_asserted_ids: true,
            ..ready
        },
        at + wait,
        &split,
    )
    .unwrap();
    assert_eq!(doc.version(&first).unwrap().state, VersionState::Retired);
    assert_eq!(doc.keying_version().unwrap().kid, second);
    let ring = load(&doc).await;
    let after = ring.derive_stable(asserted_id(), &context("t1")).unwrap();
    assert_eq!(after.kid, second);
    assert_ne!(after.key, before.key);
    assert!(
        split.events().iter().any(|e| matches!(
            e,
            KeyEvent::AssertedIdsSplit { from, to } if *from == first && *to == second
        )),
        "{:?}",
        split.events()
    );

    // An acknowledgement on any other version changes nothing about the
    // asserted ids, and asks for nothing.
    let (third, at3) = rotate(&mut doc, at + wait + 10, &sink).await;
    let (_fourth, at4) = rotate(&mut doc, at3 + 10, &sink).await;
    rotation::retire(
        &mut doc,
        &third,
        RetirementCheck {
            decrypt_only_since: at4,
            ..clear()
        },
        at4 + wait,
        &sink,
    )
    .unwrap();
    assert_eq!(doc.keying_version().unwrap().kid, second);
}

#[tokio::test]
async fn a_component_that_loads_a_split_records_it() {
    let sink = MemorySink::new();
    let b = local();
    let mut doc = rotation::init(&b, b.key_ref(), 1_000, &sink).await.unwrap();
    let first = doc.versions[0].kid.clone();
    let before = load(&doc).await;
    let (second, at) = rotate(&mut doc, 2_000, &sink).await;
    let wait = rotation::retirement_wait_secs();
    let mid = load(&doc).await;
    // A rotation alone moves nothing.
    let events = before.transition_to(&mid, at).unwrap();
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, KeyEvent::AssertedIdsSplit { .. })),
        "{events:?}"
    );
    rotation::retire(
        &mut doc,
        &first,
        RetirementCheck {
            decrypt_only_since: at,
            split_asserted_ids: true,
            ..clear()
        },
        at + wait,
        &sink,
    )
    .unwrap();
    let after = load(&doc).await;
    let events = mid.transition_to(&after, at + wait).unwrap();
    assert!(
        events.iter().any(|e| matches!(
            e,
            KeyEvent::AssertedIdsSplit { from, to } if *from == first && *to == second
        )),
        "{events:?}"
    );
}

#[tokio::test]
async fn an_installation_on_its_bootstrap_version_keys_them_with_it() {
    let sink = MemorySink::new();
    let l = local();
    let ring = Keyring::bootstrap(&l).unwrap();
    let boot = l.bootstrap_version().unwrap().kid;
    let key = ring.derive_stable(asserted_id(), &context("t1")).unwrap();
    assert_eq!(key.kid, boot);
    // Moving off it keeps the key until the bootstrap version is retired,
    // which is a split like any other.
    let b = local();
    let mut doc = rotation::init_from_bootstrap(&l, &b, b.key_ref(), 1_000, 300, &sink)
        .await
        .unwrap();
    assert_eq!(doc.keying_version().unwrap().kid, boot);
    rotation::activate(&mut doc, 1_300, &sink).unwrap();
    let ring = load(&doc).await;
    assert_eq!(
        ring.derive_stable(asserted_id(), &context("t1"))
            .unwrap()
            .key,
        key.key
    );
    let wait = rotation::retirement_wait_secs();
    assert!(
        rotation::retire(
            &mut doc,
            &boot,
            RetirementCheck {
                decrypt_only_since: 1_300,
                ..clear()
            },
            1_300 + wait,
            &sink,
        )
        .is_err()
    );
}
