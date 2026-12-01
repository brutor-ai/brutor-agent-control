// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The `record-id` purpose: the per-tenant key of the keyed hashes of the
//! business-record ids an outcome basis names. Only the hash, with the key
//! version it was made under, is sealed into the audit chain; the clear id
//! sits in an erasable column. Erasing by record, or matching a later
//! outcome against a sealed row, recomputes the hash under the version the
//! row names, so a version a retained row cites must outlive every rotation
//! and every retention sweep that leaves such a row in place.

use std::sync::Arc;

use brutor_keyring::{
    Backends, Keyring, KeyringDocument, KeyringError, LocalBackend, MemorySink, Purpose,
    PurposeKind, VersionState, envelope, rotation,
};
use serde_json::Value;

const MASTER: &[u8] = b"record-id-test-master-secret-0123456789abcdef";
const VECTORS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/vectors/keyring-v2.json");
const DAY: i64 = 24 * 3600;
/// The longest audit retention a tenant can set (`log_days`, at most 3650
/// days); a tenant that sets none keeps its rows for ever.
const LONGEST_AUDIT_RETENTION_SECS: i64 = 3650 * DAY;

fn record_id() -> Purpose {
    Purpose::from_label("record-id").expect("the record-id purpose is registered")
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

/// A sealed chain row: the tenant, the key version its record-id hash was
/// made under, and when it was written.
struct ChainRow {
    tenant: &'static str,
    kid: String,
    written_at: i64,
}

/// The rows a retention sweep at `now` keeps: a tenant with a retention
/// keeps rows younger than it, a tenant with none keeps every row.
fn sweep(rows: Vec<ChainRow>, now: i64, retention: impl Fn(&str) -> Option<i64>) -> Vec<ChainRow> {
    rows.into_iter()
        .filter(|r| retention(r.tenant).is_none_or(|keep| r.written_at + keep > now))
        .collect()
}

fn citations(rows: &[ChainRow], kid: &str) -> u64 {
    rows.iter().filter(|r| r.kid == kid).count() as u64
}

#[test]
fn record_id_is_a_cited_per_tenant_derive_purpose_and_not_record_ref() {
    let p = record_id();
    assert_eq!((p.code(), p.label()), (28, "record-id"));
    assert_eq!(Purpose::from_code(28), Some(p));
    assert_eq!(p.kind(), PurposeKind::Derive);
    assert!(
        p.cited(),
        "a sealed row names the version: it is never retired while cited"
    );
    // Kept by citation, not by time: no overlap, so it does not lengthen
    // the wait of every other version.
    assert_eq!(p.min_decrypt_only_secs(), 0);
    let others = Purpose::ALL
        .iter()
        .filter(|q| **q != p)
        .map(|q| q.min_decrypt_only_secs())
        .fold(rotation::ACTIVATION_FLOOR_SECS, i64::max);
    assert_eq!(rotation::retirement_wait_secs(), others);
    assert_ne!(p, Purpose::RecordRef);
    assert!(Purpose::RecordRef.cited());
}

#[test]
fn the_published_vectors_carry_the_record_id_purpose() {
    let v: Value = serde_json::from_str(&std::fs::read_to_string(VECTORS).unwrap()).unwrap();
    assert_eq!(
        v["purposes"]["record-id"],
        serde_json::json!({"cited": true, "min_decrypt_only_secs": 0, "rotates": true})
    );
    let contexts: Vec<&str> = v["derived"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|d| d["purpose"] == "record-id")
        .map(|d| d["context"].as_str().unwrap())
        .collect();
    assert_eq!(contexts, ["", "tenant-a"]);
}

#[tokio::test]
async fn a_record_id_key_is_the_tenants_own_and_no_other_purposes() {
    let sink = MemorySink::new();
    let b = local();
    let doc = rotation::init(&b, b.key_ref(), 0, &sink).await.unwrap();
    let ring = load(&doc).await;
    let a = ring.derive(record_id(), b"tenant-a", 0).unwrap();
    let a_again = ring.derive(record_id(), b"tenant-a", 0).unwrap();
    let other_tenant = ring.derive(record_id(), b"tenant-b", 0).unwrap();
    let record_ref = ring.derive(Purpose::RecordRef, b"tenant-a", 0).unwrap();
    assert_eq!(a.key.expose(), a_again.key.expose());
    assert_ne!(a.key.expose(), other_tenant.key.expose());
    assert_ne!(a.key.expose(), record_ref.key.expose());
    // A deriving purpose seals nothing.
    assert!(matches!(
        envelope::seal(&ring, record_id(), b"ctx", b"x", 0),
        Err(KeyringError::WrongPurpose(_))
    ));
}

#[tokio::test]
async fn a_cited_record_id_version_survives_rotation() {
    let sink = MemorySink::new();
    let b = local();
    let mut doc = rotation::init(&b, b.key_ref(), 0, &sink).await.unwrap();
    let first = load(&doc)
        .await
        .derive(record_id(), b"tenant-a", 0)
        .unwrap();

    // Two rotations: the first version stops sealing, then a newer one
    // replaces the second.
    let (second_kid, t1) = rotate(&mut doc, 10, &sink).await;
    let (third_kid, t2) = rotate(&mut doc, t1 + DAY, &sink).await;
    let ring = load(&doc).await;
    assert_eq!(
        ring.derive(record_id(), b"tenant-a", t2).unwrap().kid,
        third_kid
    );
    assert_ne!(first.kid, second_kid);
    assert_eq!(
        doc.version(&first.kid).unwrap().state,
        VersionState::DecryptOnly
    );
    // The row sealed under the first version is still matched with its key.
    let again = ring
        .derive_with(&first.kid, record_id(), b"tenant-a")
        .unwrap();
    assert_eq!(again.key.expose(), first.key.expose());

    // However long after the wait, a version a row cites is not retired.
    let cited = rotation::RetirementCheck {
        decrypt_only_since: t1,
        remaining: 0,
        citations: 1,
        // The first version keys the asserted ids: its retirement is a split.
        split_asserted_ids: true,
    };
    for now in [
        t1 + rotation::retirement_wait_secs(),
        t1 + LONGEST_AUDIT_RETENTION_SECS,
        t1 + 100 * 365 * DAY,
    ] {
        let err = rotation::retire(&mut doc, &first.kid, cited, now, &sink).unwrap_err();
        assert!(err.to_string().contains("never destroyed"), "{err}");
    }
    assert_eq!(
        doc.version(&first.kid).unwrap().state,
        VersionState::DecryptOnly
    );
    let ring = load(&doc).await;
    let after = ring
        .derive_with(&first.kid, record_id(), b"tenant-a")
        .unwrap();
    assert_eq!(after.key.expose(), first.key.expose());
}

#[tokio::test]
async fn a_cited_record_id_version_survives_the_retention_sweep() {
    let sink = MemorySink::new();
    let b = local();
    let mut doc = rotation::init(&b, b.key_ref(), 0, &sink).await.unwrap();
    let old = load(&doc)
        .await
        .derive(record_id(), b"tenant-a", 0)
        .unwrap();
    // Rows under the first version: tenant-a keeps its rows for the longest
    // retention there is, tenant-k sets none and keeps them for ever.
    let rows = vec![
        ChainRow {
            tenant: "tenant-a",
            kid: old.kid.clone(),
            written_at: 0,
        },
        ChainRow {
            tenant: "tenant-a",
            kid: old.kid.clone(),
            written_at: 5,
        },
        ChainRow {
            tenant: "tenant-k",
            kid: old.kid.clone(),
            written_at: 5,
        },
    ];
    let (_, since) = rotate(&mut doc, 10, &sink).await;
    let longest = |t: &str| (t == "tenant-a").then_some(LONGEST_AUDIT_RETENTION_SECS);

    // Sweeps over ten years and more: while one retained row cites the
    // version, its retirement is refused and its key still derives.
    let mut rows = rows;
    for now in [
        since + rotation::retirement_wait_secs(),
        LONGEST_AUDIT_RETENTION_SECS - 1,
        LONGEST_AUDIT_RETENTION_SECS + 5,
        50 * 365 * DAY,
    ] {
        rows = sweep(rows, now, longest);
        let check = rotation::RetirementCheck {
            decrypt_only_since: since,
            remaining: 0,
            citations: citations(&rows, &old.kid),
            // The first version keys the asserted ids: its retirement is a split.
            split_asserted_ids: true,
        };
        assert!(check.citations > 0, "tenant-k keeps its row for ever");
        let err = rotation::retire(&mut doc, &old.kid, check, now, &sink).unwrap_err();
        assert!(err.to_string().contains("cite"), "{err}");
        let ring = load(&doc).await;
        let key = ring
            .derive_with(&old.kid, record_id(), b"tenant-a")
            .unwrap();
        assert_eq!(key.key.expose(), old.key.expose());
    }
    // tenant-a's rows are gone after its retention; tenant-k's remains.
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].tenant, "tenant-k");

    // Once the last citing row is gone (tenant-k deleted, its rows with it),
    // the version retires and its root is destroyed.
    let now = 60 * 365 * DAY;
    rows.retain(|r| r.tenant != "tenant-k");
    let check = rotation::RetirementCheck {
        decrypt_only_since: since,
        remaining: 0,
        citations: citations(&rows, &old.kid),
        // The first version keys the asserted ids: its retirement is a split.
        split_asserted_ids: true,
    };
    rotation::retire(&mut doc, &old.kid, check, now, &sink).unwrap();
    assert_eq!(doc.version(&old.kid).unwrap().state, VersionState::Retired);
    assert!(matches!(
        load(&doc)
            .await
            .derive_with(&old.kid, record_id(), b"tenant-a"),
        Err(KeyringError::RetiredKid(_))
    ));
}
