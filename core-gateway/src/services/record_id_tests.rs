// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// The outcome basis fixture's published test key (never a tenant's).
const FIXTURE_KID: &str = "kr-000000000001";
const SECOND_KID: &str = "kr-000000000002";

fn fixture_key() -> RecordIdKey {
    let mut k = [0u8; 32];
    for (i, b) in k.iter_mut().enumerate() {
        *b = i as u8;
    }
    RecordIdKey::new(FIXTURE_KID, k).unwrap()
}

fn second_key() -> RecordIdKey {
    let mut k = [0u8; 32];
    for (i, b) in k.iter_mut().enumerate() {
        *b = 32 + i as u8;
    }
    RecordIdKey::new(SECOND_KID, k).unwrap()
}

fn both() -> FixedRecordIdKeys {
    FixedRecordIdKeys::new(vec![fixture_key(), second_key()], SECOND_KID)
}

#[test]
fn the_documented_hashes_are_reproduced() {
    let k = fixture_key();
    assert_eq!(
        seal_record(&k, "default", "application", "APP-20261118-0001").as_str(),
        "rid1:kr-000000000001:d9f22b621a734e223eaaccbd19c2a4530084e13991cfba78587f0a0eb38d260f"
    );
    assert_eq!(
        seal_record(&k, "default", "case", "emea:C0001").as_str(),
        "rid1:kr-000000000001:50aca3b70cb7e2fc0b62defc0aa375c4c68984400356b441640058e9234c0a13"
    );
    assert_eq!(
        seal_raw(
            &k,
            "default",
            "record=application:APP-20261118-0001@14; as_of=2026-11-18T10:02:11Z; ruleset=fc-rules@2026.11.3"
        ),
        "rraw1:kr-000000000001:582a71ab5cc9a80144b9735dffe7660dba7ab413f4af53749bb5485b8a9fb91e"
    );
}

#[test]
fn the_tenant_the_kind_and_the_domain_separate_hashes() {
    let k = fixture_key();
    let base = seal_record(&k, "default", "application", "X1");
    assert_ne!(base, seal_record(&k, "t2", "application", "X1"));
    assert_ne!(base, seal_record(&k, "default", "case", "X1"));
    assert_ne!(base, seal_record(&k, "default", "application", "x1"));
    // The framing: moving the boundary between kind and id changes the MAC.
    assert_ne!(
        seal_record(&k, "default", "ab", "c"),
        seal_record(&k, "default", "a", "bc")
    );
    // A raw text and a record never share a MAC (different domain and prefix).
    let raw = seal_raw(&k, "default", "X1");
    assert!(raw.starts_with("rraw1:kr-000000000001:"));
    assert_ne!(raw[6..], base.as_str()[5..]);
    // Another version's key, another hash, named by that version.
    let other = seal_record(&second_key(), "default", "application", "X1");
    assert_ne!(other, base);
    assert_eq!(other.kid(), SECOND_KID);
}

#[test]
fn key_ids_are_read_from_both_forms_and_nothing_else() {
    let k = fixture_key();
    let rid = seal_record(&k, "default", "application", "X1");
    assert_eq!(key_kid(rid.as_str()), Some(FIXTURE_KID));
    assert_eq!(key_kid(&seal_raw(&k, "default", "r")), Some(FIXTURE_KID));
    let hex = "a".repeat(64);
    assert_eq!(
        key_kid(&format!("rid1:boot-4f112d0d1e5:{hex}")),
        Some("boot-4f112d0d1e5")
    );
    for bad in [
        format!("rid1:k1:{hex}"),
        format!("rid1:KR-1:{hex}"),
        format!("rid1:kr-000000000001:{}", "A".repeat(64)),
        format!("rid1:kr-000000000001:{}", "a".repeat(63)),
        format!("rid2:kr-000000000001:{hex}"),
        format!("rid1::{hex}"),
        format!("rid1:k{}:{hex}", "0".repeat(48)),
        format!("rid1:kr-000000000001:{hex}:x"),
        "rid1:kr-000000000001".to_string(),
        String::new(),
    ] {
        assert_eq!(key_kid(&bad), None, "{bad}");
        assert!(SealedRecordId::parse(&bad).is_none(), "{bad}");
    }
    // A raw digest is not a sealed record id.
    assert!(SealedRecordId::parse(&seal_raw(&k, "default", "r")).is_none());
}

#[test]
fn matches_recomputes_under_the_sealed_values_own_version() {
    let keys = both();
    let old = seal_record(&fixture_key(), "default", "application", "APP-1");
    let new = seal_record(&second_key(), "default", "application", "APP-1");
    for sealed in [&old, &new] {
        assert_eq!(
            matches(&keys, "default", "application", "APP-1", sealed),
            MatchResult::Match
        );
        assert_eq!(
            matches(&keys, "default", "application", "APP-2", sealed),
            MatchResult::NoMatch
        );
        assert_eq!(
            matches(&keys, "default", "case", "APP-1", sealed),
            MatchResult::NoMatch
        );
        assert_eq!(
            matches(&keys, "t2", "application", "APP-1", sealed),
            MatchResult::NoMatch
        );
    }
}

#[test]
fn a_version_the_keys_lack_is_unavailable_never_another_key() {
    let only_old = FixedRecordIdKeys::new(vec![fixture_key()], FIXTURE_KID);
    let new = seal_record(&second_key(), "default", "application", "APP-1");
    assert_eq!(
        matches(&only_old, "default", "application", "APP-1", &new),
        MatchResult::KeyUnavailable
    );
    assert!(only_old.key("default", SECOND_KID).is_err());
    assert!(UnavailableRecordIdKeys.current("default", 0).is_err());
}

#[test]
fn a_key_id_outside_the_keyring_grammar_is_no_key() {
    for kid in [
        "k1",
        "",
        "KR-1",
        "1kr",
        "kr_1",
        &format!("k{}", "0".repeat(48)),
    ] {
        assert_eq!(
            RecordIdKey::new(kid, [7; 32]).unwrap_err(),
            KeyUnavailable::KidNotCarriable,
            "{kid}"
        );
    }
    assert!(RecordIdKey::new("boot-4f112d0d1e5", [7; 32]).is_ok());
}

#[test]
fn a_key_never_prints() {
    let shown = format!("{:?}", RecordIdKey::new(FIXTURE_KID, [7; 32]).unwrap());
    assert_eq!(shown, "RecordIdKey(kr-000000000001, ..)");
}

/// A fresh installation's keyring has only its bootstrap version: it seals
/// under it, per tenant, and the same version recomputes.
#[test]
fn the_installation_keyring_seals_under_its_bootstrap_version() {
    let encryption = crate::services::encryption::EncryptionService::new("a-master-secret");
    let keys = KeyringRecordIdKeys::new(&encryption);
    let now = brutor_keyring::now();
    let a = keys.current("tenant-a", now).unwrap();
    assert!(a.kid().starts_with("boot-"), "{}", a.kid());
    let b = keys.current("tenant-b", now).unwrap();
    let sa = seal_record(&a, "tenant-a", "application", "APP-1");
    let sb = seal_record(&b, "tenant-b", "application", "APP-1");
    assert_ne!(
        sa.as_str()[sa.as_str().rfind(':').unwrap()..],
        sb.as_str()[sb.as_str().rfind(':').unwrap()..]
    );
    // Cached or not, the same version and tenant give the same key.
    let again = keys.key("tenant-a", a.kid()).unwrap();
    assert_eq!(seal_record(&again, "tenant-a", "application", "APP-1"), sa);
    assert_eq!(
        matches(&keys, "tenant-a", "application", "APP-1", &sa),
        MatchResult::Match
    );
    // An unknown version is unavailable, never another key.
    assert!(matches!(
        keys.key("tenant-a", "kr-0123456789ab"),
        Err(KeyUnavailable::Unavailable(_))
    ));
}

/// The installation keyring's key is its `record-id` purpose's, not another
/// purpose's (`record-ref` keys data-scope references).
#[test]
fn the_installation_key_is_the_record_id_purpose() {
    let encryption = crate::services::encryption::EncryptionService::new("a-master-secret");
    let keys = KeyringRecordIdKeys::new(&encryption);
    let k = keys.current("tenant-a", brutor_keyring::now()).unwrap();
    let want = encryption
        .derive_with(k.kid(), brutor_keyring::Purpose::RecordId, b"tenant-a")
        .unwrap();
    let other = encryption
        .derive_with(k.kid(), brutor_keyring::Purpose::RecordRef, b"tenant-a")
        .unwrap();
    assert_eq!(k.key.as_ref(), want.key.expose());
    assert_ne!(k.key.as_ref(), other.key.expose());
}

#[test]
fn the_alert_is_due_once_per_tenant_within_the_hour() {
    let tenant = format!("alert-test-{}", ulid::Ulid::new());
    assert!(alert_due(&tenant));
    assert!(!alert_due(&tenant));
    assert!(alert_due(&format!("{tenant}-other")));
    let alert = key_unavailable_alert(&tenant, &KeyUnavailable::KidNotCarriable);
    assert_eq!(alert.severity, Severity::Critical);
    assert_eq!(alert.error_code.as_deref(), Some(KEY_UNAVAILABLE_ALERT));
    assert_eq!(alert.tenant_id.as_deref(), Some(tenant.as_str()));
}

#[test]
fn the_wire_constants() {
    assert_eq!(
        (
            RECORD_ID_HMAC_DOMAIN,
            RAW_HMAC_DOMAIN,
            RECORD_ID_HMAC_PREFIX,
            RAW_HMAC_PREFIX,
            KEY_PURPOSE_RECORD_ID
        ),
        (
            "brutor-record-id/1",
            "brutor-outcome-basis-raw/1",
            "rid1",
            "rraw1",
            "record_id"
        )
    );
}
