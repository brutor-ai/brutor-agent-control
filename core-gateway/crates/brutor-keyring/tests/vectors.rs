// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The published vectors (`vectors/keyring-v2.json`): a keyring document
//! wrapped by the local backend (format `brutor-keyring/2`, with a retired
//! version whose root is destroyed), an envelope of each sealing purpose, a
//! key of each deriving purpose, and row contexts with an envelope bound to
//! each, the gateway's call-chain signatures under a tenant's call-chain key,
//! and the asserted run and session ids' key of a few tenants under the
//! keying version (`asserted-id`, which does not rotate), all from fixed
//! inputs. Every other
//! implementation of the keyring (the control plane's) must reproduce them
//! byte for byte; this test pins the Rust one to them.
//!
//! To regenerate after a deliberate format change (a new format version,
//! never an edit of `bk1`): `cargo test -p brutor-keyring --test vectors --
//! --ignored write_the_vectors`.

use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use brutor_keyring::envelope::{self, EnvelopeRandomness};
use brutor_keyring::keyring::{check_value, root_aad};
use brutor_keyring::{
    Backends, Keyring, KeyringDocument, LocalBackend, MemorySink, Purpose, PurposeKind,
    RootProtection, SecretKey, VersionRecord, VersionState, document::FORMAT,
};
use serde_json::{Value, json};

const PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/vectors/keyring-v2.json");

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn fixed(byte: u8) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = byte.wrapping_add(i as u8);
    }
    out
}

/// A call chain of the vectors: root, parent, depth, actor, subject,
/// presenter, expiry.
type ChainCase = (
    &'static str,
    &'static str,
    u32,
    Option<&'static str>,
    Option<&'static str>,
    Option<&'static str>,
    i64,
);

async fn compute() -> Value {
    let master = b"keyring-vector-master-secret-do-not-use-0001";
    let local = LocalBackend::new(master).unwrap();
    let kid = "kr-0123456789ab";
    let root = SecretKey::from_bytes(fixed(0x10));
    let salt = fixed(0x40);
    let wrapped = local
        .wrap_deterministic(fixed(0x70), [0x0a; 12], root.expose(), &root_aad(kid))
        .unwrap();
    let boot = local.bootstrap_version().unwrap();
    let doc = KeyringDocument {
        format: FORMAT.into(),
        versions: vec![
            VersionRecord {
                kid: boot.kid.clone(),
                state: VersionState::DecryptOnly,
                created_at: 0,
                activate_at: None,
                retired_at: None,
                salt: boot.salt.to_vec(),
                check: check_value(&boot.kid, &boot.root).to_vec(),
                root: RootProtection::Bootstrap {
                    key_ref: local.key_ref().into(),
                },
            },
            VersionRecord {
                kid: "kr-00000000dead".into(),
                state: VersionState::Retired,
                created_at: 1_700_000_000,
                activate_at: None,
                retired_at: Some(1_760_000_000),
                salt: fixed(0x50).to_vec(),
                check: fixed(0x60)[..16].to_vec(),
                root: RootProtection::Destroyed {
                    key_ref: local.key_ref().into(),
                },
            },
            VersionRecord {
                kid: kid.into(),
                state: VersionState::Active,
                created_at: 1_763_600_000,
                activate_at: None,
                retired_at: None,
                salt: salt.to_vec(),
                check: check_value(kid, &root).to_vec(),
                root: RootProtection::Wrapped { wrapped },
            },
        ],
    };
    let sink = MemorySink::new();
    let ring = Keyring::load(
        &doc,
        &Backends::new().with(Arc::new(LocalBackend::new(master).unwrap())),
        "vectors",
        &sink,
    )
    .await
    .unwrap();

    let mut envelopes = Vec::new();
    let mut derived = Vec::new();
    for purpose in Purpose::ALL {
        match purpose.kind() {
            PurposeKind::Seal => {
                let context = format!("table.column:{}", purpose.code());
                let randomness = EnvelopeRandomness {
                    dek: SecretKey::from_bytes(fixed(purpose.code())),
                    wrap_nonce: [purpose.code(); 12],
                    value_nonce: [purpose.code().wrapping_add(0x80); 12],
                };
                let plaintext = format!("the {} value", purpose.label());
                let token = envelope::seal_deterministic(
                    &ring,
                    purpose,
                    context.as_bytes(),
                    plaintext.as_bytes(),
                    0,
                    &randomness,
                )
                .unwrap();
                envelopes.push(json!({
                    "purpose": purpose.label(),
                    "code": purpose.code(),
                    "context": context,
                    "plaintext": plaintext,
                    "dek_hex": hex(randomness.dek.expose()),
                    "wrap_nonce_hex": hex(&randomness.wrap_nonce),
                    "value_nonce_hex": hex(&randomness.value_nonce),
                    "envelope": token,
                }));
            }
            PurposeKind::Derive => {
                for context in ["", "tenant-a"] {
                    // A purpose that does not rotate comes from the keying
                    // version (here the bootstrap version, the oldest that
                    // decrypts), never from the encrypting one.
                    let key = if purpose.rotates() {
                        ring.derive(purpose, context.as_bytes(), 0).unwrap()
                    } else {
                        ring.derive_stable(purpose, context.as_bytes()).unwrap()
                    };
                    let boot_key = ring
                        .derive_with(&boot.kid, purpose, context.as_bytes())
                        .unwrap();
                    derived.push(json!({
                        "purpose": purpose.label(),
                        "context": context,
                        "kid": key.kid,
                        "derived_hex": hex(key.key.expose()),
                        "bootstrap_kid": boot_key.kid,
                        "bootstrap_derived_hex": hex(boot_key.key.expose()),
                    }));
                }
            }
        }
    }
    // The keyed PII placeholders the gateway writes with the
    // `pii-placeholder` key of a tenant: `[REDACTED-<CAT>:<kid>:<hex>]`, the
    // first 10 bytes of HMAC-SHA256(key, label 0 category 0 canonical value).
    let placeholder_key = ring
        .derive(Purpose::PiiPlaceholder, b"tenant-a", 0)
        .unwrap();
    let mut pii_placeholders = Vec::new();
    for (category, value) in [
        ("email", "Jane.Doe@Example.com"),
        ("email", " jane.doe@example.com "),
        ("phone", "+1 (415) 555-0100"),
        ("ssn", "123-45-6789"),
    ] {
        let canonical: String = match category {
            "email" => value
                .trim_matches(|c: char| c.is_ascii_whitespace())
                .to_ascii_lowercase(),
            "phone" => value
                .chars()
                .filter(|c| c.is_ascii_digit() || *c == '+')
                .collect(),
            _ => value.to_owned(),
        };
        let mut message = b"brutor-pii-placeholder/v1\0".to_vec();
        message.extend_from_slice(category.as_bytes());
        message.push(0);
        message.extend_from_slice(canonical.as_bytes());
        let mac = aws_lc_rs::hmac::sign(
            &aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, placeholder_key.key.expose()),
            &message,
        );
        pii_placeholders.push(json!({
            "purpose": Purpose::PiiPlaceholder.label(),
            "context": "tenant-a",
            "category": category,
            "value": value,
            "canonical": canonical,
            "placeholder": format!(
                "[REDACTED-{}:{}:{}]",
                category.to_ascii_uppercase(),
                placeholder_key.kid,
                hex(&mac.as_ref()[..10])
            ),
        }));
    }
    let mut rows = Vec::new();
    for (i, (table, column, key, tenant, path)) in [
        (
            "llm_model",
            "api_key",
            "llm-01J0000000000000000000000",
            Some("default"),
            None,
        ),
        (
            "evidence_signing_keys",
            "encrypted_seed",
            "kid-without-tenant",
            None,
            None,
        ),
        ("tenant_admins", "totp_secret", "ta-1", Some(""), None),
        ("ab", "c", "1", Some("t"), None),
        ("a", "bc", "1", Some("t"), None),
        (
            "guardrail_configs",
            "providers",
            "gc-1",
            Some("default"),
            Some("/0/api_key"),
        ),
        (
            "guardrail_configs",
            "providers",
            "gc-1",
            Some("default"),
            Some("/1/api_key"),
        ),
        (
            "guardrail_configs",
            "providers",
            "gc-1",
            Some("default"),
            Some("/2/config/aws_secret_access_key"),
        ),
        (
            "policy_bundles",
            "yaml_content",
            "pb-1",
            Some("default"),
            Some("/guardrails/providers/a~1b/api_key"),
        ),
        ("t", "c", "1", None, Some("")),
    ]
    .into_iter()
    .enumerate()
    {
        let context = brutor_keyring::field_context(table, column, key, tenant, path);
        let randomness = EnvelopeRandomness {
            dek: SecretKey::from_bytes(fixed(0xa0 + i as u8)),
            wrap_nonce: [0xb0 + i as u8; 12],
            value_nonce: [0xc0 + i as u8; 12],
        };
        let plaintext = format!("the secret of {table}.{column} row {key}");
        let token = envelope::seal_deterministic(
            &ring,
            Purpose::AtRest,
            &context,
            plaintext.as_bytes(),
            0,
            &randomness,
        )
        .unwrap();
        rows.push(json!({
            "table": table, "column": column, "key": key, "tenant": tenant, "path": path,
            "context_hex": hex(&context),
            "plaintext": plaintext,
            "dek_hex": hex(randomness.dek.expose()),
            "wrap_nonce_hex": hex(&randomness.wrap_nonce),
            "value_nonce_hex": hex(&randomness.value_nonce),
            "envelope": token,
        }));
    }
    // The gateway's call-chain signature headers (`x-brutor-delegation-sig`,
    // format `v4.<kid>.<expires_at>.<base64url HMAC-SHA256>`) under the
    // `call-chain` key of a tenant (context `call-chain-headers/<len>:<tenant>`),
    // of the active and the bootstrap version. The MAC is over the
    // length-prefixed fields (8-byte big-endian length, then the bytes):
    // "brutor-call-chain", "v4", kid, root, parent, depth, actor, subject,
    // presenter, expires_at (an absent one the empty string).
    let mut call_chains = Vec::new();
    let one = "01HQJ8MYV6RYMHVY9V2YBKFQP4";
    let two = "01HQJ8N3F5W2B6Y0Z7XK4M9TQR";
    let cases: [ChainCase; 3] = [
        (one, one, 0, None, None, Some("api_key:k1"), 1_800_000_600),
        (
            one,
            two,
            2,
            Some("agent-x"),
            Some("user:42"),
            Some("agent:caller"),
            1_800_086_400,
        ),
        (one, two, 1, None, Some("user:42"), None, 1_800_000_060),
    ];
    for (version_kid, tenant) in [
        (kid, "tenant-a"),
        (boot.kid.as_str(), "tenant-a"),
        (kid, "tenant-b"),
    ] {
        let context = format!("call-chain-headers/{}:{tenant}", tenant.len());
        let key = ring
            .derive_with(version_kid, Purpose::CallChain, context.as_bytes())
            .unwrap();
        for (root, parent, depth, actor, subject, presenter, expires_at) in cases {
            let mut message = Vec::new();
            for field in [
                "brutor-call-chain",
                "v4",
                key.kid.as_str(),
                root,
                parent,
                &depth.to_string(),
                actor.unwrap_or(""),
                subject.unwrap_or(""),
                presenter.unwrap_or(""),
                &expires_at.to_string(),
            ] {
                message.extend_from_slice(&(field.len() as u64).to_be_bytes());
                message.extend_from_slice(field.as_bytes());
            }
            let tag = aws_lc_rs::hmac::sign(
                &aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, key.key.expose()),
                &message,
            );
            call_chains.push(json!({
                "purpose": Purpose::CallChain.label(),
                "tenant": tenant,
                "context": context,
                "kid": key.kid,
                "key_hex": hex(key.key.expose()),
                "root": root,
                "parent": parent,
                "depth": depth,
                "actor": actor,
                "subject": subject,
                "presenter": presenter,
                "expires_at": expires_at,
                "signature": format!(
                    "v4.{}.{expires_at}.{}",
                    key.kid,
                    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(tag.as_ref())
                ),
            }));
        }
    }
    // The asserted run and session ids' key of a tenant (`asserted-id`,
    // context `asserted-ids/<len>:<tenant>`, the length in UTF-8 bytes): the
    // keying version's, which a rotation leaves in place. `tenant-é` is 8
    // characters and 9 bytes, so a length in characters does not reproduce it.
    let mut asserted_ids = Vec::new();
    for tenant in ["tenant-a", "tenant-b", "a:b", "tenant-é"] {
        let context = format!("asserted-ids/{}:{tenant}", tenant.len());
        let key = ring
            .derive_stable(Purpose::AssertedId, context.as_bytes())
            .unwrap();
        asserted_ids.push(json!({
            "purpose": Purpose::AssertedId.label(),
            "tenant": tenant,
            "context": context,
            "kid": key.kid,
            "key_hex": hex(key.key.expose()),
        }));
    }
    let overlaps: serde_json::Map<String, Value> = Purpose::ALL
        .iter()
        .map(|p| {
            (
                p.label().to_owned(),
                json!({"min_decrypt_only_secs": p.min_decrypt_only_secs(), "cited": p.cited(), "rotates": p.rotates()}),
            )
        })
        .collect();
    json!({
        "description": "brutor-keyring v2 vectors: reproduce every value byte for byte",
        "call_chain_window_max_secs": brutor_keyring::CALL_CHAIN_WINDOW_MAX_SECS,
        "retirement_wait_secs": brutor_keyring::rotation::retirement_wait_secs(),
        "purposes": overlaps,
        "rows": rows,
        "master": String::from_utf8(master.to_vec()).unwrap(),
        "local_key_ref": local.key_ref(),
        "bootstrap": {"kid": boot.kid, "salt_b64": STANDARD.encode(boot.salt), "root_hex": hex(boot.root.expose())},
        "version": {"kid": kid, "root_hex": hex(root.expose()), "salt_b64": STANDARD.encode(salt),
                    "wrap_salt_hex": hex(&fixed(0x70)), "wrap_nonce_hex": hex(&[0x0a; 12])},
        "document": serde_json::to_value(&doc).unwrap(),
        "envelopes": envelopes,
        "derived": derived,
        "pii_placeholders": pii_placeholders,
        "call_chains": call_chains,
        "keying_kid": ring.keying_kid(),
        "asserted_ids": asserted_ids,
    })
}

#[tokio::test]
async fn the_rust_keyring_reproduces_the_published_vectors() {
    let expected: Value =
        serde_json::from_str(&std::fs::read_to_string(PATH).expect("the vectors file")).unwrap();
    assert_eq!(
        compute().await,
        expected,
        "the keyring no longer reproduces {PATH}"
    );
}

#[tokio::test]
async fn the_published_envelopes_open_and_a_changed_byte_does_not() {
    let expected: Value = serde_json::from_str(&std::fs::read_to_string(PATH).unwrap()).unwrap();
    let doc: KeyringDocument = serde_json::from_value(expected["document"].clone()).unwrap();
    let master = expected["master"].as_str().unwrap().as_bytes();
    let sink = MemorySink::new();
    let ring = Keyring::load(
        &doc,
        &Backends::new().with(Arc::new(LocalBackend::new(master).unwrap())),
        "v",
        &sink,
    )
    .await
    .unwrap();
    for e in expected["envelopes"].as_array().unwrap() {
        let purpose = Purpose::from_label(e["purpose"].as_str().unwrap()).unwrap();
        let token = e["envelope"].as_str().unwrap();
        let context = e["context"].as_str().unwrap().as_bytes();
        let plain = envelope::open(&ring, purpose, context, token).unwrap();
        assert_eq!(
            plain.as_slice(),
            e["plaintext"].as_str().unwrap().as_bytes()
        );
        assert!(envelope::open(&ring, purpose, b"another row", token).is_err());
    }
    let rows = expected["rows"].as_array().unwrap();
    for r in rows {
        let context = hex_decode(r["context_hex"].as_str().unwrap());
        assert_eq!(
            context,
            brutor_keyring::field_context(
                r["table"].as_str().unwrap(),
                r["column"].as_str().unwrap(),
                r["key"].as_str().unwrap(),
                r["tenant"].as_str(),
                r["path"].as_str(),
            ),
            "the context of {r}"
        );
        // Under the context of any other row or place it does not open: two
        // secrets of one document cannot be swapped.
        for other in rows.iter().filter(|o| o["context_hex"] != r["context_hex"]) {
            assert!(
                envelope::open(
                    &ring,
                    Purpose::AtRest,
                    &hex_decode(other["context_hex"].as_str().unwrap()),
                    r["envelope"].as_str().unwrap()
                )
                .is_err()
            );
        }
        let plain = envelope::open(
            &ring,
            Purpose::AtRest,
            &context,
            r["envelope"].as_str().unwrap(),
        )
        .unwrap();
        assert_eq!(
            plain.as_slice(),
            r["plaintext"].as_str().unwrap().as_bytes()
        );
        assert!(
            envelope::open(&ring, Purpose::AtRest, b"", r["envelope"].as_str().unwrap()).is_err()
        );
    }
    // The retired version's root is destroyed: a value under it is refused by name.
    assert!(matches!(
        ring.decrypting("kr-00000000dead"),
        Err(brutor_keyring::KeyringError::RetiredKid(_))
    ));
}

fn hex_decode(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

#[tokio::test]
#[ignore = "writes the vectors file; run only for a deliberate format change"]
async fn write_the_vectors() {
    let text = serde_json::to_string_pretty(&compute().await).unwrap();
    std::fs::write(PATH, text + "\n").unwrap();
}
