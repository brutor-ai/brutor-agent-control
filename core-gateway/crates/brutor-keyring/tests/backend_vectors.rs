// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The provider backends' published vectors (`vectors/backends-v1.json`),
//! which the Control Plane's keyring reads too: the variables every
//! component's registry defines, and the parts of each backend's wire
//! format that are this product's own (the AWS encryption context, the Key
//! Vault bound value and challenge rule, PKCS#11 URIs, CRC32C).

use brutor_keyring::keyring::root_aad;
use brutor_keyring::providers::{self, aws_kms, azure_kv, crc32c::crc32c, uri::Pkcs11Uri};
use serde_json::Value;

fn vectors() -> Value {
    serde_json::from_str(include_str!("../vectors/backends-v1.json")).unwrap()
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn the_variables_are_the_published_ones() {
    let v = vectors();
    let published: Vec<&str> = v["env_names"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| n.as_str().unwrap())
        .collect();
    assert_eq!(published, providers::ENV_NAMES);
    let names: Vec<&str> = v["backend_names"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| n.as_str().unwrap())
        .collect();
    assert_eq!(names, providers::NAMES);
}

#[test]
fn the_root_aad_and_the_aws_context() {
    let v = vectors();
    let aad = root_aad(v["root_aad"]["kid"].as_str().unwrap());
    assert_eq!(aad, hex(v["root_aad"]["aad_hex"].as_str().unwrap()));
    assert_eq!(
        aws_kms::CONTEXT_KEY,
        v["aws_kms"]["context_key"].as_str().unwrap()
    );
    assert_eq!(
        aws_kms::context_value(&aad),
        v["aws_kms"]["context_value"].as_str().unwrap()
    );
}

#[test]
fn the_key_vault_bound_value_and_challenges() {
    let v = vectors();
    let aad = hex(v["root_aad"]["aad_hex"].as_str().unwrap());
    let az = &v["azure_key_vault"];
    let plain = hex(az["plaintext_hex"].as_str().unwrap());
    let bound = azure_kv::bound_value(&plain, &aad);
    assert_eq!(bound, hex(az["bound_value_hex"].as_str().unwrap()));
    assert_eq!(azure_kv::unbind(&bound, &aad), Some(plain));
    for case in az["challenges"].as_array().unwrap() {
        let got = azure_kv::challenge_scope(
            case["challenge"].as_str().unwrap(),
            case["vault_host"].as_str().unwrap(),
        );
        assert_eq!(got.as_deref(), case["scope"].as_str(), "{case}");
    }
}

#[test]
fn pkcs11_uris_and_crc32c() {
    let v = vectors();
    for case in v["pkcs11"]["uris"].as_array().unwrap() {
        let uri = Pkcs11Uri::parse(case["in"].as_str().unwrap()).unwrap();
        assert_eq!(uri.canonical(), case["canonical"].as_str().unwrap());
    }
    for bad in v["pkcs11"]["refused"].as_array().unwrap() {
        assert!(Pkcs11Uri::parse(bad.as_str().unwrap()).is_err(), "{bad}");
    }
    assert_eq!(v["pkcs11"]["iv_len"], providers::pkcs11::IV_LEN);
    assert_eq!(v["pkcs11"]["tag_len"], providers::pkcs11::TAG_LEN);
    assert_eq!(v["pkcs11"]["blob_version"], providers::pkcs11::BLOB_VERSION);
    for case in v["crc32c"].as_array().unwrap() {
        assert_eq!(
            u64::from(crc32c(&hex(case["hex"].as_str().unwrap()))),
            case["crc"].as_u64().unwrap()
        );
    }
}
