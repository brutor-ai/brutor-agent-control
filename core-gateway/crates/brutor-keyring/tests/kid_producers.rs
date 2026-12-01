// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Every key id the keyring makes fits [`MAX_KID_LEN`] and the key-id
//! grammar: a run handle carries the key id it was sealed under, and its
//! grammar has room for no longer one. The producers are the bootstrap
//! version (as the local backend derives it, as the bootstrap keyring holds
//! it, and as a document started from it records it) and a rotation's new
//! version (as `new_kid` draws it, and as `init` and `stage` record it),
//! each over many master secrets or draws, and the published vectors.

use brutor_keyring::document::{BOOTSTRAP_KID_PREFIX, valid_kid};
use brutor_keyring::{Keyring, LocalBackend, MAX_KID_LEN, MemorySink, rotation};
use serde_json::Value;

fn master(i: usize) -> Vec<u8> {
    format!("kid-producer-master-secret-{i:04}-0123456789").into_bytes()
}

fn published_kids(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::Object(map) => {
            for (name, item) in map {
                match item {
                    Value::String(kid) if name.ends_with("kid") => out.push(kid.clone()),
                    other => published_kids(other, out),
                }
            }
        }
        Value::Array(items) => items.iter().for_each(|item| published_kids(item, out)),
        _ => {}
    }
}

#[tokio::test]
async fn every_key_id_the_keyring_makes_fits_a_run_handle() {
    let sink = MemorySink::new();
    let mut kids: Vec<(String, String)> = Vec::new();
    let mut boots: Vec<String> = Vec::new();
    let mut refused: Vec<String> = Vec::new();
    for i in 0..256 {
        let local = LocalBackend::new(&master(i)).unwrap();
        let derived = local.bootstrap_version().unwrap().kid;
        let held = Keyring::bootstrap(&local)
            .unwrap()
            .encrypting_kid(0)
            .to_owned();
        boots.extend([derived.clone(), held.clone()]);
        kids.push((format!("bootstrap_version[{i}]"), derived));
        kids.push((format!("Keyring::bootstrap[{i}]"), held));
        if i < 16 {
            match rotation::init_from_bootstrap(&local, &local, local.key_ref(), 100, 60, &sink)
                .await
            {
                Ok(started) => kids.extend(
                    started
                        .versions
                        .iter()
                        .map(|v| (format!("init_from_bootstrap[{i}]"), v.kid.clone())),
                ),
                Err(e) => refused.push(format!("init_from_bootstrap[{i}]: {e}")),
            }
            match rotation::init(&local, local.key_ref(), 100, &sink).await {
                Ok(mut doc) => {
                    match rotation::stage(&mut doc, &local, local.key_ref(), 101, 60, &sink).await {
                        Ok(staged) => kids.push((format!("stage[{i}]"), staged)),
                        Err(e) => refused.push(format!("stage[{i}]: {e}")),
                    }
                    kids.extend(
                        doc.versions
                            .iter()
                            .map(|v| (format!("init[{i}]"), v.kid.clone())),
                    );
                }
                Err(e) => refused.push(format!("init[{i}]: {e}")),
            }
        }
    }
    for i in 0..1024 {
        kids.push((format!("new_kid[{i}]"), rotation::new_kid().unwrap()));
    }
    let vectors: Value = serde_json::from_str(include_str!("../vectors/keyring-v2.json")).unwrap();
    let mut published = Vec::new();
    published_kids(&vectors, &mut published);
    assert!(!published.is_empty());
    for (i, kid) in published.into_iter().enumerate() {
        kids.push((format!("vectors[{i}]"), kid));
    }

    let off: Vec<_> = kids
        .iter()
        .filter(|(_, kid)| kid.len() > MAX_KID_LEN || !valid_kid(kid))
        .collect();
    assert!(
        off.is_empty() && refused.is_empty(),
        "key ids over {MAX_KID_LEN} characters or off the grammar: {off:?}; \
         producers that refused their own key id: {refused:?}"
    );
    for kid in &boots {
        assert!(kid.starts_with(BOOTSTRAP_KID_PREFIX), "{kid}");
        assert_eq!(kid.len(), MAX_KID_LEN, "{kid}");
    }
}
