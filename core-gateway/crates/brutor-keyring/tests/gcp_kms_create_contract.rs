// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Cloud KMS creating, using and retiring a signing key (a tenant's evidence
//! key), against a server that answers as the Cloud KMS v1 REST API does:
//! `cryptoKeys.create` (`?cryptoKeyId=`, 409 for an id that exists), a
//! first version that is `PENDING_GENERATION` before it is `ENABLED`,
//! `getPublicKey` (PEM and its CRC32C), `asymmetricSign` (checksums both
//! ways) and `cryptoKeyVersions.patch` (`updateMask=state`). Cloud KMS has
//! no emulator; the live-cloud scenario runs the same calls against Cloud
//! KMS itself.

#![cfg(feature = "gcp-kms")]

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P256_SHA256_FIXED, EcdsaKeyPair, Ed25519KeyPair,
    KeyPair as _, UnparsedPublicKey,
};
use axum::Json;
use axum::Router;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use brutor_keyring::KeyBackend;
use brutor_keyring::providers::crc32c::crc32c;
use brutor_keyring::providers::{self, Connect, gcp_kms::GcpKms};
use brutor_keyring::signing::{NewSigningKey, SigningAlgorithm, ed25519_spki, p256_spki};
use serde_json::{Value, json};

const RING: &str = "projects/p/locations/europe-west1/keyRings/brutor";
const TOKEN: &str = "contract-access-token";

enum Pair {
    P256(EcdsaKeyPair),
    Ed(Ed25519KeyPair),
}

struct Version {
    pair: Pair,
    state: String,
    polls: u32,
}

#[derive(Default)]
struct Mock {
    versions: HashMap<String, Version>,
    labels: HashMap<String, Value>,
    levels: HashMap<String, String>,
}

type Shared = Arc<Mutex<Mock>>;

fn err(status: u16, why: &str) -> Response {
    (
        StatusCode::from_u16(status).unwrap(),
        Json(json!({"error": {"code": status, "message": why}})),
    )
        .into_response()
}

fn pem(der: &[u8]) -> String {
    let b = STANDARD.encode(der);
    let lines: Vec<&str> = b
        .as_bytes()
        .chunks(64)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect();
    format!(
        "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
        lines.join("\n")
    )
}

fn spki(pair: &Pair) -> Vec<u8> {
    match pair {
        Pair::P256(k) => p256_spki(k.public_key().as_ref()).unwrap(),
        Pair::Ed(k) => ed25519_spki(k.public_key().as_ref()).unwrap(),
    }
}

async fn api(
    State(m): State<Shared>,
    Path(rest): Path<String>,
    Query(q): Query<HashMap<String, String>>,
    method: axum::http::Method,
    headers: axum::http::HeaderMap,
    body: Option<Json<Value>>,
) -> Response {
    if headers.get("authorization").and_then(|v| v.to_str().ok())
        != Some(&format!("Bearer {TOKEN}"))
    {
        return err(401, "Request had invalid authentication credentials.");
    }
    let mut m = m.lock().unwrap();
    let (name, verb) = match rest.split_once(':') {
        Some((n, v)) => (n.to_owned(), Some(v.to_owned())),
        None => (rest.clone(), None),
    };
    // The keyring key (its protection level is what created keys get).
    if name == format!("{RING}/cryptoKeys/root") && verb.is_none() {
        return Json(json!({"name": name, "purpose": "ENCRYPT_DECRYPT",
            "primary": {"state": "ENABLED", "protectionLevel": "HSM"}}))
        .into_response();
    }
    if name == format!("{RING}/cryptoKeys") && method == axum::http::Method::POST {
        let Some(id) = q.get("cryptoKeyId") else {
            return err(400, "cryptoKeyId is required");
        };
        let key = format!("{RING}/cryptoKeys/{id}");
        let version = format!("{key}/cryptoKeyVersions/1");
        if m.versions.contains_key(&version) {
            return err(409, &format!("CryptoKey {key} already exists."));
        }
        let Some(Json(b)) = body else {
            return err(400, "no body");
        };
        if b["purpose"] != "ASYMMETRIC_SIGN" {
            return err(400, "purpose");
        }
        let rng = SystemRandom::new();
        let pair = match b["versionTemplate"]["algorithm"].as_str() {
            Some("EC_SIGN_P256_SHA256") => {
                let pkcs8 =
                    EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
                Pair::P256(
                    EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref())
                        .unwrap(),
                )
            }
            Some("EC_SIGN_ED25519") => Pair::Ed(Ed25519KeyPair::generate().unwrap()),
            _ => return err(400, "algorithm"),
        };
        m.labels.insert(key.clone(), b["labels"].clone());
        m.levels.insert(
            key.clone(),
            b["versionTemplate"]["protectionLevel"]
                .as_str()
                .unwrap_or("")
                .to_owned(),
        );
        m.versions.insert(
            version,
            Version {
                pair,
                state: "PENDING_GENERATION".into(),
                polls: 0,
            },
        );
        return Json(json!({"name": key, "purpose": "ASYMMETRIC_SIGN"})).into_response();
    }
    let (version, tail) = match name.strip_suffix("/publicKey") {
        Some(v) => (v.to_owned(), Some("publicKey")),
        None => (name.clone(), None),
    };
    let Some(v) = m.versions.get_mut(&version) else {
        return err(404, "CryptoKeyVersion not found.");
    };
    if method == axum::http::Method::PATCH {
        if q.get("updateMask").map(String::as_str) != Some("state") {
            return err(400, "updateMask");
        }
        let Some(Json(b)) = body else {
            return err(400, "no body");
        };
        v.state = b["state"].as_str().unwrap_or("").to_owned();
        return Json(json!({"name": version, "state": v.state})).into_response();
    }
    match (verb.as_deref(), tail) {
        (None, None) => {
            // The first read still finds the version being generated.
            v.polls += 1;
            if v.state == "PENDING_GENERATION" && v.polls > 1 {
                v.state = "ENABLED".into();
            }
            Json(json!({"name": version, "state": v.state})).into_response()
        }
        (None, Some(_)) => {
            if v.state == "PENDING_GENERATION" {
                return err(400, "The key version is not enabled.");
            }
            let p = pem(&spki(&v.pair));
            let algorithm = match v.pair {
                Pair::P256(_) => "EC_SIGN_P256_SHA256",
                Pair::Ed(_) => "EC_SIGN_ED25519",
            };
            Json(
                json!({"pem": p, "pemCrc32c": crc32c(p.as_bytes()).to_string(),
                "algorithm": algorithm, "name": version}),
            )
            .into_response()
        }
        (Some("asymmetricSign"), None) => {
            if v.state != "ENABLED" {
                return err(
                    400,
                    &format!("{version} is not enabled, current state is: {}.", v.state),
                );
            }
            let Some(Json(b)) = body else {
                return err(400, "no body");
            };
            let sig = match &v.pair {
                Pair::P256(k) => {
                    // An ECDSA signature over a digest: sign the digest's
                    // preimage is impossible, so the mock signs the digest
                    // as its own message and the test verifies that form.
                    let digest = STANDARD
                        .decode(b["digest"]["sha256"].as_str().unwrap())
                        .unwrap();
                    if b["digestCrc32c"].as_str() != Some(&crc32c(&digest).to_string()) {
                        return err(400, "digestCrc32c");
                    }
                    k.sign(&SystemRandom::new(), &digest)
                        .unwrap()
                        .as_ref()
                        .to_vec()
                }
                Pair::Ed(k) => {
                    let data = STANDARD.decode(b["data"].as_str().unwrap()).unwrap();
                    if b["dataCrc32c"].as_str() != Some(&crc32c(&data).to_string()) {
                        return err(400, "dataCrc32c");
                    }
                    k.sign(&data).as_ref().to_vec()
                }
            };
            let verified = match v.pair {
                Pair::P256(_) => "verifiedDigestCrc32c",
                Pair::Ed(_) => "verifiedDataCrc32c",
            };
            Json(json!({"signature": STANDARD.encode(&sig),
                "signatureCrc32c": crc32c(&sig).to_string(), verified: true, "name": version}))
            .into_response()
        }
        _ => err(400, "unknown method"),
    }
}

async fn serve() -> (String, Shared) {
    let state: Shared = Arc::default();
    let app = Router::new()
        .route("/kms/v1/{*rest}", get(api).post(api).patch(api))
        .with_state(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (format!("http://{addr}"), state)
}

fn backend(base: &str) -> Arc<dyn KeyBackend> {
    let settings = providers::GcpKmsSettings {
        key: format!("{RING}/cryptoKeys/root"),
        endpoint: format!("{base}/kms"),
        credentials_file: None,
        previous: vec![],
    };
    Arc::new(GcpKms::with_fixed_token(settings, &Connect::default(), TOKEN).unwrap())
}

fn spec(name: &str, algorithm: SigningAlgorithm) -> NewSigningKey {
    NewSigningKey {
        name: name.into(),
        algorithm,
        description: "a tenant evidence key".into(),
        labels: vec![("brutor-purpose".into(), "evidence".into())],
    }
}

#[tokio::test]
async fn cloud_kms_creates_a_p256_key_on_the_key_ring_and_disables_it() {
    let (base, state) = serve().await;
    let b = backend(&base);
    let creator = b.creator().expect("Cloud KMS creates keys");
    assert_eq!(creator.location(), format!("Cloud KMS key ring {RING}"));
    let public = creator
        .create_signing_key(&spec(
            "brutor-evidence-a",
            SigningAlgorithm::EcdsaP256Sha256,
        ))
        .await
        .unwrap();
    let key = format!("{RING}/cryptoKeys/brutor-evidence-a");
    assert_eq!(public.key_ref, format!("{key}/cryptoKeyVersions/1"));
    assert_eq!(public.algorithm, SigningAlgorithm::EcdsaP256Sha256);
    {
        let m = state.lock().unwrap();
        assert_eq!(m.labels[&key], json!({"brutor-purpose": "evidence"}));
        assert_eq!(m.levels[&key], "HSM", "the keyring key's protection");
        assert!(
            m.versions[&public.key_ref].polls >= 2,
            "waited for generation"
        );
    }
    // It signs (the mock signs the digest itself; see `api`).
    let message = b"a tenant statement";
    let sig = b
        .signer()
        .unwrap()
        .sign(&public.key_ref, SigningAlgorithm::EcdsaP256Sha256, message)
        .await
        .unwrap();
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, message);
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &public.spki_der[26..])
        .verify(digest.as_ref(), &sig)
        .unwrap();
    // A second key of the id is refused (409).
    let again = creator
        .create_signing_key(&spec(
            "brutor-evidence-a",
            SigningAlgorithm::EcdsaP256Sha256,
        ))
        .await;
    assert!(again.is_err());
    // Retired: disabled, and it signs nothing more.
    creator.retire_signing_key(&public.key_ref).await.unwrap();
    assert_eq!(
        state.lock().unwrap().versions[&public.key_ref].state,
        "DISABLED"
    );
    assert!(
        b.signer()
            .unwrap()
            .sign(&public.key_ref, SigningAlgorithm::EcdsaP256Sha256, message)
            .await
            .is_err()
    );
    assert!(
        creator.retire_signing_key(&key).await.is_err(),
        "a CryptoKey is no version"
    );
}

#[tokio::test]
async fn cloud_kms_creates_an_ed25519_key_that_signs_cose() {
    let (base, _state) = serve().await;
    let b = backend(&base);
    let public = b
        .creator()
        .unwrap()
        .create_signing_key(&spec("brutor-evidence-ed", SigningAlgorithm::Ed25519))
        .await
        .unwrap();
    assert_eq!(public.algorithm, SigningAlgorithm::Ed25519);
    #[cfg(feature = "cose")]
    {
        use brutor_cose::key::CoseSigner as _;
        let key = brutor_keyring::cose::CoseKey::connect(b.clone(), &public.key_ref)
            .await
            .unwrap();
        assert_eq!(key.public_key().jose_alg(), "EdDSA");
        let s = brutor_cose::sign1::sign(vec![], vec![], Some(&[1u8; 32]), &key)
            .await
            .unwrap();
        s.verify(key.public_key(), None).unwrap();
    }
    let bad = b
        .creator()
        .unwrap()
        .create_signing_key(&spec("Bad Name", SigningAlgorithm::Ed25519))
        .await;
    assert!(bad.is_err());
}
