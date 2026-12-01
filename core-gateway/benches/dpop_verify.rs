// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! DPoP verification (RFC 9449): the whole proof check of a governed request
//! (rules 1 to 12, the server nonce included) with the replay write on a
//! local Redis when `BENCHMARK_REDIS_URL` names one (else in memory), and the
//! nonce check alone, under one and two keyring versions' keys.

use std::collections::HashSet;
use std::sync::Mutex;

use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _};
use axum::http::HeaderValue;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use brutor_gateway_core::services::dpop::{self, BoundToken, ProofRequest};
use brutor_gateway_core::services::dpop_nonce::{
    self, KeyringNonceKeys, NonceAudience, NonceKey, NonceKeyError, NonceKeys,
};
use brutor_gateway_core::services::dpop_replay::{ReplayCache, ReplayUnavailable};
use brutor_gateway_core::services::encryption::EncryptionService;
use criterion::{Criterion, criterion_group, criterion_main};

const TENANT: &str = "bench";
const BASE: &str = "https://gw.example.com";
const PATH: &str = "/v1/chat/completions";
const TOKEN: &str = "bench-access-token";

struct Memory(Mutex<HashSet<String>>);

#[async_trait::async_trait]
impl ReplayCache for Memory {
    async fn first_use(&self, key: &str, _ttl: u64) -> Result<bool, ReplayUnavailable> {
        Ok(self.0.lock().unwrap().insert(key.to_string()))
    }
}

struct Redis(redis::aio::ConnectionManager);

#[async_trait::async_trait]
impl ReplayCache for Redis {
    async fn first_use(&self, key: &str, ttl: u64) -> Result<bool, ReplayUnavailable> {
        let mut c = self.0.clone();
        let r: Option<String> = redis::cmd("SET")
            .arg(key)
            .arg(1)
            .arg("NX")
            .arg("EX")
            .arg(ttl)
            .query_async(&mut c)
            .await
            .map_err(|e| ReplayUnavailable(e.to_string()))?;
        Ok(r.is_some())
    }
}

/// Two versions' keys: the issuing one and an older one (a rotation's
/// overlap), the nonce made under the older.
struct TwoVersions(KeyringNonceKeys, KeyringNonceKeys);

impl NonceKeys for TwoVersions {
    fn issuing(&self, t: &str, a: NonceAudience, now: i64) -> Result<NonceKey, NonceKeyError> {
        self.0.issuing(t, a, now)
    }
    fn verifying(
        &self,
        t: &str,
        a: NonceAudience,
        now: i64,
    ) -> Result<Vec<NonceKey>, NonceKeyError> {
        let mut keys = self.0.verifying(t, a, now)?;
        keys.extend(self.1.verifying(t, a, now)?);
        Ok(keys)
    }
}

fn proof(pair: &EcdsaKeyPair, jwk: &serde_json::Value, nonce: &str) -> String {
    let header = serde_json::json!({"typ": "dpop+jwt", "alg": "ES256", "jwk": jwk});
    let payload = serde_json::json!({
        "jti": uuid::Uuid::new_v4().to_string(), "htm": "POST",
        "htu": format!("{BASE}{PATH}"), "iat": brutor_time::UtcDateTime::now().unix_seconds(),
        "ath": dpop::access_token_hash(TOKEN), "nonce": nonce,
    });
    let input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap()),
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap())
    );
    let sig = pair
        .sign(&aws_lc_rs::rand::SystemRandom::new(), input.as_bytes())
        .unwrap();
    format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref()))
}

fn dpop_verify(c: &mut Criterion) {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let rng = aws_lc_rs::rand::SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref()).unwrap();
    let point = pair.public_key().as_ref().to_vec();
    let jwk = serde_json::json!({"kty": "EC", "crv": "P-256",
        "x": URL_SAFE_NO_PAD.encode(&point[1..33]), "y": URL_SAFE_NO_PAD.encode(&point[33..65])});
    let jkt = dpop::jwk_thumbprint(jwk.as_object().unwrap()).unwrap();
    let keys = KeyringNonceKeys::new(EncryptionService::new(
        "bench-master-key-of-thirty-two-chars!!",
    ));
    let now = brutor_time::UtcDateTime::now().unix_seconds();
    let nonce = dpop_nonce::issue(&keys, TENANT, NonceAudience::Resource, now).unwrap();
    let replay: Box<dyn ReplayCache> = match std::env::var("BENCHMARK_REDIS_URL") {
        Ok(url) => Box::new(Redis(
            rt.block_on(redis::aio::ConnectionManager::new(
                redis::Client::open(url).unwrap(),
            ))
            .unwrap(),
        )),
        Err(_) => Box::new(Memory(Mutex::new(HashSet::new()))),
    };
    let request = ProofRequest {
        tenant_id: TENANT,
        method: "POST",
        path: PATH,
        htu_base: Some(BASE),
        audience: NonceAudience::Resource,
        bound: Some(BoundToken {
            access_token: TOKEN,
            cnf_jkt: &jkt,
        }),
    };
    c.bench_function("dpop_verify_with_nonce_and_replay", |b| {
        b.iter_batched(
            || HeaderValue::from_str(&proof(&pair, &jwk, &nonce)).unwrap(),
            |value| {
                rt.block_on(dpop::verify_proof_with(
                    &[&value],
                    &request,
                    &keys,
                    replay.as_ref(),
                    brutor_time::UtcDateTime::now().unix_seconds(),
                ))
                .unwrap()
            },
            criterion::BatchSize::SmallInput,
        )
    });
    let nonce_value = serde_json::json!(nonce);
    c.bench_function("dpop_nonce_check", |b| {
        b.iter(|| {
            dpop_nonce::check(
                &keys,
                TENANT,
                NonceAudience::Resource,
                Some(&nonce_value),
                now,
            )
            .unwrap()
        })
    });
    let older = EncryptionService::new("bench-older-master-key-of-32-chars!!!");
    let two = TwoVersions(
        KeyringNonceKeys::new(EncryptionService::new(
            "bench-master-key-of-thirty-two-chars!!",
        )),
        KeyringNonceKeys::new(older.clone()),
    );
    let old_nonce = serde_json::json!(
        dpop_nonce::issue(
            &KeyringNonceKeys::new(older),
            TENANT,
            NonceAudience::Resource,
            now
        )
        .unwrap()
    );
    c.bench_function("dpop_nonce_check_two_versions", |b| {
        b.iter(|| {
            dpop_nonce::check(&two, TENANT, NonceAudience::Resource, Some(&old_nonce), now).unwrap()
        })
    });
}

criterion_group!(benches, dpop_verify);
criterion_main!(benches);
