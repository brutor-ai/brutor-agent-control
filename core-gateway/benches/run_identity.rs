// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The run step's identity work: resolving a request's run, and issuing and
//! verifying a run handle (the AEAD seal and open included).
//!
//! * `handle/issue`: seal a handle (a fresh OS-random nonce, the plaintext,
//!   XChaCha20-Poly1305) under the keyring's encrypting version.
//! * `handle/verify_valid`: the seven checks of a valid handle.
//! * `handle/verify_tampered`: a handle with one sealed byte changed,
//!   refused at the AEAD.
//! * `resolve/handle`: `resolve` of a request presenting a valid handle
//!   (the precedence, the verification, the resolution).
//!
//! The keys are the installation keyring's (a generated version, loaded as
//! the gateway loads one), through the gateway's key cache, so the figures
//! include the cache lookup. After the criterion groups, the p99 of
//! `resolve/handle` over 100 000 single calls is printed: the budget is
//! 0.05 ms.

use std::sync::Arc;
use std::time::Instant;

use axum::http::{HeaderMap, HeaderValue};
use criterion::{Criterion, criterion_group, criterion_main};

use brutor_gateway_core::services::encryption::EncryptionService;
use brutor_gateway_core::services::encryption::keyring::{
    self, Backends, Keyring, KeyringHandle, LocalBackend, MemorySink, rotation,
};
use brutor_gateway_core::services::run_identity::{
    self, HandleCheck, HandleClaims, KeyringHandleKeys, opened_by,
};

const MASTER: &str = "a-benchmark-master-secret-of-32-bytes";
const TENANT: &str = "t-bench";
const PRINCIPAL: &str = "agent:agent-bench-0001";

fn encryption() -> EncryptionService {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("a runtime");
    runtime.block_on(async {
        let local = LocalBackend::new(MASTER.as_bytes()).expect("a local backend");
        let sink = MemorySink::new();
        let now = keyring::now();
        let doc = rotation::init(&local, local.key_ref(), now, &sink)
            .await
            .expect("a keyring");
        let backends = Backends::new().with(Arc::new(local));
        let ring = Keyring::load(&doc, &backends, "bench", &sink)
            .await
            .expect("loads");
        EncryptionService::with_handle(Arc::new(KeyringHandle::new(
            ring,
            Arc::new(MemorySink::new()),
            now,
        )))
    })
}

fn claims(now: i64) -> HandleClaims {
    HandleClaims {
        root: ulid::Ulid::new(),
        dep: 0,
        prn: PRINCIPAL.into(),
        sys: Some("sys-loan-pre-screening".into()),
        by: opened_by::FIRST_CALL.into(),
        iat: now,
        exp: now + run_identity::RUN_TTL_SECS,
    }
}

fn tampered(handle: &str) -> String {
    let mut bytes = handle.as_bytes().to_vec();
    let at = bytes.len() - 20;
    bytes[at] = if bytes[at] == b'A' { b'B' } else { b'A' };
    String::from_utf8(bytes).expect("ascii")
}

fn run_identity_bench(c: &mut Criterion) {
    let encryption = encryption();
    let keys = KeyringHandleKeys::new(&encryption);
    let now = run_identity::now_secs();
    let handle = run_identity::issue_claims(&keys, TENANT, &claims(now), now).expect("issued");
    let bad = tampered(&handle);
    assert!(matches!(
        run_identity::verify_with(&keys, TENANT, &handle, Some(PRINCIPAL), now),
        HandleCheck::Valid(_)
    ));
    assert!(matches!(
        run_identity::verify_with(&keys, TENANT, &bad, Some(PRINCIPAL), now),
        HandleCheck::SigFailed { .. }
    ));
    let chain_key = brutor_keyring::DerivedKey {
        kid: "kr-bench".into(),
        key: brutor_keyring::SecretKey::from_bytes([0x3b; 32]),
    };
    let asserted_key = b"a-benchmark-asserted-id-key".to_vec();
    let mut headers = HeaderMap::new();
    headers.insert(
        "x-brutor-run-id",
        HeaderValue::from_str(&handle).expect("a header"),
    );

    let mut group = c.benchmark_group("handle");
    let c0 = claims(now);
    group.bench_function("issue", |b| {
        b.iter(|| run_identity::issue_claims(&keys, TENANT, &c0, now).expect("issued"))
    });
    group.bench_function("verify_valid", |b| {
        b.iter(|| run_identity::verify_with(&keys, TENANT, &handle, Some(PRINCIPAL), now))
    });
    group.bench_function("verify_tampered", |b| {
        b.iter(|| run_identity::verify_with(&keys, TENANT, &bad, Some(PRINCIPAL), now))
    });
    group.finish();

    let resolve = || {
        run_identity::resolve_with(
            &keys,
            &run_identity::TenantKeys {
                chain: &chain_key,
                asserted: Some(&asserted_key),
                carried: &[],
            },
            TENANT,
            Some(PRINCIPAL),
            &headers,
            now,
        )
        .expect("resolved")
    };
    c.bench_function("resolve/handle", |b| b.iter(resolve));

    // The budget is a p99, which criterion does not report: time single
    // calls.
    let mut samples: Vec<u128> = (0..100_000)
        .map(|_| {
            let start = Instant::now();
            std::hint::black_box(resolve());
            start.elapsed().as_nanos()
        })
        .collect();
    samples.sort_unstable();
    let at = |q: f64| samples[((samples.len() as f64 * q) as usize).min(samples.len() - 1)];
    eprintln!(
        "resolve/handle single calls: p50 {} ns, p99 {} ns, p99.9 {} ns (budget p99 50000 ns)",
        at(0.50),
        at(0.99),
        at(0.999)
    );
}

criterion_group!(benches, run_identity_bench);
criterion_main!(benches);
