// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Every row of the shared DPoP fixture (`tests/fixtures/dpop_proof_cases.json`,
//! copied byte for byte from the contract's fixtures; its SHA-256 is pinned
//! here) through the gateway's own code: the RFC 7638 thumbprints, the `htu`
//! normaliser, the replay keys, every proof (RFC 9449 checks 1 to 13, the
//! server nonce included), the scheme refusals, the exchange's proofs and
//! credential bindings, the binding table, the nonce derivations and
//! windows, and the SDK's proof shapes as the core verifies them.
//!
//! The fixture's nonces were computed with a test key derived from a public
//! test value; production keys come from the installation's keyring. The
//! test injects the fixture's key through `NonceKeys` (one version, `kid`
//! `fixture`), computed here, so every row judges exactly as written. The
//! key's domain string lives in this file only.

use std::collections::HashSet;
use std::sync::Mutex;

use axum::http::{HeaderMap, HeaderValue};
use brutor_gateway_core::models::auth::{
    CredentialAssurance, CredentialBinding, PresentedForm, exchange_admits,
};
use brutor_gateway_core::mtls::Listener;
use brutor_gateway_core::services::dpop::{
    self, BoundToken, Challenge, ProofFailure, ProofRequest, normalise_htu,
};
use brutor_gateway_core::services::dpop_nonce::{
    self, NonceAudience, NonceCheckError, NonceKey, NonceKeyError, NonceKeys,
};
use brutor_gateway_core::services::dpop_replay::{ReplayCache, ReplayUnavailable};
use brutor_keyring::SecretKey;
use hmac::{Hmac, Mac};
use serde_json::Value;
use sha2::{Digest, Sha256};

const FIXTURE: &str = include_str!("fixtures/dpop_proof_cases.json");
const FIXTURE_SHA256: &str = "bcbdeee0d4a1f1fff310857836288d9cd994ea1f820ad65e158cb77bbe255b70";

/// The domain of the fixture's nonce key (the fixture generator's
/// derivation). Production keys never use it.
const FIXTURE_KEY_DOMAIN: &[u8] = b"brutor-dpop-nonce-v1";

fn fixture() -> Value {
    serde_json::from_str(FIXTURE).expect("the fixture parses")
}

#[test]
fn the_fixture_is_the_contracts_byte_for_byte() {
    assert_eq!(
        hex::encode(Sha256::digest(FIXTURE.as_bytes())),
        FIXTURE_SHA256
    );
    assert_eq!(fixture()["schema"], "brutor/dpop-proof-cases/1");
}

/// The fixture's nonce key: `HMAC-SHA256(utf8(key), domain ‖ 0 ‖ tenant ‖ 0 ‖ audience)`.
struct FixtureKeys {
    encryption_key: String,
}

impl FixtureKeys {
    fn key(&self, tenant: &str, audience: NonceAudience) -> NonceKey {
        let mut mac = Hmac::<Sha256>::new_from_slice(self.encryption_key.as_bytes()).unwrap();
        mac.update(FIXTURE_KEY_DOMAIN);
        mac.update(&[0]);
        mac.update(tenant.as_bytes());
        mac.update(&[0]);
        mac.update(audience.as_str().as_bytes());
        NonceKey {
            kid: "fixture".into(),
            key: SecretKey::from_bytes(mac.finalize().into_bytes().into()),
        }
    }
}

impl NonceKeys for FixtureKeys {
    fn issuing(&self, t: &str, a: NonceAudience, _: i64) -> Result<NonceKey, NonceKeyError> {
        Ok(self.key(t, a))
    }
    fn verifying(&self, t: &str, a: NonceAudience, _: i64) -> Result<Vec<NonceKey>, NonceKeyError> {
        Ok(vec![self.key(t, a)])
    }
}

fn keys(f: &Value) -> FixtureKeys {
    let key = f["nonce_encryption_key"]
        .as_str()
        .expect("nonce_encryption_key");
    assert_eq!(f["nonce_cases"]["encryption_key"], key);
    FixtureKeys {
        encryption_key: key.into(),
    }
}

/// A replay cache in memory: what it has seen, every write it took, or an
/// error for every command (the fixture's `"redis": "error"`).
struct MemoryReplay {
    seen: Mutex<HashSet<String>>,
    writes: Mutex<Vec<(String, u64)>>,
    fail: bool,
}

impl MemoryReplay {
    fn new(fail: bool) -> Self {
        Self {
            seen: Mutex::new(HashSet::new()),
            writes: Mutex::new(Vec::new()),
            fail,
        }
    }
}

#[async_trait::async_trait]
impl ReplayCache for MemoryReplay {
    async fn first_use(&self, key: &str, ttl: u64) -> Result<bool, ReplayUnavailable> {
        if self.fail {
            return Err(ReplayUnavailable("fixture: the Redis command fails".into()));
        }
        self.writes.lock().unwrap().push((key.to_string(), ttl));
        Ok(self.seen.lock().unwrap().insert(key.to_string()))
    }
}

fn headers_of(proofs: &[Value]) -> HeaderMap {
    let mut h = HeaderMap::new();
    for p in proofs {
        h.append("DPoP", HeaderValue::from_str(p.as_str().unwrap()).unwrap());
    }
    h
}

fn base<'a>(f: &'a Value, listener: &str) -> (&'a str, Listener) {
    match listener {
        "plain" => (f["public_url"].as_str().unwrap(), Listener::Plain),
        "mtls" => (f["mtls_public_url"].as_str().unwrap(), Listener::Mtls),
        other => panic!("listener {other}"),
    }
}

fn now(f: &Value) -> i64 {
    f["now_unix"].as_i64().unwrap()
}

#[test]
fn the_thumbprints_are_rfc_7638s() {
    let f = fixture();
    for (name, key) in f["keys"].as_object().unwrap() {
        assert_eq!(
            dpop::jwk_thumbprint(key["jwk"].as_object().unwrap()).as_deref(),
            key["jkt"].as_str(),
            "{name}"
        );
    }
    for case in f["thumbprint_cases"].as_array().unwrap() {
        assert_eq!(
            dpop::jwk_thumbprint(case["jwk"].as_object().unwrap()).as_deref(),
            case["jkt"].as_str(),
            "{}",
            case["name"]
        );
    }
}

#[test]
fn every_htu_case_normalises_as_written() {
    let f = fixture();
    let cases = f["htu_cases"].as_array().unwrap();
    assert!(!cases.is_empty());
    for case in cases {
        let input = case["input"].as_str().unwrap();
        match (
            normalise_htu(input),
            case.get("normalised"),
            case.get("error"),
        ) {
            (Ok(out), Some(want), None) => assert_eq!(out, want.as_str().unwrap(), "{input}"),
            (Err(e), None, Some(want)) => assert_eq!(e.as_str(), want.as_str().unwrap(), "{input}"),
            (got, _, _) => panic!("{input}: {got:?} against {case}"),
        }
    }
}

#[test]
fn every_replay_key_is_exact() {
    let f = fixture();
    for case in f["replay_key_cases"].as_array().unwrap() {
        let key = dpop::replay_key(
            case["tenant_id"].as_str().unwrap(),
            case["jkt"].as_str().unwrap(),
            case["jti"].as_str().unwrap(),
        );
        assert_eq!(
            key,
            case["expect"]["key"].as_str().unwrap(),
            "{}",
            case["name"]
        );
        assert_eq!(
            case["expect"]["ttl_s"].as_u64(),
            Some(dpop::REPLAY_TTL_SECS)
        );
    }
}

/// The answer the gateway gives a governed request whose proof failed, as
/// the fixture states it.
fn assert_refusal(name: &str, failure: &ProofFailure, expect: &Value) {
    match failure {
        ProofFailure::Refused(why) => {
            assert_eq!(expect["status"], 401, "{name}");
            assert_eq!(expect["code"], "invalid_dpop_proof", "{name}");
            assert_eq!(expect["reason"], why.code(), "{name}");
            assert_eq!(
                expect["www_authenticate"].as_str().unwrap(),
                Challenge::InvalidProof(why.code()).header_value(),
                "{name}"
            );
            if let Some(htu) = expect.get("expected_htu") {
                assert!(
                    why.sentence().ends_with(htu.as_str().unwrap()),
                    "{name}: the sentence names the expected URL: {}",
                    why.sentence()
                );
            }
        }
        ProofFailure::Nonce(why) => {
            assert_eq!(expect["status"], 401, "{name}");
            assert_eq!(expect["code"], "use_dpop_nonce", "{name}");
            assert_eq!(expect["reason"], why.code(), "{name}");
            assert_eq!(
                expect["www_authenticate"].as_str().unwrap(),
                Challenge::UseNonce(why.code()).header_value(),
                "{name}"
            );
        }
        ProofFailure::ReplayCacheUnavailable => {
            assert_eq!(expect["status"], 503, "{name}");
            assert_eq!(expect["code"], "DPOP_REPLAY_CACHE_UNAVAILABLE", "{name}");
            assert_eq!(expect["retry_after"], "1", "{name}");
        }
        ProofFailure::NonceKeyUnavailable => panic!("{name}: no nonce key"),
    }
}

#[tokio::test]
async fn every_proof_case_judges_as_written() {
    let f = fixture();
    let keys = keys(&f);
    let tenant = f["tenant_id"].as_str().unwrap();
    let now = now(&f);
    let resource_nonce = dpop_nonce::issue(&keys, tenant, NonceAudience::Resource, now).unwrap();
    let cases = f["proof_cases"].as_array().unwrap();
    assert_eq!(cases.len(), 112, "every proof case is read");
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let replay = MemoryReplay::new(case["redis"] == "error");
        for seen in case["seen"].as_array().unwrap() {
            replay.seen.lock().unwrap().insert(dpop::replay_key(
                tenant,
                seen["jkt"].as_str().unwrap(),
                seen["jti"].as_str().unwrap(),
            ));
        }
        let (htu_base, _listener) = base(&f, case["listener"].as_str().unwrap());
        // The request's path as received; its query is not part of htu.
        let target = case["path"].as_str().unwrap();
        let path = target.split('?').next().unwrap();
        assert_eq!(case["scheme"], "DPoP", "{name}");
        let headers = headers_of(case["proof_headers"].as_array().unwrap());
        let fields = dpop::proof_fields(&headers);
        let request = ProofRequest {
            tenant_id: tenant,
            method: case["method"].as_str().unwrap(),
            path,
            htu_base: Some(htu_base),
            audience: NonceAudience::Resource,
            bound: Some(BoundToken {
                access_token: case["access_token"].as_str().unwrap(),
                cnf_jkt: case["token_cnf_jkt"].as_str().unwrap(),
            }),
        };
        let outcome = dpop::verify_proof_with(&fields, &request, &keys, &replay, now).await;
        let expect = &case["expect"];
        // Every answer to a request with the DPoP scheme carries the current
        // resource nonce.
        assert_eq!(
            expect["dpop_nonce"].as_str(),
            Some(resource_nonce.as_str()),
            "{name}"
        );
        let seen_before = case["seen"].as_array().unwrap().len();
        match outcome {
            Ok(proof) => {
                assert_eq!(expect["ok"], true, "{name}: {expect}");
                assert_eq!(expect["jkt"], proof.jkt, "{name}");
                assert_eq!(expect["replay_key"], proof.replay_key, "{name}");
                assert_eq!(
                    replay.writes.lock().unwrap().as_slice(),
                    &[(
                        proof.replay_key.clone(),
                        expect["replay_ttl_s"].as_u64().unwrap()
                    )],
                    "{name}: one write, with its TTL"
                );
            }
            Err(failure) => {
                assert_ne!(expect["ok"], true, "{name}: refused {failure:?}");
                assert_refusal(name, &failure, expect);
                // No refusal writes, except the replay check itself (which
                // writes nothing new: the key was there).
                let writes = replay.writes.lock().unwrap();
                match failure {
                    ProofFailure::Refused(dpop::ProofRefusal::Replayed) => {
                        assert_eq!(writes.len(), 1, "{name}");
                        assert!(seen_before > 0, "{name}");
                    }
                    _ => assert!(writes.is_empty(), "{name}: a refusal wrote {writes:?}"),
                }
            }
        }
    }
}

// The `scheme_cases` rows need real tokens of every class (a bound and an
// unbound Brutor token, workload JWTs with and without `cnf`, an API key):
// `tests/integration/dpop.rs` runs each through `authenticate_request`.

fn binding_of(name: &str) -> CredentialBinding {
    CredentialBinding::parse(name).unwrap_or_else(|| panic!("binding {name}"))
}

#[tokio::test]
async fn every_exchange_case_judges_as_written() {
    let f = fixture();
    let keys = keys(&f);
    let tenant = f["tenant_id"].as_str().unwrap();
    let now = now(&f);
    let token_nonce = dpop_nonce::issue(&keys, tenant, NonceAudience::Token, now).unwrap();
    let cases = f["exchange_cases"].as_array().unwrap();
    assert_eq!(cases.len(), 24);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let expect = &case["expect"];
        let replay = MemoryReplay::new(case["redis"] == "error");
        for seen in case["seen"].as_array().unwrap() {
            replay.seen.lock().unwrap().insert(dpop::replay_key(
                tenant,
                seen["jkt"].as_str().unwrap(),
                seen["jti"].as_str().unwrap(),
            ));
        }
        let proofs = case["proof_headers"].as_array().unwrap();
        let (htu_base, _) = base(&f, case["listener"].as_str().unwrap());
        // The proof first (its replay write included), then the binding.
        let proof = if proofs.is_empty() {
            None
        } else {
            let headers = headers_of(proofs);
            let fields = dpop::proof_fields(&headers);
            let request = ProofRequest {
                tenant_id: tenant,
                method: case["method"].as_str().unwrap(),
                path: case["path"].as_str().unwrap(),
                htu_base: Some(htu_base),
                audience: NonceAudience::Token,
                bound: None,
            };
            match dpop::verify_proof_with(&fields, &request, &keys, &replay, now).await {
                Ok(proof) => Some(proof),
                Err(failure) => {
                    let (status, error, code) = match &failure {
                        ProofFailure::Refused(why) => (400, "invalid_dpop_proof", why.code()),
                        ProofFailure::Nonce(why) => (400, "use_dpop_nonce", why.code()),
                        ProofFailure::ReplayCacheUnavailable => (
                            503,
                            "temporarily_unavailable",
                            "dpop_replay_cache_unavailable",
                        ),
                        ProofFailure::NonceKeyUnavailable => panic!("{name}"),
                    };
                    assert_eq!(expect["status"], status, "{name}");
                    assert_eq!(expect["error"], error, "{name}");
                    assert_eq!(expect["brutor_code"], code, "{name}");
                    if let (ProofFailure::Nonce(why), Some(prefix)) =
                        (&failure, expect.get("error_description_prefix"))
                    {
                        let description =
                            format!("use_dpop_nonce: {}: {}", why.code(), why.sentence());
                        assert!(description.starts_with(prefix.as_str().unwrap()), "{name}");
                    }
                    if let (ProofFailure::Refused(why), Some(htu)) =
                        (&failure, expect.get("expected_htu"))
                    {
                        assert!(why.sentence().ends_with(htu.as_str().unwrap()), "{name}");
                    }
                    assert_eq!(
                        expect["dpop_nonce"].as_str(),
                        Some(token_nonce.as_str()),
                        "{name}"
                    );
                    continue;
                }
            }
        };
        match exchange_admits(
            binding_of(case["credential_binding"].as_str().unwrap()),
            proof.is_some(),
        ) {
            Ok(()) => {
                assert_eq!(expect["ok"], true, "{name}: {expect}");
                let (token_type, cnf) = match &proof {
                    Some(p) => ("DPoP", Value::from(p.jkt.clone())),
                    None => ("Bearer", Value::Null),
                };
                assert_eq!(expect["token_type"], token_type, "{name}");
                assert_eq!(expect["cnf_jkt"], cnf, "{name}");
                if let Some(p) = &proof {
                    assert_eq!(expect["replay_key"], p.replay_key, "{name}");
                }
            }
            Err(code) => {
                assert_eq!(expect["status"], 400, "{name}");
                assert_eq!(expect["error"], "invalid_request", "{name}");
                assert_eq!(expect["brutor_code"], code, "{name}");
            }
        }
        // A token nonce on every answer to a request with a DPoP header.
        assert_eq!(
            expect.get("dpop_nonce").and_then(Value::as_str),
            (!proofs.is_empty()).then_some(token_nonce.as_str()),
            "{name}"
        );
    }
}

#[test]
fn every_credential_binding_cell_judges_as_written() {
    let f = fixture();
    let cases = f["credential_binding_cases"].as_array().unwrap();
    assert_eq!(cases.len(), 28);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let binding = binding_of(case["credential_binding"].as_str().unwrap());
        let expect = &case["expect"];
        let form = match case["form"].as_str().unwrap() {
            "workload_jwt" | "brutor_token_bearer" => Some(PresentedForm::Bearer),
            "brutor_token_dpop" => Some(PresentedForm::Dpop),
            "certificate" => Some(PresentedForm::Certificate),
            "bearer_on_mtls" => Some(PresentedForm::BearerOnMtls),
            "exchange_without_proof" | "exchange_with_proof" => None,
            other => panic!("{name}: form {other}"),
        };
        match form {
            Some(form) => {
                if binding.admits(form) {
                    let level = match form {
                        PresentedForm::Bearer => CredentialAssurance::Workload,
                        _ => CredentialAssurance::WorkloadPop,
                    };
                    assert_eq!(expect["ok"], true, "{name}");
                    assert_eq!(expect["credential_assurance"], level.as_str(), "{name}");
                } else {
                    let refused = brutor_gateway_core::models::auth::BindingRefusal {
                        agent_id: "agent-screener".into(),
                        agent_name: "screener".into(),
                        required: binding,
                        presented: form,
                    };
                    let error =
                        brutor_gateway_core::services::auth::AuthError::CredentialBindingRequired(
                            Box::new(refused.clone()),
                        );
                    assert_eq!(expect["status"], 403, "{name}");
                    assert_eq!(error.status_code().as_u16(), 403, "{name}");
                    assert_eq!(expect["code"], "CREDENTIAL_BINDING_REQUIRED", "{name}");
                    assert_eq!(expect["sentence"], error.to_string(), "{name}");
                    let member = refused.to_json();
                    for (k, v) in expect["credential_binding"].as_object().unwrap() {
                        assert_eq!(&member[k], v, "{name}: {k}");
                    }
                }
            }
            None => {
                let with_proof = case["form"] == "exchange_with_proof";
                match exchange_admits(binding, with_proof) {
                    Ok(()) => {
                        assert_eq!(expect["ok"], true, "{name}");
                        assert_eq!(
                            expect["token_type"],
                            if with_proof { "DPoP" } else { "Bearer" },
                            "{name}"
                        );
                    }
                    Err(code) => {
                        assert_eq!(expect["status"], 400, "{name}");
                        assert_eq!(expect["error"], "invalid_request", "{name}");
                        assert_eq!(expect["brutor_code"], code, "{name}");
                    }
                }
            }
        }
    }
}

#[test]
fn every_nonce_vector_and_case_judges_as_written() {
    let f = fixture();
    let keys = keys(&f);
    let n = &f["nonce_cases"];
    assert_eq!(n["epoch_secs"].as_i64(), Some(dpop_nonce::NONCE_EPOCH_SECS));
    assert_eq!(n["skew_secs"].as_i64(), Some(dpop_nonce::NONCE_SKEW_SECS));
    assert_eq!(
        n["max_bytes"].as_u64(),
        Some(dpop_nonce::NONCE_MAX_BYTES as u64)
    );
    for v in n["vectors"].as_array().unwrap() {
        let audience = match v["audience"].as_str().unwrap() {
            "token" => NonceAudience::Token,
            "resource" => NonceAudience::Resource,
            other => panic!("audience {other}"),
        };
        assert_eq!(
            v["hmac_input_domain"].as_str().unwrap().as_bytes(),
            FIXTURE_KEY_DOMAIN
        );
        let key = keys.key(v["tenant_id"].as_str().unwrap(), audience);
        let epoch = u32::try_from(v["epoch"].as_i64().unwrap()).unwrap();
        assert_eq!(
            dpop_nonce::nonce_for(&key.key, epoch),
            v["nonce"].as_str().unwrap()
        );
    }
    let cases = n["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 32);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let audience = match case["audience"].as_str().unwrap() {
            "token" => NonceAudience::Token,
            _ => NonceAudience::Resource,
        };
        let tenant = case["tenant_id"].as_str().unwrap();
        let at = case["now"].as_i64().unwrap();
        let expect = &case["expect"];
        let fresh = dpop_nonce::issue(&keys, tenant, audience, at).unwrap();
        assert_eq!(
            expect["dpop_nonce"].as_str(),
            Some(fresh.as_str()),
            "{name}"
        );
        match dpop_nonce::check(&keys, tenant, audience, case.get("nonce"), at) {
            Ok(_) => assert_eq!(expect["ok"], true, "{name}"),
            Err(NonceCheckError::Refused(why)) => match audience {
                // A resource: 401 and the RFC 9449 challenge.
                NonceAudience::Resource => {
                    assert_eq!(expect["status"], 401, "{name}");
                    assert_eq!(expect["code"], "use_dpop_nonce", "{name}");
                    assert_eq!(expect["reason"], why.code(), "{name}");
                    assert_eq!(
                        expect["www_authenticate"].as_str().unwrap(),
                        Challenge::UseNonce(why.code()).header_value(),
                        "{name}"
                    );
                }
                // The token endpoint: 400 and the OAuth error body.
                NonceAudience::Token => {
                    assert_eq!(expect["status"], 400, "{name}");
                    assert_eq!(expect["error"], "use_dpop_nonce", "{name}");
                    assert_eq!(expect["brutor_code"], why.code(), "{name}");
                    assert_eq!(
                        expect["error_description_prefix"].as_str().unwrap(),
                        format!("use_dpop_nonce: {}: ", why.code()),
                        "{name}"
                    );
                    assert!(
                        !why.sentence().is_empty(),
                        "{name}: the description names the reason in a sentence"
                    );
                }
            },
            Err(NonceCheckError::KeyUnavailable(e)) => panic!("{name}: {e}"),
        }
    }
}

/// The SDK's proof shapes, as the core reads them: the `htu` it builds is
/// the one the core expects for that request (query and fragment stripped),
/// its `ath` is the core's, and its nonce is one the core accepts for the
/// audience.
#[test]
fn every_sdk_proof_shape_is_one_the_core_accepts() {
    let f = fixture();
    let keys = keys(&f);
    let tenant = f["tenant_id"].as_str().unwrap();
    let mut shapes = 0;
    for case in f["sdk_cases"].as_array().unwrap() {
        if case["kind"] != "proof_shape" {
            assert_eq!(case["kind"], "nonce_dialogue");
            continue;
        }
        shapes += 1;
        let name = case["name"].as_str().unwrap();
        let payload = &case["expect"]["payload"];
        let url = case["url"].as_str().unwrap();
        let path_and_rest = url.splitn(4, '/').nth(3).unwrap_or("");
        let path = format!("/{}", path_and_rest.split(['?', '#']).next().unwrap_or(""));
        let expected = dpop::expected_htu(case["public_url"].as_str().unwrap(), &path);
        assert_eq!(
            normalise_htu(payload["htu"].as_str().unwrap()).unwrap(),
            normalise_htu(&expected).unwrap(),
            "{name}"
        );
        if let Some(token) = case["access_token"].as_str() {
            assert_eq!(payload["ath"], dpop::access_token_hash(token), "{name}");
        }
        if let Some(nonce) = payload.get("nonce").filter(|n| !n.is_null()) {
            let audience = match case["audience"].as_str().unwrap() {
                "token" => NonceAudience::Token,
                _ => NonceAudience::Resource,
            };
            assert!(
                dpop_nonce::check(&keys, tenant, audience, Some(nonce), now(&f)).is_ok(),
                "{name}"
            );
        }
    }
    assert!(shapes >= 3, "the SDK's proof shapes are read");
}
