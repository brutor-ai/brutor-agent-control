// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Per-tenant evidence keys on the keyring's key backend: a key the gateway
//! creates for the tenant (ES256 or EdDSA) or one the operator names, probed
//! when it is created or named and again when it is connected; rotation
//! under the kid rules (a kid is one key of one tenant, never the deployment's
//! or the audit chain's); the retired key disabled on its backend; and what
//! the tenant's keys signed verifying offline (`brutor-verify`) under the
//! published document alone.
//!
//! The backend is in-process (it holds the keys it creates and signs with
//! them); the same creation against LocalStack KMS, Vault Transit, Lowkey
//! Vault and SoftHSM is `crates/brutor-keyring/tests/providers_emulated.rs`
//! (`creates`), Cloud KMS `providers_contract.rs`. Every test passes its
//! custody and its backend explicitly: nothing reads or writes the process
//! environment.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use brutor_cose::LocalKey;
use brutor_cose::sign1::{CoseSign1, alg};
use brutor_gateway_core::services::encryption::EncryptionService;
use brutor_gateway_core::services::encryption::keyring;
use brutor_gateway_core::services::encryption::keyring::backend::{
    BackendError, BackendHealth, KeyBackend, Protection, WrappedKey,
};
use brutor_gateway_core::services::encryption::keyring::signing::{
    KeyCreator, KeySigner, NewSigningKey, PublicKey as BackendPublicKey, SigningAlgorithm,
    ed25519_spki,
};
use brutor_gateway_core::services::evidence::key::{
    self, KeyAlgorithm, RotateError, RotateRequest, TenantCustody, TenantKeyError, TenantKeys,
};
use brutor_gateway_core::services::evidence::{bundle, key_availability, offline, store};
use sqlx::PgPool;
use ulid::Ulid;

use crate::common;

/// One key the backend holds.
struct Held {
    name: String,
    key: LocalKey,
    labels: Vec<(String, String)>,
    enabled: bool,
}

/// A KMS that creates signing keys and signs with them. `answers_for`
/// makes a key answer with another key's signatures (a key re-pointed
/// behind the gateway's back); `creates` switches creation off (a backend
/// that only signs).
#[derive(Default)]
pub(crate) struct Kms {
    keys: Mutex<HashMap<String, Held>>,
    answers_for: Mutex<Option<LocalKey>>,
    no_creator: bool,
    down: Mutex<bool>,
}

impl Kms {
    pub(crate) fn arc() -> Arc<Kms> {
        Arc::new(Kms::default())
    }
    fn signing_only() -> Arc<Kms> {
        Arc::new(Kms {
            no_creator: true,
            ..Kms::default()
        })
    }
    /// A key the operator made in the backend (outside the gateway).
    fn put(&self, key_ref: &str, key: LocalKey) {
        self.keys.lock().unwrap().insert(
            key_ref.to_owned(),
            Held {
                name: key_ref.to_owned(),
                key,
                labels: Vec::new(),
                enabled: true,
            },
        );
    }
    /// Switch a key off (or on again) on the backend, behind the gateway's
    /// back: it stops signing.
    pub(crate) fn set_enabled(&self, key_ref: &str, enabled: bool) {
        self.keys.lock().unwrap().get_mut(key_ref).unwrap().enabled = enabled;
    }
    fn enabled(&self, key_ref: &str) -> bool {
        self.keys.lock().unwrap()[key_ref].enabled
    }
    fn count(&self) -> usize {
        self.keys.lock().unwrap().len()
    }
    fn held(&self, key_ref: &str) -> (String, Vec<(String, String)>) {
        let k = &self.keys.lock().unwrap()[key_ref];
        (k.name.clone(), k.labels.clone())
    }
}

fn spki(key: &LocalKey) -> (SigningAlgorithm, Vec<u8>) {
    match key.public_key().jose_alg() {
        "ES256" => (SigningAlgorithm::EcdsaP256Sha256, key.public_key().kid()),
        _ => (
            SigningAlgorithm::Ed25519,
            ed25519_spki(&key.public_key().kid()).unwrap(),
        ),
    }
}

#[async_trait::async_trait]
impl KeyBackend for Kms {
    fn name(&self) -> &str {
        "aws_kms"
    }
    fn default_key_ref(&self) -> Option<String> {
        None
    }
    async fn wrap(&self, k: &str, _: &[u8], _: &[u8]) -> Result<WrappedKey, BackendError> {
        Err(BackendError::NotConfigured(k.into()))
    }
    async fn unwrap(&self, w: &WrappedKey, _: &[u8]) -> Result<keyring::SecretBytes, BackendError> {
        Err(BackendError::NotConfigured(w.key_ref.clone()))
    }
    async fn health(&self) -> BackendHealth {
        BackendHealth::healthy("aws_kms", None, Protection::Hsm, "in-process")
    }
    fn signer(&self) -> Option<&dyn KeySigner> {
        Some(self)
    }
    fn creator(&self) -> Option<&dyn KeyCreator> {
        if self.no_creator { None } else { Some(self) }
    }
}

fn refused(key_ref: &str, why: &str) -> BackendError {
    BackendError::Refused {
        backend: "aws_kms".into(),
        key_ref: key_ref.into(),
        reason: why.into(),
    }
}

#[async_trait::async_trait]
impl KeySigner for Kms {
    async fn public_key(&self, key_ref: &str) -> Result<BackendPublicKey, BackendError> {
        if *self.down.lock().unwrap() {
            return Err(BackendError::Unavailable {
                backend: "aws_kms".into(),
                reason: "down".into(),
            });
        }
        let keys = self.keys.lock().unwrap();
        let held = keys
            .get(key_ref)
            .ok_or_else(|| refused(key_ref, "NotFoundException"))?;
        let (algorithm, spki_der) = spki(&held.key);
        Ok(BackendPublicKey {
            key_ref: key_ref.to_owned(),
            algorithm,
            spki_der,
        })
    }
    async fn sign(
        &self,
        key_ref: &str,
        _: SigningAlgorithm,
        message: &[u8],
    ) -> Result<Vec<u8>, BackendError> {
        if let Some(other) = self.answers_for.lock().unwrap().as_ref() {
            return Ok(other.sign_now(message).unwrap());
        }
        let keys = self.keys.lock().unwrap();
        let held = keys
            .get(key_ref)
            .ok_or_else(|| refused(key_ref, "NotFoundException"))?;
        if !held.enabled {
            return Err(refused(key_ref, "DisabledException"));
        }
        Ok(held.key.sign_now(message).unwrap())
    }
}

#[async_trait::async_trait]
impl KeyCreator for Kms {
    fn location(&self) -> String {
        "AWS KMS, region eu-west-1".into()
    }
    async fn create_signing_key(
        &self,
        key: &NewSigningKey,
    ) -> Result<BackendPublicKey, BackendError> {
        key.check("aws_kms")?;
        let n = self.count() + 1;
        // A fresh key each time: kids never repeat across the tests of one
        // process (connected keys are cached by kid).
        let local = match key.algorithm {
            SigningAlgorithm::EcdsaP256Sha256 => loop {
                if let Some(k) = LocalKey::p256(&rand::random::<[u8; 32]>()) {
                    break k;
                }
            },
            SigningAlgorithm::Ed25519 => LocalKey::ed25519(&rand::random::<[u8; 32]>()),
        };
        let key_ref = format!("arn:aws:kms:eu-west-1:1:key/created-{n}");
        self.keys.lock().unwrap().insert(
            key_ref.clone(),
            Held {
                name: key.name.clone(),
                key: local,
                labels: key.labels.clone(),
                enabled: true,
            },
        );
        self.public_key(&key_ref).await
    }
    async fn retire_signing_key(&self, key_ref: &str) -> Result<(), BackendError> {
        if *self.down.lock().unwrap() {
            return Err(BackendError::Unavailable {
                backend: "aws_kms".into(),
                reason: "down".into(),
            });
        }
        if let Some(k) = self.keys.lock().unwrap().get_mut(key_ref) {
            k.enabled = false;
        }
        Ok(())
    }
}

pub(crate) fn deployment() -> key::Signer {
    Arc::new(LocalKey::ed25519(&[0x11; 32]))
}

/// `f` with the deployment key and with `kms` as the key backend tenant keys
/// are connected on, for this task only: as in a gateway, a key that is not
/// connected yet (another test of the process may have dropped the
/// connected keys) is connected on the backend.
pub(crate) async fn scoped<F: std::future::Future>(kms: &Arc<Kms>, f: F) -> F::Output {
    key::FORCE_BACKEND
        .scope(
            kms.clone() as Arc<dyn KeyBackend>,
            key::FORCE_SIGNER.scope(deployment(), f),
        )
        .await
}

pub(crate) fn on(kms: &Arc<Kms>) -> TenantKeys {
    TenantKeys {
        custody: TenantCustody::Backend,
        backend: Some(kms.clone() as Arc<dyn KeyBackend>),
    }
}

pub(crate) fn sealed(kms: Option<&Arc<Kms>>) -> TenantKeys {
    TenantKeys {
        custody: TenantCustody::Sealed,
        backend: kms.map(|k| k.clone() as Arc<dyn KeyBackend>),
    }
}

pub(crate) async fn tenant(pool: &PgPool) -> String {
    key::install_encryption(EncryptionService::new("test-encryption-key-32-chars-ok!"));
    let t = format!("tenant-tk-{}", Ulid::new()).to_lowercase();
    common::seed_tenant(pool, &t).await;
    sqlx::query("INSERT INTO evidence_settings (tenant_id, per_tenant_key) VALUES ($1, true)")
        .bind(&t)
        .execute(pool)
        .await
        .unwrap();
    t
}

pub(crate) async fn row(
    pool: &PgPool,
    kid: &str,
) -> (String, String, Option<String>, Option<String>, bool) {
    let r: (
        String,
        String,
        Option<String>,
        Option<String>,
        Option<String>,
        bool,
    ) = sqlx::query_as(
        "SELECT status, custody, key_ref, backend, encrypted_seed, disabled_at IS NOT NULL \
             FROM evidence_signing_keys WHERE kid = $1",
    )
    .bind(kid)
    .fetch_one(pool)
    .await
    .unwrap();
    assert!(
        (r.1 == "sealed") == r.4.is_some(),
        "a seed exactly on a sealed key"
    );
    (r.0, r.1, r.2, r.3, r.5)
}

/// Seal one record for `tenant`; its statement and record.
pub(crate) async fn seal_one(
    pool: &PgPool,
    tenant: &str,
) -> (String, Vec<u8>, serde_json::Value, String) {
    // A record of its own each time (one record per action).
    let m = key::rotation_record(
        tenant,
        "probe",
        LocalKey::ed25519(&rand::random::<[u8; 32]>()).public_key(),
        crate::common::db_now(),
    )
    .unwrap();
    let sealed = store::seal(pool, tenant, &[m]).await.unwrap();
    let id = sealed.into_iter().next().unwrap().record_id;
    let (kid, statement, record): (String, Vec<u8>, serde_json::Value) =
        sqlx::query_as("SELECT kid, statement, record FROM action_records WHERE record_id = $1")
            .bind(&id)
            .fetch_one(pool)
            .await
            .unwrap();
    (kid, statement, record, id)
}

async fn trusted(pool: &PgPool) -> (offline::TrustedKeys, serde_json::Value) {
    let doc = key::well_known_document_with_tenants(pool).await.unwrap();
    let mut t = offline::TrustedKeys::unpinned();
    t.add_well_known(&doc).unwrap();
    (t, doc)
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_tenant_key_created_on_the_backend_signs_es256_and_verifies_offline(pool: PgPool) {
    let kms = Kms::arc();
    scoped(&kms, async {
        let t = tenant(&pool).await;
        let r = key::rotate_with(&pool, &t, &RotateRequest::default(), &on(&kms))
            .await
            .unwrap();
        assert_eq!((r.custody, r.algorithm), ("created", "ES256"));
        assert_eq!(r.previous_kid, deployment().public_key().kid_hex());
        assert_eq!(r.kid.len(), 182, "a P-256 kid is its SPKI");
        let (status, custody, key_ref, backend, _) = row(&pool, &r.kid).await;
        assert_eq!((status.as_str(), custody.as_str()), ("active", "created"));
        assert_eq!(backend.as_deref(), Some("aws_kms"));
        let key_ref = key_ref.unwrap();
        // The backend key is named and labelled for the tenant's log, never
        // for the tenant id.
        let (name, labels) = kms.held(&key_ref);
        let log = key::log_id_for(&t);
        assert!(
            name.starts_with(&format!("brutor-evidence-{}", &log[..12])),
            "{name}"
        );
        assert!(!name.contains(&t));
        assert!(labels.contains(&("brutor-purpose".into(), "evidence".into())));
        assert!(labels.contains(&("brutor-log".into(), log[..32].to_owned())));

        // The tenant's record and head are ES256 under the backend key.
        let (kid, statement, record, record_id) = seal_one(&pool, &t).await;
        assert_eq!(kid, r.kid);
        assert_eq!(
            CoseSign1::decode(&statement).unwrap().alg(),
            Some(alg::ES256)
        );
        // A head over both entries: forced here, unless the head cadence of
        // this process issued it with the seal already.
        store::force_head(&pool, &t).await.unwrap();
        let (head, size): (Vec<u8>, i64) = sqlx::query_as(
            "SELECT statement, tree_size FROM evidence_tree_heads WHERE tenant_id = $1 \
                 ORDER BY tree_size DESC LIMIT 1",
        )
        .bind(&t)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(size, 2, "the hand-over and the record");
        assert_eq!(
            hex::encode(CoseSign1::decode(&head).unwrap().kid().unwrap()),
            r.kid
        );

        // Offline, under the published document alone: the record, the
        // head, the hand-over (signed by the deployment key) and a bundle.
        let (keys, doc) = trusted(&pool).await;
        let jwk = doc["keys"]
            .as_array()
            .unwrap()
            .iter()
            .find(|k| k["kid"] == r.kid.as_str())
            .expect("the tenant key is published")
            .clone();
        assert_eq!(
            (jwk["kty"].as_str(), jwk["alg"].as_str()),
            (Some("EC"), Some("ES256"))
        );
        assert_eq!(jwk["scope"], "tenant");
        assert_eq!(jwk["log_id"], log.as_str());
        assert!(offline::verify_record(&record, Some(&statement), None, &keys).ok);
        let h = offline::verify_head(&head, None, None, &keys);
        assert!(h.ok, "{:#?}", h.findings);
        let (handover, handover_stmt): (String, Vec<u8>) =
            sqlx::query_as("SELECT kid, statement FROM action_records WHERE record_id = $1")
                .bind(&r.rotation_record_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(handover, deployment().public_key().kid_hex());
        assert!(offline::verify_statement(&handover_stmt, None, &keys).ok);
        let req: bundle::BundleRequest = serde_json::from_value(serde_json::json!({
            "tenant_id": t, "selector": {"record_ids": [record_id]},
        }))
        .unwrap();
        let built = bundle::build(&pool, &req).await.unwrap();
        let report = offline::verify_bundle(
            &built.bundle,
            &offline::BundleOptions {
                keys,
                expected_digest: Some(built.bundle_digest.clone()),
                witness_keys: Vec::new(),
                tsa_pins: Vec::new(),
            },
        );
        assert!(report.ok, "{:#?}", report.findings);
    })
    .await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn rotation_moves_to_a_new_backend_key_and_disables_the_old_one(pool: PgPool) {
    let kms = Kms::arc();
    scoped(&kms, async {
        let t = tenant(&pool).await;
        let first = key::rotate_with(&pool, &t, &RotateRequest::default(), &on(&kms))
            .await
            .unwrap();
        let (_, before, record_before, _) = seal_one(&pool, &t).await;
        let second = key::rotate_with(&pool, &t, &RotateRequest::default(), &on(&kms))
            .await
            .unwrap();
        assert_eq!(second.previous_kid, first.kid);
        assert_ne!(second.kid, first.kid);
        assert_eq!(second.previous_key_disabled, Some(true));
        // The hand-over is signed by the key it hands over from.
        let (handover,): (String,) =
            sqlx::query_as("SELECT kid FROM action_records WHERE record_id = $1")
                .bind(&second.rotation_record_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(handover, first.kid);
        let (status, _, old_ref, _, disabled) = row(&pool, &first.kid).await;
        assert_eq!((status.as_str(), disabled), ("retired", true));
        assert!(!kms.enabled(&old_ref.unwrap()), "the backend disabled it");
        // New records are under the new key; the old ones still verify,
        // the retired kid stays published.
        let (kid, ..) = seal_one(&pool, &t).await;
        assert_eq!(kid, second.kid);
        let (keys, doc) = trusted(&pool).await;
        let old = doc["keys"]
            .as_array()
            .unwrap()
            .iter()
            .find(|k| k["kid"] == first.kid.as_str())
            .unwrap()
            .clone();
        assert_eq!(old["status"], "retired");
        assert!(offline::verify_record(&record_before, Some(&before), None, &keys).ok);
    })
    .await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_operator_named_key_is_referenced_and_the_kid_rules_hold(pool: PgPool) {
    let kms = Kms::signing_only();
    let named = LocalKey::p256(&[0x21; 32]).unwrap();
    kms.put("arn:aws:kms:eu-west-1:1:key/tenant-a", named);
    kms.put(
        "arn:aws:kms:eu-west-1:1:key/deployment",
        LocalKey::ed25519(&[0x11; 32]),
    );
    kms.put(
        "arn:aws:kms:eu-west-1:1:key/ed",
        LocalKey::ed25519(&[0x22; 32]),
    );
    let by_ref = |r: &str, a: Option<KeyAlgorithm>| RotateRequest {
        key_ref: Some(r.to_owned()),
        algorithm: a,
    };
    scoped(&kms, async {
        let a = tenant(&pool).await;
        let b = tenant(&pool).await;
        let ra = key::rotate_with(
            &pool,
            &a,
            &by_ref("arn:aws:kms:eu-west-1:1:key/tenant-a", None),
            &sealed(Some(&kms)),
        )
        .await
        .unwrap();
        assert_eq!((ra.custody, ra.algorithm), ("referenced", "ES256"));
        let (_, custody, key_ref, ..) = row(&pool, &ra.kid).await;
        assert_eq!(custody, "referenced");
        assert_eq!(
            key_ref.as_deref(),
            Some("arn:aws:kms:eu-west-1:1:key/tenant-a")
        );

        // One key is one tenant's: tenant b may not name tenant a's key.
        let e = key::rotate_with(
            &pool,
            &b,
            &by_ref("arn:aws:kms:eu-west-1:1:key/tenant-a", None),
            &sealed(Some(&kms)),
        )
        .await
        .unwrap_err();
        assert!(matches!(e, RotateError::KeyInUse(_)), "{e}");
        // Nor the deployment's evidence key.
        let e = key::rotate_with(
            &pool,
            &b,
            &by_ref("arn:aws:kms:eu-west-1:1:key/deployment", None),
            &sealed(Some(&kms)),
        )
        .await
        .unwrap_err();
        assert!(matches!(e, RotateError::KeyInUse(_)), "{e}");
        // A key of another algorithm than the one asked for.
        let e = key::rotate_with(
            &pool,
            &b,
            &by_ref("arn:aws:kms:eu-west-1:1:key/ed", Some(KeyAlgorithm::Es256)),
            &sealed(Some(&kms)),
        )
        .await
        .unwrap_err();
        assert!(matches!(e, RotateError::Invalid(_)), "{e}");
        // A reference with no key backend to hold it.
        let e = key::rotate_with(
            &pool,
            &b,
            &by_ref("arn:aws:kms:eu-west-1:1:key/ed", None),
            &sealed(None),
        )
        .await
        .unwrap_err();
        assert!(matches!(e, RotateError::Backend(_)), "{e}");
        // Nothing was stored for b by the refusals.
        let (n,): (i64,) =
            sqlx::query_as("SELECT count(*) FROM evidence_signing_keys WHERE tenant_id = $1")
                .bind(&b)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(n, 0);

        // An EdDSA key named by the operator; rotating away from a
        // referenced key leaves it enabled (its life is the operator's).
        let rb = key::rotate_with(
            &pool,
            &b,
            &by_ref("arn:aws:kms:eu-west-1:1:key/ed", Some(KeyAlgorithm::EdDsa)),
            &sealed(Some(&kms)),
        )
        .await
        .unwrap();
        assert_eq!(rb.algorithm, "EdDSA");
        assert_eq!(rb.kid.len(), 64, "an Ed25519 kid is its 32 bytes");
        let again = key::rotate_with(&pool, &a, &RotateRequest::default(), &sealed(Some(&kms)))
            .await
            .unwrap();
        assert_eq!(again.custody, "sealed");
        assert_eq!(again.previous_key_disabled, None);
        assert!(kms.enabled("arn:aws:kms:eu-west-1:1:key/tenant-a"));
        let (kid, ..) = seal_one(&pool, &b).await;
        assert_eq!(kid, rb.kid);
    })
    .await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_created_key_that_does_not_sign_is_refused_and_disabled(pool: PgPool) {
    let kms = Kms::arc();
    *kms.answers_for.lock().unwrap() = Some(LocalKey::p256(&[0x7f; 32]).unwrap());
    scoped(&kms, async {
        let t = tenant(&pool).await;
        let e = key::rotate_with(&pool, &t, &RotateRequest::default(), &on(&kms))
            .await
            .unwrap_err();
        assert!(matches!(e, RotateError::Backend(_)), "{e}");
        assert!(e.to_string().contains("does not sign"), "{e}");
        assert_eq!(kms.count(), 1, "the key was created");
        assert!(
            !kms.enabled("arn:aws:kms:eu-west-1:1:key/created-1"),
            "and disabled again"
        );
        let (n,): (i64,) =
            sqlx::query_as("SELECT count(*) FROM evidence_signing_keys WHERE tenant_id = $1")
                .bind(&t)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(n, 0, "nothing is stored");
        // The tenant goes on under the deployment key.
        let (kid, ..) = seal_one(&pool, &t).await;
        assert_eq!(kid, deployment().public_key().kid_hex());
    })
    .await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_backend_key_is_probed_when_connected_and_a_repointed_one_seals_nothing(pool: PgPool) {
    let kms = Kms::arc();
    scoped(&kms, async {
        let t = tenant(&pool).await;
        let r = key::rotate_with(&pool, &t, &RotateRequest::default(), &on(&kms))
            .await
            .unwrap();
        // A restart: nothing is connected; the start probe connects it.
        key::forget_connected().await;
        let backend = Some(kms.clone() as Arc<dyn KeyBackend>);
        let probe = key::probe_tenant_keys(&pool, backend.clone())
            .await
            .unwrap();
        assert_eq!((probe.usable, probe.unusable), (1, 0));
        key::FORCE_BACKEND
            .scope(kms.clone() as Arc<dyn KeyBackend>, async {
                key::invalidate_tenant(&pool, &t).await;
                let k = key::signing_key_for(&pool, &t).await.unwrap().unwrap();
                assert_eq!(k.public_key().kid_hex(), r.kid);

                // The reference now answers for another key: unusable, and
                // nothing is sealed under any other key for the tenant.
                key::forget_connected().await;
                key::invalidate_tenant(&pool, &t).await;
                *kms.answers_for.lock().unwrap() = Some(LocalKey::p256(&[0x7e; 32]).unwrap());
                let e = key::signing_key_for(&pool, &t).await.err().unwrap();
                assert!(matches!(e, TenantKeyError::Backend { .. }), "{e}");
                let probe = key::probe_tenant_keys(&pool, backend.clone())
                    .await
                    .unwrap();
                assert_eq!((probe.usable, probe.unusable), (0, 1));
                assert_eq!(key_availability::outage(&pool, &t).unwrap().kid, r.kid);
                let m = key::rotation_record(
                    &t,
                    "x",
                    LocalKey::ed25519(&[3u8; 32]).public_key(),
                    crate::common::db_now(),
                )
                .unwrap();
                assert!(store::seal(&pool, &t, &[m]).await.is_err());

                // Fixed: usable again, and no longer reported.
                *kms.answers_for.lock().unwrap() = None;
                let probe = key::probe_tenant_keys(&pool, backend.clone())
                    .await
                    .unwrap();
                assert_eq!((probe.usable, probe.unusable), (1, 0));
                assert!(key_availability::outage(&pool, &t).is_none());
            })
            .await;
    })
    .await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_retired_key_the_backend_could_not_disable_is_disabled_at_the_next_start(pool: PgPool) {
    let kms = Kms::arc();
    scoped(&kms, async {
        let t = tenant(&pool).await;
        let first = key::rotate_with(&pool, &t, &RotateRequest::default(), &on(&kms))
            .await
            .unwrap();
        let old_ref = row(&pool, &first.kid).await.2.unwrap();
        // The backend signs, but refuses the disable during the rotation.
        key::FORCE_RETIRE_FAILS
            .scope(true, async {
                let second = key::rotate_with(&pool, &t, &RotateRequest::default(), &on(&kms))
                    .await
                    .unwrap();
                assert_eq!(second.previous_key_disabled, Some(false));
            })
            .await;
        assert!(kms.enabled(&old_ref));
        assert!(!row(&pool, &first.kid).await.4);
        let probe = key::probe_tenant_keys(&pool, Some(kms.clone() as Arc<dyn KeyBackend>))
            .await
            .unwrap();
        assert_eq!(probe.disabled, 1);
        assert!(!kms.enabled(&old_ref));
        assert!(row(&pool, &first.kid).await.4);
    })
    .await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn ed25519_backend_keys_and_p256_sealed_keys(pool: PgPool) {
    let kms = Kms::arc();
    scoped(&kms, async {
        let t = tenant(&pool).await;
        let ed = RotateRequest {
            key_ref: None,
            algorithm: Some(KeyAlgorithm::EdDsa),
        };
        let r = key::rotate_with(&pool, &t, &ed, &on(&kms)).await.unwrap();
        assert_eq!((r.custody, r.algorithm), ("created", "EdDSA"));
        assert_eq!(r.kid.len(), 64);
        let (kid, statement, ..) = seal_one(&pool, &t).await;
        assert_eq!(kid, r.kid);
        assert_eq!(
            CoseSign1::decode(&statement).unwrap().alg(),
            Some(alg::EDDSA)
        );

        // Sealed custody: EdDSA by default, ES256 when asked.
        let s = tenant(&pool).await;
        let r = key::rotate_with(&pool, &s, &RotateRequest::default(), &sealed(None))
            .await
            .unwrap();
        assert_eq!((r.custody, r.algorithm), ("sealed", "EdDSA"));
        let es = RotateRequest {
            key_ref: None,
            algorithm: Some(KeyAlgorithm::Es256),
        };
        let r = key::rotate_with(&pool, &s, &es, &sealed(None))
            .await
            .unwrap();
        assert_eq!((r.custody, r.algorithm), ("sealed", "ES256"));
        key::invalidate_tenant(&pool, &s).await;
        let (kid, statement, record, _) = seal_one(&pool, &s).await;
        assert_eq!(kid, r.kid);
        assert_eq!(
            CoseSign1::decode(&statement).unwrap().alg(),
            Some(alg::ES256)
        );
        let (keys, _) = trusted(&pool).await;
        assert!(offline::verify_record(&record, Some(&statement), None, &keys).ok);
    })
    .await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn backend_custody_needs_a_backend_that_creates(pool: PgPool) {
    key::FORCE_SIGNER
        .scope(deployment(), async {
            let t = tenant(&pool).await;
            let none = TenantKeys {
                custody: TenantCustody::Backend,
                backend: None,
            };
            let e = key::rotate_with(&pool, &t, &RotateRequest::default(), &none)
                .await
                .unwrap_err();
            assert!(matches!(e, RotateError::Backend(_)), "{e}");
            let e = key::rotate_with(
                &pool,
                &t,
                &RotateRequest::default(),
                &on(&Kms::signing_only()),
            )
            .await
            .unwrap_err();
            assert!(e.to_string().contains("does not create"), "{e}");
        })
        .await;
}
