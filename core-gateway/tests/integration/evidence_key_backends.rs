// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The deployment evidence key held by a key backend: a KMS's P-256 key
//! signs the tenant's action records and tree heads as ES256 through the
//! production bridge (`keyring::cose::CoseKey`), the well-known
//! document publishes it as an EC JWK, and what landed verifies offline
//! (`brutor-verify`) under that document alone; a witness receipt over the
//! ES256 head grades as for any other head.
//!
//! The backend here is an in-process KMS (it signs with a P-256 key it
//! holds); the same bridge against LocalStack KMS, Vault Transit and
//! SoftHSM is `crates/brutor-keyring/tests/providers_emulated.rs`
//! (`cose_signs`).

use std::sync::Arc;

use brutor_cose::LocalKey;
use brutor_cose::merkle::{inclusion_path, leaf_hash, tree_hash};
use brutor_cose::receipt::{InclusionProof, build_receipt};
use brutor_cose::sign1::{CoseSign1, alg};
use brutor_gateway_core::services::encryption::keyring;
use brutor_gateway_core::services::encryption::keyring::backend::{
    BackendError, BackendHealth, KeyBackend, Protection, WrappedKey,
};
use brutor_gateway_core::services::encryption::keyring::signing::{
    KeySigner, PublicKey as BackendPublicKey, SigningAlgorithm,
};
use brutor_gateway_core::services::evidence::{key, offline, store};
use sqlx::PgPool;
use ulid::Ulid;

use crate::common;

/// A KMS holding one P-256 signing key.
struct Kms(LocalKey);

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
}

#[async_trait::async_trait]
impl KeySigner for Kms {
    async fn public_key(&self, key_ref: &str) -> Result<BackendPublicKey, BackendError> {
        Ok(BackendPublicKey {
            key_ref: key_ref.to_owned(),
            algorithm: SigningAlgorithm::EcdsaP256Sha256,
            spki_der: self.0.public_key().kid(),
        })
    }
    async fn sign(
        &self,
        _: &str,
        algorithm: SigningAlgorithm,
        message: &[u8],
    ) -> Result<Vec<u8>, BackendError> {
        assert_eq!(algorithm, SigningAlgorithm::EcdsaP256Sha256);
        Ok(self.0.sign_now(message).unwrap())
    }
}

async fn kms_key() -> key::Signer {
    let backend: Arc<dyn KeyBackend> = Arc::new(Kms(LocalKey::p256(&[0x5a; 32]).unwrap()));
    Arc::new(
        keyring::cose::CoseKey::connect(backend, "arn:aws:kms:eu-west-1:1:key/evidence")
            .await
            .unwrap(),
    )
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_kms_p256_key_seals_records_and_heads_that_verify_offline(pool: PgPool) {
    let signer = kms_key().await;
    let kid = signer.public_key().kid_hex();
    key::FORCE_SIGNER
        .scope(signer.clone(), async {
            let tenant = format!("tenant-es-{}", Ulid::new()).to_lowercase();
            common::seed_tenant(&pool, &tenant).await;
            assert_eq!(key::kid_hex().as_deref(), Some(kid.as_str()));
            let status = key::signing_status(&pool);
            assert_eq!((status.state, status.algorithm), ("signed", Some("ES256")));

            // A record and a head, sealed by the KMS key.
            let m = key::rotation_record(
                &tenant,
                "previous",
                LocalKey::ed25519(&[1u8; 32]).public_key(),
                crate::common::db_now(),
            )
            .unwrap();
            let sealed = store::seal(&pool, &tenant, &[m]).await.unwrap();
            let sealed = sealed.into_iter().next().unwrap();
            let head = store::force_head(&pool, &tenant).await.unwrap().is_some();
            assert!(head, "a head over the new record");

            let (stored_kid, statement, record): (String, Vec<u8>, serde_json::Value) =
                sqlx::query_as(
                    "SELECT kid, statement, record FROM action_records WHERE record_id = $1",
                )
                .bind(&sealed.record_id)
                .fetch_one(&pool)
                .await
                .unwrap();
            assert_eq!(stored_kid, kid, "the row names the KMS key");
            let s = CoseSign1::decode(&statement).unwrap();
            assert_eq!(s.alg(), Some(alg::ES256));
            assert_eq!(hex::encode(s.kid().unwrap()), kid);
            let (head_stmt,): (Vec<u8>,) = sqlx::query_as(
                "SELECT statement FROM evidence_tree_heads WHERE tenant_id = $1 \
                 ORDER BY tree_size DESC LIMIT 1",
            )
            .bind(&tenant)
            .fetch_one(&pool)
            .await
            .unwrap();
            assert_eq!(
                CoseSign1::decode(&head_stmt).unwrap().alg(),
                Some(alg::ES256)
            );

            // Offline, under the published document alone.
            let doc = key::well_known_document_with_tenants(&pool).await.unwrap();
            let jwk = doc["keys"]
                .as_array()
                .unwrap()
                .iter()
                .find(|k| k["kid"] == kid.as_str())
                .expect("the KMS key is published")
                .clone();
            assert_eq!(
                (jwk["kty"].as_str(), jwk["crv"].as_str()),
                (Some("EC"), Some("P-256"))
            );
            assert_eq!(jwk["alg"], "ES256");
            let mut trusted = offline::TrustedKeys::unpinned();
            trusted.add_well_known(&doc).unwrap();
            let r = offline::verify_record(&record, Some(&statement), None, &trusted);
            assert!(r.ok, "{:#?}", r.findings);
            let h = offline::verify_head(&head_stmt, None, None, &trusted);
            assert!(h.ok, "{:#?}", h.findings);

            // A witness's receipt over the ES256 head grades as witnessed.
            let witness = LocalKey::ed25519(&[0x77; 32]);
            let leaves = vec![leaf_hash(b"w0"), leaf_hash(&head_stmt), leaf_hash(b"w2")];
            let receipt = build_receipt(
                &InclusionProof {
                    tree_size: 3,
                    leaf_index: 1,
                    path: inclusion_path(1, &leaves),
                },
                &tree_hash(&leaves),
                &witness,
                None,
            )
            .unwrap();
            let g = brutor_gateway_core::services::evidence::witness::grade_scitt(
                &receipt,
                &head_stmt,
                Some(&witness.public_key().kid_hex()),
            );
            assert_eq!(g.verdict, "witnessed", "{:?}", g.errors);
        })
        .await;
}
