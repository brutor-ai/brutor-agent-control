// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! A backend signing key as a COSE signer ([`brutor_cose::key::CoseSigner`]):
//! a KMS key, a Key Vault key, a Vault Transit key or a PKCS#11 private key
//! signs COSE_Sign1 statements (EdDSA, or ES256 for a P-256 key) inside its
//! backend.
//!
//! [`CoseKey::connect`] asks the backend for the key's public half and makes
//! a probe signature, which must verify under that half: a key reference
//! that does not sign, names a key of another algorithm or answers with a
//! signature of another key is refused before anything is signed with it.
//! Every later signature is checked again by `brutor_cose::sign1::sign`
//! before a statement carries it.

use std::sync::Arc;

use brutor_cose::CoseError;
use brutor_cose::cbor::{int, text};
use brutor_cose::key::{CoseSigner, PublicKey, SignFuture};
use brutor_cose::sign1::{self, label};

use crate::backend::KeyBackend;
use crate::signing::SigningAlgorithm;

/// The content type of the probe statement [`CoseKey::connect`] signs: a
/// shape nothing else is signed in, so a probe is never evidence.
pub const PROBE_CONTENT_TYPE: &str = "application/vnd.brutor.signing-key-probe";

/// A key a backend holds, signing COSE `Sig_structure` bytes.
pub struct CoseKey {
    backend: Arc<dyn KeyBackend>,
    /// The reference the backend resolved (with its version).
    key_ref: String,
    algorithm: SigningAlgorithm,
    public: PublicKey,
}

impl std::fmt::Debug for CoseKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CoseKey")
            .field("backend", &self.backend.name())
            .field("key_ref", &self.key_ref)
            .field("algorithm", &self.algorithm)
            .field("kid", &self.public.kid_hex())
            .finish()
    }
}

impl CoseKey {
    /// The signer for `key_ref` on `backend`, after its probe: refused when
    /// the backend does not sign, the key is not Ed25519 or P-256, or the
    /// probe signature does not verify under the public half the backend
    /// named.
    pub async fn connect(backend: Arc<dyn KeyBackend>, key_ref: &str) -> Result<Self, String> {
        let name = backend.name().to_owned();
        let signer = backend
            .signer()
            .ok_or_else(|| format!("the key backend {name} does not sign"))?;
        let public = signer
            .public_key(key_ref)
            .await
            .map_err(|e| format!("the key backend {name} gave no public key for {key_ref}: {e}"))?;
        let key = public_key_of(public.algorithm, &public.spki_der)
            .ok_or_else(|| format!("the key {key_ref} on {name} is not an Ed25519 or P-256 key"))?;
        let me = Self {
            backend: backend.clone(),
            key_ref: public.key_ref,
            algorithm: public.algorithm,
            public: key,
        };
        sign1::sign(
            vec![(int(label::CONTENT_TYPE), text(PROBE_CONTENT_TYPE))],
            vec![],
            Some(b"brutor-signing-key-probe"),
            &me,
        )
        .await
        .map_err(|e| format!("the key {key_ref} on {name} does not sign: {e}"))?;
        Ok(me)
    }

    /// The backend's name (`aws_kms`, `vault_transit`, `pkcs11`, ...).
    pub fn custody(&self) -> &str {
        self.backend.name()
    }

    /// The reference the backend resolved.
    pub fn key_ref(&self) -> &str {
        &self.key_ref
    }

    pub fn algorithm(&self) -> SigningAlgorithm {
        self.algorithm
    }
}

/// The COSE key of a backend public half (DER SPKI), when it is one of the
/// algorithm the backend names.
fn public_key_of(algorithm: SigningAlgorithm, spki: &[u8]) -> Option<PublicKey> {
    if crate::signing::spki_algorithm(spki)? != algorithm {
        return None;
    }
    match algorithm {
        SigningAlgorithm::Ed25519 => PublicKey::from_kid(sign1::alg::EDDSA, &spki[12..]).ok(),
        SigningAlgorithm::EcdsaP256Sha256 => PublicKey::from_kid(sign1::alg::ES256, spki).ok(),
    }
}

impl CoseSigner for CoseKey {
    fn public_key(&self) -> &PublicKey {
        &self.public
    }

    fn sign<'a>(&'a self, message: &'a [u8]) -> SignFuture<'a> {
        Box::pin(async move {
            let signer = self.backend.signer().ok_or_else(|| {
                CoseError::Signer(format!("{} does not sign", self.backend.name()))
            })?;
            signer
                .sign(&self.key_ref, self.algorithm, message)
                .await
                .map_err(|e| CoseError::Signer(e.to_string()))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::{BackendError, BackendHealth, Protection, WrappedKey};
    use crate::secret::SecretBytes;
    use crate::signing::{KeySigner, PublicKey as BackendPublicKey};
    use brutor_cose::LocalKey;

    /// A backend whose one signing key is `key`, answering with the
    /// signatures of `signs_with` (a key swapped behind its reference).
    struct Fake {
        key: LocalKey,
        signs_with: LocalKey,
        spki: Vec<u8>,
        algorithm: SigningAlgorithm,
    }

    #[async_trait::async_trait]
    impl KeyBackend for Fake {
        fn name(&self) -> &str {
            "fake"
        }
        fn default_key_ref(&self) -> Option<String> {
            None
        }
        async fn wrap(&self, k: &str, _: &[u8], _: &[u8]) -> Result<WrappedKey, BackendError> {
            Err(BackendError::NotConfigured(k.into()))
        }
        async fn unwrap(&self, w: &WrappedKey, _: &[u8]) -> Result<SecretBytes, BackendError> {
            Err(BackendError::NotConfigured(w.key_ref.clone()))
        }
        async fn health(&self) -> BackendHealth {
            BackendHealth::healthy("fake", None, Protection::Software, "fake")
        }
        fn signer(&self) -> Option<&dyn KeySigner> {
            Some(self)
        }
    }

    #[async_trait::async_trait]
    impl KeySigner for Fake {
        async fn public_key(&self, key_ref: &str) -> Result<BackendPublicKey, BackendError> {
            Ok(BackendPublicKey {
                key_ref: format!("{key_ref}/v1"),
                algorithm: self.algorithm,
                spki_der: self.spki.clone(),
            })
        }
        async fn sign(
            &self,
            _: &str,
            algorithm: SigningAlgorithm,
            message: &[u8],
        ) -> Result<Vec<u8>, BackendError> {
            assert_eq!(algorithm, self.algorithm);
            let _ = &self.key;
            Ok(self.signs_with.sign_now(message).unwrap())
        }
    }

    fn p256(seed: u8) -> LocalKey {
        LocalKey::p256(&[seed; 32]).unwrap()
    }

    fn fake(key: LocalKey, signs_with: LocalKey) -> Arc<dyn KeyBackend> {
        let (spki, algorithm) = match key.public_key() {
            PublicKey::P256(_) => (key.public_key().kid(), SigningAlgorithm::EcdsaP256Sha256),
            PublicKey::Ed25519(_) => (
                crate::signing::ed25519_spki(&key.public_key().kid()).unwrap(),
                SigningAlgorithm::Ed25519,
            ),
        };
        Arc::new(Fake {
            key,
            signs_with,
            spki,
            algorithm,
        })
    }

    #[tokio::test]
    async fn a_backend_key_signs_cose_under_its_own_kid() {
        for (key, again) in [
            (p256(3), p256(3)),
            (LocalKey::ed25519(&[3u8; 32]), LocalKey::ed25519(&[3u8; 32])),
        ] {
            let public = key.public_key().clone();
            let k = CoseKey::connect(fake(key, again), "k").await.unwrap();
            assert_eq!(*CoseSigner::public_key(&k), public);
            assert_eq!(k.key_ref(), "k/v1");
            let s = sign1::sign(vec![], vec![], Some(b"x"), &k).await.unwrap();
            assert_eq!(s.alg(), Some(public.alg()));
            assert_eq!(s.kid_key().unwrap(), public);
            s.verify(&public, None).unwrap();
        }
    }

    #[tokio::test]
    async fn a_key_that_answers_for_another_key_is_refused_at_connect() {
        let err = CoseKey::connect(fake(p256(3), p256(4)), "k")
            .await
            .unwrap_err();
        assert!(err.contains("does not sign"), "{err}");
        let err = CoseKey::connect(
            fake(LocalKey::ed25519(&[3u8; 32]), LocalKey::ed25519(&[4u8; 32])),
            "k",
        )
        .await
        .unwrap_err();
        assert!(err.contains("does not sign"), "{err}");
    }

    #[tokio::test]
    async fn a_public_half_of_another_algorithm_is_refused() {
        // The backend names P-256 and hands over an Ed25519 SPKI.
        let b = Arc::new(Fake {
            key: p256(3),
            signs_with: p256(3),
            spki: crate::signing::ed25519_spki(&[9u8; 32]).unwrap(),
            algorithm: SigningAlgorithm::EcdsaP256Sha256,
        });
        let err = CoseKey::connect(b, "k").await.unwrap_err();
        assert!(err.contains("not an Ed25519 or P-256 key"), "{err}");
    }
}
