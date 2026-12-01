// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The local key backend: the key-encryption key comes from the
//! installation's master secret (`ENCRYPTION_KEY`), held by the process.
//!
//! Each wrap draws a fresh 32-byte salt and derives its own KEK from the
//! master secret with HKDF-SHA256, then seals the root with AES-256-GCM:
//! `0x01 || salt || nonce || ciphertext || tag`. The backend's key
//! reference is a fingerprint of the master secret, so a keyring wrapped
//! under another master secret is refused by name instead of failing as a
//! bad tag.
//!
//! The local backend also derives the **bootstrap version**: the one
//! version an installation has before it has a keyring document. It is
//! derived from the master secret alone, so every component holding the
//! same master derives the same version with nothing shared but that
//! secret. It is deterministic by construction (its salt is derived, not
//! drawn); a keyring document lists it as a version like any other, and a
//! rotation retires it once its values are re-encrypted.

use crate::KeyringError;
use crate::backend::{BackendError, KeyBackend, WrappedKey};
use crate::crypto;
use crate::document::{BOOTSTRAP_KID_PREFIX, MAX_KID_LEN};
use crate::secret::{KEY_LEN, SecretBytes, SecretKey, random_bytes};

/// The backend's name.
pub const LOCAL: &str = "local";
/// The shortest master secret an installation is configured with, in bytes
/// (the gateway's and the Control Plane's configuration refuse a shorter
/// one; HKDF needs a high-entropy input, and an `openssl rand -hex 32`
/// value is 64 characters).
pub const MIN_MASTER_LEN: usize = 32;
const BLOB_VERSION: u8 = 1;
const SALT_LEN: usize = 32;
/// The salt of the bootstrap derivation's extract step.
const BOOTSTRAP_SALT: &[u8] = b"brutor-keyring/v1/bootstrap";

/// The local backend.
pub struct LocalBackend {
    master: SecretBytes,
    key_ref: String,
}

impl std::fmt::Debug for LocalBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalBackend")
            .field("key_ref", &self.key_ref)
            .finish_non_exhaustive()
    }
}

/// The bootstrap version's material.
pub struct BootstrapVersion {
    /// Its key id: `boot-` and 11 hex digits of the master's fingerprint
    /// (16 characters, the longest key id).
    pub kid: String,
    /// Its derivation salt.
    pub salt: [u8; 32],
    /// Its root key.
    pub root: SecretKey,
}

impl LocalBackend {
    /// The backend for `master`. Its length is the configuration's to
    /// enforce ([`MIN_MASTER_LEN`]; see [`LocalBackend::new_checked`]); an
    /// empty one is refused here.
    pub fn new(master: &[u8]) -> Result<Self, KeyringError> {
        if master.is_empty() {
            return Err(KeyringError::Invalid(
                "the local key backend's master secret is empty".into(),
            ));
        }
        let fingerprint = crypto::hkdf(BOOTSTRAP_SALT, master, &[b"local-key-ref"])?;
        let key_ref = format!("{LOCAL}:{}", hex16(fingerprint.expose()));
        Ok(Self {
            master: SecretBytes::new(master.to_vec()),
            key_ref,
        })
    }

    /// [`LocalBackend::new`] for a master secret of at least
    /// [`MIN_MASTER_LEN`] bytes.
    pub fn new_checked(master: &[u8]) -> Result<Self, KeyringError> {
        if master.len() < MIN_MASTER_LEN {
            return Err(KeyringError::Invalid(format!(
                "the local key backend's master secret is at least {MIN_MASTER_LEN} bytes"
            )));
        }
        Self::new(master)
    }

    /// `local:<fingerprint of the master secret>`.
    pub fn key_ref(&self) -> &str {
        &self.key_ref
    }

    /// The bootstrap version of this master secret.
    pub fn bootstrap_version(&self) -> Result<BootstrapVersion, KeyringError> {
        let id = crypto::hkdf(BOOTSTRAP_SALT, &self.master, &[b"bootstrap-kid"])?;
        let salt = crypto::hkdf(BOOTSTRAP_SALT, &self.master, &[b"bootstrap-salt"])?;
        let root = crypto::hkdf(BOOTSTRAP_SALT, &self.master, &[b"bootstrap-root"])?;
        Ok(BootstrapVersion {
            kid: bootstrap_kid(id.expose()),
            salt: *salt.expose(),
            root,
        })
    }

    fn check_ref(&self, key_ref: &str) -> Result<(), BackendError> {
        if key_ref == self.key_ref {
            return Ok(());
        }
        Err(BackendError::Refused {
            backend: LOCAL.into(),
            key_ref: key_ref.into(),
            reason: format!(
                "it was wrapped under another master secret (this process holds {})",
                self.key_ref
            ),
        })
    }

    fn kek(&self, salt: &[u8]) -> Result<SecretKey, BackendError> {
        crypto::hkdf(salt, &self.master, &[b"local-kek"]).map_err(|e| BackendError::Refused {
            backend: LOCAL.into(),
            key_ref: self.key_ref.clone(),
            reason: e.to_string(),
        })
    }

    /// Wrap with a given salt and nonce (the published test vectors only).
    #[doc(hidden)]
    pub fn wrap_deterministic(
        &self,
        salt: [u8; SALT_LEN],
        nonce: [u8; crypto::GCM_NONCE_LEN],
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<WrappedKey, BackendError> {
        let kek = self.kek(&salt)?;
        let sealed = crypto::seal_with_nonce(&kek, nonce, aad, plaintext)
            .map_err(|e| refused(&self.key_ref, e))?;
        Ok(self.blob(&salt, sealed))
    }

    fn blob(&self, salt: &[u8], sealed: Vec<u8>) -> WrappedKey {
        let mut blob = Vec::with_capacity(1 + SALT_LEN + sealed.len());
        blob.push(BLOB_VERSION);
        blob.extend_from_slice(salt);
        blob.extend_from_slice(&sealed);
        WrappedKey {
            backend: LOCAL.into(),
            key_ref: self.key_ref.clone(),
            blob,
        }
    }
}

fn refused(key_ref: &str, e: impl std::fmt::Display) -> BackendError {
    BackendError::Refused {
        backend: LOCAL.into(),
        key_ref: key_ref.into(),
        reason: e.to_string(),
    }
}

/// The hex digits of the master's fingerprint in the bootstrap key id: as
/// many as fill it to [`MAX_KID_LEN`].
const BOOTSTRAP_KID_HEX: usize = MAX_KID_LEN - BOOTSTRAP_KID_PREFIX.len();
const _: () = assert!(BOOTSTRAP_KID_HEX >= 8 && BOOTSTRAP_KID_HEX <= 16);

/// The bootstrap version's key id for its derived id bytes: the one place it
/// is spelled.
fn bootstrap_kid(id: &[u8; KEY_LEN]) -> String {
    format!("{BOOTSTRAP_KID_PREFIX}{}", &hex16(id)[..BOOTSTRAP_KID_HEX])
}

fn hex16(bytes: &[u8; KEY_LEN]) -> String {
    bytes[..8].iter().map(|b| format!("{b:02x}")).collect()
}

#[async_trait::async_trait]
impl KeyBackend for LocalBackend {
    fn name(&self) -> &str {
        LOCAL
    }

    fn default_key_ref(&self) -> Option<String> {
        Some(self.key_ref.clone())
    }

    async fn wrap(
        &self,
        key_ref: &str,
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<WrappedKey, BackendError> {
        self.check_ref(key_ref)?;
        let salt = random_bytes(SALT_LEN).map_err(|e| refused(key_ref, e))?;
        let kek = self.kek(&salt)?;
        let sealed = crypto::seal(&kek, aad, plaintext).map_err(|e| refused(key_ref, e))?;
        Ok(self.blob(&salt, sealed))
    }

    async fn unwrap(&self, wrapped: &WrappedKey, aad: &[u8]) -> Result<SecretBytes, BackendError> {
        if wrapped.backend != LOCAL {
            return Err(refused(
                &wrapped.key_ref,
                format!("it names the backend {}", wrapped.backend),
            ));
        }
        self.check_ref(&wrapped.key_ref)?;
        let blob = &wrapped.blob;
        if blob.len() < 1 + SALT_LEN || blob[0] != BLOB_VERSION {
            return Err(refused(
                &wrapped.key_ref,
                "the wrapped key is not a local backend blob",
            ));
        }
        let kek = self.kek(&blob[1..1 + SALT_LEN])?;
        match crypto::open(&kek, aad, &blob[1 + SALT_LEN..])
            .map_err(|e| refused(&wrapped.key_ref, e))?
        {
            Some(plain) => Ok(plain),
            None => Err(refused(
                &wrapped.key_ref,
                "the wrapped key does not authenticate (altered, or bound to another key id)",
            )),
        }
    }

    fn bootstrap(&self, key_ref: &str) -> Result<BootstrapVersion, BackendError> {
        self.check_ref(key_ref)?;
        self.bootstrap_version().map_err(|e| refused(key_ref, e))
    }

    async fn health(&self) -> crate::backend::BackendHealth {
        use crate::backend::{BackendHealth, Protection, probe_round_trip};
        match probe_round_trip(self, &self.key_ref).await {
            Ok(()) => BackendHealth::healthy(
                LOCAL,
                Some(self.key_ref.clone()),
                Protection::Process,
                "the key-encryption key is derived from ENCRYPTION_KEY in this process",
            ),
            Err(e) => BackendHealth::unhealthy(
                LOCAL,
                Some(self.key_ref.clone()),
                Protection::Process,
                e.to_string(),
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MASTER: &[u8] = b"0123456789abcdef0123456789abcdef-local-test";

    #[tokio::test]
    async fn wraps_and_unwraps_bound_to_its_aad() {
        let local = LocalBackend::new(MASTER).unwrap();
        let wrapped = local
            .wrap(local.key_ref(), b"root-bytes", b"kid-a")
            .await
            .unwrap();
        assert_eq!(wrapped.backend, "local");
        assert_eq!(
            local.unwrap(&wrapped, b"kid-a").await.unwrap().as_slice(),
            b"root-bytes"
        );
        assert!(matches!(
            local.unwrap(&wrapped, b"kid-b").await,
            Err(BackendError::Refused { .. })
        ));
    }

    #[tokio::test]
    async fn another_master_secret_is_refused_by_name() {
        let a = LocalBackend::new(MASTER).unwrap();
        let b = LocalBackend::new(b"another-master-secret-of-32-bytes-or-more").unwrap();
        assert_ne!(a.key_ref(), b.key_ref());
        let wrapped = a.wrap(a.key_ref(), b"root", b"k").await.unwrap();
        let err = b.unwrap(&wrapped, b"k").await.unwrap_err();
        assert!(err.to_string().contains("another master secret"), "{err}");
    }

    #[tokio::test]
    async fn every_wrap_draws_its_own_salt() {
        let local = LocalBackend::new(MASTER).unwrap();
        let one = local.wrap(local.key_ref(), b"root", b"k").await.unwrap();
        let two = local.wrap(local.key_ref(), b"root", b"k").await.unwrap();
        assert_ne!(one.blob[1..33], two.blob[1..33]);
    }

    #[test]
    fn a_short_master_secret_is_refused_where_it_is_checked() {
        assert!(LocalBackend::new(&[]).is_err());
        assert!(LocalBackend::new_checked(&[7u8; 31]).is_err());
        assert!(LocalBackend::new_checked(&[7u8; 32]).is_ok());
    }

    #[test]
    fn the_bootstrap_version_is_the_same_for_the_same_master() {
        let a = LocalBackend::new(MASTER)
            .unwrap()
            .bootstrap_version()
            .unwrap();
        let b = LocalBackend::new(MASTER)
            .unwrap()
            .bootstrap_version()
            .unwrap();
        let c = LocalBackend::new(b"another-master-secret-of-32-bytes-or-more")
            .unwrap()
            .bootstrap_version()
            .unwrap();
        assert_eq!(a.kid, b.kid);
        assert_eq!(a.root, b.root);
        assert_ne!(a.kid, c.kid);
        assert_ne!(a.root, c.root);
        assert!(a.kid.starts_with("boot-") && a.kid.len() == 16);
        assert!(crate::document::valid_kid(&a.kid));
    }
}
