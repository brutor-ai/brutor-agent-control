// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Key backends: what protects the keyring's root keys at rest.
//!
//! A backend holds a key-encryption key (KEK) the keyring never sees: a
//! KMS key, a Vault Transit key, an HSM object, or for the local backend a
//! key derived from the installation's master secret. It wraps a root key
//! when a version is created and unwraps it when the keyring is loaded. It
//! is called only then: sealing and opening values never reaches the
//! backend, so a backend that is down stops a load or a rotation, never a
//! request served from a keyring already loaded.
//!
//! Every wrap binds additional data (the version's key id): a wrapped root
//! moved to another version's record does not unwrap.

use std::collections::BTreeMap;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};

use crate::secret::SecretBytes;

/// A root key as a backend wrapped it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WrappedKey {
    /// The backend that wrapped it (`local`, and the provider backends).
    pub backend: String,
    /// The backend's key: for the local backend `local:<fingerprint>`, for a
    /// KMS its key ARN or resource name.
    pub key_ref: String,
    /// The backend's ciphertext.
    #[serde(with = "b64")]
    pub blob: Vec<u8>,
}

/// Why a backend did not wrap or unwrap.
#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum BackendError {
    /// It could not be reached or did not answer in time. Retrying may help.
    #[error("the key backend {backend} is unavailable: {reason}")]
    Unavailable { backend: String, reason: String },
    /// It answered and refused: another key, a key it does not hold, a
    /// blob that does not authenticate, no permission.
    #[error("the key backend {backend} refused the key {key_ref}: {reason}")]
    Refused {
        backend: String,
        key_ref: String,
        reason: String,
    },
    /// No backend of that name is configured in this process.
    #[error("no key backend named {0} is configured")]
    NotConfigured(String),
}

/// How a backend keeps its key-encryption key, as the backend reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protection {
    /// In this process's memory (the local backend).
    Process,
    /// In the provider, as a software key (a Cloud KMS `SOFTWARE` key, a
    /// Key Vault `RSA` key, a Vault Transit key, a software PKCS#11 token).
    Software,
    /// In a hardware security module, never exportable (AWS KMS, a Cloud
    /// KMS `HSM` key, a Key Vault `RSA-HSM` key or Managed HSM, a hardware
    /// PKCS#11 slot).
    Hsm,
    /// In a key manager outside the provider (Cloud EKM, an AWS external
    /// key store).
    External,
    /// The backend could not say (it did not answer).
    Unknown,
}

impl Protection {
    /// The wire name.
    pub fn as_str(self) -> &'static str {
        match self {
            Protection::Process => "process",
            Protection::Software => "software",
            Protection::Hsm => "hsm",
            Protection::External => "external",
            Protection::Unknown => "unknown",
        }
    }
}

/// What a backend's health check found. It never carries key material.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackendHealth {
    /// The backend's name.
    pub backend: String,
    /// The key it wraps new roots under.
    pub key_ref: Option<String>,
    /// Whether the key answered, is enabled, has the expected purpose, and
    /// wrapped and unwrapped a probe value.
    pub healthy: bool,
    /// How the key is protected.
    pub protection: Protection,
    /// What was checked or what failed, in words.
    pub detail: String,
    /// When (epoch seconds).
    pub probed_at: i64,
}

impl BackendHealth {
    /// A healthy result.
    pub fn healthy(
        backend: &str,
        key_ref: Option<String>,
        protection: Protection,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            backend: backend.to_owned(),
            key_ref,
            healthy: true,
            protection,
            detail: detail.into(),
            probed_at: crate::now(),
        }
    }

    /// An unhealthy result.
    pub fn unhealthy(
        backend: &str,
        key_ref: Option<String>,
        protection: Protection,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            backend: backend.to_owned(),
            key_ref,
            healthy: false,
            protection,
            detail: detail.into(),
            probed_at: crate::now(),
        }
    }
}

/// The additional data of a health probe's wrap: no version's root is ever
/// bound to it (a version's is [`crate::keyring::root_aad`]).
pub fn probe_aad() -> Vec<u8> {
    crate::crypto::info(&[b"health-probe"])
}

/// Wrap a fresh random value under `key_ref` and unwrap it again: the
/// backend's credentials can do both, and the key answers. The value is
/// random and bound to [`probe_aad`], so it can never stand in for a root.
pub async fn probe_round_trip(backend: &dyn KeyBackend, key_ref: &str) -> Result<(), BackendError> {
    let value = crate::secret::random_bytes(32).map_err(|e| BackendError::Refused {
        backend: backend.name().to_owned(),
        key_ref: key_ref.to_owned(),
        reason: e.to_string(),
    })?;
    let aad = probe_aad();
    let wrapped = backend.wrap(key_ref, &value, &aad).await?;
    let back = backend.unwrap(&wrapped, &aad).await?;
    if !crate::crypto::equal(back.as_slice(), &value) {
        return Err(BackendError::Refused {
            backend: backend.name().to_owned(),
            key_ref: key_ref.to_owned(),
            reason: "the probe value unwrapped to other bytes".into(),
        });
    }
    Ok(())
}

/// A key backend.
#[async_trait::async_trait]
pub trait KeyBackend: Send + Sync {
    /// The backend's name, as written in [`WrappedKey::backend`].
    fn name(&self) -> &str;

    /// The key this backend wraps new roots under unless told otherwise.
    fn default_key_ref(&self) -> Option<String>;

    /// Wrap `plaintext` under `key_ref`, binding `aad`.
    async fn wrap(
        &self,
        key_ref: &str,
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<WrappedKey, BackendError>;

    /// Unwrap `wrapped`, which must have been wrapped with the same `aad`.
    async fn unwrap(&self, wrapped: &WrappedKey, aad: &[u8]) -> Result<SecretBytes, BackendError>;

    /// The bootstrap version derived from this backend's own secret. Only
    /// the local backend has one.
    fn bootstrap(&self, key_ref: &str) -> Result<crate::local::BootstrapVersion, BackendError> {
        Err(BackendError::Refused {
            backend: self.name().to_owned(),
            key_ref: key_ref.to_owned(),
            reason: "only the local backend derives a bootstrap version".into(),
        })
    }

    /// Check the backend: its key answers, is enabled and fit for wrapping,
    /// how it is protected, and a probe value wraps and unwraps
    /// ([`probe_round_trip`]). Never fails: a failure is an unhealthy result.
    async fn health(&self) -> BackendHealth;

    /// The backend as a signer of asymmetric keys it holds, if it signs
    /// ([`crate::signing`]).
    fn signer(&self) -> Option<&dyn crate::signing::KeySigner> {
        None
    }

    /// The backend as a creator of signing keys, if it creates them
    /// ([`crate::signing::KeyCreator`]).
    fn creator(&self) -> Option<&dyn crate::signing::KeyCreator> {
        None
    }
}

/// The backends configured in this process, by name.
#[derive(Clone, Default)]
pub struct Backends {
    by_name: BTreeMap<String, Arc<dyn KeyBackend>>,
}

impl Backends {
    /// No backends.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add `backend` (replacing one of the same name).
    pub fn with(mut self, backend: Arc<dyn KeyBackend>) -> Self {
        self.by_name.insert(backend.name().to_owned(), backend);
        self
    }

    /// The backend named `name`.
    pub fn get(&self, name: &str) -> Result<&Arc<dyn KeyBackend>, BackendError> {
        self.by_name
            .get(name)
            .ok_or_else(|| BackendError::NotConfigured(name.to_owned()))
    }

    /// The names of the configured backends.
    pub fn names(&self) -> Vec<String> {
        self.by_name.keys().cloned().collect()
    }

    /// Every configured backend.
    pub fn all(&self) -> impl Iterator<Item = &Arc<dyn KeyBackend>> {
        self.by_name.values()
    }
}

pub(crate) mod b64 {
    use super::*;

    pub fn serialize<S: serde::Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&STANDARD.encode(bytes))
    }

    pub fn deserialize<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(d)?;
        STANDARD
            .decode(text.as_bytes())
            .map_err(serde::de::Error::custom)
    }
}
