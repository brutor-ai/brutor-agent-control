// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The installation keyring.
//!
//! * **Versions.** The installation's root key has versions, each with a
//!   key id and a state: `staged`, `active`, `decrypt_only`, `retired`
//!   ([`document`]). Every sealed value and every derived-key use carries
//!   the key id of the version that made it, so several versions are in use
//!   at once during a rotation and each value finds its own.
//! * **Backends.** Each version's root is random and wrapped by a key
//!   backend ([`backend`]): the local backend ([`local`]) keeps its key
//!   encryption key in the process, derived from the master secret; the
//!   provider backends ([`providers`]: AWS KMS, Google Cloud KMS, Azure Key
//!   Vault, Vault Transit, PKCS#11) keep it in a KMS, Vault or an HSM. A
//!   provider backend also signs with asymmetric keys it holds
//!   ([`signing`]).
//! * **Purposes.** No key is used for two things. Each purpose's keys are
//!   derived from the version's root with HKDF-SHA256 over the version's
//!   random salt and a per-purpose label ([`purpose`]).
//! * **Envelopes.** A stored value is sealed under a fresh data key, and the
//!   data key under the purpose's key ([`envelope`]).
//! * **Rotation.** Stage, activate by time, re-encrypt in the background,
//!   retire ([`rotation`], [`reencrypt`]); every step is audited
//!   ([`audit`]).
//! * **Storage.** The installation keeps the versions in its key table, one
//!   row per version ([`table`]), which every component reads.

#![forbid(unsafe_code)]

pub mod audit;
pub mod backend;
pub mod context;
#[cfg(feature = "cose")]
pub mod cose;
mod crypto;
pub mod document;
pub mod envelope;
pub mod keyring;
pub mod local;
pub mod providers;
pub mod purpose;
pub mod reencrypt;
pub mod rotation;
pub mod secret;
pub mod signing;
pub mod table;

pub use audit::{KeyAuditSink, KeyEvent, MemorySink, TracingSink};
pub use backend::{BackendError, BackendHealth, Backends, KeyBackend, Protection, WrappedKey};
pub use context::{Row, field_context, json_pointer, row_context};
pub use document::{KeyringDocument, MAX_KID_LEN, RootProtection, VersionRecord, VersionState};
pub use envelope::EnvelopeHeader;
pub use keyring::{DerivedKey, Keyring, KeyringHandle, VersionStatus};
pub use local::LocalBackend;
pub use purpose::{
    CALL_CHAIN_LEEWAY_SECS, CALL_CHAIN_WINDOW_MAX_SECS, CARRIED_CONTINUITY_LIFETIME_SECS,
    FORWARDED_CANARY_CHALLENGE_LIFETIME_SECS, FORWARDED_CANARY_CHALLENGE_SKEW_SECS, Purpose,
    PurposeKind, SAVED_PLAN_LIFETIME_MAX_SECS, SESSION_CSRF_LEEWAY_SECS, SESSION_LIFETIME_MAX_SECS,
    SKILL_ACTIVATION_LIFETIME_MAX_SECS, TOKEN_LIFETIME_MAX_SECS, call_chain_overlap_secs,
    session_csrf_overlap_secs,
};
pub use secret::{SecretBytes, SecretKey};
/// Re-exported so a user of the crate wipes its own copies of key material
/// with the same implementation.
pub use zeroize;

/// Why a key operation failed. No variant carries key material or a value.
#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum KeyringError {
    /// A document, a key or an argument does not meet the rules.
    #[error("{0}")]
    Invalid(String),
    /// A cryptographic primitive failed.
    #[error("cryptographic failure: {0}")]
    Crypto(String),
    /// A backend did not unwrap or wrap a version's root.
    #[error("the root of key version {kid} is not available: {source}")]
    Backend {
        kid: String,
        #[source]
        source: BackendError,
    },
    /// The value is not an envelope.
    #[error("malformed value: {0}")]
    Malformed(String),
    /// The value names a key id the keyring does not know.
    #[error("the key id {0} is not in the keyring")]
    UnknownKid(String),
    /// The value names a retired key id.
    #[error("the key version {0} is retired and decrypts nothing")]
    RetiredKid(String),
    /// The value was sealed for another purpose, or a purpose was used the
    /// other way (sealing with a derive purpose).
    #[error("wrong purpose: {0}")]
    WrongPurpose(String),
    /// The value did not authenticate under its version: another context,
    /// altered bytes, or a key id rewritten.
    #[error("the value does not open under key version {0} (another context, or altered)")]
    NotOpened(String),
    /// A change was refused.
    #[error("refused: {0}")]
    Refused(String),
}

/// The current time, in epoch seconds.
pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}
