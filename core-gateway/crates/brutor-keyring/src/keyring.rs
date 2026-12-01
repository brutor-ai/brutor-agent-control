// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! A loaded keyring and the handle the process shares.
//!
//! Key hierarchy:
//!
//! ```text
//! backend KEK (KMS key, HSM object, or the local master secret)
//!   └─ wraps  version root (32 random bytes, one per key id)
//!        └─ HKDF-SHA256(salt = the version's random salt,
//!                       info = "brutor-keyring/v1" | "seal" | purpose)      → the purpose's KEK
//!             └─ wraps  a fresh data key per value (envelope)               → AES-256-GCM
//!        └─ HKDF-SHA256(salt, info = "brutor-keyring/v1" | "derive" | purpose | context)
//!                                                                          → MAC and nonce keys
//! ```
//!
//! The encrypting version is the `active` one, or the `staged` one once its
//! activation time has passed. `staged`, `active` and `decrypt_only`
//! versions decrypt; a `retired` one never does and its root is never
//! unwrapped.

use std::sync::{Arc, Mutex, RwLock};

use crate::KeyringError;
use crate::audit::{KeyAuditSink, KeyEvent};
use crate::backend::Backends;
use crate::crypto;
use crate::document::{KeyringDocument, RootProtection, VersionState};
use crate::purpose::{Purpose, PurposeKind};
use crate::secret::SecretKey;

/// The additional data a version's wrapped root is bound to.
pub fn root_aad(kid: &str) -> Vec<u8> {
    crypto::info(&[b"root", kid.as_bytes()])
}

/// The check value of a root: a version whose root unwraps to other bytes
/// than it was created with is refused.
pub fn check_value(kid: &str, root: &SecretKey) -> [u8; 16] {
    let mac = crypto::hmac_sha256(root.expose(), &crypto::info(&[b"check", kid.as_bytes()]));
    let mut out = [0u8; 16];
    out.copy_from_slice(&mac[..16]);
    out
}

/// A version as loaded.
pub struct LoadedVersion {
    kid: String,
    state: VersionState,
    activate_at: Option<i64>,
    salt: [u8; 32],
    check: [u8; 16],
    /// `None` for a retired version.
    root: Option<SecretKey>,
}

impl LoadedVersion {
    /// The key id.
    pub fn kid(&self) -> &str {
        &self.kid
    }

    /// The state the document gives it.
    pub fn state(&self) -> VersionState {
        self.state
    }
}

/// A key derived for a caller, with the key id of the version it came from.
#[derive(Clone, Debug)]
pub struct DerivedKey {
    /// The version's key id: store or send it beside what the key produced.
    pub kid: String,
    /// The key.
    pub key: SecretKey,
}

/// What the keyring reports about one version.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct VersionStatus {
    pub kid: String,
    /// The state at the time asked (a staged version past its activation
    /// time reports `active`, the version it replaced `decrypt_only`).
    pub state: VersionState,
    pub encrypting: bool,
}

/// A loaded keyring. Immutable: a change is a new keyring installed in the
/// [`KeyringHandle`].
pub struct Keyring {
    source: String,
    versions: Vec<LoadedVersion>,
}

impl std::fmt::Debug for Keyring {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Keyring")
            .field("source", &self.source)
            .field(
                "kids",
                &self.versions.iter().map(|v| &v.kid).collect::<Vec<_>>(),
            )
            .finish()
    }
}

impl Keyring {
    /// Load `doc`: unwrap every root that is not retired through its
    /// backend and check it. All or nothing: a root that does not unwrap
    /// (backend unavailable, another key, altered) fails the whole load, and
    /// each failure is reported to `sink`.
    pub async fn load(
        doc: &KeyringDocument,
        backends: &Backends,
        source: &str,
        sink: &dyn KeyAuditSink,
    ) -> Result<Self, KeyringError> {
        doc.validate()?;
        let mut versions = Vec::with_capacity(doc.versions.len());
        for record in &doc.versions {
            let salt: [u8; 32] = record
                .salt
                .as_slice()
                .try_into()
                .map_err(|_| KeyringError::Invalid("salt".into()))?;
            let check: [u8; 16] = record
                .check
                .as_slice()
                .try_into()
                .map_err(|_| KeyringError::Invalid("check".into()))?;
            let root = if record.state == VersionState::Retired {
                None
            } else {
                let root = match &record.root {
                    RootProtection::Wrapped { wrapped } => {
                        let unwrapped = match backends.get(&wrapped.backend) {
                            Ok(backend) => backend.unwrap(wrapped, &root_aad(&record.kid)).await,
                            Err(e) => Err(e),
                        };
                        match unwrapped {
                            Ok(bytes) => SecretKey::from_slice(&bytes)?,
                            Err(e) => {
                                sink.record(&KeyEvent::BackendFailed {
                                    backend: wrapped.backend.clone(),
                                    key_ref: wrapped.key_ref.clone(),
                                    operation: "unwrap".into(),
                                    reason: e.to_string(),
                                });
                                return Err(KeyringError::Backend {
                                    kid: record.kid.clone(),
                                    source: e,
                                });
                            }
                        }
                    }
                    RootProtection::Destroyed { .. } => {
                        return Err(KeyringError::Invalid(format!(
                            "{}: the root of a version that is not retired is destroyed",
                            record.kid
                        )));
                    }
                    RootProtection::Bootstrap { key_ref } => {
                        let derived = backends
                            .get(crate::local::LOCAL)
                            .map_err(|e| KeyringError::Backend {
                                kid: record.kid.clone(),
                                source: e,
                            })?
                            .bootstrap(key_ref)
                            .map_err(|e| KeyringError::Backend {
                                kid: record.kid.clone(),
                                source: e,
                            })?;
                        if derived.kid != record.kid || derived.salt != salt {
                            return Err(KeyringError::Invalid(format!(
                                "{}: the bootstrap version does not belong to this master secret",
                                record.kid
                            )));
                        }
                        derived.root
                    }
                };
                if !crypto::equal(&check_value(&record.kid, &root), &check) {
                    return Err(KeyringError::Invalid(format!(
                        "{}: the root does not match its check value",
                        record.kid
                    )));
                }
                Some(root)
            };
            versions.push(LoadedVersion {
                kid: record.kid.clone(),
                state: record.state,
                activate_at: record.activate_at,
                salt,
                check,
                root,
            });
        }
        Ok(Self {
            source: source.to_owned(),
            versions,
        })
    }

    /// The keyring of an installation without a keyring document: its
    /// bootstrap version only, derived from the master secret.
    pub fn bootstrap(local: &crate::local::LocalBackend) -> Result<Self, KeyringError> {
        let b = local.bootstrap_version()?;
        let check = check_value(&b.kid, &b.root);
        Ok(Self {
            source: "bootstrap".into(),
            versions: vec![LoadedVersion {
                kid: b.kid,
                state: VersionState::Active,
                activate_at: None,
                salt: b.salt,
                check,
                root: Some(b.root),
            }],
        })
    }

    /// Where this keyring was loaded from.
    pub fn source(&self) -> &str {
        &self.source
    }

    fn effective(&self, v: &LoadedVersion, now: i64) -> VersionState {
        let staged_live = self
            .versions
            .iter()
            .any(|s| s.state == VersionState::Staged && s.activate_at.is_some_and(|t| t <= now));
        match v.state {
            VersionState::Staged if v.activate_at.is_some_and(|t| t <= now) => VersionState::Active,
            VersionState::Active if staged_live => VersionState::DecryptOnly,
            state => state,
        }
    }

    /// The version that seals and derives at `now`.
    pub fn encrypting(&self, now: i64) -> &LoadedVersion {
        self.versions
            .iter()
            .find(|v| v.state == VersionState::Staged && v.activate_at.is_some_and(|t| t <= now))
            .or_else(|| {
                self.versions
                    .iter()
                    .find(|v| v.state == VersionState::Active)
            })
            .expect("a validated keyring has an active version")
    }

    /// The encrypting key id at `now`.
    pub fn encrypting_kid(&self, now: i64) -> &str {
        &self.encrypting(now).kid
    }

    /// The version `kid`, if it decrypts. An unknown and a retired key id
    /// are refused by name.
    pub fn decrypting(&self, kid: &str) -> Result<&LoadedVersion, KeyringError> {
        let v = self
            .versions
            .iter()
            .find(|v| v.kid == kid)
            .ok_or_else(|| KeyringError::UnknownKid(kid.to_owned()))?;
        if v.root.is_none() {
            return Err(KeyringError::RetiredKid(kid.to_owned()));
        }
        Ok(v)
    }

    /// Every version, with its state at `now`.
    pub fn status(&self, now: i64) -> Vec<VersionStatus> {
        let encrypting = self.encrypting_kid(now).to_owned();
        self.versions
            .iter()
            .map(|v| VersionStatus {
                kid: v.kid.clone(),
                state: self.effective(v, now),
                encrypting: v.kid == encrypting,
            })
            .collect()
    }

    fn root(v: &LoadedVersion) -> Result<&SecretKey, KeyringError> {
        v.root
            .as_ref()
            .ok_or_else(|| KeyringError::RetiredKid(v.kid.clone()))
    }

    /// The key that wraps data keys for `purpose` under version `v`.
    pub(crate) fn sealing_kek(
        v: &LoadedVersion,
        purpose: Purpose,
    ) -> Result<SecretKey, KeyringError> {
        if purpose.kind() != PurposeKind::Seal {
            return Err(KeyringError::WrongPurpose(format!(
                "{purpose} derives keys; it does not seal"
            )));
        }
        crypto::hkdf(
            &v.salt,
            Self::root(v)?.expose(),
            &[b"seal", purpose.label().as_bytes()],
        )
    }

    fn derive_from(
        v: &LoadedVersion,
        purpose: Purpose,
        context: &[u8],
    ) -> Result<DerivedKey, KeyringError> {
        if purpose.kind() != PurposeKind::Derive {
            return Err(KeyringError::WrongPurpose(format!(
                "{purpose} seals values; it derives no key"
            )));
        }
        let key = crypto::hkdf(
            &v.salt,
            Self::root(v)?.expose(),
            &[b"derive", purpose.label().as_bytes(), context],
        )?;
        Ok(DerivedKey {
            kid: v.kid.clone(),
            key,
        })
    }

    /// Refuses a purpose that does not rotate on a rotating derivation: its
    /// key would move at the next activation.
    fn rotating(purpose: Purpose) -> Result<(), KeyringError> {
        if purpose.rotates() {
            Ok(())
        } else {
            Err(KeyringError::WrongPurpose(format!(
                "{purpose} does not rotate: its key is the keying version's (derive_stable)"
            )))
        }
    }

    /// The key for `purpose` and `context` (a tenant id, or empty) from the
    /// encrypting version. Store or send its `kid` with what it produces.
    /// Refused for a purpose that does not rotate ([`Self::derive_stable`]).
    pub fn derive(
        &self,
        purpose: Purpose,
        context: &[u8],
        now: i64,
    ) -> Result<DerivedKey, KeyringError> {
        Self::rotating(purpose)?;
        Self::derive_from(self.encrypting(now), purpose, context)
    }

    /// The keying version: the oldest version that is active or decrypts
    /// only ([`KeyringDocument::keying_version`]). The time plays no part:
    /// a staged version past its activation time is never it.
    pub fn keying(&self) -> &LoadedVersion {
        self.versions
            .iter()
            .find(|v| matches!(v.state, VersionState::Active | VersionState::DecryptOnly))
            .expect("a validated keyring has an active version")
    }

    /// The keying version's key id.
    pub fn keying_kid(&self) -> &str {
        &self.keying().kid
    }

    /// The key for `purpose` (one that does not rotate,
    /// [`Purpose::rotates`]) and `context` from the keying version: the same
    /// key through every rotation, until that version is retired as an
    /// acknowledged split. Refused for a rotating purpose.
    pub fn derive_stable(
        &self,
        purpose: Purpose,
        context: &[u8],
    ) -> Result<DerivedKey, KeyringError> {
        if purpose.rotates() {
            return Err(KeyringError::WrongPurpose(format!(
                "{purpose} rotates: its key is the encrypting version's (derive)"
            )));
        }
        Self::derive_from(self.keying(), purpose, context)
    }

    /// The key for `purpose` and `context` from version `kid` (to verify
    /// what that version produced).
    pub fn derive_with(
        &self,
        kid: &str,
        purpose: Purpose,
        context: &[u8],
    ) -> Result<DerivedKey, KeyringError> {
        Self::derive_from(self.decrypting(kid)?, purpose, context)
    }

    /// The key for `purpose` and `context` from every version that
    /// decrypts, the encrypting one first: a lookup by keyed hash tries each
    /// while values under older versions are re-keyed. Refused for a purpose
    /// that does not rotate.
    pub fn derive_all(
        &self,
        purpose: Purpose,
        context: &[u8],
        now: i64,
    ) -> Result<Vec<DerivedKey>, KeyringError> {
        Self::rotating(purpose)?;
        let encrypting = self.encrypting(now);
        let mut out = vec![Self::derive_from(encrypting, purpose, context)?];
        for v in &self.versions {
            if v.kid != encrypting.kid && v.root.is_some() {
                out.push(Self::derive_from(v, purpose, context)?);
            }
        }
        Ok(out)
    }

    /// Whether a change from `self` to `next` keeps every key that may
    /// still protect data, and the events it makes. Refused: a version that
    /// is not retired is missing from `next`; a version's material changed;
    /// a retired version came back.
    pub fn transition_to(&self, next: &Keyring, now: i64) -> Result<Vec<KeyEvent>, String> {
        let mut events = Vec::new();
        for old in &self.versions {
            match next.versions.iter().find(|n| n.kid == old.kid) {
                None if old.state != VersionState::Retired => {
                    return Err(format!(
                        "the new keyring drops the version {} ({}), which may still protect data; \
                         retire it after its values are re-encrypted instead",
                        old.kid, old.state
                    ));
                }
                None => {}
                Some(new) => {
                    if !crypto::equal(&new.check, &old.check) {
                        return Err(format!(
                            "the version {} has other key material in the new keyring",
                            old.kid
                        ));
                    }
                    if old.state == VersionState::Retired && new.state != VersionState::Retired {
                        return Err(format!("the retired version {} cannot come back", old.kid));
                    }
                    if old.state != new.state {
                        events.push(KeyEvent::StateChanged {
                            kid: old.kid.clone(),
                            from: old.state.to_string(),
                            to: new.state.to_string(),
                        });
                    }
                }
            }
        }
        for new in &next.versions {
            if !self.versions.iter().any(|o| o.kid == new.kid) {
                events.push(KeyEvent::StateChanged {
                    kid: new.kid.clone(),
                    from: "absent".into(),
                    to: new.state.to_string(),
                });
            }
        }
        let (before, after) = (self.encrypting_kid(now), next.encrypting_kid(now));
        if before != after {
            events.push(KeyEvent::VersionActivated {
                kid: after.to_owned(),
                previous: before.to_owned(),
            });
        }
        let (before, after) = (self.keying_kid(), next.keying_kid());
        if before != after {
            events.push(KeyEvent::AssertedIdsSplit {
                from: before.to_owned(),
                to: after.to_owned(),
            });
        }
        Ok(events)
    }
}

/// The keyring the process uses, swapped whole on a change. Every clone of
/// a service that holds the handle sees the same keyring.
pub struct KeyringHandle {
    current: RwLock<Arc<Keyring>>,
    last_encrypting: Mutex<String>,
    sink: Arc<dyn KeyAuditSink>,
}

impl std::fmt::Debug for KeyringHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyringHandle")
            .field("current", &self.current())
            .finish()
    }
}

impl KeyringHandle {
    /// A handle on `keyring`; reports its loading to `sink`.
    pub fn new(keyring: Keyring, sink: Arc<dyn KeyAuditSink>, now: i64) -> Self {
        let encrypting = keyring.encrypting_kid(now).to_owned();
        sink.record(&KeyEvent::KeyringLoaded {
            source: keyring.source.clone(),
            encrypting: encrypting.clone(),
            kids: keyring.versions.iter().map(|v| v.kid.clone()).collect(),
        });
        Self {
            current: RwLock::new(Arc::new(keyring)),
            last_encrypting: Mutex::new(encrypting),
            sink,
        }
    }

    /// The keyring in use.
    pub fn current(&self) -> Arc<Keyring> {
        match self.current.read() {
            Ok(k) => k.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    /// Where events go.
    pub fn sink(&self) -> &Arc<dyn KeyAuditSink> {
        &self.sink
    }

    /// Install `next` if the change keeps every key that may still protect
    /// data ([`Keyring::transition_to`]); otherwise keep the current one
    /// and report the refusal.
    pub fn install(&self, next: Keyring, now: i64) -> Result<(), KeyringError> {
        let current = self.current();
        let events = match current.transition_to(&next, now) {
            Ok(events) => events,
            Err(reason) => {
                self.sink.record(&KeyEvent::KeyringChangeRefused {
                    source: next.source.clone(),
                    reason: reason.clone(),
                });
                return Err(KeyringError::Refused(reason));
            }
        };
        let encrypting = next.encrypting_kid(now).to_owned();
        let changed = !events.is_empty() || current.source != next.source;
        let kids = next.versions.iter().map(|v| v.kid.clone()).collect();
        let source = next.source.clone();
        match self.current.write() {
            Ok(mut slot) => *slot = Arc::new(next),
            Err(poisoned) => *poisoned.into_inner() = Arc::new(next),
        }
        if let Ok(mut last) = self.last_encrypting.lock() {
            *last = encrypting.clone();
        }
        for event in &events {
            self.sink.record(event);
        }
        if changed {
            self.sink.record(&KeyEvent::KeyringLoaded {
                source,
                encrypting,
                kids,
            });
        }
        Ok(())
    }

    /// Replace the keyring without the transition check. Only for a handle
    /// nothing was sealed, opened or derived with yet (a process that
    /// starts on its configured keyring instead of the bootstrap one): the
    /// check protects data a keyring sealed, and there is none.
    pub fn replace_initial(&self, next: Keyring, now: i64) {
        let encrypting = next.encrypting_kid(now).to_owned();
        self.sink.record(&KeyEvent::KeyringLoaded {
            source: next.source.clone(),
            encrypting: encrypting.clone(),
            kids: next.versions.iter().map(|v| v.kid.clone()).collect(),
        });
        match self.current.write() {
            Ok(mut slot) => *slot = Arc::new(next),
            Err(poisoned) => *poisoned.into_inner() = Arc::new(next),
        }
        if let Ok(mut last) = self.last_encrypting.lock() {
            *last = encrypting;
        }
    }

    /// Report a staged version that became the encrypting one by time,
    /// once. Call it periodically (the reload loop does).
    pub fn observe(&self, now: i64) {
        let encrypting = self.current().encrypting_kid(now).to_owned();
        let Ok(mut last) = self.last_encrypting.lock() else {
            return;
        };
        if *last != encrypting {
            self.sink.record(&KeyEvent::VersionActivated {
                kid: encrypting.clone(),
                previous: last.clone(),
            });
            *last = encrypting;
        }
    }
}
