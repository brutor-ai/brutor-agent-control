// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Changes to a keyring document: create, stage, activate, retire, rewrap.
//! Each records an audit event, and each produces a document the running
//! components accept ([`crate::Keyring::transition_to`]).
//!
//! A rotation is online and has three steps:
//!
//! 1. **Stage** a new version with an activation time at least one reload
//!    interval of every component away. Every component loads it and can
//!    decrypt under it before anything is sealed under it.
//! 2. At the activation time the staged version becomes the encrypting one
//!    in every component at once, by time; the old one decrypts only.
//!    **Activate** writes that state into the document.
//! 3. Re-encryption moves every value under the old version to the new one,
//!    in the background. When nothing is left under the old version it is
//!    **retired**.
//!
//! Both versions decrypt from step 1 until the retirement.

use crate::KeyringError;
use crate::audit::{KeyAuditSink, KeyEvent};
use crate::backend::{Backends, KeyBackend};
use crate::document::{
    FORMAT, KeyringDocument, MAX_KID_LEN, ROTATION_KID_PREFIX, RootProtection, VersionRecord,
    VersionState,
};
use crate::keyring::{check_value, root_aad};
use crate::local::LocalBackend;
use crate::purpose::Purpose;
use crate::secret::{SecretKey, random_bytes};

/// The random bytes of a rotation's key id (two hex digits each).
const ROTATION_KID_BYTES: usize = 6;
const _: () = assert!(ROTATION_KID_PREFIX.len() + 2 * ROTATION_KID_BYTES <= MAX_KID_LEN);

/// A fresh key id: `kr-` and 12 random hex digits.
pub fn new_kid() -> Result<String, KeyringError> {
    let bytes = random_bytes(ROTATION_KID_BYTES)?;
    Ok(format!(
        "{ROTATION_KID_PREFIX}{}",
        bytes.iter().map(|b| format!("{b:02x}")).collect::<String>()
    ))
}

async fn generate(
    backend: &dyn KeyBackend,
    key_ref: &str,
    state: VersionState,
    now: i64,
    activate_at: Option<i64>,
    sink: &dyn KeyAuditSink,
) -> Result<VersionRecord, KeyringError> {
    let kid = new_kid()?;
    let root = SecretKey::generate()?;
    let salt = random_bytes(32)?;
    let wrapped = match backend.wrap(key_ref, root.expose(), &root_aad(&kid)).await {
        Ok(w) => w,
        Err(e) => {
            sink.record(&KeyEvent::BackendFailed {
                backend: backend.name().into(),
                key_ref: key_ref.into(),
                operation: "wrap".into(),
                reason: e.to_string(),
            });
            return Err(KeyringError::Backend { kid, source: e });
        }
    };
    sink.record(&KeyEvent::VersionCreated {
        kid: kid.clone(),
        state: state.to_string(),
        backend: wrapped.backend.clone(),
        key_ref: wrapped.key_ref.clone(),
        activate_at,
    });
    Ok(VersionRecord {
        check: check_value(&kid, &root).to_vec(),
        kid,
        state,
        created_at: now,
        activate_at,
        retired_at: None,
        salt,
        root: RootProtection::Wrapped { wrapped },
    })
}

/// A new document with one active version wrapped by `backend` under
/// `key_ref`.
pub async fn init(
    backend: &dyn KeyBackend,
    key_ref: &str,
    now: i64,
    sink: &dyn KeyAuditSink,
) -> Result<KeyringDocument, KeyringError> {
    let version = generate(backend, key_ref, VersionState::Active, now, None, sink).await?;
    let doc = KeyringDocument {
        format: FORMAT.into(),
        versions: vec![version],
    };
    doc.validate()?;
    Ok(doc)
}

/// The document of an installation that has run on its bootstrap version:
/// the bootstrap version, still active, and a new version staged to replace
/// it at `now + activation_delay`. The components accept it in place of the
/// bootstrap keyring because it keeps the bootstrap version.
pub async fn init_from_bootstrap(
    local: &LocalBackend,
    backend: &dyn KeyBackend,
    key_ref: &str,
    now: i64,
    activation_delay: i64,
    sink: &dyn KeyAuditSink,
) -> Result<KeyringDocument, KeyringError> {
    let boot = local.bootstrap_version()?;
    let bootstrap = VersionRecord {
        check: check_value(&boot.kid, &boot.root).to_vec(),
        kid: boot.kid,
        state: VersionState::Active,
        created_at: 0,
        activate_at: None,
        retired_at: None,
        salt: boot.salt.to_vec(),
        root: RootProtection::Bootstrap {
            key_ref: local.key_ref().to_owned(),
        },
    };
    let mut doc = KeyringDocument {
        format: FORMAT.into(),
        versions: vec![bootstrap],
    };
    stage(&mut doc, backend, key_ref, now, activation_delay, sink).await?;
    Ok(doc)
}

/// Every component lists the versions oldest first (the key table by
/// `created_at`), and the oldest that decrypts keys the asserted run and
/// session ids ([`KeyringDocument::keying_version`]). A new version must
/// therefore be created after every version listed: one created at or
/// before the newest (a clock behind the one that staged it) would be
/// listed before it in the table and, at its activation, silently take the
/// asserted ids' key. Refused, as the Control Plane's stage refuses it, so
/// the order is the order the versions were made in.
fn refuse_a_clock_behind(doc: &KeyringDocument, now: i64) -> Result<(), KeyringError> {
    let Some(newest) = doc
        .versions
        .iter()
        .max_by(|a, b| (a.created_at, &a.kid).cmp(&(b.created_at, &b.kid)))
    else {
        return Ok(());
    };
    if now <= newest.created_at {
        return Err(KeyringError::Refused(format!(
            "this clock ({now}) is at or before the newest version's creation time ({}, {}): a version \
             created now would be listed before it; nothing is staged. Check the clocks of the Control \
             Plane replicas (NTP) and stage again once this one is past it",
            newest.created_at, newest.kid
        )));
    }
    Ok(())
}

/// Stage a new version that becomes the encrypting one at
/// `now + activation_delay`. Refused while another version is staged, and
/// at or before the newest version's creation time.
pub async fn stage(
    doc: &mut KeyringDocument,
    backend: &dyn KeyBackend,
    key_ref: &str,
    now: i64,
    activation_delay: i64,
    sink: &dyn KeyAuditSink,
) -> Result<String, KeyringError> {
    doc.validate()?;
    if activation_delay < 0 {
        return Err(KeyringError::Invalid(
            "the activation delay is not negative".into(),
        ));
    }
    if let Some(staged) = doc.staged() {
        return Err(KeyringError::Refused(format!(
            "the version {} is already staged; activate it first",
            staged.kid
        )));
    }
    refuse_a_clock_behind(doc, now)?;
    let activate_at = now + activation_delay;
    let version = generate(
        backend,
        key_ref,
        VersionState::Staged,
        now,
        Some(activate_at),
        sink,
    )
    .await?;
    let kid = version.kid.clone();
    doc.versions.push(version);
    doc.validate()?;
    Ok(kid)
}

/// Write the activation of the staged version into the document once its
/// activation time has passed: the staged version becomes `active`, the
/// active one `decrypt_only`. `Ok(None)` when nothing is staged.
pub fn activate(
    doc: &mut KeyringDocument,
    now: i64,
    sink: &dyn KeyAuditSink,
) -> Result<Option<String>, KeyringError> {
    doc.validate()?;
    let Some(staged) = doc.staged().cloned() else {
        return Ok(None);
    };
    let at = staged.activate_at.unwrap_or(i64::MAX);
    if at > now {
        return Err(KeyringError::Refused(format!(
            "the version {} activates at {at}; every component must have loaded it first",
            staged.kid
        )));
    }
    let previous = doc.active().map(|v| v.kid.clone()).unwrap_or_default();
    if let Some(v) = doc.version_mut(&previous) {
        v.state = VersionState::DecryptOnly;
    }
    if let Some(v) = doc.version_mut(&staged.kid) {
        v.state = VersionState::Active;
        v.activate_at = None;
    }
    doc.validate()?;
    sink.record(&KeyEvent::StateChanged {
        kid: previous.clone(),
        from: VersionState::Active.to_string(),
        to: VersionState::DecryptOnly.to_string(),
    });
    sink.record(&KeyEvent::StateChanged {
        kid: staged.kid.clone(),
        from: VersionState::Staged.to_string(),
        to: VersionState::Active.to_string(),
    });
    Ok(Some(staged.kid))
}

/// The least time between staging a version and its activation: more than
/// two reload intervals (each at most 120 s) of every component, plus skew.
pub const ACTIVATION_FLOOR_SECS: i64 = 300;

/// How long a version stays `decrypt_only` before it may be retired: the
/// activation floor (every component has seen it stop sealing) and the
/// longest overlap any purpose registers ([`Purpose::min_decrypt_only_secs`]).
pub fn retirement_wait_secs() -> i64 {
    Purpose::ALL
        .iter()
        .map(|p| p.min_decrypt_only_secs())
        .fold(ACTIVATION_FLOOR_SECS, i64::max)
}

/// What a retirement checks, counted by the caller over the installation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RetirementCheck {
    /// When the version stopped sealing (epoch seconds).
    pub decrypt_only_since: i64,
    /// Stored values still sealed under it.
    pub remaining: u64,
    /// Records that cite it for a purpose whose products are kept
    /// ([`Purpose::cited`]).
    pub citations: u64,
    /// The caller acknowledges that retiring the keying version
    /// ([`KeyringDocument::keying_version`]) splits the asserted runs and
    /// sessions: their key ([`Purpose::AssertedId`]) becomes the next
    /// version's, so every run id and session id a client asserts again is
    /// a new run or session (its spend and its ceilings start anew). The
    /// keying version is refused without it; any other version ignores it.
    pub split_asserted_ids: bool,
}

/// Retire `kid`, a `decrypt_only` version: refused unless it has decrypted
/// only for [`retirement_wait_secs`], no stored value is sealed under it,
/// no record cites it, and, when it is the keying version (the asserted run
/// and session ids' key), the retirement acknowledges the split
/// ([`RetirementCheck::split_asserted_ids`]). Its root is destroyed (a bootstrap version's,
/// derived from the master secret, cannot be): a retired version never
/// decrypts again, and a backup of the keyring cannot bring it back.
pub fn retire(
    doc: &mut KeyringDocument,
    kid: &str,
    check: RetirementCheck,
    now: i64,
    sink: &dyn KeyAuditSink,
) -> Result<(), KeyringError> {
    doc.validate()?;
    let state = doc
        .version(kid)
        .map(|v| v.state)
        .ok_or_else(|| KeyringError::UnknownKid(kid.into()))?;
    if state != VersionState::DecryptOnly {
        return Err(KeyringError::Refused(format!(
            "the version {kid} is {state}; only a decrypt_only version is retired"
        )));
    }
    let wait = retirement_wait_secs();
    if check.decrypt_only_since + wait > now {
        return Err(KeyringError::Refused(format!(
            "the version {kid} has decrypted only since {}; it is retired {wait} seconds after that at the earliest",
            check.decrypt_only_since
        )));
    }
    if check.remaining > 0 {
        return Err(KeyringError::Refused(format!(
            "{} stored values are still under {kid}; re-encrypt them first",
            check.remaining
        )));
    }
    if check.citations > 0 {
        return Err(KeyringError::Refused(format!(
            "{} records still cite {kid}; a cited version is never destroyed",
            check.citations
        )));
    }
    let splits = doc.keying_version().is_some_and(|v| v.kid == kid);
    if splits && !check.split_asserted_ids {
        return Err(KeyringError::Refused(format!(
            "the version {kid} keys the asserted run and session ids (X-Brutor-Run-Id, \
             X-Brutor-Session-Id): retiring it gives them the next version's key, so every run \
             and session a client asserts again starts anew, its spend and ceilings with it. \
             Retire it with split_asserted_ids to accept that, or keep it decrypt_only"
        )));
    }
    if let Some(v) = doc.version_mut(kid) {
        v.state = VersionState::Retired;
        v.retired_at = Some(now);
        if let RootProtection::Wrapped { wrapped } = &v.root {
            v.root = RootProtection::Destroyed {
                key_ref: wrapped.key_ref.clone(),
            };
        }
    }
    doc.validate()?;
    sink.record(&KeyEvent::StateChanged {
        kid: kid.into(),
        from: state.to_string(),
        to: VersionState::Retired.to_string(),
    });
    if splits && let Some(next) = doc.keying_version() {
        sink.record(&KeyEvent::AssertedIdsSplit {
            from: kid.into(),
            to: next.kid.clone(),
        });
    }
    Ok(())
}

/// Re-wrap the root of every version that is not retired under `to` and
/// `key_ref` (a new KMS key, or a move from the local backend to a KMS).
/// The roots, and so every stored value, stay as they are: nothing is
/// re-encrypted. A bootstrap version cannot be re-wrapped (it is derived);
/// it is retired after a rotation instead. Returns how many were re-wrapped.
pub async fn rewrap(
    doc: &mut KeyringDocument,
    from: &Backends,
    to: &dyn KeyBackend,
    key_ref: &str,
    sink: &dyn KeyAuditSink,
) -> Result<usize, KeyringError> {
    doc.validate()?;
    let mut next = doc.clone();
    let mut events = Vec::new();
    for v in next.versions.iter_mut() {
        if v.state == VersionState::Retired {
            continue;
        }
        let RootProtection::Wrapped { wrapped } = &v.root else {
            continue;
        };
        let aad = root_aad(&v.kid);
        let failed = |op: &str, backend: &str, kref: &str, e: &crate::backend::BackendError| {
            KeyEvent::BackendFailed {
                backend: backend.into(),
                key_ref: kref.into(),
                operation: op.into(),
                reason: e.to_string(),
            }
        };
        let root = match from.get(&wrapped.backend) {
            Ok(b) => b.unwrap(wrapped, &aad).await,
            Err(e) => Err(e),
        };
        let root = match root {
            Ok(r) => r,
            Err(e) => {
                sink.record(&failed("unwrap", &wrapped.backend, &wrapped.key_ref, &e));
                return Err(KeyringError::Backend {
                    kid: v.kid.clone(),
                    source: e,
                });
            }
        };
        let root = SecretKey::from_slice(&root)?;
        if check_value(&v.kid, &root).as_slice() != v.check.as_slice() {
            return Err(KeyringError::Invalid(format!(
                "{}: the root does not match its check value",
                v.kid
            )));
        }
        let rewrapped = match to.wrap(key_ref, root.expose(), &aad).await {
            Ok(w) => w,
            Err(e) => {
                sink.record(&failed("wrap", to.name(), key_ref, &e));
                return Err(KeyringError::Backend {
                    kid: v.kid.clone(),
                    source: e,
                });
            }
        };
        events.push(KeyEvent::RootRewrapped {
            kid: v.kid.clone(),
            from_backend: wrapped.backend.clone(),
            from_key_ref: wrapped.key_ref.clone(),
            to_backend: rewrapped.backend.clone(),
            to_key_ref: rewrapped.key_ref.clone(),
        });
        v.root = RootProtection::Wrapped { wrapped: rewrapped };
    }
    next.validate()?;
    // All or nothing: the document changes only when every root re-wrapped.
    *doc = next;
    for e in &events {
        sink.record(e);
    }
    Ok(events.len())
}
