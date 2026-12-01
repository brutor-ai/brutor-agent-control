// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The keyring document: the versions of the installation's root key, each
//! with its state and its root wrapped by a key backend. It holds no clear
//! key material. The installation stores it in its key table
//! (`keyring_versions`, one row per version), which every component reads.
//!
//! A retired version's root is destroyed (`origin` `destroyed`): nothing can
//! unwrap it again, a backup of the keyring included.
//!
//! ```json
//! {"format": "brutor-keyring/2",
//!  "versions": [
//!   {"kid": "kr-5c0f2a9e1b7d", "state": "active", "created_at": 1763600000,
//!    "salt": "<base64, 32 bytes>", "check": "<base64, 16 bytes>",
//!    "root": {"origin": "wrapped",
//!             "wrapped": {"backend": "local", "key_ref": "local:…", "blob": "…"}}},
//!   {"kid": "boot-3a1f…", "state": "decrypt_only", "created_at": 0,
//!    "salt": "…", "check": "…",
//!    "root": {"origin": "bootstrap", "key_ref": "local:…"}}]}
//! ```

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::KeyringError;
use crate::backend::{WrappedKey, b64};

/// The one document format this crate reads and writes.
pub const FORMAT: &str = "brutor-keyring/2";
/// The most versions a document may list.
pub const MAX_VERSIONS: usize = 256;

/// A version's state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum VersionState {
    /// Created and distributed: it decrypts at once and becomes the
    /// encrypting version at its `activate_at`, when every component has had
    /// time to load it.
    Staged,
    /// The encrypting version.
    Active,
    /// Decrypts what it sealed; seals nothing. Its values are being
    /// re-encrypted under the active version.
    DecryptOnly,
    /// Decrypts nothing; kept so a value under it is refused by name. Its
    /// root is never unwrapped.
    Retired,
}

impl VersionState {
    /// The state's wire name.
    pub fn as_str(self) -> &'static str {
        match self {
            VersionState::Staged => "staged",
            VersionState::Active => "active",
            VersionState::DecryptOnly => "decrypt_only",
            VersionState::Retired => "retired",
        }
    }
}

impl std::fmt::Display for VersionState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// How a version's root is protected.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "origin", rename_all = "snake_case", deny_unknown_fields)]
pub enum RootProtection {
    /// A random root, wrapped by a key backend.
    Wrapped { wrapped: WrappedKey },
    /// The bootstrap version, derived from the local backend's master secret
    /// (`key_ref` names which one).
    Bootstrap { key_ref: String },
    /// A retired version's root, destroyed when it was retired: its wrap is
    /// erased, so nothing (not the master secret, not a backup of the
    /// keyring) can unwrap it again. `key_ref` names the key it was wrapped
    /// under, for the record.
    Destroyed { key_ref: String },
}

/// One version.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VersionRecord {
    /// The key id written into every envelope and derived-key use.
    pub kid: String,
    /// Its state.
    pub state: VersionState,
    /// When it was created (epoch seconds).
    pub created_at: i64,
    /// A staged version's activation time (epoch seconds).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activate_at: Option<i64>,
    /// When it was retired (epoch seconds).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retired_at: Option<i64>,
    /// The HKDF salt of every key derived from this version (32 random
    /// bytes; derived for the bootstrap version).
    #[serde(with = "b64")]
    pub salt: Vec<u8>,
    /// A 16-byte check value of the root: a root that unwraps to other
    /// bytes than the version was created with is refused.
    #[serde(with = "b64")]
    pub check: Vec<u8>,
    /// How the root is protected.
    pub root: RootProtection,
}

/// The longest key id: a run handle carries the key id it was sealed under,
/// and its grammar has room for 16 characters.
pub const MAX_KID_LEN: usize = 16;

/// What the bootstrap version's key id starts with; the hex digits of the
/// master's fingerprint fill it to [`MAX_KID_LEN`].
pub const BOOTSTRAP_KID_PREFIX: &str = "boot-";

/// What a rotation's new key id starts with; random hex digits follow.
pub const ROTATION_KID_PREFIX: &str = "kr-";

/// The keyring document.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyringDocument {
    /// [`FORMAT`].
    pub format: String,
    /// The versions, oldest first.
    pub versions: Vec<VersionRecord>,
}

/// Whether `kid` is a well-formed key id: 3 to [`MAX_KID_LEN`] characters
/// of lower-case letters, digits and `-`, starting with a letter.
pub fn valid_kid(kid: &str) -> bool {
    (3..=MAX_KID_LEN).contains(&kid.len())
        && kid.as_bytes()[0].is_ascii_lowercase()
        && kid
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

impl KeyringDocument {
    /// Parse and validate a document.
    pub fn from_json(text: &str) -> Result<Self, KeyringError> {
        let doc: Self = serde_json::from_str(text).map_err(|e| {
            KeyringError::Invalid(format!("the keyring document does not read: {e}"))
        })?;
        doc.validate()?;
        Ok(doc)
    }

    /// The document as pretty JSON (validated first).
    pub fn to_json(&self) -> Result<String, KeyringError> {
        self.validate()?;
        serde_json::to_string_pretty(self)
            .map_err(|e| KeyringError::Invalid(format!("the keyring document does not write: {e}")))
    }

    /// The version `kid`.
    pub fn version(&self, kid: &str) -> Option<&VersionRecord> {
        self.versions.iter().find(|v| v.kid == kid)
    }

    /// The version `kid`, mutably.
    pub fn version_mut(&mut self, kid: &str) -> Option<&mut VersionRecord> {
        self.versions.iter_mut().find(|v| v.kid == kid)
    }

    /// The `active` version.
    pub fn active(&self) -> Option<&VersionRecord> {
        self.versions
            .iter()
            .find(|v| v.state == VersionState::Active)
    }

    /// The `staged` version.
    pub fn staged(&self) -> Option<&VersionRecord> {
        self.versions
            .iter()
            .find(|v| v.state == VersionState::Staged)
    }

    /// The keying version: the oldest listed version that is `active` or
    /// `decrypt_only`. The key of a purpose that does not rotate
    /// ([`crate::Purpose::rotates`], the asserted run and session ids) is
    /// this version's. Staging and activating a version never moves it, and
    /// neither does retiring a later one; retiring it moves it to the next
    /// version, which [`crate::rotation::retire`] does only when the
    /// retirement acknowledges that split. `None` only for a document that
    /// does not validate.
    pub fn keying_version(&self) -> Option<&VersionRecord> {
        self.versions
            .iter()
            .find(|v| matches!(v.state, VersionState::Active | VersionState::DecryptOnly))
    }

    /// Every rule a document must meet: the format, at most
    /// [`MAX_VERSIONS`] versions, well-formed unique key ids, exactly one
    /// `active` version, at most one `staged` one (with an activation
    /// time), 32-byte salts, 16-byte check values, a retirement time on
    /// every retired version and on no other, and at most one bootstrap
    /// version.
    pub fn validate(&self) -> Result<(), KeyringError> {
        let bad = |why: String| {
            Err(KeyringError::Invalid(format!(
                "the keyring document is invalid: {why}"
            )))
        };
        if self.format != FORMAT {
            return bad(format!("format {:?}, expected {FORMAT:?}", self.format));
        }
        if self.versions.is_empty() || self.versions.len() > MAX_VERSIONS {
            return bad(format!(
                "it lists {} versions (1 to {MAX_VERSIONS})",
                self.versions.len()
            ));
        }
        let mut kids = BTreeSet::new();
        for v in &self.versions {
            if !valid_kid(&v.kid) {
                return bad(format!("the key id {:?} is not well formed", v.kid));
            }
            if !kids.insert(v.kid.as_str()) {
                return bad(format!("the key id {} is listed twice", v.kid));
            }
            if v.salt.len() != 32 {
                return bad(format!("{}: the salt is not 32 bytes", v.kid));
            }
            if v.check.len() != 16 {
                return bad(format!("{}: the check value is not 16 bytes", v.kid));
            }
            match (v.state, v.activate_at) {
                (VersionState::Staged, None) => {
                    return bad(format!(
                        "{}: a staged version has an activation time",
                        v.kid
                    ));
                }
                (VersionState::Staged, Some(_)) | (_, None) => {}
                (_, Some(_)) => {
                    return bad(format!(
                        "{}: only a staged version has an activation time",
                        v.kid
                    ));
                }
            }
            if (v.state == VersionState::Retired) != v.retired_at.is_some() {
                return bad(format!(
                    "{}: a retirement time is on retired versions only",
                    v.kid
                ));
            }
            if matches!(v.root, RootProtection::Destroyed { .. })
                && v.state != VersionState::Retired
            {
                return bad(format!(
                    "{}: only a retired version's root is destroyed",
                    v.kid
                ));
            }
            if let RootProtection::Bootstrap { .. } = v.root
                && !v.kid.starts_with(BOOTSTRAP_KID_PREFIX)
            {
                return bad(format!(
                    "{}: a bootstrap version's key id starts {BOOTSTRAP_KID_PREFIX}",
                    v.kid
                ));
            }
        }
        let count = |s: VersionState| self.versions.iter().filter(|v| v.state == s).count();
        if count(VersionState::Active) != 1 {
            return bad(format!(
                "{} active versions (exactly one)",
                count(VersionState::Active)
            ));
        }
        if count(VersionState::Staged) > 1 {
            return bad("more than one staged version".into());
        }
        let bootstraps = self
            .versions
            .iter()
            .filter(|v| matches!(v.root, RootProtection::Bootstrap { .. }))
            .count();
        if bootstraps > 1 {
            return bad("more than one bootstrap version".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn version(kid: &str, state: VersionState) -> VersionRecord {
        VersionRecord {
            kid: kid.into(),
            state,
            created_at: 1,
            activate_at: (state == VersionState::Staged).then_some(10),
            retired_at: (state == VersionState::Retired).then_some(5),
            salt: vec![1; 32],
            check: vec![2; 16],
            root: RootProtection::Wrapped {
                wrapped: WrappedKey {
                    backend: "local".into(),
                    key_ref: "local:00".into(),
                    blob: vec![3; 8],
                },
            },
        }
    }

    /// A key id travels inside every run handle, whose grammar carries at
    /// most 16 characters of it: a longer one could never be carried.
    #[test]
    fn a_key_id_is_3_to_16_characters() {
        assert!(valid_kid("kr-"));
        assert!(valid_kid("kr-0123456789ab"));
        assert!(valid_kid("boot-0123456789a"));
        assert!(valid_kid("abcdefghijklmnop"));
        assert!(!valid_kid("abcdefghijklmnopq"));
        assert!(!valid_kid("boot-0123456789abcdef"));
        assert!(!valid_kid("ab"));
        assert!(!valid_kid("1kr-0123"));
        assert!(!valid_kid("Kr-0123"));
    }

    fn doc(versions: Vec<VersionRecord>) -> KeyringDocument {
        KeyringDocument {
            format: FORMAT.into(),
            versions,
        }
    }

    #[test]
    fn a_valid_document_round_trips() {
        let d = doc(vec![
            version("kr-old", VersionState::DecryptOnly),
            version("kr-now", VersionState::Active),
            version("kr-next", VersionState::Staged),
            version("kr-gone", VersionState::Retired),
        ]);
        let text = d.to_json().unwrap();
        assert_eq!(KeyringDocument::from_json(&text).unwrap(), d);
    }

    #[test]
    fn every_rule_is_enforced() {
        let invalid = |d: KeyringDocument| d.validate().is_err();
        assert!(invalid(doc(vec![])));
        assert!(invalid(doc(vec![version(
            "kr-a",
            VersionState::DecryptOnly
        )])));
        assert!(invalid(doc(vec![
            version("kr-a", VersionState::Active),
            version("kr-b", VersionState::Active)
        ])));
        assert!(invalid(doc(vec![
            version("kr-a", VersionState::Active),
            version("kr-a", VersionState::DecryptOnly)
        ])));
        assert!(invalid(doc(vec![
            version("kr-a", VersionState::Active),
            version("kr-b", VersionState::Staged),
            version("kr-c", VersionState::Staged)
        ])));
        for kid in ["", "KR-A", "kr a", "1kr", "kr_a", &"k".repeat(49)] {
            assert!(
                invalid(doc(vec![version(kid, VersionState::Active)])),
                "{kid:?}"
            );
        }
        let mut short_salt = version("kr-a", VersionState::Active);
        short_salt.salt = vec![0; 16];
        assert!(invalid(doc(vec![short_salt])));
        let mut staged_without_time = version("kr-b", VersionState::Staged);
        staged_without_time.activate_at = None;
        assert!(invalid(doc(vec![
            version("kr-a", VersionState::Active),
            staged_without_time
        ])));
        let mut active_with_time = version("kr-a", VersionState::Active);
        active_with_time.activate_at = Some(3);
        assert!(invalid(doc(vec![active_with_time])));
        let mut retired_without_time = version("kr-b", VersionState::Retired);
        retired_without_time.retired_at = None;
        assert!(invalid(doc(vec![
            version("kr-a", VersionState::Active),
            retired_without_time
        ])));
        let mut wrong_format = doc(vec![version("kr-a", VersionState::Active)]);
        wrong_format.format = "brutor-keyring/1".into();
        assert!(invalid(wrong_format));
        let mut bootstrap = version("kr-b", VersionState::DecryptOnly);
        bootstrap.root = RootProtection::Bootstrap {
            key_ref: "local:00".into(),
        };
        assert!(invalid(doc(vec![
            version("kr-a", VersionState::Active),
            bootstrap
        ])));
    }

    #[test]
    fn only_a_retired_version_has_a_destroyed_root() {
        let mut gone = version("kr-gone", VersionState::Retired);
        gone.root = RootProtection::Destroyed {
            key_ref: "local:00".into(),
        };
        let ok = doc(vec![version("kr-now", VersionState::Active), gone.clone()]);
        ok.validate().unwrap();
        assert_eq!(
            KeyringDocument::from_json(&ok.to_json().unwrap()).unwrap(),
            ok
        );
        let mut alive = gone;
        alive.state = VersionState::DecryptOnly;
        alive.retired_at = None;
        assert!(
            doc(vec![version("kr-now", VersionState::Active), alive])
                .validate()
                .is_err()
        );
    }

    #[test]
    fn unknown_fields_are_refused() {
        let text = r#"{"format":"brutor-keyring/2","versions":[],"extra":1}"#;
        assert!(KeyringDocument::from_json(text).is_err());
    }
}
