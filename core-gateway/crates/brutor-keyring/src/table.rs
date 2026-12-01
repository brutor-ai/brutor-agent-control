// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The key table (`keyring_versions`) as a keyring document.
//!
//! An installation keeps its keyring in one table of its database, one row
//! per version, which the Control Plane writes (its rotation API) and every
//! component reads. This module is the row and its reading, without a
//! database driver: each component fetches the rows with its own and hands
//! them here, so every component reads them the same way.

use crate::KeyringError;
use crate::backend::WrappedKey;
use crate::document::{FORMAT, KeyringDocument, RootProtection, VersionRecord, VersionState};

/// The columns a component selects, in this order.
pub const SELECT: &str = "SELECT kid, state, origin, backend, key_ref, wrapped_root, salt, check_value, \
     created_at, activate_at, retired_at FROM keyring_versions ORDER BY created_at, kid";

/// One row of the key table.
#[derive(Clone, PartialEq, Eq)]
pub struct TableRow {
    pub kid: String,
    pub state: String,
    pub origin: String,
    pub backend: Option<String>,
    pub key_ref: String,
    pub wrapped_root: Option<Vec<u8>>,
    pub salt: Vec<u8>,
    pub check_value: Vec<u8>,
    pub created_at: i64,
    pub activate_at: Option<i64>,
    pub retired_at: Option<i64>,
}

impl std::fmt::Debug for TableRow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TableRow")
            .field("kid", &self.kid)
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

fn state_of(kid: &str, state: &str) -> Result<VersionState, KeyringError> {
    Ok(match state {
        "staged" => VersionState::Staged,
        "active" => VersionState::Active,
        "decrypt_only" => VersionState::DecryptOnly,
        "retired" => VersionState::Retired,
        other => {
            return Err(KeyringError::Invalid(format!(
                "{kid}: unknown state {other}"
            )));
        }
    })
}

/// The document the rows make; `None` for no rows (the installation is on
/// its bootstrap version). Rows that break a rule of the document are an
/// error.
pub fn document_of(rows: &[TableRow]) -> Result<Option<KeyringDocument>, KeyringError> {
    if rows.is_empty() {
        return Ok(None);
    }
    let mut versions = Vec::with_capacity(rows.len());
    for r in rows {
        let root = match (r.origin.as_str(), &r.backend, &r.wrapped_root) {
            ("wrapped", Some(backend), Some(blob)) => RootProtection::Wrapped {
                wrapped: WrappedKey {
                    backend: backend.clone(),
                    key_ref: r.key_ref.clone(),
                    blob: blob.clone(),
                },
            },
            ("bootstrap", None, None) => RootProtection::Bootstrap {
                key_ref: r.key_ref.clone(),
            },
            ("destroyed", None, None) => RootProtection::Destroyed {
                key_ref: r.key_ref.clone(),
            },
            _ => {
                return Err(KeyringError::Invalid(format!(
                    "{}: the root is neither wrapped, nor the bootstrap version, nor destroyed",
                    r.kid
                )));
            }
        };
        versions.push(VersionRecord {
            kid: r.kid.clone(),
            state: state_of(&r.kid, &r.state)?,
            created_at: r.created_at,
            activate_at: r.activate_at,
            retired_at: r.retired_at,
            salt: r.salt.clone(),
            check: r.check_value.clone(),
            root,
        });
    }
    let doc = KeyringDocument {
        format: FORMAT.into(),
        versions,
    };
    doc.validate()?;
    Ok(Some(doc))
}

/// A digest of what the rows say: equal digests, the same keyring. A
/// component loads the rows again (and calls a key backend) only when it
/// changed.
pub fn digest(rows: &[TableRow]) -> [u8; 32] {
    let mut parts: Vec<u8> = Vec::new();
    let mut put = |b: &[u8]| {
        parts.extend_from_slice(&(b.len() as u32).to_be_bytes());
        parts.extend_from_slice(b);
    };
    for r in rows {
        put(r.kid.as_bytes());
        put(r.state.as_bytes());
        put(r.origin.as_bytes());
        put(r.backend.as_deref().unwrap_or_default().as_bytes());
        put(r.key_ref.as_bytes());
        put(r.wrapped_root.as_deref().unwrap_or_default());
        put(&r.salt);
        put(&r.check_value);
        for n in [Some(r.created_at), r.activate_at, r.retired_at] {
            put(n.map(|n| n.to_string()).unwrap_or_default().as_bytes());
        }
    }
    crate::crypto::sha256(&parts)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(kid: &str, state: &str) -> TableRow {
        TableRow {
            kid: kid.into(),
            state: state.into(),
            origin: "wrapped".into(),
            backend: Some("local".into()),
            key_ref: "local:00".into(),
            wrapped_root: Some(vec![1; 8]),
            salt: vec![2; 32],
            check_value: vec![3; 16],
            created_at: 1,
            activate_at: (state == "staged").then_some(10),
            retired_at: (state == "retired").then_some(5),
        }
    }

    #[test]
    fn rows_make_the_document_and_no_rows_make_none() {
        assert_eq!(document_of(&[]).unwrap(), None);
        let doc = document_of(&[row("kr-old", "decrypt_only"), row("kr-now", "active")])
            .unwrap()
            .unwrap();
        assert_eq!(doc.active().unwrap().kid, "kr-now");
    }

    #[test]
    fn rows_that_break_a_rule_are_refused() {
        assert!(document_of(&[row("kr-a", "decrypt_only")]).is_err());
        assert!(document_of(&[row("kr-a", "gone")]).is_err());
        let mut half = row("kr-a", "active");
        half.wrapped_root = None;
        assert!(document_of(&[half]).is_err());
    }

    #[test]
    fn the_digest_changes_with_any_field() {
        let a = vec![row("kr-a", "active")];
        let mut b = a.clone();
        b[0].salt[0] = 9;
        assert_ne!(digest(&a), digest(&b));
        assert_eq!(digest(&a), digest(&a.clone()));
    }
}
