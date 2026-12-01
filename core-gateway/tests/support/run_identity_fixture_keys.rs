// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The run-handle keys of the shared run-identity cases: fixed test
//! material (`constants.handle_keys`), each version's key the raw HKDF of
//! its material over the tenant's context. They stand for a keyring
//! version's purpose key in the tests that run the shared cases (the
//! crate's own unit tests and `tests/run_identity_fixture.rs`); they are
//! never an installation's keys.

use super::{HandleKey, HandleKeyError, HandleKeyState, HandleKeys, handle_key_context};

/// The fixture's key versions: id, state, material, salt.
pub struct FixtureKeys(Vec<(String, HandleKeyState, Vec<u8>, Vec<u8>)>);

impl FixtureKeys {
    /// The versions of the fixture's `constants`.
    pub fn new(constants: &serde_json::Value) -> Self {
        let versions = constants["handle_keys"]
            .as_array()
            .expect("handle_keys")
            .iter()
            .map(|k| {
                let state = match k["state"].as_str() {
                    Some("active") => HandleKeyState::Active,
                    Some("decrypt_only") => HandleKeyState::DecryptOnly,
                    _ => HandleKeyState::Unusable,
                };
                (
                    k["kid"].as_str().expect("kid").to_owned(),
                    state,
                    hex::decode(k["ikm_hex"].as_str().expect("ikm")).expect("hex"),
                    hex::decode(k["salt_hex"].as_str().expect("salt")).expect("hex"),
                )
            })
            .collect();
        Self(versions)
    }
}

impl HandleKeys for FixtureKeys {
    fn issuing_kid(&self, _now: i64) -> Result<String, HandleKeyError> {
        self.0
            .iter()
            .find(|v| v.1 == HandleKeyState::Active)
            .map(|v| v.0.clone())
            .ok_or_else(|| HandleKeyError::Unavailable("no active version".into()))
    }

    fn state(&self, kid: &str, _now: i64) -> HandleKeyState {
        self.0
            .iter()
            .find(|v| v.0 == kid)
            .map_or(HandleKeyState::Unusable, |v| v.1)
    }

    fn key(&self, kid: &str, tenant_id: &str) -> Result<HandleKey, HandleKeyError> {
        let (_, _, ikm, salt) = self
            .0
            .iter()
            .find(|v| v.0 == kid)
            .ok_or_else(|| HandleKeyError::Unavailable(kid.into()))?;
        let mut okm = [0u8; 32];
        hkdf::Hkdf::<sha2::Sha256>::new(Some(salt), ikm)
            .expand(&handle_key_context(tenant_id), &mut okm)
            .expect("32 bytes");
        Ok(HandleKey::from_bytes(okm))
    }
}
