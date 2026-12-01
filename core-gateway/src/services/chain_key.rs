// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # The call-chain key: the keyring's `call-chain` purpose
//!
//! The delegation chain headers (`x-brutor-delegation-*`,
//! [`crate::services::a2a_delegation`]) are MACed with the tenant's key of
//! the keyring's [`Purpose::CallChain`], derived from a key version for
//! this tenant and for the chain headers alone. The signature header names
//! the version (`v4.<kid>.<expires_at>.<tag>`, the key id inside the signed
//! bytes too), so a verifier picks the one key the chain was signed with:
//!
//! * a chain is signed with the keyring's encrypting version
//!   ([`signing_key`]);
//! * it verifies under the version it names while that version is active
//!   or decrypt-only ([`KeyringChainKeys`]): a rotation refuses no chain
//!   in flight. The keyring keeps a version decrypt-only for at least the
//!   purpose's registered overlap (the longest delegation window a gateway
//!   accepts plus the clock skew,
//!   [`brutor_keyring::call_chain_overlap_secs`]) before it may retire it,
//!   and no chain outlives that window;
//! * a version that is retired, unknown to this keyring, or staged and not
//!   yet active (beyond the clock skew) verifies nothing: the chain is a
//!   spoofed chain (fail closed, a new root, `sig_failed`).
//!
//! The key is the tenant's own (another tenant's key verifies none of its
//! chains) and the chain headers' own: the purpose's other key (a virtual
//! server's delegation proof, `mcp_access_token`) is derived for another
//! context, and every other purpose's keys for another label.

use brutor_keyring::{DerivedKey, Purpose};

use crate::services::a2a_delegation::ChainKeys;
use crate::services::encryption::{EncryptionError, EncryptionService};
use crate::services::run_identity::{HandleKeyState, HandleKeys as _, KeyringHandleKeys};

/// The keyring purpose of the chain headers' key. The only place it is
/// named for them.
pub const PURPOSE: Purpose = Purpose::CallChain;

/// The keyring context of a tenant's chain-header key: kept apart from the
/// purpose's other context (`vmcp-delegation/…`) by its label, and bound
/// to the tenant (its length first, so no tenant id runs into the label).
pub fn key_context(tenant_id: &str) -> Vec<u8> {
    format!("call-chain-headers/{}:{tenant_id}", tenant_id.len()).into_bytes()
}

/// Why no chain can be signed.
#[derive(Debug)]
pub enum ChainKeyError {
    /// The keyring gives no key.
    Unavailable(EncryptionError),
    /// The encrypting version's id is not one a chain carries.
    KidNotCarriable(String),
}

impl std::fmt::Display for ChainKeyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ChainKeyError::Unavailable(e) => write!(f, "no call-chain key: {e}"),
            ChainKeyError::KidNotCarriable(kid) => write!(
                f,
                "the key version {kid:?} is not one a call chain carries \
                 (1 to {} characters of a-z, 0-9 and '-')",
                brutor_keyring::MAX_KID_LEN
            ),
        }
    }
}

impl std::error::Error for ChainKeyError {}

/// The tenant's key a chain is signed with now: the keyring's encrypting
/// version, for [`PURPOSE`] and the tenant's [`key_context`].
pub fn signing_key(
    encryption: &EncryptionService,
    tenant_id: &str,
) -> Result<DerivedKey, ChainKeyError> {
    let key = encryption
        .derive(PURPOSE, &key_context(tenant_id))
        .map_err(ChainKeyError::Unavailable)?;
    if !crate::services::run_identity::is_handle_kid(&key.kid) {
        return Err(ChainKeyError::KidNotCarriable(key.kid));
    }
    Ok(key)
}

/// The tenant's chain keys of the installation keyring: the version a chain
/// names, while the keyring still lets it verify.
pub struct KeyringChainKeys<'a> {
    encryption: &'a EncryptionService,
    tenant_id: &'a str,
}

impl<'a> KeyringChainKeys<'a> {
    /// The chain keys of `tenant_id` in the keyring `encryption` uses.
    pub fn new(encryption: &'a EncryptionService, tenant_id: &'a str) -> Self {
        Self {
            encryption,
            tenant_id,
        }
    }
}

impl ChainKeys for KeyringChainKeys<'_> {
    fn chain_key(&self, kid: &str, now: i64) -> Option<DerivedKey> {
        // What a version may do does not depend on the purpose: the run
        // handle's reading of the keyring is the one reading (active,
        // decrypt-only, staged within the skew; never retired or unknown).
        match KeyringHandleKeys::new(self.encryption).state(kid, now) {
            HandleKeyState::Active | HandleKeyState::DecryptOnly => {}
            HandleKeyState::Unusable => return None,
        }
        self.encryption
            .derive_with(kid, PURPOSE, &key_context(self.tenant_id))
            .map_err(|e| {
                tracing::error!(
                    tenant_id = self.tenant_id,
                    kid,
                    error = %e,
                    "no call-chain key for a usable version: the chain verifies under none"
                );
            })
            .ok()
    }
}

#[cfg(test)]
mod tests {
    // The call-chain key through a real keyring: signed with the `call-chain`
    // purpose's encrypting version, verified under the version the chain names
    // across a rotation, refused once that version is retired, refused under an
    // unknown or not-yet-active version, under another tenant's key and under
    // any other purpose's or context's key; and the published vectors.

    use std::sync::Arc;

    use brutor_keyring::rotation::{self, RetirementCheck};
    use brutor_keyring::{
        Backends, DerivedKey, Keyring, KeyringDocument, KeyringHandle, LocalBackend, MemorySink,
        Purpose, SecretKey,
    };
    use ulid::Ulid;

    use super::*;
    use crate::services::a2a_delegation::{
        CHAIN_FORMAT, ChainKeys, DelegationChain, DelegationError, HEADER_SIG, Issue,
    };

    const MASTER: &[u8] = b"chain-key-test-master-secret-0123456789abcdef";
    const P: &str = "agent:caller";
    const T: &str = "tenant-a";

    /// An installation keyring of one active (wrapped) version, its document,
    /// and the service that reads it.
    struct Ring {
        doc: KeyringDocument,
        local: LocalBackend,
        backends: Backends,
        sink: MemorySink,
        encryption: EncryptionService,
    }

    impl Ring {
        async fn new(now: i64) -> Self {
            let local = LocalBackend::new(MASTER).unwrap();
            let sink = MemorySink::new();
            // Made a second before `now`: a rotation at `now` stages after it.
            let doc = rotation::init(&local, local.key_ref(), now - 1, &sink)
                .await
                .unwrap();
            let backends = Backends::new().with(Arc::new(LocalBackend::new(MASTER).unwrap()));
            let ring = Keyring::load(&doc, &backends, "test", &sink).await.unwrap();
            let encryption = EncryptionService::with_handle(Arc::new(KeyringHandle::new(
                ring,
                Arc::new(MemorySink::new()),
                now,
            )));
            Self {
                doc,
                local,
                backends,
                sink,
                encryption,
            }
        }

        async fn install(&self, now: i64) {
            let next = Keyring::load(&self.doc, &self.backends, "test", &self.sink)
                .await
                .unwrap();
            self.encryption.keyring().install(next, now).unwrap();
        }

        /// Stage a version and activate it: the old one becomes decrypt-only.
        async fn rotate(&mut self, now: i64) -> String {
            rotation::stage(
                &mut self.doc,
                &self.local,
                self.local.key_ref(),
                now,
                0,
                &self.sink,
            )
            .await
            .unwrap();
            let new = rotation::activate(&mut self.doc, now, &self.sink)
                .unwrap()
                .unwrap();
            self.install(now).await;
            new
        }

        fn encrypting(&self, now: i64) -> String {
            self.encryption
                .keyring()
                .current()
                .encrypting_kid(now)
                .to_owned()
        }

        fn keys(&self) -> KeyringChainKeys<'_> {
            KeyringChainKeys::new(&self.encryption, T)
        }
    }

    fn now() -> i64 {
        brutor_keyring::now()
    }

    fn signed(key: &DerivedKey, now: i64) -> (DelegationChain, Vec<(&'static str, String)>) {
        let chain = DelegationChain::root(Ulid::new())
            .fork_child(Ulid::new())
            .unwrap();
        let pairs = chain.to_header_pairs(key, &Issue::at(Some(P), now));
        (chain, pairs)
    }

    fn verify(
        pairs: &[(&'static str, String)],
        keys: &dyn ChainKeys,
        now: i64,
    ) -> Result<DelegationChain, DelegationError> {
        let get = |name: &str| {
            pairs
                .iter()
                .find(|(k, _)| *k == name)
                .map(|(_, v)| v.clone())
        };
        DelegationChain::parse_and_verify(get, keys, Some(P), now)
    }

    fn sig(pairs: &[(&'static str, String)]) -> String {
        pairs
            .iter()
            .find(|(k, _)| *k == HEADER_SIG)
            .unwrap()
            .1
            .clone()
    }

    #[tokio::test]
    async fn a_chain_is_signed_with_the_call_chain_purposes_encrypting_version() {
        let now = now();
        let ring = Ring::new(now).await;
        let key = signing_key(&ring.encryption, T).unwrap();
        let kid = ring.encrypting(now);
        assert_eq!(key.kid, kid);
        let direct = ring
            .encryption
            .derive(Purpose::CallChain, &key_context(T))
            .unwrap();
        assert_eq!(key.key.expose(), direct.key.expose());
        let (chain, pairs) = signed(&key, now);
        assert!(
            sig(&pairs).starts_with(&format!("{CHAIN_FORMAT}.{kid}.")),
            "the signature names its key version: {}",
            sig(&pairs)
        );
        let verified = verify(&pairs, &ring.keys(), now).expect("verifies");
        assert_eq!(verified.root_task_id, chain.root_task_id);
        assert_eq!(verified.depth, 1);
    }

    #[tokio::test]
    async fn a_chain_verifies_across_a_rotation_inside_the_overlap() {
        let now = now();
        let mut ring = Ring::new(now).await;
        let old = ring.encrypting(now);
        let (_, before) = signed(&signing_key(&ring.encryption, T).unwrap(), now);

        let new = ring.rotate(now).await;
        assert_ne!(old, new);
        assert_eq!(ring.encrypting(now), new);
        // The chain in flight, under the version that is now decrypt-only.
        assert!(verify(&before, &ring.keys(), now).is_ok());
        // A new chain is signed under the new version, and verifies.
        let after_key = signing_key(&ring.encryption, T).unwrap();
        assert_eq!(after_key.kid, new);
        let (_, after) = signed(&after_key, now);
        assert!(sig(&after).starts_with(&format!("{CHAIN_FORMAT}.{new}.")));
        assert!(verify(&after, &ring.keys(), now).is_ok());
    }

    #[tokio::test]
    async fn a_chain_under_a_retired_version_is_refused_after_the_overlap() {
        let now = now();
        let mut ring = Ring::new(now).await;
        let old = ring.encrypting(now);
        let (_, before) = signed(&signing_key(&ring.encryption, T).unwrap(), now);
        ring.rotate(now).await;

        // The keyring refuses the retirement inside the purpose's overlap.
        let early = now + Purpose::CallChain.min_decrypt_only_secs() - 1;
        assert!(
            rotation::retire(
                &mut ring.doc.clone(),
                &old,
                RetirementCheck {
                    decrypt_only_since: now,
                    // The first version keys the asserted ids too.
                    split_asserted_ids: true,
                    ..Default::default()
                },
                early,
                &ring.sink,
            )
            .is_err(),
            "no version is retired while a chain it signed may be in flight"
        );

        let later = now + rotation::retirement_wait_secs();
        rotation::retire(
            &mut ring.doc,
            &old,
            RetirementCheck {
                decrypt_only_since: now,
                split_asserted_ids: true,
                ..Default::default()
            },
            later,
            &ring.sink,
        )
        .unwrap();
        ring.install(later).await;
        // Fail closed, whatever the clock: a retired version verifies nothing.
        for at in [now, later] {
            assert_eq!(
                verify(&before, &ring.keys(), at).unwrap_err(),
                DelegationError::UnknownKey,
                "at {at}"
            );
        }
    }

    #[tokio::test]
    async fn a_chain_naming_an_unknown_or_not_yet_active_version_is_refused() {
        let now = now();
        let mut ring = Ring::new(now).await;
        let real = signing_key(&ring.encryption, T).unwrap();
        // The same key under a key id the keyring does not have.
        let unknown = DerivedKey {
            kid: "kr-0000000000ff".into(),
            key: real.key.clone(),
        };
        let (_, pairs) = signed(&unknown, now);
        assert_eq!(
            verify(&pairs, &ring.keys(), now).unwrap_err(),
            DelegationError::UnknownKey
        );

        // A version staged an hour ahead verifies nothing before its time
        // (beyond the clock skew), even signed with its own key.
        let staged = rotation::stage(
            &mut ring.doc,
            &ring.local,
            ring.local.key_ref(),
            now,
            3600,
            &ring.sink,
        )
        .await
        .unwrap();
        ring.install(now).await;
        let staged_key = ring
            .encryption
            .derive_with(&staged, Purpose::CallChain, &key_context(T))
            .unwrap();
        // Signed for its activation time (a replica whose clock is an hour
        // ahead): refused now, verified once the version is the encrypting one.
        let (_, pairs) = signed(&staged_key, now + 3600);
        assert_eq!(
            verify(&pairs, &ring.keys(), now).unwrap_err(),
            DelegationError::UnknownKey
        );
        assert!(verify(&pairs, &ring.keys(), now + 3600).is_ok());
    }

    #[tokio::test]
    async fn only_the_tenants_own_chain_header_key_verifies() {
        let now = now();
        let ring = Ring::new(now).await;
        let kid = ring.encrypting(now);
        let enc = &ring.encryption;
        let wrong = [
            ("another tenant", signing_key(enc, "tenant-b").unwrap()),
            (
                "the purpose's virtual-server proof context",
                enc.derive_with(
                    &kid,
                    Purpose::CallChain,
                    format!("vmcp-delegation/8:{T}").as_bytes(),
                )
                .unwrap(),
            ),
            (
                "the carried-continuity purpose",
                enc.derive_with(&kid, Purpose::CarriedContinuity, &key_context(T))
                    .unwrap(),
            ),
            (
                "the run-handle purpose",
                enc.derive_with(&kid, Purpose::RunHandle, &key_context(T))
                    .unwrap(),
            ),
            (
                "the bare tenant id",
                enc.derive_with(&kid, Purpose::CallChain, T.as_bytes())
                    .unwrap(),
            ),
        ];
        for (what, key) in wrong {
            assert_eq!(key.kid, kid, "{what}: the same version");
            let (_, pairs) = signed(&key, now);
            assert_eq!(
                verify(&pairs, &ring.keys(), now).unwrap_err(),
                DelegationError::SignatureMismatch,
                "{what}"
            );
        }
        // The other tenant's chains verify under its own keys only.
        let (_, b) = signed(&signing_key(enc, "tenant-b").unwrap(), now);
        assert!(verify(&b, &KeyringChainKeys::new(enc, "tenant-b"), now).is_ok());
    }

    #[test]
    fn the_key_context_is_length_bound_to_the_tenant() {
        assert_eq!(
            key_context("tenant-a"),
            b"call-chain-headers/8:tenant-a".to_vec()
        );
        assert_ne!(key_context("a:b"), key_context("a"));
        assert_ne!(key_context(""), key_context("0"));
    }

    /// The published keyring vectors carry the chain-header key of a tenant
    /// and the signature headers made with it: the gateway reproduces them
    /// byte for byte (the Control Plane's test does too).
    #[test]
    fn the_chain_signatures_match_the_keyring_vectors() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/crates/brutor-keyring/vectors/keyring-v2.json"
        );
        let v: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let chains = v["call_chains"].as_array().expect("the call-chain vectors");
        assert!(chains.len() >= 4, "{}", chains.len());
        let hex = |s: &str| -> [u8; 32] {
            let bytes: Vec<u8> = (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
                .collect();
            bytes.try_into().unwrap()
        };
        for c in chains {
            let tenant = c["tenant"].as_str().unwrap();
            assert_eq!(
                c["context"].as_str().unwrap().as_bytes(),
                key_context(tenant).as_slice()
            );
            assert_eq!(c["purpose"], "call-chain");
            let key = DerivedKey {
                kid: c["kid"].as_str().unwrap().to_owned(),
                key: SecretKey::from_bytes(hex(c["key_hex"].as_str().unwrap())),
            };
            let text = |f: &str| c[f].as_str().map(str::to_owned);
            let chain = DelegationChain {
                root_task_id: Ulid::from_string(c["root"].as_str().unwrap()).unwrap(),
                parent_task_id: Ulid::from_string(c["parent"].as_str().unwrap()).unwrap(),
                depth: c["depth"].as_u64().unwrap() as u32,
                actor_agent_id: text("actor"),
                subject: text("subject"),
            };
            let presenter = c["presenter"].as_str();
            let expires_at = c["expires_at"].as_i64().unwrap();
            let issue = Issue {
                presenter,
                expires_at,
            };
            assert_eq!(
                chain.sign(&key, &issue),
                c["signature"].as_str().unwrap(),
                "{c}"
            );
            if let Some(p) = presenter {
                let pairs = chain.to_header_pairs(&key, &issue);
                let get = |name: &str| {
                    pairs
                        .iter()
                        .find(|(k, _)| *k == name)
                        .map(|(_, v)| v.clone())
                };
                assert!(DelegationChain::parse_and_verify(get, &key, Some(p), expires_at).is_ok());
            }
        }
    }
}
