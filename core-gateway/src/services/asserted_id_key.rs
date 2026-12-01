// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # The asserted-id key: the keyring's `asserted-id` purpose
//!
//! A client may name its own run (`X-Brutor-Run-Id: <its id>`) and session
//! (`X-Brutor-Session-Id`). The gateway derives the run's root and the
//! session's id from the asserted value and the caller's principal under the
//! tenant's key of the keyring's [`Purpose::AssertedId`]
//! ([`crate::services::a2a_delegation::derive_asserted_root`],
//! [`crate::services::a2a_delegation::derive_asserted_session`]). Nothing
//! the client holds names a key version, so the same asserted id is the same
//! run or session (its spend, its ceilings) only while the key stays:
//!
//! * the purpose does not rotate. Its key is the keyring's keying version's
//!   (the oldest version that is active or decrypts only,
//!   [`brutor_keyring::Keyring::derive_stable`]): staging and activating a
//!   version, re-encrypting and retiring the versions after it leave it in
//!   place, and every gateway and every restart derives the same key from
//!   the same key table;
//! * only the retirement of the keying version moves it, and the keyring
//!   refuses that retirement unless the operator acknowledges it as a split
//!   (`split_asserted_ids`): every asserted run and session then starts anew
//!   under the next version's key;
//! * the key is the tenant's own (the same asserted id is another run in
//!   another tenant) and the purpose's own: no other purpose's key, and
//!   never the master secret;
//! * no key, no asserted run or session: a request that asserts one is
//!   refused (`503`, the run cannot be resolved), never resolved under
//!   another key or as a new run. A request that asserts nothing needs no
//!   key.

use axum::http::HeaderMap;
use brutor_keyring::{DerivedKey, Purpose};

use crate::services::a2a_delegation::{HEADER_RUN_ID, HEADER_SESSION_ID};
use crate::services::encryption::{EncryptionError, EncryptionService};
use crate::services::run_identity::HANDLE_PREFIX;

/// The keyring purpose of the asserted ids' key. The only place it is named
/// for them.
pub const PURPOSE: Purpose = Purpose::AssertedId;

/// The keyring context of a tenant's asserted-id key: bound to the tenant
/// (its length in UTF-8 bytes first, so no tenant id runs into the label).
pub fn key_context(tenant_id: &str) -> Vec<u8> {
    format!("asserted-ids/{}:{tenant_id}", tenant_id.len()).into_bytes()
}

/// The tenant's key of the asserted runs and sessions: the keying version's
/// key of [`PURPOSE`] for the tenant's [`key_context`].
pub fn key(encryption: &EncryptionService, tenant_id: &str) -> Result<DerivedKey, EncryptionError> {
    encryption.derive_stable(PURPOSE, &key_context(tenant_id))
}

/// Whether the request asserts a run id (a value that is not a run handle)
/// or a session id: only such a request needs the key.
pub fn asserts_an_id(headers: &HeaderMap) -> bool {
    let text = |name: &str| {
        headers
            .get(name)
            .and_then(|v| std::str::from_utf8(v.as_bytes()).ok())
            .map(str::trim)
            .filter(|v| !v.is_empty())
    };
    text(HEADER_SESSION_ID).is_some()
        || text(HEADER_RUN_ID).is_some_and(|v| !v.starts_with(HANDLE_PREFIX))
}

#[cfg(test)]
mod tests {
    // The asserted-id key through a real keyring: the keying version's key of
    // the `asserted-id` purpose, so a run or a session a client asserts keeps
    // its id across a rotation of every other purpose and across a restart;
    // each tenant's own; never the master secret's; moved only by an
    // acknowledged retirement of the keying version (a split); no key, no
    // asserted run or session (refused, never another key); and the
    // published vectors.

    use std::sync::Arc;

    use axum::http::{HeaderMap, HeaderValue};
    use brutor_keyring::rotation::{self, RetirementCheck};
    use brutor_keyring::{
        Backends, Keyring, KeyringDocument, KeyringHandle, LocalBackend, MemorySink, Purpose,
    };
    use ulid::Ulid;

    use super::*;
    use crate::services::a2a_delegation::{
        self, ChainKeys, HEADER_RUN_ID, HEADER_SESSION_ID, derive_asserted_root,
        derive_asserted_session,
    };
    use crate::services::encryption::EncryptionService;
    use crate::services::run_identity::{
        self, HandleKey, HandleKeyError, HandleKeyState, HandleKeys, RunContextRefusal, TenantKeys,
    };

    const MASTER: &[u8] = b"asserted-id-gateway-test-master-secret-0123456789";
    const P: &str = "agent:caller";
    const T: &str = "tenant-a";

    /// An installation keyring, its document, and the service that reads it.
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
            let doc = rotation::init(&local, local.key_ref(), now, &sink)
                .await
                .unwrap();
            let backends = Backends::new().with(Arc::new(LocalBackend::new(MASTER).unwrap()));
            let encryption = service(&doc, &backends, now).await;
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

        /// Stage a version and activate it: the old one decrypts only.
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

        /// What a restarted process reads: the same document, a new service.
        async fn restarted(&self, now: i64) -> EncryptionService {
            let reread = KeyringDocument::from_json(&self.doc.to_json().unwrap()).unwrap();
            service(&reread, &self.backends, now).await
        }
    }

    async fn service(doc: &KeyringDocument, backends: &Backends, now: i64) -> EncryptionService {
        let ring = Keyring::load(doc, backends, "test", &MemorySink::new())
            .await
            .unwrap();
        EncryptionService::with_handle(Arc::new(KeyringHandle::new(
            ring,
            Arc::new(MemorySink::new()),
            now,
        )))
    }

    fn now() -> i64 {
        brutor_keyring::now()
    }

    /// The run root and the session a principal's asserted ids derive to.
    fn ids(encryption: &EncryptionService, tenant: &str) -> (Ulid, Ulid) {
        let k = key(encryption, tenant).unwrap();
        (
            derive_asserted_root(k.key.expose(), P, "bds-app-42"),
            derive_asserted_session(k.key.expose(), P, "conv-1"),
        )
    }

    #[tokio::test]
    async fn the_key_is_the_asserted_id_purposes_keying_version_and_survives_rotations() {
        let t = now();
        let mut ring = Ring::new(t).await;
        let first = ring.doc.versions[0].kid.clone();
        let k = key(&ring.encryption, T).unwrap();
        assert_eq!(k.kid, first);
        let expected = ring
            .encryption
            .keyring()
            .current()
            .derive_stable(Purpose::AssertedId, &key_context(T))
            .unwrap();
        assert_eq!(k.key, expected.key);
        let before = ids(&ring.encryption, T);
        let chain_before = crate::services::chain_key::signing_key(&ring.encryption, T).unwrap();

        // Two rotations: every rotating purpose moves to the new version;
        // the asserted runs and sessions keep their ids.
        let second = ring.rotate(t + 1).await;
        let third = ring.rotate(t + 2).await;
        let chain_after = crate::services::chain_key::signing_key(&ring.encryption, T).unwrap();
        assert_eq!(chain_after.kid, third);
        assert_ne!(chain_after.key, chain_before.key);
        assert_eq!(key(&ring.encryption, T).unwrap().kid, first);
        assert_eq!(ids(&ring.encryption, T), before);

        // The version between them retires as any other: nothing moves.
        let wait = rotation::retirement_wait_secs();
        rotation::retire(
            &mut ring.doc,
            &second,
            RetirementCheck {
                decrypt_only_since: t + 2,
                ..RetirementCheck::default()
            },
            t + 2 + wait,
            &ring.sink,
        )
        .unwrap();
        ring.install(t + 2 + wait).await;
        assert_eq!(ids(&ring.encryption, T), before);
    }

    #[tokio::test]
    async fn a_restarted_gateway_derives_the_same_ids() {
        let t = now();
        let mut ring = Ring::new(t).await;
        ring.rotate(t + 1).await;
        let before = ids(&ring.encryption, T);
        let restarted = ring.restarted(t + 1).await;
        assert_eq!(ids(&restarted, T), before);
        assert_eq!(
            key(&restarted, T).unwrap().kid,
            key(&ring.encryption, T).unwrap().kid
        );
    }

    #[tokio::test]
    async fn the_same_asserted_ids_are_another_run_and_session_in_another_tenant() {
        let ring = Ring::new(now()).await;
        let (run_a, session_a) = ids(&ring.encryption, T);
        for other in ["tenant-b", "tenant-a ", "Tenant-a", ""] {
            let (run, session) = ids(&ring.encryption, other);
            assert_ne!(run, run_a, "{other:?}");
            assert_ne!(session, session_a, "{other:?}");
        }
        assert_ne!(
            key(&ring.encryption, "tenant-b").unwrap().key,
            key(&ring.encryption, T).unwrap().key
        );
    }

    #[tokio::test]
    async fn the_key_is_not_the_master_secrets_nor_another_purposes() {
        use hmac::{Hmac, Mac};
        let ring = Ring::new(now()).await;
        let k = key(&ring.encryption, T).unwrap();
        // What the asserted ids were keyed with before the keyring had them:
        // HMAC(master secret, domain, tenant). Never again.
        let mut mac = Hmac::<sha2::Sha256>::new_from_slice(MASTER).unwrap();
        mac.update(b"brutor-a2a-delegation-v1\0");
        mac.update(T.as_bytes());
        assert_ne!(
            k.key.expose().as_slice(),
            mac.finalize().into_bytes().as_slice()
        );
        // Nor the chain-header key, nor any rotating purpose's key of the
        // same version and context.
        let kid = k.kid.clone();
        for p in Purpose::ALL
            .iter()
            .filter(|p| p.kind() == brutor_keyring::PurposeKind::Derive && p.rotates())
        {
            let other = ring
                .encryption
                .derive_with(&kid, *p, &key_context(T))
                .unwrap();
            assert_ne!(other.key, k.key, "{p}");
        }
        let chain = crate::services::chain_key::KeyringChainKeys::new(&ring.encryption, T)
            .chain_key(&kid, now())
            .unwrap();
        assert_ne!(chain.key, k.key);
    }

    #[tokio::test]
    async fn an_acknowledged_retirement_of_the_keying_version_splits_them() {
        let t = now();
        let mut ring = Ring::new(t).await;
        let first = ring.doc.versions[0].kid.clone();
        let before = ids(&ring.encryption, T);
        let second = ring.rotate(t + 1).await;
        let wait = rotation::retirement_wait_secs();
        let ready = RetirementCheck {
            decrypt_only_since: t + 1,
            ..RetirementCheck::default()
        };
        assert!(rotation::retire(&mut ring.doc, &first, ready, t + 1 + wait, &ring.sink).is_err());
        rotation::retire(
            &mut ring.doc,
            &first,
            RetirementCheck {
                split_asserted_ids: true,
                ..ready
            },
            t + 1 + wait,
            &ring.sink,
        )
        .unwrap();
        ring.install(t + 1 + wait).await;
        let k = key(&ring.encryption, T).unwrap();
        assert_eq!(k.kid, second);
        let after = ids(&ring.encryption, T);
        assert_ne!(after.0, before.0);
        assert_ne!(after.1, before.1);
        // And stable again from then on.
        assert_eq!(
            ring.restarted(t + 1 + wait)
                .await
                .keyring()
                .current()
                .keying_kid(),
            second
        );
        assert_eq!(ids(&ring.restarted(t + 1 + wait).await, T), after);
    }

    #[test]
    fn the_key_context_is_length_bound_to_the_tenant() {
        assert_eq!(key_context("tenant-a"), b"asserted-ids/8:tenant-a".to_vec());
        assert_eq!(
            key_context("tenant-é"),
            "asserted-ids/9:tenant-é".as_bytes().to_vec(),
            "the length is in UTF-8 bytes, not characters"
        );
        assert_ne!(key_context("a:b"), key_context("a"));
        assert_ne!(key_context(""), key_context("0"));
        assert_ne!(
            key_context(T),
            crate::services::chain_key::key_context(T),
            "the chain headers' context"
        );
    }

    /// The published keyring vectors carry the asserted ids' key of a few
    /// tenants: the gateway, reading the vectors' keyring, derives each one
    /// byte for byte (the Control Plane's test does too).
    #[tokio::test]
    async fn the_keys_match_the_keyring_vectors() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/crates/brutor-keyring/vectors/keyring-v2.json"
        );
        let v: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let doc: KeyringDocument = serde_json::from_value(v["document"].clone()).unwrap();
        let backends = Backends::new().with(Arc::new(
            LocalBackend::new(v["master"].as_str().unwrap().as_bytes()).unwrap(),
        ));
        let encryption = service(&doc, &backends, 0).await;
        let cases = v["asserted_ids"]
            .as_array()
            .expect("the asserted-id vectors");
        assert!(cases.len() >= 3, "{}", cases.len());
        for c in cases {
            let tenant = c["tenant"].as_str().unwrap();
            assert_eq!(c["purpose"], "asserted-id");
            assert_eq!(
                c["context"].as_str().unwrap().as_bytes(),
                key_context(tenant).as_slice()
            );
            let k = key(&encryption, tenant).unwrap();
            assert_eq!(k.kid, c["kid"].as_str().unwrap(), "{c}");
            let hex: String = k.key.expose().iter().map(|b| format!("{b:02x}")).collect();
            assert_eq!(hex, c["key_hex"].as_str().unwrap(), "{c}");
        }
    }

    // ── No key: no asserted run or session, never another key ──────────

    /// No run-handle key verifies anything here.
    struct NoHandleKeys;

    impl HandleKeys for NoHandleKeys {
        fn issuing_kid(&self, _now: i64) -> Result<String, HandleKeyError> {
            Err(HandleKeyError::KidNotCarriable("none".into()))
        }
        fn state(&self, _kid: &str, _now: i64) -> HandleKeyState {
            HandleKeyState::Unusable
        }
        fn key(&self, kid: &str, _tenant_id: &str) -> Result<HandleKey, HandleKeyError> {
            Err(HandleKeyError::KidNotCarriable(kid.into()))
        }
    }

    struct NoChainKeys;

    impl ChainKeys for NoChainKeys {
        fn chain_key(&self, _kid: &str, _now: i64) -> Option<brutor_keyring::DerivedKey> {
            None
        }
    }

    fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.insert(*k, HeaderValue::from_str(v).unwrap());
        }
        h
    }

    fn resolve(asserted: Option<&[u8]>, h: &HeaderMap) -> Result<Ulid, RunContextRefusal> {
        run_identity::resolve_with(
            &NoHandleKeys,
            &TenantKeys {
                chain: &NoChainKeys,
                asserted,
                carried: &[],
            },
            T,
            Some(P),
            h,
            now(),
        )
        .map(|r| r.chain.root_task_id)
    }

    #[test]
    fn an_asserted_run_without_its_key_is_refused_not_rekeyed() {
        let h = headers(&[(HEADER_RUN_ID, "bds-app-42")]);
        assert!(matches!(
            resolve(None, &h),
            Err(RunContextRefusal::AssertedIdKeyUnavailable)
        ));
        // With the key, the asserted root.
        let k = [7u8; 32];
        assert_eq!(
            resolve(Some(&k), &h).unwrap(),
            derive_asserted_root(&k, P, "bds-app-42")
        );
        // A request that asserts nothing needs no key: a new run.
        assert!(resolve(None, &headers(&[])).is_ok());
        // Nor does a run handle, which is never an asserted id.
        assert!(resolve(None, &headers(&[(HEADER_RUN_ID, "brr_v1.x.y")])).is_ok());
    }

    #[test]
    fn an_asserted_session_without_its_key_is_refused_not_rekeyed() {
        let h = headers(&[(HEADER_SESSION_ID, "conv-1")]);
        assert!(matches!(
            run_identity::resolve_session_with(None, Some(P), &h),
            Err(run_identity::AssertedIdKeyUnavailable)
        ));
        let k = [7u8; 32];
        assert_eq!(
            run_identity::resolve_session_with(Some(&k), Some(P), &h).unwrap(),
            Some(derive_asserted_session(&k, P, "conv-1"))
        );
        // Nothing asserted, or no principal to bind it to: no session, no key
        // needed.
        assert_eq!(
            run_identity::resolve_session_with(None, Some(P), &headers(&[])).unwrap(),
            None
        );
        assert_eq!(
            run_identity::resolve_session_with(None, None, &h).unwrap(),
            None
        );
    }

    #[test]
    fn the_request_asks_for_the_key_only_when_it_asserts_an_id() {
        assert!(!asserts_an_id(&headers(&[])));
        assert!(!asserts_an_id(&headers(&[(HEADER_RUN_ID, "brr_v1.x.y")])));
        assert!(asserts_an_id(&headers(&[(HEADER_RUN_ID, "bds-app-42")])));
        assert!(asserts_an_id(&headers(&[(HEADER_SESSION_ID, "conv-1")])));
        let _ = a2a_delegation::HEADER_RUN_ID;
    }
}
