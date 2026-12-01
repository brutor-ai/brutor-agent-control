// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The keyring end to end: load, rotate online, re-encrypt, retire, and the
//! faults on the way (a backend that is down, a pass that stops half way, a
//! wrong key id, a document that would lose a key).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use brutor_keyring::reencrypt::{self, CiphertextStore, Rewrapper, StoreError, StoredValue};
use brutor_keyring::{
    BackendError, Backends, KeyAuditSink, KeyBackend, KeyEvent, Keyring, KeyringDocument,
    KeyringError, KeyringHandle, LocalBackend, MemorySink, Purpose, SecretBytes, VersionState,
    WrappedKey, envelope, rotation,
};

const MASTER: &[u8] = b"rotation-test-master-secret-0123456789abcdef";

/// A backend that can be switched off: every call answers `Unavailable`
/// while it is off, as a KMS does when it cannot be reached.
struct Flaky {
    inner: LocalBackend,
    down: AtomicBool,
    calls: AtomicUsize,
}

impl Flaky {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: LocalBackend::new(MASTER).unwrap(),
            down: AtomicBool::new(false),
            calls: AtomicUsize::new(0),
        })
    }
    fn set_down(&self, down: bool) {
        self.down.store(down, Ordering::SeqCst);
    }
    fn check(&self) -> Result<(), BackendError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.down.load(Ordering::SeqCst) {
            return Err(BackendError::Unavailable {
                backend: "local".into(),
                reason: "connection refused".into(),
            });
        }
        Ok(())
    }
}

#[async_trait::async_trait]
impl KeyBackend for Flaky {
    fn name(&self) -> &str {
        "local"
    }
    fn default_key_ref(&self) -> Option<String> {
        self.inner.default_key_ref()
    }
    async fn wrap(
        &self,
        key_ref: &str,
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<WrappedKey, BackendError> {
        self.check()?;
        self.inner.wrap(key_ref, plaintext, aad).await
    }
    async fn unwrap(&self, wrapped: &WrappedKey, aad: &[u8]) -> Result<SecretBytes, BackendError> {
        self.check()?;
        self.inner.unwrap(wrapped, aad).await
    }
    fn bootstrap(
        &self,
        key_ref: &str,
    ) -> Result<brutor_keyring::local::BootstrapVersion, BackendError> {
        self.inner.bootstrap(key_ref)
    }
    async fn health(&self) -> brutor_keyring::BackendHealth {
        self.inner.health().await
    }
}

fn backends(b: Arc<Flaky>) -> Backends {
    Backends::new().with(b)
}

fn key_ref() -> String {
    LocalBackend::new(MASTER).unwrap().key_ref().to_owned()
}

/// An in-memory column with an optional failure after `fail_after` writes.
struct Column {
    rows: Mutex<BTreeMap<String, String>>,
    writes: AtomicUsize,
    fail_after: Option<usize>,
}

impl Column {
    fn new(rows: impl IntoIterator<Item = (String, String)>, fail_after: Option<usize>) -> Self {
        Self {
            rows: Mutex::new(rows.into_iter().collect()),
            writes: AtomicUsize::new(0),
            fail_after,
        }
    }
    fn values(&self) -> Vec<String> {
        self.rows.lock().unwrap().values().cloned().collect()
    }
    fn set(&self, id: &str, value: String) {
        self.rows.lock().unwrap().insert(id.into(), value);
    }
}

#[async_trait::async_trait]
impl CiphertextStore for Column {
    fn name(&self) -> &str {
        "test.secret"
    }
    async fn page(
        &self,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Vec<StoredValue>, StoreError> {
        let rows = self.rows.lock().unwrap();
        Ok(rows
            .iter()
            .filter(|(id, _)| after.is_none_or(|a| id.as_str() > a))
            .take(limit)
            .map(|(id, value)| StoredValue {
                id: id.clone(),
                value: value.clone(),
                context: id.as_bytes().to_vec(),
            })
            .collect())
    }
    async fn replace(&self, id: &str, expected: &str, next: &str) -> Result<bool, StoreError> {
        if self
            .fail_after
            .is_some_and(|n| self.writes.load(Ordering::SeqCst) >= n)
        {
            return Err(StoreError {
                store: "test.secret".into(),
                reason: "the connection was closed".into(),
            });
        }
        let mut rows = self.rows.lock().unwrap();
        match rows.get_mut(id) {
            Some(v) if v == expected => {
                *v = next.to_owned();
                self.writes.fetch_add(1, Ordering::SeqCst);
                Ok(true)
            }
            _ => Ok(false),
        }
    }
}

/// Re-encrypts bk1 values of one purpose with the handle's keyring.
struct Envelopes<'a> {
    handle: &'a KeyringHandle,
    now: i64,
}

impl Rewrapper for Envelopes<'_> {
    fn key_id(&self, value: &str) -> Option<String> {
        envelope::header(value).map(|h| h.kid)
    }
    fn is_current(&self, value: &str) -> bool {
        self.key_id(value).as_deref() == Some(self.handle.current().encrypting_kid(self.now))
    }
    fn rewrap(&self, value: &str, context: &[u8]) -> Result<String, KeyringError> {
        let ring = self.handle.current();
        let plain = envelope::open(&ring, Purpose::AtRest, context, value)?;
        envelope::seal(&ring, Purpose::AtRest, context, &plain, self.now)
    }
}

async fn load(
    doc: &KeyringDocument,
    b: &Arc<Flaky>,
    sink: &dyn KeyAuditSink,
) -> Result<Keyring, KeyringError> {
    Keyring::load(doc, &backends(b.clone()), "test", sink).await
}

#[tokio::test]
async fn an_online_rotation_keeps_every_value_readable_from_start_to_retirement() {
    let backend = Flaky::new();
    let sink = Arc::new(MemorySink::new());
    let t0 = 1_000;
    let mut doc = rotation::init(backend.as_ref(), &key_ref(), t0, sink.as_ref())
        .await
        .unwrap();
    let old_kid = doc.active().unwrap().kid.clone();
    let handle = KeyringHandle::new(
        load(&doc, &backend, sink.as_ref()).await.unwrap(),
        sink.clone(),
        t0,
    );

    // Values sealed under the first version.
    let ring = handle.current();
    let column = Column::new(
        (0..25).map(|i| {
            let id = format!("row-{i:03}");
            let v = envelope::seal(
                &ring,
                Purpose::AtRest,
                id.as_bytes(),
                format!("secret-{i}").as_bytes(),
                t0,
            )
            .unwrap();
            (id, v)
        }),
        None,
    );

    // 1. Stage: it decrypts at once, and seals nothing before its time.
    let new_kid = rotation::stage(
        &mut doc,
        backend.as_ref(),
        &key_ref(),
        t0 + 10,
        120,
        sink.as_ref(),
    )
    .await
    .unwrap();
    handle
        .install(load(&doc, &backend, sink.as_ref()).await.unwrap(), t0 + 10)
        .unwrap();
    assert_eq!(handle.current().encrypting_kid(t0 + 129), old_kid);
    assert_eq!(handle.current().encrypting_kid(t0 + 130), new_kid);

    // 2. At the activation time, by time alone, in every holder of the document.
    let t1 = t0 + 130;
    handle.observe(t1);
    let ring = handle.current();
    let written_after = envelope::seal(&ring, Purpose::AtRest, b"row-new", b"fresh", t1).unwrap();
    assert_eq!(envelope::header(&written_after).unwrap().kid, new_kid);
    rotation::activate(&mut doc, t1, sink.as_ref()).unwrap();
    assert_eq!(
        doc.version(&old_kid).unwrap().state,
        VersionState::DecryptOnly
    );
    handle
        .install(load(&doc, &backend, sink.as_ref()).await.unwrap(), t1)
        .unwrap();

    // Old and new both decrypt during the overlap.
    let ring = handle.current();
    for (i, v) in column.values().iter().enumerate() {
        let id = format!("row-{i:03}");
        assert_eq!(
            envelope::open(&ring, Purpose::AtRest, id.as_bytes(), v)
                .unwrap()
                .as_slice(),
            format!("secret-{i}").as_bytes()
        );
    }
    assert_eq!(
        envelope::open(&ring, Purpose::AtRest, b"row-new", &written_after)
            .unwrap()
            .as_slice(),
        b"fresh"
    );

    // Retiring before the values moved is refused.
    let rw = Envelopes {
        handle: &handle,
        now: t1,
    };
    let left = reencrypt::count_remaining(&column, &rw, 7).await.unwrap();
    assert_eq!(left.get(&old_kid), Some(&25));
    assert!(
        rotation::retire(&mut doc.clone(), &old_kid, ready(25, t1), t1, sink.as_ref()).is_err()
    );

    // 3. Re-encrypt in the background, then retire.
    let report = reencrypt::run_pass(&column, &rw, 7, sink.as_ref())
        .await
        .unwrap();
    assert_eq!(
        (report.scanned, report.rewrapped, report.remaining_total()),
        (25, 25, 0)
    );
    let left = reencrypt::count_remaining(&column, &rw, 7).await.unwrap();
    assert!(left.is_empty());
    rotation::retire(&mut doc, &old_kid, ready(0, t1 + 5), t1 + 5, sink.as_ref()).unwrap();
    handle
        .install(load(&doc, &backend, sink.as_ref()).await.unwrap(), t1 + 5)
        .unwrap();

    let ring = handle.current();
    for v in column.values() {
        assert_eq!(envelope::header(&v).unwrap().kid, new_kid);
    }
    // A value still under the retired version is refused by name.
    assert!(matches!(
        ring.decrypting(&old_kid),
        Err(KeyringError::RetiredKid(k)) if k == old_kid
    ));

    let names = sink.names();
    for expected in [
        "version_created",
        "keyring_loaded",
        "version_activated",
        "state_changed",
        "reencryption_pass",
    ] {
        assert!(
            names.contains(&expected),
            "missing audit event {expected}: {names:?}"
        );
    }
}

#[tokio::test]
async fn a_backend_that_is_down_fails_the_load_and_the_running_keyring_stays() {
    let backend = Flaky::new();
    let sink = Arc::new(MemorySink::new());
    let mut doc = rotation::init(backend.as_ref(), &key_ref(), 0, sink.as_ref())
        .await
        .unwrap();
    let handle = KeyringHandle::new(
        load(&doc, &backend, sink.as_ref()).await.unwrap(),
        sink.clone(),
        0,
    );
    let ring = handle.current();
    let sealed = envelope::seal(&ring, Purpose::AtRest, b"", b"v", 0).unwrap();

    // Startup with the backend down: no keyring at all, never a partial one.
    backend.set_down(true);
    let err = load(&doc, &backend, sink.as_ref()).await.unwrap_err();
    assert!(
        matches!(
            err,
            KeyringError::Backend {
                source: BackendError::Unavailable { .. },
                ..
            }
        ),
        "{err}"
    );
    assert!(
        sink.events().iter().any(
            |e| matches!(e, KeyEvent::BackendFailed { operation, .. } if operation == "unwrap")
        )
    );

    // A rotation needs the backend too, and changes nothing without it.
    let before = doc.clone();
    assert!(
        rotation::stage(&mut doc, backend.as_ref(), &key_ref(), 1, 60, sink.as_ref())
            .await
            .is_err()
    );
    assert_eq!(doc, before);

    // Requests served from the loaded keyring never reach the backend.
    let calls = backend.calls.load(Ordering::SeqCst);
    let ring = handle.current();
    for _ in 0..100 {
        envelope::open(&ring, Purpose::AtRest, b"", &sealed).unwrap();
        envelope::seal(&ring, Purpose::AtRest, b"", b"v", 0).unwrap();
    }
    assert_eq!(backend.calls.load(Ordering::SeqCst), calls);

    // Back up: the same document loads.
    backend.set_down(false);
    handle
        .install(load(&doc, &backend, sink.as_ref()).await.unwrap(), 2)
        .unwrap();
}

#[tokio::test]
async fn a_pass_that_stops_half_way_leaves_every_value_readable_and_the_next_finishes() {
    let backend = Flaky::new();
    let sink = Arc::new(MemorySink::new());
    let mut doc = rotation::init(backend.as_ref(), &key_ref(), 0, sink.as_ref())
        .await
        .unwrap();
    let handle = KeyringHandle::new(
        load(&doc, &backend, sink.as_ref()).await.unwrap(),
        sink.clone(),
        0,
    );
    let ring = handle.current();
    let rows: Vec<(String, String)> = (0..40)
        .map(|i| {
            let id = format!("r{i:02}");
            let v = envelope::seal(&ring, Purpose::AtRest, id.as_bytes(), b"payload", 0).unwrap();
            (id, v)
        })
        .collect();
    let old_kid = doc.active().unwrap().kid.clone();
    let new_kid = rotation::stage(&mut doc, backend.as_ref(), &key_ref(), 1, 0, sink.as_ref())
        .await
        .unwrap();
    rotation::activate(&mut doc, 1, sink.as_ref()).unwrap();
    handle
        .install(load(&doc, &backend, sink.as_ref()).await.unwrap(), 1)
        .unwrap();

    // The store fails after 13 writes: the pass ends with the error.
    let column = Column::new(rows.clone(), Some(13));
    let rw = Envelopes {
        handle: &handle,
        now: 0,
    };
    assert!(
        reencrypt::run_pass(&column, &rw, 5, sink.as_ref())
            .await
            .is_err()
    );
    let ring = handle.current();
    let mut kids = BTreeMap::<String, usize>::new();
    for (id, v) in column.rows.lock().unwrap().iter() {
        *kids.entry(envelope::header(v).unwrap().kid).or_default() += 1;
        assert_eq!(
            envelope::open(&ring, Purpose::AtRest, id.as_bytes(), v)
                .unwrap()
                .as_slice(),
            b"payload"
        );
    }
    assert_eq!(kids.get(&new_kid), Some(&13));
    assert_eq!(kids.get(&old_kid), Some(&27));

    // The retirement waits for the rest.
    let left = reencrypt::count_remaining(&column, &rw, 5).await.unwrap();
    assert!(
        rotation::retire(
            &mut doc.clone(),
            &old_kid,
            ready(left.values().sum(), 0),
            0,
            sink.as_ref()
        )
        .is_err()
    );

    // The next pass (the store back) finishes and skips what is done.
    let column = Column::new(column.rows.lock().unwrap().clone(), None);
    let report = reencrypt::run_pass(&column, &rw, 5, sink.as_ref())
        .await
        .unwrap();
    assert_eq!(
        (report.scanned, report.rewrapped, report.remaining_total()),
        (40, 27, 0)
    );
    rotation::retire(&mut doc, &old_kid, ready(0, 0), 0, sink.as_ref()).unwrap();
}

#[tokio::test]
async fn a_concurrent_writer_wins_and_a_value_that_does_not_open_is_never_overwritten() {
    let backend = Flaky::new();
    let sink = Arc::new(MemorySink::new());
    let mut doc = rotation::init(backend.as_ref(), &key_ref(), 0, sink.as_ref())
        .await
        .unwrap();
    let handle = KeyringHandle::new(
        load(&doc, &backend, sink.as_ref()).await.unwrap(),
        sink.clone(),
        0,
    );
    let ring = handle.current();
    let good = envelope::seal(&ring, Purpose::AtRest, b"a", b"x", 0).unwrap();
    // Sealed with another row's context: it does not open as row b.
    let moved = envelope::seal(&ring, Purpose::AtRest, b"elsewhere", b"x", 0).unwrap();
    let old_kid = doc.active().unwrap().kid.clone();
    rotation::stage(&mut doc, backend.as_ref(), &key_ref(), 1, 0, sink.as_ref())
        .await
        .unwrap();
    rotation::activate(&mut doc, 1, sink.as_ref()).unwrap();
    handle
        .install(load(&doc, &backend, sink.as_ref()).await.unwrap(), 1)
        .unwrap();

    struct Racing<'a>(&'a Column, AtomicBool);
    #[async_trait::async_trait]
    impl CiphertextStore for Racing<'_> {
        fn name(&self) -> &str {
            self.0.name()
        }
        async fn page(
            &self,
            after: Option<&str>,
            limit: usize,
        ) -> Result<Vec<StoredValue>, StoreError> {
            self.0.page(after, limit).await
        }
        async fn replace(&self, id: &str, expected: &str, next: &str) -> Result<bool, StoreError> {
            // The application rewrites row a between the read and the write.
            if id == "a" && !self.1.swap(true, Ordering::SeqCst) {
                self.0.set("a", "written-by-the-application".into());
            }
            self.0.replace(id, expected, next).await
        }
    }
    let column = Column::new(
        [("a".to_string(), good), ("b".to_string(), moved.clone())],
        None,
    );
    let racing = Racing(&column, AtomicBool::new(false));
    let rw = Envelopes {
        handle: &handle,
        now: 0,
    };
    let report = reencrypt::run_pass(&racing, &rw, 10, sink.as_ref())
        .await
        .unwrap();
    assert_eq!(
        (report.rewrapped, report.conflicts, report.failed),
        (0, 1, 1)
    );
    assert_eq!(
        column.rows.lock().unwrap()["a"],
        "written-by-the-application"
    );
    assert_eq!(column.rows.lock().unwrap()["b"], moved);
    assert_eq!(report.remaining_under(&old_kid), 2);
    assert!(
        sink.events()
            .iter()
            .any(|e| matches!(e, KeyEvent::ReencryptionValueFailed { id, .. } if id == "b"))
    );
}

#[tokio::test]
async fn a_wrong_key_id_is_refused_by_name_and_never_tried_under_another_version() {
    let backend = Flaky::new();
    let sink = MemorySink::new();
    let doc = rotation::init(backend.as_ref(), &key_ref(), 0, &sink)
        .await
        .unwrap();
    let ring = load(&doc, &backend, &sink).await.unwrap();
    // A value from another installation's keyring.
    let other = rotation::init(backend.as_ref(), &key_ref(), 0, &sink)
        .await
        .unwrap();
    let other_ring = load(&other, &backend, &sink).await.unwrap();
    let foreign = envelope::seal(&other_ring, Purpose::AtRest, b"", b"x", 0).unwrap();
    assert!(matches!(
        envelope::open(&ring, Purpose::AtRest, b"", &foreign),
        Err(KeyringError::UnknownKid(k)) if k == other_ring.encrypting_kid(0)
    ));
    // Derived keys follow the same rule.
    let k = ring.derive(Purpose::FactHmac, b"tenant-a", 0).unwrap();
    assert_eq!(k.kid, ring.encrypting_kid(0));
    assert!(matches!(
        ring.derive_with("kr-000000000000", Purpose::FactHmac, b"tenant-a"),
        Err(KeyringError::UnknownKid(_))
    ));
    assert!(matches!(
        ring.derive(Purpose::AtRest, b"", 0),
        Err(KeyringError::WrongPurpose(_))
    ));
}

#[tokio::test]
async fn a_document_that_would_lose_or_change_a_key_is_refused_and_the_old_keyring_stays() {
    let backend = Flaky::new();
    let sink = Arc::new(MemorySink::new());
    let doc = rotation::init(backend.as_ref(), &key_ref(), 0, sink.as_ref())
        .await
        .unwrap();
    let handle = KeyringHandle::new(
        load(&doc, &backend, sink.as_ref()).await.unwrap(),
        sink.clone(),
        0,
    );
    let kid = doc.active().unwrap().kid.clone();

    // Another document altogether: it drops the version in use.
    let replacement = rotation::init(backend.as_ref(), &key_ref(), 0, sink.as_ref())
        .await
        .unwrap();
    let err = handle
        .install(
            load(&replacement, &backend, sink.as_ref()).await.unwrap(),
            0,
        )
        .unwrap_err();
    assert!(matches!(err, KeyringError::Refused(_)), "{err}");
    assert_eq!(handle.current().encrypting_kid(0), kid);
    assert!(sink.names().contains(&"keyring_change_refused"));

    // The same key id with other material (a forged or corrupted document):
    // a root wrapped and checked under the stolen id, so it loads.
    let forged = {
        let mut d = rotation::init(backend.as_ref(), &key_ref(), 0, sink.as_ref())
            .await
            .unwrap();
        let v = &mut d.versions[0];
        let root = brutor_keyring::SecretKey::generate().unwrap();
        v.kid = kid.clone();
        let wrapped = backend
            .wrap(
                &key_ref(),
                root.expose(),
                &brutor_keyring::keyring::root_aad(&kid),
            )
            .await
            .unwrap();
        v.root = brutor_keyring::RootProtection::Wrapped { wrapped };
        v.check = brutor_keyring::keyring::check_value(&kid, &root).to_vec();
        d
    };
    let next = load(&forged, &backend, sink.as_ref()).await.unwrap();
    assert!(handle.install(next, 0).is_err());
    assert_eq!(handle.current().encrypting_kid(0), kid);
}

#[tokio::test]
async fn a_bootstrap_installation_moves_to_a_keyring_document_without_losing_a_value() {
    let local = LocalBackend::new(MASTER).unwrap();
    let backend = Flaky::new();
    let sink = Arc::new(MemorySink::new());
    let handle = KeyringHandle::new(Keyring::bootstrap(&local).unwrap(), sink.clone(), 0);
    let ring = handle.current();
    let boot_kid = ring.encrypting_kid(0).to_owned();
    let before = envelope::seal(&ring, Purpose::AtRest, b"r", b"old", 0).unwrap();

    // A document that leaves the bootstrap version out is refused.
    let fresh = rotation::init(backend.as_ref(), &key_ref(), 10, sink.as_ref())
        .await
        .unwrap();
    assert!(
        handle
            .install(load(&fresh, &backend, sink.as_ref()).await.unwrap(), 10)
            .is_err()
    );

    // The migration document keeps it, and stages its successor.
    let mut doc =
        rotation::init_from_bootstrap(&local, backend.as_ref(), &key_ref(), 10, 60, sink.as_ref())
            .await
            .unwrap();
    handle
        .install(load(&doc, &backend, sink.as_ref()).await.unwrap(), 10)
        .unwrap();
    assert_eq!(handle.current().encrypting_kid(69), boot_kid);
    let new_kid = handle.current().encrypting_kid(70).to_owned();
    assert_ne!(new_kid, boot_kid);
    rotation::activate(&mut doc, 70, sink.as_ref()).unwrap();
    handle
        .install(load(&doc, &backend, sink.as_ref()).await.unwrap(), 70)
        .unwrap();
    let ring = handle.current();
    assert_eq!(
        envelope::open(&ring, Purpose::AtRest, b"r", &before)
            .unwrap()
            .as_slice(),
        b"old"
    );
    // The bootstrap version cannot be re-wrapped (it is derived) and is
    // retired once its values moved.
    rotation::retire(&mut doc, &boot_kid, ready(0, 80), 80, sink.as_ref()).unwrap();
    assert_eq!(doc.version(&boot_kid).unwrap().state, VersionState::Retired);
}

#[tokio::test]
async fn rewrapping_under_another_backend_key_keeps_every_value() {
    let old = Flaky::new();
    let sink = MemorySink::new();
    let mut doc = rotation::init(old.as_ref(), &key_ref(), 0, &sink)
        .await
        .unwrap();
    let ring = load(&doc, &old, &sink).await.unwrap();
    let v = envelope::seal(&ring, Purpose::AtRest, b"", b"kept", 0).unwrap();

    // The new KEK: another local master secret, under its own name.
    struct Renamed(LocalBackend);
    #[async_trait::async_trait]
    impl KeyBackend for Renamed {
        fn name(&self) -> &str {
            "local"
        }
        fn default_key_ref(&self) -> Option<String> {
            self.0.default_key_ref()
        }
        async fn wrap(&self, k: &str, p: &[u8], a: &[u8]) -> Result<WrappedKey, BackendError> {
            self.0.wrap(k, p, a).await
        }
        async fn unwrap(&self, w: &WrappedKey, a: &[u8]) -> Result<SecretBytes, BackendError> {
            self.0.unwrap(w, a).await
        }
        async fn health(&self) -> brutor_keyring::BackendHealth {
            self.0.health().await
        }
    }
    let next = Renamed(LocalBackend::new(b"the-next-master-secret-0123456789abcdef").unwrap());
    let next_ref = next.0.key_ref().to_owned();
    let count = rotation::rewrap(&mut doc, &backends(old.clone()), &next, &next_ref, &sink)
        .await
        .unwrap();
    assert_eq!(count, 1);
    assert!(sink.names().contains(&"root_rewrapped"));
    // The old KEK no longer opens it; the new one does, to the same root.
    assert!(load(&doc, &old, &sink).await.is_err());
    let ring = Keyring::load(&doc, &Backends::new().with(Arc::new(next)), "test", &sink)
        .await
        .unwrap();
    assert_eq!(
        envelope::open(&ring, Purpose::AtRest, b"", &v)
            .unwrap()
            .as_slice(),
        b"kept"
    );
}

/// A retirement check that waited as long as it must, with `remaining`
/// values left and nothing cited.
fn ready(remaining: u64, now: i64) -> rotation::RetirementCheck {
    rotation::RetirementCheck {
        decrypt_only_since: now - rotation::retirement_wait_secs(),
        remaining,
        citations: 0,
        // The first version keys the asserted ids: its retirement is a split.
        split_asserted_ids: true,
    }
}

#[test]
fn the_retirement_waits_for_the_longest_overlap_a_purpose_registers() {
    // A run handle lives 24 h after its last step, plus 60 s of skew.
    assert_eq!(Purpose::RunHandle.min_decrypt_only_secs(), 24 * 3600 + 60);
    // The wait is the longest overlap any purpose registers.
    let longest = Purpose::ALL
        .iter()
        .map(|p| p.min_decrypt_only_secs())
        .max()
        .unwrap();
    assert_eq!(rotation::retirement_wait_secs(), longest);
    assert!(
        Purpose::ALL
            .iter()
            .any(|p| p.min_decrypt_only_secs() == longest)
    );
    assert!(rotation::retirement_wait_secs() >= rotation::ACTIVATION_FLOOR_SECS);
    assert!(Purpose::RecordRef.cited() && Purpose::FactHmac.cited());
    assert!(!Purpose::AtRest.cited());
}

#[tokio::test]
async fn a_retirement_is_refused_too_soon_or_while_cited_and_destroys_the_root() {
    let backend = Flaky::new();
    let sink = MemorySink::new();
    let mut doc = rotation::init(backend.as_ref(), &key_ref(), 0, &sink)
        .await
        .unwrap();
    let old = doc.versions[0].kid.clone();
    rotation::stage(&mut doc, backend.as_ref(), &key_ref(), 1, 300, &sink)
        .await
        .unwrap();
    rotation::activate(&mut doc, 301, &sink).unwrap();
    let wait = rotation::retirement_wait_secs();
    let since = 301;
    let too_soon = rotation::RetirementCheck {
        decrypt_only_since: since,
        remaining: 0,
        citations: 0,
        // The first version keys the asserted ids: its retirement is a split.
        split_asserted_ids: true,
    };
    let err =
        rotation::retire(&mut doc.clone(), &old, too_soon, since + wait - 1, &sink).unwrap_err();
    assert!(err.to_string().contains("at the earliest"), "{err}");
    let cited = rotation::RetirementCheck {
        citations: 3,
        ..too_soon
    };
    let err = rotation::retire(&mut doc.clone(), &old, cited, since + wait, &sink).unwrap_err();
    assert!(err.to_string().contains("cite"), "{err}");
    rotation::retire(&mut doc, &old, too_soon, since + wait, &sink).unwrap();
    let v = doc.version(&old).unwrap();
    assert_eq!(v.state, VersionState::Retired);
    assert!(matches!(
        v.root,
        brutor_keyring::RootProtection::Destroyed { .. }
    ));
    // Its wrap is gone from the document: nothing to unwrap, ever.
    let json: serde_json::Value = serde_json::from_str(&doc.to_json().unwrap()).unwrap();
    let record = json["versions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["kid"] == old.as_str())
        .unwrap();
    assert_eq!(record["root"]["origin"], "destroyed");
    assert!(record["root"].get("wrapped").is_none());
    let ring = load(&doc, &backend, &sink).await.unwrap();
    assert!(matches!(
        ring.decrypting(&old),
        Err(brutor_keyring::KeyringError::RetiredKid(_))
    ));
}

/// Every component lists the versions oldest first by `created_at`, and the
/// oldest that decrypts keys the asserted ids: a stage whose clock is at or
/// before the newest version's `created_at` (a replica whose clock is
/// behind) would list the new version before it, so it is refused and
/// changes nothing, as the Control Plane's stage refuses it. Past it, the
/// stage goes ahead, listed last.
#[tokio::test]
async fn a_stage_whose_clock_is_at_or_before_the_newest_version_is_refused() {
    let local = LocalBackend::new(MASTER).unwrap();
    let sink = MemorySink::default();
    let mut doc = rotation::init(&local, local.key_ref(), 1_000, &sink)
        .await
        .unwrap();
    let first = doc.versions[0].kid.clone();
    let second = rotation::stage(&mut doc, &local, local.key_ref(), 2_000, 300, &sink)
        .await
        .unwrap();
    rotation::activate(&mut doc, 2_300, &sink).unwrap();
    let before = doc.clone();
    for now in [2_000 - 400, 1_999, 2_000] {
        let err = rotation::stage(&mut doc, &local, local.key_ref(), now, 300, &sink)
            .await
            .unwrap_err();
        assert!(matches!(err, KeyringError::Refused(_)), "{err}");
        let text = err.to_string();
        assert!(
            text.contains(&format!("clock ({now})"))
                && text.contains("at or before")
                && text.contains("2000"),
            "{text}"
        );
        assert_eq!(doc, before);
    }
    let third = rotation::stage(&mut doc, &local, local.key_ref(), 2_001, 300, &sink)
        .await
        .unwrap();
    let kids: Vec<&str> = doc.versions.iter().map(|v| v.kid.as_str()).collect();
    assert_eq!(kids, [first.as_str(), second.as_str(), third.as_str()]);
    assert_eq!(doc.keying_version().unwrap().kid, first);
}
