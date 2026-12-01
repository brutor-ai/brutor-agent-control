// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # Record ids as keyed hashes
//!
//! The audit chain seals evidence that a delegate named a business record,
//! without the name: each record id an outcome basis carries is sealed as
//! HMAC-SHA256 under the tenant's record-id key, and the raw basis text the
//! same way. This module is the ONE place in the core that computes those
//! MACs (`tests/record_id_guard.rs` pins it).
//!
//! ```text
//! msg      = "brutor-record-id/1" 0x00 tenant_id 0x00 kind 0x00 id        (UTF-8, no other framing)
//! id_hmac  = "rid1:" kid ":" lowercase_hex(HMAC-SHA256(key_kid, msg))       (64 hex digits)
//! raw_hmac = "rraw1:" kid ":" lowercase_hex(HMAC-SHA256(key_kid,
//!            "brutor-outcome-basis-raw/1" 0x00 tenant_id 0x00 raw))
//! ```
//!
//! The key is the keyring's purpose `record-id`: for each keyring version and
//! tenant, a key derived from that version's root. A sealed value names the
//! version by its key id `kid` (the keyring's own key-id grammar, a bootstrap
//! version's id included, so a never-rotated installation seals). The tenant
//! id and the kind are inside the MAC: the same id under two tenants or two
//! kinds never correlates. A rotation makes a new version seal; older ones
//! still recompute what they sealed (the keyring keeps a version a retained
//! row cites).
//!
//! Fail closed: when the key cannot be had, nothing is sealed under some
//! other key. The caller records `record_key_unavailable` and this module
//! raises the system alert `record_id_key_unavailable` (critical, at most
//! once per tenant per hour from a replica; the alert store merges
//! replicas). No error, log line or alert names a record id or raw text.

use std::sync::{Arc, LazyLock, Weak};
use std::time::Duration;

use brutor_keyring::zeroize::Zeroizing;
use hmac::{Hmac, Mac};
use sha2::Sha256;

use crate::services::AppState;
use crate::services::system_alerts::{self, Severity, SystemAlertInput};

type HmacSha256 = Hmac<Sha256>;

/// The domain of a record id's MAC.
pub const RECORD_ID_HMAC_DOMAIN: &str = "brutor-record-id/1";
/// The domain of the raw basis text's MAC.
pub const RAW_HMAC_DOMAIN: &str = "brutor-outcome-basis-raw/1";
/// The prefix of a sealed record id.
pub const RECORD_ID_HMAC_PREFIX: &str = "rid1";
/// The prefix of a sealed raw text.
pub const RAW_HMAC_PREFIX: &str = "rraw1";
/// The name of the key's purpose in the wire contract.
pub const KEY_PURPOSE_RECORD_ID: &str = "record_id";
/// The system alert raised when the key cannot be had.
pub const KEY_UNAVAILABLE_ALERT: &str = "record_id_key_unavailable";
/// How often one replica raises that alert for one tenant.
pub const KEY_UNAVAILABLE_ALERT_EVERY: Duration = Duration::from_secs(3600);

const HEX_LEN: usize = 64;

/// Whether `kid` is a key id a sealed value carries: the keyring's own
/// key-id grammar (`brutor_keyring::document::valid_kid`), never a copy.
pub fn is_sealing_kid(kid: &str) -> bool {
    brutor_keyring::document::valid_kid(kid)
}

// ---------------------------------------------------------------------------
// Keys
// ---------------------------------------------------------------------------

/// One version of a tenant's record-id key: the version's key id and the
/// 32-byte key, wiped when dropped, never printed.
#[derive(Clone)]
pub struct RecordIdKey {
    kid: String,
    key: Zeroizing<[u8; 32]>,
}

impl RecordIdKey {
    /// A key of version `kid`. Refused when `kid` is not a key id a sealed
    /// value carries.
    pub fn new(kid: &str, key: [u8; 32]) -> Result<Self, KeyUnavailable> {
        if !is_sealing_kid(kid) {
            return Err(KeyUnavailable::KidNotCarriable);
        }
        Ok(Self {
            kid: kid.to_owned(),
            key: Zeroizing::new(key),
        })
    }

    /// The version's key id.
    pub fn kid(&self) -> &str {
        &self.kid
    }

    fn mac(&self) -> HmacSha256 {
        HmacSha256::new_from_slice(self.key.as_ref()).expect("HMAC takes a key of any length")
    }
}

impl std::fmt::Debug for RecordIdKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "RecordIdKey({}, ..)", self.kid)
    }
}

/// Why no record-id key is available. Names no key material and no record.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KeyUnavailable {
    /// The version's key id is not one a sealed value carries.
    #[error("the keyring version's key id cannot be carried by a sealed record id")]
    KidNotCarriable,
    /// The keyring did not derive the key (unknown or retired version, a
    /// keyring without the purpose).
    #[error("the record-id key is not available: {0}")]
    Unavailable(String),
}

/// Where a tenant's record-id keys come from: the installation keyring in
/// the gateway ([`KeyringRecordIdKeys`]), fixed test material in the shared
/// cases ([`FixedRecordIdKeys`]).
pub trait RecordIdKeys: Send + Sync {
    /// The version that seals at `now` (Unix seconds).
    fn current(&self, tenant_id: &str, now: i64) -> Result<RecordIdKey, KeyUnavailable>;
    /// Version `kid`, to recompute what it sealed.
    fn key(&self, tenant_id: &str, kid: &str) -> Result<RecordIdKey, KeyUnavailable>;
    /// Every version that can be had at `now`, the sealing one first: the
    /// versions a step's record id is hashed under to find what a run
    /// recorded of records sealed before and after a rotation, in one read.
    /// Empty when none can be had (a correlation then fails closed).
    fn all(&self, tenant_id: &str, now: i64) -> Vec<RecordIdKey>;
}

/// The derived keys, per keyring handle, key version and tenant. A
/// version's material never changes (the keyring refuses a change that
/// alters it), so an entry is never stale; whether a version may still seal
/// is asked of the keyring on every call, so a rotation applies at once.
/// Bounded: one entry per version and tenant in use. Never holds an error.
type KeyCacheKey = (usize, String, String);
type KeyCacheValue = (Weak<brutor_keyring::KeyringHandle>, RecordIdKey);
static KEY_CACHE: LazyLock<moka::sync::Cache<KeyCacheKey, KeyCacheValue>> =
    LazyLock::new(|| moka::sync::Cache::builder().max_capacity(10_000).build());

/// The record-id keys of the installation keyring: purpose `record-id`,
/// the version's key for the tenant's context (the tenant id's bytes).
pub struct KeyringRecordIdKeys<'a> {
    encryption: &'a crate::services::encryption::EncryptionService,
}

impl<'a> KeyringRecordIdKeys<'a> {
    /// The keys of the keyring `encryption` uses.
    pub fn new(encryption: &'a crate::services::encryption::EncryptionService) -> Self {
        Self { encryption }
    }
}

impl RecordIdKeys for KeyringRecordIdKeys<'_> {
    fn current(&self, tenant_id: &str, now: i64) -> Result<RecordIdKey, KeyUnavailable> {
        let kid = self
            .encryption
            .keyring()
            .current()
            .encrypting_kid(now)
            .to_owned();
        self.key(tenant_id, &kid)
    }

    fn key(&self, tenant_id: &str, kid: &str) -> Result<RecordIdKey, KeyUnavailable> {
        if !is_sealing_kid(kid) {
            return Err(KeyUnavailable::KidNotCarriable);
        }
        let handle = self.encryption.keyring();
        let id = (
            Arc::as_ptr(handle) as usize,
            kid.to_owned(),
            tenant_id.to_owned(),
        );
        if let Some((owner, key)) = KEY_CACHE.get(&id)
            && owner.upgrade().is_some_and(|o| Arc::ptr_eq(&o, handle))
        {
            return Ok(key);
        }
        let derived = self
            .encryption
            .derive_with(kid, brutor_keyring::Purpose::RecordId, tenant_id.as_bytes())
            .map_err(|e| KeyUnavailable::Unavailable(e.to_string()))?;
        let key = RecordIdKey::new(kid, *derived.key.expose())?;
        KEY_CACHE.insert(id, (Arc::downgrade(handle), key.clone()));
        Ok(key)
    }

    fn all(&self, tenant_id: &str, now: i64) -> Vec<RecordIdKey> {
        let Ok(derived) = self.encryption.keyring().current().derive_all(
            brutor_keyring::Purpose::RecordId,
            tenant_id.as_bytes(),
            now,
        ) else {
            return Vec::new();
        };
        derived
            .into_iter()
            .filter_map(|d| RecordIdKey::new(&d.kid, *d.key.expose()).ok())
            .collect()
    }
}

/// The record-id keys a gateway seals and matches under: its keyring's. In
/// a test build only, the keys a test installed on the state instead
/// ([`keys_for_test`]), so a test drives the outbound route with a key that
/// cannot be had.
pub struct GatewayRecordIdKeys<'a> {
    keyring: KeyringRecordIdKeys<'a>,
    #[cfg(any(test, feature = "db-tests"))]
    installed: Option<Arc<dyn RecordIdKeys>>,
}

impl RecordIdKeys for GatewayRecordIdKeys<'_> {
    fn current(&self, tenant_id: &str, now: i64) -> Result<RecordIdKey, KeyUnavailable> {
        #[cfg(any(test, feature = "db-tests"))]
        if let Some(keys) = &self.installed {
            return keys.current(tenant_id, now);
        }
        self.keyring.current(tenant_id, now)
    }

    fn key(&self, tenant_id: &str, kid: &str) -> Result<RecordIdKey, KeyUnavailable> {
        #[cfg(any(test, feature = "db-tests"))]
        if let Some(keys) = &self.installed {
            return keys.key(tenant_id, kid);
        }
        self.keyring.key(tenant_id, kid)
    }

    fn all(&self, tenant_id: &str, now: i64) -> Vec<RecordIdKey> {
        #[cfg(any(test, feature = "db-tests"))]
        if let Some(keys) = &self.installed {
            return keys.all(tenant_id, now);
        }
        self.keyring.all(tenant_id, now)
    }
}

/// The record-id keys of the gateway's keyring.
pub fn keys(state: &AppState) -> GatewayRecordIdKeys<'_> {
    keys_of(&state.encryption)
}

/// The record-id keys of the keyring `encryption` uses: what a step's
/// judgement, a backtest, a proposal and a replay all match sealed records
/// under, so a record sealed live is the same record offline.
pub fn keys_of(
    encryption: &crate::services::encryption::EncryptionService,
) -> GatewayRecordIdKeys<'_> {
    GatewayRecordIdKeys {
        keyring: KeyringRecordIdKeys::new(encryption),
        #[cfg(any(test, feature = "db-tests"))]
        installed: keys_for_test::installed(encryption),
    }
}

/// Test builds only (`tests/record_id_guard.rs` pins the gate, and that
/// no other source file names it): replace the record-id keys of ONE state,
/// the state whose keyring handle it was installed on (every clone of the
/// state shares the handle; another state, another handle). Never compiled
/// into a gateway: no release build turns `db-tests` on.
#[cfg(any(test, feature = "db-tests"))]
pub mod keys_for_test {
    use std::sync::{Arc, Mutex, Weak};

    use super::RecordIdKeys;
    use crate::services::AppState;

    type Installed = (Weak<brutor_keyring::KeyringHandle>, Arc<dyn RecordIdKeys>);
    static INSTALLED: Mutex<Vec<Installed>> = Mutex::new(Vec::new());

    fn table() -> std::sync::MutexGuard<'static, Vec<Installed>> {
        INSTALLED.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// From now on, `state` seals and matches under `keys` (for example
    /// [`super::UnavailableRecordIdKeys`]), in place of its keyring.
    pub fn install(state: &AppState, keys: Arc<dyn RecordIdKeys>) {
        let handle = state.encryption.keyring();
        let mut t = table();
        t.retain(|(h, _)| h.upgrade().is_some_and(|h| !Arc::ptr_eq(&h, handle)));
        t.push((Arc::downgrade(handle), keys));
    }

    /// `state` seals under its keyring again.
    pub fn remove(state: &AppState) {
        let handle = state.encryption.keyring();
        table().retain(|(h, _)| h.upgrade().is_some_and(|h| !Arc::ptr_eq(&h, handle)));
    }

    /// The keys installed on the state whose keyring `encryption` uses, if
    /// any.
    pub(super) fn installed(
        encryption: &crate::services::encryption::EncryptionService,
    ) -> Option<Arc<dyn RecordIdKeys>> {
        let handle = encryption.keyring();
        table()
            .iter()
            .find(|(h, _)| h.upgrade().is_some_and(|h| Arc::ptr_eq(&h, handle)))
            .map(|(_, k)| k.clone())
    }
}

/// Keys given outright: the published fixture key, or a test's own. The
/// gateway never builds one; it reads the keyring.
pub struct FixedRecordIdKeys {
    keys: Vec<RecordIdKey>,
    current: String,
}

impl FixedRecordIdKeys {
    /// `keys` by key id; `current` seals.
    pub fn new(keys: Vec<RecordIdKey>, current: &str) -> Self {
        Self {
            keys,
            current: current.to_owned(),
        }
    }
}

impl RecordIdKeys for FixedRecordIdKeys {
    fn current(&self, tenant_id: &str, _now: i64) -> Result<RecordIdKey, KeyUnavailable> {
        self.key(tenant_id, &self.current)
    }

    fn key(&self, _tenant_id: &str, kid: &str) -> Result<RecordIdKey, KeyUnavailable> {
        self.keys
            .iter()
            .find(|k| k.kid == kid)
            .cloned()
            .ok_or_else(|| KeyUnavailable::Unavailable("there is no such key version".into()))
    }

    fn all(&self, _tenant_id: &str, _now: i64) -> Vec<RecordIdKey> {
        let mut out: Vec<RecordIdKey> = self
            .keys
            .iter()
            .filter(|k| k.kid == self.current)
            .cloned()
            .collect();
        out.extend(self.keys.iter().filter(|k| k.kid != self.current).cloned());
        out
    }
}

/// No record-id key at all: every call fails closed.
pub struct UnavailableRecordIdKeys;

impl RecordIdKeys for UnavailableRecordIdKeys {
    fn current(&self, _tenant_id: &str, _now: i64) -> Result<RecordIdKey, KeyUnavailable> {
        Err(KeyUnavailable::Unavailable("no record-id key".into()))
    }

    fn key(&self, _tenant_id: &str, _kid: &str) -> Result<RecordIdKey, KeyUnavailable> {
        Err(KeyUnavailable::Unavailable("no record-id key".into()))
    }

    fn all(&self, _tenant_id: &str, _now: i64) -> Vec<RecordIdKey> {
        Vec::new()
    }
}

// ---------------------------------------------------------------------------
// Sealing
// ---------------------------------------------------------------------------

/// A sealed record id, `rid1:<kid>:<64 lowercase hex>`, validated on
/// construction.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SealedRecordId(String);

impl SealedRecordId {
    /// A stored value, if it is of the form.
    pub fn parse(sealed: &str) -> Option<Self> {
        split(sealed, RECORD_ID_HMAC_PREFIX).map(|_| Self(sealed.to_owned()))
    }

    /// The text.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The key id of the version that sealed it.
    pub fn kid(&self) -> &str {
        split(&self.0, RECORD_ID_HMAC_PREFIX)
            .map(|(kid, _)| kid)
            .expect("validated on construction")
    }

    /// The value, for a JSON document.
    pub fn into_string(self) -> String {
        self.0
    }
}

/// `(kid, hex)` of `<prefix>:<kid>:<64 lowercase hex>`.
fn split<'s>(sealed: &'s str, prefix: &str) -> Option<(&'s str, &'s str)> {
    let rest = sealed.strip_prefix(prefix)?.strip_prefix(':')?;
    let (kid, hex) = rest.split_once(':')?;
    (is_sealing_kid(kid)
        && hex.len() == HEX_LEN
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
    .then_some((kid, hex))
}

fn framed(mac: &mut HmacSha256, domain: &str, parts: &[&str]) {
    mac.update(domain.as_bytes());
    for p in parts {
        mac.update(&[0]);
        mac.update(p.as_bytes());
    }
}

fn sealed_text(prefix: &str, kid: &str, mac: HmacSha256) -> String {
    format!(
        "{prefix}:{kid}:{}",
        hex::encode(mac.finalize().into_bytes())
    )
}

/// The sealed form of record `kind:id` of `tenant` under `k`.
pub fn seal_record(k: &RecordIdKey, tenant: &str, kind: &str, id: &str) -> SealedRecordId {
    let mut mac = k.mac();
    framed(&mut mac, RECORD_ID_HMAC_DOMAIN, &[tenant, kind, id]);
    SealedRecordId(sealed_text(RECORD_ID_HMAC_PREFIX, &k.kid, mac))
}

/// The sealed digest of a raw basis text of `tenant` under `k`.
pub fn seal_raw(k: &RecordIdKey, tenant: &str, raw: &str) -> String {
    let mut mac = k.mac();
    framed(&mut mac, RAW_HMAC_DOMAIN, &[tenant, raw]);
    sealed_text(RAW_HMAC_PREFIX, &k.kid, mac)
}

/// The key id a sealed record id (`rid1:`) or raw digest (`rraw1:`) names;
/// `None` when `sealed` is of neither form.
pub fn key_kid(sealed: &str) -> Option<&str> {
    split(sealed, RECORD_ID_HMAC_PREFIX)
        .or_else(|| split(sealed, RAW_HMAC_PREFIX))
        .map(|(kid, _)| kid)
}

/// Whether a candidate id is the record a sealed value names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MatchResult {
    Match,
    NoMatch,
    /// The version that sealed it cannot be had: nothing is decided.
    KeyUnavailable,
}

/// Whether `candidate_id` of `kind` is the record `sealed` names:
/// recomputed under the sealed value's own key version and compared in
/// constant time. The clear column is never read.
pub fn matches(
    keys: &dyn RecordIdKeys,
    tenant: &str,
    kind: &str,
    candidate_id: &str,
    sealed: &SealedRecordId,
) -> MatchResult {
    let Some((kid, hex)) = split(&sealed.0, RECORD_ID_HMAC_PREFIX) else {
        return MatchResult::NoMatch;
    };
    let Ok(want) = hex::decode(hex) else {
        return MatchResult::NoMatch;
    };
    let Ok(k) = keys.key(tenant, kid) else {
        return MatchResult::KeyUnavailable;
    };
    let mut mac = k.mac();
    framed(
        &mut mac,
        RECORD_ID_HMAC_DOMAIN,
        &[tenant, kind, candidate_id],
    );
    match mac.verify_slice(&want) {
        Ok(()) => MatchResult::Match,
        Err(_) => MatchResult::NoMatch,
    }
}

// ---------------------------------------------------------------------------
// The alert
// ---------------------------------------------------------------------------

/// Tenants this replica raised the alert for within the hour.
static ALERTED: LazyLock<moka::sync::Cache<String, ()>> = LazyLock::new(|| {
    moka::sync::Cache::builder()
        .max_capacity(100_000)
        .time_to_live(KEY_UNAVAILABLE_ALERT_EVERY)
        .build()
});

/// Whether this replica raises the alert for `tenant` now: the first time
/// in an hour. The alert store deduplicates across replicas.
pub fn alert_due(tenant: &str) -> bool {
    let mut due = false;
    ALERTED.entry(tenant.to_owned()).or_insert_with(|| {
        due = true;
    });
    due
}

/// The system alert of a key that could not be had.
pub fn key_unavailable_alert(tenant: &str, why: &KeyUnavailable) -> SystemAlertInput {
    SystemAlertInput::internal_error(
        Some(tenant.to_owned()),
        "record_id",
        Some(KEY_UNAVAILABLE_ALERT.to_owned()),
        format!(
            "The tenant's record-id key could not be read ({why}). Outcome bases reported by \
             delegates are recorded as record_key_unavailable and cannot be relied on until \
             the keyring derives the key again."
        ),
    )
    .with_severity(Severity::Critical)
    .with_title("Record-id key unavailable")
}

/// Count a key that could not be had and raise the alert (at most once per
/// tenant per hour from this replica). Off the request path.
pub fn record_key_unavailable(state: &AppState, tenant: &str, why: &KeyUnavailable) {
    metrics::counter!("brutor_record_id_key_unavailable_total").increment(1);
    if alert_due(tenant) {
        system_alerts::spawn_raise(state.db.clone(), key_unavailable_alert(tenant, why));
    }
}

#[cfg(test)]
#[path = "record_id_tests.rs"]
mod tests;
