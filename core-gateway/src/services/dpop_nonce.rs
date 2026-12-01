// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # DPoP server nonces (RFC 9449 §8 and RFC 9449 §9)
//!
//! Every DPoP proof carries a nonce the gateway gave out, so a proof made in
//! advance (by a client that held the key briefly, or on a build host) is
//! useless once its nonce's epoch has passed: the nonce bounds a proof's life
//! by the gateway's clock, not by the client's `iat`.
//!
//! ## Construction: stateless, keyed, valid on every replica
//!
//! * Epoch `e = floor(unix_now / 300)` ([`NONCE_EPOCH_SECS`]).
//! * Nonce `n1.<base64url(be32(e))>.<base64url(HMAC-SHA256(k, "n1\0" ‖ be32(e)))>`:
//!   `n1.`, 6 characters, `.`, 43 characters, 53 in all, no padding.
//! * `k` is a key of the installation's keyring, derived per tenant and per
//!   audience: the token endpoint's nonces (audience `token`) and the
//!   resource routes' (audience `resource`) are keys of two different
//!   purposes, so a nonce of one audience is never valid for the other.
//! * Issued under the keyring's encrypting version; accepted under every
//!   version that still decrypts (the issuing one first). The keyring keeps a
//!   version decrypting at least two epochs and the skew after it stops
//!   encrypting, so a rotation refuses no nonce a client holds; a retired
//!   version verifies nothing.
//! * Accepted epochs: the current one and the previous one (a nonce lives
//!   300 to 600 s), and the next one in the last [`NONCE_SKEW_SECS`] before
//!   its boundary (clock skew between replicas).
//!
//! Nothing is stored: every replica that shares the keyring issues and
//! accepts the same nonces, so a retry may land on another replica.
//!
//! ## Order of the reasons
//!
//! absent → `dpop_nonce_missing`; not a string, over 64 bytes or outside the
//! grammar → `dpop_nonce_invalid`; the MAC under this tenant and audience
//! (any decrypting version), failing which under the other audience →
//! `dpop_nonce_wrong_audience`, else `dpop_nonce_invalid`; then the epoch
//! window → `dpop_nonce_stale`.
//!
//! The keys come through [`NonceKeys`]: production derives them from the
//! keyring ([`KeyringNonceKeys`]); a test may give its own. A nonce is not a
//! secret, but it is never logged in full (logs name the epoch and the
//! reason), and the keys are never logged at all.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use brutor_keyring::{Keyring, Purpose, SecretKey};
use hmac::{Hmac, Mac};
use sha2::Sha256;

use crate::services::encryption::EncryptionService;

type HmacSha256 = Hmac<Sha256>;

/// The length of a nonce epoch, in seconds. A constant: the keyring's
/// retirement overlap for the nonce purposes is computed from it.
pub const NONCE_EPOCH_SECS: i64 = 300;

/// How long before the next epoch's boundary its nonce is already accepted
/// (clock skew between replicas), inclusive.
pub const NONCE_SKEW_SECS: i64 = 5;

/// The longest value a proof's `nonce` may hold, in bytes.
pub const NONCE_MAX_BYTES: usize = 64;

/// The length of every nonce this module issues.
pub const NONCE_LEN: usize = 53;

/// The most derived keys the production key source keeps.
pub const KEY_CACHE_ENTRIES: usize = 10_000;

/// The version prefix of a nonce.
const PREFIX: &str = "n1.";

/// The first bytes of every MAC input.
const MAC_DOMAIN: &[u8] = b"n1\0";

/// Who a nonce is for: the token endpoint (RFC 9449 §8, an authorization
/// server's nonce) or the governed routes (RFC 9449 §9, a resource
/// server's).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NonceAudience {
    Token,
    Resource,
}

impl NonceAudience {
    /// The name in metrics and logs.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Token => "token",
            Self::Resource => "resource",
        }
    }

    /// The other audience.
    pub const fn other(self) -> Self {
        match self {
            Self::Token => Self::Resource,
            Self::Resource => Self::Token,
        }
    }

    /// The keyring purpose this audience's keys are derived for. The only
    /// place either nonce purpose is named.
    const fn purpose(self) -> Purpose {
        match self {
            Self::Token => Purpose::DpopTokenNonce,
            Self::Resource => Purpose::DpopResourceNonce,
        }
    }
}

/// Why a proof's nonce is not accepted: answered `use_dpop_nonce` with a
/// fresh nonce, never recorded as a refused credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NonceRefusal {
    /// The proof has no `nonce` member.
    Missing,
    /// Not a string, too long, outside the grammar, or no key of this tenant
    /// made it.
    Invalid,
    /// A nonce of the other audience.
    WrongAudience,
    /// Its epoch is outside the window.
    Stale,
}

impl NonceRefusal {
    /// The machine-readable reason.
    pub const fn code(self) -> &'static str {
        match self {
            Self::Missing => "dpop_nonce_missing",
            Self::Invalid => "dpop_nonce_invalid",
            Self::WrongAudience => "dpop_nonce_wrong_audience",
            Self::Stale => "dpop_nonce_stale",
        }
    }

    /// The sentence after the reason.
    pub const fn sentence(self) -> &'static str {
        match self {
            Self::Missing => "the proof carries no nonce; send the nonce of the DPoP-Nonce header",
            Self::Invalid => {
                "the proof's nonce is not one this gateway issued; send the nonce of the DPoP-Nonce header"
            }
            Self::WrongAudience => {
                "the proof's nonce was issued for another endpoint; send the nonce of the DPoP-Nonce header"
            }
            Self::Stale => "the proof's nonce has expired; send the nonce of the DPoP-Nonce header",
        }
    }
}

/// One key a nonce may be made or checked with.
pub struct NonceKey {
    /// The keyring version the key was derived from.
    pub kid: String,
    pub key: SecretKey,
}

impl Clone for NonceKey {
    fn clone(&self) -> Self {
        Self {
            kid: self.kid.clone(),
            key: self.key.clone(),
        }
    }
}

impl std::fmt::Debug for NonceKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NonceKey")
            .field("kid", &self.kid)
            .finish_non_exhaustive()
    }
}

/// The keyring cannot give a nonce key: the proof is refused 503
/// `DPOP_NONCE_KEY_UNAVAILABLE`, never accepted.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("no DPoP nonce key is available: {0}")]
pub struct NonceKeyError(pub String);

/// Where the nonce keys come from.
pub trait NonceKeys: Send + Sync {
    /// The key nonces of `(tenant_id, audience)` are issued under at `now`.
    fn issuing(
        &self,
        tenant_id: &str,
        audience: NonceAudience,
        now: i64,
    ) -> Result<NonceKey, NonceKeyError>;

    /// Every key a nonce of `(tenant_id, audience)` may verify under at
    /// `now`, the issuing one first.
    fn verifying(
        &self,
        tenant_id: &str,
        audience: NonceAudience,
        now: i64,
    ) -> Result<Vec<NonceKey>, NonceKeyError>;
}

/// The epoch of `now`.
pub fn epoch_of(now: i64) -> i64 {
    now.div_euclid(NONCE_EPOCH_SECS)
}

/// The MAC of `epoch` under `key`.
fn mac(key: &SecretKey, epoch: u32) -> HmacSha256 {
    let mut mac = HmacSha256::new_from_slice(key.expose()).expect("HMAC takes a 32-byte key");
    mac.update(MAC_DOMAIN);
    mac.update(&epoch.to_be_bytes());
    mac
}

/// The nonce of `epoch` under `key`.
pub fn nonce_for(key: &SecretKey, epoch: u32) -> String {
    let tag = mac(key, epoch).finalize().into_bytes();
    let mut out = String::with_capacity(NONCE_LEN);
    out.push_str(PREFIX);
    out.push_str(&URL_SAFE_NO_PAD.encode(epoch.to_be_bytes()));
    out.push('.');
    out.push_str(&URL_SAFE_NO_PAD.encode(tag));
    out
}

/// The current nonce of `(tenant_id, audience)` at `now`.
pub fn issue(
    keys: &dyn NonceKeys,
    tenant_id: &str,
    audience: NonceAudience,
    now: i64,
) -> Result<String, NonceKeyError> {
    let epoch = u32::try_from(epoch_of(now))
        .map_err(|_| NonceKeyError("the clock is outside the nonce epochs".into()))?;
    let key = keys.issuing(tenant_id, audience, now)?;
    Ok(nonce_for(&key.key, epoch))
}

/// A nonce in the grammar: its epoch and MAC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedNonce {
    pub epoch: u32,
    pub tag: [u8; 32],
}

/// Read `value` as a nonce: `n1.` + 6 + `.` + 43 base64url characters,
/// canonical. `None` for anything else. Never panics, linear in the input.
pub fn parse(value: &str) -> Option<ParsedNonce> {
    if value.len() != NONCE_LEN {
        return None;
    }
    let rest = value.strip_prefix(PREFIX)?;
    let (epoch, tag) = rest.split_once('.')?;
    if epoch.len() != 6 || tag.len() != 43 {
        return None;
    }
    let epoch_bytes = decode_canonical(epoch)?;
    let tag_bytes = decode_canonical(tag)?;
    Some(ParsedNonce {
        epoch: u32::from_be_bytes(epoch_bytes.try_into().ok()?),
        tag: tag_bytes.try_into().ok()?,
    })
}

/// Base64url without padding, canonical: the decoding re-encodes to the
/// same text (no set unused bits).
fn decode_canonical(text: &str) -> Option<Vec<u8>> {
    if !text
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return None;
    }
    let bytes = URL_SAFE_NO_PAD.decode(text).ok()?;
    (URL_SAFE_NO_PAD.encode(&bytes) == text).then_some(bytes)
}

/// The nonce check accepted the nonce.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptedNonce {
    pub epoch: u32,
    /// The keyring version that made it.
    pub kid: String,
    /// Whether that version is the one nonces are issued under now.
    pub issuing: bool,
}

/// Why the nonce check did not accept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NonceCheckError {
    /// The nonce is refused: answer `use_dpop_nonce`.
    Refused(NonceRefusal),
    /// No key: answer 503 `DPOP_NONCE_KEY_UNAVAILABLE`.
    KeyUnavailable(NonceKeyError),
}

/// Whether `tag` is the MAC of `epoch` under one of `keys`; the first that
/// matches. Every comparison is constant-time.
fn made_by<'k>(keys: &'k [NonceKey], parsed: &ParsedNonce) -> Option<&'k NonceKey> {
    keys.iter()
        .find(|k| mac(&k.key, parsed.epoch).verify_slice(&parsed.tag).is_ok())
}

/// Judge a proof's `nonce` member (`None`: the proof has none) for
/// `(tenant_id, audience)` at `now`, in the reason order of the module.
pub fn check(
    keys: &dyn NonceKeys,
    tenant_id: &str,
    audience: NonceAudience,
    nonce: Option<&serde_json::Value>,
    now: i64,
) -> Result<AcceptedNonce, NonceCheckError> {
    let refused = |why: NonceRefusal| Err(NonceCheckError::Refused(why));
    let Some(value) = nonce else {
        return refused(NonceRefusal::Missing);
    };
    let Some(text) = value.as_str() else {
        return refused(NonceRefusal::Invalid);
    };
    if text.len() > NONCE_MAX_BYTES {
        return refused(NonceRefusal::Invalid);
    }
    let Some(parsed) = parse(text) else {
        return refused(NonceRefusal::Invalid);
    };
    let own = keys
        .verifying(tenant_id, audience, now)
        .map_err(NonceCheckError::KeyUnavailable)?;
    let Some(key) = made_by(&own, &parsed) else {
        let other = keys
            .verifying(tenant_id, audience.other(), now)
            .map_err(NonceCheckError::KeyUnavailable)?;
        return refused(if made_by(&other, &parsed).is_some() {
            NonceRefusal::WrongAudience
        } else {
            NonceRefusal::Invalid
        });
    };
    let e_now = epoch_of(now);
    let e = i64::from(parsed.epoch);
    let next_boundary = (e_now + 1) * NONCE_EPOCH_SECS;
    let in_window =
        e == e_now || e == e_now - 1 || (e == e_now + 1 && next_boundary - now <= NONCE_SKEW_SECS);
    if !in_window {
        return refused(NonceRefusal::Stale);
    }
    let issuing = own.first().is_some_and(|first| first.kid == key.kid);
    Ok(AcceptedNonce {
        epoch: parsed.epoch,
        kid: key.kid.clone(),
        issuing,
    })
}

/// Count a nonce accepted under the issuing version or an older one (the
/// rotation overlap at work).
pub fn count_accepted(audience: NonceAudience, accepted: &AcceptedNonce) {
    metrics::counter!(
        "brutor_dpop_nonce_accepted_total",
        "audience" => audience.as_str(),
        "key" => if accepted.issuing { "issuing" } else { "older" },
    )
    .increment(1);
}

/// Count a `use_dpop_nonce` answer.
pub fn count_challenge(audience: NonceAudience) {
    metrics::counter!("brutor_dpop_nonce_challenges_total", "audience" => audience.as_str())
        .increment(1);
}

// ---------------------------------------------------------------------------
// The production key source: the keyring
// ---------------------------------------------------------------------------

/// What the key cache holds.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum CacheKey {
    /// One version's key: `(kid, audience, tenant)`.
    Version(String, NonceAudience, String),
    /// Every decrypting version's key: `(audience, tenant)`.
    All(NonceAudience, String),
}

enum CacheValue {
    One(NonceKey),
    All(Vec<NonceKey>),
}

/// A bounded map, least recently used out.
struct Lru {
    capacity: usize,
    tick: u64,
    entries: HashMap<CacheKey, (CacheValue, u64)>,
    order: BTreeMap<u64, CacheKey>,
}

impl Lru {
    fn new(capacity: usize) -> Self {
        Self {
            capacity,
            tick: 0,
            entries: HashMap::new(),
            order: BTreeMap::new(),
        }
    }

    fn clear(&mut self) {
        self.entries.clear();
        self.order.clear();
    }

    fn len(&self) -> usize {
        self.entries.len()
    }

    fn touch(&mut self, key: &CacheKey) -> Option<&CacheValue> {
        self.tick += 1;
        let tick = self.tick;
        let (_, used) = self.entries.get_mut(key)?;
        self.order.remove(used);
        *used = tick;
        self.order.insert(tick, key.clone());
        self.entries.get(key).map(|(v, _)| v)
    }

    fn insert(&mut self, key: CacheKey, value: CacheValue) {
        self.tick += 1;
        if let Some((_, used)) = self.entries.remove(&key) {
            self.order.remove(&used);
        }
        while self.entries.len() >= self.capacity {
            let Some((_, oldest)) = self.order.pop_first() else {
                break;
            };
            self.entries.remove(&oldest);
        }
        self.order.insert(self.tick, key.clone());
        self.entries.insert(key, (value, self.tick));
    }
}

struct KeyCache {
    /// The keyring the entries were derived from; another one empties them.
    ring: Option<Arc<Keyring>>,
    entries: Lru,
}

/// The nonce keys of the installation's keyring, through the encryption
/// service: purpose `dpop-token-nonce` or `dpop-resource-nonce`, the
/// tenant's id as the context. Derived keys are kept in a bounded cache that
/// is emptied whenever the keyring in use changes (a rotation, a retirement),
/// so a change takes effect at the next request.
pub struct KeyringNonceKeys {
    encryption: EncryptionService,
    cache: Mutex<KeyCache>,
}

impl std::fmt::Debug for KeyringNonceKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyringNonceKeys").finish_non_exhaustive()
    }
}

impl KeyringNonceKeys {
    pub fn new(encryption: EncryptionService) -> Self {
        Self::with_capacity(encryption, KEY_CACHE_ENTRIES)
    }

    /// With a cache of `capacity` entries (for a test of the bound).
    pub fn with_capacity(encryption: EncryptionService, capacity: usize) -> Self {
        Self {
            encryption,
            cache: Mutex::new(KeyCache {
                ring: None,
                entries: Lru::new(capacity.max(1)),
            }),
        }
    }

    /// How many derived keys of the keyring in use are cached (the entries
    /// of a replaced keyring go first).
    pub fn cached(&self) -> usize {
        let mut cache = self.lock();
        self.current_ring(&mut cache);
        cache.entries.len()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, KeyCache> {
        match self.cache.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    /// The keyring in use; the cache emptied when it is not the one the
    /// cache was filled from.
    fn current_ring(&self, cache: &mut KeyCache) -> Arc<Keyring> {
        let ring = self.encryption.keyring().current();
        if !cache.ring.as_ref().is_some_and(|r| Arc::ptr_eq(r, &ring)) {
            cache.entries.clear();
            cache.ring = Some(ring.clone());
        }
        ring
    }

    /// Whether the keyring is still `ring` (an entry derived meanwhile from
    /// another one is not kept).
    fn still(&self, ring: &Arc<Keyring>) -> bool {
        Arc::ptr_eq(&self.encryption.keyring().current(), ring)
    }

    fn version_key(
        &self,
        kid: &str,
        audience: NonceAudience,
        tenant_id: &str,
    ) -> Result<NonceKey, NonceKeyError> {
        let key = CacheKey::Version(kid.to_owned(), audience, tenant_id.to_owned());
        let ring = {
            let mut cache = self.lock();
            let ring = self.current_ring(&mut cache);
            if let Some(CacheValue::One(found)) = cache.entries.touch(&key) {
                return Ok(found.clone());
            }
            ring
        };
        let derived = self
            .encryption
            .derive_with(kid, audience.purpose(), tenant_id.as_bytes())
            .map_err(|e| NonceKeyError(e.to_string()))?;
        let found = NonceKey {
            kid: derived.kid,
            key: derived.key,
        };
        if self.still(&ring) {
            self.lock()
                .entries
                .insert(key, CacheValue::One(found.clone()));
        }
        Ok(found)
    }
}

impl NonceKeys for KeyringNonceKeys {
    fn issuing(
        &self,
        tenant_id: &str,
        audience: NonceAudience,
        now: i64,
    ) -> Result<NonceKey, NonceKeyError> {
        let kid = {
            let mut cache = self.lock();
            self.current_ring(&mut cache).encrypting_kid(now).to_owned()
        };
        self.version_key(&kid, audience, tenant_id)
    }

    fn verifying(
        &self,
        tenant_id: &str,
        audience: NonceAudience,
        now: i64,
    ) -> Result<Vec<NonceKey>, NonceKeyError> {
        let key = CacheKey::All(audience, tenant_id.to_owned());
        let (ring, issuing_kid, cached) = {
            let mut cache = self.lock();
            let ring = self.current_ring(&mut cache);
            let issuing_kid = ring.encrypting_kid(now).to_owned();
            let cached = match cache.entries.touch(&key) {
                Some(CacheValue::All(keys)) => Some(keys.clone()),
                _ => None,
            };
            (ring, issuing_kid, cached)
        };
        let mut keys = match cached {
            Some(keys) => keys,
            None => {
                let derived = self
                    .encryption
                    .derive_all(audience.purpose(), tenant_id.as_bytes())
                    .map_err(|e| NonceKeyError(e.to_string()))?;
                let keys: Vec<NonceKey> = derived
                    .into_iter()
                    .map(|d| NonceKey {
                        kid: d.kid,
                        key: d.key,
                    })
                    .collect();
                if keys.is_empty() {
                    return Err(NonceKeyError(
                        "the keyring has no decrypting version".into(),
                    ));
                }
                if self.still(&ring) {
                    self.lock()
                        .entries
                        .insert(key, CacheValue::All(keys.clone()));
                }
                keys
            }
        };
        // The issuing version first, at `now` (the keyring's own order is
        // the encrypting version at the time the keys were derived).
        if let Some(at) = keys.iter().position(|k| k.kid == issuing_kid) {
            keys[..=at].rotate_right(1);
        }
        Ok(keys)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One fixed key per (tenant, audience), version "v1".
    struct Fixed;

    fn fixed_key(tenant: &str, audience: NonceAudience) -> SecretKey {
        let mut mac = HmacSha256::new_from_slice(b"unit-test-nonce-root").unwrap();
        mac.update(tenant.as_bytes());
        mac.update(audience.as_str().as_bytes());
        SecretKey::from_bytes(mac.finalize().into_bytes().into())
    }

    impl NonceKeys for Fixed {
        fn issuing(&self, t: &str, a: NonceAudience, _: i64) -> Result<NonceKey, NonceKeyError> {
            Ok(NonceKey {
                kid: "v1".into(),
                key: fixed_key(t, a),
            })
        }
        fn verifying(
            &self,
            t: &str,
            a: NonceAudience,
            n: i64,
        ) -> Result<Vec<NonceKey>, NonceKeyError> {
            Ok(vec![self.issuing(t, a, n)?])
        }
    }

    struct NoKey;
    impl NonceKeys for NoKey {
        fn issuing(&self, _: &str, _: NonceAudience, _: i64) -> Result<NonceKey, NonceKeyError> {
            Err(NonceKeyError("none".into()))
        }
        fn verifying(
            &self,
            _: &str,
            _: NonceAudience,
            _: i64,
        ) -> Result<Vec<NonceKey>, NonceKeyError> {
            Err(NonceKeyError("none".into()))
        }
    }

    const NOW: i64 = 1_796_126_550; // mid-epoch

    fn json(s: &str) -> serde_json::Value {
        serde_json::Value::String(s.into())
    }

    #[test]
    fn a_nonce_has_the_grammar_and_round_trips() {
        let n = issue(&Fixed, "default", NonceAudience::Resource, NOW).unwrap();
        assert_eq!(n.len(), NONCE_LEN);
        assert!(n.starts_with("n1."));
        let parsed = parse(&n).expect("parses");
        assert_eq!(i64::from(parsed.epoch), epoch_of(NOW));
        let ok = check(
            &Fixed,
            "default",
            NonceAudience::Resource,
            Some(&json(&n)),
            NOW,
        )
        .unwrap();
        assert!(ok.issuing);
        assert_eq!(ok.kid, "v1");
    }

    #[test]
    fn the_reasons_come_in_their_order() {
        let r = |v: Option<serde_json::Value>, a, t: &str, now| {
            check(&Fixed, t, a, v.as_ref(), now).unwrap_err()
        };
        use NonceAudience::*;
        let refused = |why| NonceCheckError::Refused(why);
        assert_eq!(
            r(None, Resource, "default", NOW),
            refused(NonceRefusal::Missing)
        );
        assert_eq!(
            r(Some(serde_json::json!(5)), Resource, "default", NOW),
            refused(NonceRefusal::Invalid)
        );
        assert_eq!(
            r(Some(json("")), Resource, "default", NOW),
            refused(NonceRefusal::Invalid)
        );
        assert_eq!(
            r(Some(json(&"n".repeat(65))), Resource, "default", NOW),
            refused(NonceRefusal::Invalid)
        );
        let token = issue(&Fixed, "default", Token, NOW).unwrap();
        assert_eq!(
            r(Some(json(&token)), Resource, "default", NOW),
            refused(NonceRefusal::WrongAudience)
        );
        // Another tenant's nonce, even a stale one, is invalid, not stale.
        let other = issue(&Fixed, "acme", Resource, NOW - 3 * NONCE_EPOCH_SECS).unwrap();
        assert_eq!(
            r(Some(json(&other)), Resource, "default", NOW),
            refused(NonceRefusal::Invalid)
        );
        let old = issue(&Fixed, "default", Resource, NOW - 2 * NONCE_EPOCH_SECS).unwrap();
        assert_eq!(
            r(Some(json(&old)), Resource, "default", NOW),
            refused(NonceRefusal::Stale)
        );
    }

    #[test]
    fn the_epoch_window_at_its_edges() {
        let at = |nonce_time: i64, now: i64| {
            let n = issue(&Fixed, "default", NonceAudience::Resource, nonce_time).unwrap();
            check(
                &Fixed,
                "default",
                NonceAudience::Resource,
                Some(&json(&n)),
                now,
            )
        };
        let boundary = 1_796_126_400 + NONCE_EPOCH_SECS; // the next boundary after NOW
        // Previous epoch: accepted.
        assert!(at(NOW - NONCE_EPOCH_SECS, NOW).is_ok());
        // Next epoch: 5 s before its boundary accepted, 6 s refused.
        assert!(at(boundary, boundary - 5).is_ok());
        assert_eq!(
            at(boundary, boundary - 6).unwrap_err(),
            NonceCheckError::Refused(NonceRefusal::Stale)
        );
        // Two epochs ahead: never.
        assert!(at(boundary + NONCE_EPOCH_SECS, boundary - 1).is_err());
    }

    #[test]
    fn a_flipped_mac_or_a_non_canonical_part_is_invalid() {
        let n = issue(&Fixed, "default", NonceAudience::Resource, NOW).unwrap();
        let mut flipped = n.clone().into_bytes();
        let last = flipped.len() - 2;
        flipped[last] = if flipped[last] == b'A' { b'B' } else { b'A' };
        let flipped = String::from_utf8(flipped).unwrap();
        assert_eq!(
            check(
                &Fixed,
                "default",
                NonceAudience::Resource,
                Some(&json(&flipped)),
                NOW
            )
            .unwrap_err(),
            NonceCheckError::Refused(NonceRefusal::Invalid)
        );
        // The 43rd character carries 2 unused bits: a set one is not canonical.
        let mut tail = n.clone();
        let c = tail.pop().unwrap();
        let bumped = match c {
            'A' => 'B',
            'Q' => 'R',
            'g' => 'h',
            'w' => 'x',
            _ => c,
        };
        tail.push(bumped);
        if bumped != c {
            assert!(parse(&tail).is_none());
        }
        assert!(parse("n1.AFtbEA=xQ4aouNXY_NANMnZSOpM7DvGzTw8IFrV0DJSTTeaW-I").is_none());
        assert!(parse("n2.AFtbEA.xQ4aouNXY_NANMnZSOpM7DvGzTw8IFrV0DJSTTeaW-I").is_none());
    }

    #[test]
    fn no_key_is_an_outage_never_an_acceptance() {
        assert!(issue(&NoKey, "default", NonceAudience::Token, NOW).is_err());
        let n = issue(&Fixed, "default", NonceAudience::Token, NOW).unwrap();
        assert!(matches!(
            check(
                &NoKey,
                "default",
                NonceAudience::Token,
                Some(&json(&n)),
                NOW
            ),
            Err(NonceCheckError::KeyUnavailable(_))
        ));
        // A refusal that needs no key is still answered as a refusal.
        assert_eq!(
            check(&NoKey, "default", NonceAudience::Token, None, NOW).unwrap_err(),
            NonceCheckError::Refused(NonceRefusal::Missing)
        );
    }

    #[test]
    fn the_keyring_source_issues_under_the_encrypting_version_and_caches() {
        let encryption = EncryptionService::new("unit-test-master-key-of-32-characters!!");
        let keys = KeyringNonceKeys::with_capacity(encryption, 3);
        let n = issue(&keys, "default", NonceAudience::Resource, NOW).unwrap();
        assert!(
            check(
                &keys,
                "default",
                NonceAudience::Resource,
                Some(&json(&n)),
                NOW
            )
            .is_ok()
        );
        // Other tenants and audiences differ.
        let t = issue(&keys, "default", NonceAudience::Token, NOW).unwrap();
        assert_ne!(n, t);
        assert_ne!(
            n,
            issue(&keys, "acme", NonceAudience::Resource, NOW).unwrap()
        );
        // The cache is bounded.
        for tenant in ["a", "b", "c", "d", "e"] {
            issue(&keys, tenant, NonceAudience::Resource, NOW).unwrap();
        }
        assert!(keys.cached() <= 3);
    }

    #[test]
    fn the_lru_evicts_the_least_recently_used() {
        let mut lru = Lru::new(2);
        let k = |s: &str| CacheKey::All(NonceAudience::Token, s.into());
        lru.insert(k("a"), CacheValue::All(vec![]));
        lru.insert(k("b"), CacheValue::All(vec![]));
        assert!(lru.touch(&k("a")).is_some());
        lru.insert(k("c"), CacheValue::All(vec![]));
        assert!(lru.touch(&k("b")).is_none());
        assert!(lru.touch(&k("a")).is_some());
        assert!(lru.touch(&k("c")).is_some());
        assert_eq!(lru.len(), 2);
    }

    mod prop {
        use super::*;
        use proptest::prelude::*;

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(512))]
            /// The parser never panics and accepts only the grammar.
            #[test]
            fn the_parser_takes_any_input(s in "\\PC{0,200}") {
                if let Some(p) = parse(&s) {
                    prop_assert_eq!(s.len(), NONCE_LEN);
                    prop_assert!(s.starts_with("n1."));
                    let _ = p.epoch;
                }
            }

            #[test]
            fn the_check_takes_any_input(s in ".{0,100}") {
                let _ = check(&Fixed, "default", NonceAudience::Resource, Some(&json(&s)), NOW);
            }
        }
    }
}
