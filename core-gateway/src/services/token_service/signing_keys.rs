// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The tenants' Brutor token keys, from `brutor_token_keys`.
//!
//! Each tenant has its own ES256 key pair, created and rotated by the control
//! plane. The private key is sealed with the installation keyring for the
//! purpose `token-signing-key` and bound to its row
//! ([`private_key_context`]: the tenant and the key id), so a private key
//! copied into another tenant's row, or under another key id, never signs;
//! the Control Plane's Fernet values are read as they are until it seals
//! with the keyring. Exactly one key of a tenant is `active` and signs; on a
//! rotation the previous one becomes `retiring` and still verifies until its
//! `retire_after`; a `retired` key never verifies. Nothing else signs a
//! Brutor token. The public halves of the keys that verify are the tenant's
//! JWK Set ([`jwk_set`], served by `token_service::jwks`).
//!
//! Both sides are cached per tenant for 60 s, so a rotation switches signing
//! within a minute. A key id the cached set lacks (a token signed right after
//! a rotation) re-reads the tenant's keys, at most once per second per
//! tenant. A read that fails is never cached; neither is a tenant without a
//! key, so its first key signs as soon as it exists.

use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use dashmap::DashMap;
use jsonwebtoken::{DecodingKey, EncodingKey};
use sqlx::PgPool;

use crate::services::encryption::{EncryptionError, EncryptionService, Purpose};

/// How long a tenant's keys are used before they are read again.
const CACHE_TTL: Duration = Duration::from_secs(60);
/// The shortest time between two re-reads for an unknown key id.
const KID_MISS_INTERVAL: Duration = Duration::from_secs(1);
/// The one algorithm a Brutor token is signed with.
const ALGORITHM: &str = "ES256";

/// The key a tenant's tokens are signed with.
#[derive(Clone)]
pub struct SigningKey {
    pub kid: String,
    pub key: EncodingKey,
}

/// Why a tenant cannot sign. Every one fails the exchange closed (503).
#[derive(Debug)]
pub enum SigningKeyError {
    /// The tenant has no `active` key.
    NoKey,
    /// The active key is not an ES256 P-256 key whose private part decrypts
    /// and reads.
    Unusable(String),
    /// The store could not be read.
    Store(sqlx::Error),
}

impl std::fmt::Display for SigningKeyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SigningKeyError::NoKey => f.write_str("the tenant has no active token signing key"),
            SigningKeyError::Unusable(why) => {
                write!(f, "the active token signing key is unusable: {why}")
            }
            SigningKeyError::Store(e) => write!(f, "the token signing keys could not be read: {e}"),
        }
    }
}

/// The context a token key's private half is sealed with: its row, as
/// `brutor_token_keys/<length of the tenant id>:<tenant id>/<kid>` (the
/// length keeps a `/` in a tenant id from making two rows one).
pub fn private_key_context(tenant_id: &str, kid: &str) -> Vec<u8> {
    format!("brutor_token_keys/{}:{tenant_id}/{kid}", tenant_id.len()).into_bytes()
}

/// `pem`, the private half of key `kid` of `tenant_id`, sealed for its row.
pub fn seal_private_key(
    encryption: &EncryptionService,
    tenant_id: &str,
    kid: &str,
    pem: &str,
) -> Result<String, EncryptionError> {
    encryption.encrypt_for(
        Purpose::TokenSigningKey,
        &private_key_context(tenant_id, kid),
        pem,
    )
}

/// A key that verifies the tenant's tokens.
#[derive(Clone)]
struct VerifyingKey {
    kid: String,
    key: DecodingKey,
    /// Its public JWK, as the JWK Set publishes it.
    jwk: serde_json::Value,
    /// A `retiring` key's end (epoch seconds, rounded down: it ends early
    /// rather than late); `None` for the active key.
    retire_after: Option<i64>,
}

#[derive(Clone)]
struct Verifying {
    loaded_at: Instant,
    keys: Arc<Vec<VerifyingKey>>,
}

fn signing_cache() -> &'static DashMap<String, (Instant, SigningKey)> {
    static CACHE: OnceLock<DashMap<String, (Instant, SigningKey)>> = OnceLock::new();
    CACHE.get_or_init(DashMap::new)
}

fn verifying_cache() -> &'static DashMap<String, Verifying> {
    static CACHE: OnceLock<DashMap<String, Verifying>> = OnceLock::new();
    CACHE.get_or_init(DashMap::new)
}

fn kid_misses() -> &'static DashMap<String, Instant> {
    static MISSES: OnceLock<DashMap<String, Instant>> = OnceLock::new();
    MISSES.get_or_init(DashMap::new)
}

/// Drop every cached key: the next use reads the store.
pub fn clear_cache() {
    signing_cache().clear();
    verifying_cache().clear();
    kid_misses().clear();
}

/// The tenant's `active` key, decrypted, read at most [`CACHE_TTL`] ago.
pub async fn signing_key(
    db: &PgPool,
    encryption: &EncryptionService,
    tenant_id: &str,
) -> Result<SigningKey, SigningKeyError> {
    if let Some(entry) = signing_cache().get(tenant_id) {
        let (loaded_at, key) = entry.value();
        if loaded_at.elapsed() < CACHE_TTL {
            return Ok(key.clone());
        }
    }
    let row: Option<(String, String, sqlx::types::Json<serde_json::Value>, String)> =
        sqlx::query_as(
            "SELECT kid, algorithm, public_jwk, private_key_encrypted FROM brutor_token_keys \
              WHERE tenant_id = $1 AND status = 'active'",
        )
        .bind(tenant_id)
        .fetch_optional(db)
        .await
        .map_err(SigningKeyError::Store)?;
    let Some((kid, algorithm, public_jwk, private_key_encrypted)) = row else {
        return Err(SigningKeyError::NoKey);
    };
    if algorithm != ALGORITHM {
        return Err(SigningKeyError::Unusable(format!("algorithm {algorithm}")));
    }
    // The public half must be readable too: a key whose tokens could not be
    // verified must not sign them.
    public_key(&kid, &public_jwk.0).map_err(SigningKeyError::Unusable)?;
    let pem = encryption
        .decrypt_for(
            Purpose::TokenSigningKey,
            &private_key_context(tenant_id, &kid),
            &private_key_encrypted,
        )
        .map_err(|_| {
            SigningKeyError::Unusable(
                "the private key does not decrypt as this row's token signing key".into(),
            )
        })?;
    let key = EncodingKey::from_ec_pem(pem.as_bytes())
        .map_err(|_| SigningKeyError::Unusable("the private key is not a PKCS#8 EC key".into()))?;
    let key = SigningKey { kid, key };
    signing_cache().insert(tenant_id.to_owned(), (Instant::now(), key.clone()));
    Ok(key)
}

/// The key `kid` of `tenant_id` that verifies a token at `now`: the active
/// key, or a retiring one before its `retire_after`. `Ok(None)`: no such key.
pub async fn verifying_key(
    db: &PgPool,
    tenant_id: &str,
    kid: &str,
    now: i64,
) -> Result<Option<DecodingKey>, sqlx::Error> {
    let keys = match fresh_verifying(tenant_id) {
        Some(v) if v.keys.iter().any(|k| k.kid == kid) => v.keys,
        // A fresh set without this kid: re-read, at most once a second.
        Some(v) if !take_kid_miss_slot(tenant_id) => v.keys,
        _ => load_verifying(db, tenant_id).await?,
    };
    Ok(keys
        .iter()
        .find(|k| k.kid == kid && k.retire_after.is_none_or(|end| now < end))
        .map(|k| k.key.clone()))
}

fn fresh_verifying(tenant_id: &str) -> Option<Verifying> {
    verifying_cache()
        .get(tenant_id)
        .map(|entry| entry.value().clone())
        .filter(|v| v.loaded_at.elapsed() < CACHE_TTL)
}

/// The tenant's JWK Set at `now`: the public JWK of every key that verifies
/// its tokens (the active key, and each retiring one before its end), from
/// the same cache verification reads. `Err`: the keys could not be read
/// (never an empty set for a store that failed).
pub async fn jwk_set(
    db: &PgPool,
    tenant_id: &str,
    now: i64,
) -> Result<Vec<serde_json::Value>, sqlx::Error> {
    let keys = match fresh_verifying(tenant_id) {
        Some(v) => v.keys,
        None => load_verifying(db, tenant_id).await?,
    };
    Ok(keys
        .iter()
        .filter(|k| k.retire_after.is_none_or(|end| now < end))
        .map(|k| k.jwk.clone())
        .collect())
}

fn take_kid_miss_slot(tenant_id: &str) -> bool {
    let mut slot = kid_misses()
        .entry(tenant_id.to_owned())
        .or_insert_with(|| Instant::now() - KID_MISS_INTERVAL);
    if slot.elapsed() < KID_MISS_INTERVAL {
        return false;
    }
    *slot = Instant::now();
    true
}

async fn load_verifying(
    db: &PgPool,
    tenant_id: &str,
) -> Result<Arc<Vec<VerifyingKey>>, sqlx::Error> {
    type Row = (
        String,
        String,
        sqlx::types::Json<serde_json::Value>,
        Option<i64>,
    );
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT kid, algorithm, public_jwk, \
                CAST(FLOOR(EXTRACT(EPOCH FROM retire_after)) AS BIGINT) \
           FROM brutor_token_keys \
          WHERE tenant_id = $1 \
            AND (status = 'active' OR (status = 'retiring' AND retire_after > now()))",
    )
    .bind(tenant_id)
    .fetch_all(db)
    .await?;
    let mut keys = Vec::with_capacity(rows.len());
    for (kid, algorithm, public_jwk, retire_after) in rows {
        if algorithm != ALGORITHM {
            tracing::warn!(%tenant_id, %kid, %algorithm, "token key skipped: not ES256");
            continue;
        }
        match public_key(&kid, &public_jwk.0) {
            Ok(key) => keys.push(VerifyingKey {
                jwk: published_jwk(&kid, &public_jwk.0),
                kid,
                key,
                retire_after,
            }),
            Err(why) => tracing::warn!(%tenant_id, %kid, %why, "token key skipped"),
        }
    }
    let keys = Arc::new(keys);
    verifying_cache().insert(
        tenant_id.to_owned(),
        Verifying {
            loaded_at: Instant::now(),
            keys: keys.clone(),
        },
    );
    Ok(keys)
}

/// The JWK a verified key is published as: its public members only
/// (`kty`, `crv`, `x`, `y`), its row's key id, the one algorithm and `use`
/// `sig`. A member the store holds beyond these is never published.
fn published_jwk(kid: &str, jwk: &serde_json::Value) -> serde_json::Value {
    let text = |name: &str| jwk.get(name).and_then(|v| v.as_str()).unwrap_or_default();
    serde_json::json!({
        "kty": "EC",
        "crv": "P-256",
        "x": text("x"),
        "y": text("y"),
        "kid": kid,
        "alg": ALGORITHM,
        "use": "sig",
    })
}

/// The verifying key of a stored public JWK: an EC P-256 key for ES256,
/// whose own `kid` (when it states one) is the row's.
fn public_key(kid: &str, jwk: &serde_json::Value) -> Result<DecodingKey, String> {
    let text = |name: &str| jwk.get(name).and_then(|v| v.as_str());
    if text("kty") != Some("EC") || text("crv") != Some("P-256") {
        return Err("the public key is not an EC P-256 key".into());
    }
    if text("alg").is_some_and(|alg| alg != ALGORITHM) {
        return Err("the public key is not for ES256".into());
    }
    if text("kid").is_some_and(|own| own != kid) {
        return Err("the public key names another key id".into());
    }
    let (Some(x), Some(y)) = (text("x"), text("y")) else {
        return Err("the public key has no coordinates".into());
    };
    DecodingKey::from_ec_components(x, y).map_err(|_| "the public key does not read".into())
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_published_jwk_has_the_public_members_only() {
        let stored = serde_json::json!({
            "kty": "EC", "crv": "P-256", "x": "xx", "y": "yy", "d": "PRIVATE", "kid": "k1", "ext": true
        });
        let published = super::published_jwk("k1", &stored);
        assert_eq!(
            published,
            serde_json::json!({"kty": "EC", "crv": "P-256", "x": "xx", "y": "yy", "kid": "k1", "alg": "ES256", "use": "sig"})
        );
    }

    #[test]
    fn the_private_key_context_names_the_row() {
        assert_eq!(
            super::private_key_context("t1", "k1"),
            b"brutor_token_keys/2:t1/k1".to_vec()
        );
        assert_ne!(
            super::private_key_context("a/b", "c"),
            super::private_key_context("a", "b/c")
        );
    }

    #[test]
    fn a_public_key_must_be_an_es256_p256_key_of_its_row() {
        let jwk = |v: serde_json::Value| super::public_key("k1", &v).err();
        assert!(jwk(serde_json::json!({"kty":"RSA","n":"x","e":"AQAB"})).is_some());
        assert!(jwk(serde_json::json!({"kty":"EC","crv":"P-384","x":"a","y":"b"})).is_some());
        assert!(
            jwk(serde_json::json!({"kty":"EC","crv":"P-256","x":"a","y":"b","kid":"k2"})).is_some()
        );
        assert!(
            jwk(serde_json::json!({"kty":"EC","crv":"P-256","x":"a","y":"b","alg":"ES384"}))
                .is_some()
        );
        assert!(jwk(serde_json::json!({"kty":"EC","crv":"P-256"})).is_some());
    }
}
