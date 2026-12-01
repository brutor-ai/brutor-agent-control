// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # The OAuth facade's grants: single-use codes and rotating refresh tokens
//!
//! Every authorization code the facade redeems opens one **grant** (a
//! refresh token family, the OAuth 2.0 security best current practice, on refresh token rotation): the client it was issued to, the
//! SHA-256 of the secret a confidential client proved itself with, the
//! stored credential it stands for, its absolute end, and the id (`jti`) of
//! the one refresh token of the family that is current. Kept in Redis, as
//! the codes are, until the grant's end; nothing is kept that could be used
//! as a credential.
//!
//! - **A code works once** (RFC 6749 §4.1.2). Redeeming it records the
//!   code's digest; a second redemption, by anyone, answers `invalid_grant`
//!   and revokes what the first one issued ([`Redemption`]). A replay that
//!   arrives while the first redemption is still running marks it, and the
//!   first one then issues nothing.
//! - **A refresh token works once.** The refresh grant swaps the current
//!   `jti` for the next one in one atomic step ([`rotate`]); a refresh token
//!   that is not the current one is a reuse, and the grant is revoked with
//!   the stored credential behind it.
//!
//! What "revoked" means for the tokens already issued is the stored
//! credential's: revoking the `oauth_tokens` row replaces its
//! `credential_generation`, which refuses every access and refresh token
//! issued for it (`mcp_access_token::credential_stands`). The caller does
//! that; this module keeps the grant's state.
//!
//! Redis that cannot be read or written refuses (503): neither a code nor a
//! refresh token is ever honoured without its record.

use sha2::{Digest, Sha256};

use crate::services::cache::usage_state::store::StoreConn;

const CODE_PREFIX: &str = "brutor:oauth:facade:code:";
const GRANT_PREFIX: &str = "brutor:oauth:facade:grant:";
/// A redeemed code's record while its exchange runs.
const PENDING: &str = "pending";
/// A redeemed code's record once it was redeemed again.
const REPLAYED: &str = "replayed";

/// Redis did not answer: the request is refused (503).
#[derive(Debug, thiserror::Error)]
#[error("the facade's grant store is unavailable: {0}")]
pub struct Unavailable(String);

fn unavailable(e: redis::RedisError) -> Unavailable {
    Unavailable(e.to_string())
}

fn code_key(code: &str) -> String {
    format!("{CODE_PREFIX}{}", digest(code))
}

fn grant_key(id: &str) -> String {
    format!("{GRANT_PREFIX}{id}")
}

/// The hex SHA-256 of `value`.
pub fn digest(value: &str) -> String {
    hex::encode(Sha256::digest(value.as_bytes()))
}

/// Whether `presented` is the secret whose digest is `stored`, compared in
/// constant time.
pub fn secret_matches(stored: &str, presented: &str) -> bool {
    let presented = digest(presented);
    let (a, b) = (presented.as_bytes(), stored.as_bytes());
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

// -- codes -------------------------------------------------------------------

/// What a code's record says when the code is presented again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Redemption {
    /// Its first redemption is still running; it is now marked, and will
    /// issue nothing.
    Pending,
    /// It was redeemed and opened this grant, which the caller revokes.
    Grant(String),
    /// It was replayed before; what it issued is revoked already.
    Replayed,
}

/// Record that `code` is being redeemed, for `ttl_secs` (the longest a grant
/// it opens can live). `false`: the code was redeemed before, so this is a
/// replay ([`replayed`]).
pub async fn begin_redemption(
    redis: &mut StoreConn,
    code: &str,
    ttl_secs: u64,
) -> Result<bool, Unavailable> {
    let set: Option<String> = redis::cmd("SET")
        .arg(code_key(code))
        .arg(PENDING)
        .arg("NX")
        .arg("EX")
        .arg(ttl_secs.max(1))
        .query_async(redis)
        .await
        .map_err(unavailable)?;
    Ok(set.is_some())
}

/// A code presented that is no longer redeemable: what its record says
/// (`None`: it was never redeemed here), marking it replayed in the same
/// step.
pub async fn replayed(
    redis: &mut StoreConn,
    code: &str,
) -> Result<Option<Redemption>, Unavailable> {
    let previous: Option<String> = redis::Script::new(
        "local v = redis.call('GET', KEYS[1]) \
         if v then redis.call('SET', KEYS[1], ARGV[1], 'KEEPTTL') end \
         return v",
    )
    .key(code_key(code))
    .arg(REPLAYED)
    .invoke_async(redis)
    .await
    .map_err(unavailable)?;
    Ok(previous.map(|v| match v.as_str() {
        PENDING => Redemption::Pending,
        REPLAYED => Redemption::Replayed,
        _ => Redemption::Grant(v),
    }))
}

/// The redemption of `code` failed before anything was issued: the code is
/// redeemable again (it is put back), unless it was replayed meanwhile.
/// `false`: it was replayed, and must not be put back.
pub async fn abandon_redemption(redis: &mut StoreConn, code: &str) -> Result<bool, Unavailable> {
    let abandoned: i64 = redis::Script::new(
        "if redis.call('GET', KEYS[1]) == ARGV[1] then redis.call('DEL', KEYS[1]) return 1 end \
         return 0",
    )
    .key(code_key(code))
    .arg(PENDING)
    .invoke_async(redis)
    .await
    .map_err(unavailable)?;
    Ok(abandoned == 1)
}

/// The redemption of `code` issued the tokens of grant `grant_id`.
/// `false`: the code was replayed while it ran; the caller revokes the grant
/// and answers nothing.
pub async fn complete_redemption(
    redis: &mut StoreConn,
    code: &str,
    grant_id: &str,
) -> Result<bool, Unavailable> {
    let completed: i64 = redis::Script::new(
        "if redis.call('GET', KEYS[1]) == ARGV[1] then \
           redis.call('SET', KEYS[1], ARGV[2], 'KEEPTTL') return 1 end \
         return 0",
    )
    .key(code_key(code))
    .arg(PENDING)
    .arg(grant_id)
    .invoke_async(redis)
    .await
    .map_err(unavailable)?;
    Ok(completed == 1)
}

// -- grants ------------------------------------------------------------------

/// One grant: what a code's redemption issued, and what every refresh of it
/// must match.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    pub id: String,
    /// The client the code was issued to; the only one that may refresh.
    pub client_id: String,
    /// The SHA-256 of the secret a confidential client proved itself with
    /// at the code's redemption; it must prove it again at every refresh.
    /// `None`: a public client (PKCE).
    pub client_secret_sha256: Option<String>,
    pub tenant_id: String,
    /// The person's subject at the identity provider.
    pub subject: String,
    pub mcp_server_id: String,
    pub idp_id: String,
    /// The grant's absolute end (Unix seconds): its refresh tokens expire
    /// then, however often they are rotated.
    pub expires_at: i64,
}

/// A fresh grant id.
pub fn new_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

/// Open `grant`, whose current refresh token is `jti`, until its end.
pub async fn open(redis: &mut StoreConn, grant: &Grant, jti: &str) -> Result<(), Unavailable> {
    let key = grant_key(&grant.id);
    let _: () = redis::pipe()
        .atomic()
        .hset_multiple(
            &key,
            &[
                ("jti", jti),
                ("client_id", grant.client_id.as_str()),
                (
                    "secret",
                    grant.client_secret_sha256.as_deref().unwrap_or(""),
                ),
                ("tenant_id", grant.tenant_id.as_str()),
                ("subject", grant.subject.as_str()),
                ("mcp_server_id", grant.mcp_server_id.as_str()),
                ("idp_id", grant.idp_id.as_str()),
                ("expires_at", grant.expires_at.to_string().as_str()),
            ],
        )
        .ignore()
        .expire_at(&key, grant.expires_at)
        .ignore()
        .query_async(redis)
        .await
        .map_err(unavailable)?;
    Ok(())
}

/// Grant `id`, or `None` when it ended, was revoked or never was. A record
/// this gateway cannot read is no grant either.
pub async fn load(redis: &mut StoreConn, id: &str) -> Result<Option<Grant>, Unavailable> {
    let fields: std::collections::HashMap<String, String> = redis::cmd("HGETALL")
        .arg(grant_key(id))
        .query_async(redis)
        .await
        .map_err(unavailable)?;
    let field = |name: &str| fields.get(name).cloned().filter(|v| !v.is_empty());
    let (Some(client_id), Some(tenant_id), Some(subject), Some(mcp_server_id), Some(idp_id)) = (
        field("client_id"),
        field("tenant_id"),
        field("subject"),
        field("mcp_server_id"),
        field("idp_id"),
    ) else {
        return Ok(None);
    };
    let Some(expires_at) = field("expires_at").and_then(|v| v.parse().ok()) else {
        return Ok(None);
    };
    Ok(Some(Grant {
        id: id.to_string(),
        client_id,
        client_secret_sha256: field("secret"),
        tenant_id,
        subject,
        mcp_server_id,
        idp_id,
        expires_at,
    }))
}

/// What one use of a refresh token of a grant did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rotation {
    /// It was the current one; `next` is now.
    Rotated,
    /// It was not the current one: a reuse. The grant is gone; the caller
    /// revokes the stored credential.
    Reused,
    /// The grant ended or was revoked.
    Gone,
}

/// Use the refresh token `presented` of grant `id`: in one step, swap it for
/// `next` when it is the current one, else end the grant.
pub async fn rotate(
    redis: &mut StoreConn,
    id: &str,
    presented: &str,
    next: &str,
) -> Result<Rotation, Unavailable> {
    let outcome: i64 = redis::Script::new(
        "local cur = redis.call('HGET', KEYS[1], 'jti') \
         if not cur then return 0 end \
         if cur == ARGV[1] then redis.call('HSET', KEYS[1], 'jti', ARGV[2]) return 1 end \
         redis.call('DEL', KEYS[1]) return 2",
    )
    .key(grant_key(id))
    .arg(presented)
    .arg(next)
    .invoke_async(redis)
    .await
    .map_err(unavailable)?;
    Ok(match outcome {
        1 => Rotation::Rotated,
        2 => Rotation::Reused,
        _ => Rotation::Gone,
    })
}

/// Undo a [`rotate`] whose refresh then failed upstream, so the client's
/// refresh token (`previous`) works again: only while `next` is current.
pub async fn unrotate(
    redis: &mut StoreConn,
    id: &str,
    next: &str,
    previous: &str,
) -> Result<(), Unavailable> {
    let _: i64 = redis::Script::new(
        "if redis.call('HGET', KEYS[1], 'jti') == ARGV[1] then \
           redis.call('HSET', KEYS[1], 'jti', ARGV[2]) return 1 end \
         return 0",
    )
    .key(grant_key(id))
    .arg(next)
    .arg(previous)
    .invoke_async(redis)
    .await
    .map_err(unavailable)?;
    Ok(())
}

/// End grant `id`.
pub async fn revoke(redis: &mut StoreConn, id: &str) -> Result<(), Unavailable> {
    let _: () = redis::cmd("DEL")
        .arg(grant_key(id))
        .query_async(redis)
        .await
        .map_err(unavailable)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_secret_matches_its_digest_only() {
        let stored = digest("s3cret");
        assert!(secret_matches(&stored, "s3cret"));
        assert!(!secret_matches(&stored, "s3cret "));
        assert!(!secret_matches(&stored, ""));
    }

    #[test]
    fn the_code_is_kept_as_its_digest() {
        assert!(!code_key("gwc_abc").contains("gwc_abc"));
        assert_eq!(code_key("gwc_abc"), code_key("gwc_abc"));
        assert_ne!(code_key("gwc_abc"), code_key("gwc_abd"));
    }
}
