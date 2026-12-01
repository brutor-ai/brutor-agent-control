// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! A tenant's Agent Card JWK Set (RFC 7517), served at
//! `/.well-known/a2a-jwks/{tenant_id}`.
//!
//! The control plane signs a tenant's cards with the tenant's card keys
//! (`a2a_card_signing_keys`, ES256, `kid` = the JWK thumbprint) and rotates
//! them with an overlap:
//!
//! ```text
//! staged ──(activate_at)──> active ──(successor active)──> retiring ──(retire_after)──> retired
//! ```
//!
//! The set publishes every key a partner must hold: a staged key (before it
//! signs, so a partner holds it first), the key that signs, and each
//! replaced key until its `retire_after`; never a retired key. The key that
//! signs comes first. The times decide, whether or not the control plane's
//! background loop has written a change down yet: the same rule as the
//! control plane's `keyring/staged_keys.py` (`published_rows`).

use brutor_time::UtcDateTime;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::PgPool;

/// A JWK Set per RFC 7517 §5.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JwkSet {
    pub keys: Vec<Value>,
}

/// One key row as the set reads it.
#[derive(Debug, Clone, PartialEq)]
pub struct KeyRow {
    pub kid: String,
    pub algorithm: String,
    pub public_jwk: Value,
    pub status: String,
    pub activate_at: Option<UtcDateTime>,
    pub retire_after: Option<UtcDateTime>,
}

/// The key's state at `now`, by its times (`successor_live`: a staged
/// successor of an active key has reached its activation).
fn state(row: &KeyRow, now: UtcDateTime, successor_live: bool) -> &'static str {
    if row.status == "retired" || row.retire_after.is_some_and(|end| end <= now) {
        return "retired";
    }
    match row.status.as_str() {
        "staged" if row.activate_at.is_some_and(|at| at <= now) => "active",
        "staged" => "staged",
        "active" if successor_live => "retiring",
        "active" => "active",
        "retiring" => "retiring",
        // A state this gateway does not know is not published.
        _ => "retired",
    }
}

/// The published keys at `now`, the one that signs first, then the staged
/// one, then the replaced ones; each as a public JWK with its `kid`, `alg`
/// and `use`.
pub fn published(rows: &[KeyRow], now: UtcDateTime) -> JwkSet {
    let live = rows
        .iter()
        .any(|r| r.status == "staged" && r.activate_at.is_some_and(|at| at <= now));
    let mut out: Vec<(u8, &KeyRow)> = rows
        .iter()
        .filter_map(|r| match state(r, now, live) {
            "active" => Some((0, r)),
            "staged" => Some((1, r)),
            "retiring" => Some((2, r)),
            _ => None,
        })
        .collect();
    out.sort_by_key(|(order, _)| *order);
    JwkSet {
        keys: out.into_iter().filter_map(|(_, r)| public_jwk(r)).collect(),
    }
}

/// The public members of a key's JWK, with its `kid`, `alg` and `use`. A
/// row whose JWK is not an EC public key is not published.
fn public_jwk(row: &KeyRow) -> Option<Value> {
    let mut jwk = serde_json::Map::new();
    for member in ["kty", "crv", "x", "y"] {
        jwk.insert(member.to_string(), row.public_jwk.get(member)?.clone());
    }
    jwk.insert("kid".into(), Value::String(row.kid.clone()));
    jwk.insert("alg".into(), Value::String(row.algorithm.clone()));
    jwk.insert("use".into(), Value::String("sig".into()));
    Some(Value::Object(jwk))
}

/// The tenant's published JWK Set now. `Ok(None)`: the tenant has no key
/// published (a 404 at the route).
pub async fn tenant_jwk_set(db: &PgPool, tenant_id: &str) -> Result<Option<JwkSet>, sqlx::Error> {
    type Row = (
        String,
        String,
        Value,
        String,
        Option<UtcDateTime>,
        Option<UtcDateTime>,
    );
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT kid, algorithm, public_jwk, status, activate_at, retire_after \
         FROM a2a_card_signing_keys WHERE tenant_id = $1 AND status <> 'retired' \
         ORDER BY created_at DESC, kid",
    )
    .bind(tenant_id)
    .fetch_all(db)
    .await?;
    let rows: Vec<KeyRow> = rows
        .into_iter()
        .map(
            |(kid, algorithm, public_jwk, status, activate_at, retire_after)| KeyRow {
                kid,
                algorithm,
                public_jwk,
                status,
                activate_at,
                retire_after,
            },
        )
        .collect();
    let set = published(&rows, UtcDateTime::now());
    Ok((!set.keys.is_empty()).then_some(set))
}

// =============================================================================
// Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use brutor_time::{SignedDuration, UtcDateTime};
    use serde_json::json;

    fn row(kid: &str, status: &str, activate: Option<i64>, retire: Option<i64>) -> KeyRow {
        let now = UtcDateTime::now();
        KeyRow {
            kid: kid.into(),
            algorithm: "ES256".into(),
            public_jwk: json!({"kty": "EC", "crv": "P-256", "x": "x", "y": "y", "d": "never"}),
            status: status.into(),
            activate_at: activate.map(|s| now + SignedDuration::from_secs(s)),
            retire_after: retire.map(|s| now + SignedDuration::from_secs(s)),
        }
    }

    fn kids(set: &JwkSet) -> Vec<&str> {
        set.keys
            .iter()
            .map(|k| k["kid"].as_str().unwrap())
            .collect()
    }

    #[test]
    fn the_signing_key_comes_first_then_the_staged_one() {
        let set = published(
            &[
                row("new", "staged", Some(300), None),
                row("cur", "active", None, Some(900)),
            ],
            UtcDateTime::now(),
        );
        assert_eq!(kids(&set), ["cur", "new"]);
    }

    #[test]
    fn an_activation_whose_time_has_come_is_in_force_before_it_is_written_down() {
        let set = published(
            &[
                row("new", "staged", Some(-1), None),
                row("cur", "active", None, Some(900)),
            ],
            UtcDateTime::now(),
        );
        assert_eq!(kids(&set), ["new", "cur"]);
    }

    #[test]
    fn a_key_past_its_overlap_or_retired_is_never_published() {
        let set = published(
            &[
                row("cur", "active", None, None),
                row("old", "retiring", None, Some(-1)),
                row("gone", "retired", None, None),
                row("odd", "compromised", None, None),
            ],
            UtcDateTime::now(),
        );
        assert_eq!(kids(&set), ["cur"]);
    }

    #[test]
    fn only_public_members_are_published() {
        let set = published(&[row("cur", "active", None, None)], UtcDateTime::now());
        assert_eq!(
            set.keys[0],
            json!({"kty": "EC", "crv": "P-256", "x": "x", "y": "y", "kid": "cur", "alg": "ES256", "use": "sig"})
        );
    }

    #[test]
    fn a_row_without_an_ec_public_key_is_left_out() {
        let mut bad = row("bad", "active", None, None);
        bad.public_jwk = json!({"kty": "oct", "k": "secret"});
        assert!(published(&[bad], UtcDateTime::now()).keys.is_empty());
    }
}
