// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The trust set: which evidence keys (kids) a relying party accepts.
//!
//! A `kid` is the key itself in one normal form per algorithm
//! (`brutor_cose::key`): an Ed25519 key as the 64-hex raw key, an ES256
//! (P-256) key as the 182-hex DER `SubjectPublicKeyInfo`.
//!
//! Sources, combinable:
//!
//! * a `/.well-known/brutor-evidence-keys.json` document —
//!   `{"issuer", "keys": [{"kid", "kty", "crv", "x", "y"?, "alg",
//!   "status": "active"|"retired", "scope": "deployment"|"tenant",
//!   "log_id"?, "valid_until"?}]}` with Ed25519 keys as OKP JWKs (RFC 8037) and P-256 keys
//!   as EC JWKs (RFC 7518 §6.2); every JWK member present must describe the
//!   key the `kid` is;
//! * raw kids as hex strings (`--key`).
//!
//! A retired key stays trusted for what it signed while it signed: its
//! `valid_until` (RFC 3339, required on a retired key) is the instant from
//! which it signs nothing, and a record dated, or a tree head issued, at or
//! after it is refused (`signed_after_key_retired`). Reports note retired
//! keys with `kid_retired`. An empty source list means *unpinned*.

use brutor_cose::key::PublicKey;
use serde_json::Value;
use std::collections::{BTreeMap, HashSet};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyInfo {
    pub status: String,
    pub scope: Option<String>,
    pub log_id: Option<String>,
    /// The instant from which the key signs nothing; `None`: no bound.
    pub valid_until: Option<brutor_time::UtcDateTime>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustedKeys {
    /// `None` = unpinned.
    kids: Option<BTreeMap<String, KeyInfo>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KidStatus {
    /// In the trusted set; `retired` when the source says so.
    Trusted {
        retired: bool,
    },
    Untrusted,
    /// No trust set at all.
    Unpinned,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyError(pub String);

impl std::fmt::Display for KeyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for KeyError {}

/// The key a hex `kid` is, refused unless it is an Ed25519 raw key or a
/// P-256 SPKI with a valid point.
fn parse_kid(s: &str) -> Result<PublicKey, KeyError> {
    PublicKey::from_kid_hex(&s.trim().to_ascii_lowercase()).map_err(|_| {
        KeyError(format!(
            "{s:?} is not an evidence key: an Ed25519 public key (64 hex) or a P-256 \
             SubjectPublicKeyInfo (182 hex)"
        ))
    })
}

/// Every JWK member `k` carries must describe `key`.
fn check_jwk(i: usize, k: &Value, key: &PublicKey) -> Result<(), KeyError> {
    for (name, want) in key.jwk_members() {
        if name == "kid" {
            continue;
        }
        if let Some(got) = k.get(name).and_then(Value::as_str) {
            let got = if matches!(name, "x" | "y") {
                got.trim_end_matches('=')
            } else {
                got
            };
            if got != want {
                return Err(KeyError(format!(
                    "keys[{i}]: {name} {got:?} does not describe the key its kid names ({want:?})"
                )));
            }
        }
    }
    if matches!(key, PublicKey::Ed25519(_)) && k.get("y").is_some() {
        return Err(KeyError(format!("keys[{i}]: an OKP key has no y")));
    }
    Ok(())
}

impl TrustedKeys {
    /// No trust set: signatures are checked under the key each statement
    /// names, and reports carry `kid_not_pinned`.
    pub fn unpinned() -> Self {
        Self { kids: None }
    }

    pub fn is_pinned(&self) -> bool {
        self.kids.is_some()
    }

    fn map(&mut self) -> &mut BTreeMap<String, KeyInfo> {
        self.kids.get_or_insert_with(BTreeMap::new)
    }

    /// Add raw kids (hex each).
    pub fn add_hex<S: AsRef<str>>(&mut self, keys: &[S]) -> Result<(), KeyError> {
        for k in keys {
            let kid = parse_kid(k.as_ref())?.kid_hex();
            self.map().entry(kid).or_insert(KeyInfo {
                status: "active".into(),
                scope: None,
                log_id: None,
                valid_until: None,
            });
        }
        Ok(())
    }

    /// Add every key of a well-known keys document.
    pub fn add_well_known(&mut self, doc: &Value) -> Result<(), KeyError> {
        let keys = doc
            .get("keys")
            .and_then(Value::as_array)
            .ok_or_else(|| KeyError("keys document has no \"keys\" array".into()))?;
        for (i, k) in keys.iter().enumerate() {
            let kid = k
                .get("kid")
                .and_then(Value::as_str)
                .ok_or_else(|| KeyError(format!("keys[{i}] has no kid")))?;
            let key = parse_kid(kid).map_err(|e| KeyError(format!("keys[{i}]: {e}")))?;
            check_jwk(i, k, &key)?;
            let kid = key.kid_hex();
            let status = k
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("active")
                .to_owned();
            let valid_until = match k.get("valid_until") {
                None | Some(Value::Null) => None,
                Some(v) => Some(
                    v.as_str()
                        .and_then(|t| brutor_time::UtcDateTime::parse_rfc3339(t).ok())
                        .ok_or_else(|| {
                            KeyError(format!("keys[{i}]: valid_until is not an RFC 3339 instant"))
                        })?,
                ),
            };
            // A retired key with no bound would be trusted for a signature
            // dated any time: what a holder of a leaked retired key needs.
            if status == "retired" && valid_until.is_none() {
                return Err(KeyError(format!(
                    "keys[{i}]: a retired key needs valid_until, the instant it stopped signing"
                )));
            }
            let info = KeyInfo {
                status,
                scope: k.get("scope").and_then(Value::as_str).map(str::to_owned),
                log_id: k.get("log_id").and_then(Value::as_str).map(str::to_owned),
                valid_until,
            };
            self.map().insert(kid, info);
        }
        Ok(())
    }

    /// Parse the forms the CLI and the wasm page accept in one string:
    /// empty ⇒ unpinned; a JSON object ⇒ a well-known document; a JSON
    /// array ⇒ hex keys; otherwise hex keys separated by commas or
    /// whitespace.
    pub fn parse(s: &str) -> Result<Self, KeyError> {
        let t = s.trim();
        let mut k = Self::unpinned();
        if t.is_empty() {
            return Ok(k);
        }
        if t.starts_with('{') || t.starts_with('[') {
            let v: Value = serde_json::from_str(t)
                .map_err(|e| KeyError(format!("keys are not valid JSON: {e}")))?;
            match &v {
                Value::Object(_) => k.add_well_known(&v)?,
                Value::Array(a) => {
                    let hexes: Vec<&str> = a
                        .iter()
                        .map(|x| {
                            x.as_str()
                                .ok_or_else(|| KeyError("key array holds a non-string".into()))
                        })
                        .collect::<Result<_, _>>()?;
                    k.add_hex(&hexes)?;
                }
                _ => return Err(KeyError("keys must be an object or an array".into())),
            }
            return Ok(k);
        }
        let hexes: Vec<&str> = t
            .split(|c: char| c == ',' || c.is_whitespace())
            .filter(|x| !x.is_empty())
            .collect();
        k.add_hex(&hexes)?;
        Ok(k)
    }

    /// Union with another set (pinned if either is).
    pub fn extend(&mut self, other: TrustedKeys) {
        if let Some(m) = other.kids {
            let mine = self.map();
            for (k, v) in m {
                mine.entry(k).or_insert(v);
            }
        }
    }

    pub fn status(&self, kid_hex: &str) -> KidStatus {
        match &self.kids {
            None => KidStatus::Unpinned,
            Some(m) => match m.get(&kid_hex.to_ascii_lowercase()) {
                Some(info) => KidStatus::Trusted {
                    retired: info.status == "retired",
                },
                None => KidStatus::Untrusted,
            },
        }
    }

    /// The set `brutor_evidence::bundle::VerifyOptions::trusted_kids` wants.
    pub fn kid_set(&self) -> Option<HashSet<String>> {
        self.kids.as_ref().map(|m| m.keys().cloned().collect())
    }

    /// Every bounded key's `valid_until`, as
    /// `brutor_evidence::bundle::VerifyOptions::key_valid_until` wants it.
    pub fn valid_until(&self) -> std::collections::BTreeMap<String, brutor_time::UtcDateTime> {
        self.kids
            .iter()
            .flatten()
            .filter_map(|(k, v)| v.valid_until.map(|t| (k.clone(), t)))
            .collect()
    }

    pub fn kids(&self) -> Vec<String> {
        self.kids
            .as_ref()
            .map(|m| m.keys().cloned().collect())
            .unwrap_or_default()
    }

    pub fn info(&self, kid_hex: &str) -> Option<&KeyInfo> {
        self.kids.as_ref().and_then(|m| m.get(kid_hex))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;
    use serde_json::json;

    fn kid(seed: u8) -> String {
        hex::encode(
            ed25519_dalek::SigningKey::from_bytes(&[seed; 32])
                .verifying_key()
                .to_bytes(),
        )
    }

    #[test]
    fn well_known_document_is_parsed_and_checked() {
        let a = kid(1);
        let b = kid(2);
        let x = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(hex::decode(&a).unwrap());
        let doc = json!({"keys": [
            {"kid": a, "kty": "OKP", "crv": "Ed25519", "x": x, "status": "active"},
            {"kid": b, "status": "retired", "valid_until": "2026-11-20T09:00:00Z"}
        ]});
        let k = TrustedKeys::parse(&doc.to_string()).unwrap();
        assert_eq!(k.status(&a), KidStatus::Trusted { retired: false });
        assert_eq!(k.status(&b), KidStatus::Trusted { retired: true });
        let w = k.valid_until();
        assert_eq!(w.len(), 1);
        assert_eq!(
            w[&b].to_rfc3339_opts(brutor_time::SecondsFormat::Millis, true),
            "2026-11-20T09:00:00.000Z"
        );
        assert_eq!(k.status(&kid(3)), KidStatus::Untrusted);
        // x naming another key is refused
        let bad = json!({"keys": [{"kid": b, "x": x}]});
        assert!(TrustedKeys::parse(&bad.to_string()).is_err());
    }

    #[test]
    fn a_retired_key_without_its_window_is_refused() {
        for bad in [
            json!({"kid": kid(2), "status": "retired"}),
            json!({"kid": kid(2), "status": "retired", "valid_until": null}),
            json!({"kid": kid(2), "status": "retired", "valid_until": "last week"}),
            json!({"kid": kid(2), "status": "active", "valid_until": 1}),
        ] {
            assert!(
                TrustedKeys::parse(&json!({"keys": [bad]}).to_string()).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn hex_lists_and_unpinned() {
        assert_eq!(
            TrustedKeys::parse("").unwrap().status(&kid(1)),
            KidStatus::Unpinned
        );
        let k = TrustedKeys::parse(&format!("{}, {}", kid(1), kid(2).to_uppercase())).unwrap();
        assert_eq!(k.kids().len(), 2);
        assert!(TrustedKeys::parse("abcd").is_err());
        let k = TrustedKeys::parse(&json!([kid(4)]).to_string()).unwrap();
        assert!(k.is_pinned());
    }

    #[test]
    fn p256_keys_are_trusted_by_their_spki_kid_and_ec_jwk() {
        let p = brutor_cose::LocalKey::p256(&[9u8; 32]).unwrap();
        let members: BTreeMap<_, _> = p.public_key().jwk_members().into_iter().collect();
        let kid = p.public_key().kid_hex();
        assert_eq!(kid.len(), 182);
        let doc = json!({"keys": [{
            "kid": kid, "kty": "EC", "crv": "P-256", "alg": "ES256",
            "x": members["x"], "y": members["y"], "status": "active"
        }]});
        let k = TrustedKeys::parse(&doc.to_string()).unwrap();
        assert_eq!(k.status(&kid), KidStatus::Trusted { retired: false });
        // A raw hex kid works too, in either case.
        let k = TrustedKeys::parse(&kid.to_uppercase()).unwrap();
        assert_eq!(k.status(&kid), KidStatus::Trusted { retired: false });
        // y of another key, a curve or kty that is not the key's: refused.
        let other = brutor_cose::LocalKey::p256(&[10u8; 32]).unwrap();
        let om: BTreeMap<_, _> = other.public_key().jwk_members().into_iter().collect();
        for bad in [
            json!({"kid": kid, "y": om["y"]}),
            json!({"kid": kid, "crv": "P-384"}),
            json!({"kid": kid, "kty": "OKP"}),
            json!({"kid": kid, "alg": "EdDSA"}),
        ] {
            assert!(
                TrustedKeys::parse(&json!({"keys": [bad]}).to_string()).is_err(),
                "{bad}"
            );
        }
        // A compressed point is not a kid.
        let PublicKey::P256(vk) = p.public_key() else {
            unreachable!()
        };
        let compressed = hex::encode(vk.to_sec1_point(true).as_bytes());
        assert!(TrustedKeys::parse(&compressed).is_err());
    }
}
