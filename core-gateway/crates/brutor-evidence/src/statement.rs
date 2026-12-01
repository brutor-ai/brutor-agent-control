// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Sealing a record as an RFC 9943 Signed Statement in RFC 9995
//! hash-envelope mode.
//!
//! ```text
//! protected = { 1: -8, 4: <raw pubkey>, 15: {1: iss, 2: sub},
//!               258: -16, 259: "application/vnd.brutor.action-record+json" }
//! payload   = raw 32-byte SHA-256 of the JCS record bytes  (== record_id)
//! ```
//!
//! No label 3 in hash-envelope mode (RFC 9995). Any COSE library can
//! check the signature; recomputing the payload from the JSON is one
//! hash. The record JSON is stored once beside the ~200-byte statement.

use crate::canon::CanonError;
use crate::record::compute_record_id;
use brutor_cose::CoseError;
use brutor_cose::cbor::{self, as_i64, as_text, int, text};
use brutor_cose::key::{CoseSigner, PublicKey};
use brutor_cose::sign1::{self, CoseSign1, alg, cwt, label};
use serde_json::Value;

pub const RECORD_CONTENT_TYPE: &str = "application/vnd.brutor.action-record+json";

#[derive(Debug, thiserror::Error)]
pub enum StatementError {
    #[error("cose: {0}")]
    Cose(#[from] CoseError),
    #[error("canon: {0}")]
    Canon(#[from] CanonError),
    #[error("statement malformed: {0}")]
    Malformed(String),
    #[error("statement payload does not match record_id")]
    PayloadMismatch,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatementInfo {
    pub iss: String,
    pub sub: String,
    /// The `kid`: the signer's public key in its normal form
    /// ([`brutor_cose::key`]).
    pub kid: Vec<u8>,
    /// The key the `kid` names under the declared algorithm.
    pub key: PublicKey,
    /// hex of the 32-byte payload (the record_id it commits to)
    pub record_id: String,
}

/// Seal `record` (already carrying `record_id`) with `signer` (EdDSA or
/// ES256; a local key or one a key backend holds).
pub async fn seal_record(
    record: &Value,
    iss: &str,
    sub: &str,
    signer: &dyn CoseSigner,
) -> Result<Vec<u8>, StatementError> {
    let id = compute_record_id(record)?;
    let digest = hex::decode(&id).map_err(|e| StatementError::Malformed(e.to_string()))?;
    let protected = vec![
        (
            int(label::CWT_CLAIMS),
            cbor::canonical_map(vec![(int(cwt::ISS), text(iss)), (int(cwt::SUB), text(sub))])?,
        ),
        (int(label::PAYLOAD_HASH_ALG), int(alg::SHA256)),
        (int(label::PREIMAGE_CONTENT_TYPE), text(RECORD_CONTENT_TYPE)),
    ];
    Ok(sign1::sign(protected, vec![], Some(&digest), signer)
        .await?
        .encode()?)
}

/// Parse and verify a statement under a trusted key, then check that its
/// payload equals the record's recomputed identity.
pub fn verify_record_statement(
    raw: &[u8],
    record: &Value,
    key: &PublicKey,
) -> Result<StatementInfo, StatementError> {
    let (info, s) = parse_statement(raw)?;
    s.verify(key, None)?;
    let id = compute_record_id(record)?;
    if info.record_id != id {
        return Err(StatementError::PayloadMismatch);
    }
    Ok(info)
}

/// Structural parse (no signature check) — used to read `iss`/`sub`/`kid`
/// before deciding which key to trust.
pub fn parse_statement(raw: &[u8]) -> Result<(StatementInfo, CoseSign1), StatementError> {
    let s = CoseSign1::decode(raw)?;
    if s.protected_get(label::CONTENT_TYPE).is_some() {
        return Err(StatementError::Malformed(
            "label 3 present in hash-envelope mode".into(),
        ));
    }
    if s.protected_get(label::PAYLOAD_HASH_ALG).and_then(as_i64) != Some(alg::SHA256) {
        return Err(StatementError::Malformed(
            "payload-hash-alg (258) must be SHA-256".into(),
        ));
    }
    if s.protected_get(label::PREIMAGE_CONTENT_TYPE)
        .and_then(as_text)
        != Some(RECORD_CONTENT_TYPE)
    {
        return Err(StatementError::Malformed(
            "preimage content type (259)".into(),
        ));
    }
    let iss = s
        .cwt_claim(cwt::ISS)
        .and_then(as_text)
        .ok_or_else(|| StatementError::Malformed("iss".into()))?
        .to_owned();
    let sub = s
        .cwt_claim(cwt::SUB)
        .and_then(as_text)
        .ok_or_else(|| StatementError::Malformed("sub".into()))?
        .to_owned();
    // The kid is the key, in the normal form of the declared algorithm.
    let key = s.kid_key()?;
    let kid = key.kid();
    let payload = s.payload.as_ref().ok_or(CoseError::DetachedPayload)?;
    if payload.len() != 32 {
        return Err(StatementError::Malformed("payload is not 32 bytes".into()));
    }
    let info = StatementInfo {
        iss,
        sub,
        kid,
        key,
        record_id: hex::encode(payload),
    };
    Ok((info, s))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::{Disposition, RecordBuilder, verdict};
    use brutor_cose::key::{LocalKey, ready};
    use serde_json::json;

    fn denied(action: &str) -> (Value, String) {
        let mut b = RecordBuilder::new(action, "tenant", "2026-09-19T00:00:00Z");
        b.verdict = verdict::DENIED.into();
        b.disposition = Some(Disposition {
            decision: "reject".into(),
            approver: "policy".into(),
            human_disposed: false,
            authority: None,
            reason_digest: None,
        });
        b.seal().unwrap()
    }

    #[test]
    fn seal_parse_verify_and_mismatch() {
        let (rec, id) = denied("mcp/1");
        let key = LocalKey::ed25519(&[11u8; 32]);
        let raw = ready(seal_record(
            &rec,
            "urn:brutor:deployment:dev",
            "ai-system:sys-1",
            &key,
        ))
        .unwrap()
        .unwrap();
        assert!(
            raw.len() < 260,
            "statement should be small, got {}",
            raw.len()
        );
        let info = verify_record_statement(&raw, &rec, key.public_key()).unwrap();
        assert_eq!(info.record_id, id);
        assert_eq!(info.iss, "urn:brutor:deployment:dev");
        assert_eq!(info.kid, key.public_key().kid());

        let mut other = rec.clone();
        other["verdict"] = json!("executed");
        assert!(matches!(
            verify_record_statement(&raw, &other, key.public_key()),
            Err(StatementError::PayloadMismatch)
        ));
        let wrong = LocalKey::ed25519(&[12u8; 32]);
        assert!(verify_record_statement(&raw, &rec, wrong.public_key()).is_err());
    }

    #[test]
    fn es256_statements_name_their_p256_key() {
        let (rec, id) = denied("mcp/2");
        let key = LocalKey::p256(&[13u8; 32]).unwrap();
        let raw = ready(seal_record(&rec, "urn:brutor:deployment:dev", "s", &key))
            .unwrap()
            .unwrap();
        let (info, s) = parse_statement(&raw).unwrap();
        assert_eq!(s.alg(), Some(alg::ES256));
        assert_eq!(info.key, *key.public_key());
        assert_eq!(info.kid.len(), brutor_cose::key::P256_KID_LEN);
        let v = verify_record_statement(&raw, &rec, &info.key).unwrap();
        assert_eq!(v.record_id, id);
        let ed = LocalKey::ed25519(&[11u8; 32]);
        assert!(verify_record_statement(&raw, &rec, ed.public_key()).is_err());
    }
}
