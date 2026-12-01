// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! A2A v1.0 Agent Card signing — JWS (RFC 7515) over JCS-canonical bytes.
//!
//! ## Protocol
//!
//! Per the v1.0 proto + spec (see
//! <https://github.com/a2aproject/A2A/blob/v1.0.0/docs/specification.md>
//! §8.4 "Agent Card Signing"):
//!
//!   1. Strip the card's `signatures` array so we sign the document
//!      that the signature covers, not a document that mentions itself.
//!   2. Canonicalize the remaining JSON under RFC 8785 (see
//!      [`super::jcs`]).
//!   3. Compute a JWS with `alg = EdDSA` (Ed25519) — the protected
//!      header + payload format follow RFC 7515 §7.2.1 "Flattened
//!      JSON Serialization".
//!   4. Serialise the JWS as an [`super::AgentCardSignature`] and
//!      append it to the original card's `signatures[]`.
//!
//! ## On-wire shape
//!
//! The on-wire `AgentCardSignature` is what the spec calls the
//! "flattened JSON serialization" of a JWS. Each signature carries:
//!
//!   * `protected` — base64url-encoded JSON with at least `{"alg": "EdDSA"}`.
//!     We always include `"kid"` (the tenant id) so verifiers can look
//!     up the right public key without out-of-band state. The `"typ"`
//!     header is set to `"a2a-card+json"` to namespace our signatures
//!     against other JWS use.
//!   * `signature` — base64url-encoded raw Ed25519 signature (64 bytes).
//!   * `header` — optional unprotected headers (we don't emit any; the
//!     field is present for spec compliance).
//!
//! The signing input is the RFC 7515 §5.1 concatenation:
//!
//! ```text
//! base64url(protected) + "." + base64url(payload)
//! ```
//!
//! where `payload` is the JCS-canonical card bytes. Ed25519 signs that
//! exact byte string; verification recomputes it and calls
//! `verifying_key.verify_strict`.
//!
//! ## Why `verify_strict`
//!
//! `ed25519-dalek`'s `verify_strict` implements the RFC 8032
//! verification rules that protect against malleability attacks — a
//! non-strict verify accepts signatures with non-canonical `s` values,
//! which would let an attacker craft a second valid signature for a
//! message already signed. Strict verification is the right default
//! for anything trust-propagating like Agent Cards.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64URL};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

use super::jcs::canonicalize;
use super::{AgentCard, AgentCardSignature};

/// Content type we stamp into every protected header so our JWS
/// payloads are unambiguously "A2A Agent Card" and can't be confused
/// with JWTs or other JWS-using protocols.
pub const TYP_HEADER: &str = "a2a-card+json";

/// Algorithm value per RFC 8037 §3.1. Emitted in the protected header
/// as `"alg": "EdDSA"`. The spec (§"Signing") mandates this exact
/// string for Ed25519-signed cards.
pub const ALG_ED25519: &str = "EdDSA";

/// The protected JWS header we emit. Structured as a typed struct so
/// any new required field shows up as a compile error instead of a
/// silent wire drift.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct ProtectedHeader<'a> {
    alg: &'a str,
    /// RFC 7515 §4.1.9 — MIME type of the payload, prefixed by
    /// `application/` implicitly per §4.1.10. We emit the short form.
    #[serde(skip_serializing_if = "Option::is_none")]
    typ: Option<&'a str>,
    /// RFC 7515 §4.1.4 — key hint. We use the tenant id so verifiers
    /// can resolve the public key without additional protocol round-trips.
    #[serde(skip_serializing_if = "Option::is_none")]
    kid: Option<&'a str>,
}

// =============================================================================
// Errors
// =============================================================================

#[derive(Debug)]
pub enum JwsError {
    /// Card could not be serialized prior to canonicalization — almost
    /// always a bug (a valid `AgentCard` always serializes).
    Serialize(String),
    /// Canonicalization failed — see [`super::jcs`].
    Canonicalize(String),
    /// Protected header base64url decode failed.
    BadProtectedHeader(String),
    /// Signature bytes base64url decode failed.
    BadSignatureEncoding(String),
    /// Signature has the wrong byte length (must be 64 for Ed25519).
    BadSignatureLength(usize),
    /// Verifying key has the wrong byte length (must be 32 for Ed25519).
    BadVerifyingKeyLength(usize),
    /// Algorithm header is missing or not `EdDSA`.
    UnsupportedAlgorithm(String),
    /// `typ` header, when present, must match [`TYP_HEADER`].
    UnexpectedTyp(String),
    /// Signature does not verify against the provided public key.
    SignatureMismatch,
    /// Signing key is malformed.
    BadSigningKey(String),
    /// The signature is refused before any key is tried, or no trusted key
    /// may verify it (a forbidden header, no or an unknown `kid`, a key of
    /// the wrong type or curve, a weak RSA key).
    Refused(String),
}

impl std::fmt::Display for JwsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            JwsError::Serialize(s) => write!(f, "Card serialisation failed: {s}"),
            JwsError::Canonicalize(s) => write!(f, "Canonicalisation failed: {s}"),
            JwsError::BadProtectedHeader(s) => write!(f, "Bad JWS protected header: {s}"),
            JwsError::BadSignatureEncoding(s) => write!(f, "Bad JWS signature encoding: {s}"),
            JwsError::BadSignatureLength(n) => {
                write!(f, "Ed25519 signature must be 64 bytes, got {n}")
            }
            JwsError::BadVerifyingKeyLength(n) => {
                write!(f, "Ed25519 public key must be 32 bytes, got {n}")
            }
            JwsError::UnsupportedAlgorithm(alg) => {
                write!(f, "Unsupported JWS alg {alg:?} for an Agent Card signature")
            }
            JwsError::UnexpectedTyp(typ) => {
                write!(
                    f,
                    "Unexpected JWS typ header {typ:?}; expected {TYP_HEADER:?}"
                )
            }
            JwsError::SignatureMismatch => {
                write!(
                    f,
                    "JWS signature does not verify against the supplied public key"
                )
            }
            JwsError::BadSigningKey(s) => write!(f, "Bad signing key: {s}"),
            JwsError::Refused(s) => write!(f, "Signature refused: {s}"),
        }
    }
}

impl std::error::Error for JwsError {}

// =============================================================================
// Signing
// =============================================================================

/// Compute the canonical signing payload for a card.
///
/// Strips any existing `signatures` array before canonicalising so the
/// signed document is exactly the card without self-reference. Returns
/// the raw JCS bytes.
pub fn canonical_payload(card: &AgentCard) -> Result<Vec<u8>, JwsError> {
    // Clone and clear signatures. Cheap — signatures is usually empty
    // at sign time. We can't canonicalize `card` directly
    // because the struct's own `skip_serializing_if = "Vec::is_empty"`
    // handles that case, but a Verify path might receive a card with
    // signatures present (the ones we're verifying), so the strip
    // step is necessary for both directions.
    let mut value = serde_json::to_value(card).map_err(|e| JwsError::Serialize(e.to_string()))?;
    if let Some(obj) = value.as_object_mut() {
        obj.remove("signatures");
    }
    canonicalize(&value).map_err(|e| JwsError::Canonicalize(e.to_string()))
}

/// Sign an Agent Card with an Ed25519 private key.
///
/// Returns an [`AgentCardSignature`] ready to be appended to the
/// card's `signatures[]`. The returned header includes `kid` so
/// verifiers can resolve the public key.
pub fn sign_card(
    card: &AgentCard,
    signing_key: &SigningKey,
    kid: &str,
) -> Result<AgentCardSignature, JwsError> {
    let payload = canonical_payload(card)?;

    let protected = ProtectedHeader {
        alg: ALG_ED25519,
        typ: Some(TYP_HEADER),
        kid: Some(kid),
    };
    let protected_json =
        canonicalize(&protected).map_err(|e| JwsError::Serialize(e.to_string()))?;
    let protected_b64 = B64URL.encode(&protected_json);
    let payload_b64 = B64URL.encode(&payload);

    // RFC 7515 §5.1 signing input: ASCII(BASE64URL(header)) || '.' || ASCII(BASE64URL(payload)).
    let mut signing_input = Vec::with_capacity(protected_b64.len() + 1 + payload_b64.len());
    signing_input.extend_from_slice(protected_b64.as_bytes());
    signing_input.push(b'.');
    signing_input.extend_from_slice(payload_b64.as_bytes());

    let signature: Signature = signing_key.sign(&signing_input);
    let signature_b64 = B64URL.encode(signature.to_bytes());

    Ok(AgentCardSignature {
        protected: protected_b64,
        signature: signature_b64,
        header: None,
    })
}

// =============================================================================
// Verification
// =============================================================================

/// Verify a single signature on a card.
///
/// `verifying_key` is the Ed25519 public key resolved by the
/// verifier (typically via the `kid` protected-header field — see
/// [`extract_kid`] for a helper). Returns `Ok(())` iff the signature
/// is valid per RFC 8032 strict verification.
pub fn verify_card(
    card: &AgentCard,
    signature: &AgentCardSignature,
    verifying_key: &VerifyingKey,
) -> Result<(), JwsError> {
    // Reject anything other than `alg = EdDSA` (and `typ`, when set,
    // matching our namespaced type). A header mismatch means the
    // signature was computed under different rules and cannot be
    // trusted even if the bytes happen to verify.
    let protected = decode_protected(&signature.protected)?;
    if protected.alg != ALG_ED25519 {
        return Err(JwsError::UnsupportedAlgorithm(protected.alg.to_string()));
    }
    if let Some(typ) = protected.typ.as_deref()
        && typ != TYP_HEADER
    {
        return Err(JwsError::UnexpectedTyp(typ.to_string()));
    }

    let payload = canonical_payload(card)?;
    let payload_b64 = B64URL.encode(&payload);

    let mut signing_input = Vec::with_capacity(signature.protected.len() + 1 + payload_b64.len());
    signing_input.extend_from_slice(signature.protected.as_bytes());
    signing_input.push(b'.');
    signing_input.extend_from_slice(payload_b64.as_bytes());

    let sig_bytes = B64URL
        .decode(signature.signature.as_bytes())
        .map_err(|e| JwsError::BadSignatureEncoding(e.to_string()))?;
    if sig_bytes.len() != 64 {
        return Err(JwsError::BadSignatureLength(sig_bytes.len()));
    }
    let mut sig_arr = [0u8; 64];
    sig_arr.copy_from_slice(&sig_bytes);
    let sig = Signature::from_bytes(&sig_arr);

    verifying_key
        .verify_strict(&signing_input, &sig)
        .map_err(|_| JwsError::SignatureMismatch)
}

// =============================================================================
// Verification of any card, with a trusted key set
// =============================================================================

/// The algorithms an Agent Card signature may use, and the key type (and
/// curve) each needs: the A2A specification names ES256 and RS256; a
/// partner may sign with any of these. The control plane verifies the same
/// set with the same rules (`app/services/a2a/card_signing.py`).
pub const CARD_ALGORITHMS: [(&str, &str, Option<&str>); 9] = [
    ("EdDSA", "OKP", Some("Ed25519")),
    ("ES256", "EC", Some("P-256")),
    ("ES384", "EC", Some("P-384")),
    ("RS256", "RSA", None),
    ("RS384", "RSA", None),
    ("RS512", "RSA", None),
    ("PS256", "RSA", None),
    ("PS384", "RSA", None),
    ("PS512", "RSA", None),
];

/// The least size of an RSA key, in bits.
pub const MIN_RSA_BITS: usize = 2048;

/// Header parameters that bring a key, a key reference other than `jku`, or
/// a critical extension: refused before any key is tried.
const FORBIDDEN_HEADERS: [&str; 5] = ["jwk", "x5c", "x5u", "crit", "b64"];

fn refused(reason: impl Into<String>) -> JwsError {
    JwsError::Refused(reason.into())
}

/// The RFC 8785 bytes a signature over `document` covers: the document
/// without its `signatures` member.
pub fn document_payload(document: &serde_json::Value) -> Result<Vec<u8>, JwsError> {
    let mut value = document.clone();
    if let Some(obj) = value.as_object_mut() {
        obj.remove("signatures");
    }
    canonicalize(&value).map_err(|e| JwsError::Canonicalize(e.to_string()))
}

/// Check that `jwk` is a public signing key that may verify `alg`.
fn key_for(jwk: &serde_json::Value, alg: &str) -> Result<jsonwebtoken::DecodingKey, JwsError> {
    let kid = jwk.get("kid").and_then(|k| k.as_str()).unwrap_or_default();
    let (_, kty, crv) = CARD_ALGORITHMS
        .iter()
        .find(|(a, _, _)| *a == alg)
        .ok_or_else(|| JwsError::UnsupportedAlgorithm(alg.to_string()))?;
    if jwk.get("kty").and_then(|v| v.as_str()) != Some(kty) {
        return Err(refused(format!(
            "the key {kid:?} is not {kty}, and {alg} needs {kty}"
        )));
    }
    if let Some(crv) = crv
        && jwk.get("crv").and_then(|v| v.as_str()) != Some(crv)
    {
        return Err(refused(format!(
            "the key {kid:?} is not on {crv}, and {alg} needs it"
        )));
    }
    if let Some(key_alg) = jwk.get("alg")
        && key_alg.as_str() != Some(alg)
    {
        return Err(refused(format!(
            "the key {kid:?} is for {key_alg}, not {alg}"
        )));
    }
    if jwk.get("use").is_some_and(|u| u.as_str() != Some("sig")) {
        return Err(refused(format!("the key {kid:?} is not a signing key")));
    }
    if let Some(ops) = jwk.get("key_ops")
        && !ops
            .as_array()
            .is_some_and(|ops| ops.iter().any(|o| o.as_str() == Some("verify")))
    {
        return Err(refused(format!("the key {kid:?} may not verify")));
    }
    if ["d", "p", "q", "dp", "dq", "qi", "k"]
        .iter()
        .any(|m| jwk.get(m).is_some())
    {
        return Err(refused(format!("the key {kid:?} is not a public key")));
    }
    if *kty == "RSA" {
        let n = jwk
            .get("n")
            .and_then(|n| n.as_str())
            .and_then(|n| B64URL.decode(n).ok())
            .ok_or_else(|| refused(format!("the key {kid:?} has no RSA modulus")))?;
        let bits = n
            .iter()
            .position(|b| *b != 0)
            .map_or(0, |i| (n.len() - i) * 8 - n[i].leading_zeros() as usize);
        if bits < MIN_RSA_BITS {
            return Err(refused(format!(
                "the key {kid:?} is RSA of {bits} bits; at least {MIN_RSA_BITS} are required"
            )));
        }
    }
    let parsed: jsonwebtoken::jwk::Jwk = serde_json::from_value(jwk.clone())
        .map_err(|e| refused(format!("the key {kid:?} is not a valid JWK: {e}")))?;
    jsonwebtoken::DecodingKey::from_jwk(&parsed)
        .map_err(|e| refused(format!("the key {kid:?} is not usable: {e}")))
}

/// Verify one signature over `document` (the card as served: JSON, its
/// `signatures` member left out of the payload) with one of `keys`, the
/// public JWKs of a key set the verifier trusts. Returns the key id it
/// verified with.
///
/// The algorithm is the protected header's and must be the key's own: an
/// EC key verifies only the ES algorithm of its curve, an RSA key of at
/// least 2048 bits only RS or PS, an OKP key only EdDSA. `none`, an HMAC
/// algorithm, a header that brings a key (`jwk`, `x5c`) or a key reference
/// other than `jku` (`x5u`), a critical header, an unprotected header that
/// repeats a protected parameter, and a missing or unknown `kid` are refused.
pub fn verify_document(
    document: &serde_json::Value,
    signature: &AgentCardSignature,
    keys: &[serde_json::Value],
) -> Result<String, JwsError> {
    let header_bytes = B64URL
        .decode(signature.protected.as_bytes())
        .map_err(|e| JwsError::BadProtectedHeader(format!("base64url: {e}")))?;
    let header: serde_json::Map<String, serde_json::Value> = serde_json::from_slice(&header_bytes)
        .map_err(|e| JwsError::BadProtectedHeader(format!("json: {e}")))?;
    let alg = header
        .get("alg")
        .and_then(|a| a.as_str())
        .unwrap_or_default();
    let Some((_, _, _)) = CARD_ALGORITHMS.iter().find(|(a, _, _)| *a == alg) else {
        return Err(JwsError::UnsupportedAlgorithm(alg.to_string()));
    };
    if let Some(bad) = FORBIDDEN_HEADERS.iter().find(|h| header.contains_key(**h)) {
        return Err(refused(format!("the header carries {bad}")));
    }
    if let Some(unprotected) = &signature.header {
        let repeats = unprotected.keys().any(|k| {
            header.contains_key(k)
                || ["alg", "kid", "jku", "typ"].contains(&k.as_str())
                || FORBIDDEN_HEADERS.contains(&k.as_str())
        });
        if repeats {
            return Err(refused(
                "the unprotected header repeats or carries a protected parameter",
            ));
        }
    }
    let kid = header
        .get("kid")
        .and_then(|k| k.as_str())
        .filter(|k| !k.is_empty())
        .ok_or_else(|| refused("the header names no key id (kid)"))?;
    let matching: Vec<&serde_json::Value> = keys
        .iter()
        .filter(|k| k.get("kid").and_then(|v| v.as_str()) == Some(kid))
        .collect();
    let jwk = match matching.as_slice() {
        [one] => *one,
        [] => return Err(refused(format!("no trusted key has the id {kid:?}"))),
        _ => {
            return Err(refused(format!(
                "the trusted key set has more than one key {kid:?}"
            )));
        }
    };
    let key = key_for(jwk, alg)?;
    let algorithm: jsonwebtoken::Algorithm = alg
        .parse()
        .map_err(|_| JwsError::UnsupportedAlgorithm(alg.to_string()))?;
    let payload_b64 = B64URL.encode(document_payload(document)?);
    let signing_input = format!("{}.{payload_b64}", signature.protected);
    B64URL
        .decode(signature.signature.as_bytes())
        .map_err(|e| JwsError::BadSignatureEncoding(e.to_string()))?;
    match jsonwebtoken::crypto::verify(
        &signature.signature,
        signing_input.as_bytes(),
        &key,
        algorithm,
    ) {
        Ok(true) => Ok(kid.to_string()),
        Ok(false) => Err(JwsError::SignatureMismatch),
        Err(e) => Err(refused(format!("the signature does not verify: {e}"))),
    }
}

/// Extract the `kid` value from a signature's protected header.
///
/// Returns `None` if the header has no `kid` (which is allowed by
/// RFC 7515 but in practice means the verifier has to look up keys
/// out-of-band).
pub fn extract_kid(signature: &AgentCardSignature) -> Result<Option<String>, JwsError> {
    let protected = decode_protected(&signature.protected)?;
    Ok(protected.kid.map(|s| s.to_string()))
}

/// Owned version of [`ProtectedHeader`] for decoding.
#[derive(Debug, Clone, Deserialize)]
struct ProtectedHeaderOwned {
    alg: String,
    #[serde(default)]
    typ: Option<String>,
    #[serde(default)]
    kid: Option<String>,
}

fn decode_protected(b64: &str) -> Result<ProtectedHeaderOwned, JwsError> {
    let bytes = B64URL
        .decode(b64.as_bytes())
        .map_err(|e| JwsError::BadProtectedHeader(format!("base64url: {e}")))?;
    serde_json::from_slice::<ProtectedHeaderOwned>(&bytes)
        .map_err(|e| JwsError::BadProtectedHeader(format!("json: {e}")))
}

// =============================================================================
// Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::services::a2a_v1::*;
    use ed25519_dalek::SigningKey;
    use rand::TryRngCore;
    use rand::rngs::OsRng;
    use std::collections::BTreeMap;

    fn make_card() -> AgentCard {
        AgentCard {
            name: "billing-agent".into(),
            description: "Issues refunds".into(),
            supported_interfaces: vec![AgentInterface {
                url: "https://api.example.com/a2a/v1".into(),
                protocol_binding: "JSONRPC".into(),
                tenant: None,
                protocol_version: "1.0".into(),
            }],
            provider: None,
            version: "1.0.0".into(),
            documentation_url: None,
            capabilities: AgentCapabilities {
                streaming: Some(true),
                push_notifications: None,
                extensions: vec![AgentExtension {
                    uri: BRUTOR_DELEGATION_EXTENSION_URI.into(),
                    description: Some("Brutor HMAC delegation chain".into()),
                    required: true,
                    params: None,
                }],
                extended_agent_card: None,
            },
            security_schemes: BTreeMap::new(),
            security_requirements: vec![],
            default_input_modes: vec!["text/plain".into()],
            default_output_modes: vec!["application/json".into()],
            skills: vec![AgentSkill {
                id: "billing.refund".into(),
                name: "Refund".into(),
                description: "Issue a refund".into(),
                tags: vec!["billing".into()],
                examples: vec![],
                input_modes: vec![],
                output_modes: vec![],
                security_requirements: vec![],
            }],
            signatures: vec![],
            icon_url: None,
        }
    }

    /// Convenience — generate an Ed25519 keypair using the OS CSPRNG
    /// via the `TryRngCore` bridge. `SigningKey::generate` needs a
    /// CryptoRng + RngCore; `OsRng` implements both under
    /// `rand 0.9`'s `TryRngCore` trait, which we adapt here.
    fn keypair() -> SigningKey {
        let mut bytes = [0u8; 32];
        OsRng.try_fill_bytes(&mut bytes).expect("OsRng");
        SigningKey::from_bytes(&bytes)
    }

    /// A card with ASCII member names and every number shape the ES6
    /// formatter must reproduce (integers, fractions, exponent forms, -0).
    fn fixture_card() -> AgentCard {
        let mut card = make_card();
        let params = serde_json::json!({
            "ratio": 0.1,
            "threshold": 1.5,
            "big": 1e21,
            "tiny": 1e-7,
            "third": 333333333.3333333,
            "neg_zero": -0.0,
            "limit": 9007199254740991u64,
            "count": 42,
            "nested": {"z": 2.5e-5, "a": [1.0, 100.25, -3.75e30]}
        });
        card.capabilities.extensions[0].params = params.as_object().cloned();
        card
    }

    const FIXTURE_SEED: [u8; 32] = [7u8; 32];

    /// Sign `card` exactly as this module did before the JCS writer moved
    /// to `brutor_evidence::canon` (serde_jcs for payload and header).
    fn legacy_serde_jcs_signature(
        card: &AgentCard,
        sk: &SigningKey,
        kid: &str,
    ) -> AgentCardSignature {
        let mut value = serde_json::to_value(card).unwrap();
        value.as_object_mut().unwrap().remove("signatures");
        let payload = serde_jcs::to_vec(&value).unwrap();
        let protected = ProtectedHeader {
            alg: ALG_ED25519,
            typ: Some(TYP_HEADER),
            kid: Some(kid),
        };
        let protected_b64 = B64URL.encode(serde_jcs::to_vec(&protected).unwrap());
        let input = format!("{protected_b64}.{}", B64URL.encode(&payload));
        AgentCardSignature {
            protected: protected_b64,
            signature: B64URL.encode(sk.sign(input.as_bytes()).to_bytes()),
            header: None,
        }
    }

    #[test]
    fn print_fixture_signature() {
        let sk = SigningKey::from_bytes(&FIXTURE_SEED);
        let sig = legacy_serde_jcs_signature(&fixture_card(), &sk, "fixture-kid");
        println!(
            "FIXTURE protected={} signature={}",
            sig.protected, sig.signature
        );
    }

    #[test]
    fn sign_then_verify_round_trip() {
        let card = make_card();
        let sk = keypair();
        let vk = sk.verifying_key();

        let sig = sign_card(&card, &sk, "tenant-1").expect("sign");
        verify_card(&card, &sig, &vk).expect("verify");
    }

    #[test]
    fn signature_contains_alg_typ_kid() {
        let card = make_card();
        let sk = keypair();
        let sig = sign_card(&card, &sk, "tenant-xyz").expect("sign");

        // Protected header decodes back to the values we set.
        let prot = decode_protected(&sig.protected).expect("decode");
        assert_eq!(prot.alg, "EdDSA");
        assert_eq!(prot.typ.as_deref(), Some(TYP_HEADER));
        assert_eq!(prot.kid.as_deref(), Some("tenant-xyz"));

        // Signature bytes are 64 raw bytes (Ed25519 signature length).
        let decoded = B64URL.decode(sig.signature.as_bytes()).unwrap();
        assert_eq!(decoded.len(), 64);
    }

    #[test]
    fn tampered_body_fails_verify() {
        let mut card = make_card();
        let sk = keypair();
        let vk = sk.verifying_key();
        let sig = sign_card(&card, &sk, "tenant-1").expect("sign");

        // Change a byte in the card body.
        card.description = "Refunds (evil edit)".into();
        let err = verify_card(&card, &sig, &vk).expect_err("should not verify");
        assert!(matches!(err, JwsError::SignatureMismatch), "got {err:?}");
    }

    #[test]
    fn tampered_signature_bytes_fail_verify() {
        let card = make_card();
        let sk = keypair();
        let vk = sk.verifying_key();
        let mut sig = sign_card(&card, &sk, "tenant-1").expect("sign");

        // Flip the last byte before the base64url padding ends.
        let mut bytes = B64URL.decode(sig.signature.as_bytes()).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0x01;
        sig.signature = B64URL.encode(bytes);

        let err = verify_card(&card, &sig, &vk).expect_err("tampered sig");
        assert!(matches!(err, JwsError::SignatureMismatch), "got {err:?}");
    }

    #[test]
    fn wrong_public_key_fails_verify() {
        let card = make_card();
        let sk_signer = keypair();
        let sk_other = keypair();

        let sig = sign_card(&card, &sk_signer, "tenant-1").expect("sign");
        let err = verify_card(&card, &sig, &sk_other.verifying_key())
            .expect_err("other key must not verify");
        assert!(matches!(err, JwsError::SignatureMismatch), "got {err:?}");
    }

    #[test]
    fn existing_signatures_are_stripped_before_signing() {
        // Sign once. Then append another signature (simulating a
        // co-signed card). The second signature's protected header
        // payload is still computed over the ORIGINAL card body
        // (without either signature), so both verify independently.
        let mut card = make_card();
        let sk_a = keypair();
        let sk_b = keypair();

        let sig_a = sign_card(&card, &sk_a, "tenant-a").expect("sign a");
        card.signatures.push(sig_a.clone());

        let sig_b = sign_card(&card, &sk_b, "tenant-b").expect("sign b");

        // Both verify — proves the strip step worked on both signs
        // and on both verifies.
        verify_card(&card, &sig_a, &sk_a.verifying_key()).expect("a verifies");
        card.signatures.push(sig_b.clone());
        verify_card(&card, &sig_a, &sk_a.verifying_key()).expect("a still verifies with 2 sigs");
        verify_card(&card, &sig_b, &sk_b.verifying_key()).expect("b verifies");
    }

    #[test]
    fn reject_non_eddsa_alg() {
        let card = make_card();
        let sk = keypair();
        let vk = sk.verifying_key();
        let mut sig = sign_card(&card, &sk, "tenant-1").expect("sign");

        // Re-encode protected header with a bogus alg.
        let bad = serde_json::json!({"alg": "HS256", "typ": TYP_HEADER, "kid": "tenant-1"});
        sig.protected = B64URL.encode(serde_json::to_vec(&bad).unwrap());

        let err = verify_card(&card, &sig, &vk).expect_err("bad alg");
        assert!(matches!(err, JwsError::UnsupportedAlgorithm(_)));
    }

    #[test]
    fn reject_wrong_typ() {
        let card = make_card();
        let sk = keypair();
        let vk = sk.verifying_key();
        let mut sig = sign_card(&card, &sk, "tenant-1").expect("sign");

        let bad = serde_json::json!({"alg": "EdDSA", "typ": "jwt", "kid": "tenant-1"});
        sig.protected = B64URL.encode(serde_json::to_vec(&bad).unwrap());

        let err = verify_card(&card, &sig, &vk).expect_err("bad typ");
        assert!(matches!(err, JwsError::UnexpectedTyp(_)));
    }

    #[test]
    fn extract_kid_returns_header_value() {
        let card = make_card();
        let sk = keypair();
        let sig = sign_card(&card, &sk, "acme-corp").expect("sign");
        assert_eq!(extract_kid(&sig).unwrap().as_deref(), Some("acme-corp"));
    }

    #[test]
    fn bad_protected_header_b64_fails_cleanly() {
        let card = make_card();
        let sk = keypair();
        let vk = sk.verifying_key();
        let mut sig = sign_card(&card, &sk, "tenant-1").expect("sign");
        sig.protected = "!!!not base64url!!!".into();

        let err = verify_card(&card, &sig, &vk).expect_err("bad header");
        assert!(matches!(err, JwsError::BadProtectedHeader(_)));
    }

    #[test]
    fn bad_signature_length_fails_cleanly() {
        let card = make_card();
        let sk = keypair();
        let vk = sk.verifying_key();
        let mut sig = sign_card(&card, &sk, "tenant-1").expect("sign");
        // Truncate signature to an invalid length.
        let mut bytes = B64URL.decode(sig.signature.as_bytes()).unwrap();
        bytes.truncate(32);
        sig.signature = B64URL.encode(bytes);

        let err = verify_card(&card, &sig, &vk).expect_err("short sig");
        assert!(
            matches!(err, JwsError::BadSignatureLength(32)),
            "got {err:?}"
        );
    }

    #[test]
    fn canonical_payload_is_deterministic_across_runs() {
        // Same card → same canonical bytes → same signature if we use
        // the same key. Ed25519 is deterministic (RFC 8032), so this
        // is the ultimate regression test for our full signing path.
        let card = make_card();
        // Seed the signing key manually so signatures are bit-exact.
        let sk = SigningKey::from_bytes(&[7u8; 32]);

        let sig_1 = sign_card(&card, &sk, "tenant-1").expect("sign 1");
        let sig_2 = sign_card(&card, &sk, "tenant-1").expect("sign 2");
        assert_eq!(sig_1.signature, sig_2.signature);
        assert_eq!(sig_1.protected, sig_2.protected);
    }

    /// The cross-language vector the control plane writes
    /// (`tests/test_a2a_card_signing.py`): its tenant-signed card (ES256,
    /// RFC 8785 payload, JWS per published key) and partner cards of every
    /// algorithm family verify here with the same key sets, and each forgery
    /// (a tampered body, `none`, a wrong key, an RSA header on an EC key) is
    /// refused here as it is there.
    #[test]
    fn a2a_card_signature_vector() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/a2a_card_signatures.json");
        let vector: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(path).expect("vector")).expect("json");
        let cases = vector["cases"].as_array().expect("cases");
        assert_eq!(cases.len(), 12);
        for case in cases {
            let card = &case["card"];
            let keys = case["keys"].as_array().expect("keys");
            let signatures: Vec<AgentCardSignature> =
                serde_json::from_value(card["signatures"].clone()).expect("signatures");
            let verified = signatures
                .iter()
                .any(|sig| verify_document(card, sig, keys).is_ok());
            assert_eq!(
                verified,
                case["verifies"].as_bool().unwrap(),
                "{}",
                case["name"]
            );
        }
    }

    fn signed_value(
        alg_header: serde_json::Value,
        key_jwk: serde_json::Value,
    ) -> (
        serde_json::Value,
        AgentCardSignature,
        Vec<serde_json::Value>,
    ) {
        let card = serde_json::json!({"name": "c", "description": "d", "version": "1"});
        let sig = AgentCardSignature {
            protected: B64URL.encode(serde_json::to_vec(&alg_header).unwrap()),
            signature: B64URL.encode([0u8; 64]),
            header: None,
        };
        (card, sig, vec![key_jwk])
    }

    #[test]
    fn verify_document_refuses_before_any_key_is_tried() {
        let ec = serde_json::json!({"kty": "EC", "crv": "P-256", "x": "AA", "y": "AA", "kid": "k"});
        for (header, want) in [
            (
                serde_json::json!({"alg": "none", "kid": "k"}),
                "Unsupported",
            ),
            (
                serde_json::json!({"alg": "HS256", "kid": "k"}),
                "Unsupported",
            ),
            (
                serde_json::json!({"alg": "ES256", "kid": "k", "jwk": {}}),
                "jwk",
            ),
            (
                serde_json::json!({"alg": "ES256", "kid": "k", "x5u": "https://x"}),
                "x5u",
            ),
            (
                serde_json::json!({"alg": "ES256", "kid": "k", "crit": ["b64"]}),
                "crit",
            ),
            (serde_json::json!({"alg": "ES256"}), "no key id"),
            (
                serde_json::json!({"alg": "ES256", "kid": "other"}),
                "no trusted key",
            ),
            (serde_json::json!({"alg": "RS256", "kid": "k"}), "needs RSA"),
            (serde_json::json!({"alg": "ES384", "kid": "k"}), "P-384"),
        ] {
            let (card, sig, keys) = signed_value(header.clone(), ec.clone());
            let err = verify_document(&card, &sig, &keys).expect_err("refused");
            assert!(err.to_string().contains(want), "{header}: {err}");
        }
    }

    #[test]
    fn verify_document_refuses_a_weak_or_private_key() {
        let weak = serde_json::json!({"kty": "RSA", "n": B64URL.encode([0xffu8; 128]), "e": "AQAB", "kid": "k"});
        let (card, sig, keys) = signed_value(serde_json::json!({"alg": "RS256", "kid": "k"}), weak);
        let err = verify_document(&card, &sig, &keys).expect_err("weak");
        assert!(err.to_string().contains("1024 bits"), "{err}");
        let private = serde_json::json!({"kty": "EC", "crv": "P-256", "x": "AA", "y": "AA", "d": "AA", "kid": "k"});
        let (card, sig, keys) =
            signed_value(serde_json::json!({"alg": "ES256", "kid": "k"}), private);
        let err = verify_document(&card, &sig, &keys).expect_err("private");
        assert!(err.to_string().contains("not a public key"), "{err}");
    }
}
