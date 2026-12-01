// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Signing with asymmetric keys a key backend holds: a KMS key, a Key Vault
//! key, a Vault Transit key or a PKCS#11 private key signs inside the
//! backend, and its private half never reaches the process.
//!
//! A signer is reached through [`crate::KeyBackend::signer`], so a
//! component signs with whichever backend the installation configured for
//! its keyring. A signing key is named by a key reference in the backend's
//! own spelling (a KMS key ARN, a Cloud KMS key *version*, a Key Vault key
//! URL with its version, `<mount>/keys/<name>` with a version, a PKCS#11
//! URI). Asking for a key's public half first ([`KeySigner::public_key`])
//! checks it is the algorithm the caller signs with.
//!
//! Every signature comes back in one form whatever the backend answers:
//! Ed25519 the 64 bytes of RFC 8032; ECDSA the fixed-width `r || s` of IEEE
//! P1363 (RFC 7518 §3.4), which a backend's DER answer is converted to.

use serde::{Deserialize, Serialize};

use crate::backend::BackendError;

/// A signature algorithm a backend key may have.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SigningAlgorithm {
    /// Ed25519 over the message (RFC 8032, pure). AWS KMS, Cloud KMS,
    /// Vault Transit and PKCS#11 tokens that implement `CKM_EDDSA`; not Key
    /// Vault.
    Ed25519,
    /// ECDSA on P-256 over the SHA-256 digest of the message. Every backend.
    EcdsaP256Sha256,
}

impl SigningAlgorithm {
    /// The wire name.
    pub fn as_str(self) -> &'static str {
        match self {
            SigningAlgorithm::Ed25519 => "ed25519",
            SigningAlgorithm::EcdsaP256Sha256 => "ecdsa_p256_sha256",
        }
    }

    /// The JOSE name (RFC 7518).
    pub fn jose(self) -> &'static str {
        match self {
            SigningAlgorithm::Ed25519 => "EdDSA",
            SigningAlgorithm::EcdsaP256Sha256 => "ES256",
        }
    }

    /// The length of a signature in its fixed form.
    pub fn signature_len(self) -> usize {
        64
    }
}

/// The public half of a backend signing key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKey {
    /// The key reference the backend resolved (with the version it signs
    /// with, for a backend whose keys have versions).
    pub key_ref: String,
    /// Its algorithm.
    pub algorithm: SigningAlgorithm,
    /// The DER `SubjectPublicKeyInfo` (RFC 5280).
    pub spki_der: Vec<u8>,
}

/// Signing with keys a backend holds.
#[async_trait::async_trait]
pub trait KeySigner: Send + Sync {
    /// The public half of `key_ref`, and its algorithm. Refused for a key
    /// that does not sign with an algorithm of [`SigningAlgorithm`].
    async fn public_key(&self, key_ref: &str) -> Result<PublicKey, BackendError>;

    /// Sign `message` with `key_ref` under `algorithm`; the signature in its
    /// fixed form. Refused when the key has another algorithm.
    async fn sign(
        &self,
        key_ref: &str,
        algorithm: SigningAlgorithm,
        message: &[u8],
    ) -> Result<Vec<u8>, BackendError>;
}

/// A signing key a backend is asked to create
/// ([`KeyCreator::create_signing_key`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewSigningKey {
    /// The key's name in the backend (`[a-z0-9-]`, 1 to 63 characters, so
    /// every backend's naming rules accept it): a Vault Transit key, a Key
    /// Vault key, a Cloud KMS CryptoKey, a PKCS#11 label; an AWS KMS key
    /// carries it as its `Name` tag (KMS keys have no name).
    pub name: String,
    /// The algorithm it signs with. Key Vault has no Ed25519.
    pub algorithm: SigningAlgorithm,
    /// What the key is for, for whoever reads the backend's console.
    pub description: String,
    /// Tags or labels, where the backend keeps them (AWS KMS tags, Key
    /// Vault tags, Cloud KMS labels); keys and values `[a-z0-9_-]`.
    pub labels: Vec<(String, String)>,
}

impl NewSigningKey {
    /// Whether `name` is a key name every backend accepts.
    pub fn valid_name(name: &str) -> bool {
        !name.is_empty()
            && name.len() <= 63
            && name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            && !name.starts_with('-')
    }

    /// Whether `value` is a label key or value every backend accepts.
    pub fn valid_label(value: &str) -> bool {
        !value.is_empty()
            && value.len() <= 63
            && value
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    }

    /// Refuse a request no backend may be sent.
    pub fn check(&self, backend: &str) -> Result<(), BackendError> {
        let refuse = |reason: String| BackendError::Refused {
            backend: backend.to_owned(),
            key_ref: self.name.clone(),
            reason,
        };
        if !Self::valid_name(&self.name) {
            return Err(refuse("a key name is [a-z0-9-], 1 to 63 characters".into()));
        }
        if let Some((k, v)) = self
            .labels
            .iter()
            .find(|(k, v)| !Self::valid_label(k) || !Self::valid_label(v))
        {
            return Err(refuse(format!("the label {k}={v} is not [a-z0-9_-]")));
        }
        Ok(())
    }
}

/// Creating and retiring signing keys inside a backend, for a component
/// that needs a key per tenant (the per-tenant evidence keys). Every
/// backend that signs creates: AWS KMS (`CreateKey`), Cloud KMS (a
/// CryptoKey on the configured key's key ring), Key Vault (a key in the
/// configured key's vault), Vault Transit (a key on the configured key's
/// mount), PKCS#11 (`C_GenerateKeyPair` on the configured token). The key
/// is created where the keyring's own key lives, with the same protection.
#[async_trait::async_trait]
pub trait KeyCreator: Send + Sync {
    /// Where keys are created, for an operator: the region, key ring,
    /// vault, mount or token.
    fn location(&self) -> String;

    /// Create `key` and answer its public half and the reference it signs
    /// under. A key of that name that exists already is refused: a created
    /// key is always a new key.
    async fn create_signing_key(&self, key: &NewSigningKey) -> Result<PublicKey, BackendError>;

    /// Make a key this backend created never sign again. Its public half
    /// stays what it was (a verifier keeps trusting what it signed); its
    /// private half must not sign a statement dated after its retirement.
    /// AWS KMS, Key Vault and Cloud KMS disable the key; Vault Transit
    /// raises the key's `min_encryption_version` past it; PKCS#11 clears
    /// the private key's `CKA_SIGN`, or destroys the private key when the
    /// token refuses that. Retiring a retired key succeeds.
    async fn retire_signing_key(&self, key_ref: &str) -> Result<(), BackendError>;
}

/// The DER prefix of a P-256 `SubjectPublicKeyInfo` holding an
/// uncompressed point (`04 || X || Y`, 65 bytes follow).
const P256_SPKI_PREFIX: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];
/// The DER prefix of an Ed25519 `SubjectPublicKeyInfo` (32 bytes follow).
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// The SPKI of an uncompressed P-256 point.
pub fn p256_spki(point: &[u8]) -> Option<Vec<u8>> {
    if point.len() != 65 || point[0] != 0x04 {
        return None;
    }
    let mut out = P256_SPKI_PREFIX.to_vec();
    out.extend_from_slice(point);
    Some(out)
}

/// The SPKI of a raw Ed25519 public key.
pub fn ed25519_spki(raw: &[u8]) -> Option<Vec<u8>> {
    if raw.len() != 32 {
        return None;
    }
    let mut out = ED25519_SPKI_PREFIX.to_vec();
    out.extend_from_slice(raw);
    Some(out)
}

/// The algorithm of a DER SPKI this module can make (P-256 or Ed25519).
pub fn spki_algorithm(spki: &[u8]) -> Option<SigningAlgorithm> {
    if spki.len() == 91 && spki.starts_with(&P256_SPKI_PREFIX) {
        Some(SigningAlgorithm::EcdsaP256Sha256)
    } else if spki.len() == 44 && spki.starts_with(&ED25519_SPKI_PREFIX) {
        Some(SigningAlgorithm::Ed25519)
    } else {
        None
    }
}

/// A DER `ECDSA-Sig-Value` (`SEQUENCE { r INTEGER, s INTEGER }`) as the
/// fixed-width `r || s` of `width` bytes each.
pub fn ecdsa_der_to_fixed(der: &[u8], width: usize) -> Option<Vec<u8>> {
    fn read_len(input: &[u8], at: &mut usize) -> Option<usize> {
        let first = *input.get(*at)?;
        *at += 1;
        if first < 0x80 {
            return Some(first as usize);
        }
        let n = (first & 0x7f) as usize;
        if n == 0 || n > 2 {
            return None;
        }
        let mut len = 0usize;
        for _ in 0..n {
            len = (len << 8) | *input.get(*at)? as usize;
            *at += 1;
        }
        Some(len)
    }
    fn read_int<'a>(input: &'a [u8], at: &mut usize) -> Option<&'a [u8]> {
        if *input.get(*at)? != 0x02 {
            return None;
        }
        *at += 1;
        let len = read_len(input, at)?;
        let value = input.get(*at..*at + len)?;
        *at += len;
        Some(value)
    }
    let mut at = 0;
    if *der.first()? != 0x30 {
        return None;
    }
    at += 1;
    let seq_len = read_len(der, &mut at)?;
    if at + seq_len != der.len() {
        return None;
    }
    let r = read_int(der, &mut at)?;
    let s = read_int(der, &mut at)?;
    if at != der.len() {
        return None;
    }
    let mut out = vec![0u8; 2 * width];
    for (i, part) in [r, s].into_iter().enumerate() {
        let trimmed = match part.iter().position(|b| *b != 0) {
            Some(p) => &part[p..],
            None => &[][..],
        };
        if trimmed.len() > width {
            return None;
        }
        let end = (i + 1) * width;
        out[end - trimmed.len()..end].copy_from_slice(trimmed);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn der_signatures_become_fixed_width() {
        // r = 0x01, s = 0x80 (needs a leading zero in DER).
        let der = [0x30, 0x07, 0x02, 0x01, 0x01, 0x02, 0x02, 0x00, 0x80];
        let fixed = ecdsa_der_to_fixed(&der, 32).unwrap();
        assert_eq!(fixed.len(), 64);
        assert_eq!(fixed[31], 0x01);
        assert_eq!(fixed[63], 0x80);
        assert!(fixed[..31].iter().all(|b| *b == 0));
        assert!(ecdsa_der_to_fixed(&der[..8], 32).is_none());
        assert!(ecdsa_der_to_fixed(&[0x31, 0x00], 32).is_none());
    }

    #[test]
    fn spki_forms_round_trip_their_algorithm() {
        let mut point = vec![0x04];
        point.extend_from_slice(&[7u8; 64]);
        let p = p256_spki(&point).unwrap();
        assert_eq!(spki_algorithm(&p), Some(SigningAlgorithm::EcdsaP256Sha256));
        let e = ed25519_spki(&[9u8; 32]).unwrap();
        assert_eq!(spki_algorithm(&e), Some(SigningAlgorithm::Ed25519));
        assert!(p256_spki(&point[1..]).is_none());
        assert!(spki_algorithm(&[0u8; 10]).is_none());
    }
}
