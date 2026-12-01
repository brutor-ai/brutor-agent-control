// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The keys a COSE_Sign1 of this platform is signed and verified with:
//! Ed25519 (EdDSA, alg −8, RFC 9053 §2.2) and ECDSA on P-256 with SHA-256
//! (ES256, alg −7, RFC 9053 §2.1).
//!
//! # The `kid`
//!
//! A statement's `kid` (protected label 4) **is** its public key, in one
//! normal form per algorithm, so a verifier needs no key lookup and a trust
//! set is a set of kids:
//!
//! * EdDSA: the raw 32-byte public key (RFC 8032).
//! * ES256: the 91-byte DER `SubjectPublicKeyInfo` (RFC 5280) of the
//!   uncompressed point, the form a KMS, an HSM and a PKCS#11 token
//!   return.
//!
//! [`PublicKey::from_kid`] admits exactly those: the `kid` must be the
//! normal form for the algorithm the protected header declares. No other
//! spelling of the same key (an Ed25519 SPKI, a compressed point) is a
//! `kid`, so one key has one `kid` and one entry in a trust set.
//!
//! # Signing
//!
//! A [`CoseSigner`] signs asynchronously, so a key held in a key backend
//! (a KMS, an HSM, a PKCS#11 token) signs inside it. [`LocalKey`] is a key
//! in this process. Every signature is checked under the signer's public
//! half before a statement carries it ([`crate::sign1::sign`]).

use std::future::Future;
use std::pin::Pin;

use ed25519_dalek::Signer as _;
use p256::ecdsa::signature::hazmat::{PrehashSigner as _, PrehashVerifier as _};
use sha2::{Digest, Sha256};

use crate::CoseError;
use crate::sign1::alg;

/// The DER prefix of a P-256 `SubjectPublicKeyInfo` holding an uncompressed
/// point (`04 || X || Y`, 65 bytes follow).
pub const P256_SPKI_PREFIX: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

/// The length of a P-256 SPKI `kid`.
pub const P256_KID_LEN: usize = 91;

/// A public key a statement can be verified with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublicKey {
    Ed25519(ed25519_dalek::VerifyingKey),
    P256(p256::ecdsa::VerifyingKey),
}

impl PublicKey {
    /// The COSE algorithm this key signs with.
    pub fn alg(&self) -> i64 {
        match self {
            Self::Ed25519(_) => alg::EDDSA,
            Self::P256(_) => alg::ES256,
        }
    }

    /// The JOSE name of the algorithm (RFC 7518 §3.1, RFC 8037 §3.1).
    pub fn jose_alg(&self) -> &'static str {
        match self {
            Self::Ed25519(_) => "EdDSA",
            Self::P256(_) => "ES256",
        }
    }

    /// The key's `kid`: raw Ed25519, or the P-256 SPKI DER.
    pub fn kid(&self) -> Vec<u8> {
        match self {
            Self::Ed25519(k) => k.to_bytes().to_vec(),
            Self::P256(k) => {
                let mut out = P256_SPKI_PREFIX.to_vec();
                out.extend_from_slice(k.to_sec1_point(false).as_bytes());
                out
            }
        }
    }

    /// The `kid` in lower-case hex, as trust sets and documents spell it.
    pub fn kid_hex(&self) -> String {
        hex::encode(self.kid())
    }

    /// The key a `kid` names under the algorithm `alg` declares. Refused
    /// when the algorithm is neither EdDSA nor ES256, when the `kid` is not
    /// that algorithm's normal form, or when it is not a valid point.
    pub fn from_kid(alg_id: i64, kid: &[u8]) -> Result<Self, CoseError> {
        match alg_id {
            alg::EDDSA => {
                let arr: [u8; 32] = kid.try_into().map_err(|_| CoseError::BadKid)?;
                ed25519_dalek::VerifyingKey::from_bytes(&arr)
                    .map(Self::Ed25519)
                    .map_err(|_| CoseError::BadKid)
            }
            alg::ES256 => {
                if kid.len() != P256_KID_LEN || !kid.starts_with(&P256_SPKI_PREFIX) {
                    return Err(CoseError::BadKid);
                }
                p256::ecdsa::VerifyingKey::from_sec1_bytes(&kid[P256_SPKI_PREFIX.len()..])
                    .map(Self::P256)
                    .map_err(|_| CoseError::BadKid)
            }
            other => Err(CoseError::UnsupportedAlg(other)),
        }
    }

    /// The key a `kid` names, its algorithm read from the `kid`'s form
    /// (for a trust set, which lists kids without a header).
    pub fn from_kid_any(kid: &[u8]) -> Result<Self, CoseError> {
        if kid.len() == 32 {
            Self::from_kid(alg::EDDSA, kid)
        } else {
            Self::from_kid(alg::ES256, kid)
        }
    }

    /// [`Self::from_kid_any`] of a hex `kid`.
    pub fn from_kid_hex(kid_hex: &str) -> Result<Self, CoseError> {
        let raw = hex::decode(kid_hex.trim()).map_err(|_| CoseError::BadKid)?;
        Self::from_kid_any(&raw)
    }

    /// Verify `signature` over `message`. EdDSA is checked strictly
    /// (RFC 8032 with the small-order and malleability checks); ES256 takes
    /// the fixed-width `r || s` of RFC 9053 §2.1 over SHA-256 of `message`.
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), CoseError> {
        match self {
            Self::Ed25519(k) => {
                let sig = ed25519_dalek::Signature::from_slice(signature)
                    .map_err(|_| CoseError::BadSignature)?;
                k.verify_strict(message, &sig)
                    .map_err(|_| CoseError::BadSignature)
            }
            Self::P256(k) => {
                if signature.len() != 64 {
                    return Err(CoseError::BadSignature);
                }
                let sig = p256::ecdsa::Signature::from_slice(signature)
                    .map_err(|_| CoseError::BadSignature)?;
                k.verify_prehash(&Sha256::digest(message), &sig)
                    .map_err(|_| CoseError::BadSignature)
            }
        }
    }

    /// The JWK of the key (RFC 7517; OKP for Ed25519, RFC 8037; EC for
    /// P-256, RFC 7518 §6.2) as its member pairs, `kid` and `alg`
    /// included. The caller adds its own members.
    pub fn jwk_members(&self) -> Vec<(&'static str, String)> {
        let b64 = |b: &[u8]| base64url(b);
        let mut out = vec![("kid", self.kid_hex())];
        match self {
            Self::Ed25519(k) => {
                out.push(("kty", "OKP".into()));
                out.push(("crv", "Ed25519".into()));
                out.push(("x", b64(k.as_bytes())));
            }
            Self::P256(k) => {
                let point = k.to_sec1_point(false);
                let raw = point.as_bytes();
                out.push(("kty", "EC".into()));
                out.push(("crv", "P-256".into()));
                out.push(("x", b64(&raw[1..33])));
                out.push(("y", b64(&raw[33..65])));
            }
        }
        out.push(("alg", self.jose_alg().into()));
        out
    }
}

/// Unpadded base64url (RFC 4648 §5), without a dependency.
fn base64url(b: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(b.len().div_ceil(3) * 4);
    for chunk in b.chunks(3) {
        let n = chunk.len();
        let v = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        for i in 0..=n {
            out.push(A[((v >> (18 - 6 * i)) & 63) as usize] as char);
        }
    }
    out
}

/// A signature in flight.
pub type SignFuture<'a> = Pin<Box<dyn Future<Output = Result<Vec<u8>, CoseError>> + Send + 'a>>;

/// Something that signs COSE `Sig_structure` bytes: a key in this process
/// ([`LocalKey`]) or one a key backend holds. The signature comes back in
/// the COSE form of its algorithm (Ed25519 64 bytes; ES256 `r || s`).
pub trait CoseSigner: Send + Sync {
    /// The public half; its `kid` and algorithm go into the protected
    /// header.
    fn public_key(&self) -> &PublicKey;

    /// Sign `message`.
    fn sign<'a>(&'a self, message: &'a [u8]) -> SignFuture<'a>;
}

/// A private key held in this process.
pub enum LocalKey {
    Ed25519 {
        key: ed25519_dalek::SigningKey,
        public: PublicKey,
    },
    P256 {
        key: p256::ecdsa::SigningKey,
        public: PublicKey,
    },
}

impl LocalKey {
    /// An Ed25519 key from its 32-byte seed.
    pub fn ed25519(seed: &[u8; 32]) -> Self {
        Self::from_ed25519(ed25519_dalek::SigningKey::from_bytes(seed))
    }

    pub fn from_ed25519(key: ed25519_dalek::SigningKey) -> Self {
        let public = PublicKey::Ed25519(key.verifying_key());
        Self::Ed25519 { key, public }
    }

    /// A P-256 key from its 32-byte scalar; `None` for a scalar that is
    /// not a valid key.
    pub fn p256(scalar: &[u8; 32]) -> Option<Self> {
        let key = p256::ecdsa::SigningKey::from_slice(scalar).ok()?;
        let public = PublicKey::P256(*key.verifying_key());
        Some(Self::P256 { key, public })
    }

    /// The public half.
    pub fn public_key(&self) -> &PublicKey {
        match self {
            Self::Ed25519 { public, .. } | Self::P256 { public, .. } => public,
        }
    }

    /// Sign now (a local key never waits).
    pub fn sign_now(&self, message: &[u8]) -> Result<Vec<u8>, CoseError> {
        match self {
            Self::Ed25519 { key, .. } => Ok(key.sign(message).to_bytes().to_vec()),
            Self::P256 { key, .. } => {
                let sig: p256::ecdsa::Signature = key
                    .sign_prehash(&Sha256::digest(message))
                    .map_err(|_| CoseError::BadSignature)?;
                Ok(sig.to_bytes().to_vec())
            }
        }
    }
}

impl CoseSigner for LocalKey {
    fn public_key(&self) -> &PublicKey {
        LocalKey::public_key(self)
    }

    fn sign<'a>(&'a self, message: &'a [u8]) -> SignFuture<'a> {
        let out = self.sign_now(message);
        Box::pin(std::future::ready(out))
    }
}

/// The value of a future that is already complete, without an executor:
/// `None` when it is still pending. For the futures of [`LocalKey`], which
/// are always complete; a backend signer's future is awaited instead.
pub fn ready<F: Future>(fut: F) -> Option<F::Output> {
    let mut fut = std::pin::pin!(fut);
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    match fut.as_mut().poll(&mut cx) {
        std::task::Poll::Ready(v) => Some(v),
        std::task::Poll::Pending => None,
    }
}

/// The low-S form of an ES256 signature (`r || s` with `s <= n/2`): ECDSA
/// admits two signatures per nonce, and a backend may return either. One
/// form keeps a statement's bytes a function of its content and key.
pub fn normalize_es256(sig: &[u8]) -> Result<Vec<u8>, CoseError> {
    let s = p256::ecdsa::Signature::from_slice(sig).map_err(|_| CoseError::BadSignature)?;
    Ok(s.normalize_s().to_bytes().to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kids_are_one_normal_form_per_algorithm() {
        let ed = LocalKey::ed25519(&[7u8; 32]);
        let p = LocalKey::p256(&[9u8; 32]).unwrap();
        let ed_kid = ed.public_key().kid();
        let p_kid = p.public_key().kid();
        assert_eq!(ed_kid.len(), 32);
        assert_eq!(p_kid.len(), P256_KID_LEN);
        assert_eq!(
            PublicKey::from_kid(alg::EDDSA, &ed_kid).unwrap(),
            *ed.public_key()
        );
        assert_eq!(
            PublicKey::from_kid(alg::ES256, &p_kid).unwrap(),
            *p.public_key()
        );
        // The header's algorithm decides; a kid of the other form is refused.
        assert!(matches!(
            PublicKey::from_kid(alg::ES256, &ed_kid),
            Err(CoseError::BadKid)
        ));
        assert!(matches!(
            PublicKey::from_kid(alg::EDDSA, &p_kid),
            Err(CoseError::BadKid)
        ));
        // Another spelling of the same P-256 key (compressed SEC1) is no kid.
        let PublicKey::P256(vk) = p.public_key() else {
            unreachable!()
        };
        let compressed = vk.to_sec1_point(true);
        assert!(PublicKey::from_kid(alg::ES256, compressed.as_bytes()).is_err());
        // Unknown algorithms are refused, never guessed.
        assert!(matches!(
            PublicKey::from_kid(alg::ES384, &p_kid),
            Err(CoseError::UnsupportedAlg(-35))
        ));
        // A point off the curve is no kid.
        let mut bad = p_kid.clone();
        bad[60] ^= 0x01;
        assert!(PublicKey::from_kid(alg::ES256, &bad).is_err());
    }

    #[test]
    fn signatures_verify_under_their_own_key_only() {
        for k in [
            LocalKey::ed25519(&[7u8; 32]),
            LocalKey::p256(&[9u8; 32]).unwrap(),
        ] {
            let sig = ready(k.sign(b"m")).unwrap().unwrap();
            assert_eq!(sig.len(), 64);
            k.public_key().verify(b"m", &sig).unwrap();
            assert!(k.public_key().verify(b"n", &sig).is_err());
        }
    }

    #[test]
    fn jwks_carry_the_rfc_members() {
        let p = LocalKey::p256(&[9u8; 32]).unwrap();
        let m: std::collections::BTreeMap<_, _> =
            p.public_key().jwk_members().into_iter().collect();
        assert_eq!(m["kty"], "EC");
        assert_eq!(m["crv"], "P-256");
        assert_eq!(m["alg"], "ES256");
        assert_eq!(m["x"].len(), 43);
        assert_eq!(m["y"].len(), 43);
        let e = LocalKey::ed25519(&[7u8; 32]);
        let m: std::collections::BTreeMap<_, _> =
            e.public_key().jwk_members().into_iter().collect();
        assert_eq!(m["kty"], "OKP");
        assert_eq!(m["alg"], "EdDSA");
        assert_eq!(m["x"].len(), 43);
    }

    #[test]
    fn base64url_matches_rfc4648_vectors() {
        assert_eq!(base64url(b""), "");
        assert_eq!(base64url(b"f"), "Zg");
        assert_eq!(base64url(b"fo"), "Zm8");
        assert_eq!(base64url(b"foo"), "Zm9v");
        assert_eq!(base64url(b"foob"), "Zm9vYg");
        assert_eq!(base64url(&[0xfb, 0xff]), "-_8");
    }
}
