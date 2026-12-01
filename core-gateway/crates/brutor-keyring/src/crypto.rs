// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The primitives: HKDF-SHA256 (RFC 5869), AES-256-GCM and HMAC-SHA256,
//! all from aws-lc-rs. Every derivation's `info` starts with the keyring's
//! domain and names what the key is for, length-prefixed, so no two
//! derivations can produce the same input.

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use aws_lc_rs::hkdf::{HKDF_SHA256, KeyType, Salt};
use aws_lc_rs::hmac;

use crate::KeyringError;
use crate::secret::{KEY_LEN, SecretBytes, SecretKey, fill_random};

/// The first part of every derivation's `info`.
pub(crate) const DOMAIN: &[u8] = b"brutor-keyring/v1";

/// The length of an AES-GCM tag.
pub(crate) const TAG_LEN: usize = 16;
/// The length of an AES-GCM nonce.
pub(crate) const GCM_NONCE_LEN: usize = NONCE_LEN;

struct Len(usize);

impl KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

/// `info` for a derivation: the domain, then each part with a 4-byte
/// big-endian length before it.
pub(crate) fn info(parts: &[&[u8]]) -> Vec<u8> {
    let mut out =
        Vec::with_capacity(DOMAIN.len() + parts.iter().map(|p| p.len() + 4).sum::<usize>());
    out.extend_from_slice(DOMAIN);
    for part in parts {
        out.extend_from_slice(&(part.len() as u32).to_be_bytes());
        out.extend_from_slice(part);
    }
    out
}

/// HKDF-SHA256: extract with `salt` from `ikm`, expand to a 256-bit key for
/// `info_parts`.
pub(crate) fn hkdf(
    salt: &[u8],
    ikm: &[u8],
    info_parts: &[&[u8]],
) -> Result<SecretKey, KeyringError> {
    let info = info(info_parts);
    let info_slices: [&[u8]; 1] = [&info];
    let prk = Salt::new(HKDF_SHA256, salt).extract(ikm);
    let okm = prk
        .expand(&info_slices, Len(KEY_LEN))
        .map_err(|_| KeyringError::Crypto("HKDF expand failed".into()))?;
    let mut out = [0u8; KEY_LEN];
    okm.fill(&mut out)
        .map_err(|_| KeyringError::Crypto("HKDF expand failed".into()))?;
    let key = SecretKey::from_bytes(out);
    zeroize::Zeroize::zeroize(&mut out);
    Ok(key)
}

fn aead_key(key: &SecretKey) -> Result<LessSafeKey, KeyringError> {
    UnboundKey::new(&AES_256_GCM, key.expose())
        .map(LessSafeKey::new)
        .map_err(|_| KeyringError::Crypto("AES-256-GCM key setup failed".into()))
}

/// AES-256-GCM with a fresh random nonce: `nonce || ciphertext || tag`.
pub(crate) fn seal(key: &SecretKey, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, KeyringError> {
    let mut nonce = [0u8; GCM_NONCE_LEN];
    fill_random(&mut nonce)?;
    seal_with_nonce(key, nonce, aad, plaintext)
}

/// AES-256-GCM with the given nonce (deterministic test vectors only use a
/// fixed one): `nonce || ciphertext || tag`.
pub(crate) fn seal_with_nonce(
    key: &SecretKey,
    nonce: [u8; GCM_NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, KeyringError> {
    let sealing = aead_key(key)?;
    let mut in_out = plaintext.to_vec();
    sealing
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(aad),
            &mut in_out,
        )
        .map_err(|_| KeyringError::Crypto("AES-256-GCM seal failed".into()))?;
    let mut out = Vec::with_capacity(GCM_NONCE_LEN + in_out.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&in_out);
    zeroize::Zeroize::zeroize(&mut in_out);
    Ok(out)
}

/// Open `nonce || ciphertext || tag`. `None` when it does not authenticate
/// (another key, another `aad`, altered bytes): the caller names why.
pub(crate) fn open(
    key: &SecretKey,
    aad: &[u8],
    sealed: &[u8],
) -> Result<Option<SecretBytes>, KeyringError> {
    if sealed.len() < GCM_NONCE_LEN + TAG_LEN {
        return Ok(None);
    }
    let (nonce, body) = sealed.split_at(GCM_NONCE_LEN);
    let nonce = Nonce::try_assume_unique_for_key(nonce)
        .map_err(|_| KeyringError::Crypto("AES-256-GCM nonce".into()))?;
    let opening = aead_key(key)?;
    let mut in_out = SecretBytes::new(body.to_vec());
    match opening.open_in_place(nonce, Aad::from(aad), &mut in_out) {
        Ok(plain) => {
            let len = plain.len();
            in_out.truncate(len);
            Ok(Some(in_out))
        }
        Err(_) => Ok(None),
    }
}

/// HMAC-SHA256 of `data` under `key`.
pub(crate) fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let key = hmac::Key::new(hmac::HMAC_SHA256, key);
    let tag = hmac::sign(&key, data);
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

/// SHA-256 of `data`.
pub(crate) fn sha256(data: &[u8]) -> [u8; 32] {
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, data);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

/// Constant-time equality.
pub(crate) fn equal(a: &[u8], b: &[u8]) -> bool {
    aws_lc_rs::constant_time::verify_slices_are_equal(a, b).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 5869 test case 1, through the same extract-and-expand the keyring
    /// uses (with the raw `info`, not the keyring's framing).
    #[test]
    fn hkdf_matches_the_published_test_case_1() {
        let ikm = [0x0bu8; 22];
        let salt: Vec<u8> = (0x00u8..=0x0c).collect();
        let info: Vec<u8> = (0xf0u8..=0xf9).collect();
        let prk = Salt::new(HKDF_SHA256, &salt).extract(&ikm);
        let info_slices: [&[u8]; 1] = [&info];
        let okm = prk.expand(&info_slices, Len(42)).unwrap();
        let mut out = [0u8; 42];
        okm.fill(&mut out).unwrap();
        let expected =
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865";
        let hex: String = out.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, expected);
    }

    #[test]
    fn info_is_length_prefixed_so_parts_cannot_shift() {
        assert_ne!(info(&[b"ab", b"c"]), info(&[b"a", b"bc"]));
        assert_ne!(info(&[b"abc"]), info(&[b"abc", b""]));
    }

    #[test]
    fn aead_round_trips_and_binds_its_aad() {
        let key = SecretKey::generate().unwrap();
        let sealed = seal(&key, b"aad", b"hello").unwrap();
        assert_eq!(
            open(&key, b"aad", &sealed).unwrap().unwrap().as_slice(),
            b"hello"
        );
        assert!(open(&key, b"other", &sealed).unwrap().is_none());
        let mut altered = sealed.clone();
        *altered.last_mut().unwrap() ^= 1;
        assert!(open(&key, b"aad", &altered).unwrap().is_none());
        let other = SecretKey::generate().unwrap();
        assert!(open(&other, b"aad", &sealed).unwrap().is_none());
        assert!(open(&key, b"aad", &sealed[..20]).unwrap().is_none());
    }
}
