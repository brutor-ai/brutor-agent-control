// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Key material that is wiped when it is dropped and never printed.

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::KeyringError;

/// The length of every symmetric key the keyring holds or derives.
pub const KEY_LEN: usize = 32;

/// A 256-bit secret key. Zeroed on drop; its `Debug` prints no byte of it.
#[derive(Clone, Zeroize, ZeroizeOnDrop, PartialEq, Eq)]
pub struct SecretKey([u8; KEY_LEN]);

impl SecretKey {
    /// Wrap `bytes` (the caller's copy should be zeroed by the caller).
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }

    /// A key from a slice that must be exactly [`KEY_LEN`] bytes.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, KeyringError> {
        let array: [u8; KEY_LEN] = bytes
            .try_into()
            .map_err(|_| KeyringError::Invalid(format!("a key is {KEY_LEN} bytes")))?;
        Ok(Self(array))
    }

    /// A fresh key from the operating system's random source.
    pub fn generate() -> Result<Self, KeyringError> {
        let mut bytes = [0u8; KEY_LEN];
        fill_random(&mut bytes)?;
        let key = Self(bytes);
        bytes.zeroize();
        Ok(key)
    }

    /// The key's bytes, for a cryptographic primitive.
    pub fn expose(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

impl std::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretKey(..)")
    }
}

/// Secret bytes of any length (an unwrapped key, a decrypted value).
pub type SecretBytes = Zeroizing<Vec<u8>>;

/// Fill `out` from the operating system's random source.
pub fn fill_random(out: &mut [u8]) -> Result<(), KeyringError> {
    SystemRandom::new()
        .fill(out)
        .map_err(|_| KeyringError::Crypto("the system random source failed".into()))
}

/// `n` random bytes.
pub fn random_bytes(n: usize) -> Result<Vec<u8>, KeyringError> {
    let mut out = vec![0u8; n];
    fill_random(&mut out)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_never_prints_its_bytes() {
        let key = SecretKey::from_bytes([0x41; KEY_LEN]);
        let shown = format!("{key:?}");
        assert_eq!(shown, "SecretKey(..)");
        assert!(!shown.contains("65") && !shown.contains('A'));
    }

    #[test]
    fn generated_keys_differ() {
        assert_ne!(
            SecretKey::generate().unwrap(),
            SecretKey::generate().unwrap()
        );
    }

    #[test]
    fn a_key_of_the_wrong_length_is_refused() {
        assert!(SecretKey::from_slice(&[0u8; 31]).is_err());
        assert!(SecretKey::from_slice(&[0u8; 33]).is_err());
        assert!(SecretKey::from_slice(&[0u8; 32]).is_ok());
    }
}
