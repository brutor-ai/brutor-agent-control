// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Envelope encryption of stored values, format `bk1`.
//!
//! Each value gets a fresh 256-bit data key. The value is sealed under the
//! data key with AES-256-GCM, and the data key is sealed under the purpose's
//! key-encryption key of the encrypting version. The envelope names that
//! version's key id and the purpose in clear, so a reader picks the right
//! version (several are in use during a rotation) and a value sealed for one
//! purpose is never opened as another.
//!
//! Text form: `bk1.` followed by the unpadded base64url of
//!
//! ```text
//! purpose (u8) | kid length (u8) | kid (ASCII) |
//! wrapped data key length (u16, big-endian) | wrapped data key |
//! nonce (12) | ciphertext | tag (16)
//! ```
//!
//! where the wrapped data key is `nonce (12) | AES-256-GCM(KEK, data key) |
//! tag (16)`. With `H` = `"bk1" | purpose | kid length | kid`, the wrap binds
//! `info("dek", H)` and the value binds `info("value", H, context)`: the
//! caller's context (a table, column and row) is authenticated, never stored.
//! A value moved to another row, or a key id rewritten to another version,
//! does not open.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use crate::KeyringError;
use crate::crypto::{self, GCM_NONCE_LEN, TAG_LEN};
use crate::keyring::Keyring;
use crate::purpose::Purpose;
use crate::secret::{SecretBytes, SecretKey};

/// The prefix of every envelope.
pub const PREFIX: &str = "bk1.";
const MAGIC: &[u8] = b"bk1";
/// The length of a data key wrapped by the keyring.
const WRAPPED_DEK_LEN: usize = GCM_NONCE_LEN + 32 + TAG_LEN;
/// The longest value an envelope holds (1 MiB).
pub const MAX_PLAINTEXT: usize = 1 << 20;

/// What an envelope says about itself, read without a key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnvelopeHeader {
    /// The purpose it was sealed for.
    pub purpose: Purpose,
    /// The key id of the version that sealed it.
    pub kid: String,
}

struct Parsed<'a> {
    header: EnvelopeHeader,
    h: &'a [u8],
    wrapped_dek: &'a [u8],
    sealed_value: &'a [u8],
}

fn parse(body: &[u8]) -> Option<Parsed<'_>> {
    let purpose = Purpose::from_code(*body.first()?)?;
    let kid_len = *body.get(1)? as usize;
    let kid_end = 2 + kid_len;
    let kid = std::str::from_utf8(body.get(2..kid_end)?).ok()?;
    if !crate::document::valid_kid(kid) {
        return None;
    }
    let len_bytes: [u8; 2] = body.get(kid_end..kid_end + 2)?.try_into().ok()?;
    let wrapped_len = u16::from_be_bytes(len_bytes) as usize;
    if wrapped_len != WRAPPED_DEK_LEN {
        return None;
    }
    let dek_start = kid_end + 2;
    let wrapped_dek = body.get(dek_start..dek_start + wrapped_len)?;
    let sealed_value = body.get(dek_start + wrapped_len..)?;
    if sealed_value.len() < GCM_NONCE_LEN + TAG_LEN {
        return None;
    }
    Some(Parsed {
        header: EnvelopeHeader {
            purpose,
            kid: kid.to_owned(),
        },
        h: &body[..kid_end],
        wrapped_dek,
        sealed_value,
    })
}

fn decode(token: &str) -> Option<Vec<u8>> {
    let rest = token.strip_prefix(PREFIX)?;
    URL_SAFE_NO_PAD.decode(rest.as_bytes()).ok()
}

fn header_aad(h: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(MAGIC.len() + h.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(h);
    out
}

/// The header of `token`, if it is structurally an envelope. Says nothing
/// about whether it opens.
pub fn header(token: &str) -> Option<EnvelopeHeader> {
    let body = decode(token)?;
    parse(&body).map(|p| p.header)
}

/// Whether `token` is structurally an envelope.
pub fn is_envelope(token: &str) -> bool {
    header(token).is_some()
}

/// The random parts of one envelope.
#[doc(hidden)]
pub struct EnvelopeRandomness {
    /// The data key.
    pub dek: SecretKey,
    /// The nonce of the data key's wrap.
    pub wrap_nonce: [u8; GCM_NONCE_LEN],
    /// The nonce of the value.
    pub value_nonce: [u8; GCM_NONCE_LEN],
}

/// Seal `plaintext` for `purpose` under the encrypting version at `now`,
/// binding `context`.
pub fn seal(
    keyring: &Keyring,
    purpose: Purpose,
    context: &[u8],
    plaintext: &[u8],
    now: i64,
) -> Result<String, KeyringError> {
    let mut wrap_nonce = [0u8; GCM_NONCE_LEN];
    let mut value_nonce = [0u8; GCM_NONCE_LEN];
    crate::secret::fill_random(&mut wrap_nonce)?;
    crate::secret::fill_random(&mut value_nonce)?;
    let randomness = EnvelopeRandomness {
        dek: SecretKey::generate()?,
        wrap_nonce,
        value_nonce,
    };
    seal_deterministic(keyring, purpose, context, plaintext, now, &randomness)
}

/// Seal with given random parts. Only [`seal`] and the published test
/// vectors call it: a nonce reused under a data key breaks AES-GCM.
#[doc(hidden)]
pub fn seal_deterministic(
    keyring: &Keyring,
    purpose: Purpose,
    context: &[u8],
    plaintext: &[u8],
    now: i64,
    randomness: &EnvelopeRandomness,
) -> Result<String, KeyringError> {
    if plaintext.len() > MAX_PLAINTEXT {
        return Err(KeyringError::Invalid(format!(
            "a sealed value is at most {MAX_PLAINTEXT} bytes"
        )));
    }
    let version = keyring.encrypting(now);
    let kek = Keyring::sealing_kek(version, purpose)?;
    let kid = version.kid().as_bytes();
    let mut h = Vec::with_capacity(2 + kid.len());
    h.push(purpose.code());
    h.push(kid.len() as u8);
    h.extend_from_slice(kid);
    let aad = header_aad(&h);
    let wrapped = crypto::seal_with_nonce(
        &kek,
        randomness.wrap_nonce,
        &crypto::info(&[b"dek", &aad]),
        randomness.dek.expose(),
    )?;
    let sealed = crypto::seal_with_nonce(
        &randomness.dek,
        randomness.value_nonce,
        &crypto::info(&[b"value", &aad, context]),
        plaintext,
    )?;
    let mut body = h;
    body.extend_from_slice(&(wrapped.len() as u16).to_be_bytes());
    body.extend_from_slice(&wrapped);
    body.extend_from_slice(&sealed);
    Ok(format!("{PREFIX}{}", URL_SAFE_NO_PAD.encode(body)))
}

/// Open `token`, sealed for `purpose` with `context`. Refused, each by its
/// own error: not an envelope, another purpose, a key id the keyring does
/// not know, a retired key id, and a value that does not authenticate
/// (another context, altered bytes, a key id rewritten).
pub fn open(
    keyring: &Keyring,
    purpose: Purpose,
    context: &[u8],
    token: &str,
) -> Result<SecretBytes, KeyringError> {
    let body = decode(token).ok_or_else(|| KeyringError::Malformed("not a bk1 envelope".into()))?;
    let parsed =
        parse(&body).ok_or_else(|| KeyringError::Malformed("not a bk1 envelope".into()))?;
    if parsed.header.purpose != purpose {
        return Err(KeyringError::WrongPurpose(format!(
            "the value was sealed for {}, not {purpose}",
            parsed.header.purpose
        )));
    }
    let version = keyring.decrypting(&parsed.header.kid)?;
    let kek = Keyring::sealing_kek(version, purpose)?;
    let aad = header_aad(parsed.h);
    let not_opened = || KeyringError::NotOpened(parsed.header.kid.clone());
    let dek = crypto::open(&kek, &crypto::info(&[b"dek", &aad]), parsed.wrapped_dek)?
        .ok_or_else(not_opened)?;
    let dek = SecretKey::from_slice(&dek).map_err(|_| not_opened())?;
    crypto::open(
        &dek,
        &crypto::info(&[b"value", &aad, context]),
        parsed.sealed_value,
    )?
    .ok_or_else(not_opened)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::local::LocalBackend;

    fn ring() -> Keyring {
        Keyring::bootstrap(&LocalBackend::new(&[9u8; 32]).unwrap()).unwrap()
    }

    #[test]
    fn a_value_round_trips_and_names_its_key_id() {
        let ring = ring();
        let token = seal(&ring, Purpose::AtRest, b"t.c:1", b"secret", 0).unwrap();
        assert!(token.starts_with(PREFIX));
        let h = header(&token).unwrap();
        assert_eq!(h.purpose, Purpose::AtRest);
        assert_eq!(h.kid, ring.encrypting_kid(0));
        assert_eq!(
            open(&ring, Purpose::AtRest, b"t.c:1", &token)
                .unwrap()
                .as_slice(),
            b"secret"
        );
    }

    #[test]
    fn two_seals_of_one_value_differ() {
        let ring = ring();
        assert_ne!(
            seal(&ring, Purpose::AtRest, b"", b"same", 0).unwrap(),
            seal(&ring, Purpose::AtRest, b"", b"same", 0).unwrap()
        );
    }

    #[test]
    fn another_context_or_purpose_does_not_open() {
        let ring = ring();
        let token = seal(&ring, Purpose::AtRest, b"row-1", b"secret", 0).unwrap();
        assert!(matches!(
            open(&ring, Purpose::AtRest, b"row-2", &token),
            Err(KeyringError::NotOpened(_))
        ));
        assert!(matches!(
            open(&ring, Purpose::TokenSigningKey, b"row-1", &token),
            Err(KeyringError::WrongPurpose(_))
        ));
    }

    #[test]
    fn a_derive_purpose_never_seals() {
        assert!(matches!(
            seal(&ring(), Purpose::FactHmac, b"", b"x", 0),
            Err(KeyringError::WrongPurpose(_))
        ));
    }

    #[test]
    fn every_altered_byte_is_refused() {
        let ring = ring();
        let token = seal(&ring, Purpose::AtRest, b"", b"secret value", 0).unwrap();
        let body = decode(&token).unwrap();
        for i in 0..body.len() {
            let mut altered = body.clone();
            altered[i] ^= 0x01;
            let t = format!("{PREFIX}{}", URL_SAFE_NO_PAD.encode(&altered));
            assert!(open(&ring, Purpose::AtRest, b"", &t).is_err(), "byte {i}");
        }
    }

    #[test]
    fn a_rewritten_key_id_is_refused() {
        let ring = ring();
        let token = seal(&ring, Purpose::AtRest, b"", b"secret", 0).unwrap();
        let mut body = decode(&token).unwrap();
        // The kid's last character, to another valid one.
        let i = 2 + body[1] as usize - 1;
        body[i] = if body[i] == b'a' { b'b' } else { b'a' };
        let t = format!("{PREFIX}{}", URL_SAFE_NO_PAD.encode(&body));
        assert!(matches!(
            open(&ring, Purpose::AtRest, b"", &t),
            Err(KeyringError::UnknownKid(_))
        ));
    }

    #[test]
    fn what_is_not_an_envelope_is_recognised_without_a_key() {
        for s in [
            "",
            "bk1.",
            "bk1.AAAA",
            "gAAAAABk",
            "sk-live-abc",
            "bk2.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        ] {
            assert!(!is_envelope(s), "{s}");
        }
        assert!(is_envelope(
            &seal(&ring(), Purpose::AtRest, b"", b"x", 0).unwrap()
        ));
    }

    #[test]
    fn an_oversized_value_is_refused() {
        assert!(
            seal(
                &ring(),
                Purpose::AtRest,
                b"",
                &vec![0u8; MAX_PLAINTEXT + 1],
                0
            )
            .is_err()
        );
    }
}
