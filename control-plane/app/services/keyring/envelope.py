# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Envelope encryption of stored values, format `bk1`: the core's
(`crates/brutor-keyring/src/envelope.rs`), byte for byte.

Each value gets a fresh 256-bit data key. The value is sealed under the data
key with AES-256-GCM, and the data key under the purpose's key-encryption key
of the encrypting version. Text form: `bk1.` followed by the unpadded
base64url of

    purpose (u8) | kid length (u8) | kid (ASCII) |
    wrapped data key length (u16, big-endian) | wrapped data key |
    nonce (12) | ciphertext | tag (16)

where the wrapped data key is `nonce (12) | AES-256-GCM(KEK, data key) | tag
(16)`. With `H` = `"bk1" | purpose | kid length | kid`, the wrap binds
`info("dek", H)` and the value binds `info("value", H, context)`: the
caller's context (the row the value is stored in) is authenticated, never
stored. A value moved to another row, or a key id rewritten, does not open.
"""

from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass, field
from typing import Optional

from app.services.keyring import crypto
from app.services.keyring.document import valid_kid
from app.services.keyring.errors import Invalid, Malformed, NotOpened, WrongPurpose
from app.services.keyring.keyring import Keyring
from app.services.keyring.purpose import Purpose

PREFIX = "bk1."
_MAGIC = b"bk1"
_WRAPPED_DEK_LEN = crypto.GCM_NONCE_LEN + 32 + crypto.TAG_LEN
#: The longest value an envelope holds (1 MiB).
MAX_PLAINTEXT = 1 << 20

__all__ = [
    "PREFIX", "MAX_PLAINTEXT", "EnvelopeHeader", "EnvelopeRandomness", "header", "is_envelope",
    "seal", "seal_deterministic", "open_", "NotOpened",
]


@dataclass(frozen=True)
class EnvelopeHeader:
    """What an envelope says about itself, read without a key."""

    purpose: Purpose
    kid: str


@dataclass(frozen=True)
class EnvelopeRandomness:
    """The random parts of one envelope."""

    dek: bytes = field(repr=False)
    wrap_nonce: bytes = field(repr=False)
    value_nonce: bytes = field(repr=False)


@dataclass(frozen=True)
class _Parsed:
    header: EnvelopeHeader
    h: bytes
    wrapped_dek: bytes
    sealed_value: bytes


def _b64url_decode(text: str) -> Optional[bytes]:
    # Unpadded base64url only, as the core's URL_SAFE_NO_PAD decoder: no
    # `=`, no other alphabet, and no length that is no encoding's.
    if "=" in text or len(text) % 4 == 1:
        return None
    try:
        return base64.b64decode(
            text.replace("-", "+").replace("_", "/") + "=" * (-len(text) % 4), validate=True
        )
    except (binascii.Error, ValueError):
        return None


def _canonical(text: str, raw: bytes) -> bool:
    # A decoder that accepts non-zero trailing bits would read two texts as
    # one value; the core's does not.
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") == text


def _parse(body: bytes) -> Optional[_Parsed]:
    if len(body) < 2:
        return None
    purpose = Purpose.from_code(body[0])
    if purpose is None:
        return None
    kid_end = 2 + body[1]
    try:
        kid = body[2:kid_end].decode("ascii")
    except UnicodeDecodeError:
        return None
    if len(body) < kid_end + 2 or not valid_kid(kid):
        return None
    wrapped_len = int.from_bytes(body[kid_end:kid_end + 2], "big")
    if wrapped_len != _WRAPPED_DEK_LEN:
        return None
    dek_start = kid_end + 2
    wrapped_dek = body[dek_start:dek_start + wrapped_len]
    sealed_value = body[dek_start + wrapped_len:]
    if len(wrapped_dek) != wrapped_len or len(sealed_value) < crypto.GCM_NONCE_LEN + crypto.TAG_LEN:
        return None
    return _Parsed(EnvelopeHeader(purpose, kid), body[:kid_end], wrapped_dek, sealed_value)


def _decode(token: object) -> Optional[bytes]:
    if not isinstance(token, str) or not token.startswith(PREFIX):
        return None
    rest = token[len(PREFIX):]
    raw = _b64url_decode(rest)
    if raw is None or not _canonical(rest, raw):
        return None
    return raw


def header(token: object) -> Optional[EnvelopeHeader]:
    """The header of `token`, if it is structurally an envelope. Says nothing
    about whether it opens."""
    body = _decode(token)
    parsed = _parse(body) if body is not None else None
    return parsed.header if parsed else None


def is_envelope(token: object) -> bool:
    return header(token) is not None


def seal(keyring: Keyring, purpose: Purpose, context: bytes, plaintext: bytes, now: int) -> str:
    """Seal `plaintext` for `purpose` under the encrypting version at `now`,
    binding `context`."""
    return seal_deterministic(
        keyring, purpose, context, plaintext, now,
        EnvelopeRandomness(
            dek=crypto.random_bytes(32),
            wrap_nonce=crypto.random_bytes(crypto.GCM_NONCE_LEN),
            value_nonce=crypto.random_bytes(crypto.GCM_NONCE_LEN),
        ),
    )


def seal_deterministic(keyring: Keyring, purpose: Purpose, context: bytes, plaintext: bytes, now: int,
                       randomness: EnvelopeRandomness) -> str:
    """Seal with given random parts. Only `seal` and the published vectors
    call it: a nonce reused under a data key breaks AES-GCM."""
    if len(plaintext) > MAX_PLAINTEXT:
        raise Invalid(f"a sealed value is at most {MAX_PLAINTEXT} bytes")
    version = keyring.encrypting(now)
    kek = Keyring.sealing_kek(version, purpose)
    kid = version.kid.encode("ascii")
    h = bytes([purpose.code, len(kid)]) + kid
    aad = _MAGIC + h
    wrapped = crypto.seal_with_nonce(kek, randomness.wrap_nonce, crypto.info([b"dek", aad]), randomness.dek)
    sealed = crypto.seal_with_nonce(randomness.dek, randomness.value_nonce,
                                    crypto.info([b"value", aad, context]), plaintext)
    body = h + len(wrapped).to_bytes(2, "big") + wrapped + sealed
    return PREFIX + base64.urlsafe_b64encode(body).rstrip(b"=").decode("ascii")


def open_(keyring: Keyring, purpose: Purpose, context: bytes, token: str) -> bytes:
    """Open `token`, sealed for `purpose` with `context`. Refused, each by its
    own error: not an envelope (`Malformed`), another purpose
    (`WrongPurpose`), an unknown or retired key id (`UnknownKid`,
    `RetiredKid`), a value that does not authenticate (`NotOpened`)."""
    body = _decode(token)
    parsed = _parse(body) if body is not None else None
    if parsed is None:
        raise Malformed("not a bk1 envelope")
    if parsed.header.purpose is not purpose:
        raise WrongPurpose(f"the value was sealed for {parsed.header.purpose}, not {purpose}")
    version = keyring.decrypting(parsed.header.kid)
    kek = Keyring.sealing_kek(version, purpose)
    aad = _MAGIC + parsed.h
    dek = crypto.open_(kek, crypto.info([b"dek", aad]), parsed.wrapped_dek)
    if dek is None or len(dek) != 32:
        raise NotOpened(parsed.header.kid)
    plain = crypto.open_(dek, crypto.info([b"value", aad, context]), parsed.sealed_value)
    if plain is None:
        raise NotOpened(parsed.header.kid)
    return plain
