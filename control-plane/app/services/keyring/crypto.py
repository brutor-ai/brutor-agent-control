# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The keyring's primitives: HKDF-SHA256 (RFC 5869), AES-256-GCM and
HMAC-SHA256, the same as the core's `brutor-keyring` crate.

Every derivation's `info` starts with the keyring's domain and names what
the key is for, each part length-prefixed, so no two derivations can produce
the same input. AES-GCM is pycryptodome's; HKDF and HMAC are the standard
library's.
"""

from __future__ import annotations

import hashlib
import hmac
import os
from typing import Iterable, Optional

from Crypto.Cipher import AES

#: The first part of every derivation's `info`.
DOMAIN = b"brutor-keyring/v1"
#: The length of every key the keyring holds or derives.
KEY_LEN = 32
#: The length of an AES-GCM nonce and of its tag.
GCM_NONCE_LEN = 12
TAG_LEN = 16


def info(parts: Iterable[bytes]) -> bytes:
    """The domain, then each part with a 4-byte big-endian length before it."""
    out = bytearray(DOMAIN)
    for part in parts:
        out += len(part).to_bytes(4, "big")
        out += part
    return bytes(out)


def hkdf(salt: bytes, ikm: bytes, info_parts: Iterable[bytes]) -> bytes:
    """HKDF-SHA256: extract with `salt` from `ikm`, expand to a 256-bit key
    for `info(info_parts)`. One block of output is the whole key."""
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    return hmac.new(prk, info(info_parts) + b"\x01", hashlib.sha256).digest()


def random_bytes(n: int) -> bytes:
    """`n` bytes from the operating system's random source."""
    return os.urandom(n)


def seal_with_nonce(key: bytes, nonce: bytes, aad: bytes, plaintext: bytes) -> bytes:
    """AES-256-GCM with the given nonce: `nonce || ciphertext || tag`."""
    if len(key) != KEY_LEN or len(nonce) != GCM_NONCE_LEN:
        raise ValueError("AES-256-GCM takes a 32-byte key and a 12-byte nonce")
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce, mac_len=TAG_LEN)
    cipher.update(aad)
    body, tag = cipher.encrypt_and_digest(plaintext)
    return nonce + body + tag


def seal(key: bytes, aad: bytes, plaintext: bytes) -> bytes:
    """AES-256-GCM with a fresh random nonce."""
    return seal_with_nonce(key, random_bytes(GCM_NONCE_LEN), aad, plaintext)


def open_(key: bytes, aad: bytes, sealed: bytes) -> Optional[bytes]:
    """Open `nonce || ciphertext || tag`. None when it does not authenticate
    (another key, another `aad`, altered bytes): the caller says why."""
    if len(sealed) < GCM_NONCE_LEN + TAG_LEN or len(key) != KEY_LEN:
        return None
    nonce, body, tag = sealed[:GCM_NONCE_LEN], sealed[GCM_NONCE_LEN:-TAG_LEN], sealed[-TAG_LEN:]
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce, mac_len=TAG_LEN)
    cipher.update(aad)
    try:
        return cipher.decrypt_and_verify(body, tag)
    except ValueError:
        return None


def hmac_sha256(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()


def equal(a: bytes, b: bytes) -> bool:
    """Constant-time equality."""
    return hmac.compare_digest(a, b)
