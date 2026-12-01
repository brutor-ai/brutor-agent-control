# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The local key backend: the key-encryption key comes from the installation's
master secret (`ENCRYPTION_KEY`), held by the process.

Each wrap draws a fresh 32-byte salt and derives its own key from the master
secret with HKDF-SHA256, then seals the root with AES-256-GCM:
`0x01 || salt || nonce || ciphertext || tag`. The key reference is a
fingerprint of the master secret, so a root wrapped under another master
secret is refused by name.

The backend also derives the **bootstrap version**: the one version an
installation has before its key table holds any. It is derived from the
master secret alone, so every component with the same master derives the
same version.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from app.services.keyring import crypto
from app.services.keyring.document import BOOTSTRAP_KID_PREFIX, MAX_KID_LEN
from app.services.keyring.backend import WrappedKey
from app.services.keyring.errors import BackendError, Invalid

LOCAL = "local"
#: The shortest master secret, in bytes (the core refuses a shorter one).
MIN_MASTER_LEN = 32
_BLOB_VERSION = 1
_SALT_LEN = 32
_BOOTSTRAP_SALT = b"brutor-keyring/v1/bootstrap"


@dataclass(frozen=True)
class BootstrapVersion:
    kid: str
    salt: bytes
    root: bytes = field(repr=False)


#: The hex digits of the master's fingerprint in the bootstrap key id: as many
#: as fill it to `MAX_KID_LEN`, the longest key id.
_BOOTSTRAP_KID_HEX = MAX_KID_LEN - len(BOOTSTRAP_KID_PREFIX)


def _hex16(raw: bytes) -> str:
    return raw[:8].hex()


def _bootstrap_kid(kid_bytes: bytes) -> str:
    """The bootstrap version's key id for its derived id bytes: the one place
    it is spelled."""
    return BOOTSTRAP_KID_PREFIX + _hex16(kid_bytes)[:_BOOTSTRAP_KID_HEX]


class LocalBackend:
    """The local backend of one master secret."""

    name = LOCAL

    def __init__(self, master: bytes):
        if not master:
            raise Invalid("the local key backend's master secret is empty")
        self._master = bytes(master)
        self.key_ref = f"{LOCAL}:{_hex16(crypto.hkdf(_BOOTSTRAP_SALT, self._master, [b'local-key-ref']))}"

    def __repr__(self) -> str:
        return f"LocalBackend(key_ref={self.key_ref!r})"

    def default_key_ref(self) -> str:
        return self.key_ref

    def bootstrap_version(self) -> BootstrapVersion:
        kid_bytes = crypto.hkdf(_BOOTSTRAP_SALT, self._master, [b"bootstrap-kid"])
        return BootstrapVersion(
            kid=_bootstrap_kid(kid_bytes),
            salt=crypto.hkdf(_BOOTSTRAP_SALT, self._master, [b"bootstrap-salt"]),
            root=crypto.hkdf(_BOOTSTRAP_SALT, self._master, [b"bootstrap-root"]),
        )

    def health(self):
        from app.services.keyring.providers._common import PROCESS, checked

        return checked(self, self.key_ref, PROCESS, [],
                       "the key-encryption key is derived from ENCRYPTION_KEY in this process")

    def bootstrap(self, key_ref: str) -> BootstrapVersion:
        self._check_ref(key_ref)
        return self.bootstrap_version()

    def _check_ref(self, key_ref: str) -> None:
        if key_ref != self.key_ref:
            raise BackendError(
                LOCAL, key_ref,
                f"it was wrapped under another master secret (this process holds {self.key_ref})",
            )

    def _kek(self, salt: bytes) -> bytes:
        return crypto.hkdf(salt, self._master, [b"local-kek"])

    def wrap_deterministic(self, salt: bytes, nonce: bytes, plaintext: bytes, aad: bytes) -> WrappedKey:
        """Wrap with a given salt and nonce (the published vectors only)."""
        sealed = crypto.seal_with_nonce(self._kek(salt), nonce, aad, plaintext)
        return WrappedKey(LOCAL, self.key_ref, bytes([_BLOB_VERSION]) + salt + sealed)

    def wrap(self, key_ref: str, plaintext: bytes, aad: bytes) -> WrappedKey:
        self._check_ref(key_ref)
        salt = crypto.random_bytes(_SALT_LEN)
        sealed = crypto.seal(self._kek(salt), aad, plaintext)
        return WrappedKey(LOCAL, self.key_ref, bytes([_BLOB_VERSION]) + salt + sealed)

    def unwrap(self, wrapped: WrappedKey, aad: bytes) -> bytes:
        if wrapped.backend != LOCAL:
            raise BackendError(LOCAL, wrapped.key_ref, f"it names the backend {wrapped.backend}")
        self._check_ref(wrapped.key_ref)
        blob = wrapped.blob
        if len(blob) < 1 + _SALT_LEN or blob[0] != _BLOB_VERSION:
            raise BackendError(LOCAL, wrapped.key_ref, "the wrapped key is not a local backend blob")
        plain = crypto.open_(self._kek(blob[1:1 + _SALT_LEN]), aad, blob[1 + _SALT_LEN:])
        if plain is None:
            raise BackendError(
                LOCAL, wrapped.key_ref,
                "the wrapped key does not authenticate (altered, or bound to another key id)",
            )
        return plain
