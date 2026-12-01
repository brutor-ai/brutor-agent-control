# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Encryption Service
==================

Encryption of the secrets the control plane stores: provider keys, OAuth
tokens and client secrets, MCP server and registry tokens, second-factor
secrets, notification and export credentials, signing keys.

It seals with the installation keyring (`app/services/keyring/`), the same
keyring the core gateway holds, read from the same key table:

* **What it writes:** keyring envelopes (`bk1.`) and nothing else: a fresh
  data key per value, sealed under the purpose's key of the encrypting key
  version, whose key id the envelope names. A stored secret is sealed for
  the purpose `at-rest`, bound to the row it is stored in (`seal_row`: its
  table, column, primary key and tenant), so a value copied into another
  row, column or tenant's row does not open; a token signing key for
  `token-signing-key`, bound to its tenant and key id (`encrypt_for`).
* **What it reads:** envelopes under any version of the keyring that still
  decrypts (`staged`, `active`, `decrypt_only`), so values under the old
  and the new version both read during a rotation.
* **What it refuses:** anything else, each by name: a value under a key id
  the keyring does not know or has retired, sealed for another purpose or
  another row, altered, in a retired format (Fernet, `BAEv1:`), or not
  ciphertext at all. No reader returns a stored value as the secret.

# Telling ciphertext from clear text

`has_ciphertext_shape` decides whether a stored value is ciphertext, by its
shape and without a key, exactly as the gateway decides it. Code that must
not encrypt a value twice asks that, and never "does it decrypt?": a value
encrypted under another key does not decrypt, and is not clear text.
"""

from __future__ import annotations

import base64
import binascii
import os
import threading
import time
from typing import Dict, Optional

from app.core.logging_system import BrutorLogger
from app.env_vars import ENCRYPTION_KEY
from app.services.config_manager import ConfigManager
from app.services.keyring import audit, envelope
from app.services.keyring.context import Row
from app.services.keyring.errors import KeyringError, UnknownKid
from app.services.keyring.local import MIN_MASTER_LEN
from app.services.keyring.purpose import Purpose
from app.services.keyring.runtime import now, runtime

# The prefixes and layout of formats no component writes or reads. A value
# with one is ciphertext (never a clear-text secret), and is refused by name.
# Both are the gateway's too (`src/services/encryption.rs`).
RETIRED_ENVELOPE_PREFIX = "BAEv1:"
# Fernet: version 0x80, an 8-byte timestamp before 2106, a 16-byte IV, whole
# AES blocks and a 32-byte HMAC.
RETIRED_FERNET_VERSION = 0x80
RETIRED_FERNET_OVERHEAD = 57
RETIRED_FERNET_MIN_LEN = RETIRED_FERNET_OVERHEAD + 16

#: How long a refusal of one key id is audited once.
REFUSAL_REPORT_INTERVAL_SECS = 60
_REFUSALS: Dict[str, float] = {}
_REFUSALS_LOCK = threading.Lock()

_BASE64URL = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")


def _has_retired_fernet_layout(value: str) -> bool:
    body = value.rstrip("=")
    if len(value) - len(body) > 2 or not body or not set(body) <= _BASE64URL:
        return False
    try:
        raw = base64.b64decode(
            body.replace("-", "+").replace("_", "/") + "=" * (-len(body) % 4), validate=True
        )
    except (binascii.Error, ValueError):
        return False
    return (
        len(raw) >= RETIRED_FERNET_MIN_LEN
        and (len(raw) - RETIRED_FERNET_OVERHEAD) % 16 == 0
        and raw[0] == RETIRED_FERNET_VERSION
        and raw[1:5] == b"\x00\x00\x00\x00"
    )


def has_ciphertext_shape(value: object) -> bool:
    """Whether a stored value has the shape of ciphertext, as opposed to a
    clear-text secret. Decided without a key, as the gateway's
    `has_ciphertext_shape` decides it:

    * a keyring envelope: `bk1.` and a body that parses (purpose, key id,
      wrapped data key, sealed value); or
    * a value of a retired format: the `BAEv1:` prefix, or the whole layout
      of a Fernet token.

    A clear-text key that happened to have one of those whole layouts would
    be taken for ciphertext and refused where it is used: the safe side of
    that mistake.
    """
    if not isinstance(value, str) or not value:
        return False
    return (
        envelope.is_envelope(value)
        or value.startswith(RETIRED_ENVELOPE_PREFIX)
        or _has_retired_fernet_layout(value)
    )


def key_id(value: object) -> Optional[str]:
    """The key id an envelope is under; None for anything else."""
    h = envelope.header(value)
    return h.kid if h else None


class EncryptionService:
    """
    Seals and opens stored secrets with the installation keyring.

    `EncryptionService(config_manager).seal_row(row, plaintext)` gives a
    `bk1.` envelope bound to `row`; `open_row(row, stored)` gives the
    plaintext back, or raises `ValueError` for anything else, a value of
    another row included.
    """

    def __init__(
        self,
        config_manager: ConfigManager,
        logger: Optional[BrutorLogger] = None,
    ):
        self.logger = logger or BrutorLogger("encryption-service")

        key = config_manager.get_encryption_key()
        if not key or key.startswith("your-") or key == "change-this-key" or len(key.encode()) < MIN_MASTER_LEN:
            error_msg = (
                f"{ENCRYPTION_KEY.name} is not configured! "
                f"Set {ENCRYPTION_KEY.name} to at least {MIN_MASTER_LEN} characters. "
                "Generate one with: python -c \"from app.services.oauth.encryption_service "
                "import EncryptionService; print(EncryptionService.generate_key())\""
            )
            self.logger.error(error_msg)
            raise ValueError(error_msg)
        self._master = key.encode("utf-8")

    # ------------------------------------------------------------------
    # Seal and open
    # ------------------------------------------------------------------

    def seal_row(self, row: Row, plaintext: str) -> str:
        """Seal a stored secret (purpose `at-rest`) for the row it is stored
        in.

        Raises:
            ValueError: an empty value, or no keyring to seal with.
        """
        return self.encrypt_for(Purpose.AT_REST, row.context(), plaintext)

    def encrypt_for(self, purpose: Purpose, context: bytes, plaintext: str) -> str:
        """Seal `plaintext` for `purpose`, bound to `context` (the row it is
        stored in: a value moved to another row does not open)."""
        if not plaintext:
            raise ValueError("Cannot encrypt empty string")
        ring = runtime().keyring(self._master, sealing=True)
        return envelope.seal(ring, purpose, context, plaintext.encode("utf-8"), now())

    def open_row(self, row: Row, encrypted: str) -> str:
        """Open a stored secret (purpose `at-rest`) of `row`.

        Raises:
            ValueError: for anything that does not open: malformed input,
                another installation's value, a retired format, a key id
                the keyring does not know or has retired, another purpose,
                a value sealed for another row.
        """
        return self.decrypt_for(Purpose.AT_REST, row.context(), encrypted)

    def reseal_row(self, source: Row, destination: Row, stored: str) -> str:
        """A value of `source` opened and sealed for `destination`: how a
        stored secret is copied into another row (never verbatim)."""
        return self.seal_row(destination, self.open_row(source, stored))

    def decrypt_for(self, purpose: Purpose, context: bytes, encrypted: str) -> str:
        """Open a value sealed for `purpose` and `context`."""
        if not encrypted:
            raise ValueError("Cannot decrypt empty string")
        if not envelope.is_envelope(encrypted):
            if has_ciphertext_shape(encrypted):
                raise ValueError(
                    "the value is in a retired format (Fernet or BAEv1), which no component reads: "
                    "stored secrets are keyring envelopes (bk1)"
                )
            raise ValueError("the value is not a keyring envelope (bk1)")
        try:
            plain = self._open(purpose, context, encrypted)
        except UnknownKid as e:
            # A version staged by another process since this one last read
            # the key table: read it now and try once more.
            if not runtime().unknown_kid(e.kid):
                self._refused(encrypted, e)
                raise
            try:
                plain = self._open(purpose, context, encrypted)
            except KeyringError as again:
                self._refused(encrypted, again)
                raise
        except KeyringError as e:
            self._refused(encrypted, e)
            raise
        try:
            return plain.decode("utf-8")
        except UnicodeDecodeError as e:
            raise ValueError(f"Decryption failed: UTF-8 decode: {e}") from None

    def _open(self, purpose: Purpose, context: bytes, encrypted: str) -> bytes:
        ring = runtime().keyring(self._master, sealing=False)
        return envelope.open_(ring, purpose, context, encrypted)

    @staticmethod
    def _refused(value: str, error: KeyringError) -> None:
        """Audit a refusal, at most once a minute per key id."""
        kid = key_id(value) or "malformed"
        at = time.monotonic()
        with _REFUSALS_LOCK:
            last = _REFUSALS.get(kid)
            if last is not None and at - last < REFUSAL_REPORT_INTERVAL_SECS:
                return
            _REFUSALS[kid] = at
        audit.record("open_refused", kid=kid, reason=str(error))

    def is_current(self, value: str) -> bool:
        """Whether `value` is an envelope under the encrypting version."""
        kid = key_id(value)
        return kid is not None and kid == runtime().keyring(self._master, sealing=True).encrypting_kid(now())

    def rewrap(self, purpose: Purpose, context: bytes, value: str) -> str:
        """`value` opened and sealed again under the encrypting version, for
        the same purpose and context."""
        return self.encrypt_for(purpose, context, self.decrypt_for(purpose, context, value))

    @property
    def master(self) -> bytes:
        """The master secret the local key backend derives from (for the
        keyring's own operations: staging a version wraps its root)."""
        return self._master

    # ------------------------------------------------------------------
    # Key material for the operator
    # ------------------------------------------------------------------

    @staticmethod
    def generate_key() -> str:
        """A new random master secret for `ENCRYPTION_KEY`: 32 random bytes,
        base64url (44 characters)."""
        return base64.urlsafe_b64encode(os.urandom(32)).decode("ascii")
