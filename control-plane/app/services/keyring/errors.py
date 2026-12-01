# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Why a key operation failed. No error carries key material or a value.

The classes are the core's `KeyringError` variants, one for one, so a
refusal reads the same in both components. Every one is a `ValueError`: a
caller that refuses a row on "does not decrypt" catches that.
"""

from __future__ import annotations


class KeyringError(ValueError):
    """A key operation failed."""


class Invalid(KeyringError):
    """A document, a key or an argument does not meet the rules."""


class BackendError(KeyringError):
    """A key backend did not wrap or unwrap a version's root."""

    def __init__(self, backend: str, key_ref: str, reason: str, *, unavailable: bool = False):
        self.backend, self.key_ref, self.reason, self.unavailable = backend, key_ref, reason, unavailable
        what = "is unavailable" if unavailable else f"refused the key {key_ref}"
        super().__init__(f"the key backend {backend} {what}: {reason}")


class Malformed(KeyringError):
    """The value is not an envelope."""


class UnknownKid(KeyringError):
    def __init__(self, kid: str):
        self.kid = kid
        super().__init__(f"the key id {kid} is not in the keyring")


class RetiredKid(KeyringError):
    def __init__(self, kid: str):
        self.kid = kid
        super().__init__(f"the key version {kid} is retired and decrypts nothing")


class WrongPurpose(KeyringError):
    """Sealed for another purpose, or a purpose used the other way."""


class NotOpened(KeyringError):
    """The value did not authenticate under its version: another context,
    altered bytes, or a key id rewritten."""

    def __init__(self, kid: str):
        self.kid = kid
        super().__init__(f"the value does not open under key version {kid} (another context, or altered)")


class Refused(KeyringError):
    """A change was refused."""


class NotLoaded(KeyringError):
    """The process has no keyring it may seal with: never loaded, or older
    than the bound on its age and the key table could not be read."""
