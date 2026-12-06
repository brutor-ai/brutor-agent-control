# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The per-tenant keys of configuration as code: secret fingerprints and the
signature of a saved plan.

Both are HMAC-SHA256 under a key the installation keyring derives for the
`config-as-code` purpose and a context of a domain separator and the tenant
(the pattern of the run-handle keys):

* a **secret fingerprint**, `hmac-sha256:<kid>:<base64url>`, is the MAC of a
  secret's value under `brutor/config-secret-fingerprint/v1 \\0 <tenant>`. A
  plan says whether a secret changed by comparing fingerprints, so no plan,
  saved plan or answer ever holds the value. A fingerprint names the key
  version it was made under; one made under another version is recomputed
  under that version (while it still verifies) before it is compared. It is
  meaningless outside the tenant's installation.
* a **plan signature**, `<kid>.<base64url>`, is the MAC of a saved plan's
  digest, tenant and expiry under `brutor/config-plan-signature/v1 \\0
  <tenant>`: an apply of a saved plan knows the server made it, for this
  tenant, and when it expires.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
from typing import Optional

from app.services.keyring.errors import KeyringError, UnknownKid
from app.services.keyring.keyring import DerivedKey
from app.services.keyring.purpose import Purpose

FINGERPRINT_DOMAIN = b"brutor/config-secret-fingerprint/v1"
SIGNATURE_DOMAIN = b"brutor/config-plan-signature/v1"
FINGERPRINT_PREFIX = "hmac-sha256:"


def _master() -> bytes:
    from app.env_vars import ENCRYPTION_KEY

    return (ENCRYPTION_KEY.exact() or "").encode("utf-8")


def _context(domain: bytes, tenant_id: str) -> bytes:
    return domain + b"\x00" + tenant_id.encode("utf-8")


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


class Keys:
    """The keys of one tenant. `now` is the clock the keyring picks its
    encrypting version by (seconds since the epoch)."""

    def __init__(self, tenant_id: str, now: int):
        self.tenant_id = tenant_id
        self.now = now

    def _derive(self, domain: bytes, kid: Optional[str]) -> DerivedKey:
        from app.services.keyring.runtime import runtime

        context = _context(domain, self.tenant_id)
        if kid is None:
            return runtime().keyring(_master(), sealing=True).derive(Purpose.CONFIG_AS_CODE, context, self.now)

        def derive() -> DerivedKey:
            return runtime().keyring(_master(), sealing=False).derive_with(kid, Purpose.CONFIG_AS_CODE, context)

        try:
            return derive()
        except UnknownKid:
            if not runtime().unknown_kid(kid):
                raise
            return derive()

    def current_kid(self) -> str:
        """The key version fingerprints are made under now."""
        return self._derive(FINGERPRINT_DOMAIN, None).kid

    def fingerprint(self, value: str, kid: Optional[str] = None) -> str:
        """The fingerprint of `value` under version `kid` (the encrypting
        version when None). Raises `KeyringError` for a version that no
        longer verifies."""
        key = self._derive(FINGERPRINT_DOMAIN, kid)
        mac = hmac.new(key.key, value.encode("utf-8"), hashlib.sha256).digest()
        return f"{FINGERPRINT_PREFIX}{key.kid}:{_b64(mac)}"

    def sign(self, plan_digest: str, expires_at: str, kid: Optional[str] = None) -> str:
        key = self._derive(SIGNATURE_DOMAIN, kid)
        return f"{key.kid}.{_b64(self._signed(key, plan_digest, expires_at))}"

    def _signed(self, key: DerivedKey, plan_digest: str, expires_at: str) -> bytes:
        message = b"\x00".join(
            (plan_digest.encode("utf-8"), self.tenant_id.encode("utf-8"), expires_at.encode("utf-8"))
        )
        return hmac.new(key.key, message, hashlib.sha256).digest()

    def verify(self, signature: str, plan_digest: str, expires_at: str) -> bool:
        """Whether `signature` is this tenant's signature of the plan digest
        and expiry, under a version that still verifies."""
        kid, dot, mac = signature.partition(".")
        if not dot or not kid or not mac:
            return False
        try:
            key = self._derive(SIGNATURE_DOMAIN, kid)
        except KeyringError:
            return False
        return hmac.compare_digest(mac.encode("ascii", "replace"), _b64(self._signed(key, plan_digest, expires_at)).encode())


def fingerprint_kid(fingerprint: str) -> Optional[str]:
    """The key version a fingerprint names, or None for a value that is not one."""
    if not isinstance(fingerprint, str) or not fingerprint.startswith(FINGERPRINT_PREFIX):
        return None
    kid, sep, mac = fingerprint[len(FINGERPRINT_PREFIX):].partition(":")
    return kid if sep and kid and mac else None
