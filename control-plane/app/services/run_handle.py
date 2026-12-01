# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Reading a run handle, for support. Open only: nothing here issues or seals.

The gateway hands every governed response a run handle,
`brr_v1.<kid>.<sealed>`, and a caller echoes it to keep its next step in the
same run. The handle is opaque: `<sealed>` is `nonce (24 bytes) ‖ ciphertext
‖ tag (16 bytes)` of XChaCha20-Poly1305, under a key derived from the
keyring's `run-handle` purpose for the version `<kid>` and the tenant. A
client, a proxy or a log reader learns nothing from it but the key id. When
support needs to know which run, principal and AI System a handle names, it
reads it here (`POST /v1/admin/runs/handles/inspect`), and every read is in
the admin audit trail.

The checks are the gateway's (`run_identity::open_handle`), in its order, so
a handle that fails names the same check on both sides:

1. length ≤ 2048; `brr_` `v1` `.` kid (1–16 of `a-z 0-9 -`) `.` canonical
   unpadded base64url; the sealed part 24 + 16 + 64 to 24 + 16 + 1024 bytes;
2. the key id is a version that opens handles (active or decrypt-only);
3. the AEAD opens under that version's key for the tenant, with the
   associated data `brr\\0 v1 \\0 <kid> \\0 <tenant>`;
4. the plaintext is whole 64-byte blocks: a JSON object of exactly `root`
   (a ULID), `dep` (0–64), `prn`, `sys` (string or null), `by`
   (`^[a-z][a-z_]{1,31}$`), `iat`, `exp` (integers), then only spaces;
5. `iat` at most 60 s ahead, `exp - iat` at most 24 h.

An expired handle still decodes (support needs those most). The route never
compares a principal: it says what the handle holds, not whether a caller
may present it. A handle that fails yields its step and its header's key id,
never any of its plaintext. The shared run-identity cases
(`handle_verify_cases`, `handle_inspect_cases`) pin both implementations to
the same answers.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, Optional, Protocol, Tuple

from nacl.bindings import crypto_aead_xchacha20poly1305_ietf_decrypt
from nacl.exceptions import CryptoError

from app.services.keyring.document import VersionState
from app.services.keyring.errors import KeyringError
from app.services.keyring.keyring import Keyring
from app.services.keyring.purpose import Purpose

HANDLE_PREFIX = "brr_"
HANDLE_VERSION = "v1"
AD_PREFIX = b"brr\x00"
#: The purpose key's context: this prefix, then the tenant id.
KEY_CONTEXT_PREFIX = b"brutor-run-handle-v1\x00"
PAD_BLOCK = 64
MAX_PLAINTEXT = 1024
MAX_HANDLE_LEN = 2048
NONCE_LEN = 24
TAG_LEN = 16
MIN_SEALED = NONCE_LEN + TAG_LEN + PAD_BLOCK
MAX_SEALED = NONCE_LEN + TAG_LEN + MAX_PLAINTEXT
MAX_KID_LEN = 16
MAX_DEP = 64
SKEW_SECS = 60
RUN_TTL_SECS = 86_400
MEMBERS = ("root", "dep", "prn", "sys", "by", "iat", "exp")

_KID = re.compile(r"[a-z0-9-]{1,16}")
_B64URL = re.compile(r"[A-Za-z0-9_-]+")
_OPENED_BY = re.compile(r"[a-z][a-z_]{1,31}")
_ULID = re.compile(r"[0-7][0-9A-HJKMNP-TV-Z]{25}")

#: The states a key version reports to the route.
STATE_ACTIVE = "active"
STATE_DECRYPT_ONLY = "decrypt_only"

RESULT_VALID = "valid"
RESULT_EXPIRED = "expired"
RESULT_SIG_FAILED = "sig_failed"

#: Where a decoded run is read in the Control Plane.
RUN_URL = "/v1/admin/runs/{root}"


class HandleKeys(Protocol):
    """Where the keys come from: the installation keyring, or fixed test
    material in the shared cases."""

    def state(self, kid: str, now: int) -> Optional[str]:
        """`active` or `decrypt_only`, or None for a version that opens no
        handle (unknown, retired, staged and not yet live)."""

    def key(self, kid: str, tenant_id: str) -> bytes:
        """The 32-byte key of version `kid` for `tenant_id`."""


def key_context(tenant_id: str) -> bytes:
    """The context a version's run-handle key is derived for."""
    return KEY_CONTEXT_PREFIX + tenant_id.encode("utf-8")


class KeyringHandleKeys:
    """The run-handle keys of the installation keyring: the keyring's
    `run-handle` purpose, derived per version and tenant, exactly as the
    gateway derives them (`KeyringHandleKeys` in `run_identity.rs`)."""

    def __init__(self, ring: Keyring):
        self._ring = ring

    def state(self, kid: str, now: int) -> Optional[str]:
        ring = self._ring
        version = next((v for v in ring.versions if v.kid == kid), None)
        if version is None or version.root is None:
            return None
        if ring.encrypting_kid(now) == kid:
            return STATE_ACTIVE
        if version.state in (VersionState.ACTIVE, VersionState.DECRYPT_ONLY):
            return STATE_DECRYPT_ONLY
        # A staged version another replica, its clock ahead, already seals under.
        if version.state is VersionState.STAGED and ring.encrypting_kid(now + SKEW_SECS) == kid:
            return STATE_ACTIVE
        return None

    def key(self, kid: str, tenant_id: str) -> bytes:
        return self._ring.derive_with(kid, Purpose.RUN_HANDLE, key_context(tenant_id)).key


def installation_keys(master: bytes) -> KeyringHandleKeys:
    """The keys of this installation's keyring, as loaded."""
    from app.services.keyring.runtime import runtime

    return KeyringHandleKeys(runtime().keyring(master, sealing=False))


@dataclass(frozen=True)
class Opened:
    kid: str
    key_state: str
    root: str
    dep: int
    prn: str
    sys: Optional[str]
    by: str
    iat: int
    exp: int


def header_kid(value: str) -> Optional[str]:
    """The key id of a value with the handle's header shape (`brr_`, exactly
    two dots, a key id of the grammar), else None. Read whatever else is
    wrong with the value: the version, the size, the sealed part."""
    if not value.startswith(HANDLE_PREFIX):
        return None
    parts = value[len(HANDLE_PREFIX):].split(".")
    if len(parts) != 3 or not _KID.fullmatch(parts[1]):
        return None
    return parts[1]


def _decode_body(text: str) -> Optional[bytes]:
    """Canonical unpadded base64url, or None."""
    if not _B64URL.fullmatch(text) or len(text) % 4 == 1:
        return None
    try:
        raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except (binascii.Error, ValueError):
        return None
    if base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") != text:
        return None
    return raw


class _NotTheClaims(ValueError):
    pass


def _strict_object(pairs):
    seen: Dict[str, Any] = {}
    for key, value in pairs:
        if key in seen:
            raise _NotTheClaims("a member twice")
        seen[key] = value
    return seen


def _no_float(_text: str):
    raise _NotTheClaims("a number that is not an integer")


def _no_constant(_text: str):
    raise _NotTheClaims("a non-finite number")


_DECODER = json.JSONDecoder(object_pairs_hook=_strict_object, parse_float=_no_float, parse_constant=_no_constant)


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_text(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:  # a lone surrogate: no UTF-8 string holds it
        return False
    return True


def _claims(plaintext: bytes) -> Optional[Dict[str, Any]]:
    """The members of a plaintext that is exactly the gateway's, or None."""
    if len(plaintext) % PAD_BLOCK or not plaintext.startswith(b"{"):
        return None
    try:
        text = plaintext.decode("utf-8")
        claims, end = _DECODER.raw_decode(text)
    except (UnicodeDecodeError, ValueError):
        return None
    if text[end:].strip(" ") or not isinstance(claims, dict) or set(claims) != set(MEMBERS):
        return None
    if not (_is_text(claims["root"]) and _ULID.fullmatch(claims["root"])):
        return None
    if not (_is_int(claims["dep"]) and 0 <= claims["dep"] <= MAX_DEP):
        return None
    if not _is_text(claims["prn"]):
        return None
    if claims["sys"] is not None and not _is_text(claims["sys"]):
        return None
    if not (_is_text(claims["by"]) and _OPENED_BY.fullmatch(claims["by"])):
        return None
    if not (_is_int(claims["iat"]) and _is_int(claims["exp"])):
        return None
    # The gateway reads `iat` and `exp` as 64-bit integers.
    if not all(-(2 ** 63) <= claims[k] < 2 ** 63 for k in ("iat", "exp")):
        return None
    return claims


def _associated_data(kid: str, tenant_id: str) -> bytes:
    return AD_PREFIX + HANDLE_VERSION.encode() + b"\x00" + kid.encode() + b"\x00" + tenant_id.encode("utf-8")


def open_handle(keys: HandleKeys, tenant_id: str, value: str, now: int) -> Tuple[Optional[Opened], Optional[int]]:
    """`(opened, None)`, or `(None, step)` naming the check that failed."""
    # 1. Size and grammar, and the sealed part's decoded size.
    if len(value.encode("utf-8")) > MAX_HANDLE_LEN or not value.startswith(HANDLE_PREFIX):
        return None, 1
    parts = value[len(HANDLE_PREFIX):].split(".")
    if len(parts) != 3:
        return None, 1
    version, kid, body_text = parts
    if version != HANDLE_VERSION or not _KID.fullmatch(kid) or not body_text:
        return None, 1
    raw = _decode_body(body_text)
    if raw is None or not MIN_SEALED <= len(raw) <= MAX_SEALED:
        return None, 1
    # 2. A version that opens handles.
    key_state = keys.state(kid, now)
    if key_state is None:
        return None, 2
    try:
        key = keys.key(kid, tenant_id)
    except KeyringError:
        return None, 2
    # 3. The AEAD, under the tenant's key (the tag is checked in constant time).
    nonce, ciphertext = raw[:NONCE_LEN], raw[NONCE_LEN:]
    try:
        plaintext = crypto_aead_xchacha20poly1305_ietf_decrypt(
            ciphertext, _associated_data(kid, tenant_id), nonce, key
        )
    except CryptoError:
        return None, 3
    # 4. The plaintext.
    claims = _claims(plaintext)
    if claims is None:
        return None, 4
    # 5. The times.
    if claims["iat"] > now + SKEW_SECS or claims["exp"] - claims["iat"] > RUN_TTL_SECS:
        return None, 5
    return Opened(kid=kid, key_state=key_state, root=claims["root"], dep=claims["dep"], prn=claims["prn"],
                  sys=claims["sys"], by=claims["by"], iat=claims["iat"], exp=claims["exp"]), None


def _iso(seconds: int) -> Optional[str]:
    try:
        return datetime.fromtimestamp(seconds, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return None


def inspect_handle(keys: HandleKeys, tenant_id: str, value: str, now: int) -> Dict[str, Any]:
    """What a handle holds, for support: the route's answer."""
    opened, step = open_handle(keys, tenant_id, value, now)
    if opened is None:
        return {"valid": False, "result": RESULT_SIG_FAILED, "failed_step": step, "kid": header_kid(value)}
    expired = now >= opened.exp
    return {
        "valid": not expired,
        "result": RESULT_EXPIRED if expired else RESULT_VALID,
        "kid": opened.kid,
        "key_state": opened.key_state,
        "root_task_id": opened.root,
        "delegation_depth": opened.dep,
        "principal_ref": opened.prn,
        "ai_system_id": opened.sys,
        "opened_by": opened.by,
        "issued_at": _iso(opened.iat),
        "expires_at": _iso(opened.exp),
        "expired": expired,
        "run_url": RUN_URL.format(root=opened.root),
    }


__all__ = [
    "HandleKeys",
    "KeyringHandleKeys",
    "installation_keys",
    "key_context",
    "header_kid",
    "open_handle",
    "inspect_handle",
]
