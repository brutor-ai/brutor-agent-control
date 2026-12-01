# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# Record ids as keyed hashes

The audit chain never seals the id of a business record a delegate named in
its outcome basis: it seals `HMAC-SHA256` of it under the tenant's record-id
key, with the id of the keyring version the key was derived from:

    msg     = "brutor-record-id/1" 0x00 tenant_id 0x00 kind 0x00 id      (UTF-8)
    id_hmac = "rid1:" <kid> ":" lowercase hex of HMAC-SHA256(key, msg)

and the raw basis text the same way (`rraw1:<kid>:…`, domain
`brutor-outcome-basis-raw/1`). The gateway seals; the control plane
recomputes, for one use: erasure by record finds the rows that sealed a
record by hashing the record under **every** key version the tenant still
retains (a rotation never makes an older row unreachable).

The key is the keyring's per-tenant record-id key: a derived key of the
record-id purpose, for the tenant's context, under each keyring version. A
sealed value names that version by its key id (`kr-` and 12 hex digits as
the keyring mints them, `boot-` and 16 for a bootstrap version; the
keyring's grammar, 3 to 48 characters of `a-z`, `0-9` and `-`, starting
with a letter): the key id never changes, and a retired version keeps its
id and only stops deriving.

Fail closed: when the key cannot be had (the purpose is not in this build's
keyring, the keyring does not load, the version is retired or unknown, or
its id is one a sealed value cannot carry), the answer is
`RecordKeyUnavailable`, never a hash under some other key.
"""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Protocol

from app.constants.outcomes import (
    PROBLEM_RECORD_KEY_UNAVAILABLE,
    RAW_HMAC_DOMAIN,
    RAW_HMAC_PREFIX,
    RECORD_ID_HMAC_DOMAIN,
    RECORD_ID_HMAC_PREFIX,
    SEALED_RAW_RE,
    SEALED_RECORD_ID_RE,
    SEALING_KID_RE,
)

KEY_LEN = 32


class RecordKeyUnavailable(Exception):
    """The tenant's record-id key (or the version asked for) cannot be had.
    The message names no key material."""

    code = PROBLEM_RECORD_KEY_UNAVAILABLE

    def __init__(self, reason: str):
        self.reason = reason
        super().__init__(f"the record-id key is unavailable: {reason}")


@dataclass(frozen=True)
class RecordIdKey:
    """One version of a tenant's record-id key, named by its keyring key id."""

    kid: str
    key: bytes = field(repr=False)

    def __post_init__(self):
        if not isinstance(self.kid, str) or not SEALING_KID_RE.fullmatch(self.kid):
            raise ValueError("a record-id key id is 3 to 48 characters of a-z, 0-9 and -, starting with a letter")
        if not isinstance(self.key, (bytes, bytearray)) or len(self.key) != KEY_LEN:
            raise ValueError(f"a record-id key is {KEY_LEN} bytes")


class RecordIdKeys(Protocol):
    """Where a tenant's record-id keys come from."""

    def current(self, tenant_id: str) -> RecordIdKey:
        """The version that seals now."""

    def key(self, tenant_id: str, kid: str) -> RecordIdKey:
        """Version `kid`, to recompute what it sealed."""

    def retained_kids(self, tenant_id: str) -> List[str]:
        """Every version whose key can still be had, oldest first."""


# ---------------------------------------------------------------------------
# The construction (the only place the control plane MACs a record id)
# ---------------------------------------------------------------------------


def _mac(key: RecordIdKey, prefix: str, domain: str, *parts: str) -> str:
    msg = b"\x00".join(p.encode("utf-8") for p in (domain, *parts))
    digest = hmac.new(bytes(key.key), msg, hashlib.sha256).hexdigest()
    return f"{prefix}:{key.kid}:{digest}"


def seal_record_with(key: RecordIdKey, tenant_id: str, kind: str, record_id: str) -> str:
    """The sealed form of one record id under `key`."""
    return _mac(key, RECORD_ID_HMAC_PREFIX, RECORD_ID_HMAC_DOMAIN, tenant_id, kind, record_id)


def seal_raw_with(key: RecordIdKey, tenant_id: str, raw: str) -> str:
    """The sealed digest of a raw basis text under `key`."""
    return _mac(key, RAW_HMAC_PREFIX, RAW_HMAC_DOMAIN, tenant_id, raw)


def key_kid(sealed: str) -> Optional[str]:
    """The key id a sealed record id or raw digest names; None when `sealed`
    is not of either form."""
    if not isinstance(sealed, str):
        return None
    m = SEALED_RECORD_ID_RE.match(sealed) or SEALED_RAW_RE.match(sealed)
    return m.group(1) if m else None


def matches(keys: RecordIdKeys, tenant_id: str, kind: str, candidate_id: str, sealed: str) -> bool:
    """Whether `candidate_id` is the record `sealed` names, recomputed under
    the sealed value's own key version and compared in constant time.
    Raises `RecordKeyUnavailable` when that version cannot be had."""
    kid = key_kid(sealed)
    if kid is None or not SEALED_RECORD_ID_RE.match(sealed):
        return False
    mine = seal_record_with(keys.key(tenant_id, kid), tenant_id, kind, candidate_id)
    return hmac.compare_digest(mine.encode("ascii"), sealed.encode("ascii"))


# ---------------------------------------------------------------------------
# The keyring's record-id keys
# ---------------------------------------------------------------------------


def _record_id_purpose():
    """The keyring purpose of the record-id key: the ONE place this module
    names it. A build whose keyring has no such purpose seals nothing and
    recomputes nothing (`RecordKeyUnavailable`)."""
    from app.services.keyring.purpose import Purpose

    purpose = Purpose.from_label("record-id")
    if purpose is None:
        raise RecordKeyUnavailable("this keyring has no record-id purpose")
    return purpose


def tenant_context(tenant_id: str) -> bytes:
    """The context the tenant's record-id key is derived for."""
    return tenant_id.encode("utf-8")


class KeyringRecordIdKeys:
    """A tenant's record-id keys from the installation keyring: each keyring
    version's derived key, named by the version's key id."""

    def __init__(self, master: Callable[[], bytes]):
        self._master = master

    def _ring(self):
        from app.services.keyring.errors import KeyringError
        from app.services.keyring.runtime import runtime

        try:
            return runtime().keyring(self._master(), sealing=False)
        except KeyringError as exc:
            raise RecordKeyUnavailable("the keyring does not load") from exc

    def _derive(self, ring, kid: str, tenant_id: str) -> RecordIdKey:
        from app.services.keyring.errors import KeyringError

        purpose = _record_id_purpose()
        if not isinstance(kid, str) or not SEALING_KID_RE.fullmatch(kid):
            raise RecordKeyUnavailable("the key id is not one a sealed value carries")
        try:
            derived = ring.derive_with(kid, purpose, tenant_context(tenant_id))
        except KeyringError as exc:
            raise RecordKeyUnavailable(f"key version {kid} does not derive") from exc
        return RecordIdKey(kid, derived.key)

    def current(self, tenant_id: str) -> RecordIdKey:
        from app.services.keyring.runtime import now

        ring = self._ring()
        return self._derive(ring, ring.encrypting_kid(now()), tenant_id)

    def key(self, tenant_id: str, kid: str) -> RecordIdKey:
        ring = self._ring()
        if kid not in [v.kid for v in ring.versions]:
            raise RecordKeyUnavailable(f"there is no key version {kid}")
        return self._derive(ring, kid, tenant_id)

    def retained_kids(self, tenant_id: str) -> List[str]:
        _record_id_purpose()
        ring = self._ring()
        return [v.kid for v in ring.versions if v.root is not None and SEALING_KID_RE.fullmatch(v.kid)]


class FixedRecordIdKeys:
    """Keys given outright: the published test key, or a test's own. The
    application never builds one; it reads the keyring."""

    def __init__(self, keys: Dict[str, bytes], current: Optional[str] = None):
        self._keys = {kid: RecordIdKey(kid, bytes(k)) for kid, k in keys.items()}
        self._current = current if current is not None else list(self._keys)[-1]

    def current(self, tenant_id: str) -> RecordIdKey:
        return self.key(tenant_id, self._current)

    def key(self, tenant_id: str, kid: str) -> RecordIdKey:
        try:
            return self._keys[kid]
        except KeyError:
            raise RecordKeyUnavailable(f"there is no key version {kid}") from None

    def retained_kids(self, tenant_id: str) -> List[str]:
        return list(self._keys)


class UnavailableRecordIdKeys:
    """No record-id key at all: every call fails closed."""

    def __init__(self, reason: str = "no record-id key is configured"):
        self._reason = reason

    def current(self, tenant_id: str) -> RecordIdKey:
        raise RecordKeyUnavailable(self._reason)

    def key(self, tenant_id: str, kid: str) -> RecordIdKey:
        raise RecordKeyUnavailable(self._reason)

    def retained_kids(self, tenant_id: str) -> List[str]:
        raise RecordKeyUnavailable(self._reason)


# ---------------------------------------------------------------------------
# The records that cite a key version
# ---------------------------------------------------------------------------

def _citing_sql(table: str) -> str:
    """Rows of `table` whose sealed basis holds a hash made under the
    version `:kid`: a record's `id_hmac` or the raw text's `raw_hmac`."""
    return (
        f"SELECT count(*) FROM {table} t WHERE t.outcome_basis IS NOT NULL AND ("
        f"t.outcome_basis->>'raw_hmac' LIKE '{RAW_HMAC_PREFIX}:' || :kid || ':%' "
        f"OR jsonb_path_exists(t.outcome_basis, '$.records[*].id_hmac ? (@ starts with $p)', "
        f"jsonb_build_object('p', '{RECORD_ID_HMAC_PREFIX}:' || :kid || ':')))"
    )


#: Where record-id hashes are kept, each naming the key version it was made
#: under: a delegate's sealed basis on its outbound row, and the same sealed
#: form on the segment the ledger cut from it.
CITING_TABLES = ("proxy_logs", "ai_system_run_segments")


def register_citations() -> None:
    """Register every store of record-id hashes with the keyring, so a key
    version a retained row cites is never retired. Idempotent."""
    from app.services.keyring import citations

    purpose = _record_id_purpose()
    for table in CITING_TABLES:
        citations.register(citations.Citation(f"record_id:{table}", purpose, _citing_sql(table)))


# ---------------------------------------------------------------------------
# The process's keys
# ---------------------------------------------------------------------------

_keys: RecordIdKeys = UnavailableRecordIdKeys()


def configure(keys: RecordIdKeys) -> RecordIdKeys:
    """Set where the process's record-id keys come from (the application's
    composition: the installation keyring; a test: its own). Returns the
    previous source."""
    global _keys
    previous, _keys = _keys, keys
    return previous


def keys() -> RecordIdKeys:
    return _keys


def seal_record(tenant_id: str, kind: str, record_id: str, kid: str,
                *, source: Optional[RecordIdKeys] = None) -> str:
    """The `id_hmac` record `kind:record_id` of `tenant_id` sealed under key
    version `kid`. Raises `RecordKeyUnavailable`."""
    return seal_record_with((source or _keys).key(tenant_id, kid), tenant_id, kind, record_id)


def seal_raw(tenant_id: str, raw: str, kid: str, *, source: Optional[RecordIdKeys] = None) -> str:
    """The `raw_hmac` of a raw basis text under key version `kid`."""
    return seal_raw_with((source or _keys).key(tenant_id, kid), tenant_id, raw)


def retained_kids(tenant_id: str, *, source: Optional[RecordIdKeys] = None) -> List[str]:
    """The key versions of `tenant_id` a sealed hash may have been made
    under and that can still be recomputed, oldest first. Raises
    `RecordKeyUnavailable` when there is none."""
    kids = (source or _keys).retained_kids(tenant_id)
    if not kids:
        raise RecordKeyUnavailable("no key version is retained")
    return kids


def seal_under_every_version(tenant_id: str, kind: str, record_id: str,
                             *, source: Optional[RecordIdKeys] = None) -> List[str]:
    """The `id_hmac` of one record under every retained key version, oldest
    first: what a row that sealed it may hold."""
    src = source or _keys
    return [seal_record(tenant_id, kind, record_id, kid, source=src) for kid in retained_kids(tenant_id, source=src)]


__all__ = [
    "FixedRecordIdKeys",
    "KeyringRecordIdKeys",
    "RecordIdKey",
    "RecordIdKeys",
    "RecordKeyUnavailable",
    "UnavailableRecordIdKeys",
    "configure",
    "key_kid",
    "keys",
    "matches",
    "register_citations",
    "retained_kids",
    "seal_raw",
    "seal_raw_with",
    "seal_record",
    "seal_record_with",
    "seal_under_every_version",
    "tenant_context",
]
