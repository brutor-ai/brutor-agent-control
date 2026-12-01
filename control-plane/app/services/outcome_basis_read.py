# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# Reading a delegate's outcome basis back

The gateway parses, judges and seals the basis a delegate reports with its
outcome; the control plane only reads what was stored. This module is the one
control reader of both stored forms:

  * `read_stored_basis` — the **sealed** object (`proxy_logs.outcome_basis`,
    `ai_system_run_segments.outcome_basis`): what the audit chain covers.
    Record ids appear only as keyed hashes (`id_hmac`), the raw text only as
    its keyed digest (`raw_hmac`), the delegate's signature only as its
    verdict (`basis_signature`);
  * `read_clear_basis` — the **clear** object (`proxy_logs.outcome_basis_clear`):
    the clear record ids and raw text, outside the chain and erasable. Only
    the run API reads it.

Both read exactly the stored shape and nothing else: an unknown member, a
wrong type, a timestamp not in the chain's canonical form, a clear id in the
sealed object, a keyed hash of the wrong form — each is `UnreadableBasis`,
never a partial answer (fail closed, as the gateway reads a stored basis).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from app.constants.outcomes import (
    BASIS_FIELDS,
    BASIS_SIGNATURE_VERDICTS,
    SIGNATURE_ABSENT,
    SIGNATURE_VERIFIED,
    SIGNING_KID_RE,
    BASIS_PROBLEMS,
    MAX_BASIS_RECORDS,
    MAX_RECORD_VERSION,
    MAX_RULESET_NAME,
    MAX_RULESET_VERSION,
    RECORD_ID_RE,
    RECORD_KIND_RE,
    SEALED_RAW_RE,
    SEALED_RECORD_ID_RE,
)

CARRIERS = ("header", "metadata")

#: The members of the sealed object and of one sealed record (the database
#: CHECK admits exactly these).
SEALED_MEMBERS = (
    "carrier", "received_at", "basis_signature", "raw_hmac", "problem", "records", "as_of", "ruleset", "expires",
    "expires_effective", "missing",
)
SEALED_RECORD_MEMBERS = ("kind", "id_hmac", "version")
SEALED_SIGNATURE_MEMBERS = ("verdict", "kid")
CLEAR_MEMBERS = ("raw", "records")
CLEAR_RECORD_MEMBERS = ("kind", "id", "version")

#: A raw basis is kept to its first 1,024 characters.
RAW_MAX_CHARS = 1024

#: The audit chain's canonical timestamp: six fractional digits, UTC `Z`.
_TIMESTAMP_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$")
_VERSION_RE = re.compile(rf"^[A-Za-z0-9._:+-]{{1,{MAX_RECORD_VERSION}}}$")
_RULESET_RE = re.compile(
    rf"^[A-Za-z0-9._:-]{{1,{MAX_RULESET_NAME}}}@[A-Za-z0-9._:+-]{{1,{MAX_RULESET_VERSION}}}$"
)


class UnreadableBasis(ValueError):
    """A stored basis that is not exactly the stored shape."""


@dataclass(frozen=True)
class SealedRecord:
    kind: str
    id_hmac: str
    version: str

    @property
    def key_kid(self) -> str:
        """The key id of the record-id key version the hash was made under."""
        return SEALED_RECORD_ID_RE.match(self.id_hmac).group(1)

    def to_dict(self) -> Dict[str, str]:
        return {"kind": self.kind, "id_hmac": self.id_hmac, "version": self.version}


@dataclass(frozen=True)
class BasisSignature:
    """The verdict on a delegate's signature over its basis: `verified`,
    `invalid` or `absent`, and the id of the registered key it named."""

    verdict: str
    kid: Optional[str] = None

    def to_dict(self) -> Dict[str, str]:
        out = {"verdict": self.verdict}
        if self.kid is not None:
            out["kid"] = self.kid
        return out


@dataclass(frozen=True)
class StoredBasis:
    """A sealed basis, read back. Timestamps are kept as their canonical
    text (what was sealed) and parsed on demand."""

    carrier: str
    received_at: str
    basis_signature: Optional[BasisSignature] = None
    raw_hmac: Optional[str] = None
    problem: Optional[str] = None
    records: Tuple[SealedRecord, ...] = ()
    as_of: Optional[str] = None
    ruleset: Optional[str] = None
    expires: Optional[str] = None
    expires_effective: Optional[str] = None
    missing: Tuple[str, ...] = ()

    @property
    def received(self) -> bool:
        """Whether a basis value was received (its digest was sealed, or the
        key to seal it could not be read)."""
        return self.raw_hmac is not None or self.problem is not None

    @property
    def holds_clear_counterpart(self) -> bool:
        """Whether this sealed object had a clear counterpart when written:
        records or a raw text."""
        return bool(self.records) or self.raw_hmac is not None

    def recorded_age_seconds(self) -> Optional[int]:
        """`received_at − as_of` in whole seconds (floored), when both are
        known; None otherwise. May be negative (an `as_of` up to the skew
        ahead of the gateway's clock)."""
        if self.as_of is None:
            return None
        delta = parse_timestamp(self.received_at) - parse_timestamp(self.as_of)
        micros = (delta.days * 86400 + delta.seconds) * 1_000_000 + delta.microseconds
        return micros // 1_000_000

    def to_dict(self) -> Dict[str, Any]:
        """The sealed form, members that do not apply absent."""
        out: Dict[str, Any] = {"carrier": self.carrier, "received_at": self.received_at}
        if self.basis_signature is not None:
            out["basis_signature"] = self.basis_signature.to_dict()
        for name in ("raw_hmac", "problem"):
            if getattr(self, name) is not None:
                out[name] = getattr(self, name)
        if self.records:
            out["records"] = [r.to_dict() for r in self.records]
        for name in ("as_of", "ruleset", "expires", "expires_effective"):
            if getattr(self, name) is not None:
                out[name] = getattr(self, name)
        if self.missing:
            out["missing"] = list(self.missing)
        return out


@dataclass(frozen=True)
class ClearRecord:
    kind: str
    id: str
    version: str

    def to_dict(self) -> Dict[str, str]:
        return {"kind": self.kind, "id": self.id, "version": self.version}


@dataclass(frozen=True)
class ClearBasis:
    raw: Optional[str] = None
    records: Tuple[ClearRecord, ...] = ()

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {}
        if self.raw is not None:
            out["raw"] = self.raw
        if self.records:
            out["records"] = [r.to_dict() for r in self.records]
        return out


def parse_timestamp(text: str) -> datetime:
    """A canonical chain timestamp as an aware UTC datetime."""
    if not isinstance(text, str) or not _TIMESTAMP_RE.match(text):
        raise UnreadableBasis("a timestamp is not in the canonical form")
    try:
        return datetime.strptime(text, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)
    except ValueError as exc:
        raise UnreadableBasis("a timestamp is not a real instant") from exc


def _object(value: Any, allowed: Tuple[str, ...], what: str) -> Dict[str, Any]:
    if not isinstance(value, dict):
        raise UnreadableBasis(f"{what} is not an object")
    unknown = sorted(set(value) - set(allowed))
    if unknown:
        raise UnreadableBasis(f"{what} has members the stored form does not define: {unknown}")
    return value


def _string(value: Any, pattern: Optional[re.Pattern], what: str) -> str:
    if not isinstance(value, str) or (pattern is not None and not pattern.match(value)):
        raise UnreadableBasis(f"{what} is not of its form")
    return value


def _timestamp(value: Any, what: str) -> str:
    parse_timestamp(value)
    return value


def _records(value: Any, member: str, id_pattern: re.Pattern, what: str) -> List[Dict[str, str]]:
    if not isinstance(value, list) or not 1 <= len(value) <= MAX_BASIS_RECORDS:
        raise UnreadableBasis(f"{what} records are not a list of 1–{MAX_BASIS_RECORDS}")
    members = ("kind", member, "version")
    out = []
    for item in value:
        record = _object(item, members, f"{what} record")
        if set(record) != set(members):
            raise UnreadableBasis(f"{what} record lacks a member")
        out.append({
            "kind": _string(record["kind"], RECORD_KIND_RE, "a record kind"),
            member: _string(record[member], id_pattern, f"a record {member}"),
            "version": _string(record["version"], _VERSION_RE, "a record version"),
        })
    return out


def _signature(value: Any) -> BasisSignature:
    doc = _object(value, SEALED_SIGNATURE_MEMBERS, "the basis signature")
    verdict = doc.get("verdict")
    if verdict not in BASIS_SIGNATURE_VERDICTS:
        raise UnreadableBasis("the signature verdict is unknown")
    kid = doc.get("kid")
    if kid is not None:
        _string(kid, SIGNING_KID_RE, "the signature key id")
        if verdict == SIGNATURE_ABSENT:
            raise UnreadableBasis("an absent signature names a key")
    elif "kid" in doc or verdict == SIGNATURE_VERIFIED:
        raise UnreadableBasis("a verified signature names no key")
    return BasisSignature(verdict, kid)


def read_stored_basis(value: Any) -> Optional[StoredBasis]:
    """The sealed basis of a row or segment; None when the column is NULL.
    Raises `UnreadableBasis` for anything but the exact stored shape."""
    if value is None:
        return None
    doc = _object(value, SEALED_MEMBERS, "the sealed basis")
    if "carrier" not in doc or "received_at" not in doc:
        raise UnreadableBasis("the sealed basis lacks its carrier or clock")
    carrier = doc["carrier"]
    if carrier not in CARRIERS:
        raise UnreadableBasis("the carrier is unknown")
    problem = doc.get("problem")
    if problem is not None and problem not in BASIS_PROBLEMS:
        raise UnreadableBasis("the problem is unknown")
    records = ()
    if "records" in doc:
        records = tuple(
            SealedRecord(r["kind"], r["id_hmac"], r["version"])
            for r in _records(doc["records"], "id_hmac", SEALED_RECORD_ID_RE, "a sealed")
        )
    missing: Tuple[str, ...] = ()
    if "missing" in doc:
        listed = doc["missing"]
        if (
            not isinstance(listed, list)
            or not listed
            or [f for f in BASIS_FIELDS if f in listed] != listed
        ):
            raise UnreadableBasis("missing is not a list of basis fields in canonical order")
        missing = tuple(listed)
    return StoredBasis(
        carrier=carrier,
        received_at=_timestamp(doc["received_at"], "received_at"),
        basis_signature=_signature(doc["basis_signature"]) if "basis_signature" in doc else None,
        raw_hmac=_string(doc["raw_hmac"], SEALED_RAW_RE, "raw_hmac") if "raw_hmac" in doc else None,
        problem=problem,
        records=records,
        as_of=_timestamp(doc["as_of"], "as_of") if "as_of" in doc else None,
        ruleset=_string(doc["ruleset"], _RULESET_RE, "the ruleset") if "ruleset" in doc else None,
        expires=_timestamp(doc["expires"], "expires") if "expires" in doc else None,
        expires_effective=(
            _timestamp(doc["expires_effective"], "expires_effective") if "expires_effective" in doc else None
        ),
        missing=missing,
    )


def read_clear_basis(value: Any) -> Optional[ClearBasis]:
    """The clear basis of a row; None when the column is NULL (never
    written, or erased). Raises `UnreadableBasis` for anything else than
    the exact stored shape."""
    if value is None:
        return None
    doc = _object(value, CLEAR_MEMBERS, "the clear basis")
    if not doc:
        raise UnreadableBasis("the clear basis is empty")
    raw = None
    if "raw" in doc:
        raw = doc["raw"]
        if not isinstance(raw, str) or len(raw) > RAW_MAX_CHARS:
            raise UnreadableBasis("the raw text is not a string of at most 1,024 characters")
    records: Tuple[ClearRecord, ...] = ()
    if "records" in doc:
        records = tuple(
            ClearRecord(r["kind"], r["id"], r["version"])
            for r in _records(doc["records"], "id", RECORD_ID_RE, "a clear")
        )
    return ClearBasis(raw=raw, records=records)


def sealed_basis_dict(value: Any) -> Optional[Dict[str, Any]]:
    """The sealed form of a stored basis, read back, for a response; None
    when there is none or it does not read (never the stored value unread)."""
    try:
        stored = read_stored_basis(value)
    except UnreadableBasis:
        return None
    return stored.to_dict() if stored is not None else None


#: Whether a reader sees the clear basis of a row (`clear_basis_state`).
CLEAR_AVAILABLE = "available"   # stored, and the reader may see stored bodies
CLEAR_WITHHELD = "withheld"     # stored; the reader lacks the bodies permission
CLEAR_ERASED = "erased"         # removed by an erasure (by person or by record)
CLEAR_NONE = "none"             # never written: no record and no raw text was reported


def clear_basis_state(sealed: Any, clear: Any, *, row_erased: bool, may_read_bodies: bool) -> str:
    """What a reader is told about a row's clear basis. The clear record ids
    and raw text are content a delegate sent: they are shown under the same
    permission as the row's stored bodies, and never once erased."""
    if clear is not None:
        return CLEAR_AVAILABLE if may_read_bodies else CLEAR_WITHHELD
    if row_erased:
        return CLEAR_ERASED if sealed is not None else CLEAR_NONE
    try:
        stored = read_stored_basis(sealed)
    except UnreadableBasis:
        return CLEAR_NONE
    return CLEAR_ERASED if stored is not None and stored.holds_clear_counterpart else CLEAR_NONE


def delegate_report_view(
    *, outcome_id: Optional[str], sealed: Any, clear: Any, conformance: Optional[str],
    row_erased: bool, may_read_bodies: bool,
) -> Dict[str, Any]:
    """A delegate's reported outcome and basis on its outbound row, as the
    run API returns it: the sealed form read back (never passed through
    unread), the clear form only when the reader may see it, and whether it
    was erased."""
    out: Dict[str, Any] = {
        "outcome_id": outcome_id,
        "outcome_basis": None,
        "outcome_basis_conformance": conformance,
        "outcome_basis_clear": None,
        "outcome_basis_erased": False,
        "outcome_basis_clear_withheld": False,
        "outcome_basis_unreadable": False,
    }
    try:
        stored = read_stored_basis(sealed)
        clear_read = read_clear_basis(clear)
    except UnreadableBasis:
        out["outcome_basis_unreadable"] = True
        return out
    if stored is None:
        return out
    out["outcome_basis"] = stored.to_dict()
    state = clear_basis_state(sealed, clear, row_erased=row_erased, may_read_bodies=may_read_bodies)
    out["outcome_basis_erased"] = state == CLEAR_ERASED
    out["outcome_basis_clear_withheld"] = state == CLEAR_WITHHELD
    if state == CLEAR_AVAILABLE and clear_read is not None:
        out["outcome_basis_clear"] = clear_read.to_dict()
    return out


__all__ = [
    "CLEAR_AVAILABLE",
    "CLEAR_ERASED",
    "CLEAR_NONE",
    "CLEAR_WITHHELD",
    "BasisSignature",
    "ClearBasis",
    "ClearRecord",
    "SealedRecord",
    "StoredBasis",
    "UnreadableBasis",
    "clear_basis_state",
    "delegate_report_view",
    "parse_timestamp",
    "read_clear_basis",
    "read_stored_basis",
    "sealed_basis_dict",
]
