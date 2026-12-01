# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The key table (`keyring_versions`) as a keyring document, and back.

One row per version. No row: the installation is on its bootstrap version,
derived from `ENCRYPTION_KEY`, and has no document. The core gateway reads
the same rows into the same document (`src/services/encryption/maintenance.rs`).
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Iterable, List, Optional, Sequence

from sqlalchemy import text

from app.services.keyring.backend import WrappedKey
from app.services.keyring.document import FORMAT, KeyringDocument, RootProtection, VersionRecord, VersionState

_COLUMNS = ("kid, state, origin, backend, key_ref, wrapped_root, salt, check_value, created_at, activate_at, "
            "deactivated_at, retired_at, created_by")


@dataclass(frozen=True)
class VersionRow:
    """A row of the key table."""

    kid: str
    state: str
    origin: str
    backend: Optional[str]
    key_ref: str
    wrapped_root: Optional[bytes] = field(repr=False)
    salt: bytes = field(repr=False)
    check_value: bytes = field(repr=False)
    created_at: int = 0
    activate_at: Optional[int] = None
    deactivated_at: Optional[int] = None
    retired_at: Optional[int] = None
    created_by: Optional[str] = None

    def record(self) -> VersionRecord:
        if self.origin == "wrapped":
            root = RootProtection.wrapped_by(WrappedKey(self.backend or "", self.key_ref, bytes(self.wrapped_root or b"")))
        elif self.origin == "destroyed":
            root = RootProtection.destroyed(self.key_ref)
        else:
            root = RootProtection.bootstrap(self.key_ref)
        return VersionRecord(
            kid=self.kid, state=VersionState(self.state), created_at=int(self.created_at),
            activate_at=self.activate_at, retired_at=self.retired_at,
            salt=bytes(self.salt), check=bytes(self.check_value), root=root,
        )

    @classmethod
    def of(cls, record: VersionRecord, *, deactivated_at: Optional[int] = None,
           created_by: Optional[str] = None) -> "VersionRow":
        wrapped = record.root.wrapped
        return cls(
            kid=record.kid, state=record.state.value, origin=record.root.origin,
            backend=wrapped.backend if wrapped else None,
            key_ref=wrapped.key_ref if wrapped else (record.root.key_ref or ""),
            wrapped_root=wrapped.blob if wrapped else None,
            salt=record.salt, check_value=record.check,
            created_at=record.created_at, activate_at=record.activate_at,
            deactivated_at=deactivated_at, retired_at=record.retired_at, created_by=created_by,
        )


def read_rows(connection) -> List[VersionRow]:
    """Every row, oldest first (the document's order)."""
    result = connection.execute(text(f"SELECT {_COLUMNS} FROM keyring_versions ORDER BY created_at, kid"))
    return [VersionRow(*row) for row in result]


def document_of(rows: Sequence[VersionRow]) -> Optional[KeyringDocument]:
    """The document the rows make; None for no rows. Raises `Invalid` for
    rows that break a rule of the document."""
    if not rows:
        return None
    doc = KeyringDocument(format=FORMAT, versions=[r.record() for r in rows])
    doc.validate()
    return doc


def digest(rows: Iterable[VersionRow]) -> bytes:
    """A digest of what the rows say: equal digests, the same keyring."""
    h = hashlib.sha256()
    for r in sorted(rows, key=lambda r: r.kid):
        for part in (r.kid, r.state, r.origin, r.backend or "", r.key_ref, r.wrapped_root or b"", r.salt,
                     r.check_value, r.created_at, r.activate_at, r.deactivated_at, r.retired_at):
            raw = part if isinstance(part, (bytes, bytearray, memoryview)) else str(part).encode()
            h.update(len(raw).to_bytes(4, "big"))
            h.update(bytes(raw))
    return h.digest()


def insert_row(connection, row: VersionRow) -> None:
    connection.execute(text(
        f"INSERT INTO keyring_versions ({_COLUMNS}) VALUES (:kid, :state, :origin, :backend, :key_ref, "
        ":wrapped_root, :salt, :check_value, :created_at, :activate_at, :deactivated_at, :retired_at, :created_by)"
    ), row.__dict__)


def update_state(connection, kid: str, *, expected: str, state: str, activate_at: Optional[int],
                 deactivated_at: Optional[int], retired_at: Optional[int]) -> None:
    """Change one version's state, if it still is `expected` (compare and
    set: a concurrent change makes this fail, never interleave)."""
    done = connection.execute(text(
        "UPDATE keyring_versions SET state = :state, activate_at = :activate_at, deactivated_at = :deactivated_at, "
        "retired_at = :retired_at WHERE kid = :kid AND state = :expected"
    ), {"kid": kid, "expected": expected, "state": state, "activate_at": activate_at,
        "deactivated_at": deactivated_at, "retired_at": retired_at})
    if done.rowcount != 1:
        from app.services.keyring.errors import Refused

        raise Refused(f"the version {kid} changed meanwhile (it is no longer {expected})")


def retire_row(connection, kid: str, *, retired_at: int) -> None:
    """Retire `kid`, if it still is `decrypt_only`, and destroy its wrapped
    root in the same statement: from then on nothing can unwrap it. A
    bootstrap version's root is derived, not stored; it stays `bootstrap`."""
    done = connection.execute(text(
        "UPDATE keyring_versions SET state = 'retired', retired_at = :at, "
        "origin = CASE WHEN origin = 'wrapped' THEN 'destroyed' ELSE origin END, "
        "backend = CASE WHEN origin = 'wrapped' THEN NULL ELSE backend END, "
        "wrapped_root = NULL "
        "WHERE kid = :kid AND state = 'decrypt_only'"
    ), {"kid": kid, "at": retired_at})
    if done.rowcount != 1:
        from app.services.keyring.errors import Refused

        raise Refused(f"the version {kid} changed meanwhile (it is no longer decrypt_only)")


def replace_root(connection, kid: str, *, expected: bytes, backend: str, key_ref: str, blob: bytes) -> None:
    """Re-wrap one version's root, if the stored wrap is still `expected`."""
    done = connection.execute(text(
        "UPDATE keyring_versions SET backend = :backend, key_ref = :key_ref, wrapped_root = :blob "
        "WHERE kid = :kid AND wrapped_root = :expected"
    ), {"kid": kid, "expected": expected, "backend": backend, "key_ref": key_ref, "blob": blob})
    if done.rowcount != 1:
        from app.services.keyring.errors import Refused

        raise Refused(f"the version {kid} changed meanwhile")


def lock_for_change(connection) -> None:
    """Serialise changes to the key table: one change at a time, against
    every other writer of it. Readers are not blocked."""
    if connection.dialect.name == "postgresql":
        connection.execute(text("LOCK TABLE keyring_versions IN SHARE ROW EXCLUSIVE MODE"))
