# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The revision of an agent grant, an argument policy and a guardrail
configuration.

Each row carries `revision`, mapped as SQLAlchemy's `version_id_col`: a new
row is revision 1, and every UPDATE of the row raises it by one inside a
`WHERE revision = <the revision read>`, so two writers that read the same
revision cannot both write (the second one's flush raises `StaleDataError`).
The gateway reads the revision with the row and names it, with the row's id,
in its decisions and receipts: which version of a policy judged a call.

A writer that edits a row it showed someone (the admin API's update, the
host-tool replace, a bundle that states the revision it was exported at)
says which revision it edited; `expect_revision` refuses the write when the
row has moved on since. Every refusal is the same 409, code
`stale_revision` (`http_conflict`), whichever of the two ways it was caught.

A write that changes only a row's bindings (its resource groups, held in
another table) does not UPDATE the row itself; `touch` makes it do so, so
the revision names the bindings too.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from sqlalchemy import func
from sqlalchemy.orm import Session
from sqlalchemy.orm.exc import StaleDataError

from app.core.refusal import Refusal

# The CHECK on `revision` of every such table (the model's and the migration's).
CK_REVISION = "revision >= 1"

# The code of every revision conflict.
STALE_REVISION = "stale_revision"

# The kinds a revision conflict names.
GRANT = "agent_grant"
ARGUMENT_POLICY = "argument_policy"
GUARDRAIL_CONFIG = "guardrail_config"

# What a conflict calls each kind.
_LABELS = {GRANT: "agent grant", ARGUMENT_POLICY: "argument policy", GUARDRAIL_CONFIG: "guardrail configuration"}


class StaleRevision(Exception):
    """A write against a revision the row no longer has."""

    def __init__(self, kind: str, row_id: str, expected: Optional[int], current: Optional[int]):
        self.kind = kind
        self.row_id = row_id
        self.expected = expected
        self.current = current
        super().__init__(self.message())

    def message(self) -> str:
        what = _LABELS[self.kind]
        if self.expected is None or self.current is None:
            return f"The {what} {self.row_id} was changed by someone else while this change was saved; reload it and try again"
        return (
            f"The {what} {self.row_id} is at revision {self.current}, not {self.expected}: "
            "it was changed since it was read; reload it and try again"
        )

    def context(self) -> Dict[str, Any]:
        """What the conflict is about: the row and the two revisions."""
        return {
            "kind": self.kind,
            "id": self.row_id,
            "expected_revision": self.expected,
            "current_revision": self.current,
        }


def expect_revision(row: Any, expected: Optional[int], kind: str) -> None:
    """Refuse a write made against `expected` when the row is at another
    revision. `None` states no expectation (a new row, a bundle entry that
    names no revision)."""
    if expected is not None and row.revision != expected:
        raise StaleRevision(kind, row.id, expected, row.revision)


def touch(row: Any) -> None:
    """Make the row's own UPDATE happen (and so its revision rise) when only
    its bindings changed."""
    row.updated_at = func.now()


def flush(db: Session, kind: str, row: Any) -> None:
    """Flush, turning a concurrent writer's win into a `StaleRevision`."""
    try:
        db.flush()
    except StaleDataError as e:
        db.rollback()
        raise StaleRevision(kind, getattr(row, "id", "?"), None, None) from e


def http_conflict(e: StaleRevision) -> Refusal:
    """The HTTP refusal of a stale write: 409 `stale_revision`."""
    return Refusal(409, STALE_REVISION, e.message(), **e.context())


def http_conflicts(conflicts: List[StaleRevision], message: str) -> Refusal:
    """The refusal of a document whose entries were made against revisions
    their rows have moved on from: 409 `stale_revision`, each one listed."""
    return Refusal(409, STALE_REVISION, message, conflicts=[e.context() for e in conflicts])
