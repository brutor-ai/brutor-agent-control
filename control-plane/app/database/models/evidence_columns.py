# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# Shared column builders for the evidence-programme models

Every evidence-programme table carries the same `created_at` / `updated_at` shape and the
same `to_dict()` conversions; these builders keep the ten models from
restating them. Each call returns a NEW `Column` — a Column object cannot
be shared between tables.

`server_default`s mirror `alembic/versions/20260920_1000_a178_evidence_programme.py`
exactly (pinned by `tests/test_orm_server_defaults_match_migrations.py`).
"""

from __future__ import annotations

from datetime import date, datetime, timezone
from typing import Any, Optional

from sqlalchemy import CheckConstraint, Column, DateTime, Index, Integer, String, func, text


# --- seal retry state ------------------------------------------------------------
#
# A row whose record the core seals later than it is written (judged
# evidence) says where its seal stands. NULL: no seal was attempted for it
# (a deterministic check's result, a review not yet graded).

SEAL_STATE_SEALED = "sealed"
#: A retry is scheduled at `seal_next_attempt_at`.
SEAL_STATE_PENDING = "pending"
#: The retries were used up; re-armed when a seal for the tenant succeeds.
SEAL_STATE_EXHAUSTED = "exhausted"
#: The core refused the record (it is invalid): never retried.
SEAL_STATE_REFUSED = "refused"
SEAL_STATES = (SEAL_STATE_SEALED, SEAL_STATE_PENDING, SEAL_STATE_EXHAUSTED, SEAL_STATE_REFUSED)
#: States that are not sealed, and will be (or might be once re-armed).
SEAL_STATES_UNSEALED = (SEAL_STATE_PENDING, SEAL_STATE_EXHAUSTED, SEAL_STATE_REFUSED)
SEAL_DETAIL_CHARS = 300

SEAL_STATE_COMMENT = (
    "Seal of this row's evidence record: sealed | pending (a retry is scheduled) | exhausted "
    "(retries used up; re-armed when a seal for the tenant succeeds) | refused (the core refused "
    "the record; never retried). NULL: no seal attempted"
)
SEAL_ATTEMPTS_COMMENT = "Seal attempts made (an in-call retry series counts as one)"
SEAL_NEXT_COMMENT = "When the retry pass seals this row again; set exactly when seal_state is pending"
SEAL_ERROR_COMMENT = "Error code of the last failed seal attempt; NULL once sealed"
SEAL_DETAIL_COMMENT = "Detail of the last failed seal attempt (bounded); NULL once sealed"

SEAL_STATE_CHECK = "seal_state IN ('sealed','pending','exhausted','refused')"
#: A next attempt exactly on a pending row (a NULL state takes the ELSE arm).
SEAL_DUE_CHECK = (
    "CASE WHEN seal_state = 'pending' THEN seal_next_attempt_at IS NOT NULL "
    "ELSE seal_next_attempt_at IS NULL END"
)
SEAL_DUE_WHERE = "seal_state = 'pending'"


def seal_retry_columns() -> tuple:
    """`(seal_state, seal_attempts, seal_next_attempt_at, seal_error,
    seal_detail)`, new Column objects for one table. Mirrors
    `alembic/versions/*_fxb_evidence_judged_seal.py`."""
    return (
        Column("seal_state", String(16), nullable=True, comment=SEAL_STATE_COMMENT),
        Column(
            "seal_attempts", Integer, nullable=False, default=0, server_default="0",
            comment=SEAL_ATTEMPTS_COMMENT,
        ),
        Column("seal_next_attempt_at", DateTime(timezone=True), nullable=True, comment=SEAL_NEXT_COMMENT),
        Column("seal_error", String(32), nullable=True, comment=SEAL_ERROR_COMMENT),
        Column("seal_detail", String(SEAL_DETAIL_CHARS), nullable=True, comment=SEAL_DETAIL_COMMENT),
    )


def seal_retry_table_args(short: str, due_index: str) -> tuple:
    """The state and due-time checks and the due-row index of one table."""
    return (
        CheckConstraint(SEAL_STATE_CHECK, name=f"ck_{short}_seal_state"),
        CheckConstraint(SEAL_DUE_CHECK, name=f"ck_{short}_seal_due"),
        Index(
            due_index,
            "seal_next_attempt_at",
            postgresql_where=text(SEAL_DUE_WHERE),
            sqlite_where=text(SEAL_DUE_WHERE),
        ),
    )


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def created_at_column() -> Column:
    return Column(
        "created_at",
        DateTime(timezone=True),
        nullable=False,
        default=utcnow,
        server_default=func.now(),
    )


def updated_at_column() -> Column:
    return Column(
        "updated_at",
        DateTime(timezone=True),
        nullable=False,
        default=utcnow,
        onupdate=utcnow,
        server_default=func.now(),
    )


def iso(value: Optional[Any]) -> Optional[str]:
    """datetime / date → ISO-8601; None stays None."""
    if value is None:
        return None
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    return str(value)


def number(value: Optional[Any]) -> Optional[float]:
    """NUMERIC (Decimal) → float for JSON; None stays None."""
    return None if value is None else float(value)


def check_vocab(field: str, value: Optional[str], allowed, *, nullable: bool = False):
    """Validator body shared by every vocabulary column."""
    if value is None and nullable:
        return value
    if value not in allowed:
        raise ValueError(f"{field} must be one of {sorted(allowed)}, got {value!r}")
    return value


__all__ = [
    "SEAL_DETAIL_CHARS",
    "SEAL_STATES",
    "SEAL_STATES_UNSEALED",
    "SEAL_STATE_EXHAUSTED",
    "SEAL_STATE_PENDING",
    "SEAL_STATE_REFUSED",
    "SEAL_STATE_SEALED",
    "seal_retry_columns",
    "seal_retry_table_args",
    "utcnow",
    "created_at_column",
    "updated_at_column",
    "iso",
    "number",
    "check_vocab",
]
