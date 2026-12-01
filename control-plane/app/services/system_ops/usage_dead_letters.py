# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Usage dead letters: list, inspect and re-insert `usage_log_dead_letters`.

A usage record the database kept refusing is set aside by the Core Gateway
in `usage_log_dead_letters` (and raised in its tenant's Inbox as a
`capture_gap`). An administrator corrects it if needed and re-inserts it into
`usage_logs` from here.

A re-insert is one transaction: the dead letter is locked, the record (with
any corrections) is inserted `ON CONFLICT (request_id) DO NOTHING`, the dead
letter is resolved and the System audit row is written. So it is idempotent:

* a record whose `request_id` is already in the ledger resolves as
  `already_in_ledger`, and nothing is inserted;
* a resolved dead letter answers its resolution again (`already_resolved`),
  and nothing is inserted;
* a record the database refuses again leaves the dead letter open with the
  refusal (`last_reinsert_error`), and that attempt is audited too.

Tenant isolation: a tenant's administrator sees and re-inserts only the
tenant's records. A record whose tenant could not be read (it no longer
decoded) is the installation operator's, who names its tenant as a
correction.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, Optional, Tuple

from sqlalchemy import func, select
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlalchemy.orm import Session

from app.database.models.system_operation_log import (
    ACTION_USAGE_DEAD_LETTER_REINSERT,
    SCOPE_USAGE_DEAD_LETTER,
)
from app.database.models.tenant import Tenant
from app.database.models.usage_log import UsageLog
from app.database.models.usage_log_dead_letter import UsageLogDeadLetter
from app.services.system_ops.audit_row import write_system_operation

RESOLUTION_REINSERTED = "reinserted"
RESOLUTION_ALREADY_IN_LEDGER = "already_in_ledger"

OUTCOME_REINSERTED = RESOLUTION_REINSERTED
OUTCOME_ALREADY_IN_LEDGER = RESOLUTION_ALREADY_IN_LEDGER
OUTCOME_ALREADY_RESOLVED = "already_resolved"
OUTCOME_REFUSED = "refused"

# The columns of a usage record as the Core Gateway writes it: the only ones
# a re-insert writes, and the only ones a correction may name.
USAGE_ROW_COLUMNS: Tuple[str, ...] = (
    "tenant_id", "user_id", "group_id", "ancestry_path", "group_name",
    "resource_type", "resource_id", "resource_name",
    "prompt_tokens", "completion_tokens", "total_tokens",
    "model_name", "provider",
    "mcp_tool_name", "mcp_call_count", "mcp_execution_time_ms", "mcp_data_size_bytes",
    "estimated_cost", "currency", "prompt_cost", "completion_cost",
    "request_id", "status_code", "response_time_ms",
    "http_method", "endpoint", "client_ip", "user_agent",
    "is_inherited", "inherited_from_group_id", "created_at",
)

STATUSES = ("open", "resolved", "all")


class DeadLetterNotFound(Exception):
    """No dead letter with that id that the caller may see."""


class InvalidCorrection(ValueError):
    """A correction the re-insert does not accept."""


# ---------------------------------------------------------------------------
# Reads
# ---------------------------------------------------------------------------


def _visible(query, tenant_id: str, unattributed: bool):
    """Narrow `query` to the dead letters the caller may see: the tenant's,
    or (installation operator, `unattributed`) those of no known tenant."""
    if unattributed:
        return query.where(UsageLogDeadLetter.tenant_id.is_(None))
    return query.where(UsageLogDeadLetter.tenant_id == tenant_id)


def _row_dict(dl: UsageLogDeadLetter) -> Dict[str, Any]:
    return dl.usage_row if isinstance(dl.usage_row, dict) else {}


def summary(dl: UsageLogDeadLetter) -> Dict[str, Any]:
    row = _row_dict(dl)
    return {
        "id": dl.id,
        "tenant_id": dl.tenant_id,
        "request_id": dl.request_id,
        "resource_type": row.get("resource_type"),
        "resource_id": row.get("resource_id"),
        "model_name": row.get("model_name"),
        "decodes": isinstance(dl.usage_row, dict),
        "error": dl.error,
        "attempts": dl.attempts,
        "first_failed_at": dl.first_failed_at,
        "recorded_at": dl.recorded_at,
        "resolution": dl.resolution,
        "resolved_at": dl.resolved_at,
        "resolved_by": dl.resolved_by,
        "last_reinsert_error": dl.last_reinsert_error,
        "last_reinsert_at": dl.last_reinsert_at,
    }


def _in_ledger(db: Session, request_id: Optional[str]) -> bool:
    if not request_id:
        return False
    return db.execute(
        select(func.count()).select_from(UsageLog).where(UsageLog.request_id == request_id)
    ).scalar_one() > 0


def detail(dl: UsageLogDeadLetter, db: Session) -> Dict[str, Any]:
    out = summary(dl)
    out["usage_row"] = dl.usage_row
    out["resolved_row"] = dl.resolved_row
    out["in_ledger"] = _in_ledger(db, dl.request_id)
    return out


def list_dead_letters(
    db: Session,
    *,
    tenant_id: str,
    unattributed: bool = False,
    status: str = "open",
    limit: int = 50,
    offset: int = 0,
) -> Dict[str, Any]:
    if status not in STATUSES:
        raise ValueError(f"status must be one of {', '.join(STATUSES)}")
    base = _visible(select(UsageLogDeadLetter), tenant_id, unattributed)
    counted = _visible(select(func.count()).select_from(UsageLogDeadLetter), tenant_id, unattributed)
    open_count = db.execute(counted.where(UsageLogDeadLetter.resolution.is_(None))).scalar_one()
    if status == "open":
        base = base.where(UsageLogDeadLetter.resolution.is_(None))
        counted = counted.where(UsageLogDeadLetter.resolution.is_(None))
    elif status == "resolved":
        base = base.where(UsageLogDeadLetter.resolution.is_not(None))
        counted = counted.where(UsageLogDeadLetter.resolution.is_not(None))
    total = db.execute(counted).scalar_one()
    rows = db.execute(
        base.order_by(UsageLogDeadLetter.recorded_at.desc(), UsageLogDeadLetter.id)
        .limit(limit)
        .offset(offset)
    ).scalars().all()
    return {
        "items": [summary(r) for r in rows],
        "total": total,
        "open": open_count,
    }


def get_dead_letter(db: Session, dead_letter_id: str, *, tenant_id: str, operator: bool) -> UsageLogDeadLetter:
    """The dead letter `dead_letter_id`, if the caller may see it: the
    tenant's own, or (installation operator) one of no known tenant."""
    dl = db.get(UsageLogDeadLetter, dead_letter_id)
    if dl is None:
        raise DeadLetterNotFound(dead_letter_id)
    if dl.tenant_id == tenant_id or (dl.tenant_id is None and operator):
        return dl
    raise DeadLetterNotFound(dead_letter_id)


# ---------------------------------------------------------------------------
# Re-insert
# ---------------------------------------------------------------------------


def _parse_datetime(value: Any) -> Any:
    if isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError as exc:
            raise InvalidCorrection(f"created_at is not an ISO 8601 time: {value!r}") from exc
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    return value


def build_row(
    dl: UsageLogDeadLetter,
    corrections: Optional[Dict[str, Any]],
    *,
    db: Session,
) -> Dict[str, Any]:
    """The record a re-insert writes: the stored one with `corrections`
    applied. Only the gateway's columns are written; the tenant is the dead
    letter's (a record of no known tenant takes its tenant from the
    corrections, and that tenant must exist); a request_id the record has
    cannot be changed."""
    corrections = dict(corrections or {})
    unknown = sorted(set(corrections) - set(USAGE_ROW_COLUMNS))
    if unknown:
        raise InvalidCorrection(f"not a usage record column: {', '.join(unknown)}")
    stored = _row_dict(dl)
    if "tenant_id" in corrections:
        if dl.tenant_id is not None and corrections["tenant_id"] != dl.tenant_id:
            raise InvalidCorrection("the record's tenant cannot be changed")
        if dl.tenant_id is None:
            tenant = corrections["tenant_id"]
            if not isinstance(tenant, str) or db.get(Tenant, tenant) is None:
                raise InvalidCorrection(f"no tenant {tenant!r}")
    if dl.tenant_id is None and "tenant_id" not in corrections:
        raise InvalidCorrection("this record names no tenant: give its tenant_id as a correction")
    if "request_id" in corrections and dl.request_id and corrections["request_id"] != dl.request_id:
        raise InvalidCorrection("the record's request_id cannot be changed")
    row = {c: stored.get(c) for c in USAGE_ROW_COLUMNS if c in stored}
    row.update(corrections)
    if dl.tenant_id is not None:
        row["tenant_id"] = dl.tenant_id
    if not row.get("request_id"):
        raise InvalidCorrection("the record has no request_id: give one as a correction")
    if row.get("created_at") is None:
        row["created_at"] = dl.first_failed_at
    else:
        row["created_at"] = _parse_datetime(row["created_at"])
    return row


def _insert_ignoring_duplicate(db: Session, row: Dict[str, Any]) -> bool:
    """Insert `row` into `usage_logs` unless its request_id is there. True
    when it was inserted."""
    dialect = db.get_bind().dialect.name
    if dialect == "postgresql":
        from sqlalchemy.dialects.postgresql import insert
    else:
        from sqlalchemy.dialects.sqlite import insert
    stmt = (
        insert(UsageLog.__table__)
        .values(**row)
        .on_conflict_do_nothing(index_elements=["request_id"])
        .returning(UsageLog.__table__.c.id)
    )
    return db.execute(stmt).first() is not None


def _jsonable(row: Dict[str, Any]) -> Dict[str, Any]:
    return {k: (v.isoformat() if isinstance(v, datetime) else v) for k, v in row.items()}


def _state(dl: UsageLogDeadLetter) -> Dict[str, Any]:
    return {
        "resolution": dl.resolution,
        "resolved_at": dl.resolved_at.isoformat() if dl.resolved_at else None,
        "resolved_by": dl.resolved_by,
        "last_reinsert_error": dl.last_reinsert_error,
    }


def reinsert(
    db: Session,
    dead_letter_id: str,
    *,
    tenant_id: str,
    operator: bool,
    actor,
    corrections: Optional[Dict[str, Any]],
    reason: str,
    request=None,
) -> Dict[str, Any]:
    """Re-insert one dead letter (module docstring). Commits."""
    dl = get_dead_letter(db, dead_letter_id, tenant_id=tenant_id, operator=operator)
    # Lock it: two administrators re-inserting at once resolve it once.
    dl = db.execute(
        select(UsageLogDeadLetter).where(UsageLogDeadLetter.id == dl.id).with_for_update()
    ).scalar_one()
    before = _state(dl)
    payload = {"reason": reason, "corrections": corrections or {}}
    target_tenant = dl.tenant_id

    def audit(outcome: str, extra: Optional[Dict[str, Any]] = None) -> None:
        write_system_operation(
            db=db,
            actor=actor,
            action=ACTION_USAGE_DEAD_LETTER_REINSERT,
            tenant_id=target_tenant,
            scope_kind=SCOPE_USAGE_DEAD_LETTER,
            scope_id=dl.id,
            payload={**payload, "outcome": outcome, **(extra or {})},
            before_state=before,
            after_state=_state(dl),
            request=request,
            commit=False,
        )

    if dl.resolution is not None:
        audit(OUTCOME_ALREADY_RESOLVED)
        db.commit()
        return {"outcome": OUTCOME_ALREADY_RESOLVED, "dead_letter": detail(dl, db)}

    row = build_row(dl, corrections, db=db)
    target_tenant = row["tenant_id"]
    now = datetime.now(timezone.utc)
    savepoint = db.begin_nested()
    try:
        inserted = _insert_ignoring_duplicate(db, row)
        savepoint.commit()
    except (IntegrityError, DBAPIError) as exc:
        savepoint.rollback()
        message = str(getattr(exc, "orig", exc)).strip().splitlines()[0]
        dl.last_reinsert_error = message
        dl.last_reinsert_at = now
        audit(OUTCOME_REFUSED, {"error": message})
        db.commit()
        return {"outcome": OUTCOME_REFUSED, "error": message, "dead_letter": detail(dl, db)}

    dl.resolution = RESOLUTION_REINSERTED if inserted else RESOLUTION_ALREADY_IN_LEDGER
    dl.resolved_at = now
    dl.resolved_by = str(getattr(actor, "username", None) or getattr(actor, "id", ""))
    dl.resolved_row = _jsonable(row)
    dl.last_reinsert_error = None
    dl.last_reinsert_at = now
    if dl.tenant_id is None:
        dl.tenant_id = row["tenant_id"]
    audit(dl.resolution, {"request_id": row["request_id"]})
    db.commit()
    return {"outcome": dl.resolution, "dead_letter": detail(dl, db)}
