# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# Reminders for gate exceptions

A gate exception lowers an AI System's production floor to network-bound
keys for a bounded time. Two Assurance Inbox items (category `identity`)
keep the end of that time from arriving unnoticed:

* **expiring** (`warning`): 14 days before `expires_at`, or at grant when
  fewer remain. Raised once per exception; `reminded_at` records it.
* **lapsed** (`critical`): once `expires_at` has passed. From then on the
  system's floor is workload identity again and its bound keys are refused
  by the core; the item says so. Raised once per exception.

A revoked exception raises neither: revoking is a decision somebody made,
not something that happened to them.

Both items offer the same two ways forward: move the system to workload
identity, or grant a new exception. The sweep runs on the assurance
scheduler's tick, under its own lease.
"""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.services.tenant import plan_pause, standing

log = logging.getLogger("brutor-gate-exception-reminders")

#: The Assurance Inbox category of identity findings.
INBOX_CATEGORY_IDENTITY = "identity"
#: How long before an exception expires its reminder is raised.
REMIND_BEFORE = timedelta(days=14)
#: How long after a lapse the sweep still looks for it (a lapse is raised
#: on the first tick after it; this only bounds what each tick reads).
LAPSE_HORIZON = timedelta(days=30)
#: Exceptions handled per sweep, nearest expiry first; the rest wait for
#: the next tick.
MAX_PER_SWEEP = 500
#: The lease the sweep runs under.
LEASE_NAME = "gate_exception_reminders"

DOCS_WORKLOAD_IDENTITY = "https://docs.brutor.ai/build-demo-system-agent/identity/production/"


def expiring_fingerprint(exception: Any) -> str:
    return f"identity:exception_expiring:{exception.ai_system_id}:{exception.id}"


def lapsed_fingerprint(exception: Any) -> str:
    return f"identity:exception_lapsed:{exception.ai_system_id}:{exception.id}"


def _aware(value: datetime) -> datetime:
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value


def _actions(exception: Any) -> List[Dict[str, Any]]:
    return [
        {"label": "Move the system to workload identity", "href": DOCS_WORKLOAD_IDENTITY},
        {
            "label": "Grant a new exception",
            "route": f"/v1/admin/ai-systems/{exception.ai_system_id}/gate-exceptions",
        },
    ]


def _evidence(exception: Any) -> Dict[str, Any]:
    return {
        "exception_id": exception.id,
        "ai_system_id": exception.ai_system_id,
        "requirement": exception.requirement,
        "granted_level": exception.granted_level,
        "granted_by": exception.granted_by,
        "expires_at": _aware(exception.expires_at).isoformat(),
        "actions": _actions(exception),
    }


def _already_raised(db: Session, tenant_id: str, fingerprint: str) -> bool:
    from app.database.models.assurance_inbox import AssuranceInboxItem

    return (
        db.query(AssuranceInboxItem.id)
        .filter(AssuranceInboxItem.tenant_id == tenant_id, AssuranceInboxItem.fingerprint == fingerprint)
        .first()
        is not None
    )


def remind(db: Session, exception: Any, *, now: Optional[datetime] = None, inbox: Any = None) -> Optional[str]:
    """Raise the item `exception` is due for, if any: `"expiring"`,
    `"lapsed"` or None. Flushes; the caller commits."""
    from app.services.assurance_inbox import AssuranceInboxService

    if exception.revoked_at is not None:
        return None
    now = now or datetime.now(timezone.utc)
    inbox = inbox or AssuranceInboxService()
    expires_at = _aware(exception.expires_at)
    day = expires_at.date().isoformat()

    if expires_at <= now:
        fingerprint = lapsed_fingerprint(exception)
        if _already_raised(db, exception.tenant_id, fingerprint):
            return None
        item = inbox.raise_item(
            db,
            tenant_id=exception.tenant_id,
            ai_system_id=exception.ai_system_id,
            category=INBOX_CATEGORY_IDENTITY,
            severity="critical",
            fingerprint=fingerprint,
            title=(
                f"The gate exception of this AI System lapsed on {day}: its production floor is "
                "workload identity again, and its network-bound keys are refused"
            ),
            evidence=_evidence(exception),
        )
        return "lapsed" if item is not None else None

    if exception.reminded_at is None and expires_at - now <= REMIND_BEFORE:
        item = inbox.raise_item(
            db,
            tenant_id=exception.tenant_id,
            ai_system_id=exception.ai_system_id,
            category=INBOX_CATEGORY_IDENTITY,
            severity="warning",
            fingerprint=expiring_fingerprint(exception),
            title=(
                f"The gate exception of this AI System expires on {day}: after that its production "
                "floor is workload identity again"
            ),
            evidence=_evidence(exception),
        )
        if item is None:
            # Not raised (the inbox refused it and logged why): try again on
            # the next sweep rather than record a reminder nobody got.
            return None
        exception.reminded_at = now
        db.flush()
        return "expiring"
    return None


def sweep(db: Session, *, now: Optional[datetime] = None) -> int:
    """Raise every reminder that is due. Returns how many were raised."""
    from app.database.models.ai_system_gate_exception import AISystemGateException

    now = now or datetime.now(timezone.utc)
    candidates = (
        plan_pause.running(
            standing.working(db.query(AISystemGateException), AISystemGateException.tenant_id, standing.START_WORK),
            AISystemGateException.ai_system_id)
        .filter(
            AISystemGateException.revoked_at.is_(None),
            AISystemGateException.expires_at <= now + REMIND_BEFORE,
            AISystemGateException.expires_at > now - LAPSE_HORIZON,
            or_(
                AISystemGateException.reminded_at.is_(None),
                AISystemGateException.expires_at <= now,
            ),
        )
        .order_by(AISystemGateException.expires_at.desc())
        .limit(MAX_PER_SWEEP)
        .all()
    )
    raised = 0
    for exception in candidates:
        if remind(db, exception, now=now) is not None:
            raised += 1
    return raised


def run_once() -> int:
    """One sweep in its own session (the scheduler's tick)."""
    from app.database import SessionLocal

    db = SessionLocal()
    try:
        raised = sweep(db)
        db.commit()
        return raised
    except Exception:
        db.rollback()
        log.exception("gate exception reminders: sweep failed")
        return 0
    finally:
        db.close()


__all__ = [
    "INBOX_CATEGORY_IDENTITY",
    "LEASE_NAME",
    "REMIND_BEFORE",
    "expiring_fingerprint",
    "lapsed_fingerprint",
    "remind",
    "run_once",
    "sweep",
]
