# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# Reminders and escalation of a pending approval hold

A hold waits for a person, by default for a day. Waiting silently for a day
is how a hold expires unseen and the agent's work is lost, so a pending hold
speaks up twice:

* **reminder** (`warning`): once a share of its window has passed (half, by
  default), an Assurance Inbox item for the people who can decide it;
* **escalation** (`critical`): at a later share (80 %, by default), an item
  that names the AI System's owner and the tenant's administrators who may
  approve, so the hold reaches someone with the authority to decide it.

Both are items of category `approval_timeout`, so the tenant's notification
channels (Slack, webhooks) carry them by their subscriptions. Each is raised
once per hold (`tool_approval_requests.reminded_at` / `escalated_at`); a hold
that is decided, expired or past its deadline raises neither. The shares are
configured per group and per tenant (`app/constants/approval_window.py`:
earliest wins down the chain, 0 for none, then the tenant, then the
platform). The sweep runs every `TICK_SECONDS` under its own lease, so a
short window is reminded on time too.
"""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from app.constants import approvals as approval_status
from app.constants.approval_window import (
    PLATFORM_ESCALATION_PERCENT,
    PLATFORM_REMINDER_PERCENT,
    effective_percent,
)
from app.services.tenant import standing

log = logging.getLogger("brutor-approval-reminders")

#: The inbox category of a hold's reminder and escalation.
INBOX_CATEGORY = "approval_timeout"
LEASE_NAME = "approval_reminders"
#: How often the sweep runs: a hold's shortest window is a minute.
TICK_SECONDS = 15
#: Holds handled per sweep, earliest deadline first.
MAX_PER_SWEEP = 500
#: How many approvers an escalation names.
MAX_APPROVERS_NAMED = 20
APPROVE_PERMISSION = "tool_approval:manage"

STAGE_REMINDER = "reminder"
STAGE_ESCALATION = "escalation"


def reminder_fingerprint(request_id: str) -> str:
    return f"approval:reminder:{request_id}"


def escalation_fingerprint(request_id: str) -> str:
    return f"approval:escalation:{request_id}"


def _aware(value: datetime) -> datetime:
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value


@dataclass(frozen=True)
class Shares:
    """When a hold raised for a group reminds and escalates (percent of its
    window; 0 = never), and where each comes from."""

    reminder: int
    reminder_source: str
    escalation: int
    escalation_source: str


def shares_for(group: Any, tenant: Any) -> Shares:
    """The shares of a hold raised for `group` (None: the tenant's and
    the platform's)."""
    chain = [] if group is None else [group, *reversed(group.get_ancestors())]
    reminder, r_source, _ = effective_percent(
        ((g.id, g.approval_reminder_percent) for g in chain),
        getattr(tenant, "default_approval_reminder_percent", None), PLATFORM_REMINDER_PERCENT,
    )
    escalation, e_source, _ = effective_percent(
        ((g.id, g.approval_escalation_percent) for g in chain),
        getattr(tenant, "default_approval_escalation_percent", None), PLATFORM_ESCALATION_PERCENT,
    )
    return Shares(reminder, r_source, escalation, e_source)


def due(created_at: datetime, expires_at: datetime, percent: int, now: datetime) -> bool:
    """Whether `percent` of the window from `created_at` to `expires_at`
    has passed at `now` (never for 0)."""
    if percent <= 0:
        return False
    created_at, expires_at = _aware(created_at), _aware(expires_at)
    window = (expires_at - created_at).total_seconds()
    if window <= 0:
        return False
    return (now - created_at).total_seconds() >= window * percent / 100.0


def _approvers(db: Session, tenant_id: str) -> List[str]:
    """The active administrators of the tenant who may approve a hold."""
    from app.database.models.admin import TenantAdmin

    admins = (
        db.query(TenantAdmin)
        .filter(TenantAdmin.tenant_id == tenant_id, TenantAdmin.is_active.is_(True))
        .order_by(TenantAdmin.username)
        .all()
    )
    return [a.username for a in admins if a.has_permission(APPROVE_PERMISSION)][:MAX_APPROVERS_NAMED]


def _left(expires_at: datetime, now: datetime) -> str:
    seconds = max(0, int((_aware(expires_at) - now).total_seconds()))
    if seconds >= 3600:
        return f"{seconds // 3600} h {seconds % 3600 // 60} min"
    if seconds >= 60:
        return f"{seconds // 60} min"
    return f"{seconds} s"


def _evidence(request: Any, system: Any, now: datetime, shares: Shares) -> Dict[str, Any]:
    return {
        "approval_request_id": request.id,
        "capability_type": request.capability_type,
        "capability_name": request.capability_name,
        "requester_display": request.requester_display,
        "requester_group_id": request.requester_group_id,
        "created_at": _aware(request.created_at).isoformat(),
        "expires_at": _aware(request.expires_at).isoformat(),
        "time_left": _left(request.expires_at, now),
        "reminder_percent": shares.reminder,
        "escalation_percent": shares.escalation,
        "ai_system_id": getattr(system, "id", None),
        "actions": [{"label": "Decide the hold", "route": f"/v1/admin/approvals/{request.id}"}],
    }


def remind(
    db: Session, request: Any, *, now: Optional[datetime] = None, inbox: Any = None,
    systems: Optional[Dict[str, Optional[str]]] = None,
) -> Optional[str]:
    """Raise what a pending hold is due for: `"escalation"`, `"reminder"`
    or None. An escalation that is due stands for the reminder too. Flushes;
    the caller commits."""
    from app.database.models.resource_group import ResourceGroup
    from app.database.models.tenant import Tenant
    from app.services.ai_system_composition import nearest_ai_system_map
    from app.services.assurance_inbox import AssuranceInboxService

    now = now or datetime.now(timezone.utc)
    if request.status != approval_status.PENDING or _aware(request.expires_at) <= now:
        return None
    if request.escalated_at is not None:
        return None
    inbox = inbox or AssuranceInboxService()
    group = (
        db.query(ResourceGroup)
        .filter(ResourceGroup.id == request.requester_group_id, ResourceGroup.tenant_id == request.tenant_id)
        .first()
    )
    tenant = db.query(Tenant).filter(Tenant.id == request.tenant_id).first()
    shares = shares_for(group, tenant)
    systems = systems if systems is not None else nearest_ai_system_map(db, request.tenant_id)
    system_id = systems.get(request.requester_group_id) if request.requester_group_id else None
    system = db.query(ResourceGroup).filter(ResourceGroup.id == system_id).first() if system_id else None
    name = f"{request.capability_type} {request.capability_name}"
    left = _left(request.expires_at, now)

    if due(request.created_at, request.expires_at, shares.escalation, now):
        approvers = _approvers(db, request.tenant_id)
        owner = getattr(system, "owner", None)
        evidence = _evidence(request, system, now, shares)
        evidence["escalated_to"] = {"owner": owner, "approvers": approvers}
        named = ", ".join(([f"owner {owner}"] if owner else []) + approvers) or "the tenant's administrators"
        item = inbox.raise_item(
            db, tenant_id=request.tenant_id, ai_system_id=system_id, category=INBOX_CATEGORY,
            severity="critical", fingerprint=escalation_fingerprint(request.id),
            title=(f"A held call ({name}) is still waiting for a decision and expires in {left}: "
                   f"escalated to {named}"),
            evidence=evidence,
        )
        if item is None:
            return None  # not raised: the next sweep tries again
        request.escalated_at = now
        if request.reminded_at is None:
            request.reminded_at = now
        db.flush()
        return STAGE_ESCALATION

    if request.reminded_at is None and due(request.created_at, request.expires_at, shares.reminder, now):
        item = inbox.raise_item(
            db, tenant_id=request.tenant_id, ai_system_id=system_id, category=INBOX_CATEGORY,
            severity="warning", fingerprint=reminder_fingerprint(request.id),
            title=f"A held call ({name}) is waiting for a decision and expires in {left}",
            evidence=_evidence(request, system, now, shares),
        )
        if item is None:
            return None
        request.reminded_at = now
        db.flush()
        return STAGE_REMINDER
    return None


def sweep(db: Session, *, now: Optional[datetime] = None) -> int:
    """Raise every reminder and escalation that is due. Returns how many."""
    from app.database.models.tool_approval_request import ToolApprovalRequest
    from app.services.ai_system_composition import nearest_ai_system_map

    now = now or datetime.now(timezone.utc)
    candidates = (
        standing.working(db.query(ToolApprovalRequest), ToolApprovalRequest.tenant_id, standing.NOTIFY)
        .filter(
            ToolApprovalRequest.status == approval_status.PENDING,
            ToolApprovalRequest.expires_at > now,
            # An escalated hold has said everything it will.
            ToolApprovalRequest.escalated_at.is_(None),
        )
        .order_by(ToolApprovalRequest.expires_at.asc())
        .limit(MAX_PER_SWEEP)
        .all()
    )
    systems: Dict[str, Dict[str, Optional[str]]] = {}
    raised = 0
    for request in candidates:
        if request.tenant_id not in systems:
            systems[request.tenant_id] = nearest_ai_system_map(db, request.tenant_id)
        if remind(db, request, now=now, systems=systems[request.tenant_id]) is not None:
            raised += 1
    return raised


def run_once() -> int:
    """One sweep in its own session."""
    from app.database import SessionLocal

    db = SessionLocal()
    try:
        raised = sweep(db)
        db.commit()
        return raised
    except Exception:
        db.rollback()
        log.exception("approval reminders: sweep failed")
        return 0
    finally:
        db.close()


async def reminder_loop() -> None:
    from app.services.scheduler_leader import run_as_leader

    while True:
        try:
            await asyncio.to_thread(run_as_leader, LEASE_NAME, run_once)
        except asyncio.CancelledError:
            raise
        except Exception:
            log.exception("approval reminders: tick crashed")
        await asyncio.sleep(TICK_SECONDS)


def start_reminders() -> asyncio.Task:
    """Spawn the loop. Call once at startup."""
    return asyncio.create_task(reminder_loop(), name="approval-reminders")


__all__ = [
    "INBOX_CATEGORY",
    "LEASE_NAME",
    "Shares",
    "due",
    "escalation_fingerprint",
    "remind",
    "reminder_fingerprint",
    "run_once",
    "shares_for",
    "start_reminders",
    "sweep",
]
