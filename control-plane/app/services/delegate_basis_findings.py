# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# Delegates returning outcomes without a valid basis

A delegate whose contract asks for a basis (what its outcome rests on) and
that returns an outcome with the basis missing or invalid gives its caller
nothing to rely on. Each such served call is already on the run and in the
report; this sweep puts it in front of a person: one Assurance Inbox item
(category `delegate_basis_nonconforming`, `warning`) per caller and delegate
per UTC day with at least one such call, raised on the **delegate** (its
owner fixes the reporting), whether or not the delegate counts basis
deviations in its health.

  * A basis the gateway could not seal because the tenant's record-id key
    was unavailable (`record_key_unavailable`) is the gateway's fault, not
    the delegate's: left out.
  * A later sweep of the same day raises again only when the day's count
    grew, with the day's totals (the inbox's dedup then counts the
    occurrence and merges the evidence); the same totals raise nothing.
  * The evidence holds counts, outcome ids and run ids: never a record id,
    clear or hashed, and never the raw basis text.

The day of a call is the UTC day its segment began. Each sweep reads the
segments finalized since `since` (the scheduler passes the start of its
look-back), takes the days they fall on, and totals each such day over all
of its segments, so a segment finalized late is counted with its day.
"""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from app.constants.outcomes import (
    BASIS_DEVIATIONS,
    BASIS_INVALID,
    BASIS_MISSING,
    PROBLEM_RECORD_KEY_UNAVAILABLE,
)
from app.services.tenant import standing

log = logging.getLogger("brutor-delegate-basis-findings")

INBOX_CATEGORY = "delegate_basis_nonconforming"
SEVERITY = "warning"
#: The lease the sweep runs under.
LEASE_NAME = "delegate_basis_findings"
#: How far back each sweep reads finalized segments: a sweep that did not run
#: for up to this long still raises every day it missed.
LOOKBACK = timedelta(days=7)
#: The evidence lists are bounded.
MAX_OUTCOME_IDS = 10
MAX_RUN_IDS = 5
#: Name of a caller the ledger could not attribute to an AI System.
UNATTRIBUTED = "unattributed"


def fingerprint(caller_id: Optional[str], delegate_id: str, day: str) -> str:
    return f"{INBOX_CATEGORY}:{caller_id or UNATTRIBUTED}:{delegate_id}:{day}"


def _day_bounds(day: str) -> Tuple[datetime, datetime]:
    start = datetime.strptime(day, "%Y-%m-%d").replace(tzinfo=timezone.utc)
    return start, start + timedelta(days=1)


def _day_of(value: datetime) -> str:
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).strftime("%Y-%m-%d")


def _deviating(segment):
    """A served call whose basis deviated through the delegate's doing."""
    problem = segment.outcome_basis["problem"].as_string()
    return (
        segment.outcome_basis_conformance.in_(BASIS_DEVIATIONS),
        segment.a2a_task_state.isnot(None),
        or_(problem.is_(None), problem != PROBLEM_RECORD_KEY_UNAVAILABLE),
    )


def _touched(db: Session, tenant_id: str, since: datetime) -> List[Tuple[Optional[str], str, str]]:
    """(caller, delegate, day) of the deviating segments finalized since
    `since`."""
    from app.database.models.ai_system_run_segment import AISystemRunSegment as S

    keys = set()
    for caller, delegate, first in (
        db.query(S.caller_system_id, S.segment_system_id, S.first_action_at)
        .filter(S.tenant_id == tenant_id, S.created_at >= since, *_deviating(S))
        .all()
    ):
        keys.add((caller, delegate, _day_of(first)))
    return sorted(keys, key=lambda k: (k[2], k[1], k[0] or ""))


def _day_totals(db: Session, tenant_id: str, caller: Optional[str], delegate: str,
                day: str) -> Dict[str, Any]:
    from app.database.models.ai_system_run_segment import AISystemRunSegment as S

    start, end = _day_bounds(day)
    problem = S.outcome_basis["problem"].as_string()
    rows = (
        db.query(S.outcome_basis_conformance, problem, S.outcome_id, S.run_id, S.first_action_at)
        .filter(
            S.tenant_id == tenant_id,
            S.segment_system_id == delegate,
            S.caller_system_id.is_(None) if caller is None else S.caller_system_id == caller,
            S.first_action_at >= start,
            S.first_action_at < end,
            *_deviating(S),
        )
        .order_by(S.first_action_at, S.id)
        .all()
    )
    missing = sum(1 for r in rows if r[0] == BASIS_MISSING)
    invalid = sum(1 for r in rows if r[0] == BASIS_INVALID)
    by_problem: Dict[str, int] = {}
    for conformance, prob, _oid, _run, _at in rows:
        if conformance == BASIS_INVALID and prob:
            by_problem[prob] = by_problem.get(prob, 0) + 1
    outcome_ids = sorted({r[2] for r in rows if r[2]})[:MAX_OUTCOME_IDS]
    run_ids: List[str] = []
    for r in rows:
        if r[3] not in run_ids:
            run_ids.append(r[3])
        if len(run_ids) == MAX_RUN_IDS:
            break
    return {
        "caller_system_id": caller,
        "delegate_system_id": delegate,
        "day": day,
        "missing": missing,
        "invalid": invalid,
        "by_problem": dict(sorted(by_problem.items())),
        "outcome_ids": outcome_ids,
        "run_ids": run_ids,
    }


def _last_total(db: Session, tenant_id: str, fp: str) -> Optional[int]:
    """The day's total the latest item of this fingerprint was raised with
    (open or resolved), or None when none was."""
    from app.database.models.assurance_inbox import AssuranceInboxItem

    item = (
        db.query(AssuranceInboxItem.evidence)
        .filter(AssuranceInboxItem.tenant_id == tenant_id, AssuranceInboxItem.fingerprint == fp)
        .order_by(AssuranceInboxItem.last_seen_at.desc())
        .first()
    )
    if item is None:
        return None
    evidence = item[0] or {}
    return int(evidence.get("missing") or 0) + int(evidence.get("invalid") or 0)


def _names(db: Session, tenant_id: str, ids) -> Dict[str, str]:
    from app.database.models.resource_group import ResourceGroup

    wanted = {i for i in ids if i}
    if not wanted:
        return {}
    return {
        gid: (display or name)
        for gid, display, name in db.query(
            ResourceGroup.id, ResourceGroup.display_name, ResourceGroup.name
        ).filter(ResourceGroup.tenant_id == tenant_id, ResourceGroup.id.in_(wanted))
    }


def emit_delegate_basis_findings(db: Session, tenant_id: str, since: datetime) -> int:
    """Raise the day's item for every caller–delegate edge whose delegate
    returned outcomes without a valid basis, for the days the segments
    finalized since `since` fall on. Returns how many items were raised (or
    raised again). Flushes; the caller commits."""
    from app.services.assurance_inbox import AssuranceInboxService

    keys = _touched(db, tenant_id, since)
    if not keys:
        return 0
    names = _names(db, tenant_id, [k[0] for k in keys] + [k[1] for k in keys])
    inbox = AssuranceInboxService()
    raised = 0
    for caller, delegate, day in keys:
        totals = _day_totals(db, tenant_id, caller, delegate, day)
        n = totals["missing"] + totals["invalid"]
        if n == 0:
            continue
        fp = fingerprint(caller, delegate, day)
        last = _last_total(db, tenant_id, fp)
        if last is not None and n <= last:
            continue
        caller_name = names.get(caller, caller) if caller else "an unattributed caller"
        item = inbox.raise_item(
            db,
            tenant_id=tenant_id,
            category=INBOX_CATEGORY,
            severity=SEVERITY,
            fingerprint=fp,
            ai_system_id=delegate,
            title=(
                f"{names.get(delegate, delegate)} returned {n} outcome{'' if n == 1 else 's'} "
                f"to {caller_name} without a valid basis on {day}"
            ),
            evidence=totals,
        )
        if item is not None:
            raised += 1
    return raised


def run_once() -> int:
    """One sweep over every tenant with a deviating segment finalized in
    the look-back. Returns how many items were raised."""
    from app.database import SessionLocal
    from app.database.models.ai_system_run_segment import AISystemRunSegment as S

    since = datetime.now(timezone.utc) - LOOKBACK
    db = SessionLocal()
    try:
        tenants = [
            t for (t,) in standing.working(db.query(func.distinct(S.tenant_id)), S.tenant_id, standing.START_WORK)
            .filter(S.created_at >= since, *_deviating(S)).all()
        ]
    finally:
        db.close()
    raised = 0
    for tenant_id in tenants:
        db = SessionLocal()
        try:
            raised += emit_delegate_basis_findings(db, tenant_id, since)
            db.commit()
        except Exception:
            db.rollback()
            log.exception("delegate basis findings: tenant %s failed", tenant_id)
        finally:
            db.close()
    return raised


__all__ = [
    "INBOX_CATEGORY",
    "LEASE_NAME",
    "LOOKBACK",
    "emit_delegate_basis_findings",
    "fingerprint",
    "run_once",
]
