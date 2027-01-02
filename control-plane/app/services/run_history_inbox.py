# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# Run-policy findings in the Assurance Inbox

The core records every run-policy verdict (`run_policy_decisions`) and a
run's history against its published limits (`ai_system_runs` and the
history itself, `run_event_facts`). This sweep turns them into Inbox items
of category `run_policy`:

* **audit hits** (`warning`): a policy in audit mode that would have refused
  or held steps. One item per AI System, policy and UTC day, not one per
  hit: "Run policy '<id>' in audit mode would have refused <n> step(s)
  today", `n` kept current, with the runs to open. Yesterday is read too, so
  hits late in a day are counted on the next day's first sweep. A pass, and
  every verdict of an enforce policy (it acted; the run counts it), raises
  nothing.
* **the history limit**: a run at 80 % of a published limit (`warning`), at
  a limit (`critical`: steps a run policy applies to are refused for the
  rest of the run), or whose history lost rows (`critical`). Raised once per
  run and level, also after the item is resolved. A run still open has no
  ledger row: its event count is read from its history, so the 80 000th
  and the 100 000th event raise the same items.

Every item links the run's timeline; the history items also link the
limits section of the docs. The sweep runs on the assurance scheduler's
tick under its own lease, and never fails its caller.
"""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import Dict, Iterable, List, Optional, Set, Tuple

from sqlalchemy import func
from sqlalchemy.orm import Session

from app.constants.run_policies import RUN_HISTORY_MAX_EVENTS
from app.database.models.ai_system_run import AISystemRun
from app.database.models.assurance_inbox import AssuranceInboxItem
from app.database.models.resource_group import ResourceGroup
from app.database.models.run_event_fact import RunEventFact
from app.database.models.run_fact_extractor import RunFactExtractor
from app.database.models.run_policy import RunPolicy
from app.database.models.run_policy_decision import RunPolicyDecision
from app.services.assurance_inbox import AssuranceInboxService
from app.services.tenant import plan_pause, standing

log = logging.getLogger("brutor-run-history-inbox")

INBOX_CATEGORY = "run_policy"
LEASE_NAME = "run_history_inbox"
DOCS_LIMITS = "https://docs.brutor.ai/governance/run-policies/#limits"
#: How far back a sweep reads the ledger and the history for a level.
LOOKBACK = timedelta(days=2)
#: Runs named on an audit-hit item, newest first (`runs_total` counts them all).
RUNS_LISTED = 10
LEVEL_WARNING = 80
LEVEL_LIMIT = 100
#: The event counts at which an open run crosses a level.
_LEVEL_SEQS = {RUN_HISTORY_MAX_EVENTS * LEVEL_WARNING // 100: LEVEL_WARNING, RUN_HISTORY_MAX_EVENTS: LEVEL_LIMIT}


def audit_fingerprint(system_id: str, policy_id: str, day: str) -> str:
    return f"run_policy:audit_hits:{system_id}:{policy_id}:{day}"


def level_fingerprint(system_id: str, root: str, level: int) -> str:
    return f"run_policy:history_level:{system_id}:{root}:{level}"


def incomplete_fingerprint(system_id: str, root: str) -> str:
    return f"run_policy:history_incomplete:{system_id}:{root}"


def _timeline(root: str) -> Dict[str, str]:
    return {"label": "Open the run's timeline", "route": f"/v1/admin/runs/{root}/events"}


def _latest_item(db: Session, tenant_id: str, fingerprint: str) -> Optional[AssuranceInboxItem]:
    return (
        db.query(AssuranceInboxItem)
        .filter(AssuranceInboxItem.tenant_id == tenant_id, AssuranceInboxItem.fingerprint == fingerprint)
        .order_by(AssuranceInboxItem.first_seen_at.desc())
        .first()
    )


def _system_names(db: Session, tenant_id: str, ids: Iterable[str]) -> Dict[str, str]:
    wanted = sorted(set(ids))
    if not wanted:
        return {}
    rows = db.query(ResourceGroup.id, ResourceGroup.name).filter(
        ResourceGroup.tenant_id == tenant_id, ResourceGroup.id.in_(wanted)).all()
    return {i: n or i for i, n in rows}


def _history_keeping(db: Session) -> Set[Tuple[str, str]]:
    """Every (tenant, AI System) with a run policy or a fact extractor,
    but those of a tenant whose work waits, or of a system its plan holds."""
    return {
        (t, g) for kept in (RunPolicy, RunFactExtractor)
        for t, g in plan_pause.running(standing.working(
            db.query(kept.tenant_id, kept.group_id), kept.tenant_id, standing.START_WORK), kept.group_id).distinct()
    }


# ── audit hits ──────────────────────────────────────────────────────────


def _day(moment: datetime) -> datetime:
    return moment.astimezone(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)


def sweep_audit_hits(db: Session, now: datetime, service: AssuranceInboxService) -> int:
    raised = 0
    today = _day(now)
    for tenant_id, system_id in sorted(_history_keeping(db)):
        for start in (today - timedelta(days=1), today):
            end = start + timedelta(days=1)
            window = (
                RunPolicyDecision.tenant_id == tenant_id,
                RunPolicyDecision.ai_system_id == system_id,
                RunPolicyDecision.decided_at >= start,
                RunPolicyDecision.decided_at < end,
                RunPolicyDecision.mode == "audit",
                RunPolicyDecision.verdict != "pass",
            )
            counts = (
                db.query(RunPolicyDecision.policy_id, func.count())
                .filter(*window)
                .group_by(RunPolicyDecision.policy_id)
                .all()
            )
            for policy_id, n in sorted(counts):
                raised += _audit_item(db, service, tenant_id, system_id, policy_id, start, int(n), window)
    return raised


def _audit_item(db: Session, service: AssuranceInboxService, tenant_id: str, system_id: str, policy_id: str,
                start: datetime, n: int, window) -> int:
    day = start.date().isoformat()
    fingerprint = audit_fingerprint(system_id, policy_id, day)
    existing = _latest_item(db, tenant_id, fingerprint)
    if existing is not None and (existing.evidence or {}).get("hits") == n:
        return 0
    # The RUNS_LISTED newest runs with a hit are linked; the item counts them all.
    runs_total = (
        db.query(func.count(func.distinct(RunPolicyDecision.root_task_id)))
        .filter(*window, RunPolicyDecision.policy_id == policy_id)
        .scalar()
        or 0
    )
    roots = [
        r[0]
        for r in db.query(RunPolicyDecision.root_task_id, func.max(RunPolicyDecision.decided_at))
        .filter(*window, RunPolicyDecision.policy_id == policy_id)
        .group_by(RunPolicyDecision.root_task_id)
        .order_by(func.max(RunPolicyDecision.decided_at).desc())
        .limit(RUNS_LISTED)
        .all()
    ]
    title = f"Run policy '{policy_id}' in audit mode would have refused {n} step(s) today"
    evidence = {
        "policy_id": policy_id,
        "day": day,
        "hits": n,
        "runs": roots,
        "runs_total": int(runs_total),
        "links": [_timeline(r) for r in roots]
        + [{"label": "The AI System's run policies", "route": f"/v1/admin/ai-systems/{system_id}/run-policies"}],
    }
    item = service.raise_item(
        db, tenant_id=tenant_id, ai_system_id=system_id, category=INBOX_CATEGORY, severity="warning",
        fingerprint=fingerprint, title=title, evidence=evidence,
    )
    if item is None:
        return 0
    # The open item says today's count, not the first one seen.
    item.title = title
    item.evidence = {**(item.evidence or {}), **evidence}
    db.flush()
    return 1 if existing is None or existing.id != item.id else 0


# ── the history limit ───────────────────────────────────────────────────


def _level_item(db: Session, service: AssuranceInboxService, tenant_id: str, system_id: str, system_name: str,
                root: str, level: int, events: Optional[int]) -> int:
    fingerprint = level_fingerprint(system_id, root, level)
    if _latest_item(db, tenant_id, fingerprint) is not None:
        return 0
    if level == LEVEL_WARNING:
        severity = "warning"
        title = f"Run {root} of {system_name} has used 80 % of the run history limit ({RUN_HISTORY_MAX_EVENTS} events)"
    else:
        severity = "critical"
        title = (
            f"Run {root} of {system_name} reached the run history limit; steps a run policy applies to are "
            "refused for this run"
        )
    service.raise_item(
        db, tenant_id=tenant_id, ai_system_id=system_id, category=INBOX_CATEGORY, severity=severity,
        fingerprint=fingerprint, title=title,
        evidence={
            "root_task_id": root, "level": level, "events": events, "max_events": RUN_HISTORY_MAX_EVENTS,
            "links": [_timeline(root), {"label": "Run history limits", "href": DOCS_LIMITS}],
        },
    )
    return 1


def _incomplete_item(db: Session, service: AssuranceInboxService, tenant_id: str, system_id: str,
                     root: str) -> int:
    fingerprint = incomplete_fingerprint(system_id, root)
    if _latest_item(db, tenant_id, fingerprint) is not None:
        return 0
    service.raise_item(
        db, tenant_id=tenant_id, ai_system_id=system_id, category=INBOX_CATEGORY, severity="critical",
        fingerprint=fingerprint,
        title=f"Rows of run {root}'s history were lost; steps a run policy applies to are refused for this run",
        evidence={
            "root_task_id": root,
            "links": [_timeline(root), {"label": "Run history durability and limits", "href": DOCS_LIMITS}],
        },
    )
    return 1


def sweep_history_levels(db: Session, now: datetime, service: AssuranceInboxService) -> int:
    raised = 0
    since = now - LOOKBACK
    runs = (
        plan_pause.running(
            standing.working(db.query(AISystemRun), AISystemRun.tenant_id, standing.START_WORK), AISystemRun.ai_system_id)
        .filter(
            (AISystemRun.run_history_level >= LEVEL_WARNING) | AISystemRun.run_history_incomplete.is_(True),
            func.coalesce(AISystemRun.ended_at, AISystemRun.started_at) >= since,
        )
        .all()
    )
    found: List[Tuple[str, str, str, int, Optional[int]]] = []
    for run in runs:
        if not run.ai_system_id:
            continue
        if (run.run_history_level or 0) >= LEVEL_WARNING:
            found.append((run.tenant_id, run.ai_system_id, run.root_task_id, int(run.run_history_level),
                          int(run.run_history_events or 0)))
        if run.run_history_incomplete:
            found.append((run.tenant_id, run.ai_system_id, run.root_task_id, -1, None))
    # Open runs: the event that crossed a level is in the history.
    for tenant_id in sorted({t for t, _ in _history_keeping(db)}):
        rows = (
            db.query(RunEventFact.root_task_id, RunEventFact.ai_system_id, RunEventFact.seq)
            .filter(RunEventFact.tenant_id == tenant_id, RunEventFact.occurred_at >= since,
                    RunEventFact.seq.in_(sorted(_LEVEL_SEQS)))
            .all()
        )
        found.extend((tenant_id, system_id, root, _LEVEL_SEQS[seq], seq) for root, system_id, seq in rows)
    for tenant_id in sorted({f[0] for f in found}):
        mine = [f for f in found if f[0] == tenant_id]
        names = _system_names(db, tenant_id, (f[1] for f in mine))
        for _, system_id, root, level, events in sorted(mine, key=lambda f: (f[2], f[3])):
            if level < 0:
                raised += _incomplete_item(db, service, tenant_id, system_id, root)
            else:
                raised += _level_item(db, service, tenant_id, system_id, names.get(system_id, system_id), root,
                                      level, events)
    return raised


# ── the sweep ───────────────────────────────────────────────────────────


def sweep(db: Session, *, now: Optional[datetime] = None) -> int:
    """Raise and update the run-policy items. Returns the items raised.
    Flushes; the caller commits."""
    now = now or datetime.now(timezone.utc)
    service = AssuranceInboxService()
    return sweep_audit_hits(db, now, service) + sweep_history_levels(db, now, service)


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
        log.exception("run history inbox: sweep failed")
        return 0
    finally:
        db.close()


__all__ = [
    "DOCS_LIMITS", "INBOX_CATEGORY", "LEASE_NAME", "audit_fingerprint", "incomplete_fingerprint",
    "level_fingerprint", "run_once", "sweep", "sweep_audit_hits", "sweep_history_levels",
]
