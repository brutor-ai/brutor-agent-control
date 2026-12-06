# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Reading a run's durable history: its events and its run-policy decisions.

The core writes `run_event_facts` (one row per event, dense by `seq`) and
`run_policy_decisions`; this module reads them for the console's run
timeline, page by page, so a run of 100 000 events reads in pages of at most
500. A sensitive input or fact is a keyed hash in the row and is shown as
`"(sensitive)"`, never as the hash: the hash of a guessable value would give
the value away.

An event's state is read back as the core's rebuild reads it: an allowed
`request` step that is not a model-emitted tool call is still pending (its
outcome was not written yet); everything else is final. `event_bytes` is the
compact encoding the core keeps an event in, so the console can show the
run's recorded data against the published limit.
"""

from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional, Tuple

from sqlalchemy import func
from sqlalchemy.orm import Session

from app.constants.run_policies import RUN_HISTORY_MAX_EVENTS
from app.database.models.ai_system_run import AISystemRun
from app.database.models.proxy_log import ProxyLog
from app.database.models.run_event_fact import RunEventFact
from app.database.models.run_policy_decision import RunPolicyDecision
from app.services.run_fact_extraction import SENSITIVE_PLACEHOLDER
from app.services.run_policy_grammar import jcs

PAGE_MAX = 500
PAGE_DEFAULT = 200

#: The compact member names of an event, as the core encodes it.
_ENCODING = (
    ("q", "seq"), ("a", "action"), ("y", "ai_system_id"), ("d", "decision"), ("p", "phase"), ("s", "state"),
    ("v", "provenance"), ("r", "requested_at_ms"), ("c", "completed_at_ms"), ("i", "inputs"), ("f", "facts"),
    ("fs", "facts_state"), ("l", "proxy_log_id"),
)


def _ms(moment) -> Optional[int]:
    return None if moment is None else int(round(moment.timestamp() * 1000))


def event_state(row: RunEventFact) -> str:
    """`pending` for a dispatched step whose outcome is not recorded yet."""
    if row.decision == "allowed" and row.phase == "request" and not (row.action or "").startswith("model:"):
        return "pending"
    return "final"


def event_of(row: RunEventFact) -> Dict[str, Any]:
    """The event a row records, in the core's terms."""
    state = event_state(row)
    dispatched_final = row.decision == "allowed" and state == "final" and not row.action.startswith("model:")
    return {
        "seq": row.seq,
        "action": row.action,
        "ai_system_id": row.ai_system_id,
        "decision": row.decision,
        "phase": row.phase,
        "state": state,
        "provenance": row.provenance,
        "requested_at_ms": _ms(row.decided_at),
        "completed_at_ms": _ms(row.occurred_at) if dispatched_final else None,
        "inputs": row.inputs or {},
        "facts": row.facts or {},
        "facts_state": row.facts_state,
        "proxy_log_id": row.proxy_log_id,
    }


def encode_event(event: Dict[str, Any]) -> str:
    """The compact JSON the core keeps an event in."""
    compact = {}
    for short, long in _ENCODING:
        value = event.get(long)
        if value is None or (long in ("inputs", "facts") and not value):
            continue
        compact[short] = value
    return jcs(compact)


def event_bytes(event: Dict[str, Any]) -> int:
    return len(encode_event(event).encode("utf-8"))


def masked(values: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """A tagged-scalar map for display: a keyed hash is `"(sensitive)"`, a
    time stays `{"t": ms}`."""
    if not values:
        return None
    return {k: SENSITIVE_PLACEHOLDER if isinstance(v, dict) and set(v) == {"h"} else v for k, v in values.items()}


def source_trusted(facts_state: str) -> Optional[bool]:
    """Whether the step's source was trusted when it ran, as its row says:
    an `untrusted` result was not; one an extractor read was; a step no
    extractor read says nothing."""
    if facts_state == "untrusted":
        return False
    if facts_state in ("extracted", "unparseable", "oversize"):
        return True
    return None


def find_run(db: Session, tenant_id: str, run_id: str) -> Tuple[Optional[AISystemRun], Optional[str]]:
    """`(finalized run or None, root_task_id or None)` for a run id or a root.
    An open run has no ledger row yet; its history is found by its root."""
    from sqlalchemy import or_

    run = (
        db.query(AISystemRun)
        .filter(or_(AISystemRun.id == run_id, AISystemRun.root_task_id == run_id), AISystemRun.tenant_id == tenant_id)
        .first()
    )
    if run is not None:
        return run, run.root_task_id
    exists = (
        db.query(RunEventFact.seq)
        .filter(RunEventFact.tenant_id == tenant_id, RunEventFact.root_task_id == run_id)
        .first()
        is not None
    )
    return None, run_id if exists else None


def event_pending(decision: str, phase: str, action: str) -> bool:
    """Whether the event is still waiting for its outcome: allowed, still at
    its decision (`request`), and not a model-emitted call (final at append).
    The same rule as the core's `row_is_pending`; a delegate placeholder is
    pending until its `complete` is written."""
    return decision == "allowed" and phase == "request" and not action.startswith("model:")


def events_page(db: Session, tenant_id: str, root_task_id: str, *, after_seq: int = 0,
                limit: int = PAGE_DEFAULT) -> Tuple[List[Dict[str, Any]], Optional[int]]:
    """One page of the run's events in `seq` order, joined to their audit
    rows, and the `after_seq` of the next page (None at the end)."""
    limit = max(1, min(int(limit), PAGE_MAX))
    rows = (
        db.query(RunEventFact)
        .filter(
            RunEventFact.tenant_id == tenant_id,
            RunEventFact.root_task_id == root_task_id,
            RunEventFact.seq > after_seq,
        )
        .order_by(RunEventFact.seq)
        .limit(limit + 1)
        .all()
    )
    more = len(rows) > limit
    rows = rows[:limit]
    logs = _audit_rows(db, tenant_id, (r.proxy_log_id for r in rows))
    out = []
    for row in rows:
        log = logs.get(row.proxy_log_id)
        out.append({
            "seq": row.seq,
            "action": row.action,
            "ai_system_id": row.ai_system_id,
            "decision": row.decision,
            "phase": row.phase,
            "provenance": row.provenance,
            "decided_at": row.decided_at.isoformat() if row.decided_at else None,
            "occurred_at": row.occurred_at.isoformat() if row.occurred_at else None,
            "durability": row.durability,
            "proxy_log_id": row.proxy_log_id,
            "inputs": masked(row.inputs),
            "facts": masked(row.facts),
            "facts_state": row.facts_state,
            "source_trusted": source_trusted(row.facts_state),
            "final_reason": row.final_reason,
            "pending": event_pending(row.decision, row.phase, row.action),
            "status_code": log.http_status_code if log else None,
            "success": log.success if log else None,
            "duration_ms": log.duration_ms if log else None,
            "error_type": log.error_type if log else None,
            "server_id": log.server_id if log else None,
            "skill_id": log.skill_id if log else None,
        })
    return out, (rows[-1].seq if more else None)


def _audit_rows(db: Session, tenant_id: str, ids: Iterable[str]) -> Dict[str, ProxyLog]:
    wanted = sorted(set(ids))
    if not wanted:
        return {}
    return {
        log.id: log
        for log in db.query(ProxyLog).filter(ProxyLog.tenant_id == tenant_id, ProxyLog.id.in_(wanted)).all()
    }


def history_state(db: Session, tenant_id: str, root_task_id: str, run: Optional[AISystemRun],
                  *, with_bytes: bool) -> Dict[str, Any]:
    """The run's history against the published limits: events recorded, the
    bytes of their compact encodings (read on the first page only), and the
    ledger's level and incomplete flag."""
    events = db.query(func.max(RunEventFact.seq)).filter(
        RunEventFact.tenant_id == tenant_id, RunEventFact.root_task_id == root_task_id).scalar() or 0
    total = None
    if with_bytes:
        total = 0
        query = (
            db.query(RunEventFact)
            .filter(RunEventFact.tenant_id == tenant_id, RunEventFact.root_task_id == root_task_id)
            .order_by(RunEventFact.seq)
            .yield_per(2000)
        )
        for row in query:
            total += event_bytes(event_of(row))
    level = int(run.run_history_level or 0) if run is not None else 0
    if events >= RUN_HISTORY_MAX_EVENTS:
        level = 100
    elif events * 100 >= RUN_HISTORY_MAX_EVENTS * 80:
        level = max(level, 80)
    return {
        "events": max(int(events), int(run.run_history_events or 0) if run is not None else 0),
        "total_bytes": total,
        "level": level,
        "incomplete": bool(run.run_history_incomplete) if run is not None else False,
        "max_events": RUN_HISTORY_MAX_EVENTS,
    }


def decisions(db: Session, tenant_id: str, root_task_id: str, *, limit: int, offset: int = 0) -> Tuple[List[Dict[str, Any]], int]:
    """One page of the run's policy verdicts in `(seq, policy_id)` order (the
    table's key, so a total order), and how many the run has in all."""
    matching = db.query(RunPolicyDecision).filter(
        RunPolicyDecision.tenant_id == tenant_id, RunPolicyDecision.root_task_id == root_task_id
    )
    total = matching.with_entities(func.count()).scalar() or 0
    rows = (
        matching.order_by(RunPolicyDecision.seq, RunPolicyDecision.policy_id)
        .offset(offset)
        .limit(limit)
        .all()
    )
    return [r.to_dict() for r in rows], int(total)


__all__ = [
    "PAGE_DEFAULT", "PAGE_MAX", "decisions", "encode_event", "event_bytes", "event_of", "event_state",
    "events_page", "find_run", "history_state", "masked", "source_trusted",
]
