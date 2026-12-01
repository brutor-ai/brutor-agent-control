# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# Replay data is production data with the lifetime of its source

A replay case copies production data: the root request it was frozen from
(`recorded_request`, the body as sent) and the run's recorded facts
(`recorded_trajectory`). A replay of it re-reads the run's recorded steps
from `proxy_logs`, and a run's per-case results (`case_results`) describe
those steps. So none of it may outlive what it was copied from, or a data
subject erasure and a tenant's retention policy would both leave copies
behind.

The rules, applied by the callers named:

* **Erasure** (`app/services/data_erasure.py`): a case whose source request
  was made by the subject, or whose run contains a step of theirs, is
  deleted. The case carries the pseudonymous keys of its source request
  (`subject_*`, stored at freeze time by the suite builder), so this does not
  depend on the source rows still existing.
* **Retention** (`app/services/data_retention/sweeper.py`):
  `body_days` removes the copied request body ([`scrub_case_bodies`]; the
  case stays replayable, the executor never reads the body); `run_days`
  deletes the cases of a pruned run; `log_days` deletes the cases with any
  step among the pruned rows, in the transaction that declares the prune to
  the audit-chain verifier. A manual log cleanup does the same
  (`proxy_log_service.cleanup_old_logs`).
* **Tenant deletion** (`app/services/tenant/tenant_purge.py`): every replay
  table carries `tenant_id`, so the generic purge deletes it all.

## What a removed case leaves behind

[`remove_cases`] is the one way a case goes, whatever the reason:

* in every stored run of its suite, the case's entry keeps its verdict and
  criticality (so the run's counts still add up) and loses the step detail
  derived from the source data (`reasons`, `changed_actions`), gaining
  `removed: <reason>`;
* its suite is marked **stale**. The lifecycle gate refuses a stale suite:
  a suite that silently lost cases would gate on less evidence than it
  claims. An operator rebuilds the suite from current traffic, or accepts
  the smaller suite (audited), after which the gate counts only a run that
  started after the acceptance.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Set

from sqlalchemy import or_, select
from sqlalchemy.orm import Session
from sqlalchemy.orm.attributes import flag_modified

from app.database.models.ai_system_replay import (
    CASE_REMOVAL_REASONS,
    CASE_REMOVED_ERASURE,
    AISystemReplayCase,
    AISystemReplayRun,
    AISystemReplaySuite,
)

#: The case-result keys that describe the source run's steps. Removed from
#: the entry of a removed case; the verdict and criticality stay.
STEP_DETAIL_KEYS = ("reasons", "changed_actions")


def email_sha256(email: Optional[str]) -> Optional[str]:
    """The pseudonymous form of an email a case stores and erasure matches."""
    if not email or not str(email).strip():
        return None
    return hashlib.sha256(str(email).strip().lower().encode()).hexdigest()


@dataclass
class Removal:
    """What [`remove_cases`] removed (or, on a dry run, would remove)."""

    cases: int = 0
    runs_redacted: int = 0
    suites_stale: Set[str] = field(default_factory=set)


def _stale_reason(total: int, reasons: Iterable[str]) -> str:
    why = " and ".join(sorted(set(reasons)))
    return (
        f"{total} case(s) removed since the suite was built ({why}): its source data "
        f"was erased or reached its retention window. Rebuild the suite from current "
        f"traffic, or accept it without them; until then it does not gate promotion."
    )


def remove_cases(
    db: Session,
    tenant_id: str,
    case_ids: Iterable[str],
    *,
    reason: str,
    dry_run: bool = False,
    now: Optional[datetime] = None,
) -> Removal:
    """Delete `case_ids` of `tenant_id`, redact their results, stale their suites.

    The caller's transaction; nothing is committed here.
    """
    if reason not in CASE_REMOVAL_REASONS:
        raise ValueError(f"reason must be one of {sorted(CASE_REMOVAL_REASONS)}, got {reason!r}")
    ids = sorted(set(case_ids))
    out = Removal()
    if not ids:
        return out
    rows = (
        db.query(AISystemReplayCase.id, AISystemReplayCase.suite_id)
        .filter(AISystemReplayCase.tenant_id == tenant_id, AISystemReplayCase.id.in_(ids))
        .all()
    )
    if not rows:
        return out
    by_suite: Dict[str, Set[str]] = {}
    for case_id, suite_id in rows:
        by_suite.setdefault(suite_id, set()).add(case_id)
    removed = {case_id for case_id, _ in rows}
    out.cases = len(removed)
    out.suites_stale = set(by_suite)

    runs = (
        db.query(AISystemReplayRun)
        .filter(
            AISystemReplayRun.tenant_id == tenant_id,
            AISystemReplayRun.suite_id.in_(sorted(by_suite)),
        )
        .all()
    )
    for run in runs:
        results = run.case_results
        if not isinstance(results, list):
            continue
        changed = False
        redacted: List[Any] = []
        for entry in results:
            if isinstance(entry, dict) and entry.get("case_id") in removed and "removed" not in entry:
                redacted.append(
                    {
                        "case_id": entry.get("case_id"),
                        "verdict": entry.get("verdict"),
                        "is_critical": entry.get("is_critical"),
                        "removed": reason,
                    }
                )
                changed = True
            else:
                redacted.append(entry)
        if changed:
            out.runs_redacted += 1
            if not dry_run:
                run.case_results = redacted
                flag_modified(run, "case_results")
    if dry_run:
        return out

    stamp = now or datetime.now(timezone.utc)
    for suite in (
        db.query(AISystemReplaySuite)
        .filter(AISystemReplaySuite.tenant_id == tenant_id, AISystemReplaySuite.id.in_(sorted(by_suite)))
        .all()
    ):
        suite.cases_removed = int(suite.cases_removed or 0) + len(by_suite[suite.id])
        if suite.stale_since is None:
            suite.stale_since = stamp
        suite.stale_reason = _stale_reason(suite.cases_removed, [reason])
    (
        db.query(AISystemReplayCase)
        .filter(AISystemReplayCase.tenant_id == tenant_id, AISystemReplayCase.id.in_(sorted(removed)))
        .delete(synchronize_session=False)
    )
    db.flush()
    return out


def cases_of_runs(db: Session, tenant_id: str, run_ids: Iterable[str], root_task_ids: Iterable[str] = ()) -> List[str]:
    """The cases frozen from any of these runs (by id, or by root task)."""
    runs = sorted({r for r in run_ids if r})
    roots = sorted({r for r in root_task_ids if r})
    clauses = []
    if runs:
        clauses.append(AISystemReplayCase.source_run_id.in_(runs))
    if roots:
        clauses.append(AISystemReplayCase.source_root_task_id.in_(roots))
    if not clauses:
        return []
    return [
        r[0]
        for r in db.query(AISystemReplayCase.id).filter(
            AISystemReplayCase.tenant_id == tenant_id, or_(*clauses)
        )
    ]


def cases_of_subject(
    db: Session,
    tenant_id: str,
    *,
    gateway_user_id: Optional[str],
    idp_user_id: Optional[str],
    subject_id: Optional[str],
    email: Optional[str],
    log_predicate=None,
) -> List[str]:
    """The cases a data subject erasure must remove.

    By the keys the case stored of its source request, and by the subject's
    steps still in `proxy_logs` (`log_predicate`, the erasure plan's): a run
    whose root request was someone else's but which contains a step of the
    subject's carries their data too.
    """
    from app.database.models.proxy_log import ProxyLog

    clauses = []
    if gateway_user_id:
        clauses.append(AISystemReplayCase.subject_gateway_user_id == gateway_user_id)
    if idp_user_id:
        clauses.append(AISystemReplayCase.subject_idp_user_id == idp_user_id)
    if subject_id:
        clauses.append(AISystemReplayCase.subject_id == subject_id)
    hashed = email_sha256(email)
    if hashed:
        clauses.append(AISystemReplayCase.subject_email_sha256 == hashed)
    if log_predicate is not None:
        roots = (
            select(ProxyLog.root_task_id)
            .where(ProxyLog.tenant_id == tenant_id, log_predicate, ProxyLog.root_task_id.isnot(None))
        )
        clauses.append(AISystemReplayCase.source_root_task_id.in_(roots))
    if not clauses:
        return []
    return [
        r[0]
        for r in db.query(AISystemReplayCase.id).filter(
            AISystemReplayCase.tenant_id == tenant_id, or_(*clauses)
        )
    ]


def erase_subject(db: Session, tenant_id: str, plan, *, dry_run: bool) -> Dict[str, int]:
    """The replay part of a data subject erasure: counts keyed as the event reports them."""
    ids = cases_of_subject(
        db,
        tenant_id,
        gateway_user_id=str(plan.end_user_id) if plan.end_user_id is not None else None,
        idp_user_id=plan.idp_user_id,
        subject_id=plan.subject_id,
        email=plan.email,
        log_predicate=plan.log_predicate(),
    )
    removal = remove_cases(db, tenant_id, ids, reason=CASE_REMOVED_ERASURE, dry_run=dry_run)
    return {"replay_cases": removal.cases, "replay_run_results": removal.runs_redacted}


def scrub_case_bodies(db: Session, tenant_id: str, cutoff: datetime, *, batch: int) -> int:
    """Remove the copied request body of cases whose source request is older
    than `cutoff` (the tenant's `body_days`). Returns cases changed.

    The method and endpoint stay; the executor never reads the body, so the
    case stays replayable.
    """
    rows = (
        db.query(AISystemReplayCase)
        .filter(
            AISystemReplayCase.tenant_id == tenant_id,
            AISystemReplayCase.recorded_at < cutoff,
            AISystemReplayCase.request_body_pruned_at.is_(None),
        )
        .order_by(AISystemReplayCase.recorded_at)
        .limit(batch)
        .all()
    )
    stamp = datetime.now(timezone.utc)
    for case in rows:
        request = dict(case.recorded_request or {})
        request.pop("body", None)
        case.recorded_request = request
        flag_modified(case, "recorded_request")
        case.request_body_pruned_at = stamp
    db.flush()
    return len(rows)


def accept_case_set(db: Session, suite: AISystemReplaySuite, *, accepted_by: Optional[str]) -> None:
    """An operator accepts the suite without its removed cases. The gate then
    counts only a run that started after this moment."""
    suite.stale_since = None
    suite.stale_reason = None
    suite.case_set_accepted_at = datetime.now(timezone.utc)
    suite.case_set_accepted_by = accepted_by
    db.flush()


__all__ = [
    "Removal",
    "STEP_DETAIL_KEYS",
    "accept_case_set",
    "cases_of_runs",
    "cases_of_subject",
    "email_sha256",
    "erase_subject",
    "remove_cases",
    "scrub_case_bodies",
]
