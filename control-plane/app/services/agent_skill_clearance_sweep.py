# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The distribution clearance sweep: a forgotten clearance is decided again on its own.

The database forgets a version's distribution clearance whenever what it was
decided from changes: new scan evidence, an exception granted or revoked, a
new admission policy version (`app/database/skill_distribution_ddl.py`). Where
the Control Plane makes the change itself it decides again at once. Scans,
though, are settled by the Core Gateway's scan worker
(`core-gateway/src/services/skill_scan_worker.rs`), which never decides
admission: the rule is the Control Plane's
(`agent_skill_admission.service.distribution_decision`) and is not repeated in
Rust. Without this sweep a scanned version would stay refused until an
administrator read or evaluated its distribution state. Refused is fail-closed,
but distribution would never recover by itself.

# What it does

Every `SWEEP_INTERVAL_SECS` one Control Plane worker decides again every
version whose stored clearance is not the decision any more
(`agent_skill_distribution.needs_decision`): distribution on, published, with
a content hash, and no clearance for that hash under the policy version in
force, with this release's scanner versions and before `valid_until`; or a
version that is no longer distributable but still holds a clearance (it is
deleted). Each version is decided by `agent_skill_distribution.refresh`, the
same full admission decision every other path makes; the sweep never writes
a clearance of its own.

# Why a sweep of state, and not an event or a notification

The sweep looks at the clearances themselves, not at what changed them. So it
covers every way a clearance is forgotten or lapses (a settled scan, an
exception or a policy changed by a direct statement, evidence ageing out, a
scanner pin changed at start-up), it loses nothing across a restart or a
crash (there is no event to miss: the missing clearance is the work), and it
needs no persistent connection. A Postgres `NOTIFY` from the triggers would
only be a hint: notifications are lost while no worker listens, so the sweep
would be needed underneath anyway. The bound is the interval.

# Fail-closed, tenant-safe, idempotent, one worker at a time

* A clearance exists only as `refresh` stored it, after a full decision. A
  failed or skipped decision leaves the version without one: not distributed.
* Each version is decided in its own transaction under its row lock
  (`agent_skill_distribution.lock_version`), which the database's forget
  triggers take too: evidence written while a decision is in flight either
  waits and then forgets it, or commits first and is seen by it.
* The candidate is checked again under the lock, so a version another worker
  (or an administrator's read) decided meanwhile is left alone: deciding is
  idempotent, and a refused decision stands until an input changes.
* Each version is decided from its own tenant's policy, evidence and
  exceptions (`skill.tenant_id`); nothing crosses tenants.
* Every worker runs the loop; the tick is taken by the worker holding the
  scheduler lease (`app/services/scheduler_leader.py`), and under it the
  versions are locked `SKIP LOCKED`, so even two concurrent sweeps never
  decide one version twice or wait on each other.
* A tick decides at most `MAX_DECISIONS_PER_TICK` versions in id order and
  the next tick resumes after the last one (`Cursor`); one version that fails
  is logged and the others are still decided.

Both editions (Community).
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, List, Optional

from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.database.models.agent_skill import AgentSkill
from app.database.models.agent_skill_distribution import AgentSkillDistributionClearance
from app.services import agent_skill_distribution as distribution

log = logging.getLogger("brutor.skill_clearance_sweep")

#: The scheduler lease's name (`scheduler_leader.lock_key`): a wire constant.
LEASE = "skill_distribution_clearance"
#: How long a forgotten clearance waits at most for the sweep (one tick).
SWEEP_INTERVAL_SECS = 15
#: Versions read per page while looking for candidates.
PAGE_SIZE = 500
#: Decisions per tick at most; the next tick resumes after the last one.
MAX_DECISIONS_PER_TICK = 1000
#: `decided_by` of a clearance the sweep decided.
DECIDED_BY = "system:clearance-sweep"


@dataclass
class SweepResult:
    #: Versions decided (a clearance stored, or deleted for a version no
    #: longer distributable).
    decided: List[str] = field(default_factory=list)
    #: Candidates left alone: locked by another transaction, or decided
    #: meanwhile.
    skipped: List[str] = field(default_factory=list)
    #: Candidates whose decision raised (logged); retried next tick.
    failed: List[str] = field(default_factory=list)
    #: Where the next tick resumes; `None` when this one finished a pass.
    resume_after: Optional[str] = None


@dataclass
class Cursor:
    """Where the loop's next tick resumes (in memory: a restart starts a new
    pass, which finds every candidate again)."""

    after: Optional[str] = None


def _candidates(db: Session, after: Optional[str], now: datetime) -> tuple[List[str], Optional[str]]:
    """One page of versions in id order after `after` that could hold or need
    a clearance, and the candidates among them. Returns (candidates, last id
    read, or `None` at the end)."""
    C = AgentSkillDistributionClearance
    q = (db.query(AgentSkill, C).outerjoin(C, C.skill_id == AgentSkill.id)
         .filter(or_(AgentSkill.distribution_enabled.is_(True), C.skill_id.isnot(None))))
    if after is not None:
        q = q.filter(AgentSkill.id > after)
    rows = q.order_by(AgentSkill.id).limit(PAGE_SIZE).all()
    found = [skill.id for skill, clearance in rows if distribution.needs_decision(db, skill, clearance, now)]
    last = rows[-1][0].id if len(rows) == PAGE_SIZE else None
    return found, last


def _decide(factory: Callable[[], Session], skill_id: str, result: SweepResult) -> None:
    db = factory()
    try:
        skill = distribution.lock_version(db, skill_id, skip_locked=True)
        clearance = db.get(AgentSkillDistributionClearance, skill_id) if skill is not None else None
        if skill is None or not distribution.needs_decision(db, skill, clearance):
            db.rollback()
            result.skipped.append(skill_id)
            return
        distribution.refresh(db, skill, decided_by=DECIDED_BY)
        db.commit()
        result.decided.append(skill_id)
    except Exception:  # noqa: BLE001 - one version must not stop the others; fail-closed (no clearance)
        db.rollback()
        result.failed.append(skill_id)
        log.warning("skill clearance sweep: deciding %s failed; it stays undistributed until the next tick",
                    skill_id, exc_info=True)
    finally:
        db.close()


def sweep(factory: Callable[[], Session], *, after: Optional[str] = None,
          max_decisions: int = MAX_DECISIONS_PER_TICK, now: Optional[datetime] = None) -> SweepResult:
    """Decide again every version whose clearance is not the decision any
    more, in id order after `after`, at most `max_decisions` of them (the
    result's `resume_after` is the last one tried, when the bound stopped the
    pass)."""
    result = SweepResult()
    now = now or datetime.now(timezone.utc)
    cursor = after
    tried = after
    while True:
        db = factory()
        try:
            found, last = _candidates(db, cursor, now)
        finally:
            db.rollback()
            db.close()
        for skill_id in found:
            if len(result.decided) + len(result.failed) >= max_decisions:
                result.resume_after = tried
                return result
            _decide(factory, skill_id, result)
            tried = skill_id
        if last is None:
            return result
        cursor = last


def tick(factory: Callable[[], Session], cursor: Cursor, *, engine: Optional[Any] = None,
         max_decisions: int = MAX_DECISIONS_PER_TICK) -> Optional[SweepResult]:
    """One tick, on the worker holding the lease (`None` when another worker
    holds it). Resumes at `cursor` and moves it."""
    from app.services.scheduler_leader import scheduler_lease

    with scheduler_lease(LEASE, engine=engine) as leader:
        if not leader:
            return None
        result = sweep(factory, after=cursor.after, max_decisions=max_decisions)
    cursor.after = result.resume_after
    if result.decided or result.failed:
        log.info("skill clearance sweep: %d decided, %d failed, %d skipped", len(result.decided),
                 len(result.failed), len(result.skipped))
    return result


async def _loop(factory: Callable[[], Session], engine: Optional[Any], interval_seconds: float) -> None:
    import asyncio

    cursor = Cursor()
    while True:
        await asyncio.sleep(interval_seconds)
        try:
            await asyncio.to_thread(tick, factory, cursor, engine=engine)
        except Exception:  # noqa: BLE001 - a tick that fails is retried by the next one
            log.warning("skill clearance sweep: a tick failed; the next one carries on", exc_info=True)


def start_distribution_clearance_scheduler(factory: Callable[[], Session], *, engine: Optional[Any] = None,
                                           interval_seconds: float = SWEEP_INTERVAL_SECS):
    """Start the sweep's loop on this worker (every worker runs one; the lease
    picks the one that ticks). Returns its task."""
    import asyncio

    return asyncio.get_event_loop().create_task(_loop(factory, engine, interval_seconds),
                                                name="skill_distribution_clearance_sweep")
