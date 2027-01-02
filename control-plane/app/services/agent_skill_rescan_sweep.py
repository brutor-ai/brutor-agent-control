# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Published skill versions are scanned again by themselves.

A scan says what the scanner's rules knew on the day it ran, and a version
that is published stays. This sweep asks for a new scan of what is due and
judges every new result; the rules of both are
`agent_skill_admission/rescan.py`.

Every `SWEEP_INTERVAL_SECS` one Control Plane worker (the scheduler lease,
`app/services/scheduler_leader.py`):

1. **judges** the evidence that nobody judged yet, of published, enabled
   versions: whoever asked for the scan. Findings the policy blocks alert, and
   switch the version off if the policy says so;
2. **asks** for scans that are due (trigger `scheduled`), through the same
   queue as everybody (`scan_queue`): the Core Gateway's worker runs them.

# One runner, every tenant

The skill runner scans one version at a time, for all tenants. So the sweep
queues little and often: at most `MAX_PENDING` scheduled scans wait in the
whole installation and one per tenant, and each tick begins with the tenant
after the last one served. A tenant with a thousand skills gets one scan at a
time, as does its neighbour with one, and the work spreads by itself. A scan
that a person asks for takes the place of a scheduled one of the same version
that has not begun, and the gateway's worker runs people's scans first
(`skill_scan_worker.rs`).

A suspended or paused tenant's scans are not asked for (they would not run);
what was already found in its versions is still judged, since that only takes
access away.

# Fail-closed, tenant-safe, idempotent

* Each version is judged, and each scan asked for, in a transaction of its
  own under the version's row lock (`SKIP LOCKED`: a version somebody else has
  is left for the next tick), after the condition is checked again.
* An evidence row is judged once: the database has one result for it.
* Everything is read by the version's own tenant: its policy, evidence,
  exceptions, alerts and audit trail.
* What is due is found from the rows, not from memory: a restart loses
  nothing. One version that fails is logged and the others go on.

The gateways are told after the commit. They read whether a version is on
from the database at each use, so a message that is lost does not keep a
version running.

Both editions (Community).
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, List, Optional, Tuple

from sqlalchemy import exists
from sqlalchemy.orm import Session

from app.constants.agent_skill import SkillStatus
from app.constants.agent_skill_admission import PENDING_SCAN_STATUSES, RescanAction, ScanTrigger
from app.database.models.agent_skill import AgentSkill
from app.database.models.agent_skill_admission import (
    AgentSkillRescanResult,
    AgentSkillScanEvidence,
    AgentSkillScanRequest,
)
from app.database.models.resource_mixins import acting_as
from app.services import agent_skill_distribution as distribution
from app.services.agent_skill_admission import policy, rescan, scan_queue
from app.services.tenant import standing
from app.services.tenant.tenant_work import held_tenants

log = logging.getLogger("brutor.skill_rescan_sweep")

#: The scheduler lease's name (`scheduler_leader.lock_key`): a wire constant.
LEASE = "skill_rescan"
SWEEP_INTERVAL_SECS = 60
#: Versions judged per tick at most; the next tick goes on after the last.
MAX_JUDGED_PER_TICK = 200
#: Scheduled scans that wait in the installation at once, at most.
MAX_PENDING = 4
#: Tenants looked at per tick at most while places are free.
MAX_TENANTS_PER_TICK = 200


@dataclass
class SweepResult:
    #: Versions with evidence that was judged.
    judged: List[str] = field(default_factory=list)
    #: (tenant, version) switched off: the gateways are told.
    switched_off: List[Tuple[str, str]] = field(default_factory=list)
    #: (version, scanner) queued.
    queued: List[Tuple[str, str]] = field(default_factory=list)
    #: Versions left for the next tick: another transaction has them.
    skipped: List[str] = field(default_factory=list)
    #: Versions or tenants that raised (logged); tried again.
    failed: List[str] = field(default_factory=list)


@dataclass
class Cursor:
    """Where the next tick goes on (in memory: a restart begins again and
    finds everything)."""

    skill: Optional[str] = None
    tenant: Optional[str] = None


# ---------------------------------------------------------------------------
# Judge
# ---------------------------------------------------------------------------


def _unjudged(db: Session, after: Optional[str], limit: int) -> List[str]:
    """Published, enabled versions with evidence for their content that has
    no result yet, in id order."""
    E = AgentSkillScanEvidence
    q = db.query(AgentSkill.id).filter(
        AgentSkill.status == SkillStatus.PUBLISHED, AgentSkill.enabled.is_(True),
        exists().where(E.tenant_id == AgentSkill.tenant_id, E.skill_id == AgentSkill.id,
                       E.content_hash == AgentSkill.content_hash,
                       ~exists().where(AgentSkillRescanResult.evidence_id == E.id)))
    if after is not None:
        q = q.filter(AgentSkill.id > after)
    return [i for (i,) in q.order_by(AgentSkill.id).limit(limit)]


def _is_on(skill: Optional[AgentSkill]) -> bool:
    return bool(skill is not None and skill.status == SkillStatus.PUBLISHED and skill.enabled and skill.content_hash)


def _judge(factory: Callable[[], Session], skill_id: str, result: SweepResult, now: datetime) -> None:
    db = factory()
    try:
        with acting_as(rescan.ACTOR):
            skill = distribution.lock_version(db, skill_id, skip_locked=True)
            if not _is_on(skill):
                db.rollback()
                result.skipped.append(skill_id)
                return
            tenant_id = skill.tenant_id
            rows = rescan.judge(db, skill, policy.current(db, tenant_id), now)
            off = any(r.action == RescanAction.SWITCHED_OFF.value for r in rows)
            db.commit()
        result.judged.append(skill_id)
        if off:
            result.switched_off.append((tenant_id, skill_id))
    except Exception:  # noqa: BLE001 - one version must not stop the others; it is judged again next tick
        db.rollback()
        result.failed.append(skill_id)
        log.warning("skill rescan sweep: judging %s failed; the next tick tries again", skill_id, exc_info=True)
    finally:
        db.close()


# ---------------------------------------------------------------------------
# Ask
# ---------------------------------------------------------------------------


def _free_places(db: Session, now: datetime) -> int:
    """How many scheduled scans may be queued. One past its deadline takes no
    place: it may belong to a tenant whose work waits, or no gateway runs."""
    waiting = db.query(AgentSkillScanRequest.id).filter(
        AgentSkillScanRequest.status.in_(PENDING_SCAN_STATUSES),
        AgentSkillScanRequest.trigger == ScanTrigger.SCHEDULED.value,
        AgentSkillScanRequest.deadline_at > now).count()
    return max(0, MAX_PENDING - waiting)


def _tenants(db: Session, after: Optional[str]) -> List[str]:
    """The next tenants with a published, enabled version and no scheduled
    scan pending, whose work does not wait; the ones after `after` first."""
    q = standing.working(db.query(AgentSkill.tenant_id), AgentSkill.tenant_id, standing.START_WORK).filter(
        AgentSkill.status == SkillStatus.PUBLISHED, AgentSkill.enabled.is_(True),
        ~exists().where(AgentSkillScanRequest.tenant_id == AgentSkill.tenant_id,
                        AgentSkillScanRequest.status.in_(PENDING_SCAN_STATUSES),
                        AgentSkillScanRequest.trigger == ScanTrigger.SCHEDULED.value)).distinct()

    def page(query, limit: int) -> List[str]:
        return [t for (t,) in query.order_by(AgentSkill.tenant_id).limit(limit)]

    ids = page(q.filter(AgentSkill.tenant_id > after) if after is not None else q, MAX_TENANTS_PER_TICK)
    if after is not None and len(ids) < MAX_TENANTS_PER_TICK:
        ids += page(q.filter(AgentSkill.tenant_id <= after), MAX_TENANTS_PER_TICK - len(ids))
    held = held_tenants(db, ids)
    return [t for t in ids if t not in held]


def _ask(factory: Callable[[], Session], tenant_id: str, result: SweepResult, now: datetime) -> bool:
    """Queue the tenant's scan that is due the longest. Whether one was."""
    db = factory()
    try:
        in_force = policy.current(db, tenant_id).policy
        for d in rescan.due(db, tenant_id, in_force, now):
            skill = distribution.lock_version(db, d.skill_id, skip_locked=True)
            still = _is_on(skill) and any(
                again.scanner_id == d.scanner_id for again in rescan.due(db, tenant_id, in_force, now, d.skill_id))
            if not still:
                db.rollback()
                result.skipped.append(d.skill_id)
                continue
            scan_queue.enqueue(db, skill, [d.scanner_id], requested_by=rescan.ACTOR, trigger=ScanTrigger.SCHEDULED,
                               now=now)
            db.commit()
            result.queued.append((d.skill_id, d.scanner_id))
            return True
        db.rollback()
    except Exception:  # noqa: BLE001 - one tenant must not stop the others
        db.rollback()
        result.failed.append(tenant_id)
        log.warning("skill rescan sweep: asking for a scan of tenant %s failed; the next tick tries again", tenant_id,
                    exc_info=True)
    finally:
        db.close()
    return False


# ---------------------------------------------------------------------------
# The sweep
# ---------------------------------------------------------------------------


def sweep(factory: Callable[[], Session], cursor: Optional[Cursor] = None, *,
          now: Optional[datetime] = None) -> SweepResult:
    """One pass: judge what is new, then ask for what is due. Moves
    `cursor`."""
    cursor = cursor if cursor is not None else Cursor()
    now = now or datetime.now(timezone.utc)
    result = SweepResult()

    def read(what: Callable[[Session], Any]) -> Any:
        db = factory()
        try:
            return what(db)
        finally:
            db.rollback()
            db.close()

    ids = read(lambda db: _unjudged(db, cursor.skill, MAX_JUDGED_PER_TICK))
    for skill_id in ids:
        _judge(factory, skill_id, result, now)
    cursor.skill = ids[-1] if len(ids) == MAX_JUDGED_PER_TICK else None

    free = read(lambda db: _free_places(db, now))
    for tenant_id in read(lambda db: _tenants(db, cursor.tenant)) if free else ():
        if not free:
            break
        cursor.tenant = tenant_id
        free -= _ask(factory, tenant_id, result, now)
    return result


def tick(factory: Callable[[], Session], cursor: Cursor, *, engine: Optional[Any] = None) -> Optional[SweepResult]:
    """One tick, on the worker holding the lease (`None` when another worker
    holds it)."""
    from app.services.scheduler_leader import scheduler_lease

    with scheduler_lease(LEASE, engine=engine) as leader:
        if not leader:
            return None
        result = sweep(factory, cursor)
    if result.queued or result.switched_off or result.failed:
        log.info("skill rescan sweep: %d judged, %d switched off, %d queued, %d failed", len(result.judged),
                 len(result.switched_off), len(result.queued), len(result.failed))
    return result


async def _tell_gateways(redis: Any, switched_off: List[Tuple[str, str]]) -> None:
    from app.services.cache_invalidation import publish_invalidation

    if redis is None:
        return
    for tenant_id, skill_id in switched_off:
        await publish_invalidation(redis, "skill", tenant_id, skill_id, "update")


async def _loop(factory: Callable[[], Session], engine: Optional[Any], interval_seconds: float,
                redis: Callable[[], Any]) -> None:
    import asyncio

    cursor = Cursor()
    while True:
        await asyncio.sleep(interval_seconds)
        try:
            result = await asyncio.to_thread(tick, factory, cursor, engine=engine)
            if result is not None and result.switched_off:
                await _tell_gateways(redis(), result.switched_off)
        except Exception:  # noqa: BLE001 - a tick that fails is retried by the next one
            log.warning("skill rescan sweep: a tick failed; the next one carries on", exc_info=True)


def start_skill_rescan_scheduler(factory: Callable[[], Session], *, redis: Callable[[], Any] = lambda: None,
                                 engine: Optional[Any] = None, interval_seconds: float = SWEEP_INTERVAL_SECS):
    """Start the sweep's loop on this worker (every worker runs one; the lease
    picks the one that ticks). `redis` gives the client the gateways are told
    with, once there is one. Returns the task."""
    import asyncio

    return asyncio.get_event_loop().create_task(_loop(factory, engine, interval_seconds, redis),
                                                name="skill_rescan_sweep")
