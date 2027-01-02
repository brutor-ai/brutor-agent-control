# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The scan queue: the Control Plane asks for a scan; the Core Gateway runs it.

The Control Plane never calls the skill runner and holds no credential of
it. A scan is a row of `agent_skill_scan_requests`, bound to the tenant,
the version (skill row), its exact content hash, the scanner and the scanner
version the images pin. The Core Gateway's scan worker
(`core-gateway/src/services/skill_scan_worker.rs`) claims it under a lease
(`SELECT ... FOR UPDATE SKIP LOCKED`), builds the version's bundle as an
execution does, has the runner scan it with the core's runner credential
(audience `brutor-skill-runner/scan`, bound to one runner instance) and
settles the request with one evidence row: `done`, `failed` (no analysis:
the runner unavailable after every attempt, a refusal, the content
changed) or `timeout`.

The result is asynchronous. Until it is settled the request is `queued` or
`running`, and the admission decision reads that as not yet scanned: never
clean, and a required scanner's pending scan blocks publication. A request
past its deadline (`SCAN_REQUEST_DEADLINE_SECONDS`) is `timeout`, whatever
the worker has done.

At most one request per version, content hash and scanner is pending (the
database's partial unique index): asking again returns it. A scan that a
person or a sync asks for takes the place of a scheduled one that has not
begun; the worker also runs it first.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import List, Optional, Sequence, Tuple

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from ulid import ULID

from app.constants.agent_skill_admission import (
    PENDING_SCAN_STATUSES,
    SCAN_REQUEST_DEADLINE_SECONDS,
    SCANNER_VERSIONS,
    SCHEDULED_SCAN_DEADLINE_SECONDS,
    ScanRequestStatus,
    ScanTrigger,
)
from app.database.models.agent_skill_admission import AgentSkillScanRequest

#: The scanners a request may name, and so an admission policy may require.
SCANNERS = tuple(sorted(SCANNER_VERSIONS))


def _utc(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _pending(db: Session, skill, scanner_id: str) -> Optional[AgentSkillScanRequest]:
    return (
        db.query(AgentSkillScanRequest)
        .filter(
            AgentSkillScanRequest.tenant_id == skill.tenant_id,
            AgentSkillScanRequest.skill_id == skill.id,
            AgentSkillScanRequest.content_hash == skill.content_hash,
            AgentSkillScanRequest.scanner_id == scanner_id,
            AgentSkillScanRequest.status.in_(PENDING_SCAN_STATUSES),
        )
        .first()
    )


def _give_way(db: Session, row: AgentSkillScanRequest) -> bool:
    """Take a scheduled scan that has not begun out of the queue, for one
    that somebody asks for. False when a worker has it, or is taking it."""
    waiting = (db.query(AgentSkillScanRequest)
               .filter(AgentSkillScanRequest.tenant_id == row.tenant_id, AgentSkillScanRequest.id == row.id,
                       AgentSkillScanRequest.status == ScanRequestStatus.QUEUED.value)
               .populate_existing().with_for_update(skip_locked=True).one_or_none())
    if waiting is None:
        return False
    db.delete(waiting)
    db.flush()
    return True


def enqueue(db: Session, skill, scanner_ids: Sequence[str], *, requested_by: Optional[str],
            trigger: ScanTrigger, now: Optional[datetime] = None) -> List[AgentSkillScanRequest]:
    """Queue a scan of `skill`'s current content hash by each scanner, or
    return the one already pending. The caller has checked the version has a
    content hash and each scanner is known."""
    now = now or datetime.now(timezone.utc)
    scheduled = trigger == ScanTrigger.SCHEDULED
    deadline = SCHEDULED_SCAN_DEADLINE_SECONDS if scheduled else SCAN_REQUEST_DEADLINE_SECONDS
    rows: List[AgentSkillScanRequest] = []
    for scanner_id in scanner_ids:
        existing = _pending(db, skill, scanner_id)
        if existing is not None and (scheduled or existing.trigger != ScanTrigger.SCHEDULED.value
                                     or not _give_way(db, existing)):
            rows.append(existing)
            continue
        row = AgentSkillScanRequest(
            id=f"sq-{ULID()}",
            tenant_id=skill.tenant_id,
            skill_id=skill.id,
            content_hash=skill.content_hash,
            scanner_id=scanner_id,
            scanner_version=SCANNER_VERSIONS[scanner_id],
            status=ScanRequestStatus.QUEUED.value,
            trigger=trigger.value,
            requested_by=requested_by,
            attempts=0,
            next_attempt_at=now,
            deadline_at=now + timedelta(seconds=deadline),
            created_at=now,
        )
        try:
            with db.begin_nested():
                db.add(row)
                db.flush()
        except IntegrityError:
            # Another request queued the same scan in between: that one.
            existing = _pending(db, skill, scanner_id)
            if existing is None:
                raise
            row = existing
        rows.append(row)
    return rows


def latest(db: Session, skill, scanner_id: str) -> Optional[AgentSkillScanRequest]:
    """The newest request of `scanner_id` for the version's current content
    hash, pending or settled."""
    if not skill.content_hash:
        return None
    return (
        db.query(AgentSkillScanRequest)
        .filter(
            AgentSkillScanRequest.tenant_id == skill.tenant_id,
            AgentSkillScanRequest.skill_id == skill.id,
            AgentSkillScanRequest.content_hash == skill.content_hash,
            AgentSkillScanRequest.scanner_id == scanner_id,
        )
        .order_by(AgentSkillScanRequest.created_at.desc(), AgentSkillScanRequest.id.desc())
        .first()
    )


def pending_state(row: Optional[AgentSkillScanRequest], now: datetime) -> Optional[str]:
    """`queued` or `running` for a pending request within its deadline,
    `timeout` for one past it, None for none pending."""
    if row is None or not row.pending:
        return None
    if _utc(row.deadline_at) <= now:
        return ScanRequestStatus.TIMEOUT.value
    return row.status


def requests_for(db: Session, skill, *, content_hash: Optional[str] = None,
                 limit: int = 50, offset: int = 0) -> Tuple[List[AgentSkillScanRequest], int]:
    """One page of the version's scan requests, newest first, and how many there are."""
    q = db.query(AgentSkillScanRequest).filter(
        AgentSkillScanRequest.tenant_id == skill.tenant_id, AgentSkillScanRequest.skill_id == skill.id)
    if content_hash:
        q = q.filter(AgentSkillScanRequest.content_hash == content_hash)
    total = q.count()
    rows = (q.order_by(AgentSkillScanRequest.created_at.desc(), AgentSkillScanRequest.id.desc())
            .offset(offset).limit(limit).all())
    return rows, total
