# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Admission's operations: queue a version's scans, decide, publish through
admission, grant and revoke exceptions. The endpoints
(`app/api/v1/endpoints/admin/agent_skills_admission.py`, the publish route)
and a skill source's automatic publication call these; distribution (later)
calls `distribution_decision`.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Iterable, List, Optional, Sequence, Tuple

from sqlalchemy.orm import Session
from ulid import ULID

from app.constants.agent_skill import SkillStatus
from app.constants.agent_skill_admission import CONTENT_CHECK, CONTENT_CHECK_KINDS, ExceptionKind, ScanTrigger
from app.database.models.agent_skill_admission import (
    AgentSkillAdmissionException,
    AgentSkillScanEvidence,
    AgentSkillScanRequest,
)
from app.services import agent_skill_block_list
from app.services.agent_skill_admission import authorship, decision, policy, scan_queue


class AdmissionRefused(Exception):
    """Publication refused by admission; `decision` says why."""

    def __init__(self, d: decision.Decision) -> None:
        super().__init__("; ".join(f"{r.requirement}: {r.state}" for r in d.refused()))
        self.decision = d


class ScanRefused(Exception):
    """A scan that cannot be asked for (a draft, an unknown scanner)."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def scan(db: Session, skill, *, scanner_ids: Optional[Sequence[str]] = None, requested_by: Optional[str],
         trigger: ScanTrigger) -> List[AgentSkillScanRequest]:
    """Queue a scan of `skill`'s current content hash by each scanner
    (default: every one), or return the scan already pending. The Core
    Gateway runs it (`scan_queue`); its evidence comes later. A rescan of
    unchanged content is another request and another evidence row; the
    newest counts."""
    if not skill.content_hash or skill.status == SkillStatus.DRAFT:
        raise ScanRefused("skill_draft", "a draft has no content hash to scan: validate it first")
    ids = list(dict.fromkeys(scanner_ids)) if scanner_ids else list(scan_queue.SCANNERS)
    unknown = [s for s in ids if s not in scan_queue.SCANNERS]
    if unknown:
        raise ScanRefused("unknown_scanner", f"unknown scanner(s): {', '.join(unknown)}")
    rows = scan_queue.enqueue(db, skill, ids, requested_by=requested_by, trigger=trigger)
    db.flush()
    return rows


def _evidence_query(db: Session, skill, content_hash: Optional[str]):
    q = db.query(AgentSkillScanEvidence).filter(
        AgentSkillScanEvidence.tenant_id == skill.tenant_id, AgentSkillScanEvidence.skill_id == skill.id)
    if content_hash:
        q = q.filter(AgentSkillScanEvidence.content_hash == content_hash)
    return q


def evidence(db: Session, skill, *, content_hash: Optional[str] = None, limit: int = 50,
             offset: int = 0) -> List[AgentSkillScanEvidence]:
    """One page of the version's scan evidence, newest first: a total order
    (`completed_at`, then the unique `id`), so pages never overlap or skip."""
    return (_evidence_query(db, skill, content_hash)
            .order_by(AgentSkillScanEvidence.completed_at.desc(), AgentSkillScanEvidence.id.desc())
            .offset(offset).limit(limit).all())


def evidence_count(db: Session, skill, *, content_hash: Optional[str] = None) -> int:
    """Every evidence row `evidence` pages through."""
    return _evidence_query(db, skill, content_hash).count()


def principal_ids(admin) -> List[str]:
    """The identities authorship records an administrator by."""
    return [x for x in (getattr(admin, "username", None), getattr(admin, "id", None)) if x]


def decide(db: Session, skill, *, publisher: Iterable[str] = (), publisher_label: Optional[str] = None,
           separation_of_duties: bool = True) -> decision.Decision:
    return decision.evaluate(db, skill, policy.current(db, skill.tenant_id), publisher=publisher,
                             publisher_label=publisher_label, separation_of_duties=separation_of_duties)


def publish(db: Session, skill, *, publisher: Iterable[str], published_by: str) -> decision.Decision:
    """Publish `skill` (locked by the caller) through admission: validate a
    draft and fix its content hash (flush), decide, and publish only when
    admitted. Raises `AdmissionRefused` (the caller's transaction is rolled
    back, so a draft stays a draft) or `ValueError` (the lifecycle's own
    refusal)."""
    agent_skill_block_list.lock(db, skill.tenant_id)
    if skill.status == SkillStatus.DRAFT:
        errors = skill.validate_for_publishing()
        if errors:
            raise ValueError("Cannot publish: " + "; ".join(errors))
        skill.status = SkillStatus.VALIDATED
        skill.validation_errors = None
        skill.last_validated_at = datetime.now(timezone.utc)
        db.flush()
        db.refresh(skill, ["content_hash", "content_manifest", "bundle_digest"])
    if skill.status != SkillStatus.VALIDATED:
        skill.publish(published_by=published_by)  # the lifecycle's refusal
    d = decide(db, skill, publisher=publisher, publisher_label=published_by)
    if not d.admitted:
        raise AdmissionRefused(d)
    skill.publish(published_by=published_by)
    db.flush()
    _redecide_distribution(db, skill, published_by)
    return d


def _redecide_distribution(db: Session, skill, decided_by: Optional[str]) -> None:
    """Decide the version's distribution clearance again after something it
    rests on changed (`app/services/agent_skill_distribution.py`); a version
    whose distribution is off holds none."""
    from app.services import agent_skill_distribution

    agent_skill_distribution.refresh(db, skill, decided_by=decided_by)


def distribution_decision(db: Session, skill) -> decision.Decision:
    """Whether a published version may still be distributed: every
    requirement but separation of duties (publication settled it), against
    today's evidence and policy (a required scanner's failure or stale
    evidence blocks)."""
    return decide(db, skill, separation_of_duties=False)


class ExceptionRefused(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def grant_exception(db: Session, skill, *, scanner_id: str, kind: ExceptionKind, reason: str,
                    expires_at: datetime, granted_by: Sequence[str]) -> AgentSkillAdmissionException:
    """An exception for the version's current content hash. The granter is
    none of the version's authors; it expires within the policy's
    `max_exception_days`."""
    if not skill.content_hash:
        raise ExceptionRefused("skill_draft", "a draft has no content hash: validate it first")
    if scanner_id != CONTENT_CHECK and scanner_id not in scan_queue.SCANNERS:
        raise ExceptionRefused("unknown_scanner", f"unknown scanner {scanner_id}")
    if (scanner_id == CONTENT_CHECK) != (kind in CONTENT_CHECK_KINDS):
        raise ExceptionRefused("kind_mismatch", f"{scanner_id} has no exception of the kind {kind.value}")
    if not reason or not reason.strip():
        raise ExceptionRefused("reason_required", "an exception needs a reason")
    now = datetime.now(timezone.utc)
    expires_at = expires_at if expires_at.tzinfo else expires_at.replace(tzinfo=timezone.utc)
    limit = policy.current(db, skill.tenant_id).policy.max_exception_days
    if expires_at <= now:
        raise ExceptionRefused("expiry_in_past", "an exception expires in the future")
    if expires_at > now + timedelta(days=limit):
        raise ExceptionRefused("expiry_too_far", f"an exception lasts at most {limit} days (the policy's "
                                                 "max_exception_days)")
    if set(granted_by) & authorship.authors(skill):
        raise ExceptionRefused("granter_is_author", "an author of the version cannot grant it an exception")
    row = AgentSkillAdmissionException(
        id=f"skae-{ULID()}",
        tenant_id=skill.tenant_id,
        skill_id=skill.id,
        content_hash=skill.content_hash,
        scanner_id=scanner_id,
        kind=kind.value,
        reason=reason.strip(),
        expires_at=expires_at,
        created_by=granted_by[0],
        created_at=now,
    )
    db.add(row)
    db.flush()
    _redecide_distribution(db, skill, granted_by[0])
    return row


def revoke_exception(db: Session, row: AgentSkillAdmissionException, *, revoked_by: str, reason: str) -> None:
    if row.revoked_at is not None:
        raise ExceptionRefused("already_revoked", "the exception is revoked already")
    if not reason or not reason.strip():
        raise ExceptionRefused("reason_required", "a revocation needs a reason")
    row.revoked_at = datetime.now(timezone.utc)
    row.revoked_by = revoked_by
    row.revoke_reason = reason.strip()
    db.flush()
    from app.database.models.agent_skill import AgentSkill

    skill = db.query(AgentSkill).filter(AgentSkill.tenant_id == row.tenant_id, AgentSkill.id == row.skill_id).one()
    _redecide_distribution(db, skill, revoked_by)


def exceptions(db: Session, skill) -> List[AgentSkillAdmissionException]:
    return (
        db.query(AgentSkillAdmissionException)
        .filter(AgentSkillAdmissionException.tenant_id == skill.tenant_id,
                AgentSkillAdmissionException.skill_id == skill.id)
        .order_by(AgentSkillAdmissionException.created_at.desc())
        .all()
    )
