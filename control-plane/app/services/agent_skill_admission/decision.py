# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The admission decision for one version, under the tenant's policy.

A version is admitted when every requirement is satisfied:

* `content_identity`: it has a content hash (it is not a draft); evidence
  and exceptions bind to that hash, never to the row or the name;
* `trusted_origin`: its origin is one the policy trusts;
* `scanner:<id>` for each scanner the policy requires for its origin: the
  newest evidence of that scanner for exactly this content hash is
  fresh (`max_evidence_age_days`, and made by the scanner version the image
  pins) and `clean`, or `findings` below `block_severity`, or covered by an
  unexpired, unrevoked exception for this content hash of the matching kind
  (`findings`; `scanner_failure` for `error`, `timeout`, `not_run`,
  `incomplete`). No evidence is `not_scanned`, never clean. A scan of
  exactly this content hash still `queued` or `running` (the scan queue,
  `scan_queue`) is not yet scanned, never clean, whatever older evidence
  says, and no exception waives it; past its deadline it is `timeout`;
* `separation_of_duties`, when the policy asks it for the origin: the
  publisher is none of the version's authors;
* `dependency_pinning`, when the origin's rule is not `off`: the version's
  dependency inventory (bound to its content hash) is complete and has no
  unpinned (and, for `pinned_and_hashed`, no unhashed) dependency. No
  exception waives it.

The decision also carries the inventory's summary (`dependencies`: counts,
completeness, publisher trust) for a version with a content hash.

For a requirement that is not satisfied, `state` says why. A scanner the
policy does not require is still reported (`scans`), so "not scanned" is
always visible.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, List, Optional, Set

from sqlalchemy.orm import Session

from app.constants.agent_skill_admission import (
    NOT_SCANNED,
    QUEUED,
    RUNNING,
    SCANNER_VERSIONS,
    STALE,
    ExceptionKind,
    ScanStatus,
    Severity,
    SkillOrigin,
)
from app.database.models.agent_skill_admission import AgentSkillAdmissionException, AgentSkillScanEvidence
from app.services import agent_skill_provenance
from app.services.agent_skill_admission import authorship, dependencies, scan_queue
from app.services.agent_skill_admission.policy import AdmissionPolicy, PolicyInForce


@dataclass
class Requirement:
    requirement: str
    satisfied: bool
    state: str
    detail: Optional[str] = None
    evidence_id: Optional[str] = None
    exception_id: Optional[str] = None

    def as_dict(self) -> Dict[str, Any]:
        return {
            "requirement": self.requirement,
            "satisfied": self.satisfied,
            "state": self.state,
            "detail": self.detail,
            "evidence_id": self.evidence_id,
            "exception_id": self.exception_id,
        }


@dataclass
class ScanState:
    scanner_id: str
    required: bool
    #: queued or running (a scan of this content hash pending), not_scanned,
    #: stale, or the newest fresh evidence's status.
    state: str
    evidence: Optional[Dict[str, Any]] = None
    #: The newest scan request of this content hash, pending or settled.
    request: Optional[Dict[str, Any]] = None

    def as_dict(self) -> Dict[str, Any]:
        return {"scanner_id": self.scanner_id, "required": self.required, "state": self.state,
                "evidence": self.evidence, "request": self.request}


@dataclass
class Decision:
    admitted: bool
    skill_id: str
    content_hash: Optional[str]
    #: The origin whose rule applies: the version's own, or its lineage's for
    #: a new version.
    origin: str
    policy_version: int
    requirements: List[Requirement] = field(default_factory=list)
    scans: List[ScanState] = field(default_factory=list)
    authors: List[str] = field(default_factory=list)
    publisher: Optional[str] = None
    dependencies: Optional[Dict[str, Any]] = None
    #: The version's own `origin_type` (`new_version` for a copy).
    origin_type: Optional[str] = None

    def refused(self) -> List[Requirement]:
        return [r for r in self.requirements if not r.satisfied]

    def as_dict(self) -> Dict[str, Any]:
        return {
            "admitted": self.admitted,
            "skill_id": self.skill_id,
            "content_hash": self.content_hash,
            "origin": self.origin,
            "origin_type": self.origin_type,
            "policy_version": self.policy_version,
            "requirements": [r.as_dict() for r in self.requirements],
            "scans": [s.as_dict() for s in self.scans],
            "authors": list(self.authors),
            "publisher": self.publisher,
            "dependencies": self.dependencies,
        }


def _utc(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def latest_evidence(db: Session, skill, scanner_id: str) -> Optional[AgentSkillScanEvidence]:
    if not skill.content_hash:
        return None
    return (
        db.query(AgentSkillScanEvidence)
        .filter(
            AgentSkillScanEvidence.tenant_id == skill.tenant_id,
            AgentSkillScanEvidence.skill_id == skill.id,
            AgentSkillScanEvidence.content_hash == skill.content_hash,
            AgentSkillScanEvidence.scanner_id == scanner_id,
        )
        .order_by(AgentSkillScanEvidence.completed_at.desc(), AgentSkillScanEvidence.id.desc())
        .first()
    )


def active_exception(db: Session, skill, scanner_id: str, kind: ExceptionKind,
                     now: datetime) -> Optional[AgentSkillAdmissionException]:
    if not skill.content_hash:
        return None
    rows = (
        db.query(AgentSkillAdmissionException)
        .filter(
            AgentSkillAdmissionException.tenant_id == skill.tenant_id,
            AgentSkillAdmissionException.skill_id == skill.id,
            AgentSkillAdmissionException.content_hash == skill.content_hash,
            AgentSkillAdmissionException.scanner_id == scanner_id,
            AgentSkillAdmissionException.kind == kind.value,
            AgentSkillAdmissionException.revoked_at.is_(None),
        )
        .order_by(AgentSkillAdmissionException.expires_at.desc())
        .all()
    )
    for row in rows:
        if _utc(row.expires_at) > now:
            return row
    return None


def scan_state(evidence: Optional[AgentSkillScanEvidence], policy: AdmissionPolicy, now: datetime) -> str:
    """not_scanned, stale, or the evidence's status."""
    if evidence is None:
        return NOT_SCANNED
    if _utc(evidence.completed_at) < now - timedelta(days=policy.max_evidence_age_days):
        return STALE
    analysed = evidence.status in (ScanStatus.CLEAN.value, ScanStatus.FINDINGS.value, ScanStatus.INCOMPLETE.value)
    if analysed and evidence.scanner_version != SCANNER_VERSIONS.get(evidence.scanner_id):
        return STALE
    return evidence.status


def _scanner_requirement(db: Session, skill, scanner_id: str, policy: AdmissionPolicy,
                         now: datetime, request=None) -> Requirement:
    name = f"scanner:{scanner_id}"
    pending = scan_queue.pending_state(request, now)
    if pending in (QUEUED, RUNNING):
        return Requirement(name, False, pending,
                           f"the scan of this content hash is {pending} in the Core Gateway: not yet scanned; "
                           "publish when it has finished")
    if pending == ScanStatus.TIMEOUT.value:
        exc = active_exception(db, skill, scanner_id, ExceptionKind.SCANNER_FAILURE, now)
        if exc is not None:
            return Requirement(name, True, pending, "the scanner's failure accepted by an exception", None, exc.id)
        return Requirement(name, False, pending, "the scan was not finished by its deadline "
                                                 "(scan_request_deadline): is the Core Gateway running? Scan again",
                           None)
    ev = latest_evidence(db, skill, scanner_id)
    state = scan_state(ev, policy, now)
    ev_id = ev.id if ev is not None else None
    if state == ScanStatus.CLEAN.value:
        return Requirement(name, True, state, evidence_id=ev_id)
    if state == ScanStatus.FINDINGS.value:
        worst = Severity(ev.max_severity) if ev.max_severity else Severity.CRITICAL
        if worst.rank < policy.block_severity.rank:
            return Requirement(name, True, state, f"findings below {policy.block_severity.value}", ev_id)
        exc = active_exception(db, skill, scanner_id, ExceptionKind.FINDINGS, now)
        if exc is not None:
            return Requirement(name, True, state, "findings accepted by an exception", ev_id, exc.id)
        return Requirement(name, False, state, f"findings of severity {worst.value} (blocks at "
                                               f"{policy.block_severity.value})", ev_id)
    if state in (ScanStatus.ERROR.value, ScanStatus.TIMEOUT.value, ScanStatus.NOT_RUN.value,
                 ScanStatus.INCOMPLETE.value):
        exc = active_exception(db, skill, scanner_id, ExceptionKind.SCANNER_FAILURE, now)
        if exc is not None:
            return Requirement(name, True, state, "the scanner's failure accepted by an exception", ev_id, exc.id)
        code = ev.error_code if ev is not None else None
        return Requirement(name, False, state, f"the required scanner has no complete result ({code or state})",
                           ev_id)
    if state == STALE:
        return Requirement(name, False, state, "the newest scan is too old or of another scanner version: rescan",
                           ev_id)
    return Requirement(name, False, NOT_SCANNED, "no scan of this content hash: scan it", None)


def evaluate(db: Session, skill, in_force: PolicyInForce, *, publisher: Iterable[str] = (),
             publisher_label: Optional[str] = None, now: Optional[datetime] = None,
             separation_of_duties: bool = True) -> Decision:
    """The decision for `skill` (a row of `agent_skills`). `publisher`: the
    identities of who would publish (an administrator's username and id, or a
    sync's principal); empty, separation of duties is reported as
    `publisher_required` (unsatisfied). `separation_of_duties=False` leaves the
    requirement out (distribution: a published version passed it)."""
    now = now or datetime.now(timezone.utc)
    policy = in_force.policy
    # A new version is judged by its lineage's origin (zip, git or manual,
    # from its source digest): a copy of an imported skill keeps the imported
    # rule (required scanners, separation of duties) and never escapes it by
    # being copied.
    raw = skill.origin_type or SkillOrigin.MANUAL.value
    if raw == SkillOrigin.NEW_VERSION.value:
        raw = agent_skill_provenance.lineage_origin(skill)
    try:
        origin = SkillOrigin(raw)
    except ValueError:
        origin = None
    rule = policy.rule(origin) if origin is not None else None
    who: Set[str] = authorship.authors(skill)
    d = Decision(
        admitted=False,
        skill_id=skill.id,
        content_hash=skill.content_hash,
        origin=origin.value if origin else str(skill.origin_type),
        origin_type=str(skill.origin_type),
        policy_version=in_force.version,
        authors=sorted(who),
        publisher=publisher_label,
    )
    if skill.content_hash:
        d.requirements.append(Requirement("content_identity", True, "fixed"))
    else:
        d.requirements.append(Requirement("content_identity", False, "draft",
                                          "a draft has no content hash: validate it first"))
    trusted = origin is not None and origin in policy.trusted_origins
    d.requirements.append(Requirement("trusted_origin", trusted, "trusted" if trusted else "untrusted",
                                      None if trusted else f"the policy does not trust the origin {d.origin}"))
    required = set(rule.required_scanners) if rule else set(SCANNER_VERSIONS)
    for scanner_id in sorted(SCANNER_VERSIONS):
        request = scan_queue.latest(db, skill, scanner_id)
        req = _scanner_requirement(db, skill, scanner_id, policy, now, request)
        ev = latest_evidence(db, skill, scanner_id)
        d.scans.append(ScanState(scanner_id, scanner_id in required, req.state,
                                 ev.to_dict() if ev is not None else None,
                                 request.to_dict() if request is not None else None))
        if scanner_id in required:
            d.requirements.append(req)
    if skill.content_hash:
        view = dependencies.inventory_for(db, skill)
        d.dependencies = view.as_dict(with_dependencies=False)
        mode = rule.dependency_pinning if rule else "pinned_and_hashed"
        if mode != "off":
            ok, state, detail = dependencies.pinning_state(view, mode)
            d.requirements.append(Requirement("dependency_pinning", ok, state, detail))
    elif rule is None or rule.dependency_pinning != "off":
        d.requirements.append(Requirement("dependency_pinning", False, "draft",
                                          "a draft has no content hash to inventory: validate it first"))
    if separation_of_duties and (rule is None or rule.separation_of_duties):
        ids = {p for p in publisher if p}
        if not ids:
            d.requirements.append(Requirement("separation_of_duties", False, "publisher_required",
                                              "a publisher who is not one of the version's authors"))
        elif ids & who:
            d.requirements.append(Requirement("separation_of_duties", False, "publisher_is_author",
                                              "the publisher wrote this version: another administrator "
                                              "must publish it"))
        else:
            d.requirements.append(Requirement("separation_of_duties", True, "independent_publisher"))
    d.admitted = all(r.satisfied for r in d.requirements)
    return d
