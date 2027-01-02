# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Standard distribution of an Agent Skill version: the switch and admission's clearance.

Governed remote execution is the default: a skill's content reaches an agent
through the Agent Skills server's tools, and its scripts run in the skill
runner. **Standard distribution** hands a host the version's complete files to
run itself (the MCP Skills extension's `skills/list`, `skills/get` and
`resources/read`; the Portal's local install). The gateway then sees the
distribution, never the execution: each one is recorded as
`ai.brutor/skill-evidence/v1` with `delivery_mode` and `event`
`distribution` ("distributed, execution unobserved").

A version is distributed only when all of these hold, and the Core Gateway
checks each on every request (`core-gateway/src/services/skill_distribution.rs`):

* an administrator switched its distribution on (`agent_skills.
  distribution_enabled`, default off; `PUT /agent-skills/{id}/distribution`);
* the caller may use the version (its group resolves the name to exactly this
  version: assignment, pins, the active version, never a revoked one);
* admission clears it: the clearance this module stores
  (`agent_skill_distribution_clearances`) is admitted, for the version's
  content hash, under the tenant's policy version in force, and not past
  `valid_until`. A required scanner's failure or stale evidence blocks
  distribution as it blocks publication (`service.distribution_decision`).

The decision is admission's and is made here; the gateway only reads it. A
stored decision never outlives its inputs: the database forgets it on new
evidence, an exception change or a new policy version
(`app/database/skill_distribution_ddl.py`), `valid_until` is the moment the
first time-bound input (evidence age, an exception's expiry) runs out, and the
seed step `skill_distribution_pins` forgets the decisions made with other
scanner versions or another version of the content check. A forgotten
clearance distributes nothing until it is decided again (`refresh`): when distribution is switched on, on request
(`POST /agent-skills/{id}/distribution/evaluate`), when an administrator
reads the distribution state, after a policy change and after an exception is
granted or revoked, and, for whatever else forgot it (above all a scan the
Core Gateway's scan worker settled), by the Control Plane's clearance sweep
within its interval (`app/services/agent_skill_clearance_sweep.py`).

Every decision is made under the version's row lock (`lock_version`), which
the forget triggers take too: a decision and the change that forgets it
never interleave, so no clearance outlives what it was decided from.

Both editions (Community).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from app.constants.agent_skill import SkillStatus
from app.constants.agent_skill_admission import DECISION_PINS
from app.database.models.agent_skill import AgentSkill
from app.database.models.agent_skill_admission import AgentSkillAdmissionException, AgentSkillScanEvidence
from app.database.models.agent_skill_distribution import AgentSkillDistributionClearance
from app.services import agent_skill_identity
from app.services.agent_skill_admission import policy, service

#: The MCP Skills extension's per-skill limits (ext-skills v0.1.0, "Limits"):
#: a version over either is not served over the extension.
MCP_MAX_RESOURCES = 512
MCP_MAX_BYTES = 16 * 1024 * 1024

#: The statuses whose versions can be distributed (served by name).
DISTRIBUTABLE_STATUSES = frozenset({SkillStatus.PUBLISHED})


def _utc(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _status(skill: AgentSkill) -> SkillStatus:
    return skill.status if isinstance(skill.status, SkillStatus) else SkillStatus(skill.status)


def valid_until(db: Session, skill: AgentSkill, decision, max_evidence_age_days: int) -> Optional[datetime]:
    """The first moment a satisfied requirement of `decision` stops being
    satisfied by time alone: the evidence it rests on goes stale, or the
    exception it rests on expires. `None` when no satisfied requirement rests
    on either."""
    bounds: List[datetime] = []
    for r in decision.requirements:
        if not r.satisfied:
            continue
        if r.exception_id:
            exc = db.query(AgentSkillAdmissionException).filter(
                AgentSkillAdmissionException.tenant_id == skill.tenant_id,
                AgentSkillAdmissionException.id == r.exception_id).one()
            bounds.append(_utc(exc.expires_at))
        if r.evidence_id:
            ev = db.query(AgentSkillScanEvidence).filter(
                AgentSkillScanEvidence.tenant_id == skill.tenant_id,
                AgentSkillScanEvidence.id == r.evidence_id).one()
            bounds.append(_utc(ev.completed_at) + timedelta(days=max_evidence_age_days))
    return min(bounds) if bounds else None


def lock_version(db: Session, skill_id: str, *, skip_locked: bool = False) -> Optional[AgentSkill]:
    """Lock the version's row `FOR NO KEY UPDATE` and return it as stored now
    (`None`: gone, or with `skip_locked` held by another transaction).

    A decision is made under this lock, and the database's forget triggers
    take the same lock before they delete (`skill_distribution_ddl`), so a
    decision and the evidence or exception change that would forget it never
    interleave: whichever commits second sees the other. `NO KEY UPDATE`
    leaves the `KEY SHARE` locks of foreign keys (a scan request, evidence)
    free, so two scanners settling one version queue behind each other
    instead of deadlocking."""
    q = (db.query(AgentSkill).filter(AgentSkill.id == skill_id)
         .populate_existing().with_for_update(key_share=True, skip_locked=skip_locked))
    return q.one_or_none()


def refresh(db: Session, skill: AgentSkill, *, decided_by: Optional[str]) -> Optional[AgentSkillDistributionClearance]:
    """Decide `skill`'s distribution now and store the clearance (replacing any).
    `None`, with any stored clearance deleted, for a version that cannot be
    distributed at all (no content hash, a status other than published, or
    distribution switched off): the gateway then distributes nothing. The
    version's row is locked first (`lock_version`) and read again under the
    lock, so the decision is for the content hash it stores. The caller
    flushed its own changes to `skill` and commits."""
    if lock_version(db, skill.id) is None:
        return None
    existing = db.get(AgentSkillDistributionClearance, skill.id)
    if not distributable(skill):
        if existing is not None:
            db.delete(existing)
            db.flush()
        return None
    in_force = policy.current(db, skill.tenant_id)
    decision = service.distribution_decision(db, skill)
    row = existing or AgentSkillDistributionClearance(skill_id=skill.id, tenant_id=skill.tenant_id)
    row.tenant_id = skill.tenant_id
    row.content_hash = skill.content_hash
    row.admitted = bool(decision.admitted)
    row.policy_version = decision.policy_version
    row.scanner_versions = dict(DECISION_PINS)
    row.refused = [{"requirement": r.requirement, "state": r.state, "detail": r.detail}
                   for r in decision.refused()]
    row.decided_at = datetime.now(timezone.utc)
    row.valid_until = valid_until(db, skill, decision, in_force.policy.max_evidence_age_days)
    row.decided_by = decided_by
    if existing is None:
        db.add(row)
    db.flush()
    return row


def refresh_tenant(db: Session, tenant_id: str, *, decided_by: Optional[str]) -> int:
    """`refresh` every version of the tenant whose distribution is on (after a
    policy change). Returns how many were decided."""
    rows = db.query(AgentSkill).filter(AgentSkill.tenant_id == tenant_id,
                                       AgentSkill.distribution_enabled.is_(True)).all()
    for skill in rows:
        refresh(db, skill, decided_by=decided_by)
    return len(rows)


def distributable(skill: AgentSkill) -> bool:
    """The version can be distributed at all: switched on, published, with a
    content hash. Only such a version holds a clearance."""
    return bool(skill.distribution_enabled and skill.content_hash
                and _status(skill) in DISTRIBUTABLE_STATUSES)


def is_current(clearance: Optional[AgentSkillDistributionClearance], skill: AgentSkill, policy_version: int,
               now: datetime) -> bool:
    """The stored decision is still the decision: for the version's content
    hash, under the policy version in force, with this release's scanner
    versions and content check, and not past `valid_until`."""
    return (clearance is not None and clearance.content_hash == skill.content_hash
            and clearance.policy_version == policy_version
            and dict(clearance.scanner_versions or {}) == dict(DECISION_PINS)
            and (clearance.valid_until is None or _utc(clearance.valid_until) > now))


def needs_decision(db: Session, skill: AgentSkill, clearance: Optional[AgentSkillDistributionClearance],
                   now: Optional[datetime] = None) -> bool:
    """`refresh` would change what is stored: a distributable version with no
    current clearance (forgotten, lapsed, of another policy version or
    content hash), or a version that is not distributable but holds one."""
    if not distributable(skill):
        return clearance is not None
    return not is_current(clearance, skill, policy.current(db, skill.tenant_id).version,
                          now or datetime.now(timezone.utc))


def forget_other_scanner_pins(db: Session) -> int:
    """Delete every clearance decided with scanner versions, or a content
    check, other than this release's (`DECISION_PINS`): under the new pins
    its evidence may be stale, or its content found wanting.
    Returns how many were deleted. Run at start-up."""
    pins = dict(DECISION_PINS)
    stale = [c for c in db.query(AgentSkillDistributionClearance).all() if dict(c.scanner_versions or {}) != pins]
    for c in stale:
        db.delete(c)
    db.flush()
    return len(stale)


@dataclass
class McpLimits:
    """The version against the MCP Skills extension's per-skill limits."""

    resources: int
    bytes: int

    @property
    def within(self) -> bool:
        return self.resources <= MCP_MAX_RESOURCES and self.bytes <= MCP_MAX_BYTES

    def as_dict(self) -> Dict[str, Any]:
        return {"resources": self.resources, "bytes": self.bytes, "max_resources": MCP_MAX_RESOURCES,
                "max_bytes": MCP_MAX_BYTES, "within": self.within}


def mcp_limits(skill: AgentSkill) -> Optional[McpLimits]:
    """SKILL.md and every file of the version's manifest, counted and summed;
    `None` for a version with no manifest (a draft)."""
    if not skill.content_manifest:
        return None
    m = agent_skill_identity.parse_manifest(skill.content_manifest)
    files = m.bundle_files()
    return McpLimits(resources=len(files), bytes=sum(d.length for _, d in files))


def state(db: Session, skill: AgentSkill, *, decided_by: Optional[str]) -> Dict[str, Any]:
    """What an administrator sees: the switch, the clearance (decided again
    when it is missing or no longer in force), whether the gateway would
    distribute the version now, and why not."""
    clearance = db.get(AgentSkillDistributionClearance, skill.id)
    if needs_decision(db, skill, clearance):
        clearance = refresh(db, skill, decided_by=decided_by)
    limits = mcp_limits(skill)
    blocked: List[str] = []
    if not skill.distribution_enabled:
        blocked.append("distribution_off")
    if _status(skill) not in DISTRIBUTABLE_STATUSES:
        blocked.append("not_published")
    if not skill.enabled:
        blocked.append("disabled")
    if skill.distribution_enabled and (clearance is None or not clearance.admitted):
        blocked.append("admission_blocks")
    return {
        "skill_id": skill.id,
        "name": skill.name,
        "version": skill.version,
        "content_hash": skill.content_hash,
        "bundle_digest": skill.bundle_digest,
        "distribution_enabled": bool(skill.distribution_enabled),
        "clearance": clearance.to_dict() if clearance is not None else None,
        "distributable": not blocked,
        "blocked_by": blocked,
        "mcp_limits": limits.as_dict() if limits is not None else None,
    }
