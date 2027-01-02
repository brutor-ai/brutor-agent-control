# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Agent Skill lifecycle: revocation, version pins and the active version.

**Revocation** (`revoke`) withdraws a version that was served (published,
deprecated or archived) for a stated reason, in one transaction with the
skill row locked:

* the row becomes `REVOKED` with its reason, who and when (final; the
  database keeps it, `skill_lifecycle_ddl`);
* its executions that are still running or waiting (`RUNNING`, `PENDING`)
  are cancelled the way the gateway's cancel path cancels one
  (`CANCELLED`, `error_type` `skill_revoked`): the gateway withholds the
  output of a run that ends after it (`complete_execution` only completes a
  running execution);
* its held approvals are void: a pending request, and an approved one whose
  token was not redeemed yet, become `expired`, their token withdrawn, with
  the note `void: skill version revoked: <reason>`. A redemption of a token
  issued before is refused, and so is any later execution: the Core Gateway
  refuses a revoked version everywhere, and again at the runner dispatch.

Its pins and the active-version selection stay: where they apply the name
is unavailable (fail closed) until an operator moves them.

**The version a name reaches** (the Core Gateway's
`skill_orchestrator::resolve_skill_for_group`, for a group): the group's own
pin; else the nearest ancestor's pin it inherits; else the tenant's active
version (`select_active`), when that version is assigned to the group;
else the highest published version assigned to the group. A pin or a
selection whose version cannot be served by name (revoked, deprecated,
disabled) makes the name unavailable to the group; it never falls through
to another version. Pins and the selection name published versions only,
and a version a pin or the selection names is not deprecated or archived
(`in_use`; the database refuses it too).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import and_, text
from sqlalchemy.orm import Session

from app.constants import approvals as approval_status
from app.constants.agent_skill import SkillStatus
from app.core.refusal import Refusal
from app.database.models.agent_skill import AgentSkill, resource_group_agent_skills
from app.database.models.agent_skill_active_version import AgentSkillActiveVersion

#: The execution error type of an execution cancelled by a revocation.
REVOKED_ERROR_TYPE = "skill_revoked"
#: The approval action type of a skill execution's hold (`agent_approval.rs`).
SKILL_HOLD_CAPABILITY = "skill_exec"
#: The prefix of a voided approval's resolution note.
VOID_NOTE = "void: skill version revoked"

IN_USE_CODE = "skill_version_in_use"
NOT_PUBLISHED_CODE = "skill_version_not_published"
NOT_ASSIGNED_CODE = "skill_version_not_assigned"
REVOKE_REFUSED_CODE = "skill_revoke_refused"
REVOKED_RETAINED_CODE = "skill_revoked_retained"


def _status(skill: AgentSkill) -> str:
    return skill.status.value if hasattr(skill.status, "value") else str(skill.status)


@dataclass
class Revocation:
    """What a revocation did besides the status."""

    cancelled_execution_ids: List[str] = field(default_factory=list)
    voided_approval_ids: List[str] = field(default_factory=list)
    pinned_group_ids: List[str] = field(default_factory=list)
    was_active: bool = False

    def as_dict(self) -> Dict[str, Any]:
        return {
            "cancelled_execution_ids": self.cancelled_execution_ids,
            "voided_approval_ids": self.voided_approval_ids,
            "pinned_group_ids": self.pinned_group_ids,
            "was_active": self.was_active,
        }


def pinned_group_ids(db: Session, skill_id: str) -> List[str]:
    """The groups whose assignment pins this version."""
    rows = db.execute(
        resource_group_agent_skills.select()
        .with_only_columns(resource_group_agent_skills.c.resource_group_id)
        .where(and_(resource_group_agent_skills.c.agent_skill_id == skill_id,
                    resource_group_agent_skills.c.version_pinned.is_(True)))
        .order_by(resource_group_agent_skills.c.resource_group_id)
    ).all()
    return [r[0] for r in rows]


def is_active(db: Session, skill: AgentSkill) -> bool:
    """Whether this version is the tenant's active version of its name."""
    return db.query(AgentSkillActiveVersion).filter(
        AgentSkillActiveVersion.tenant_id == skill.tenant_id,
        AgentSkillActiveVersion.skill_name == skill.name,
        AgentSkillActiveVersion.agent_skill_id == skill.id,
    ).first() is not None


def refuse_if_in_use(db: Session, skill: AgentSkill, action: str) -> None:
    """Refuse deprecating or archiving a version a pin or the selection names
    (`409 skill_version_in_use`): callers reaching it by name would be left
    with nothing. Move the pins and the selection first."""
    groups = pinned_group_ids(db, skill.id)
    active = is_active(db, skill)
    if groups or active:
        what = []
        if groups:
            what.append(f"pinned by {len(groups)} group(s)")
        if active:
            what.append("the tenant's active version")
        raise Refusal(
            409, IN_USE_CODE,
            f"Skill '{skill.name}' v{skill.version} is {' and '.join(what)}: move the pin or the "
            f"selection to another version before you {action} it (revocation is never refused).",
            skill_id=skill.id, pinned_group_ids=groups, active=active,
        )


def revoke(db: Session, skill: AgentSkill, reason: str, actor: str) -> Revocation:
    """Revoke `skill` (locked by the caller, `FOR UPDATE`). Raises
    `ValueError` for a version that cannot be revoked."""
    skill.revoke(reason=reason, revoked_by=actor)
    skill.updated_at = datetime.now(timezone.utc)
    skill.updated_by = actor
    db.flush()
    now = datetime.now(timezone.utc)

    cancelled = db.execute(text(
        "UPDATE agent_skill_executions "
        "SET execution_status = 'CANCELLED', completed_at = :now, error_type = :etype, "
        "    error_message = :msg "
        "WHERE skill_id = :sid AND tenant_id = :tid AND execution_status IN ('RUNNING', 'PENDING') "
        "RETURNING id"
    ), {"now": now, "etype": REVOKED_ERROR_TYPE, "sid": skill.id, "tid": skill.tenant_id,
        "msg": f"Cancelled: skill version revoked: {skill.revocation_reason}"[:2000]}).scalars().all()

    voided = db.execute(text(
        "UPDATE tool_approval_requests "
        "SET status = :expired, approval_token = NULL, resolved_at = :now, resolved_by = :actor, "
        "    resolution_note = :note "
        "WHERE tenant_id = :tid AND capability_type = :ctype AND server_name = :sid "
        "  AND status IN (:pending, :approved) "
        "RETURNING id"
    ), {"expired": approval_status.EXPIRED, "now": now, "actor": actor,
        "note": f"{VOID_NOTE}: {skill.revocation_reason}"[:2000], "tid": skill.tenant_id,
        "ctype": SKILL_HOLD_CAPABILITY, "sid": skill.id, "pending": approval_status.PENDING,
        "approved": approval_status.APPROVED}).scalars().all()

    return Revocation(
        cancelled_execution_ids=sorted(cancelled),
        voided_approval_ids=sorted(voided),
        pinned_group_ids=pinned_group_ids(db, skill.id),
        was_active=is_active(db, skill),
    )


# ----------------------------------------------------------------------------- versions of a name


def _versions_of(db: Session, tenant_id: str, name: str) -> List[AgentSkill]:
    from app.services.agent_skill_versions import semver_key

    rows = db.query(AgentSkill).filter(AgentSkill.tenant_id == tenant_id, AgentSkill.name == name).all()
    return sorted(rows, key=lambda s: semver_key(s.version), reverse=True)


def _published_version(db: Session, tenant_id: str, name: str, skill_id: str, *, lock: bool) -> AgentSkill:
    q = db.query(AgentSkill).filter(AgentSkill.id == skill_id, AgentSkill.tenant_id == tenant_id)
    if lock:
        q = q.with_for_update()
    skill = q.first()
    if skill is None or skill.name != name:
        raise Refusal(404, "skill_version_not_found", f"No version {skill_id} of skill '{name}'",
                      skill_id=skill_id)
    if skill.status != SkillStatus.PUBLISHED:
        raise Refusal(
            409, NOT_PUBLISHED_CODE,
            f"Skill '{name}' v{skill.version} is {_status(skill)}: only a published version is pinned or "
            "selected (a deprecated one stays runnable by id for the groups assigned it, never by name).",
            skill_id=skill.id, status=_status(skill),
        )
    return skill


def versions(db: Session, tenant_id: str, name: str) -> Dict[str, Any]:
    """Every version of `name` with its status and assignments, the active
    selection and the pins. 404 when the tenant has no version of it."""
    rows = _versions_of(db, tenant_id, name)
    if not rows:
        raise Refusal(404, "skill_not_found", f"No skill named '{name}'")
    ids = [s.id for s in rows]
    assignments = db.execute(
        resource_group_agent_skills.select().where(resource_group_agent_skills.c.agent_skill_id.in_(ids))
    ).all()
    by_skill: Dict[str, List[Dict[str, Any]]] = {}
    for a in assignments:
        by_skill.setdefault(a.agent_skill_id, []).append(
            {"group_id": a.resource_group_id, "version_pinned": bool(a.version_pinned)})
    active = db.query(AgentSkillActiveVersion).filter(
        AgentSkillActiveVersion.tenant_id == tenant_id, AgentSkillActiveVersion.skill_name == name).first()
    status_of = {s.id: s for s in rows}

    def servable_by_name(s: AgentSkill) -> bool:
        return s.status == SkillStatus.PUBLISHED and bool(s.enabled)

    pins = sorted(
        ({"group_id": a.resource_group_id, "skill_id": a.agent_skill_id,
          "version": status_of[a.agent_skill_id].version,
          "status": _status(status_of[a.agent_skill_id]),
          "servable": servable_by_name(status_of[a.agent_skill_id])}
         for a in assignments if a.version_pinned),
        key=lambda p: p["group_id"],
    )
    return {
        "name": name,
        "versions": [
            {
                "skill_id": s.id,
                "version": s.version,
                "status": _status(s),
                "enabled": bool(s.enabled),
                "content_hash": s.content_hash,
                "published_at": s.published_at.isoformat() if s.published_at else None,
                "deprecated_at": s.deprecated_at.isoformat() if s.deprecated_at else None,
                "deprecation_reason": s.deprecation_reason,
                "revoked_at": s.revoked_at.isoformat() if s.revoked_at else None,
                "revoked_by": s.revoked_by,
                "revocation_reason": s.revocation_reason,
                "assignments": sorted(by_skill.get(s.id, []), key=lambda a: a["group_id"]),
            }
            for s in rows
        ],
        "active": None if active is None else {
            **active.to_dict(),
            "version": status_of[active.agent_skill_id].version,
            "status": _status(status_of[active.agent_skill_id]),
            "servable": servable_by_name(status_of[active.agent_skill_id]),
        },
        "pins": pins,
    }


def select_active(db: Session, tenant_id: str, name: str, skill_id: str, actor: str,
                  reason: Optional[str]) -> AgentSkillActiveVersion:
    """Make the published version `skill_id` the tenant's active version of
    `name` (a rollback selects an older one). Returns the selection."""
    _published_version(db, tenant_id, name, skill_id, lock=True)
    row = db.query(AgentSkillActiveVersion).filter(
        AgentSkillActiveVersion.tenant_id == tenant_id,
        AgentSkillActiveVersion.skill_name == name).with_for_update().first()
    now = datetime.now(timezone.utc)
    if row is None:
        row = AgentSkillActiveVersion(tenant_id=tenant_id, skill_name=name)
        db.add(row)
    row.agent_skill_id = skill_id
    row.selected_by = actor
    row.selected_at = now
    row.reason = (reason or "").strip() or None
    db.flush()
    return row


def clear_active(db: Session, tenant_id: str, name: str) -> Optional[str]:
    """Remove the tenant's selection for `name`; returns the version id it
    named, or None when there was none."""
    row = db.query(AgentSkillActiveVersion).filter(
        AgentSkillActiveVersion.tenant_id == tenant_id,
        AgentSkillActiveVersion.skill_name == name).with_for_update().first()
    if row is None:
        return None
    was = row.agent_skill_id
    db.delete(row)
    db.flush()
    return was


def _group_assignments_of_name(db: Session, tenant_id: str, name: str, group_id: str):
    return db.execute(
        resource_group_agent_skills.select()
        .join(AgentSkill.__table__, AgentSkill.__table__.c.id == resource_group_agent_skills.c.agent_skill_id)
        .where(and_(resource_group_agent_skills.c.resource_group_id == group_id,
                    AgentSkill.__table__.c.tenant_id == tenant_id,
                    AgentSkill.__table__.c.name == name))
        .with_for_update(of=resource_group_agent_skills)
    ).all()


def pin_of(db: Session, tenant_id: str, name: str, group_id: str) -> Optional[Dict[str, Any]]:
    """The group's pin on `name` (the group, the version it pins), or None
    when it has none. The group's assignments of the name are locked, as
    `pin` and `unpin` lock them, so what this reads is what they change."""
    rows = _group_assignments_of_name(db, tenant_id, name, group_id)
    pinned = next((r.agent_skill_id for r in rows if r.version_pinned), None)
    if pinned is None:
        return None
    version = db.query(AgentSkill.version).filter(AgentSkill.tenant_id == tenant_id, AgentSkill.id == pinned).scalar()
    return {"skill_name": name, "group_id": group_id, "skill_id": pinned, "version": version}


def pin(db: Session, tenant_id: str, name: str, group_id: str, skill_id: str) -> Optional[str]:
    """Pin the group's assignment of the published version `skill_id` of
    `name`; a pin the group had on another version of the name moves here.
    Returns the version id the pin moved from, or None."""
    _published_version(db, tenant_id, name, skill_id, lock=True)
    rows = _group_assignments_of_name(db, tenant_id, name, group_id)
    if not any(r.agent_skill_id == skill_id for r in rows):
        raise Refusal(
            409, NOT_ASSIGNED_CODE,
            f"Version {skill_id} of '{name}' is not assigned to group {group_id}: assign it first "
            "(a pin chooses among the versions a group is granted).",
            skill_id=skill_id, group_id=group_id,
        )
    moved_from = next((r.agent_skill_id for r in rows if r.version_pinned and r.agent_skill_id != skill_id),
                      None)
    t = resource_group_agent_skills
    if moved_from:
        db.execute(t.update().where(and_(t.c.resource_group_id == group_id, t.c.agent_skill_id == moved_from))
                   .values(version_pinned=False, pinned_skill_name=None))
    # The database sets `pinned_skill_name` itself (`brutor_agent_skill_pin`).
    db.execute(t.update().where(and_(t.c.resource_group_id == group_id, t.c.agent_skill_id == skill_id))
               .values(version_pinned=True, pinned_skill_name=name))
    db.flush()
    return moved_from


def unpin(db: Session, tenant_id: str, name: str, group_id: str) -> Optional[str]:
    """Remove the group's pin on `name`; returns the version id it pinned, or
    None when there was none."""
    rows = _group_assignments_of_name(db, tenant_id, name, group_id)
    pinned = next((r.agent_skill_id for r in rows if r.version_pinned), None)
    if pinned is None:
        return None
    t = resource_group_agent_skills
    db.execute(t.update().where(and_(t.c.resource_group_id == group_id, t.c.agent_skill_id == pinned))
               .values(version_pinned=False, pinned_skill_name=None))
    db.flush()
    return pinned
