# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Skill versions: a published version is fixed; a change to it is a new version.

* `require_editable` refuses a write to the content (row or files) of a
  published, deprecated or archived version, with `409` and the code
  `skill_version_locked`, and returns a validated version to draft (its
  validation lapses). The database does the same
  (app/database/skill_version_lock.py); `refusal_from_database` turns its
  refusal into the same answer.
* `new_version` copies a version into a new draft: the skill row's content,
  its egress allow-list, every script, resource and asset, and its group
  assignments with their per-skill settings. The copy is a manual skill (no
  skill-source provenance) and is not published, granted or enabled for
  agents by itself until it is published.
* `next_version` and `semver_key` order versions numerically.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Optional

from sqlalchemy.orm import Session
from ulid import ULID

from app.constants.agent_skill import SkillStatus
from app.constants.agent_skill_admission import SkillOrigin
from app.core.refusal import Refusal
from app.database import skill_version_lock
from app.services import agent_skill_egress, agent_skill_provenance

LOCKED_CODE = "skill_version_locked"


def semver_key(version: str) -> tuple[int, int, int]:
    """`major.minor.patch` as numbers (a pre-release suffix is ignored)."""
    core = version.split("-", 1)[0]
    parts = core.split(".")
    try:
        major, minor, patch = (int(p) for p in parts[:3])
    except ValueError:
        return (0, 0, 0)
    return (major, minor, patch)


def _status(skill) -> str:
    return skill.status.value if hasattr(skill.status, "value") else str(skill.status)


def locked(skill, what: str) -> Refusal:
    status = _status(skill)
    return Refusal(
        409,
        LOCKED_CODE,
        f"Skill '{skill.name}' v{skill.version} is {status}: {what} cannot change. "
        "Create a new version to change it.",
        skill_id=skill.id,
        status=status,
        content_hash=getattr(skill, "content_hash", None),
    )


def require_editable(skill, what: str) -> bool:
    """Refuse a write to the content of a fixed version; return a validated
    one to draft. True when the write returned the version to draft."""
    if skill.is_fixed:
        raise locked(skill, what)
    return skill.content_edited()


def refusal_from_database(exc: BaseException, skill) -> Optional[Refusal]:
    """The `409` for the database's refusal of a write to a fixed version (a
    write that raced a validate or publish), or None for any other error."""
    if skill_version_lock.is_locked_error(exc):
        return locked(skill, "its content")
    return None


def next_version(db: Session, tenant_id: str, name: str) -> str:
    """The next patch after the highest version of `name` in the tenant."""
    from app.database.models.agent_skill import AgentSkill

    versions = [row[0] for row in db.query(AgentSkill.version).filter(
        AgentSkill.tenant_id == tenant_id, AgentSkill.name == name).all()]
    major, minor, patch = max((semver_key(v) for v in versions), default=(1, 0, -1))
    return f"{major}.{minor}.{patch + 1}"


def new_version(db: Session, source, version: str, actor: str, admin_id: Optional[str]):
    """Copy `source` into a new draft `version`; returns the new skill (flushed).

    The egress allow-list is validated as any write of it is: a stored list
    with a rule no allow-list may hold any more (a private network) is
    not carried into a new draft (`agent_skill_egress.EgressRefused`)."""
    from app.database.models.agent_skill import AgentSkill
    from app.database.models.agent_skill_asset import AgentSkillAsset
    from app.database.models.agent_skill_resource import AgentSkillResource
    from app.database.models.agent_skill_script import AgentSkillScript

    now = datetime.now(timezone.utc)
    skill = AgentSkill(
        id=f"skill-{ULID()}",
        tenant_id=source.tenant_id,
        name=source.name,
        description=source.description,
        license=source.license,
        compatibility=source.compatibility,
        allowed_tools=source.allowed_tools,
        tenant_limits=source.tenant_limits,
        tenant_governance=source.tenant_governance,
        skill_md_content=source.skill_md_content,
        skill_md_hash=source.skill_md_hash,
        skill_metadata=source.skill_metadata,
        gateway_config=dict(source.gateway_config or {}),
        version=version,
        status=SkillStatus.DRAFT,
        enabled=source.enabled,
        distribution_enabled=source.distribution_enabled,
        disclosure_mode=source.disclosure_mode,
        egress_allowlist=agent_skill_egress.canonical(source.egress_allowlist or []),
        risk_classes=None if source.risk_classes is None else list(source.risk_classes),
        # Its provenance is its parent's lineage, and its parent
        # (`agent_skill_provenance`): never "a manual skill".
        **agent_skill_provenance.new_version(source).columns(),
        # The same files, so the same original, until one of them changes.
        original_digest=source.original_digest,
        original_bundle_digest=source.original_bundle_digest,
        # A copy (`new_version`): admission judges it by its lineage's
        # origin (agent_skill_provenance.lineage_origin, from the source
        # digest above), and its authors are still the source's, plus who
        # made it (separation of duties).
        origin_type=SkillOrigin.NEW_VERSION.value,
        content_authors=sorted(set(source.content_authors or []) | ({source.created_by} if source.created_by else set())
                               | ({actor} if actor else set())),
        created_by=actor,
        updated_by=actor,
        created_at=now,
        updated_at=now,
    )
    db.add(skill)
    db.flush()

    for script in source.scripts:
        db.add(AgentSkillScript(
            id=f"ass-{ULID()}", tenant_id=skill.tenant_id, skill_id=skill.id,
            filename=script.filename, description=script.description,
            script_content=script.script_content, script_hash=script.script_hash,
            language=script.language, execution_mode=script.execution_mode,
            args_schema=script.args_schema,
        ))
    for resource in source.resources:
        db.add(AgentSkillResource(
            id=f"asr-{ULID()}", tenant_id=skill.tenant_id, skill_id=skill.id,
            filename=resource.filename, resource_type=resource.resource_type,
            content=resource.content, content_hash=resource.content_hash,
            mime_type=resource.mime_type, size_bytes=resource.size_bytes,
        ))
    for asset in source.assets:
        db.add(AgentSkillAsset(
            id=f"asa-{ULID()}", tenant_id=skill.tenant_id, skill_id=skill.id,
            asset_type=asset.asset_type, filename=asset.filename, description=asset.description,
            content=asset.content, content_hash=asset.content_hash, mime_type=asset.mime_type,
            size_bytes=asset.size_bytes, encoding=asset.encoding, vars_schema=asset.vars_schema,
        ))

    copy_assignments(db, source, skill, admin_id)
    db.flush()
    return skill


def copy_assignments(db: Session, source, skill, admin_id: Optional[str]) -> None:
    """Assign `skill` to the groups of `source`, with their per-skill settings."""
    from app.database.models.agent_skill import resource_group_agent_skills

    now = datetime.now(timezone.utc)
    assignments = db.execute(
        resource_group_agent_skills.select().where(resource_group_agent_skills.c.agent_skill_id == source.id)
    ).all()
    for row in assignments:
        db.execute(resource_group_agent_skills.insert().values(
            id=str(uuid.uuid4()), resource_group_id=row.resource_group_id, agent_skill_id=skill.id,
            created_at=now, created_by=admin_id, limits=row.limits, governance=row.governance,
        ))
