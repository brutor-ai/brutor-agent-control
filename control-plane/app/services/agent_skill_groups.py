# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A skill's resource groups: the assignments of `POST|DELETE
/v1/admin/agent-skills/{id}/groups` and of the skill's create and update,
and of configuration as code (a `ResourceGroup` or `AISystem` document
naming the skills it binds), so there is one path.

An assignment that stays is never re-created (its per-skill limits,
governance and pin survive); a group a skill joins also gets the system
Agent Skill MCP server bound when it lacks it. The writes audit and publish
the cache invalidation as the endpoints always did; the caller owns the
transaction.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Iterable, List, Optional

from fastapi import HTTPException
from sqlalchemy.orm import Session

from app.constants.groups import ResourceGroupName
from app.core.sync_bridge import block_on
from app.constants.system_server import AgentSkillServer
from app.constants.tenant import TenantResourceTypes
from app.database.models.agent_skill import AgentSkill, resource_group_agent_skills
from app.database.models.resource_group import ResourceGroup, resource_group_server_configs
from app.database.models.server_config import ServerConfig
from app.services.cache_invalidation import invalidate_proxy_cache

# =============================================================================
# Default group resolution (mirrors LLMAccessService pattern)
# =============================================================================

DEFAULT_GROUP_SENTINEL = "default"


def _resolve_default_group_id(db: Session, tenant_id: str) -> str:
    """Look up the real Default group ID for a tenant."""
    from sqlalchemy import and_
    default_group = db.query(ResourceGroup).filter(
        and_(
            ResourceGroup.tenant_id == tenant_id,
            ResourceGroup.name == ResourceGroupName.DEFAULT.value,
            ResourceGroup.is_system == True,
        )
    ).first()
    if not default_group:
        raise ValueError(
            f"Default system group not found for tenant {tenant_id}. "
            "This is a critical configuration error."
        )
    return default_group.id


def _resolve_group_ids(db: Session, group_ids: list, tenant_id: str) -> list:
    """Resolve group IDs, replacing the 'default' sentinel with the real
    Default group UUID.

    Respects the caller's selection — if the admin unchecks Default in the
    form, Default is NOT silently re-added here. Seed paths that want
    Default coverage pass the sentinel (or the real id) explicitly.
    """
    real_default_id = _resolve_default_group_id(db, tenant_id)

    resolved: list = []
    seen = set()
    for gid in group_ids:
        target = real_default_id if gid == DEFAULT_GROUP_SENTINEL else gid
        if target not in seen:
            resolved.append(target)
            seen.add(target)

    return resolved


def _ensure_agent_skill_server_bound(
    db: Session,
    group_ids: list,
    tenant_id: str,
    created_by: Optional[str] = None,
) -> List[str]:
    """Bind the system Agent Skill MCP server to each group if missing.

    Every Agent Skill is executed via the system MCP server identified
    by `AgentSkillServer.SERVER_ID` (tenant-suffixed). Without that
    server bound to the same Resource Group the skill is assigned to,
    the runtime returns 403 to the portal user when they try to call
    the skill — the failure surfaces far from the admin who caused
    it. We close that gap here: any group that lacks the binding gets
    it added as part of the same assign-skill operation.

    Idempotent — already-bound groups are skipped. Tenant-scoped —
    the system server's id includes the tenant id so cross-tenant
    contamination is impossible. Returns the list of group IDs that
    actually had the binding inserted (i.e. the side effect), so the
    caller can audit-log and surface the change to the admin.
    """
    if not group_ids:
        return []

    # Resolve the system Agent Skill server config for this tenant.
    # Stable per-tenant IDs are produced by `seed_system_servers.py`
    # at tenant-provisioning time.
    config_id = f"{AgentSkillServer.CONFIG_ID}-{tenant_id}"
    config = db.query(ServerConfig).filter(
        ServerConfig.id == config_id,
        ServerConfig.tenant_id == tenant_id,
    ).first()

    if not config:
        # Tenant has not been provisioned with the system server (e.g.
        # very old tenants from before AgentSkillServer existed). Bail
        # out without raising — this is a non-fatal side effect; the
        # assign-skill call should still succeed and the admin will
        # see the 403 the first time they try to use the skill, at
        # which point the provisioning gap becomes visible.
        return []

    # Find groups that already have the binding so we only insert
    # the missing ones. Idempotency matters because the assign-skill
    # flow re-runs the binding on every save.
    already_bound = {
        row[0]
        for row in db.query(resource_group_server_configs.c.resource_group_id)
        .filter(
            resource_group_server_configs.c.server_config_id == config.id,
            resource_group_server_configs.c.resource_group_id.in_(group_ids),
        )
        .all()
    }

    missing = [gid for gid in group_ids if gid not in already_bound]
    if not missing:
        return []

    import uuid
    now = datetime.now(timezone.utc)
    for gid in missing:
        db.execute(
            resource_group_server_configs.insert().values(
                id=str(uuid.uuid4()),
                resource_group_id=gid,
                server_config_id=config.id,
                created_at=now,
                created_by=created_by,
            )
        )

    return missing


def _assign_skill_to_groups(
    db: Session,
    skill_id: str,
    group_ids: list,
    tenant_id: str,
    created_by: Optional[str] = None
) -> dict:
    """
    Make `group_ids` the skill's groups: assignments that are new are
    inserted, those that are gone are deleted, and every other row is left as
    it is, with its per-skill `limits` and `governance` (an assignment is
    never re-created, so its settings survive any change of the others).

    Returns a dict describing the side effects of the call so callers
    can audit-log + surface them in the API response:
        {
            "assigned_group_ids": [...],           # groups the skill is now bound to
            "auto_bound_server_group_ids": [...],  # subset that also had the
                                                   # system Agent Skill MCP
                                                   # server auto-bound this call
        }
    """
    resolved_ids = _resolve_group_ids(db, group_ids, tenant_id)

    # Validate all group IDs exist in tenant
    existing = db.query(ResourceGroup.id).filter(
        ResourceGroup.id.in_(resolved_ids),
        ResourceGroup.tenant_id == tenant_id
    ).all()
    existing_ids = {row[0] for row in existing}

    invalid = set(resolved_ids) - existing_ids
    if invalid:
        raise ValueError(f"Resource group(s) not found: {', '.join(invalid)}")

    current = {
        row[0] for row in db.query(resource_group_agent_skills.c.resource_group_id).filter(
            resource_group_agent_skills.c.agent_skill_id == skill_id
        ).all()
    }
    gone = current - set(resolved_ids)
    if gone:
        db.query(resource_group_agent_skills).filter(
            resource_group_agent_skills.c.agent_skill_id == skill_id,
            resource_group_agent_skills.c.resource_group_id.in_(gone),
        ).delete(synchronize_session=False)

    import uuid
    now = datetime.now(timezone.utc)
    for gid in [g for g in resolved_ids if g not in current]:
        db.execute(
            resource_group_agent_skills.insert().values(
                id=str(uuid.uuid4()),
                resource_group_id=gid,
                agent_skill_id=skill_id,
                created_at=now,
                created_by=created_by
            )
        )

    # Auto-bind the system Agent Skill MCP server to any of these
    # groups that lack it — see `_ensure_agent_skill_server_bound`.
    # Done AFTER the skill binding so a group that didn't exist (and
    # raised) above never gets a stray server binding it doesn't
    # need.
    auto_bound = _ensure_agent_skill_server_bound(
        db=db,
        group_ids=resolved_ids,
        tenant_id=tenant_id,
        created_by=created_by,
    )

    return {
        "assigned_group_ids": resolved_ids,
        "auto_bound_server_group_ids": auto_bound,
    }




def _changed(request: Any, db: Session, admin: Any, admin_type: Any, tenant_id: str, skill: AgentSkill,
             group_ids: Iterable[str], audit: Any, logger: Any, *, action: str, verb: str,
             details: dict) -> None:
    from app.middleware.trusted_proxies import client_ip
    from app.services.notifications import notify_group_members_about_resource_change

    group_ids = set(group_ids)
    if group_ids:
        notify_group_members_about_resource_change(
            db=db, tenant_id=tenant_id, group_ids=group_ids, resource_kind="agent_skill", resource_id=skill.id,
            resource_name=skill.name, action=verb, actor_username=admin.username, logger=logger,
        )
    audit.log(
        action=action,
        admin=admin,
        admin_type=admin_type,
        tenant_id=tenant_id,
        success=True,
        resource_type=TenantResourceTypes.AGENT_SKILLS.value,
        resource_id=skill.id,
        details=details,
        ip_address=client_ip(request),
        user_agent=request.headers.get("user-agent"),
        request_method=request.method,
        request_path=str(request.url.path),
        db=db,
    )


def add_skill_groups(request: Any, db: Session, admin: Any, admin_type: Any, tenant_id: str, skill: AgentSkill,
                     group_ids: List[str], audit: Any, logger: Any) -> None:
    """Assign `skill` to `group_ids` too (its other groups stay): audited
    `agent_skill_group_assign`. A group outside the tenant is 404."""
    current_ids = [g.id for g in skill.resource_groups]
    merged_ids = list(set(current_ids + list(group_ids)))
    actually_added = set(group_ids) - set(current_ids)
    try:
        _assign_skill_to_groups(db=db, skill_id=skill.id, group_ids=merged_ids, tenant_id=tenant_id,
                                created_by=admin.id)
    except ValueError as e:
        # A group outside this tenant, or none at all: the caller's error.
        raise HTTPException(status_code=404, detail=str(e))
    db.flush()
    _changed(request, db, admin, admin_type, tenant_id, skill, actually_added, audit, logger,
             action="agent_skill_group_assign", verb="added", details={"added_group_ids": list(group_ids)})
    block_on(invalidate_proxy_cache(request, "assign", tenant_id, skill.id, "assign"))


def remove_skill_groups(request: Any, db: Session, admin: Any, admin_type: Any, tenant_id: str,
                        skill: AgentSkill, group_ids: List[str], audit: Any, logger: Any) -> None:
    """Take `skill` out of `group_ids` (its other groups stay): audited
    `agent_skill_group_unassign`."""
    current_ids = [g.id for g in skill.resource_groups]
    remaining_ids = [gid for gid in current_ids if gid not in group_ids]
    actually_removed = set(current_ids) & set(group_ids)
    _assign_skill_to_groups(db=db, skill_id=skill.id, group_ids=remaining_ids, tenant_id=tenant_id,
                            created_by=admin.id)
    db.flush()
    _changed(request, db, admin, admin_type, tenant_id, skill, actually_removed, audit, logger,
             action="agent_skill_group_unassign", verb="removed", details={"removed_group_ids": list(group_ids)})
    block_on(invalidate_proxy_cache(request, "assign", tenant_id, skill.id, "assign"))


def set_skill_groups(request: Any, db: Session, admin: Any, admin_type: Any, tenant_id: str, skill: AgentSkill,
                     group_ids: List[str], audit: Any, logger: Any) -> None:
    """Make `group_ids` the skill's groups: the groups it joins through
    `add_skill_groups`, those it leaves through `remove_skill_groups` (each
    with its endpoint's audit record); no change writes nothing."""
    current = [g.id for g in skill.resource_groups]
    added = [g for g in group_ids if g not in current]
    removed = [g for g in current if g not in group_ids]
    if added:
        add_skill_groups(request, db, admin, admin_type, tenant_id, skill, added, audit, logger)
        db.refresh(skill)
    if removed:
        remove_skill_groups(request, db, admin, admin_type, tenant_id, skill, removed, audit, logger)
        db.refresh(skill)


__all__ = [
    "DEFAULT_GROUP_SENTINEL", "add_skill_groups", "remove_skill_groups", "set_skill_groups",
]
