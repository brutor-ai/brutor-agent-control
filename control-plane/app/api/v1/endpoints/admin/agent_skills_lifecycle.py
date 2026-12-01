# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Agent Skill lifecycle: revocation, version pins and the active version
(Community, both editions; `app/services/agent_skill_lifecycle.py`).

    POST   /v1/admin/agent-skills/{id}/revoke               revoke a version, with a reason
    GET    /v1/admin/skill-versions/{name}                  every version, the selection, the pins
    PUT    /v1/admin/skill-versions/{name}/active           select the tenant's active version (rollback)
    DELETE /v1/admin/skill-versions/{name}/active           clear the selection
    PUT    /v1/admin/skill-versions/{name}/pins/{group_id}  pin the group's assignment of a version
    DELETE /v1/admin/skill-versions/{name}/pins/{group_id}  remove the group's pin

Every change is in the admin audit log and tells the gateways
(`invalidate_proxy_cache`, after the commit).

Selecting and pinning decide which published version callers get, so they
need `agent_skill:publish`; revocation needs
`agent_skill:update`, so an emergency withdrawal is never harder to reach
than an edit.
"""

from __future__ import annotations

from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import ConfigDict, Field
from app.core.model_base import BrutorModel
from sqlalchemy.orm import Session

from app.constants.agent_skill import REVOCATION_REASON_MAX_LENGTH
from app.constants.tenant import TenantResourceTypes
from app.core.admin_user.admin_principal import AdminPrincipal
from app.core.admin_user.dependencies import require_permission, require_tenant_resource_access
from app.core.admin_user.permissions import Permission
from app.core.logging_system import BrutorLogger
from app.core.refusal import Refusal
from app.core.sync_bridge import block_on
from app.database import get_db, skill_lifecycle_ddl
from app.database.models.agent_skill import AgentSkill
from app.database.models.resource_group import ResourceGroup
from app.database.models.resource_mixins import actor_name
from app.services import admin_audit
from app.services import agent_skill_lifecycle as lifecycle
from app.services.cache_invalidation import invalidate_proxy_cache

#: The invalidation resource type of a change to which version a name
#: reaches (a pin, the selection): every version of the name is affected.
SKILL_VERSION_RESOURCE = "skill_version"


class SkillVersionRevokeRequest(BrutorModel):
    model_config = ConfigDict(extra="forbid")

    reason: str = Field(min_length=1, max_length=REVOCATION_REASON_MAX_LENGTH,
                        description="Why the version is withdrawn: shown to operators and on every refusal")


class SkillVersionRevokeResponse(BrutorModel):
    skill: Dict[str, Any]
    revocation: Dict[str, Any]


class ActiveRequest(BrutorModel):
    model_config = ConfigDict(extra="forbid")

    skill_id: str = Field(min_length=1, max_length=255, description="A published version of the name")
    reason: Optional[str] = Field(None, max_length=2000)


class PinRequest(BrutorModel):
    model_config = ConfigDict(extra="forbid")

    skill_id: str = Field(min_length=1, max_length=255,
                          description="A published version of the name, assigned to the group")


class VersionsResponse(BrutorModel):
    name: str
    versions: list
    active: Optional[Dict[str, Any]] = None
    pins: list


class SelectionResponse(BrutorModel):
    name: str
    active: Optional[Dict[str, Any]] = None
    previous_skill_id: Optional[str] = None


class PinResponse(BrutorModel):
    name: str
    group_id: str
    skill_id: Optional[str] = None
    previous_skill_id: Optional[str] = None


def _database_refusal(exc: BaseException) -> Optional[Refusal]:
    code = skill_lifecycle_ddl.refusal_code(exc)
    if code is None:
        return None
    return Refusal(409, code, str(getattr(exc, "orig", exc)))


def create_agent_skills_lifecycle_router(logger: BrutorLogger) -> APIRouter:
    router = APIRouter(prefix="/admin", tags=["Agent Skills Lifecycle"])
    access = require_tenant_resource_access(TenantResourceTypes.AGENT_SKILLS)

    def _audit(request, db, admin, admin_type, tenant_id, action, resource_id, before, after, details):
        admin_audit.record(request, db, admin, admin_type, action=action,
                           resource_type=TenantResourceTypes.AGENT_SKILLS.value, resource_id=resource_id,
                           tenant_id=tenant_id, before=before, after=after, details=details)

    def _group(db: Session, tenant_id: str, group_id: str) -> ResourceGroup:
        group = db.query(ResourceGroup).filter(ResourceGroup.id == group_id,
                                               ResourceGroup.tenant_id == tenant_id).first()
        if group is None:
            raise HTTPException(status_code=404, detail=f"Resource group {group_id} not found")
        return group

    # -- revocation ----------------------------------------------------------

    @router.post(
        "/agent-skills/{skill_id}/revoke",
        response_model=SkillVersionRevokeResponse,
        summary="Revoke an Agent Skill version",
        description="Withdraw a published, deprecated or archived version for a stated reason. The gateway "
                    "refuses it everywhere from then on (catalog, load, read, render, run, execution by id, "
                    "A2A, the Portal export, the contract check and the runner dispatch). In the same "
                    "transaction its running and waiting executions are cancelled (error_type "
                    "skill_revoked; the output of a run that ends later is withheld) and its held approvals "
                    "become void (expired, token withdrawn). Pins and the active selection that name it stay: "
                    "the name is unavailable where they apply until they are moved. Final: a revoked version "
                    "never changes status again and is not deleted. 409 for a draft or validated version "
                    "(never served) or one already revoked.",
    )
    def revoke_skill(
        skill_id: str,
        body: SkillVersionRevokeRequest,
        request: Request,
        db: Session = Depends(get_db),
        admin_and_tenant: tuple = Depends(access),
        _perm: AdminPrincipal = Depends(require_permission(Permission.AGENT_SKILL_UPDATE)),
    ):
        from app.api.v1.endpoints.admin.agent_skills import _skill_to_response
        from app.services.mcp.server.system_server_capability_sync import SystemServerCapabilitySync

        admin, tenant_id, admin_type = admin_and_tenant
        # Locked: a concurrent publish, deprecate, archive or edit of the
        # same version waits, and a dispatch that read it before the commit
        # is refused by the gateway's dispatch check after it.
        skill = db.query(AgentSkill).filter(AgentSkill.id == skill_id,
                                            AgentSkill.tenant_id == tenant_id).with_for_update().first()
        if skill is None:
            raise HTTPException(status_code=404, detail=f"Agent Skill {skill_id} not found")
        before = admin_audit.snapshot(skill)
        try:
            result = lifecycle.revoke(db, skill, body.reason, actor_name(admin))
        except ValueError as ve:
            raise Refusal(409, lifecycle.REVOKE_REFUSED_CODE, str(ve))
        except Exception as exc:
            refusal = _database_refusal(exc)
            if refusal is not None:
                raise refusal
            raise
        _audit(request, db, admin, admin_type, tenant_id, "agent_skill_revoke", skill_id, before, skill, {
            "skill_name": skill.name, "version": skill.version, "content_hash": skill.content_hash,
            "reason": skill.revocation_reason, **result.as_dict(),
        })
        logger.info("Agent Skill revoked", context={
            "skill_id": skill_id, "skill_name": skill.name, "version": skill.version, "tenant_id": tenant_id,
            "cancelled": len(result.cancelled_execution_ids), "voided": len(result.voided_approval_ids),
        })
        SystemServerCapabilitySync(logger=logger).sync_single_skill(db, tenant_id, skill)
        block_on(invalidate_proxy_cache(request, "skill", tenant_id, skill_id, "revoke"))
        return SkillVersionRevokeResponse(skill=_skill_to_response(skill, include_content=False, include_groups=True),
                              revocation=result.as_dict())

    # -- versions, selection, pins -------------------------------------------

    @router.get(
        "/skill-versions/{name}",
        response_model=VersionsResponse,
        summary="Versions of an Agent Skill name",
        description="Every version of the name (highest first) with its status, its group assignments and "
                    "whether each pins its version, the tenant's active version and the pins (each with "
                    "`servable`: false when the version it names is revoked, deprecated or disabled, which "
                    "leaves the name unavailable to that group).",
    )
    def get_versions(
        name: str,
        db: Session = Depends(get_db),
        admin_and_tenant: tuple = Depends(access),
        _perm: AdminPrincipal = Depends(require_permission(Permission.AGENT_SKILL_READ)),
    ):
        _admin, tenant_id, _t = admin_and_tenant
        return VersionsResponse(**lifecycle.versions(db, tenant_id, name))

    @router.put(
        "/skill-versions/{name}/active",
        response_model=SelectionResponse,
        summary="Select the active version of an Agent Skill name",
        description="The version the tenant's groups reach by this name when no pin applies and the version "
                    "is assigned to them. Selecting an older published version is a rollback. Only a "
                    "published version is selected (409 skill_version_not_published). Needs "
                    "agent_skill:publish: it decides which published version callers get.",
    )
    def select_active(
        name: str,
        body: ActiveRequest,
        request: Request,
        db: Session = Depends(get_db),
        admin_and_tenant: tuple = Depends(access),
        _perm: AdminPrincipal = Depends(require_permission(Permission.AGENT_SKILL_PUBLISH)),
    ):
        admin, tenant_id, admin_type = admin_and_tenant
        before = lifecycle.versions(db, tenant_id, name)["active"]
        try:
            row = lifecycle.select_active(db, tenant_id, name, body.skill_id, actor_name(admin), body.reason)
        except Exception as exc:
            refusal = _database_refusal(exc)
            if refusal is not None:
                raise refusal
            raise
        previous = before["skill_id"] if before else None
        after = lifecycle.versions(db, tenant_id, name)["active"]
        _audit(request, db, admin, admin_type, tenant_id, "agent_skill_active_version_select", body.skill_id,
               before, after, {
                   "skill_name": name, "skill_id": body.skill_id, "previous_skill_id": previous, "reason": row.reason,
               })
        block_on(invalidate_proxy_cache(request, SKILL_VERSION_RESOURCE, tenant_id, name, "select"))
        return SelectionResponse(name=name, active=after, previous_skill_id=previous)

    @router.delete(
        "/skill-versions/{name}/active",
        response_model=SelectionResponse,
        summary="Clear the active version of an Agent Skill name",
        description="Without a selection a group reaches the highest published version assigned to it. "
                    "Needs agent_skill:publish.",
    )
    def clear_active(
        name: str,
        request: Request,
        db: Session = Depends(get_db),
        admin_and_tenant: tuple = Depends(access),
        _perm: AdminPrincipal = Depends(require_permission(Permission.AGENT_SKILL_PUBLISH)),
    ):
        admin, tenant_id, admin_type = admin_and_tenant
        before = lifecycle.versions(db, tenant_id, name)["active"]  # 404 for a name the tenant has no version of
        previous = lifecycle.clear_active(db, tenant_id, name)
        if previous is not None:
            _audit(request, db, admin, admin_type, tenant_id, "agent_skill_active_version_clear", previous,
                   before, None, {"skill_name": name, "previous_skill_id": previous})
            block_on(invalidate_proxy_cache(request, SKILL_VERSION_RESOURCE, tenant_id, name, "clear"))
        return SelectionResponse(name=name, active=None, previous_skill_id=previous)

    @router.put(
        "/skill-versions/{name}/pins/{group_id}",
        response_model=PinResponse,
        summary="Pin a group to a version of an Agent Skill name",
        description="The group's assignment of this published version pins it: callers in the group, and in "
                    "the groups that inherit from it, reach the name as exactly this version, before any "
                    "selection. A pin the group had on another version of the name moves here. The version "
                    "must be published (409 skill_version_not_published) and assigned to the group (409 "
                    "skill_version_not_assigned). Needs agent_skill:publish.",
    )
    def pin_version(
        name: str,
        group_id: str,
        body: PinRequest,
        request: Request,
        db: Session = Depends(get_db),
        admin_and_tenant: tuple = Depends(access),
        _perm: AdminPrincipal = Depends(require_permission(Permission.AGENT_SKILL_PUBLISH)),
    ):
        admin, tenant_id, admin_type = admin_and_tenant
        _group(db, tenant_id, group_id)
        before = lifecycle.pin_of(db, tenant_id, name, group_id)
        try:
            previous = lifecycle.pin(db, tenant_id, name, group_id, body.skill_id)
        except Exception as exc:
            refusal = _database_refusal(exc)
            if refusal is not None:
                raise refusal
            raise
        _audit(request, db, admin, admin_type, tenant_id, "agent_skill_version_pin", body.skill_id,
               before, lifecycle.pin_of(db, tenant_id, name, group_id), {
                   "skill_name": name, "group_id": group_id, "skill_id": body.skill_id, "previous_skill_id": previous,
               })
        block_on(invalidate_proxy_cache(request, SKILL_VERSION_RESOURCE, tenant_id, name, "pin"))
        return PinResponse(name=name, group_id=group_id, skill_id=body.skill_id, previous_skill_id=previous)

    @router.delete(
        "/skill-versions/{name}/pins/{group_id}",
        response_model=PinResponse,
        summary="Remove a group's pin on an Agent Skill name",
        description="The group then reaches the name through an ancestor's pin, the active version or the "
                    "highest published version assigned to it. Its assignments stay. Needs agent_skill:publish.",
    )
    def unpin_version(
        name: str,
        group_id: str,
        request: Request,
        db: Session = Depends(get_db),
        admin_and_tenant: tuple = Depends(access),
        _perm: AdminPrincipal = Depends(require_permission(Permission.AGENT_SKILL_PUBLISH)),
    ):
        admin, tenant_id, admin_type = admin_and_tenant
        _group(db, tenant_id, group_id)
        before = lifecycle.pin_of(db, tenant_id, name, group_id)
        previous = lifecycle.unpin(db, tenant_id, name, group_id)
        if previous is not None:
            _audit(request, db, admin, admin_type, tenant_id, "agent_skill_version_unpin", previous, before, None,
                   {"skill_name": name, "group_id": group_id, "previous_skill_id": previous})
            block_on(invalidate_proxy_cache(request, SKILL_VERSION_RESOURCE, tenant_id, name, "unpin"))
        return PinResponse(name=name, group_id=group_id, skill_id=None, previous_skill_id=previous)

    return router
