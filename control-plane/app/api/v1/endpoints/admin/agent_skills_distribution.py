# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Standard distribution of an Agent Skill version (Community, both editions;
`app/services/agent_skill_distribution.py`).

    GET  /v1/admin/agent-skills/{id}/distribution            the switch, admission's clearance, whether it is served
    PUT  /v1/admin/agent-skills/{id}/distribution            switch standard distribution on or off
    POST /v1/admin/agent-skills/{id}/distribution/evaluate   decide admission's clearance again

Standard distribution hands a caller who may use the version its complete
files, to run on their own host: the MCP Skills extension on the Agent Skills
server (Beta, when the tenant's `skills_mcp_extension` is on) and the Portal's
local install (Enterprise UI). Off by default: a version is then executed
only in Brutor's skill runner. Switching it needs `agent_skill:publish`:
distributing a version is publishing it outside the gateway's execution
controls. Every change is in the admin audit log and tells the gateways.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import ConfigDict, Field
from app.core.model_base import BrutorModel
from sqlalchemy.orm import Session

from app.constants.tenant import TenantResourceTypes
from app.core.admin_user.admin_principal import AdminPrincipal
from app.core.admin_user.dependencies import require_permission, require_tenant_resource_access
from app.core.admin_user.permissions import Permission
from app.core.logging_system import BrutorLogger
from app.core.sync_bridge import block_on
from app.database import get_db
from app.database.models.agent_skill import AgentSkill
from app.database.models.agent_skill_distribution import AgentSkillDistributionClearance
from app.database.models.resource_mixins import actor_name
from app.services import admin_audit
from app.services import agent_skill_distribution as distribution
from app.services.cache_invalidation import invalidate_proxy_cache


class DistributionRequest(BrutorModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool = Field(description="Standard distribution of this version: its complete files may be "
                                      "retrieved by the callers who may use it, to run on their own host")


class Clearance(BrutorModel):
    skill_id: str
    content_hash: str
    admitted: bool
    policy_version: int
    scanner_versions: Dict[str, str]
    refused: List[Dict[str, Any]]
    decided_at: Optional[str] = None
    valid_until: Optional[str] = None
    decided_by: Optional[str] = None


class McpLimits(BrutorModel):
    resources: int
    bytes: int
    max_resources: int
    max_bytes: int
    within: bool


class DistributionState(BrutorModel):
    skill_id: str
    name: str
    version: str
    content_hash: Optional[str] = None
    bundle_digest: Optional[str] = None
    distribution_enabled: bool = Field(description="The administrator's switch (default off)")
    clearance: Optional[Clearance] = Field(None, description="Admission's distribution decision for this content "
                                                             "hash; none while distribution is off")
    distributable: bool = Field(description="The gateway distributes the version now (to a caller who may use it)")
    blocked_by: List[str] = Field(description="Why not: distribution_off, not_published, disabled, admission_blocks")
    mcp_limits: Optional[McpLimits] = Field(None, description="The version against the MCP Skills extension's "
                                                              "per-skill limits (512 files, 16 MiB); over them it "
                                                              "is not served over the extension")


def create_agent_skills_distribution_router(logger: BrutorLogger) -> APIRouter:
    router = APIRouter(prefix="/admin", tags=["Agent Skills Distribution"])
    access = require_tenant_resource_access(TenantResourceTypes.AGENT_SKILLS)

    def _skill(db: Session, tenant_id: str, skill_id: str, *, lock: bool = False) -> AgentSkill:
        q = db.query(AgentSkill).filter(AgentSkill.id == skill_id, AgentSkill.tenant_id == tenant_id)
        skill = (q.with_for_update() if lock else q).first()
        if skill is None:
            raise HTTPException(status_code=404, detail=f"Agent Skill {skill_id} not found")
        return skill

    def _recorded(db: Session, skill: AgentSkill) -> Dict[str, Any]:
        """What a change here changes, as stored: the switch and the clearance
        (read, never decided again: `distribution.state` may decide)."""
        clearance = db.get(AgentSkillDistributionClearance, skill.id)
        return {"skill_id": skill.id, "distribution_enabled": bool(skill.distribution_enabled),
                "clearance": clearance.to_dict() if clearance is not None else None}

    def _audit(request, db, admin, admin_type, tenant_id, action, skill, before, details):
        admin_audit.record(request, db, admin, admin_type, action=action,
                           resource_type=TenantResourceTypes.AGENT_SKILLS.value, resource_id=skill.id,
                           tenant_id=tenant_id, before=before, after=_recorded(db, skill),
                           details={"skill_name": skill.name, "version": skill.version,
                                    "content_hash": skill.content_hash, **details})

    @router.get(
        "/agent-skills/{skill_id}/distribution",
        response_model=DistributionState,
        summary="Standard distribution of an Agent Skill version",
        description="The administrator's switch, admission's distribution clearance (decided again when it is "
                    "missing or no longer in force), whether the gateway distributes the version now and why not, "
                    "and the version against the MCP Skills extension's limits.",
    )
    def get_distribution(
        skill_id: str,
        db: Session = Depends(get_db),
        admin_and_tenant: tuple = Depends(access),
        _perm: AdminPrincipal = Depends(require_permission(Permission.AGENT_SKILL_READ)),
    ):
        admin, tenant_id, _ = admin_and_tenant
        return distribution.state(db, _skill(db, tenant_id, skill_id), decided_by=actor_name(admin))

    @router.put(
        "/agent-skills/{skill_id}/distribution",
        response_model=DistributionState,
        summary="Switch standard distribution of an Agent Skill version on or off",
        description="On: the callers who may use this version (its name resolves to it for their group) may "
                    "retrieve its complete files, while admission clears it (a required scanner's failure or "
                    "stale evidence blocks distribution as it blocks publication), over the MCP Skills extension "
                    "(Beta, when the tenant's skills_mcp_extension is on) and the Portal's local install. Each "
                    "distribution is recorded as evidence (distributed, execution unobserved). Off (the default): "
                    "the version runs only in Brutor's skill runner. A new version copies the switch. Needs "
                    "agent_skill:publish.",
    )
    def put_distribution(
        skill_id: str,
        body: DistributionRequest,
        request: Request,
        db: Session = Depends(get_db),
        admin_and_tenant: tuple = Depends(access),
        _perm: AdminPrincipal = Depends(require_permission(Permission.AGENT_SKILL_PUBLISH)),
    ):
        admin, tenant_id, admin_type = admin_and_tenant
        skill = _skill(db, tenant_id, skill_id, lock=True)
        before = _recorded(db, skill)
        skill.distribution_enabled = body.enabled
        db.flush()
        clearance = distribution.refresh(db, skill, decided_by=actor_name(admin))
        if before["distribution_enabled"] != body.enabled:
            _audit(request, db, admin, admin_type, tenant_id, "agent_skill_distribution_update", skill, before, {
                "clearance_admitted": clearance.admitted if clearance is not None else None,
            })
            logger.info("Agent Skill standard distribution switched", context={
                "skill_id": skill_id, "skill_name": skill.name, "version": skill.version,
                "tenant_id": tenant_id, "distribution_enabled": body.enabled,
            })
        block_on(invalidate_proxy_cache(request, "skill", tenant_id, skill_id, "distribution"))
        return distribution.state(db, skill, decided_by=actor_name(admin))

    @router.post(
        "/agent-skills/{skill_id}/distribution/evaluate",
        response_model=DistributionState,
        summary="Decide an Agent Skill version's distribution clearance again",
        description="Admission's distribution decision, made now against the newest evidence, exceptions and "
                    "policy, and stored for the gateway. A clearance is forgotten whenever new scan evidence, an "
                    "exception change or a new policy version arrives, and ages out with its evidence; until it "
                    "is decided again the version is not distributed. The Control Plane's clearance sweep "
                    "decides a forgotten or lapsed clearance again on its own within 15 seconds; this "
                    "decides it now. Needs agent_skill:publish.",
    )
    def evaluate_distribution(
        skill_id: str,
        request: Request,
        db: Session = Depends(get_db),
        admin_and_tenant: tuple = Depends(access),
        _perm: AdminPrincipal = Depends(require_permission(Permission.AGENT_SKILL_PUBLISH)),
    ):
        admin, tenant_id, admin_type = admin_and_tenant
        skill = _skill(db, tenant_id, skill_id, lock=True)
        before = _recorded(db, skill)
        clearance = distribution.refresh(db, skill, decided_by=actor_name(admin))
        _audit(request, db, admin, admin_type, tenant_id, "agent_skill_distribution_evaluate", skill, before, {
            "clearance_admitted": clearance.admitted if clearance is not None else None,
            "refused": clearance.refused if clearance is not None else None,
        })
        block_on(invalidate_proxy_cache(request, "skill", tenant_id, skill_id, "distribution"))
        return distribution.state(db, skill, decided_by=actor_name(admin))

    return router
