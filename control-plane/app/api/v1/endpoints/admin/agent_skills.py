# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Agent Skills Admin Endpoints
Multi-Tenant with RBAC and Audit Logging

Manages the Agent Skills lifecycle:
- CRUD for skills (create, read, update, delete)
- Lifecycle transitions (validate, publish, deprecate, archive)
- Group assignments (via resource_group_agent_skills association table)
- Skill catalog (lightweight discovery)
- Execution history
- Search and filtering

Access control:
- Skills are assigned to Resource Groups via resource_group_agent_skills
  (same pattern as LLM models and server configs).
- Governance (limits, approval, execution mode) lives on the ResourceGroup.

Follows the same patterns as LLM Models admin endpoints:
- Factory function for router creation
- Dependency injection for services
- require_permission() for RBAC
- require_tenant_resource_access() for multi-tenancy
- UnifiedAdminAuditLogger for audit trail
"""

from app.constants import agent_skill as skill_constants
import hashlib
from ulid import ULID
from datetime import datetime, timezone
from typing import Union, Optional, List

from fastapi import APIRouter, HTTPException, Depends, Query, Request, UploadFile, File, Form
from sqlalchemy.orm import Session

from app.core.sync_bridge import block_on
from app.constants.agent_skill import SkillStatus, SkillResourceType, ScriptLanguage, ScriptExecutionMode, AssetType, SkillDisclosureMode
from app.constants.system_server import AgentSkillServer
from app.constants.tenant import TenantResourceTypes
from app.services.tenant.tenant_service import TenantService
from app.services import (
    admin_audit, agent_skill_egress, agent_skill_lifecycle, agent_skill_paths, agent_skill_size,
    agent_skill_identity, agent_skill_provenance, agent_skill_versions,
)
from app.core.refusal import Refusal
from app.services.agent_skill_format import archive as skill_archive
from app.services.agent_skill_format import report as skill_report
from app.services.agent_skill_format.diagnostics import BRUTOR, Diagnostic, FormatRefused
from app.database import skill_version_lock
from app.constants.groups import ResourceGroupName
from app.database import get_db
from app.database.models.agent_skill import AgentSkill, resource_group_agent_skills
from app.database.models.agent_skill_execution import AgentSkillExecution
from app.database.models.agent_skill_resource import AgentSkillResource
from app.database.models.agent_skill_script import AgentSkillScript
from app.database.models.agent_skill_asset import AgentSkillAsset
from app.database.models.resource_group import (
    ResourceGroup,
    resource_group_server_configs,
)
from app.database.models.server_config import ServerConfig
from app.database.models.admin import TenantAdmin
from app.core.admin_user.admin_principal import AdminPrincipal
from app.database.models.resource_mixins import actor_name
from app.core.admin_user.permissions import Permission
from app.core.admin_user.dependencies import (
    require_permission,
    get_audit_logger,
    require_tenant_resource_access
)
from app.core.admin_user.services.audit_logger import UnifiedAdminAuditLogger
from app.api.v1.models.admin.agent_skill import (
    AgentSkillCreate,
    AgentSkillUpdate,
    AgentSkillResponse,
    AgentSkillDetailResponse,
    AgentSkillListResponse,
    AgentSkillCatalogResponse,
    AgentSkillExecutionListResponse,
    AgentSkillExecutionDetailResponse,
    AgentSkillSearchRequest,
    AgentSkillSearchResponse,
    SkillNewVersionRequest,
    SkillPublishRequest,
    SkillDeprecateRequest,
    SkillValidateRequest,
    SkillBulkDeleteRequest,
    SkillBulkDeleteResponse,
    SkillBulkDeleteSkipped,
    SkillValidationResponse,
    SkillGroupAssignment,
    SkillGroupUnassignment,
    ExecutionSummary,
    AgentSkillGroupInfo,
    AgentSkillResourceCreate,
    AgentSkillResourceUpdate,
    AgentSkillResourceListResponse,
    AgentSkillScriptCreate,
    AgentSkillScriptUpdate,
    AgentSkillScriptListResponse,
    AgentSkillAssetCreate,
    AgentSkillAssetUpdate,
    AgentSkillAssetListResponse,
    SkillConformanceRowReport,
    SkillConformanceUploadReport,
)
from app.services.mcp.server.system_server_capability_sync import SystemServerCapabilitySync
from app.services import currency_rates
from app.services.cache_invalidation import invalidate_proxy_cache
from app.services import admin_audit, fact_source_trust
from app.services.agent_skill_admission import service as admission_service
from app.constants.agent_skill_admission import SkillOrigin
from app.services.notifications import notify_group_members_about_resource_change
from app.core.logging_system import BrutorLogger
from app.middleware.trusted_proxies import client_ip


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


# =============================================================================
# Serialization Helpers
# =============================================================================

def _skill_trust(db: Session, tenant_id: str, name: str) -> bool:
    """The skill's trust as a fact source: one flag across its versions."""
    row = (
        db.query(AgentSkill.trusted_fact_source)
        .filter(AgentSkill.tenant_id == tenant_id, AgentSkill.name == name)
        .order_by(AgentSkill.trusted_fact_source.desc())
        .first()
    )
    return bool(row[0]) if row is not None else False


def _set_skill_trust(db: Session, tenant_id: str, name: str, trusted: bool) -> None:
    """Set the trust of every version of the skill."""
    for row in db.query(AgentSkill).filter(AgentSkill.tenant_id == tenant_id, AgentSkill.name == name).all():
        row.trusted_fact_source = trusted
    db.flush()


def _skill_to_response(
    skill: AgentSkill,
    include_content: bool = False,
    include_groups: bool = False,
) -> dict:
    """
    Convert AgentSkill ORM model to API response dict.
    Mirrors LLModelsManager.to_response() pattern.
    """
    data = skill.to_dict(include_content=include_content)

    # Group assignments via resource_group_agent_skills
    try:
        group_list = list(skill.resource_groups)
        data["group_ids"] = [g.id for g in group_list]
    except Exception:
        data["group_ids"] = []

    # Detailed group information
    data["groups"] = None
    if include_groups:
        try:
            data["groups"] = [
                {
                    "id": g.id,
                    "name": g.name,
                    "display_name": g.display_name,
                    "group_type": g.group_type,
                    "is_active": g.is_active,
                    "parent_group_id": g.parent_group_id
                }
                for g in group_list
            ]
        except Exception:
            data["groups"] = None

    return data


def _execution_to_summary(execution: AgentSkillExecution) -> dict:
    """Convert execution to lightweight summary dict."""
    return {
        "id": execution.id,
        "skill_name": execution.skill_name,
        "skill_version": execution.skill_version,
        "skill_content_hash": execution.skill_content_hash,
        "execution_status": execution.execution_status.value if hasattr(execution.execution_status, 'value') else execution.execution_status,
        "approval_status": execution.approval_status.value if hasattr(execution.approval_status, 'value') else execution.approval_status,
        "duration_ms": execution.duration_ms,
        "total_tokens": execution.total_tokens,
        "estimated_cost_usd": execution.estimated_cost_usd,
        "error_type": execution.error_type,
        "error_message": execution.error_message,
        "started_at": execution.started_at.isoformat() if execution.started_at else None,
        "completed_at": execution.completed_at.isoformat() if execution.completed_at else None,
    }


def _asset_bytes(filename: str, content: str, encoding: str) -> bytes:
    """The asset's raw bytes, which the content identity hashes; a 422
    `skill_asset_encoding` for base64 that is not canonical (RFC 4648,
    padded, no line breaks, no stray bits): one file has one spelling."""
    try:
        return agent_skill_identity.file_bytes(content, encoding)
    except ValueError:
        raise Refusal(422, "skill_asset_encoding", (
            f"The asset {filename!r} is not canonical base64 (RFC 4648 alphabet and padding, no line breaks); "
            "encode its bytes with a standard encoder and send it again."))


def _refuse_path_collision(db: Session, skill_id: str, path: str, replacing: Optional[str] = None) -> None:
    """A new file's path may not collide with another file of the skill
    (`agent_skill_paths.refuse_collision`): `422`."""
    try:
        agent_skill_paths.refuse_collision(path, agent_skill_paths.skill_paths(db, skill_id), replacing=replacing)
    except agent_skill_paths.PathRefused as refused:
        raise HTTPException(status_code=422, detail=str(refused)) from None


def _raise_if_locked(exc: BaseException, db: Session, skill_id: str) -> None:
    """The database refused a write to a version that is not a draft (a
    write that raced its validate or publish): the same `409` the route
    gives when it sees the status first."""
    if not skill_version_lock.is_locked_error(exc):
        return
    db.rollback()
    skill = db.query(AgentSkill).filter(AgentSkill.id == skill_id).first()
    if skill is not None:
        raise agent_skill_versions.locked(skill, "its content") from None
    raise Refusal(409, agent_skill_versions.LOCKED_CODE, str(getattr(exc, "orig", exc))) from None


# =============================================================================
# Router Factory
# =============================================================================

def create_agent_skills_admin_router(
    logger: BrutorLogger
) -> APIRouter:
    """
    Factory function to create Agent Skills admin router with full tenant isolation.

    Args:
        logger: Logger instance

    Returns:
        Configured APIRouter with all Agent Skill admin endpoints
    """

    router = APIRouter(prefix="/admin/agent-skills", tags=["Agent Skills Admin"])

    capability_sync = SystemServerCapabilitySync(logger=logger)

    # =========================================================================
    # List Skills
    # =========================================================================

    @router.get(
        "",
        response_model=AgentSkillListResponse,
        summary="List Agent Skills",
        description="""
        List Agent Skills with tenant isolation.
        
        Supports filtering by status, enabled, and category.
        Group filtering: use include_groups=true to get group membership info.
        """
    )
    def list_skills(
        request: Request,
        status: Optional[str] = Query(None, description="Filter by status"),
        enabled: Optional[bool] = Query(None, description="Filter by enabled"),
        category: Optional[str] = Query(None, description="Filter by category tag"),
        include_groups: bool = Query(True, description="Include group information"),
        include_content: bool = Query(False, description="Include SKILL.md body"),
        db: Session = Depends(get_db),
        admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.AGENT_SKILLS)),
        admin: AdminPrincipal = Depends(require_permission(Permission.AGENT_SKILL_READ))
    ):
        """List Agent Skills with tenant isolation"""
        admin, tenant_id, admin_type = admin_and_tenant
        admin_id = admin.id

        try:
            query = db.query(AgentSkill).filter(
                AgentSkill.tenant_id == tenant_id
            )

            # Apply filters
            if status:
                query = query.filter(AgentSkill.status == status)

            if enabled is not None:
                query = query.filter(AgentSkill.enabled == enabled)

            skills = query.order_by(AgentSkill.created_at.desc()).all()

            # Category filter (metadata JSON field)
            if category:
                skills = [
                    s for s in skills
                    if s.get_gateway_value("category") == category
                ]

            logger.debug("Agent Skills listed", context={
                "admin_id": admin_id,
                "tenant_id": tenant_id,
                "skill_count": len(skills),
                "status_filter": status,
                "enabled_filter": enabled,
                "category_filter": category
            })

            return AgentSkillListResponse(
                limits=_skill_limits(),
                skills={
                    skill.id: _skill_to_response(
                        skill,
                        include_content=include_content,
                        include_groups=include_groups
                    )
                    for skill in skills
                },
                total=len(skills)
            )

        except Exception as e:
            logger.error("Failed to list Agent Skills", context={
                "admin_id": admin_id,
                "error": str(e)
            }, exc_info=True)
            raise HTTPException(status_code=500, detail="Failed to list Agent Skills")

    # =========================================================================
    # Get Skill Detail
    # =========================================================================

    @router.get(
        "/{skill_id}",
        response_model=AgentSkillDetailResponse,
        summary="Get Agent Skill details",
        description="Get detailed information about an Agent Skill including content and group assignments."
    )
    def get_skill(
        skill_id: str,
        request: Request,
        include_groups: bool = Query(True, description="Include group information"),
        include_content: bool = Query(True, description="Include SKILL.md body"),
        db: Session = Depends(get_db),
        admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.AGENT_SKILLS)),
        admin: AdminPrincipal = Depends(require_permission(Permission.AGENT_SKILL_READ))
    ):
        """Get Agent Skill details"""
        admin, tenant_id, admin_type = admin_and_tenant

        try:
            skill = db.query(AgentSkill).filter(
                AgentSkill.id == skill_id,
                AgentSkill.tenant_id == tenant_id
            ).first()

            if not skill:
                raise HTTPException(status_code=404, detail=f"Agent Skill {skill_id} not found")

            logger.debug("Agent Skill retrieved", context={
                "skill_id": skill_id,
                "tenant_id": tenant_id,
                "admin_id": admin.id
            })

            return AgentSkillDetailResponse(
                skill=_skill_to_response(
                    skill,
                    include_content=include_content,
                    include_groups=include_groups
                )
            )

        except HTTPException:
            raise
        except Exception as e:
            logger.error("Failed to get Agent Skill", context={
                "skill_id": skill_id,
                "tenant_id": tenant_id,
                "error": str(e)
            }, exc_info=True)
            raise HTTPException(status_code=500, detail="Failed to get Agent Skill")

    @router.get(
        "/{skill_id}/manifest",
        summary="Get skill progressive-disclosure manifest",
        description="Version-pinned inventory of the resources, scripts and templates "
                    "this skill exposes at L3 — the source of truth advertised by "
                    "skills__load and enforced as the L3 allowlist."
    )
    def get_skill_manifest(
        skill_id: str,
        request: Request,
        db: Session = Depends(get_db),
        admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.AGENT_SKILLS)),
        admin: AdminPrincipal = Depends(require_permission(Permission.AGENT_SKILL_READ))
    ):
        """Return the L2 manifest for a skill."""
        admin, tenant_id, admin_type = admin_and_tenant
        skill = db.query(AgentSkill).filter(
            AgentSkill.id == skill_id,
            AgentSkill.tenant_id == tenant_id
        ).first()
        if not skill:
            raise HTTPException(status_code=404, detail=f"Agent Skill {skill_id} not found")
        return {
            "skill_id": skill.id,
            "name": skill.name,
            "version": skill.version,
            "disclosure_mode": (
                skill.disclosure_mode.value
                if hasattr(skill.disclosure_mode, "value")
                else skill.disclosure_mode
            ),
            "manifest": skill.build_manifest(),
        }

    # =========================================================================
    # Create Skill
    # =========================================================================

    @router.post(
        "",
        response_model=AgentSkillDetailResponse,
        status_code=201,
        summary="Create Agent Skill",
        description="""
        Create a new Agent Skill.
        
        The skill starts in DRAFT status. Use the validate and publish
        endpoints to move through the lifecycle.
        
        Group assignment:
        - group_ids: List of group IDs to assign
        - Empty/null: assigned to no group (it reaches no caller until it is assigned)
        """
    )
    def create_skill(
        skill_data: AgentSkillCreate,
        request: Request,
        admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.AGENT_SKILLS)),
        db: Session = Depends(get_db),
        admin: AdminPrincipal = Depends(require_permission(Permission.AGENT_SKILL_CREATE)),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger)
    ):
        """Create new Agent Skill with tenant isolation"""
        admin, tenant_id, admin_type = admin_and_tenant
        admin_id = admin.id

        # Feature + quota gates
        TenantService.check_feature_access(db, tenant_id, 'agent_skills')
        TenantService.check_quota(db, tenant_id, TenantResourceTypes.AGENT_SKILLS)

        try:
            # Check for duplicate name+version within tenant
            existing = db.query(AgentSkill).filter(
                AgentSkill.tenant_id == tenant_id,
                AgentSkill.name == skill_data.name,
                AgentSkill.version == skill_data.version
            ).first()

            if existing:
                raise HTTPException(
                    status_code=400,
                    detail=f"Agent Skill '{skill_data.name}' version '{skill_data.version}' already exists"
                )

            # SKILL.md alone may not be past the per-skill limit.
            md_bytes = agent_skill_size.content_bytes(skill_data.skill_md_content)
            if agent_skill_size.too_large(md_bytes):
                raise agent_skill_size.refusal(skill_data.name, md_bytes)

            # Compute SKILL.md hash for deduplication
            skill_md_hash = hashlib.sha256(
                skill_data.skill_md_content.encode()
            ).hexdigest()

            # Create skill. Prefixed id (skill-<ULID>) mirrors agent-<ULID> /
            # agentcard-<ULID> so a skill id is self-describing on the wire and
            # in logs. Lookups are exact-match, so legacy bare/ask- rows coexist.
            # Trust is per skill, across its versions: a new version keeps
            # the skill's trust unless the request sets it.
            current_trust = _skill_trust(db, tenant_id, skill_data.name)
            wanted_trust = current_trust if skill_data.trusted_fact_source is None else bool(skill_data.trusted_fact_source)
            if wanted_trust != current_trust:
                fact_source_trust.require_trust_permission(admin, Permission.AGENT_SKILL_UPDATE)

            skill = AgentSkill(
                id=f"skill-{ULID()}",
                tenant_id=tenant_id,
                name=skill_data.name,
                description=skill_data.description,
                skill_md_content=skill_data.skill_md_content,
                skill_md_hash=skill_md_hash,
                license=skill_data.license,
                compatibility=skill_data.compatibility,
                allowed_tools=skill_data.allowed_tools,
                tenant_limits=skill_data.tenant_limits,
                tenant_governance=skill_data.tenant_governance,
                pricing=currency_rates.normalise_table(
                    db, tenant_id, currency_rates.KIND_SKILL, skill_data.pricing,
                ),
                version=skill_data.version,
                skill_metadata=skill_data.metadata,
                gateway_config=skill_data.gateway_config,
                disclosure_mode=SkillDisclosureMode(skill_data.disclosure_mode),
                trusted_fact_source=wanted_trust,
                egress_allowlist=skill_data.egress_allowlist,
                risk_classes=skill_data.risk_classes,
                status=SkillStatus.DRAFT,
                enabled=skill_data.enabled,
                created_by=actor_name(admin),
                updated_by=actor_name(admin),
                created_at=datetime.now(timezone.utc),
                updated_at=datetime.now(timezone.utc)
            )

            db.add(skill)
            db.flush()

            # Assign to the named groups (none if none are named). Side-effect
            # info — including which groups had the system Agent Skill
            # MCP server auto-bound — is folded into the audit log and
            # the response payload below.
            effective_group_ids = skill_data.group_ids or []
            assign_result = _assign_skill_to_groups(
                db=db,
                skill_id=skill.id,
                group_ids=effective_group_ids,
                tenant_id=tenant_id,
                created_by=admin_id
            )
            auto_bound_server_groups = assign_result["auto_bound_server_group_ids"]

            logger.info("Agent Skill created", context={
                "skill_id": skill.id,
                "skill_name": skill.name,
                "version": skill.version,
                "tenant_id": tenant_id,
                "admin_id": admin_id,
                "group_ids": effective_group_ids,
                "auto_default": not skill_data.group_ids,
                "auto_bound_server_group_ids": auto_bound_server_groups,
            })

            # Audit
            admin_audit.record(
                request, db, admin, admin_type,
                action="agent_skill_create",
                resource_type=TenantResourceTypes.AGENT_SKILLS.value,
                resource_id=skill.id,
                tenant_id=tenant_id,
                after=skill,
                details={
                    "skill_name": skill.name,
                    "version": skill.version,
                    "group_ids": effective_group_ids,
                    # Auto-bound system MCP server side effect surfaces
                    # in the audit details so an operator can trace
                    # "who added this server to this group" later.
                    "auto_bound_server_group_ids": auto_bound_server_groups,
                    "pricing": skill.pricing,
                },
            )

            block_on(invalidate_proxy_cache(request, "skill", tenant_id, skill.id, "create"))
            if wanted_trust != current_trust:
                _set_skill_trust(db, tenant_id, skill.name, wanted_trust)
                fact_source_trust.record_change(
                    request, db, admin, admin_type, source_kind=fact_source_trust.SOURCE_SKILL, source_id=skill.name,
                    before=current_trust, after=wanted_trust, tenant_id=tenant_id,
                )
                block_on(fact_source_trust.publish(request, tenant_id))

            return AgentSkillDetailResponse(
                skill=_skill_to_response(skill, include_content=True, include_groups=True),
                auto_bound_server_group_ids=auto_bound_server_groups,
            )

        except HTTPException:
            raise
        except Exception as e:
            logger.error("Failed to create Agent Skill", context={
                "tenant_id": tenant_id,
                "admin_id": admin_id,
                "error": str(e)
            }, exc_info=True)
            raise HTTPException(status_code=500, detail="Failed to create Agent Skill")

    # =========================================================================
    # Update Skill
    # =========================================================================

    @router.patch(
        "/{skill_id}",
        response_model=AgentSkillDetailResponse,
        summary="Update Agent Skill",
        description="""
        Update an Agent Skill.
        
        A published skill's content cannot be updated — create a new version
        instead. Its group assignments, tenant limits,
        `enabled` (whether it is served) and `pricing` (its declared price
        per invocation) can. Standard distribution has its own route
        (`PUT /agent-skills/{id}/distribution`).
        Only fields included in the request body are changed.
        """
    )
    def update_skill(
        skill_id: str,
        skill_data: AgentSkillUpdate,
        request: Request,
        admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.AGENT_SKILLS)),
        db: Session = Depends(get_db),
        admin: AdminPrincipal = Depends(require_permission(Permission.AGENT_SKILL_UPDATE)),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger)
    ):
        """Update Agent Skill with tenant verification"""
        admin, tenant_id, admin_type = admin_and_tenant
        admin_id = admin.id

        try:
            skill = db.query(AgentSkill).filter(
                AgentSkill.id == skill_id,
                AgentSkill.tenant_id == tenant_id
            ).first()

            if not skill:
                raise HTTPException(status_code=404, detail=f"Agent Skill {skill_id} not found")

            before_state = admin_audit.snapshot(skill)

            # Track changes for audit
            changes = {}
            update_data = skill_data.model_dump(exclude_unset=True, exclude={'group_ids'})

            # A published, deprecated or archived version's content is fixed;
            # an edit of a validated one returns it to draft. Group
            # assignments, tenant-wide limits/policies, whether
            # the skill is served (`enabled`) and its declared price (the
            # operator's term, a property of the skill and not of a version)
            # are governance, not content: always allowed, like group_ids. The
            # database holds the same rules. Trust is the operator's, per
            # skill across its versions: changed on every version at once,
            # and needs run_policy:manage too.
            trust_change = None
            if "trusted_fact_source" in update_data:
                wanted = update_data.pop("trusted_fact_source")
                if wanted is not None and bool(wanted) != bool(skill.trusted_fact_source):
                    fact_source_trust.require_trust_permission(admin, Permission.AGENT_SKILL_UPDATE)
                    trust_change = (bool(skill.trusted_fact_source), bool(wanted))
                    changes["trusted_fact_source"] = {"old": trust_change[0], "new": trust_change[1]}

            content_changes = {
                k: v for k, v in update_data.items()
                if k not in ("tenant_limits", "tenant_governance", "enabled", "pricing")
            }
            if content_changes and agent_skill_versions.require_editable(skill, "its content"):
                changes["status"] = {"old": SkillStatus.VALIDATED.value, "new": SkillStatus.DRAFT.value}

            # Renaming or renumbering must not collide with another skill.
            # name+version is the pair operators and the runtime address a
            # skill by, so two rows sharing it makes dispatch ambiguous.
            # Only reachable for drafts.
            if "name" in update_data or "version" in update_data:
                new_name = update_data.get("name", skill.name)
                new_version = update_data.get("version", skill.version)
                clash = db.query(AgentSkill).filter(
                    AgentSkill.tenant_id == tenant_id,
                    AgentSkill.name == new_name,
                    AgentSkill.version == new_version,
                    AgentSkill.id != skill.id,
                ).first()
                if clash:
                    raise HTTPException(
                        status_code=400,
                        detail=(
                            f"Agent Skill '{new_name}' version '{new_version}' "
                            f"already exists"
                        ),
                    )

            if update_data.get("skill_md_content") is not None:
                agent_skill_size.refuse_if_too_large(
                    db, skill, agent_skill_size.content_bytes(update_data["skill_md_content"]),
                    replacing=("skill_md", None),
                )

            # The declared price: converted to US dollars at the tenant's
            # rate in effect (or refused with 422) before it is compared.
            if "pricing" in update_data:
                update_data["pricing"] = currency_rates.normalise_table(
                    db, tenant_id, currency_rates.KIND_SKILL, update_data["pricing"],
                )

            for field_name, value in update_data.items():
                db_field = field_name
                # Map 'metadata' to the ORM attribute 'skill_metadata'
                if field_name == 'metadata':
                    db_field = 'skill_metadata'

                # Coerce the disclosure-mode string to its enum (SQLEnum column
                # rejects a bare string at flush; mirror the script handler).
                if field_name == 'disclosure_mode' and value is not None:
                    value = SkillDisclosureMode(value)

                if hasattr(skill, db_field):
                    old_value = getattr(skill, db_field)
                    if old_value != value:
                        changes[field_name] = {
                            "old": old_value.value if hasattr(old_value, "value") else old_value,
                            "new": value.value if hasattr(value, "value") else value,
                        }
                        setattr(skill, db_field, value)

            # Recompute hash if content changed
            if 'skill_md_content' in update_data:
                skill.skill_md_hash = hashlib.sha256(
                    skill.skill_md_content.encode()
                ).hexdigest()

            skill.updated_by = actor_name(admin)
            skill.updated_at = datetime.now(timezone.utc)

            # Handle group assignments if explicitly sent. We also
            # capture the auto-bound-server side effect from
            # `_assign_skill_to_groups` so the audit log and the
            # response surface the change uniformly with the create
            # path.
            auto_bound_server_groups: List[str] = []
            if 'group_ids' in skill_data.model_fields_set:
                try:
                    assign_result = _assign_skill_to_groups(
                        db=db,
                        skill_id=skill.id,
                        group_ids=skill_data.group_ids if skill_data.group_ids is not None else [],
                        tenant_id=tenant_id,
                        created_by=admin_id
                    )
                except ValueError as e:
                    # A group outside this tenant: the caller's error.
                    raise HTTPException(status_code=404, detail=str(e)) from None
                auto_bound_server_groups = assign_result["auto_bound_server_group_ids"]
                changes['group_ids'] = {"new": skill_data.group_ids}
                if auto_bound_server_groups:
                    changes['auto_bound_server_group_ids'] = auto_bound_server_groups

            db.flush()

            logger.info("Agent Skill updated", context={
                "skill_id": skill_id,
                "skill_name": skill.name,
                "tenant_id": tenant_id,
                "admin_id": admin_id,
                "changes": list(changes.keys()),
                "auto_bound_server_group_ids": auto_bound_server_groups,
            })

            # Audit
            admin_audit.record(
                request, db, admin, admin_type,
                action="agent_skill_update",
                resource_type=TenantResourceTypes.AGENT_SKILLS.value,
                resource_id=skill_id,
                tenant_id=tenant_id,
                before=before_state,
                after=skill,
                details={"skill_name": skill.name, "changes": changes},
            )

            block_on(invalidate_proxy_cache(request, "skill", tenant_id, skill_id, "update"))
            if trust_change is not None:
                _set_skill_trust(db, tenant_id, skill.name, trust_change[1])
                fact_source_trust.record_change(
                    request, db, admin, admin_type, source_kind=fact_source_trust.SOURCE_SKILL, source_id=skill.name,
                    before=trust_change[0], after=trust_change[1], tenant_id=tenant_id,
                )
                block_on(fact_source_trust.publish(request, tenant_id))

            return AgentSkillDetailResponse(
                skill=_skill_to_response(skill, include_content=True, include_groups=True),
                auto_bound_server_group_ids=auto_bound_server_groups or None,
            )

        except HTTPException:
            raise
        except Exception as e:
            _raise_if_locked(e, db, skill_id)
            logger.error("Failed to update Agent Skill", context={
                "skill_id": skill_id,
                "tenant_id": tenant_id,
                "error": str(e)
            }, exc_info=True)
            raise HTTPException(status_code=500, detail="Failed to update Agent Skill")

    # =========================================================================
    # Delete Skill
    # =========================================================================

    @router.delete(
        "/{skill_id}",
        status_code=204,
        summary="Delete Agent Skill",
        description="""
        Delete an Agent Skill and all associated data (resources, scripts, assets, group associations).
        
        Published skills cannot be deleted — deprecate first, then archive.
        """
    )
    def delete_skill(
        skill_id: str,
        request: Request,
        admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.AGENT_SKILLS)),
        db: Session = Depends(get_db),
        admin: AdminPrincipal = Depends(require_permission(Permission.AGENT_SKILL_DELETE)),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger)
    ):
        """Delete Agent Skill with tenant verification"""
        admin, tenant_id, admin_type = admin_and_tenant
        admin_id = admin.id

        try:
            skill = db.query(AgentSkill).filter(
                AgentSkill.id == skill_id,
                AgentSkill.tenant_id == tenant_id
            ).first()

            if not skill:
                raise HTTPException(status_code=404, detail=f"Agent Skill {skill_id} not found")

            skill_name = skill.name
            skill_version = skill.version

            # Guard: Published skills must be deprecated/archived before deletion
            if skill.status == SkillStatus.PUBLISHED:
                raise HTTPException(
                    status_code=409,
                    detail=f"Cannot delete published skill '{skill_name}'. "
                           f"Deprecate it first, then archive, then delete."
                )
            # A revocation is audit history: the revoked version is kept.
            if skill.status == SkillStatus.REVOKED:
                raise Refusal(
                    409, agent_skill_lifecycle.REVOKED_RETAINED_CODE,
                    f"Skill '{skill_name}' v{skill_version} is revoked: its record (and the reason) is kept.",
                    skill_id=skill_id,
                )

            # Remove group assignments before deletion
            db.query(resource_group_agent_skills).filter(
                resource_group_agent_skills.c.agent_skill_id == skill_id
            ).delete(synchronize_session=False)

            db.delete(skill)
            db.flush()

            logger.info("Agent Skill deleted", context={
                "skill_id": skill_id,
                "skill_name": skill_name,
                "version": skill_version,
                "tenant_id": tenant_id,
                "admin_id": admin_id
            })

            # Audit
            audit.log(
                action="agent_skill_delete",
                admin=admin,
                admin_type=admin_type,
                tenant_id=tenant_id,
                success=True,
                resource_type=TenantResourceTypes.AGENT_SKILLS.value,
                resource_id=skill_id,
                details={"skill_name": skill_name, "version": skill_version},
                ip_address=client_ip(request),
                user_agent=request.headers.get('user-agent'),
                request_method=request.method,
                request_path=str(request.url.path),
                db=db
            )

            block_on(invalidate_proxy_cache(request, "skill", tenant_id, skill_id, "delete"))

            # Sync system server capabilities
            capability_sync.sync_single_skill(db, tenant_id, skill)

        except HTTPException:
            raise
        except Exception as e:
            logger.error("Failed to delete Agent Skill", context={
                "skill_id": skill_id,
                "tenant_id": tenant_id,
                "error": str(e)
            }, exc_info=True)
            raise HTTPException(status_code=500, detail="Failed to delete Agent Skill")

    # =========================================================================
    # Bulk Delete Skills
    # =========================================================================

    @router.post(
        "/bulk-delete",
        response_model=SkillBulkDeleteResponse,
        summary="Bulk-delete Agent Skills",
        description="""
        Delete several Agent Skills in one request.

        Published skills are **skipped** (not an error) — they must be
        deprecated then archived first, mirroring the single-delete
        guard. Each successful delete is audited individually and
        triggers proxy-cache invalidation + system-server capability
        sync, exactly like the single DELETE.

        Returns the ids that were deleted and those that were skipped
        (with a reason), so the UI can report partial outcomes.
        """,
    )
    def bulk_delete_skills(
        payload: SkillBulkDeleteRequest,
        request: Request,
        admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.AGENT_SKILLS)),
        db: Session = Depends(get_db),
        admin: AdminPrincipal = Depends(require_permission(Permission.AGENT_SKILL_DELETE)),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger),
    ) -> SkillBulkDeleteResponse:
        """Delete many skills with per-skill tenant verification + guards."""
        admin, tenant_id, admin_type = admin_and_tenant
        admin_id = admin.id

        deleted: List[str] = []
        skipped: List[SkillBulkDeleteSkipped] = []

        # De-dup while preserving order so a repeated id isn't processed
        # (and audited) twice.
        seen: set = set()
        ordered_ids = [sid for sid in payload.skill_ids if not (sid in seen or seen.add(sid))]

        for skill_id in ordered_ids:
            skill = db.query(AgentSkill).filter(
                AgentSkill.id == skill_id,
                AgentSkill.tenant_id == tenant_id,
            ).first()

            if not skill:
                skipped.append(SkillBulkDeleteSkipped(skill_id=skill_id, reason="Not found"))
                continue

            if skill.status == SkillStatus.PUBLISHED:
                skipped.append(SkillBulkDeleteSkipped(
                    skill_id=skill_id,
                    reason="Published skills must be deprecated then archived before deletion",
                ))
                continue
            if skill.status == SkillStatus.REVOKED:
                skipped.append(SkillBulkDeleteSkipped(
                    skill_id=skill_id,
                    reason="A revoked version is kept: its revocation is audit history",
                ))
                continue

            skill_name = skill.name
            skill_version = skill.version

            try:
                # Wrap each skill in a SAVEPOINT so a failure on one rolls
                # back ONLY that skill — the deletes already done in this
                # request stay intact and commit at the end. A bare
                # db.rollback() here would undo the whole batch.
                with db.begin_nested():
                    db.query(resource_group_agent_skills).filter(
                        resource_group_agent_skills.c.agent_skill_id == skill_id
                    ).delete(synchronize_session=False)
                    db.delete(skill)
                    db.flush()
            except Exception as e:
                logger.error("Failed to delete Agent Skill (bulk)", context={
                    "skill_id": skill_id, "tenant_id": tenant_id, "error": str(e),
                }, exc_info=True)
                skipped.append(SkillBulkDeleteSkipped(skill_id=skill_id, reason="Delete failed"))
                continue

            logger.info("Agent Skill deleted (bulk)", context={
                "skill_id": skill_id,
                "skill_name": skill_name,
                "version": skill_version,
                "tenant_id": tenant_id,
                "admin_id": admin_id,
            })

            audit.log(
                action="agent_skill_delete",
                admin=admin,
                admin_type=admin_type,
                tenant_id=tenant_id,
                success=True,
                resource_type=TenantResourceTypes.AGENT_SKILLS.value,
                resource_id=skill_id,
                details={"skill_name": skill_name, "version": skill_version, "bulk": True},
                ip_address=client_ip(request),
                user_agent=request.headers.get('user-agent'),
                request_method=request.method,
                request_path=str(request.url.path),
                db=db,
            )

            block_on(invalidate_proxy_cache(request, "skill", tenant_id, skill_id, "delete"))
            capability_sync.sync_single_skill(db, tenant_id, skill)
            deleted.append(skill_id)

        return SkillBulkDeleteResponse(
            deleted=deleted,
            skipped=skipped,
            deleted_count=len(deleted),
            skipped_count=len(skipped),
        )

    # =========================================================================
    # Validate Skill
    # =========================================================================

    @router.post(
        "/{skill_id}/validate",
        response_model=SkillValidationResponse,
        summary="Validate Agent Skill",
        description="Run validation checks on a skill. Moves to VALIDATED on success."
    )
    def validate_skill(
        skill_id: str,
        request: Request,
        db: Session = Depends(get_db),
        admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.AGENT_SKILLS)),
        admin: AdminPrincipal = Depends(require_permission(Permission.AGENT_SKILL_UPDATE)),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger)
    ):
        """Validate skill (DRAFT → VALIDATED)"""
        admin, tenant_id, admin_type = admin_and_tenant

        try:
            # Locked for the transition: a concurrent edit of the same
            # version waits, so the content validated is the content
            # published.
            skill = db.query(AgentSkill).filter(
                AgentSkill.id == skill_id,
                AgentSkill.tenant_id == tenant_id
            ).with_for_update().first()

            if not skill:
                raise HTTPException(status_code=404, detail=f"Agent Skill {skill_id} not found")

            # Run validation.
            errors = skill.validate_for_publishing()
            now = datetime.now(timezone.utc)

            skill.validation_errors = errors if errors else None
            skill.last_validated_at = now
            skill.updated_at = now

            if not errors:
                if skill.status == SkillStatus.DRAFT:
                    skill.status = SkillStatus.VALIDATED

            db.flush()

            logger.debug("Agent Skill validated", context={
                "skill_id": skill_id,
                "skill_name": skill.name,
                "valid": len(errors) == 0,
                "error_count": len(errors),
                "tenant_id": tenant_id
            })

            audit.log(
                action="agent_skill_validate",
                admin=admin,
                admin_type=admin_type,
                tenant_id=tenant_id,
                success=True,
                resource_type=TenantResourceTypes.AGENT_SKILLS.value,
                resource_id=skill_id,
                details={
                    "skill_name": skill.name,
                    "valid": len(errors) == 0,
                    "error_count": len(errors),
                    "status": skill.status.value if hasattr(skill.status, "value") else str(skill.status),
                    "content_hash": skill.content_hash,
                },
                ip_address=client_ip(request),
                user_agent=request.headers.get('user-agent'),
                request_method=request.method,
                request_path=str(request.url.path),
                db=db
            )

            return SkillValidationResponse(
                skill_id=skill.id,
                skill_name=skill.name,
                valid=len(errors) == 0,
                errors=errors,
                validated_at=now.isoformat()
            )

        except HTTPException:
            raise
        except Exception as e:
            logger.error("Failed to validate Agent Skill", context={
                "skill_id": skill_id,
                "error": str(e)
            }, exc_info=True)
            raise HTTPException(status_code=500, detail="Failed to validate Agent Skill")

    # =========================================================================
    # Publish Skill
    # =========================================================================

    @router.post(
        "/{skill_id}/publish",
        response_model=AgentSkillDetailResponse,
        summary="Publish Agent Skill",
        description="Publish a skill (DRAFT/VALIDATED → PUBLISHED) through admission. Needs "
                    "agent_skill:publish. A draft is validated in the same step; a validated skill is "
                    "published only with the content it was validated with. The tenant's admission policy "
                    "must admit the version (its content hash, trusted origin, each required scanner's fresh "
                    "result, and a publisher who is none of its authors when the policy asks it): otherwise "
                    "409 admission_refused with the decision, and nothing changes. A published skill's "
                    "content is fixed."
    )
    def publish_skill(
        skill_id: str,
        request: Request,
        db: Session = Depends(get_db),
        admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.AGENT_SKILLS)),
        admin: AdminPrincipal = Depends(require_permission(Permission.AGENT_SKILL_PUBLISH)),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger)
    ):
        """Publish skill"""
        admin, tenant_id, admin_type = admin_and_tenant
        admin_id = admin.id

        try:
            # Locked for the transition: a concurrent edit of the same
            # version waits, so the content validated is the content
            # published.
            skill = db.query(AgentSkill).filter(
                AgentSkill.id == skill_id,
                AgentSkill.tenant_id == tenant_id
            ).with_for_update().first()

            if not skill:
                raise HTTPException(status_code=404, detail=f"Agent Skill {skill_id} not found")

            try:
                decision = admission_service.publish(
                    db, skill, publisher=admission_service.principal_ids(admin), published_by=admin_id
                )
            except ValueError as ve:
                raise HTTPException(status_code=409, detail=str(ve))
            except admission_service.AdmissionRefused as refused:
                refusal = refused.decision.as_dict()
                audit.log(
                    action="agent_skill_publish",
                    admin=admin,
                    admin_type=admin_type,
                    tenant_id=tenant_id,
                    success=False,
                    resource_type=TenantResourceTypes.AGENT_SKILLS.value,
                    resource_id=skill_id,
                    details={"skill_name": skill.name, "version": skill.version,
                             "content_hash": refusal["content_hash"], "origin": refusal["origin"],
                             "policy_version": refusal["policy_version"],
                             "refused": [r["requirement"] + ":" + r["state"]
                                         for r in refusal["requirements"] if not r["satisfied"]]},
                    ip_address=client_ip(request),
                    user_agent=request.headers.get('user-agent'),
                    request_method=request.method,
                    request_path=str(request.url.path),
                    db=db
                )
                raise Refusal(
                    409, "admission_refused",
                    f"The admission policy does not admit this version: {refused}",
                    admission=refusal,
                )

            skill.updated_at = datetime.now(timezone.utc)
            db.flush()

            logger.info("Agent Skill published", context={
                "skill_id": skill_id,
                "skill_name": skill.name,
                "version": skill.version,
                "tenant_id": tenant_id,
                "admin_id": admin_id
            })

            audit.log(
                action="agent_skill_publish",
                admin=admin,
                admin_type=admin_type,
                tenant_id=tenant_id,
                success=True,
                resource_type=TenantResourceTypes.AGENT_SKILLS.value,
                resource_id=skill_id,
                details={"skill_name": skill.name, "version": skill.version,
                         "content_hash": skill.content_hash, "origin": decision.origin,
                         "policy_version": decision.policy_version,
                         "admitted_by": [r.requirement + ":" + r.state for r in decision.requirements],
                         "evidence_ids": [r.evidence_id for r in decision.requirements if r.evidence_id],
                         "exception_ids": [r.exception_id for r in decision.requirements if r.exception_id]},
                ip_address=client_ip(request),
                user_agent=request.headers.get('user-agent'),
                request_method=request.method,
                request_path=str(request.url.path),
                db=db
            )

            # Sync system server capabilities
            capability_sync.sync_single_skill(db, tenant_id, skill)
            # The version a name reaches may change (a higher published version).
            block_on(invalidate_proxy_cache(request, "skill", tenant_id, skill_id, "publish"))

            return AgentSkillDetailResponse(
                skill=_skill_to_response(skill, include_content=True, include_groups=True)
            )

        except HTTPException:
            raise
        except Exception as e:
            _raise_if_locked(e, db, skill_id)
            logger.error("Failed to publish Agent Skill", context={
                "skill_id": skill_id,
                "error": str(e)
            }, exc_info=True)
            raise HTTPException(status_code=500, detail="Failed to publish Agent Skill")

    # =========================================================================
    # Deprecate Skill
    # =========================================================================

    @router.post(
        "/{skill_id}/deprecate",
        response_model=AgentSkillDetailResponse,
        summary="Deprecate Agent Skill",
        description="Deprecate a published skill. Still functional but hidden from catalog."
    )
    def deprecate_skill(
        skill_id: str,
        deprecation: SkillDeprecateRequest,
        request: Request,
        db: Session = Depends(get_db),
        admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.AGENT_SKILLS)),
        admin: AdminPrincipal = Depends(require_permission(Permission.AGENT_SKILL_UPDATE)),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger)
    ):
        """Deprecate skill (PUBLISHED → DEPRECATED)"""
        admin, tenant_id, admin_type = admin_and_tenant
        admin_id = admin.id

        try:
            # Locked for the transition: a concurrent edit of the same
            # version waits, so the content validated is the content
            # published.
            skill = db.query(AgentSkill).filter(
                AgentSkill.id == skill_id,
                AgentSkill.tenant_id == tenant_id
            ).with_for_update().first()

            if not skill:
                raise HTTPException(status_code=404, detail=f"Agent Skill {skill_id} not found")

            # A version a pin or the active selection names is moved off first.
            if skill.status == SkillStatus.PUBLISHED:
                agent_skill_lifecycle.refuse_if_in_use(db, skill, "deprecate")
            try:
                skill.deprecate(reason=deprecation.reason, deprecated_by=admin_id)
            except ValueError as ve:
                raise HTTPException(status_code=409, detail=str(ve))

            skill.updated_at = datetime.now(timezone.utc)
            db.flush()

            logger.info("Agent Skill deprecated", context={
                "skill_id": skill_id,
                "skill_name": skill.name,
                "reason": deprecation.reason,
                "tenant_id": tenant_id,
                "admin_id": admin_id
            })

            audit.log(
                action="agent_skill_deprecate",
                admin=admin,
                admin_type=admin_type,
                tenant_id=tenant_id,
                success=True,
                resource_type=TenantResourceTypes.AGENT_SKILLS.value,
                resource_id=skill_id,
                details={
                    "skill_name": skill.name,
                    "reason": deprecation.reason
                },
                ip_address=client_ip(request),
                user_agent=request.headers.get('user-agent'),
                request_method=request.method,
                request_path=str(request.url.path),
                db=db
            )

            # Sync system server capabilities
            capability_sync.sync_single_skill(db, tenant_id, skill)
            block_on(invalidate_proxy_cache(request, "skill", tenant_id, skill_id, "deprecate"))

            return AgentSkillDetailResponse(
                skill=_skill_to_response(skill, include_content=True, include_groups=True)
            )

        except HTTPException:
            raise
        except Exception as e:
            logger.error("Failed to deprecate Agent Skill", context={
                "skill_id": skill_id,
                "error": str(e)
            }, exc_info=True)
            raise HTTPException(status_code=500, detail="Failed to deprecate Agent Skill")

    # =========================================================================
    # Archive Skill
    # =========================================================================

    @router.post(
        "/{skill_id}/archive",
        response_model=AgentSkillDetailResponse,
        summary="Archive Agent Skill",
        description="Archive a skill (fully disabled, retained for audit history)."
    )
    def archive_skill(
        skill_id: str,
        request: Request,
        db: Session = Depends(get_db),
        admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.AGENT_SKILLS)),
        admin: AdminPrincipal = Depends(require_permission(Permission.AGENT_SKILL_UPDATE)),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger)
    ):
        """Archive skill"""
        admin, tenant_id, admin_type = admin_and_tenant
        admin_id = admin.id

        try:
            # Locked for the transition: a concurrent edit of the same
            # version waits, so the content validated is the content
            # published.
            skill = db.query(AgentSkill).filter(
                AgentSkill.id == skill_id,
                AgentSkill.tenant_id == tenant_id
            ).with_for_update().first()

            if not skill:
                raise HTTPException(status_code=404, detail=f"Agent Skill {skill_id} not found")

            if skill.status == SkillStatus.PUBLISHED:
                agent_skill_lifecycle.refuse_if_in_use(db, skill, "archive")
            try:
                skill.archive()
            except ValueError as ve:
                raise HTTPException(status_code=409, detail=str(ve))
            skill.updated_at = datetime.now(timezone.utc)
            skill.updated_by = actor_name(admin)
            db.flush()

            logger.info("Agent Skill archived", context={
                "skill_id": skill_id,
                "skill_name": skill.name,
                "tenant_id": tenant_id,
                "admin_id": admin_id
            })

            audit.log(
                action="agent_skill_archive",
                admin=admin,
                admin_type=admin_type,
                tenant_id=tenant_id,
                success=True,
                resource_type=TenantResourceTypes.AGENT_SKILLS.value,
                resource_id=skill_id,
                details={"skill_name": skill.name, "content_hash": skill.content_hash},
                ip_address=client_ip(request),
                user_agent=request.headers.get('user-agent'),
                request_method=request.method,
                request_path=str(request.url.path),
                db=db
            )

            # Sync system server capabilities
            capability_sync.sync_single_skill(db, tenant_id, skill)
            block_on(invalidate_proxy_cache(request, "skill", tenant_id, skill_id, "archive"))

            return AgentSkillDetailResponse(
                skill=_skill_to_response(skill, include_content=False, include_groups=True)
            )

        except HTTPException:
            raise
        except Exception as e:
            _raise_if_locked(e, db, skill_id)
            logger.error("Failed to archive Agent Skill", context={
                "skill_id": skill_id,
                "error": str(e)
            }, exc_info=True)
            raise HTTPException(status_code=500, detail="Failed to archive Agent Skill")

    # =========================================================================
    # New version
    # =========================================================================

    @router.post(
        "/{skill_id}/versions",
        response_model=AgentSkillDetailResponse,
        status_code=201,
        summary="Create a new version of a skill",
        description="""
        Copy this version into a new draft: the skill's content, its egress
        allow-list, every script, resource and asset, and its group
        assignments with their per-skill settings. The version addressed is
        unchanged. `version` must be higher than the version copied and not
        exist yet; omitted, it is the next patch after the highest version
        of the skill's name. The copy is a manual skill (no skill-source
        provenance), and agent grants, which name a skill id, are not copied.
        """,
    )
    def create_skill_version(
        skill_id: str,
        body: SkillNewVersionRequest,
        request: Request,
        db: Session = Depends(get_db),
        admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.AGENT_SKILLS)),
        admin: AdminPrincipal = Depends(require_permission(Permission.AGENT_SKILL_CREATE)),
    ):
        """New draft version copied from this one"""
        admin, tenant_id, admin_type = admin_and_tenant
        source = db.query(AgentSkill).filter(
            AgentSkill.id == skill_id, AgentSkill.tenant_id == tenant_id
        ).first()
        if not source:
            raise HTTPException(status_code=404, detail=f"Agent Skill {skill_id} not found")

        version = body.version or agent_skill_versions.next_version(db, tenant_id, source.name)
        clash = db.query(AgentSkill.id).filter(
            AgentSkill.tenant_id == tenant_id, AgentSkill.name == source.name, AgentSkill.version == version,
        ).first()
        if clash:
            raise HTTPException(
                status_code=409,
                detail=f"Agent Skill '{source.name}' version '{version}' already exists",
            )
        if agent_skill_versions.semver_key(version) <= agent_skill_versions.semver_key(source.version):
            raise HTTPException(
                status_code=422,
                detail=f"The new version must be higher than {source.version}; {version} is not",
            )
        TenantService.check_feature_access(db, tenant_id, 'agent_skills')
        TenantService.check_quota(db, tenant_id, TenantResourceTypes.AGENT_SKILLS)

        try:
            skill = agent_skill_versions.new_version(
                db, source, version, actor=actor_name(admin), admin_id=admin.id
            )
        except agent_skill_egress.EgressRefused as e:
            db.rollback()
            raise HTTPException(
                status_code=422,
                detail=f"This version's egress allow-list cannot be copied into a new draft: {e}",
            ) from None
        except Exception as e:
            logger.error("Failed to create a skill version", context={
                "skill_id": skill_id, "tenant_id": tenant_id, "error": str(e)
            }, exc_info=True)
            raise HTTPException(status_code=500, detail="Failed to create the new version")

        admin_audit.record(
            request, db, admin, admin_type,
            action="agent_skill_new_version",
            resource_type=TenantResourceTypes.AGENT_SKILLS.value,
            after=skill,
            details={
                "from_skill_id": source.id,
                "from_version": source.version,
                "from_content_hash": source.content_hash,
            },
        )
        block_on(invalidate_proxy_cache(request, "skill", tenant_id, skill.id, "create"))
        return AgentSkillDetailResponse(
            skill=_skill_to_response(skill, include_content=True, include_groups=True)
        )

    # =========================================================================
    # Catalog (lightweight listing for agents)
    # =========================================================================

    @router.get(
        "/catalog",
        response_model=AgentSkillCatalogResponse,
        summary="Get Skill Catalog",
        description="""
        Lightweight catalog for skill discovery (Progressive Disclosure Level 1).
        Returns only published, enabled skills. ~50-100 tokens per entry.
        """
    )
    def get_catalog(
        request: Request,
        category: Optional[str] = Query(None, description="Filter by category"),
        tag: Optional[str] = Query(None, description="Filter by tag"),
        db: Session = Depends(get_db),
        admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.AGENT_SKILLS)),
        admin: AdminPrincipal = Depends(require_permission(Permission.AGENT_SKILL_READ))
    ):
        """Get lightweight skill catalog"""
        admin, tenant_id, admin_type = admin_and_tenant

        try:
            skills = db.query(AgentSkill).filter(
                AgentSkill.tenant_id == tenant_id,
                AgentSkill.enabled == True,
                AgentSkill.status == SkillStatus.PUBLISHED
            ).order_by(AgentSkill.name).all()

            # Apply metadata filters
            if category:
                skills = [s for s in skills if s.get_gateway_value("category") == category]
            if tag:
                skills = [s for s in skills if tag in s.get_tags()]

            return AgentSkillCatalogResponse(
                skills=[s.to_catalog_dict() for s in skills],
                total=len(skills)
            )

        except Exception as e:
            logger.error("Failed to get skill catalog", context={
                "tenant_id": tenant_id,
                "error": str(e)
            }, exc_info=True)
            raise HTTPException(status_code=500, detail="Failed to get skill catalog")

    # =========================================================================
    # Search Skills
    # =========================================================================

    @router.post(
        "/search",
        response_model=AgentSkillSearchResponse,
        summary="Search Agent Skills",
        description="Advanced search with filtering, pagination, and sorting."
    )
    def search_skills(
        search: AgentSkillSearchRequest,
        request: Request,
        db: Session = Depends(get_db),
        admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.AGENT_SKILLS)),
        admin: AdminPrincipal = Depends(require_permission(Permission.AGENT_SKILL_READ))
    ):
        """Search skills with advanced filtering"""
        admin, tenant_id, admin_type = admin_and_tenant

        try:
            query = db.query(AgentSkill).filter(
                AgentSkill.tenant_id == tenant_id
            )

            # Text search (partial, case-insensitive)
            if search.name:
                query = query.filter(AgentSkill.name.ilike(f"%{search.name}%"))
            if search.description:
                query = query.filter(AgentSkill.description.ilike(f"%{search.description}%"))

            # Exact match filters
            if search.status:
                query = query.filter(AgentSkill.status == search.status)
            if search.enabled is not None:
                query = query.filter(AgentSkill.enabled == search.enabled)

            # Sorting
            sort_column = getattr(AgentSkill, search.sort_by, AgentSkill.created_at)
            if search.sort_order == 'asc':
                query = query.order_by(sort_column.asc())
            else:
                query = query.order_by(sort_column.desc())

            # Count total before pagination
            total = query.count()

            # Pagination
            skills = query.offset(search.offset).limit(search.limit).all()

            # Post-query filters (metadata JSON)
            if search.category:
                skills = [s for s in skills if s.get_gateway_value("category") == search.category]
                total = len(skills)  # Adjust total for metadata filter
            if search.tags:
                skills = [s for s in skills if any(t in s.get_tags() for t in search.tags)]
                total = len(skills)

            return AgentSkillSearchResponse(
                skills=[_skill_to_response(s, include_groups=True) for s in skills],
                total=total,
                offset=search.offset,
                limit=search.limit
            )

        except Exception as e:
            logger.error("Failed to search Agent Skills", context={
                "tenant_id": tenant_id,
                "error": str(e)
            }, exc_info=True)
            raise HTTPException(status_code=500, detail="Failed to search Agent Skills")

    # =========================================================================
    # Group Assignments
    # =========================================================================

    @router.post(
        "/{skill_id}/groups",
        response_model=AgentSkillDetailResponse,
        summary="Assign skill to groups",
        description="Add skill to additional resource groups."
    )
    def assign_skill_to_groups(
        skill_id: str,
        assignment: SkillGroupAssignment,
        request: Request,
        db: Session = Depends(get_db),
        admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.AGENT_SKILLS)),
        admin: AdminPrincipal = Depends(require_permission(Permission.AGENT_SKILL_UPDATE)),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger)
    ):
        """Assign skill to resource groups"""
        admin, tenant_id, admin_type = admin_and_tenant

        try:
            skill = db.query(AgentSkill).filter(
                AgentSkill.id == skill_id,
                AgentSkill.tenant_id == tenant_id
            ).first()

            if not skill:
                raise HTTPException(status_code=404, detail=f"Agent Skill {skill_id} not found")

            # Get current group IDs and merge with new ones
            current_ids = [g.id for g in skill.resource_groups]
            merged_ids = list(set(current_ids + assignment.group_ids))
            actually_added = set(assignment.group_ids) - set(current_ids)

            try:
                _assign_skill_to_groups(
                    db=db,
                    skill_id=skill.id,
                    group_ids=merged_ids,
                    tenant_id=tenant_id,
                    created_by=admin.id
                )
            except ValueError as e:
                # A group outside this tenant, or none at all: the caller's error.
                raise HTTPException(status_code=404, detail=str(e))
            db.flush()

            if actually_added:
                notify_group_members_about_resource_change(
                    db=db,
                    tenant_id=tenant_id,
                    group_ids=actually_added,
                    resource_kind="agent_skill",
                    resource_id=skill.id,
                    resource_name=skill.name,
                    action="added",
                    actor_username=admin.username,
                    logger=logger,
                )

            audit.log(
                action="agent_skill_group_assign",
                admin=admin,
                admin_type=admin_type,
                tenant_id=tenant_id,
                success=True,
                resource_type=TenantResourceTypes.AGENT_SKILLS.value,
                resource_id=skill_id,
                details={"added_group_ids": assignment.group_ids},
                ip_address=client_ip(request),
                user_agent=request.headers.get('user-agent'),
                request_method=request.method,
                request_path=str(request.url.path),
                db=db
            )

            block_on(invalidate_proxy_cache(request, "assign", tenant_id, skill_id, "assign"))

            return AgentSkillDetailResponse(
                skill=_skill_to_response(skill, include_groups=True)
            )

        except HTTPException:
            raise
        except Exception as e:
            logger.error("Failed to assign skill to groups", context={
                "skill_id": skill_id,
                "error": str(e)
            }, exc_info=True)
            raise HTTPException(status_code=500, detail="Failed to assign skill to groups")

    @router.delete(
        "/{skill_id}/groups",
        response_model=AgentSkillDetailResponse,
        summary="Remove skill from groups",
        description="Remove skill from specific resource groups."
    )
    def remove_skill_from_groups(
        skill_id: str,
        unassignment: SkillGroupUnassignment,
        request: Request,
        db: Session = Depends(get_db),
        admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.AGENT_SKILLS)),
        admin: AdminPrincipal = Depends(require_permission(Permission.AGENT_SKILL_UPDATE)),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger)
    ):
        """Remove skill from resource groups"""
        admin, tenant_id, admin_type = admin_and_tenant

        try:
            skill = db.query(AgentSkill).filter(
                AgentSkill.id == skill_id,
                AgentSkill.tenant_id == tenant_id
            ).first()

            if not skill:
                raise HTTPException(status_code=404, detail=f"Agent Skill {skill_id} not found")

            # Get current group IDs and remove specified ones
            current_ids = [g.id for g in skill.resource_groups]
            remaining_ids = [gid for gid in current_ids if gid not in unassignment.group_ids]
            actually_removed = set(current_ids) & set(unassignment.group_ids)

            _assign_skill_to_groups(
                db=db,
                skill_id=skill.id,
                group_ids=remaining_ids,
                tenant_id=tenant_id,
                created_by=admin.id
            )
            db.flush()

            if actually_removed:
                notify_group_members_about_resource_change(
                    db=db,
                    tenant_id=tenant_id,
                    group_ids=actually_removed,
                    resource_kind="agent_skill",
                    resource_id=skill.id,
                    resource_name=skill.name,
                    action="removed",
                    actor_username=admin.username,
                    logger=logger,
                )

            audit.log(
                action="agent_skill_group_unassign",
                admin=admin,
                admin_type=admin_type,
                tenant_id=tenant_id,
                success=True,
                resource_type=TenantResourceTypes.AGENT_SKILLS.value,
                resource_id=skill_id,
                details={"removed_group_ids": unassignment.group_ids},
                ip_address=client_ip(request),
                user_agent=request.headers.get('user-agent'),
                request_method=request.method,
                request_path=str(request.url.path),
                db=db
            )

            block_on(invalidate_proxy_cache(request, "assign", tenant_id, skill_id, "assign"))

            return AgentSkillDetailResponse(
                skill=_skill_to_response(skill, include_groups=True)
            )

        except HTTPException:
            raise
        except Exception as e:
            logger.error("Failed to remove skill from groups", context={
                "skill_id": skill_id,
                "error": str(e)
            }, exc_info=True)
            raise HTTPException(status_code=500, detail="Failed to remove skill from groups")

    # =========================================================================
    # Execution History
    # =========================================================================

    @router.get(
        "/{skill_id}/executions",
        response_model=AgentSkillExecutionListResponse,
        summary="List executions for a skill"
    )
    def list_executions(
        skill_id: str,
        request: Request,
        status: Optional[str] = Query(None, description="Filter by execution status"),
        limit: int = Query(50, ge=1, le=200),
        offset: int = Query(0, ge=0),
        db: Session = Depends(get_db),
        admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.AGENT_SKILLS)),
        admin: AdminPrincipal = Depends(require_permission(Permission.AGENT_SKILL_READ))
    ):
        """List execution history for a skill"""
        admin, tenant_id, admin_type = admin_and_tenant

        try:
            query = db.query(AgentSkillExecution).filter(
                AgentSkillExecution.tenant_id == tenant_id,
                AgentSkillExecution.skill_id == skill_id
            )

            if status:
                query = query.filter(AgentSkillExecution.execution_status == status)

            total = query.count()
            executions = query.order_by(
                AgentSkillExecution.started_at.desc()
            ).offset(offset).limit(limit).all()

            return AgentSkillExecutionListResponse(
                executions=[_execution_to_summary(e) for e in executions],
                total=total
            )

        except Exception as e:
            logger.error("Failed to list executions", context={
                "skill_id": skill_id,
                "error": str(e)
            }, exc_info=True)
            raise HTTPException(status_code=500, detail="Failed to list executions")

    @router.get(
        "/executions/{execution_id}",
        response_model=AgentSkillExecutionDetailResponse,
        summary="Get execution details"
    )
    def get_execution(
        execution_id: str,
        request: Request,
        db: Session = Depends(get_db),
        admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.AGENT_SKILLS)),
        admin: AdminPrincipal = Depends(require_permission(Permission.AGENT_SKILL_READ))
    ):
        """Get detailed execution information"""
        admin, tenant_id, admin_type = admin_and_tenant

        try:
            execution = db.query(AgentSkillExecution).filter(
                AgentSkillExecution.id == execution_id,
                AgentSkillExecution.tenant_id == tenant_id
            ).first()

            if not execution:
                raise HTTPException(status_code=404, detail=f"Execution {execution_id} not found")

            return AgentSkillExecutionDetailResponse(
                execution=execution.to_dict()
            )

        except HTTPException:
            raise
        except Exception as e:
            logger.error("Failed to get execution", context={
                "execution_id": execution_id,
                "error": str(e)
            }, exc_info=True)
            raise HTTPException(status_code=500, detail="Failed to get execution details")

    # =========================================================================
    # RESOURCES (references/ directory)
    # =========================================================================

    @router.get(
        "/{skill_id}/resources",
        response_model=AgentSkillResourceListResponse,
        summary="List skill resources"
    )
    def list_resources(
        skill_id: str,
        request: Request,
        db: Session = Depends(get_db),
        admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.AGENT_SKILLS)),
        admin: AdminPrincipal = Depends(require_permission(Permission.AGENT_SKILL_READ))
    ):
        """List all resource files for a skill (without content bodies)"""
        admin, tenant_id, admin_type = admin_and_tenant
        try:
            skill = db.query(AgentSkill).filter(
                AgentSkill.id == skill_id, AgentSkill.tenant_id == tenant_id
            ).first()
            if not skill:
                raise HTTPException(status_code=404, detail=f"Skill {skill_id} not found")

            resources = db.query(AgentSkillResource).filter(
                AgentSkillResource.skill_id == skill_id,
                AgentSkillResource.tenant_id == tenant_id
            ).order_by(AgentSkillResource.filename).all()

            return AgentSkillResourceListResponse(
                resources=[r.to_listing_dict() for r in resources],
                total=len(resources)
            )
        except HTTPException:
            raise
        except Exception as e:
            logger.error("Failed to list resources", context={"skill_id": skill_id, "error": str(e)}, exc_info=True)
            raise HTTPException(status_code=500, detail="Failed to list resources")

    @router.get(
        "/{skill_id}/resources/{resource_id}",
        summary="Get resource with content"
    )
    def get_resource(
        skill_id: str,
        resource_id: str,
        request: Request,
        db: Session = Depends(get_db),
        admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.AGENT_SKILLS)),
        admin: AdminPrincipal = Depends(require_permission(Permission.AGENT_SKILL_READ))
    ):
        """Get a single resource file including its content"""
        admin, tenant_id, admin_type = admin_and_tenant
        try:
            resource = db.query(AgentSkillResource).filter(
                AgentSkillResource.id == resource_id,
                AgentSkillResource.skill_id == skill_id,
                AgentSkillResource.tenant_id == tenant_id
            ).first()
            if not resource:
                raise HTTPException(status_code=404, detail=f"Resource {resource_id} not found")

            return {"resource": resource.to_dict(include_content=True)}
        except HTTPException:
            raise
        except Exception as e:
            logger.error("Failed to get resource", context={"resource_id": resource_id, "error": str(e)}, exc_info=True)
            raise HTTPException(status_code=500, detail="Failed to get resource")

    @router.post(
        "/{skill_id}/resources",
        status_code=201,
        summary="Create skill resource"
    )
    def create_resource(
        skill_id: str,
        data: AgentSkillResourceCreate,
        request: Request,
        db: Session = Depends(get_db),
        admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.AGENT_SKILLS)),
        admin: AdminPrincipal = Depends(require_permission(Permission.AGENT_SKILL_UPDATE)),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger)
    ):
        """Create a new resource file for a skill"""
        admin, tenant_id, admin_type = admin_and_tenant
        admin_id = admin.id
        try:
            skill = db.query(AgentSkill).filter(
                AgentSkill.id == skill_id, AgentSkill.tenant_id == tenant_id
            ).first()
            if not skill:
                raise HTTPException(status_code=404, detail=f"Skill {skill_id} not found")

            # Check unique filename per skill
            returned_to_draft = agent_skill_versions.require_editable(skill, "its files")

            existing = db.query(AgentSkillResource).filter(
                AgentSkillResource.skill_id == skill_id,
                AgentSkillResource.filename == data.filename
            ).first()
            if existing:
                raise HTTPException(
                    status_code=400,
                    detail=f"Resource '{data.filename}' already exists for this skill"
                )
            _refuse_path_collision(db, skill_id, data.filename)

            agent_skill_size.refuse_if_too_large(db, skill, agent_skill_size.content_bytes(data.content))

            content_hash = hashlib.sha256(data.content.encode()).hexdigest()

            try:
                resource_type_enum = SkillResourceType(data.resource_type)
            except ValueError:
                resource_type_enum = SkillResourceType.REFERENCE

            resource = AgentSkillResource(
                id=f"asr-{ULID()}",
                tenant_id=tenant_id,
                skill_id=skill_id,
                filename=data.filename,
                resource_type=resource_type_enum,
                content=data.content,
                content_hash=content_hash,
                mime_type=data.mime_type,
                size_bytes=len(data.content.encode())
            )
            db.add(resource)
            db.flush()

            logger.info("Skill resource created", context={
                "skill_id": skill_id, "resource_id": resource.id,
                "filename": data.filename, "tenant_id": tenant_id
            })

            audit.log(
                action="agent_skill_resource_create",
                admin=admin, admin_type=admin_type, tenant_id=tenant_id,
                success=True,
                resource_type=TenantResourceTypes.AGENT_SKILLS.value,
                resource_id=skill_id,
                details={"returned_to_draft": returned_to_draft, "filename": data.filename, "resource_id": resource.id},
                ip_address=client_ip(request),
                user_agent=request.headers.get('user-agent'),
                request_method=request.method,
                request_path=str(request.url.path),
                db=db
            )

            return {"resource": resource.to_dict(include_content=True)}

        except HTTPException:
            raise
        except Exception as e:
            _raise_if_locked(e, db, skill_id)
            logger.error("Failed to create resource", context={"skill_id": skill_id, "error": str(e)}, exc_info=True)
            raise HTTPException(status_code=500, detail="Failed to create resource")

    @router.patch(
        "/{skill_id}/resources/{resource_id}",
        summary="Update skill resource"
    )
    def update_resource(
        skill_id: str,
        resource_id: str,
        data: AgentSkillResourceUpdate,
        request: Request,
        db: Session = Depends(get_db),
        admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.AGENT_SKILLS)),
        admin: AdminPrincipal = Depends(require_permission(Permission.AGENT_SKILL_UPDATE)),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger)
    ):
        """Update a resource file's content or metadata"""
        admin, tenant_id, admin_type = admin_and_tenant
        try:
            resource = db.query(AgentSkillResource).filter(
                AgentSkillResource.id == resource_id,
                AgentSkillResource.skill_id == skill_id,
                AgentSkillResource.tenant_id == tenant_id
            ).first()
            if not resource:
                raise HTTPException(status_code=404, detail=f"Resource {resource_id} not found")
            returned_to_draft = agent_skill_versions.require_editable(resource.skill, "its files")

            if data.content is not None:
                agent_skill_size.refuse_if_too_large(
                    db, resource.skill, agent_skill_size.content_bytes(data.content),
                    replacing=("resource", resource.id),
                )
                resource.content = data.content
                resource.content_hash = hashlib.sha256(data.content.encode()).hexdigest()
                resource.size_bytes = len(data.content.encode())
            if data.resource_type is not None:
                try:
                    resource.resource_type = SkillResourceType(data.resource_type)
                except ValueError:
                    pass
            if data.mime_type is not None:
                resource.mime_type = data.mime_type
            db.flush()

            audit.log(
                action="agent_skill_resource_update",
                admin=admin, admin_type=admin_type, tenant_id=tenant_id,
                success=True,
                resource_type=TenantResourceTypes.AGENT_SKILLS.value,
                resource_id=skill_id,
                details={"returned_to_draft": returned_to_draft, "filename": resource.filename, "resource_id": resource_id},
                ip_address=client_ip(request),
                user_agent=request.headers.get('user-agent'),
                request_method=request.method,
                request_path=str(request.url.path),
                db=db
            )

            return {"resource": resource.to_dict(include_content=True)}

        except HTTPException:
            raise
        except Exception as e:
            _raise_if_locked(e, db, skill_id)
            logger.error("Failed to update resource", context={"resource_id": resource_id, "error": str(e)}, exc_info=True)
            raise HTTPException(status_code=500, detail="Failed to update resource")

    @router.delete(
        "/{skill_id}/resources/{resource_id}",
        summary="Delete skill resource"
    )
    def delete_resource(
        skill_id: str,
        resource_id: str,
        request: Request,
        db: Session = Depends(get_db),
        admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.AGENT_SKILLS)),
        admin: AdminPrincipal = Depends(require_permission(Permission.AGENT_SKILL_UPDATE)),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger)
    ):
        """Delete a resource file from a skill"""
        admin, tenant_id, admin_type = admin_and_tenant
        try:
            resource = db.query(AgentSkillResource).filter(
                AgentSkillResource.id == resource_id,
                AgentSkillResource.skill_id == skill_id,
                AgentSkillResource.tenant_id == tenant_id
            ).first()
            if not resource:
                raise HTTPException(status_code=404, detail=f"Resource {resource_id} not found")
            returned_to_draft = agent_skill_versions.require_editable(resource.skill, "its files")

            filename = resource.filename
            db.delete(resource)
            db.flush()

            audit.log(
                action="agent_skill_resource_delete",
                admin=admin, admin_type=admin_type, tenant_id=tenant_id,
                success=True,
                resource_type=TenantResourceTypes.AGENT_SKILLS.value,
                resource_id=skill_id,
                details={"returned_to_draft": returned_to_draft, "filename": filename, "resource_id": resource_id},
                ip_address=client_ip(request),
                user_agent=request.headers.get('user-agent'),
                request_method=request.method,
                request_path=str(request.url.path),
                db=db
            )

            return {"success": True, "message": f"Resource '{filename}' deleted"}

        except HTTPException:
            raise
        except Exception as e:
            _raise_if_locked(e, db, skill_id)
            logger.error("Failed to delete resource", context={"resource_id": resource_id, "error": str(e)}, exc_info=True)
            raise HTTPException(status_code=500, detail="Failed to delete resource")

    # =========================================================================
    # SCRIPTS (scripts/ directory)
    # =========================================================================

    @router.get(
        "/{skill_id}/scripts",
        response_model=AgentSkillScriptListResponse,
        summary="List skill scripts"
    )
    def list_scripts(
        skill_id: str,
        request: Request,
        db: Session = Depends(get_db),
        admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.AGENT_SKILLS)),
        admin: AdminPrincipal = Depends(require_permission(Permission.AGENT_SKILL_READ))
    ):
        """List all script files for a skill (without content bodies)"""
        admin, tenant_id, admin_type = admin_and_tenant
        try:
            skill = db.query(AgentSkill).filter(
                AgentSkill.id == skill_id, AgentSkill.tenant_id == tenant_id
            ).first()
            if not skill:
                raise HTTPException(status_code=404, detail=f"Skill {skill_id} not found")

            scripts = db.query(AgentSkillScript).filter(
                AgentSkillScript.skill_id == skill_id,
                AgentSkillScript.tenant_id == tenant_id
            ).order_by(AgentSkillScript.filename).all()

            return AgentSkillScriptListResponse(
                scripts=[s.to_listing_dict() for s in scripts],
                total=len(scripts)
            )
        except HTTPException:
            raise
        except Exception as e:
            logger.error("Failed to list scripts", context={"skill_id": skill_id, "error": str(e)}, exc_info=True)
            raise HTTPException(status_code=500, detail="Failed to list scripts")

    @router.get(
        "/{skill_id}/scripts/{script_id}",
        summary="Get script with content"
    )
    def get_script(
        skill_id: str,
        script_id: str,
        request: Request,
        db: Session = Depends(get_db),
        admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.AGENT_SKILLS)),
        admin: AdminPrincipal = Depends(require_permission(Permission.AGENT_SKILL_READ))
    ):
        """Get a single script file including source code"""
        admin, tenant_id, admin_type = admin_and_tenant
        try:
            script = db.query(AgentSkillScript).filter(
                AgentSkillScript.id == script_id,
                AgentSkillScript.skill_id == skill_id,
                AgentSkillScript.tenant_id == tenant_id
            ).first()
            if not script:
                raise HTTPException(status_code=404, detail=f"Script {script_id} not found")

            return {"script": script.to_dict(include_content=True)}
        except HTTPException:
            raise
        except Exception as e:
            logger.error("Failed to get script", context={"script_id": script_id, "error": str(e)}, exc_info=True)
            raise HTTPException(status_code=500, detail="Failed to get script")

    @router.post(
        "/{skill_id}/scripts",
        status_code=201,
        summary="Create skill script"
    )
    def create_script(
        skill_id: str,
        data: AgentSkillScriptCreate,
        request: Request,
        db: Session = Depends(get_db),
        admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.AGENT_SKILLS)),
        admin: AdminPrincipal = Depends(require_permission(Permission.AGENT_SKILL_UPDATE)),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger)
    ):
        """Create a new script file for a skill"""
        admin, tenant_id, admin_type = admin_and_tenant
        admin_id = admin.id
        try:
            skill = db.query(AgentSkill).filter(
                AgentSkill.id == skill_id, AgentSkill.tenant_id == tenant_id
            ).first()
            if not skill:
                raise HTTPException(status_code=404, detail=f"Skill {skill_id} not found")

            returned_to_draft = agent_skill_versions.require_editable(skill, "its files")

            existing = db.query(AgentSkillScript).filter(
                AgentSkillScript.skill_id == skill_id,
                AgentSkillScript.filename == data.filename
            ).first()
            if existing:
                raise HTTPException(
                    status_code=400,
                    detail=f"Script '{data.filename}' already exists for this skill"
                )
            _refuse_path_collision(db, skill_id, data.filename)

            agent_skill_size.refuse_if_too_large(db, skill, agent_skill_size.content_bytes(data.script_content))

            script_hash = hashlib.sha256(data.script_content.encode()).hexdigest()

            try:
                language_enum = ScriptLanguage(data.language)
            except ValueError:
                language_enum = ScriptLanguage.PYTHON

            try:
                mode_enum = ScriptExecutionMode(data.execution_mode)
            except ValueError:
                mode_enum = ScriptExecutionMode.SANDBOX

            script = AgentSkillScript(
                id=f"ass-{ULID()}",
                tenant_id=tenant_id,
                skill_id=skill_id,
                filename=data.filename,
                description=data.description,
                script_content=data.script_content,
                script_hash=script_hash,
                language=language_enum,
                execution_mode=mode_enum,
                args_schema=data.args_schema,
            )
            db.add(script)
            db.flush()

            logger.info("Skill script created", context={
                "skill_id": skill_id, "script_id": script.id,
                "filename": data.filename, "language": data.language,
                "tenant_id": tenant_id
            })

            audit.log(
                action="agent_skill_script_create",
                admin=admin, admin_type=admin_type, tenant_id=tenant_id,
                success=True,
                resource_type=TenantResourceTypes.AGENT_SKILLS.value,
                resource_id=skill_id,
                details={"returned_to_draft": returned_to_draft, 
                    "filename": data.filename,
                    "script_id": script.id,
                    "language": data.language
                },
                ip_address=client_ip(request),
                user_agent=request.headers.get('user-agent'),
                request_method=request.method,
                request_path=str(request.url.path),
                db=db
            )

            return {"script": script.to_dict(include_content=True)}

        except HTTPException:
            raise
        except Exception as e:
            _raise_if_locked(e, db, skill_id)
            logger.error("Failed to create script", context={"skill_id": skill_id, "error": str(e)}, exc_info=True)
            raise HTTPException(status_code=500, detail="Failed to create script")

    @router.patch(
        "/{skill_id}/scripts/{script_id}",
        summary="Update skill script"
    )
    def update_script(
        skill_id: str,
        script_id: str,
        data: AgentSkillScriptUpdate,
        request: Request,
        db: Session = Depends(get_db),
        admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.AGENT_SKILLS)),
        admin: AdminPrincipal = Depends(require_permission(Permission.AGENT_SKILL_UPDATE)),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger)
    ):
        """Update a script file's content or metadata"""
        admin, tenant_id, admin_type = admin_and_tenant
        try:
            script = db.query(AgentSkillScript).filter(
                AgentSkillScript.id == script_id,
                AgentSkillScript.skill_id == skill_id,
                AgentSkillScript.tenant_id == tenant_id
            ).first()
            if not script:
                raise HTTPException(status_code=404, detail=f"Script {script_id} not found")
            returned_to_draft = agent_skill_versions.require_editable(script.skill, "its files")

            if data.script_content is not None:
                agent_skill_size.refuse_if_too_large(
                    db, script.skill, agent_skill_size.content_bytes(data.script_content),
                    replacing=("script", script.id),
                )
                script.script_content = data.script_content
                script.script_hash = hashlib.sha256(data.script_content.encode()).hexdigest()
            if data.description is not None:
                script.description = data.description
            if data.language is not None:
                try:
                    script.language = ScriptLanguage(data.language)
                except ValueError:
                    pass
            if data.execution_mode is not None:
                try:
                    script.execution_mode = ScriptExecutionMode(data.execution_mode)
                except ValueError:
                    pass
            if data.args_schema is not None:
                script.args_schema = data.args_schema

            db.flush()

            audit.log(
                action="agent_skill_script_update",
                admin=admin, admin_type=admin_type, tenant_id=tenant_id,
                success=True,
                resource_type=TenantResourceTypes.AGENT_SKILLS.value,
                resource_id=skill_id,
                details={"returned_to_draft": returned_to_draft, "filename": script.filename, "script_id": script_id},
                ip_address=client_ip(request),
                user_agent=request.headers.get('user-agent'),
                request_method=request.method,
                request_path=str(request.url.path),
                db=db
            )

            return {"script": script.to_dict(include_content=True)}

        except HTTPException:
            raise
        except Exception as e:
            _raise_if_locked(e, db, skill_id)
            logger.error("Failed to update script", context={"script_id": script_id, "error": str(e)}, exc_info=True)
            raise HTTPException(status_code=500, detail="Failed to update script")

    @router.delete(
        "/{skill_id}/scripts/{script_id}",
        summary="Delete skill script"
    )
    def delete_script(
        skill_id: str,
        script_id: str,
        request: Request,
        db: Session = Depends(get_db),
        admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.AGENT_SKILLS)),
        admin: AdminPrincipal = Depends(require_permission(Permission.AGENT_SKILL_UPDATE)),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger)
    ):
        """Delete a script file from a skill"""
        admin, tenant_id, admin_type = admin_and_tenant
        try:
            script = db.query(AgentSkillScript).filter(
                AgentSkillScript.id == script_id,
                AgentSkillScript.skill_id == skill_id,
                AgentSkillScript.tenant_id == tenant_id
            ).first()
            if not script:
                raise HTTPException(status_code=404, detail=f"Script {script_id} not found")
            returned_to_draft = agent_skill_versions.require_editable(script.skill, "its files")

            filename = script.filename
            db.delete(script)
            db.flush()

            audit.log(
                action="agent_skill_script_delete",
                admin=admin, admin_type=admin_type, tenant_id=tenant_id,
                success=True,
                resource_type=TenantResourceTypes.AGENT_SKILLS.value,
                resource_id=skill_id,
                details={"returned_to_draft": returned_to_draft, "filename": filename, "script_id": script_id},
                ip_address=client_ip(request),
                user_agent=request.headers.get('user-agent'),
                request_method=request.method,
                request_path=str(request.url.path),
                db=db
            )

            return {"success": True, "message": f"Script '{filename}' deleted"}

        except HTTPException:
            raise
        except Exception as e:
            _raise_if_locked(e, db, skill_id)
            logger.error("Failed to delete script", context={"script_id": script_id, "error": str(e)}, exc_info=True)
            raise HTTPException(status_code=500, detail="Failed to delete script")

    # =========================================================================
    # ASSETS (assets/ directory)
    # =========================================================================

    @router.get(
        "/{skill_id}/assets",
        response_model=AgentSkillAssetListResponse,
        summary="List skill assets"
    )
    def list_assets(
        skill_id: str,
        request: Request,
        db: Session = Depends(get_db),
        admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.AGENT_SKILLS)),
        admin: AdminPrincipal = Depends(require_permission(Permission.AGENT_SKILL_READ)),
    ):
        """List all asset files for a skill (without content bodies)"""
        admin, tenant_id, admin_type = admin_and_tenant
        try:
            # Verify skill exists in tenant
            skill = db.query(AgentSkill).filter(
                AgentSkill.id == skill_id, AgentSkill.tenant_id == tenant_id
            ).first()
            if not skill:
                raise HTTPException(status_code=404, detail=f"Skill {skill_id} not found")

            assets = db.query(AgentSkillAsset).filter(
                AgentSkillAsset.skill_id == skill_id,
                AgentSkillAsset.tenant_id == tenant_id
            ).order_by(AgentSkillAsset.filename).all()

            return AgentSkillAssetListResponse(
                assets=[a.to_listing_dict() for a in assets],
                total=len(assets)
            )
        except HTTPException:
            raise
        except Exception as e:
            logger.error("Failed to list assets", context={"skill_id": skill_id, "error": str(e)}, exc_info=True)
            raise HTTPException(status_code=500, detail="Failed to list assets")

    @router.get(
        "/{skill_id}/assets/{asset_id}",
        summary="Get asset with content"
    )
    def get_asset(
        skill_id: str,
        asset_id: str,
        request: Request,
        db: Session = Depends(get_db),
        admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.AGENT_SKILLS)),
        admin: AdminPrincipal = Depends(require_permission(Permission.AGENT_SKILL_READ)),
    ):
        """Get a single asset file including content"""
        admin, tenant_id, admin_type = admin_and_tenant
        try:
            asset = db.query(AgentSkillAsset).filter(
                AgentSkillAsset.id == asset_id,
                AgentSkillAsset.skill_id == skill_id,
                AgentSkillAsset.tenant_id == tenant_id
            ).first()
            if not asset:
                raise HTTPException(status_code=404, detail=f"Asset {asset_id} not found")

            return {"asset": asset.to_dict(include_content=True)}
        except HTTPException:
            raise
        except Exception as e:
            logger.error("Failed to get asset", context={"asset_id": asset_id, "error": str(e)}, exc_info=True)
            raise HTTPException(status_code=500, detail="Failed to get asset")

    @router.post(
        "/{skill_id}/assets",
        status_code=201,
        summary="Create skill asset"
    )
    def create_asset(
        skill_id: str,
        data: AgentSkillAssetCreate,
        request: Request,
        db: Session = Depends(get_db),
        admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.AGENT_SKILLS)),
        admin: AdminPrincipal = Depends(require_permission(Permission.AGENT_SKILL_UPDATE)),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger)
    ):
        """Create a new asset file for a skill"""
        admin, tenant_id, admin_type = admin_and_tenant
        admin_id = admin.id
        try:
            skill = db.query(AgentSkill).filter(
                AgentSkill.id == skill_id, AgentSkill.tenant_id == tenant_id
            ).first()
            if not skill:
                raise HTTPException(status_code=404, detail=f"Skill {skill_id} not found")

            returned_to_draft = agent_skill_versions.require_editable(skill, "its files")

            existing = db.query(AgentSkillAsset).filter(
                AgentSkillAsset.skill_id == skill_id,
                AgentSkillAsset.filename == data.filename
            ).first()
            if existing:
                raise HTTPException(
                    status_code=400,
                    detail=f"Asset '{data.filename}' already exists for this skill"
                )
            _refuse_path_collision(db, skill_id, data.filename)

            raw = _asset_bytes(data.filename, data.content, data.encoding or "utf-8")
            agent_skill_size.refuse_if_too_large(
                db, skill, agent_skill_size.content_bytes(data.content, data.encoding or "utf-8")
            )

            content_hash = hashlib.sha256(data.content.encode()).hexdigest()

            try:
                type_enum = AssetType(data.asset_type)
            except ValueError:
                type_enum = AssetType.DATA

            asset = AgentSkillAsset(
                id=f"asa-{ULID()}",
                tenant_id=tenant_id,
                skill_id=skill_id,
                filename=data.filename,
                description=data.description,
                content=data.content,
                content_hash=content_hash,
                asset_type=type_enum,
                mime_type=data.mime_type,
                size_bytes=len(raw),
                encoding=data.encoding or "utf-8",
                vars_schema=data.vars_schema,
            )
            db.add(asset)
            db.flush()

            logger.info("Skill asset created", context={
                "skill_id": skill_id, "asset_id": asset.id,
                "filename": data.filename, "asset_type": data.asset_type,
                "tenant_id": tenant_id
            })

            audit.log(
                action="agent_skill_asset_create",
                admin=admin, admin_type=admin_type, tenant_id=tenant_id,
                success=True,
                resource_type=TenantResourceTypes.AGENT_SKILLS.value,
                resource_id=skill_id,
                details={"returned_to_draft": returned_to_draft, 
                    "filename": data.filename,
                    "asset_id": asset.id,
                    "asset_type": data.asset_type
                },
                ip_address=client_ip(request),
                user_agent=request.headers.get('user-agent'),
                request_method=request.method,
                request_path=str(request.url.path),
                db=db
            )

            return {"asset": asset.to_dict(include_content=True)}

        except HTTPException:
            raise
        except Exception as e:
            _raise_if_locked(e, db, skill_id)
            logger.error("Failed to create asset", context={"skill_id": skill_id, "error": str(e)}, exc_info=True)
            raise HTTPException(status_code=500, detail="Failed to create asset")

    @router.patch(
        "/{skill_id}/assets/{asset_id}",
        summary="Update skill asset"
    )
    def update_asset(
        skill_id: str,
        asset_id: str,
        data: AgentSkillAssetUpdate,
        request: Request,
        db: Session = Depends(get_db),
        admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.AGENT_SKILLS)),
        admin: AdminPrincipal = Depends(require_permission(Permission.AGENT_SKILL_UPDATE)),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger)
    ):
        """Update an asset file's content or metadata"""
        admin, tenant_id, admin_type = admin_and_tenant
        try:
            asset = db.query(AgentSkillAsset).filter(
                AgentSkillAsset.id == asset_id,
                AgentSkillAsset.skill_id == skill_id,
                AgentSkillAsset.tenant_id == tenant_id
            ).first()
            if not asset:
                raise HTTPException(status_code=404, detail=f"Asset {asset_id} not found")
            returned_to_draft = agent_skill_versions.require_editable(asset.skill, "its files")

            if data.content is not None or data.encoding is not None:
                raw = _asset_bytes(
                    asset.filename,
                    data.content if data.content is not None else asset.content,
                    data.encoding if data.encoding is not None else asset.encoding,
                )
                asset.size_bytes = len(raw)
                agent_skill_size.refuse_if_too_large(
                    db, asset.skill, agent_skill_size.content_bytes(
                        data.content if data.content is not None else asset.content,
                        data.encoding if data.encoding is not None else asset.encoding,
                    ),
                    replacing=("asset", asset.id),
                )
            if data.content is not None:
                asset.content = data.content
                asset.content_hash = hashlib.sha256(data.content.encode()).hexdigest()
            if data.description is not None:
                asset.description = data.description
            if data.asset_type is not None:
                try:
                    asset.asset_type = AssetType(data.asset_type)
                except ValueError:
                    pass
            if data.mime_type is not None:
                asset.mime_type = data.mime_type
            if data.encoding is not None:
                asset.encoding = data.encoding
            if data.vars_schema is not None:
                asset.vars_schema = data.vars_schema

            db.flush()

            audit.log(
                action="agent_skill_asset_update",
                admin=admin, admin_type=admin_type, tenant_id=tenant_id,
                success=True,
                resource_type=TenantResourceTypes.AGENT_SKILLS.value,
                resource_id=skill_id,
                details={"returned_to_draft": returned_to_draft, "filename": asset.filename, "asset_id": asset_id},
                ip_address=client_ip(request),
                user_agent=request.headers.get('user-agent'),
                request_method=request.method,
                request_path=str(request.url.path),
                db=db
            )

            return {"asset": asset.to_dict(include_content=True)}

        except HTTPException:
            raise
        except Exception as e:
            _raise_if_locked(e, db, skill_id)
            logger.error("Failed to update asset", context={"asset_id": asset_id, "error": str(e)}, exc_info=True)
            raise HTTPException(status_code=500, detail="Failed to update asset")

    @router.delete(
        "/{skill_id}/assets/{asset_id}",
        summary="Delete skill asset"
    )
    def delete_asset(
        skill_id: str,
        asset_id: str,
        request: Request,
        db: Session = Depends(get_db),
        admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.AGENT_SKILLS)),
        admin: AdminPrincipal = Depends(require_permission(Permission.AGENT_SKILL_UPDATE)),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger)
    ):
        """Delete an asset file from a skill"""
        admin, tenant_id, admin_type = admin_and_tenant
        try:
            asset = db.query(AgentSkillAsset).filter(
                AgentSkillAsset.id == asset_id,
                AgentSkillAsset.skill_id == skill_id,
                AgentSkillAsset.tenant_id == tenant_id
            ).first()
            if not asset:
                raise HTTPException(status_code=404, detail=f"Asset {asset_id} not found")
            returned_to_draft = agent_skill_versions.require_editable(asset.skill, "its files")

            filename = asset.filename
            db.delete(asset)
            db.flush()

            audit.log(
                action="agent_skill_asset_delete",
                admin=admin, admin_type=admin_type, tenant_id=tenant_id,
                success=True,
                resource_type=TenantResourceTypes.AGENT_SKILLS.value,
                resource_id=skill_id,
                details={"returned_to_draft": returned_to_draft, "filename": filename, "asset_id": asset_id},
                ip_address=client_ip(request),
                user_agent=request.headers.get('user-agent'),
                request_method=request.method,
                request_path=str(request.url.path),
                db=db
            )

            return {"success": True, "message": f"Asset '{filename}' deleted"}

        except HTTPException:
            raise
        except Exception as e:
            _raise_if_locked(e, db, skill_id)
            logger.error("Failed to delete asset", context={"asset_id": asset_id, "error": str(e)}, exc_info=True)
            raise HTTPException(status_code=500, detail="Failed to delete asset")

    # =========================================================================
    # Import Skills from Zip
    # =========================================================================

    def _detect_script_language(filename: str) -> str:
        """Detect script language from file extension."""
        ext = filename.rsplit('.', 1)[-1].lower() if '.' in filename else ''
        return {
            'py': 'python',
            'js': 'javascript',
            'ts': 'typescript',
            'sh': 'bash',
            'ps1': 'bash',  # PowerShell treated as bash for storage
        }.get(ext, 'bash')

    def _detect_mime_type(filename: str) -> str:
        """Detect MIME type from file extension."""
        ext = filename.rsplit('.', 1)[-1].lower() if '.' in filename else ''
        return {
            'md': 'text/markdown',
            'json': 'application/json',
            'yaml': 'text/yaml',
            'yml': 'text/yaml',
            'txt': 'text/plain',
            'py': 'text/x-python',
            'js': 'text/javascript',
            'ts': 'text/typescript',
            'sh': 'text/x-shellscript',
            'ps1': 'text/x-powershell',
            'csv': 'text/csv',
            'xml': 'application/xml',
            'html': 'text/html',
        }.get(ext, 'text/plain')

    def _is_script_file(filename: str) -> bool:
        """Check if a file should be treated as a script."""
        ext = filename.rsplit('.', 1)[-1].lower() if '.' in filename else ''
        return ext in ('py', 'js', 'ts', 'sh', 'ps1')

    def _classify_resource_type(rel_path: str, filename: str) -> str:
        """Classify resource type based on path and filename."""
        lower_path = rel_path.lower()
        lower_name = filename.lower()

        if 'example' in lower_name or lower_name == 'examples.md':
            return 'example'
        if 'test_prompts' in lower_name:
            return 'example'
        if 'template' in lower_name or lower_path.startswith('templates/'):
            return 'template'
        if lower_name.endswith('.json') and 'schema' in lower_name:
            return 'schema'
        if 'form' in lower_name:
            return 'form'
        if lower_path.startswith('agents/'):
            return 'reference'
        return 'reference'

    def _skill_limits() -> dict:
        """The skill size limits, from `app/constants/agent_skill.py`."""
        return {
            "skill_max_bytes": skill_constants.SKILL_MAX_BYTES,
            "archive_max_bytes": skill_constants.ARCHIVE_MAX_BYTES,
            "archive_max_skills": skill_constants.ARCHIVE_MAX_SKILLS,
            "skill_max_files": skill_constants.SKILL_MAX_FILES,
            "file_max_bytes": skill_constants.FILE_MAX_BYTES,
            "archive_max_entries": skill_constants.ARCHIVE_MAX_ENTRIES,
        }

    def _skill_result(
        zip_filename: str,
        folder: Optional[str],
        status: str,
        *,
        skill_name: Optional[str] = None,
        skill_id: Optional[str] = None,
        error: Optional[str] = None,
        reason: Optional[str] = None,
        resources_count: int = 0,
        scripts_count: int = 0,
        skipped_files: Optional[List[str]] = None,
        diagnostics: Optional[List[dict]] = None,
    ) -> dict:
        """One skill of an import: `imported`, `refused` (with `reason` and
        every `diagnostics` entry of the format's rules) or `skipped`.
        `folder` is the skill's top-level folder in the zip ("" for a root
        SKILL.md; None when the whole archive is refused). `skipped_files`
        is always empty: a file that cannot be stored refuses its skill."""
        return {
            "zip_filename": zip_filename,
            "folder": folder,
            "status": status,
            "success": status == "imported",
            "skill_name": skill_name or folder or zip_filename,
            "skill_id": skill_id,
            "error": error,
            "reason": reason,
            "resources_count": resources_count,
            "scripts_count": scripts_count,
            "skipped_files": skipped_files or [],
            "diagnostics": diagnostics or [],
        }

    def _import_zip(
        zip_bytes: bytes,
        zip_filename: str,
        db: Session,
        tenant_id: str,
        admin_id: str,
        actor: str,
        logger: BrutorLogger
    ) -> tuple:
        """
        Import the skills of one zip, as `agent_skill_format.archive`
        finds them: the archive is checked whole from its directory, then
        each skill alone, before anything is written. A skill that does not
        conform is refused with every diagnostic; the others go on.

        Returns (results, archive): one result per skill (`_skill_result`),
        and {zip_filename, error, diagnostics, unassigned_files,
        ignored_files}: the files that belong to no skill folder (reported,
        never attached to a skill) and the archiver's own (`__MACOSX/`,
        `.DS_Store`).
        """
        inspection = skill_archive.inspect_archive(zip_bytes, zip_filename)
        archive = {
            "zip_filename": zip_filename,
            "error": None,
            "diagnostics": [d.to_dict() for d in inspection.diagnostics],
            "unassigned_files": list(inspection.unassigned_files),
            "ignored_files": list(inspection.ignored_files),
        }
        if inspection.diagnostics:
            refusal = FormatRefused(inspection.diagnostics)
            archive["error"] = refusal.summary()
            return [_skill_result(zip_filename, None, "refused", error=refusal.summary(), reason=refusal.reason,
                                  diagnostics=archive["diagnostics"])], archive
        provenance = agent_skill_provenance.zip_archive(zip_bytes, zip_filename)
        results = [
            _import_inspected_skill(zip_filename, skill, db, tenant_id, admin_id, actor, logger, provenance)
            for skill in inspection.skills
        ]
        return results, archive

    def _import_inspected_skill(
        zip_filename: str,
        inspected: "skill_archive.InspectedSkill",
        db: Session,
        tenant_id: str,
        admin_id: str,
        actor: str,
        logger: BrutorLogger,
        provenance: "agent_skill_provenance.Provenance",
    ) -> dict:
        """Write one conforming skill of a zip: its row (the six fields, the
        body only, the settings of its `brutor.skill.yaml`), its files at
        their paths, and its provenance (the archive's digest and name)."""
        root_dir = inspected.folder
        if not inspected.conforms or inspected.skill_md is None or inspected.settings is None:
            refusal = FormatRefused(inspected.diagnostics)
            return _skill_result(zip_filename, root_dir, "refused", skill_name=inspected.name,
                                 error=refusal.summary(), reason=refusal.reason,
                                 diagnostics=[d.to_dict() for d in inspected.diagnostics])
        fields = inspected.skill_md.fields
        settings = inspected.settings
        skill_name = fields.name
        version = settings.version

        existing = db.query(AgentSkill).filter(
            AgentSkill.tenant_id == tenant_id,
            AgentSkill.name == skill_name,
            AgentSkill.version == version
        ).first()
        if existing:
            return _skill_result(zip_filename, root_dir, "skipped", skill_name=skill_name,
                                 error=f"Skill '{skill_name}' version '{version}' already exists",
                                 reason="already_exists")

        # One more skill of the tenant's quota, asked as the create route
        # asks it and before anything of this skill is written. A
        # refusal is this file's result; the other files go on.
        try:
            TenantService.check_quota(db, tenant_id, TenantResourceTypes.AGENT_SKILLS)
        except HTTPException as refusal:
            return _skill_result(zip_filename, root_dir, "refused", skill_name=skill_name,
                                 error=TenantService.quota_refusal_reason(refusal), reason="quota_exceeded")

        body = inspected.skill_md.body
        now = datetime.now(timezone.utc)
        skill = AgentSkill(
            id=str(ULID()),
            tenant_id=tenant_id,
            name=skill_name,
            description=fields.description,
            license=fields.license,
            compatibility=fields.compatibility,
            allowed_tools=fields.allowed_tools,
            skill_metadata=dict(fields.metadata) if fields.metadata else None,
            skill_md_content=body,
            skill_md_hash=hashlib.sha256(body.encode("utf-8")).hexdigest(),
            version=version,
            disclosure_mode=settings.disclosure_mode,
            risk_classes=settings.risk_classes,
            egress_allowlist=list(settings.egress_allowlist),
            gateway_config=dict(settings.gateway),
            status=SkillStatus.DRAFT,
            # Imported content reaches no caller until an operator decides:
            # it is not enabled and assigned to no group (the operator
            # assigns and enables it, before or after publishing it).
            enabled=False,
            # Imported content: the admission policy's rule for zip.
            origin_type=SkillOrigin.ZIP.value,
            created_by=actor,
            updated_by=actor,
            created_at=now,
            updated_at=now,
            **provenance.columns(),
        )
        db.add(skill)
        db.flush()

        resources_count = 0
        scripts_count = 0
        for file in inspected.files:
            rel_path, file_bytes = file.path, file.data
            try:
                # NUL is valid UTF-8 but Postgres text refuses it. It marks a
                # binary file, so it is stored as one.
                if b"\x00" in file_bytes:
                    raise UnicodeDecodeError("utf-8", file_bytes, 0, 1, "NUL byte")
                file_content = file_bytes.decode('utf-8')
            except UnicodeDecodeError:
                import base64
                db.add(AgentSkillAsset(
                    id=f"asa-{ULID()}",
                    tenant_id=tenant_id,
                    skill_id=skill.id,
                    filename=rel_path,
                    asset_type="data",
                    content=base64.b64encode(file_bytes).decode('ascii'),
                    content_hash=hashlib.sha256(file_bytes).hexdigest(),
                    mime_type=_detect_mime_type(rel_path),
                    encoding="base64",
                    size_bytes=len(file_bytes),
                    description=f"Imported from {zip_filename}"
                ))
                resources_count += 1
                continue

            filename_only = rel_path.rsplit('/', 1)[-1]
            content_hash = hashlib.sha256(file_bytes).hexdigest()
            if _is_script_file(filename_only) and 'scripts/' in rel_path.lower():
                try:
                    language_enum = ScriptLanguage(_detect_script_language(filename_only))
                except ValueError:
                    language_enum = ScriptLanguage.BASH
                db.add(AgentSkillScript(
                    id=f"ass-{ULID()}",
                    tenant_id=tenant_id,
                    skill_id=skill.id,
                    filename=rel_path,
                    description=f"Imported from {zip_filename}",
                    script_content=file_content,
                    script_hash=content_hash,
                    language=language_enum,
                    execution_mode=ScriptExecutionMode.SANDBOX
                ))
                scripts_count += 1
            else:
                try:
                    resource_type_enum = SkillResourceType(_classify_resource_type(rel_path, filename_only))
                except ValueError:
                    resource_type_enum = SkillResourceType.REFERENCE
                db.add(AgentSkillResource(
                    id=f"asr-{ULID()}",
                    tenant_id=tenant_id,
                    skill_id=skill.id,
                    filename=rel_path,
                    resource_type=resource_type_enum,
                    content=file_content,
                    content_hash=content_hash,
                    mime_type=_detect_mime_type(filename_only),
                    size_bytes=len(file_bytes)
                ))
                resources_count += 1

        db.flush()

        logger.info("Skill imported from zip", context={
            "skill_id": skill.id,
            "skill_name": skill_name,
            "version": version,
            "resources_count": resources_count,
            "scripts_count": scripts_count,
            "zip_filename": zip_filename,
            "tenant_id": tenant_id
        })

        return _skill_result(
            zip_filename, root_dir, "imported", skill_name=skill_name, skill_id=skill.id,
            resources_count=resources_count, scripts_count=scripts_count,
        )

    def _read_uploads(files: List[UploadFile], tenant_id: str) -> List[tuple]:
        """(filename, bytes or None, refusal or None) per upload: at most the
        archive limit is read, so a zip larger than what it may unpack to is
        refused unread."""
        out = []
        for upload_file in files:
            filename = upload_file.filename or "unknown"
            if not filename.endswith('.zip'):
                out.append((filename, None, ("not_a_zip", "File must be a .zip archive")))
                continue
            try:
                zip_bytes = block_on(upload_file.read(skill_constants.ARCHIVE_MAX_BYTES + 1))
            except Exception as e:
                logger.warning("A skill upload could not be read", context={
                    "zip_filename": filename, "tenant_id": tenant_id, "error": str(e),
                })
                out.append((filename, None, ("invalid_archive", (
                    f"The file could not be read ({type(e).__name__}); the Control Plane log has the cause."))))
                continue
            if len(zip_bytes) > skill_constants.ARCHIVE_MAX_BYTES:
                out.append((filename, None, ("archive_too_large", (
                    f"The zip is larger than the archive limit ({skill_constants.ARCHIVE_MAX_TEXT})"))))
                continue
            out.append((filename, zip_bytes, None))
        return out

    @router.post(
        "/import",
        summary="Import Agent Skills from Zip files",
        description="""
        Import Agent Skills from one or more zip archives.

        A zip with a SKILL.md at its root is one skill. Otherwise every
        top-level folder of the zip with a SKILL.md is a skill of its own.
        Each skill's files (references/, rules/, scripts/, agents/, ...)
        are imported as its resources, scripts and assets.

        Every skill must conform to the Agent Skills specification
        (agentskills/agentskills at 83021e2be457a9b6679148719c1f6074f0ad975e),
        strictly: its name is its folder's name (for a root SKILL.md, the
        zip's file name without `.zip`), its frontmatter has the
        specification's six fields and no other, its YAML has no duplicate
        key, tag, anchor or alias. The version and the product's settings
        come from the skill's `brutor.skill.yaml`, when it has one (else
        1.0.0 and the defaults). `POST /conformance` is the same check as a
        dry run.

        Limits (also stated by the list of skills, `limits`), read from the
        zip's directory before anything is decompressed: a zip holds at most
        ARCHIVE_MAX_ENTRIES entries, 50 skills and 300 MB; a skill at most
        512 files (its SKILL.md among them) and SKILL_MAX_BYTES (30 MB); a
        file at most FILE_MAX_BYTES (10 MB). Duplicate entries, symbolic
        links, devices, FIFOs, encrypted entries and paths without a normal
        form are refused, never skipped.

        The result has one entry per skill, `imported`, `refused` (with a
        `reason`, the first rule broken, and every `diagnostics` entry) or
        `skipped` (already_exists), and per zip the files that belong to no
        skill folder (`archives[].unassigned_files`, never attached to a
        skill) and the archiver's own (`archives[].ignored_files`).

        Imported skills start as DRAFT, not enabled and assigned to no
        Resource Group: imported content reaches no caller until an
        operator assigns it to groups, enables it and publishes it.
        """
    )
    def import_skills(
        request: Request,
        files: List[UploadFile] = File(..., description="One or more skill zip files"),
        db: Session = Depends(get_db),
        admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.AGENT_SKILLS)),
        admin: AdminPrincipal = Depends(require_permission(Permission.AGENT_SKILL_CREATE)),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger)
    ):
        """Import Agent Skills from uploaded zip files"""
        admin, tenant_id, admin_type = admin_and_tenant
        admin_id = admin.id

        results = []
        archives = []

        for filename, zip_bytes, refusal in _read_uploads(files, tenant_id):
            if refusal is not None:
                reason, error = refusal
                results.append(_skill_result(filename, None, "refused", reason=reason, error=error))
                archives.append({"zip_filename": filename, "error": error, "diagnostics": [],
                                 "unassigned_files": [], "ignored_files": []})
                continue
            skill_results, archive = _import_zip(
                zip_bytes=zip_bytes,
                zip_filename=filename,
                db=db,
                tenant_id=tenant_id,
                admin_id=admin_id,
                actor=actor_name(admin),
                logger=logger
            )
            results.extend(skill_results)
            archives.append(archive)

        success_count = sum(1 for r in results if r["status"] == "imported")
        refused_count = sum(1 for r in results if r["status"] == "refused")
        skipped_count = sum(1 for r in results if r["status"] == "skipped")
        error_count = refused_count + skipped_count

        # Commit all successful imports
        if success_count > 0:
            db.commit()

            # Sync capabilities after import
            try:
                capability_sync.sync_agent_skill_capabilities(db, tenant_id)
            except Exception as sync_err:
                logger.warning("Capability sync after import failed", context={
                    "error": str(sync_err), "tenant_id": tenant_id
                })

        # Audit log
        audit.log(
            action="agent_skill_import",
            admin=admin,
            admin_type=admin_type,
            tenant_id=tenant_id,
            success=success_count > 0,
            resource_type=TenantResourceTypes.AGENT_SKILLS.value,
            resource_id=None,
            details={
                "files_uploaded": len(files),
                "success_count": success_count,
                "refused_count": refused_count,
                "skipped_count": skipped_count,
                "imported_skills": [r["skill_name"] for r in results if r["status"] == "imported"],
                "failed_skills": [
                    {"name": r["skill_name"], "zip_filename": r["zip_filename"], "status": r["status"],
                     "reason": r["reason"], "error": r["error"]}
                    for r in results if r["status"] != "imported"
                ],
                "unassigned_files": {a["zip_filename"]: a["unassigned_files"] for a in archives if a["unassigned_files"]},
            },
            ip_address=client_ip(request),
            user_agent=request.headers.get('user-agent'),
            request_method=request.method,
            request_path=str(request.url.path),
            db=db
        )

        logger.info("Skill import completed", context={
            "success_count": success_count,
            "error_count": error_count,
            "tenant_id": tenant_id,
            "admin_id": admin_id
        })

        return {
            "success": success_count > 0,
            "message": f"Imported {success_count} skill(s)"
            + (f", {refused_count} refused" if refused_count else "")
            + (f", {skipped_count} skipped" if skipped_count else ""),
            "total_files": len(files),
            "success_count": success_count,
            "error_count": error_count,
            "refused_count": refused_count,
            "skipped_count": skipped_count,
            "results": results,
            "archives": archives,
            "limits": _skill_limits()
        }

    # =========================================================================
    # Conformance (dry run): the format's rules, nothing written
    # =========================================================================

    @router.post(
        "/conformance",
        response_model=SkillConformanceUploadReport,
        summary="Check skill zips against the Agent Skills format (dry run)",
        description="""
        The import's every check of the format, and nothing written: for each
        zip, the archive's diagnostics and each skill's (every rule broken:
        `rule`, `source` `agentskills` for the Agent Skills specification at
        the pinned revision or `brutor` for this product's limits and safety
        rules, `field`, `path`, `message`). A skill with no diagnostic is
        what an import would accept, except for what is not the format's to
        judge (a version that already exists, the tenant's quota).
        """,
    )
    def conformance_of_uploads(
        files: List[UploadFile] = File(..., description="One or more skill zip files"),
        admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.AGENT_SKILLS)),
        admin: AdminPrincipal = Depends(require_permission(Permission.AGENT_SKILL_CREATE)),
    ):
        _admin, tenant_id, _admin_type = admin_and_tenant
        inspections = []
        for filename, zip_bytes, refusal in _read_uploads(files, tenant_id):
            if refusal is not None:
                reason, error = refusal
                inspections.append(skill_archive.ArchiveInspection(
                    zip_filename=filename,
                    diagnostics=[Diagnostic(f"archive.{reason}", error, BRUTOR)],
                ))
                continue
            inspections.append(skill_archive.inspect_archive(zip_bytes, filename))
        return skill_report.uploads_report(inspections)

    @router.get(
        "/{skill_id}/conformance",
        response_model=SkillConformanceRowReport,
        summary="Check a stored skill version against the Agent Skills format (dry run)",
        description="""
        Every rule of the format the stored version breaks (its six fields,
        its body, its version and gateway settings, its files' paths and
        sizes, and whether its stored canonical SKILL.md is the rendering of
        its fields). Writes nothing. A version that does not conform cannot
        be validated, published or exported.
        """,
    )
    def conformance_of_skill(
        skill_id: str,
        db: Session = Depends(get_db),
        admin_and_tenant: tuple = Depends(require_tenant_resource_access(TenantResourceTypes.AGENT_SKILLS)),
        admin: AdminPrincipal = Depends(require_permission(Permission.AGENT_SKILL_READ)),
    ):
        _admin, tenant_id, _admin_type = admin_and_tenant
        skill = db.query(AgentSkill).filter(AgentSkill.id == skill_id, AgentSkill.tenant_id == tenant_id).first()
        if not skill:
            raise HTTPException(status_code=404, detail=f"Agent Skill {skill_id} not found")
        return skill_report.row_report(skill, agent_skill_paths.skill_files(db, skill.id))

    # Static paths must beat parameterized ones: /catalog and /search were
    # declared below /{skill_id} and therefore unreachable (matched as skill
    # ids). A stable sort fixes them and any future static sibling.
    router.routes.sort(key=lambda r: "{" in getattr(r, "path", ""))

    return router