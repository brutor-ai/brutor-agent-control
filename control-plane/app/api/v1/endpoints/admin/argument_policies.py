# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Argument Policies Admin Endpoints

Multi-tenant CRUD for AST-aware argument policies. Defined once
in Governance, assigned many-to-many to Resource Groups.

The proxy reads these rows via the same cluster cache propagation
plumbing as guardrails — admin writes here trigger an
`invalidate_proxy_cache` notification so the Rust runtime picks
up the change without restart.

The writes are `app/services/argument_policies.py`, shared with
configuration as code (`/v1/admin/config`), which is also how policies are
kept in files: there is no YAML import or export of its own.
"""

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy.orm import Session

from app.api.v1.models.admin.argument_policy import (
    ArgumentPolicyCreateRequest,
    ArgumentPolicyGroupAssociationRequest,
    ArgumentPolicyListResponse,
    ArgumentPolicyResponse,
    ArgumentPolicyUpdateRequest,
    severities_by_surface,
)
from app.constants.tenant import TenantResourceTypes
from app.core.admin_user.dependencies import (
    get_audit_logger,
    require_permission,
    require_tenant_resource_access,
)
from app.core.admin_user.permissions import Permission
from app.core.admin_user.services.audit_logger import UnifiedAdminAuditLogger
from app.core.logging_system import BrutorLogger
from app.database import get_db
from app.core.admin_user.admin_principal import AdminPrincipal
from app.database.models.argument_policy import ArgumentPolicy
from app.services import argument_policies


def _to_response(policy: ArgumentPolicy) -> ArgumentPolicyResponse:
    return ArgumentPolicyResponse(**policy.to_dict())


def _policy_or_404(db: Session, tenant_id: str, policy_id: str) -> ArgumentPolicy:
    policy = argument_policies.find(db, tenant_id, policy_id)
    if not policy:
        raise HTTPException(404, f"Argument policy {policy_id} not found")
    return policy


def create_argument_policies_router(logger: BrutorLogger) -> APIRouter:
    router = APIRouter(prefix="/admin/argument-policies", tags=["Argument Policies"])

    # =====================================================================
    # LIST
    # =====================================================================

    @router.get(
        "",
        response_model=ArgumentPolicyListResponse,
        summary="List argument policies for the current tenant",
    )
    def list_policies(
        request: Request,
        surface: Optional[str] = Query(
            None,
            description="Filter by surface (llm_output_tool_calls|mcp_input|skill_input)",
        ),
        analyzer: Optional[str] = Query(None, description="Filter by analyzer"),
        admin_and_tenant: tuple = Depends(
            require_tenant_resource_access(TenantResourceTypes.ARGUMENT_POLICIES)
        ),
        db: Session = Depends(get_db),
        admin: AdminPrincipal = Depends(
            require_permission(Permission.ARGUMENT_POLICY_READ)
        ),
    ):
        _admin, tenant_id, _admin_type = admin_and_tenant
        q = db.query(ArgumentPolicy).filter(ArgumentPolicy.tenant_id == tenant_id)
        if surface:
            q = q.filter(ArgumentPolicy.surface == surface)
        if analyzer:
            q = q.filter(ArgumentPolicy.analyzer == analyzer)
        rows = q.order_by(ArgumentPolicy.name.asc()).all()
        return ArgumentPolicyListResponse(
            policies=[_to_response(p) for p in rows],
            total=len(rows),
            # Every surface there is, an extension's among them: a stored
            # policy may be on any of them.
            severities_by_surface=severities_by_surface(),
        )

    # =====================================================================
    # GET ONE
    # =====================================================================

    @router.get(
        "/{policy_id}",
        response_model=ArgumentPolicyResponse,
        summary="Get one argument policy",
    )
    def get_policy(
        policy_id: str,
        request: Request,
        admin_and_tenant: tuple = Depends(
            require_tenant_resource_access(TenantResourceTypes.ARGUMENT_POLICIES)
        ),
        db: Session = Depends(get_db),
        admin: AdminPrincipal = Depends(
            require_permission(Permission.ARGUMENT_POLICY_READ)
        ),
    ):
        _admin, tenant_id, _admin_type = admin_and_tenant
        policy = _policy_or_404(db, tenant_id, policy_id)
        return _to_response(policy)

    # =====================================================================
    # CREATE
    # =====================================================================

    @router.post(
        "",
        response_model=ArgumentPolicyResponse,
        status_code=201,
        summary="Create an argument policy",
    )
    def create_policy(
        body: ArgumentPolicyCreateRequest,
        request: Request,
        admin_and_tenant: tuple = Depends(
            require_tenant_resource_access(TenantResourceTypes.ARGUMENT_POLICIES)
        ),
        db: Session = Depends(get_db),
        admin: AdminPrincipal = Depends(
            require_permission(Permission.ARGUMENT_POLICY_CREATE)
        ),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger),
    ):
        admin_obj, tenant_id, admin_type = admin_and_tenant
        policy = argument_policies.create(request, db, admin_obj, admin_type, tenant_id, body, audit)
        return _to_response(policy)

    # =====================================================================
    # UPDATE
    # =====================================================================

    @router.patch(
        "/{policy_id}",
        response_model=ArgumentPolicyResponse,
        summary="Update an argument policy",
    )
    def update_policy(
        policy_id: str,
        body: ArgumentPolicyUpdateRequest,
        request: Request,
        admin_and_tenant: tuple = Depends(
            require_tenant_resource_access(TenantResourceTypes.ARGUMENT_POLICIES)
        ),
        db: Session = Depends(get_db),
        admin: AdminPrincipal = Depends(
            require_permission(Permission.ARGUMENT_POLICY_UPDATE)
        ),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger),
    ):
        admin_obj, tenant_id, admin_type = admin_and_tenant
        policy = _policy_or_404(db, tenant_id, policy_id)
        argument_policies.update(request, db, admin_obj, admin_type, tenant_id, policy, body, audit)
        return _to_response(policy)

    # =====================================================================
    # DELETE
    # =====================================================================

    @router.delete(
        "/{policy_id}",
        status_code=204,
        summary="Delete an argument policy",
    )
    def delete_policy(
        policy_id: str,
        request: Request,
        admin_and_tenant: tuple = Depends(
            require_tenant_resource_access(TenantResourceTypes.ARGUMENT_POLICIES)
        ),
        db: Session = Depends(get_db),
        admin: AdminPrincipal = Depends(
            require_permission(Permission.ARGUMENT_POLICY_DELETE)
        ),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger),
    ):
        admin_obj, tenant_id, admin_type = admin_and_tenant
        policy = _policy_or_404(db, tenant_id, policy_id)
        argument_policies.delete(request, db, admin_obj, admin_type, tenant_id, policy, audit)

    # =====================================================================
    # SET GROUP ASSIGNMENTS
    # =====================================================================

    @router.patch(
        "/{policy_id}/groups",
        response_model=ArgumentPolicyResponse,
        summary="Replace resource group assignments for a policy",
    )
    def set_groups(
        policy_id: str,
        body: ArgumentPolicyGroupAssociationRequest,
        request: Request,
        admin_and_tenant: tuple = Depends(
            require_tenant_resource_access(TenantResourceTypes.ARGUMENT_POLICIES)
        ),
        db: Session = Depends(get_db),
        admin: AdminPrincipal = Depends(
            require_permission(Permission.ARGUMENT_POLICY_UPDATE)
        ),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger),
    ):
        admin_obj, tenant_id, admin_type = admin_and_tenant
        policy = _policy_or_404(db, tenant_id, policy_id)
        argument_policies.set_groups(
            request, db, admin_obj, admin_type, tenant_id, policy, body.group_ids, body.revision, audit
        )
        return _to_response(policy)


    return router
