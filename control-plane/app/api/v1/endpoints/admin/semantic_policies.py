# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Semantic Governance Policy admin API — `/v1/admin/semantic-policies/*`.

CRUD over `semantic_policies` + resource-group binding (the writes are
`app/services/semantic_policies.py`, shared with configuration as code).
The Rust runtime loads
these and evaluates each governed request against the NL constraint via an LLM
judge (shadow → enforce). Read → SEMANTIC_POLICY_READ; write → _WRITE.
"""

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy.orm import Session

from app.api.v1.models.admin.semantic_policy import (
    SemanticPolicyCreateRequest,
    SemanticPolicyListResponse,
    SemanticPolicyResponse,
    SemanticPolicyUpdateRequest,
)
from app.core.admin_user.dependencies import get_current_admin, require_permission
from app.core.admin_user.permissions import Permission
from app.core.logging_system import BrutorLogger
from app.database import get_db
from app.services import semantic_policies
from app.database.models.semantic_policy import SemanticPolicy


# One tenant-scoping rule for every admin route — see
# app/core/admin_user/dependencies.py::resolve_tenant_id. This was a
# five-line copy in twenty-five modules and had already drifted into two
# behaviours; the shared one refuses a mismatched ?tenant_id= rather than
# silently answering about a different tenant.
from app.core.admin_user.dependencies import resolve_tenant_id as _resolve_tenant_id


def create_semantic_policies_router(logger: BrutorLogger) -> APIRouter:
    router = APIRouter(prefix="/admin/semantic-policies", tags=["Semantic Policies"])

    def _policy_or_404(db: Session, tid: str, pid: str) -> SemanticPolicy:
        p = semantic_policies.find(db, tid, pid)
        if p is None:
            raise HTTPException(status_code=404, detail="Semantic policy not found")
        return p

    @router.get("", response_model=SemanticPolicyListResponse, summary="List semantic policies")
    def list_policies(
        tenant_id: Optional[str] = Query(None),
        mode: Optional[str] = Query(None),
        enabled: Optional[bool] = Query(None),
        q: Optional[str] = Query(None),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _perm=Depends(require_permission(Permission.SEMANTIC_POLICY_READ)),
    ) -> SemanticPolicyListResponse:
        admin, admin_type = admin_and_type
        tid = _resolve_tenant_id(admin, admin_type, tenant_id)
        query = db.query(SemanticPolicy).filter(SemanticPolicy.tenant_id == tid)
        if mode:
            query = query.filter(SemanticPolicy.mode == mode)
        if enabled is not None:
            query = query.filter(SemanticPolicy.enabled == enabled)
        if q:
            query = query.filter(SemanticPolicy.name.ilike(f"%{q}%"))
        rows = query.order_by(SemanticPolicy.created_at.desc()).all()
        return SemanticPolicyListResponse(
            policies=[SemanticPolicyResponse(**r.to_dict()) for r in rows], total=len(rows),
        )

    @router.post("", response_model=SemanticPolicyResponse, status_code=201,
                 summary="Create a semantic policy")
    def create_policy(
        body: SemanticPolicyCreateRequest,
        request: Request,
        tenant_id: Optional[str] = Query(None),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _perm=Depends(require_permission(Permission.SEMANTIC_POLICY_WRITE)),
    ) -> SemanticPolicyResponse:
        admin, admin_type = admin_and_type
        tid = _resolve_tenant_id(admin, admin_type, tenant_id)
        row = semantic_policies.create(request, db, admin, admin_type, tid, body, logger)
        db.commit()
        return SemanticPolicyResponse(**row.to_dict())

    @router.get("/{policy_id}", response_model=SemanticPolicyResponse,
                summary="Semantic policy detail")
    def get_policy(
        policy_id: str,
        tenant_id: Optional[str] = Query(None),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _perm=Depends(require_permission(Permission.SEMANTIC_POLICY_READ)),
    ) -> SemanticPolicyResponse:
        admin, admin_type = admin_and_type
        tid = _resolve_tenant_id(admin, admin_type, tenant_id)
        return SemanticPolicyResponse(**_policy_or_404(db, tid, policy_id).to_dict())

    @router.patch("/{policy_id}", response_model=SemanticPolicyResponse,
                  summary="Update a semantic policy")
    def update_policy(
        policy_id: str,
        body: SemanticPolicyUpdateRequest,
        request: Request,
        tenant_id: Optional[str] = Query(None),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _perm=Depends(require_permission(Permission.SEMANTIC_POLICY_WRITE)),
    ) -> SemanticPolicyResponse:
        admin, admin_type = admin_and_type
        tid = _resolve_tenant_id(admin, admin_type, tenant_id)
        row = _policy_or_404(db, tid, policy_id)
        semantic_policies.update(request, db, admin, admin_type, tid, row, body, logger)
        db.commit()
        return SemanticPolicyResponse(**row.to_dict())

    @router.delete("/{policy_id}", status_code=204, summary="Delete a semantic policy")
    def delete_policy(
        policy_id: str,
        request: Request,
        tenant_id: Optional[str] = Query(None),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _perm=Depends(require_permission(Permission.SEMANTIC_POLICY_WRITE)),
    ):
        admin, admin_type = admin_and_type
        tid = _resolve_tenant_id(admin, admin_type, tenant_id)
        row = _policy_or_404(db, tid, policy_id)
        semantic_policies.delete(request, db, admin, admin_type, tid, row, logger)
        db.commit()

    return router
