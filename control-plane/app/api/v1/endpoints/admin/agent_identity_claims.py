# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The Control Plane's own check of a set of pinned claims:
`POST /v1/admin/agent-identities/required-claims/check`.

The Admin Console asks it while an administrator edits an agent identity's
pinned claims, and shows its answer beside the rows. It runs the very
checks a create or update runs (`workload_presets.check_required_claims`,
and, for an issuer, the claims its workload preset needs pinned), so the
console holds no rule of its own: it never refuses what a save accepts, and
never accepts what a save refuses. Nothing is stored. A save is judged by
the same checks again.

Mounted under the agent identities router (`agent_identities.py`).
"""

from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.api.v1.models.admin.agent_identity import (
    RequiredClaimProblem,
    RequiredClaimsCheckRequest,
    RequiredClaimsCheckResponse,
)
from app.core.admin_user.dependencies import get_current_admin, require_permission, resolve_tenant_id
from app.core.admin_user.permissions import Permission
from app.core.refusal import Refusal
from app.database import get_db
from app.database.models.idp_server import IdPServer
from app.services import workload_presets


def create_agent_identity_claims_router() -> APIRouter:
    """The check's route, without a prefix: `create_agent_identities_router` mounts it."""
    router = APIRouter()

    @router.post(
        "/required-claims/check",
        response_model=RequiredClaimsCheckResponse,
        summary="Check a set of pinned claims",
        description=(
            "What a create or update of an agent identity would say of these `required_claims`: "
            "each problem with the claim set (`problems`, the checks of a save), and, when "
            "`idp_server_id` names a workload issuer, what its preset needs pinned and the claims "
            "do not (`preset_problem`). `valid` is true when a save would accept them. Nothing is "
            "stored; 404 for an issuer the tenant does not have."
        ),
    )
    def check_required_claims(
        body: RequiredClaimsCheckRequest,
        tenant_id: Optional[str] = Query(None),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _perm=Depends(require_permission(Permission.AGENT_IDENTITY_READ)),
    ) -> RequiredClaimsCheckResponse:
        admin, admin_type = admin_and_type
        tid = resolve_tenant_id(admin, admin_type, tenant_id)
        problems = []
        try:
            workload_presets.check_required_claims(body.required_claims)
        except workload_presets.RequiredClaimsInvalid as refused:
            problems = [RequiredClaimProblem(**p) for p in refused.problems]
        preset_problem = None
        if body.idp_server_id is not None:
            idp = db.query(IdPServer).filter(IdPServer.id == body.idp_server_id, IdPServer.tenant_id == tid).first()
            if idp is None:
                raise Refusal(
                    404,
                    "idp_not_found",
                    f"Identity provider '{body.idp_server_id}' not found",
                    idp_server_id=body.idp_server_id,
                )
            if not problems:
                columns = {column.name: getattr(idp, column.name) for column in IdPServer.__table__.columns}
                missing = workload_presets.claims_missing(columns, body.required_claims)
                if missing:
                    preset_problem = "required_claims must pin " + " and ".join(missing)
        return RequiredClaimsCheckResponse(
            valid=not problems and preset_problem is None,
            problems=problems,
            preset_problem=preset_problem,
        )

    return router
