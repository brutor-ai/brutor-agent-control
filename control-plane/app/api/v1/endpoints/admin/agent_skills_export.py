# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Agent Skill export: the version as a portable Agent Skills directory, zipped.

The layout, the bytes and the determinism are `agent_skill_format/bundle.py`'s:

    <name>/SKILL.md              the stored canonical SKILL.md, byte for byte
    <name>/<path>                every file at its stored path
    <name>/brutor.skill.yaml     the version's settings (version, disclosure
                                 mode, risk classes, egress allow-list, gateway)
                                 and its portable bundle digest

Headers: `X-Brutor-Bundle-Digest` (`sha256:<hex>`, the portable bundle
digest, `app/services/agent_skill_identity.py`) and, for a version that is
not a draft, `X-Brutor-Content-Hash` (its content hash). A fixed version
whose files do not give its stored bundle digest is refused (409
`skill_bundle_mismatch`). One on the block list is refused too (409
`skill_blocked`). A successful export is in the audit trail
(`agent_skill_export`).

SKILL.md has the specification's six fields and nothing else (no tenant, no
row id, no export time, no product key), so the bundle validates with the
reference validator `skills-ref` and installs into any host of the format;
the same version exports to the same bytes on every call. A version that
does not conform has no SKILL.md and is not exported (409
`skill_not_conforming`; its conformance report says why).
"""

from __future__ import annotations

import io

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import Response, StreamingResponse
from sqlalchemy import and_
from sqlalchemy.orm import Session

from app.api.v1.idempotency import IDEMPOTENT
from app.constants.tenant import TenantResourceTypes
from app.core.admin_user.dependencies import (
    require_permission,
    require_tenant_resource_access,
)
from app.core.admin_user.permissions import Permission
from app.core.logging_system import BrutorLogger
from app.core.refusal import Refusal
from app.database import get_db
from app.core.admin_user.admin_principal import AdminPrincipal
from app.database.models.agent_skill import AgentSkill
from app.services import admin_audit, agent_skill_block_list, agent_skill_paths
from app.services.agent_skill_use import EXPORT_ACTION
from app.services.agent_skill_format import bundle


def create_agent_skills_export_router(logger: BrutorLogger) -> APIRouter:
    router = APIRouter(
        prefix="/admin/agent-skills",
        tags=["Agent Skills Admin"],
    )

    # Safe to repeat (`app/api/v1/idempotency.py`): the export changes
    # nothing of the skill, and the same version exports to the same bytes.
    # Each successful one leaves a record in the audit trail, a repeated one
    # too: each is a copy that left. A client that the export limit (`admin_export`) answers with 429 waits
    # for `Retry-After` and asks again, as it does for a `GET` export.
    @router.post(
        "/{skill_id}/export",
        summary="Download skill as portable SKILL.md ZIP bundle",
        openapi_extra=IDEMPOTENT,
        response_class=Response,
        responses={
            200: {
                "content": {"application/zip": {}},
                "description": "ZIP archive containing SKILL.md + sibling files",
            }
        },
    )
    def export_skill(
        skill_id: str,
        request: Request,
        db: Session = Depends(get_db),
        admin_and_tenant: tuple = Depends(
            require_tenant_resource_access(TenantResourceTypes.AGENT_SKILLS)
        ),
        admin: AdminPrincipal = Depends(
            require_permission(Permission.AGENT_SKILL_READ)
        ),
    ):
        admin_row, tenant_id, admin_type = admin_and_tenant
        skill = (
            db.query(AgentSkill)
            .filter(
                and_(AgentSkill.id == skill_id, AgentSkill.tenant_id == tenant_id)
            )
            .first()
        )
        if not skill:
            raise HTTPException(status_code=404, detail="agent skill not found")

        agent_skill_block_list.refuse_if_blocked(db, skill, "exported")
        files = [(path, content, encoding) for path, content, encoding, _size in
                 agent_skill_paths.skill_files(db, skill_id)]
        try:
            entries = bundle.skill_entries(skill, files, with_settings=True)
        except bundle.ExportRefused as refused:
            raise Refusal(409, refused.reason, str(refused))
        bundle_digest = bundle.entries_bundle_digest(entries)
        zip_bytes = bundle.build_zip(entries)

        admin_audit.record(
            request, db, admin_row, admin_type, action=EXPORT_ACTION,
            resource_type=TenantResourceTypes.AGENT_SKILLS.value, resource_id=skill.id, tenant_id=tenant_id,
            details={"skill_name": skill.name, "version": skill.version, "status": skill.status.value,
                     "content_hash": skill.content_hash, "bundle_digest": bundle_digest})
        logger.info(
            "agent_skill exported",
            context={
                "skill_id": skill.id,
                "skill_name": skill.name,
                "version": skill.version,
                "tenant_id": tenant_id,
                "bundle_digest": bundle_digest,
                "content_hash": skill.content_hash,
                "admin_id": admin_row.id,
            },
        )

        filename = f"{skill.name}-{skill.version}.zip"
        return StreamingResponse(
            io.BytesIO(zip_bytes),
            media_type="application/zip",
            headers={
                "Content-Disposition": f'attachment; filename="{filename}"',
                "X-Brutor-Bundle-Digest": bundle_digest,
                **({"X-Brutor-Content-Hash": skill.content_hash} if skill.content_hash else {}),
            },
        )

    return router
