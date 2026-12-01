# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Integration sources: each partner and the trust policy of its findings
(`app/services/integrations/source_policy.py`).

    GET   /v1/admin/integration-sources
    PATCH /v1/admin/integration-sources/{source_name}

A source is created by the first credential naming it, with the default
policy, and goes only with its tenant. Reading takes
`integration_credentials:read`, a change `integration_credentials:manage`;
a change is audited with the before and after values and names any widening
(a highest severity of `critical`, an effect on health).
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy.orm import Session

from app.api.v1.models.admin.integration_source import (
    IntegrationSourceChange,
    IntegrationSourceInfo,
    IntegrationSourceList,
)
from app.constants.tenant import TenantResourceTypes
from app.core.admin_user.dependencies import require_permission, require_tenant_resource_access
from app.core.admin_user.permissions import Permission
from app.core.refusal import Refusal
from app.database import get_db
from app.database.models.integration_source import IntegrationSource
from app.services import admin_audit
from app.services import integration_credentials as credentials
from app.services.integrations import abuse, source_policy

#: The sources list's page: its default and largest size.
PAGE_DEFAULT = 100
PAGE_MAX = 500


def create_integration_sources_router() -> APIRouter:
    router = APIRouter(prefix="/admin/integration-sources", tags=["Partner integrations"])
    access = require_tenant_resource_access(TenantResourceTypes.IDENTITY_PROVIDERS)
    read = require_permission(Permission.INTEGRATION_CREDENTIALS_READ)
    manage = require_permission(Permission.INTEGRATION_CREDENTIALS_MANAGE)

    def info(db: Session, request: Request, tenant_id: str, rows) -> list:
        counts = credentials.source_counts(db, tenant_id, rows, abuse.counters_of(request.app))
        return [IntegrationSourceInfo(**source_policy.view(r, counts[r.source_name])) for r in rows]

    @router.get("", response_model=IntegrationSourceList, summary="List integration sources and their trust policy")
    def list_sources(
        request: Request,
        limit: int = Query(PAGE_DEFAULT, ge=1, le=PAGE_MAX, description="Sources per page"),
        offset: int = Query(0, ge=0, description="Sources to skip"),
        scope: tuple = Depends(access),
        _: Any = Depends(read),
        db: Session = Depends(get_db),
    ) -> IntegrationSourceList:
        _admin, tenant_id, _type = scope
        query = db.query(IntegrationSource).filter(IntegrationSource.tenant_id == tenant_id)
        rows = query.order_by(IntegrationSource.source_name).offset(offset).limit(limit).all()
        return IntegrationSourceList(
            sources=info(db, request, tenant_id, rows), total=query.count(), limit=limit, offset=offset
        )

    @router.patch(
        "/{source_name}",
        response_model=IntegrationSourceInfo,
        summary="Change a source's trust policy",
        description=(
            "Any of the members, checked in the order given (422 `integration_source_policy_invalid` names "
            "the first wrong one). Changing `affects_health` re-stamps the source's open Inbox items at once."
        ),
    )
    def change_source(
        source_name: str,
        request: Request,
        body: IntegrationSourceChange,
        scope: tuple = Depends(access),
        _: Any = Depends(manage),
        db: Session = Depends(get_db),
    ) -> IntegrationSourceInfo:
        admin, tenant_id, admin_type = scope
        change = body.model_dump(exclude_unset=True)
        row = (
            db.query(IntegrationSource)
            .filter(IntegrationSource.tenant_id == tenant_id, IntegrationSource.source_name == source_name)
            .with_for_update()
            .first()
        )
        if row is None:
            raise Refusal(404, "integration_source_not_found", f"No integration source '{source_name}'.")
        before = admin_audit.snapshot(row)
        restamped = source_policy.apply_change(db, row, change, actor=admin.username)
        admin_audit.record(
            request, db, admin, admin_type,
            action="integration_source.update", resource_type="integration_source",
            before=before, after=row, resource_id=row.source_name, tenant_id=tenant_id,
            details={
                "widened": source_policy.widenings(before, admin_audit.snapshot(row)),
                "items_restamped": restamped,
            },
        )
        db.commit()
        return info(db, request, tenant_id, [row])[0]

    return router


__all__ = ["create_integration_sources_router"]
