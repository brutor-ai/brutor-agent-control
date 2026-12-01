# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Integration credentials: how partners post findings
(`app/services/integration_credentials.py`).

    GET    /v1/admin/integration-credentials
    POST   /v1/admin/integration-credentials                 create (a secret is shown once)
    POST   /v1/admin/integration-credentials/{id}/rotate     secret: the next secret, with an overlap
    POST   /v1/admin/integration-credentials/{id}/renew      oidc / mtls: review the binding
    POST   /v1/admin/integration-credentials/{id}/suspend    suspend at once (a reason is required)
    POST   /v1/admin/integration-credentials/{id}/reinstate  lift a suspension (a reason is required)
    DELETE /v1/admin/integration-credentials/{id}            revoke (the row stays)

Reading takes `integration_credentials:read`; everything else
`integration_credentials:manage`. Every change is in the admin audit trail,
never a secret.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy.orm import Session

from app.api.v1.models.admin.integration_credential import (
    CreateIntegrationCredential,
    IntegrationCredentialInfo,
    IntegrationCredentialIssued,
    IntegrationCredentialList,
    ReinstateIntegrationCredential,
    RenewIntegrationCredential,
    RotateIntegrationCredential,
    SuspendIntegrationCredential,
)
from app.constants.tenant import TenantResourceTypes
from app.core.admin_user.dependencies import require_permission, require_tenant_resource_access
from app.core.admin_user.permissions import Permission
from app.core.sync_bridge import block_on
from app.database import get_db
from app.database.models.integration_credential import IntegrationCredential
from app.services import admin_audit
from app.services import integration_credentials as credentials
from app.services.cache_invalidation import invalidate_proxy_cache
from app.services.integrations import abuse, clock

RESOURCE = "integration_credential"

#: The credentials list's page: its default and largest size.
PAGE_DEFAULT = 100
PAGE_MAX = 500

#: The cache-invalidation type of a credential change: the gateways' mTLS
#: listener drops the tenant's credential lookups (a revoked or renewed
#: credential is judged on its row from the next finding on).
INVALIDATION_INTEGRATION_CREDENTIAL = "integration_credential"


def _published(request: Request, row: IntegrationCredential, action: str) -> None:
    """Tell the gateways the credential changed (after the commit)."""
    block_on(invalidate_proxy_cache(request, INVALIDATION_INTEGRATION_CREDENTIAL, row.tenant_id, row.id, action))


def create_integration_credentials_router() -> APIRouter:
    router = APIRouter(prefix="/admin/integration-credentials", tags=["Partner integrations"])
    access = require_tenant_resource_access(TenantResourceTypes.IDENTITY_PROVIDERS)
    read = require_permission(Permission.INTEGRATION_CREDENTIALS_READ)
    manage = require_permission(Permission.INTEGRATION_CREDENTIALS_MANAGE)

    @router.get("", response_model=IntegrationCredentialList, summary="List integration credentials")
    def list_credentials(
        limit: int = Query(PAGE_DEFAULT, ge=1, le=PAGE_MAX, description="Credentials per page"),
        offset: int = Query(0, ge=0, description="Credentials to skip"),
        scope: tuple = Depends(access),
        _: Any = Depends(read),
        db: Session = Depends(get_db),
    ) -> IntegrationCredentialList:
        _admin, tenant_id, _type = scope
        now = clock.now()
        query = db.query(IntegrationCredential).filter(IntegrationCredential.tenant_id == tenant_id)
        rows = (
            query.order_by(IntegrationCredential.source_name, IntegrationCredential.name, IntegrationCredential.id)
            .offset(offset)
            .limit(limit)
            .all()
        )
        return IntegrationCredentialList(
            credentials=[IntegrationCredentialInfo(**credentials.view(r, now)) for r in rows],
            total=query.count(),
            limit=limit,
            offset=offset,
        )

    @router.post(
        "",
        response_model=IntegrationCredentialIssued,
        status_code=201,
        summary="Create an integration credential",
        description=(
            "Methods, in the order the console offers them: `oidc` (a partner's workload-identity token; "
            "recommended), `mtls` (a partner's X.509-SVID on the core's mTLS listener; recommended), `secret` "
            "(the fallback: a bearer secret of at most 90 days, shown in this answer only). The first "
            "credential naming a new `source_name` creates the source with the default trust policy (at most "
            "`warning`, no effect on health)."
        ),
    )
    def create_credential(
        body: CreateIntegrationCredential,
        request: Request,
        scope: tuple = Depends(access),
        _: Any = Depends(manage),
        db: Session = Depends(get_db),
    ) -> IntegrationCredentialIssued:
        admin, tenant_id, admin_type = scope
        issued = credentials.create(db, tenant_id, body.model_dump(exclude_unset=True), actor=admin.username)
        if issued.source_created:
            admin_audit.record(
                request, db, admin, admin_type,
                action="integration_source.create", resource_type="integration_source",
                before=None, after=issued.source, resource_id=issued.source.source_name, tenant_id=tenant_id,
            )
        admin_audit.record(
            request, db, admin, admin_type,
            action="integration_credential.create", resource_type=RESOURCE, before=None, after=issued.credential,
        )
        db.commit()
        _published(request, issued.credential, "create")
        return IntegrationCredentialIssued(**credentials.view(issued.credential), secret=issued.secret)

    @router.post(
        "/{credential_id}/rotate",
        response_model=IntegrationCredentialIssued,
        summary="Rotate a shared secret",
        description=(
            "The next secret, shown in this answer only. The replaced one stays valid for `overlap_hours` "
            "(1 to 168, default 24); the expiry counts from now (at most 90 days). A workload-identity or "
            "mTLS credential is renewed instead (409 `integration_credential_not_rotatable`)."
        ),
    )
    def rotate_credential(
        credential_id: str,
        request: Request,
        body: RotateIntegrationCredential = RotateIntegrationCredential(),
        scope: tuple = Depends(access),
        _: Any = Depends(manage),
        db: Session = Depends(get_db),
    ) -> IntegrationCredentialIssued:
        admin, tenant_id, admin_type = scope
        row = credentials.get(db, tenant_id, credential_id, lock=True)
        before = admin_audit.snapshot(row)
        secret = credentials.rotate(db, row, body.model_dump(exclude_unset=True))
        admin_audit.record(
            request, db, admin, admin_type,
            action="integration_credential.rotate", resource_type=RESOURCE, before=before, after=row,
        )
        db.commit()
        _published(request, row, "update")
        return IntegrationCredentialIssued(**credentials.view(row), secret=secret)

    @router.post(
        "/{credential_id}/renew",
        response_model=IntegrationCredentialInfo,
        summary="Renew a workload-identity or mTLS credential",
        description="The binding is reviewed: its expiry counts from now (at most 365 days).",
    )
    def renew_credential(
        credential_id: str,
        request: Request,
        body: RenewIntegrationCredential = RenewIntegrationCredential(),
        scope: tuple = Depends(access),
        _: Any = Depends(manage),
        db: Session = Depends(get_db),
    ) -> IntegrationCredentialInfo:
        admin, tenant_id, admin_type = scope
        row = credentials.get(db, tenant_id, credential_id, lock=True)
        before = admin_audit.snapshot(row)
        credentials.renew(db, row, body.model_dump(exclude_unset=True))
        admin_audit.record(
            request, db, admin, admin_type,
            action="integration_credential.renew", resource_type=RESOURCE, before=before, after=row,
        )
        db.commit()
        _published(request, row, "update")
        return IntegrationCredentialInfo(**credentials.view(row))

    @router.post(
        "/{credential_id}/suspend",
        response_model=IntegrationCredentialInfo,
        summary="Suspend an integration credential",
        description=(
            "An administrator's suspension (reason `administrator`): the credential authenticates nothing "
            "until it is reinstated; the row and its binding stay. The reason given is recorded in the audit "
            "entry. 409 `integration_credential_already_suspended` when it is suspended already (its first "
            "reason is kept), `integration_credential_not_active` when it is revoked or expired."
        ),
    )
    def suspend_credential(
        credential_id: str,
        body: SuspendIntegrationCredential,
        request: Request,
        scope: tuple = Depends(access),
        _: Any = Depends(manage),
        db: Session = Depends(get_db),
    ) -> IntegrationCredentialInfo:
        admin, tenant_id, admin_type = scope
        row = credentials.get(db, tenant_id, credential_id, lock=True)
        before = admin_audit.snapshot(row)
        credentials.suspend(db, row)
        admin_audit.record(
            request, db, admin, admin_type,
            action="integration_credential.suspend", resource_type=RESOURCE, before=before, after=row,
            details={"reason": body.reason, "suspended_reason": row.suspended_reason},
        )
        db.commit()
        _published(request, row, "update")
        return IntegrationCredentialInfo(**credentials.view(row))

    @router.post(
        "/{credential_id}/reinstate",
        response_model=IntegrationCredentialInfo,
        summary="Reinstate a suspended credential",
        description="Lifts a suspension; the reason is recorded in the audit entry.",
    )
    def reinstate_credential(
        credential_id: str,
        body: ReinstateIntegrationCredential,
        request: Request,
        scope: tuple = Depends(access),
        _: Any = Depends(manage),
        db: Session = Depends(get_db),
    ) -> IntegrationCredentialInfo:
        admin, tenant_id, admin_type = scope
        row = credentials.get(db, tenant_id, credential_id, lock=True)
        before = admin_audit.snapshot(row)
        credentials.reinstate(db, row, abuse.counters_of(request.app))
        admin_audit.record(
            request, db, admin, admin_type,
            action="integration_credential.reinstate", resource_type=RESOURCE, before=before, after=row,
            details={"reason": body.reason},
        )
        db.commit()
        _published(request, row, "update")
        return IntegrationCredentialInfo(**credentials.view(row))

    @router.delete("/{credential_id}", status_code=204, summary="Revoke an integration credential")
    def revoke_credential(
        credential_id: str,
        request: Request,
        scope: tuple = Depends(access),
        _: Any = Depends(manage),
        db: Session = Depends(get_db),
    ) -> None:
        admin, tenant_id, admin_type = scope
        row = credentials.get(db, tenant_id, credential_id, lock=True)
        before = admin_audit.snapshot(row)
        credentials.revoke(db, row, actor=admin.username)
        admin_audit.record(
            request, db, admin, admin_type,
            action="integration_credential.revoke", resource_type=RESOURCE, before=before, after=row,
        )
        db.commit()
        _published(request, row, "delete")

    return router


__all__ = ["create_integration_credentials_router"]
