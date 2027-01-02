# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
An administrator's side of dynamic client registration (`dcr.py`).

    GET    /v1/admin/idps/{idp_id}/dcr                                 the mode and the tokens
    PUT    /v1/admin/idps/{idp_id}/dcr                                 set the mode
    POST   /v1/admin/idps/{idp_id}/dcr/initial-access-tokens           issue a token (shown once)
    DELETE /v1/admin/idps/{idp_id}/dcr/initial-access-tokens/{token_id}  revoke one

Reading takes `idp:server:read`, changing `idp:server:update`. Every change
is in the audit trail; a token never is, only its id and label.
"""

from __future__ import annotations

import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, List, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import ConfigDict, Field
from app.core.model_base import BrutorModel
from sqlalchemy.orm import Session

from app.api.v1.endpoints.auth.dcr import sha256_hex
from app.constants.tenant import TenantResourceTypes
from app.core.admin_user.dependencies import require_permission, require_tenant_resource_access
from app.core.admin_user.permissions import Permission
from app.database import get_db
from app.database.models.dcr import DCR_MODES, DcrInitialAccessToken
from app.database.models.idp_server import IdPServer
from app.services import admin_audit
from app.services.tenant import address

DcrMode = Literal["disabled", "initial_access_token", "open"]
assert set(DcrMode.__args__) == set(DCR_MODES)  # type: ignore[attr-defined]

MAX_TOKEN_HOURS = 30 * 24
MAX_TOKEN_USES = 1000


class InitialAccessTokenInfo(BrutorModel):
    id: str
    idp_id: str
    label: str
    max_uses: int
    uses: int
    created_by: str
    created_at: str | None
    expires_at: str | None
    revoked_at: str | None
    last_used_at: str | None
    state: Literal["active", "expired", "used_up", "revoked"]


class DcrSettings(BrutorModel):
    idp_id: str
    dcr_mode: DcrMode = Field(..., description="disabled | initial_access_token | open")
    registration_endpoint: str = Field(..., description="Where clients register against this provider")


class InitialAccessTokenPage(BrutorModel):
    """One page of a provider's initial access tokens, newest first."""

    tokens: List[InitialAccessTokenInfo]
    total: int = Field(..., description="Every initial access token of the provider, not only this page's")
    limit: int
    offset: int


#: The token list's page: its default and largest size.
TOKEN_PAGE_DEFAULT = 100
TOKEN_PAGE_MAX = 500


class DcrSettingsUpdate(BrutorModel):
    model_config = ConfigDict(extra="forbid")
    dcr_mode: DcrMode


class IssueInitialAccessToken(BrutorModel):
    model_config = ConfigDict(extra="forbid")
    label: str = Field(..., min_length=1, max_length=255, description="What the token is for")
    expires_in_hours: int = Field(24, ge=1, le=MAX_TOKEN_HOURS, description="How long it is good for")
    max_uses: int = Field(1, ge=1, le=MAX_TOKEN_USES, description="How many clients it may register")


class IssuedInitialAccessToken(InitialAccessTokenInfo):
    token: str = Field(..., description="The token: shown this once, never stored")


def create_dcr_admin_router() -> APIRouter:
    router = APIRouter(prefix="/admin/idps/{idp_id}/dcr", tags=["Identity Providers"])
    access = require_tenant_resource_access(TenantResourceTypes.IDENTITY_PROVIDERS)

    def idp_of(db: Session, tenant_id: str, idp_id: str) -> IdPServer:
        idp = db.query(IdPServer).filter(IdPServer.id == idp_id, IdPServer.tenant_id == tenant_id).first()
        if idp is None:
            raise HTTPException(404, f"Identity provider '{idp_id}' not found")
        return idp

    def settings(request: Request, db: Session, idp: IdPServer) -> DcrSettings:
        """The provider's mode and endpoint; its tokens are their own paged
        list (`GET .../initial-access-tokens`)."""
        own = address.public_url(idp.tenant_id, address.CONSOLE, db)
        base = f"{own}/v1/auth/dcr/{address.SELF}" if own else (
            str(request.base_url).rstrip("/") + f"/v1/auth/dcr/{idp.tenant_id}")
        endpoint = f"{base}/{idp.id}/register"
        return DcrSettings(idp_id=idp.id, dcr_mode=idp.dcr_mode, registration_endpoint=endpoint)

    @router.get("", response_model=DcrSettings, summary="Dynamic client registration of an identity provider")
    def get_dcr(
        request: Request,
        idp_id: str,
        scope: tuple = Depends(access),
        _: Any = Depends(require_permission(Permission.IDP_SERVER_READ)),
        db: Session = Depends(get_db),
    ) -> DcrSettings:
        _admin, tenant_id, _type = scope
        return settings(request, db, idp_of(db, tenant_id, idp_id))

    @router.put(
        "",
        response_model=DcrSettings,
        summary="Set who may register clients against an identity provider",
        description=(
            "`disabled`: nobody (the default). `initial_access_token`: a client presenting an initial "
            "access token issued here. `open`: anyone, under the endpoint's rate limits and the tenant's quota."
        ),
    )
    def set_dcr(
        request: Request,
        idp_id: str,
        body: DcrSettingsUpdate,
        scope: tuple = Depends(access),
        _: Any = Depends(require_permission(Permission.IDP_SERVER_UPDATE)),
        db: Session = Depends(get_db),
    ) -> DcrSettings:
        admin, tenant_id, admin_type = scope
        idp = idp_of(db, tenant_id, idp_id)
        before = admin_audit.snapshot(idp)
        idp.dcr_mode = body.dcr_mode
        admin_audit.record(
            request, db, admin, admin_type,
            action="idp_dcr_mode_set", resource_type="idp_server", before=before, after=idp,
        )
        db.commit()
        return settings(request, db, idp)

    @router.get(
        "/initial-access-tokens",
        response_model=InitialAccessTokenPage,
        summary="The provider's initial access tokens, newest first",
    )
    def list_tokens(
        idp_id: str,
        limit: int = Query(TOKEN_PAGE_DEFAULT, ge=1, le=TOKEN_PAGE_MAX, description="Tokens per page"),
        offset: int = Query(0, ge=0, description="Tokens to skip"),
        scope: tuple = Depends(access),
        _: Any = Depends(require_permission(Permission.IDP_SERVER_READ)),
        db: Session = Depends(get_db),
    ) -> InitialAccessTokenPage:
        _admin, tenant_id, _type = scope
        idp = idp_of(db, tenant_id, idp_id)
        query = db.query(DcrInitialAccessToken).filter(
            DcrInitialAccessToken.tenant_id == idp.tenant_id, DcrInitialAccessToken.idp_id == idp.id
        )
        rows = (
            query.order_by(DcrInitialAccessToken.created_at.desc(), DcrInitialAccessToken.id)
            .offset(offset)
            .limit(limit)
            .all()
        )
        return InitialAccessTokenPage(
            tokens=[InitialAccessTokenInfo(**t.to_dict()) for t in rows], total=query.count(), limit=limit, offset=offset
        )

    @router.post(
        "/initial-access-tokens",
        response_model=IssuedInitialAccessToken,
        status_code=201,
        summary="Issue an initial access token for dynamic client registration",
        description="The token is in this answer only; it is stored as a SHA-256.",
    )
    def issue_token(
        request: Request,
        idp_id: str,
        body: IssueInitialAccessToken,
        scope: tuple = Depends(access),
        _: Any = Depends(require_permission(Permission.IDP_SERVER_UPDATE)),
        db: Session = Depends(get_db),
    ) -> IssuedInitialAccessToken:
        admin, tenant_id, admin_type = scope
        idp = idp_of(db, tenant_id, idp_id)
        token = "bdcr_" + secrets.token_urlsafe(32)
        now = datetime.now(timezone.utc)
        row = DcrInitialAccessToken(
            id=str(uuid.uuid4()),
            tenant_id=tenant_id,
            idp_id=idp.id,
            label=body.label,
            token_sha256=sha256_hex(token),
            max_uses=body.max_uses,
            uses=0,
            created_by=admin.username,
            created_at=now,
            expires_at=now + timedelta(hours=body.expires_in_hours),
        )
        db.add(row)
        admin_audit.record(
            request, db, admin, admin_type,
            action="idp_dcr_token_issued", resource_type="dcr_initial_access_token",
            before=None, after=row, tenant_id=tenant_id,
            details={"expires_in_hours": body.expires_in_hours},
        )
        db.commit()
        return IssuedInitialAccessToken(**row.to_dict(), token=token)

    @router.delete(
        "/initial-access-tokens/{token_id}",
        response_model=InitialAccessTokenInfo,
        summary="Revoke an initial access token",
    )
    def revoke_token(
        request: Request,
        idp_id: str,
        token_id: str,
        scope: tuple = Depends(access),
        _: Any = Depends(require_permission(Permission.IDP_SERVER_UPDATE)),
        db: Session = Depends(get_db),
    ) -> InitialAccessTokenInfo:
        admin, tenant_id, admin_type = scope
        idp = idp_of(db, tenant_id, idp_id)
        row = (
            db.query(DcrInitialAccessToken)
            .filter(
                DcrInitialAccessToken.id == token_id,
                DcrInitialAccessToken.tenant_id == tenant_id,
                DcrInitialAccessToken.idp_id == idp.id,
            )
            .first()
        )
        if row is None:
            raise HTTPException(404, f"Initial access token '{token_id}' not found")
        if row.revoked_at is None:
            before = admin_audit.snapshot(row)
            row.revoked_at = datetime.now(timezone.utc)
            admin_audit.record(
                request, db, admin, admin_type,
                action="idp_dcr_token_revoked", resource_type="dcr_initial_access_token",
                before=before, after=row, tenant_id=tenant_id,
            )
            db.commit()
        return InitialAccessTokenInfo(**row.to_dict())

    return router
