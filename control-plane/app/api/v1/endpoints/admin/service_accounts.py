# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Service accounts and their admin API tokens
(`app/database/models/service_account.py`).

    GET    /v1/admin/service-accounts
    POST   /v1/admin/service-accounts
    GET    /v1/admin/service-accounts/{id}
    PATCH  /v1/admin/service-accounts/{id}
    DELETE /v1/admin/service-accounts/{id}
    POST   /v1/admin/service-accounts/{id}/tokens               issue a token (shown once)
    DELETE /v1/admin/service-accounts/{id}/tokens/{token_id}    revoke one

Reading takes `service_account:read`; everything else
`service_account:manage`, which a service account itself never holds.

An administrator grants an account only permissions they hold themselves,
and never one that manages administrators, roles, second factors or service
accounts (`NOT_GRANTABLE`). A token expires within `MAX_TOKEN_DAYS` days and
may narrow the account's permissions. Deactivating an account stops all its
tokens at once; deleting it deletes them. Every change is in the audit trail;
a token never is, only its id and its first characters.
"""

from __future__ import annotations

import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import ConfigDict, Field
from app.core.model_base import BrutorModel
from sqlalchemy.orm import Session

from app.api.v1.pagination import OffsetPage, offset_pagination
from app.composition.permissions import PERMISSIONS
from app.constants.tenant import TenantResourceTypes
from app.core.admin_user.dependencies import require_permission, require_tenant_resource_access
from app.core.admin_user.permissions import Permission
from app.core.admin_user.service_account_principal import NOT_GRANTABLE, sha256_hex
from app.core.refusal import Refusal
from app.database import get_db
from app.database.models.service_account import MAX_TOKEN_DAYS, TOKEN_PREFIX, ServiceAccount, ServiceAccountToken
from app.database.names import same_name
from app.middleware import rate_limit
from app.services import admin_audit


class ServiceAccountInfo(BrutorModel):
    id: str
    tenant_id: str
    name: str
    description: Optional[str]
    permissions: List[str]
    is_active: bool
    created_by: str
    created_at: Optional[str]
    updated_at: Optional[str]
    last_used_at: Optional[str]


class TokenInfo(BrutorModel):
    id: str
    service_account_id: str
    name: str
    token_prefix: str
    permissions: Optional[List[str]]
    expires_at: Optional[str]
    created_by: str
    created_at: Optional[str]
    last_used_at: Optional[str]
    last_used_ip: Optional[str]
    revoked_at: Optional[str]
    revoked_by: Optional[str]
    state: str


class TokenPage(OffsetPage):
    """One page of an account's tokens, newest first."""

    tokens: List[TokenInfo]


class ServiceAccountList(OffsetPage):
    """One page of the tenant's service accounts, by name."""

    service_accounts: List[ServiceAccountInfo]
    not_grantable: List[str] = Field(..., description="Permissions no service account can hold")


#: The account and token lists' page: its default and largest size.
PAGE_DEFAULT = 100
PAGE_MAX = 500


class CreateServiceAccount(BrutorModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(..., min_length=3, max_length=100, pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
    description: Optional[str] = Field(None, max_length=2000)
    permissions: List[str] = Field(..., min_length=1, max_length=500)


class UpdateServiceAccount(BrutorModel):
    model_config = ConfigDict(extra="forbid")
    description: Optional[str] = Field(None, max_length=2000)
    permissions: Optional[List[str]] = Field(None, min_length=1, max_length=500)
    is_active: Optional[bool] = None


class IssueToken(BrutorModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(..., min_length=1, max_length=100, description="What the token is for")
    expires_in_days: int = Field(90, ge=1, le=MAX_TOKEN_DAYS)
    permissions: Optional[List[str]] = Field(
        None, max_length=500, description="Narrower than the account's; omitted: the account's"
    )


class IssuedToken(TokenInfo):
    token: str = Field(..., description="The token: shown this once, never stored. Send it as `Authorization: Bearer <token>`.")


def create_service_account_router() -> APIRouter:
    router = APIRouter(prefix="/admin/service-accounts", tags=["Service Accounts"])
    access = require_tenant_resource_access(TenantResourceTypes.ADMIN_USERS)
    read = require_permission(Permission.SERVICE_ACCOUNT_READ)
    manage = require_permission(Permission.SERVICE_ACCOUNT_MANAGE)

    def grantable(admin, permissions: List[str], *, within: Optional[List[str]] = None) -> List[str]:
        wanted = sorted(set(permissions))
        known = set(PERMISSIONS.values())
        unknown = [p for p in wanted if p not in known]
        if unknown:
            raise Refusal(422, "unknown_permission", "These are not permissions.", permissions=unknown)
        forbidden = [p for p in wanted if p in NOT_GRANTABLE]
        if forbidden:
            raise Refusal(
                403, "permission_not_grantable",
                "A service account never holds a permission that manages administrators, roles, second "
                "factors or service accounts, nor one that decides a tool approval or a contract.",
                permissions=forbidden,
            )
        beyond = [p for p in wanted if not admin.has_permission(p)]
        if beyond:
            raise Refusal(
                403, "permission_beyond_caller", "You can grant only permissions you hold.", permissions=beyond
            )
        if within is not None:
            wider = [p for p in wanted if p not in within]
            if wider:
                raise Refusal(
                    422, "token_wider_than_account", "A token can only narrow its account's permissions.",
                    permissions=wider,
                )
        return wanted

    def account_of(db: Session, tenant_id: str, account_id: str) -> ServiceAccount:
        row = (
            db.query(ServiceAccount)
            .filter(ServiceAccount.id == account_id, ServiceAccount.tenant_id == tenant_id)
            .first()
        )
        if row is None:
            raise HTTPException(404, f"Service account '{account_id}' not found")
        return row

    def detail(db: Session, row: ServiceAccount) -> ServiceAccountInfo:
        """The account; its tokens are their own paged list (`GET .../tokens`)."""
        return ServiceAccountInfo(**row.to_dict())

    @router.get(
        "",
        response_model=ServiceAccountList,
        summary="List service accounts",
        openapi_extra=offset_pagination(items="service_accounts", limit_max=PAGE_MAX),
    )
    def list_accounts(
        limit: int = Query(PAGE_DEFAULT, ge=1, le=PAGE_MAX, description="Service accounts per page"),
        offset: int = Query(0, ge=0, description="Matching service accounts to skip"),
        scope: tuple = Depends(access),
        _: Any = Depends(read),
        db: Session = Depends(get_db),
    ) -> ServiceAccountList:
        _admin, tenant_id, _type = scope
        query = db.query(ServiceAccount).filter(ServiceAccount.tenant_id == tenant_id)
        total = query.count()
        rows = query.order_by(ServiceAccount.name, ServiceAccount.id).offset(offset).limit(limit).all()
        return ServiceAccountList(
            service_accounts=[ServiceAccountInfo(**r.to_dict()) for r in rows],
            not_grantable=sorted(NOT_GRANTABLE),
            total=total,
            limit=limit,
            offset=offset,
        )

    @router.post("", response_model=ServiceAccountInfo, status_code=201, summary="Create a service account")
    def create_account(
        body: CreateServiceAccount,
        request: Request,
        scope: tuple = Depends(access),
        _: Any = Depends(manage),
        db: Session = Depends(get_db),
    ) -> ServiceAccountInfo:
        admin, tenant_id, admin_type = scope
        permissions = grantable(admin, body.permissions)
        if db.query(ServiceAccount.id).filter(
            ServiceAccount.tenant_id == tenant_id, same_name(ServiceAccount.name, body.name)
        ).first():
            raise Refusal(409, "service_account_name_taken", f"A service account '{body.name}' already exists.")
        row = ServiceAccount(
            id=f"sa-{uuid.uuid4()}",
            tenant_id=tenant_id,
            name=body.name,
            description=body.description,
            permissions=permissions,
            is_active=True,
            created_by=admin.username,
        )
        db.add(row)
        admin_audit.record(
            request, db, admin, admin_type,
            action="service_account_created", resource_type="service_account", before=None, after=row,
        )
        db.commit()
        return detail(db, row)

    @router.get("/{account_id}", response_model=ServiceAccountInfo, summary="A service account")
    def get_account(
        account_id: str, scope: tuple = Depends(access), _: Any = Depends(read), db: Session = Depends(get_db)
    ) -> ServiceAccountInfo:
        _admin, tenant_id, _type = scope
        return detail(db, account_of(db, tenant_id, account_id))

    @router.get(
        "/{account_id}/tokens",
        response_model=TokenPage,
        summary="A service account's tokens, newest first",
        openapi_extra=offset_pagination(items="tokens", limit_max=PAGE_MAX),
    )
    def list_tokens(
        account_id: str,
        limit: int = Query(PAGE_DEFAULT, ge=1, le=PAGE_MAX, description="Tokens per page"),
        offset: int = Query(0, ge=0, description="Tokens to skip"),
        scope: tuple = Depends(access),
        _: Any = Depends(read),
        db: Session = Depends(get_db),
    ) -> TokenPage:
        _admin, tenant_id, _type = scope
        account = account_of(db, tenant_id, account_id)
        query = db.query(ServiceAccountToken).filter(ServiceAccountToken.service_account_id == account.id)
        rows = (
            query.order_by(ServiceAccountToken.created_at.desc(), ServiceAccountToken.id)
            .offset(offset)
            .limit(limit)
            .all()
        )
        return TokenPage(tokens=[TokenInfo(**t.to_dict()) for t in rows], total=query.count(), limit=limit, offset=offset)

    @router.patch("/{account_id}", response_model=ServiceAccountInfo, summary="Change a service account")
    def update_account(
        account_id: str,
        body: UpdateServiceAccount,
        request: Request,
        scope: tuple = Depends(access),
        _: Any = Depends(manage),
        db: Session = Depends(get_db),
    ) -> ServiceAccountInfo:
        admin, tenant_id, admin_type = scope
        row = account_of(db, tenant_id, account_id)
        before = admin_audit.snapshot(row)
        if body.permissions is not None:
            row.permissions = grantable(admin, body.permissions)
        if body.description is not None:
            row.description = body.description
        if body.is_active is not None:
            row.is_active = body.is_active
        admin_audit.record(
            request, db, admin, admin_type,
            action="service_account_updated", resource_type="service_account", before=before, after=row,
        )
        db.commit()
        return detail(db, row)

    @router.delete("/{account_id}", status_code=204, summary="Delete a service account and its tokens")
    def delete_account(
        account_id: str,
        request: Request,
        scope: tuple = Depends(access),
        _: Any = Depends(manage),
        db: Session = Depends(get_db),
    ) -> None:
        admin, tenant_id, admin_type = scope
        row = account_of(db, tenant_id, account_id)
        before = admin_audit.snapshot(row)
        tokens_deleted = (
            db.query(ServiceAccountToken)
            .filter(ServiceAccountToken.service_account_id == row.id)
            .delete(synchronize_session=False)
        )
        db.delete(row)
        admin_audit.record(
            request, db, admin, admin_type,
            action="service_account_deleted", resource_type="service_account", before=before, after=None,
            # Not `tokens_…`: a value under a token's name is redacted.
            details={"credentials_deleted": tokens_deleted},
        )
        db.commit()

    @router.post(
        "/{account_id}/tokens",
        response_model=IssuedToken,
        status_code=201,
        summary="Issue an admin API token",
        description=(
            "The token is in this answer only (it is stored as a SHA-256). It expires after "
            "`expires_in_days` (at most 365) and may narrow the account's permissions."
        ),
        responses=rate_limit.RESPONSES,
    )
    def issue_token(
        account_id: str,
        body: IssueToken,
        request: Request,
        scope: tuple = Depends(access),
        _: Any = Depends(manage),
        db: Session = Depends(get_db),
    ) -> IssuedToken:
        admin, tenant_id, admin_type = scope
        rate_limit.enforce(
            request, "service_account_token", account=f"{getattr(admin_type, 'value', admin_type)}:{admin.id}",
            tenant=tenant_id,
        )
        row = account_of(db, tenant_id, account_id)
        if not row.is_active:
            raise Refusal(409, "service_account_inactive", "The service account is deactivated.")
        # A token that does not narrow carries all the account's
        # permissions: the issuer must hold every one of them too.
        narrowed = (
            grantable(admin, body.permissions, within=sorted(row.permissions or []))
            if body.permissions is not None else None
        )
        if narrowed is None:
            grantable(admin, sorted(row.permissions or []))
        token = TOKEN_PREFIX + secrets.token_urlsafe(32)
        now = datetime.now(timezone.utc)
        issued = ServiceAccountToken(
            id=str(uuid.uuid4()),
            service_account_id=row.id,
            tenant_id=tenant_id,
            name=body.name,
            token_prefix=token[:12],
            token_sha256=sha256_hex(token),
            permissions=narrowed,
            expires_at=now + timedelta(days=body.expires_in_days),
            created_by=admin.username,
            created_at=now,
        )
        db.add(issued)
        admin_audit.record(
            request, db, admin, admin_type,
            action="service_account_token_issued", resource_type="service_account_token",
            before=None, after=issued, tenant_id=tenant_id,
            # The prefix is what the console shows to recognise the token by;
            # under a key naming a token it would be redacted.
            details={"account_id": row.id, "account_name": row.name, "prefix": issued.token_prefix,
                     "expires_in_days": body.expires_in_days},
        )
        db.commit()
        return IssuedToken(**issued.to_dict(), token=token)

    @router.delete("/{account_id}/tokens/{token_id}", response_model=TokenInfo, summary="Revoke an admin API token")
    def revoke_token(
        account_id: str,
        token_id: str,
        request: Request,
        scope: tuple = Depends(access),
        _: Any = Depends(manage),
        db: Session = Depends(get_db),
    ) -> TokenInfo:
        admin, tenant_id, admin_type = scope
        row = account_of(db, tenant_id, account_id)
        token = (
            db.query(ServiceAccountToken)
            .filter(ServiceAccountToken.id == token_id, ServiceAccountToken.service_account_id == row.id)
            .first()
        )
        if token is None:
            raise HTTPException(404, f"Token '{token_id}' not found")
        if token.revoked_at is None:
            before = admin_audit.snapshot(token)
            token.revoked_at = datetime.now(timezone.utc)
            token.revoked_by = admin.username
            admin_audit.record(
                request, db, admin, admin_type,
                action="service_account_token_revoked", resource_type="service_account_token",
                before=before, after=token, tenant_id=tenant_id,
                details={"account_id": row.id, "account_name": row.name, "prefix": token.token_prefix},
            )
            db.commit()
        return TokenInfo(**token.to_dict())

    return router
