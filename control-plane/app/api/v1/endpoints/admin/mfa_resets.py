# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Resetting another administrator's second factor.

    GET  /v1/admin/mfa-resets                 the requests in the caller's scope
    POST /v1/admin/mfa-resets                 request a reset
    POST /v1/admin/mfa-resets/{id}/approve    approve one (a second administrator)
    POST /v1/admin/mfa-resets/{id}/cancel     cancel one

For the administrator who lost everything: the passkeys or the authenticator
app, and the recovery codes. Every step takes the permission `admin:mfa:reset`.

* A tenant administrator's request is PENDING until a second administrator
  approves it: dual control. The approver is neither the requester nor the
  administrator being reset, holds the permission too, and acts within the
  same tenant. A request not approved within `PENDING_HOURS` ends by itself.
* A system administrator's request completes at once: the system
  administrator already decides who administers every tenant.
* An administrator never resets their own second factor here (they disable
  it with a current code, `POST /v1/admin/users/me/2fa/disable`), and only a
  system administrator resets a system administrator's.
* At most one request per administrator is pending.

A completed reset removes the app, the passkeys and every recovery code, ends the
administrator's sessions and tells them by e-mail; if the tenant's policy
requires 2FA, their next sign-in enrols it again. Requests, approvals and
cancellations are in the audit trail, and every row of `admin_mfa_resets`
stays as the record.

When no second administrator is left, the operator's break-glass command
does it: `python main.py admin-2fa-reset` (`app/services/mfa/break_glass.py`).
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, List, Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import ConfigDict, Field
from app.core.model_base import BrutorModel
from sqlalchemy.orm import Session

from app.api.v1.endpoints.admin.mfa import principal_name
from app.composition.principals import PRINCIPALS
from app.core.admin_user.dependencies import (
    get_current_admin,
    is_platform_wide,
    may_act_on_tenant,
    require_permission,
    tenant_scope,
)
from app.core.admin_user.permissions import Permission
from app.core.admin_user.services.session_revocation import announce_administrator_change, deactivate_admin_sessions
from app.core.refusal import Refusal
from app.database import get_db
from app.database.models.admin_mfa import (
    RESET_CANCELLED,
    RESET_COMPLETED,
    RESET_EXPIRED,
    RESET_PENDING,
    VIA_CONSOLE,
    AdminMfaReset,
    effective_status_is,
)
from app.middleware import rate_limit
from app.services import admin_audit
from app.services.mfa import factors, notify

PENDING_HOURS = 24


class MfaResetRequest(BrutorModel):
    model_config = ConfigDict(extra="forbid")
    admin_type: str = Field(..., description="The principal of the administrator to reset: tenant or system")
    admin_id: str = Field(..., min_length=1, max_length=50)
    reason: str = Field(
        ..., min_length=10, max_length=2000,
        description="Why, and how the administrator's identity was checked (kept in the record)",
    )


class MfaReset(BrutorModel):
    id: str
    admin_type: str
    target_admin_id: str
    target_username: str
    tenant_id: Optional[str]
    reason: str
    via: str
    status: Literal["pending", "completed", "cancelled", "expired"]
    requested_by: str
    requested_by_id: Optional[str]
    requested_at: Optional[str]
    expires_at: Optional[str]
    approved_by: Optional[str]
    completed_at: Optional[str]
    cancelled_by: Optional[str]
    cancelled_at: Optional[str]


class MfaResetList(BrutorModel):
    """One page of the resets in the caller's scope, newest first."""

    resets: List[MfaReset]
    total: int = Field(..., description="Every reset matching, not only this page's")
    limit: int
    offset: int


#: The reset list's page: its default and largest size.
RESET_PAGE_DEFAULT = 100
RESET_PAGE_MAX = 500


def complete_reset(db: Session, reset: AdminMfaReset, target: Any, now: datetime) -> int:
    """Remove the target's second factor and end its sessions; mark the reset
    completed. Returns how many sessions ended. The caller commits."""
    factors.remove_all(db, reset.principal, target)
    ended = deactivate_admin_sessions(db, target, "mfa_reset")
    reset.status = RESET_COMPLETED
    reset.completed_at = now
    return ended


def create_mfa_reset_router() -> APIRouter:
    router = APIRouter(prefix="/admin/mfa-resets", tags=["Two-Factor Authentication"])
    _permission = require_permission(Permission.ADMIN_MFA_RESET)

    def permission(
        admin=Depends(_permission), admin_and_type: tuple = Depends(get_current_admin)
    ):
        """The permission, from a registered principal only: a type nobody
        registered is refused (403) before anything else is looked at."""
        tenant_scope(admin_and_type[0], admin_and_type[1])
        return admin

    permission.required_permissions = _permission.required_permissions  # type: ignore[attr-defined]

    def is_me(admin, admin_type, principal: Optional[str], admin_id: Optional[str]) -> bool:
        return principal == principal_name(admin_type) and admin_id == admin.id

    def target_of(db: Session, principal: str, admin_id: str):
        spec = PRINCIPALS.get(principal)
        if spec is None or spec.find_admin is None:
            raise HTTPException(404, "No such administrator")
        target = spec.find_admin(db, admin_id)
        if target is None:
            raise HTTPException(404, "No such administrator")
        return spec, target

    def in_scope(admin, admin_type, spec, target) -> bool:
        if spec.platform_wide:
            return is_platform_wide(admin_type)
        return may_act_on_tenant(admin, admin_type, getattr(target, "tenant_id", None))

    def audited(request, db, admin, admin_type, reset: AdminMfaReset, action: str, before, **details):
        """The record of a change of `reset`: its state before (None: it was
        just requested) and after."""
        admin_audit.record(
            request, db, admin, admin_type,
            action=action, resource_type="admin_mfa_reset", before=before, after=reset, details=details,
        )

    def expire_stale(db: Session, now: datetime) -> None:
        for stale in db.query(AdminMfaReset).filter(AdminMfaReset.status == RESET_PENDING).all():
            if stale.effective_status(now) == RESET_EXPIRED:
                stale.status = RESET_EXPIRED
        db.flush()

    @router.get("", response_model=MfaResetList, summary="Second-factor resets")
    def list_resets(
        tenant_id: Optional[str] = Query(None, description="A system administrator may name a tenant"),
        status: Optional[Literal["pending", "completed", "cancelled", "expired"]] = Query(
            None, description="The effective status: a pending request past its expiry is expired"
        ),
        limit: int = Query(RESET_PAGE_DEFAULT, ge=1, le=RESET_PAGE_MAX, description="Resets per page"),
        offset: int = Query(0, ge=0, description="Resets to skip"),
        admin_and_type: tuple = Depends(get_current_admin),
        _: Any = Depends(permission),
        db: Session = Depends(get_db),
    ) -> MfaResetList:
        admin, admin_type = admin_and_type
        scope = tenant_scope(admin, admin_type, tenant_id)
        query = db.query(AdminMfaReset)
        if scope is not None:
            query = query.filter(AdminMfaReset.tenant_id == scope)
        if status:
            query = query.filter(effective_status_is(AdminMfaReset, status, datetime.now(timezone.utc)))
        rows = (
            query.order_by(AdminMfaReset.requested_at.desc(), AdminMfaReset.id)
            .offset(offset)
            .limit(limit)
            .all()
        )
        return MfaResetList(
            resets=[MfaReset(**r.to_dict()) for r in rows], total=query.count(), limit=limit, offset=offset
        )

    @router.post(
        "",
        response_model=MfaReset,
        status_code=201,
        summary="Request the reset of an administrator's second factor",
        description=(
            "A tenant administrator's reset is pending until a second administrator approves it; a "
            "system administrator's request completes at once."
        ),
        responses=rate_limit.RESPONSES,
    )
    def request_reset(
        body: MfaResetRequest,
        request: Request,
        admin_and_type: tuple = Depends(get_current_admin),
        _: Any = Depends(permission),
        db: Session = Depends(get_db),
    ) -> MfaReset:
        admin, admin_type = admin_and_type
        rate_limit.enforce(request, "admin_mfa_change", account=f"{principal_name(admin_type)}:{admin.id}")
        spec, target = target_of(db, body.admin_type, body.admin_id)
        if not in_scope(admin, admin_type, spec, target):
            raise HTTPException(404, "No such administrator")
        if is_me(admin, admin_type, spec.name, target.id):
            raise Refusal(
                403, "mfa_reset_of_self",
                "An administrator does not reset their own second factor; disable it with a current code instead.",
            )
        if not factors.of(db, spec.name, target).any:
            raise Refusal(409, "mfa_not_enabled", "This administrator has no second factor to reset.")
        now = datetime.now(timezone.utc)
        expire_stale(db, now)
        if db.query(AdminMfaReset).filter(
            AdminMfaReset.principal == spec.name,
            AdminMfaReset.target_admin_id == target.id,
            AdminMfaReset.status == RESET_PENDING,
        ).first():
            raise Refusal(409, "mfa_reset_pending", "A reset of this administrator is already waiting for approval.")

        reset = AdminMfaReset(
            id=str(uuid.uuid4()),
            principal=spec.name,
            target_admin_id=target.id,
            target_username=target.username,
            tenant_id=getattr(target, "tenant_id", None),
            reason=body.reason,
            via=VIA_CONSOLE,
            status=RESET_PENDING,
            requested_by_principal=principal_name(admin_type),
            requested_by_id=admin.id,
            requested_by_name=admin.username,
            requested_at=now,
            expires_at=now + timedelta(hours=PENDING_HOURS),
        )
        db.add(reset)
        audited(request, db, admin, admin_type, reset, "admin_mfa_reset_requested", None)
        if is_platform_wide(admin_type):
            requested = admin_audit.snapshot(reset)
            ended = complete_reset(db, reset, target, now)
            announce_administrator_change(request, target.id, getattr(target, "tenant_id", None))
            audited(request, db, admin, admin_type, reset, "admin_mfa_reset_completed", requested,
                    sessions_ended=ended, dual_control=False)
            db.commit()
            notify.send(target, "2fa_reset", db=db)
        else:
            db.commit()
        return MfaReset(**reset.to_dict())

    def pending(db: Session, reset_id: str, admin, admin_type):
        reset = db.query(AdminMfaReset).filter(AdminMfaReset.id == reset_id).first()
        if reset is None:
            raise HTTPException(404, "No such reset")
        spec, target = target_of(db, reset.principal, reset.target_admin_id)
        if not in_scope(admin, admin_type, spec, target):
            raise HTTPException(404, "No such reset")
        if reset.effective_status() != RESET_PENDING:
            raise Refusal(409, "mfa_reset_not_pending", f"This reset is {reset.effective_status()}, not pending.")
        return reset, target

    @router.post(
        "/{reset_id}/approve",
        response_model=MfaReset,
        summary="Approve a pending reset (dual control)",
        description=(
            "The approver is a second administrator: neither the one who requested the reset nor the "
            "one being reset. Completing the reset removes the second factor and every recovery code "
            "and ends the administrator's sessions."
        ),
    )
    def approve_reset(
        reset_id: str,
        request: Request,
        admin_and_type: tuple = Depends(get_current_admin),
        _: Any = Depends(permission),
        db: Session = Depends(get_db),
    ) -> MfaReset:
        admin, admin_type = admin_and_type
        rate_limit.enforce(request, "admin_mfa_change", account=f"{principal_name(admin_type)}:{admin.id}")
        reset, target = pending(db, reset_id, admin, admin_type)
        if is_me(admin, admin_type, reset.requested_by_principal, reset.requested_by_id) or is_me(
            admin, admin_type, reset.principal, reset.target_admin_id
        ):
            raise Refusal(
                403, "mfa_reset_dual_control",
                "A second administrator approves a reset: not the one who requested it, and not the one being reset.",
            )
        now = datetime.now(timezone.utc)
        before = admin_audit.snapshot(reset)
        reset.approved_by_principal = principal_name(admin_type)
        reset.approved_by_id = admin.id
        reset.approved_by_name = admin.username
        ended = complete_reset(db, reset, target, now)
        announce_administrator_change(request, target.id, getattr(target, "tenant_id", None))
        audited(request, db, admin, admin_type, reset, "admin_mfa_reset_completed", before,
                sessions_ended=ended, dual_control=True)
        db.commit()
        notify.send(target, "2fa_reset", db=db)
        return MfaReset(**reset.to_dict())

    @router.post("/{reset_id}/cancel", response_model=MfaReset, summary="Cancel a pending reset")
    def cancel_reset(
        reset_id: str,
        request: Request,
        admin_and_type: tuple = Depends(get_current_admin),
        _: Any = Depends(permission),
        db: Session = Depends(get_db),
    ) -> MfaReset:
        admin, admin_type = admin_and_type
        reset, _target = pending(db, reset_id, admin, admin_type)
        before = admin_audit.snapshot(reset)
        reset.status = RESET_CANCELLED
        reset.cancelled_by_name = admin.username
        reset.cancelled_at = datetime.now(timezone.utc)
        audited(request, db, admin, admin_type, reset, "admin_mfa_reset_cancelled", before)
        db.commit()
        return MfaReset(**reset.to_dict())

    return router
