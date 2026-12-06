# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Gate exceptions (Community Edition).

* `GET /admin/ai-systems/{ai_system_id}/gate-exceptions`: every exception
  of the system, newest first, revoked and expired ones too (they are the
  evidence of what the gate accepted and why).
* `POST …/gate-exceptions`: grant one. While it is active, the system's
  production floor accepts network-bound keys (`bound_key`) instead of
  workload identity. At most 180 days; never on a high-risk chain; one
  active exception per system.
* `DELETE …/gate-exceptions/{exception_id}`: revoke it. The row stays.

A grant or revocation publishes the group change the core's group cache
listens to, so the floor moves on the next call. The core also stops
honouring an exception at its `expires_at` without waiting for anything.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Dict

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy import func
from sqlalchemy.orm import Session
from ulid import ULID

from app.api.v1.pagination import offset_pagination
from app.core.refusal import Refusal
from app.api.v1.models.admin.ai_system_gate_exceptions import (
    GateException,
    GateExceptionCreate,
    GateExceptionList,
)
from app.constants.risk_tier import is_high_risk_tier
from app.core.admin_user.dependencies import (
    acting_tenant_id,
    get_audit_logger,
    get_current_admin,
    require_permission,
)
from app.core.admin_user.permissions import Permission
from app.core.admin_user.services.audit_logger import UnifiedAdminAuditLogger
from app.core.logging_system import BrutorLogger
from app.core.sync_bridge import block_on
from app.database import get_db
from app.database.models.ai_system_gate_exception import MAX_EXCEPTION_DAYS, AISystemGateException
from app.database.models.resource_group import ResourceGroup
from app.middleware.trusted_proxies import client_ip
from app.services import identity_policy as ip
from app.services.cache_invalidation import invalidate_proxy_cache
from app.services.gate_exception_reminders import remind

AUDIT_GRANT = "ai_system.gate_exception.grant"
AUDIT_REVOKE = "ai_system.gate_exception.revoke"


def _aware(value: datetime) -> datetime:
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value


def gate_exception_dict(row: AISystemGateException, now: datetime | None = None) -> Dict[str, Any]:
    return ip.gate_exception_view(row, now)


def _refuse(status_code: int, code: str, message: str) -> HTTPException:
    return Refusal(status_code, code, message)


def create_ai_system_gate_exceptions_router(logger: BrutorLogger) -> APIRouter:
    router = APIRouter(tags=["Identity Policy"])

    def _managing_tenant(
        request: Request, admin=Depends(require_permission(Permission.IDENTITY_POLICY_MANAGE))
    ) -> str:
        """The tenant a grant acts on, resolved before the body is read: a
        caller that acts on no tenant is refused before anything else."""
        return acting_tenant_id(request, admin)

    def _system(db: Session, tenant_id: str, ai_system_id: str, *, lock: bool = False) -> ResourceGroup:
        query = db.query(ResourceGroup).filter(
            ResourceGroup.id == ai_system_id, ResourceGroup.tenant_id == tenant_id
        )
        if lock:
            # Serialises grants on one system: "at most one active exception"
            # is checked and written under this lock.
            query = query.with_for_update()
        group = query.first()
        if group is None or not ip.is_ai_system(group):
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"AI System '{ai_system_id}' not found")
        return group

    def _audit(audit, request, db, *, action, admin, admin_type, tenant_id, row) -> None:
        audit.log(
            action=action,
            admin=admin,
            admin_type=admin_type,
            tenant_id=tenant_id,
            success=True,
            resource_type="ai_system",
            resource_id=row.ai_system_id,
            details={
                "exception_id": row.id,
                "requirement": row.requirement,
                "granted_level": row.granted_level,
                "expires_at": _aware(row.expires_at).isoformat(),
                "justification": row.justification,
                "revoked_at": _aware(row.revoked_at).isoformat() if row.revoked_at else None,
            },
            ip_address=client_ip(request),
            user_agent=request.headers.get("user-agent"),
            request_method=request.method,
            request_path=str(request.url.path),
            db=db,
        )

    @router.get(
        "/admin/ai-systems/{ai_system_id}/gate-exceptions",
        response_model=GateExceptionList,
        # A system holds at most one active exception at a time and each one
        # lasts at most 180 days, so its whole history fits one page of 500.
        openapi_extra=offset_pagination(items="items", limit_max=500),
        summary="List an AI System's gate exceptions",
        description=(
            "Every exception to the system's workload-identity gate requirement, newest first, "
            "revoked and expired ones included; `active` says which one is in force."
        ),
    )
    def list_gate_exceptions(
        ai_system_id: str,
        request: Request,
        limit: int = Query(500, ge=1, le=500),
        offset: int = Query(0, ge=0),
        db: Session = Depends(get_db),
        admin=Depends(require_permission(Permission.IDENTITY_POLICY_READ)),
    ):
        tenant_id = acting_tenant_id(request, admin)
        system = _system(db, tenant_id, ai_system_id)
        matching = db.query(AISystemGateException).filter(
            AISystemGateException.tenant_id == tenant_id, AISystemGateException.ai_system_id == system.id
        )
        total = matching.with_entities(func.count(AISystemGateException.id)).scalar() or 0
        rows = (
            matching.order_by(AISystemGateException.granted_at.desc(), AISystemGateException.id.desc())
            .offset(offset)
            .limit(limit)
            .all()
        )
        now = datetime.now(timezone.utc)
        return {"items": [gate_exception_dict(r, now) for r in rows], "total": total, "limit": limit, "offset": offset}

    @router.post(
        "/admin/ai-systems/{ai_system_id}/gate-exceptions",
        response_model=GateException,
        status_code=status.HTTP_201_CREATED,
        summary="Grant a gate exception",
        description=(
            "Lowers the system's production floor from workload identity to network-bound keys "
            "(`bound_key`: an API key with allowed networks and an expiry within 90 days) until "
            "`expires_at`, at most 180 days from now (422 `exception_window_invalid`). Refused "
            "with 422 `exception_not_allowed_for_high_risk` when the system or a group above it "
            "is high risk, and with 409 `exception_exists` while another exception is active."
        ),
    )
    def grant_gate_exception(
        ai_system_id: str,
        body: GateExceptionCreate,
        request: Request,
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        admin=Depends(require_permission(Permission.IDENTITY_POLICY_MANAGE)),
        tenant_id: str = Depends(_managing_tenant),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger),
    ):
        _, admin_type = admin_and_type
        system = _system(db, tenant_id, ai_system_id, lock=True)

        now = datetime.now(timezone.utc)
        expires_at = _aware(body.expires_at)
        if not now < expires_at <= now + timedelta(days=MAX_EXCEPTION_DAYS):
            raise _refuse(
                status.HTTP_422_UNPROCESSABLE_CONTENT,
                "exception_window_invalid",
                f"expires_at must be in the future and at most {MAX_EXCEPTION_DAYS} days from now",
            )
        from app.services.compliance.profile import frameworks_of

        chain = ip.group_chain(system)
        blocks = frameworks_of(db, tenant_id, [g.id for g in chain])
        high = [g for g in chain if is_high_risk_tier(g.eu_ai_act_risk_tier, blocks.get(g.id))]
        if high:
            raise _refuse(
                status.HTTP_422_UNPROCESSABLE_CONTENT,
                "exception_not_allowed_for_high_risk",
                f"'{high[0].name}' is high risk: its production floor is never lowered",
            )
        if ip.active_exceptions(db, tenant_id, [system.id], now=now):
            raise _refuse(
                status.HTTP_409_CONFLICT,
                "exception_exists",
                "This AI System already has an active exception; revoke it before granting another",
            )

        row = AISystemGateException(
            id=f"gex-{ULID()}",
            tenant_id=tenant_id,
            ai_system_id=system.id,
            requirement=body.requirement,
            granted_level=body.granted_level,
            justification=body.justification,
            granted_by=getattr(admin, "username", None) or str(admin.id),
            granted_by_id=str(admin.id) if getattr(admin, "id", None) is not None else None,
            granted_at=now,
            expires_at=expires_at,
        )
        db.add(row)
        db.flush()
        # Fewer than 14 days granted: the expiry reminder is raised now.
        remind(db, row, now=now)

        block_on(invalidate_proxy_cache(request, "resource_group", tenant_id, system.id, action="update"))
        _audit(audit, request, db, action=AUDIT_GRANT, admin=admin, admin_type=admin_type,
               tenant_id=tenant_id, row=row)
        logger.info("Gate exception granted", context={"ai_system_id": system.id, "exception_id": row.id})
        return gate_exception_dict(row, now)

    @router.delete(
        "/admin/ai-systems/{ai_system_id}/gate-exceptions/{exception_id}",
        status_code=status.HTTP_204_NO_CONTENT,
        summary="Revoke a gate exception",
        description=(
            "Ends the exception now; the system's production floor is workload identity again. "
            "The exception is kept, revoked, as evidence. 409 `exception_not_active` when it is "
            "already revoked or expired."
        ),
    )
    def revoke_gate_exception(
        ai_system_id: str,
        exception_id: str,
        request: Request,
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        admin=Depends(require_permission(Permission.IDENTITY_POLICY_MANAGE)),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger),
    ):
        _, admin_type = admin_and_type
        tenant_id = acting_tenant_id(request, admin)
        system = _system(db, tenant_id, ai_system_id, lock=True)
        row = (
            db.query(AISystemGateException)
            .filter(
                AISystemGateException.id == exception_id,
                AISystemGateException.tenant_id == tenant_id,
                AISystemGateException.ai_system_id == system.id,
            )
            .first()
        )
        if row is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Gate exception '{exception_id}' not found")
        now = datetime.now(timezone.utc)
        if not ip.exception_is_active(row, now):
            raise _refuse(status.HTTP_409_CONFLICT, "exception_not_active", "This exception is already revoked or expired")
        row.revoked_at = now
        row.revoked_by = getattr(admin, "username", None) or str(admin.id)
        db.flush()

        block_on(invalidate_proxy_cache(request, "resource_group", tenant_id, system.id, action="update"))
        _audit(audit, request, db, action=AUDIT_REVOKE, admin=admin, admin_type=admin_type,
               tenant_id=tenant_id, row=row)
        logger.info("Gate exception revoked", context={"ai_system_id": system.id, "exception_id": row.id})
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    return router


__all__ = ["create_ai_system_gate_exceptions_router", "gate_exception_dict"]
