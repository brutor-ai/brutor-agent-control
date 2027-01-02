# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A tenant whose administrators use passkeys only: no code that somebody could be
talked into typing elsewhere.

    GET   /admin/tenants/current/passkeys-only    whether it is on, and who has no passkey
    PUT   /admin/tenants/current/passkeys-only    switch it on (takes a passkey as fresh proof)
    POST  /admin/tenants/current/passkeys-only/off   switch it off (takes one too)

**Nobody is locked out by it.** Whoever switches it on proves with a passkey of
the console's address, so one administrator can always come in; and every
administrator who can help another (who may reset a second factor) must have a
passkey first. Everybody who signed in another way is signed out. Who has no
passkey yet signs in once more with password and app, for `APP_STILL_GOOD`, and
adds one before anything else; after that another administrator resets their
second factor. Switching it off and on gives the time anew. While it is on
nobody removes their last passkey.

What each sign-in may do then: `app/services/mfa/factors.py`. The operator's way
out: `python main.py admin-2fa-reset ... --end-passkeys-only`.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, List, Optional, Tuple

from fastapi import APIRouter, Depends, Request
from pydantic import ConfigDict, Field
from sqlalchemy.orm import Session

from app.api.v1.endpoints.admin.tenant_settings import factors_are_the_customers, tell_administrators
from app.constants.admin import AdminType
from app.core.admin_user import fresh_proof
from app.core.admin_user.dependencies import acting_tenant_id, get_audit_logger, get_current_admin, require_permission
from app.core.admin_user.fresh_proof import FreshProof
from app.core.admin_user.permissions import Permission
from app.core.admin_user.services.audit_logger import UnifiedAdminAuditLogger
from app.core.admin_user.services.session_revocation import announce_administrator_change
from app.core.model_base import BrutorModel
from app.core.refusal import Refusal
from app.database import get_db
from app.database.models.admin import TenantAdmin, TenantAdminSession
from app.database.models.admin_passkey import AdminPasskey
from app.database.models.tenant import Tenant
from app.middleware import rate_limit
from app.services import admin_audit
from app.services.mfa import factors, passkeys

TENANT = AdminType.TENANT_ADMIN_TYPE.value
#: `deactivation_reason` of a session that was not opened with a passkey.
ENDED = "passkeys_only"


class PasskeysOnly(BrutorModel):
    on: bool
    app_until: Optional[str] = Field(
        None, description="While it is on: until when password and app let somebody add the first passkey (ISO 8601)"
    )
    days: int = Field(..., description="How many days that is, or would be")
    must_first: List[str] = Field(
        ..., description="User names of administrators without a passkey here who can reset another's second factor: they need one before it can be switched on"
    )
    others_without: List[str] = Field(..., description="User names of the other active administrators without a passkey here")


class SwitchOn(BrutorModel):
    model_config = ConfigDict(extra="forbid")

    proof: FreshProof = Field(..., description="With `passkey`: nothing else will do")


class SwitchOff(BrutorModel):
    model_config = ConfigDict(extra="forbid")

    proof: FreshProof


def _without(db: Session, tenant_id: str, rp_id: Optional[str]) -> Tuple[List[str], List[str]]:
    """The active administrators without a passkey at `rp_id` (None: at any
    address): who can help others, and the rest."""
    has = db.query(AdminPasskey.admin_id).filter(AdminPasskey.principal == TENANT, AdminPasskey.tenant_id == tenant_id)
    if rp_id is not None:
        has = has.filter(AdminPasskey.rp_id == rp_id)
    rows = (
        db.query(TenantAdmin)
        .filter(TenantAdmin.tenant_id == tenant_id, TenantAdmin.is_active.is_(True), TenantAdmin.id.notin_(has))
        .order_by(TenantAdmin.username)
        .all()
    )
    can_help = [one for one in rows if one.has_permission(Permission.ADMIN_MFA_RESET.value)]
    return [one.username for one in can_help], [one.username for one in rows if one not in can_help]


def create_passkeys_only_router() -> APIRouter:
    router = APIRouter(prefix="/admin/tenants/current/passkeys-only", tags=["Tenant Settings"])

    def person(admin_and_type: tuple = Depends(get_current_admin)) -> TenantAdmin:
        admin, admin_type = admin_and_type
        factors_are_the_customers(admin_type)
        if admin_type != AdminType.TENANT_ADMIN_TYPE:
            raise Refusal(403, "for_administrators_of_the_tenant", "An administrator of the tenant does this.")
        return admin

    def answer(db: Session, tenant: Tenant, rp_id: Optional[str]) -> PasskeysOnly:
        first, others = _without(db, tenant.id, rp_id)
        until = factors.aware(tenant.passkeys_only_app_until)
        return PasskeysOnly(
            on=until is not None, app_until=until.isoformat() if until else None, days=factors.APP_STILL_GOOD.days,
            must_first=first, others_without=others)

    def recorded(request: Request, db: Session, admin: TenantAdmin, action: str, before: bool, after: bool, **details: Any) -> None:
        tenant_id = acting_tenant_id(request, admin)
        admin_audit.record(
            request, db, admin, AdminType.TENANT_ADMIN_TYPE, action=action, resource_type="tenant", resource_id=tenant_id,
            tenant_id=tenant_id, before={"passkeys_only": before}, after={"passkeys_only": after}, details=details)

    @router.get(
        "", response_model=PasskeysOnly, summary="Passkeys only: the state",
        dependencies=[Depends(require_permission(Permission.GATEWAY_CONFIG_READ))])
    def look(request: Request, admin: TenantAdmin = Depends(person), db: Session = Depends(get_db)) -> PasskeysOnly:
        return answer(db, db.get(Tenant, acting_tenant_id(request, admin)), None)

    @router.put(
        "", response_model=PasskeysOnly, summary="Passkeys only: switch it on",
        description=(
            "Takes a passkey as fresh proof (`act`: `change_policy`). Refused (409 `administrators_without_passkey`) while "
            "an administrator who can reset another's second factor has none. Signs out everybody who signed in without "
            "a passkey, and every CLI session. Audited, and told to every administrator by e-mail."
        ),
        responses={**fresh_proof.RESPONSES, 409: {"description": "`administrators_without_passkey`, `nothing_changes`, `passkeys_not_here`"},
                   **rate_limit.RESPONSES},
        dependencies=[Depends(require_permission(Permission.GATEWAY_CONFIG_UPDATE))])
    def switch_on(
        body: SwitchOn, request: Request, admin: TenantAdmin = Depends(person), db: Session = Depends(get_db),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger),
    ) -> PasskeysOnly:
        rp_id = passkeys.place_of(request).rp_id
        if body.proof.passkey is None:
            raise Refusal(428, "fresh_proof_required", "Show that it is you, with your passkey: from then on nothing else signs you in.",
                          methods=[factors.PASSKEY], act=fresh_proof.CHANGE_POLICY)
        fresh_proof.require(request, db, audit, admin, TENANT, body.proof, fresh_proof.CHANGE_POLICY)
        # Everybody's row is locked: nobody becomes an administrator who can
        # help, or loses their last passkey, in the meantime.
        tenant_id = acting_tenant_id(request, admin)
        db.query(TenantAdmin.id).filter(TenantAdmin.tenant_id == tenant_id).order_by(TenantAdmin.id).with_for_update().all()
        tenant = db.query(Tenant).filter(Tenant.id == tenant_id).populate_existing().with_for_update().one()
        if tenant.passkeys_only_app_until is not None:
            raise Refusal(409, "nothing_changes", "Your administrators use passkeys only already.")
        first, others = _without(db, tenant.id, rp_id)
        if first:
            raise Refusal(409, "administrators_without_passkey",
                          f"These administrators can help others who are locked out, so they need a passkey first: {', '.join(first)}.",
                          administrators=first)
        tenant.passkeys_only_app_until = datetime.now(timezone.utc) + factors.APP_STILL_GOOD
        sessions = db.query(TenantAdminSession).filter(
            TenantAdminSession.tenant_id == tenant.id, TenantAdminSession.is_active.is_(True),
            TenantAdminSession.second_factor.is_distinct_from(factors.PASSKEY),
            # This one was proved with a passkey just now.
            TenantAdminSession.id != getattr(request.state, "admin_session_id", None),
        ).all()
        for session in sessions:
            session.deactivate(ENDED)
        for admin_id in {session.admin_id for session in sessions}:
            announce_administrator_change(request, admin_id, tenant.id)
        until = factors.aware(tenant.passkeys_only_app_until)
        recorded(request, db, admin, "passkeys_only_switched_on", False, True, app_until=until.isoformat(),
                 signed_out=len(sessions), administrators_without=len(others))
        db.commit()
        tell_administrators(
            db, tenant.id, "passkeys_only_on",
            f"Who has no passkey yet can sign in with password and authenticator app until {until:%d %B %Y}, only to add one.")
        return answer(db, tenant, rp_id)

    @router.post(
        "/off", response_model=PasskeysOnly, summary="Passkeys only: switch it off",
        description="Takes a passkey as fresh proof. Authenticator apps are taken again. Audited, and told to every administrator by e-mail.",
        responses={**fresh_proof.RESPONSES, 409: {"description": "`nothing_changes`"}, **rate_limit.RESPONSES},
        dependencies=[Depends(require_permission(Permission.GATEWAY_CONFIG_UPDATE))])
    def switch_off(
        body: SwitchOff, request: Request, admin: TenantAdmin = Depends(person), db: Session = Depends(get_db),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger),
    ) -> PasskeysOnly:
        tenant_id = acting_tenant_id(request, admin)
        if db.get(Tenant, tenant_id).passkeys_only_app_until is None:
            raise Refusal(409, "nothing_changes", "Your administrators may use authenticator apps already.")
        # While the rule is on, only a passkey proves anything here.
        fresh_proof.require(request, db, audit, admin, TENANT, body.proof, fresh_proof.CHANGE_POLICY)
        tenant = db.query(Tenant).filter(Tenant.id == tenant_id).populate_existing().with_for_update().one()
        tenant.passkeys_only_app_until = None
        recorded(request, db, admin, "passkeys_only_switched_off", True, False)
        db.commit()
        tell_administrators(db, tenant.id, "passkeys_only_off")
        return answer(db, tenant, None)

    return router
