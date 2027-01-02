# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Passkeys of administrators.

Signing in (a browser; there is no token to hold for anybody else):

    POST /admin/users/login/passkey/options        what to ask the browser: the same for everyone
    POST /admin/users/login/passkey                a passkey alone signs in
    POST /admin/users/login/2fa/passkey            what to ask at the second step (the answer: `/login/2fa`)
    POST /admin/users/login/2fa/enroll/passkey/options   setting up the first second factor
    POST /admin/users/login/2fa/enroll/passkey           ... and signed in

Signed in, a person's own:

    GET  /admin/users/me/passkeys                  the list
    POST /admin/users/me/passkeys/options          what to ask the browser to make one (takes a fresh proof)
    POST /admin/users/me/passkeys                  add the one it made
    PATCH /admin/users/me/passkeys/{id}            name it
    POST /admin/users/me/passkeys/{id}/remove      remove it (takes a fresh proof)
    POST /admin/users/me/proof/passkey             what to ask for a fresh proof (`app/core/admin_user/fresh_proof.py`)

A passkey alone is a strong sign-in: the device was there, and it recognised
the person by fingerprint, face or PIN, which is required every time.

Every question is a POST: a browser names its origin on those only, and the
origin says which address the passkeys are of (`app/services/mfa/passkeys.py`).
"""

from __future__ import annotations

import hashlib
import secrets
from datetime import datetime, timezone
from typing import Annotated, Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import ConfigDict, Field, StringConstraints
from sqlalchemy.orm import Session

from app.api.v1.endpoints.admin.mfa import (
    AdminRow,
    _audit_self_service,
    account_of,
    decode_second_step_token,
    end_other_sessions,
    enrolling_admin,
    finished,
    own_admin_row,
    principal_name,
    refuse_going_without,
    second_step_purpose,
    signed_in_by_enrolling,
)
from app.api.v1.models.admin.admin_rbac import SignInResponse
from app.composition.principals import PRINCIPALS
from app.constants.admin import AdminType
from app.core import account_lock
from app.core.admin_user import browser_session, fresh_proof
from app.core.admin_user.dependencies import get_audit_logger, get_auth_service
from app.core.admin_user.fresh_proof import FreshProof
from app.core.admin_user.services.audit_logger import UnifiedAdminAuditLogger
from app.core.admin_user.services.unified_auth_service import UnifiedAuthService
from app.core.model_base import BrutorModel
from app.core.operation_permissions import PUBLIC, credential
from app.core.refusal import Refusal
from app.database import get_db
from app.database.models.admin_passkey import MAX_NAME_LEN, AdminPasskey
from app.middleware import rate_limit
from app.middleware.trusted_proxies import client_ip
from app.services import admin_audit
from app.services.mfa import factors, notify, passkeys, recovery_codes
from app.services.mfa.webauthn_answers import CHALLENGE_HOLDS, PasskeyRefused
from app.services.tenant import address

PasskeyName = Annotated[
    str, StringConstraints(strip_whitespace=True, min_length=1, max_length=MAX_NAME_LEN, pattern=r"^[^\x00-\x1f\x7f]+$")
]

HERE = {
    403: {"description": "`origin_not_allowed`: not a page of this console"},
    409: {"description": "`passkeys_not_here`: browsers have no passkeys at this address (`message` says why)"},
}


class BrowserOptions(BrutorModel):
    """For the browser, as WebAuthn's JSON writes it (bytes in Base64url)."""

    options: Dict[str, Any] = Field(..., description="The `publicKey` of `navigator.credentials.create()` or `.get()`")


class SignInPasskeyRequest(BrutorModel):
    model_config = ConfigDict(extra="forbid")

    credential: Dict[str, Any] = Field(..., description="What the browser answered")
    admin_type: Optional[str] = Field(None, description="Whose sign-in page this is: `tenant` or `system`; the passkey must be of one")
    tenant_id: Optional[str] = Field(None, max_length=255, description="The tenant typed, if one was; the passkey must be of it")


class StepRequest(BrutorModel):
    model_config = ConfigDict(extra="forbid")

    temp_token: Optional[str] = Field(None, description="Of the password step. A browser sends none: it is in a cookie")


class EnrollPasskeyRequest(StepRequest):
    name: PasskeyName = Field(..., description="The person's own name for it")
    credential: Dict[str, Any] = Field(..., description="What the browser answered")


class NewPasskeyRequest(BrutorModel):
    model_config = ConfigDict(extra="forbid")

    name: PasskeyName = Field(..., description="The person's own name for it")
    credential: Dict[str, Any] = Field(..., description="What the browser answered")


class RenameRequest(BrutorModel):
    model_config = ConfigDict(extra="forbid")

    name: PasskeyName


class ProofRequest(BrutorModel):
    model_config = ConfigDict(extra="forbid")

    act: fresh_proof.Act = Field(..., description="What it is to prove. It proves nothing else")
    about: Optional[Annotated[str, StringConstraints(min_length=1, max_length=100, pattern=r"^[A-Za-z0-9_-]+$")]] = Field(
        None, description="The id of the one thing it is about, where the act names one (`download_export`: the export). It proves nothing about another")


class Passkey(BrutorModel):
    id: str
    name: str
    address: str = Field(..., description="The host of the console it was made at. It works there and nowhere else")
    synced: bool = Field(..., description="Whether the device keeps a copy with its maker's account, for the person's other devices")
    created_at: Optional[str] = None
    last_used_at: Optional[str] = None


class PasskeyList(BrutorModel):
    passkeys: List[Passkey]
    most: int = Field(..., description="How many a person can have")
    console_address: Optional[str] = Field(
        None, description="The host of the tenant's main address today, where tenants have one each"
    )


class AddedPasskey(BrutorModel):
    passkey: Passkey
    recovery_codes: List[str] = Field(
        ..., description="With the first second factor: new recovery codes, shown this once. Else empty: the old ones go on"
    )


def _shown(row: AdminPasskey) -> Passkey:
    return Passkey(**{key: value for key, value in row.to_dict().items() if key != "tenant_id"})


# --- signing in with nothing typed: the challenge is bound to this browser ----------


def _cookie(request: Request) -> tuple:
    names = browser_session.cookie_names(request)
    return ("__Host-brutor_admin_passkey" if names.secure else "brutor_admin_passkey"), names.secure


def _sign_in_purpose(value: str) -> str:
    return f"sign in {hashlib.sha256(value.encode()).hexdigest()}"


def create_passkey_sign_in_router() -> APIRouter:
    """The part of a sign-in that a passkey does (mounted under /admin/users)."""
    router = APIRouter(prefix="/admin/users/login", tags=["Authentication"])

    @router.post(
        "/passkey/options",
        response_model=BrowserOptions,
        summary="Sign in with a passkey: what to ask the browser",
        description=(
            "The same for everyone, and it writes nothing. The question is good for five minutes, once, and for this "
            "browser: a cookie binds it. Browsers only."
        ),
        responses={**HERE, **rate_limit.RESPONSES},
        openapi_extra=PUBLIC,
    )
    def ask_anybody(request: Request) -> Any:
        rate_limit.enforce(request, "admin_passkey_question")
        place = passkeys.place_of(request)
        name, secure = _cookie(request)
        # One that is there goes on: another tab of this browser may be asking.
        bound = request.cookies.get(name) or ""
        if len(bound) != 43:
            bound = secrets.token_urlsafe(32)
        response = JSONResponse({"options": passkeys.options_to_use(place, _sign_in_purpose(bound))})
        response.set_cookie(name, bound, max_age=CHALLENGE_HOLDS, path="/", secure=secure, httponly=True, samesite="strict")
        response.headers["Cache-Control"] = "no-store"
        return response

    @router.post(
        "/passkey",
        response_model=SignInResponse,
        response_model_exclude_unset=True,
        summary="Sign in with a passkey",
        description=(
            "A passkey alone signs in, with nothing typed: the device recognised the person. Every refusal is the same "
            "`401 passkey_sign_in_failed`, whether we know the passkey or not. Browsers only: the session is a cookie."
        ),
        responses={**HERE, 401: {"description": "`passkey_sign_in_failed`"}, **rate_limit.RESPONSES},
        openapi_extra=credential("a passkey of an administrator"),
    )
    def sign_in(
        body: SignInPasskeyRequest,
        request: Request,
        db: Session = Depends(get_db),
        auth_service: UnifiedAuthService = Depends(get_auth_service),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger),
    ) -> Any:
        rate_limit.enforce(request, "admin_sign_in", ip=client_ip(request))
        place = passkeys.place_of(request)
        bound = request.cookies.get(_cookie(request)[0]) or ""
        row: Optional[AdminRow] = None
        admin_type = body.admin_type if PRINCIPALS.get(body.admin_type) is not None else AdminType.TENANT_ADMIN_TYPE.value
        try:
            passkey = passkeys.answered(db, place, _sign_in_purpose(bound), body.credential)
            principal = PRINCIPALS.get(passkey.principal)
            if principal is None or principal.find_admin is None or principal.complete_sign_in is None:
                raise PasskeyRefused("nobody")
            admin_type = principal.name
            row = principal.find_admin(db, passkey.admin_id)
            tenant_id = getattr(row, "tenant_id", None)
            if row is None or not row.is_active:
                raise PasskeyRefused("nobody" if row is None else "deactivated")
            if not address.admits(installation_wide=principal.platform_wide, tenant_id=tenant_id):
                raise PasskeyRefused("another_address")
            if (body.admin_type and body.admin_type != admin_type) or (body.tenant_id and body.tenant_id not in (address.SELF, tenant_id)):
                raise PasskeyRefused("another_tenant")
        except PasskeyRefused as refused:
            known = getattr(refused, "passkey", None)
            if known is not None:
                owner = PRINCIPALS.get(known.principal)
                row = owner.find_admin(db, known.admin_id) if owner is not None and owner.find_admin else None
                admin_type = known.principal
            if row is not None:
                fresh_proof.tell_of_a_copy(db, row, refused)
            here = address.current()
            audit.log(
                action="admin_login_passkey_failed", db=db, admin=row, admin_type=admin_type, success=False,
                tenant_id=getattr(row, "tenant_id", None) if row is not None else (here.tenant_id if here else None),
                resource_type="auth", resource_id=str(row.id) if row is not None else None,
                details={"reason": refused.reason, "passkey_id": known.id if known is not None else None},
                ip_address=client_ip(request), request_method=request.method, request_path=str(request.url.path),
            )
            raise Refusal(
                401, "passkey_sign_in_failed",
                "We could not sign you in with this passkey. Try another one, or sign in with your password.",
            ) from None

        finished(row, db, audit, request, action="admin_login_passkey", admin_type=admin_type,
                 second_factor=factors.PASSKEY, passkey_id=passkey.id)
        where = {"ip_address": client_ip(request), "user_agent": request.headers.get("user-agent")}
        if admin_type == AdminType.TENANT_ADMIN_TYPE.value:
            result = auth_service.issue_tenant_admin_login(row, row.tenant_id, db, second_factor=factors.PASSKEY, **where)
        else:
            result = principal.complete_sign_in(
                auth_service, row, {"admin_id": row.id, "second_factor": factors.PASSKEY}, db, **where)
        return browser_session.deliver(request, result)

    # ── After the password ──────────────────────────────────────────

    @router.post(
        "/2fa/passkey",
        response_model=BrowserOptions,
        summary="The second step with a passkey: what to ask the browser",
        description="The answer goes to `POST /v1/admin/users/login/2fa` as `passkey`. 404 when the person has none here.",
        responses={**HERE, 404: {"description": "`no_passkey_here`"}, **rate_limit.RESPONSES},
        openapi_extra=credential("the sign-in's second-step token"),
    )
    def ask_second_step(body: StepRequest, request: Request, db: Session = Depends(get_db)) -> BrowserOptions:
        rate_limit.enforce(request, "admin_passkey_question")
        token = browser_session.second_step_token(request, body.temp_token)
        claims = decode_second_step_token(db, token, "2fa_challenge", expired="The sign-in took too long. Please sign in again.")
        principal = PRINCIPALS.get(claims.get("admin_type"))
        row = principal.find_admin(db, claims.get("admin_id")) if principal is not None and principal.find_admin else None
        if principal is None or row is None:
            raise HTTPException(401, "Invalid 2FA state")
        return _own_question(request, db, principal.name, row, second_step_purpose(token))

    @router.post(
        "/2fa/enroll/passkey/options",
        response_model=BrowserOptions,
        summary="Set up a passkey at sign-in: what to ask the browser",
        responses={**HERE, **account_lock.RESPONSES, **rate_limit.RESPONSES},
        openapi_extra=credential("the sign-in's second-step token"),
    )
    def ask_to_enrol(
        body: StepRequest, request: Request, db: Session = Depends(get_db),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger),
    ) -> BrowserOptions:
        token = browser_session.second_step_token(request, body.temp_token)
        row, claims, had, _rule = enrolling_admin(token, db, audit, request)
        rate_limit.enforce(request, "admin_mfa_change", account=account_of(claims["admin_type"], row))
        place = passkeys.place_of(request)
        return BrowserOptions(options=passkeys.options_to_add(
            place, _enrol_purpose(token), principal_name=claims["admin_type"], admin=row, where=_where(db, row),
            here=had.here(place.rp_id)))

    @router.post(
        "/2fa/enroll/passkey",
        response_model=SignInResponse,
        response_model_exclude_unset=True,
        summary="Set up a passkey at sign-in, and sign in",
        description="Adds the passkey and completes the sign-in. `recovery_codes` are shown this once.",
        responses={**HERE, 401: {"description": "`passkey_not_right`, or the step ran out"}, **account_lock.RESPONSES, **rate_limit.RESPONSES},
        openapi_extra=credential("the sign-in's second-step token and the new passkey"),
    )
    def enrol(
        body: EnrollPasskeyRequest, request: Request, db: Session = Depends(get_db),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger),
    ) -> Any:
        token = browser_session.second_step_token(request, body.temp_token)
        row, claims, _had, _rule = enrolling_admin(token, db, audit, request)
        admin_type = claims["admin_type"]
        rate_limit.enforce(request, "admin_second_step", account=account_of(admin_type, row))
        passkey, codes = _keep(request, db, audit, row, admin_type, body.name, body.credential, _enrol_purpose(token), how="set_up_at_sign_in", once=(token, claims))
        return signed_in_by_enrolling(row, claims, codes, factors.PASSKEY, db, audit, request)

    return router


def _enrol_purpose(token: str) -> str:
    return f"enrol {passkeys.token_digest(token)}"


def _where(db: Session, row: AdminRow) -> str:
    """The tenant's name, for the browser's list of passkeys."""
    from app.database.models.tenant import Tenant

    tenant_id = getattr(row, "tenant_id", None)
    tenant = db.get(Tenant, tenant_id) if tenant_id else None
    return "" if tenant is None else tenant.display_name or tenant.name


def _own_question(request: Request, db: Session, admin_type: str, row: AdminRow, purpose: str) -> BrowserOptions:
    place = passkeys.place_of(request)
    here = factors.of(db, admin_type, row).here(place.rp_id)
    if not here:
        raise Refusal(404, "no_passkey_here", "You have no passkey for this address of the console.")
    return BrowserOptions(options=passkeys.options_to_use(place, purpose, here))


def _keep(
    request: Request, db: Session, audit: UnifiedAdminAuditLogger, row: AdminRow, admin_type: str, name: str,
    answer: Dict[str, Any], purpose: str, *, how: str, once: Optional[tuple] = None,
) -> tuple:
    """The new passkey, stored, and recovery codes if it is the first second
    factor. `once`: the token and claims of a sign-in step that this uses up."""
    place = passkeys.place_of(request)
    try:
        new = passkeys.made(db, place, purpose, answer)
    except PasskeyRefused as refused:
        _audit_self_service(
            audit, db, row, request, action="admin_passkey_added", success=False,
            details={"username": row.username, "reason": refused.reason})
        raise Refusal(401, "passkey_not_right", "This passkey was not accepted. Try again.") from None
    if once is not None:
        token, claims = once
        ends = datetime.fromtimestamp(float(claims["exp"]), timezone.utc)
        if not passkeys.use_once(db, passkeys.token_digest(token), ends):
            raise HTTPException(409, "This sign-in was used already. Please sign in again.")
    # One at a time from here, and asked again: another request may have set
    # up a second factor since.
    row = factors.locked(db, row)
    had = factors.of(db, admin_type, row)
    if once is not None and had.any and not once[1].get("proved"):
        raise HTTPException(409, "Two-factor authentication is already enabled. Please sign in again.")
    passkey = passkeys.keep(db, place, new, principal_name=admin_type, admin=row, name=name)
    codes = factors.first_codes(db, admin_type, row, had)
    _record(request, db, row, admin_type, "admin_passkey_added", after=passkey, how=how)
    db.commit()
    notify.send(row, "passkey_added", passkey.name, db=db)
    return passkey, codes


def _record(
    request: Request, db: Session, row: AdminRow, admin_type: str, action: str, *,
    before: Optional[Dict[str, Any]] = None, after: Optional[AdminPasskey] = None, **details: Any,
) -> None:
    """One of a person's passkeys changed: what it was and what it is."""
    admin_audit.record(
        request, db, row, admin_type, action=action, resource_type="admin_passkey", before=before, after=after,
        details={"username": row.username, **details})


def create_passkey_router() -> APIRouter:
    """A signed-in administrator's own passkeys (mounted under /admin/users/me)."""
    router = APIRouter(prefix="/admin/users/me", tags=["Passkeys"])

    @router.get("/passkeys", response_model=PasskeyList, summary="Your passkeys")
    def list_mine(own: tuple = Depends(own_admin_row), db: Session = Depends(get_db)) -> PasskeyList:
        row, admin_type = own
        main = address.public_url(getattr(row, "tenant_id", None), address.CONSOLE, db)
        return PasskeyList(
            passkeys=[_shown(one) for one in factors.of(db, principal_name(admin_type), row).passkeys],
            most=passkeys.MOST_PASSKEYS,
            console_address=main.split("://", 1)[-1].split(":")[0] if main else None,
        )

    @router.post(
        "/proof/passkey",
        response_model=BrowserOptions,
        summary="A fresh proof with a passkey: what to ask the browser",
        description="The browser's answer goes, as `passkey`, into the request of the act it was asked for.",
        responses={**HERE, 404: {"description": "`no_passkey_here`"}, **rate_limit.RESPONSES},
    )
    def ask_for_proof(
        body: ProofRequest, request: Request, own: tuple = Depends(own_admin_row), db: Session = Depends(get_db),
    ) -> BrowserOptions:
        row, admin_type = own
        rate_limit.enforce(request, "admin_passkey_question")
        return _own_question(request, db, principal_name(admin_type), row, fresh_proof.purpose_of(request, body.act, body.about))

    @router.post(
        "/passkeys/options",
        response_model=BrowserOptions,
        summary="Add a passkey: what to ask the browser",
        description=(
            "Takes a fresh proof: the current password from somebody who has no second factor yet, else the one they "
            "have. The question is good for five minutes, once, in this session."
        ),
        responses={**fresh_proof.RESPONSES, **HERE, **rate_limit.RESPONSES},
    )
    def ask_to_add(
        request: Request, proof: Optional[FreshProof] = None, own: tuple = Depends(own_admin_row),
        db: Session = Depends(get_db), audit: UnifiedAdminAuditLogger = Depends(get_audit_logger),
    ) -> BrowserOptions:
        row, admin_type = own
        name = principal_name(admin_type)
        place = passkeys.place_of(request)
        fresh_proof.require(request, db, audit, row, admin_type, proof, fresh_proof.ADD_PASSKEY)
        return BrowserOptions(options=passkeys.options_to_add(
            place, _add_purpose(request), principal_name=name, admin=row, where=_where(db, row),
            here=factors.of(db, name, row).here(place.rp_id)))

    @router.post(
        "/passkeys",
        response_model=AddedPasskey,
        status_code=201,
        summary="Add a passkey",
        description="The one the browser made for `POST /v1/admin/users/me/passkeys/options`. Audited, and told by e-mail.",
        responses={**HERE, 401: {"description": "`passkey_not_right`; or no session"}, **rate_limit.RESPONSES},
    )
    def add(
        body: NewPasskeyRequest, request: Request, own: tuple = Depends(own_admin_row),
        db: Session = Depends(get_db), audit: UnifiedAdminAuditLogger = Depends(get_audit_logger),
    ) -> AddedPasskey:
        row, admin_type = own
        rate_limit.enforce(request, "admin_mfa_change", account=account_of(admin_type, row))
        passkey, codes = _keep(
            request, db, audit, row, principal_name(admin_type), body.name, body.credential, _add_purpose(request), how="added")
        return AddedPasskey(passkey=_shown(passkey), recovery_codes=codes)

    def mine(db: Session, row: AdminRow, admin_type: Any, passkey_id: str) -> AdminPasskey:
        found = db.query(AdminPasskey).filter(
            AdminPasskey.id == passkey_id, AdminPasskey.principal == principal_name(admin_type),
            AdminPasskey.admin_id == str(row.id)).first()
        if found is None:
            raise Refusal(404, "passkey_not_found", "You have no such passkey.")
        return found

    @router.patch("/passkeys/{passkey_id}", response_model=Passkey, summary="Name a passkey",
                  responses={404: {"description": "`passkey_not_found`"}})
    def rename(
        passkey_id: str, body: RenameRequest, request: Request, own: tuple = Depends(own_admin_row),
        db: Session = Depends(get_db), audit: UnifiedAdminAuditLogger = Depends(get_audit_logger),
    ) -> Passkey:
        row, admin_type = own
        passkey = mine(db, row, admin_type, passkey_id)
        before, passkey.name = admin_audit.snapshot(passkey), body.name
        _record(request, db, row, admin_type, "admin_passkey_renamed", before=before, after=passkey)
        db.commit()
        return _shown(passkey)

    @router.post(
        "/passkeys/{passkey_id}/remove",
        response_model=PasskeyList,
        summary="Remove a passkey",
        description=(
            "Takes a fresh proof. Refused (409 `last_second_factor`) when nothing else would be left that signs the "
            "caller in here and administrators must have a second factor. Every other session of the caller ends: "
            "whoever has the device is out."
        ),
        responses={
            **fresh_proof.RESPONSES, 404: {"description": "`passkey_not_found`"},
            409: {"description": "`last_second_factor`"}, **rate_limit.RESPONSES,
        },
    )
    def remove(
        passkey_id: str, body: FreshProof, request: Request, own: tuple = Depends(own_admin_row),
        db: Session = Depends(get_db), audit: UnifiedAdminAuditLogger = Depends(get_audit_logger),
    ) -> PasskeyList:
        row, admin_type = own
        name = principal_name(admin_type)

        def check(row: AdminRow) -> AdminPasskey:
            """The passkey, if it can go. What stays has to sign the person in
            where the removed one did."""
            passkey, had = mine(db, row, admin_type, passkey_id), factors.of(db, name, row)
            rule = factors.rule_of(db, PRINCIPALS.get(name), row)
            app = [factors.TOTP] if had.app and not rule.passkeys_only else []
            here = passkeys.rp_id_of(request) or passkey.rp_id
            if passkey.rp_id == here:
                refuse_going_without(db, row, name, [one for one in had.here(here) if one.id != passkey_id] + app)
            return passkey

        check(row)
        method = fresh_proof.require(request, db, audit, row, admin_type, body, fresh_proof.REMOVE_PASSKEY)
        row = factors.locked(db, row)
        gone = check(row)
        before = admin_audit.snapshot(gone)
        db.delete(gone)
        db.flush()
        if not factors.of(db, name, row).any:
            recovery_codes.revoke_all(db, name, row.id)
        ended = end_other_sessions(request, db, row, "second_factor_removed")
        _record(request, db, row, admin_type, "admin_passkey_removed", before=before, proved_with=method, signed_out=ended)
        db.commit()
        notify.send(row, "passkey_removed", before["name"], db=db)
        return list_mine(own=(row, admin_type), db=db)

    return router


def _add_purpose(request: Request) -> str:
    return f"add {getattr(request.state, 'admin_session_id', None) or ''}"
