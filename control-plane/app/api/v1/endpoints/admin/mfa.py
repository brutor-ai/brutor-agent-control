# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Two-Factor Authentication (2FA) endpoints for admin users: the authenticator
app, the recovery codes, and the second step of a sign-in. Passkeys have a
module of their own (`passkeys.py`), which uses what is here.

Endpoints:
    POST /admin/users/me/2fa/setup    — Generate TOTP secret + QR code (takes a fresh proof)
    POST /admin/users/me/2fa/verify   — Verify code, enable 2FA, return recovery codes
    POST /admin/users/me/2fa/disable  — Remove the app (takes a fresh proof)
    POST /admin/users/me/2fa/recovery-codes — New recovery codes (takes a fresh proof)
    GET  /admin/users/me/2fa/status   — What second factors the caller has, and must have
    POST /admin/users/login/2fa       — Complete login with a passkey, a TOTP or a recovery code
    POST /admin/users/login/2fa/enroll/setup   — Enrol at sign-in: QR code
    POST /admin/users/login/2fa/enroll/verify  — Enrol at sign-in: verify, sign in

The last two exist for the rule that administrators have a second factor
(`app/services/mfa/factors.py`): a password sign-in of one without it issues
no session but a `2fa_enrollment` token, and these two routes and the two for
a passkey are the only thing that token opens. They run the same setup and
verification as the signed-in pair.

Whoever changes how they sign in proves it is them, in the request itself
(`app/core/admin_user/fresh_proof.py`): somebody else's open session is not
enough.

Every route here is rate limited (`app/middleware/rate_limit.py`): the
second step per address and per account, a signed-in administrator's
changes per account. A wrong code never locks an account; it is counted
toward the account's proof of work (`app/core/admin_user/lockout.py`), so the
next try needs the password and the work again.

Recovery codes (`app/services/mfa/recovery_codes.py`) are made when 2FA is
enabled, hashed, and each is good once. An administrator who has lost both
asks another administrator for a reset (`mfa_resets.py`); the operator's
break-glass command is `python main.py admin-2fa-reset`.
"""

from app.core.operation_permissions import credential
from app.core.password_rule import NewPassword
from datetime import datetime, timezone
from typing import Any, Dict, List, NoReturn, Optional, Tuple

from fastapi import APIRouter, HTTPException, Depends, Request
from pydantic import Field, ConfigDict, model_validator
from app.core.model_base import BrutorModel
from sqlalchemy.orm import Session

from app.api.v1.models.admin.admin_rbac import SignInResponse
from app.core.sync_bridge import block_on
from app.database import get_db
from app.constants.admin import AdminType
from app.composition.hooks import HOOKS, TENANT_ADMIN_PASSWORD_CHANGED
from app.composition.principals import PRINCIPALS
from app.core import account_lock
from app.core.admin_user import browser_session, cli_sessions, fresh_proof, lockout
from app.core.admin_user.fresh_proof import FreshProof
from app.core.admin_user.dependencies import get_audit_logger, get_current_admin
from app.core.admin_user.services.audit_logger import UnifiedAdminAuditLogger
from app.core.admin_user.services.session_revocation import announce_administrator_change, deactivate_admin_sessions
from app.services import admin_audit, issuer_keys
from app.services.tenant import address
from app.core.refusal import Refusal
from app.services.mfa import factors, notify, passkeys, recovery_codes
from app.services.mfa.webauthn_answers import PasskeyRefused
from app.services.mfa.totp_service import (
    generate_totp_setup,
    seal_totp_secret,
    verify_sealed_totp_code,
)
from app.middleware import rate_limit
from app.middleware.trusted_proxies import client_ip


# An administrator row of whichever principal is calling. Every principal's
# rows carry the same set of TOTP and password columns, so the 2FA endpoints
# operate on any of them; the principal is asked only for the row itself.
AdminRow = Any


def principal_name(admin_type) -> str:
    """The principal's name, from an `AdminType` member or a plain string."""
    return getattr(admin_type, "value", admin_type)


def account_of(admin_type, row: AdminRow) -> str:
    """The account a rate limit keys a signed-in or half-signed-in
    administrator by."""
    return f"{principal_name(admin_type)}:{row.id}"


def forget_failures(request: Request, admin_type, row: AdminRow) -> None:
    """A completed sign-in: the sign-in guard forgets the account's wrong
    answers, under every name it may have counted them."""
    lockout.guard_of(request.app).succeeded(
        *lockout.names_of(principal_name(admin_type), getattr(row, "tenant_id", None), row.username),
        ip=client_ip(request),
    )


def _resolve_admin_row(admin, admin_type: str, db: Session) -> AdminRow:
    """Look up the live admin row matching the JWT-derived identity.

    Re-queries (rather than trusting the dependency-injected
    object) because the caller may mutate TOTP fields in place and
    we want a session-attached row to commit. Raises 404 if the
    row no longer exists — covers the edge case where the admin
    was deleted between issuing the token and using it.

    The calling principal finds its own row. A type that is
    not a registered principal has none: 403, never some other principal's.
    """
    principal = PRINCIPALS.get(admin_type)
    if principal is None or principal.find_admin is None:
        raise HTTPException(403, "Unknown administrator type")
    row = principal.find_admin(db, admin.id)
    if not row:
        raise HTTPException(404, "Admin not found")
    return row


def own_admin_row(
    admin_and_type: tuple = Depends(get_current_admin), db: Session = Depends(get_db)
) -> tuple:
    """The caller's own administrator row and type, as a dependency: a caller
    with no row of its own (a service account, a type nobody registered) is
    refused before the body is looked at."""
    admin, admin_type = admin_and_type
    return _resolve_admin_row(admin, admin_type, db), admin_type


def _audit_self_service(
    audit: UnifiedAdminAuditLogger,
    db: Session,
    row: AdminRow,
    request: Optional[Request],
    *,
    action: str,
    success: bool = True,
    details: Optional[dict] = None,
) -> None:
    """Audit an admin self-service security action.

    The actor is the resolved admin row itself, so we pass it as
    `admin=` and let the logger file it in its principal's trail. `details` MUST never carry TOTP secrets,
    codes, recovery codes, or passwords — booleans/usernames only.
    """
    audit.log(
        action=action,
        db=db,
        admin=row,
        success=success,
        resource_type="admin_user",
        resource_id=str(row.id),
        details=details or {},
        ip_address=client_ip(request),
        request_method=request.method if request else None,
        request_path=str(request.url.path) if request else None,
    )


# ── Enrolment, shared by the signed-in routes and the sign-in routes ──

def begin_totp_setup(
    row: AdminRow, db: Session, audit: UnifiedAdminAuditLogger, request: Optional[Request]
) -> dict:
    """Generate a TOTP secret for `row`, store it sealed and not yet enabled,
    and return what the authenticator app needs. Refuses an account that
    already has 2FA: its secret is replaced only after it was disabled, which
    takes the current code."""
    if row.totp_enabled:
        raise HTTPException(409, "2FA is already enabled. Disable it first to reconfigure.")

    result = generate_totp_setup(
        username=row.username,
        email=row.email,
    )

    # Store secret temporarily (not yet enabled — user must verify first)
    row.totp_secret = seal_totp_secret(row, result.secret)
    row.totp_enabled = False
    # A new secret's codes were never seen: none of its steps is spent.
    row.totp_last_step = None
    db.commit()

    # No secret/QR material is logged — just that setup began.
    _audit_self_service(
        audit, db, row, request,
        action="mfa_2fa_setup",
        details={"username": row.username},
    )

    return {
        "secret": result.secret,
        "provisioning_uri": result.provisioning_uri,
        "qr_code": result.qr_code_base64,
    }


def require_totp_setup_in_progress(row: AdminRow) -> None:
    """A code can be verified only against a pending secret."""
    if not row.totp_secret:
        raise HTTPException(400, "No 2FA setup in progress. Call /setup first.")
    if row.totp_enabled:
        raise HTTPException(409, "2FA is already enabled")


def enable_totp(
    row: AdminRow, db: Session, audit: UnifiedAdminAuditLogger, request: Optional[Request], admin_type
) -> list:
    """Turn the app on for `row`, whose code the caller has just verified, and
    return its recovery codes (shown this once, stored hashed); none when the
    account had a second factor, whose codes go on working."""
    had = factors.of(db, principal_name(admin_type), row)
    row.totp_enabled = True
    row.totp_verified_at = datetime.now(timezone.utc)
    codes = factors.first_codes(db, principal_name(admin_type), row, had)
    db.commit()

    # Log enablement — never the verification code or recovery codes.
    _audit_self_service(
        audit, db, row, request,
        action="mfa_2fa_enable",
        details={"username": row.username, "enabled": True, "recovery_codes": len(codes)},
    )

    # Tell the administrator. The change is committed; a notice that cannot
    # be sent is logged and alerted, never dropped in silence.
    notify.send(row, "2fa_enabled", db=db)

    return codes


# ── The second step of a sign-in, shared by the code and the enrolment ──


def decode_second_step_token(db: Session, temp_token: str, expected_type: str, *, expired: str) -> dict:
    """The claims of a token a password sign-in handed out, if it is of
    `expected_type`; 401 otherwise. The sign-in issuer signed it
    (`app/services/issuer_keys.py`): verified with the key its `kid` names
    and that key's algorithm. A `2fa_challenge` opens the code step and a
    `2fa_enrollment` opens the enrolment step, never the other way round:
    with one check for both, a token for enrolling could stand in for a code."""
    try:
        payload = issuer_keys.verify(db, issuer_keys.SIGN_IN, temp_token)
    except issuer_keys.ExpiredToken:
        raise HTTPException(401, expired)
    except issuer_keys.InvalidToken:
        raise HTTPException(401, "Invalid 2FA token")
    if payload.get("type") != expected_type:
        raise HTTPException(401, "Invalid token type")
    # Begun at another address: nobody's here.
    if not address.admits(
        installation_wide=PRINCIPALS.is_platform_wide(payload.get("admin_type")), tenant_id=payload.get("tenant_id")
    ):
        raise HTTPException(401, "Invalid 2FA token")
    return payload


def refuse_deactivated_account(
    row: AdminRow, db: Session, audit: UnifiedAdminAuditLogger, request: Request,
    *, action: str, admin_type: str,
) -> None:
    """423 `deactivated` for a deactivated account (`app/core/account_lock.py`)."""
    if not row.is_active:
        _audit_self_service(
            audit, db, row, request,
            action=action,
            success=False,
            details={"username": row.username, "admin_type": admin_type, "reason": "deactivated"},
        )
        raise account_lock.refusal(row)


def second_step_purpose(token: str) -> str:
    """What a passkey's challenge is sealed for at the second step of the
    sign-in `token` stands for."""
    return f"second step {passkeys.token_digest(token)}"


def with_ways(request: Request, db: Session, result: Dict[str, Any]) -> Dict[str, Any]:
    """The answer of a sign-in step that owes a second factor, with how this
    person can go on, best first: `second_factors` for one they have,
    `enroll_with` for one to set up. Any other answer as it is.

    A CLI session that only a passkey could complete is refused: a terminal has
    none, and the device sign-in is the way."""
    claims = _claims_of(db, result)
    if claims is None:
        return result
    principal = PRINCIPALS.get(result.get("admin_type"))
    row = principal.find_admin(db, claims.get("admin_id")) if principal is not None and principal.find_admin else None
    if principal is None or row is None:
        return result
    rule = factors.rule_of(db, principal, row)
    if result.get("requires_2fa_enrollment"):
        return {**result, "enroll_with": [factors.PASSKEY] if rule.passkeys_only else [factors.PASSKEY, factors.TOTP]}
    had, rp_id = factors.of(db, principal.name, row), passkeys.rp_id_of(request)
    ways = factors.ways(had, rule, rp_id, recovery_codes.remaining(db, principal.name, row.id))
    if cli_sessions.CliSignIn.of_claims(claims) is not None and (rule.passkeys_only or not {*ways} - {factors.PASSKEY}):
        raise in_the_browser()
    return {
        **result,
        "second_factors": ways,
        "passkeys_at": had.elsewhere(rp_id),
        "passkeys_only": rule.passkeys_only,
    }


def _claims_of(db: Session, result: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    token = result.get("temp_token")
    if not token or not (result.get("requires_2fa") or result.get("requires_2fa_enrollment")):
        return None
    return issuer_keys.verify(db, issuer_keys.SIGN_IN, token)


def in_the_browser() -> Refusal:
    return Refusal(
        403, "sign_in_with_browser",
        "This account signs in with a passkey, which a terminal does not have. Run `brutor login` and approve it in "
        "the Admin Console.",
    )


def count_wrong_code(
    row: AdminRow, db: Session, audit: UnifiedAdminAuditLogger, request: Request,
    *, action: str, admin_type: str, reason: str = "code",
) -> NoReturn:
    """A wrong second-step code: mirrored on the row, counted toward the
    account's proof of work (the next sign-in needs the password and the work
    again), audited, and refused with 401. Always raises."""
    failures = lockout.count_failure(row, db)
    lockout.guard_of(request.app).failed(
        lockout.account_name(admin_type, getattr(row, "tenant_id", None), row.username), client_ip(request)
    )
    _audit_self_service(
        audit, db, row, request,
        action=action,
        success=False,
        details={
            "username": row.username,
            "admin_type": admin_type,
            "failed_attempts": failures,
            "reason": reason,
        },
    )
    if reason == "code":
        raise HTTPException(401, "Invalid 2FA code")
    raise HTTPException(401, "This passkey was not accepted. Try again, or use another way.")


def finished(
    row: AdminRow, db: Session, audit: UnifiedAdminAuditLogger, request: Request,
    *, action: str, admin_type: str, second_factor: str, **details: Any,
) -> None:
    """A sign-in is complete with its second factor: only now is it the last
    one, are wrong answers forgotten, and is it written down. (Not at the
    password: a leaked one without the second factor must never show up as a
    sign-in, nor clear what wrong codes cost.)"""
    row.last_login = datetime.now(timezone.utc)
    lockout.clear(row)
    db.commit()
    forget_failures(request, admin_type, row)
    _audit_self_service(
        audit, db, row, request, action=action, success=True,
        details={"username": row.username, "admin_type": admin_type, "second_factor": second_factor, **details},
    )


# ── Request/Response Models ─────────────────────────────────────

class TotpVerifyRequest(BrutorModel):
    model_config = ConfigDict(extra="forbid")

    code: str = Field(..., min_length=6, max_length=8, description="6-digit TOTP code")


class SecondFactorStatus(BrutorModel):
    """How the caller proves who they are, and what is asked of them."""

    enabled: bool = Field(..., description="Whether the caller has an authenticator app")
    verified_at: Optional[str] = Field(None, description="Since when (ISO 8601)")
    passkeys: int = Field(..., description="How many passkeys the caller has, at every address of the console")
    recovery_codes_remaining: int
    required: bool = Field(..., description="Whether the caller must have a second factor")
    passkeys_only: bool = Field(..., description="Whether administrators here use passkeys only")
    prove_with: List[str] = Field(
        ..., description="What a fresh proof can be given with, best first: passkey, totp, recovery_code, password"
    )


class TwoFactorLoginRequest(BrutorModel):
    model_config = ConfigDict(extra="forbid")

    temp_token: Optional[str] = Field(
        None,
        description=(
            "Temporary token from password login. A browser sends none: its token is the "
            "second-step cookie the password step set."
        ),
    )
    code: Optional[str] = Field(
        None, min_length=6, max_length=20,
        description="A 6-digit TOTP code, or a recovery code (`XXXX-XXXX-XXXX`; dashes, spaces and case do not matter)",
    )
    passkey: Optional[Dict[str, Any]] = Field(
        None, description="Instead of a code: the browser's answer to `POST /v1/admin/users/login/2fa/passkey`"
    )

    @model_validator(mode="after")
    def one_of_the_two(self) -> "TwoFactorLoginRequest":
        if (self.code is None) == (self.passkey is None):
            raise ValueError("send a code or a passkey's answer")
        return self


class EnrollmentSetupRequest(BrutorModel):
    model_config = ConfigDict(extra="forbid")

    temp_token: Optional[str] = Field(
        None,
        description=(
            "The `2fa_enrollment` token a password sign-in returned with `requires_2fa_enrollment`. "
            "A browser sends none: its token is the second-step cookie the password step set."
        ),
    )


class EnrollmentVerifyRequest(BrutorModel):
    model_config = ConfigDict(extra="forbid")

    temp_token: Optional[str] = Field(
        None,
        description=(
            "The `2fa_enrollment` token a password sign-in returned with `requires_2fa_enrollment`. "
            "A browser sends none: its token is the second-step cookie the password step set."
        ),
    )
    code: str = Field(..., min_length=6, max_length=8, description="6-digit TOTP code from the authenticator app")


class ChangePasswordRequest(BrutorModel):
    model_config = ConfigDict(extra="forbid")

    current_password: str = Field(
        ..., min_length=1,
        description="The admin's current password — required to prevent drive-by password changes from a hijacked session."
    )
    new_password: NewPassword


# ── Router ──────────────────────────────────────────────────────

def create_mfa_router() -> APIRouter:
    router = APIRouter(
        prefix="/admin/users/me/2fa",
        tags=["Two-Factor Authentication"],
    )

    @router.get("/status", summary="Get 2FA status", response_model=SecondFactorStatus)
    def get_2fa_status(
        request: Request,
        admin_and_type: tuple = Depends(get_current_admin),
        db: Session = Depends(get_db),
    ) -> SecondFactorStatus:
        admin, admin_type = admin_and_type
        row = _resolve_admin_row(admin, admin_type, db)
        name = principal_name(admin_type)
        had, rule = factors.of(db, name, row), factors.rule_of(db, PRINCIPALS.get(name), row)
        left = recovery_codes.remaining(db, name, row.id)
        return SecondFactorStatus(
            enabled=had.app,
            verified_at=row.totp_verified_at.isoformat() if row.totp_verified_at else None,
            passkeys=len(had.passkeys),
            recovery_codes_remaining=left,
            required=rule.required,
            passkeys_only=rule.passkeys_only,
            # A GET of the page's own origin names no origin: a passkey that
            # is of another address is refused when it is asked for.
            prove_with=fresh_proof.methods(
                had, rule, passkeys.rp_id_of(request) or next(iter(had.elsewhere(None)), None), left, fresh_proof.ADD_PASSKEY),
        )

    @router.post(
        "/setup",
        summary="Start 2FA setup — generate QR code",
        description=(
            "Gives the caller a new secret for an authenticator app, to be confirmed with a code of it "
            "(`POST /v1/admin/users/me/2fa/verify`). Takes a fresh proof: the current password from somebody who "
            "has no second factor yet, else the one they have."
        ),
        responses={**fresh_proof.RESPONSES, **rate_limit.RESPONSES},
    )
    def setup_2fa(
        request: Request,
        proof: Optional[FreshProof] = None,
        admin_and_type: tuple = Depends(get_current_admin),
        db: Session = Depends(get_db),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger),
    ):
        admin, admin_type = admin_and_type
        row = _resolve_admin_row(admin, admin_type, db)
        rate_limit.enforce(request, "admin_mfa_change", account=account_of(admin_type, row))
        if factors.rule_of(db, PRINCIPALS.get(admin_type), row).passkeys_only:
            raise passkeys_only()
        if row.totp_enabled:
            raise HTTPException(409, "2FA is already enabled. Disable it first to reconfigure.")
        fresh_proof.require(request, db, audit, row, admin_type, proof, fresh_proof.SET_UP_APP)

        return begin_totp_setup(row, db, audit, request)

    @router.post("/verify", summary="Verify TOTP code and enable 2FA")
    def verify_and_enable_2fa(
        req: TotpVerifyRequest,
        request: Request,
        admin_and_type: tuple = Depends(get_current_admin),
        db: Session = Depends(get_db),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger),
    ):
        admin, admin_type = admin_and_type
        row = _resolve_admin_row(admin, admin_type, db)
        rate_limit.enforce(request, "admin_mfa_change", account=account_of(admin_type, row))

        require_totp_setup_in_progress(row)

        # Verify the TOTP code
        if not verify_sealed_totp_code(row, req.code, db):
            raise HTTPException(401, "Invalid verification code. Please try again.")

        codes = enable_totp(row, db, audit, request, admin_type)

        return {
            "enabled": True,
            "recovery_codes": codes,
            "message": "2FA enabled. Save these recovery codes — they won't be shown again.",
        }

    @router.post(
        "/disable",
        summary="Remove the authenticator app",
        description=(
            "Takes a fresh proof. Refused (409 `last_second_factor`) when it is the caller's only second factor "
            "and administrators must have one. Every other session of the caller ends."
        ),
        responses={**fresh_proof.RESPONSES, **rate_limit.RESPONSES},
    )
    def disable_2fa(
        req: FreshProof,
        request: Request,
        admin_and_type: tuple = Depends(get_current_admin),
        db: Session = Depends(get_db),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger),
    ):
        admin, admin_type = admin_and_type
        row = _resolve_admin_row(admin, admin_type, db)
        name = principal_name(admin_type)

        if not row.totp_enabled:
            raise HTTPException(400, "2FA is not enabled")
        # Refused before the proof is looked at, and asked again below.
        refuse_going_without(db, row, name, passkeys_that_do(request, factors.of(db, name, row)))
        method = fresh_proof.require(request, db, audit, row, admin_type, req, fresh_proof.REMOVE_APP)

        row = factors.locked(db, row)
        had = factors.of(db, name, row)
        refuse_going_without(db, row, name, passkeys_that_do(request, had))
        factors.remove_app(row)
        if not had.passkeys:
            recovery_codes.revoke_all(db, name, row.id)
        ended = end_other_sessions(request, db, row, "second_factor_removed")
        db.commit()

        # Security-downgrade event — log it (no code material).
        _audit_self_service(
            audit, db, row, request,
            action="mfa_2fa_disable",
            details={"username": row.username, "enabled": False, "proved_with": method, "sessions_ended": ended},
        )
        notify.send(row, "2fa_disabled", db=db)

        return {"enabled": False, "message": "2FA has been disabled."}

    @router.post(
        "/recovery-codes",
        summary="Make new recovery codes",
        description=(
            "Replaces the caller's recovery codes with new ones, shown this once; the old ones, used "
            "or not, stop working. Takes a fresh proof."
        ),
        responses={**fresh_proof.RESPONSES, **rate_limit.RESPONSES},
    )
    def regenerate_recovery_codes(
        req: FreshProof,
        request: Request,
        own: tuple = Depends(own_admin_row),
        db: Session = Depends(get_db),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger),
    ):
        row, admin_type = own
        principal = principal_name(admin_type)
        if not factors.of(db, principal, row).any:
            raise HTTPException(400, "2FA is not enabled")
        fresh_proof.require(request, db, audit, row, admin_type, req, fresh_proof.NEW_RECOVERY_CODES)

        def state() -> dict:
            # The account's recovery codes are rows of their own; what the
            # record compares is how many are left unused.
            return {
                "id": row.id, "tenant_id": getattr(row, "tenant_id", None), "username": row.username,
                "unused_recovery_codes": recovery_codes.remaining(db, principal, row.id),
            }

        before = state()
        codes = recovery_codes.issue(db, principal, row.id)
        db.flush()
        admin_audit.record(
            request, db, row, admin_type,
            action="mfa_recovery_codes_regenerated", resource_type="admin_user", before=before, after=state(),
        )
        db.commit()
        notify.send(row, "recovery_codes_regenerated", db=db)
        return {"recovery_codes": codes, "message": "Save these recovery codes — they won't be shown again."}

    return router


def passkeys_only() -> Refusal:
    return Refusal(409, "passkeys_only", "Your organization's administrators use passkeys only. Add a passkey instead.")


def passkeys_that_do(request: Request, had: factors.Factors) -> tuple:
    """The passkeys that sign the caller in where the request comes from: those
    of the page's address; all of them for a caller that is no page."""
    return had.here(passkeys.rp_id_of(request)) if browser_session.is_browser(request) else had.passkeys


def refuse_going_without(db: Session, row: AdminRow, admin_type: str, left: Any) -> None:
    """409 when what would be `left` (a list of second factors) is nothing and
    this administrator must have one: the next sign-in would only ask to set
    one up again."""
    if left:
        return
    rule = factors.rule_of(db, PRINCIPALS.get(admin_type), row)
    if rule.passkeys_only:
        raise Refusal(409, "last_second_factor", "Your organization's administrators use passkeys only, and this is "
                                                 "your last one here. Add another first.")
    if rule.required:
        raise Refusal(409, "last_second_factor", "Administrators must have a second factor, and this is your last one. "
                                                 "Add another first.")


def end_other_sessions(request: Request, db: Session, row: AdminRow, reason: str) -> int:
    """End every session of the caller but this one: whoever signed in with
    what was just removed is out. The caller commits."""
    ended = deactivate_admin_sessions(
        db, row, reason, keep_session_id=getattr(request.state, "admin_session_id", None))
    announce_administrator_change(request, row.id, getattr(row, "tenant_id", None))
    return ended


def create_me_router() -> APIRouter:
    """
    Self-service endpoints for the currently-authenticated admin —
    things that should require the caller to already know their
    current password (so a hijacked session cannot silently change the
    password and lock out the real user).
    """
    import bcrypt
    router = APIRouter(prefix="/admin/users/me", tags=["Admin Self-Service"])

    @router.post(
        "/change-password",
        summary="Change the current admin's own password",
        description=(
            "Requires the current password. Only changes the caller's "
            "own password — admins updating other admins still use "
            "PATCH /v1/admin/users/tenant/{id}. Rate limited per account "
            "and address (429 with Retry-After); a wrong current password is "
            "answered 401 and never locks the account."
        ),
        responses={
            400: {"description": "The new password equals the current one"},
            401: {"description": "Not signed in, or the current password is wrong"},
            **account_lock.RESPONSES,
            **rate_limit.RESPONSES,
        },
    )
    def change_my_password(
        req: ChangePasswordRequest,
        request: Request,
        admin_and_type: tuple = Depends(get_current_admin),
        db: Session = Depends(get_db),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger),
    ):
        admin, admin_type = admin_and_type
        # Works for every principal — `_resolve_admin_row` asks it for
        # its row. Sysadmin used to be rejected with
        # "Use the system admin password flow", but no such flow ever
        # existed, so the most-privileged identity on the platform
        # had no way to rotate its password from the UI. Now both
        # types share this endpoint.
        row = _resolve_admin_row(admin, admin_type, db)

        # Re-authenticate with the current password. bcrypt.checkpw
        # raises on malformed hashes, so guard it. bcrypt (cost 12) is
        # ~80ms of pure CPU; this is a threadpool handler, so the verify
        # never touches the event loop.
        def _verify_current() -> bool:
            from app.core.password_rule import password_matches

            try:
                return password_matches(req.current_password, row.password_hash)
            except Exception:
                return False

        # The current password is a secret the caller must know, like the
        # password at sign-in: a deactivated account is refused before it is
        # looked at (423), every try is rate limited per account
        # and address (a stolen session is otherwise an unlimited password
        # oracle), and a wrong one is mirrored on the row's count.
        rate_limit.enforce(request, "admin_reauthentication", account=account_of(admin_type, row))
        refuse_deactivated_account(
            row, db, audit, request, action="admin_password_change", admin_type=principal_name(admin_type)
        )
        ok = _verify_current()
        if not ok:
            failures = lockout.count_failure(row, db)
            _audit_self_service(
                audit, db, row, request,
                action="admin_password_change",
                success=False,
                details={
                    "username": row.username,
                    "reason": "wrong current password",
                    "failed_attempts": failures,
                },
            )
            raise HTTPException(401, "Current password is incorrect")
        lockout.clear(row)

        # Don't let the new password equal the old — cheap check that
        # catches accidental paste-into-both-fields and nudges toward a
        # real rotation.
        if req.current_password == req.new_password:
            raise HTTPException(400, "New password must differ from current password")

        # Every administrator row exposes set_password() with
        # the same bcrypt-hash-and-stamp-updated_at semantics. The hash is
        # another bcrypt cost-12 op — offload it too before the commit.
        row.set_password(req.new_password)
        # A generated first password has now been replaced.
        if getattr(row, "password_change_required", False):
            row.password_change_required = False
        # A stolen token must not outlive the password. This session stays.
        deactivate_admin_sessions(
            db, row, "password_changed",
            keep_session_id=getattr(request.state, "admin_session_id", None),
        )
        announce_administrator_change(request, row.id, getattr(row, "tenant_id", None))
        db.commit()

        # Audit the password rotation — never the old/new password.
        _audit_self_service(
            audit, db, row, request,
            action="admin_password_change",
            details={"username": row.username},
        )
        for told in HOOKS.all(TENANT_ADMIN_PASSWORD_CHANGED):
            told(db=db, admin=row)

        return {"ok": True, "message": "Password changed."}

    return router


def second_factor_of(
    request: Request, db: Session, audit: UnifiedAdminAuditLogger, row: AdminRow, admin_type: str, had: factors.Factors,
    rule: factors.Rule, *, code: Optional[str], passkey: Optional[Dict[str, Any]], purpose: str, action: str,
) -> str:
    """What the second step was given with, when it is right; 401 when not. A
    code or a passkey's answer is spent (committed) the moment it matches.
    `purpose`: what a passkey's challenge was sealed for; `action`: how a wrong
    one is written down."""
    if passkey is not None:
        try:
            passkeys.answered(db, passkeys.place_of(request), purpose, passkey, of=(admin_type, row.id))
        except PasskeyRefused as refused:
            fresh_proof.tell_of_a_copy(db, row, refused)
            count_wrong_code(row, db, audit, request, action=action, admin_type=admin_type, reason=refused.reason)
        db.commit()
        return factors.PASSKEY
    # A 6-digit code is a TOTP code; anything else is tried as a recovery code.
    code = (code or "").strip()
    if len(code) == 6 and code.isdigit():
        if not rule.app_is_good():
            raise Refusal(
                403, "passkeys_only",
                "Your organization's administrators use passkeys only, and the time to add one with your authenticator "
                "app has ended. Use a recovery code, or ask another administrator to reset your second factor.",
            )
        if had.app and verify_sealed_totp_code(row, code, db):
            return factors.TOTP
    elif recovery_codes.spend(db, admin_type, row.id, code):
        return factors.RECOVERY_CODE
    count_wrong_code(row, db, audit, request, action=action, admin_type=admin_type)


def enrolling_admin(
    temp_token: str, db: Session, audit: UnifiedAdminAuditLogger, request: Request
) -> Tuple[AdminRow, dict, factors.Factors, factors.Rule]:
    """The administrator a `2fa_enrollment` token names, if they may set up a
    second factor now, the token's claims, what they have and what is asked of
    them."""
    payload = decode_second_step_token(
        db,
        temp_token,
        "2fa_enrollment",
        expired="The time to set up two-factor authentication ran out. Please sign in again.",
    )
    principal = PRINCIPALS.get(payload.get("admin_type"))
    if principal is None or principal.find_admin is None or principal.complete_sign_in is None:
        raise HTTPException(401, "Invalid 2FA token")
    row = principal.find_admin(db, payload.get("admin_id"))
    # The row and the token have to agree on the tenant.
    if not row or getattr(row, "tenant_id", None) != payload.get("tenant_id"):
        raise HTTPException(401, "Invalid 2FA state")
    refuse_deactivated_account(
        row, db, audit, request, action="admin_login_2fa_enrollment", admin_type=principal.name)
    had = factors.of(db, principal.name, row)
    # The token sets up a FIRST factor. On an account that has one it is spent
    # (or was never owed): changing a factor takes a fresh proof. The one other
    # token is that of somebody who proved a second factor just now and still
    # needs a passkey (`proved`).
    if had.any and not payload.get("proved"):
        raise HTTPException(409, "Two-factor authentication is already enabled. Please sign in again.")
    rule = factors.rule_of(db, principal, row)
    # Handed out only where one is required: nobody else is ever asked here.
    if not rule.required:
        raise HTTPException(401, "Please sign in again.")
    return row, payload, had, rule


def signed_in_by_enrolling(
    row: AdminRow, claims: dict, codes: List[str], second_factor: str, db: Session, audit: UnifiedAdminAuditLogger,
    request: Request,
) -> Any:
    """The sign-in whose person has just set up a second factor: complete only
    now. The answer with its session and the recovery codes, shown this once."""
    from app.core.admin_user.dependencies import get_auth_service

    admin_type = claims["admin_type"]
    deactivate_admin_sessions(db, row, "second_factor_set_up")
    announce_administrator_change(request, row.id, getattr(row, "tenant_id", None))
    finished(row, db, audit, request, action="admin_login_2fa_enrollment", admin_type=admin_type,
             second_factor=second_factor)
    where = {"ip_address": client_ip(request), "user_agent": request.headers.get("user-agent")}
    if admin_type == AdminType.TENANT_ADMIN_TYPE.value:
        result = get_auth_service().issue_tenant_admin_login(
            row, row.tenant_id, db, cli=cli_sessions.CliSignIn.of_claims(claims), second_factor=second_factor, **where)
    else:
        result = PRINCIPALS.get(admin_type).complete_sign_in(
            get_auth_service(), row, {**claims, "second_factor": second_factor}, db, **where)
    return browser_session.deliver(request, {**result, "recovery_codes": codes})


def create_2fa_login_router() -> APIRouter:
    """Separate router for the 2FA login challenge (mounted under /admin/users)."""
    router = APIRouter(prefix="/admin/users", tags=["Authentication"])

    @router.post(
        "/login/2fa",
        summary="Complete login with a passkey or a 2FA code",
        response_model=SignInResponse,
        response_model_exclude_unset=True,
        responses={**account_lock.RESPONSES, **rate_limit.RESPONSES},
        openapi_extra=credential("the sign-in's second-step token and a second-factor code"),
    )
    def login_with_2fa(
        req: TwoFactorLoginRequest,
        request: Request,
        db: Session = Depends(get_db),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger),
    ):
        """
        Second step of 2FA login.

        After password verification returns requires_2fa=true with a temp_token,
        the client calls this endpoint with the temp_token and a TOTP or recovery
        code, or with a passkey's answer (a browser; asked for with
        `POST /v1/admin/users/login/2fa/passkey`). Where administrators use
        passkeys only, a code issues no session: the answer is
        `requires_2fa_enrollment`, to add a passkey.
        Handles every registered principal — the admin_type field
        baked into the challenge JWT names the principal, which looks up
        its administrator and issues its session.
        """

        # Decode the temp token: a `2fa_challenge` and nothing else.
        temp_token = browser_session.second_step_token(request, req.temp_token)
        payload = decode_second_step_token(
            db,
            temp_token,
            "2fa_challenge",
            expired="2FA challenge expired. Please log in again.",
        )
        admin_id = payload.get("admin_id")
        # The sign-in asked for a CLI session: a browser never completes one,
        # and the step's rows are the `cli` channel.
        for_cli = cli_sessions.CliSignIn.of_claims(payload) is not None
        if for_cli:
            cli_sessions.begin_sign_in(request)

        # The challenge names the principal that began the sign-in, and only
        # that principal completes it: it finds its own
        # administrator and, below, issues its own session. A challenge for
        # a type that is not registered — a missing claim, an unknown name,
        # the system administrator where the installation has none — is
        # nobody's: 401. It is never completed as some other principal's;
        # this used to read "system, or else a tenant administrator".
        principal = PRINCIPALS.get(payload.get("admin_type"))
        if principal is None or principal.find_admin is None or principal.complete_sign_in is None:
            raise HTTPException(401, "Invalid 2FA token")
        admin_type = principal.name

        row = principal.find_admin(db, admin_id)
        had = factors.of(db, admin_type, row) if row else None
        if had is None or not had.any:
            raise HTTPException(401, "Invalid 2FA state")

        # A 6-digit code with a ±1-step window is three valid values in a
        # million. Every try is rate limited per address and per account
        # (`admin_second_step`), and a wrong one counts toward the account's
        # proof of work: the next sign-in takes the password and the work
        # again. The password step never clears that count while a second
        # factor is still owed.
        rate_limit.enforce(request, "admin_second_step", account=account_of(admin_type, row))
        refuse_deactivated_account(row, db, audit, request, action="admin_login_2fa", admin_type=admin_type)

        rule = factors.rule_of(db, principal, row)
        if rule.passkeys_only and for_cli:
            raise in_the_browser()

        method = second_factor_of(
            request, db, audit, row, admin_type, had, rule, code=req.code, passkey=req.passkey,
            purpose=second_step_purpose(temp_token), action="admin_login_2fa")

        left = recovery_codes.remaining(db, admin_type, row.id) if method == factors.RECOVERY_CODE else 0
        about = {"recovery_codes_remaining": left} if method == factors.RECOVERY_CODE else {}
        # Passkeys only, and this was another way: it lets the person add one,
        # and no session comes of it before.
        only_to_add = rule.passkeys_only and method != factors.PASSKEY
        if only_to_add:
            db.commit()
            _audit_self_service(
                audit, db, row, request, action="admin_login_passkey_required",
                details={"username": row.username, "admin_type": admin_type, "second_factor": method, **about},
            )
        else:
            finished(row, db, audit, request, action="admin_login_2fa", admin_type=admin_type,
                     second_factor=method, recovery_code=method == factors.RECOVERY_CODE, **about)
        if method == factors.RECOVERY_CODE:
            notify.send(
                row, "recovery_code_used", db=db,
                detail=f"{left} recovery code{'s' if left != 1 else ''} left. Make new ones in the console if you need more.",
            )

        from app.core.admin_user.dependencies import get_auth_service
        auth_service = get_auth_service()
        if only_to_add:
            return browser_session.deliver(request, with_ways(request, db, auth_service.passkey_owed(
                row, payload["tenant_id"], db, proved=method)))

        # The principal issues its own session (and persists its session
        # row: the JWT alone is not enough — the jti must resolve to an
        # active session in verify_token) and answers.
        return browser_session.deliver(request, principal.complete_sign_in(
            auth_service,
            row,
            {**payload, "second_factor": method},
            db,
            ip_address=client_ip(request),
            user_agent=request.headers.get("user-agent"),
        ))

    # ── Enrolment at sign-in ────────────────────────────────────────
    #
    # Unauthenticated like the route above, and like it opened by a token the
    # password step handed out, here a `2fa_enrollment` one: administrators
    # must have a second factor, this one has none, and no session was issued. Wrong codes count as the code step's do and are limited the
    # same way; a deactivated account is refused before anything else is done.

    @router.post(
        "/login/2fa/enroll/setup",
        summary="Enrol in 2FA at sign-in — generate QR code",
        description=(
            "First step of the enrolment a password sign-in asks for with "
            "`requires_2fa_enrollment` (administrators must have a second factor "
            "and this one has none). Takes the `temp_token` "
            "of that answer; returns what `POST /admin/users/me/2fa/setup` returns."
        ),
        responses={**account_lock.RESPONSES, **rate_limit.RESPONSES},
        openapi_extra=credential("the sign-in's second-step token"),
    )
    def enroll_setup(
        req: EnrollmentSetupRequest,
        request: Request,
        db: Session = Depends(get_db),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger),
    ):
        row, claims, _had, rule = enrolling_admin(
            browser_session.second_step_token(request, req.temp_token), db, audit, request)
        if rule.passkeys_only:
            raise passkeys_only()
        rate_limit.enforce(request, "admin_mfa_change", account=account_of(claims["admin_type"], row))
        return begin_totp_setup(row, db, audit, request)

    @router.post(
        "/login/2fa/enroll/verify",
        summary="Enrol in 2FA at sign-in — verify the code and sign in",
        description=(
            "Second step: verifies a code from the authenticator app, enables "
            "2FA and completes the sign-in. Returns the response of a tenant "
            "admin sign-in (`access_token`, ...; for a browser the session cookie "
            "instead) plus `recovery_codes`, which are shown this once."
        ),
        response_model=SignInResponse,
        response_model_exclude_unset=True,
        responses={**account_lock.RESPONSES, **rate_limit.RESPONSES},
        openapi_extra=credential("the sign-in's second-step token and the new second factor's code"),
    )
    def enroll_verify(
        req: EnrollmentVerifyRequest,
        request: Request,
        db: Session = Depends(get_db),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger),
    ):
        row, claims, _had, rule = enrolling_admin(
            browser_session.second_step_token(request, req.temp_token), db, audit, request)
        if rule.passkeys_only:
            raise passkeys_only()
        # The sign-in asked for a CLI session: a browser never completes one,
        # and the step's rows are the `cli` channel.
        if cli_sessions.CliSignIn.of_claims(claims) is not None:
            cli_sessions.begin_sign_in(request)
        admin_type = claims["admin_type"]
        rate_limit.enforce(request, "admin_second_step", account=account_of(admin_type, row))
        require_totp_setup_in_progress(row)

        if not verify_sealed_totp_code(row, req.code.strip(), db):
            count_wrong_code(row, db, audit, request, action="admin_login_2fa_enrollment", admin_type=admin_type)

        codes = enable_totp(row, db, audit, request, admin_type)
        return signed_in_by_enrolling(row, claims, codes, factors.TOTP, db, audit, request)

    return router
