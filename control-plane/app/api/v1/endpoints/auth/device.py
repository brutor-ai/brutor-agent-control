# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# Device sign-in: how the CLI gets a session

The OAuth 2.0 Device Authorization Grant's flow (RFC 8628) and its
vocabulary, for a client that cannot show a sign-in page:

    POST /v1/admin/auth/device                     the client starts (public)
    POST /v1/admin/auth/device/token               the client polls (public)
    GET  /v1/admin/auth/device/{user_code}         the person looks it up (Admin Console)
    POST /v1/admin/auth/device/{user_code}/approve the person approves (Admin Console)
    POST /v1/admin/auth/device/{user_code}/deny    the person denies (Admin Console)

1. The client starts: it gets a `device_code` (its polling secret, 256
   bits), a `user_code` (eight letters of `USER_CODE_ALPHABET`: consonants
   only, none that reads as a digit or another letter, shown `BCDF-GHJK`),
   the Console page to open (`verification_uri`), the polling `interval` and
   `expires_in` (ten minutes).
2. The person signs in to the Admin Console as always (password, second
   factor, lockout rules unchanged), types or follows the code, sees what
   asked (the client's label, the host label it gave, the address it started
   from, its user agent, the scope it wants and the scope approving would
   grant) and approves or denies. Only a Console session (the cookie, with
   its CSRF token) may: a CLI session never approves another.
3. The client's next poll after an approval receives a CLI session
   (`app/core/admin_user/cli_sessions.py`), once: the approver's, with a
   scope no wider than the approver's permissions. Before it, `400
   authorization_pending`; polled sooner than the interval, `400 slow_down`
   and the interval grows by five seconds; denied, `400 access_denied`;
   after ten minutes, `400 expired_token`; any other code, `400
   invalid_grant`.
4. The trail: the lookup's wrong codes, the approval and the denial are the
   person's Console actions (channel `console`). The issue of the session
   (`admin_device_authorization_issued`) is the approver's, through the
   `cli` channel with the polling client's label: the device code is the
   poll's credential and the session it issues is a CLI one. An approval
   that can no longer issue (the approver is gone, deactivated, moved, or
   holds none of what was granted) is recorded as
   `admin_device_authorization_issue_refused`. The polls before a decision
   and an expiry are no rows: nobody is attributable until someone approves.

Neither code is stored, only its SHA-256. Starting is limited per address as
a password sign-in is; a user code is looked up at most a few times per
account and address (`device_user_code`), every wrong one is audited, and a
code lives ten minutes among 20^8 (about 2.6 x 10^10) possible.
"""

from __future__ import annotations

import hashlib
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, List, Literal, NoReturn, Optional

from fastapi import APIRouter, Body, Depends, Request
from pydantic import ConfigDict, Field
from app.core.model_base import BrutorModel
from sqlalchemy.orm import Session

from app.api.v1.models.admin.admin_rbac import MAX_SCOPE_PERMISSIONS
from app.composition.principals import PRINCIPALS
from app.core import audit_attribution
from app.core.admin_user import cli_sessions
from app.core.admin_user.dependencies import get_audit_logger, get_current_admin
from app.core.admin_user.services.audit_logger import UnifiedAdminAuditLogger
from app.core.admin_user.session_kinds import SESSION_KINDS, ClientKind
from app.core.operation_permissions import PUBLIC, credential, declare
from app.core.refusal import Refusal
from app.database import get_db
from app.database.models import admin_device_authorization as device
from app.database.models.admin_device_authorization import AdminDeviceAuthorization
from app.middleware import rate_limit
from app.services import admin_audit
from app.services.tenant import address, standing
from app.middleware.trusted_proxies import client_ip

#: The letters of a user code: twenty consonants, no vowel (no word is
#: spelled), none that reads as a digit or as another letter.
USER_CODE_ALPHABET = "BCDFGHJKLMNPQRSTVWXZ"
USER_CODE_LENGTH = 8

#: How long a device sign-in waits for the person.
EXPIRES_IN = timedelta(minutes=10)
#: The fewest seconds between two polls, at the start.
INTERVAL_SECONDS = 5
#: What a poll sooner than the interval adds to it (RFC 8628 §3.5).
SLOW_DOWN_SECONDS = 5
#: How long an ended request is kept before it is swept (its story is in
#: the audit trail).
KEEP_ENDED = timedelta(days=1)

DEVICE_CODE_PREFIX = "bdc_"
GRANT_TYPE = "urn:ietf:params:oauth:grant-type:device_code"

#: The Admin Console's page for a user code.
CONSOLE_PATH = "/device"


def _sha256(value: str) -> str:
    """What is stored of a code. Where tenants have an address each, a code
    belongs to the one it was made at: at another nobody knows it."""
    return hashlib.sha256(address.bound(value).encode("utf-8")).hexdigest()


def normalise_user_code(raw: str) -> Optional[str]:
    """`raw` as the code is compared: upper case, without the dash and
    spaces; None when it cannot be a user code."""
    value = "".join(raw.split()).replace("-", "").upper()
    if len(value) != USER_CODE_LENGTH or any(c not in USER_CODE_ALPHABET for c in value):
        return None
    return value


def format_user_code(code: str) -> str:
    return f"{code[:4]}-{code[4:]}"


def _new_user_code() -> str:
    return "".join(secrets.choice(USER_CODE_ALPHABET) for _ in range(USER_CODE_LENGTH))


def _aware(moment: datetime) -> datetime:
    return moment if moment.tzinfo is not None else moment.replace(tzinfo=timezone.utc)


def console_url() -> str:
    """The Admin Console's base URL: the address the sign-in was started at,
    where tenants have one each; `BRUTOR_ADMIN_CONSOLE_PUBLIC_URL`, else
    the one origin `BRUTOR_CORS_ORIGINS` lists; 503 when neither says."""
    from app.env_vars import BRUTOR_ADMIN_CONSOLE_PUBLIC_URL, BRUTOR_CORS_ORIGINS

    here = address.current()
    if here is not None and here.origin:
        return here.origin
    configured = BRUTOR_ADMIN_CONSOLE_PUBLIC_URL.string()
    if configured:
        return str(configured).rstrip("/")
    origins = list(BRUTOR_CORS_ORIGINS.items())
    if len(origins) == 1:
        return origins[0].rstrip("/")
    raise Refusal(
        503, "console_url_unset",
        "The device sign-in needs the Admin Console's address: set BRUTOR_ADMIN_CONSOLE_PUBLIC_URL.",
    )


# ── Models ───────────────────────────────────────────────────────────────

class DeviceAuthorizationRequest(BrutorModel):
    """A client asks for a session (RFC 8628 §3.1)."""

    model_config = ConfigDict(extra="forbid")

    client_kind: Literal[ClientKind.CLI] = Field(
        ClientKind.CLI, description="The kind of session asked for: `cli` (the one a device sign-in issues)"
    )
    scope: Optional[List[str]] = Field(
        None, max_length=MAX_SCOPE_PERMISSIONS,
        description="The permissions asked for, of the approver's; omitted: all the approver holds",
    )
    read_only: bool = Field(False, description="Keep only the approver's read-only permissions")
    host_label: Optional[str] = Field(
        None, max_length=128, description="A name for the machine the client runs on, shown to the approver"
    )


class DeviceAuthorizationResponse(BrutorModel):
    """RFC 8628 §3.2."""

    device_code: str = Field(..., description="The client's polling secret. Never shown to the person")
    user_code: str = Field(..., description="What the person compares and types in the Console (`BCDF-GHJK`)")
    verification_uri: str = Field(..., description="The Admin Console page that takes the code")
    verification_uri_complete: str = Field(..., description="The same page with the code filled in")
    expires_in: int = Field(..., description="Seconds the request waits for the person")
    interval: int = Field(..., description="The fewest seconds between two polls")


class DeviceTokenRequest(BrutorModel):
    """RFC 8628 §3.4."""

    model_config = ConfigDict(extra="forbid")

    device_code: str = Field(..., max_length=128)
    grant_type: Literal[GRANT_TYPE] = Field(GRANT_TYPE, description="RFC 8628's grant type")


class DeviceTokenResponse(BrutorModel):
    """The CLI session an approval issued (RFC 8628 §3.5, a token response)."""

    access_token: str = Field(..., description="The CLI session's opaque `bcs_` token, given once")
    token_type: Literal["bearer"] = "bearer"
    expires_in: int = Field(..., description="Seconds until the session ends at the latest")
    session_kind: ClientKind
    session_id: str
    session_expires_at: str
    idle_timeout_seconds: int
    scope: Optional[List[str]] = Field(None, description="The permissions it may use; null: all the person holds")
    admin_type: str = Field(..., description="The approver's kind of administrator")
    tenant_id: Optional[str] = Field(None, description="The approver's tenant; none for an administrator of no tenant")
    username: str = Field(..., description="The approver: the person the session is")


class DeviceAuthorizationView(BrutorModel):
    """What the person sees before deciding."""

    user_code: str
    client_kind: ClientKind
    client: Optional[str] = Field(None, description="Self-reported: the client's label (X-Brutor-Client)")
    host_label: Optional[str] = Field(None, description="Self-reported: the machine's name the client gave")
    ip_address: Optional[str] = Field(None, description="The address the client started from")
    user_agent: Optional[str] = Field(None, description="Self-reported: the client's User-Agent")
    requested_scope: Optional[List[str]] = Field(None, description="What the client asked for; null: all you hold")
    read_only: bool
    granted_scope: Optional[List[str]] = Field(
        None, description="What approving grants: the request, within your permissions; null: all you hold"
    )
    not_held: List[str] = Field(default_factory=list, description="Asked for, but not yours to grant: left out")
    created_at: str
    expires_at: str


class DeviceDecisionResponse(BrutorModel):
    user_code: str
    status: Literal["approved", "denied"]
    granted_scope: Optional[List[str]] = None


# ── The router ───────────────────────────────────────────────────────────

def require_console_session(
    admin_and_type: tuple = Depends(get_current_admin),
) -> tuple:
    """The person, signed in to the Admin Console (the session cookie): a
    device sign-in is granted there and nowhere else. A CLI session, a
    script's bearer session and automation are refused."""
    if audit_attribution.current_channel() != audit_attribution.Channel.CONSOLE.value:
        raise Refusal(
            403, "console_session_required",
            "A device sign-in is approved in the Admin Console, signed in there.",
        )
    return admin_and_type


declare(require_console_session, "administrator", session="console")


def create_device_authorization_router() -> APIRouter:
    router = APIRouter(prefix="/admin/auth/device", tags=["Authentication"])
    CLI = SESSION_KINDS[ClientKind.CLI]

    def _sweep(db: Session, now: datetime) -> None:
        db.query(AdminDeviceAuthorization).filter(
            AdminDeviceAuthorization.expires_at < now - KEEP_ENDED
        ).delete(synchronize_session=False)

    def _pending(db: Session, raw_code: str) -> Optional[AdminDeviceAuthorization]:
        code = normalise_user_code(raw_code)
        if code is None:
            return None
        row = (
            db.query(AdminDeviceAuthorization)
            .filter(
                AdminDeviceAuthorization.user_code_sha256 == _sha256(code),
                AdminDeviceAuthorization.status == device.PENDING,
            )
            .first()
        )
        if row is None or _aware(row.expires_at) <= datetime.now(timezone.utc):
            return None
        return row

    def _shown(row) -> dict:
        """What the person was shown of the request."""
        return {
            "client_kind": row.client_kind,
            "client": row.client,
            "host_label": row.host_label,
            "client_ip": row.ip_address,
            "client_user_agent": row.user_agent,
            "requested_scope": row.requested_scope,
            "read_only": row.read_only,
        }

    def _audit(audit, db, request, admin, admin_type, *, action, success, row=None, details=None):
        audit.log(
            action=action,
            db=db,
            admin=admin,
            admin_type=admin_type,
            tenant_id=getattr(admin, "tenant_id", None),
            success=success,
            resource_type="device_authorization",
            resource_id=row.id if row is not None else None,
            details={
                **({
                    "client_kind": row.client_kind,
                    "client": row.client,
                    "host_label": row.host_label,
                    "client_ip": row.ip_address,
                    "client_user_agent": row.user_agent,
                    "requested_scope": row.requested_scope,
                    "read_only": row.read_only,
                } if row is not None else {}),
                **(details or {}),
            },
            ip_address=client_ip(request),
            request_method=request.method,
            request_path=str(request.url.path),
        )

    def _found(request, db, audit, admin, admin_type, user_code: str) -> AdminDeviceAuthorization:
        """The pending request a person's code names, charged against the
        lookup limit; a wrong code is audited and answered 404."""
        rate_limit.enforce(
            request, "device_user_code",
            account=f"{getattr(admin_type, 'value', admin_type)}:{admin.id}",
        )
        row = _pending(db, user_code)
        if row is None:
            _audit(audit, db, request, admin, admin_type, action="admin_device_authorization_code_refused",
                   success=False, details={"reason": "no pending sign-in has this code"})
            raise Refusal(
                404, "device_code_not_found",
                "No sign-in waits with this code: check the code your terminal shows, or start again.",
            )
        return row

    def _not_held(admin, row) -> List[str]:
        if row.requested_scope is None:
            return []
        held = set(cli_sessions.held_permissions(admin))
        return sorted(p for p in row.requested_scope if p not in held)

    @router.post(
        "",
        response_model=DeviceAuthorizationResponse,
        summary="Start a device sign-in (RFC 8628)",
        description=(
            "What `brutor login` calls. Public, and limited per address like a password sign-in. "
            "Answers the client's `device_code`, the `user_code` the person compares, the Admin "
            "Console page to open, the polling `interval` and `expires_in` (ten minutes)."
        ),
        responses={**rate_limit.RESPONSES, 503: {"description": "`console_url_unset`"}},
        openapi_extra=PUBLIC,
    )
    def start(
        request: Request,
        body: DeviceAuthorizationRequest = Body(default_factory=DeviceAuthorizationRequest),
        db: Session = Depends(get_db),
    ) -> DeviceAuthorizationResponse:
        rate_limit.enforce(request, "device_authorization")
        base = console_url()
        now = datetime.now(timezone.utc)
        _sweep(db, now)
        from app.composition.permissions import PERMISSIONS

        if body.scope is not None:
            unknown = sorted({p for p in body.scope if not PERMISSIONS.is_registered(p)})
            if unknown:
                raise Refusal(422, "unknown_permission", "Not a permission: " + ", ".join(unknown),
                              permissions=unknown)
        for _ in range(8):
            code = _new_user_code()
            taken = (
                db.query(AdminDeviceAuthorization.id)
                .filter(
                    AdminDeviceAuthorization.user_code_sha256 == _sha256(code),
                    AdminDeviceAuthorization.status == device.PENDING,
                )
                .first()
            )
            if taken is None:
                break
        else:  # pragma: no cover - 8 collisions among 2.6e10 codes
            raise Refusal(503, "device_sign_in_busy", "Try again.")
        device_code = DEVICE_CODE_PREFIX + secrets.token_urlsafe(32)
        db.add(AdminDeviceAuthorization(
            id=str(uuid.uuid4()),
            device_code_sha256=_sha256(device_code),
            user_code_sha256=_sha256(code),
            client_kind=body.client_kind.value,
            client=audit_attribution.current_client(),
            host_label=cli_sessions.bound_host_label(body.host_label),
            ip_address=client_ip(request),
            user_agent=audit_attribution.current_user_agent(request.headers.get("user-agent")),
            requested_scope=sorted(set(body.scope)) if body.scope is not None else None,
            read_only=body.read_only,
            status=device.PENDING,
            interval_seconds=INTERVAL_SECONDS,
            created_at=now,
            expires_at=now + EXPIRES_IN,
        ))
        db.commit()
        shown = format_user_code(code)
        return DeviceAuthorizationResponse(
            device_code=device_code,
            user_code=shown,
            verification_uri=f"{base}{CONSOLE_PATH}",
            verification_uri_complete=f"{base}{CONSOLE_PATH}?user_code={shown}",
            expires_in=int(EXPIRES_IN.total_seconds()),
            interval=INTERVAL_SECONDS,
        )

    @router.post(
        "/token",
        response_model=DeviceTokenResponse,
        summary="Poll a device sign-in for its session (RFC 8628)",
        description=(
            "Public; the `device_code` is the credential. Until the person decides, `400 "
            "authorization_pending`; sooner than `interval`, `400 slow_down` (with the new "
            "`interval`); denied, `400 access_denied`; past ten minutes, `400 expired_token`; a code "
            "that is not a waiting one (or was used), `400 invalid_grant`. After an approval, the "
            "CLI session, once."
        ),
        responses={**rate_limit.RESPONSES, 400: {"description": "The RFC 8628 vocabulary, as `code`"}},
        openapi_extra=credential("the `device_code` of a sign-in the person approved"),
    )
    def token(
        request: Request,
        body: DeviceTokenRequest,
        db: Session = Depends(get_db),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger),
    ) -> DeviceTokenResponse:
        rate_limit.enforce(request, "device_token")
        now = datetime.now(timezone.utc)
        row = None
        if body.device_code.startswith(DEVICE_CODE_PREFIX):
            row = (
                db.query(AdminDeviceAuthorization)
                .filter(AdminDeviceAuthorization.device_code_sha256 == _sha256(body.device_code))
                .first()
            )
        if row is None or row.status == device.ISSUED:
            raise Refusal(400, "invalid_grant", "This device code is not one that waits for a session.")
        # The device code is the poll's credential, whatever else the request
        # presents, and what it issues is a session of the request's kind: the
        # poll's rows are that session's channel (`cli`), never `api_token`.
        audit_attribution.confirm_sign_in(row.client_kind)
        if row.status == device.DENIED:
            raise Refusal(400, "access_denied", "The sign-in was denied in the Admin Console.")
        if row.status == device.EXPIRED or _aware(row.expires_at) <= now:
            if row.status != device.EXPIRED:
                row.status = device.EXPIRED
                db.commit()
            raise Refusal(400, "expired_token", "The sign-in expired: run brutor login again.")

        if row.status == device.PENDING:
            last = row.last_polled_at
            too_soon = last is not None and (now - _aware(last)).total_seconds() < row.interval_seconds
            if too_soon:
                row.interval_seconds = row.interval_seconds + SLOW_DOWN_SECONDS
            row.last_polled_at = now
            db.commit()
            if too_soon:
                raise Refusal(
                    400, "slow_down", f"Poll at most every {row.interval_seconds} seconds.",
                    interval=row.interval_seconds,
                )
            raise Refusal(400, "authorization_pending", "Waiting for the person to approve in the Admin Console.",
                          interval=row.interval_seconds)

        # Approved: the session is issued once. The conditional update makes
        # one of two concurrent polls the one that takes it.
        taken = (
            db.query(AdminDeviceAuthorization)
            .filter(AdminDeviceAuthorization.id == row.id, AdminDeviceAuthorization.status == device.APPROVED)
            .update({AdminDeviceAuthorization.status: device.ISSUED, AdminDeviceAuthorization.issued_at: now},
                    synchronize_session=False)
        )
        if taken != 1:
            raise Refusal(400, "invalid_grant", "This device code is not one that waits for a session.")
        principal = PRINCIPALS.get(row.approver_admin_type)
        admin = (
            principal.find_admin(db, row.approver_admin_id)
            if principal is not None and principal.find_admin is not None else None
        )

        def refuse_issue(reason: str, message: str) -> NoReturn:
            """An approval that can no longer issue its session: recorded in
            the approver's trail (it names their approval), then refused. The
            request is spent either way."""
            audit.log(
                action="admin_device_authorization_issue_refused",
                db=db,
                admin=admin,
                admin_id=None if admin is not None else row.approver_admin_id,
                admin_type=row.approver_admin_type,
                tenant_id=row.approver_tenant_id,
                success=False,
                resource_type="device_authorization",
                resource_id=row.id,
                details={**_shown(row), "reason": reason},
                ip_address=client_ip(request),
                request_method=request.method,
                request_path=str(request.url.path),
            )
            db.commit()
            raise Refusal(400, "access_denied", message)

        if admin is None:
            refuse_issue("approver_gone", "The approver can no longer sign in.")
        if not admin.is_active:
            refuse_issue("approver_inactive", "The approver can no longer sign in.")
        if not principal.platform_wide and getattr(admin, "tenant_id", None) != row.approver_tenant_id:
            refuse_issue("approver_tenant_changed", "The approver can no longer sign in.")
        if row.approver_tenant_id:
            try:
                standing.require(db, row.approver_tenant_id, standing.SESSION)
            except Refusal as refusal:
                refuse_issue(refusal.detail["code"], refusal.detail["message"])
        # Granted again within what the approver holds now: a permission lost
        # since the approval is not handed out.
        try:
            scope = cli_sessions.grant_scope(
                admin, requested=row.granted_scope, read_only=False,
            ) if row.granted_scope is not None else None
        except Refusal:
            # The approver holds none of what was granted any more.
            refuse_issue("scope_lost", "The approver no longer holds what the approval granted.")
        session_token, session = cli_sessions.issue(
            db, principal, admin, scope=scope, ip_address=client_ip(request),
            user_agent=row.user_agent, client=row.client, host_label=row.host_label,
        )
        before = admin_audit.snapshot(row)
        row.status = device.ISSUED
        row.issued_at = now
        row.session_id = session.id
        admin_audit.record(
            request, db, admin, principal.name,
            action="admin_device_authorization_issued",
            # The record names the session it opened (a session's id is never
            # in a record's payload: it is the resource). The kind is named
            # `client_kind`: a key that names a session is redacted.
            resource_type="admin_session",
            before=before, after=row, resource_id=session.id,
            tenant_id=getattr(admin, "tenant_id", None),
            details={"device_authorization_id": row.id, "client_kind": CLI.kind.value, "scope": scope},
        )
        db.commit()
        answer = cli_sessions.answer(session_token, session)
        return DeviceTokenResponse(
            **answer,
            admin_type=principal.name,
            tenant_id=getattr(admin, "tenant_id", None),
            username=admin.username,
        )

    @router.get(
        "/{user_code}",
        response_model=DeviceAuthorizationView,
        summary="What a device sign-in asks for, before deciding",
        description=(
            "For the Admin Console's page, signed in there (`403 console_session_required` "
            "otherwise). Limited per account and address; a code that names no waiting sign-in is "
            "audited and answered `404 device_code_not_found`."
        ),
        responses={**rate_limit.RESPONSES, 404: {"description": "`device_code_not_found`"}},
    )
    def look_up(
        user_code: str,
        request: Request,
        admin_and_type: tuple = Depends(require_console_session),
        db: Session = Depends(get_db),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger),
    ) -> DeviceAuthorizationView:
        admin, admin_type = admin_and_type
        row = _found(request, db, audit, admin, admin_type, user_code)
        try:
            granted = cli_sessions.grant_scope(admin, requested=row.requested_scope, read_only=row.read_only)
        except Refusal:
            granted = []
        return DeviceAuthorizationView(
            user_code=format_user_code(normalise_user_code(user_code) or ""),
            client_kind=ClientKind(row.client_kind),
            client=row.client,
            host_label=row.host_label,
            ip_address=row.ip_address,
            user_agent=row.user_agent,
            requested_scope=row.requested_scope,
            read_only=row.read_only,
            granted_scope=granted,
            not_held=_not_held(admin, row),
            created_at=_aware(row.created_at).isoformat(),
            expires_at=_aware(row.expires_at).isoformat(),
        )

    def _decide(user_code, request, admin, admin_type, db, audit, approve: bool) -> DeviceDecisionResponse:
        row = _found(request, db, audit, admin, admin_type, user_code)
        granted = (
            cli_sessions.grant_scope(admin, requested=row.requested_scope, read_only=row.read_only)
            if approve else None
        )
        principal = PRINCIPALS.get(admin_type)
        status = device.APPROVED if approve else device.DENIED
        decided = (
            db.query(AdminDeviceAuthorization)
            .filter(AdminDeviceAuthorization.id == row.id, AdminDeviceAuthorization.status == device.PENDING)
            .update({
                AdminDeviceAuthorization.status: status,
                AdminDeviceAuthorization.decided_at: datetime.now(timezone.utc),
                AdminDeviceAuthorization.approver_admin_type: principal.name if principal else None,
                AdminDeviceAuthorization.approver_admin_id: str(admin.id),
                AdminDeviceAuthorization.approver_tenant_id: getattr(admin, "tenant_id", None),
                AdminDeviceAuthorization.granted_scope: granted,
            }, synchronize_session=False)
        )
        if decided != 1:
            raise Refusal(409, "device_code_decided", "This sign-in was decided already.")
        before = admin_audit.snapshot(row)
        db.refresh(row)
        admin_audit.record(
            request, db, admin, admin_type,
            action=f"admin_device_authorization_{'approved' if approve else 'denied'}",
            resource_type="device_authorization",
            before=before, after=row, resource_id=row.id,
            tenant_id=getattr(admin, "tenant_id", None),
            details={**_shown(row), "granted_scope": granted},
        )
        db.commit()
        return DeviceDecisionResponse(
            user_code=format_user_code(normalise_user_code(user_code) or ""),
            status="approved" if approve else "denied",
            granted_scope=granted,
        )

    @router.post(
        "/{user_code}/approve",
        response_model=DeviceDecisionResponse,
        summary="Approve a device sign-in: the client receives a CLI session",
        description=(
            "In the Admin Console, signed in there, with the session's CSRF token. The CLI session is "
            "yours, with the scope the client asked for within your permissions (`granted_scope`). "
            "Approve only a code your own terminal shows. Audited."
        ),
        responses={**rate_limit.RESPONSES, 404: {"description": "`device_code_not_found`"},
                   409: {"description": "`device_code_decided`"}, 422: {"description": "`scope_empty`"}},
    )
    def approve(
        user_code: str,
        request: Request,
        admin_and_type: tuple = Depends(require_console_session),
        db: Session = Depends(get_db),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger),
    ) -> DeviceDecisionResponse:
        admin, admin_type = admin_and_type
        return _decide(user_code, request, admin, admin_type, db, audit, approve=True)

    @router.post(
        "/{user_code}/deny",
        response_model=DeviceDecisionResponse,
        summary="Deny a device sign-in",
        description="In the Admin Console, signed in there, with the session's CSRF token. Audited.",
        responses={**rate_limit.RESPONSES, 404: {"description": "`device_code_not_found`"},
                   409: {"description": "`device_code_decided`"}},
    )
    def deny(
        user_code: str,
        request: Request,
        admin_and_type: tuple = Depends(require_console_session),
        db: Session = Depends(get_db),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger),
    ) -> DeviceDecisionResponse:
        admin, admin_type = admin_and_type
        return _decide(user_code, request, admin, admin_type, db, audit, approve=False)

    return router


__all__ = [
    "CONSOLE_PATH",
    "DEVICE_CODE_PREFIX",
    "EXPIRES_IN",
    "INTERVAL_SECONDS",
    "SLOW_DOWN_SECONDS",
    "USER_CODE_ALPHABET",
    "create_device_authorization_router",
    "format_user_code",
    "normalise_user_code",
]
