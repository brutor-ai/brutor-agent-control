# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# Dynamic Client Registration (RFC 7591) and its management (RFC 7592)

    POST   /v1/auth/dcr/{tenant_id}/{idp_id}/register               register a client
    GET    /v1/auth/dcr/{tenant_id}/{idp_id}/register/{client_id}   read the registration
    PUT    /v1/auth/dcr/{tenant_id}/{idp_id}/register/{client_id}   update it
    DELETE /v1/auth/dcr/{tenant_id}/{idp_id}/register/{client_id}   delete it

A registration creates a Brutor-side `oauth_app_clients` row
(`auto_registered`) with a Brutor-issued client id and secret, which the
client then uses in Brutor's OAuth flow; Brutor mediates with the upstream
identity provider and the client only ever sees broker tokens.

# Who may register

The identity provider decides (`IdPServer.dcr_mode`,
`app/database/models/dcr.py`), and nobody may until an administrator says so:

* `disabled` (the default): the endpoint answers as for a provider that does
  not exist (404), so it says nothing about the provider.
* `initial_access_token`: the request must carry `Authorization: Bearer
  <initial access token>` (RFC 7591 §3.1), one an administrator issued for
  this provider (`dcr_admin.py`), unexpired, unrevoked and with a use left.
  Without one: 401 `invalid_token` (RFC 6750).
* `open`: anyone, as MCP clients expect of a public server.

# What protects it

* Rate limits per address and per tenant (`dcr_register`, `dcr_manage`:
  `app/middleware/rate_limit.py`); 429 with `Retry-After`.
* The tenant's quota of `MAX_AUTO_REGISTERED_CLIENTS_PER_TENANT` registered
  clients.
* The metadata is checked before anything is stored
  (`app/api/v1/models/auth/dcr.py`): `http` redirect URIs only for a
  loopback host (RFC 8252), no fragment, no user information, only the
  authorization code grant.
* Every registration, update and deletion, and every refused registration,
  is in the audit trail with the caller's address; secrets and tokens never
  are.
* A registration is managed only with its registration access token, held
  as a SHA-256 and compared in constant time.

Errors are RFC 7591 §3.2.2's `{"error", "error_description"}` bodies, which
OAuth clients parse; the rate limit's 429 is the Control Plane's coded
refusal.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import secrets
import time
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, Path, Request
from fastapi.responses import JSONResponse, Response
from pydantic import ValidationError
from sqlalchemy import update
from sqlalchemy.orm import Session
from ulid import ULID

from app.core.operation_permissions import credential
from app.api.v1.models.auth.dcr import (
    DCRErrorResponse,
    DCRRegistrationRequest,
    DCRRegistrationResponse,
    InvalidRedirectUri,
)
from app.core import validation_errors
from app.composition.identity import IDENTITY_PROTOCOLS
from app.constants.admin import AdminType
from app.core.admin_user.dependencies import get_audit_logger
from app.core.admin_user.services.audit_logger import UnifiedAdminAuditLogger
from app.core.refusal import Refusal
from app.database import get_db
from app.database.models.dcr import DCR_INITIAL_ACCESS_TOKEN, DCR_OPEN, DcrInitialAccessToken
from app.database.models.idp_server import IdPServer
from app.database.models.oauth_app_client import OAuthAppClient
from app.middleware import rate_limit
from app.middleware.trusted_proxies import client_ip
from app.services.keyring.context import Row
from app.services.tenant import address, standing

log = logging.getLogger("brutor-dcr")


# Per-tenant quota for auto-registered clients. Hard limit, not
# soft — once hit, new DCR requests return 429. Operators clean up
# stale rows via the admin UI's revoke action.
MAX_AUTO_REGISTERED_CLIENTS_PER_TENANT = 1000

# Client_id length matches the rest of Brutor's app_client_id
# pattern: `app-<ulid>` is 30 chars. Keeping the prefix makes it
# easy to grep audit logs and immediately know these came from DCR.
_CLIENT_ID_PREFIX = "app"
_CLIENT_SECRET_BYTES = 32  # 256 bits
_REGISTRATION_TOKEN_BYTES = 32

_APP_TYPES = {"web": "webapp", "native": "desktop"}

ERRORS = {
    400: {"model": DCRErrorResponse, "description": "invalid_redirect_uri or invalid_client_metadata"},
    401: {"model": DCRErrorResponse, "description": "invalid_token: a missing or wrong bearer token"},
    404: {"model": DCRErrorResponse, "description": "Unknown tenant or provider, or registration is off for it"},
    429: {"description": "The tenant's quota of registered clients, or a rate limit (with Retry-After)"},
}


def sha256_hex(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _error(status: int, error: str, description: str, headers: Optional[Dict[str, str]] = None) -> JSONResponse:
    return JSONResponse(status_code=status, content={"error": error, "error_description": description}, headers=headers)


def _invalid_token(description: str) -> JSONResponse:
    return _error(401, "invalid_token", description, headers={"WWW-Authenticate": 'Bearer error="invalid_token"'})


def _bearer(request: Request) -> Optional[str]:
    header = request.headers.get("authorization") or ""
    scheme, _, value = header.partition(" ")
    return value.strip() or None if scheme.lower() == "bearer" else None


def _schema() -> Dict[str, Any]:
    return {
        "requestBody": {
            "required": True,
            "content": {"application/json": {"schema": DCRRegistrationRequest.model_json_schema()}},
        }
    }


async def _metadata(request: Request) -> "DCRRegistrationRequest | JSONResponse":
    """The request's client metadata, checked; or the RFC 7591 refusal."""
    try:
        body = validation_errors.loads(await request.body())
    except ValueError:
        return _error(400, "invalid_client_metadata", "The body is not JSON.")
    try:
        metadata = DCRRegistrationRequest.model_validate(body)
        metadata.checked_redirect_uris()
    except InvalidRedirectUri as refused:
        return _error(400, "invalid_redirect_uri", str(refused))
    except ValidationError as refused:
        # What was sent is not repeated (app/core/validation_errors.py).
        found = validation_errors.problems(refused, body, DCRRegistrationRequest)
        described = "; ".join(f"{validation_errors.dotted(e['loc']) or 'body'}: {e['msg']}" for e in found)
        redirect = any((e.get("loc") or ("",))[0] == "redirect_uris" for e in found)
        return _error(400, "invalid_redirect_uri" if redirect else "invalid_client_metadata", described)
    return metadata


async def _sent_client_id(request: Request) -> Optional[str]:
    """The `client_id` an RFC 7592 update carries, or None."""
    try:
        body = validation_errors.loads(await request.body())
    except ValueError:
        return None
    return body.get("client_id") if isinstance(body, dict) else None


def _answer_metadata(metadata: DCRRegistrationRequest) -> Dict[str, Any]:
    """What is stored and answered of a registration's metadata."""
    return {
        "redirect_uris": list(metadata.redirect_uris),
        "client_name": metadata.client_name,
        "client_uri": metadata.client_uri,
        "logo_uri": metadata.logo_uri,
        "scope": metadata.scope,
        "grant_types": metadata.grant_types or ["authorization_code", "refresh_token"],
        "response_types": metadata.response_types or ["code"],
        "token_endpoint_auth_method": metadata.token_endpoint_auth_method or "client_secret_basic",
        "application_type": metadata.application_type or "web",
        "contacts": metadata.contacts,
        "tos_uri": metadata.tos_uri,
        "policy_uri": metadata.policy_uri,
        "software_id": metadata.software_id,
        "software_version": metadata.software_version,
    }


def _apply(row: OAuthAppClient, answered: Dict[str, Any]) -> None:
    row.name = answered["client_name"] or row.name
    row.app_type = _APP_TYPES.get(answered["application_type"], "webapp")
    row.redirect_uri = answered["redirect_uris"][0]
    row.scopes = (answered["scope"] or "").split()
    row.allowed_grant_types = answered["grant_types"]
    row.description = answered["client_uri"]
    row.registration_metadata = answered


def _information(row: OAuthAppClient, **extra: Any) -> Dict[str, Any]:
    answered = dict(row.registration_metadata or {})
    issued = row.registered_at or row.created_at
    return {
        "client_id": row.client_id,
        "client_id_issued_at": int(issued.timestamp()) if issued else int(time.time()),
        "client_secret_expires_at": 0,
        "registration_client_uri": row.registration_client_uri,
        **{k: v for k, v in answered.items() if v is not None},
        **extra,
    }


def create_dcr_router(
    *,
    encryption_service,
    logger=None,
) -> APIRouter:
    """Build the dynamic client registration router.

    `encryption_service` is injected so the client secret is sealed with the
    installation keyring for its own row, as every other OAuth secret at rest
    is.
    """
    router = APIRouter(prefix="/auth/dcr", tags=["oauth-dcr"])

    def audit_event(
        audit: UnifiedAdminAuditLogger, db: Session, request: Request, *, action: str, success: bool,
        tenant_id: str, resource_id: Optional[str], details: Dict[str, Any],
    ) -> None:
        # The actor is the anonymous (or token-holding) client: no admin.
        # `details` carries non-secret metadata ONLY; the client secret and
        # every token are never logged.
        audit.log(
            action=action,
            db=db,
            admin_id="dcr:anonymous",
            admin_type=AdminType.SYSTEM_ADMIN_TYPE,
            success=success,
            resource_type="oauth_app_client",
            resource_id=resource_id,
            tenant_id=tenant_id,
            affected_tenant_id=tenant_id,
            details=details,
            ip_address=client_ip(request),
            user_agent=request.headers.get("user-agent"),
            request_method=request.method,
            request_path=str(request.url.path),
        )

    def provider(db: Session, tenant_id: str, idp_id: str) -> Optional[IdPServer]:
        """The provider clients may register against, or None (unknown, not
        an OAuth provider, disabled, or registration is off for it)."""
        idp = db.query(IdPServer).filter(IdPServer.id == idp_id, IdPServer.tenant_id == tenant_id).first()
        if idp is None or not IDENTITY_PROTOCOLS.is_oauth(idp.protocol) or not idp.enabled:
            return None
        if idp.dcr_mode not in (DCR_OPEN, DCR_INITIAL_ACCESS_TOKEN):
            return None
        return idp

    def not_found(tenant_id: str, idp_id: str) -> JSONResponse:
        # RFC 7591 defines no 404 code; `invalid_client_metadata` is the
        # closest, so strict clients still parse the body.
        return _error(
            404, "invalid_client_metadata",
            f"IdP '{idp_id}' not found in tenant '{tenant_id}', or dynamic client registration is off for it.",
        )

    def registration_uri(request: Request, db: Session, tenant_id: str, idp_id: str, client_id: str) -> str:
        """Where the client manages its registration: under the tenant's own
        address, where tenants have one, else under the one it was made at."""
        own = address.public_url(tenant_id, address.CONSOLE, db)
        named = {"tenant_id": address.SELF if own else tenant_id, "idp_id": idp_id, "client_id": client_id}
        if own:
            return own + str(request.app.url_path_for("dcr_registration", **named))
        return str(request.url_for("dcr_registration", **named))

    def held(db: Session, tenant_id: str, does: str) -> Optional[JSONResponse]:
        """The refusal of a caller who has shown a token of this tenant, when
        the tenant's standing does not allow what it asks
        (`app/services/tenant/standing.py`)."""
        try:
            standing.require(db, tenant_id, does)
        except Refusal as refusal:
            return _error(
                refusal.status_code, "access_denied", f"{refusal.detail['code']}: {refusal.detail['message']}")
        return None

    def spend_initial_access_token(db: Session, idp: IdPServer, token: Optional[str]) -> Optional[str]:
        """Spend one use of the initial access token `token` for `idp`, or
        None. ONE conditional UPDATE: the last use cannot be spent twice."""
        if not token:
            return None
        now = datetime.now(timezone.utc)
        row = (
            db.query(DcrInitialAccessToken)
            .filter(
                DcrInitialAccessToken.token_sha256 == sha256_hex(token),
                DcrInitialAccessToken.tenant_id == idp.tenant_id,
                DcrInitialAccessToken.idp_id == idp.id,
            )
            .first()
        )
        if row is None or row.state(now) != "active":
            return None
        spent = db.execute(
            update(DcrInitialAccessToken)
            .where(
                DcrInitialAccessToken.id == row.id,
                DcrInitialAccessToken.revoked_at.is_(None),
                DcrInitialAccessToken.uses < DcrInitialAccessToken.max_uses,
            )
            .values(uses=DcrInitialAccessToken.uses + 1, last_used_at=now)
            .execution_options(synchronize_session=False)
        )
        return row.id if spent.rowcount == 1 else None

    @router.post(
        "/{tenant_id}/{idp_id}/register",
        response_model=DCRRegistrationResponse,
        status_code=201,
        responses=ERRORS,
        summary="RFC 7591 Dynamic Client Registration",
        description=(
            "Register an OAuth client against an identity provider whose dynamic client registration "
            "is on. With `initial_access_token`, send `Authorization: Bearer <initial access token>`. "
            "Returns a Brutor-issued `client_id` and `client_secret`, and a `registration_access_token` "
            "for `registration_client_uri` (RFC 7592); the secret and the token are shown this once. "
            "Rate limited per address and per tenant."
        ),
        openapi_extra={**_schema(), **credential("the identity provider's initial access token, when it requires one")},
    )
    def register_client(
        request: Request,
        tenant_id: str = Path(..., description="Target tenant"),
        idp_id: str = Path(..., description="IdP the new client will authenticate against"),
        metadata=Depends(_metadata),
        db: Session = Depends(get_db),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger),
    ):
        # The body is read by an async dependency (`_metadata`); the route
        # itself runs in the thread pool, off the event loop.
        return register_sync(request, tenant_id, idp_id, db, audit, metadata)

    def register_sync(request: Request, tenant_id: str, idp_id: str, db: Session, audit, metadata):
        rate_limit.enforce(request, "dcr_register", tenant=tenant_id)

        def refused(status: int, reason: str, answer: JSONResponse) -> JSONResponse:
            audit_event(
                audit, db, request, action="oauth_dcr_register", success=False, tenant_id=tenant_id,
                resource_id=None, details={"idp_id": idp_id, "reason": reason, "status": status},
            )
            return answer

        idp = provider(db, tenant_id, idp_id)
        if idp is None:
            return refused(404, "registration off or provider unknown", not_found(tenant_id, idp_id))

        if isinstance(metadata, JSONResponse):
            return refused(400, "invalid metadata", metadata)

        initial_token_id = None
        if idp.dcr_mode == DCR_INITIAL_ACCESS_TOKEN:
            initial_token_id = spend_initial_access_token(db, idp, _bearer(request))
            if initial_token_id is None:
                db.rollback()
                return refused(
                    401, "no valid initial access token",
                    _invalid_token("This provider registers clients with an initial access token only."),
                )

        held_back = held(db, tenant_id, standing.WRITE)
        if held_back is not None:
            db.rollback()
            # Without a token of the tenant's the caller is a stranger, and
            # is told what a provider without registration answers.
            return refused(held_back.status_code, "the tenant's standing", held_back) if initial_token_id else refused(
                404, "the tenant's standing", not_found(tenant_id, idp_id))

        existing_count = (
            db.query(OAuthAppClient)
            .filter(OAuthAppClient.tenant_id == tenant_id, OAuthAppClient.auto_registered.is_(True))
            .count()
        )
        if existing_count >= MAX_AUTO_REGISTERED_CLIENTS_PER_TENANT:
            db.rollback()
            return refused(429, "quota", _error(
                429, "invalid_client_metadata",
                f"Tenant '{tenant_id}' has reached the dynamic registration quota of "
                f"{MAX_AUTO_REGISTERED_CLIENTS_PER_TENANT} clients. Revoke unused clients in the admin console.",
            ))

        client_id_value = f"{_CLIENT_ID_PREFIX}-{ULID()}"
        client_secret = secrets.token_urlsafe(_CLIENT_SECRET_BYTES)
        registration_token = secrets.token_urlsafe(_REGISTRATION_TOKEN_BYTES)
        answered = _answer_metadata(metadata)
        app_client_id = f"appc-{ULID()}"
        row = OAuthAppClient(
            id=app_client_id,
            tenant_id=tenant_id,
            name=answered["client_name"] or f"DCR-registered ({client_id_value[:12]})",
            idp_id=idp_id,
            client_id=client_id_value,
            encrypted_client_secret=encryption_service.seal_row(
                Row("oauth_app_clients", "encrypted_client_secret", app_client_id, tenant_id), client_secret
            ),
            client_type="confidential",
            supports_pkce=True,
            registered_by=None,  # no admin user — self-registered
            auto_registered=True,
            registration_client_uri=registration_uri(request, db, tenant_id, idp_id, client_id_value),
            registration_access_token_sha256=sha256_hex(registration_token),
        )
        _apply(row, answered)
        db.add(row)
        db.commit()

        audit_event(
            audit, db, request, action="oauth_dcr_register", success=True, tenant_id=tenant_id,
            resource_id=client_id_value,
            details={
                "idp_id": idp_id,
                "client_name": row.name,
                "app_type": row.app_type,
                "redirect_uri_count": len(answered["redirect_uris"]),
                "mode": idp.dcr_mode,
                "initial_access_token_id": initial_token_id,
                "auto_registered": True,
            },
        )
        log.info(
            "DCR client registered",
            extra={"tenant_id": tenant_id, "idp_id": idp_id, "client_id": client_id_value, "source_ip": client_ip(request)},
        )
        return JSONResponse(
            status_code=201,
            content=_information(row, client_secret=client_secret, registration_access_token=registration_token),
            headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
        )

    # -- RFC 7592: the client manages its own registration --------------------

    def registered(db: Session, request: Request, tenant_id: str, idp_id: str, client_id: str) -> Optional[OAuthAppClient]:
        """The registration the bearer token is the registration access token
        of, or None. An unknown client and a wrong token look alike."""
        token = _bearer(request)
        row = (
            db.query(OAuthAppClient)
            .filter(
                OAuthAppClient.tenant_id == tenant_id,
                OAuthAppClient.idp_id == idp_id,
                OAuthAppClient.client_id == client_id,
                OAuthAppClient.auto_registered.is_(True),
                OAuthAppClient.is_active.is_(True),
            )
            .first()
        )
        stored = row.registration_access_token_sha256 if row is not None else None
        given = sha256_hex(token) if token else ""
        # Compared even when there is nothing to compare with, so the time
        # does not tell an unknown client from a wrong token.
        same = hmac.compare_digest(given, stored or "0" * 64)
        return row if (row is not None and token and stored and same) else None

    MANAGE_ERRORS = {k: v for k, v in ERRORS.items() if k in (400, 401, 429)}

    @router.get(
        "/{tenant_id}/{idp_id}/register/{client_id}",
        name="dcr_registration",
        responses=MANAGE_ERRORS,
        summary="RFC 7592: read a client registration",
        description="Takes `Authorization: Bearer <registration access token>`. Answers the registered metadata, without the secret.",
        openapi_extra=credential("the client's registration access token (RFC 7592)"),
    )
    def read_registration(
        request: Request, tenant_id: str, idp_id: str, client_id: str, db: Session = Depends(get_db)
    ):
        rate_limit.enforce(request, "dcr_manage")
        row = registered(db, request, tenant_id, idp_id, client_id)
        if row is None:
            return _invalid_token("A registration access token for this client is required.")
        held_back = held(db, tenant_id, standing.READ)
        if held_back is not None:
            return held_back
        return JSONResponse(content=_information(row), headers={"Cache-Control": "no-store"})

    @router.put(
        "/{tenant_id}/{idp_id}/register/{client_id}",
        responses=MANAGE_ERRORS,
        summary="RFC 7592: update a client registration",
        description=(
            "Takes `Authorization: Bearer <registration access token>` and the whole metadata, as at "
            "registration, with `client_id`. Checked as a registration is."
        ),
        openapi_extra={**_schema(), **credential("the client's registration access token (RFC 7592)")},
    )
    def update_registration(
        request: Request, tenant_id: str, idp_id: str, client_id: str,
        metadata=Depends(_metadata), sent_id=Depends(_sent_client_id),
        db: Session = Depends(get_db), audit: UnifiedAdminAuditLogger = Depends(get_audit_logger),
    ):
        return update_sync(request, tenant_id, idp_id, client_id, db, audit, sent_id, metadata)

    def update_sync(request: Request, tenant_id: str, idp_id: str, client_id: str, db: Session, audit, sent_id, metadata):
        rate_limit.enforce(request, "dcr_manage")
        row = registered(db, request, tenant_id, idp_id, client_id)
        if row is None:
            return _invalid_token("A registration access token for this client is required.")
        held_back = held(db, tenant_id, standing.WRITE)
        if held_back is not None:
            return held_back
        if sent_id != client_id:
            return _error(400, "invalid_client_metadata", "The body must carry this registration's client_id.")
        if isinstance(metadata, JSONResponse):
            return metadata
        _apply(row, _answer_metadata(metadata))
        db.commit()
        audit_event(
            audit, db, request, action="oauth_dcr_update", success=True, tenant_id=tenant_id,
            resource_id=client_id, details={"idp_id": idp_id, "redirect_uri_count": len(metadata.redirect_uris)},
        )
        return JSONResponse(content=_information(row), headers={"Cache-Control": "no-store"})

    @router.delete(
        "/{tenant_id}/{idp_id}/register/{client_id}",
        status_code=204,
        responses=MANAGE_ERRORS,
        summary="RFC 7592: delete a client registration",
        description=(
            "Takes `Authorization: Bearer <registration access token>`. The client stops working at "
            "once and its registration access token with it; the row stays, deactivated, for the audit trail."
        ),
        openapi_extra=credential("the client's registration access token (RFC 7592)"),
    )
    def delete_registration(
        request: Request, tenant_id: str, idp_id: str, client_id: str,
        db: Session = Depends(get_db), audit: UnifiedAdminAuditLogger = Depends(get_audit_logger),
    ):
        rate_limit.enforce(request, "dcr_manage")
        row = registered(db, request, tenant_id, idp_id, client_id)
        if row is None:
            return _invalid_token("A registration access token for this client is required.")
        held_back = held(db, tenant_id, standing.WRITE)
        if held_back is not None:
            return held_back
        row.is_active = False
        row.registration_access_token_sha256 = None
        db.commit()
        audit_event(
            audit, db, request, action="oauth_dcr_delete", success=True, tenant_id=tenant_id,
            resource_id=client_id, details={"idp_id": idp_id},
        )
        return Response(status_code=204)

    return router
