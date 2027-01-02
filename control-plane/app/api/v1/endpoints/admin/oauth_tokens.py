# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
OAuth Tokens Admin Endpoints: the user-held OAuth tokens of the tenant's MCP
servers, each with a diagnostic status ("why is this MCP call refused?"), and
their revocation, one token or a filtered set, locally and at the IdP.

Security contract:
- **Never** return token material (access token, refresh token, client
  secret). The presence of a refresh token is exposed as a boolean.
- Everything is tenant-scoped, the IdP of a token included: a token is
  diagnosed against, and revoked at, an IdP of its own tenant only.
- Revocation clears the stored token material, marks the row revoked and
  asks the IdP's RFC 7009 endpoint to revoke the token too (best effort; the
  local revocation never waits on the IdP).

The list's counts: `summary` counts every token the server, IdP and user
filters match, in every status (the status filter narrows the rows, not the
counts); `total` is how many tokens every filter matches, and `limit` with
`offset` pages through them.
"""

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Union

import httpx
from app.services.outbound_http import outbound_async_client
from app.services.tenant import outgoing
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import Field, ConfigDict
from app.core.model_base import BrutorModel
from sqlalchemy import and_, case, func, or_
from sqlalchemy.orm import Session

from app.core.sync_bridge import block_on, block_on_all
from app.constants.tenant import TenantResourceTypes
from app.core.admin_user.dependencies import (
    get_audit_logger,
    get_current_admin,
    require_permission,
    require_tenant_resource_access,
)
from app.core.admin_user.permissions import Permission
from app.core.admin_user.services.audit_logger import UnifiedAdminAuditLogger
from app.core.logging_system import BrutorLogger
from app.database import get_db
from app.database.models.admin import TenantAdmin
from app.core.admin_user.admin_principal import AdminPrincipal
from app.database.models.end_user import EndUser
from app.database.models.idp_server import IdPServer
from app.database.models.mcp_server import MCPServer, SERVICE_TOKEN_AUTH_TYPE
from app.database.models.mcp_service_token import MCPServiceToken
from app.database.models.oauth_app_client import OAuthAppClient
from app.database.models.oauth_token import OAuthToken
from app.services.oauth.encryption_service import EncryptionService
from app.middleware.trusted_proxies import client_ip


# ---------------------------------------------------------------------------
# Diagnostic taxonomy — stable string keys. The admin UI maps these to
# badge colors; changing a key silently would break the UI mapping.
# ---------------------------------------------------------------------------

# Token is good — not expired, not revoked.
STATUS_ACTIVE = "active"
# Token expired but has a refresh_token, so the proxy will attempt
# refresh on the next call. Operator does not need to act; user sees
# no disruption unless the refresh itself later fails.
STATUS_EXPIRED_WITH_REFRESH = "expired_with_refresh"
# Token expired AND there's no refresh_token stored — user must
# explicitly re-authorize. This is the primary case that surfaces
# as a 401 from the proxy (Feature 2).
STATUS_EXPIRED_NO_REFRESH = "expired_no_refresh"
# Admin/user explicitly revoked. Treated distinctly from expired so
# the operator can distinguish "we cut this off" from "it just aged out".
STATUS_REVOKED = "revoked"
# The IdP row referenced by `idp_id` was deleted or disabled. The
# token may still be valid at the provider, but we can't use it
# until the IdP is re-enabled.
STATUS_IDP_UNAVAILABLE = "idp_unavailable"

ALL_STATUSES = (
    STATUS_ACTIVE,
    STATUS_EXPIRED_WITH_REFRESH,
    STATUS_EXPIRED_NO_REFRESH,
    STATUS_REVOKED,
    STATUS_IDP_UNAVAILABLE,
)


@dataclass(frozen=True)
class _Diagnosis:
    """Result of classifying one token. Kept as a value object rather
    than inlined so tests (if we add them) can assert against it."""
    status: str
    reason: str


def _diagnose(
    token: OAuthToken,
    idp: Optional[IdPServer],
    now: datetime,
) -> _Diagnosis:
    """Classify a token into one of the public status values.

    Order of checks matters: revocation trumps everything, IdP absence
    trumps expiry (no point refreshing against a disabled IdP), and
    expired-with-refresh is distinct from expired-without because they
    require different operator responses.
    """
    if token.revoked:
        when = token.revoked_at.isoformat() if token.revoked_at else "unknown time"
        return _Diagnosis(
            STATUS_REVOKED,
            f"Token was revoked at {when}.",
        )

    if idp is None or not bool(getattr(idp, "enabled", True)):
        return _Diagnosis(
            STATUS_IDP_UNAVAILABLE,
            "Identity Provider is missing or disabled — token can't be refreshed "
            "until the IdP is restored.",
        )

    expires_at = token.expires_at
    if expires_at is not None and expires_at.tzinfo is None:
        # DB may return naive datetimes depending on driver settings;
        # normalise so arithmetic with tz-aware `now` doesn't throw.
        expires_at = expires_at.replace(tzinfo=timezone.utc)

    expired = expires_at is not None and expires_at <= now

    if expired:
        if token.encrypted_refresh_token:
            remaining_age = (now - expires_at).total_seconds() if expires_at else 0
            return _Diagnosis(
                STATUS_EXPIRED_WITH_REFRESH,
                f"Token expired {int(remaining_age)}s ago — refresh token available, "
                "proxy will attempt refresh on next call.",
            )
        return _Diagnosis(
            STATUS_EXPIRED_NO_REFRESH,
            "Token expired and no refresh token is stored. User must "
            "re-authorize this MCP server from the portal.",
        )

    # Not revoked, IdP healthy, not expired.
    if expires_at is not None:
        remaining = (expires_at - now).total_seconds()
        return _Diagnosis(
            STATUS_ACTIVE,
            f"Token valid — expires in {int(remaining)}s.",
        )
    # Long-lived token with no expires_at.
    return _Diagnosis(STATUS_ACTIVE, "Token valid — no expiry set (long-lived).")


def _status_column(now: datetime):
    """`_diagnose`'s classification as a SQL expression, for a query of
    `OAuthToken` outer-joined to its tenant's `IdPServer` (`_with_idp`). The
    two must agree state by state (tests pin it): the database filters and
    counts with this one, the rows are explained with `_diagnose`."""
    expired = and_(OAuthToken.expires_at.isnot(None), OAuthToken.expires_at <= now)
    has_refresh = and_(
        OAuthToken.encrypted_refresh_token.isnot(None),
        OAuthToken.encrypted_refresh_token != "",
    )
    return case(
        (func.coalesce(OAuthToken.revoked, False).is_(True), STATUS_REVOKED),
        (or_(IdPServer.id.is_(None), IdPServer.enabled.is_(False)), STATUS_IDP_UNAVAILABLE),
        (and_(expired, has_refresh), STATUS_EXPIRED_WITH_REFRESH),
        (expired, STATUS_EXPIRED_NO_REFRESH),
        else_=STATUS_ACTIVE,
    )


def _with_idp(query):
    """Outer-join each token to its IdP, of the token's own tenant only."""
    return query.outerjoin(
        IdPServer,
        and_(IdPServer.id == OAuthToken.idp_id, IdPServer.tenant_id == OAuthToken.tenant_id),
    )


def _tenant_idps(db: Session, tenant_id: str, idp_ids) -> Dict[str, IdPServer]:
    """The tenant's IdPs among `idp_ids`, by id. Another tenant's IdP of the
    same id is not a token's IdP."""
    if not idp_ids:
        return {}
    return {
        i.id: i
        for i in db.query(IdPServer)
        .filter(IdPServer.tenant_id == tenant_id, IdPServer.id.in_(idp_ids))
        .all()
    }


# ---------------------------------------------------------------------------
# Response models
# ---------------------------------------------------------------------------


class OAuthTokenResponse(BrutorModel):
    """One token row. NO encrypted material is included. `has_refresh_token`
    replaces the raw refresh token so the UI can show "Will auto-refresh"
    without ever exposing it."""

    id: int
    tenant_id: str

    # Owner — who this token is for. `gateway_user_id` is the portal user
    # (int end_users.id). `idp_user_id` is the IdP's identifier for that
    # user (e.g. GitHub username). Both are relevant for triage.
    gateway_user_id: Optional[str] = None
    gateway_username: Optional[str] = None
    idp_user_id: str

    # What the token is scoped to.
    idp_id: str
    idp_name: Optional[str] = None
    mcp_server_id: str
    mcp_server_name: Optional[str] = None

    # Lifecycle.
    scopes: Optional[str] = None
    token_type: Optional[str] = None
    expires_at: Optional[str] = None
    revoked: bool = False
    revoked_at: Optional[str] = None
    has_refresh_token: bool
    refresh_count: int = 0
    last_refreshed_at: Optional[str] = None
    created_at: Optional[str] = None
    updated_at: Optional[str] = None

    # Diagnostic classification (see ALL_STATUSES above).
    status: str
    status_reason: str


class OAuthTokenSummary(BrutorModel):
    total: int = 0
    active: int = 0
    expired_with_refresh: int = 0
    expired_no_refresh: int = 0
    revoked: int = 0
    idp_unavailable: int = 0


class OAuthTokensListResponse(BrutorModel):
    """One page of the tokens, newest first."""

    tokens: List[OAuthTokenResponse]
    summary: OAuthTokenSummary = Field(
        description="Every token the server, IdP and user filters match, by status "
        "(not narrowed by the status filter, not cut by the page)."
    )
    total: int = Field(
        description="Every token every filter (the status filter included) matches, "
        "not only this page's."
    )
    limit: int
    offset: int
    timestamp: str


#: The status of a server's service token, as `GET /service-tokens` says it.
SERVICE_TOKEN_STATUSES = ("active", "expired", "not_obtained")


class ServiceTokenStatus(BrutorModel):
    """What the gateway holds for one MCP server with auth type
    `oauth_client_credentials`. Never the token or its ciphertext."""

    mcp_server_id: str
    mcp_server_name: str
    oauth_client_id: Optional[str] = Field(
        None, description="The OAuth App Client the server's token is obtained with."
    )
    oauth_client_name: Optional[str] = None
    status: str = Field(
        description=(
            "active: the gateway holds a token that has not expired; expired: the token it holds has "
            "expired (the gateway obtains a new one on the next call); not_obtained: it holds none yet."
        )
    )
    token_type: Optional[str] = None
    scope: Optional[str] = Field(None, description="The scope the identity provider granted.")
    expires_at: Optional[str] = None
    obtained_at: Optional[str] = None


class ServiceTokensListResponse(BrutorModel):
    service_tokens: List[ServiceTokenStatus]
    timestamp: str


# ---------------------------------------------------------------------------
# Revoke models
# ---------------------------------------------------------------------------


class RevokeTokenResult(BrutorModel):
    """Per-token outcome in a revoke operation. Present whether the
    revoke succeeded or failed so the caller can tell the operator
    which rows the IdP couldn't confirm-kill."""
    token_id: int
    mcp_server_id: str
    idp_id: str
    idp_revoked: bool          # True iff the IdP's revocation_endpoint returned 2xx
    idp_error: Optional[str] = None
    # DB revocation always succeeds if we reached this result row (failures
    # earlier throw 500), so `db_revoked` isn't carried — it's implicit.


class RevokeResponse(BrutorModel):
    revoked_count: int
    results: List[RevokeTokenResult]
    timestamp: str


class BulkRevokeRequest(BrutorModel):
    """Filter predicate for bulk revoke. Matches the list endpoint's
    filters; an empty request body revokes EVERY token in the tenant,
    which is a legitimate "rotate everything" response action but
    needs explicit confirmation on the UI side."""

    model_config = ConfigDict(extra="forbid")

    mcp_server_id: Optional[str] = None
    idp_id: Optional[str] = None
    gateway_user_id: Optional[str] = None
    status_filter: Optional[str] = Field(
        default=None,
        description=f"Limit to tokens currently in this status. One of: {', '.join(ALL_STATUSES)}",
    )


# ---------------------------------------------------------------------------
# IdP revocation (RFC 7009) best-effort helper
# ---------------------------------------------------------------------------


def _not_told(token: OAuthToken, why: str) -> RevokeTokenResult:
    """The token is revoked here; its identity provider was not called."""
    return RevokeTokenResult(token_id=token.id, mcp_server_id=token.mcp_server_id, idp_id=token.idp_id,
                             idp_revoked=False, idp_error=f"not told: {why}")


async def _revoke_at_idp(
    token: OAuthToken,
    idp: Optional[IdPServer],
    encryption: Optional[EncryptionService],
    logger: BrutorLogger,
) -> RevokeTokenResult:
    """Attempt to revoke the access token at the IdP per RFC 7009.

    This is best-effort: we always proceed with the local DB revocation
    regardless of the IdP's response. Common reasons the IdP step can
    fail:
      * IdP has no `revocation_endpoint` (not all providers expose one).
      * We don't have a client_secret (public client / DCR rotated).
      * IdP is temporarily unreachable — a transient outage.
      * Token already expired server-side; RFC 7009 says 200 in that
        case, but some providers return 400 with `invalid_token`.

    `token.encrypted_access_token` is decrypted only inside this
    function — the plaintext never leaves the request scope.
    """
    result = RevokeTokenResult(
        token_id=token.id,
        mcp_server_id=token.mcp_server_id,
        idp_id=token.idp_id,
        idp_revoked=False,
    )

    if idp is None or not getattr(idp, "revocation_endpoint", None):
        result.idp_error = "no revocation_endpoint configured on the IdP"
        return result

    if encryption is None:
        result.idp_error = "encryption service unavailable — cannot decrypt for IdP revocation"
        return result

    if not token.encrypted_access_token:
        result.idp_error = "no access token is stored (the credential was revoked already)"
        return result
    try:
        access_token = encryption.open_row(token.secret_row("encrypted_access_token"), token.encrypted_access_token)
    except Exception as e:  # noqa: BLE001 — decrypt can raise a range of errors
        result.idp_error = f"decrypt failed: {e}"
        return result

    # RFC 7009 — POST form-encoded with `token`. `token_type_hint` is
    # recommended. Client auth: prefer Basic with client_id:client_secret,
    # fall back to form body. Some IdPs (Okta, Auth0) accept both;
    # GitHub requires Basic.
    form: Dict[str, str] = {
        "token": access_token,
        "token_type_hint": "access_token",
    }
    auth: Optional[tuple] = None

    client_id = token.client_id
    client_secret: Optional[str] = None
    if token.encrypted_client_secret:
        try:
            client_secret = encryption.open_row(
                token.secret_row("encrypted_client_secret"), token.encrypted_client_secret
            )
        except Exception as e:  # noqa: BLE001 - every failure to open is the same refusal
            # Never sent without the client authentication it was issued
            # with: the IdP revocation is refused, the database one stands.
            result.idp_error = f"client_secret_unreadable: the stored client secret does not decrypt ({e})"
            return result

    if client_id and client_secret:
        auth = (client_id, client_secret)

    try:
        async with outbound_async_client(timeout=5.0, purpose="identity") as client:
            resp = await client.post(
                idp.revocation_endpoint,
                data=form,
                auth=auth,
                headers={"Accept": "application/json"},
            )
        # RFC 7009: 200 on success. Some providers also 204. Treat any
        # 2xx as success. Anything else → record the error but don't
        # propagate — DB revocation still wins.
        if 200 <= resp.status_code < 300:
            result.idp_revoked = True
        else:
            body = (resp.text or "")[:200]
            result.idp_error = f"IdP returned {resp.status_code}: {body}"
    except httpx.HTTPError as e:
        result.idp_error = f"transport error: {e}"
    except Exception as e:  # noqa: BLE001 — defensive
        result.idp_error = f"unexpected error: {e}"

    return result


def _apply_db_revocation(
    db: Session,
    token: OAuthToken,
    admin_username: str,
) -> None:
    """Mark the token revoked and destroy both cryptographic materials.

    Clearing the encrypted_access_token and encrypted_refresh_token
    columns (not just flipping `revoked=true`) is the contract the
    operator agreed to: revoke is irreversible without a fresh OAuth
    flow. A later `UPDATE ... SET revoked=false` via SQL surgery would
    leave the row with NULL tokens, so the proxy's `get_valid_token`
    would still decline to use it.
    """
    token.revoked = True
    token.revoked_at = datetime.now(timezone.utc)
    # Keeping the prior value of `updated_at` SQLAlchemy's onupdate
    # will handle; explicit assignment here would fight it.
    # `revoked_by` is not a column on OAuthToken today; admin identity
    # lives in the audit log. If the schema grows that column we'd
    # assign it here.
    _ = admin_username  # reserved — see comment above
    # A revoked token keeps no secret: NULL, never a stand-in.
    token.encrypted_access_token = None
    token.encrypted_refresh_token = None


# ---------------------------------------------------------------------------
# Router factory
# ---------------------------------------------------------------------------


def create_admin_oauth_tokens_router(
    logger: BrutorLogger,
    encryption_service: Optional[EncryptionService] = None,
) -> APIRouter:
    """Create the /admin/oauth-tokens router.

    Read endpoints diagnose tokens (see `_diagnose`). Write endpoints
    revoke — single or bulk. Revoking:
      * sets `revoked=true`, `revoked_at=NOW()`, `revoked_by=<admin>`,
      * clears BOTH the encrypted access and refresh tokens from the row
        (so a later un-revoke via SQL cannot silently re-enable use),
      * best-effort calls the IdP's `revocation_endpoint` (RFC 7009) to
        invalidate the token at the source too — so a token copied off
        the wire earlier stops working, not just "stops being used by
        our proxy".

    The IdP revocation step runs only when we have the raw access token
    to send and the IdP exposed a `revocation_endpoint` during
    discovery. Failures are logged and returned in the response but
    don't block the local DB revocation — revoking in our DB is always
    better than half-revoking, and "IdP unreachable" is the most common
    failure mode.
    """
    router = APIRouter(
        prefix="/admin/oauth-tokens",
        tags=["OAuth Tokens (Admin)"],
    )

    @router.get(
        "",
        response_model=OAuthTokensListResponse,
        summary="List OAuth tokens for the current tenant with diagnostic status",
        description=(
            "Returns user-held OAuth tokens for MCP servers in the caller's "
            "tenant. Encrypted token material is never included. The per-row "
            "`status` field classifies each token as active, expired (with "
            "or without a usable refresh), revoked, or blocked by a missing "
            "IdP — use it to answer \"why did this MCP call 403?\" from the UI."
        ),
    )
    def list_oauth_tokens(
        request: Request,
        mcp_server_id: Optional[str] = Query(None, description="Filter by MCP server ID"),
        idp_id: Optional[str] = Query(None, description="Filter by Identity Provider ID"),
        gateway_user_id: Optional[str] = Query(None, description="Filter by portal user id"),
        status_filter: Optional[str] = Query(
            None,
            alias="status",
            description=f"Filter by diagnostic status. One of: {', '.join(ALL_STATUSES)}",
        ),
        limit: int = Query(200, ge=1, le=1000),
        offset: int = Query(0, ge=0),
        db: Session = Depends(get_db),
        admin_and_tenant: tuple = Depends(
            require_tenant_resource_access(TenantResourceTypes.OAUTH_CLIENTS)
        ),
        _perm: AdminPrincipal = Depends(
            require_permission(Permission.OAUTH_CLIENT_READ)
        ),
    ) -> OAuthTokensListResponse:
        _admin, tenant_id, _admin_type = admin_and_tenant

        if status_filter is not None and status_filter not in ALL_STATUSES:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=(
                    f"Invalid status '{status_filter}'. Must be one of: "
                    f"{', '.join(ALL_STATUSES)}"
                ),
            )

        now = datetime.now(timezone.utc)
        status_col = _status_column(now)
        base = _with_idp(db.query(OAuthToken)).filter(OAuthToken.tenant_id == tenant_id)
        if mcp_server_id:
            base = base.filter(OAuthToken.mcp_server_id == mcp_server_id)
        if idp_id:
            base = base.filter(OAuthToken.idp_id == idp_id)
        if gateway_user_id:
            base = base.filter(OAuthToken.gateway_user_id == gateway_user_id)

        # The counts: every status of what the other filters match.
        summary = OAuthTokenSummary()
        for bucket, n in (
            base.with_entities(status_col.label("status"), func.count(OAuthToken.id))
            .group_by(status_col)
            .all()
        ):
            setattr(summary, bucket, int(n))
            summary.total += int(n)

        rows_query = base.filter(status_col == status_filter) if status_filter else base
        total = rows_query.with_entities(func.count(OAuthToken.id)).scalar() or 0

        # Newest first (then id, for a stable page). Not by expires_at: a pile
        # of long-expired rows on top would bury the active ones in triage.
        # The status filter is in the query, so the page is cut after it.
        tokens: List[OAuthToken] = (
            rows_query.order_by(OAuthToken.created_at.desc(), OAuthToken.id.desc())
            .offset(offset)
            .limit(limit)
            .all()
        )

        idp_ids = {t.idp_id for t in tokens if t.idp_id}
        mcp_ids = {t.mcp_server_id for t in tokens if t.mcp_server_id}
        user_ids = {
            int(t.gateway_user_id)
            for t in tokens
            if t.gateway_user_id and str(t.gateway_user_id).isdigit()
        }

        idps = _tenant_idps(db, tenant_id, idp_ids)
        mcps: Dict[str, Any] = {
            m.id: m
            for m in (
                db.query(MCPServer).filter(MCPServer.tenant_id == tenant_id, MCPServer.id.in_(mcp_ids)).all()
                if mcp_ids
                else []
            )
        }
        users: Dict[int, EndUser] = {
            u.id: u
            for u in (
                db.query(EndUser).filter(EndUser.tenant_id == tenant_id, EndUser.id.in_(user_ids)).all()
                if user_ids
                else []
            )
        }

        rows: List[OAuthTokenResponse] = []

        for t in tokens:
            idp = idps.get(t.idp_id)
            mcp = mcps.get(t.mcp_server_id)
            user = None
            if t.gateway_user_id and str(t.gateway_user_id).isdigit():
                user = users.get(int(t.gateway_user_id))

            diagnosis = _diagnose(t, idp, now)

            rows.append(
                OAuthTokenResponse(
                    id=t.id,
                    tenant_id=t.tenant_id,
                    gateway_user_id=t.gateway_user_id,
                    gateway_username=(
                        user.username if user is not None else None
                    ),
                    idp_user_id=t.idp_user_id,
                    idp_id=t.idp_id,
                    idp_name=idp.name if idp is not None else None,
                    mcp_server_id=t.mcp_server_id,
                    mcp_server_name=mcp.name if mcp is not None else None,
                    scopes=t.scopes,
                    token_type=t.token_type,
                    expires_at=t.expires_at.isoformat() if t.expires_at else None,
                    revoked=bool(t.revoked),
                    revoked_at=(
                        t.revoked_at.isoformat() if t.revoked_at else None
                    ),
                    has_refresh_token=t.encrypted_refresh_token is not None,
                    refresh_count=int(t.refresh_count or 0),
                    last_refreshed_at=(
                        t.last_refreshed_at.isoformat()
                        if t.last_refreshed_at
                        else None
                    ),
                    created_at=t.created_at.isoformat() if t.created_at else None,
                    updated_at=t.updated_at.isoformat() if t.updated_at else None,
                    status=diagnosis.status,
                    status_reason=diagnosis.reason,
                )
            )

        return OAuthTokensListResponse(
            tokens=rows,
            summary=summary,
            total=int(total),
            limit=limit,
            offset=offset,
            timestamp=now.isoformat(),
        )

    @router.get(
        "/service-tokens",
        response_model=ServiceTokensListResponse,
        summary="List the service tokens the gateway holds for MCP servers",
        description=(
            "One row per MCP server of the caller's tenant with auth type oauth_client_credentials: the "
            "OAuth App Client the gateway obtains its token with and whether the gateway holds one "
            "(status active, expired or not_obtained), with the granted scope and the times. The token "
            "and its ciphertext are never included; the control plane never obtains or opens one."
        ),
    )
    def list_service_tokens(
        db: Session = Depends(get_db),
        admin_and_tenant: tuple = Depends(
            require_tenant_resource_access(TenantResourceTypes.OAUTH_CLIENTS)
        ),
        _perm: AdminPrincipal = Depends(
            require_permission(Permission.OAUTH_CLIENT_READ)
        ),
    ) -> ServiceTokensListResponse:
        _admin, tenant_id, _admin_type = admin_and_tenant
        now = datetime.now(timezone.utc)
        rows = (
            db.query(
                MCPServer.id, MCPServer.name, MCPServer.service_oauth_client_id, OAuthAppClient.name,
                MCPServiceToken.token_type, MCPServiceToken.scope, MCPServiceToken.expires_at,
                MCPServiceToken.obtained_at,
            )
            .outerjoin(
                OAuthAppClient,
                and_(OAuthAppClient.id == MCPServer.service_oauth_client_id, OAuthAppClient.tenant_id == tenant_id),
            )
            .outerjoin(
                MCPServiceToken,
                and_(MCPServiceToken.mcp_server_id == MCPServer.id, MCPServiceToken.tenant_id == tenant_id),
            )
            .filter(MCPServer.tenant_id == tenant_id, MCPServer.auth_type == SERVICE_TOKEN_AUTH_TYPE)
            .order_by(MCPServer.name, MCPServer.id)
            .all()
        )

        def _aware(at: Optional[datetime]) -> Optional[datetime]:
            return at if at is None or at.tzinfo else at.replace(tzinfo=timezone.utc)

        out: List[ServiceTokenStatus] = []
        for server_id, server_name, client_id, client_name, token_type, scope, expires_at, obtained_at in rows:
            expires_at, obtained_at = _aware(expires_at), _aware(obtained_at)
            if expires_at is None:
                state = "not_obtained"
            else:
                state = "active" if expires_at > now else "expired"
            out.append(ServiceTokenStatus(
                mcp_server_id=server_id, mcp_server_name=server_name, oauth_client_id=client_id,
                oauth_client_name=client_name, status=state, token_type=token_type, scope=scope,
                expires_at=expires_at.isoformat() if expires_at else None,
                obtained_at=obtained_at.isoformat() if obtained_at else None,
            ))
        return ServiceTokensListResponse(service_tokens=out, timestamp=now.isoformat())

    # =====================================================================
    # Revoke — single token
    # =====================================================================

    @router.post(
        "/{token_id}/revoke",
        response_model=RevokeResponse,
        summary="Revoke one OAuth token",
        description=(
            "Marks the token revoked and destroys both its encrypted "
            "access and refresh tokens in our DB. Best-effort: also "
            "POSTs to the IdP's `revocation_endpoint` (RFC 7009) so "
            "copies of the token exfiltrated earlier are invalidated "
            "at the source, not just in our proxy. After this, the next "
            "MCP call from the affected user returns 401 "
            "oauth_reauth_required; the portal surfaces a "
            "'Re-authorize' banner."
        ),
    )
    def revoke_token(
        token_id: int,
        request: Request,
        db: Session = Depends(get_db),
        admin_and_tenant: tuple = Depends(
            require_tenant_resource_access(TenantResourceTypes.OAUTH_CLIENTS)
        ),
        _perm: AdminPrincipal = Depends(
            require_permission(Permission.OAUTH_TOKEN)
        ),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger),
    ) -> RevokeResponse:
        admin, tenant_id, admin_type = admin_and_tenant

        token = (
            db.query(OAuthToken)
            .filter(OAuthToken.id == token_id, OAuthToken.tenant_id == tenant_id)
            .first()
        )
        if token is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"OAuth token {token_id} not found",
            )

        # Snapshot what we need BEFORE mutating the row — after
        # `_apply_db_revocation` the access token is gone, so the IdP
        # revocation call that also needs it would get empty string.
        # We do the IdP call first.
        idp = _tenant_idps(db, tenant_id, {token.idp_id} if token.idp_id else set()).get(
            token.idp_id
        )

        with outgoing.place() as refused:
            idp_result = (block_on(_revoke_at_idp(token, idp, encryption_service, logger)) if refused is None
                          else _not_told(token, refused))
        # Snapshot identifiers before commit for the audit record.
        token_mcp_server_id = token.mcp_server_id
        token_idp_id = token.idp_id
        token_gateway_user_id = token.gateway_user_id
        _apply_db_revocation(db, token, admin.username)
        db.commit()

        # Security audit — file docstring promises revoke coverage.
        # NO token material is logged; only identifiers + the IdP
        # revocation outcome.
        audit.log(
            action="oauth_token_revoke",
            db=db,
            admin=admin,
            admin_type=admin_type,
            success=True,
            resource_type="oauth_token",
            resource_id=str(token_id),
            tenant_id=tenant_id,
            details={
                "mcp_server_id": token_mcp_server_id,
                "idp_id": token_idp_id,
                "gateway_user_id": token_gateway_user_id,
                "idp_revoked": idp_result.idp_revoked,
                "idp_error": idp_result.idp_error,
            },
            ip_address=client_ip(request),
            user_agent=request.headers.get("user-agent"),
            request_method=request.method,
            request_path=str(request.url.path),
        )

        logger.info(
            "OAuth token revoked",
            context={
                "token_id": token.id,
                "tenant_id": tenant_id,
                "mcp_server_id": token.mcp_server_id,
                "idp_id": token.idp_id,
                "gateway_user_id": token.gateway_user_id,
                "revoked_by": admin.username,
                "idp_revoked": idp_result.idp_revoked,
                "idp_error": idp_result.idp_error,
                "source_ip": client_ip(request),
            },
        )

        return RevokeResponse(
            revoked_count=1,
            results=[idp_result],
            timestamp=datetime.now(timezone.utc).isoformat(),
        )

    # =====================================================================
    # Revoke — bulk, filtered
    # =====================================================================

    @router.post(
        "/revoke-bulk",
        response_model=RevokeResponse,
        summary="Revoke all OAuth tokens matching a filter",
        description=(
            "Revokes every token matching the predicate (same filter "
            "keys as the list endpoint). Primary use cases: offboarding "
            "(by `gateway_user_id`), IdP migration or breach response "
            "(by `idp_id`), MCP server decommissioning (by "
            "`mcp_server_id`), forced re-consent after a policy change "
            "(by `status_filter=active`). An empty body revokes every "
            "non-revoked token in the tenant — the UI confirms this "
            "explicitly."
        ),
    )
    def revoke_bulk(
        body: BulkRevokeRequest,
        request: Request,
        db: Session = Depends(get_db),
        admin_and_tenant: tuple = Depends(
            require_tenant_resource_access(TenantResourceTypes.OAUTH_CLIENTS)
        ),
        _perm: AdminPrincipal = Depends(
            require_permission(Permission.OAUTH_TOKEN)
        ),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger),
    ) -> RevokeResponse:
        admin, tenant_id, admin_type = admin_and_tenant

        if body.status_filter is not None and body.status_filter not in ALL_STATUSES:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=(
                    f"Invalid status '{body.status_filter}'. Must be one of: "
                    f"{', '.join(ALL_STATUSES)}"
                ),
            )

        query = db.query(OAuthToken).filter(
            OAuthToken.tenant_id == tenant_id,
            OAuthToken.revoked.is_(False),  # never "re-revoke" a revoked row
        )
        if body.mcp_server_id:
            query = query.filter(OAuthToken.mcp_server_id == body.mcp_server_id)
        if body.idp_id:
            query = query.filter(OAuthToken.idp_id == body.idp_id)
        if body.gateway_user_id:
            query = query.filter(OAuthToken.gateway_user_id == body.gateway_user_id)

        candidates: List[OAuthToken] = query.all()

        # Pre-fetch IdPs in one shot to avoid N+1 during revocation.
        idps = _tenant_idps(db, tenant_id, {c.idp_id for c in candidates if c.idp_id})

        now = datetime.now(timezone.utc)

        # If `status_filter` is set, classify each candidate and drop
        # ones that don't match. We do this in Python rather than SQL
        # because `status` is a derived value (revoked bit + expiry vs
        # now + refresh-token presence), not a column.
        if body.status_filter is not None:
            candidates = [
                c for c in candidates
                if _diagnose(c, idps.get(c.idp_id), now).status == body.status_filter
            ]

        # Fan out IdP revocations in parallel — each is a best-effort 5s
        # HTTP call, so a sequential loop over dozens of rows would
        # be painfully slow. `gather` preserves order so we can zip
        # back onto `candidates`.
        with outgoing.place(len(candidates)) as refused:
            idp_results: List[RevokeTokenResult] = (
                list(block_on_all(*(
                    _revoke_at_idp(c, idps.get(c.idp_id), encryption_service, logger)
                    for c in candidates
                )))
                if refused is None else [_not_told(c, refused) for c in candidates]
            )

        # Snapshot identifiers before commit for the audit record.
        revoked_token_ids = [c.id for c in candidates]
        for c in candidates:
            _apply_db_revocation(db, c, admin.username)
        db.commit()

        # Security audit — file docstring promises revoke coverage.
        # We log token ids/count + the filter predicate, NEVER token
        # material.
        audit.log(
            action="oauth_token_revoke_bulk",
            db=db,
            admin=admin,
            admin_type=admin_type,
            success=True,
            resource_type="oauth_token",
            resource_id=None,
            tenant_id=tenant_id,
            details={
                "revoked_count": len(candidates),
                "token_ids": revoked_token_ids,
                "filter": body.model_dump(exclude_none=True),
                "idp_failures": sum(1 for r in idp_results if not r.idp_revoked),
            },
            ip_address=client_ip(request),
            user_agent=request.headers.get("user-agent"),
            request_method=request.method,
            request_path=str(request.url.path),
        )

        logger.info(
            "OAuth tokens bulk-revoked",
            context={
                "tenant_id": tenant_id,
                "revoked_count": len(candidates),
                "filter": body.model_dump(exclude_none=True),
                "revoked_by": admin.username,
                "idp_failures": sum(1 for r in idp_results if not r.idp_revoked),
                "source_ip": client_ip(request),
            },
        )

        return RevokeResponse(
            revoked_count=len(candidates),
            results=idp_results,
            timestamp=datetime.now(timezone.utc).isoformat(),
        )

    return router
