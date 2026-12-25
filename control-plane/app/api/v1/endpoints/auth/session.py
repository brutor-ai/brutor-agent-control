# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The Admin Console's session, as the browser sees it.

The console's session token is an HttpOnly cookie the page cannot read
(`app/core/admin_user/browser_session.py`). What the page does need, it asks
for here: the CSRF token its writes carry and when the session ends. Sign-in
and sign-out are the administrators' own routes (`/v1/admin/users/...`),
which answer a browser with cookies.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import List, Optional

from fastapi import APIRouter, Depends, Request
from pydantic import Field
from app.core.model_base import BrutorModel
from sqlalchemy.orm import Session

from app.core import audit_attribution
from app.core.admin_user import browser_session, cli_sessions
from app.core.admin_user.session_kinds import ClientKind, spec_of
from app.core.admin_user.dependencies import get_auth_service, get_current_admin, is_installation_operator
from app.core.admin_user.services.unified_auth_service import UnifiedAuthService
from app.database import get_db


class AdminSessionResponse(BrutorModel):
    """The signed-in administrator's session, as far as the page needs it."""

    admin_type: str = Field(..., description="The kind of administrator the session is of (`tenant`, or a contributed one)")
    tenant_id: Optional[str] = Field(None, description="The session's tenant; none for an administrator of no tenant")
    is_installation_operator: bool = Field(
        ..., description="Whether the caller operates what the whole installation shares, as `GET /v1/admin/users/me` says it"
    )
    expires_at: Optional[str] = Field(None, description="When the session ends (ISO 8601, UTC)")
    csrf_token: Optional[str] = Field(
        None,
        description=(
            "What every write authenticated by the session cookie sends as `X-CSRF-Token`. "
            "None for a session presented as a bearer token, which needs none."
        ),
    )
    session_kind: Optional[ClientKind] = Field(
        None, description="The session's kind (`console`, `cli`); none for automation's token"
    )
    channel: str = Field(..., description="The audit channel the request's actions are recorded under (verified)")
    scope: Optional[List[str]] = Field(
        None, description="A narrowed session: the permissions it may use; null for all the person holds"
    )
    idle_expires_at: Optional[str] = Field(
        None, description="A CLI session: when it ends unless a request comes first (ISO 8601, UTC)"
    )
    step_up_for_decisions: bool = Field(
        False,
        description=(
            "A decision (approval, contract) made with this session needs `X-Brutor-Step-Up: totp=<code>` "
            "(when the person has a second factor)"
        ),
    )


def create_admin_session_router() -> APIRouter:
    router = APIRouter(prefix="/admin/session", tags=["Authentication"])

    @router.get(
        "",
        response_model=AdminSessionResponse,
        summary="The current session",
        description=(
            "The session of the request's credential: the session cookie of a browser sign-in "
            "or a bearer token. Gives the CSRF token a page sends as `X-CSRF-Token` on every "
            "write it makes with the cookie, and when the session ends; its kind, the audit channel "
            "it is recorded under, its scope and, for a CLI session, its idle deadline (what "
            "`brutor whoami` prints). Never the session token itself."
        ),
        responses={401: {"description": "No session, or it has ended"}},
    )
    def current_session(
        request: Request,
        current=Depends(get_current_admin),
        auth_service: UnifiedAuthService = Depends(get_auth_service),
        db: Session = Depends(get_db),
    ) -> AdminSessionResponse:
        admin, admin_type = current
        found = browser_session.presented(request)
        kind = spec_of(getattr(request.state, "session_kind", None))
        row = getattr(request.state, "admin_session", None)
        idle = None
        if kind is not None and kind.token_prefix is not None and row is not None:
            # An opaque session: its row says when it ends.
            claims = {}
            ends = row.expires_at if row.expires_at.tzinfo else row.expires_at.replace(tzinfo=timezone.utc)
            expires_at = ends.isoformat()
            idle_at = cli_sessions.idle_expires_at(row)
            idle = idle_at.isoformat() if idle_at else None
        else:
            claims = (auth_service.token_claims(found.token, db) if found else None) or {}
            expires = claims.get("exp")
            expires_at = datetime.fromtimestamp(float(expires), timezone.utc).isoformat() if expires else None
        return AdminSessionResponse(
            admin_type=getattr(admin_type, "value", admin_type),
            tenant_id=getattr(admin, "tenant_id", None),
            is_installation_operator=is_installation_operator(admin_type),
            expires_at=expires_at,
            csrf_token=browser_session.csrf_token(str(claims["jti"])) if found and found.is_cookie and claims.get("jti") else None,
            session_kind=kind.kind if kind is not None else None,
            channel=audit_attribution.current_channel(),
            scope=cli_sessions.scope_of(admin),
            idle_expires_at=idle,
            step_up_for_decisions=bool(kind is not None and kind.step_up_for_decisions),
        )

    return router
