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
from typing import Optional

from fastapi import APIRouter, Depends, Request
from pydantic import Field
from app.core.model_base import BrutorModel
from sqlalchemy.orm import Session

from app.core.admin_user import browser_session
from app.core.admin_user.dependencies import get_auth_service, get_current_admin
from app.core.admin_user.services.unified_auth_service import UnifiedAuthService
from app.database import get_db


class AdminSessionResponse(BrutorModel):
    """The signed-in administrator's session, as far as the page needs it."""

    admin_type: str = Field(..., description="The kind of administrator the session is of (`tenant`, or a contributed one)")
    tenant_id: Optional[str] = Field(None, description="The session's tenant; none for an administrator of no tenant")
    expires_at: Optional[str] = Field(None, description="When the session ends (ISO 8601, UTC)")
    csrf_token: Optional[str] = Field(
        None,
        description=(
            "What every write authenticated by the session cookie sends as `X-CSRF-Token`. "
            "None for a session presented as a bearer token, which needs none."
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
            "write it makes with the cookie, and when the session ends. Never the session "
            "token itself."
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
        claims = (auth_service.token_claims(found.token, db) if found else None) or {}
        expires = claims.get("exp")
        return AdminSessionResponse(
            admin_type=getattr(admin_type, "value", admin_type),
            tenant_id=getattr(admin, "tenant_id", None),
            expires_at=datetime.fromtimestamp(float(expires), timezone.utc).isoformat() if expires else None,
            csrf_token=browser_session.csrf_token(str(claims["jti"])) if found and found.is_cookie and claims.get("jti") else None,
        )

    return router
