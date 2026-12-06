# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Opens the request's audit attribution slot (`app/core/audit_attribution.py`).

Before any dependency runs, the slot holds the request's client label
(`X-Brutor-Client`, normalised), its user agent (bounded) and the channel of
the credential as it is presented:

* a bearer token with a principal's opaque prefix (a service account's
  `bsa_...`): that principal's channel;
* a CLI session's token (`bcs_...`) as a bearer token: `cli`;
* any other bearer token (a session JWT): `api_token`;
* the Admin Console's session cookie: `console`;
* nothing (a sign-in): the session the sign-in issues, a cookie to a browser
  page (`console`) and a bearer token to anyone else (`api_token`), until
  the sign-in says it issues a CLI session (`cli`,
  `audit_attribution.confirm_sign_in`).

`get_current_admin` confirms the channel once the credential is verified.
No header names the channel.

Pure ASGI, like `authorship.py`: the slot must be in the request's own
context, before FastAPI copies it into a threadpool for a sync dependency.
"""

from __future__ import annotations

from starlette.requests import Request
from starlette.types import ASGIApp, Receive, Scope, Send

from app.core import audit_attribution as aa


def presented_channel(request: Request) -> str:
    """The channel of the credential `request` presents, before it is
    verified (see the module docstring)."""
    from app.composition.principals import PRINCIPALS
    from app.core.admin_user import browser_session
    from app.core.admin_user.session_kinds import opaque_kind_of

    found = browser_session.presented(request)
    if found is None:
        return aa.session_channel(via_cookie=browser_session.is_browser(request))
    if not found.is_cookie:
        kind = opaque_kind_of(found.token)
        if kind is not None:
            return aa.session_channel(via_cookie=False, session_kind=kind.kind.value)
        spec = PRINCIPALS.for_bearer(found.token)
        if spec is not None and spec.audit_channel is not None:
            return spec.audit_channel
    return aa.session_channel(via_cookie=found.is_cookie)


class AuditAttributionMiddleware:
    """Give each HTTP request its audit attribution slot."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        request = Request(scope)
        token = aa.open_scope(
            channel=presented_channel(request),
            client=aa.normalise_client(request.headers.get(aa.CLIENT_HEADER)),
            user_agent=aa.bound_user_agent(request.headers.get("user-agent")),
        )
        try:
            await self.app(scope, receive, send)
        finally:
            aa.close_scope(token)
