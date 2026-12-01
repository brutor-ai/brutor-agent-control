# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Names every request, and answers with the name (`X-Request-ID`).

The id is the caller's when it sent a well-formed one, and one given to the
request otherwise (`app.services.admin_audit.request_id`). It is kept in
the request's state, where the admin audit trail reads it for every change
the request makes: the id a response carries finds the record of the change
it made. It is also the request's context (`CURRENT_REQUEST_ID`), so that
every record of the trail names its request, one written without the
request at hand included.

Pure ASGI, like `authorship.py`: the id is in the request's state before any
dependency or handler runs, and the header is added to the response's start
whatever produced it.
"""

from __future__ import annotations

from starlette.datastructures import MutableHeaders
from starlette.requests import Request
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.services.admin_audit import CURRENT_REQUEST_ID, REQUEST_ID_HEADER, request_id


class RequestIdMiddleware:
    """Give each HTTP request an id and answer with it."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        scope.setdefault("state", {})
        value = request_id(Request(scope))

        async def send_with_id(message: Message) -> None:
            if message["type"] == "http.response.start":
                MutableHeaders(scope=message)[REQUEST_ID_HEADER] = value
            await send(message)

        token = CURRENT_REQUEST_ID.set(value)
        try:
            await self.app(scope, receive, send_with_id)
        finally:
            CURRENT_REQUEST_ID.reset(token)
