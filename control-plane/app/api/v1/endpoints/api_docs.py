# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The admin API's own description, for administrators only.

`/openapi.json` names every route and model of the admin API and `/docs` is
the interactive page over it; both need an administrator's session (a bearer
token, or the Admin Console's cookie, so an administrator signed in to the
console opens `/docs` in the same browser). FastAPI's public defaults are
switched off in `app/app.py`.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from fastapi.openapi.docs import get_swagger_ui_html
from fastapi.responses import HTMLResponse, JSONResponse

from app.core.admin_user.dependencies import get_current_admin

OPENAPI_PATH = "/openapi.json"
DOCS_PATH = "/docs"


def create_api_docs_router() -> APIRouter:
    router = APIRouter(dependencies=[Depends(get_current_admin)], include_in_schema=False)

    @router.get(OPENAPI_PATH)
    def openapi_document(request: Request) -> JSONResponse:
        return JSONResponse(request.app.openapi())

    @router.get(DOCS_PATH)
    def docs_page(request: Request) -> HTMLResponse:
        return get_swagger_ui_html(openapi_url=OPENAPI_PATH, title=f"{request.app.title}: API")

    return router
