# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
`POST /v1/integrations/findings`: a partner posts a finding.

The caller is an integration credential, never an administrator: a partner's
workload-identity token (preferred) or its shared secret, as `Authorization:
Bearer`, with `X-Tenant-ID`. An mTLS partner posts to the same path on the
core's mTLS listener, which forwards to `internal.py`. What the route checks
and writes, in order, is `app/services/external_findings.py`.
"""

from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session

from app.core.operation_permissions import credential
from app.api.v1.models.integrations import ExternalFindingAccepted, request_body_document
from app.core.sync_bridge import block_on
from app.database import get_db
from app.services import external_findings as ingest

#: The refusals the ingest answers, for the OpenAPI document.
RESPONSES = {
    200: {"model": ExternalFindingAccepted, "description": "A repost of a known finding, counted on it"},
    401: {"description": "`integration_credential_invalid`, with `WWW-Authenticate: Bearer`"},
    403: {
        "description": (
            "`integration_credential_suspended`, `integration_scope_insufficient` or "
            "`finding_kind_not_allowed`"
        )
    },
    413: {"description": "`payload_too_large`: the body is over 64 KiB"},
    415: {"description": "`unsupported_media_type`: not application/json"},
    422: {"description": "The member named in `field` is not valid (its own code)"},
    429: {
        "description": (
            "`integration_rate_limited` (with `limit` and `Retry-After`) or "
            "`external_findings_quota_exceeded`"
        )
    },
    503: {"description": "`integration_issuer_unavailable`, with `Retry-After`"},
}


def answer(result: ingest.Answer) -> JSONResponse:
    return JSONResponse(status_code=result.status, content=result.body, headers=result.headers or None)


async def read_capped(request: Request, cap: int = ingest.BODY_CAP_BYTES) -> Optional[bytes]:
    """The body, or None once it passes `cap` (chunked or not): nothing
    beyond the cap is kept."""
    out = bytearray()
    async for chunk in request.stream():
        out.extend(chunk)
        if len(out) > cap:
            return None
    return bytes(out)


def handle(request: Request, db: Session, route: str) -> JSONResponse:
    """The one handler of both findings routes. Plain `def`: it runs in the
    threadpool with its Session, and only the body is read on the event loop
    (`block_on`)."""
    admitted = ingest.authenticate(db, route=route, headers=request.headers)
    if isinstance(admitted, ingest.Answer):
        return answer(admitted)
    app = request.app
    over = ingest.charge_burst(app, admitted)
    if over is not None:
        return answer(ingest.settle(db, app, admitted, over, burst=True))
    refusal = ingest.media_type_refusal(request.headers.get("content-type")) or ingest.declared_length_refusal(
        request.headers.get("content-length")
    )
    if refusal is None:
        raw = block_on(read_capped(request))
        if raw is None:
            refusal = ingest.too_large()
    if refusal is not None:
        return answer(ingest.settle(db, app, admitted, refusal))
    return answer(ingest.ingest(db, app, admitted, raw))


def create_integrations_router() -> APIRouter:
    router = APIRouter(prefix="/integrations", tags=["Partner integrations"])

    @router.post(
        "/findings",
        status_code=201,
        response_model=ExternalFindingAccepted,
        summary="Post a finding (partners)",
        description=(
            "A partner posts what it found about a credential, an API key or an AI System of the tenant. "
            "Authenticate with `Authorization: Bearer <workload-identity token>` (preferred) or "
            "`Bearer brutor_int_...` (a shared secret), and `X-Tenant-ID`. The finding is raised in the "
            "Assurance Inbox, under the source's trust policy; it never changes enforcement. A repost of "
            "the same `external_id` answers 200 and counts on the same finding."
        ),
        responses=RESPONSES,
        openapi_extra={
            **request_body_document(),
            **credential("a partner's integration credential: a workload-identity token or a `brutor_int_` secret"),
        },
    )
    def post_finding(request: Request, db: Session = Depends(get_db)):
        return handle(request, db, ingest.PUBLIC)

    return router


__all__ = ["create_integrations_router", "handle", "read_capped"]
