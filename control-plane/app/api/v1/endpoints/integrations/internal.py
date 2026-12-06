# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
`POST /v1/internal/integrations/findings`: an mTLS partner's finding, as the
core's mTLS listener forwards it.

The control plane has no TLS listener. The core's mTLS listener verifies the
partner's X.509-SVID against its trust domain's bundle, finds the tenant's
`mtls` credential with that SPIFFE ID and that identity provider, applies the
64 KiB cap, and forwards the body unchanged with the platform service key and
`X-Brutor-Integration-Credential: <credential id>`. This route accepts only
the platform service key, re-checks the named credential (an `mtls`
credential of the tenant, not revoked, not expired, not suspended, in scope)
and then runs the public route's handler: one ingest, two ways in. The core
relays the answer unchanged.

A body over 64 KiB is never forwarded: the core refuses it and posts a
fixed-shape notice to `POST /v1/internal/integrations/findings/refused`
instead, with the same key, tenant and credential headers and a body of
sizes only (`{"refused": "too_large", "cap_bytes": 65536, "declared_bytes":
<n> | null, "observed_bytes": <n> | null}`, exactly one size). The route
accepts only the gateway's own key, refuses any other shape with 422
`integration_refusal_notice_invalid` (never counted, never echoed), and then
answers and counts the refusal exactly as the public route answers and
counts an oversize body (`external_findings.account_refusal_notice`): 401 /
403 for a credential that does not stand, 429 over the burst limit, else
413 `payload_too_large`, toward `rejected_abuse`. The core relays that
answer to the partner.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from app.core.operation_permissions import credential
from app.api.v1.endpoints.integrations.findings import RESPONSES, answer, handle, read_capped
from app.api.v1.models.integrations import ExternalFindingAccepted, request_body_document
from app.core.sync_bridge import block_on
from app.database import get_db
from app.services import external_findings as ingest


def create_internal_integrations_router() -> APIRouter:
    router = APIRouter(prefix="/internal/integrations", tags=["Partner integrations"])

    @router.post(
        "/findings",
        status_code=201,
        response_model=ExternalFindingAccepted,
        summary="Post an mTLS partner's finding (the core's mTLS listener)",
        description=(
            "Called by the core's mTLS listener only, with the platform service key, `X-Tenant-ID` and "
            "`X-Brutor-Integration-Credential`; partners post to `/v1/integrations/findings` on that "
            "listener. Answers as the public route."
        ),
        responses=RESPONSES,
        openapi_extra={
            **request_body_document(),
            **credential("the platform service key, with the partner's integration credential"),
        },
    )
    def post_forwarded_finding(request: Request, db: Session = Depends(get_db)):
        return handle(request, db, ingest.FORWARDED)

    @router.post(
        "/findings/refused",
        status_code=413,
        summary="Count an mTLS partner's finding the core refused as too large (the core's mTLS listener)",
        description=(
            "Called by the core's mTLS listener only, with the platform service key, `X-Tenant-ID` and "
            "`X-Brutor-Integration-Credential`, when it refused a partner's body over 64 KiB. The body is the "
            "fixed-shape notice `{\"refused\": \"too_large\", \"cap_bytes\", \"declared_bytes\", "
            "\"observed_bytes\"}` and carries nothing of the partner's. Answers and counts the refusal as the "
            "public route answers and counts an oversize body."
        ),
        responses={
            401: RESPONSES[401],
            403: RESPONSES[403],
            413: RESPONSES[413],
            422: {"description": "`integration_refusal_notice_invalid`: not the notice's fixed shape"},
            429: RESPONSES[429],
        },
        openapi_extra=credential("the platform service key, with the partner's integration credential"),
    )
    def post_refusal_notice(request: Request, db: Session = Depends(get_db)):
        raw = block_on(read_capped(request, ingest.NOTICE_CAP_BYTES))
        return answer(
            ingest.account_refusal_notice(
                db, request.app, request.headers, raw, request.headers.get("content-type")
            )
        )

    return router


__all__ = ["create_internal_integrations_router"]
