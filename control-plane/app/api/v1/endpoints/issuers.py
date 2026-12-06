# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The control plane's token issuers, published: who they are and their public
keys, for anyone who verifies their tokens.

    GET /issuers                       each issuer: iss, aud, typ, alg, its JWK Set's address
    GET /issuers/{issuer}/jwks.json    the issuer's JWK Set (RFC 7517)

Public, without a sign-in or a tenant: a JWK Set holds public keys only: the
key that signs now, a staged key before it signs (so every verifier holds it
in time), and each replaced key before the end of its overlap. The issuers
are the installation's: the Portal's only where the Portal is. A verifier keeps it for at most 30 seconds,
and reads it again for a key id it does not know (at most once a second).
The answer carries an ETag; `Cache-Control: no-cache` makes a cache ask
again every time, so a rotation is never hidden behind one.
"""

from __future__ import annotations

import hashlib
import json
from typing import List, Optional

from fastapi import APIRouter, Depends, Path, Request, Response, status
from fastapi.responses import JSONResponse
from pydantic import Field
from app.core.model_base import BrutorModel
from sqlalchemy.orm import Session

from app.core.operation_permissions import PUBLIC
from app.core.refusal import Refusal
from app.database import get_db
from app.services import issuer_keys as ik


class PublishedIssuer(BrutorModel):
    issuer: str
    iss: str = Field(description="The iss claim of its tokens")
    aud: List[str] = Field(description="The aud claim of its tokens")
    typ: str = Field(description="The JOSE typ of its tokens")
    session_typ: Optional[str] = Field(description="The typ claim of the session its tokens are; null: they are "
                                                   "no session anywhere")
    alg: str = Field(description="The one algorithm its tokens are signed with")
    jwks_uri: str = Field(description="Its JWK Set, relative to the control plane's address")
    max_token_lifetime_secs: int
    leeway_secs: int = Field(description="The clock skew exp and iat are accepted with")


class PublishedIssuers(BrutorModel):
    issuers: List[PublishedIssuer]


class PublicJwk(BrutorModel):
    kty: str
    crv: str
    x: str
    y: str
    kid: str
    alg: str
    use: str


class JwkSet(BrutorModel):
    keys: List[PublicJwk]


#: The JWK Set media type (RFC 7517).
JWK_SET_MEDIA_TYPE = "application/jwk-set+json"


def create_issuers_router() -> APIRouter:
    router = APIRouter(prefix="/issuers", tags=["Token issuers"])

    @router.get("", response_model=PublishedIssuers, summary="The control plane's token issuers", openapi_extra=PUBLIC)
    def published_issuers() -> PublishedIssuers:
        return PublishedIssuers(issuers=[PublishedIssuer(**i.describe()) for i in ik.installed_issuers()])

    @router.get("/{issuer}/jwks.json", response_model=JwkSet, summary="A token issuer's JWK Set",
                responses={200: {"content": {JWK_SET_MEDIA_TYPE: {}}}},
                openapi_extra=PUBLIC)
    def issuer_jwks(
        request: Request,
        issuer: str = Path(..., description="The issuer: admin-session, sign-in, or portal-session where the "
                                                  "Portal is installed", pattern="^[a-z][a-z-]{1,31}$"),
        db: Session = Depends(get_db),
    ):
        target = ik.installed_issuer_named(issuer)
        if target is None:
            raise Refusal(status.HTTP_404_NOT_FOUND, "issuer_not_found", f"No issuer is named {issuer}.")
        document = ik.jwk_set(db, target)
        body = json.dumps(document, separators=(",", ":"), sort_keys=True)
        etag = '"' + hashlib.sha256(body.encode("utf-8")).hexdigest()[:32] + '"'
        headers = {"ETag": etag, "Cache-Control": "no-cache"}
        if etag in [t.strip() for t in request.headers.get("if-none-match", "").split(",")]:
            return Response(status_code=status.HTTP_304_NOT_MODIFIED, headers=headers)
        return JSONResponse(content=document, media_type=JWK_SET_MEDIA_TYPE, headers=headers)

    return router
