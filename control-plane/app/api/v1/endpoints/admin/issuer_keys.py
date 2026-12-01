# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The control plane's token issuers: their signing keys and their rotation.

    GET  /admin/keyring/issuers                              each issuer and its keys
    POST /admin/keyring/issuers/{issuer}/keys                stage a new key: it signs from its activation
    POST /admin/keyring/issuers/{issuer}/keys/{kid}/retire   end a key now

The issuers are the installation's, like the keyring: every route needs the
installation's operator (the system administrator, or the tenant
administrator of an installation without one) and `keyring:read` or
`keyring:manage`. The issuers are those of the installation: the Portal's
only in an Enterprise Edition with the Portal. Every change is recorded in the admin audit log, refused
ones included, and as a key event (`brutor.key_audit`). Nothing here returns
key material: key ids, states, times and who made each key.
(`app/services/issuer_keys.py` says what each issuer signs and how a
rotation works.)
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Body, Depends, Path, Request, status
from pydantic import ConfigDict, Field
from app.core.model_base import BrutorModel
from sqlalchemy.orm import Session

from app.core.admin_user.dependencies import (
    get_audit_logger,
    get_current_admin,
    require_installation_operator,
    require_permission,
)
from app.core.admin_user.permissions import Permission
from app.core.admin_user.services.audit_logger import UnifiedAdminAuditLogger
from app.core.refusal import Refusal
from app.core.sync_bridge import block_on
from app.database import get_db
from app.database.models.resource_mixins import actor_name
from app.middleware.trusted_proxies import client_ip
from app.services import admin_audit
from app.services import issuer_keys as ik
from app.services.cache_invalidation import invalidate_proxy_cache

_ISSUER = Path(..., description="The issuer: admin-session, sign-in or portal-session",
              pattern="^[a-z][a-z-]{1,31}$")
_KID = Path(..., description="The key id (the key's JWK thumbprint)", min_length=1, max_length=64)


class IssuerKeyOut(BrutorModel):
    kid: str
    algorithm: str
    status: str = Field(description="The state now, by its times: staged, active, retiring or retired")
    recorded_status: str = Field(description="The state the key table records")
    created_at: Optional[str]
    created_by: str
    activate_at: Optional[str] = Field(description="A staged key's activation: it signs from then on")
    retire_after: Optional[str] = Field(description="The end of the key's overlap: it verifies no token from then on")
    retired_at: Optional[str]


class IssuerOut(BrutorModel):
    issuer: str
    iss: str = Field(description="The iss claim of its tokens")
    aud: List[str] = Field(description="The aud claim of its tokens")
    typ: str = Field(description="The JOSE typ of its tokens")
    session_typ: Optional[str] = Field(description="The typ claim of the session its tokens are; null: no session")
    alg: str
    jwks_uri: str = Field(description="Its public JWK Set (no sign-in needed)")
    max_token_lifetime_secs: int
    default_overlap_secs: int = Field(description="How long a replaced key verifies after its successor's "
                                                  "activation by default")
    activation_delay_min_secs: int = Field(description="The least time from staging a key to its activation")
    leeway_secs: int
    signs: str
    keys: List[IssuerKeyOut]


class IssuersOut(BrutorModel):
    issuers: List[IssuerOut]


class IssuerKeyStageIn(BrutorModel):
    model_config = ConfigDict(extra="forbid")

    activation_delay_secs: int = Field(
        default=ik.ACTIVATION_DELAY_MIN_SECS, ge=ik.ACTIVATION_DELAY_MIN_SECS, le=ik.ACTIVATION_DELAY_MAX_SECS,
        description="Seconds until the new key signs. Every verifier, each Core Gateway replica included, reads "
                    "it before then.",
    )
    overlap_secs: Optional[int] = Field(
        default=None, ge=0,
        description="How long the current key still verifies the tokens it signed after the new key's "
                    "activation. Default: the longest a token of the issuer lives, plus the clock leeway, so "
                    "every one of them works until it expires. 0 ends them at the activation (a key that may be "
                    "compromised). At most the default.",
    )


class IssuerKeyStagedOut(BrutorModel):
    issuer: str
    staged_kid: str
    activate_at: str
    previous_kid: Optional[str]
    previous_retire_after: Optional[str]


class IssuerKeyRetiredOut(BrutorModel):
    issuer: str
    kid: str
    retired_at: str


def _status_code(error: ik.IssuerKeyError) -> int:
    if isinstance(error, ik.UnknownKey):
        return status.HTTP_404_NOT_FOUND
    if isinstance(error, ik.Refused):
        return status.HTTP_409_CONFLICT
    return status.HTTP_503_SERVICE_UNAVAILABLE


def create_issuer_keys_router() -> APIRouter:
    router = APIRouter(prefix="/admin/keyring/issuers", tags=["Keyring"])

    def _issuer(name: str, action: str) -> ik.Issuer:
        issuer = ik.installed_issuer_named(name)
        if issuer is None:
            raise Refusal(status.HTTP_404_NOT_FOUND, action, f"No issuer is named {name}.")
        return issuer

    def _keys(db: Session, issuer: ik.Issuer) -> Dict[str, Any]:
        """The state an audit record holds around a change: each key's state
        and times (never key material)."""
        db.expire_all()
        return {"issuer": issuer.name, "keys": ik.describe_keys(db, issuer)}

    def _tell_the_core(request: Request, issuer: ik.Issuer, kid: str, action: str) -> None:
        """Publish the core's invalidation topic for a committed key change
        (a failed publish marks the response and raises the alert, as for
        every configuration write; the core then reads within its cache
        time)."""
        block_on(invalidate_proxy_cache(request, "issuer_signing_key", "", ik.invalidation_id(issuer, kid),
                                        action=action))

    def _refused(audit: UnifiedAdminAuditLogger, request: Request, db: Session, admin, admin_type, action: str,
                 issuer: str, kid: Optional[str], error: str) -> None:
        db.rollback()
        audit.log(
            action=action, admin=admin, admin_type=admin_type, tenant_id=getattr(admin, "tenant_id", None),
            success=False, resource_type="issuer_signing_key", resource_id=kid,
            details={"issuer": issuer, "error": error}, db=db,
            ip_address=client_ip(request), user_agent=request.headers.get("user-agent"),
            request_method=request.method, request_path=request.url.path,
        )

    @router.get("", response_model=IssuersOut, summary="The token issuers and their signing keys")
    def issuers_status(
        db: Session = Depends(get_db),
        _operator=Depends(require_installation_operator),
        _perm=Depends(require_permission(Permission.KEYRING_READ)),
    ) -> IssuersOut:
        return IssuersOut(issuers=[IssuerOut(**i) for i in ik.status(db)])

    @router.post("/{issuer}/keys", response_model=IssuerKeyStagedOut, status_code=status.HTTP_201_CREATED,
                 summary="Stage a new signing key of an issuer")
    def stage_issuer_key(
        request: Request,
        issuer: str = _ISSUER,
        body: IssuerKeyStageIn = Body(default_factory=IssuerKeyStageIn),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _operator=Depends(require_installation_operator),
        _perm=Depends(require_permission(Permission.KEYRING_MANAGE)),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger),
    ) -> IssuerKeyStagedOut:
        admin, admin_type = admin_and_type
        action = "issuer_key_stage"
        target = _issuer(issuer, action)
        actor = actor_name(admin)
        before = _keys(db, target)
        try:
            staged = ik.stage(db, target, actor, activation_delay_secs=body.activation_delay_secs,
                              overlap_secs=body.overlap_secs)
        except ik.IssuerKeyError as e:
            _refused(audit, request, db, admin, admin_type, action, target.name, None, str(e))
            raise Refusal(_status_code(e), action, str(e))
        admin_audit.record(
            request, db, admin, admin_type, action=action, resource_type="issuer_signing_key",
            resource_id=staged.kid, tenant_id=getattr(admin, "tenant_id", None),
            before=before, after=_keys(db, target),
            details={**staged.details(), "activation_delay_secs": body.activation_delay_secs,
                     "overlap_secs": target.default_overlap_secs if body.overlap_secs is None else body.overlap_secs},
        )
        db.commit()
        activated = staged.activated
        retired = [(activated.previous, "active")] if activated and activated.previous_retired else []
        ik.committed(target, actor, staged=[(staged.kid, staged.activate_at)],
                     activated=[activated] if activated else [], retired=retired)
        # After the commit: the core drops its cached keys of the issuer.
        if activated:
            _tell_the_core(request, target, activated.kid, "update")
        for kid, _ in retired:
            _tell_the_core(request, target, kid, "delete")
        _tell_the_core(request, target, staged.kid, "create")
        return IssuerKeyStagedOut(**staged.details())

    @router.post("/{issuer}/keys/{kid}/retire", response_model=IssuerKeyRetiredOut,
                 summary="End a key of an issuer now")
    def retire_issuer_key(
        request: Request,
        issuer: str = _ISSUER,
        kid: str = _KID,
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _operator=Depends(require_installation_operator),
        _perm=Depends(require_permission(Permission.KEYRING_MANAGE)),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger),
    ) -> IssuerKeyRetiredOut:
        admin, admin_type = admin_and_type
        action = "issuer_key_retire"
        target = _issuer(issuer, action)
        actor = actor_name(admin)
        before = _keys(db, target)
        was = next((k["status"] for k in before["keys"] if k["kid"] == kid), None)
        try:
            key = ik.retire(db, target, kid)
        except ik.IssuerKeyError as e:
            _refused(audit, request, db, admin, admin_type, action, target.name, kid, str(e))
            raise Refusal(_status_code(e), action, str(e))
        retired_at = ik.isoformat(key.retired_at)
        admin_audit.record(
            request, db, admin, admin_type, action=action, resource_type="issuer_signing_key", resource_id=kid,
            tenant_id=getattr(admin, "tenant_id", None), before=before, after=_keys(db, target),
            details={"issuer": target.name, "kid": kid, "retired_at": retired_at},
        )
        db.commit()
        ik.committed(target, actor, retired=[(kid, was)])
        _tell_the_core(request, target, kid, "delete")
        return IssuerKeyRetiredOut(issuer=target.name, kid=kid, retired_at=retired_at)

    return router
