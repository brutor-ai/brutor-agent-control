# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The installation keyring: its status and its rotation.

    GET  /admin/keyring                          the versions and the re-encryption report
    POST /admin/keyring/versions                 stage a new version
    POST /admin/keyring/activate                 record the staged version's activation
    POST /admin/keyring/versions/{kid}/retire    retire a version nothing is left under (the keying
                                                 version, which keys the asserted run and session ids,
                                                 only with {"split_asserted_ids": true})
    POST /admin/keyring/reencrypt                run the re-encryption job now
    POST /admin/keyring/rewrap                   re-wrap every root under a key backend's current key

The keyring is the installation's, not a tenant's: every route needs the
installation's operator (the system administrator, or the tenant
administrator of an installation without one) and `keyring:read` or
`keyring:manage`. Every change is recorded in the admin audit log, refused
ones included, and as a key event (`brutor.key_audit`). Nothing here returns
key material: key ids, states, times, backends and key references, counts.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Body, Depends, Request, status
from pydantic import ConfigDict, Field, StrictBool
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
from app.core.logging_system import BrutorLogger
from app.core.refusal import Refusal
from app.database import get_db
from app.database.models.keyring import KeyringReencryptionStatus, KeyringVersion
from app.database.models.resource_mixins import actor_name
from app.middleware.trusted_proxies import client_ip
from app.services import admin_audit
from app.services.keyring import reencrypt, service
from app.services.keyring.errors import BackendError, Invalid, KeyringError, NotLoaded, Refused, UnknownKid
from app.services.keyring.rotation import ACTIVATION_FLOOR_SECS
from app.services.oauth.encryption_service import EncryptionService


class KeyVersionOut(BrutorModel):
    kid: str
    state: str = Field(description="The state now: a staged version past its activation time is active")
    recorded_state: Optional[str] = Field(description="The state the key table records; null for the bootstrap "
                                                      "version of an installation that has not rotated")
    encrypting: bool
    origin: str = Field(description="wrapped (a random root a key backend wraps), bootstrap, or destroyed "
                                    "(a retired version's root, erased)")
    backend: Optional[str]
    key_ref: str
    created_at: int
    activate_at: Optional[int]
    deactivated_at: Optional[int]
    retired_at: Optional[int]
    retirable_at: Optional[int] = Field(description="The earliest time a decrypt_only version may be retired")
    created_by: Optional[str]
    keys_asserted_ids: bool = Field(
        description="Whether this is the keying version: the asserted run and session ids "
                    "(X-Brutor-Run-Id, X-Brutor-Session-Id) are keyed by it, through every rotation. Retiring it "
                    "splits them, and is refused unless the retirement says split_asserted_ids")


class ReencryptionOut(BrutorModel):
    store: str
    encrypting_kid: str
    finished_at: Any
    scanned: int
    rewrapped: int
    conflicts: int
    failed: int
    remaining: Dict[str, int]


class BackendHealthOut(BrutorModel):
    backend: str = Field(description="local, aws-kms, gcp-kms, azure-key-vault, vault-transit or pkcs11")
    active: bool = Field(description="Whether new key versions and re-wraps go under this backend")
    key_ref: Optional[str] = Field(description="The key it wraps new roots under")
    healthy: bool = Field(description="The key answered, is enabled and fit for wrapping, and a probe value "
                                      "wrapped and unwrapped")
    protection: str = Field(description="process, software, hsm, external or unknown")
    detail: str
    probed_at: int


class KeyringStatusOut(BrutorModel):
    now: int
    active_backend: str = Field(description="The key backend new versions are wrapped by (BRUTOR_KEYRING_BACKEND)")
    require_hsm: bool = Field(description="Whether a provider key outside an HSM is refused")
    backends: List[BackendHealthOut] = Field(description="Every configured key backend and its last health check")
    encrypting_kid: str
    asserted_ids_kid: str = Field(description="The keying version: the one the asserted run and session ids "
                                              "are keyed by (the oldest active or decrypt_only version)")
    recorded: bool = Field(description="Whether the key table holds the versions (false: the bootstrap version)")
    activation_floor_secs: int
    retirement_wait_secs: int = Field(description="How long a version decrypts only before it may be retired")
    versions: List[KeyVersionOut]
    reencryption: List[ReencryptionOut]


class StageIn(BrutorModel):
    model_config = ConfigDict(extra="forbid")

    activation_delay_secs: int = Field(
        default=service.DEFAULT_ACTIVATION_DELAY_SECS, ge=ACTIVATION_FLOOR_SECS,
        le=service.MAX_ACTIVATION_DELAY_SECS,
        description="Seconds until the new version seals; every component reads it before then",
    )


class RewrapIn(BrutorModel):
    model_config = ConfigDict(extra="forbid")

    backend: Optional[str] = Field(
        default=None, description="The configured key backend to re-wrap under; default: the active one",
    )


class RetireIn(BrutorModel):
    model_config = ConfigDict(extra="forbid")

    split_asserted_ids: StrictBool = Field(
        default=False,
        description="Retire the keying version though it keys the asserted run and session ids: every run "
                    "and session a client asserts again then starts anew under the next version's key (its "
                    "spend and ceilings with it). Refused without it; ignored for any other version",
    )


class ChangeOut(BrutorModel):
    action: str
    kid: str
    details: Dict[str, Any]


class PassOut(BrutorModel):
    store: str
    scanned: int = 0
    rewrapped: int = 0
    conflicts: int = 0
    failed: int = 0
    not_sealed: int = 0
    remaining: Dict[str, int] = {}
    error: Optional[str] = None


class ReencryptOut(BrutorModel):
    activated: Optional[ChangeOut]
    passes: List[PassOut]


def _status_code(error: KeyringError) -> int:
    if isinstance(error, UnknownKid):
        return status.HTTP_404_NOT_FOUND
    if isinstance(error, Refused):
        return status.HTTP_409_CONFLICT
    if isinstance(error, Invalid):
        return status.HTTP_422_UNPROCESSABLE_CONTENT
    if isinstance(error, NotLoaded):
        return status.HTTP_503_SERVICE_UNAVAILABLE
    if isinstance(error, BackendError):
        return status.HTTP_503_SERVICE_UNAVAILABLE if error.unavailable else status.HTTP_502_BAD_GATEWAY
    return status.HTTP_500_INTERNAL_SERVER_ERROR


def create_keyring_router(encryption_service: EncryptionService, logger: Optional[BrutorLogger] = None) -> APIRouter:
    router = APIRouter(prefix="/admin/keyring", tags=["Keyring"])
    logger = logger or BrutorLogger("keyring-admin")

    def _engine(db: Session):
        return db.get_bind()

    def _audit(audit: UnifiedAdminAuditLogger, request: Request, db: Session, admin, admin_type, action: str,
               kid: Optional[str], success: bool, details: Dict[str, Any]) -> None:
        audit.log(
            action=action, admin=admin, admin_type=admin_type, tenant_id=getattr(admin, "tenant_id", None),
            success=success, resource_type="keyring_version", resource_id=kid, details=details, db=db,
            ip_address=client_ip(request), user_agent=request.headers.get("user-agent"),
            request_method=request.method, request_path=request.url.path,
        )

    def _key_table(db: Session) -> Dict[str, Any]:
        """The state an audit record holds around a change of the keyring:
        each version's state and times (never key material), and what the
        last re-encryption passes left under each key id."""
        versions = db.query(KeyringVersion).order_by(KeyringVersion.created_at, KeyringVersion.kid).all()
        passes = db.query(KeyringReencryptionStatus).order_by(KeyringReencryptionStatus.store).all()
        return {
            "versions": [
                {"kid": v.kid, "state": v.state, "origin": v.origin, "backend": v.backend, "key_ref": v.key_ref,
                 "activate_at": v.activate_at, "deactivated_at": v.deactivated_at, "retired_at": v.retired_at}
                for v in versions
            ],
            "remaining": {p.store: p.remaining for p in passes},
        }

    def _recorded(request, db, admin, admin_type, action: str, kid: Optional[str], before, details) -> None:
        """The record of a change the keyring service made and committed on
        its own connection: the key table before and after it."""
        db.expire_all()
        admin_audit.record(
            request, db, admin, admin_type,
            action=action, resource_type="keyring", resource_id=kid, tenant_id=getattr(admin, "tenant_id", None),
            before=before, after=_key_table(db), details=details,
        )

    def _change(request, db, audit, admin_and_type, action: str, kid: Optional[str], run) -> ChangeOut:
        admin, admin_type = admin_and_type
        before = _key_table(db)
        try:
            change = run(actor_name(admin))
        except KeyringError as e:
            _audit(audit, request, db, admin, admin_type, action, kid, False, {"error": str(e)})
            raise Refusal(_status_code(e), action, str(e))
        if change is None:
            _audit(audit, request, db, admin, admin_type, action, kid, False, {"error": "nothing is staged"})
            raise Refusal(status.HTTP_409_CONFLICT, action, "Nothing is staged.")
        _recorded(request, db, admin, admin_type, change.action, change.kid, before, change.details)
        return ChangeOut(action=change.action, kid=change.kid, details=change.details)

    @router.get("", response_model=KeyringStatusOut, summary="The keyring's versions and the re-encryption report")
    def keyring_status(
        db: Session = Depends(get_db),
        _operator=Depends(require_installation_operator),
        _perm=Depends(require_permission(Permission.KEYRING_READ)),
    ) -> KeyringStatusOut:
        try:
            return KeyringStatusOut(**service.status(_engine(db), encryption_service.master))
        except KeyringError as e:
            raise Refusal(_status_code(e), "keyring_status", str(e))

    @router.post("/versions", response_model=ChangeOut, status_code=status.HTTP_201_CREATED,
                 summary="Stage a new key version")
    def stage_version(
        request: Request,
        body: StageIn = Body(default_factory=StageIn),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _operator=Depends(require_installation_operator),
        _perm=Depends(require_permission(Permission.KEYRING_MANAGE)),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger),
    ) -> ChangeOut:
        return _change(request, db, audit, admin_and_type, "keyring_version_stage", None,
                       lambda actor: service.stage(_engine(db), encryption_service.master, actor,
                                                   body.activation_delay_secs))

    @router.post("/activate", response_model=ChangeOut, summary="Record the staged version's activation")
    def activate_version(
        request: Request,
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _operator=Depends(require_installation_operator),
        _perm=Depends(require_permission(Permission.KEYRING_MANAGE)),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger),
    ) -> ChangeOut:
        return _change(request, db, audit, admin_and_type, "keyring_version_activate", None,
                       lambda actor: service.activate(_engine(db), actor))

    @router.post("/versions/{kid}/retire", response_model=ChangeOut,
                 summary="Retire a version no stored value is under")
    def retire_version(
        kid: str,
        request: Request,
        body: RetireIn = Body(default_factory=RetireIn),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _operator=Depends(require_installation_operator),
        _perm=Depends(require_permission(Permission.KEYRING_MANAGE)),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger),
    ) -> ChangeOut:
        return _change(request, db, audit, admin_and_type, "keyring_version_retire", kid,
                       lambda actor: service.retire(_engine(db), actor, kid, body.split_asserted_ids))

    @router.post("/rewrap", response_model=ChangeOut,
                 summary="Re-wrap every root under a key backend's current key")
    def rewrap_roots(
        request: Request,
        body: RewrapIn = Body(default_factory=RewrapIn),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _operator=Depends(require_installation_operator),
        _perm=Depends(require_permission(Permission.KEYRING_MANAGE)),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger),
    ) -> ChangeOut:
        return _change(request, db, audit, admin_and_type, "keyring_rewrap", None,
                       lambda actor: service.rewrap_under(_engine(db), encryption_service.master, actor,
                                                          body.backend))

    @router.post("/reencrypt", response_model=ReencryptOut, summary="Run the re-encryption job now")
    def reencrypt_now(
        request: Request,
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _operator=Depends(require_installation_operator),
        _perm=Depends(require_permission(Permission.KEYRING_MANAGE)),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger),
    ) -> ReencryptOut:
        admin, admin_type = admin_and_type
        engine = _engine(db)
        before = _key_table(db)
        try:
            activated = service.activate_due(engine)
        except KeyringError as e:
            _audit(audit, request, db, admin, admin_type, "keyring_reencrypt", None, False, {"error": str(e)})
            raise Refusal(_status_code(e), "keyring_reencrypt", str(e))
        results = reencrypt.run_locked(engine, encryption_service)
        if results is None:
            _audit(audit, request, db, admin, admin_type, "keyring_reencrypt", None, False,
                   {"error": "another process is running the job"})
            raise Refusal(
                status.HTTP_409_CONFLICT, "keyring_reencrypt", "Another process is running the re-encryption job."
            )
        passes = [PassOut(store=c.name, error=err) if r is None else PassOut(**{
            k: v for k, v in r.to_dict().items() if k != "encrypting_kid"}) for c, r, err in results]
        _recorded(request, db, admin, admin_type, "keyring_reencrypt", None, before, {
            "activated": activated.kid if activated else None,
            "rewrapped": sum(p.rewrapped for p in passes),
            "failed_stores": [p.store for p in passes if p.error],
        })
        return ReencryptOut(
            activated=ChangeOut(action=activated.action, kid=activated.kid, details=activated.details)
            if activated else None,
            passes=passes,
        )

    return router
