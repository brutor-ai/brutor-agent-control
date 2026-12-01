# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Reading a run handle, for support.

    POST /v1/admin/runs/handles/inspect   — what a run handle holds

The handle the gateway issues is opaque (`app/services/run_handle.py`):
nothing outside the gateway and this route can say which run, principal
and AI System it names. This route opens one with the installation's
keyring and answers what it holds, an expired handle included. It never
issues or seals a handle, and never compares a principal.

* **Who.** `run:inspect_handle`: tenant administrators by default, never a
  read-only role. The tenant the handle is opened for is the caller's; a
  system administrator names one.
* **Audited.** Every inspection is an admin audit record
  (`run_handle_inspected`): the key id, the result, and for a handle that
  reads its run and principal. That record is the only place a decoded
  principal is stored; the handle itself is never written anywhere.
* **Limited.** Per account and per tenant (`admin_sensitive`).
* **Not echoed.** The answer is `Cache-Control: no-store`, and a body that
  does not validate never repeats the handle (the field is a secret to the
  validation answer).
"""

from __future__ import annotations

from typing import Literal, Optional, Union

from fastapi import APIRouter, Depends, Request, Response
from pydantic import ConfigDict, Field, SecretStr, field_validator
from app.core.model_base import BrutorModel
from sqlalchemy.orm import Session

from app.core.admin_user.dependencies import get_current_admin, require_permission, resolve_tenant_id
from app.core.admin_user.permissions import Permission
from app.core.logging_system import BrutorLogger
from app.database import get_db
from app.services import admin_audit
from app.services import run_handle

#: The audit action of every inspection.
AUDIT_ACTION = "run_handle_inspected"


class InspectRequest(BrutorModel):
    model_config = ConfigDict(extra="forbid")
    handle: SecretStr = Field(..., description="The run handle (`brr_v1.<kid>.<sealed>`), at most 2048 bytes.")
    tenant_id: Optional[str] = Field(
        None, description="The tenant the handle was issued in: a system administrator names it; a tenant administrator's is its own."
    )

    @field_validator("handle")
    @classmethod
    def _bounded(cls, value: SecretStr) -> SecretStr:
        if len(value.get_secret_value().encode("utf-8")) > run_handle.MAX_HANDLE_LEN:
            raise ValueError(f"a run handle is at most {run_handle.MAX_HANDLE_LEN} bytes")
        return value


class HandleContents(BrutorModel):
    """A handle that opened: what it holds. `valid` is false for an expired one."""

    valid: bool
    result: Literal["valid", "expired"]
    kid: str = Field(..., description="The keyring version the handle was sealed under.")
    key_state: Literal["active", "decrypt_only"]
    root_task_id: str
    delegation_depth: int = Field(..., description="The depth at which its principal acts in the run.")
    principal_ref: str = Field(..., description="The principal it was issued to (`agent:…`, `api_key:…`, `session:…`).")
    ai_system_id: Optional[str] = Field(None, description="The AI System the run was opened in; null when none governs.")
    opened_by: str = Field(..., description="How the run was opened: `api`, `first_call`, or an extension's name.")
    issued_at: Optional[str] = None
    expires_at: Optional[str] = None
    expired: bool
    run_url: str = Field(..., description="Where the run is read.")


class HandleNotRead(BrutorModel):
    """A handle that did not open: the check it failed, and nothing it holds."""

    valid: Literal[False]
    result: Literal["sig_failed"]
    failed_step: int = Field(
        ...,
        description=(
            "1 the length or form, 2 the key version (unknown or retired), 3 the decryption "
            "(altered, forged, or another tenant's), 4 the contents, 5 the issue and expiry times."
        ),
    )
    kid: Optional[str] = Field(None, description="The key id its header names, when it has the header's form.")


def create_run_handles_router(encryption_service, logger: BrutorLogger) -> APIRouter:
    router = APIRouter(tags=["Runs"])

    @router.post(
        "/admin/runs/handles/inspect",
        response_model=Union[HandleContents, HandleNotRead],
        summary="Read what a run handle holds (audited)",
    )
    def inspect(
        request: Request,
        response: Response,
        payload: InspectRequest,
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _perm=Depends(require_permission(Permission.RUN_INSPECT_HANDLE)),
    ) -> Union[HandleContents, HandleNotRead]:
        from app.middleware import rate_limit
        from app.services.keyring.runtime import now

        admin, admin_type = admin_and_type
        tenant_id = resolve_tenant_id(admin, admin_type, payload.tenant_id)
        rate_limit.enforce(
            request, "admin_sensitive",
            account=f"{getattr(admin_type, 'value', admin_type)}:{admin.id}", tenant=tenant_id,
        )
        keys = run_handle.installation_keys(encryption_service.master)
        body = run_handle.inspect_handle(keys, tenant_id, payload.handle.get_secret_value(), now())

        details = {"kid": body["kid"], "result": body["result"]}
        if "failed_step" in body:
            details["failed_step"] = body["failed_step"]
        else:
            details["root_task_id"] = body["root_task_id"]
            details["principal_ref"] = body["principal_ref"]
        admin_audit.record(request, db, admin, admin_type, action=AUDIT_ACTION, resource_type="run",
                           resource_id=body.get("root_task_id"), tenant_id=tenant_id, details=details)
        db.commit()
        logger.info("Run handle inspected", extra={"tenant_id": tenant_id, "kid": body["kid"], "result": body["result"]})

        response.headers["Cache-Control"] = "no-store"
        return HandleNotRead(**body) if body["result"] == run_handle.RESULT_SIG_FAILED else HandleContents(**body)

    return router


__all__ = ["create_run_handles_router", "AUDIT_ACTION"]
