# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Allowed addresses: private destinations allowed while the installation runs.

    GET    /admin/allowed-addresses        the list, and what the configuration says
    POST   /admin/allowed-addresses        allow an address (a fresh proof)
    PUT    /admin/allowed-addresses/{id}   another reason or end (a proof when it holds longer)
    DELETE /admin/allowed-addresses/{id}   take an address back
    POST   /admin/allowed-addresses/test   what the policy says of an address

One list for the whole installation (`app/services/allowed_addresses.py`), so
every route needs the installation's operator (the system administrator, or the
tenant administrator of an installation without one) and
`allowed_address:read` or `allowed_address:manage`. Every change is in the
admin audit log. Where every tenant has a list of its own these routes do not
exist (`app/composition/routers.py`).
"""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Any, Dict, List, Optional

from fastapi import APIRouter, Depends, Path, Request, Response, status
from pydantic import AwareDatetime, ConfigDict, Field, StringConstraints
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.admin_user import fresh_proof
from app.core.admin_user.dependencies import (
    get_audit_logger,
    get_current_admin,
    require_installation_operator,
    require_permission,
)
from app.core.admin_user.fresh_proof import FreshProof
from app.core.admin_user.permissions import Permission
from app.core.admin_user.services.audit_logger import UnifiedAdminAuditLogger
from app.core.model_base import BrutorModel
from app.core.refusal import Refusal
from app.database import get_db
from app.database.models.allowed_address import AllowedAddress
from app.database.models.resource_mixins import actor_name
from app.env_vars import BRUTOR_OUTBOUND_ALLOW_HOSTS, BRUTOR_OUTBOUND_LIST_LIMITS, BRUTOR_OUTBOUND_LIST_LOCK_ENABLED
from app.middleware import rate_limit
from app.services import admin_audit, allowed_addresses

Address = Annotated[str, StringConstraints(min_length=1, max_length=255, strip_whitespace=True)]
Reason = Annotated[str, StringConstraints(min_length=1, max_length=500, strip_whitespace=True)]
EntryId = Annotated[str, Path(max_length=36, pattern=r"^[0-9a-f-]+$")]


class AllowedAddressOut(BrutorModel):
    id: str
    address: str = Field(..., description="A host name, *.domain, an IP address or a CIDR range")
    reason: str
    added_by: str
    added_at: datetime
    expires_at: Optional[datetime] = Field(None, description="From when it holds no more; null: it does not end")
    state: str = Field(..., description="in_force, expired, or not_in_force (`problem` says why)")
    problem: Optional[str] = None


class AllowedAddressesOut(BrutorModel):
    entries: List[AllowedAddressOut]
    from_configuration: List[str] = Field(..., description="What BRUTOR_OUTBOUND_ALLOW_HOSTS allows; changed there only")
    limits: List[str] = Field(..., description="An entry holds only inside one of these; empty: no limit")
    locked: bool = Field(..., description="The operator has locked the list: it can be read and not changed")
    most: int = Field(..., description="The most entries the list holds")


class AllowAddressIn(BrutorModel):
    model_config = ConfigDict(extra="forbid")

    address: Address = Field(..., description="A host name, *.domain, an IP address or a CIDR range (from /16, IPv6 /48)")
    reason: Reason = Field(..., description="What it is for. It is shown in the list and in the audit trail")
    expires_at: Optional[AwareDatetime] = Field(None, description="From when it holds no more; without it, it does not end")
    proof: Optional[FreshProof] = None


class ChangeAddressIn(BrutorModel):
    model_config = ConfigDict(extra="forbid")

    reason: Reason
    expires_at: Optional[AwareDatetime] = Field(None, description="From when it holds no more; null: it does not end")
    proof: Optional[FreshProof] = Field(None, description="Needed when the entry is to hold longer than before")


class TestAddressIn(BrutorModel):
    model_config = ConfigDict(extra="forbid")

    destination: Annotated[str, StringConstraints(min_length=1, max_length=2048, strip_whitespace=True)] = Field(
        ..., description="A host name, an IP address or an http(s) URL. A name is looked up; nothing is connected to")


class TestAddressOut(BrutorModel):
    host: str
    allowed: bool
    because: str
    by: Optional[str] = Field(None, description="What allows it: public, configuration or list")
    add: Optional[str] = Field(None, description="What to add to the list to allow it; null: no entry would")


def _shown(entry: AllowedAddress) -> Dict[str, Any]:
    problem = allowed_addresses.problem_of(entry)
    state = "expired" if allowed_addresses.is_over(entry) else ("in_force" if problem is None else "not_in_force")
    return {
        "id": entry.id, "address": entry.address, "reason": entry.reason, "added_by": entry.added_by,
        "added_at": entry.added_at, "expires_at": entry.expires_at, "state": state, "problem": problem,
    }


def _recorded(entry: AllowedAddress) -> Dict[str, Any]:
    """The entry in the audit trail."""
    return {"id": entry.id, "address": entry.address, "reason": entry.reason, "added_by": entry.added_by,
            "expires_at": entry.expires_at.isoformat() if entry.expires_at else None}


def create_allowed_addresses_router() -> APIRouter:
    router = APIRouter(prefix="/admin/allowed-addresses", tags=["Allowed addresses"])
    LOCKED = {409: {"description": "`list_locked`: the operator locked the list; or `address_is_listed`, `list_is_full`"}}

    @router.get("", response_model=AllowedAddressesOut, summary="The private addresses allowed for the installation")
    def listed(
        db: Session = Depends(get_db),
        _operator: Any = Depends(require_installation_operator),
        _perm: Any = Depends(require_permission(Permission.ALLOWED_ADDRESS_READ)),
    ) -> Dict[str, Any]:
        return {
            "entries": [_shown(entry) for entry in allowed_addresses.everything(db)],
            "from_configuration": BRUTOR_OUTBOUND_ALLOW_HOSTS.items(),
            "limits": BRUTOR_OUTBOUND_LIST_LIMITS.items(),
            "locked": BRUTOR_OUTBOUND_LIST_LOCK_ENABLED.flag(),
            "most": allowed_addresses.MOST,
        }

    @router.post(
        "/test", response_model=TestAddressOut, summary="What the outbound policy says of an address",
        description="Nothing is connected to, and no address that a name resolves to is told.",
        responses=rate_limit.RESPONSES,
    )
    def test(
        body: TestAddressIn, request: Request,
        admin_and_type: tuple = Depends(get_current_admin),
        _operator: Any = Depends(require_installation_operator),
        _perm: Any = Depends(require_permission(Permission.ALLOWED_ADDRESS_MANAGE)),
    ) -> Dict[str, Any]:
        admin, admin_type = admin_and_type
        rate_limit.enforce(request, "address_test", account=f"{getattr(admin_type, 'value', admin_type)}:{admin.id}")
        return vars(allowed_addresses.asked(body.destination))

    @router.post(
        "", response_model=AllowedAddressOut, status_code=status.HTTP_201_CREATED, summary="Allow a private address",
        description="It holds in every service within about five seconds, with no restart. Takes a fresh proof.",
        responses={**fresh_proof.RESPONSES, **LOCKED, **rate_limit.RESPONSES},
    )
    def allow(
        body: AllowAddressIn, request: Request, db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _operator: Any = Depends(require_installation_operator),
        _perm: Any = Depends(require_permission(Permission.ALLOWED_ADDRESS_MANAGE)),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger),
    ) -> Dict[str, Any]:
        admin, admin_type = admin_and_type
        allowed_addresses.refuse_when_locked()
        # What has no place in the list is said before a proof is asked for.
        allowed_addresses.checked(body.address)
        method = fresh_proof.require(request, db, audit, admin, admin_type, body.proof, fresh_proof.ALLOW_ADDRESS)
        try:
            entry = allowed_addresses.add(db, body.address, body.reason, body.expires_at, actor_name(admin) or "")
            admin_audit.record(
                request, db, admin, admin_type, action="allowed_address_add", resource_type="allowed_address",
                resource_id=entry.id, tenant_id=getattr(admin, "tenant_id", None), after=_recorded(entry),
                details={"proved_with": method},
            )
            db.commit()
        except IntegrityError:
            db.rollback()
            raise Refusal(409, "address_is_listed", "Somebody has just added this address.") from None
        allowed_addresses.KEPT.forget()
        return _shown(entry)

    @router.put(
        "/{entry_id}", response_model=AllowedAddressOut, summary="Change why an address is allowed, or until when",
        responses={**fresh_proof.RESPONSES, **LOCKED, 404: {"description": "`address_not_found`"}, **rate_limit.RESPONSES},
    )
    def change(
        entry_id: EntryId, body: ChangeAddressIn, request: Request, db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _operator: Any = Depends(require_installation_operator),
        _perm: Any = Depends(require_permission(Permission.ALLOWED_ADDRESS_MANAGE)),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger),
    ) -> Dict[str, Any]:
        admin, admin_type = admin_and_type
        allowed_addresses.refuse_when_locked()
        method = None
        if allowed_addresses.lasts_longer(allowed_addresses.one(db, entry_id), body.expires_at):
            db.rollback()  # no row is held while a proof is checked, which commits
            method = fresh_proof.require(request, db, audit, admin, admin_type, body.proof, fresh_proof.ALLOW_ADDRESS)
        entry = allowed_addresses.one(db, entry_id)
        if method is None and allowed_addresses.lasts_longer(entry, body.expires_at):
            raise Refusal(409, "address_changed", "Somebody has just changed this entry. Look at it again.")
        before = _recorded(entry)
        allowed_addresses.change(entry, body.reason, body.expires_at)
        admin_audit.record(
            request, db, admin, admin_type, action="allowed_address_change", resource_type="allowed_address",
            resource_id=entry.id, tenant_id=getattr(admin, "tenant_id", None), before=before, after=_recorded(entry),
            details={"proved_with": method},
        )
        db.commit()
        allowed_addresses.KEPT.forget()
        return _shown(entry)

    @router.delete(
        "/{entry_id}", status_code=status.HTTP_204_NO_CONTENT, response_class=Response,
        summary="Take an allowed address back",
        description="New calls to it are refused in every service within about five seconds.",
        responses={**LOCKED, 404: {"description": "`address_not_found`"}},
    )
    def remove(
        entry_id: EntryId, request: Request, db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _operator: Any = Depends(require_installation_operator),
        _perm: Any = Depends(require_permission(Permission.ALLOWED_ADDRESS_MANAGE)),
    ) -> Response:
        admin, admin_type = admin_and_type
        allowed_addresses.refuse_when_locked()
        entry = allowed_addresses.one(db, entry_id)
        before = _recorded(entry)
        db.delete(entry)
        admin_audit.record(
            request, db, admin, admin_type, action="allowed_address_remove", resource_type="allowed_address",
            resource_id=entry_id, tenant_id=getattr(admin, "tenant_id", None), before=before,
        )
        db.commit()
        allowed_addresses.KEPT.forget()
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    return router
