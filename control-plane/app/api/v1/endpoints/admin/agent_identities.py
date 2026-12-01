# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Agent Identity admin API — `/v1/admin/agent-identities/*`.

Manage agent principals, their per-action grants (consumed by the Rust runtime
authz engine), and their resource-group memberships. Brutor decides/enforces/
proves against agent identity; issuance stays with the IdP.

Read → AGENT_IDENTITY_READ; write → AGENT_IDENTITY_WRITE.
"""

from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy.orm import Session
from ulid import ULID

from app.api.v1.models.admin.agent_identity import (
    AgentGrantCreateRequest,
    AgentGrantListResponse,
    AgentGrantResponse,
    AgentIdentityCreateRequest,
    AgentIdentityListResponse,
    AgentIdentityResponse,
    AgentIdentityUpdateRequest,
    AgentMembershipCreateRequest,
    AgentMembershipListResponse,
    AgentMembershipResponse,
    AgentReleaseListResponse,
    AgentReleaseResponse,
    CertificateDenialCreateRequest,
    CertificateDenialListResponse,
    CertificateDenialResponse,
)
from app.core.admin_user.dependencies import get_current_admin, require_permission
from app.core.admin_user.permissions import Permission
from app.constants.tenant import TenantResourceTypes
from app.services import grant_constraints, mcp_targets
from app.services.tenant.tenant_service import TenantService
from app.core.logging_system import BrutorLogger
from app.database import get_db
from app.database.models.agent_identity import (
    AGENT_BINDINGS_REFUSING_API_KEYS,
    AGENT_STATUS_DELETED,
    AgentGrant,
    AgentIdentity,
    ResourceGroupAgentMember,
)
from app.services import admin_audit
from app.services import agent_implementation as impl
from app.services import certificate_denials
from app.services import workload_presets
from app.core.refusal import Refusal
from app.core.sync_bridge import block_on
from app.database.models.idp_server import IdPServer
from app.services.cache_invalidation import invalidate_proxy_cache
from app.api.v1.endpoints.admin.agent_identity_claims import create_agent_identity_claims_router
from app.api.v1.endpoints.admin.agent_identity_deletion import (
    create_agent_identity_deletion_router,
    refuse_if_deleted,
)

#: The cache-invalidation type of an agent identity change, with the agent's
#: id. The core evicts the verified tokens of that agent (workload and Brutor
#: tokens), so a revoked or changed identity stops authenticating at once.
INVALIDATION_AGENT_IDENTITY = "agent_identity"
#: The cache-invalidation type of a certificate denial, with the denial's id:
#: every replica reloads the deny list, so the next request with the
#: certificate is refused (an open connection with it is closed).
INVALIDATION_AGENT_CERTIFICATE_DENIAL = "agent_certificate_denial"


def _state(a: AgentIdentity) -> dict:
    """The identity as the audit trail records it."""
    return a.to_dict()


def _view(a: AgentIdentity, denials: int) -> AgentIdentityResponse:
    """The identity as every answer shows it, with its live certificate
    denials."""
    return AgentIdentityResponse(**_state(a), certificate_denial_count=denials)


def _check_binding(
    db: Session, tid: str, binding: str, idp_server_id: Optional[str], claims: Optional[dict]
) -> None:
    """422 for a credential binding the identity could never satisfy:
    `mtls` for an agent whose issuer is exchange-only (`entra`, `aws_iam`:
    `exchange_only_issuer`), or is not a SPIFFE issuer with a trust bundle
    source (`no_trust_bundle`), and `mtls` with pinned claims (a
    certificate carries none)."""
    from app.database.models.idp_trust_bundle_source import IdPTrustBundleSource

    if binding != "mtls":
        return
    idp = (
        db.query(IdPServer).filter(IdPServer.id == idp_server_id, IdPServer.tenant_id == tid).first()
        if idp_server_id
        else None
    )
    if idp is not None and idp.workload_kind in workload_presets.EXCHANGE_ONLY_KINDS:
        raise Refusal(
            422,
            "credential_binding_unavailable",
            f"credential_binding mtls: identity provider {idp.id} ({idp.workload_kind}) issues credentials the "
            "gateway accepts only at the token exchange, never a certificate",
            binding=binding,
            reason="exchange_only_issuer",
        )
    has_bundle = (
        idp is not None
        and idp.workload_kind == workload_presets.SPIFFE
        and db.query(IdPTrustBundleSource.id).filter(IdPTrustBundleSource.idp_server_id == idp.id).first() is not None
    )
    if not has_bundle:
        raise Refusal(
            422,
            "credential_binding_unavailable",
            "credential_binding mtls: the agent authenticates only with a verified certificate, which needs a "
            "SPIFFE issuer with a trust bundle source",
            binding=binding,
            reason="no_trust_bundle",
        )
    if claims:
        raise Refusal(
            422,
            "credential_binding_conflicts_with_required_claims",
            "credential_binding mtls: a certificate carries no claims, so an agent that pins claims can never "
            "authenticate with one; clear required_claims or choose another binding",
            binding=binding,
        )


def _check_no_live_api_key(db: Session, tid: str, agent_id: str, binding: str) -> None:
    """409 for a binding an API key can never satisfy (`mtls`, `pop`) while
    a live (not revoked) key is bound to the agent: revoke or unbind the key
    first. The gateway refuses such a key anyway; this keeps the console
    from showing a key that cannot work."""
    from app.database.models.api_key import APIKey

    if binding not in AGENT_BINDINGS_REFUSING_API_KEYS:
        return
    keys = [
        k for (k,) in db.query(APIKey.id).filter(
            APIKey.tenant_id == tid, APIKey.agent_id == agent_id, APIKey.revoked.is_(False)
        ).order_by(APIKey.id).all()
    ]
    if keys:
        raise Refusal(
            409,
            "credential_binding_refuses_api_key",
            f"credential_binding {binding}: the agent authenticates only with a certificate or proof of "
            f"possession, and {len(keys)} API key(s) are bound to it; revoke or unbind them first",
            binding=binding,
            api_key_ids=keys,
        )


# One tenant-scoping rule for every admin route — see
# app/core/admin_user/dependencies.py::resolve_tenant_id. This was a
# five-line copy in twenty-five modules and had already drifted into two
# behaviours; the shared one refuses a mismatched ?tenant_id= rather than
# silently answering about a different tenant.
from app.core.admin_user.dependencies import resolve_tenant_id as _resolve_tenant_id
# A certificate denial acts on the caller's tenant, as its principal decides it
# (a principal that acts on no tenant is refused).
from app.core.admin_user.dependencies import acting_tenant_id


def _parse_dt(value: Optional[str]):
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        raise HTTPException(status_code=400, detail=f"Invalid datetime: {value!r}")


def _apply_implementation(db: Session, a: AgentIdentity, data: dict, by: Optional[str]) -> None:
    """Validate and set the implementation declaration.
    Only the keys present in `data` change. 422 on an invalid pattern.

    `approved_versions` goes through the one writer that also keeps the
    approval history: a run is judged by
    the declaration in effect when it ran, so every change needs its
    moment. `a` must already be in the session."""
    try:
        if "implementation_name" in data:
            a.implementation_name = impl.normalise_implementation_name(data["implementation_name"])
        if "approved_versions" in data:
            impl.record_approved_versions(db, a, data["approved_versions"], by=by)
        if "require_release" in data and data["require_release"] is not None:
            a.require_release = bool(data["require_release"])
    except impl.DeclarationError as e:
        raise HTTPException(status_code=422, detail=str(e))


def _check_against_preset(
    db: Session, tid: str, idp_server_id: Optional[str], subject: Optional[str], claims: Optional[dict]
) -> None:
    """422 for `required_claims` that are not a claim set, or for an
    identity its issuer's workload preset would never authenticate; 404 for
    an issuer the tenant does not have."""
    try:
        workload_presets.check_required_claims(claims)
    except workload_presets.RequiredClaimsInvalid as refused:
        raise refused.refusal() from None
    if idp_server_id is None:
        return
    idp = db.query(IdPServer).filter(IdPServer.id == idp_server_id, IdPServer.tenant_id == tid).first()
    if idp is None:
        raise HTTPException(status_code=404, detail=f"Identity provider '{idp_server_id}' not found")
    columns = {column.name: getattr(idp, column.name) for column in IdPServer.__table__.columns}
    try:
        workload_presets.check_agent(columns, subject, claims)
    except workload_presets.AgentInvalidForPreset as refused:
        raise refused.refusal() from None


def _published(request: Request, a: AgentIdentity, action: str) -> None:
    """Tell the gateways the identity changed (after the commit)."""
    block_on(invalidate_proxy_cache(request, INVALIDATION_AGENT_IDENTITY, a.tenant_id, a.id, action))


def create_agent_identities_router(logger: BrutorLogger) -> APIRouter:
    router = APIRouter(prefix="/admin/agent-identities", tags=["Agent Identities"])

    def _agent_or_404(db: Session, tid: str, agent_id: str) -> AgentIdentity:
        a = (
            db.query(AgentIdentity)
            .filter(AgentIdentity.id == agent_id, AgentIdentity.tenant_id == tid)
            .first()
        )
        if a is None:
            raise HTTPException(status_code=404, detail="Agent identity not found")
        return a

    # ── Identities ──
    @router.get("", response_model=AgentIdentityListResponse, summary="List agent identities")
    def list_agents(
        tenant_id: Optional[str] = Query(None),
        status: Optional[str] = Query(None),
        q: Optional[str] = Query(None),
        include_deleted: bool = Query(False, description="Also list deleted identities (tombstones)"),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _perm=Depends(require_permission(Permission.AGENT_IDENTITY_READ)),
    ) -> AgentIdentityListResponse:
        admin, admin_type = admin_and_type
        tid = _resolve_tenant_id(admin, admin_type, tenant_id)
        query = db.query(AgentIdentity).filter(AgentIdentity.tenant_id == tid)
        if not include_deleted and status != AGENT_STATUS_DELETED:
            query = query.filter(AgentIdentity.deleted_at.is_(None))
        if status:
            query = query.filter(AgentIdentity.status == status)
        if q:
            query = query.filter(AgentIdentity.name.ilike(f"%{q}%"))
        rows = query.order_by(AgentIdentity.created_at.desc()).all()
        counts = certificate_denials.live_counts(db, tid, [r.id for r in rows])
        return AgentIdentityListResponse(
            agents=[_view(r, counts.get(r.id, 0)) for r in rows], total=len(rows),
        )

    @router.post("", response_model=AgentIdentityResponse, status_code=201, summary="Create an agent identity")
    def create_agent(
        request: Request,
        body: AgentIdentityCreateRequest,
        tenant_id: Optional[str] = Query(None),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _perm=Depends(require_permission(Permission.AGENT_IDENTITY_WRITE)),
    ) -> AgentIdentityResponse:
        admin, admin_type = admin_and_type
        tid = _resolve_tenant_id(admin, admin_type, tenant_id)
        # Feature + quota gates: agents surface + Max Agent Identities.
        TenantService.check_feature_access(db, tid, 'a2a')
        TenantService.check_quota(db, tid, TenantResourceTypes.AGENT_IDENTITIES)
        if db.query(AgentIdentity).filter(
            AgentIdentity.tenant_id == tid, AgentIdentity.name == body.name, AgentIdentity.deleted_at.is_(None)
        ).first():
            raise HTTPException(status_code=409, detail=f"Agent {body.name!r} already exists")
        _check_against_preset(db, tid, body.idp_server_id, body.idp_subject, body.required_claims)
        _check_binding(db, tid, body.credential_binding, body.idp_server_id, body.required_claims)
        try:
            row = AgentIdentity(
                id=f"agent-{ULID()}",
                tenant_id=tid,
                name=body.name,
                description=body.description,
                owner_user_id=body.owner_user_id,
                owner_label=body.owner_label,
                idp_server_id=body.idp_server_id,
                idp_subject=body.idp_subject,
                source=body.source,
                enabled=True,
                status="active",
                default_deny=body.default_deny,
                enforcement_mode=body.enforcement_mode,
                required_claims=body.required_claims,
                credential_binding=body.credential_binding,
                expires_at=_parse_dt(body.expires_at),
                created_by=getattr(admin, "username", None) or getattr(admin, "id", None),
            )
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))
        db.add(row)
        _apply_implementation(db, row, body.model_dump(
            include={"implementation_name", "approved_versions", "require_release"}),
            by=getattr(admin, "username", None) or getattr(admin, "id", None))
        db.flush()
        admin_audit.record(request, db, admin, admin_type, action="agent_identity_create",
                           resource_type="agent_identity", after=_state(row))
        db.commit()
        _published(request, row, "create")
        return _view(row, 0)

    @router.get("/{agent_id}", response_model=AgentIdentityResponse, summary="Agent identity detail")
    def get_agent(
        agent_id: str,
        tenant_id: Optional[str] = Query(None),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _perm=Depends(require_permission(Permission.AGENT_IDENTITY_READ)),
    ) -> AgentIdentityResponse:
        admin, admin_type = admin_and_type
        tid = _resolve_tenant_id(admin, admin_type, tenant_id)
        a = _agent_or_404(db, tid, agent_id)
        return _view(a, certificate_denials.live_counts(db, tid, [a.id]).get(a.id, 0))

    @router.patch("/{agent_id}", response_model=AgentIdentityResponse, summary="Update an agent identity")
    def update_agent(
        request: Request,
        agent_id: str,
        body: AgentIdentityUpdateRequest,
        tenant_id: Optional[str] = Query(None),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _perm=Depends(require_permission(Permission.AGENT_IDENTITY_WRITE)),
    ) -> AgentIdentityResponse:
        admin, admin_type = admin_and_type
        tid = _resolve_tenant_id(admin, admin_type, tenant_id)
        a = _agent_or_404(db, tid, agent_id)
        refuse_if_deleted(a)
        before = _state(a)
        data = body.model_dump(exclude_unset=True)
        # null keeps the binding (it has no "unset" state).
        if data.get("credential_binding", ...) is None:
            data.pop("credential_binding")
        _check_against_preset(
            db,
            tid,
            data.get("idp_server_id", a.idp_server_id),
            data.get("idp_subject", a.idp_subject),
            data.get("required_claims", a.required_claims),
        )
        _check_binding(
            db,
            tid,
            data.get("credential_binding", a.credential_binding),
            data.get("idp_server_id", a.idp_server_id),
            data.get("required_claims", a.required_claims),
        )
        _check_no_live_api_key(db, tid, a.id, data.get("credential_binding", a.credential_binding))
        try:
            for field in ("name", "description", "owner_user_id", "owner_label",
                          "idp_server_id", "idp_subject", "enabled", "status", "default_deny",
                          "enforcement_mode", "credential_binding"):
                if field in data:
                    setattr(a, field, data[field])
            if "required_claims" in data:
                a.required_claims = data["required_claims"]
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))
        if "expires_at" in data:
            a.expires_at = _parse_dt(data["expires_at"])
        # null approved_versions in a PATCH means "not sent", like every
        # other optional field here; clearing is an explicit [].
        if data.get("approved_versions", ()) is None:
            data.pop("approved_versions")
        _apply_implementation(db, a, data,
                              by=getattr(admin, "username", None) or getattr(admin, "id", None))
        db.flush()
        admin_audit.record(request, db, admin, admin_type, action="agent_identity_update",
                           resource_type="agent_identity", before=before, after=_state(a))
        db.commit()
        _published(request, a, "update")
        return _view(a, certificate_denials.live_counts(db, tid, [a.id]).get(a.id, 0))

    @router.post("/{agent_id}/revoke", response_model=AgentIdentityResponse, summary="Revoke an agent identity")
    def revoke_agent(
        request: Request,
        agent_id: str,
        tenant_id: Optional[str] = Query(None),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _perm=Depends(require_permission(Permission.AGENT_IDENTITY_WRITE)),
    ) -> AgentIdentityResponse:
        admin, admin_type = admin_and_type
        tid = _resolve_tenant_id(admin, admin_type, tenant_id)
        a = _agent_or_404(db, tid, agent_id)
        refuse_if_deleted(a)
        before = _state(a)
        a.enabled = False
        a.status = "suspended"
        a.revoked_at = datetime.now(timezone.utc)
        db.flush()
        admin_audit.record(request, db, admin, admin_type, action="agent_identity_revoke",
                           resource_type="agent_identity", before=before, after=_state(a))
        db.commit()
        _published(request, a, "update")
        return _view(a, certificate_denials.live_counts(db, tid, [a.id]).get(a.id, 0))

    # ── Releases ──
    @router.get(
        "/{agent_id}/releases",
        response_model=AgentReleaseListResponse,
        summary="Observed releases of an agent identity's software",
        description=(
            "One entry per (name, version, build) the gateway observed for this "
            "identity, most recently seen first. Written by the core's run "
            "finaliser. `approved` is derived at read time from the identity's "
            "approved_versions (null = observe only); `trust` says whether the "
            "release came from a verified token claim or was self-declared."
        ),
    )
    def list_releases(
        agent_id: str,
        tenant_id: Optional[str] = Query(None),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _perm=Depends(require_permission(Permission.AGENT_IDENTITY_READ)),
    ) -> AgentReleaseListResponse:
        admin, admin_type = admin_and_type
        tid = _resolve_tenant_id(admin, admin_type, tenant_id)
        a = _agent_or_404(db, tid, agent_id)
        rows = impl.releases_of(db, tid, agent_id)
        current_id = rows[0].id if rows else None
        approved = list(a.approved_versions or [])
        return AgentReleaseListResponse(
            agent_id=agent_id,
            implementation_name=a.implementation_name,
            approved_versions=approved,
            require_release=bool(a.require_release),
            current_release_id=current_id,
            releases=[
                AgentReleaseResponse(
                    **impl.release_view(r, approved, a.implementation_name),
                    current=r.id == current_id,
                )
                for r in rows
            ],
            total=len(rows),
        )

    # ── Grants ──
    @router.get("/{agent_id}/grants", response_model=AgentGrantListResponse, summary="List agent grants")
    def list_grants(
        agent_id: str,
        tenant_id: Optional[str] = Query(None),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _perm=Depends(require_permission(Permission.AGENT_IDENTITY_READ)),
    ) -> AgentGrantListResponse:
        admin, admin_type = admin_and_type
        tid = _resolve_tenant_id(admin, admin_type, tenant_id)
        _agent_or_404(db, tid, agent_id)
        rows = db.query(AgentGrant).filter(
            AgentGrant.tenant_id == tid, AgentGrant.agent_id == agent_id
        ).all()
        return AgentGrantListResponse(
            grants=[AgentGrantResponse(**r.to_dict()) for r in rows], total=len(rows),
            mcp_tool_servers=mcp_targets.tool_servers(db, tid),
        )

    @router.post("/{agent_id}/grants", response_model=AgentGrantResponse, status_code=201, summary="Add an agent grant")
    def add_grant(
        request: Request,
        agent_id: str,
        body: AgentGrantCreateRequest,
        tenant_id: Optional[str] = Query(None),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _perm=Depends(require_permission(Permission.AGENT_IDENTITY_WRITE)),
    ) -> AgentGrantResponse:
        admin, admin_type = admin_and_type
        tid = _resolve_tenant_id(admin, admin_type, tenant_id)
        refuse_if_deleted(_agent_or_404(db, tid, agent_id))
        # The Community action types only, whatever an extension registered:
        # an action type an extension adds is written through its own routes.
        from app.composition.hooks import GRANT_ACTION_TYPES, community_values

        action_types = community_values(GRANT_ACTION_TYPES)
        if body.action_type not in action_types:
            raise HTTPException(
                status_code=400,
                detail=f"Invalid action_type {body.action_type!r}; expected {list(action_types)}",
            )
        # A closed schema per action type: what the gateway enforces and
        # nothing else (a key it does not know would be silently ignored).
        # An `mcp_tool` grant names the server whose tool it governs.
        mcp_targets.refuse_grant_target(body.action_type, body.target)
        problems = grant_constraints.validate(body.action_type, body.constraints)
        if problems:
            raise grant_constraints.refusal(problems)
        try:
            row = AgentGrant(
                id=f"grant-{ULID()}",
                tenant_id=tid,
                agent_id=agent_id,
                action_type=body.action_type,
                target=body.target,
                effect=body.effect,
                constraints=body.constraints,
                enabled=True,
                expires_at=_parse_dt(body.expires_at),
                created_by=getattr(admin, "username", None) or getattr(admin, "id", None),
            )
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))
        db.add(row)
        admin_audit.record(request, db, admin, admin_type, action="agent_grant_create",
                           resource_type="agent_grant", after=row)
        db.commit()
        return AgentGrantResponse(**row.to_dict())

    @router.delete("/{agent_id}/grants/{grant_id}", status_code=204, summary="Delete an agent grant")
    def delete_grant(
        request: Request,
        agent_id: str,
        grant_id: str,
        tenant_id: Optional[str] = Query(None),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _perm=Depends(require_permission(Permission.AGENT_IDENTITY_WRITE)),
    ):
        admin, admin_type = admin_and_type
        tid = _resolve_tenant_id(admin, admin_type, tenant_id)
        row = db.query(AgentGrant).filter(
            AgentGrant.id == grant_id, AgentGrant.agent_id == agent_id,
            AgentGrant.tenant_id == tid,
        ).first()
        if row is None:
            raise HTTPException(status_code=404, detail="Grant not found")
        db.delete(row)
        admin_audit.record(request, db, admin, admin_type, action="agent_grant_delete",
                           resource_type="agent_grant", before=admin_audit.snapshot(row))
        db.commit()

    # ── Memberships ──
    @router.get("/{agent_id}/memberships", response_model=AgentMembershipListResponse, summary="List agent RG memberships")
    def list_memberships(
        agent_id: str,
        tenant_id: Optional[str] = Query(None),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _perm=Depends(require_permission(Permission.AGENT_IDENTITY_READ)),
    ) -> AgentMembershipListResponse:
        admin, admin_type = admin_and_type
        tid = _resolve_tenant_id(admin, admin_type, tenant_id)
        _agent_or_404(db, tid, agent_id)
        rows = db.query(ResourceGroupAgentMember).filter(
            ResourceGroupAgentMember.tenant_id == tid,
            ResourceGroupAgentMember.agent_id == agent_id,
        ).all()
        return AgentMembershipListResponse(
            memberships=[AgentMembershipResponse(**r.to_dict()) for r in rows], total=len(rows),
        )

    @router.post("/{agent_id}/memberships", response_model=AgentMembershipResponse, status_code=201, summary="Add an agent to a resource group")
    def add_membership(
        request: Request,
        agent_id: str,
        body: AgentMembershipCreateRequest,
        tenant_id: Optional[str] = Query(None),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _perm=Depends(require_permission(Permission.AGENT_IDENTITY_WRITE)),
    ) -> AgentMembershipResponse:
        admin, admin_type = admin_and_type
        tid = _resolve_tenant_id(admin, admin_type, tenant_id)
        refuse_if_deleted(_agent_or_404(db, tid, agent_id))
        existing = db.query(ResourceGroupAgentMember).filter(
            ResourceGroupAgentMember.tenant_id == tid,
            ResourceGroupAgentMember.agent_id == agent_id,
            ResourceGroupAgentMember.group_id == body.group_id,
        ).first()
        if existing:
            return AgentMembershipResponse(**existing.to_dict())
        row = ResourceGroupAgentMember(
            tenant_id=tid, agent_id=agent_id, group_id=body.group_id, role=body.role,
            added_by=getattr(admin, "username", None) or getattr(admin, "id", None),
        )
        db.add(row)
        admin_audit.record(request, db, admin, admin_type, action="agent_membership_create",
                           resource_type="agent_membership", after=row)
        db.commit()
        return AgentMembershipResponse(**row.to_dict())

    @router.delete("/{agent_id}/memberships/{member_id}", status_code=204, summary="Remove an agent from a resource group")
    def remove_membership(
        request: Request,
        agent_id: str,
        member_id: int,
        tenant_id: Optional[str] = Query(None),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _perm=Depends(require_permission(Permission.AGENT_IDENTITY_WRITE)),
    ):
        admin, admin_type = admin_and_type
        tid = _resolve_tenant_id(admin, admin_type, tenant_id)
        row = db.query(ResourceGroupAgentMember).filter(
            ResourceGroupAgentMember.id == member_id,
            ResourceGroupAgentMember.agent_id == agent_id,
            ResourceGroupAgentMember.tenant_id == tid,
        ).first()
        if row is None:
            raise HTTPException(status_code=404, detail="Membership not found")
        db.delete(row)
        admin_audit.record(request, db, admin, admin_type, action="agent_membership_delete",
                           resource_type="agent_membership", before=admin_audit.snapshot(row))
        db.commit()

    # ── Certificate denials ──
    def _denial_tenant(request: Request, admin_and_type: tuple = Depends(get_current_admin)) -> str:
        """The tenant a denial route acts on, resolved before the body is read:
        a principal that acts on no tenant is refused before anything else."""
        return acting_tenant_id(request, admin_and_type[0])

    @router.get(
        "/{agent_id}/certificate-denials",
        response_model=CertificateDenialListResponse,
        summary="The certificates denied for an agent identity",
        description="Newest first, a bounded page (`limit` at most 200), with the total.",
    )
    def list_certificate_denials(
        request: Request,
        agent_id: str,
        tenant_id: Optional[str] = Query(None),
        limit: int = Query(50, ge=1, le=200),
        offset: int = Query(0, ge=0),
        tid: str = Depends(_denial_tenant),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _perm=Depends(require_permission(Permission.AGENT_IDENTITY_READ)),
    ) -> CertificateDenialListResponse:
        admin, admin_type = admin_and_type
        _agent_or_404(db, tid, agent_id)
        rows, total = certificate_denials.list_of(db, tid, agent_id, limit=limit, offset=offset)
        return CertificateDenialListResponse(
            denials=[CertificateDenialResponse(**certificate_denials.view(r)) for r in rows], total=total,
        )

    @router.post(
        "/{agent_id}/certificate-denials",
        response_model=CertificateDenialResponse,
        status_code=201,
        summary="Deny one certificate of an agent identity",
        description=(
            "By the leaf (`certificate_pem`; its SPIFFE ID must be the agent's subject) or by its RFC 8705 "
            "x5t#S256 (`x5t_s256`), never both, with a reason. Every gateway replica refuses the certificate "
            "on its next request (an open connection with it is closed after that response), and within 30 "
            "seconds on a replica that missed the change notification. A denial of a certificate that "
            "expired more than 7 days ago is pruned. 422 `certificate_denial_invalid`; 409 "
            "`certificate_denial_exists`, `certificate_denial_limit` (10,000 per tenant)."
        ),
    )
    def create_certificate_denial(
        request: Request,
        agent_id: str,
        body: CertificateDenialCreateRequest,
        tenant_id: Optional[str] = Query(None),
        tid: str = Depends(_denial_tenant),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _perm=Depends(require_permission(Permission.AGENT_IDENTITY_WRITE)),
    ) -> CertificateDenialResponse:
        admin, admin_type = admin_and_type
        a = _agent_or_404(db, tid, agent_id)
        refuse_if_deleted(a)
        row = certificate_denials.create(
            db, a,
            certificate_pem=body.certificate_pem,
            x5t_s256=body.x5t_s256,
            reason=body.reason,
            created_by=getattr(admin, "username", None) or str(getattr(admin, "id", None) or "unknown"),
        )
        admin_audit.record(request, db, admin, admin_type, action="agent_identity.certificate_denial.create",
                           resource_type="agent_certificate_denial", resource_id=row.id, tenant_id=tid,
                           after=certificate_denials.view(row))
        db.commit()
        block_on(invalidate_proxy_cache(request, INVALIDATION_AGENT_CERTIFICATE_DENIAL, tid, row.id, "create"))
        return CertificateDenialResponse(**certificate_denials.view(row))

    @router.delete(
        "/{agent_id}/certificate-denials/{denial_id}",
        status_code=204,
        summary="Remove a certificate denial",
        description="The certificate authenticates again, if nothing else refuses it.",
    )
    def delete_certificate_denial(
        request: Request,
        agent_id: str,
        denial_id: str,
        tenant_id: Optional[str] = Query(None),
        tid: str = Depends(_denial_tenant),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _perm=Depends(require_permission(Permission.AGENT_IDENTITY_WRITE)),
    ):
        admin, admin_type = admin_and_type
        _agent_or_404(db, tid, agent_id)
        row = certificate_denials.of_agent(db, tid, agent_id, denial_id)
        if row is None:
            raise HTTPException(status_code=404, detail="Certificate denial not found")
        before = certificate_denials.view(row)
        db.delete(row)
        db.flush()
        admin_audit.record(request, db, admin, admin_type, action="agent_identity.certificate_denial.delete",
                           resource_type="agent_certificate_denial", resource_id=denial_id, tenant_id=tid,
                           before=before)
        db.commit()
        block_on(invalidate_proxy_cache(request, INVALIDATION_AGENT_CERTIFICATE_DENIAL, tid, denial_id, "delete"))

    # What a save would say of a set of pinned claims (agent_identity_claims.py).
    router.include_router(create_agent_identity_claims_router())
    # Deleting an identity: a tombstone (agent_identity_deletion.py).
    router.include_router(create_agent_identity_deletion_router(logger))
    return router
