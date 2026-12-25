# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The writes of an agent identity (`agent_identities`), its grants
(`agent_grants`) and its resource-group memberships
(`resource_group_agent_members`): create, update, delete (a tombstone);
add, change and remove a grant; add, change and remove a membership.

One write path for every way a change arrives: the admin API
(`/v1/admin/agent-identities`) and configuration as code (the
`AgentIdentity` kind, `/v1/admin/config/apply`) both call these, so the
save-time checks (the feature gate and quota, the issuer's workload preset,
the credential binding, a binding an API key can never satisfy, the
implementation declaration, the closed grant constraints, a membership of
the tenant's own groups), the approval history of the approved versions and
builds, the audit records and the gateways' invalidation are the same. A
function flushes and audits; the caller owns the transaction (the
invalidation waits for its commit and is dropped on a rollback:
`app/services/cache_invalidation.py`). Each check also answers on its own
(`check_*`), so a plan refuses what the write would refuse.

API keys of an identity stay imperative (`/v1/admin/api-keys`): a key is a
credential, never configuration.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from fastapi import HTTPException
from sqlalchemy.orm import Session
from ulid import ULID

from app.core.refusal import Refusal
from app.core.sync_bridge import block_on
from app.database.models.agent_identity import (
    AGENT_BINDINGS_REFUSING_API_KEYS,
    AGENT_STATUS_DELETED,
    AgentGrant,
    AgentIdentity,
    ResourceGroupAgentMember,
)
from app.database.models.end_user import EndUser
from app.database.models.idp_server import IdPServer
from app.services import admin_audit, grant_constraints, mcp_targets, workload_presets
from app.services import agent_implementation as impl
from app.services.cache_invalidation import invalidate_proxy_cache
from app.services.tenant_references import require_in_tenant

#: The cache-invalidation type of an agent identity change, with the agent's
#: id. The core evicts the verified tokens of that agent (workload and Brutor
#: tokens), so a revoked or changed identity stops authenticating at once.
INVALIDATION_AGENT_IDENTITY = "agent_identity"
#: The identity fields an update sets as sent (the implementation
#: declaration has its own writer).
UPDATABLE = ("name", "description", "owner_user_id", "owner_label", "idp_server_id", "idp_subject", "enabled",
             "status", "default_deny", "enforcement_mode", "credential_binding")
#: What a delete is refused with while runs or holds of the identity are open.
IN_USE = "agent_identity_in_use"
#: A change refused because the identity is a tombstone.
DELETED = "agent_identity_deleted"


def by_of(admin: Any) -> Optional[str]:
    return getattr(admin, "username", None) or getattr(admin, "id", None)


def parse_dt(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        raise HTTPException(status_code=400, detail=f"Invalid datetime: {value!r}")


def find(db: Session, tid: str, agent_id: str, lock: bool = False) -> Optional[AgentIdentity]:
    q = db.query(AgentIdentity).filter(AgentIdentity.id == agent_id, AgentIdentity.tenant_id == tid)
    return (q.with_for_update() if lock else q).first()


def find_live_by_name(db: Session, tid: str, name: str, lock: bool = False) -> Optional[AgentIdentity]:
    """The identity of that name that is not a tombstone."""
    q = db.query(AgentIdentity).filter(AgentIdentity.tenant_id == tid, AgentIdentity.name == name,
                                       AgentIdentity.deleted_at.is_(None))
    return (q.with_for_update() if lock else q).first()


def refuse_if_deleted(agent: AgentIdentity) -> None:
    """409 `agent_identity_deleted` for a tombstone: it is kept as evidence, never changed."""
    if agent.status == AGENT_STATUS_DELETED:
        raise Refusal(
            409,
            DELETED,
            f"Agent identity '{agent.name}' was deleted; it is kept as evidence and cannot be changed.",
            agent_id=agent.id,
            deleted_at=agent.deleted_at.isoformat() if agent.deleted_at else None,
        )


def published(request: Any, agent: AgentIdentity, action: str) -> None:
    """Tell the gateways the identity changed (at the commit)."""
    block_on(invalidate_proxy_cache(request, INVALIDATION_AGENT_IDENTITY, agent.tenant_id, agent.id, action))


# ── The checks ──────────────────────────────────────────────────────────────


def check_against_preset(db: Session, tid: str, idp_server_id: Optional[str], subject: Optional[str],
                         claims: Optional[dict]) -> None:
    """422 for `required_claims` that are not a claim set (more than 20, a
    pinned iss/aud/exp/iat/nbf/jti, a value of the wrong type), or for an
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


def check_binding(db: Session, tid: str, binding: str, idp_server_id: Optional[str], claims: Optional[dict]) -> None:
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


def check_no_live_api_key(db: Session, tid: str, agent_id: Optional[str], binding: str) -> None:
    """409 for a binding an API key can never satisfy (`mtls`, `pop`) while
    a live (not revoked) key is bound to the agent: revoke or unbind the key
    first. The gateway refuses such a key anyway; this keeps the console
    from showing a key that cannot work."""
    from app.database.models.api_key import APIKey

    if agent_id is None or binding not in AGENT_BINDINGS_REFUSING_API_KEYS:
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


def check_identity(db: Session, tid: str, agent: Optional[AgentIdentity], data: Dict[str, Any]) -> None:
    """Every save-time check of an identity as `data` leaves it (`agent` the
    live one, None for a create)."""
    def final(field: str, default: Any = None) -> Any:
        return data[field] if field in data else (getattr(agent, field) if agent is not None else default)

    if "owner_user_id" in data:
        require_in_tenant(db, EndUser, [data["owner_user_id"]], tid, "Owner")
    check_against_preset(db, tid, final("idp_server_id"), final("idp_subject"), final("required_claims"))
    binding = final("credential_binding", "any") or "any"
    check_binding(db, tid, binding, final("idp_server_id"), final("required_claims"))
    check_no_live_api_key(db, tid, agent.id if agent is not None else None, binding)
    try:
        if "implementation_name" in data:
            impl.normalise_implementation_name(data["implementation_name"])
        if data.get("approved_versions") is not None:
            impl.validate_approved_versions(data["approved_versions"])
        if data.get("approved_builds") is not None:
            impl.validate_approved_builds(data["approved_builds"])
    except impl.DeclarationError as e:
        raise HTTPException(status_code=422, detail=str(e))


def check_grant(action_type: str, target: Optional[str], effect: str, constraints: Optional[dict]) -> None:
    """400 for an action type outside the Community ones (an action type an
    extension adds is written through its own routes) or an unknown effect;
    422 for a target the action type cannot name (an `mcp_tool` grant names
    the server whose tool it governs, `app/services/mcp_targets.py`) and for
    constraints outside the action type's closed schema (a key the gateway
    does not know would be silently ignored)."""
    from app.composition.hooks import GRANT_ACTION_TYPES, community_values
    from app.database.models.agent_identity import GRANT_EFFECTS

    action_types = community_values(GRANT_ACTION_TYPES)
    if action_type not in action_types:
        raise HTTPException(status_code=400,
                            detail=f"Invalid action_type {action_type!r}; expected {list(action_types)}")
    mcp_targets.refuse_grant_target(action_type, target)
    if effect not in GRANT_EFFECTS:
        raise HTTPException(status_code=400, detail=f"Invalid effect {effect!r}; expected {sorted(GRANT_EFFECTS)}")
    problems = grant_constraints.validate(action_type, constraints)
    if problems:
        raise grant_constraints.refusal(problems)


def check_group(db: Session, tid: str, group_id: str):
    """404 for a group the tenant does not have (a membership never crosses
    a tenant)."""
    from app.database.models.resource_group import ResourceGroup

    found = db.query(ResourceGroup.id).filter(ResourceGroup.id == group_id, ResourceGroup.tenant_id == tid).first()
    if found is None:
        raise HTTPException(status_code=404, detail=f"Resource group '{group_id}' not found")
    return found[0]


# ── The identity ────────────────────────────────────────────────────────────


def _implementation(db: Session, agent: AgentIdentity, data: Dict[str, Any], by: Optional[str]) -> None:
    """Set the implementation declaration: only the keys present in `data`
    (`approved_versions`/`approved_builds` None = not sent). The approved
    versions and builds go through their one writer, which keeps the
    approval history: a run is judged by the declaration in effect when it
    ran. `agent` must already be in the session."""
    try:
        if "implementation_name" in data:
            agent.implementation_name = impl.normalise_implementation_name(data["implementation_name"])
        versions = data.get("approved_versions")
        builds = data.get("approved_builds")
        if versions is not None or builds is not None:
            impl.record_approved_versions(
                db, agent, impl.UNCHANGED if versions is None else versions,
                builds=impl.UNCHANGED if builds is None else builds, by=by)
        if data.get("require_release") is not None:
            agent.require_release = bool(data["require_release"])
    except impl.DeclarationError as e:
        raise HTTPException(status_code=422, detail=str(e))


def create(request: Any, db: Session, admin: Any, admin_type: Any, tid: str, body: Any) -> AgentIdentity:
    """Create an identity from an `AgentIdentityCreateRequest`. 409 for a
    name a live identity of the tenant has."""
    from app.constants.tenant import TenantResourceTypes
    from app.services.tenant.tenant_service import TenantService

    # Feature + quota gates: agents surface + Max Agent Identities.
    TenantService.check_feature_access(db, tid, 'a2a')
    TenantService.check_quota(db, tid, TenantResourceTypes.AGENT_IDENTITIES)
    if find_live_by_name(db, tid, body.name) is not None:
        raise HTTPException(status_code=409, detail=f"Agent {body.name!r} already exists")
    data = body.model_dump()
    check_identity(db, tid, None, data)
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
            expires_at=parse_dt(body.expires_at),
            created_by=by_of(admin),
        )
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    db.add(row)
    _implementation(db, row, {k: data[k] for k in ("implementation_name", "approved_versions", "approved_builds",
                                                    "require_release")}, by_of(admin))
    db.flush()
    admin_audit.record(request, db, admin, admin_type, action="agent_identity_create",
                       resource_type="agent_identity", after=row.to_dict())
    published(request, row, "create")
    return row


def update(request: Any, db: Session, admin: Any, admin_type: Any, tid: str, agent: AgentIdentity,
           data: Dict[str, Any]) -> AgentIdentity:
    """Set what `data` carries (a dump of what the caller sent: a null
    `credential_binding`, `approved_versions` or `approved_builds` is "not
    sent", an explicit null `required_claims` clears it, `[]` clears a
    list). 409 for a tombstone."""
    refuse_if_deleted(agent)
    data = dict(data)
    # null keeps the binding (it has no "unset" state).
    if data.get("credential_binding", ...) is None:
        data.pop("credential_binding")
    if "name" in data and data["name"] != agent.name:
        other = find_live_by_name(db, tid, data["name"])
        if other is not None and other.id != agent.id:
            raise HTTPException(status_code=409, detail=f"Agent {data['name']!r} already exists")
    check_identity(db, tid, agent, data)
    before = agent.to_dict()
    try:
        for field in UPDATABLE:
            if field in data:
                setattr(agent, field, data[field])
        if "required_claims" in data:
            agent.required_claims = data["required_claims"]
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    if "expires_at" in data:
        agent.expires_at = parse_dt(data["expires_at"])
    _implementation(db, agent, data, by_of(admin))
    db.flush()
    admin_audit.record(request, db, admin, admin_type, action="agent_identity_update",
                       resource_type="agent_identity", before=before, after=agent.to_dict())
    published(request, agent, "update")
    return agent


def revoke(request: Any, db: Session, admin: Any, admin_type: Any, tid: str, agent: AgentIdentity) -> AgentIdentity:
    refuse_if_deleted(agent)
    before = agent.to_dict()
    agent.enabled = False
    agent.status = "suspended"
    agent.revoked_at = datetime.now(timezone.utc)
    db.flush()
    admin_audit.record(request, db, admin, admin_type, action="agent_identity_revoke",
                       resource_type="agent_identity", before=before, after=agent.to_dict())
    published(request, agent, "update")
    return agent


def open_work(db: Session, tid: str, agent: AgentIdentity, now: Optional[datetime] = None) -> Dict[str, List[str]]:
    """The runs in flight that act as the identity and the approval holds of
    it (or of its keys) still pending: what refuses a delete."""
    from app.api.v1.endpoints.admin.agent_identity_deletion import open_runs, pending_holds
    from app.database.models.api_key import APIKey

    now = now or datetime.now(timezone.utc)
    keys = [k for (k,) in db.query(APIKey.id).filter(APIKey.tenant_id == tid, APIKey.agent_id == agent.id)]
    return {"open_runs": open_runs(db, tid, agent.id, now), "pending_approvals": pending_holds(db, tid, agent.id, keys, now)}


def delete_counts(db: Session, tid: str, agent: AgentIdentity) -> Dict[str, int]:
    """What a delete takes along: grants and memberships removed, API keys revoked."""
    from app.database.models.api_key import APIKey

    return {
        "grants": db.query(AgentGrant).filter(AgentGrant.tenant_id == tid, AgentGrant.agent_id == agent.id).count(),
        "memberships": db.query(ResourceGroupAgentMember).filter(
            ResourceGroupAgentMember.tenant_id == tid, ResourceGroupAgentMember.agent_id == agent.id).count(),
        "api_keys": db.query(APIKey).filter(APIKey.tenant_id == tid, APIKey.agent_id == agent.id,
                                            APIKey.revoked.is_(False)).count(),
    }


def delete(request: Any, db: Session, admin: Any, admin_type: Any, tid: str, agent: AgentIdentity) -> Dict[str, Any]:
    """Delete the identity as a tombstone (see
    `app/api/v1/endpoints/admin/agent_identity_deletion.py`): its grants and
    memberships removed (the audit entry keeps them), its API keys revoked.
    409 `agent_identity_in_use` while a run in flight acts as it or an
    approval hold of it is pending; 409 `agent_identity_deleted` for a
    tombstone. Returns what went with it."""
    from app.database.models.api_key import APIKey

    refuse_if_deleted(agent)
    now = datetime.now(timezone.utc)
    work = open_work(db, tid, agent, now)
    runs, holds = work["open_runs"], work["pending_approvals"]
    if runs or holds:
        parts = []
        if runs:
            parts.append(f"{len(runs)} run(s) in flight act as it")
        if holds:
            parts.append(f"{len(holds)} approval hold(s) of it are pending")
        raise Refusal(
            409,
            IN_USE,
            (
                f"Agent identity '{agent.name}' is not deleted: {' and '.join(parts)}. "
                "Revoke it first, let the runs finish or abort them, and decide its holds; then delete it."
            ),
            open_runs=runs,
            pending_approvals=holds,
        )
    before = admin_audit.snapshot(agent)
    by = by_of(admin)
    keys = db.query(APIKey).filter(APIKey.tenant_id == tid, APIKey.agent_id == agent.id).all()
    grants = db.query(AgentGrant).filter(AgentGrant.tenant_id == tid, AgentGrant.agent_id == agent.id).all()
    memberships = (
        db.query(ResourceGroupAgentMember)
        .filter(ResourceGroupAgentMember.tenant_id == tid, ResourceGroupAgentMember.agent_id == agent.id)
        .all()
    )
    removed_grants = [g.to_dict() for g in grants]
    removed_memberships = [m.to_dict() for m in memberships]
    revoked_keys: List[str] = []
    groups = {m.group_id for m in memberships}
    for key in keys:
        if not key.revoked:
            key.revoke(str(by), reason="agent identity deleted")
            revoked_keys.append(key.id)
        if key.group_id:
            groups.add(key.group_id)
    for row in (*grants, *memberships):
        db.delete(row)
    agent.enabled = False
    agent.revoked_at = agent.revoked_at or now
    agent.status = AGENT_STATUS_DELETED
    agent.deleted_at = now
    agent.deleted_by = by
    db.flush()
    admin_audit.record(
        request, db, admin, admin_type, action="agent_identity_delete", resource_type="agent_identity",
        before=before, after=agent, tenant_id=tid,
        details={
            "grants_removed": removed_grants,
            "memberships_removed": removed_memberships,
            # Not `api_keys_…`: a value under an API key's name is redacted.
            "revoked_key_ids": revoked_keys,
        },
    )
    published(request, agent, "delete")
    for group_id in sorted(groups):
        block_on(invalidate_proxy_cache(request, "resource_group", tid, group_id, action="update"))
    return {"grants_removed": len(removed_grants), "memberships_removed": len(removed_memberships),
            "api_keys_revoked": revoked_keys}


# ── Grants ──────────────────────────────────────────────────────────────────


def add_grant(request: Any, db: Session, admin: Any, admin_type: Any, tid: str, agent: AgentIdentity,
              action_type: str, target: str, effect: str, constraints: Optional[dict],
              expires_at: Optional[str]) -> AgentGrant:
    refuse_if_deleted(agent)
    check_grant(action_type, target, effect, constraints)
    try:
        row = AgentGrant(
            id=f"grant-{ULID()}", tenant_id=tid, agent_id=agent.id, action_type=action_type, target=target,
            effect=effect, constraints=constraints, enabled=True, expires_at=parse_dt(expires_at),
            created_by=by_of(admin),
        )
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    db.add(row)
    db.flush()
    admin_audit.record(request, db, admin, admin_type, action="agent_grant_create", resource_type="agent_grant",
                       after=row)
    published(request, agent, "update")
    return row


def update_grant(request: Any, db: Session, admin: Any, admin_type: Any, tid: str, agent: AgentIdentity,
                 row: AgentGrant, effect: str, constraints: Optional[dict], expires_at: Optional[str]) -> AgentGrant:
    """Change a grant's effect, constraints and expiry in place (its key,
    action type and target, stays; its revision goes up)."""
    refuse_if_deleted(agent)
    check_grant(row.action_type, row.target, effect, constraints)
    before = admin_audit.snapshot(row)
    try:
        row.effect = effect
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    row.constraints = constraints
    row.expires_at = parse_dt(expires_at)
    db.flush()
    admin_audit.record(request, db, admin, admin_type, action="agent_grant_update", resource_type="agent_grant",
                       before=before, after=row)
    published(request, agent, "update")
    return row


def delete_grant(request: Any, db: Session, admin: Any, admin_type: Any, tid: str, row: AgentGrant) -> None:
    db.delete(row)
    db.flush()
    admin_audit.record(request, db, admin, admin_type, action="agent_grant_delete", resource_type="agent_grant",
                       before=admin_audit.snapshot(row))
    block_on(invalidate_proxy_cache(request, INVALIDATION_AGENT_IDENTITY, tid, row.agent_id, "update"))


# ── Memberships ─────────────────────────────────────────────────────────────


def add_membership(request: Any, db: Session, admin: Any, admin_type: Any, tid: str, agent: AgentIdentity,
                   group_id: str, role: Optional[str]) -> ResourceGroupAgentMember:
    """Add the agent to a group of the tenant (the same membership again
    answers the one there)."""
    refuse_if_deleted(agent)
    check_group(db, tid, group_id)
    existing = db.query(ResourceGroupAgentMember).filter(
        ResourceGroupAgentMember.tenant_id == tid, ResourceGroupAgentMember.agent_id == agent.id,
        ResourceGroupAgentMember.group_id == group_id,
    ).first()
    if existing:
        return existing
    row = ResourceGroupAgentMember(tenant_id=tid, agent_id=agent.id, group_id=group_id, role=role,
                                   added_by=by_of(admin))
    db.add(row)
    db.flush()
    admin_audit.record(request, db, admin, admin_type, action="agent_membership_create",
                       resource_type="agent_membership", after=row)
    published(request, agent, "update")
    block_on(invalidate_proxy_cache(request, "resource_group", tid, group_id, action="update"))
    return row


def set_membership_role(request: Any, db: Session, admin: Any, admin_type: Any, tid: str, agent: AgentIdentity,
                        row: ResourceGroupAgentMember, role: Optional[str]) -> ResourceGroupAgentMember:
    refuse_if_deleted(agent)
    before = admin_audit.snapshot(row)
    row.role = role
    db.flush()
    admin_audit.record(request, db, admin, admin_type, action="agent_membership_update",
                       resource_type="agent_membership", before=before, after=row)
    published(request, agent, "update")
    return row


def remove_membership(request: Any, db: Session, admin: Any, admin_type: Any, tid: str,
                      row: ResourceGroupAgentMember) -> None:
    db.delete(row)
    db.flush()
    admin_audit.record(request, db, admin, admin_type, action="agent_membership_delete",
                       resource_type="agent_membership", before=admin_audit.snapshot(row))
    block_on(invalidate_proxy_cache(request, INVALIDATION_AGENT_IDENTITY, tid, row.agent_id, "update"))
    block_on(invalidate_proxy_cache(request, "resource_group", tid, row.group_id, action="update"))
