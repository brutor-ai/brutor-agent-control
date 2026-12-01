# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Deleting an agent identity: `DELETE /v1/admin/agent-identities/{agent_id}`.

**A tombstone, never a hard delete.** Runs, segments, observed releases, the
approval history of its versions, the proxy log, its keys, approval holds
and the evidence chain reference an agent identity by its id, and each must
stay resolvable and verifiable after the identity is gone. So the row stays,
as a tombstone: `status` `deleted`, `deleted_at`, `deleted_by`, disabled and
revoked. The core never authenticates it (it is not `active`); the admin API
lists it only when asked (`include_deleted`), answers it by id, and refuses
any change to it (`409 agent_identity_deleted`). Its name and workload
subject are free again: the unique indexes cover the identities that are not
deleted.

**What goes with it.** Its grants and its resource-group memberships are
configuration, not evidence: they are removed, so a deleted principal is in
no group, no AI System's composition and no grant list; the audit entry
keeps what they were. Its API keys are revoked, not deleted: the proxy log
references them, and a revoked key is refused at once.

**What refuses it** (`409 agent_identity_in_use`, naming them): a run in
flight that acts as the identity (a step in the last half hour, the window
the live-run list uses, and no finalised ledger row after it) and an approval
hold of the identity or of one of its keys that is still pending. Deleting
under them would leave a run whose actor ceased to exist mid-run, and a hold
that could still be approved for a principal that no longer exists: both
would be evidence that does not hold together. Revoke the identity first
(that stops it authenticating on the next request), let the runs finish or
abort them, and decide or let lapse its holds; then delete it.

Needs `agent_identity:delete`. Audited as `agent_identity_delete`, and
published as an `agent_identity` `delete` to the gateways, with an update of
every resource group whose keys or memberships changed. Mounted under the
agent identities router (`agent_identities.py`).
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from app.api.v1.endpoints.admin.run_interventions import LIVE_WINDOW_SECONDS_DEFAULT
from app.api.v1.models.admin.agent_identity import AgentIdentityDeletionResponse, AgentIdentityResponse
from app.constants import approvals as approval_status
from app.core.admin_user.dependencies import (
    get_current_admin,
    require_permission,
    resolve_tenant_id,
)
from app.core.admin_user.permissions import Permission
from app.core.logging_system import BrutorLogger
from app.core.refusal import Refusal
from app.core.sync_bridge import block_on
from app.database import get_db
from app.database.models.agent_identity import (
    AGENT_STATUS_DELETED,
    AgentGrant,
    AgentIdentity,
    ResourceGroupAgentMember,
)
from app.database.models.ai_system_run import AISystemRun
from app.database.models.api_key import APIKey
from app.database.models.proxy_log import ProxyLog
from app.database.models.tool_approval_request import ToolApprovalRequest
from app.services import admin_audit
from app.services.cache_invalidation import invalidate_proxy_cache

AUDIT_ACTION = "agent_identity_delete"
#: A change refused because the identity is a tombstone.
DELETED = "agent_identity_deleted"
#: A delete refused because runs or holds of the identity are open.
IN_USE = "agent_identity_in_use"
#: How many open runs and holds the refusal names.
MAX_NAMED = 50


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


def open_runs(db: Session, tenant_id: str, agent_id: str, now: datetime) -> List[str]:
    """The root task ids of the runs in flight that act as the identity:
    a step within the live window and no finalised ledger row after it
    (the live-run list's rule)."""
    since = now - timedelta(seconds=LIVE_WINDOW_SECONDS_DEFAULT)
    steps = (
        db.query(ProxyLog.root_task_id, func.max(ProxyLog.timestamp))
        .filter(
            ProxyLog.tenant_id == tenant_id,
            ProxyLog.actor_agent_id == agent_id,
            ProxyLog.root_task_id.isnot(None),
            ProxyLog.timestamp > since,
        )
        .group_by(ProxyLog.root_task_id)
        .all()
    )
    if not steps:
        return []
    ended = dict(
        db.query(AISystemRun.root_task_id, func.max(AISystemRun.ended_at))
        .filter(AISystemRun.tenant_id == tenant_id, AISystemRun.root_task_id.in_([r for r, _ in steps]))
        .group_by(AISystemRun.root_task_id)
        .all()
    )

    def _aware(moment: Optional[datetime]) -> Optional[datetime]:
        if moment is None or moment.tzinfo is not None:
            return moment
        return moment.replace(tzinfo=timezone.utc)

    live = [
        root
        for root, last in steps
        if ended.get(root) is None or _aware(last) > _aware(ended[root])
    ]
    return sorted(live)[:MAX_NAMED]


def pending_holds(db: Session, tenant_id: str, agent_id: str, key_ids: List[str], now: datetime) -> List[str]:
    """The ids of the approval holds still pending that the identity, or one of its keys, raised."""
    by_agent = (ToolApprovalRequest.requester_type == "agent") & (ToolApprovalRequest.requester_display == agent_id)
    by_key = ToolApprovalRequest.requester_api_key_id.in_(key_ids) if key_ids else None
    rows = (
        db.query(ToolApprovalRequest.id, ToolApprovalRequest.expires_at)
        .filter(
            ToolApprovalRequest.tenant_id == tenant_id,
            ToolApprovalRequest.status == approval_status.PENDING,
            or_(by_agent, by_key) if by_key is not None else by_agent,
        )
        .all()
    )
    return sorted(
        hold_id for hold_id, expires_at in rows if not approval_status.is_lapsed(approval_status.PENDING, expires_at, now)
    )[:MAX_NAMED]


def create_agent_identity_deletion_router(logger: BrutorLogger) -> APIRouter:
    """The delete route, without a prefix: `create_agent_identities_router` mounts it."""
    router = APIRouter()

    @router.delete(
        "/{agent_id}",
        response_model=AgentIdentityDeletionResponse,
        summary="Delete an agent identity",
        description=(
            "Deletes the identity as a tombstone: the row stays, with status `deleted`, so that runs, "
            "releases, approval history, keys, holds and evidence that reference it stay verifiable. "
            "Its grants and resource-group memberships are removed (the audit entry keeps them), its "
            "API keys are revoked, and the gateways stop authenticating it at once. Refused with 409 "
            "`agent_identity_in_use` while a run in flight acts as it or an approval hold of it is "
            "pending (`open_runs`, `pending_approvals`), and with 409 `agent_identity_deleted` for "
            "an identity already deleted."
        ),
        responses={
            409: {"description": "`agent_identity_in_use` or `agent_identity_deleted` (a coded refusal)"},
        },
    )
    def delete_agent(
        agent_id: str,
        request: Request,
        tenant_id: Optional[str] = Query(None),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _perm=Depends(require_permission(Permission.AGENT_IDENTITY_DELETE)),
    ) -> AgentIdentityDeletionResponse:
        admin, admin_type = admin_and_type
        tid = resolve_tenant_id(admin, admin_type, tenant_id)
        agent = (
            db.query(AgentIdentity)
            .filter(AgentIdentity.id == agent_id, AgentIdentity.tenant_id == tid)
            .first()
        )
        if agent is None:
            raise Refusal(404, "agent_identity_not_found", f"Agent identity '{agent_id}' not found", agent_id=agent_id)
        refuse_if_deleted(agent)

        now = datetime.now(timezone.utc)
        keys = db.query(APIKey).filter(APIKey.tenant_id == tid, APIKey.agent_id == agent.id).all()
        runs = open_runs(db, tid, agent.id, now)
        holds = pending_holds(db, tid, agent.id, [k.id for k in keys], now)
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
        by = getattr(admin, "username", None) or getattr(admin, "id", None)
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
            request,
            db,
            admin,
            admin_type,
            action=AUDIT_ACTION,
            resource_type="agent_identity",
            before=before,
            after=agent,
            tenant_id=tid,
            details={
                "grants_removed": removed_grants,
                "memberships_removed": removed_memberships,
                # Not `api_keys_…`: a value under an API key's name is redacted.
                "revoked_key_ids": revoked_keys,
            },
        )
        db.commit()
        # The one publisher of an identity change (the router that mounts this one).
        from app.api.v1.endpoints.admin.agent_identities import _published

        _published(request, agent, "delete")
        for group_id in sorted(groups):
            block_on(invalidate_proxy_cache(request, "resource_group", tid, group_id, action="update"))
        logger.info("Agent identity deleted", context={"agent_id": agent.id, "tenant_id": tid})
        return AgentIdentityDeletionResponse(
            agent=AgentIdentityResponse(**agent.to_dict()),
            grants_removed=len(removed_grants),
            memberships_removed=len(removed_memberships),
            api_keys_revoked=revoked_keys,
        )

    return router
