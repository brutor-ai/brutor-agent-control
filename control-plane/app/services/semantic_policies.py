# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The writes of a semantic governance policy: create, update, delete.

One write path for every way a change arrives: the admin API
(`/v1/admin/semantic-policies`) and configuration as code
(`/v1/admin/config/apply`) both call these, so the checks, the binding of
the judge model to the policy's groups, the audit record and the proxy-cache
invalidation are the same. A function flushes and audits; the caller owns
the transaction (the invalidation is published after its commit, and
dropped on a rollback: `app/services/cache_invalidation.py`).
"""

from __future__ import annotations

from typing import Any, Iterable, List, Optional

from fastapi import HTTPException
from sqlalchemy.orm import Session
from ulid import ULID

from app.api.v1.models.admin.semantic_policy import SemanticPolicyCreateRequest, SemanticPolicyUpdateRequest
from app.core.logging_system import BrutorLogger
from app.core.sync_bridge import block_on
from app.database.models.llm_model import LLModel
from app.database.models.resource_group import ResourceGroup
from app.database.models.semantic_policy import SemanticPolicy
from app.services import admin_audit
from app.services.cache_invalidation import invalidate_proxy_cache
from app.services.tenant_references import require_in_tenant

# Nullable columns, where null is a real state: no description; every surface;
# the tenant's default judge model.
CLEARABLE_FIELDS = frozenset({"description", "surfaces", "judge_model_id"})
PATCHABLE_FIELDS = CLEARABLE_FIELDS | {"name", "constraint_text", "action", "mode", "enabled"}


def find(db: Session, tenant_id: str, policy_id: str) -> Optional[SemanticPolicy]:
    return (
        db.query(SemanticPolicy)
        .filter(SemanticPolicy.id == policy_id, SemanticPolicy.tenant_id == tenant_id)
        .first()
    )


def find_by_name(db: Session, tenant_id: str, name: str) -> Optional[SemanticPolicy]:
    return (
        db.query(SemanticPolicy)
        .filter(SemanticPolicy.tenant_id == tenant_id, SemanticPolicy.name == name)
        .first()
    )


def _sync_system_bindings(db: Session, tenant_id: str, logger: BrutorLogger) -> None:
    """Keep the judge model bound to the policy's resource groups.

    The judge call is governed like any other request, so the calling group
    must actually have access to the judge model: otherwise the policy fails
    open at runtime. Rather than exempt the judge from access control, the
    binding follows the configuration.

    Never fatal: a sync problem must not block the save. The policy is still
    correct, and the next save (or a manual binding) reconciles it."""
    from app.services import system_model_bindings

    try:
        # In a savepoint: on Postgres a failed statement aborts the whole
        # transaction, which would lose the save this promises not to block.
        with db.begin_nested():
            stats = system_model_bindings.sync_tenant(db, tenant_id)
        if stats["added"] or stats["removed"]:
            logger.info("Synced system model bindings", context={
                "tenant_id": tenant_id, "source": "semantic_policy", **stats,
            })
    except Exception as e:  # noqa: BLE001 — best-effort by design
        logger.warning("System model binding sync failed", context={
            "tenant_id": tenant_id, "source": "semantic_policy", "error": str(e),
        })


def _bind_groups(db: Session, tenant_id: str, policy: SemanticPolicy, group_ids: Optional[Iterable[str]]) -> None:
    if group_ids is None:
        return
    group_ids = list(group_ids)
    groups = (
        db.query(ResourceGroup)
        .filter(ResourceGroup.id.in_(group_ids), ResourceGroup.tenant_id == tenant_id)
        .all()
        if group_ids
        else []
    )
    # A policy with no groups is the tenant default, so dropping an unknown
    # id silently could turn a group-scoped policy into a tenant-wide one.
    missing = sorted(set(group_ids) - {g.id for g in groups})
    if missing:
        raise ValueError(f"Resource groups not found in this tenant: {missing}")
    policy.groups = groups


def _refuse_taken_name(db: Session, tenant_id: str, name: str, policy_id: Optional[str]) -> None:
    taken = find_by_name(db, tenant_id, name)
    if taken is not None and taken.id != policy_id:
        raise HTTPException(status_code=409, detail=f"Policy {name!r} already exists")


def create(
    request: Any,
    db: Session,
    admin: Any,
    admin_type: Any,
    tenant_id: str,
    body: SemanticPolicyCreateRequest,
    logger: BrutorLogger,
) -> SemanticPolicy:
    """Create a policy; 409 for a name the tenant has, 400 for a group or
    a judge model of another tenant or a value the model refuses."""
    _refuse_taken_name(db, tenant_id, body.name, None)
    require_in_tenant(db, LLModel, [body.judge_model_id], tenant_id, "Judge model")
    try:
        row = SemanticPolicy(
            id=f"sgp-{ULID()}",
            tenant_id=tenant_id,
            name=body.name,
            description=body.description,
            constraint_text=body.constraint_text,
            action=body.action,
            mode=body.mode,
            surfaces=body.surfaces,
            judge_model_id=body.judge_model_id,
            enabled=body.enabled,
            created_by=getattr(admin, "username", None) or getattr(admin, "id", None),
        )
        _bind_groups(db, tenant_id, row, body.resource_group_ids)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    db.add(row)
    # Flush so the group bindings exist before the sync reads them.
    db.flush()
    _sync_system_bindings(db, tenant_id, logger)
    admin_audit.record(request, db, admin, admin_type, action="semantic_policy_create",
                       resource_type="semantic_policy", after=row)
    # Semantic policies are an enforcement control (fail_open=false by
    # default), and the proxy holds them in a TTL cache keyed on
    # tenant+group. Without this publish, a policy created here is not
    # enforced until that TTL lapses.
    block_on(invalidate_proxy_cache(request, "semantic_policy", tenant_id, row.id, "create"))
    return row


def update(
    request: Any,
    db: Session,
    admin: Any,
    admin_type: Any,
    tenant_id: str,
    row: SemanticPolicy,
    body: SemanticPolicyUpdateRequest,
    logger: BrutorLogger,
) -> SemanticPolicy:
    """Change the fields `body` sets. An explicit null clears a nullable
    column and is dropped for a required one (there is no state to move to)."""
    if "name" in body.model_fields_set and body.name is not None:
        _refuse_taken_name(db, tenant_id, body.name, row.id)
    if "judge_model_id" in body.model_fields_set:
        require_in_tenant(db, LLModel, [body.judge_model_id], tenant_id, "Judge model")
    before = admin_audit.snapshot(row)
    try:
        for field in PATCHABLE_FIELDS & body.model_fields_set:
            val = getattr(body, field)
            if val is not None or field in CLEARABLE_FIELDS:
                setattr(row, field, val)
        _bind_groups(db, tenant_id, row, body.resource_group_ids)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    # A judge-model or access-control change reshapes what must be bound;
    # the sync adds the new pairs and reclaims the stale ones.
    db.flush()
    _sync_system_bindings(db, tenant_id, logger)
    admin_audit.record(request, db, admin, admin_type, action="semantic_policy_update",
                       resource_type="semantic_policy", before=before, after=row)
    # The disable direction is the one that bites: a mis-firing policy
    # toggled `enabled=false` keeps refusing calls for the whole TTL window
    # unless the proxy is told to drop it.
    block_on(invalidate_proxy_cache(request, "semantic_policy", tenant_id, row.id, "update"))
    return row


def set_groups(
    request: Any,
    db: Session,
    admin: Any,
    admin_type: Any,
    tenant_id: str,
    row: SemanticPolicy,
    group_ids: List[str],
    logger: BrutorLogger,
) -> SemanticPolicy:
    """Make `group_ids` the policy's resource groups: the admin API's
    `PATCH {resource_group_ids}` (the same audit record, judge-model
    binding sync and invalidation); 400 for a group of another tenant."""
    return update(request, db, admin, admin_type, tenant_id, row,
                  SemanticPolicyUpdateRequest(resource_group_ids=list(group_ids)), logger)


def delete(
    request: Any,
    db: Session,
    admin: Any,
    admin_type: Any,
    tenant_id: str,
    row: SemanticPolicy,
    logger: BrutorLogger,
) -> None:
    policy_id = row.id
    before = admin_audit.snapshot(row)
    db.delete(row)
    # Flush the delete so the sync no longer sees this policy's requirement
    # and can reclaim the binding it created.
    db.flush()
    _sync_system_bindings(db, tenant_id, logger)
    admin_audit.record(request, db, admin, admin_type, action="semantic_policy_delete",
                       resource_type="semantic_policy", before=before, resource_id=policy_id,
                       tenant_id=tenant_id)
    block_on(invalidate_proxy_cache(request, "semantic_policy", tenant_id, policy_id, "delete"))
