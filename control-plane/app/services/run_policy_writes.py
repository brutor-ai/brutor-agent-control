# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The writes of an AI System's run policies: what
`POST|PUT|DELETE /v1/admin/ai-systems/{id}/run-policies[/{policy_id}]` and
configuration as code (the `RunPolicy` kind) both run, so there is one
path. Each validates and stores through `app/services/run_policies.py`
(the save-time checks), keeps the Assurance Inbox items of an active
system's blocked enforce rule in step, files the audit record and tells the
gateway at the commit. The caller owns the transaction. A refusal is the
admin API's (`Refusal`, from the service's `RunPolicyRefusal`).
"""

from __future__ import annotations

from typing import Any, Dict, List

from sqlalchemy.orm import Session

from app.core.sync_bridge import block_on
from app.database.models.run_policy import RunPolicy
from app.services import admin_audit
from app.services import run_policies as policies_service
from app.services.cache_invalidation import INVALIDATION_RUN_POLICY, invalidate_proxy_cache
from app.services.run_policies import RunPolicyRefusal, refusal_of


def sync_written(db: Session, system: Any, row: Any) -> None:
    """After a write of an active system's rule: its Inbox items."""
    from app.services import run_policy_check_findings, run_policy_checks

    if row is None:
        return
    run_policy_check_findings.sync(db, system, [run_policy_checks.policy_row(row)],
                                   {row.id: list(getattr(row, "checks", None) or [])}, complete=False)


def create(request: Any, db: Session, admin: Any, admin_type: Any, tenant_id: str, system: Any,
           rule: Dict[str, Any], enabled: bool, logger: Any = None) -> RunPolicy:
    """Create a run policy of `system` (`rule` as `RunPolicyBody.rule()`
    gives it). Answers the row, with its `warnings`, `checks` and
    `references`."""
    policies_service.require_in_plan(db, tenant_id, rule, request=request, admin=admin, admin_type=admin_type)
    try:
        row = policies_service.create_policy(db, tenant_id, system.id, rule, enabled=enabled)
    except RunPolicyRefusal as refusal:
        raise refusal_of(refusal) from None
    sync_written(db, system, row)
    admin_audit.record(request, db, admin, admin_type, action="run_policy_create", resource_type="run_policy",
                       resource_id=f"{system.id}/{row.id}", after=row)
    block_on(invalidate_proxy_cache(request, INVALIDATION_RUN_POLICY, tenant_id, system.id, "create"))
    if logger is not None:
        logger.info(f"run policy {row.id} created on {system.id}: {row.kind} {row.effect} {row.mode}")
    return row


def update(request: Any, db: Session, admin: Any, admin_type: Any, tenant_id: str, system: Any,
           policy_id: str, rule: Dict[str, Any], enabled: bool) -> RunPolicy:
    """Replace a run policy of `system` whole; its `version` moves when what
    it decides changed."""
    policies_service.require_in_plan(db, tenant_id, rule, request=request, admin=admin, admin_type=admin_type)
    before = admin_audit.snapshot(policies_service.get_policy(db, tenant_id, system.id, policy_id))
    try:
        row = policies_service.update_policy(db, tenant_id, system.id, policy_id, rule, enabled=enabled)
    except RunPolicyRefusal as refusal:
        raise refusal_of(refusal) from None
    sync_written(db, system, row)
    admin_audit.record(request, db, admin, admin_type, action="run_policy_update", resource_type="run_policy",
                       resource_id=f"{system.id}/{row.id}", before=before, after=row)
    block_on(invalidate_proxy_cache(request, INVALIDATION_RUN_POLICY, tenant_id, system.id, "update"))
    return row


def delete(request: Any, db: Session, admin: Any, admin_type: Any, tenant_id: str, system: Any,
           policy_id: str) -> None:
    """Delete a run policy of `system`."""
    before = admin_audit.snapshot(policies_service.get_policy(db, tenant_id, system.id, policy_id))
    try:
        policies_service.delete_policy(db, tenant_id, system.id, policy_id)
    except RunPolicyRefusal as refusal:
        raise refusal_of(refusal) from None
    admin_audit.record(request, db, admin, admin_type, action="run_policy_delete", resource_type="run_policy",
                       resource_id=f"{system.id}/{policy_id}", before=before)
    block_on(invalidate_proxy_cache(request, INVALIDATION_RUN_POLICY, tenant_id, system.id, "delete"))


__all__: List[str] = ["create", "delete", "sync_written", "update"]
