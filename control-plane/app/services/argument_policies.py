# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The writes of an argument policy: create, update, delete and the group
bindings.

One write path for every way a change arrives: the admin API
(`/v1/admin/argument-policies`) and configuration as code
(`/v1/admin/config/apply`) both call these, so the checks (the predicates of
the analyzer, the presence guard, the surfaces a save may name, the
revision), the audit record and the proxy-cache invalidation are the same. A
function flushes and audits; the caller owns the transaction (the
invalidation is published after its commit, and dropped on a rollback).
"""

from __future__ import annotations

from typing import Any, List, Optional

from fastapi import HTTPException
from sqlalchemy.orm import Session
from ulid import ULID

from app.api.v1.models.admin.argument_policy import (
    PREDICATES_BY_ANALYZER,
    PREDICATES_REQUIRING_VALUES,
    ArgumentPolicyCreateRequest,
    ArgumentPolicyUpdateRequest,
    refuse_surface_not_kept,
    validate_policy_as_stored,
)
from app.composition.edition import enterprise_values
from app.constants.tenant import TenantResourceTypes
from app.core.admin_user.services.audit_logger import UnifiedAdminAuditLogger
from app.core.sync_bridge import block_on
from app.database.models.argument_policy import ArgumentPolicy
from app.database.models.resource_group import ResourceGroup
from app.middleware.trusted_proxies import client_ip
from app.services import mcp_targets, policy_revisions
from app.services.cache_invalidation import invalidate_proxy_cache
from app.services.policy_revisions import ARGUMENT_POLICY, StaleRevision
from app.services.tenant import plan as tenant_plan

#: The fields the presence guard reads. A PATCH touching none of them cannot
#: change its verdict, so a policy can always be renamed, rebound or switched
#: off.
GUARD_INPUTS = frozenset({"rules", "analyzer", "analyzer_config", "argument_key", "severity", "surface"})


def find(db: Session, tenant_id: str, policy_id: str) -> Optional[ArgumentPolicy]:
    return (
        db.query(ArgumentPolicy)
        .filter(ArgumentPolicy.id == policy_id, ArgumentPolicy.tenant_id == tenant_id)
        .first()
    )


def find_by_name(db: Session, tenant_id: str, name: str) -> Optional[ArgumentPolicy]:
    return (
        db.query(ArgumentPolicy)
        .filter(ArgumentPolicy.tenant_id == tenant_id, ArgumentPolicy.name == name)
        .first()
    )


def validate_merged_predicates(analyzer: str, rules: List[dict]) -> None:
    """The rules against the analyzer they will be stored with (a PATCH may
    change only one of them). Raises HTTPException(400) on a mismatch."""
    allowed = PREDICATES_BY_ANALYZER.get(analyzer, set())
    if not allowed:
        raise HTTPException(400, f"Unknown analyzer: {analyzer!r}")
    for i, rule in enumerate(rules):
        predicate = rule.get("deny_if") or rule.get("allow_only_if")
        if predicate not in allowed:
            raise HTTPException(
                400,
                f"rules[{i}]: predicate {predicate!r} is not valid for "
                f"analyzer {analyzer!r}. Allowed: {sorted(allowed)}",
            )
        if predicate in PREDICATES_REQUIRING_VALUES and not rule.get("values"):
            raise HTTPException(
                400,
                f"rules[{i}]: predicate {predicate!r} requires a non-empty `values` list",
            )


def _audit(audit: UnifiedAdminAuditLogger, request: Any, db: Session, admin: Any, admin_type: Any,
           tenant_id: str, action: str, resource_id: str, details: dict) -> None:
    audit.log(
        action=action,
        admin=admin,
        admin_type=admin_type,
        tenant_id=tenant_id,
        success=True,
        resource_type=TenantResourceTypes.ARGUMENT_POLICIES.value,
        resource_id=resource_id,
        details=details,
        ip_address=client_ip(request),
        user_agent=request.headers.get("user-agent"),
        request_method=request.method,
        request_path=str(request.url.path),
        db=db,
    )


def _groups(db: Session, tenant_id: str, group_ids: List[str]) -> List[ResourceGroup]:
    groups = (
        db.query(ResourceGroup)
        .filter(ResourceGroup.id.in_(group_ids), ResourceGroup.tenant_id == tenant_id)
        .all()
        if group_ids
        else []
    )
    # A binding that did not land (another tenant's group, a typo) must not
    # look like one that did.
    resolved = {g.id for g in groups}
    missing = [gid for gid in group_ids if gid not in resolved]
    if missing:
        raise HTTPException(404, f"Resource groups not found in this tenant: {sorted(missing)}")
    return groups


def create(
    request: Any,
    db: Session,
    admin: Any,
    admin_type: Any,
    tenant_id: str,
    body: ArgumentPolicyCreateRequest,
    audit: UnifiedAdminAuditLogger,
) -> ArgumentPolicy:
    """Create a policy; 409 for a name the tenant has, 404 for a group not
    of the tenant."""
    if find_by_name(db, tenant_id, body.name) is not None:
        raise HTTPException(409, f"Argument policy named {body.name!r} already exists")

    policy = ArgumentPolicy(
        id=f"argpol-{ULID()}",
        tenant_id=tenant_id,
        name=body.name,
        description=body.description,
        surface=body.surface,
        target=body.target,
        argument_key=body.argument_key,
        analyzer=body.analyzer,
        analyzer_config=body.analyzer_config,
        rules=[rule.model_dump(exclude_none=True) for rule in body.rules],
        enabled=body.enabled,
        severity=body.severity,
        during_skill=body.during_skill,
    )
    if body.group_ids:
        policy.groups = _groups(db, tenant_id, body.group_ids)

    db.add(policy)
    db.flush()
    db.refresh(policy)
    _audit(audit, request, db, admin, admin_type, tenant_id, "argument_policy_create", policy.id, {
        "name": policy.name,
        "surface": policy.surface,
        "analyzer": policy.analyzer,
        "group_count": len(body.group_ids or []),
    })
    block_on(invalidate_proxy_cache(request, "argument_policy", tenant_id, policy.id, "create"))
    return policy


def update(
    request: Any,
    db: Session,
    admin: Any,
    admin_type: Any,
    tenant_id: str,
    policy: ArgumentPolicy,
    body: ArgumentPolicyUpdateRequest,
    audit: UnifiedAdminAuditLogger,
) -> ArgumentPolicy:
    """Change the fields `body` sets, at the revision it states (409
    `stale_revision` otherwise)."""
    _hold_to_the_plan(request, db, admin, admin_type, tenant_id, policy)
    refused = refuse_surface_not_kept(body.surface, policy.surface)
    if refused:
        raise HTTPException(422, refused)
    try:
        policy_revisions.expect_revision(policy, body.revision, ARGUMENT_POLICY)
    except StaleRevision as e:
        raise policy_revisions.http_conflict(e) from e

    before = policy.to_dict()
    # The revision is the precondition, not a field.
    patch = body.model_dump(exclude_unset=True, exclude_none=False, exclude={"revision"})
    # Null clears a nullable field. Everything else is NOT NULL, so there is
    # no state to move to and it is dropped (same rule as `version`).
    patch = {k: v for k, v in patch.items() if v is not None or k in ("description", "analyzer_config", "during_skill")}

    new_name = patch.get("name")
    if new_name and new_name != policy.name:
        conflict = find_by_name(db, tenant_id, new_name)
        if conflict is not None and conflict.id != policy.id:
            raise HTTPException(409, f"Argument policy named {new_name!r} already exists")

    # Cross-field validation: the rules must be valid for the *effective*
    # analyzer after the patch lands.
    effective_analyzer = patch.get("analyzer", policy.analyzer)
    if "rules" in patch:
        rules_list = [
            rule if isinstance(rule, dict) else rule.model_dump(exclude_none=True)
            for rule in patch["rules"]
        ]
        # `model_dump` of the request already dumped the rules as dicts,
        # with their unset members as None: stored without them.
        rules_list = [{k: v for k, v in rule.items() if v is not None} for rule in rules_list]
        validate_merged_predicates(effective_analyzer, rules_list)
        patch["rules"] = rules_list
    elif "analyzer" in patch:
        validate_merged_predicates(effective_analyzer, policy.rules or [])

    # The presence guard, on the row as it WILL be stored: the patch may
    # carry only one half (new rules over the stored analyzer_config, a new
    # severity under the stored guard rule), so only the merged view can
    # answer.
    if GUARD_INPUTS & patch.keys():
        try:
            validate_policy_as_stored(
                patch.get("rules", policy.rules or []),
                patch.get("analyzer_config", policy.analyzer_config),
                patch.get("argument_key", policy.argument_key),
                patch.get("severity", policy.severity),
                patch.get("surface", policy.surface),
                analyzer=effective_analyzer,
            )
        except ValueError as e:
            raise HTTPException(400, str(e)) from e

    # The row as it will be stored names the server of an mcp_input
    # policy's tool, whichever half the patch carries.
    mcp_targets.refuse_policy_target(patch.get("surface", policy.surface), patch.get("target", policy.target))

    for field, value in patch.items():
        setattr(policy, field, value)

    try:
        policy_revisions.flush(db, ARGUMENT_POLICY, policy)
    except StaleRevision as e:
        raise policy_revisions.http_conflict(e) from e
    db.refresh(policy)
    _audit(audit, request, db, admin, admin_type, tenant_id, "argument_policy_update", policy.id, {
        "changed_fields": list(patch.keys()),
        "before": {k: before.get(k) for k in patch.keys()},
    })
    block_on(invalidate_proxy_cache(request, "argument_policy", tenant_id, policy.id, "update"))
    return policy


def delete(
    request: Any,
    db: Session,
    admin: Any,
    admin_type: Any,
    tenant_id: str,
    policy: ArgumentPolicy,
    audit: UnifiedAdminAuditLogger,
) -> None:
    policy_id, name = policy.id, policy.name
    db.delete(policy)
    db.flush()
    _audit(audit, request, db, admin, admin_type, tenant_id, "argument_policy_delete", policy_id, {"name": name})
    block_on(invalidate_proxy_cache(request, "argument_policy", tenant_id, policy_id, "delete"))


def _hold_to_the_plan(request: Any, db: Session, admin: Any, admin_type: Any, tenant_id: str, policy: ArgumentPolicy) -> None:
    """A policy on an Enterprise feature's surface is that feature's: changed
    here, or bound to other groups, only while the tenant's plan has it on
    (deleting it needs no plan)."""
    for subject, feature, surfaces in enterprise_values():
        if subject == "argument_policies.surface" and policy.surface in surfaces:
            tenant_plan.require(db, tenant_id, feature, what=f"the surface {policy.surface}", request=request,
                                admin=admin, admin_type=admin_type)


def set_groups(
    request: Any,
    db: Session,
    admin: Any,
    admin_type: Any,
    tenant_id: str,
    policy: ArgumentPolicy,
    group_ids: List[str],
    revision: Optional[int],
    audit: UnifiedAdminAuditLogger,
) -> ArgumentPolicy:
    """Replace the policy's resource groups, at the revision stated."""
    _hold_to_the_plan(request, db, admin, admin_type, tenant_id, policy)
    try:
        policy_revisions.expect_revision(policy, revision, ARGUMENT_POLICY)
    except StaleRevision as e:
        raise policy_revisions.http_conflict(e) from e
    old_ids = [g.id for g in policy.groups]
    policy.groups = _groups(db, tenant_id, group_ids)
    policy_revisions.touch(policy)
    try:
        policy_revisions.flush(db, ARGUMENT_POLICY, policy)
    except StaleRevision as e:
        raise policy_revisions.http_conflict(e) from e
    db.refresh(policy)
    _audit(audit, request, db, admin, admin_type, tenant_id, "argument_policy_groups_update", policy.id, {
        "old_group_ids": old_ids,
        "new_group_ids": group_ids,
    })
    block_on(invalidate_proxy_cache(request, "argument_policy", tenant_id, policy.id, "assign"))
    return policy
