# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Whose scheduled work waits.

A suspended tenant's requests are refused where they arrive
(`TenantService.validate_tenant`, the maintenance middleware, the gateway's
tenant layer). A scheduler that calls out for a tenant is reached by no
request: it asks here, where it picks what is due. What it leaves stays due and
runs when the tenant goes on. The gateway's workers hold a tenant's work by the
same rule (`services/tenant_gate.rs`).

Not for every scheduler: what keeps records, tells people or takes access away
(audit export, reports, retention, notifications, expiry) goes on.
"""

from __future__ import annotations

from typing import Iterable, Set

from fastapi import HTTPException
from sqlalchemy.orm import Session

from app.database.models.tenant import Tenant

#: The maintenance mode that stops everything. The others refuse new writes
#: and let what was accepted finish.
PAUSED = "paused"


def held_tenants(db: Session, tenant_ids: Iterable[str]) -> Set[str]:
    """Those of `tenant_ids` whose work waits: suspended, inactive, paused, or
    refused by the edition's own check (a trial that is over)."""
    ids = set(tenant_ids)
    if not ids:
        return set()
    return {tenant.id for tenant in db.query(Tenant).filter(Tenant.id.in_(ids)) if _is_held(tenant)}


def _is_held(tenant: Tenant) -> bool:
    from app.composition.hooks import HOOKS, TENANT_STATUS_CHECKS

    if not tenant.is_active or tenant.suspended or tenant.maintenance_mode == PAUSED:
        return True
    try:
        for check in HOOKS.all(TENANT_STATUS_CHECKS):
            check(tenant=tenant)
    except HTTPException:
        return True
    return False
