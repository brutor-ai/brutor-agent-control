# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Reading a tenant's retention policy off the JSONB column, tolerantly.

The sweeper runs unattended against every tenant; a malformed policy must
neither crash the loop nor be silently treated as "delete everything". A
policy that does not parse is treated as *no policy* — keep everything —
and logged, which is the failure direction that cannot lose evidence.

Where tenants have plans, a plan may keep logs for so many days at most
(`app/services/tenant/plan.py`). That ceiling is over everything a tenant
chose and over every floor (`under_ceiling`): a shorter choice of the tenant
holds, a longer one is cut to it, and no choice is the ceiling.
"""

from __future__ import annotations

import logging
from typing import Optional

from fastapi import status
from pydantic import ValidationError
from sqlalchemy.orm import Session

from app.core import validation_errors
from app.core.refusal import Refusal
from app.api.v1.models.admin.retention import DataRetentionPolicy
from app.database.models.tenant import Tenant
from app.services.tenant import plan as tenant_plan

log = logging.getLogger("brutor.retention")

WINDOWS = ("body_days", "log_days", "run_days")


def effective_policy(tenant: Tenant) -> Optional[DataRetentionPolicy]:
    """What the tenant chose, or None when it chose nothing. What is
    enforced is that under the floors and the ceiling
    (`retention_floors.effective_tenant_policy`)."""
    raw = getattr(tenant, "data_retention", None)
    if not raw:
        return None
    try:
        policy = DataRetentionPolicy.model_validate(raw)
    except ValidationError as exc:
        # Where and what, never the stored values (app/core/validation_errors.py).
        log.error(
            "tenant %s has a malformed data_retention policy — it is read as none: %s",
            tenant.id,
            "; ".join(f"{validation_errors.dotted(e['loc'])}: {e['msg']}" for e in validation_errors.problems(exc, raw, DataRetentionPolicy)),
        )
        return None
    if policy.body_days is None and policy.log_days is None and policy.run_days is None:
        return None
    return policy


def under_ceiling(policy: Optional[DataRetentionPolicy], ceiling: Optional[int]) -> Optional[DataRetentionPolicy]:
    """`policy` with every window at most `ceiling` days, an unset one at it."""
    if ceiling is None:
        return policy
    policy = policy or DataRetentionPolicy()
    return policy.model_copy(update={name: min(getattr(policy, name) or ceiling, ceiling) for name in WINDOWS})


def refuse_over_ceiling(db: Session, tenant: Tenant, wanted: Optional[DataRetentionPolicy]) -> None:
    """Refuse a window that is longer than the plan keeps. What is stored
    already may be sent back: a plan that became smaller cuts it, and the
    rest of the policy can still be changed."""
    ceiling = tenant_plan.log_days(db, tenant.id)
    if ceiling is None or wanted is None:
        return
    stored = tenant.data_retention if isinstance(tenant.data_retention, dict) else {}
    for name in WINDOWS:
        days = getattr(wanted, name)
        if days is not None and days > ceiling and days != stored.get(name):
            raise Refusal(
                status.HTTP_403_FORBIDDEN, "plan_limit_reached",
                f"Your plan keeps logs for {ceiling} days at most. Choose {ceiling} days or fewer, or a larger plan.",
                limit="max_log_days", maximum=ceiling, field=f"data_retention.{name}",
            )


def retention_disclosure(db: Session, tenant: Tenant) -> list[str]:
    """Sentences for the assurance report's 'what this does not cover'.

    A report that leans on a 90-day ledger should say the ledger is 90 days
    deep. Written here so the wording lives with the policy it describes.
    """
    ceiling = tenant_plan.log_days(db, tenant.id)
    policy = under_ceiling(effective_policy(tenant), ceiling)
    if policy is None:
        return []
    by = "tenant policy" if ceiling is None else "the tenant's policy and plan"
    out: list[str] = []
    if policy.run_days is not None:
        out.append(
            f"Run-ledger rows are retained for {policy.run_days} days by "
            f"{by}; behaviour before that window is not evidence here."
        )
    if policy.log_days is not None:
        out.append(
            f"Proxy-log rows are retained for {policy.log_days} days by "
            f"{by} and their deletion is declared to the audit-chain verifier."
        )
    if policy.body_days is not None:
        out.append(
            f"Request and response bodies are removed from rows older than "
            f"{policy.body_days} days; content-level review beyond that window "
            "is not possible."
        )
    return out
