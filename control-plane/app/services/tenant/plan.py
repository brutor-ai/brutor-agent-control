# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
What a tenant's plan lets it use of the Enterprise features.

An installation may give each tenant a plan that says, for each Enterprise
feature, `on`, `read_only` or `off`. The Enterprise Edition's tenant
management holds the plans and answers at the hook point `TENANT_PLAN`
(`app/composition/hooks.py`). Where nothing answers, or it answers that
tenants have no plan, every question here is answered as if it were not
asked: `value` is `on` and nothing is refused. So it is in the Community
Edition, which has no Enterprise feature, and in an Enterprise installation
whose tenants have no plans.

The routes of an Enterprise feature are held to the plan where the Enterprise
Edition builds them. This module is for the Community routes, services and
configuration kinds that write a part of an Enterprise feature: a binding's
Portal visibility, a configuration kind of the caches, an action of the
runtime hooks. They ask `require`, and a value the plan does not allow is
refused by name: it is never stored, and never dropped without a word.
"""

from __future__ import annotations

from typing import Any, Dict, Optional, Protocol

from sqlalchemy.orm import Session

from app.composition.hooks import HOOKS, TENANT_PLAN
from app.core.refusal import Refusal

ON = "on"
READ_ONLY = "read_only"
OFF = "off"

#: The code of every refusal for a plan.
NOT_IN_PLAN = "not_in_plan"


class TenantPlan(Protocol):
    """One tenant's plan, as the hook at `TENANT_PLAN` returns it."""

    def value(self, feature: str) -> str:
        """`on`, `read_only` or `off` for an Enterprise feature."""
        ...

    def refusal(
        self, feature: str, *, what: Optional[str] = None, request: Any = None, admin: Any = None,
        admin_type: Any = None,
    ) -> Refusal:
        """The 403 `not_in_plan` for a use of `feature` the plan does not
        allow, filed in the audit trail when the caller is known. `what` is
        the part of the request that uses it, as its writer calls it."""
        ...

    def log_days(self) -> Optional[int]:
        """The most days of logs, bodies and runs the plan keeps. None: the
        plan says nothing of it. Raises where it cannot be told."""
        ...

    def answer(self) -> Dict[str, Any]:
        """The plan as the tenant's own administrators are told it."""
        ...


def plan_of(db: Session, tenant_id: str) -> Optional[TenantPlan]:
    """The tenant's plan, or None where tenants have none."""
    hook = HOOKS.one(TENANT_PLAN)
    return hook(db=db, tenant_id=tenant_id) if hook is not None else None


def log_days(db: Session, tenant_id: str) -> Optional[int]:
    """The most days of logs the tenant's plan keeps, or None."""
    plan = plan_of(db, tenant_id)
    return None if plan is None else plan.log_days()


def value(db: Session, tenant_id: str, feature: str) -> str:
    """What the tenant may do with an Enterprise feature: `on`, `read_only`
    or `off`. `on` where tenants have no plan."""
    plan = plan_of(db, tenant_id)
    return ON if plan is None else plan.value(feature)


def require(
    db: Session,
    tenant_id: str,
    feature: str,
    *,
    what: Optional[str] = None,
    reads: bool = False,
    request: Any = None,
    admin: Any = None,
    admin_type: Any = None,
) -> None:
    """Refuse (403 `not_in_plan`) unless the tenant's plan has `feature` on.
    With `reads` (nothing is written) `read_only` is enough."""
    plan = plan_of(db, tenant_id)
    if plan is None:
        return
    given = plan.value(feature)
    if given == ON or (reads and given == READ_ONLY):
        return
    raise plan.refusal(feature, what=what, request=request, admin=admin, admin_type=admin_type)


__all__ = ["NOT_IN_PLAN", "OFF", "ON", "READ_ONLY", "TenantPlan", "log_days", "plan_of", "require", "value"]
