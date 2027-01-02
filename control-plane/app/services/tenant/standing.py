# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
What a tenant's standing lets a request do, beyond suspension.

A tenant that exists, is active and is not suspended may still be one whose
people can read and not write, for a reason that belongs to the installation.
The Enterprise Edition's tenant management has such reasons and answers at the
hook point `TENANT_REQUEST_CHECKS` (`app/composition/hooks.py`). With no hook
nothing is asked: the Community Edition knows suspension and maintenance, and
those have places of their own.

**Who asks.** `TenantMiddleware`, for every request whose credential belongs to
a tenant, whatever its route: `of_request`. A route whose tenant only its own
credential or its path names asks itself, once the credential has proved
right: `require`. Nobody asks for a caller who only names a tenant: a stranger
learns nothing of it.

**Work without a request.** A scheduler that works for tenants wraps the query
that picks what is due in `working`: the work of a tenant whose standing holds
it is not picked, takes no place in a batch, stays as it is, and is picked when
the tenant goes on.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy import or_, select
from sqlalchemy.orm import Query, Session

from app.composition.hooks import HOOKS, TENANT_REQUEST_CHECKS, TENANT_WORK_HOLDS
from app.database.models.tenant import Tenant

# What a request does, for a route that asks itself. The middleware's requests
# are classed by the hook, from the route.
READ = "read"
SESSION = "session"
WRITE = "write"

# What a job does for a tenant. One that keeps the tenant's own promises
# (retention, expiry, keys, clean-up) is housekeeping: it goes on whatever the
# standing is, and does not ask.
#: It begins something, or calls out for the tenant.
START_WORK = "start_work"
#: It ends what was begun.
FINISH_WORK = "finish_work"
#: It tells the tenant's people something.
NOTIFY = "notify"


def require(db: Session, tenant_id: str, does: str) -> None:
    """Refuse (`Refusal`) when the tenant's standing does not allow a request
    that `does` this."""
    for check in HOOKS.all(TENANT_REQUEST_CHECKS):
        check(db=db, tenant_id=tenant_id, does=does, request=None)


def of_request(db: Session, tenant_id: str, request: Any) -> None:
    """`require`, for the route `request` is on its way to."""
    for check in HOOKS.all(TENANT_REQUEST_CHECKS):
        check(db=db, tenant_id=tenant_id, does=None, request=request)


def working(query: Query, tenant_column: Any, work: str) -> Query:
    """`query` without the rows of tenants whose standing holds back this
    `work` (one of the words above). `tenant_column` is the row's tenant."""
    for holds in HOOKS.all(TENANT_WORK_HOLDS):
        held = holds(work=work)
        if held is not None:
            query = query.filter(or_(tenant_column.is_(None), tenant_column.notin_(select(Tenant.id).where(held))))
    return query
