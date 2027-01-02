# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Writes that can raise a count a tenant is held to.

Most counts are of rows, and the route that makes a row asks first
(`TenantService.check_quota`). Some rise when a row that is there changes: an
AI System is moved to another stage, switched on, or a group becomes one. Many
writers do that (the console's routes, configuration documents, change
previews, imports), so the question is asked where all of them pass: before the
session writes. An extension answers it at the hook point
`TENANT_COUNTED_WRITES` (`app/composition/hooks.py`); without one nothing is
asked.

A statement that goes round the session (`query.update`, SQL) is not seen
here. `tests/test_counted_writes.py` holds that no code writes a group's type,
switch or stage that way.
"""

from __future__ import annotations

from typing import Any

from app.composition.hooks import HOOKS, TENANT_COUNTED_WRITES


def _counted(row: Any) -> bool:
    from app.database.models.idp_server import IdPServer
    from app.database.models.resource_group import ResourceGroup

    return isinstance(row, (ResourceGroup, IdPServer))


def ask(session: Any) -> None:
    """Called before every flush of every session."""
    hooks = HOOKS.all(TENANT_COUNTED_WRITES)
    if not hooks or not any(_counted(row) for rows in (session.new, session.dirty, session.deleted) for row in rows):
        return
    with session.no_autoflush:
        for hook in hooks:
            hook(db=session)
