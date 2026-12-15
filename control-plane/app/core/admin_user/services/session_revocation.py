# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Ending an admin's sessions, and telling the gateways an administrator
changed.
"""

from typing import Any, Optional

from sqlalchemy.orm import Session

from app.composition.principals import PRINCIPALS
from app.core.admin_user.admin_principal import AdminPrincipal
from app.core.sync_bridge import block_on
from app.services.cache_invalidation import INVALIDATION_ADMINISTRATOR, invalidate_proxy_cache


def deactivate_admin_sessions(
    db: Session,
    admin_row: AdminPrincipal,
    reason: str,
    keep_session_id: Optional[str] = None,
) -> int:
    """Deactivate the admin's active sessions, except `keep_session_id`.

    Where the sessions are is asked of the principal the administrator
    belongs to: this module names no session table. A row no
    registered principal owns has no sessions here, and none is ended.

    Flushes; the caller commits. Returns how many sessions ended. A route
    that ends sessions also calls `announce_administrator_change`, so the
    gateways stop admitting them at once.
    """
    principal = PRINCIPALS.owner_of(admin_row)
    if principal is None or principal.active_sessions is None:
        return 0
    ended = 0
    for row in principal.active_sessions(db, admin_row.id):
        if row.id != keep_session_id:
            row.deactivate(reason)
            ended += 1
    db.flush()
    return ended


def announce_administrator_change(request: Any, admin_id: str, tenant_id: Optional[str]) -> None:
    """Tell every gateway replica that administrator `admin_id` (of
    `tenant_id`; None for a system administrator) changed: deactivated,
    reactivated, deleted, given another role, or sessions of it ended.

    Each replica keeps its answer to "does this administrator's session
    stand?" for up to 30 seconds; this drops that administrator's answers on
    every replica, so its next request is decided on the database as it is
    now. Published when the request's transaction commits (dropped on a
    rollback); a failed publish is reported on the response and raised as a
    system alert (`app/services/cache_invalidation.py`)."""
    block_on(invalidate_proxy_cache(request, INVALIDATION_ADMINISTRATOR, tenant_id or "", admin_id, "update"))
