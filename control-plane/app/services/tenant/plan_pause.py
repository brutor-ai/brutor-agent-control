# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Work for AI Systems that a tenant's plan holds back.

`resource_groups.paused_by_plan` marks such a system: nothing acts in it, or in
a group below it (the gateway's `services/plan_pause.rs`). A scheduler that
works for AI Systems wraps the query of what is due in `running`, beside
`standing.working`: a held system is not judged, answered to or reported on,
what waits for it stays as it is, and is picked when the system comes back.
A system that is refused because of the plan is not one that went silent.

The mark is the Enterprise Edition's, written with the plan: elsewhere there is
none, and nothing is held.
"""

from __future__ import annotations

from typing import Any, Iterable

from sqlalchemy import or_, select
from sqlalchemy.orm import Query, Session

from app.database.models.resource_group import ResourceGroup


def held_groups() -> Any:
    """The ids of the marked groups and of all below them, of every tenant.
    `UNION`, not `UNION ALL`: a cycle in the tree ends."""
    held = select(ResourceGroup.id).where(ResourceGroup.paused_by_plan.is_(True)).cte("held_groups", recursive=True)
    below = select(ResourceGroup.id).join(held, ResourceGroup.parent_group_id == held.c.id)
    return select(held.union(below).c.id)


def all_held(db: Session, group_ids: Iterable[str]) -> bool:
    """Whether every one of these groups is held; False for none."""
    ids = set(group_ids)
    return bool(ids) and db.query(ResourceGroup.id).filter(
        ResourceGroup.id.in_(ids), ResourceGroup.id.in_(held_groups())).count() == len(ids)


def running(query: Query, system_column: Any) -> Query:
    """`query` without the rows of held AI Systems. `system_column` is the
    row's group; a row of none stays."""
    return query.filter(or_(system_column.is_(None), system_column.notin_(held_groups())))
