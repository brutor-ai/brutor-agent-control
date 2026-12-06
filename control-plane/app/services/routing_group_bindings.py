# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The members a group reaches through the routing groups it binds.

A group binds a routing group by binding the group's virtual model (a row
of `resource_group_llm_models` for the `mode: routing` model the routing
group owns: the console's binding, the `routingGroups` entry of a
`ResourceGroup` or `AISystem` document). The core's rule is unchanged: a
member is callable through the group only when it is bound in the group's
chain, and the bound row is the one evidence. So each member of a bound
routing group is bound too, as a **derived** row:
`bound_via_routing_group_id` names the routing group, `portal_visible` is
false (the virtual model is what the picker shows), and the row is never a
direct binding or a feature's (`auto_bound`). "Can this group use model X"
keeps one auditable answer: "yes, via routing group G".

`sync` recomputes the derived rows of a whole tenant from what is bound and
who the members are, and is called in the transaction of every change of
either, whichever way it arrives: a model joining or leaving a routing
group (`app/services/llm_models.py`, the admin API and the `Model` kind),
a routing group deleted (`app/services/routing_groups.py`), a virtual
model or a member bound or unbound (`app/services/resource_groups.py`).
Its rules:

1. A row that exists for the pair (a direct binding, a feature's) is left
   as it is: a model bound both directly and through a routing group keeps
   its direct row, limits, governance and visibility included.
2. A missing pair is inserted as a derived row.
3. A derived row nothing requires any more is deleted, unless a system
   feature needs the pair (`app/services/system_model_bindings.py`): it
   then becomes that feature's row. Removing a `routingGroups` entry
   removes exactly the rows it derived.

Derived rows are not part of a configuration document: an export writes the
`routingGroups` entry. The caller owns the transaction; the groups whose
rows changed are told to the core at its commit.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any, Dict, Optional, Set, Tuple

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.constants.llm import LLModelMode
from app.database.models.llm_model import LLModel
from app.database.models.resource_group import ResourceGroup, resource_group_llm_models

#: (resource_group_id, llm_model_id)
Pair = Tuple[str, str]

_T = resource_group_llm_models


def required(db: Session, tenant_id: str) -> Dict[Pair, str]:
    """Every (group, member) pair a bound routing group needs in the
    tenant, with the routing group's id."""
    bound = db.execute(
        select(_T.c.resource_group_id, LLModel.routing_group_id)
        .join(LLModel, LLModel.id == _T.c.llm_model_id)
        .join(ResourceGroup, ResourceGroup.id == _T.c.resource_group_id)
        .where(ResourceGroup.tenant_id == tenant_id, LLModel.tenant_id == tenant_id,
               LLModel.mode == LLModelMode.ROUTING.value, LLModel.routing_group_id.isnot(None))
    ).all()
    if not bound:
        return {}
    routing_ids = {rg for _, rg in bound}
    members: Dict[str, list] = {}
    for model_id, routing_id in db.execute(
            select(LLModel.id, LLModel.routing_group_id)
            .where(LLModel.tenant_id == tenant_id, LLModel.routing_group_id.in_(routing_ids),
                   LLModel.mode != LLModelMode.ROUTING.value)):
        members.setdefault(routing_id, []).append(model_id)
    out: Dict[Pair, str] = {}
    for group_id, routing_id in sorted(bound):
        for model_id in members.get(routing_id, []):
            out.setdefault((group_id, model_id), routing_id)
    return out


def derived_via(db: Session, group_id: str, model_id: str) -> Optional[str]:
    """The routing group a group's binding of a model is derived from, or
    None (no row, or a direct or feature row)."""
    row = db.execute(select(_T.c.bound_via_routing_group_id).where(
        _T.c.resource_group_id == group_id, _T.c.llm_model_id == model_id)).first()
    return row[0] if row is not None else None


def sync(db: Session, tenant_id: str, *, request: Any = None, actor: str = "system") -> Dict[str, int]:
    """Make the tenant's derived rows what its bindings and memberships
    require (the rules above). Returns the counts; the groups whose rows
    changed are told to the core at the caller's commit."""
    from app.services.system_model_bindings import compute_required_bindings

    want = required(db, tenant_id)
    rows = db.execute(
        select(_T.c.resource_group_id, _T.c.llm_model_id, _T.c.auto_bound, _T.c.bound_via_routing_group_id)
        .join(ResourceGroup, ResourceGroup.id == _T.c.resource_group_id)
        .where(ResourceGroup.tenant_id == tenant_id)
    ).all()
    have = {(g, m): (bool(auto), via) for g, m, auto, via in rows}
    changed: Set[str] = set()
    added = removed = moved = handed = 0
    now = datetime.now(timezone.utc)

    for (group_id, model_id), routing_id in sorted(want.items()):
        present = have.get((group_id, model_id))
        if present is None:
            db.execute(_T.insert().values(
                id=str(uuid.uuid4()), resource_group_id=group_id, llm_model_id=model_id, created_at=now,
                created_by=actor, portal_visible=False, auto_bound=False, bound_via_routing_group_id=routing_id))
            added += 1
            changed.add(group_id)
        elif present[1] is not None and present[1] != routing_id:
            db.execute(_T.update().where(_T.c.resource_group_id == group_id, _T.c.llm_model_id == model_id)
                       .values(bound_via_routing_group_id=routing_id))
            moved += 1
            changed.add(group_id)

    stale = [pair for pair, (_, via) in have.items() if via is not None and pair not in want]
    if stale:
        features = compute_required_bindings(db, tenant_id)
        for group_id, model_id in sorted(stale):
            where = (_T.c.resource_group_id == group_id, _T.c.llm_model_id == model_id)
            if (group_id, model_id) in features:
                # A system feature needs the pair: the row becomes its.
                db.execute(_T.update().where(*where).values(bound_via_routing_group_id=None, auto_bound=True))
                handed += 1
            else:
                db.execute(_T.delete().where(*where, _T.c.bound_via_routing_group_id.isnot(None)))
                removed += 1
            changed.add(group_id)

    if changed:
        db.flush()
        if request is not None:
            from app.core.sync_bridge import block_on
            from app.services.cache_invalidation import invalidate_proxy_cache

            for group_id in sorted(changed):
                block_on(invalidate_proxy_cache(request, "resource_group", tenant_id, group_id, "update"))
    return {"added": added, "removed": removed, "moved": moved, "handed_to_features": handed}


__all__ = ["derived_via", "required", "sync"]
