# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Whether a model newly bound to a resource group shows in the Portal's model
picker, when the binding does not say.

One rule, read by the binding route (`POST /v1/admin/resource-groups/{id}/llm-models`)
and by a change preview's binding operation (`app/services/ai_system_change_ops.py`),
so a previewed binding is the binding a save would write (`portal_visible` is a
term of the contract closure).

We only auto-hide a routing MEMBER when its routing group is itself associated
with THIS resource group (directly or inherited): the member is bound here
purely so the routing group can resolve to it, and exposing it as a standalone
picker entry would break the single-virtual-model story. If the routing group
is NOT on this group, the model is a directly-addressable model here and stays
visible. Routing virtual models (mode='routing') and plain standalone models
default visible. Embedding models default hidden: you cannot chat with an
embedding model. An explicit value overrides all of this.
"""

from __future__ import annotations

from typing import Any, Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.composition.features import PORTAL
from app.database.models.llm_model import LLModel
from app.database.models.resource_group import ResourceGroup, resource_group_llm_models
from app.services.tenant import plan as tenant_plan


def portal_visible_for(
    db: Session, group: ResourceGroup, model: LLModel, explicit: Optional[bool] = None
) -> bool:
    if explicit is not None:
        return bool(explicit)
    if getattr(model, "mode", None) == "embedding":
        return False
    is_routing_member = bool(getattr(model, "routing_group_id", None)) and getattr(model, "mode", None) != "routing"
    if not is_routing_member:
        return True
    chain_ids = [group.id] + [a.id for a in group.get_ancestors()]
    routing_group_on_rg = db.execute(
        resource_group_llm_models.select().where(
            resource_group_llm_models.c.resource_group_id.in_(chain_ids),
            resource_group_llm_models.c.llm_model_id.in_(
                select(LLModel.id).where(
                    LLModel.routing_group_id == model.routing_group_id,
                    LLModel.mode == "routing",
                )
            ),
        )
    ).first() is not None
    return not routing_group_on_rg


def require_portal_choice(
    db: Session, tenant_id: str, group: Optional[ResourceGroup], model: Any, stated: Optional[bool], *,
    what: str = "portal_visible", request: Any = None, admin: Any = None, admin_type: Any = None,
) -> None:
    """Refuse (403 `not_in_plan`) a visibility somebody chose, unless the
    tenant's plan has the Portal on. No choice is made by leaving it out
    (None), or by stating what the binding has, or would have without it.
    `group` None: not created yet; `model` None, or anything else with a
    `mode` than a row: not created yet either."""
    if stated is None:
        return
    bound = None
    if group is not None and isinstance(model, LLModel):
        bound = db.execute(
            select(resource_group_llm_models.c.portal_visible).where(
                resource_group_llm_models.c.resource_group_id == group.id,
                resource_group_llm_models.c.llm_model_id == model.id,
            )
        ).first()
    if bound is not None:
        unchosen = bool(bound.portal_visible)
    elif group is not None and isinstance(model, LLModel):
        unchosen = portal_visible_for(db, group, model)
    else:
        unchosen = getattr(model, "mode", None) != "embedding"
    if bool(stated) != unchosen:
        tenant_plan.require(db, tenant_id, PORTAL, what=what, request=request, admin=admin, admin_type=admin_type)


__all__ = ["portal_visible_for", "require_portal_choice"]
