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

from typing import Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database.models.llm_model import LLModel
from app.database.models.resource_group import ResourceGroup, resource_group_llm_models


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


__all__ = ["portal_visible_for"]
