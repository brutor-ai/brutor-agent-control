# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The writes of a routing group (`llm_routing_group` and its complexity tier
map, `llm_routing_group_tier`): create, update, replace the tier map, delete.

One write path for every way a change arrives: the admin API
(`/v1/admin/llm-router/routing-groups`) and configuration as code (the
`RoutingGroup` kind, `/v1/admin/config/apply`) both call these, so the
save-time checks (the feature gate, the fallback lists the gateway walks, a
group never its own fallback, a tier map of members only), the virtual model
of the group, the audit record and the proxy-cache invalidation are the
same. A function flushes and audits; the caller owns the transaction (the
invalidation waits for its commit and is dropped on a rollback:
`app/services/cache_invalidation.py`).

Membership is the member's: a model joins a group through its own save
(`routing_group_id`, `routing_weight` on `/v1/admin/llms`, the `Model`
kind's `routingGroup`). A model that leaves a group leaves its tier map
too (`drop_member_tiers`).

The fallback lists name other routing groups and models, in order. An
entry is resolved as the gateway resolves it (`llm_router::try_fallback_list`:
a routing group of the tenant by id, then by name; else a model of the
tenant by id, then by model name) and stored as the id it resolves to, so a
later rename, or a second model of the same model name, never changes what
it names. A save refuses (422) an entry that names nothing of the tenant,
several things, the group itself (or its virtual model), another group's
virtual model (name the group), or the same target twice in one list.

What refuses a delete (409 `in_use`): another group whose fallback lists
name the group, and, for configuration as code, a member model that the
apply leaves in the group or a resource group or AI System that still binds
it (`routingGroups`; the admin API takes the members out and the bindings
go with the group, as the console says they do). A model a group's fallback lists name is not deleted
either (`app/services/llm_models.py`).
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Optional, Union

from fastapi import HTTPException
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.v1.models.admin.in_use import in_use
from app.constants.llm import LLModelMode
from app.core.sync_bridge import block_on
from app.database.models.llm_model import LLModel
from app.database.models.llm_routing_group import ROUTING_GROUP_CAPABILITIES, LLMRoutingGroup, LLMRoutingGroupTier
from app.middleware.trusted_proxies import client_ip
from app.services.cache_invalidation import invalidate_proxy_cache

#: The fallback lists of a group (each names other routing groups).
FALLBACK_FIELDS = ("fallback_models", "context_window_fallbacks", "default_fallbacks")
#: The cache-invalidation type of a routing group change.
INVALIDATION = "routing_group"


def _service(logger: Any):
    from app.services.llm.router.llm_router_service import LLMRouterService

    return LLMRouterService(logger=logger)


def find(db: Session, tenant_id: str, group_id: str, lock: bool = False) -> Optional[LLMRoutingGroup]:
    q = db.query(LLMRoutingGroup).filter(LLMRoutingGroup.tenant_id == tenant_id, LLMRoutingGroup.id == group_id)
    return (q.with_for_update() if lock else q).first()


def members(db: Session, tenant_id: str, group_id: str) -> List[LLModel]:
    """The models in the group (not its virtual model), by name."""
    return (db.query(LLModel)
            .filter(LLModel.tenant_id == tenant_id, LLModel.routing_group_id == group_id,
                    LLModel.mode != LLModelMode.ROUTING.value)
            .order_by(LLModel.name).all())


def virtual_model_id(db: Session, tenant_id: str, group_id: str) -> Optional[str]:
    """The id of a routing group's virtual model. It is known by its group: a
    model's id is one across all tenants, a group's within its own."""
    return (db.query(LLModel.id)
            .filter(LLModel.tenant_id == tenant_id, LLModel.routing_group_id == group_id,
                    LLModel.mode == LLModelMode.ROUTING.value)
            .order_by(LLModel.id).limit(1).scalar())


def virtual_model_name(name: str) -> str:
    """What the model list calls a routing group. A model's name is one within
    the tenant (`uq_llm_model_tenant_name`), so a group's is too."""
    return f"[Routing Group] {name}"


def _require_free_name(db: Session, tenant_id: str, group_id: str, name: Optional[str]) -> None:
    """409 when another group or model of the tenant has the name in the model
    list that the group `group_id` would have."""
    if name is None:
        return
    listed = virtual_model_name(name)
    taken = (db.query(LLModel.mode, LLModel.routing_group_id)
             .filter(LLModel.tenant_id == tenant_id, LLModel.name == listed).first())
    if taken is None:
        return
    if taken.mode != LLModelMode.ROUTING.value:
        raise HTTPException(status_code=409, detail=(
            f"A model with the name {listed!r} already exists, and the routing group would have that name in the "
            "model list. Choose another name."))
    if taken.routing_group_id != group_id:
        raise HTTPException(status_code=409, detail=(
            f"A routing group with the name {name!r} already exists. Choose another name."))


def _taken_meanwhile(error: IntegrityError, group_id: str, name: Optional[str]) -> Optional[HTTPException]:
    """The 409 of a save that lost to another one at the same moment (both
    looked before either wrote), or None for another violation."""
    text = str(error.orig)
    if "uq_llm_model_tenant_name" in text or "llm_model.tenant_id, llm_model.name" in text:
        return HTTPException(status_code=409, detail=f"The name {name!r} is in use. Choose another name.")
    if "llm_routing_group_pkey" in text or "llm_routing_group.tenant_id, llm_routing_group.id" in text:
        return HTTPException(status_code=409, detail=f"Routing group {group_id} already exists")
    return None


def binding_groups(db: Session, tenant_id: str, group_id: str) -> List[Any]:
    """The groups of the tenant (not the product's system groups) that bind
    the routing group (its virtual model), by name."""
    from app.database.models.resource_group import ResourceGroup, resource_group_llm_models as t

    return (db.query(ResourceGroup)
            .join(t, t.c.resource_group_id == ResourceGroup.id)
            .join(LLModel, LLModel.id == t.c.llm_model_id)
            .filter(ResourceGroup.tenant_id == tenant_id, ResourceGroup.is_system.is_(False),
                    LLModel.tenant_id == tenant_id, LLModel.routing_group_id == group_id,
                    LLModel.mode == LLModelMode.ROUTING.value)
            .order_by(ResourceGroup.name).all())


def tiers_of(db: Session, tenant_id: str, group_id: str) -> List[LLMRoutingGroupTier]:
    return (db.query(LLMRoutingGroupTier)
            .filter(LLMRoutingGroupTier.tenant_id == tenant_id, LLMRoutingGroupTier.routing_group_id == group_id)
            .order_by(LLMRoutingGroupTier.tier, LLMRoutingGroupTier.position, LLMRoutingGroupTier.llm_model_id)
            .all())


@dataclass(frozen=True)
class FallbackTarget:
    """What an entry of a fallback list names: a routing group (`id` is its
    id, `name` the same) or a model (`id`, and its configuration `name`)."""

    kind: str  # "RoutingGroup" or "Model"
    id: str
    name: str


class FallbackUnresolved(ValueError):
    """An entry that names no one thing of the tenant (the message says why)."""


def resolve_fallback(db: Session, tenant_id: str, entry: Any) -> FallbackTarget:
    """The routing group or model `entry` names, as the gateway resolves it:
    a group by id, then by name; a model by id, then by model name."""
    if not isinstance(entry, str) or not entry:
        raise FallbackUnresolved("is not the name of a routing group or a model")
    groups = db.query(LLMRoutingGroup.id).filter(LLMRoutingGroup.tenant_id == tenant_id)
    if groups.filter(LLMRoutingGroup.id == entry).first() is not None:
        return FallbackTarget("RoutingGroup", entry, entry)
    named = [g for (g,) in groups.filter(LLMRoutingGroup.name == entry).order_by(LLMRoutingGroup.id).all()]
    if len(named) == 1:
        return FallbackTarget("RoutingGroup", named[0], named[0])
    if named:
        raise FallbackUnresolved(f"names {len(named)} routing groups by their name ({', '.join(named)}): name one by "
                                 "its id")
    models = db.query(LLModel).filter(LLModel.tenant_id == tenant_id)
    row = models.filter(LLModel.id == entry).first()
    if row is None:
        rows = (models.filter(LLModel.model_name == entry, LLModel.mode != LLModelMode.ROUTING.value)
                .order_by(LLModel.name).all())
        if len(rows) > 1:
            raise FallbackUnresolved(f"names {len(rows)} models by their model name "
                                     f"({', '.join(r.name for r in rows)}): name one by its id")
        row = rows[0] if rows else None
    if row is None:
        raise FallbackUnresolved("names no routing group and no model of the tenant")
    if row.mode == LLModelMode.ROUTING.value:
        raise FallbackUnresolved(f"is the virtual model of routing group {row.routing_group_id}: name the group")
    return FallbackTarget("Model", row.id, row.name)


def stored_fallbacks(db: Session, tenant_id: str, group: LLMRoutingGroup
                     ) -> Dict[str, List[Union[FallbackTarget, FallbackUnresolved]]]:
    """Each fallback list of a group as stored, every entry resolved (or why it is not)."""
    from app.services.llm.forward_candidates import entry_names

    out: Dict[str, List[Union[FallbackTarget, FallbackUnresolved]]] = {}
    for field in FALLBACK_FIELDS:
        resolved: List[Union[FallbackTarget, FallbackUnresolved]] = []
        for entry in entry_names(getattr(group, field)):
            try:
                resolved.append(resolve_fallback(db, tenant_id, entry))
            except FallbackUnresolved as e:
                resolved.append(FallbackUnresolved(f"{entry!r} {e}"))
        out[field] = resolved
    return out


def fallback_referrers(db: Session, tenant_id: str, target_id: str) -> List[LLMRoutingGroup]:
    """The other groups of the tenant whose fallback lists name `target_id`
    (a routing group's id or a model's)."""
    rows = db.query(LLMRoutingGroup).filter(LLMRoutingGroup.tenant_id == tenant_id,
                                            LLMRoutingGroup.id != target_id).order_by(LLMRoutingGroup.id).all()
    return [g for g in rows if any(isinstance(t, FallbackTarget) and t.id == target_id
                                   for targets in stored_fallbacks(db, tenant_id, g).values() for t in targets)]


def tier_referrers(db: Session, tenant_id: str, model_id: str) -> List[LLMRoutingGroup]:
    """The groups whose tier map names the model."""
    ids = sorted({gid for (gid,) in db.query(LLMRoutingGroupTier.routing_group_id).filter(
        LLMRoutingGroupTier.tenant_id == tenant_id, LLMRoutingGroupTier.llm_model_id == model_id).all()})
    return db.query(LLMRoutingGroup).filter(
        LLMRoutingGroup.tenant_id == tenant_id, LLMRoutingGroup.id.in_(ids)).order_by(LLMRoutingGroup.id).all() if ids else []


def drop_member_tiers(db: Session, tenant_id: str, model_id: str, keep_group: Optional[str]) -> int:
    """Remove the model from every tier map but `keep_group`'s: a model that
    leaves a group is no longer one of its tiers (the gateway would route a
    tier to a model outside the group). Returns the rows removed."""
    q = db.query(LLMRoutingGroupTier).filter(LLMRoutingGroupTier.tenant_id == tenant_id,
                                             LLMRoutingGroupTier.llm_model_id == model_id)
    if keep_group:
        q = q.filter(LLMRoutingGroupTier.routing_group_id != keep_group)
    return q.delete(synchronize_session=False)


def check_fallbacks(db: Session, tenant_id: str, group_id: str, data: Dict[str, Any],
                    own_name: Optional[str] = None) -> Dict[str, Any]:
    """The fallback lists of `data` as stored: each entry the id of what it
    names (`resolve_fallback`). 422 for an entry the group cannot have: one
    naming nothing or several things, the group itself or its virtual model
    (`own_name` is its display name), another group's virtual model, a
    target named twice in one list, or a row the gateway's chat forwarder
    would drop on every request (`app/services/llm/forward_candidates.py`).
    Returns `data` with the lists it holds replaced."""
    from app.services.llm import forward_candidates

    out = dict(data)
    own = {group_id, virtual_model_id(db, tenant_id, group_id)} | ({own_name} if own_name else set())
    for field in FALLBACK_FIELDS:
        entries = data.get(field)
        if entries is None:
            continue
        ids: List[str] = []
        for entry in entries:
            if entry in own:
                raise HTTPException(status_code=422, detail=f"{field}: a routing group cannot be its own fallback")
            try:
                target = resolve_fallback(db, tenant_id, entry)
            except FallbackUnresolved as e:
                raise HTTPException(status_code=422, detail=f"{field}: {entry!r} {e}") from None
            if target.kind == "RoutingGroup" and target.id == group_id:
                raise HTTPException(status_code=422, detail=f"{field}: a routing group cannot be its own fallback")
            if target.id in ids:
                raise HTTPException(status_code=422, detail=f"{field}: {entry!r} names {target.name}, which the list "
                                    "names twice")
            ids.append(target.id)
        out[field] = ids
    problem = forward_candidates.group_fallbacks_problem(db, tenant_id, out)
    if problem:
        raise HTTPException(status_code=422, detail=problem)
    return out


def missing_capabilities(required: Any, flags: Dict[str, Any]) -> List[str]:
    """The capabilities of `required` (a group's `required_capabilities`) that
    a model with these `supports_*` flags does not declare."""
    return [c for c in (required if isinstance(required, list) else [])
            if not flags.get(ROUTING_GROUP_CAPABILITIES.get(c, ""), False)]


def require_member_capabilities(db: Session, tenant_id: str, group_id: Optional[str], name: str,
                                flags: Dict[str, Any]) -> None:
    """422 when the model `name` (with these `supports_*` flags) would be a
    member of `group_id` without a capability the group requires. A model's
    own save asks this (it joins, or loses a capability)."""
    if not group_id:
        return
    group = find(db, tenant_id, group_id)
    lacking = missing_capabilities(group.required_capabilities if group is not None else None, flags)
    if lacking:
        raise HTTPException(status_code=422, detail=(
            f"Model {name!r} cannot be a member of routing group {group_id!r}: the group requires "
            f"{', '.join(lacking)}, which the model does not declare."))


def _require_members_satisfy(db: Session, tenant_id: str, group_id: str, required: Any) -> None:
    """422 when a current member of the group lacks a capability of `required`."""
    for m in members(db, tenant_id, group_id):
        lacking = missing_capabilities(required, {f: getattr(m, f) for f in ROUTING_GROUP_CAPABILITIES.values()})
        if lacking:
            raise HTTPException(status_code=422, detail=(
                f"required_capabilities: member {m.name!r} does not declare {', '.join(lacking)}. Give the "
                "model the capability or take it out of the group first."))


def _audit(request: Any, audit: Any, admin: Any, admin_type: Any, tenant_id: str, db: Session, *, action: str,
           resource_type: str, resource_id: str, details: Dict[str, Any]) -> None:
    audit.log(
        admin_id=admin.id, admin_type=admin_type, tenant_id=tenant_id, success=True, action=action,
        resource_type=resource_type, resource_id=resource_id, details=details,
        ip_address=client_ip(request) if request is not None else None,
        user_agent=request.headers.get("user-agent") if request is not None else None,
        request_method=request.method if request is not None else None,
        request_path=str(request.url.path) if request is not None else None,
        db=db,
    )


def create(request: Any, db: Session, admin: Any, admin_type: Any, tenant_id: str, data: Dict[str, Any],
           audit: Any, logger: Any) -> Dict[str, Any]:
    """Create a group (and its virtual model) from a `RoutingGroupCreate`
    dump. 409 when the tenant has a group of the id or of the name."""
    from app.services.tenant.tenant_service import TenantService

    TenantService.check_feature_access(db, tenant_id, 'model_routing')
    data = check_fallbacks(db, tenant_id, data["id"], data, data.get("name"))
    if find(db, tenant_id, data["id"]) is None:  # a taken id is said first, below
        _require_free_name(db, tenant_id, data["id"], data.get("name"))
    try:
        result = block_on(_service(logger).create_routing_group(db=db, tenant_id=tenant_id, group_data=data))
    except ValueError as e:
        raise HTTPException(status_code=409, detail=str(e))
    except IntegrityError as e:
        raise _taken_meanwhile(e, data["id"], data.get("name")) or e
    _audit(request, audit, admin, admin_type, tenant_id, db, action="CREATE_ROUTING_GROUP",
           resource_type="llm_routing_group", resource_id=result["id"],
           details={"name": result["name"], "routing_strategy": result["routing_strategy"],
                    "enabled": result["enabled"]})
    block_on(invalidate_proxy_cache(request, INVALIDATION, tenant_id, result["id"], "create"))
    return result


def update(request: Any, db: Session, admin: Any, admin_type: Any, tenant_id: str, group_id: str,
           data: Dict[str, Any], audit: Any, logger: Any) -> Dict[str, Any]:
    """Update a group from a `RoutingGroupUpdate` dump of what the caller
    sent (an explicit null clears a clearable field). 404 for a group the
    tenant does not have; 400 for a mode change while members are in it; 409
    for a name another group of the tenant has."""
    row = find(db, tenant_id, group_id)
    if row is None:
        raise HTTPException(status_code=404, detail=f"Routing group {group_id} not found")
    data = check_fallbacks(db, tenant_id, group_id, data, data.get("name") or row.name)
    _require_free_name(db, tenant_id, group_id, data.get("name"))
    if data.get("required_capabilities"):
        _require_members_satisfy(db, tenant_id, group_id, data["required_capabilities"])
    try:
        result = block_on(_service(logger).update_routing_group(db=db, tenant_id=tenant_id, group_id=group_id,
                                                                update_data=data))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except IntegrityError as e:
        raise _taken_meanwhile(e, group_id, data.get("name")) or e
    _audit(request, audit, admin, admin_type, tenant_id, db, action="UPDATE_ROUTING_GROUP",
           resource_type="llm_routing_group", resource_id=group_id,
           details={"updates": sorted(data), "name": result["name"]})
    block_on(invalidate_proxy_cache(request, INVALIDATION, tenant_id, group_id, "update"))
    return result


def replace_tiers(request: Any, db: Session, admin: Any, admin_type: Any, tenant_id: str, group_id: str,
                  tiers: Iterable[Dict[str, Any]], audit: Any, logger: Any) -> List[LLMRoutingGroupTier]:
    """Replace the group's whole tier map with `tiers` (`tier`,
    `llm_model_id`, `position`). 400 for a model that is not a member; 404
    for a group the tenant does not have."""
    group = find(db, tenant_id, group_id)
    if group is None:
        raise HTTPException(status_code=404, detail="Routing group not found")
    wanted = [dict(t) for t in tiers]
    member_ids = {m.id for m in members(db, tenant_id, group_id)}
    for entry in wanted:
        if entry["llm_model_id"] not in member_ids:
            raise HTTPException(status_code=400, detail=(
                f"Model {entry['llm_model_id']} is not a member of this routing group. Add it to the group "
                "before mapping it to a tier."))
    db.query(LLMRoutingGroupTier).filter(LLMRoutingGroupTier.routing_group_id == group_id,
                                         LLMRoutingGroupTier.tenant_id == tenant_id).delete(synchronize_session=False)
    for entry in wanted:
        tier = entry["tier"]
        db.add(LLMRoutingGroupTier(id=str(uuid.uuid4()), tenant_id=tenant_id, routing_group_id=group_id,
                                   tier=getattr(tier, "value", tier), llm_model_id=entry["llm_model_id"],
                                   position=entry.get("position", 0)))
    db.flush()
    rows = tiers_of(db, tenant_id, group_id)
    _audit(request, audit, admin, admin_type, tenant_id, db, action="update",
           resource_type="llm_routing_group_tiers", resource_id=group_id, details={"tier_count": len(rows)})
    block_on(invalidate_proxy_cache(request, INVALIDATION, tenant_id, group_id, "update"))
    return rows


def delete(request: Any, db: Session, admin: Any, admin_type: Any, tenant_id: str, group_id: str, audit: Any,
           logger: Any, *, detach_members: bool, keep: Iterable[str] = ()) -> Dict[str, Any]:
    """Delete a group and its virtual model. 409 `in_use` while another
    group's fallback lists name it (but those in `keep`, deleted with it),
    and, unless `detach_members`, while models are in it (the admin API
    takes them out; configuration as code never changes a model its
    documents do not state)."""
    if find(db, tenant_id, group_id) is None:
        raise HTTPException(status_code=404, detail=f"Routing group {group_id} not found")
    skip = set(keep)
    referrers = [g for g in fallback_referrers(db, tenant_id, group_id) if g.id not in skip]
    if referrers:
        raise in_use(f"Cannot delete routing group \"{group_id}\": it is a fallback of {len(referrers)} routing "
                     "group(s). Remove it from their fallback lists first.", routing_groups=referrers)
    if not detach_members:
        inside = members(db, tenant_id, group_id)
        if inside:
            raise in_use(f"Cannot delete routing group \"{group_id}\": {len(inside)} model(s) are in it. Take them "
                         "out of the group first (their routingGroup).", models=inside)
        binding = binding_groups(db, tenant_id, group_id)
        if binding:
            raise in_use(f"Cannot delete routing group \"{group_id}\": {len(binding)} resource group(s) or AI "
                         "System(s) bind it. Remove it from their routingGroups first.", resource_groups=binding)
    result = block_on(_service(logger).delete_routing_group(db=db, tenant_id=tenant_id, group_id=group_id))
    # Its virtual model's bindings went with it, and the rows they derived.
    from app.services import routing_group_bindings

    routing_group_bindings.sync(db, tenant_id, request=request, actor=str(getattr(admin, "id", "system")))
    _audit(request, audit, admin, admin_type, tenant_id, db, action="DELETE_ROUTING_GROUP",
           resource_type="llm_routing_group", resource_id=group_id,
           details={"models_disconnected": result.get("models_disconnected", 0)})
    block_on(invalidate_proxy_cache(request, INVALIDATION, tenant_id, group_id, "delete"))
    return result
