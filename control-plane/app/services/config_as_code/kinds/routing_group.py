# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The `RoutingGroup` kind: a routing group of LLM models
(`/v1/admin/llm-router/routing-groups`): one model name callers address,
dispatched across the models in the group by its strategy.

    apiVersion: ai.brutor/config/v1
    kind: RoutingGroup
    metadata: {name: chat-pool, description: Load-balanced chat}
    spec:
      mode: chat
      routingStrategy: complexity-based-routing
      complexityFloorTier: medium
      fallbackModels:                             # tried in order when every member fails
        - routingGroupRef: {name: chat-backup}    # another routing group (one of its members)
        - modelRef: {name: big-chat-eu}           # a model
      tiers:                                      # complexity tier -> member models
        - {tier: simple, modelRef: {name: small-chat}}
        - {tier: complex, modelRef: {name: big-chat}}
    ---
    kind: Model
    metadata: {name: small-chat}
    spec:
      providerRef: {name: openai}
      modelName: gpt-5.2-mini
      mode: chat
      routingGroup: {name: chat-pool}             # membership is the member's
      routingWeight: 3

`metadata.name` is the group's id: the model name callers send. The
settings are those of the admin API's create request, camelCase, with its
defaults (`displayName` is the console's name, `metadata.name` when
omitted). Each of the four fallback lists is ordered, and each entry names
one thing: another routing group (`routingGroupRef`) or a model
(`modelRef`), stored by its id as the gateway reads it. A group is never its
own fallback, a list names a target once, a model fallback is one the
gateway can forward to, and two groups may name each other (the gateway
selects a member of a fallback group, never that group's fallbacks). A
fallback created by the same apply (a model, or a group written later) is
written once it exists (a deferred reference).

Membership and weight are stated on each member (`Model.routingGroup`,
`Model.routingWeight`), so a group applies before its models. The tier map
(`tiers`, read by the complexity-based strategy) names member models: it is
written after the models of the apply (a deferred reference), and a plan
refuses a tier naming a model that will not be in the group. A model that
leaves the group leaves its tiers.

A delete is refused (409 `in_use`) while another group's fallback lists
name the group or a model the apply leaves in it; a model a kept group's
fallback lists name is not deleted either. Writes go through
`app/services/routing_groups.py`, as the admin API's do.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple, get_args

from fastapi import HTTPException
from pydantic import Field, ValidationError, model_validator

from app.core import validation_errors
from pydantic.alias_generators import to_camel

from app.api.v1.models.admin.llm_routing_group import (
    ROUTING_GROUP_UNAVAILABLE_FIELDS,
    ComplexityConfigDocument,
    ComplexityTier,
    RoutingGroupCreate,
    RoutingGroupUpdate,
)
from app.constants.llm import LLModelMode
from app.core.admin_user.permissions import Permission
from app.database.models.llm_model import LLModel
from app.database.models.llm_routing_group import LLMRoutingGroup
from app.services import routing_groups
from app.services.config_as_code.kinds import closed, doc_case
from app.services.config_as_code.kinds.base import (
    Context,
    KindHandler,
    KindPermissions,
    NameRef,
    Problem,
    Reference,
    SpecModel,
    Unplannable,
    camel_path,
    dump,
    spec_from_request,
    stored_value,
)

#: The request fields a RoutingGroup document does not state as settings:
#: its envelope (`id` is `metadata.name`), its display name (`displayName`),
#: its fallback lists (references), its version label, and the fields this
#: release refuses.
NOT_SETTINGS = frozenset({"id", "name", "description", "version", *routing_groups.FALLBACK_FIELDS,
                          *ROUTING_GROUP_UNAVAILABLE_FIELDS})
SETTINGS = tuple(f for f in RoutingGroupCreate.model_fields if f not in NOT_SETTINGS)
#: The scorer's overrides as a file writes them: the closed document the
#: gateway reads, in camelCase.
ComplexityConfigFile = closed.block(
    ComplexityConfigDocument,
    "Overrides of the complexity scorer's defaults (camelCase), read by complexity-based-routing: boundaries "
    "(simpleMax, mediumMax, complexMax: scores from 0 to 1), weights (tokenCount, codePresence, reasoningMarkers, "
    "technicalTerms, simpleIndicators, multiStep, questionComplexity, toolPresence: 0 or more) and the keyword "
    "lists (codeKeywords, reasoningKeywords, technicalKeywords, simpleKeywords). Omitted: the shipped defaults.",
    camel=True)


def _settings_of(spec: Any) -> Dict[str, Any]:
    """The request's settings of a document, in the product's names."""
    out = {f: getattr(spec, f) for f in SETTINGS}
    out["complexity_config"] = doc_case.to_product(out["complexity_config"]) if out["complexity_config"] else None
    return out


FALLBACKS = {f: f.split("_")[0] + "".join(p.title() for p in f.split("_")[1:]) for f in routing_groups.FALLBACK_FIELDS}


class RoutingGroupTier(SpecModel):
    """One complexity tier -> member model entry of the tier map."""

    tier: ComplexityTier = Field(..., description="The complexity tier")
    model_ref: NameRef = Field(..., description="A model of the group (its `routingGroup` names this group)")
    position: int = Field(0, ge=0, description="Order within the tier; lower is preferred")


class RoutingGroupFallback(SpecModel):
    """One entry of a fallback list: a routing group or a model."""

    routing_group_ref: Optional[NameRef] = Field(
        None, description="Another routing group, by name (the gateway sends the request to one of its members)")
    model_ref: Optional[NameRef] = Field(None, description="A model, by name")

    @model_validator(mode="after")
    def _one(self):
        if (self.routing_group_ref is None) == (self.model_ref is None):
            raise ValueError("a fallback names one target: routingGroupRef or modelRef")
        return self

    @property
    def target(self) -> Tuple[str, str, str]:
        """(kind, name, the reference's field)."""
        if self.routing_group_ref is not None:
            return "RoutingGroup", self.routing_group_ref.name, "routingGroupRef"
        return "Model", self.model_ref.name, "modelRef"


def _fallback_list(description: str):
    return (List[RoutingGroupFallback], Field(default_factory=list, description=description + "; in order"))


def _entry(kind: str, name: str) -> Dict[str, Any]:
    return {"routingGroupRef" if kind == "RoutingGroup" else "modelRef": {"name": name}}


RoutingGroupSpec = spec_from_request(
    "RoutingGroupSpec",
    RoutingGroupCreate,
    exclude=NOT_SETTINGS,
    doc="A routing group of LLM models; `metadata.name` is its id, the model name callers send.",
    display_name=(Optional[str], Field(None, min_length=1, max_length=200,
                                       description="The name the console shows; `metadata.name` when omitted")),
    fallback_models=_fallback_list("Routing groups and models tried when every model of this group fails"),
    context_window_fallbacks=_fallback_list("Routing groups and models tried when a request exceeds the context "
                                            "window"),
    content_policy_fallbacks=_fallback_list("Routing groups and models tried when a provider refuses on content "
                                            "policy"),
    default_fallbacks=_fallback_list("Routing groups and models tried when no specific fallback list applies"),
    complexity_config=(ComplexityConfigFile, Field(None)),
    tiers=(List[RoutingGroupTier], Field(
        default_factory=list,
        description="The complexity tier map (read by complexity-based-routing): each entry a member model of the "
                    "group; one model at most once per tier")),
)


def _found(document: str, found: List[Dict[str, Any]]) -> List[Problem]:
    """The problems of a validation error, as `validation_errors.problems`
    answered them (where and what, never the value)."""
    return [Problem(document, camel_path(e["loc"]), e["msg"].removeprefix("Value error, ")) for e in found]


def _tier_sort(t: Dict[str, Any]) -> Tuple[Any, ...]:
    from app.database.models.llm_routing_group import COMPLEXITY_TIERS

    return (COMPLEXITY_TIERS.index(t["tier"]), t["position"], t["modelRef"]["name"])


class RoutingGroupKind(KindHandler):
    kind = "RoutingGroup"
    description = ("A routing group of LLM models: its strategy, failure handling, fallback groups and complexity "
                   "tier map (/v1/admin/llm-router/routing-groups)")
    spec_model = RoutingGroupSpec
    references_to = ("RoutingGroup",)
    #: The tier map and the model fallbacks name models, written after them.
    deferred_references_to = ("Model",)
    permissions = KindPermissions(
        read=Permission.LLM_ROUTER_READ.value,
        create=Permission.LLM_ROUTER_UPDATE.value,
        update=Permission.LLM_ROUTER_UPDATE.value,
        delete=Permission.LLM_ROUTER_DELETE.value,
    )
    examples = ({
        "apiVersion": "ai.brutor/config/v1",
        "kind": "RoutingGroup",
        "metadata": {"name": "support-pool", "description": "Support chat, balanced by usage"},
        "spec": {"mode": "chat", "routingStrategy": "usage-based-routing-v2", "numRetries": 2, "rpmLimit": 1200},
    }, {
        "apiVersion": "ai.brutor/config/v1",
        "kind": "RoutingGroup",
        "metadata": {"name": "chat-pool", "description": "Chat, with a backup group and a backup model"},
        "spec": {"mode": "chat", "routingStrategy": "simple-shuffle",
                 "fallbackModels": [{"routingGroupRef": {"name": "support-pool"}},
                                    {"modelRef": {"name": "support-chat"}}],
                 "contextWindowFallbacks": [{"modelRef": {"name": "support-chat"}}]},
    })

    # -- documents ---------------------------------------------------------

    def references(self, spec: Any) -> List[Reference]:
        out = []
        for f in routing_groups.FALLBACK_FIELDS:
            for i, entry in enumerate(getattr(spec, f)):
                kind, target, field = entry.target
                out.append(Reference(kind, target, f"spec.{FALLBACKS[f]}[{i}].{field}"))
        out += [Reference("Model", t.model_ref.name, f"spec.tiers[{i}].modelRef") for i, t in enumerate(spec.tiers)]
        return out

    def ordering_references(self, spec: Any) -> List[Reference]:
        # A fallback is stored by its id, which is its name: nothing needs to
        # exist first, and two groups may name each other.
        return []

    def _members_after(self, ctx: Context, name: str) -> Optional[set]:
        """The models (by name) in the group once the apply has run: the
        documents' models that name it, and the live ones no document
        states."""
        out = set()
        for (kind, model), spec in ctx.planned.items():
            if kind == "Model" and getattr(spec, "routing_group", None) is not None and spec.routing_group.name == name:
                out.add(model)
        for row in routing_groups.members(ctx.db, ctx.tenant_id, name):
            if ("Model", row.name) not in ctx.planned:
                out.add(row.name)
        return out

    def normalize(self, ctx: Context, name: str, description: Optional[str], spec: Any) -> Dict[str, Any]:
        document = f"{self.kind}/{name}"
        problems: List[Problem] = []
        from app.composition.config_kinds import CONFIG_KINDS

        model_kind = CONFIG_KINDS.handler("Model")
        for f in routing_groups.FALLBACK_FIELDS:
            seen_targets = set()
            for i, entry in enumerate(getattr(spec, f)):
                kind, target, field = entry.target
                path = f"spec.{FALLBACKS[f]}[{i}]"
                if kind == "RoutingGroup" and target == name:
                    problems.append(Problem(document, f"{path}.{field}", "a routing group cannot be its own fallback",
                                            "reference_cycle"))
                elif (kind, target) in seen_targets:
                    problems.append(Problem(document, path, f"{target!r} is named twice in this list", "invalid"))
                elif kind == "Model":
                    # Every list of a group is walked by the chat forwarder.
                    found = model_kind.fallback_problem(ctx, target, LLModelMode.CHAT.value)
                    if found:
                        problems.append(Problem(document, f"{path}.{field}", *found))
                seen_targets.add((kind, target))
        fields = {"id": name, "name": spec.display_name or name, "description": description, **_settings_of(spec)}
        try:
            request = RoutingGroupCreate(**fields)
        except ValidationError as e:
            raise Unplannable(_found(document, validation_errors.problems(e, fields, RoutingGroupCreate))) from None
        live = routing_groups.find(ctx.db, ctx.tenant_id, name)
        if live is None:
            taken = ctx.db.query(LLMRoutingGroup.id).filter(LLMRoutingGroup.id == name).first()
            if taken is not None:
                # The id is the key across every tenant: another tenant has it.
                problems.append(Problem(document, "metadata.name", f"the routing group id {name!r} is taken",
                                        "name_taken"))
            try:
                from app.services.tenant.tenant_service import TenantService

                TenantService.check_feature_access(ctx.db, ctx.tenant_id, "model_routing")
            except HTTPException as e:
                problems.append(Problem(document, "spec", str(e.detail), "feature_disabled"))
            model = ctx.db.query(LLModel.id).filter(LLModel.id == f"rg-{name}").first()
            if model is not None:
                problems.append(Problem(document, "metadata.name", f"the model id rg-{name} the group's virtual "
                                        "model takes is in use", "name_taken"))
        elif live.mode != request.mode.value and routing_groups.members(ctx.db, ctx.tenant_id, name):
            problems.append(Problem(document, "spec.mode", f"the mode of a routing group with models in it is fixed "
                                    f"({live.mode}): take its models out first", "routing_group_mode_fixed"))
        members = self._members_after(ctx, name)
        seen = set()
        for i, t in enumerate(spec.tiers):
            if (t.tier, t.model_ref.name) in seen:
                problems.append(Problem(document, f"spec.tiers[{i}]", f"{t.model_ref.name!r} is mapped to "
                                        f"{t.tier.value} twice", "invalid"))
            seen.add((t.tier, t.model_ref.name))
            if t.model_ref.name not in members:
                problems.append(Problem(document, f"spec.tiers[{i}].modelRef", f"{t.model_ref.name!r} is not a model "
                                        f"of this routing group (its routingGroup does not name {name!r})",
                                        "tier_not_member"))
        if problems:
            raise Unplannable(problems)
        tiers = [{"tier": t.tier.value, "modelRef": {"name": t.model_ref.name}, "position": t.position}
                 for t in spec.tiers]
        return self._normalized(name, request, {f: [_entry(*e.target[:2]) for e in getattr(spec, f)]
                                                for f in routing_groups.FALLBACK_FIELDS}, tiers)

    def _normalized(self, name: str, request: Any, fallbacks: Dict[str, List[Dict[str, Any]]],
                    tiers: List[Dict[str, Any]]) -> Dict[str, Any]:
        values = {}
        for f in SETTINGS:
            value = stored_value(LLMRoutingGroup.__table__, f, getattr(request, f))
            values[f] = getattr(value, "value", value)
        if values.get("complexity_config"):
            values["complexity_config"] = doc_case.to_file(values["complexity_config"])
        sent = {
            **{to_camel(f): v for f, v in values.items()},
            "displayName": None if request.name == name else request.name,
            **{FALLBACKS[f]: entries for f, entries in fallbacks.items()},
            "tiers": sorted(tiers, key=_tier_sort),
        }
        try:
            return dump(RoutingGroupSpec.model_validate(sent))
        except ValidationError as e:
            raise Unplannable(_found(f"RoutingGroup/{name}", validation_errors.problems(e, sent, RoutingGroupSpec))) \
                from None

    # -- live state --------------------------------------------------------

    def find_by_name(self, ctx: Context, name: str, lock: bool) -> Optional[LLMRoutingGroup]:
        return routing_groups.find(ctx.db, ctx.tenant_id, name, lock)

    def find_by_id(self, ctx: Context, resource_id: str, lock: bool) -> Optional[LLMRoutingGroup]:
        return routing_groups.find(ctx.db, ctx.tenant_id, resource_id, lock)

    def list_live(self, ctx: Context) -> List[LLMRoutingGroup]:
        return ctx.db.query(LLMRoutingGroup).filter(LLMRoutingGroup.tenant_id == ctx.tenant_id).order_by(
            LLMRoutingGroup.id).all()

    def live_document(self, ctx: Context, row: LLMRoutingGroup) -> Tuple[str, Optional[str], Dict[str, Any], List[str]]:
        values: Dict[str, Any] = {}
        for f in SETTINGS:
            value = getattr(row, f)
            info = RoutingGroupCreate.model_fields[f]
            if value is None and type(None) not in get_args(info.annotation):
                # A column a row of before a default left empty: the default.
                value = info.get_default(call_default_factory=True)
            values[f] = value
        request = RoutingGroupCreate.model_construct(id=row.id, name=row.name, **values)
        # Every entry as the gateway resolves it. The saves store ids and the
        # deletes of what an entry names are refused, so an entry that names
        # no one thing was written around the product: refused, never
        # exported as something else.
        fallbacks: Dict[str, List[Dict[str, Any]]] = {}
        unresolved: List[Problem] = []
        for f, targets in routing_groups.stored_fallbacks(ctx.db, ctx.tenant_id, row).items():
            fallbacks[f] = []
            for i, t in enumerate(targets):
                if isinstance(t, routing_groups.FallbackTarget):
                    fallbacks[f].append(_entry(t.kind, t.name))
                else:
                    unresolved.append(Problem(f"RoutingGroup/{row.id}", f"spec.{FALLBACKS[f]}[{i}]",
                                              f"the stored entry {t}", "fallback_unresolved"))
        if unresolved:
            raise Unplannable(unresolved)
        names = dict(ctx.db.query(LLModel.id, LLModel.name).filter(LLModel.tenant_id == ctx.tenant_id).all())
        tiers = [{"tier": t.tier, "modelRef": {"name": names.get(t.llm_model_id, t.llm_model_id)},
                  "position": t.position or 0} for t in routing_groups.tiers_of(ctx.db, ctx.tenant_id, row.id)]
        spec = self._normalized(row.id, request, fallbacks, tiers)
        return row.id, row.description, spec, []

    def dependents(self, ctx: Context, row: LLMRoutingGroup) -> List[Tuple[str, str]]:
        return ([("Model", m.name) for m in routing_groups.members(ctx.db, ctx.tenant_id, row.id)]
                + [("RoutingGroup", g.id) for g in routing_groups.fallback_referrers(ctx.db, ctx.tenant_id, row.id)])

    # -- writes ------------------------------------------------------------

    @staticmethod
    def _fallback_ids(ctx: Context, spec: Any) -> Optional[Dict[str, Optional[List[str]]]]:
        """The four fallback lists as the gateway reads them (ids), or None
        while one names a routing group or model this apply has not written
        yet (`after_writes` writes them then)."""
        from app.services.config_as_code.kinds import references

        out: Dict[str, Optional[List[str]]] = {}
        for f in routing_groups.FALLBACK_FIELDS:
            ids = []
            for entry in getattr(spec, f):
                kind, target, _ = entry.target
                if kind == "RoutingGroup":
                    found = routing_groups.find(ctx.db, ctx.tenant_id, target) is not None
                    resolved = target if found else None
                else:
                    resolved = ctx.created.get(("Model", target))
                    if resolved is None:
                        live = references.resolve_live(ctx, "Model", target)
                        resolved = live[0] if len(live) == 1 else None
                if resolved is None:
                    return None
                ids.append(resolved)
            out[f] = ids or None
        return out

    def _settings(self, name: str, description: Optional[str], spec: Any,
                  fallbacks: Optional[Dict[str, Optional[List[str]]]]) -> Dict[str, Any]:
        request = RoutingGroupCreate(id=name, name=spec.display_name or name, description=description,
                                     **_settings_of(spec), **(fallbacks or {}))
        data = request.model_dump(mode="json")
        if fallbacks is None:
            for f in routing_groups.FALLBACK_FIELDS:
                data.pop(f)
        return data

    def create(self, ctx: Context, name: str, description: Optional[str], spec: Any) -> LLMRoutingGroup:
        routing_groups.create(ctx.request, ctx.db, ctx.admin, ctx.admin_type, ctx.tenant_id,
                              self._settings(name, description, spec, self._fallback_ids(ctx, spec)),
                              ctx.audit, ctx.logger)
        return routing_groups.find(ctx.db, ctx.tenant_id, name)

    def update(self, ctx: Context, row: LLMRoutingGroup, name: str, description: Optional[str],
               spec: Any) -> LLMRoutingGroup:
        data = self._settings(name, description, spec, self._fallback_ids(ctx, spec))
        data.pop("id")
        # Every setting, as the document states it (a null clears it).
        body = RoutingGroupUpdate(**{k: v for k, v in data.items() if k in RoutingGroupUpdate.model_fields})
        sent = {k: getattr(body, k) for k in data if k in RoutingGroupUpdate.model_fields
                and k not in ROUTING_GROUP_UNAVAILABLE_FIELDS}
        if row.mode == sent.get("mode"):
            sent.pop("mode")
        routing_groups.update(ctx.request, ctx.db, ctx.admin, ctx.admin_type, ctx.tenant_id, row.id, sent,
                              ctx.audit, ctx.logger)
        return routing_groups.find(ctx.db, ctx.tenant_id, row.id)

    def after_writes(self, ctx: Context, written: List[Tuple[str, Any, Any]]) -> None:
        """The fallback lists left for later and the tier maps, once the
        apply's models (and its other groups) are written."""
        from app.services.config_as_code.kinds import references

        for name, spec, row in written:
            fallbacks = self._fallback_ids(ctx, spec)
            if fallbacks is None:
                raise HTTPException(422, f"{self.kind}/{name}: a fallback names a resource that does not exist")
            live = routing_groups.find(ctx.db, ctx.tenant_id, name)
            if any((getattr(live, f) or []) != (fallbacks[f] or []) for f in routing_groups.FALLBACK_FIELDS):
                routing_groups.update(ctx.request, ctx.db, ctx.admin, ctx.admin_type, ctx.tenant_id, name, fallbacks,
                                      ctx.audit, ctx.logger)
            wanted = [{"tier": t.tier.value, "position": t.position,
                       "llm_model_id": references.resolve_id(ctx, "Model", t.model_ref.name, f"spec.tiers[{i}].modelRef")}
                      for i, t in enumerate(spec.tiers)]
            live = [{"tier": t.tier, "position": t.position or 0, "llm_model_id": t.llm_model_id}
                    for t in routing_groups.tiers_of(ctx.db, ctx.tenant_id, name)]
            key = lambda t: (t["tier"], t["position"], t["llm_model_id"])  # noqa: E731
            if sorted(wanted, key=key) != sorted(live, key=key):
                routing_groups.replace_tiers(ctx.request, ctx.db, ctx.admin, ctx.admin_type, ctx.tenant_id, name,
                                             wanted, ctx.audit, ctx.logger)

    def delete(self, ctx: Context, row: LLMRoutingGroup) -> None:
        keep = {n for (k, n) in ctx.deleting if k == "RoutingGroup"}
        routing_groups.delete(ctx.request, ctx.db, ctx.admin, ctx.admin_type, ctx.tenant_id, row.id, ctx.audit,
                              ctx.logger, detach_members=False, keep=keep)

