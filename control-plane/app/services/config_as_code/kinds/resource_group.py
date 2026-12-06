# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The `ResourceGroup` kind: a resource group of the tenant that is not an AI
System (`/v1/admin/resource-groups`).

    apiVersion: ai.brutor/config/v1
    kind: ResourceGroup
    metadata: {name: lending, description: The lending business unit}
    spec:
      groupType: business_unit
      parentRef: {name: retail}
      owner: lending-platform@example.com
      models:
        - modelRef: {name: gpt-main}
          limits: {budget: {monthlyLimitUsd: 200}}
      mcpServers:
        - serverRef: {name: crm}
          capabilities:
            - {type: tool, name: delete_customer, access: disabled}
      guardrailRefs: [{name: pii-strict}]
      limits:
        llm: {budget: {monthlyLimitUsd: 400, hardStop: true}}
      governance:
        mcp: {defaultToolAccess: approval_required}

The name is the group's natural key, unique in the tenant whatever the
group's type. The parts are described in `groups.py`. The product's system
groups (the Default group) are not documents; a document may name one as
its parent. Writes go through `app/services/resource_groups.py`.
"""

from __future__ import annotations

from typing import Any, Dict, List, Literal, Optional, Tuple

from fastapi import HTTPException
from pydantic import Field, ValidationError, create_model

from app.core import validation_errors

from app.api.v1.models.admin.resource_group import ResourceGroupCreate, ResourceGroupType, ResourceGroupUpdate
from app.database.models.resource_group import ResourceGroup
from app.services.config_as_code.kinds import groups, references
from app.services.config_as_code.kinds.base import Context, Problem, Unplannable, dump

GroupTypeName = Literal[tuple(t.value for t in ResourceGroupType if t != ResourceGroupType.AI_SYSTEM)]  # type: ignore[valid-type]

ResourceGroupSpec = create_model(
    "ResourceGroupSpec",
    __base__=groups.GroupSpecModel,
    __doc__="A resource group of the tenant (not an AI System); `metadata.name` is its name.",
    group_type=(GroupTypeName, Field("custom", description="The group's type")),
    lifecycle_stage=(Optional[Literal["proposed", "approved", "active", "deprecated", "retired"]],
                     Field(None, description="A lifecycle stage, as documentation (an AI System's is gated)")),
    **groups.COMMON_FIELDS,
)


def parent_id(ctx: Context, spec: Any, *, planning: bool = False) -> Optional[str]:
    """The id of the parent a document names: one created earlier in this
    apply, or the live one. At plan time a parent the plan creates has none
    yet (None)."""
    if spec.parent_ref is None:
        return None
    created = ctx.created.get((spec.parent_ref.kind, spec.parent_ref.name))
    if created is not None:
        return created
    row = ctx.db.query(ResourceGroup).filter(ResourceGroup.tenant_id == ctx.tenant_id,
                                             ResourceGroup.name == spec.parent_ref.name).first()
    if row is None:
        if planning:
            return None
        raise HTTPException(422, f"spec.parentRef: {spec.parent_ref.name!r} does not exist")
    return row.id


def check_request(document: str, model: Any, sent: Dict[str, Any], check: Any, problems: List[Problem]) -> Any:
    """`check(model(**sent))` (an admin API request and its save-time
    check), its refusals as problems: a validation error's where and what,
    never the value (`validation_errors.problems`)."""
    try:
        return check(model(**sent))
    except ValidationError as e:
        problems += groups._found(document, validation_errors.problems(e, sent, model))
    except HTTPException as e:
        problems += groups._problems(document, e)
    return None


#: The group's columns its PATCH writes from a document (beside the attributes).
PATCHED = ("name", "description", "parent_group_id", "llm_global_limits", "mcp_global_limits",
           "a2a_global_limits", "a2a_global_governance")


def patch_fields(ctx: Context, spec: Any, desired: Dict[str, Any], name: str, description: Optional[str],
                 document: str, problems: List[Problem], *, planning: bool = False) -> Dict[str, Any]:
    """The fields of the group's PATCH a document states (every one: a null
    clears), in the product's form."""
    return {
        "name": name,
        "description": description,
        "parent_group_id": parent_id(ctx, spec, planning=planning),
        **{a: getattr(spec, a) for a in groups.ATTRIBUTES},
        "llm_global_limits": groups.to_product("limits", "llm", desired["limits"].get("llm"), document, problems),
        "mcp_global_limits": groups.to_product("limits", "mcp", desired["limits"].get("mcp"), document, problems),
        "a2a_global_limits": groups.to_product("limits", "a2a", desired["limits"].get("a2a"), document, problems),
        "a2a_global_governance": groups.to_product("governance", "a2a", desired["governance"].get("a2a"),
                                                   document, problems),
    }


def changed_fields(row: ResourceGroup, fields: Dict[str, Any]) -> Dict[str, Any]:
    """The fields whose value differs from the row's."""
    out = {}
    for key, value in fields.items():
        current = getattr(row, key, None)
        current = current.value if hasattr(current, "value") else current
        if current != value:
            out[key] = value
    return out


def check_write(ctx: Context, own: Optional[ResourceGroup], create: Dict[str, Any], fields: Dict[str, Any],
                document: str, problems: List[Problem]) -> None:
    """The admin API's save-time checks of the create or of the update a
    document makes, writing nothing: a create's (`check_create`), or the
    update run as a dry run (`check_update`)."""
    from app.services import resource_groups as rg

    if own is None:
        check_request(document, ResourceGroupCreate, create,
                      lambda request: rg.check_create(ctx.db, ctx.tenant_id, request), problems)
        return
    changed = changed_fields(own, fields)
    if changed:
        check_request(document, ResourceGroupUpdate, changed,
                      lambda request: rg.check_update(ctx.db, ctx.tenant_id, own, request, admin=ctx.admin), problems)


class ResourceGroupKind(groups.GroupKind):
    kind = "ResourceGroup"
    examples = ({
        "apiVersion": "ai.brutor/config/v1",
        "kind": "ResourceGroup",
        "metadata": {"name": "payments"},
        "spec": {
            "groupType": "business_unit",
            "displayName": "Payments",
            "owner": "payments-platform@example.com",
            "models": [{"modelRef": {"name": "support-chat"}}],
            "routingGroups": [{"routingGroupRef": {"name": "support-pool"}, "portalVisible": True}],
            "mcpServers": [{"serverRef": {"name": "crm"}}],
            "agentCards": [{"agentCardRef": {"name": "refund-agent"}}],
            "skills": [{"skillRef": {"name": "refund-check"}}],
            "guardrailRefs": [{"name": "pii-strict"}],
            "argumentPolicyRefs": [{"name": "no-sql-writes"}],
            "semanticPolicyRefs": [{"name": "no-customer-pii-to-peers"}],
        },
    },)
    description = ("A resource group: its place in the hierarchy, its bindings (models, routing groups, MCP and "
                   "virtual servers, agent cards, policies), "
                   "its limits and budgets and its governance (/v1/admin/resource-groups)")
    spec_model = ResourceGroupSpec
    references_to = ("ResourceGroup", "Model", "RoutingGroup", "MCPServer", "VirtualServer", "Guardrail",
                     "ArgumentPolicy", "SemanticPolicy", "Skill", "AgentCard")
    ai_system = False

    def normalize(self, ctx: Context, name: str, description: Optional[str], spec: Any) -> Dict[str, Any]:
        document = f"{self.kind}/{name}"
        problems: List[Problem] = []
        out = self.check_common(ctx, name, spec, problems)
        out["groupType"] = spec.group_type
        out["lifecycleStage"] = spec.lifecycle_stage
        if problems:
            raise Unplannable(problems)
        normalized = dump(ResourceGroupSpec.model_validate(out))
        # The admin API's own checks of the create or the update (the name's
        # grammar, the parent, a move under the group's own descendants).
        fields = patch_fields(ctx, spec, normalized, name, description, document, problems, planning=True)
        fields.update(group_type=spec.group_type, lifecycle_stage=spec.lifecycle_stage)
        if spec.parent_ref is not None and fields["parent_group_id"] is None:
            fields.pop("parent_group_id")  # created by this apply: checked when it is
        check_write(ctx, self.find_by_name(ctx, name, False), {
            k: v for k, v in fields.items() if k not in ("a2a_global_limits", "a2a_global_governance")},
            fields, document, problems)
        if problems:
            raise Unplannable(problems)
        return normalized

    def live_document(self, ctx: Context, row: ResourceGroup) -> Tuple[str, Optional[str], Dict[str, Any], List[str]]:
        warnings: List[str] = []
        out = self.live_common(ctx, row, warnings)
        out["groupType"] = row.group_type.value if row.group_type is not None else "custom"
        out["lifecycleStage"] = row.lifecycle_stage
        try:
            spec = dump(ResourceGroupSpec.model_validate(out))
        except ValidationError as e:
            raise Unplannable(groups._found(f"{self.kind}/{row.name}",
                                            validation_errors.problems(e, out, ResourceGroupSpec))) from None
        return row.name, row.description, spec, warnings

    # -- writes ------------------------------------------------------------

    def create(self, ctx: Context, name: str, description: Optional[str], spec: Any) -> ResourceGroup:
        from app.services import resource_groups as rg

        document = f"{self.kind}/{name}"
        desired = self.normalize(ctx, name, description, spec)
        problems: List[Problem] = []
        fields = patch_fields(ctx, spec, desired, name, description, document, problems)
        fields.pop("a2a_global_limits")
        fields.pop("a2a_global_governance")
        if problems:
            raise Unplannable(problems)
        row = rg.create(ctx.request, ctx.db, ctx.admin, ctx.admin_type, ctx.tenant_id, ResourceGroupCreate(
            group_type=spec.group_type, lifecycle_stage=spec.lifecycle_stage, **fields), ctx.audit, ctx.logger)
        self._write(ctx, row, name, description, spec, desired, after_create=True)
        return row

    def update(self, ctx: Context, row: ResourceGroup, name: str, description: Optional[str], spec: Any) -> ResourceGroup:
        desired = self.normalize(ctx, name, description, spec)
        self._write(ctx, row, name, description, spec, desired, after_create=False)
        return row

    def _write(self, ctx: Context, row: ResourceGroup, name: str, description: Optional[str], spec: Any,
               desired: Dict[str, Any], after_create: bool) -> None:
        from app.services import resource_groups as rg

        document = f"{self.kind}/{name}"
        problems: List[Problem] = []
        live = self.live_document(ctx, row)[2]
        fields = patch_fields(ctx, spec, desired, name, description, document, problems)
        fields["group_type"] = spec.group_type
        fields["lifecycle_stage"] = spec.lifecycle_stage
        if problems:
            raise Unplannable(problems)
        changed = changed_fields(row, fields)
        if changed:
            rg.update(ctx.request, ctx.db, ctx.admin, ctx.admin_type, ctx.tenant_id, row,
                      ResourceGroupUpdate(**changed), ctx.audit, ctx.logger)
        self.write_common(ctx, row, spec, desired, live)

    def delete(self, ctx: Context, row: ResourceGroup) -> None:
        from app.services import resource_groups as rg

        rg.delete(ctx.request, ctx.db, ctx.admin, ctx.admin_type, ctx.tenant_id, row, ctx.audit, ctx.logger)


__all__ = ["ResourceGroupKind", "ResourceGroupSpec", "references"]
