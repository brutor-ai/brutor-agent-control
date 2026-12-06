# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The `SemanticPolicy` kind: a natural-language policy an LLM judge evaluates
(`/v1/admin/semantic-policies`).

    apiVersion: ai.brutor/config/v1
    kind: SemanticPolicy
    metadata: {name: no-pii-to-peers, description: ...}
    spec:
      constraintText: Agents may not send customer PII to external peers
      action: block            # block | warn
      mode: shadow             # shadow | enforce
      surfaces: [a2a_outbound] # omitted: every surface
      judgeModelRef: {name: judge-small}   # omitted: the tenant's default model
      enabled: true

The policy's resource groups are not part of it: a `ResourceGroup` document
binds its policies. Writes go through `app/services/semantic_policies.py`.
"""

from __future__ import annotations

from typing import Any, Dict, List, Literal, Optional, Tuple

from pydantic import Field, field_validator

from app.api.v1.models.admin.semantic_policy import SemanticPolicyCreateRequest, SemanticPolicyUpdateRequest
from app.core.admin_user.permissions import Permission
from app.database.models.semantic_policy import POLICY_SURFACES, SemanticPolicy
from app.services import semantic_policies
from app.services.config_as_code.kinds import references
from app.services.config_as_code.kinds.base import (
    Context,
    KindHandler,
    KindPermissions,
    NameRef,
    Reference,
    SpecModel,
    dump,
)

Surface = Literal[tuple(sorted(POLICY_SURFACES))]  # type: ignore[valid-type]


class SemanticPolicySpec(SpecModel):
    constraint_text: str = Field(..., min_length=1, description="The constraint the judge evaluates, in natural language")
    action: Literal["block", "warn"] = Field("block", description="What enforce mode does on a violation")
    mode: Literal["shadow", "enforce"] = Field("shadow", description="shadow records a would-block verdict; enforce acts")
    surfaces: Optional[List[Surface]] = Field(None, description="The surfaces it applies to; omitted: every surface")
    judge_model_ref: Optional[NameRef] = Field(None, description="The judge model (a Model); omitted: the tenant's default")
    enabled: bool = True

    @field_validator("surfaces")
    @classmethod
    def _surfaces(cls, v):
        # Stored as null when empty (every surface); listed in one order.
        return sorted(set(v)) if v else None


class SemanticPolicyKind(KindHandler):
    kind = "SemanticPolicy"
    examples = ({
        "apiVersion": "ai.brutor/config/v1",
        "kind": "SemanticPolicy",
        "metadata": {"name": "no-customer-pii-to-peers"},
        "spec": {
            "constraintText": "Never send a customer's personal data to another agent",
            "surfaces": ["a2a_outbound"],
            "mode": "shadow",
            "judgeModelRef": {"name": "support-chat"},
        },
    },)
    description = "A natural-language governance policy evaluated by an LLM judge (/v1/admin/semantic-policies)"
    spec_model = SemanticPolicySpec
    references_to = ("Model",)
    permissions = KindPermissions(
        read=Permission.SEMANTIC_POLICY_READ.value,
        create=Permission.SEMANTIC_POLICY_WRITE.value,
        update=Permission.SEMANTIC_POLICY_WRITE.value,
        delete=Permission.SEMANTIC_POLICY_WRITE.value,
    )

    def references(self, spec: SemanticPolicySpec) -> List[Reference]:
        if spec.judge_model_ref is None:
            return []
        return [Reference("Model", spec.judge_model_ref.name, "spec.judgeModelRef")]

    def normalize(self, ctx: Context, name: str, description: Optional[str], spec: SemanticPolicySpec) -> Dict[str, Any]:
        return dump(spec)

    def find_by_name(self, ctx: Context, name: str, lock: bool) -> Optional[SemanticPolicy]:
        q = ctx.db.query(SemanticPolicy).filter(SemanticPolicy.tenant_id == ctx.tenant_id, SemanticPolicy.name == name)
        return (q.with_for_update() if lock else q).first()

    def find_by_id(self, ctx: Context, resource_id: str, lock: bool) -> Optional[SemanticPolicy]:
        q = ctx.db.query(SemanticPolicy).filter(
            SemanticPolicy.tenant_id == ctx.tenant_id, SemanticPolicy.id == resource_id
        )
        return (q.with_for_update() if lock else q).first()

    def list_live(self, ctx: Context) -> List[SemanticPolicy]:
        return (
            ctx.db.query(SemanticPolicy)
            .filter(SemanticPolicy.tenant_id == ctx.tenant_id)
            .order_by(SemanticPolicy.name)
            .all()
        )

    def live_document(self, ctx: Context, row: SemanticPolicy) -> Tuple[str, Optional[str], Dict[str, Any], List[str]]:
        warnings: List[str] = []
        judge = None
        if row.judge_model_id:
            judge_name = references.name_of(ctx, "Model", row.judge_model_id)
            if judge_name is None:
                warnings.append(f"SemanticPolicy/{row.name}: its judge model {row.judge_model_id} no longer exists")
            else:
                judge = {"name": judge_name}
        spec = SemanticPolicySpec.model_validate({
            "constraintText": row.constraint_text,
            "action": row.action,
            "mode": row.mode,
            "surfaces": row.surfaces or None,
            "judgeModelRef": judge,
            "enabled": bool(row.enabled),
        })
        return row.name, row.description, dump(spec), warnings

    def dependents(self, ctx: Context, row: SemanticPolicy) -> List[Tuple[str, str]]:
        return [("ResourceGroup", g.name) for g in (row.groups or [])]

    def _fields(self, ctx: Context, name: str, description: Optional[str], spec: SemanticPolicySpec) -> Dict[str, Any]:
        judge = (
            references.resolve_id(ctx, "Model", spec.judge_model_ref.name, "spec.judgeModelRef")
            if spec.judge_model_ref is not None
            else None
        )
        return {
            "name": name,
            "description": description,
            "constraint_text": spec.constraint_text,
            "action": spec.action,
            "mode": spec.mode,
            "surfaces": spec.surfaces,
            "judge_model_id": judge,
            "enabled": spec.enabled,
        }

    def create(self, ctx: Context, name: str, description: Optional[str], spec: SemanticPolicySpec) -> SemanticPolicy:
        body = SemanticPolicyCreateRequest(**self._fields(ctx, name, description, spec))
        return semantic_policies.create(ctx.request, ctx.db, ctx.admin, ctx.admin_type, ctx.tenant_id, body, ctx.logger)

    def update(self, ctx: Context, row: SemanticPolicy, name: str, description: Optional[str],
               spec: SemanticPolicySpec) -> SemanticPolicy:
        # Every field set, groups left out: the document states the whole
        # policy and nothing of its bindings.
        body = SemanticPolicyUpdateRequest(**self._fields(ctx, name, description, spec))
        return semantic_policies.update(
            ctx.request, ctx.db, ctx.admin, ctx.admin_type, ctx.tenant_id, row, body, ctx.logger
        )

    def delete(self, ctx: Context, row: SemanticPolicy) -> None:
        semantic_policies.delete(ctx.request, ctx.db, ctx.admin, ctx.admin_type, ctx.tenant_id, row, ctx.logger)
