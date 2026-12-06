# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The `RunPolicy` kind: a rule over what happened earlier in the same run of
an AI System (`/v1/admin/ai-systems/{id}/run-policies`).

    apiVersion: ai.brutor/config/v1
    kind: RunPolicy
    metadata: {name: refund-needs-lookup}     # the policy's id: unique within its AI System
    spec:
      systemRef: {name: refund-agent}         # the AI System, by name
      enabled: true
      rule:                                   # the run-policy grammar in camelCase (no id), closed
        kind: requires
        appliesTo: {action: "mcp:payments/refund"}
        event: {action: "mcp:crm/get_order", phase: response}
        correlate: [{eventFact: order_id, actionArg: /order_id}]
        within: PT1H
        effect: deny
        mode: enforce

`metadata.name` is the policy's id (3 to 64 lower-case letters, digits and
'-'); the engine knows the policy as `refund-agent/refund-needs-lookup`.
The rule is a document of its own grammar, its member names in camelCase
like every member of a file (`appliesTo`, `freshUntil`, `actionArg`); its
values (a kind, an action, a fact, a pointer) are the admin API's, which
takes the same rule with the product's member names. `mode` defaults to
`audit`. The admin
API's save-time checks run at plan time, against the system's fact
extractors as the apply will leave them (a `FactExtractor` of the same
apply included): a rule that reads a fact no extractor declares, or that
the checks refuse, is refused before anything is written. The checks
against the world of an AI System the apply creates run at its write.
Writes go through `app/services/run_policy_writes.py`. A run policy has no
description.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from fastapi import HTTPException
from pydantic import Field, field_validator

from app.core.admin_user.permissions import Permission
from app.database.models.run_policy import RunPolicy
from app.services import run_policies as policies
from app.services import run_policy_writes as writes
from app.services import run_policy_schema
from app.services.config_as_code.kinds import closed, doc_case, scoped
from app.services.config_as_code.kinds.base import (
    Context,
    KindHandler,
    KindPermissions,
    NameRef,
    Problem,
    Reference,
    SpecModel,
    Unplannable,
    dump,
)
from app.services.run_policies import RunPolicyRefusal


RuleBlock = closed.block(
    run_policy_schema.Rule,
    "The rule in the run-policy grammar, its members in camelCase (`appliesTo`, `freshUntil`, `actionArg`), "
    "without `id`: `kind` (requires, forbids_after, "
    "at_most, sum_at_most, exclusive, once_per, consumes, confines) and its members, `effect`, `mode` (audit by "
    "default), `message`, `condition`, `during`",
    camel=True, nullable=False, code=policies.CODE_INVALID,
)


class RunPolicySpec(SpecModel):
    """A run policy of an AI System; `metadata.name` is its id in the system."""

    system_ref: NameRef = Field(..., description="The AI System, by name")
    enabled: bool = Field(True, description="A disabled policy is kept but never judged")
    rule: RuleBlock = Field(...)

    @field_validator("rule", mode="before")
    @classmethod
    def _no_id(cls, value: Any) -> Any:
        if not isinstance(value, dict):
            return value
        if "id" in value:
            raise ValueError("the policy's id is metadata.name, not a member of the rule")
        if "enabled" in value:
            raise ValueError("`enabled` is spec.enabled, not a member of the rule")
        return value


class RunPolicyKind(KindHandler):
    kind = "RunPolicy"
    examples = ({
        "apiVersion": "ai.brutor/config/v1",
        "kind": "RunPolicy",
        "metadata": {"name": "refund-after-kyc"},
        "spec": {
            "systemRef": {"name": "refund-agent"},
            "rule": {
                "kind": "requires",
                "appliesTo": {"action": "mcp:crm/issue_refund"},
                "event": {"action": "mcp:crm/verify_identity", "phase": "response",
                          "where": {"fact": "verified", "eq": True}},
                "correlate": {"eventFact": "customer_id", "actionArg": "/customer_id"},
                "within": "PT30M",
                "effect": "deny",
            },
        },
    },)
    description = ("A run policy of an AI System: a rule over what happened earlier in the same run "
                   "(/v1/admin/ai-systems/{id}/run-policies)")
    spec_model = RunPolicySpec
    references_to = ("AISystem",)
    permissions = KindPermissions(
        read=Permission.RUN_POLICY_READ.value,
        create=Permission.RUN_POLICY_MANAGE.value,
        update=Permission.RUN_POLICY_MANAGE.value,
        delete=Permission.RUN_POLICY_MANAGE.value,
    )

    # -- documents ---------------------------------------------------------

    def references(self, spec: RunPolicySpec) -> List[Reference]:
        return [Reference("AISystem", spec.system_ref.name, "spec.systemRef")]

    natural_key = "{spec.systemRef.name}/{metadata.name}"

    def qualified_name(self, name: str, spec: RunPolicySpec) -> str:
        import re

        from app.constants.run_policies import RUN_POLICY_ID_PATTERN

        if not re.fullmatch(RUN_POLICY_ID_PATTERN, name):
            raise Unplannable([Problem(f"{self.kind}/{name}", "metadata.name", "a run policy's name is its id: 3 to "
                                       "64 lower-case letters, digits and '-'")])
        return scoped.qualify(self.kind, spec.system_ref.name, name)

    def metadata_name(self, qualified: str) -> str:
        return scoped.split(qualified)[1]

    def normalize(self, ctx: Context, name: str, description: Optional[str], spec: RunPolicySpec) -> Dict[str, Any]:
        document = f"{self.kind}/{name}"
        system_name, own = scoped.split(name)
        problems = scoped.refuse_description(self.kind, name, description)
        system = scoped.find_system(ctx, system_name)
        planned_extractors = ctx.planned.get(("extractors", system_name))
        rule = {"id": own, **doc_case.to_product(spec.rule)}
        try:
            valid = policies.check_rule(
                ctx.db, ctx.tenant_id, system.id if system is not None else None, rule, enabled=spec.enabled,
                extractors=list(planned_extractors.values()) if planned_extractors is not None else None,
            )["rule"]
        except RunPolicyRefusal as refusal:
            problems += scoped.problems_of(document, refusal, "spec.rule", rename=doc_case.camel)
            valid = None
        if problems:
            raise Unplannable(problems)
        return self._spec(system_name, valid, spec.enabled)

    @staticmethod
    def _spec(system: str, rule: Dict[str, Any], enabled: bool) -> Dict[str, Any]:
        return dump(RunPolicySpec.model_validate({
            "systemRef": {"name": system},
            "enabled": bool(enabled),
            "rule": doc_case.to_file({k: v for k, v in rule.items() if k != "id"}),
        }))

    # -- live state --------------------------------------------------------

    def _query(self, ctx: Context):
        return ctx.db.query(RunPolicy).filter(RunPolicy.tenant_id == ctx.tenant_id)

    def resource_id(self, row: RunPolicy) -> str:
        # A policy's id is unique within its system only.
        return f"{row.group_id}/{row.id}"

    def find_by_name(self, ctx: Context, name: str, lock: bool) -> Optional[RunPolicy]:
        system_name, own = scoped.split(name)
        system = scoped.find_system(ctx, system_name)
        if system is None:
            return None
        q = self._query(ctx).filter(RunPolicy.group_id == system.id, RunPolicy.id == own)
        return (q.with_for_update() if lock else q).first()

    def find_by_id(self, ctx: Context, resource_id: str, lock: bool) -> Optional[RunPolicy]:
        system_id, _, own = resource_id.partition("/")
        q = self._query(ctx).filter(RunPolicy.group_id == system_id, RunPolicy.id == own)
        return (q.with_for_update() if lock else q).first()

    def list_live(self, ctx: Context) -> List[RunPolicy]:
        names = scoped.system_names(ctx)
        rows = self._query(ctx).filter(RunPolicy.group_id.in_(list(names) or [""])).all()
        return sorted(rows, key=lambda r: (names.get(r.group_id, ""), r.id))

    def live_document(self, ctx: Context, row: RunPolicy) -> Tuple[str, Optional[str], Dict[str, Any], List[str]]:
        system = scoped.system_names(ctx).get(row.group_id, row.group_id)
        return f"{system}/{row.id}", None, self._spec(system, policies.rule_of(row), bool(row.enabled)), []

    def contract_systems(self, ctx: Context, name: str, spec: Optional[Dict[str, Any]], row: Any) -> List[str]:
        return [scoped.split(name)[0]]

    # -- writes ------------------------------------------------------------

    def _system(self, ctx: Context, name: str):
        system = scoped.find_system(ctx, scoped.split(name)[0])
        if system is None:
            raise HTTPException(422, f"spec.systemRef: AISystem {scoped.split(name)[0]!r} does not exist")
        return system

    def create(self, ctx: Context, name: str, description: Optional[str], spec: RunPolicySpec) -> RunPolicy:
        system = self._system(ctx, name)
        rule = {"id": scoped.split(name)[1], **doc_case.to_product(spec.rule)}
        return writes.create(ctx.request, ctx.db, ctx.admin, ctx.admin_type, ctx.tenant_id, system, rule,
                             spec.enabled, ctx.logger)

    def update(self, ctx: Context, row: RunPolicy, name: str, description: Optional[str],
               spec: RunPolicySpec) -> RunPolicy:
        system = self._system(ctx, name)
        rule = {"id": row.id, **doc_case.to_product(spec.rule)}
        return writes.update(ctx.request, ctx.db, ctx.admin, ctx.admin_type, ctx.tenant_id, system, row.id, rule,
                             spec.enabled)

    def delete(self, ctx: Context, row: RunPolicy) -> None:
        from app.database.models.resource_group import ResourceGroup

        system = ctx.db.query(ResourceGroup).filter(ResourceGroup.id == row.group_id).first()
        writes.delete(ctx.request, ctx.db, ctx.admin, ctx.admin_type, ctx.tenant_id, system, row.id)
