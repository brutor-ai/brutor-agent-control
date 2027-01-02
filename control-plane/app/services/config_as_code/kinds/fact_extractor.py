# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The `FactExtractor` kind: the named values the core reads out of one
action's result for an AI System's run policies
(`/v1/admin/ai-systems/{id}/fact-extractors`).

    apiVersion: ai.brutor/config/v1
    kind: FactExtractor
    metadata: {name: order-status}
    spec:
      systemRef: {name: refund-agent}        # the AI System, by name
      action: mcp:crm/get_order              # exact; an MCP tool, a skill or an A2A agent
      phase: response                        # response | error
      facts:
        - {name: status, path: /status, type: string}
        - {name: amount, path: /total, type: number, sensitive: true}

The name is unique within the AI System (the engine knows the extractor as
`refund-agent/order-status`); one extractor per action and phase of a
system. Applied before `RunPolicy`, so a policy may read the facts an
extractor of the same apply declares. The checks are the admin API's
(`app/services/run_fact_extractors.py`), at plan time; writes go through
the same module. A fact extractor has no description.
"""

from __future__ import annotations

from typing import Any, Dict, List, Literal, Optional, Tuple

from fastapi import HTTPException
from pydantic import Field

from app.constants.run_policies import FACT_EXTRACTOR_NAME_PATTERN
from app.core.admin_user.permissions import Permission
from app.database.models.run_fact_extractor import RunFactExtractor
from app.services import run_fact_extractors as extractors
from app.services.config_as_code.kinds import scoped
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
from app.services.run_policy_grammar import FACT_TYPES

FactType = Literal[FACT_TYPES]  # type: ignore[valid-type]


class FactSpec(SpecModel):
    name: str = Field(..., pattern=r"^[a-z][a-z0-9_]{0,63}$", description="The fact's name, as rules read it")
    path: str = Field(..., min_length=1, max_length=256, description="A JSON Pointer into the result")
    type: FactType = Field(..., description="string, integer, number, boolean or timestamp")
    sensitive: bool = Field(False, description="Never shown in clear (records, tests, the console)")


class FactExtractorSpec(SpecModel):
    """A fact extractor of an AI System; `metadata.name` is its name in the system."""

    system_ref: NameRef = Field(..., description="The AI System, by name")
    action: str = Field(..., min_length=1, max_length=512,
                        description="The exact canonical action whose result is read: mcp:<server>/<tool>, "
                                    "skill:<name> or a2a:<card>")
    phase: Literal["response", "error"] = Field(..., description="The outcome read")
    facts: List[FactSpec] = Field(..., min_length=1, max_length=16, description="The facts read, 1 to 16")


def _stored(spec: FactExtractorSpec, name: str) -> Dict[str, Any]:
    """The extractor as the admin API takes it."""
    return {
        "name": name,
        "action": spec.action,
        "phase": spec.phase,
        "facts": [{"name": f.name, "path": f.path, "type": f.type, **({"sensitive": True} if f.sensitive else {})}
                  for f in spec.facts],
    }


def _spec_of(system: str, stored: Dict[str, Any]) -> Dict[str, Any]:
    return dump(FactExtractorSpec.model_validate({
        "systemRef": {"name": system},
        "action": stored["action"],
        "phase": stored["phase"],
        "facts": [{"name": f["name"], "path": f["path"], "type": f["type"], "sensitive": bool(f.get("sensitive"))}
                  for f in stored["facts"]],
    }))


class FactExtractorKind(KindHandler):
    kind = "FactExtractor"
    examples = ({
        "apiVersion": "ai.brutor/config/v1",
        "kind": "FactExtractor",
        "metadata": {"name": "kyc"},
        "spec": {
            "systemRef": {"name": "refund-agent"},
            "action": "mcp:crm/verify_identity",
            "phase": "response",
            "facts": [
                {"name": "verified", "path": "/verified", "type": "boolean"},
                {"name": "customer_id", "path": "/customer_id", "type": "string", "sensitive": True},
            ],
        },
    },)
    description = ("A fact extractor of an AI System: the values its run policies read from one action's result "
                   "(/v1/admin/ai-systems/{id}/fact-extractors)")
    spec_model = FactExtractorSpec
    references_to = ("AISystem",)
    permissions = KindPermissions(
        read=Permission.RUN_POLICY_READ.value,
        create=Permission.RUN_POLICY_MANAGE.value,
        update=Permission.RUN_POLICY_MANAGE.value,
        delete=Permission.RUN_POLICY_MANAGE.value,
    )

    # -- documents ---------------------------------------------------------

    def references(self, spec: FactExtractorSpec) -> List[Reference]:
        return [Reference("AISystem", spec.system_ref.name, "spec.systemRef")]

    natural_key = "{spec.systemRef.name}/{metadata.name}"

    def qualified_name(self, name: str, spec: FactExtractorSpec) -> str:
        import re

        if not re.fullmatch(FACT_EXTRACTOR_NAME_PATTERN, name):
            raise Unplannable([Problem(f"{self.kind}/{name}", "metadata.name", "a fact extractor's name is a slug: "
                                       "lower-case letters, digits and '-', at most 64")])
        return scoped.qualify(self.kind, spec.system_ref.name, name)

    def metadata_name(self, qualified: str) -> str:
        return scoped.split(qualified)[1]

    def cross_check(self, documents: List[Tuple[str, FactExtractorSpec]]) -> List[Problem]:
        """One extractor per action and phase of a system."""
        seen: Dict[Tuple[str, str, str], str] = {}
        out: List[Problem] = []
        for name, spec in documents:
            key = (spec.system_ref.name, spec.action, spec.phase)
            if key in seen:
                out.append(Problem(f"{self.kind}/{name}", "spec.action", f"{seen[key]} reads {spec.action} "
                                   f"({spec.phase}) of this AI System already", "fact_extractor_exists"))
            else:
                seen[key] = name
        return out

    def normalize(self, ctx: Context, name: str, description: Optional[str], spec: FactExtractorSpec) -> Dict[str, Any]:
        document = f"{self.kind}/{name}"
        system_name, own = scoped.split(name)
        problems = scoped.refuse_description(self.kind, name, description)
        system = scoped.find_system(ctx, system_name)
        # The admin API's checks: against the system's other live extractors
        # (one per action and phase; at most 32).
        others = []
        if system is not None:
            others = [{"action": r.action, "phase": r.phase}
                      for r in extractors.list_extractors(ctx.db, ctx.tenant_id, system.id) if r.name != own]
        extractors.require_in_plan(ctx.db, ctx.tenant_id, _stored(spec, own), reads=True, request=ctx.request,
                                   admin=ctx.admin, admin_type=ctx.admin_type)
        try:
            stored = extractors.validate_extractor(_stored(spec, own), others, extractors.registered_fact_sources())
        except RunPolicyRefusal as refusal:
            problems += scoped.problems_of(document, refusal, "spec")
        if problems:
            raise Unplannable(problems)
        return _spec_of(system_name, stored)

    def contribute(self, ctx: Context, name: str, normalized: Dict[str, Any]) -> None:
        """The system's extractors as the apply leaves them: its live ones,
        with this document's in place of the live one of its name."""
        system_name, own = scoped.split(name)
        key = ("extractors", system_name)
        if key not in ctx.planned:
            system = scoped.find_system(ctx, system_name)
            live = extractors.list_extractors(ctx.db, ctx.tenant_id, system.id) if system is not None else []
            ctx.planned[key] = {r.name: r.to_dict() for r in live}
        ctx.planned[key][own] = {"name": own, "action": normalized["action"], "phase": normalized["phase"],
                                 "facts": [{k: v for k, v in f.items() if k != "sensitive" or v}
                                           for f in normalized["facts"]]}

    # -- live state --------------------------------------------------------

    def _query(self, ctx: Context):
        return ctx.db.query(RunFactExtractor).filter(RunFactExtractor.tenant_id == ctx.tenant_id)

    def find_by_name(self, ctx: Context, name: str, lock: bool) -> Optional[RunFactExtractor]:
        system_name, own = scoped.split(name)
        system = scoped.find_system(ctx, system_name)
        if system is None:
            return None
        q = self._query(ctx).filter(RunFactExtractor.group_id == system.id, RunFactExtractor.name == own)
        return (q.with_for_update() if lock else q).first()

    def find_by_id(self, ctx: Context, resource_id: str, lock: bool) -> Optional[RunFactExtractor]:
        q = self._query(ctx).filter(RunFactExtractor.id == resource_id)
        return (q.with_for_update() if lock else q).first()

    def list_live(self, ctx: Context) -> List[RunFactExtractor]:
        names = scoped.system_names(ctx)
        rows = self._query(ctx).filter(RunFactExtractor.group_id.in_(list(names) or [""])).all()
        return sorted(rows, key=lambda r: (names.get(r.group_id, ""), r.name))

    def live_document(self, ctx: Context, row: RunFactExtractor) -> Tuple[str, Optional[str], Dict[str, Any], List[str]]:
        system = scoped.system_names(ctx).get(row.group_id, row.group_id)
        return f"{system}/{row.name}", None, _spec_of(system, row.to_dict()), []

    def dependents(self, ctx: Context, row: RunFactExtractor) -> List[Tuple[str, str]]:
        """The system's run policies that read the extractor's action."""
        from app.database.models.run_policy import RunPolicy
        from app.services.run_policies import is_named, referenced_patterns, rule_of

        system = scoped.system_names(ctx).get(row.group_id, row.group_id)
        policies = ctx.db.query(RunPolicy).filter(RunPolicy.tenant_id == ctx.tenant_id,
                                                  RunPolicy.group_id == row.group_id).all()
        return [("RunPolicy", f"{system}/{p.id}") for p in policies
                if is_named(referenced_patterns([rule_of(p)]), row.action)]

    def contract_systems(self, ctx: Context, name: str, spec: Optional[Dict[str, Any]], row: Any) -> List[str]:
        return [scoped.split(name)[0]]

    # -- writes ------------------------------------------------------------

    def _system(self, ctx: Context, name: str):
        system = scoped.find_system(ctx, scoped.split(name)[0])
        if system is None:
            raise HTTPException(422, f"spec.systemRef: AISystem {scoped.split(name)[0]!r} does not exist")
        return system

    def create(self, ctx: Context, name: str, description: Optional[str], spec: FactExtractorSpec) -> RunFactExtractor:
        system = self._system(ctx, name)
        return extractors.create(ctx.request, ctx.db, ctx.admin, ctx.admin_type, ctx.tenant_id, system,
                                 _stored(spec, scoped.split(name)[1]))

    def update(self, ctx: Context, row: RunFactExtractor, name: str, description: Optional[str],
               spec: FactExtractorSpec) -> RunFactExtractor:
        system = self._system(ctx, name)
        return extractors.update(ctx.request, ctx.db, ctx.admin, ctx.admin_type, ctx.tenant_id, system, row.id,
                                 _stored(spec, scoped.split(name)[1]))

    def delete(self, ctx: Context, row: RunFactExtractor) -> None:
        from app.database.models.resource_group import ResourceGroup

        system = ctx.db.query(ResourceGroup).filter(ResourceGroup.id == row.group_id).first()
        extractors.delete(ctx.request, ctx.db, ctx.admin, ctx.admin_type, ctx.tenant_id, system, row.id)
