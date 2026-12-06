# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The `AISystem` kind: an AI System of the tenant, a resource group of type
`ai_system` (`/v1/admin/resource-groups`, `/v1/admin/ai-systems/{id}/...`).

    apiVersion: ai.brutor/config/v1
    kind: AISystem
    metadata: {name: refund-agent, description: Refunds within policy}
    spec:
      systemKind: agent
      parentRef: {name: payments}
      owner: payments-oncall@example.com
      models: [{modelRef: {name: gpt-main}}]
      mcpServers: [{serverRef: {name: crm}}]
      skills: [{skillRef: {name: refund-check}, governance: {executionMode: approval_required}}]
      guardrailRefs: [{name: pii-strict}]
      limits: {llm: {budget: {monthlyLimitUsd: 400, hardStop: true}}}
      envelope: {max_cost_per_run_usd: 2.5}           # PUT .../envelope: terms as the product names them
      outcomes:                                       # PUT .../outcomes
        - {id: refunded, label: Refunded, countsTowardBaseline: true}
      dataScope: {mode: enforce, keys: [...], rules: [...]}   # PUT .../data-scope
      runContinuity: required_for_protected                    # PUT .../run-continuity
      skillActivation: {mode: optional, ttlSecs: 1800}         # PUT .../skill-activation
      liveness: {mode: continuous, expectedMinRuns: 1}         # PUT .../liveness
      intendedClientSystems: [{name: front-desk}]              # AI Systems that may call it

The parts it shares with a `ResourceGroup` are in `groups.py`. Its own:
the AI-System attributes of the group (`systemKind`, the accepted callers,
the run timeouts, the basis-health and declared-skill switches) and the
declared parts of its contract: the operating envelope, the outcome
catalogue (omitted: the starter catalogue a new AI System gets), the data
scope (omitted: `off`; a rule or an unscoped entry on an MCP tool names
the server by its name, `<server name>/<tool>`, resolved to the server's id
when the apply writes and written back as the name by an export:
`kinds/mcp_names.py`), run continuity and skill activation; and its
liveness expectation (omitted: the default of its kind). The contract
itself is generated, never declared: an apply with `mint_contracts` mints a
draft for each AI System whose resolved configuration it changed
(follow-up `contract_mint`); approval and promotion stay with people. The
lifecycle stage is not part of the document: it is gated on evidence and
moved by the lifecycle endpoint (a new AI System starts `proposed`); an AI
System the product refuses to delete (one in production) refuses the
apply. Accepted callers may name each other: they are written after every
AI System of the apply exists.
"""

from __future__ import annotations

from typing import Annotated, Any, Dict, List, Literal, Optional, Tuple

from fastapi import HTTPException
from pydantic import AfterValidator, Field, ValidationError, WithJsonSchema, create_model

from app.core import validation_errors

from app.api.v1.models.admin.resource_group import ResourceGroupCreate, ResourceGroupUpdate, SystemKind
from app.database.models.resource_group import (
    RUN_CONTINUITY_LEVELS,
    SKILL_ACTIVATION_LEVELS,
    SKILL_ACTIVATION_TTL_DEFAULT_SECS,
    SKILL_ACTIVATION_TTL_MAX_SECS,
    SKILL_ACTIVATION_TTL_MIN_SECS,
    ResourceGroup,
)
from app.database.models import ai_system_data_scope as scope_records
from app.services import ai_system_data_scope as scope_models
from app.services import ai_system_envelope as envelope_terms
from app.services import ai_system_outcome_catalogue as catalogue_models
from app.services.config_as_code.kinds import closed, doc_case, groups, mcp_names, scoped
from app.services.config_as_code.kinds.base import (
    Context,
    NameRef,
    Problem,
    Reference,
    Unplannable,
    camel_path,
    dump,
)
from app.services.config_as_code.kinds.resource_group import changed_fields, check_write, patch_fields

SystemKindName = Literal[tuple(k.value for k in SystemKind)]  # type: ignore[valid-type]


class SkillActivation(groups.GroupSpecModel):
    mode: Literal[SKILL_ACTIVATION_LEVELS] = Field(  # type: ignore[valid-type]
        "optional", description="required: every skill call presents its activation handle (needs runContinuity required)",
    )
    ttl_secs: int = Field(SKILL_ACTIVATION_TTL_DEFAULT_SECS, ge=SKILL_ACTIVATION_TTL_MIN_SECS,
                          le=SKILL_ACTIVATION_TTL_MAX_SECS, description="The sliding lifetime of an activation")


class Liveness(groups.GroupSpecModel):
    """How often the AI System is expected to run (`PUT .../liveness`)."""

    mode: Optional[Literal["continuous", "scheduled", "sporadic", "on_demand"]] = Field(
        None, description="omitted: the default of the system's kind (an agent is continuous, an assistant on demand)")
    expected_min_runs: int = Field(1, ge=1, le=1_000_000, description="Runs expected in a window")
    window_seconds: int = Field(3600, ge=60, le=2_592_000, description="The window")
    grace_seconds: int = Field(300, ge=0, le=604_800, description="Grace after the window")
    enabled: bool = Field(True, description="Whether the expectation is judged")
    max_quiet_processed_seconds: Optional[int] = Field(
        None, ge=60, le=31_622_400, description="The longest the system may go without a processed run; omitted: not checked")


def _is_surface(name: str) -> bool:
    return name.startswith(scope_records.SURFACES)


#: Why a document's name of an MCP tool cannot be read. Names no value.
_DOC_TOOL = ("a data-scope rule or unscoped tool on an MCP tool names its server by its name: <server name>/<tool>, "
             "the tool a name (no '/', '*', '?', ':' or space)")
#: A document's tool: a surface name as the product takes it, or an MCP
#: tool as `<server name>/<tool>` (the server a name, never a pattern).
DOC_TOOL_PATTERN = r"^((skill|a2a|model):.+|[^/*?\x00-\x1f\x7f]+/[^/*?:\s]+)$"


def _doc_tool(value: str) -> str:
    """A tool as a document names it ([`DOC_TOOL_PATTERN`]): checked by the
    product's rule on its stored form, its server's name in a stand-in's
    place."""
    if not value:
        raise ValueError("a tool is named")
    if _is_surface(value) or ("/" not in value and ":" in value):
        return scope_models._tool(value)
    if mcp_names.problem(value, any_server=False, what="") or scope_records.name_problem(
            mcp_names.stand_in(value, {})):
        raise ValueError(_DOC_TOOL)
    return value


DocTool = Annotated[str, AfterValidator(_doc_tool),
                    WithJsonSchema({"type": "string", "minLength": 1, "pattern": DOC_TOOL_PATTERN})]


class DocDataScopeRule(scope_models.DataScopeRule):
    """Which argument of a tool names a record of a key; an MCP tool named
    by its server's name."""

    tool: DocTool = Field(..., description="The tool: an MCP tool as <server name>/<tool>, or skill:<name>, "
                                           "a2a:<card> or model:<function>")


class DataScope(groups.GroupSpecModel):
    mode: Literal["off", "audit", "enforce"] = Field("off", description="off, audit (record) or enforce (refuse)")
    on_unbound: Literal["deny", "allow"] = "deny"
    keys: List[scope_models.DataScopeKey] = Field(default_factory=list, description="The kinds of record the scope names")
    rules: List[DocDataScopeRule] = Field(default_factory=list,
                                          description="Which argument of a tool names a record of a key")
    unscoped_tools: List[DocTool] = Field(default_factory=list, description="Tools outside the scope: an MCP tool as "
                                          "<server name>/<tool>, or skill:<name>, a2a:<card> or model:<function>")


def _scope_mcp_names(scope: Dict[str, Any], change) -> Dict[str, Any]:
    """`scope` (the product's names) with every MCP tool it names passed
    through `change(name, where)`: the rules' tools, the unscoped entries."""
    def one(name: str, where: str) -> str:
        return name if not isinstance(name, str) or _is_surface(name) else change(name, where)

    out = dict(scope)
    out["rules"] = [{**r, "tool": one(r.get("tool"), f"spec.dataScope.rules[{i}].tool")}
                    for i, r in enumerate(scope.get("rules") or [])]
    out["unscoped_tools"] = [one(t, f"spec.dataScope.unscopedTools[{i}]")
                             for i, t in enumerate(scope.get("unscoped_tools") or [])]
    return out


EnvelopeBlock = closed.vocabulary_block(
    envelope_terms.term_problems, envelope_terms.config_envelope_schema(),
    "The operating envelope: {term: bound}, terms as the product names them (an outcome's term as "
    "`<term>:<outcome>[.<variant>]`)", code="envelope_invalid",
)
OutcomesBlock = closed.block(
    catalogue_models.Catalogue, "The outcome catalogue, in camelCase; omitted: the starter catalogue", camel=True,
    code="outcomes_invalid",
)

AISystemSpec = create_model(
    "AISystemSpec",
    __base__=groups.GroupSpecModel,
    __doc__="An AI System of the tenant; `metadata.name` is its name.",
    system_kind=(SystemKindName, Field("agent", description="The kind of AI System")),
    intended_client_labels=(List[str], Field(default_factory=list,
                                             description="client_label strings of non-system callers it is meant for")),
    intended_client_systems=(List[NameRef], Field(default_factory=list,
                                                  description="The AI Systems that may call it, by name")),
    enforce_accepted_callers=(bool, Field(False, description="Refuse an A2A caller system not accepted")),
    delegate_basis_health=(bool, Field(False, description="Count its outcome-basis deviations in its health")),
    enforce_declared_skills=(bool, Field(False, description="Refuse a skill version the contract does not declare")),
    run_idle_timeout_seconds=(Optional[int], Field(None, ge=5, le=86400,
                                                   description="Idle seconds before a run is abandoned; omitted: 24 h")),
    a2a_pending_timeout_seconds=(Optional[int], Field(None, ge=60, le=86400,
                                                      description="Seconds an A2A step waits for its task; omitted: 1 h")),
    envelope=(EnvelopeBlock, Field(None)),
    outcomes=(OutcomesBlock, Field(None)),
    data_scope=(DataScope, Field(default_factory=DataScope, description="The data scope; omitted: off")),
    run_continuity=(Literal[RUN_CONTINUITY_LEVELS], Field(  # type: ignore[valid-type]
        "optional", description="How strictly a step proves it belongs to its run")),
    skill_activation=(SkillActivation, Field(default_factory=SkillActivation, description="Skill activation handles")),
    liveness=(Liveness, Field(default_factory=Liveness, description="The liveness expectation")),
    **groups.COMMON_FIELDS,
)

#: The AI-System attributes the group's PATCH carries.
SYSTEM_ATTRIBUTES = ("system_kind", "intended_client_labels", "enforce_accepted_callers", "delegate_basis_health",
                     "enforce_declared_skills", "run_idle_timeout_seconds", "a2a_pending_timeout_seconds")


def _starter() -> Optional[List[Dict[str, Any]]]:
    from app.constants.outcomes import starter_catalogue
    from app.services import ai_system_outcome_catalogue as catalogue

    return catalogue.validate_catalogue(starter_catalogue())


class AISystemKind(groups.GroupKind):
    kind = "AISystem"
    examples = ({
        "apiVersion": "ai.brutor/config/v1",
        "kind": "AISystem",
        "metadata": {"name": "refund-agent"},
        "spec": {
            "systemKind": "agent",
            "parentRef": {"name": "payments"},
            "owner": "payments-platform@example.com",
            "intendedUse": "Decides refunds of up to 500 EUR from the customer's order history",
            "models": [{"modelRef": {"name": "support-chat"}}],
            "mcpServers": [{"serverRef": {"name": "crm"}}],
            "limits": {"llm": {"budget": {"monthlyLimitUsd": 400, "hardStop": True}}},
            "outcomes": [{"id": "refunded", "label": "Refunded", "countsTowardBaseline": True}],
        },
    },)
    description = ("An AI System: a group of type ai_system with its bindings, limits and budgets, identity policy "
                   "and the declared parts of its contract: envelope, outcomes, data scope, run continuity "
                   "(/v1/admin/ai-systems)")
    spec_model = AISystemSpec
    references_to = ("ResourceGroup", "AISystem", "Model", "RoutingGroup", "MCPServer", "VirtualServer", "Guardrail",
                     "ArgumentPolicy", "SemanticPolicy", "Skill", "AgentCard")
    ai_system = True

    def references(self, spec: Any) -> List[Reference]:
        out = super().references(spec)
        out += [Reference("AISystem", r.name, f"spec.intendedClientSystems[{i}]")
                for i, r in enumerate(spec.intended_client_systems)]
        for i, r in enumerate(spec.data_scope.rules):
            if not _is_surface(r.tool):
                out += mcp_names.reference(r.tool, f"spec.dataScope.rules[{i}].tool")
        for i, t in enumerate(spec.data_scope.unscoped_tools):
            if not _is_surface(t):
                out += mcp_names.reference(t, f"spec.dataScope.unscopedTools[{i}]")
        return out

    def qualified_name(self, name: str, spec: Any) -> str:
        if "/" in name:
            raise Unplannable([Problem(f"{self.kind}/{name}", "metadata.name", "an AI System's name has no '/'")])
        return name

    # -- the document ------------------------------------------------------

    def normalize(self, ctx: Context, name: str, description: Optional[str], spec: Any) -> Dict[str, Any]:
        from app.services import ai_system_data_scope as data_scope
        from app.services import ai_system_envelope as envelope
        from app.services import ai_system_outcome_catalogue as catalogue
        from app.services import run_continuity

        document = f"{self.kind}/{name}"
        problems: List[Problem] = []
        out = self.check_common(ctx, name, spec, problems)
        for a in SYSTEM_ATTRIBUTES:
            out[doc_case.camel(a)] = getattr(spec, a)
        out["intendedClientSystems"] = sorted(({"name": r.name} for r in spec.intended_client_systems),
                                              key=lambda r: r["name"])
        if any(r.name == name for r in spec.intended_client_systems):
            problems.append(Problem(document, "spec.intendedClientSystems", "an AI System does not accept itself "
                                    "as a caller"))
        # The declared parts of the contract, as their endpoints check them.
        try:
            out["envelope"] = envelope.validate_envelope(spec.envelope)
        except envelope.EnvelopeValidationError as e:
            problems.append(Problem(document, "spec.envelope", str(e), "envelope_invalid"))
        outcomes = (doc_case.to_product(spec.outcomes, document=document, path="spec.outcomes", problems=problems)
                    if spec.outcomes is not None else None)
        try:
            stored = catalogue.validate_catalogue(outcomes) if spec.outcomes is not None else _starter()
            out["outcomes"] = doc_case.to_file(stored) if stored else None
        except catalogue.CatalogueValidationError as e:
            problems += [Problem(document, camel_path(err.get("loc") or ["outcomes"]), str(err.get("msg") or err),
                                 "outcomes_invalid") for err in (e.errors or [])]
        scope = doc_case.to_product(dump(spec.data_scope), document=document, path="spec.dataScope",
                                    problems=problems)
        try:
            # The product's checks on the stored form: each MCP server's name
            # in a stand-in id's place, put back after.
            names: Dict[str, str] = {}
            config, _ = data_scope.check_data_scope(
                _scope_mcp_names(scope, lambda n, _: mcp_names.stand_in(n, names)))
            ids = {v: k for k, v in names.items()}
            config = _scope_mcp_names(
                config, lambda n, _: f"{ids[n.split('/', 1)[0]]}/{n.split('/', 1)[1]}")
            out["dataScope"] = self._scope_file(config)
        except HTTPException as e:
            problems += groups._problems(document, e, "spec.dataScope")
        out["runContinuity"] = spec.run_continuity
        out["skillActivation"] = dump(spec.skill_activation)
        from app.services.liveness_learning import default_mode_for

        out["liveness"] = {**dump(spec.liveness), "mode": spec.liveness.mode or default_mode_for(spec.system_kind)}
        for check in (lambda: run_continuity.check_run_continuity(spec.run_continuity, spec.skill_activation.mode),
                      lambda: run_continuity.check_skill_activation(spec.skill_activation.mode, spec.run_continuity)):
            try:
                check()
            except HTTPException as e:
                problems += groups._problems(document, e, "spec.runContinuity")
        if problems:
            raise Unplannable(problems)
        normalized = dump(AISystemSpec.model_validate(out))
        # The admin API's own checks of the create or the update.
        fields = patch_fields(ctx, spec, normalized, name, description, document, problems, planning=True)
        fields.update({a: getattr(spec, a) for a in SYSTEM_ATTRIBUTES})
        fields["intended_client_labels"] = spec.intended_client_labels or None
        if spec.parent_ref is not None and fields["parent_group_id"] is None:
            fields.pop("parent_group_id")
        create_only = ("a2a_global_limits", "a2a_global_governance", "delegate_basis_health",
                       "enforce_declared_skills", "run_idle_timeout_seconds", "a2a_pending_timeout_seconds")
        check_write(ctx, self.find_by_name(ctx, name, False), {
            "group_type": "ai_system", **{k: v for k, v in fields.items() if k not in create_only}},
            fields, document, problems)
        if problems:
            raise Unplannable(problems)
        return normalized

    def contribute(self, ctx: Context, name: str, normalized: Dict[str, Any]) -> None:
        """The group as the apply writes it, and the outcome catalogue a run
        policy of this system is checked against."""
        super().contribute(ctx, name, normalized)
        outcomes = normalized.get("outcomes")
        ctx.planned[("outcomes", name)] = doc_case.to_product(outcomes) if outcomes else None

    @staticmethod
    def _scope_product(config: Optional[Dict[str, Any]]) -> Dict[str, Any]:
        base = {"mode": "off", "on_unbound": "deny", "keys": [], "rules": [], "unscoped_tools": []}
        if config:
            base.update({k: config.get(k, base[k]) for k in base})
        return base

    def _scope_file(self, config: Optional[Dict[str, Any]]) -> Dict[str, Any]:
        return doc_case.to_file(self._scope_product(config))

    def live_document(self, ctx: Context, row: ResourceGroup) -> Tuple[str, Optional[str], Dict[str, Any], List[str]]:
        from app.services import ai_system_data_scope as data_scope

        warnings: List[str] = []
        out = self.live_common(ctx, row, warnings)
        out["systemKind"] = row.system_kind or "agent"
        out["intendedClientLabels"] = list(row.intended_client_labels or [])
        names = scoped.system_names(ctx)
        out["intendedClientSystems"] = sorted(({"name": names[i]} for i in (row.intended_client_systems or [])
                                               if i in names), key=lambda r: r["name"])
        for a in ("enforce_accepted_callers", "delegate_basis_health", "enforce_declared_skills"):
            out[doc_case.camel(a)] = bool(getattr(row, a))
        out["runIdleTimeoutSeconds"] = row.run_idle_timeout_seconds
        out["a2aPendingTimeoutSeconds"] = row.a2a_pending_timeout_seconds
        out["envelope"] = row.operating_envelope or None
        out["outcomes"] = doc_case.to_file(row.declared_outcomes) if row.declared_outcomes else None
        scope = data_scope.scope_row(ctx.db, ctx.tenant_id, row.id)
        stored = None if scope is None else {
            "mode": scope.mode, "on_unbound": scope.on_unbound, "keys": scope.keys or [], "rules": scope.rules or [],
            "unscoped_tools": scope.unscoped_tools or []}
        if stored is not None:
            servers = mcp_names.server_names(ctx, [r.get("tool") for r in stored["rules"]] + stored["unscoped_tools"])
            stored = _scope_mcp_names(stored, lambda n, where: mcp_names.to_document(
                n, servers, f"AISystem/{row.name}: {where}", warnings))
        out["dataScope"] = self._scope_file(stored)
        out["runContinuity"] = row.run_continuity or "optional"
        out["skillActivation"] = {"mode": row.skill_activation or "optional",
                                  "ttlSecs": row.skill_activation_ttl_secs or SKILL_ACTIVATION_TTL_DEFAULT_SECS}
        from app.services import ai_system_liveness_expectation as liveness

        out["liveness"] = doc_case.to_file(liveness.settings_of(liveness.get_or_default(ctx.db, ctx.tenant_id, row)))
        try:
            spec = dump(AISystemSpec.model_validate(out))
        except ValidationError as e:
            raise Unplannable(groups._found(f"{self.kind}/{row.name}",
                                            validation_errors.problems(e, out, AISystemSpec))) from None
        return row.name, row.description, spec, warnings

    def contract_systems(self, ctx: Context, name: str, spec: Optional[Dict[str, Any]], row: Any) -> List[str]:
        return [name]

    def followups(self, resource: Any) -> List[str]:
        return ["proxy_cache_invalidation"]

    # -- writes ------------------------------------------------------------

    def create(self, ctx: Context, name: str, description: Optional[str], spec: Any) -> ResourceGroup:
        from app.services import resource_groups as rg

        document = f"{self.kind}/{name}"
        desired = self.normalize(ctx, name, description, spec)
        problems: List[Problem] = []
        fields = patch_fields(ctx, spec, desired, name, description, document, problems)
        if problems:
            raise Unplannable(problems)
        fields.pop("a2a_global_limits")
        fields.pop("a2a_global_governance")
        # The accepted callers come after every AI System of the apply exists.
        row = rg.create(ctx.request, ctx.db, ctx.admin, ctx.admin_type, ctx.tenant_id, ResourceGroupCreate(
            group_type="ai_system", system_kind=spec.system_kind, lifecycle_stage="proposed",
            intended_client_labels=spec.intended_client_labels or None,
            enforce_accepted_callers=spec.enforce_accepted_callers, **fields), ctx.audit, ctx.logger)
        self._write(ctx, row, name, description, spec, desired)
        return row

    def update(self, ctx: Context, row: ResourceGroup, name: str, description: Optional[str], spec: Any) -> ResourceGroup:
        self._write(ctx, row, name, description, spec, self.normalize(ctx, name, description, spec))
        return row

    def _write(self, ctx: Context, row: ResourceGroup, name: str, description: Optional[str], spec: Any,
               desired: Dict[str, Any]) -> None:
        from app.services import ai_system_data_scope as data_scope
        from app.services import ai_system_envelope as envelope
        from app.services import ai_system_outcome_catalogue as catalogue
        from app.services import resource_groups as rg
        from app.services import run_continuity

        document = f"{self.kind}/{name}"
        problems: List[Problem] = []
        live = self.live_document(ctx, row)[2]
        fields = patch_fields(ctx, spec, desired, name, description, document, problems)
        if problems:
            raise Unplannable(problems)
        fields.update({a: getattr(spec, a) for a in SYSTEM_ATTRIBUTES})
        fields["intended_client_labels"] = spec.intended_client_labels or None
        changed = changed_fields(row, fields)
        if changed:
            rg.update(ctx.request, ctx.db, ctx.admin, ctx.admin_type, ctx.tenant_id, row,
                      ResourceGroupUpdate(**changed), ctx.audit, ctx.logger)
        args = (ctx.request, ctx.db, ctx.admin, ctx.admin_type, ctx.tenant_id, row)
        if desired["envelope"] != live["envelope"]:
            envelope.put_envelope(*args, desired["envelope"], ctx.logger)
        if desired["outcomes"] != live["outcomes"]:
            catalogue.put_outcomes(*args, doc_case.to_product(desired["outcomes"]) if desired["outcomes"] else None,
                                   ctx.logger)
        if desired["dataScope"] != live["dataScope"]:
            data_scope.put_data_scope(ctx.request, ctx.db, ctx.admin, ctx.admin_type, ctx.tenant_id, row.id,
                                      _scope_mcp_names(doc_case.to_product(desired["dataScope"]),
                                                       lambda n, where: mcp_names.to_stored(ctx, n, where)),
                                      ctx.logger)
        # Run continuity and skill activation hold each other: the one that
        # loosens the pair goes first.
        steps = []
        if desired["runContinuity"] != live["runContinuity"]:
            steps.append(("continuity", lambda: run_continuity.put_run_continuity(
                *args, desired["runContinuity"], ctx.logger)))
        if desired["skillActivation"] != live["skillActivation"]:
            steps.append(("activation", lambda: run_continuity.put_skill_activation(
                *args, desired["skillActivation"]["mode"], desired["skillActivation"]["ttlSecs"], ctx.logger)))
        if desired["skillActivation"]["mode"] == "required":
            steps.sort(key=lambda s: s[0] != "continuity")
        else:
            steps.sort(key=lambda s: s[0] != "activation")
        for _, step in steps:
            step()
        if desired["liveness"] != live["liveness"]:
            from app.services import ai_system_liveness_expectation as liveness

            liveness.put_liveness(*args, doc_case.to_product(desired["liveness"]), ctx.logger)
        self.write_common(ctx, row, spec, desired, live)

    def after_writes(self, ctx: Context, written: List[Tuple[str, Any, Any]]) -> None:
        """The accepted callers of each AI System written, now that every AI
        System of the apply exists."""
        from app.services import resource_groups as rg

        for name, spec, row in written:
            ids = sorted(self._system_id(ctx, r.name) for r in spec.intended_client_systems)
            if sorted(row.intended_client_systems or []) != ids:
                rg.update(ctx.request, ctx.db, ctx.admin, ctx.admin_type, ctx.tenant_id, row,
                          ResourceGroupUpdate(intended_client_systems=ids or None), ctx.audit, ctx.logger)

    def _system_id(self, ctx: Context, name: str) -> str:
        system = scoped.find_system(ctx, name)
        if system is None:
            raise HTTPException(422, f"spec.intendedClientSystems: AISystem {name!r} does not exist")
        return system.id

    def delete(self, ctx: Context, row: ResourceGroup) -> None:
        from app.services import resource_groups as rg

        rg.delete(ctx.request, ctx.db, ctx.admin, ctx.admin_type, ctx.tenant_id, row, ctx.audit, ctx.logger)

    # -- the contract follow-up --------------------------------------------

    def run_followup(self, ctx: Context, followup: Any) -> Any:
        """`contract_mint`, after the commit, in a transaction of its own,
        through the contract service the mint endpoint uses."""
        if followup.kind != "contract_mint":
            return super().run_followup(ctx, followup)
        from app.services import ai_system_contract_service as contracts

        system = scoped.find_system(ctx, followup.resource.name)
        if system is None:
            return followup.model_copy(update={"state": "skipped", "detail": "the AI System no longer exists"})
        try:
            contract, created = contracts.mint_contract(ctx.request, ctx.db, ctx.admin, ctx.admin_type,
                                                        ctx.tenant_id, system)
            ctx.db.commit()
        except Exception as e:  # noqa: BLE001 - reported, the apply's commit stands
            ctx.db.rollback()
            code = getattr(e, "code", None) or type(e).__name__
            detail = getattr(e, "detail", None)
            message = detail.get("message") if isinstance(detail, dict) else (detail or str(e))
            return followup.model_copy(update={"state": "failed", "code": str(code), "detail": str(message)[:500],
                                               "resource": followup.resource.model_copy(
                                                   update={"resource_id": system.id})})
        resource = followup.resource.model_copy(update={"resource_id": system.id})
        if not created:
            return followup.model_copy(update={
                "state": "skipped", "resource": resource,
                "detail": f"the resolved configuration is that of version {contract.version}: nothing to mint"})
        return followup.model_copy(update={
            "state": "done", "resource": resource,
            "detail": f"draft version {contract.version} minted ({contract.id}); approval and promotion are a "
                      "person's, through the contract endpoints"})


__all__ = ["AISystemKind", "AISystemSpec"]
