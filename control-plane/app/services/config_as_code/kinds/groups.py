# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
What a `ResourceGroup` and an `AISystem` share: a group of the tenant
(`/v1/admin/resource-groups`; an AI System is a group of type `ai_system`),
its place in the hierarchy, its attributes, its bindings and its limits and
governance.

The parts, as a document writes them:

* the attributes of the admin API's group, camelCase (`displayName`,
  `owner`, `euAiActRiskTier`, ...), and `parentRef` (a group by name; an AI
  System's parent may be an AI System: `{name, kind: AISystem}`);
* `models`: the bound models, by name, each with its `portalVisible`, its
  per-model `limits` and its per-model `governance`;
* `routingGroups`: the bound routing groups, by name, each with its
  `portalVisible`, `limits` and `governance` (those of the binding of the
  routing group's virtual model); the members a routing group brings are
  bound as derived rows the server keeps (`app/services/routing_group_bindings.py`),
  which are not part of the document;
* `mcpServers`: the bound MCP servers (`serverRef`) and virtual servers
  (`virtualServerRef`), by name, exactly one per entry, each through one of
  its server configurations (`config`, by name; omitted, the default
  configuration, or its only one), with its per-server `limits` and its
  `capabilities` filters (the full set; none means every capability as the
  group's MCP governance says);
* `agentCards`: the bound A2A agent cards, by name (the one writer of the
  group's card bindings);
* `skills`: the per-skill `limits` and `governance` of skills assigned to the
  group, by name (the assignment of a skill's versions is the skill's);
* `guardrailRefs`, `argumentPolicyRefs`, `semanticPolicyRefs`: the bound
  policies, by name (written through the policy's own endpoint, with its
  permission);
* `limits` and `governance`: the group's `llm`, `mcp`, `skill`, `a2a` and
  `media` documents (budgets are the `llm` limits' `budget`: one writer per
  field), member names camelCase, identifiers (a tool's name, a media mode)
  as the product names them;
* `identityPolicy`: the group's explicit identity policy, or none.

A binding the product made for a feature (`auto_bound` models: a semantic
policy's judge, a cache's embedding model) and a member a routing group
brings are not part of the document and are left as they are. The
checks are the admin API's, at plan time; writes go through
`app/services/resource_groups.py` and the endpoints' other services. The
semantics of several groups (allow-wins capability filters, restrictive
merge of limits and governance down the hierarchy) are the product's and
unchanged: a document states one group's own settings.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, FrozenSet, List, Literal, Optional, Set, Tuple

from fastapi import HTTPException
from pydantic import ConfigDict, Field, ValidationError, model_validator

from app.core import validation_errors
from sqlalchemy import select

from app.api.v1.models.admin import governance_documents as gov_docs
from app.api.v1.models.admin import limits_documents
from app.api.v1.models.admin.identity_policy import IdentityPolicyModel
from app.api.v1.models.admin.mcp_limits_document import McpLimitsDocument
from app.core.admin_user.permissions import Permission
from app.database.models.agent_skill import AgentSkill, resource_group_agent_skills
from app.database.models.resource_group import (
    GroupType,
    ResourceGroup,
    resource_group_llm_governance,
    resource_group_llm_models,
    resource_group_mcp_capabilities,
    resource_group_server_configs,
)
from app.database.models.server_config import ServerConfig
from app.database.tenant_rows import of_tenant
from app.services.config_as_code.kinds import closed, doc_case, references
from app.services.config_as_code.kinds.base import (
    Context,
    KindHandler,
    KindPermissions,
    NameRef,
    Problem,
    Reference,
    SpecModel,
    camel_path,
    dump,
    spec_from_request,
)

# ── Document parts ──────────────────────────────────────────────────────────


class GroupSpecModel(SpecModel):
    """A part of a group's spec. Its camelCase is the documents' own
    (`doc_case.camel`): `a2a` stays `a2a`, `a2a_pending_timeout_seconds` is
    `a2aPendingTimeoutSeconds`."""

    model_config = ConfigDict(alias_generator=doc_case.camel, populate_by_name=False, extra="forbid",
                              validate_default=True)


#: Members whose keys are identifiers, never renamed (`per_tool`: tool names).
VERBATIM: FrozenSet[str] = frozenset({"per_tool"})


LlmLimitsDoc = closed.block(limits_documents.LlmLimitsDocument, "LLM limits: `budget` (dailyLimitUsd, monthlyLimitUsd, "
                            "the warning percentages), `tokens`, `requests`, `throughput` (maxRequestsPerMinute, "
                            "maxRequestsPerHour, maxRequestsPerDay, the token and dollar rates a minute, their "
                            "bursts, cooldownSeconds), `concurrency`",
                            camel=True)
McpLimitsDoc = closed.block(McpLimitsDocument, "MCP limits: execution, data, frequency, perTool (keyed by tool name)",
                            camel=True, verbatim=("per_tool",))
SkillLimitsDoc = closed.block(limits_documents.SkillLimitsDocument, "Skill limits: `execution`", camel=True)
A2ALimitsDoc = closed.block(limits_documents.A2ALimitsDocument,
                            "A2A limits: invocations (dailyLimit, monthlyLimit, the warning percentages, hardStop), "
                            "frequency (maxCallsPerMinute, maxCallsPerHour, maxCallsPerDay, burstLimit, "
                            "cooldownSeconds), chain (maxDelegationDepth)", camel=True)
MediaLimitsDoc = closed.block(limits_documents.MediaGlobalLimitsDocument,
                              "Media limits keyed by the media mode (audio_speech, audio_transcription, "
                              "image_generation, video_generation), each the mode's limits: dailyRequests, "
                              "monthlyRequests, dailyBudgetUsd, monthlyBudgetUsd, the mode's units a day and a month "
                              "(dailyCharacters, dailyAudioSeconds, dailyImages, dailyVideoSeconds and their monthly "
                              "ones) and the warning percentages",
                              camel=True, top_verbatim=True)
_EFFECTIVE = "Effective: the minimum of these and the group's"
ModelLimitsDoc = closed.block(limits_documents.LlmLimitsDocument, f"The model's own LLM limits. {_EFFECTIVE}",
                              camel=True)
ServerLimitsDoc = closed.block(McpLimitsDocument, f"The server's own MCP limits. {_EFFECTIVE}", camel=True,
                               verbatim=("per_tool",))
SkillItemLimitsDoc = closed.block(limits_documents.SkillLimitsDocument, f"The skill's own limits. {_EFFECTIVE}",
                                  camel=True)
LlmGovernanceDoc = closed.block(gov_docs.LlmGovernanceDocument, "LLM governance: temperature, contextWindow, "
                                "toolUse, systemPrompt", camel=True)
McpGovernanceDoc = closed.block(gov_docs.McpGovernanceDocument, "MCP governance: the default accesses and "
                                "approvalTimeoutSeconds", camel=True)
SkillGovernanceDoc = closed.block(gov_docs.SkillGovernanceDocument, "Skill governance", camel=True)
A2AGovernanceDoc = closed.block(gov_docs.A2AGovernanceDocument, "A2A governance: capability, data, remote",
                                camel=True)
MediaGovernanceDoc = closed.block(gov_docs.MediaGovernanceDocument,
                                  "Media governance keyed by the media mode (audio_speech, audio_transcription, "
                                  "image_generation, video_generation, embedding), each the mode's: allow-lists "
                                  "(voiceWhitelist, sizeWhitelist, languageAllowlist, dimWhitelist, ...), ceilings "
                                  "(maxInputCharacters, maxN, maxPromptCharacters, maxDurationSeconds, maxBatchSize, "
                                  "...) and speedMin/speedMax, requireImageInput", camel=True, top_verbatim=True)

#: The media documents are keyed by mode at their top.
_TOP_VERBATIM = {("limits", "media"), ("governance", "media")}


class GroupRef(GroupSpecModel):
    """A group by name; an AI System's parent may be an AI System."""

    name: str = Field(..., min_length=1, max_length=255)
    kind: Literal["ResourceGroup", "AISystem"] = Field("ResourceGroup", description="The parent's kind")


class ModelBinding(GroupSpecModel):
    model_ref: NameRef = Field(..., description="The Model, by name")
    portal_visible: bool = Field(True, description="Shown in the end-user portal's model picker (access is not changed)")
    limits: ModelLimitsDoc = None
    governance: LlmGovernanceDoc = None


class RoutingGroupBinding(GroupSpecModel):
    """A routing group the group binds: the binding of its virtual model.
    Its members are bound through it (derived, not part of the document)."""

    routing_group_ref: NameRef = Field(..., description="The RoutingGroup, by name")
    portal_visible: bool = Field(True, description="Shown in the end-user portal's model picker (access is not changed)")
    limits: ModelLimitsDoc = None
    governance: LlmGovernanceDoc = None


class AgentCardBinding(GroupSpecModel):
    """An A2A agent card the group may call."""

    agent_card_ref: NameRef = Field(..., description="The AgentCard, by name")


class CapabilityFilter(GroupSpecModel):
    type: Literal["tool", "resource", "prompt", "resource_template"] = Field(..., description="The capability's type")
    name: str = Field(..., min_length=1, max_length=500, description="A tool's or prompt's name, a resource's URI")
    access: Literal["enabled", "approval_required", "disabled"] = "enabled"
    approval_timeout_seconds: Optional[int] = Field(None, ge=1, le=604800)


class MCPServerBinding(GroupSpecModel):
    """An MCP server or a virtual server, through one of its server
    configurations: exactly one of `serverRef` and `virtualServerRef`."""

    server_ref: Optional[NameRef] = Field(None, description="The MCPServer, by name; or `virtualServerRef`")
    virtual_server_ref: Optional[NameRef] = Field(
        None, description="A virtual server, by name (unique in the tenant); or `serverRef`")
    config: Optional[str] = Field(
        None, min_length=1, max_length=255,
        description="The server configuration bound, by name; omitted: the server's default configuration, or its only one",
    )
    limits: ServerLimitsDoc = None
    capabilities: List[CapabilityFilter] = Field(
        default_factory=list, description="The capability filters of the binding, all of them; none: no filter",
    )

    @model_validator(mode="after")
    def _one_target(self) -> "MCPServerBinding":
        if (self.server_ref is None) == (self.virtual_server_ref is None):
            raise ValueError("an MCP server binding names exactly one of serverRef and virtualServerRef")
        return self

    @property
    def target(self) -> Tuple[str, str]:
        """`(kind, name)`: an MCPServer or a VirtualServer."""
        if self.server_ref is not None:
            return "MCPServer", self.server_ref.name
        return "VirtualServer", self.virtual_server_ref.name  # type: ignore[union-attr]


def _target_of(entry: Dict[str, Any]) -> Tuple[str, str]:
    """`(kind, name)` of a normalized MCP binding."""
    if entry.get("serverRef"):
        return "MCPServer", entry["serverRef"]["name"]
    return "VirtualServer", entry["virtualServerRef"]["name"]


def _mcp_key(entry: Dict[str, Any]) -> Tuple[str, str, str]:
    kind, name = _target_of(entry)
    return kind, name, entry.get("config") or ""


def _binding_of(key: Tuple[str, str, str]) -> "MCPServerBinding":
    kind, name, config = key
    ref = "serverRef" if kind == "MCPServer" else "virtualServerRef"
    return MCPServerBinding.model_validate({ref: {"name": name}, "config": config or None})


class SkillSettings(GroupSpecModel):
    """A skill assigned to the group: the assignment of its versions, the
    group's pin, and the limits and governance of the assignment."""

    skill_ref: NameRef = Field(..., description="The skill, by name")
    versions: Optional[List[str]] = Field(
        None, max_length=500,
        description="The versions assigned to the group; omitted: every version of the skill, those an apply "
                    "imports included",
    )
    pin: Optional[str] = Field(
        None, max_length=64,
        description="The version the group (and the groups under it) reach by the name, before any active "
                    "version: a published version among the assigned ones; omitted: no pin",
    )
    limits: SkillItemLimitsDoc = None
    governance: SkillGovernanceDoc = None


class GroupLimits(GroupSpecModel):
    llm: LlmLimitsDoc = None
    mcp: McpLimitsDoc = None
    skill: SkillLimitsDoc = None
    a2a: A2ALimitsDoc = None
    media: MediaLimitsDoc = None


class GroupGovernance(GroupSpecModel):
    llm: LlmGovernanceDoc = None
    mcp: McpGovernanceDoc = None
    skill: SkillGovernanceDoc = None
    a2a: A2AGovernanceDoc = None
    media: MediaGovernanceDoc = None


IdentityPolicySpec = spec_from_request(
    "IdentityPolicySpec", IdentityPolicyModel, exclude=(),
    doc="The group's explicit identity policy (all its members); omitted: none, the group inherits",
)

#: The attributes both kinds have, as `(annotation, Field)`.
COMMON_FIELDS: Dict[str, Any] = {
    "display_name": (Optional[str], Field(None, max_length=255, description="The name shown in the console")),
    "parent_ref": (Optional[GroupRef], Field(None, description="The parent group, by name; omitted: a top-level group")),
    "inherit_resources": (bool, Field(True, description="Inherit resources and limits from the parent groups")),
    "icon": (Optional[str], Field(None, description="An icon name")),
    "color": (Optional[str], Field(None, description="A colour")),
    "is_active": (bool, Field(True, description="Whether the group is active")),
    "owner": (Optional[str], Field(None, max_length=255, description="The accountable owner")),
    "intended_use": (Optional[str], Field(None, description="The intended use")),
    "autonomy_level": (Optional[Literal["autonomous", "approval_required", "restricted", "suspended"]],
                       Field(None, description="How much the group may do without a human (resolved min-wins)")),
    "eu_ai_act_risk_tier": (Optional[Literal["minimal", "limited", "high", "unacceptable"]],
                            Field(None, description="EU AI Act risk classification")),
    "eu_ai_act_role": (Optional[str], Field(None, max_length=40, description="EU AI Act regulated role")),
    "phi_resource": (bool, Field(False, description="HIPAA PHI scope")),
    "sensitive_data": (bool, Field(False, description="Sensitive-data scope (privileged-read rule)")),
    "identity_policy": (Optional[IdentityPolicySpec], Field(None, description="The explicit identity policy")),
    "models": (List[ModelBinding], Field(default_factory=list, description="The bound models")),
    "routing_groups": (List[RoutingGroupBinding], Field(
        default_factory=list, description="The bound routing groups (their members are bound through them)")),
    "mcp_servers": (List[MCPServerBinding], Field(default_factory=list,
                                                  description="The bound MCP servers and virtual servers")),
    "agent_cards": (List[AgentCardBinding], Field(default_factory=list, description="The bound A2A agent cards")),
    "skills": (List[SkillSettings], Field(default_factory=list,
                                          description="The skills assigned to the group, their pins, limits and "
                                                      "governance")),
    "guardrail_refs": (List[NameRef], Field(default_factory=list, description="The bound Guardrails, by name")),
    "argument_policy_refs": (List[NameRef], Field(default_factory=list,
                                                  description="The bound ArgumentPolicies, by name")),
    "semantic_policy_refs": (List[NameRef], Field(default_factory=list,
                                                  description="The bound SemanticPolicies, by name")),
    "limits": (GroupLimits, Field(default_factory=GroupLimits, description="The group's limits (budgets included)")),
    "governance": (GroupGovernance, Field(default_factory=GroupGovernance, description="The group's governance")),
}

#: The group's own JSON columns of each part.
LIMIT_COLUMNS = {"llm": "llm_global_limits", "mcp": "mcp_global_limits", "skill": "skill_global_limits",
                 "a2a": "a2a_global_limits", "media": "media_global_limits"}
GOVERNANCE_COLUMNS = {"llm": "llm_global_governance", "mcp": "mcp_global_governance",
                      "skill": "skill_global_governance", "a2a": "a2a_global_governance",
                      "media": "media_global_governance"}
#: The columns the identity policy's floor reads of each group of a chain
#: (`identity_policy.resolve_chain`).
_IDENTITY_COLUMNS = ("identity_policy", "eu_ai_act_risk_tier", "lifecycle_stage", "system_kind")
#: The columns a group's inheritance checks read (`_Placement`).
_PLACEMENT_COLUMNS = (*LIMIT_COLUMNS.values(), *GOVERNANCE_COLUMNS.values(), *_IDENTITY_COLUMNS)
#: The attributes a document states, by spec field (the column of the same name).
ATTRIBUTES = ("display_name", "inherit_resources", "icon", "color", "is_active", "owner", "intended_use",
              "autonomy_level", "eu_ai_act_risk_tier", "eu_ai_act_role", "phi_resource", "sensitive_data")


def to_product(part: str, key: str, value: Any, document: str, problems: List[Problem]) -> Any:
    if value is None:
        return None
    return doc_case.to_product(value, VERBATIM, top_verbatim=(part, key) in _TOP_VERBATIM, document=document,
                               path=f"spec.{part}.{key}", problems=problems)


def to_file(part: str, key: str, value: Any) -> Any:
    if not value:
        return None
    return doc_case.to_file(value, VERBATIM, top_verbatim=(part, key) in _TOP_VERBATIM)


def item_to_product(value: Any, document: str, path: str, problems: List[Problem]) -> Any:
    return None if value is None else doc_case.to_product(value, VERBATIM, document=document, path=path,
                                                          problems=problems)


def item_to_file(value: Any) -> Any:
    return doc_case.to_file(value, VERBATIM) if value else None


def _found(document: str, found: List[Dict[str, Any]], root: str = "spec") -> List[Problem]:
    """The problems of a validation error, as `validation_errors.problems`
    answered them (where and what, never the value), located under `root`."""
    return [Problem(document, camel_path(e["loc"]).replace("spec", root, 1),
                    e["msg"].removeprefix("Value error, ")) for e in found]


def _problems(document: str, error: Exception, root: str = "spec") -> List[Problem]:
    """The problems of a refusal (an HTTPException, a Refusal, a ValueError)."""
    detail = getattr(error, "detail", error)
    if isinstance(detail, dict):
        return [Problem(document, root, str(detail.get("message") or detail), str(detail.get("code") or "invalid"))]
    return [Problem(document, root, str(detail))]


# ── Skills assigned to a group ──────────────────────────────────────────────


def _canon(value: Any) -> str:
    import json

    return json.dumps(value, sort_keys=True, default=str)


def _version_key(version: str) -> Tuple[Tuple[int, int, int], str]:
    from app.services.agent_skill_versions import semver_key

    return semver_key(version), version


def _assignments(db: Any, group: ResourceGroup) -> Dict[str, List[Tuple[AgentSkill, Any]]]:
    """The group's skill assignments by name: (version, assignment row),
    lowest version first."""
    out: Dict[str, List[Tuple[AgentSkill, Any]]] = {}
    for r in db.execute(select(resource_group_agent_skills).where(
            resource_group_agent_skills.c.resource_group_id == group.id)):
        skill = of_tenant(db, AgentSkill, group.tenant_id, r.agent_skill_id)
        if skill is not None:
            out.setdefault(skill.name, []).append((skill, r))
    for rows in out.values():
        rows.sort(key=lambda p: _version_key(p[0].version))
    return out


def _skill_versions(ctx: Context, name: str) -> Dict[str, Any]:
    """The versions of a skill as the apply leaves them by the time it
    writes the groups (Skill documents come first): every version, the
    published ones, and those whose publication waits on admission."""
    planned = ctx.planned.get(("skill", name))
    if planned is not None:
        return planned
    from app.constants.agent_skill import SkillStatus
    from app.services import agent_skill_admin

    rows = agent_skill_admin.versions_of(ctx.db, ctx.tenant_id, name)
    return {"versions": sorted((r.version for r in rows), key=_version_key),
            "published": {r.version for r in rows if r.status == SkillStatus.PUBLISHED},
            "pending": set()}


# ── A group's place as an apply leaves it ──────────────────────────────────


class _Placement:
    """A plan's view of the groups when the apply writes group `name`: the
    groups whose documents come before it in the apply as their documents
    state them (`Context.planned`, filled in the apply's order), the others
    as they are. Views are transient groups (never in the session) with the
    columns the inheritance checks read (limits, governance and what the
    identity policy's floor reads); `filters` answers the capability
    filters a group of the chain holds when the apply writes this one."""

    _DEPTH = 64

    def __init__(self, ctx: Context, name: str) -> None:
        self.ctx = ctx
        self.name = name
        order = ctx.planned.get(("groups", "order"), [])
        cut = order.index(name) if name in order else len(order)
        self.before = {n: ctx.planned[("group", n)] for n in order[:cut]}

    def _copy(self, record: Dict[str, Any], parent: Optional[ResourceGroup]) -> ResourceGroup:
        group = ResourceGroup(id=record["id"], tenant_id=self.ctx.tenant_id, name=record["name"],
                              group_type=record["group_type"], is_active=record["is_active"], **record["columns"])
        group.parent_group = parent
        return group

    def _live(self, name: str) -> Optional[ResourceGroup]:
        return self.ctx.db.query(ResourceGroup).filter(ResourceGroup.tenant_id == self.ctx.tenant_id,
                                                       ResourceGroup.name == name).first()

    def node(self, name: Optional[str], depth: int = 0) -> Optional[ResourceGroup]:
        """The view of group `name` and its chain."""
        if name is None or depth > self._DEPTH:
            return None
        record = self.before.get(name)
        if record is not None:
            return self._copy(record, self.node(record["parent"], depth + 1))
        row = self._live(name)
        if row is None:
            return None
        parent = row.parent_group.name if row.parent_group is not None else None
        return self._copy({"id": row.id, "name": row.name, "group_type": row.group_type, "is_active": row.is_active,
                           "columns": {c: getattr(row, c) for c in _PLACEMENT_COLUMNS}},
                          self.node(parent, depth + 1))

    def probe(self, own: Optional[ResourceGroup], spec: Any, columns: Dict[str, Any], ai_system: bool) -> ResourceGroup:
        """The view of the group a document states, in its planned chain."""
        name = spec.parent_ref.name if spec.parent_ref is not None else None
        return self._copy({"id": own.id if own is not None else f"planned-{self.name}", "name": self.name,
                           "group_type": GroupType.AI_SYSTEM if ai_system else GroupType(
                               getattr(spec, "group_type", "custom") or "custom"),
                           "is_active": spec.is_active, "columns": columns}, self.node(name))

    def filters(self, kind: str, server: str, config: str) -> Any:
        """For `check_capability_filters`: an ancestor's filters of the
        server configuration (by the server's kind and name and the
        configuration's name, as a document names them) when its document
        comes before this group's in the apply (what its document states),
        None otherwise (the stored ones)."""
        def of(ancestor: ResourceGroup) -> Optional[List[Tuple[str, str, str]]]:
            if ancestor.name not in self.before:
                return None
            return self.ctx.planned.get(("group_capabilities", ancestor.name), {}).get((kind, server, config), [])
        return of

    def children_of(self, holder: ResourceGroup) -> List[ResourceGroup]:
        """The holder's children as the apply has written them by then."""
        out: Dict[str, ResourceGroup] = {}
        rows = self.ctx.db.query(ResourceGroup).filter(ResourceGroup.tenant_id == self.ctx.tenant_id,
                                                       ResourceGroup.parent_group_id == holder.id).all()
        for row in rows:
            if row.name not in self.before:
                view = self.node(row.name)
                if view is not None:
                    out[row.name] = view
        for name, record in self.before.items():
            if record["parent"] == holder.name:
                view = self.node(name)
                if view is not None:
                    out[name] = view
        return list(out.values())


@dataclass(frozen=True)
class BoundConfig:
    """A server configuration a binding names, as the apply leaves it."""

    name: str
    #: Bound without `config`: the server's default configuration, or its only one.
    default: bool
    #: The live configuration (None: this plan's `MCPServer` document creates it).
    row: Optional[ServerConfig]


# ── The handler both kinds are ──────────────────────────────────────────────


class GroupKind(KindHandler):
    """A group of the tenant: `ai_system` says which type."""

    ai_system: bool = False
    permissions = KindPermissions(
        read=Permission.RESOURCE_GROUP_READ.value,
        create=Permission.RESOURCE_GROUP_CREATE.value,
        update=Permission.RESOURCE_GROUP_UPDATE.value,
        delete=Permission.RESOURCE_GROUP_DELETE.value,
    )

    # -- references --------------------------------------------------------

    def references(self, spec: Any) -> List[Reference]:
        out: List[Reference] = []
        if spec.parent_ref is not None:
            out.append(Reference(spec.parent_ref.kind, spec.parent_ref.name, "spec.parentRef"))
        for i, b in enumerate(spec.models):
            out.append(Reference("Model", b.model_ref.name, f"spec.models[{i}].modelRef"))
        for i, b in enumerate(spec.routing_groups):
            out.append(Reference("RoutingGroup", b.routing_group_ref.name, f"spec.routingGroups[{i}].routingGroupRef"))
        for i, b in enumerate(spec.mcp_servers):
            kind, name = b.target
            ref = "serverRef" if kind == "MCPServer" else "virtualServerRef"
            out.append(Reference(kind, name, f"spec.mcpServers[{i}].{ref}"))
        for i, b in enumerate(spec.agent_cards):
            out.append(Reference("AgentCard", b.agent_card_ref.name, f"spec.agentCards[{i}].agentCardRef"))
        for i, b in enumerate(spec.skills):
            out.append(Reference("Skill", b.skill_ref.name, f"spec.skills[{i}].skillRef"))
        for field, kind, path in (("guardrail_refs", "Guardrail", "guardrailRefs"),
                                  ("argument_policy_refs", "ArgumentPolicy", "argumentPolicyRefs"),
                                  ("semantic_policy_refs", "SemanticPolicy", "semanticPolicyRefs")):
            for i, ref in enumerate(getattr(spec, field)):
                out.append(Reference(kind, ref.name, f"spec.{path}[{i}]"))
        return out

    def ordering_references(self, spec: Any) -> List[Reference]:
        if spec.parent_ref is not None and spec.parent_ref.kind == self.kind:
            return [Reference(self.kind, spec.parent_ref.name, "spec.parentRef")]
        return []

    def cross_check(self, documents: List[Tuple[str, Any]]) -> List[Problem]:
        out: List[Problem] = []
        for name, spec in documents:
            document = f"{self.kind}/{name}"
            for field, key in (("models", "model_ref"), ("routing_groups", "routing_group_ref"),
                               ("agent_cards", "agent_card_ref"), ("skills", "skill_ref"),
                               ("guardrail_refs", None), ("argument_policy_refs", None),
                               ("semantic_policy_refs", None)):
                seen: Set[str] = set()
                for i, item in enumerate(getattr(spec, field)):
                    ref = getattr(item, key) if key else item
                    if ref.name in seen:
                        out.append(Problem(document, f"spec.{doc_case.camel(field)}[{i}]",
                                           f"{ref.name!r} is named twice", "duplicate_binding"))
                    seen.add(ref.name)
            targets: Set[Tuple[str, str]] = set()
            for i, binding in enumerate(spec.mcp_servers):
                if binding.target in targets:
                    out.append(Problem(document, f"spec.mcpServers[{i}]", f"{binding.target[1]!r} is named twice",
                                       "duplicate_binding"))
                targets.add(binding.target)
            for i, binding in enumerate(spec.mcp_servers):
                caps = {(c.type, c.name) for c in binding.capabilities}
                if len(caps) != len(binding.capabilities):
                    out.append(Problem(document, f"spec.mcpServers[{i}].capabilities",
                                       "a capability is filtered twice", "duplicate_binding"))
        return out

    # -- live state --------------------------------------------------------

    def _type_filter(self, q):
        if self.ai_system:
            return q.filter(ResourceGroup.group_type == GroupType.AI_SYSTEM)
        return q.filter(ResourceGroup.group_type != GroupType.AI_SYSTEM)

    def find_by_name(self, ctx: Context, name: str, lock: bool) -> Optional[ResourceGroup]:
        q = self._type_filter(ctx.db.query(ResourceGroup).filter(
            ResourceGroup.tenant_id == ctx.tenant_id, ResourceGroup.name == name))
        row = (q.with_for_update() if lock else q).first()
        return None if row is not None and row.is_system else row

    def find_by_id(self, ctx: Context, resource_id: str, lock: bool) -> Optional[ResourceGroup]:
        q = self._type_filter(ctx.db.query(ResourceGroup).filter(
            ResourceGroup.tenant_id == ctx.tenant_id, ResourceGroup.id == resource_id))
        return (q.with_for_update() if lock else q).first()

    def list_live(self, ctx: Context) -> List[ResourceGroup]:
        q = self._type_filter(ctx.db.query(ResourceGroup).filter(ResourceGroup.tenant_id == ctx.tenant_id))
        return [r for r in q.order_by(ResourceGroup.name).all() if not r.is_system]

    def live_references(self, ctx: Context) -> Dict[str, List[str]]:
        """Each live group's parent of the same kind (what orders the writes
        and the deletes: a parent before its children, children deleted first)."""
        rows = {r.id: r for r in self._type_filter(ctx.db.query(ResourceGroup).filter(
            ResourceGroup.tenant_id == ctx.tenant_id)).all() if not r.is_system}
        return {r.name: [rows[r.parent_group_id].name] for r in rows.values() if r.parent_group_id in rows}

    def dependents(self, ctx: Context, row: ResourceGroup) -> List[Tuple[str, str]]:
        out = []
        for child in ctx.db.query(ResourceGroup).filter(ResourceGroup.tenant_id == ctx.tenant_id,
                                                        ResourceGroup.parent_group_id == row.id).all():
            out.append(("AISystem" if child.group_type == GroupType.AI_SYSTEM else "ResourceGroup", child.name))
        return sorted(out)

    # -- the live document -------------------------------------------------

    def live_common(self, ctx: Context, row: ResourceGroup, warnings: List[str]) -> Dict[str, Any]:
        """The shared parts of a live group, in file form."""
        document = f"{self.kind}/{row.name}"
        db = ctx.db
        out: Dict[str, Any] = {doc_case.camel(a): getattr(row, a) for a in ATTRIBUTES}
        out["phiResource"] = bool(row.phi_resource)
        out["sensitiveData"] = bool(row.sensitive_data)
        out["isActive"] = bool(row.is_active)
        out["inheritResources"] = bool(row.inherit_resources)
        parent = row.parent_group
        out["parentRef"] = None if parent is None else {
            "name": parent.name, "kind": "AISystem" if parent.group_type == GroupType.AI_SYSTEM else "ResourceGroup"}
        if parent is not None and parent.is_system:
            warnings.append(f"{document}: its parent {parent.name!r} is a system group, which is not a document")
        out["identityPolicy"] = doc_case.to_file(row.identity_policy) if row.identity_policy else None

        # Models (not the ones a feature bound, nor the members a routing
        # group brings), and the routing groups (their virtual models).
        governance = {r.llm_model_id: r.governance for r in db.execute(
            select(resource_group_llm_governance).where(resource_group_llm_governance.c.resource_group_id == row.id))}
        models = []
        routing = []
        from app.database.models.llm_model import LLModel

        for b in db.execute(select(resource_group_llm_models).where(
                resource_group_llm_models.c.resource_group_id == row.id)):
            if b.auto_bound or b.bound_via_routing_group_id is not None:
                continue
            model = of_tenant(db, LLModel, row.tenant_id, b.llm_model_id)
            if model is None:
                continue
            entry = {"portalVisible": bool(b.portal_visible), "limits": item_to_file(b.limits),
                     "governance": item_to_file(governance.get(model.id))}
            if model.is_routing:
                routing.append({"routingGroupRef": {"name": model.routing_group_id}, **entry})
            else:
                models.append({"modelRef": {"name": model.name}, **entry})
        out["models"] = sorted(models, key=lambda m: m["modelRef"]["name"])
        out["routingGroups"] = sorted(routing, key=lambda m: m["routingGroupRef"]["name"])

        # MCP servers, through their server configurations.
        servers = []
        for b in db.execute(select(resource_group_server_configs).where(
                resource_group_server_configs.c.resource_group_id == row.id)):
            config = of_tenant(db, ServerConfig, row.tenant_id, b.server_config_id)
            if config is None or (config.mcp_server is None and config.virtual_server is None):
                continue
            caps = [{"type": c.capability_type, "name": c.capability_name, "access": c.access,
                     "approvalTimeoutSeconds": c.approval_timeout_seconds}
                    for c in db.execute(select(resource_group_mcp_capabilities).where(
                        resource_group_mcp_capabilities.c.resource_group_id == row.id,
                        resource_group_mcp_capabilities.c.server_config_id == config.id))]
            servers.append({"serverRef": {"name": config.mcp_server.name} if config.mcp_server else None,
                            "virtualServerRef": None if config.mcp_server else {"name": config.virtual_server.name},
                            "config": None if _default_config(db, config) else config.name,
                            "limits": item_to_file(b.limits),
                            "capabilities": sorted(caps, key=lambda c: (c["type"], c["name"]))})
        out["mcpServers"] = sorted(servers, key=_mcp_key)

        # Agent cards.
        out["agentCards"] = sorted(({"agentCardRef": {"name": c.name}} for c in row.agent_cards),
                                   key=lambda c: c["agentCardRef"]["name"])

        # Skills: the assigned versions of each name, its pin, the limits
        # and governance of the assignment.
        out["skills"] = []
        for skill_name, rows in sorted(_assignments(db, row).items()):
            limits = {_canon(r.limits) for _, r in rows}
            governance = {_canon(r.governance) for _, r in rows}
            if len(limits) > 1 or len(governance) > 1:
                warnings.append(f"{document}: the versions of skill {skill_name!r} assigned to it have different "
                                "limits or governance; an apply sets them all to the document's")
            first = rows[0][1]
            out["skills"].append({
                "skillRef": {"name": skill_name},
                "versions": [skill.version for skill, _ in rows],
                "pin": next((skill.version for skill, r in rows if r.version_pinned), None),
                "limits": item_to_file(first.limits),
                "governance": item_to_file(first.governance),
            })

        out["guardrailRefs"] = sorted(({"name": g.name} for g in row.guardrail_configs), key=lambda r: r["name"])
        out["argumentPolicyRefs"] = sorted(({"name": p.name} for p in row.argument_policies), key=lambda r: r["name"])
        out["semanticPolicyRefs"] = sorted(({"name": p.name} for p in _semantic_policies(db, row)),
                                           key=lambda r: r["name"])
        out["limits"] = {k: to_file("limits", k, getattr(row, c)) for k, c in LIMIT_COLUMNS.items()}
        out["governance"] = {k: to_file("governance", k, getattr(row, c)) for k, c in GOVERNANCE_COLUMNS.items()}
        return out

    # -- the desired document ----------------------------------------------

    def _check_portal_choices(self, ctx: Context, own: Optional[ResourceGroup], spec: Any, document: str) -> None:
        """A `portalVisible` the document states (not one it leaves to the
        default) and that differs from what the binding has, or would have
        without it, is a choice for the Portal: refused (403 `not_in_plan`)
        where the tenant's plan does not have the Portal on."""
        from app.database.models.llm_model import LLModel
        from app.services.model_binding_defaults import require_portal_choice

        for part, bindings, column, ref in (
            ("models", spec.models, LLModel.name, "model_ref"),
            ("routingGroups", spec.routing_groups, LLModel.routing_group_id, "routing_group_ref"),
        ):
            for i, binding in enumerate(bindings):
                if "portal_visible" not in binding.model_fields_set:
                    continue
                name = getattr(binding, ref).name
                model = ctx.db.query(LLModel).filter(LLModel.tenant_id == ctx.tenant_id, column == name)
                if part == "routingGroups":
                    model = model.filter(LLModel.mode == "routing")
                planned = ctx.planned.get(("Model", name)) if part == "models" else None
                require_portal_choice(
                    ctx.db, ctx.tenant_id, own, model.first() or planned, binding.portal_visible,
                    what=f"{document}: spec.{part}[{i}].portalVisible", request=ctx.request, admin=ctx.admin,
                    admin_type=ctx.admin_type,
                )

    def check_common(self, ctx: Context, name: str, spec: Any, problems: List[Problem]) -> Dict[str, Any]:
        """The shared parts of a document, checked as the admin API checks
        them, in file form (lists in name order)."""
        document = f"{self.kind}/{name}"
        live_any = ctx.db.query(ResourceGroup).filter(ResourceGroup.tenant_id == ctx.tenant_id,
                                                      ResourceGroup.name == name).first()
        if live_any is not None and live_any.is_system:
            problems.append(Problem(document, "metadata.name", f"{name!r} is a system group of the product: it is "
                                    "not a document", "system_group"))
        elif live_any is not None and (live_any.group_type == GroupType.AI_SYSTEM) != self.ai_system:
            other = "an AI System" if live_any.group_type == GroupType.AI_SYSTEM else "a resource group"
            problems.append(Problem(document, "metadata.name", f"{name!r} is {other}: a group's name is unique in "
                                    "the tenant, whatever its type", "name_taken_by_other_kind"))
        own = self.find_by_name(ctx, name, False)
        out: Dict[str, Any] = {doc_case.camel(a): getattr(spec, a) for a in ATTRIBUTES}
        out["parentRef"] = dump(spec.parent_ref) if spec.parent_ref is not None else None
        if spec.parent_ref is not None and spec.parent_ref.kind == "AISystem" and not self.ai_system:
            problems.append(Problem(document, "spec.parentRef.kind", "a resource group's parent is a ResourceGroup"))

        # Limits and governance: the product's form, the admin API's checks.
        from app.api.v1.models.admin import resource_group as rg_models

        product: Dict[str, Dict[str, Any]] = {"limits": {}, "governance": {}}
        for part in ("limits", "governance"):
            values = dump(getattr(spec, part))
            for key in (LIMIT_COLUMNS if part == "limits" else GOVERNANCE_COLUMNS):
                product[part][key] = to_product(part, key, values.get(key), document, problems)
        checks = (
            ("limits", "llm", rg_models.LLMGlobalLimitsUpdate, "llm_global_limits"),
            ("limits", "mcp", rg_models.MCPGlobalLimitsUpdate, "mcp_global_limits"),
            ("limits", "skill", rg_models.SkillGlobalLimitsUpdate, "skill_global_limits"),
            ("limits", "media", rg_models.MediaGlobalLimitsUpdate, "media_global_limits"),
            ("governance", "llm", rg_models.LLMGlobalGovernanceUpdate, "governance"),
            ("governance", "mcp", rg_models.MCPGlobalGovernanceUpdate, "governance"),
            ("governance", "skill", rg_models.SkillGovernanceUpdate, "governance"),
            ("governance", "media", rg_models.MediaGlobalGovernanceUpdate, "media_global_governance"),
        )
        def a2a_limits(value: Any) -> None:
            from app.database.models.resource_group import validate_a2a_limits

            ok, message = validate_a2a_limits(value)[:2]
            if not ok:
                raise ValueError(message)

        if product["limits"]["a2a"] is not None:
            try:
                a2a_limits(product["limits"]["a2a"])
            except ValueError as e:
                problems.append(Problem(document, "spec.limits.a2a", str(e).splitlines()[0]))
        if product["governance"]["a2a"] is not None:
            sent = product["governance"]["a2a"]
            try:
                gov_docs.A2AGovernanceDocument.model_validate(sent)
            except ValidationError as e:
                err = validation_errors.problems(e, sent, gov_docs.A2AGovernanceDocument)[0]
                where = ".".join(str(p) for p in err["loc"])
                message = err["msg"].removeprefix("Value error, ")
                problems.append(Problem(document, "spec.governance.a2a", f"{where}: {message}" if where else message))
        for part, key, model, field in checks:
            value = product[part][key]
            if value is None:
                continue
            try:
                model(**{field: value})
            except ValidationError as e:
                problems += [Problem(document, f"spec.{part}.{key}", err["msg"].removeprefix("Value error, "))
                             for err in validation_errors.problems(e, {field: value}, model)]
        # What the group inherits, against its place as the apply leaves it
        # when it writes this group: its planned parent chain, with what the
        # documents written before it state (a new group's too, so a plan
        # refuses what the apply would).
        from app.services import resource_groups as rg

        policy = None
        if spec.identity_policy is not None:
            sent_policy = spec.identity_policy.model_dump()
            try:
                policy = IdentityPolicyModel.model_validate(sent_policy).model_dump()
            except ValidationError as e:
                problems += _found(document, validation_errors.problems(e, sent_policy, IdentityPolicyModel),
                                   "spec.identityPolicy")
        columns = {LIMIT_COLUMNS[k]: product["limits"][k] for k in LIMIT_COLUMNS}
        columns.update({GOVERNANCE_COLUMNS[k]: product["governance"][k] for k in GOVERNANCE_COLUMNS})
        columns.update(self._identity_columns(spec, own, policy))
        ctx.planned[("group_columns", name)] = columns
        probe = _Placement(ctx, name).probe(own, spec, columns, self.ai_system)
        children_of = _Placement(ctx, name).children_of
        for part, cols, check in (
            ("limits", LIMIT_COLUMNS,
             lambda attr, v: rg.check_global_limits(ctx.db, probe, attr, v, children_of=children_of)),
            ("governance", GOVERNANCE_COLUMNS, lambda attr, v: rg.check_global_governance(probe, attr, v)),
        ):
            for key, attr in cols.items():
                value = product[part][key]
                if value is None or key == "a2a":
                    continue
                try:
                    check(attr, value)
                except HTTPException as e:
                    problems += _problems(document, e, f"spec.{part}.{key}")
        out["limits"] = {k: to_file("limits", k, v) for k, v in product["limits"].items()}
        out["governance"] = {k: to_file("governance", k, v) for k, v in product["governance"].items()}

        out["identityPolicy"] = doc_case.to_file(policy) if policy is not None else None

        self._check_portal_choices(ctx, own, spec, document)

        # Bindings, resolved as an apply will (references by name).
        for i, b in enumerate(spec.models):
            if ("Model", b.model_ref.name) not in ctx.planned:
                from app.database.models.llm_model import LLModel

                live_model = ctx.db.query(LLModel).filter(LLModel.tenant_id == ctx.tenant_id,
                                                          LLModel.name == b.model_ref.name).first()
                if live_model is not None and live_model.is_routing:
                    problems.append(Problem(document, f"spec.models[{i}].modelRef", f"{b.model_ref.name!r} is the "
                                            f"virtual model of routing group {live_model.routing_group_id!r}: bind "
                                            "the routing group in routingGroups", "routing_group_model"))
        out["models"] = sorted(
            ({"modelRef": {"name": b.model_ref.name}, "portalVisible": b.portal_visible,
              "limits": self._item(b.limits, document, f"spec.models[{i}].limits", problems),
              "governance": self._model_governance(b.governance, document, i, problems,
                                                   f"spec.models[{i}].governance")}
             for i, b in enumerate(spec.models)), key=lambda m: m["modelRef"]["name"])
        out["routingGroups"] = sorted(
            ({"routingGroupRef": {"name": b.routing_group_ref.name}, "portalVisible": b.portal_visible,
              "limits": self._item(b.limits, document, f"spec.routingGroups[{i}].limits", problems),
              "governance": self._model_governance(b.governance, document, i, problems,
                                                   f"spec.routingGroups[{i}].governance")}
             for i, b in enumerate(spec.routing_groups)), key=lambda m: m["routingGroupRef"]["name"])
        servers = []
        filters: Dict[Tuple[str, str, str], List[Tuple[str, str, str]]] = {}
        for i, b in enumerate(spec.mcp_servers):
            path = f"spec.mcpServers[{i}]"
            config = self._server_config(ctx, b, document, path, problems)
            if config is not None:
                filters[(*b.target, config.name)] = [(c.type, c.name, c.access) for c in b.capabilities]
            servers.append({"serverRef": dump(b.server_ref) if b.server_ref is not None else None,
                            "virtualServerRef": dump(b.virtual_server_ref) if b.virtual_server_ref is not None
                            else None,
                            "config": None if config is None or config.default else config.name,
                            "limits": self._item(b.limits, document, f"{path}.limits", problems),
                            "capabilities": sorted((dump(c) for c in b.capabilities),
                                                   key=lambda c: (c["type"], c["name"]))})
        out["mcpServers"] = sorted(servers, key=_mcp_key)
        out["agentCards"] = sorted(({"agentCardRef": {"name": b.agent_card_ref.name}} for b in spec.agent_cards),
                                   key=lambda c: c["agentCardRef"]["name"])
        ctx.planned[("group_capabilities", name)] = filters
        skills = []
        for i, b in enumerate(spec.skills):
            path = f"spec.skills[{i}]"
            known = _skill_versions(ctx, b.skill_ref.name)
            versions = sorted(set(b.versions), key=_version_key) if b.versions is not None else known["versions"]
            if b.versions is not None and len(set(b.versions)) != len(b.versions):
                problems.append(Problem(document, f"{path}.versions", "a version is named twice", "duplicate_binding"))
            for v in versions:
                if v not in known["versions"]:
                    problems.append(Problem(document, f"{path}.versions", f"the skill {b.skill_ref.name!r} has no "
                                            f"version {v}", "skill_version_not_found"))
            if not versions:
                problems.append(Problem(document, f"{path}.versions", "assigns no version", "invalid"))
            if b.pin is not None:
                if b.pin not in versions:
                    problems.append(Problem(document, f"{path}.pin", f"version {b.pin} of {b.skill_ref.name!r} is "
                                            "not assigned to the group: a pin chooses among the assigned versions",
                                            "skill_version_not_assigned"))
                elif b.pin not in known["published"] and b.pin not in known["pending"]:
                    problems.append(Problem(document, f"{path}.pin", f"version {b.pin} of {b.skill_ref.name!r} is "
                                            "not published: only a published version is pinned",
                                            "skill_version_not_published"))
            governance = item_to_product(b.governance, document, f"{path}.governance", problems)
            if governance is not None:
                try:
                    rg_models.SkillGovernanceUpdate(governance=governance)
                except ValidationError as e:
                    problems += [Problem(document, f"{path}.governance", err["msg"]) for err in
                                 validation_errors.problems(e, {"governance": governance},
                                                            rg_models.SkillGovernanceUpdate)]
            skills.append({"skillRef": {"name": b.skill_ref.name},
                           "versions": versions,
                           "pin": b.pin,
                           "limits": self._item(b.limits, document, f"{path}.limits", problems),
                           "governance": item_to_file(governance)})
        out["skills"] = sorted(skills, key=lambda s: s["skillRef"]["name"])
        # A pin to a version whose publication waits on admission waits too.
        ctx.planned[("group_deferred_pins", self.kind, name)] = {
            s["skillRef"]["name"] for s in out["skills"]
            if s["pin"] is not None and s["pin"] in _skill_versions(ctx, s["skillRef"]["name"])["pending"]}
        for field in ("guardrail_refs", "argument_policy_refs", "semantic_policy_refs"):
            out[doc_case.camel(field)] = sorted(({"name": r.name} for r in getattr(spec, field)),
                                                key=lambda r: r["name"])
        if not problems:
            self._check_bindings(ctx, probe, document, out, problems)
        # The identity policy, against the floor it inherits from its chain
        # as the apply leaves it (whatever the bindings' checks found).
        if policy is not None:
            self._check_identity_policy(ctx, probe, policy, document, problems)
        return out

    def _identity_columns(self, spec: Any, own: Optional[ResourceGroup], policy: Optional[Dict[str, Any]]
                          ) -> Dict[str, Any]:
        """What the identity policy's floor reads of the group as the apply
        writes it: its explicit policy (stored form), its EU AI Act tier,
        its lifecycle stage (an AI System's is gated: a new one is
        `proposed`, a live one keeps its own) and its system kind."""
        if self.ai_system:
            stage = own.lifecycle_stage if own is not None else "proposed"
        else:
            stage = getattr(spec, "lifecycle_stage", None)
        return {"identity_policy": policy, "eu_ai_act_risk_tier": spec.eu_ai_act_risk_tier, "lifecycle_stage": stage,
                "system_kind": getattr(spec, "system_kind", None) if self.ai_system else None}

    def _check_identity_policy(self, ctx: Context, probe: ResourceGroup, policy: Dict[str, Any], document: str,
                               problems: List[Problem]) -> None:
        """The policy's save-time checks against the floor of the group's
        chain as the apply leaves it (`_Placement.probe`: ancestors the
        documents create or change as they state them), as
        `identity_policy.set_group_policy` checks it at the write."""
        from app.services import identity_policy as ip

        try:
            ip.check_group_policy(ctx.db, ctx.tenant_id, ip.group_chain(probe), policy)
        except HTTPException as e:
            problems += _problems(document, e, "spec.identityPolicy")

    def _check_bindings(self, ctx: Context, own: ResourceGroup, document: str, out: Dict[str, Any],
                        problems: List[Problem]) -> None:
        """The bindings' own limits, governance and capability filters
        against what the group allows as the apply writes it (`own` is its
        planned view, `_Placement.probe`; `app/services/resource_groups.py`)."""
        from app.api.v1.models.admin.resource_group import MCPCapabilityInfo
        from app.services import resource_groups as rg

        placement = _Placement(ctx, own.name)

        def run(path: str, check: Any) -> None:
            try:
                check()
            except HTTPException as e:
                problems.extend(_problems(document, e, path))

        sink: List[Problem] = []
        for part in ("models", "routingGroups"):
            for i, b in enumerate(out[part]):
                if b["limits"]:
                    run(f"spec.{part}[{i}].limits", lambda b=b: rg.check_item_limits(
                        own, "model", item_to_product(b["limits"], document, "", sink)))
                if b["governance"]:
                    run(f"spec.{part}[{i}].governance", lambda b=b: rg.check_item_governance(
                        own, "model", item_to_product(b["governance"], document, "", sink)))
        for i, b in enumerate(out["mcpServers"]):
            if b["limits"]:
                run(f"spec.mcpServers[{i}].limits", lambda b=b: rg.check_item_limits(
                    own, "server", item_to_product(b["limits"], document, "", sink)))
            if b["capabilities"]:
                config = self._server_config(ctx, _binding_of(_mcp_key(b)), document, "", [])
                # Against the chain as the apply leaves it: an ancestor the
                # documents write first holds what its document states (a
                # configuration this plan creates included), the others
                # what is stored. The write checks them again.
                if config is not None:
                    run(f"spec.mcpServers[{i}].capabilities", lambda b=b, config=config: rg.check_capability_filters(
                        ctx.db, own, config.row.id if config.row is not None else None, [MCPCapabilityInfo(
                            capability_type=c["type"], capability_name=c["name"], access=c["access"],
                            approval_timeout_seconds=c["approvalTimeoutSeconds"]) for c in b["capabilities"]],
                        ancestor_filters=placement.filters(*_target_of(b), config.name)))
        for i, b in enumerate(out["skills"]):
            if b["limits"]:
                run(f"spec.skills[{i}].limits", lambda b=b: rg.check_item_limits(
                    own, "skill", item_to_product(b["limits"], document, "", sink)))
            if b["governance"]:
                run(f"spec.skills[{i}].governance", lambda b=b: rg.check_item_governance(
                    own, "skill", item_to_product(b["governance"], document, "", sink)))

    def _item(self, value: Any, document: str, path: str, problems: List[Problem]) -> Any:
        product = item_to_product(value, document, path, problems)
        if product is not None:
            from app.api.v1.models.admin.resource_group import ItemLimitsUpdate

            try:
                ItemLimitsUpdate(limits=product)
            except ValidationError as e:
                problems += [Problem(document, path, err["msg"])
                             for err in validation_errors.problems(e, {"limits": product}, ItemLimitsUpdate)]
        return item_to_file(product)

    def _model_governance(self, value: Any, document: str, i: int, problems: List[Problem], path: str) -> Any:
        product = item_to_product(value, document, path, problems)
        if product is not None:
            from app.api.v1.models.admin.resource_group import LLMModelGovernanceUpdate

            try:
                LLMModelGovernanceUpdate(governance=product)
            except ValidationError as e:
                problems += [Problem(document, path, err["msg"].removeprefix("Value error, ")) for err in
                             validation_errors.problems(e, {"governance": product}, LLMModelGovernanceUpdate)]
        return item_to_file(product)

    def _server_config(self, ctx: Context, binding: MCPServerBinding, document: str, path: str,
                       problems: Optional[List[Problem]], *, planned: bool = True) -> Optional[BoundConfig]:
        """The server configuration a binding names (or the server's default
        one), among the server's configurations as the apply leaves them:
        those its document states when this plan has an `MCPServer`
        document of it (`ctx.planned`), the live ones otherwise (or when
        not `planned`: what a binding being removed names)."""
        kind, name = binding.target
        noun = "MCP server" if kind == "MCPServer" else "virtual server"
        ids = references.resolve_live(ctx, kind, name)
        server_id = ctx.created.get((kind, name)) or (ids[0] if len(ids) == 1 else None)
        column = ServerConfig.mcp_server_id if kind == "MCPServer" else ServerConfig.virtual_server_id
        live = [] if server_id is None else ctx.db.query(ServerConfig).filter(
            ServerConfig.tenant_id == ctx.tenant_id, column == server_id).all()
        stated = ctx.planned.get((kind, name)) if planned and kind == "MCPServer" else None
        if stated is not None:
            rows = {c.name: c for c in live}
            configs = [(c.name, bool(c.is_default), rows.get(c.name)) for c in stated.server_configs]
        else:
            configs = [(c.name, bool(c.is_default), c) for c in live]
        bound = [BoundConfig(n, d or len(configs) == 1, row) for n, d, row in configs]
        if binding.config is not None:
            found = [c for c in bound if c.name == binding.config]
            if len(found) == 1:
                return found[0]
            message = (f"the {noun} {name!r} has no server configuration {binding.config!r}"
                       if not found else f"the {noun} {name!r} has several server "
                       f"configurations named {binding.config!r}")
            code = "mcp_server_config_missing" if not found else "mcp_server_config_ambiguous"
        else:
            defaults = [c for c in bound if c.default]
            if len(defaults) == 1:
                return defaults[0]
            if kind == "MCPServer":
                missing = (f"the MCP server {name!r} has no server configuration yet: state one in its document's "
                           "`serverConfigs`, or one is made when the server is imported, or with "
                           "POST /v1/admin/server-configs")
            else:
                missing = (f"the virtual server {name!r} has no server configuration yet: make one with "
                           "POST /v1/admin/server-configs (`virtual_server_id`)")
            message = (missing if not bound else f"the {noun} {name!r} has several server "
                       "configurations and none is the default: name one in `config`")
            code = "mcp_server_config_missing" if not bound else "mcp_server_config_ambiguous"
        if problems is not None:
            ref = "serverRef" if kind == "MCPServer" else "virtualServerRef"
            problems.append(Problem(document, f"{path}.config" if binding.config else f"{path}.{ref}", message,
                                    code))
            return None
        raise HTTPException(422, f"{path}: {message}")

    def _written_config(self, ctx: Context, binding: MCPServerBinding, document: str, path: str) -> ServerConfig:
        """At the apply: the live configuration a binding names (the
        `MCPServer` documents were written before the groups)."""
        config = self._server_config(ctx, binding, document, path, None)
        if config is None or config.row is None:
            raise HTTPException(422, f"{path}: {binding.target[0]} {binding.target[1]!r} has no server "
                                f"configuration {binding.config or '(default)'!r} yet")
        return config.row

    # -- permissions of the other resources a write changes ---------------

    def extra_permissions(self, ctx: Context, name: str, desired: Optional[Dict[str, Any]],
                          live: Optional[Dict[str, Any]]) -> List[str]:
        desired = desired or {}
        live = live or {}
        out = []
        for key, permission in (("guardrailRefs", Permission.GUARDRAIL_UPDATE),
                                ("argumentPolicyRefs", Permission.ARGUMENT_POLICY_UPDATE),
                                ("semanticPolicyRefs", Permission.SEMANTIC_POLICY_WRITE)):
            if (desired.get(key) or []) != (live.get(key) or []):
                out.append(permission.value)
        if desired.get("identityPolicy") != live.get("identityPolicy"):
            out.append(Permission.IDENTITY_POLICY_MANAGE.value)
        # Assigning a skill's versions is the skill's update
        # (`POST|DELETE /agent-skills/{id}/groups`); a pin decides which
        # published version callers get (`agent_skill:publish`).
        def assignment(entries: Any) -> Dict[str, Any]:
            return {s["skillRef"]["name"]: s.get("versions") for s in entries or []}

        def pins(entries: Any) -> Dict[str, Any]:
            return {s["skillRef"]["name"]: s.get("pin") for s in entries or [] if s.get("pin")}

        if assignment(desired.get("skills")) != assignment(live.get("skills")):
            out.append(Permission.AGENT_SKILL_UPDATE.value)
        if pins(desired.get("skills")) != pins(live.get("skills")):
            out.append(Permission.AGENT_SKILL_PUBLISH.value)
        return out

    def contribute(self, ctx: Context, name: str, normalized: Dict[str, Any]) -> None:
        """The group as the apply writes it, for the checks of the groups
        written after it (`_Placement`)."""
        own = self.find_by_name(ctx, name, False)
        parent = normalized.get("parentRef")
        ctx.planned[("group", name)] = {
            "id": own.id if own is not None else f"planned-{name}",
            "name": name,
            "group_type": GroupType.AI_SYSTEM if self.ai_system else GroupType(normalized.get("groupType") or "custom"),
            "is_active": normalized.get("isActive", True),
            "parent": parent["name"] if parent else None,
            "columns": ctx.planned.get(("group_columns", name), {}),
        }
        order = ctx.planned.setdefault(("groups", "order"), [])
        if name not in order:
            order.append(name)

    def annotate(self, ctx: Context, name: str, normalized: Dict[str, Any], row: Optional[Any], planned: Any) -> None:
        waiting = ctx.planned.get(("group_deferred_pins", self.kind, name), set())
        for i, entry in enumerate(normalized.get("skills") or []):
            path = f"spec.skills[{i}].pin"
            if entry["skillRef"]["name"] in waiting and any(c.path == path for c in planned.changes):
                planned.deferred.append(f"{path}: pending_admission")

    def export_spec(self, ctx: Context, name: str, spec: Dict[str, Any]) -> Dict[str, Any]:
        """An assignment of every version of a skill is written without
        `versions` (so it covers the versions to come)."""
        out = dict(spec)
        skills = []
        for entry in spec.get("skills") or []:
            entry = dict(entry)
            if entry.get("versions") == _skill_versions(ctx, entry["skillRef"]["name"])["versions"]:
                entry["versions"] = None
            skills.append(entry)
        out["skills"] = skills
        return out

    # -- writes ------------------------------------------------------------

    def write_common(self, ctx: Context, row: ResourceGroup, spec: Any, desired: Dict[str, Any],
                     live: Optional[Dict[str, Any]]) -> None:
        """Make the shared parts of `row` what `desired` (the normalized
        document) states, part by part, through the endpoints' services:
        only what differs from `live` is written."""
        from app.api.v1.models.admin import resource_group as rg_models
        from app.services import resource_groups as rg

        live = live or {}
        args = (ctx.request, ctx.db, ctx.admin, ctx.admin_type, ctx.tenant_id, row)
        tail = (ctx.audit, ctx.logger)
        document = f"{self.kind}/{row.name}"
        sink: List[Problem] = []

        # Group-level limits and governance the PATCH does not carry.
        for key, setter, model in (
            ("skill", rg.set_skill_global_limits, lambda v: rg_models.SkillGlobalLimitsUpdate(skill_global_limits=v)),
            ("media", rg.set_media_global_limits, lambda v: rg_models.MediaGlobalLimitsUpdate(media_global_limits=v)),
        ):
            if (desired["limits"].get(key)) != (live.get("limits") or {}).get(key):
                value = to_product("limits", key, desired["limits"].get(key), document, sink) or {}
                setter(*args, model(value), *tail)
        for key, setter, clear, model in (
            ("llm", rg.set_llm_global_governance, rg.clear_llm_global_governance,
             lambda v: rg_models.LLMGlobalGovernanceUpdate(governance=v)),
            ("mcp", rg.set_mcp_global_governance, rg.clear_mcp_global_governance,
             lambda v: rg_models.MCPGlobalGovernanceUpdate(governance=v)),
            ("skill", rg.set_skill_global_governance, rg.clear_skill_global_governance,
             lambda v: rg_models.SkillGovernanceUpdate(governance=v)),
            ("media", rg.set_media_global_governance, None,
             lambda v: rg_models.MediaGlobalGovernanceUpdate(media_global_governance=v)),
        ):
            want = desired["governance"].get(key)
            if want != (live.get("governance") or {}).get(key):
                value = to_product("governance", key, want, document, sink)
                if value is None and clear is not None:
                    clear(*args, *tail)
                else:
                    setter(*args, model(value or {}), *tail)

        # Models, then routing groups (the binding of each one's virtual
        # model; the members follow it: `routing_group_bindings`).
        def routing_model(name: str, path: str) -> str:
            from app.services import routing_groups

            return routing_groups.virtual_model_id(
                ctx.db, ctx.tenant_id, references.resolve_id(ctx, "RoutingGroup", name, path))

        for part, ref, id_of in (("models", "modelRef",
                                  lambda n, p: references.resolve_id(ctx, "Model", n, p)),
                                 ("routingGroups", "routingGroupRef", routing_model)):
            self._write_model_bindings(ctx, args, tail, document, sink, part, ref, id_of,
                                       live.get(part) or [], desired.get(part) or [])

        # MCP servers and virtual servers.
        live_servers = {_mcp_key(s): s for s in live.get("mcpServers") or []}
        want_servers = {_mcp_key(s): s for s in desired["mcpServers"]}
        for key in sorted(set(live_servers) - set(want_servers)):
            gone = self._server_config(ctx, _binding_of(key), document, "spec.mcpServers", [], planned=False)
            if gone is not None and gone.row is not None:
                rg.remove_server_config(*args, gone.row.id, *tail)
            # else the configuration was deleted (its MCPServer document no
            # longer states it), and its bindings with it.
        for i, (key, want) in enumerate(sorted(want_servers.items())):
            config = self._written_config(ctx, _binding_of(key), document, f"spec.mcpServers[{i}]")
            have = live_servers.get(key)
            if have is None:
                rg.add_server_config(*args, rg_models.AddServerConfigToGroupRequest(server_config_id=config.id), *tail)
                have = {"limits": None, "capabilities": []}
            if have["limits"] != want["limits"]:
                if want["limits"] is None:
                    rg.clear_server_limits(*args, config.id, *tail)
                else:
                    rg.set_server_limits(*args, config.id, rg_models.ItemLimitsUpdate(
                        limits=item_to_product(want["limits"], document, "", sink)), *tail)
            if have["capabilities"] != want["capabilities"]:
                if not want["capabilities"]:
                    rg.clear_capability_filters(*args, config.id, *tail)
                else:
                    rg.set_capability_filters(*args, config.id, rg_models.MCPCapabilityFilterUpdate(capabilities=[
                        rg_models.MCPCapabilityInfo(capability_type=c["type"], capability_name=c["name"],
                                                    access=c["access"],
                                                    approval_timeout_seconds=c["approvalTimeoutSeconds"])
                        for c in want["capabilities"]]), *tail)

        # Agent cards: the group's whole set, through the cards' service.
        want_cards = sorted(c["agentCardRef"]["name"] for c in desired.get("agentCards") or [])
        if want_cards != sorted(c["agentCardRef"]["name"] for c in live.get("agentCards") or []):
            from app.services import agent_cards

            agent_cards.set_group_cards(ctx.request, ctx.db, ctx.admin, ctx.admin_type, ctx.tenant_id, row, [
                references.resolve_id(ctx, "AgentCard", n, f"spec.agentCards[{i}].agentCardRef")
                for i, n in enumerate(want_cards)], ctx.audit)

        # Skills: the assigned versions of each name, the pin, the limits and
        # governance of each assignment, through the skills' services.
        self._write_skills(ctx, row, desired, document, sink)

        # Policies, through each policy's own endpoint service.
        self._bind_policies(ctx, row, desired, live)

        # The identity policy.
        if desired.get("identityPolicy") != live.get("identityPolicy"):
            from app.services import identity_policy as ip

            policy = None
            if desired.get("identityPolicy") is not None:
                policy = IdentityPolicyModel.model_validate(doc_case.to_product(desired["identityPolicy"])).model_dump()
            ip.set_group_policy(ctx.request, ctx.db, ctx.admin, ctx.admin_type, ctx.tenant_id, row, policy,
                                ctx.audit, ctx.logger)
        if sink:
            raise HTTPException(422, "; ".join(f"{p.path}: {p.message}" for p in sink))

    def _write_model_bindings(self, ctx: Context, args: Tuple[Any, ...], tail: Tuple[Any, ...], document: str,
                              sink: List[Problem], part: str, ref: str, id_of: Any, live: List[Dict[str, Any]],
                              desired: List[Dict[str, Any]]) -> None:
        """Make the group's bindings of one part (`models`, or the virtual
        models of `routingGroups`) what `desired` states, through the group
        service: unbind, bind, then each binding's visibility, limits and
        governance."""
        from app.api.v1.models.admin import resource_group as rg_models
        from app.services import resource_groups as rg

        live_map = {m[ref]["name"]: m for m in live}
        want_map = {m[ref]["name"]: m for m in desired}
        for name in sorted(set(live_map) - set(want_map)):
            rg.remove_model(*args, id_of(name, f"spec.{part}"), *tail)
        for i, (name, want) in enumerate(sorted(want_map.items())):
            have = live_map.get(name)
            model_id = id_of(name, f"spec.{part}[{i}].{ref}")
            if have is None:
                rg.add_model(*args, rg_models.AddLLMModelToGroupRequest(
                    llm_model_id=model_id, portal_visible=want["portalVisible"]), *tail)
                have = {"portalVisible": want["portalVisible"], "limits": None, "governance": None}
            if have["portalVisible"] != want["portalVisible"]:
                rg.set_model_portal_visibility(*args, model_id, rg_models.PortalVisibilityUpdate(
                    portal_visible=want["portalVisible"]), *tail)
            if have["limits"] != want["limits"]:
                if want["limits"] is None:
                    rg.clear_model_limits(*args, model_id, *tail)
                else:
                    rg.set_model_limits(*args, model_id, rg_models.ItemLimitsUpdate(
                        limits=item_to_product(want["limits"], document, "", sink)), *tail)
            if have["governance"] != want["governance"]:
                if want["governance"] is None:
                    rg.clear_model_governance(*args, model_id, *tail)
                else:
                    rg.set_model_governance(*args, model_id, rg_models.LLMModelGovernanceUpdate(
                        governance=item_to_product(want["governance"], document, "", sink)), *tail)

    def _write_skills(self, ctx: Context, row: ResourceGroup, desired: Dict[str, Any], document: str,
                      sink: List[Problem]) -> None:
        """Unpin what moves, assign and unassign versions
        (`agent_skill_groups`, the `/agent-skills/{id}/groups` path), pin
        (`/skill-versions/{name}/pins/{group}`; never a version whose
        publication waits on admission), then the limits and governance of
        every assignment."""
        from app.api.v1.models.admin import resource_group as rg_models
        from app.services import agent_skill_admin, agent_skill_groups
        from app.services import resource_groups as rg

        args = (ctx.request, ctx.db, ctx.admin, ctx.admin_type, ctx.tenant_id)
        want = {s["skillRef"]["name"]: s for s in desired["skills"]}
        live = _assignments(ctx.db, row)
        waiting = ctx.planned.get(("group_deferred_pins", self.kind, row.name), set())
        for skill_name in sorted(set(live) | set(want)):
            have = live.get(skill_name, [])
            target = want.get(skill_name)
            pinned = next((skill.version for skill, r in have if r.version_pinned), None)
            wanted_pin = target["pin"] if target is not None else None
            if pinned is not None and pinned != wanted_pin:
                agent_skill_admin.unpin(*args, skill_name, row.id)
            versions = agent_skill_admin.versions_of(ctx.db, ctx.tenant_id, skill_name)
            by_version = {v.version: v for v in versions}
            assigned = {skill.version for skill, _ in have}
            wanted = set(target["versions"]) if target is not None else set()
            for version in sorted(wanted - assigned, key=_version_key):
                agent_skill_groups.add_skill_groups(*args, by_version[version], [row.id], ctx.audit, ctx.logger)
            for version in sorted(assigned - wanted, key=_version_key):
                agent_skill_groups.remove_skill_groups(*args, by_version[version], [row.id], ctx.audit, ctx.logger)
            if target is None:
                continue
            if wanted_pin is not None and wanted_pin != pinned and skill_name not in waiting:
                agent_skill_admin.pin(*args, skill_name, row.id, by_version[wanted_pin].id)
            group_args = (*args, row)
            tail = (ctx.audit, ctx.logger)
            limits = item_to_product(target["limits"], document, "", sink)
            governance = item_to_product(target["governance"], document, "", sink)
            for skill, r in _assignments(ctx.db, row).get(skill_name, []):
                if _canon(r.limits) != _canon(limits):
                    if limits is None:
                        rg.clear_skill_limits(*group_args, skill.id, *tail)
                    else:
                        rg.set_skill_limits(*group_args, skill.id, rg_models.ItemLimitsUpdate(limits=limits), *tail)
                if _canon(r.governance) != _canon(governance):
                    if governance is None:
                        rg.clear_skill_governance(*group_args, skill.id, *tail)
                    else:
                        rg.set_skill_governance(*group_args, skill.id, rg_models.SkillGovernanceUpdate(
                            governance=governance), *tail)

    def _bind_policies(self, ctx: Context, row: ResourceGroup, desired: Dict[str, Any],
                       live: Dict[str, Any]) -> None:
        from app.api.v1.models.admin.guardrail import GuardrailGroupAssociationRequest
        from app.services import argument_policies, semantic_policies
        from app.services.guardrails import configs

        for key, kind in (("guardrailRefs", "Guardrail"), ("argumentPolicyRefs", "ArgumentPolicy"),
                          ("semanticPolicyRefs", "SemanticPolicy")):
            have = {r["name"] for r in live.get(key) or []}
            want = {r["name"] for r in desired.get(key) or []}
            for policy_name in sorted(have ^ want):
                handler = _handler(kind)
                policy = handler.find_by_name(ctx, policy_name, False)
                if policy is None:
                    raise HTTPException(422, f"spec.{key}: {kind} {policy_name!r} does not exist")
                groups = [g.id for g in policy.groups if g.id != row.id]
                if policy_name in want:
                    groups.append(row.id)
                if kind == "Guardrail":
                    configs.set_groups(ctx.request, ctx.db, ctx.admin, ctx.admin_type, ctx.tenant_id, policy,
                                       GuardrailGroupAssociationRequest(group_ids=groups, revision=policy.revision),
                                       ctx.audit)
                elif kind == "ArgumentPolicy":
                    argument_policies.set_groups(ctx.request, ctx.db, ctx.admin, ctx.admin_type, ctx.tenant_id,
                                                 policy, groups, policy.revision, ctx.audit)
                else:
                    semantic_policies.set_groups(ctx.request, ctx.db, ctx.admin, ctx.admin_type, ctx.tenant_id,
                                                 policy, groups, ctx.logger)


def _handler(kind: str) -> KindHandler:
    from app.composition.config_kinds import CONFIG_KINDS

    return CONFIG_KINDS.handler(kind)


def _semantic_policies(db: Any, row: ResourceGroup) -> List[Any]:
    from app.database.models.semantic_policy import SemanticPolicy, resource_group_semantic_policies

    ids = [r.semantic_policy_id for r in db.execute(select(resource_group_semantic_policies).where(
        resource_group_semantic_policies.c.resource_group_id == row.id))]
    return db.query(SemanticPolicy).filter(SemanticPolicy.id.in_(ids)).all() if ids else []


def _default_config(db: Any, config: ServerConfig) -> bool:
    """Whether a binding of `config` is written without `config`: it is the
    server's default configuration, or its only one."""
    if config.is_default:
        return True
    q = db.query(ServerConfig).filter(ServerConfig.tenant_id == config.tenant_id)
    q = (q.filter(ServerConfig.mcp_server_id == config.mcp_server_id) if config.mcp_server_id is not None
         else q.filter(ServerConfig.virtual_server_id == config.virtual_server_id))
    return q.count() == 1


__all__ = ["COMMON_FIELDS", "GroupKind", "GroupRef"]
