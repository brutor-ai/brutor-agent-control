# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The `AgentIdentity` kind: an agent principal (`/v1/admin/agent-identities`),
with its credential binding, its grants, its memberships and the release
declaration an approver signs.

    apiVersion: ai.brutor/config/v1
    kind: AgentIdentity
    metadata: {name: refund-bot, description: Issues refunds within policy}
    spec:
      memberOf:
        - systemRef: {name: refund-agent}        # an AISystem
          role: worker
        - groupRef: {name: support}               # a ResourceGroup
      credential:
        binding: token                            # any | token | mtls | pop
        issuerRef: {name: corp-oidc}              # an identity provider, by name
        subject: spiffe://corp/refund-bot
        requiredClaims: {azp: refund-bot}
      grants:
        - {actionType: mcp_tool, target: crm/issue_refund, effect: approval_required,
           constraints: {denyToolRisk: [destructive], rate: {max: 20, window: day}}}
        - {actionType: llm_call, target: "*", effect: allow}
      implementationName: refund-bot
      approvedVersions: ["2.4.*"]
      approvedBuilds: ["sha256:<64 hex>"]
      requireRelease: true
      owner: {label: Payments team}

`metadata.name` is the identity's name, unique among the tenant's identities
that are not deleted; a different name is a different identity (the old one
is pruned as a tombstone). Everything is stated in clear: nothing in an
identity is secret (its credentials are its issuer's, or API keys, which
stay imperative: `/v1/admin/api-keys`).

* `memberOf` is the one writer of the identity's resource-group
  memberships: AI Systems by `systemRef`, other groups by `groupRef`, with
  an optional role. A membership of a built-in group (Default) is the
  console's: shown under `unmanaged`, never changed.
* `grants` is a set keyed by `(actionType, target)`: the Community action
  types, each with the closed constraint schema the gateway enforces
  (camelCase: `maxDelegationDepth`, `rate`, `timeWindow`, and `denyToolRisk`
  for the action types whose targets have risk classes);
  targets as the gateway matches them (`*`, or a name), an `mcp_tool`
  target naming its MCP server by the server's name: `<server name>/<tool>`,
  the server a name or `*`, the tool a name or a glob of one
  (`kinds/mcp_names.py`; the apply writes the server's id, an export the
  name); a `skill_exec` target naming the skill by its name (`<skill
  name>[/<script>]`, every version of it) and an `a2a_call` target the agent
  card by its name, and an `llm_call` target the Model by its name, or `*`
  (`kinds/grant_names.py`). A grant of an action
  type an Enterprise feature adds is that feature's (`unmanaged`).
* `credential.requiredClaims` is a map keyed by claim names as the issuer
  writes them (`job_workflow_ref`, never renamed), of string, integer or
  boolean values; a decimal number (1.0) is refused with the integer to
  write, since the gateway compares a pinned value with the token's by type.
* `approvedVersions` and `approvedBuilds` are sets; a change to either is a
  change to the contract of every AI System the identity is a member of
  (`apply --mint-contracts`), written with the approval history.

Not in the spec: ids, `status` (revoke and suspend are actions), the
tombstone, counters, `source`, `autonomyLevel`. A prune deletes the
identity as a tombstone (its grants and memberships removed, its API keys
revoked: the plan states the counts), refused while a run in flight acts as
it or an approval hold of it is pending. Writes go through
`app/services/agent_identities.py`, as the admin API's do.
"""

from __future__ import annotations

from datetime import timezone
from typing import Any, Dict, List, Literal, Optional, Tuple

from fastapi import HTTPException
from pydantic import ConfigDict, Field, ValidationError, model_validator

from app.core import validation_errors

from app.api.v1.models.admin.agent_identity import (
    AgentEnforcementMode,
    AgentIdentityCreateRequest,
    AgentIdentityUpdateRequest,
    CredentialBinding,
)
from app.core.admin_user.permissions import Permission
from app.core.refusal import code_of
from app.database.models.agent_identity import (
    ACTION_A2A_CALL,
    ACTION_LLM_CALL,
    ACTION_MCP_TOOL,
    ACTION_SKILL_EXEC,
    AgentGrant,
    AgentIdentity,
    ResourceGroupAgentMember,
)
from app.database.models.resource_group import GroupType, ResourceGroup
from app.services import agent_identities as service
from app.services import agent_implementation as impl
from app.services import grant_constraints
from app.services import workload_presets
from app.services.config_as_code.kinds import closed, doc_case, grant_names, mcp_names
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

#: The action types a document grants (the Community ones).
ActionType = Literal["llm_call", "mcp_tool", "a2a_call", "skill_exec"]
COMMUNITY_ACTIONS = (ACTION_LLM_CALL, ACTION_MCP_TOOL, ACTION_A2A_CALL, ACTION_SKILL_EXEC)
Effect = Literal["allow", "deny", "approval_required"]


class AgentMembership(SpecModel):
    """One group the identity is a member of: an AI System or another group."""

    system_ref: Optional[NameRef] = Field(None, description="An AISystem, by name")
    group_ref: Optional[NameRef] = Field(None, description="A ResourceGroup, by name")
    role: Optional[str] = Field(None, min_length=1, max_length=50, description="The identity's role in the group")

    @model_validator(mode="after")
    def _one(self):
        if (self.system_ref is None) == (self.group_ref is None):
            raise ValueError("a membership names one group: systemRef or groupRef")
        return self


def _claims_problems(value: Any) -> List[Tuple[Optional[str], str]]:
    try:
        workload_presets.check_required_claims(value)
    except workload_presets.RequiredClaimsInvalid as e:
        return [(p["member"], p["problem"]) for p in e.problems]
    return []


#: The claims a workload token must carry: a map keyed by claim names (the
#: issuer's identifiers, never renamed) of string, integer or boolean values.
RequiredClaimsDoc = closed.vocabulary_block(
    _claims_problems, workload_presets.REQUIRED_CLAIMS_SCHEMA, workload_presets.REQUIRED_CLAIMS_DESCRIPTION,
    code="required_claims_invalid")


class AgentCredential(SpecModel):
    """How the identity authenticates (not secret: exported in clear)."""

    binding: CredentialBinding = Field("any", description="Which credential forms authenticate the identity")
    issuer_ref: Optional[NameRef] = Field(None, description="The identity provider issuing its workload tokens")
    subject: Optional[str] = Field(None, min_length=1, max_length=512, description="Its subject at that issuer")
    required_claims: RequiredClaimsDoc = Field(None)


#: A grant's constraints as a file writes them: the closed constraints of
#: the grant's action type, in camelCase.
GrantConstraintsDoc = closed.Tied(
    "action_type", grant_constraints.MODELS,
    "The action type's closed constraints (camelCase): maxDelegationDepth (0 to "
    f"{grant_constraints.MAX_DELEGATION_DEPTH}), rate (max, window: hour, day or month), timeWindow (days 0-6, "
    "start and end HH:MM), and denyToolRisk (" + ", ".join(grant_constraints.RISK_CLASSES) + ") for "
    + ", ".join(grant_constraints.RISK_ACTION_TYPES) + " grants",
    default=grant_constraints.GrantConstraints, what="the action type")


def _grant_ties(schema: Dict[str, Any]) -> None:
    schema["allOf"] = GrantConstraintsDoc.ties("constraints", "actionType")


class AgentGrantSpec(SpecModel):
    """What the identity may do: one grant, keyed by its action type and target."""

    action_type: ActionType = Field(..., description="The action the grant decides")
    target: str = Field("*", min_length=1, max_length=512,
                        description="What it applies to: `*`, or a name; an mcp_tool target is `<server name>/<tool>`, "
                                    "the server an MCPServer's name or `*`, the tool a name or a glob of one; a "
                                    "skill_exec target a Skill's name (`<skill name>[/<script>]`, every version), "
                                    "an a2a_call target an AgentCard's name, an llm_call target a Model's name")
    effect: Effect = Field(..., description="allow, deny or approval_required")
    constraints: GrantConstraintsDoc.annotation = Field(None)
    expires_at: Optional[str] = Field(None, description="When the grant lapses (ISO 8601)")

    model_config = ConfigDict(json_schema_extra=_grant_ties)

    @property
    def product_constraints(self) -> Optional[Dict[str, Any]]:
        """The constraints in the product's names (`max_delegation_depth`)."""
        return doc_case.to_product(self.constraints) if self.constraints else None


class AgentOwner(SpecModel):
    """Who answers for the identity."""

    user_ref: Optional[NameRef] = Field(None, description="An end user, by username")
    label: Optional[str] = Field(None, min_length=1, max_length=255, description="A sponsor, as text")


class AgentIdentitySpec(SpecModel):
    """An agent identity; `metadata.name` is its name."""

    member_of: List[AgentMembership] = Field(default_factory=list, description="The groups it is a member of")
    credential: AgentCredential = Field(default_factory=AgentCredential, description="How it authenticates")
    grants: List[AgentGrantSpec] = Field(default_factory=list, description="What it may do")
    implementation_name: Optional[str] = Field(
        None, description=AgentIdentityCreateRequest.model_fields["implementation_name"].description)
    approved_versions: List[str] = Field(
        default_factory=list, description=AgentIdentityCreateRequest.model_fields["approved_versions"].description)
    approved_builds: List[str] = Field(
        default_factory=list, description=AgentIdentityCreateRequest.model_fields["approved_builds"].description)
    require_release: bool = Field(False, description=AgentIdentityCreateRequest.model_fields["require_release"].description)
    default_deny: bool = Field(True, description="Whether an action no grant matches is denied")
    enforcement_mode: AgentEnforcementMode = Field("enforce", description="enforce, or dry_run (decisions logged only)")
    enabled: bool = Field(True, description="Whether the identity authenticates")
    expires_at: Optional[str] = Field(None, description="When the identity lapses (ISO 8601)")
    owner: Optional[AgentOwner] = Field(None, description="Who answers for it")


def _iso(value: Any) -> Optional[str]:
    """A moment in one canonical form (UTC, seconds): what a plan compares."""
    if value is None or value == "":
        return None
    if isinstance(value, str):
        value = service.parse_dt(value)
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")


def _member_key(m: Dict[str, Any]) -> Tuple[str, str]:
    return ("system", m["systemRef"]["name"]) if m.get("systemRef") else ("group", m["groupRef"]["name"])


def _refusal(document: str, path: str, error: HTTPException) -> Problem:
    detail = error.detail
    message = detail.get("message") if isinstance(detail, dict) else str(detail)
    # The members it names as the file writes them (`max_delegation_depth`: `maxDelegationDepth`).
    vocabulary = (*grant_constraints.COMMON_KEYS, "deny_tool_risk", "action_type", "expires_at")
    return Problem(document, path, doc_case.file_message(str(message), vocabulary), code_of(error) or "invalid")


class AgentIdentityKind(KindHandler):
    kind = "AgentIdentity"
    description = ("An agent identity: its memberships, credential binding, grants and release declaration "
                   "(/v1/admin/agent-identities)")
    spec_model = AgentIdentitySpec
    references_to = ("IdentityProvider", "EndUser", "Model", "MCPServer", "Skill", "AgentCard", "ResourceGroup",
                     "AISystem")
    unmanaged_fields = {
        "memberOf": "a membership of a built-in group (Default) is the console's: an apply leaves it as it is",
        "grants": "a grant of an action type an Enterprise feature adds is written by that feature's routes",
        "status": "revoked or suspended: an action (POST /v1/admin/agent-identities/{id}/revoke), not configuration",
    }
    permissions = KindPermissions(
        read=Permission.AGENT_IDENTITY_READ.value,
        create=Permission.AGENT_IDENTITY_WRITE.value,
        update=Permission.AGENT_IDENTITY_WRITE.value,
        delete=Permission.AGENT_IDENTITY_DELETE.value,
    )
    examples = ({
        "apiVersion": "ai.brutor/config/v1",
        "kind": "AgentIdentity",
        "metadata": {"name": "refund-bot", "description": "Issues refunds within policy"},
        "spec": {
            "memberOf": [{"systemRef": {"name": "refund-agent"}, "role": "worker"}],
            "credential": {"binding": "token"},
            "grants": [
                {"actionType": "llm_call", "target": "*", "effect": "allow"},
                {"actionType": "mcp_tool", "target": "crm/issue_refund", "effect": "approval_required"},
            ],
            "implementationName": "refund-bot",
            "approvedVersions": ["2.4.*"],
            "requireRelease": True,
            "owner": {"label": "Payments team"},
        },
    },)

    # -- documents ---------------------------------------------------------

    def references(self, spec: Any) -> List[Reference]:
        out: List[Reference] = []
        for i, m in enumerate(spec.member_of):
            if m.system_ref is not None:
                out.append(Reference("AISystem", m.system_ref.name, f"spec.memberOf[{i}].systemRef"))
            else:
                out.append(Reference("ResourceGroup", m.group_ref.name, f"spec.memberOf[{i}].groupRef"))
        if spec.credential.issuer_ref is not None:
            out.append(Reference("IdentityProvider", spec.credential.issuer_ref.name, "spec.credential.issuerRef"))
        if spec.owner is not None and spec.owner.user_ref is not None:
            out.append(Reference("EndUser", spec.owner.user_ref.name, "spec.owner.userRef"))
        for i, g in enumerate(spec.grants):
            if g.action_type == ACTION_MCP_TOOL:
                out += mcp_names.reference(g.target, f"spec.grants[{i}].target")
            out += grant_names.reference(g.action_type, g.target, f"spec.grants[{i}].target")
        return out

    def _live_id(self, ctx: Context, kind: str, name: str) -> Optional[str]:
        from app.services.config_as_code.kinds.references import resolve_live

        ids = resolve_live(ctx, kind, name)
        return ids[0] if len(ids) == 1 else None

    def normalize(self, ctx: Context, name: str, description: Optional[str], spec: Any) -> Dict[str, Any]:
        document = f"{self.kind}/{name}"
        problems: List[Problem] = []
        live = service.find_live_by_name(ctx.db, ctx.tenant_id, name)
        # Sets: one membership per group, one grant per (action type, target).
        seen_members, seen_grants = set(), set()
        for i, m in enumerate(spec.member_of):
            key = ("system", m.system_ref.name) if m.system_ref else ("group", m.group_ref.name)
            if key in seen_members:
                problems.append(Problem(document, f"spec.memberOf[{i}]", f"{key[1]!r} is listed twice", "invalid"))
            seen_members.add(key)
        for i, g in enumerate(spec.grants):
            key = (g.action_type, g.target)
            if key in seen_grants:
                problems.append(Problem(document, f"spec.grants[{i}]", f"a second grant of {g.action_type} on "
                                        f"{g.target!r}: a grant is keyed by its action type and target", "invalid"))
            seen_grants.add(key)
            target = g.target
            if g.action_type == ACTION_MCP_TOOL:
                wrong = mcp_names.problem(g.target, any_server=True, what="an mcp_tool target")
                if wrong:
                    problems.append(Problem(document, f"spec.grants[{i}].target", wrong, "grant_target_invalid"))
                    continue
                # The product's checks on the stored form (the server's id).
                target = mcp_names.stand_in(g.target, {})
            wrong = grant_names.problem(g.action_type, g.target)
            if wrong:
                problems.append(Problem(document, f"spec.grants[{i}].target", wrong, "grant_target_invalid"))
                continue
            try:
                service.check_grant(g.action_type, target, g.effect, g.product_constraints)
                _iso(g.expires_at)
            except HTTPException as e:
                problems.append(_refusal(document, f"spec.grants[{i}]", e))
        cred = spec.credential
        issuer_id = None
        if cred.issuer_ref is not None:
            issuer_id = self._live_id(ctx, "IdentityProvider", cred.issuer_ref.name)
        data = {
            "idp_server_id": issuer_id, "idp_subject": cred.subject, "required_claims": cred.required_claims,
            "credential_binding": cred.binding, "implementation_name": spec.implementation_name,
            "approved_versions": spec.approved_versions, "approved_builds": spec.approved_builds,
        }
        try:
            service.check_identity(ctx.db, ctx.tenant_id, live, data)
        except HTTPException as e:
            # A coded refusal is the credential's (preset, binding, claims, API
            # key); the declaration's and an unknown issuer's are the spec's.
            problems.append(_refusal(document, "spec.credential" if code_of(e) else "spec", e))
        try:
            _iso(spec.expires_at)
        except HTTPException as e:
            problems.append(_refusal(document, "spec.expiresAt", e))
        if issuer_id is not None and cred.subject:
            other = ctx.db.query(AgentIdentity.name).filter(
                AgentIdentity.idp_server_id == issuer_id, AgentIdentity.idp_subject == cred.subject,
                AgentIdentity.deleted_at.is_(None), AgentIdentity.name != name).first()
            if other is not None:
                problems.append(Problem(document, "spec.credential.subject", f"the identity {other[0]!r} has this "
                                        "issuer and subject", "subject_taken"))
        if live is None:
            from app.constants.tenant import TenantResourceTypes
            from app.services.tenant.tenant_service import TenantService

            try:
                TenantService.check_feature_access(ctx.db, ctx.tenant_id, "a2a")
                TenantService.check_quota(ctx.db, ctx.tenant_id, TenantResourceTypes.AGENT_IDENTITIES)
            except HTTPException as e:
                problems.append(_refusal(document, "metadata.name", e))
        if problems:
            raise Unplannable(problems)
        try:
            values = {
                "memberOf": [dump(m) for m in spec.member_of],
                "credential": {"binding": cred.binding, "issuerRef": dump(cred.issuer_ref) if cred.issuer_ref else None,
                               "subject": cred.subject, "requiredClaims": cred.required_claims},
                "grants": [{"actionType": g.action_type, "target": g.target, "effect": g.effect,
                            "constraints": g.constraints or None, "expiresAt": _iso(g.expires_at)}
                           for g in spec.grants],
                "implementationName": impl.normalise_implementation_name(spec.implementation_name),
                "approvedVersions": impl.validate_approved_versions(spec.approved_versions),
                "approvedBuilds": impl.validate_approved_builds(spec.approved_builds),
                "requireRelease": spec.require_release,
                "defaultDeny": spec.default_deny,
                "enforcementMode": spec.enforcement_mode,
                "enabled": spec.enabled,
                "expiresAt": _iso(spec.expires_at),
                "owner": dump(spec.owner) if spec.owner is not None and (spec.owner.user_ref or spec.owner.label) else None,
            }
        except impl.DeclarationError as e:
            raise Unplannable([Problem(document, "spec", str(e))]) from None
        try:
            return self._normalized(values)
        except ValidationError as e:
            # Where and what, never what the document holds (app/core/validation_errors.py).
            raise Unplannable([
                Problem(document, "spec", f"{validation_errors.dotted(err['loc'])}: {err['msg']}")
                for err in validation_errors.problems(e, values, AgentIdentitySpec)
            ]) from None

    def _normalized(self, values: Dict[str, Any]) -> Dict[str, Any]:
        values = dict(values)
        values["memberOf"] = sorted(({k: v for k, v in m.items() if v is not None} for m in values["memberOf"]),
                                    key=_member_key)
        values["grants"] = sorted(values["grants"], key=lambda g: (g["actionType"], g["target"]))
        return dump(AgentIdentitySpec.model_validate(values))

    # -- live state --------------------------------------------------------

    def find_by_name(self, ctx: Context, name: str, lock: bool) -> Optional[AgentIdentity]:
        return service.find_live_by_name(ctx.db, ctx.tenant_id, name, lock)

    def find_by_id(self, ctx: Context, resource_id: str, lock: bool) -> Optional[AgentIdentity]:
        row = service.find(ctx.db, ctx.tenant_id, resource_id, lock)
        # A tombstone is no live resource: its ownership is forgotten.
        return None if row is None or row.deleted_at is not None else row

    def list_live(self, ctx: Context) -> List[AgentIdentity]:
        return (ctx.db.query(AgentIdentity)
                .filter(AgentIdentity.tenant_id == ctx.tenant_id, AgentIdentity.deleted_at.is_(None))
                .order_by(AgentIdentity.name).all())

    def _memberships(self, ctx: Context, row: AgentIdentity) -> List[Tuple[ResourceGroupAgentMember, ResourceGroup]]:
        return (ctx.db.query(ResourceGroupAgentMember, ResourceGroup)
                .join(ResourceGroup, ResourceGroup.id == ResourceGroupAgentMember.group_id)
                .filter(ResourceGroupAgentMember.tenant_id == ctx.tenant_id,
                        ResourceGroupAgentMember.agent_id == row.id, ResourceGroup.tenant_id == ctx.tenant_id)
                .order_by(ResourceGroupAgentMember.id).all())

    def _grants(self, ctx: Context, row: AgentIdentity) -> List[AgentGrant]:
        return (ctx.db.query(AgentGrant)
                .filter(AgentGrant.tenant_id == ctx.tenant_id, AgentGrant.agent_id == row.id)
                .order_by(AgentGrant.action_type, AgentGrant.target, AgentGrant.id).all())

    def live_document(self, ctx: Context, row: AgentIdentity) -> Tuple[str, Optional[str], Dict[str, Any], List[str]]:
        from app.services.config_as_code.kinds.references import name_of

        warnings: List[str] = []
        members = []
        for m, g in self._memberships(ctx, row):
            if g.is_system:
                continue
            ref = {"systemRef": {"name": g.name}} if g.group_type == GroupType.AI_SYSTEM else {"groupRef": {"name": g.name}}
            members.append({**ref, "role": m.role})
        grants, seen = [], set()
        live_grants = self._grants(ctx, row)
        servers = mcp_names.server_names(ctx, [g.target for g in live_grants if g.action_type == ACTION_MCP_TOOL])
        cards = grant_names.card_names(ctx, [g.target for g in live_grants if g.action_type == ACTION_A2A_CALL])
        skills = grant_names.skill_names(ctx) if any(g.action_type == ACTION_SKILL_EXEC for g in live_grants) else set()
        models = grant_names.model_names(ctx) if any(g.action_type == ACTION_LLM_CALL for g in live_grants) else set()
        for g in live_grants:
            if g.action_type not in COMMUNITY_ACTIONS:
                continue
            if (g.action_type, g.target) in seen:
                warnings.append(f"AgentIdentity/{row.name}: a second grant of {g.action_type} on {g.target!r} "
                                "(a document states one; an apply keeps the first)")
                continue
            seen.add((g.action_type, g.target))
            target = g.target
            if g.action_type == ACTION_MCP_TOOL:
                target = mcp_names.to_document(g.target, servers, f"AgentIdentity/{row.name}: an mcp_tool grant",
                                               warnings)
            target = grant_names.to_document(g.action_type, target, cards, skills,
                                             f"AgentIdentity/{row.name}: a {g.action_type} grant", warnings, models)
            grants.append({"actionType": g.action_type, "target": target, "effect": g.effect,
                           "constraints": doc_case.to_file(g.constraints) if g.constraints else None,
                           "expiresAt": _iso(g.expires_at)})
        issuer = name_of(ctx, "IdentityProvider", row.idp_server_id) if row.idp_server_id else None
        owner = None
        if row.owner_user_id is not None or row.owner_label:
            user = name_of(ctx, "EndUser", str(row.owner_user_id)) if row.owner_user_id is not None else None
            owner = {"userRef": {"name": user} if user else None, "label": row.owner_label}
        spec = self._normalized({
            "memberOf": members,
            "credential": {"binding": row.credential_binding or "any",
                           "issuerRef": {"name": issuer} if issuer else None,
                           "subject": row.idp_subject, "requiredClaims": row.required_claims},
            "grants": grants,
            "implementationName": row.implementation_name,
            "approvedVersions": sorted(row.approved_versions or []),
            "approvedBuilds": sorted(row.approved_builds or []),
            "requireRelease": bool(row.require_release),
            "defaultDeny": bool(row.default_deny),
            "enforcementMode": row.enforcement_mode or "enforce",
            "enabled": bool(row.enabled),
            "expiresAt": _iso(row.expires_at),
            "owner": owner,
        })
        return row.name, row.description, spec, warnings

    def unmanaged(self, ctx: Context, row: AgentIdentity) -> Dict[str, Any]:
        out: Dict[str, Any] = {}
        builtin = [g.name for m, g in self._memberships(ctx, row) if g.is_system]
        if builtin:
            out["memberOf"] = [{"groupRef": {"name": n}} for n in builtin]
        others = [{"actionType": g.action_type, "target": g.target, "effect": g.effect}
                  for g in self._grants(ctx, row) if g.action_type not in COMMUNITY_ACTIONS]
        if others:
            out["grants"] = others
        if row.status != "active":
            out["status"] = row.status
        return out

    def contract_systems(self, ctx: Context, name: str, spec: Optional[Dict[str, Any]], row: Any) -> List[str]:
        """The AI Systems whose contract closure lists the identity: those it is
        (or will be) a member of."""
        out = {m["systemRef"]["name"] for m in (spec or {}).get("memberOf", []) if m.get("systemRef")}
        if row is not None:
            out |= {g.name for m, g in self._memberships(ctx, row) if g.group_type == GroupType.AI_SYSTEM}
        return sorted(out)

    def delete_effects(self, ctx: Context, row: AgentIdentity) -> List[str]:
        counts = service.delete_counts(ctx.db, ctx.tenant_id, row)
        return [f"kept as a tombstone: removes {counts['grants']} grant(s) and {counts['memberships']} "
                f"membership(s), revokes {counts['api_keys']} API key(s)"]

    # -- writes ------------------------------------------------------------

    def _fields(self, ctx: Context, description: Optional[str], spec: Any) -> Dict[str, Any]:
        from app.services.config_as_code.kinds import references

        cred = spec.credential
        owner_user = None
        if spec.owner is not None and spec.owner.user_ref is not None:
            owner_user = int(references.resolve_id(ctx, "EndUser", spec.owner.user_ref.name, "spec.owner.userRef"))
        return {
            "description": description,
            "owner_user_id": owner_user,
            "owner_label": spec.owner.label if spec.owner is not None else None,
            "idp_server_id": (references.resolve_id(ctx, "IdentityProvider", cred.issuer_ref.name,
                                                    "spec.credential.issuerRef") if cred.issuer_ref else None),
            "idp_subject": cred.subject,
            "default_deny": spec.default_deny,
            "enforcement_mode": spec.enforcement_mode,
            "implementation_name": spec.implementation_name,
            "approved_versions": spec.approved_versions,
            "approved_builds": spec.approved_builds,
            "require_release": spec.require_release,
            "required_claims": cred.required_claims,
            "credential_binding": cred.binding,
            "expires_at": spec.expires_at,
        }

    def create(self, ctx: Context, name: str, description: Optional[str], spec: Any) -> AgentIdentity:
        body = AgentIdentityCreateRequest(name=name, **self._fields(ctx, description, spec))
        row = service.create(ctx.request, ctx.db, ctx.admin, ctx.admin_type, ctx.tenant_id, body)
        if not spec.enabled:
            service.update(ctx.request, ctx.db, ctx.admin, ctx.admin_type, ctx.tenant_id, row, {"enabled": False})
        self._write_parts(ctx, row, spec)
        return row

    def update(self, ctx: Context, row: AgentIdentity, name: str, description: Optional[str],
               spec: Any) -> AgentIdentity:
        fields = self._fields(ctx, description, spec)
        body = AgentIdentityUpdateRequest(**fields, enabled=spec.enabled)
        # Every field as the document states it: a null clears it.
        data = {k: getattr(body, k) for k in (*fields, "enabled")}
        live = {k: v for k, v in row.to_dict().items()}
        if data["expires_at"] is not None and _iso(data["expires_at"]) == _iso(live.get("expires_at")):
            data.pop("expires_at")
        service.update(ctx.request, ctx.db, ctx.admin, ctx.admin_type, ctx.tenant_id, row, data)
        self._write_parts(ctx, row, spec)
        return row

    def _write_parts(self, ctx: Context, row: AgentIdentity, spec: Any) -> None:
        """The memberships and the grants, as sets: what the document no
        longer states is removed, what changed is changed in place."""
        from app.services.config_as_code.kinds import references

        args = (ctx.request, ctx.db, ctx.admin, ctx.admin_type, ctx.tenant_id)
        wanted: Dict[str, Optional[str]] = {}
        for i, m in enumerate(spec.member_of):
            kind, ref = ("AISystem", m.system_ref) if m.system_ref else ("ResourceGroup", m.group_ref)
            path = f"spec.memberOf[{i}].{'systemRef' if m.system_ref else 'groupRef'}"
            wanted[references.resolve_id(ctx, kind, ref.name, path)] = m.role
        for member, group in self._memberships(ctx, row):
            if group.is_system:
                continue
            if member.group_id not in wanted:
                service.remove_membership(*args, member)
            elif member.role != wanted[member.group_id]:
                service.set_membership_role(*args, row, member, wanted[member.group_id])
            wanted.pop(member.group_id, None)
        for group_id, role in wanted.items():
            service.add_membership(*args, row, group_id, role)

        # Keyed as stored: an mcp_tool target by its server's id, an
        # a2a_call target by the card's id.
        grants = {(g.action_type, self._stored_target(ctx, g, f"spec.grants[{i}].target")): g
                  for i, g in enumerate(spec.grants)}
        for live in self._grants(ctx, row):
            if live.action_type not in COMMUNITY_ACTIONS:
                continue
            g = grants.pop((live.action_type, live.target), None)
            if g is None:
                service.delete_grant(*args, live)
            elif (live.effect, live.constraints or None, _iso(live.expires_at)) != (
                    g.effect, g.product_constraints, _iso(g.expires_at)):
                service.update_grant(*args, row, live, g.effect, g.product_constraints, g.expires_at)
        for (_, target), g in grants.items():
            service.add_grant(*args, row, g.action_type, target, g.effect, g.product_constraints, g.expires_at)

    @staticmethod
    def _stored_target(ctx: Context, g: Any, path: str) -> str:
        """The stored form of a document's grant target."""
        if g.action_type == ACTION_MCP_TOOL:
            return mcp_names.to_stored(ctx, g.target, path)
        return grant_names.to_stored(ctx, g.action_type, g.target, path)

    def delete(self, ctx: Context, row: AgentIdentity) -> None:
        service.delete(ctx.request, ctx.db, ctx.admin, ctx.admin_type, ctx.tenant_id, row)

