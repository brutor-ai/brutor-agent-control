# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Pydantic models for the Agent Identity admin API.
"""

from typing import Annotated, Any, Dict, List, Literal, Optional

from pydantic import Field, ConfigDict, WithJsonSchema
from app.core.model_base import BrutorModel
from app.services.workload_presets import REQUIRED_CLAIMS_SCHEMA
from app.api.v1.models.admin.resource_fields import ResourceAuthorshipFields


# Declare the vocabularies the database already enforces.
#
# `AgentIdentity._v_source` / `_v_enforcement_mode` reject anything outside
# these sets on write, and the response model documented the real union in a
# COMMENT (`# enforce | dry_run`) while typing the field `str`. A comment is
# not a contract: the OpenAPI schema said "string", the generated TypeScript
# said `string`, and the Admin Console re-declared the union by hand.
#
# Third occurrence of this shape (after semantic-policy `action`/`mode`), so
# it is worth stating as a rule: if a validator constrains a column, the
# response model should say so — otherwise the constraint stops at the
# database and every consumer re-invents it without verification.
#
# Mirrors app/database/models/agent_identity.py::AGENT_SOURCES /
# ENFORCEMENT_MODES / AGENT_STATUSES.
AgentSource = Literal["manual", "idp", "discovered"]
AgentEnforcementMode = Literal["enforce", "dry_run"]
#: What an update may set; `deleted` is set only by the delete route.
AgentStatus = Literal["active", "suspended"]
#: What an identity can be: a tombstone is `deleted`.
AgentStoredStatus = Literal["active", "suspended", "deleted"]
#: Mirrors app.constants.agent_implementation.AgentImplTrust.
AgentReleaseTrust = Literal["verified", "declared"]
#: Mirrors app/database/models/agent_identity.py::CREDENTIAL_BINDINGS.
CredentialBinding = Literal["any", "token", "mtls", "pop"]
_BINDING_DESC = (
    "Which credential forms authenticate this agent: any (default); token (bearer tokens only: its "
    "certificates do not authenticate alone); mtls (only a verified certificate, alone or under a "
    "bearer token: a SPIFFE issuer with trust bundle sources, and no pinned claims); pop (only proof of "
    "possession: a DPoP-bound Brutor token or a certificate; the binding for a high-risk system's agents)."
)

_IMPL_NAME_DESC = (
    "The implementation name this identity's software must declare "
    "(lower-cased, [a-z0-9._-]{1,64}); null = not declared. Describes; never "
    "decides access."
)
_APPROVED_DESC = (
    "The release versions an approver accepts: exact versions or a "
    "prefix ending in '.*' (e.g. '1.4.*'). Stored sorted and de-duplicated. "
    "Empty = observe only. Part of the contract closure of every AI System "
    "the identity is a member of."
)
_REQUIRE_DESC = "A run that carries no implementation name/version is a finding."
_BUILDS_DESC = (
    "The builds an approver accepts, beside the versions: content digests of the agent's prompts, context and "
    "procedure, each 'sha256:' and 64 lower-case hex digits, at most 64. Stored sorted and de-duplicated. "
    "Empty = builds not pinned (only versions are checked). Part of the contract closure of every AI System "
    "the identity is a member of."
)
_CLAIMS_DESC = (
    "Claims a workload token must carry at its top level, each exactly equal "
    "(same JSON value and type), to authenticate as this agent: an object of "
    "1 to 20 members whose values are strings (at most 1024 characters), "
    "integers or booleans; iss, aud, exp, iat, nbf and jti cannot be pinned. "
    "A decimal number is refused, 1.0 too (a token's 1 never equals a pinned "
    "1.0): write the integer. null = no claim constraint."
)
#: Pinned claims as a create, an update and a response hold them; checked by
#: `workload_presets.check_required_claims` (422 required_claims_invalid).
RequiredClaims = Annotated[Optional[Dict[str, Any]], WithJsonSchema(
    {"anyOf": [REQUIRED_CLAIMS_SCHEMA, {"type": "null"}]})]


# ── Agent identities ────────────────────────────────────────────────────
class AgentIdentityCreateRequest(BrutorModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    description: Optional[str] = None
    owner_user_id: Optional[int] = None
    owner_label: Optional[str] = None
    idp_server_id: Optional[str] = None
    idp_subject: Optional[str] = None
    source: AgentSource = "manual"
    expires_at: Optional[str] = None  # ISO-8601
    default_deny: bool = True
    enforcement_mode: AgentEnforcementMode = "enforce"
    implementation_name: Optional[str] = Field(None, description=_IMPL_NAME_DESC)
    approved_versions: List[str] = Field(default_factory=list, description=_APPROVED_DESC)
    approved_builds: List[str] = Field(default_factory=list, description=_BUILDS_DESC)
    require_release: bool = Field(False, description=_REQUIRE_DESC)
    required_claims: RequiredClaims = Field(None, description=_CLAIMS_DESC)
    credential_binding: CredentialBinding = Field("any", description=_BINDING_DESC)


class AgentIdentityUpdateRequest(BrutorModel):

    model_config = ConfigDict(extra="forbid")
    name: Optional[str] = None
    description: Optional[str] = None
    owner_user_id: Optional[int] = None
    owner_label: Optional[str] = None
    idp_server_id: Optional[str] = None
    idp_subject: Optional[str] = None
    enabled: Optional[bool] = None
    status: Optional[AgentStatus] = None
    expires_at: Optional[str] = None
    default_deny: Optional[bool] = None
    enforcement_mode: Optional[AgentEnforcementMode] = None
    implementation_name: Optional[str] = Field(None, description=_IMPL_NAME_DESC)
    approved_versions: Optional[List[str]] = Field(None, description=_APPROVED_DESC)
    approved_builds: Optional[List[str]] = Field(None, description=_BUILDS_DESC + " null = not sent; [] clears.")
    require_release: Optional[bool] = Field(None, description=_REQUIRE_DESC)
    required_claims: RequiredClaims = Field(
        None, description=_CLAIMS_DESC + " An explicit null clears it."
    )
    credential_binding: Optional[CredentialBinding] = Field(None, description=_BINDING_DESC)


class AgentIdentityResponse(ResourceAuthorshipFields):
    id: str
    tenant_id: str
    name: str
    description: Optional[str] = None
    owner_user_id: Optional[int] = None
    owner_label: Optional[str] = None
    idp_server_id: Optional[str] = None
    idp_subject: Optional[str] = None
    source: AgentSource
    enabled: bool
    revoked_at: Optional[str] = None
    expires_at: Optional[str] = None
    status: AgentStoredStatus
    deleted_at: Optional[str] = Field(None, description="When the identity was deleted (a tombstone); null while it is not")
    deleted_by: Optional[str] = Field(None, description="The administrator who deleted it")
    default_deny: bool
    enforcement_mode: AgentEnforcementMode = "enforce"
    implementation_name: Optional[str] = Field(None, description=_IMPL_NAME_DESC)
    approved_versions: List[str] = Field(default_factory=list, description=_APPROVED_DESC)
    approved_builds: List[str] = Field(default_factory=list, description=_BUILDS_DESC)
    require_release: bool = Field(False, description=_REQUIRE_DESC)
    required_claims: RequiredClaims = Field(None, description=_CLAIMS_DESC)
    credential_binding: CredentialBinding = Field("any", description=_BINDING_DESC)
    certificate_denial_count: int = Field(
        0, description="The identity's live certificate denials (those whose certificate has not expired)"
    )
    created_by: Optional[str] = None
    created_at: Optional[str] = None
    updated_at: Optional[str] = None


class AgentIdentityListResponse(BrutorModel):
    agents: List[AgentIdentityResponse]
    total: int


class AgentIdentityDeletionResponse(BrutorModel):
    """What a delete did: the tombstone, and what went with the identity."""

    agent: AgentIdentityResponse
    grants_removed: int = Field(..., description="Grants removed (the audit entry keeps them)")
    memberships_removed: int = Field(..., description="Resource-group memberships removed (the audit entry keeps them)")
    api_keys_revoked: List[str] = Field(..., description="The ids of the identity's API keys this delete revoked")


# ── Releases ───────────────────────────────────────────────────────────
class AgentReleaseResponse(BrutorModel):
    """One observed release of the identity's software. Written by the core's
    run finaliser; `approved` and `name_matches` are derived at read time."""

    id: str
    agent_id: str
    name: str
    version: str
    build: Optional[str] = Field(None, description="git SHA or image digest; null = none declared")
    label: str = Field(..., description="name@version, plus #build when there is one")
    trust: AgentReleaseTrust
    first_seen_at: Optional[str] = None
    last_seen_at: Optional[str] = None
    run_count: int
    fingerprints: List[str] = Field(
        default_factory=list,
        description="Distinct implementation fingerprints seen for this release (at most 16)",
    )
    fingerprint_count: int
    approved: Optional[bool] = Field(
        None,
        description="Derived from approved_versions; null when the identity approves nothing (observe only)",
    )
    name_matches: Optional[bool] = Field(
        None, description="Whether the release's name is implementation_name; null when none is declared",
    )
    current: bool = Field(False, description="The release seen last")


class AgentReleaseListResponse(BrutorModel):
    agent_id: str
    implementation_name: Optional[str] = None
    approved_versions: List[str] = Field(default_factory=list)
    require_release: bool = False
    current_release_id: Optional[str] = None
    releases: List[AgentReleaseResponse]
    total: int


# ── Grants ──────────────────────────────────────────────────────────────
class AgentGrantCreateRequest(BrutorModel):
    model_config = ConfigDict(extra="forbid")

    action_type: str = Field(..., description="llm_call | mcp_tool | a2a_call | skill_exec")
    target: str = Field(
        "*",
        description=(
            "A glob over the action's target: the model, the agent card id, the skill id. An "
            "mcp_tool grant names the server and its tool, '<server id>/<tool>', each part a glob "
            "('mcp-01/read_*', 'mcp-01/*', '*/*'); one that names no server is refused (422)."
        ),
    )
    effect: str = Field(..., description="allow | deny | approval_required")
    constraints: Optional[Dict[str, Any]] = None
    expires_at: Optional[str] = None


class AgentGrantResponse(BrutorModel):
    id: str
    tenant_id: str
    agent_id: str
    action_type: str
    target: str
    effect: str
    constraints: Optional[Dict[str, Any]] = None
    enabled: bool
    expires_at: Optional[str] = None
    created_by: Optional[str] = None
    created_at: Optional[str] = None
    updated_at: Optional[str] = None
    revision: int = Field(..., description="1 when created, one more on every change")


def _grant_action_types() -> List[str]:
    from app.composition.hooks import GRANT_ACTION_TYPES, community_values

    return list(community_values(GRANT_ACTION_TYPES))


def _grant_constraint_keys() -> Dict[str, List[str]]:
    # The validator's own table: a key it accepts for an action type is
    # answered here with no second edit.
    from app.services.grant_constraints import keys_for

    return {action_type: list(keys_for(action_type)) for action_type in _grant_action_types()}


def _risk_classes() -> List[str]:
    from app.services.grant_constraints import RISK_CLASSES

    return list(RISK_CLASSES)


class McpToolChoice(BrutorModel):
    """A tool an `mcp_tool` grant can name, as its server reports it."""

    name: str
    description: str = ""


class McpToolServer(BrutorModel):
    """An MCP server of the tenant, with the tools an `mcp_tool` grant on it
    can name: the target is `<server_id>/<tool>`."""

    server_id: str = Field(description="The server part of an mcp_tool grant's target.")
    server_name: str
    system: bool = Field(description="A built-in system server (Agent Skills, Web Search).")
    tools: List[McpToolChoice] = Field(
        description="The tools the server reports (its discovered capabilities); empty when not discovered yet."
    )


class AgentGrantListResponse(BrutorModel):
    grants: List[AgentGrantResponse]
    total: int
    grant_action_types: List[str] = Field(
        default_factory=_grant_action_types,
        description="The action types a new grant may have.",
    )
    grant_constraint_keys: Dict[str, List[str]] = Field(
        default_factory=_grant_constraint_keys,
        description=(
            "For each action type a new grant may have, the constraint keys a grant of it "
            "accepts (any other key is refused)."
        ),
    )
    risk_classes: List[str] = Field(
        default_factory=_risk_classes,
        description="The tool-risk classes the deny_tool_risk constraint takes.",
    )
    mcp_tool_servers: List[McpToolServer] = Field(
        default_factory=list,
        description=(
            "The tenant's MCP servers (its own, shared and built-in system servers), each with the "
            "tools it reports. An mcp_tool grant names one server's tool: '<server_id>/<tool>', each "
            "part a name or a glob of one; a tool of the same name on another server is another target."
        ),
    )


# ── Memberships ─────────────────────────────────────────────────────────
class AgentMembershipCreateRequest(BrutorModel):
    model_config = ConfigDict(extra="forbid")

    group_id: str
    role: Optional[str] = "member"


class AgentMembershipResponse(BrutorModel):
    id: int
    tenant_id: str
    agent_id: str
    group_id: str
    role: Optional[str] = None
    added_by: Optional[str] = None
    joined_at: Optional[str] = None


class AgentMembershipListResponse(BrutorModel):
    memberships: List[AgentMembershipResponse]
    total: int


# ── Pinned claims: the check a save makes ──────────────────────────────
class RequiredClaimsCheckRequest(BrutorModel):
    model_config = ConfigDict(extra="forbid")
    required_claims: Optional[Dict[str, Any]] = Field(None, description=_CLAIMS_DESC)
    idp_server_id: Optional[str] = Field(
        None, description="The identity's issuer, to check what its workload preset needs pinned; null for none"
    )


class RequiredClaimProblem(BrutorModel):
    member: Optional[str] = Field(None, description="The claim's name; null for a problem of the whole set")
    problem: str


class RequiredClaimsCheckResponse(BrutorModel):
    valid: bool = Field(..., description="Whether a create or update would accept these claims")
    problems: List[RequiredClaimProblem] = Field(
        default_factory=list,
        description="What a save would refuse the claim set for (422 required_claims_invalid, the same list)",
    )
    preset_problem: Optional[str] = Field(
        None,
        description=(
            "What the issuer's workload preset needs pinned and the claims do not "
            "(422 required_claims_missing_for_preset at save); judged once `problems` is empty"
        ),
    )


# ── Certificate denials ─────────────────────────────────────────────────
class CertificateDenialCreateRequest(BrutorModel):
    """Deny one certificate of the agent before it expires: by its leaf
    (`certificate_pem`: the control plane computes its `x5t#S256`, reads its
    SPIFFE ID, which must be the agent's subject, and its notAfter) or by its
    `x5t_s256`; exactly one of the two."""

    model_config = ConfigDict(extra="forbid")
    certificate_pem: Optional[str] = Field(None, description="The leaf certificate as PEM (one certificate, at most 64 KiB)")
    x5t_s256: Optional[str] = Field(
        None, description="RFC 8705 x5t#S256 of the leaf: 43 base64url characters (SHA-256 of the DER), no padding"
    )
    reason: str = Field(..., description="Why the certificate is denied, 1 to 500 characters (recorded)")


class CertificateDenialResponse(BrutorModel):
    id: str
    agent_id: str
    x5t_s256: str
    spiffe_id: Optional[str] = Field(None, description="The certificate's SPIFFE ID, when denied from the certificate")
    not_after: Optional[str] = Field(None, description="The certificate's notAfter, when denied from the certificate")
    reason: str
    created_by: str
    created_at: Optional[str] = None


class CertificateDenialListResponse(BrutorModel):
    """The agent's denials, newest first (a bounded page), and how many it has."""

    denials: List[CertificateDenialResponse]
    total: int
