# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Agent Skill Pydantic Models for API Requests/Responses

Covers:
- Skill CRUD (create, update, detail, list)
- Lifecycle transitions (publish, deprecate, archive, validate)
- Group assignment (via resource_group_agent_skills association)
- Execution responses (status, detail)
- Search & filtering

Follows the agentskills.io specification for field naming and constraints.

Access control:
- Skills are assigned to Resource Groups via the resource_group_agent_skills
  association table (same pattern as LLM models and server configs).
- Governance (limits, approval, execution mode) lives on the ResourceGroup.
- There is no separate binding concept.
"""

from typing import Annotated, Optional, List, Dict, Any, Literal
from pydantic import Field, field_validator, ConfigDict
from app.core.model_base import BrutorModel

from app.api.v1.pagination import OffsetPage
from app.constants.agent_skill_block_list import BlockKind, BlockMatch
from app.api.v1.models.admin import limits_documents
from app.api.v1.models.admin.governance_documents import _DescribedBy

from app.services import agent_skill_egress, agent_skill_paths, agent_skill_risk, release_scope
from app.services.agent_skill_format import gateway as skill_gateway
from app.services.agent_skill_format import names as skill_names
from app.services.agent_skill_format import sidecar as skill_sidecar
from app.services.agent_skill_format import skill_md as skill_md_format
from app.services.pricing import object_or_none, skill_pricing


# =============================================================================
# Shared Validators
# =============================================================================

ALLOWED_SKILL_STATUSES = ['draft', 'validated', 'published', 'deprecated', 'archived']

ALLOWED_EXECUTION_STATUSES = [
    'pending', 'running', 'completed', 'failed', 'cancelled', 'timed_out'
]

ALLOWED_APPROVAL_STATUSES = [
    'not_required', 'pending', 'approved', 'rejected', 'expired'
]


SKILL_PRICING_DESCRIPTION = (
    "Declared price of one invocation of this skill, in `currency` (an ISO 4217 code: USD, or any "
    "other currency the tenant has an exchange rate for): "
    "{\"currency\": \"USD\", \"per_invocation\": 0.15, \"charge_on\": \"success\", \"source\": \"...\"}. "
    "At least 0 with at most four more decimals than the currency's minor unit (USD six) and at "
    "most 1000 US dollars once converted at the tenant's rate; 0 is declared free; stored in US "
    "dollars with the declared currency, amount and rate beside it. `charge_on` \"success\" charges only "
    "an invocation that succeeds (the default, \"dispatch\", charges every invocation that runs). "
    "Without per_invocation the skill is unpriced and the table is stored as null; null on PATCH "
    "removes it. The price belongs to the skill, not to a published version: it can be changed on a "
    "published skill. Refused with 422 skill_pricing_invalid and the offending field and problem."
)


def _normalised_skill_pricing(value: Any) -> Optional[Dict[str, Any]]:
    """Null or an object; the route validates and converts the rest."""
    return object_or_none(value, skill_pricing.REFUSAL_CODE, "pricing")


def _validate_skill_name(v: str) -> str:
    """The Agent Skills name rule (`agent_skill_format/names.py`): 1-64
    characters of a-z, 0-9 and '-', no '-' first or last, no '--'."""
    return skill_names.validate_name(v)


def _validate_semver(v: str) -> str:
    return skill_sidecar.validate_version(v)


def _spec_field(field: str, value: Any) -> Any:
    """One of the specification's optional fields, by the format's rule
    (`agent_skill_format/skill_md.py`); None is absent."""
    if value is None:
        return None
    probe = {"name": "x", "description": "x", field.replace("-", "_"): value}
    found = [d for d in skill_md_format.field_diagnostics(skill_md_format.SkillFields(**probe))
             if d.field == field]
    if found:
        raise ValueError(" ".join(d.message for d in found))
    return value


def _spec_metadata(value: Optional[Dict[str, Any]]) -> Optional[Dict[str, str]]:
    if not value:
        return None
    return _spec_field("metadata", value)


def _gateway(value: Any) -> Dict[str, Any]:
    try:
        return skill_gateway.canonical(value)
    except skill_gateway.GatewayConfigRefused as e:
        raise ValueError(str(e)) from None


def _body(v: str) -> str:
    found = skill_md_format.body_diagnostics(v)
    if found:
        raise ValueError(" ".join(d.message for d in found))
    return v


def _description(v: str) -> str:
    found = [d for d in skill_md_format.field_diagnostics(skill_md_format.SkillFields(name="x", description=v))
             if d.field == "description"]
    if found:
        raise ValueError(" ".join(d.message for d in found))
    return v


_COMPATIBILITY_DESCRIPTION = (
    "The environment the skill needs (Agent Skills `compatibility`): a string of 1-500 characters, "
    "for example 'Requires git, docker and internet access'."
)
_ALLOWED_TOOLS_DESCRIPTION = (
    "The tools pre-approved for the skill (Agent Skills `allowed-tools`, experimental): one string, the "
    "tools separated by spaces, stored as written, for example 'Bash(git:*) Read'. Not a grant: the "
    "gateway's own policies decide what runs."
)
_METADATA_DESCRIPTION = (
    "The Agent Skills `metadata`: a map of string keys to string values, the author's own (at most 128 "
    "entries; keys in brutor.ai/ and io.modelcontextprotocol/ are reserved). It carries no product "
    "setting: those are gateway_config."
)
_GATEWAY_DESCRIPTION = (
    "The version's gateway settings (part of its content): approval_required, required_mcp_servers, "
    "required_llm_models, oauth_scopes_required, rate_limit_tier, tags, category, icon_name, input_schema, "
    "parameters. An unknown key is refused. Exported in brutor.skill.yaml (`gateway:`)."
)


_RISK_DESCRIPTION = (
    "The version's declared tool-risk classes: any of destructive, idempotent, open_world, "
    "read_only, stored sorted without duplicates. [] is declared: none. null (the default) is "
    "not declared: the Core Gateway treats the risk as unknown, so a group whose grants deny a "
    "risk class refuses the skill. Part of the version's content, fixed once it is not a draft."
)

_EGRESS_DESCRIPTION = (
    "Where the version's scripts may connect: rules of {\"host\": \"api.example.com\" | "
    "\"*.example.com\", \"ports\": [443]} or {\"cidr\": \"8.8.4.0/24\", \"ports\": [443]}; "
    "ports default to [443]. A private destination (a network that covers an address that is not "
    "public: private, shared, link-local, unique-local, ...; or a private name: *.internal, *.local, ...) "
    "is saved only inside the private networks and names the operator declares for the installation "
    "(BRUTOR_SKILL_RUNNER_EGRESS_PRIVATE_NETWORKS, read by the Control Plane and the skill runner); "
    "a cloud metadata address only when declared exactly; loopback never. "
    "Empty (the default) allows no network at all. Stored canonical; "
    "part of the version's content, fixed once it is not a draft."
)


# =============================================================================
# Nested Response Models
# =============================================================================


#: A skill's tenant-wide limits: a skill limits document (`execution`).
SkillTenantLimits = Annotated[Dict[str, Any], _DescribedBy(limits_documents.SkillLimitsDocument)]

TENANT_LIMITS_DESCRIPTION = (
    "The skill's limits across the tenant, a skill limits document: executions a day and a month and the "
    "warning percentages (`execution`). Every group's limits on the skill are folded with them, the most "
    "restrictive applying. A key the gateway does not read is refused."
)


def _skill_tenant_limits(value: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    problem = limits_documents.problem(limits_documents.SkillLimitsDocument, value) if value is not None else None
    if problem:
        raise ValueError(problem)
    return value


class AgentSkillGroupInfo(BrutorModel):
    """Nested group information in skill responses"""
    id: str
    name: str
    display_name: Optional[str] = None
    group_type: Optional[str] = None
    is_active: bool
    parent_group_id: Optional[str] = None

    class Config:
        from_attributes = True


class ExecutionSummary(BrutorModel):
    """Nested execution summary in responses"""
    id: str
    skill_name: Optional[str] = None
    skill_version: Optional[str] = None
    skill_content_hash: Optional[str] = None
    execution_status: str
    approval_status: str
    duration_ms: Optional[int] = None
    total_tokens: Optional[int] = None
    estimated_cost_usd: Optional[float] = None
    error_type: Optional[str] = None
    error_message: Optional[str] = None
    started_at: str
    completed_at: Optional[str] = None

    class Config:
        from_attributes = True


# =============================================================================
# Skill Create / Update
# =============================================================================

class AgentSkillCreate(BrutorModel):
    """
    Request model for creating an Agent Skill

    Follows agentskills.io spec for field naming:
    - name: the directory name (Agent Skills name rule)
    - description: 1-1024 chars
    - skill_md_content: the SKILL.md body (below the frontmatter), stored as sent
    - metadata: the specification's string-to-string map
    - gateway_config: the version's gateway settings
    """
    model_config = ConfigDict(extra="forbid")

    # Spec fields
    name: str = Field(
        ..., min_length=1, max_length=64,
        description="Skill name (Agent Skills): 1-64 characters of a-z, 0-9 and '-', no '-' first or "
                    "last, no '--'; a digit first is allowed. Example: 'query-sales-data'"
    )
    description: str = Field(
        ..., min_length=1, max_length=1024,
        description="Human-readable description of what this skill does"
    )
    skill_md_content: str = Field(
        ...,
        description="The SKILL.md body below the YAML frontmatter, stored as sent (spec recommends <5000 "
                    "tokens; at most 500,000 characters; may be empty, as in the specification's minimal "
                    "example)"
    )

    # Spec optional fields
    license: Optional[str] = Field(
        None, max_length=1024,
        description="License name or the name of a bundled licence file: 'Apache-2.0', 'Proprietary. "
                    "LICENSE.txt has complete terms'"
    )
    compatibility: Optional[str] = Field(None, max_length=500, description=_COMPATIBILITY_DESCRIPTION)
    allowed_tools: Optional[str] = Field(None, description=_ALLOWED_TOOLS_DESCRIPTION)
    tenant_limits: Optional[SkillTenantLimits] = Field(None, description=TENANT_LIMITS_DESCRIPTION)
    tenant_governance: Optional[Dict[str, Any]] = Field(
        None,
        description=(
            "A policy on the skill itself. Not available in this release: only an empty value "
            "is accepted. A group's skill governance, the skill's metadata and its assignment to "
            "a group are what the gateway applies."
        ),
    )

    # Versioning
    version: str = Field(
        default="1.0.0", max_length=50,
        description="Semantic version (major.minor.patch)"
    )

    # The specification's metadata, and the version's gateway settings
    metadata: Optional[Dict[str, Any]] = Field(None, description=_METADATA_DESCRIPTION)
    gateway_config: Optional[Dict[str, Any]] = Field(None, description=_GATEWAY_DESCRIPTION)

    # Group assignments (via resource_group_agent_skills association table)
    group_ids: Optional[List[str]] = Field(
        None,
        description="Resource Group IDs to assign this skill to. "
                    "Empty/null = no group: the skill reaches no caller until it is assigned."
    )

    # How this skill is consumed over MCP
    disclosure_mode: str = Field(
        default="progressive",
        description="progressive (L1→L3 model orchestration, the supported path), "
                    "execute (legacy one-shot, deprecated), or both (transition)."
    )

    # Whether run policies may rely on the skill's outputs as facts
    trusted_fact_source: Optional[bool] = Field(
        default=None,
        description="Whether run policies may rely on this skill's outputs as facts; one flag for every "
                    "version of the skill. Setting it needs agent_skill:update and run_policy:manage. "
                    "Omitted: a new version keeps the skill's current trust (off for a new skill)."
    )

    # Whether the skill is available for execution once published
    enabled: bool = Field(
        default=True,
        description="Whether the skill is available for execution once it is published. A disabled "
                    "skill is in no catalog and is not served; an update turns it on or off.",
    )

    # Declared price per invocation (a property of the skill, not a version)
    pricing: Optional[Dict[str, Any]] = Field(default=None, description=SKILL_PRICING_DESCRIPTION)

    @field_validator('pricing', mode='before')
    @classmethod
    def _pricing_normalised(cls, value: Any) -> Optional[Dict[str, Any]]:
        return _normalised_skill_pricing(value)
    egress_allowlist: List[Dict[str, Any]] = Field(default_factory=list, description=_EGRESS_DESCRIPTION)
    risk_classes: Optional[List[str]] = Field(None, description=_RISK_DESCRIPTION)

    # Validators
    @field_validator('egress_allowlist')
    @classmethod
    def _canonical_egress(cls, value: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        return agent_skill_egress.canonical(value)

    @field_validator('risk_classes')
    @classmethod
    def _canonical_risk(cls, value: Optional[List[str]]) -> Optional[List[str]]:
        return agent_skill_risk.canonical(value)

    @field_validator('tenant_governance')
    @classmethod
    def _no_skill_policy(cls, value: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
        if value:
            raise ValueError(release_scope.SKILL_POLICY)
        return value

    _tenant_limits = field_validator('tenant_limits')(_skill_tenant_limits)

    @field_validator('name')
    @classmethod
    def validate_name(cls, v: str) -> str:
        return _validate_skill_name(v)

    @field_validator('disclosure_mode')
    @classmethod
    def validate_disclosure_mode(cls, v: str) -> str:
        allowed = {"progressive", "execute", "both"}
        if v not in allowed:
            raise ValueError(f"disclosure_mode must be one of {sorted(allowed)}")
        return v

    @field_validator('version')
    @classmethod
    def validate_version(cls, v: str) -> str:
        return _validate_semver(v)

    @field_validator('skill_md_content')
    @classmethod
    def validate_skill_md(cls, v: str) -> str:
        return _body(v)

    @field_validator('description')
    @classmethod
    def _description(cls, v: str) -> str:
        return _description(v)

    @field_validator('license', 'compatibility', 'allowed_tools')
    @classmethod
    def _spec_text(cls, v: Optional[str], info) -> Optional[str]:
        return _spec_field('allowed-tools' if info.field_name == 'allowed_tools' else info.field_name, v)

    @field_validator('metadata')
    @classmethod
    def _metadata(cls, v: Optional[Dict[str, Any]]) -> Optional[Dict[str, str]]:
        return _spec_metadata(v)

    @field_validator('gateway_config')
    @classmethod
    def _gateway_config(cls, v: Optional[Dict[str, Any]]) -> Dict[str, Any]:
        return _gateway(v)


class AgentSkillUpdate(BrutorModel):
    """
    Request model for updating an Agent Skill (partial update)

    Only fields included in the request body are applied. Only a draft's
    content can change; on any other version only `enabled`,
    `tenant_limits` and `group_ids` are accepted (a change is a new version:
    `POST /{id}/versions`). Standard distribution has its own route
    (`PUT /{id}/distribution`).
    """

    model_config = ConfigDict(extra="forbid")
    # `name` and `version` are editable on a DRAFT skill. Both are
    # rejected outright on a published one by the immutability guard in
    # the endpoint, so the pair stays stable for anything a client could
    # already be depending on. They were previously absent here while the
    # admin form sent them, so an edit reported success and changed
    # nothing — a silent no-op is worse than a refusal.
    name: Optional[str] = Field(
        None, min_length=1, max_length=64,
        description="Skill name (Agent Skills name rule)."
    )
    version: Optional[str] = Field(
        None, max_length=50,
        description="Semantic version (major.minor.patch)"
    )
    description: Optional[str] = Field(
        None, min_length=1, max_length=1024,
        description="Updated description"
    )
    skill_md_content: Optional[str] = Field(
        None,
        description="Updated SKILL.md body, stored as sent"
    )
    license: Optional[str] = Field(None, max_length=1024)
    compatibility: Optional[str] = Field(None, max_length=500, description=_COMPATIBILITY_DESCRIPTION)
    allowed_tools: Optional[str] = Field(None, description=_ALLOWED_TOOLS_DESCRIPTION)
    metadata: Optional[Dict[str, Any]] = Field(None, description=_METADATA_DESCRIPTION)
    gateway_config: Optional[Dict[str, Any]] = Field(None, description=_GATEWAY_DESCRIPTION)
    enabled: Optional[bool] = None
    trusted_fact_source: Optional[bool] = Field(
        None, description="Whether run policies may rely on the skill's outputs as facts (every version); "
                          "needs agent_skill:update and run_policy:manage"
    )
    tenant_limits: Optional[SkillTenantLimits] = Field(None, description=TENANT_LIMITS_DESCRIPTION)
    tenant_governance: Optional[Dict[str, Any]] = Field(
        None, description="A policy on the skill itself. Not available in this release: only an empty value is accepted."
    )
    disclosure_mode: Optional[str] = Field(
        None,
        description="Consumption mode over MCP: progressive | execute | both."
    )

    # Declared price per invocation (a property of the skill, not a version)
    pricing: Optional[Dict[str, Any]] = Field(default=None, description=SKILL_PRICING_DESCRIPTION)

    @field_validator('pricing', mode='before')
    @classmethod
    def _pricing_normalised(cls, value: Any) -> Optional[Dict[str, Any]]:
        return _normalised_skill_pricing(value)

    @field_validator('tenant_governance')
    @classmethod
    def _no_skill_policy(cls, value: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
        if value:
            raise ValueError(release_scope.SKILL_POLICY)
        return value

    _tenant_limits = field_validator('tenant_limits')(_skill_tenant_limits)

    @field_validator('name')
    @classmethod
    def validate_name(cls, v: Optional[str]) -> Optional[str]:
        return v if v is None else _validate_skill_name(v)

    @field_validator('version')
    @classmethod
    def validate_version(cls, v: Optional[str]) -> Optional[str]:
        return v if v is None else _validate_semver(v)

    egress_allowlist: Optional[List[Dict[str, Any]]] = Field(None, description=_EGRESS_DESCRIPTION)
    # Sent as null: not declared. Left out: unchanged.
    risk_classes: Optional[List[str]] = Field(None, description=_RISK_DESCRIPTION)

    @field_validator('egress_allowlist')
    @classmethod
    def _canonical_egress(cls, value: Optional[List[Dict[str, Any]]]) -> Optional[List[Dict[str, Any]]]:
        return None if value is None else agent_skill_egress.canonical(value)

    @field_validator('risk_classes')
    @classmethod
    def _canonical_risk(cls, value: Optional[List[str]]) -> Optional[List[str]]:
        return agent_skill_risk.canonical(value)

    @field_validator('disclosure_mode')
    @classmethod
    def validate_disclosure_mode(cls, v):
        if v is not None and v not in {"progressive", "execute", "both"}:
            raise ValueError("disclosure_mode must be one of ['both', 'execute', 'progressive']")
        return v

    # Group assignments (replaces existing)
    group_ids: Optional[List[str]] = Field(
        None,
        description="The skill's groups: the assignments that are new are added, those that are "
                    "gone are removed, and the others keep their per-skill settings. "
                    "Null/omitted = no change."
    )

    @field_validator('skill_md_content')
    @classmethod
    def validate_skill_md(cls, v: Optional[str]) -> Optional[str]:
        return v if v is None else _body(v)

    @field_validator('description')
    @classmethod
    def _description(cls, v: Optional[str]) -> Optional[str]:
        return v if v is None else _description(v)

    @field_validator('license', 'compatibility', 'allowed_tools')
    @classmethod
    def _spec_text(cls, v: Optional[str], info) -> Optional[str]:
        return _spec_field('allowed-tools' if info.field_name == 'allowed_tools' else info.field_name, v)

    @field_validator('metadata')
    @classmethod
    def _metadata(cls, v: Optional[Dict[str, Any]]) -> Optional[Dict[str, str]]:
        return _spec_metadata(v)

    @field_validator('gateway_config')
    @classmethod
    def _gateway_config(cls, v: Optional[Dict[str, Any]]) -> Dict[str, Any]:
        return _gateway(v)


# =============================================================================
# Lifecycle Requests
# =============================================================================

class SkillNewVersionRequest(BrutorModel):
    """Create a new draft version of a skill, copied from the version addressed."""

    model_config = ConfigDict(extra="forbid")

    version: Optional[str] = Field(
        None, max_length=50,
        description="The new version (major.minor.patch), higher than the version it is copied "
                    "from. Omitted: the next patch after the highest version of the skill's name.",
    )

    @field_validator('version')
    @classmethod
    def validate_version(cls, v: Optional[str]) -> Optional[str]:
        return v if v is None else _validate_semver(v)


class SkillPublishRequest(BrutorModel):
    """Publish a skill (DRAFT/VALIDATED -> PUBLISHED)"""
    skill_id: str = Field(..., description="Skill ID to publish")


class SkillDeprecateRequest(BrutorModel):
    """Deprecate a published skill"""

    model_config = ConfigDict(extra="forbid")

    skill_id: str = Field(..., description="Skill ID to deprecate")
    reason: str = Field(
        ..., min_length=1, max_length=1024,
        description="Deprecation reason (e.g. 'Superseded by v2.0.0')"
    )


class SkillValidateRequest(BrutorModel):
    """Trigger validation on a skill"""
    skill_id: str = Field(..., description="Skill ID to validate")


class SkillBulkDeleteRequest(BrutorModel):
    """Delete several skills in one call.

    Published skills are skipped (not an error) — they must be
    deprecated then archived before deletion, matching the single
    DELETE guard. The response reports which ids were deleted and
    which were skipped with a reason."""

    model_config = ConfigDict(extra="forbid")

    skill_ids: List[str] = Field(
        ..., min_length=1, max_length=500,
        description="IDs of the skills to delete (1-500 per call)"
    )


class SkillBulkDeleteSkipped(BrutorModel):
    """One skill that the bulk delete could not remove."""
    skill_id: str = Field(..., description="Skill ID that was skipped")
    reason: str = Field(..., description="Why it was skipped")


class SkillBulkDeleteResponse(BrutorModel):
    """Outcome of a bulk delete."""
    deleted: List[str] = Field(default_factory=list, description="IDs successfully deleted")
    skipped: List[SkillBulkDeleteSkipped] = Field(
        default_factory=list, description="Skills that were not deleted, with reasons"
    )
    deleted_count: int = Field(0, description="Number of skills deleted")
    skipped_count: int = Field(0, description="Number of skills skipped")


# =============================================================================
# Skill Response Models
# =============================================================================

class SkillBlockMark(BrutorModel):
    """The live entry of the block list that holds for a version or a source."""

    id: str = Field(..., description="skb-<ULID> (GET /skill-admission/block-list/{id})")
    kind: BlockKind
    value: str = Field(..., description="The content hash, or the key of the repository or owner")
    matched_by: BlockMatch = Field(
        ..., description="content_hash: this very version. files: a blocked version has the same files, byte for byte, "
                         "under another version number or with other settings. repository: it came from there.")
    reason: str
    created_by: str
    created_at: str


class SkillRescanFinding(BrutorModel):
    """A published version whose newest complete scan has findings the
    admission policy blocks: it would not be published now."""

    scanner_id: str
    evidence_id: str = Field(..., description="The scan evidence (GET /agent-skills/{id}/scans)")
    max_severity: Optional[str] = None
    findings_count: int
    scanned_at: str
    switched_off: bool = Field(..., description="The version was switched off for it (the policy's on_bad_rescan) and "
                                                "is still off. Copies already distributed are not recalled.")


class AgentSkillResponse(BrutorModel):
    """
    Full skill response for admin API.
    Matches AgentSkill.to_dict() output.
    """
    # Identity
    id: str
    tenant_id: str
    name: str
    description: str
    version: str
    status: str  # SkillStatus value
    enabled: bool
    distribution_enabled: bool = False  # standard distribution (PUT /{id}/distribution)
    rescan_finding: Optional[SkillRescanFinding] = Field(
        None, description="Set while the newest scan of a published version has findings the admission policy blocks "
                          "and no exception accepts.")
    blocked: Optional[SkillBlockMark] = Field(
        None, description="Set while the block list has a live entry for the version's content or its repository: it is "
                          "not published, switched on, distributed or exported. A version that was running before "
                          "a repository was blocked goes on until it is revoked.")
    repository: Optional["SkillRepositoryState"] = Field(
        None, description="Whether the repository it came from still holds its files. Only for the newest version a skill "
                          "source has of a skill, once it is published; null for any other.")
    trusted_fact_source: bool = False  # run policies may rely on its outputs as facts
    disclosure_mode: str = "progressive"  # consumption mode over MCP

    # Spec fields
    license: Optional[str] = None
    compatibility: Optional[str] = Field(None, description=_COMPATIBILITY_DESCRIPTION)
    allowed_tools: Optional[str] = Field(None, description=_ALLOWED_TOOLS_DESCRIPTION)
    metadata: Optional[Dict[str, str]] = Field(None, description=_METADATA_DESCRIPTION)
    gateway_config: Dict[str, Any] = Field(default_factory=dict, description=_GATEWAY_DESCRIPTION)
    tenant_limits: Optional[Dict[str, Any]] = None
    tenant_governance: Optional[Dict[str, Any]] = None
    pricing: Optional[Dict[str, Any]] = None  # declared price per invocation, as declared
    # The same price as stored and charged (US dollars, with `declared`).
    pricing_normalised: Optional[Dict[str, Any]] = None

    # Content (optionally included)
    skill_md_content: Optional[str] = None
    skill_md: Optional[str] = Field(
        None, description="The canonical SKILL.md (the six Agent Skills fields, then the body): what "
                          "every export serves, byte for byte. Null for a version that does not conform.")
    skill_md_hash: str

    # Content addressing: fixed once the version is not a draft
    egress_allowlist: List[Dict[str, Any]] = Field(
        default_factory=list,
        description="Where the version's scripts may connect, canonical: {host, ports} or "
                    "{cidr, ports} rules ([] = nowhere)",
    )
    risk_classes: Optional[List[str]] = Field(None, description=_RISK_DESCRIPTION)
    content_hash: Optional[str] = Field(
        None, description="SHA-256 of content_manifest: the version's identity. Null while a draft."
    )
    content_manifest: Optional[str] = Field(
        None, description="The version's content manifest (brutor-skill-manifest 2: every field, the "
                          "canonical SKILL.md and brutor.skill.yaml, every file's raw-byte SHA-256 and "
                          "length, the bundle digest). Null while a draft."
    )
    bundle_digest: Optional[str] = Field(
        None, description="sha256:<hex>: the portable bundle digest (SKILL.md and every file) that every "
                          "export and distribution of the version carries. Null while a draft."
    )
    original_digest: Optional[str] = Field(
        None, description="sha256:<hex>: the digest of the files the version was imported from, as they came, before "
                          "the frontmatter was written anew. Null for a draft, for a version that was not imported "
                          "or was changed after its import, and for an import that did not keep it."
    )
    skill_sidecar: Optional[str] = Field(
        None, description="The stored brutor.skill.yaml (the version's settings), without the bundle_digest "
                          "line an export appends. Null for a version that does not conform."
    )

    # Provenance
    parent_version_id: Optional[str] = Field(
        None, description="The version this one was made from; null for an original or a deleted parent."
    )
    source_digest: Optional[str] = Field(
        None, description="What the lineage was imported from: sha256:<hex> of the zip archive, or "
                          "git:<commit>:<path>. Integrity evidence, never publisher authentication."
    )
    source_locator: Optional[str] = Field(
        None, description="Where it was imported from, redacted: zip:<file name> or the repository URL."
    )
    source_repository: Optional[str] = Field(
        None, description="The one key of the repository the lineage was synchronised from "
                          "(github.com/owner/repository), which the block list compares; null for any other."
    )
    verification_status: str = Field(
        "unsigned", description="unsigned (written here) or unknown (imported, publisher not verified); "
                                "verified and invalid are reserved for a signature verifier."
    )
    content_authors: List[str] = Field(
        default_factory=list,
        description="Every principal who wrote the version's content (its row or one of its files): under "
                    "separation of duties none of them may publish it.",
    )
    origin_type: str = Field(
        "manual", description="How the version was made: manual (written in the console or the API), zip "
                              "(imported), git (a skill source) or new_version (a copy of parent_version_id). "
                              "Admission rules are per origin; a new version is judged by its lineage's origin "
                              "(zip, git or manual, from source_digest)."
    )

    # Publishing audit
    published_at: Optional[str] = None
    published_by: Optional[str] = None
    deprecated_at: Optional[str] = None
    deprecation_reason: Optional[str] = None
    # Revocation (status `revoked`): why, by whom and when
    revoked_at: Optional[str] = None
    revoked_by: Optional[str] = None
    revocation_reason: Optional[str] = None

    # Validation
    validation_errors: Optional[List[str]] = None
    last_validated_at: Optional[str] = None

    # Metrics
    execution_count: int = 0
    last_executed_at: Optional[str] = None

    # Access control — group assignment via resource_group_agent_skills
    group_ids: List[str] = []
    groups: Optional[List[AgentSkillGroupInfo]] = Field(
        None, description="The groups the skill is assigned to, in full. Null when the call asked "
                          "include_groups=false.")

    # The version's files, by path
    resource_filenames: List[str] = Field(default_factory=list, description="Paths of its reference files")
    script_filenames: List[str] = Field(default_factory=list, description="Paths of its scripts")
    asset_filenames: List[str] = Field(default_factory=list, description="Paths of its binary assets")

    # Workflow
    has_workflow: bool = False
    workflow_status: Optional[str] = Field(None, description="draft, validated or published; null without a workflow")

    # The version's files, by path
    resource_filenames: List[str] = Field(default_factory=list, description="Paths of its reference files")
    script_filenames: List[str] = Field(default_factory=list, description="Paths of its scripts")
    asset_filenames: List[str] = Field(default_factory=list, description="Paths of its binary assets")

    # Workflow
    has_workflow: bool = False
    workflow_status: Optional[str] = Field(None, description="draft, validated or published; null without a workflow")

    # Audit
    created_by: Optional[str] = None
    updated_by: Optional[str] = None
    created_at: Optional[str] = None
    updated_at: Optional[str] = None

    class Config:
        from_attributes = True


class AgentSkillCatalogEntry(BrutorModel):
    """
    Lightweight catalog entry for skill discovery (Progressive Disclosure Level 1).
    ~50-100 tokens per skill. Matches AgentSkill.to_catalog_dict().
    """
    id: str
    name: str
    description: str
    version: str
    status: str
    license: Optional[str] = None
    tags: Optional[List[str]] = None
    category: Optional[str] = None
    icon_name: Optional[str] = None
    approval_required: bool = False
    compatibility: Optional[str] = None
    execution_count: int = 0

    class Config:
        from_attributes = True


# =============================================================================
# Execution Response Models
# =============================================================================

class AgentSkillExecutionResponse(BrutorModel):
    """Full execution detail response"""
    id: str
    tenant_id: str
    skill_id: Optional[str] = None
    group_id: Optional[str] = None
    user_id: Optional[int] = None

    # Denormalized identifiers
    skill_name: Optional[str] = None
    skill_version: Optional[str] = None
    skill_content_hash: Optional[str] = Field(
        None, description="Content hash of the version that ran (null for a draft or a deleted skill)"
    )
    group_name: Optional[str] = None
    username: Optional[str] = None

    # Correlation
    request_id: str
    correlation_id: Optional[str] = None
    parent_execution_id: Optional[str] = None

    # Status
    execution_status: str
    started_at: str
    running_at: Optional[str] = None
    completed_at: Optional[str] = None
    duration_ms: Optional[int] = None

    # Resources consumed
    mcp_servers_used: Optional[List[Dict[str, Any]]] = None
    llm_models_used: Optional[List[Dict[str, Any]]] = None
    total_tokens: Optional[int] = None
    total_mcp_calls: Optional[int] = None
    estimated_cost_usd: Optional[float] = None

    # Approval
    approval_status: str
    approved_by: Optional[str] = None
    approved_at: Optional[str] = None
    approval_notes: Optional[str] = None

    # Error
    error_type: Optional[str] = None
    error_message: Optional[str] = None
    error_details: Optional[Dict[str, Any]] = None

    # Context snapshot
    execution_context: Optional[Dict[str, Any]] = None

    created_at: str

    class Config:
        from_attributes = True


# =============================================================================
# List / Detail Response Wrappers
# =============================================================================

class AgentSkillLimits(BrutorModel):
    """The skill size limits, one constant each (`app/constants/agent_skill.py`)."""
    skill_max_bytes: int = Field(
        ..., description="Most bytes one skill may unpack to: the sum of its files, uncompressed (30 MB)"
    )
    archive_max_bytes: int = Field(..., description="Most bytes one imported zip may unpack to (300 MB)")
    archive_max_skills: int = Field(..., description="Most skills one imported zip may hold (50)")
    skill_max_files: int = Field(..., description="Most files one skill may hold, its SKILL.md among them (512)")
    file_max_bytes: int = Field(..., description="Most bytes one file of a skill may unpack to (10 MB)")
    archive_max_entries: int = Field(..., description="Most entries one imported zip may hold")


# =============================================================================
# Conformance report (dry run)
# =============================================================================

class SkillConformanceDiagnostic(BrutorModel):
    """One rule broken."""
    rule: str = Field(..., description="The rule, for example name.consecutive_hyphens or archive.entry_type")
    source: str = Field(..., description="agentskills: the Agent Skills specification at the pinned revision; "
                                         "brutor: a limit or safety rule of this product")
    field: Optional[str] = Field(None, description="The frontmatter or settings field it is about")
    path: Optional[str] = Field(None, description="The file it is about")
    message: str


class SkillConformanceUpstream(BrutorModel):
    repository: str
    revision: str = Field(..., description="The commit of the specification the rules are read from")


class SkillConformanceSkill(BrutorModel):
    folder: str = Field(..., description="The skill's top-level folder in the zip ('' for a root SKILL.md)")
    directory: str = Field(..., description="The directory name the skill's name must equal")
    name: str
    conforms: bool
    has_settings: bool = Field(..., description="Whether the skill has a brutor.skill.yaml")
    version: Optional[str] = None
    files_count: int
    diagnostics: List[SkillConformanceDiagnostic]


class SkillConformanceArchive(BrutorModel):
    zip_filename: str
    conforms: bool
    diagnostics: List[SkillConformanceDiagnostic] = Field(..., description="Problems of the archive as a whole")
    skills: List[SkillConformanceSkill]
    unassigned_files: List[str]
    ignored_files: List[str]


class SkillConformanceUploadReport(BrutorModel):
    upstream: SkillConformanceUpstream
    conforms: bool
    archives: List[SkillConformanceArchive]


class SkillConformanceRowReport(BrutorModel):
    upstream: SkillConformanceUpstream
    skill_id: str
    name: str
    version: str
    status: str
    conforms: bool
    diagnostics: List[SkillConformanceDiagnostic]


class SkillRepositoryState(BrutorModel):
    """Whether a version's repository still holds its files."""

    state: Literal["same", "changed"] = Field(
        description="same: at the commit read last, the skill's own files are this version's. changed: they are not "
                    "(a file was changed, added or removed, or the skill is no longer there).")
    source_id: str = Field(description="The skill source that reads the repository.")
    source_name: str
    commit_sha: str = Field(description="The commit read last.")
    checked_at: Optional[str] = Field(None, description="When it was read (RFC 3339).")


class SkillScannerStatus(BrutorModel):
    """Whether a skill scanner works where the skill runner is."""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(description="The scanner, as an admission policy names it.")
    state: Literal["works", "broken", "not_checked", "not_installed"] = Field(
        description=(
            "works: it found what the runner's own test skill holds. broken: it did not, so scans "
            "with it fail (scanner_broken) and no version whose origin requires it can be "
            "published. not_checked: the runner has not tried it yet. not_installed: it is not in "
            "the runner's image."
        ),
    )
    detail: str = Field(description="What that means and why, in one or two sentences.")
    checked_at: Optional[str] = Field(default=None, description="When the runner last tried it (RFC 3339).")


class SkillRunnerStatusResponse(BrutorModel):
    """GET /v1/admin/agent-skills/runner-status: the skill runner's state, as
    the Core Gateway sees it (the only service that reaches the runner)."""

    model_config = ConfigDict(extra="forbid")

    state: Literal["ready", "unavailable", "unreachable", "not_configured", "unknown"] = Field(
        description=(
            "ready: Agent Skill scripts run. unavailable: the runner's sandbox self-test fails, so "
            "every script is refused (sandbox_unavailable) while LLM, MCP and A2A traffic is "
            "governed as usual. unreachable: the gateway cannot reach the runner. "
            "not_configured: no runner is configured. unknown: the gateway did not answer."
        ),
    )
    detail: str = Field(
        description=(
            "Why, in one line: each failing sandbox check's reason once, after the checks that "
            "failed with it; each reason names its remedy (Landlock: Linux 6.2 or later with "
            "landlock in lsm=, or the gvisor backend)."
        ),
    )
    effect: str = Field(description="What the state means for Agent Skill scripts.")
    backend: Optional[str] = Field(default=None, description="The sandbox backend: native or gvisor.")
    failed_checks: Dict[str, str] = Field(
        default_factory=dict, description="Each sandbox check that did not pass, with the runner's verdict."
    )
    checked_at: Optional[str] = Field(
        default=None, description="When the runner's self-test last ran (RFC 3339)."
    )
    scanners: List[SkillScannerStatus] = Field(
        default_factory=list,
        description=(
            "Each skill scanner, and whether it works there. It never changes `state`: scripts run "
            "without a scanner. Empty when the runner did not say."
        ),
    )


class AgentSkillListResponse(OffsetPage):
    """One page of the tenant's skills (`total`, `limit` and `offset` from `OffsetPage`)."""
    skills: Dict[str, AgentSkillResponse] = Field(
        ..., description="The page's skills by ID, in the page's order (newest first). The members "
                         "`groups` (include_groups) and `skill_md_content`, `skill_md`, `skill_sidecar` "
                         "and `content_manifest` (include_content) are filled only when the call asks "
                         "for them."
    )
    limits: AgentSkillLimits = Field(..., description="The skill size limits an import is held to")


ImportStatus = Literal["imported", "refused", "skipped"]


class SkillImportResult(BrutorModel):
    """One skill of an import (or one upload refused whole)."""
    zip_filename: str
    folder: Optional[str] = Field(None, description="The skill's top-level folder in the zip ('' for a root "
                                                    "SKILL.md); null when the whole archive is refused")
    status: ImportStatus
    success: bool = Field(..., description="status is imported")
    skill_name: str
    skill_id: Optional[str] = Field(None, description="The new version's id, when imported")
    error: Optional[str] = None
    reason: Optional[str] = Field(None, description="Why it was refused or skipped: the first rule broken, "
                                                    "already_exists, quota_exceeded, ...")
    resources_count: int = 0
    scripts_count: int = 0
    skipped_files: List[str] = Field(default_factory=list, description="Always empty: a file that cannot be "
                                                                      "stored refuses its skill")
    diagnostics: List[SkillConformanceDiagnostic] = Field(default_factory=list)


class SkillImportArchive(BrutorModel):
    """What an import found of one zip as a whole."""
    zip_filename: str
    error: Optional[str] = None
    diagnostics: List[SkillConformanceDiagnostic]
    unassigned_files: List[str] = Field(..., description="Files that belong to no skill folder (never attached)")
    ignored_files: List[str] = Field(..., description="The archiver's own files (__MACOSX/, .DS_Store)")


class SkillImportResponse(BrutorModel):
    """The outcome of an import: one result per skill, one archive per zip."""
    success: bool = Field(..., description="At least one skill was imported")
    message: str
    total_files: int = Field(..., description="Zips uploaded")
    success_count: int
    error_count: int = Field(..., description="refused_count + skipped_count")
    refused_count: int
    skipped_count: int
    results: List[SkillImportResult]
    archives: List[SkillImportArchive]
    limits: AgentSkillLimits


class AgentSkillDetailResponse(BrutorModel):
    """Response for single skill detail"""
    skill: AgentSkillResponse = Field(..., description="Skill details")
    auto_bound_server_group_ids: Optional[List[str]] = Field(
        default=None,
        description=(
            "Resource Group IDs that had the system Agent Skill MCP "
            "server auto-bound as a side effect of this call. Empty / "
            "null when no auto-binding happened (server was already "
            "bound, or the call didn't touch group assignments). The "
            "admin UI surfaces this as an informational toast so the "
            "side effect is visible. Absent on responses that pre-date "
            "the auto-binding feature."
        ),
    )


class AgentSkillExecutionListResponse(BrutorModel):
    """Response for listing executions"""
    executions: List[ExecutionSummary] = Field(
        ..., description="List of execution summaries"
    )
    total: int = Field(..., description="Total number of executions")


class AgentSkillExecutionDetailResponse(BrutorModel):
    """Response for single execution detail"""
    execution: AgentSkillExecutionResponse = Field(
        ..., description="Execution details"
    )


class AgentSkillCatalogResponse(BrutorModel):
    """Response for skill catalog listing (lightweight)"""
    skills: List[AgentSkillCatalogEntry] = Field(
        ..., description="Catalog entries"
    )
    total: int = Field(..., description="Total skills available")


# =============================================================================
# Group Assignment Models
# =============================================================================

class SkillGroupAssignment(BrutorModel):
    """Request for assigning skill to groups"""

    model_config = ConfigDict(extra="forbid")

    group_ids: List[str] = Field(
        ..., description="Group IDs to assign", min_length=1
    )


class SkillGroupUnassignment(BrutorModel):
    """Request for removing skill from groups"""
    group_ids: List[str] = Field(
        ..., description="Group IDs to remove", min_length=1
    )


# =============================================================================
# Validation Response
# =============================================================================

class SkillValidationResponse(BrutorModel):
    """Response from skill validation"""
    skill_id: str
    skill_name: str
    valid: bool
    errors: List[str] = Field(default_factory=list)
    validated_at: str


# =============================================================================
# Search Models
# =============================================================================

class AgentSkillSearchRequest(BrutorModel):
    """Search/filter request for skills"""

    model_config = ConfigDict(extra="forbid")

    # Text search (partial, case-insensitive)
    name: Optional[str] = Field(None, max_length=64)
    description: Optional[str] = Field(None, max_length=1024)

    # Exact match filters
    status: Optional[str] = Field(None, description="Filter by status")
    category: Optional[str] = Field(None, max_length=100)
    enabled: Optional[bool] = None

    # Tag filtering
    tags: Optional[List[str]] = Field(
        None, description="Filter by tags (OR logic)"
    )

    # Pagination
    offset: int = Field(default=0, ge=0)
    limit: int = Field(default=50, ge=1, le=200)

    # Sorting
    sort_by: str = Field(
        default="created_at",
        description="Sort field: 'name', 'created_at', 'updated_at', 'execution_count'"
    )
    sort_order: str = Field(default="desc", description="'asc' or 'desc'")

    @field_validator('status')
    @classmethod
    def validate_status(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return v
        if v.lower() not in ALLOWED_SKILL_STATUSES:
            raise ValueError(f"Status must be one of: {', '.join(ALLOWED_SKILL_STATUSES)}")
        return v.lower()

    @field_validator('sort_by')
    @classmethod
    def validate_sort_by(cls, v: str) -> str:
        allowed = ['name', 'created_at', 'updated_at', 'execution_count', 'status', 'version']
        if v not in allowed:
            raise ValueError(f"sort_by must be one of: {', '.join(allowed)}")
        return v

    @field_validator('sort_order')
    @classmethod
    def validate_sort_order(cls, v: str) -> str:
        if v.lower() not in ('asc', 'desc'):
            raise ValueError("sort_order must be 'asc' or 'desc'")
        return v.lower()


class AgentSkillSearchResponse(BrutorModel):
    """Paginated search response"""
    skills: List[AgentSkillResponse] = Field(..., description="Matching skills")
    total: int = Field(..., description="Total matching results")
    offset: int
    limit: int


# =============================================================================
# Execution Request (for proxy endpoint)
# =============================================================================

class SkillExecutionRequest(BrutorModel):
    """
    Request to execute a skill through the proxy.

    The agent (or user) sends this to trigger skill execution.
    The gateway resolves the group, validates access via
    resource_group_agent_skills, and orchestrates.
    """
    skill_id: Optional[str] = Field(
        None,
        description="Skill ID to execute (lookup by ID)"
    )
    skill_name: Optional[str] = Field(
        None, max_length=64,
        description="Skill name to execute (lookup by name — picks latest published version)"
    )
    input_params: Optional[Dict[str, Any]] = Field(
        None,
        description="Input parameters for the skill (passed to SKILL.md execution context)"
    )
    group_id: Optional[str] = Field(
        None,
        description="Target Resource Group (overrides auto-resolution from auth context)"
    )
    correlation_id: Optional[str] = Field(
        None,
        description="Correlation ID for linking chained skill executions"
    )
    parent_execution_id: Optional[str] = Field(
        None,
        description="Parent execution ID for skill composition tracking"
    )

    @field_validator('skill_name')
    @classmethod
    def validate_skill_name(cls, v: Optional[str]) -> Optional[str]:
        if v is not None:
            return _validate_skill_name(v)
        return v


class SkillExecutionStatusResponse(BrutorModel):
    """Response after initiating a skill execution"""
    execution_id: str
    skill_id: str
    skill_name: str
    execution_status: str
    approval_status: str
    correlation_id: Optional[str] = None
    message: str = Field(
        ...,
        description="Human-readable status message "
                    "(e.g. 'Execution started', 'Pending approval')"
    )


# ============================================================================
# Resource Models (references/ directory)
# ============================================================================

class _SkillFileName(BrutorModel):
    @field_validator("filename", check_fields=False)
    @classmethod
    def _filename_in_normal_form(cls, v: str) -> str:
        # The path inside the skill's folder, in its one normal form
        # (app/services/agent_skill_paths.py).
        return agent_skill_paths.normalise(v)


class AgentSkillResourceCreate(_SkillFileName):
    """Create a new resource file for a skill"""

    model_config = ConfigDict(extra="forbid")

    filename: str = Field(
        ..., min_length=1, max_length=255,
        description="Filename within references/ directory (e.g. 'REFERENCE.md')"
    )
    resource_type: str = Field(
        default="reference",
        description="Type: reference, form, schema, template, example, asset"
    )
    content: str = Field(
        ..., min_length=1, max_length=5_000_000,
        description="File content (text)"
    )
    mime_type: Optional[str] = Field(
        default=None,
        description="MIME type (e.g. 'text/markdown', 'application/json')"
    )

class AgentSkillResourceUpdate(BrutorModel):
    """Update an existing resource file"""

    model_config = ConfigDict(extra="forbid")
    content: Optional[str] = Field(
        default=None, max_length=5_000_000,
        description="Updated file content"
    )
    resource_type: Optional[str] = Field(
        default=None,
        description="Updated type classification"
    )
    mime_type: Optional[str] = Field(
        default=None,
        description="Updated MIME type"
    )

class AgentSkillResourceResponse(BrutorModel):
    """Single resource in API responses"""
    id: str
    skill_id: str
    filename: str
    resource_type: str
    content_hash: str
    mime_type: Optional[str] = None
    size_bytes: Optional[int] = None
    content: Optional[str] = None
    created_at: Optional[str] = None
    updated_at: Optional[str] = None

class AgentSkillResourceListResponse(BrutorModel):
    """List of resources for a skill"""
    resources: list
    total: int


# ============================================================================
# Script Models (scripts/ directory)
# ============================================================================

class AgentSkillScriptCreate(_SkillFileName):
    """Create a new script file for a skill"""

    model_config = ConfigDict(extra="forbid")

    filename: str = Field(
        ..., min_length=1, max_length=255,
        description="Filename within scripts/ directory (e.g. 'validate_input.py')"
    )
    description: Optional[str] = Field(
        default=None, max_length=1024,
        description="Human-readable description"
    )
    script_content: str = Field(
        ..., min_length=1, max_length=5_000_000,
        description="Full script source code"
    )
    language: str = Field(
        default="python",
        description="Script language: python, javascript, typescript, bash"
    )
    execution_mode: str = Field(
        default="sandbox",
        description="Security mode: sandbox, trusted, disabled"
    )
    args_schema: Optional[Dict[str, Any]] = Field(
        default=None,
        description="JSON Schema for skills__run_script args (L2 manifest)."
    )

class AgentSkillScriptUpdate(BrutorModel):
    """Update an existing script file"""

    model_config = ConfigDict(extra="forbid")
    description: Optional[str] = Field(default=None, max_length=1024)
    script_content: Optional[str] = Field(default=None, max_length=5_000_000)
    language: Optional[str] = None
    execution_mode: Optional[str] = None
    args_schema: Optional[Dict[str, Any]] = Field(
        default=None,
        description="JSON Schema for skills__run_script args (L2 manifest)."
    )

class AgentSkillScriptResponse(BrutorModel):
    """Single script in API responses"""
    id: str
    skill_id: str
    filename: str
    description: Optional[str] = None
    language: str
    execution_mode: str
    script_hash: str
    args_schema: Optional[Dict[str, Any]] = None
    script_content: Optional[str] = None
    approved_by: Optional[str] = None
    approved_at: Optional[str] = None
    created_at: Optional[str] = None
    updated_at: Optional[str] = None

class AgentSkillScriptListResponse(BrutorModel):
    """List of scripts for a skill"""
    scripts: list
    total: int


# ============================================================================
# Asset Models (assets/ directory)
# ============================================================================

class AgentSkillAssetCreate(_SkillFileName):
    """Create a new asset file for a skill"""

    model_config = ConfigDict(extra="forbid")

    filename: str = Field(
        ..., min_length=1, max_length=255,
        description="Filename within assets/ directory (e.g. 'invoice_template.docx')"
    )
    asset_type: str = Field(
        default="data",
        description="Type: template, image, data"
    )
    description: Optional[str] = Field(
        default=None, max_length=1024,
        description="Human-readable description"
    )
    content: str = Field(
        ..., min_length=1, max_length=10_000_000,
        description="File content (plain text or base64 for binary)"
    )
    mime_type: Optional[str] = Field(
        default=None,
        description="MIME type (e.g. 'text/csv', 'image/png', 'application/json')"
    )
    encoding: Literal["utf-8", "base64"] = Field(
        default="utf-8",
        description="Content encoding: 'utf-8' for text, 'base64' (canonical: RFC 4648, padded, no line "
                    "breaks) for binary. The content identity hashes the decoded bytes."
    )
    vars_schema: Optional[Dict[str, Any]] = Field(
        default=None,
        description="JSON Schema for skills__render_template vars (L2 manifest)."
    )

class AgentSkillAssetUpdate(BrutorModel):
    """Update an existing asset file"""

    model_config = ConfigDict(extra="forbid")
    description: Optional[str] = Field(default=None, max_length=1024)
    content: Optional[str] = Field(
        default=None, max_length=10_000_000,
        description="Updated file content"
    )
    asset_type: Optional[str] = Field(
        default=None,
        description="Updated type classification"
    )
    mime_type: Optional[str] = Field(
        default=None,
        description="Updated MIME type"
    )
    encoding: Optional[Literal["utf-8", "base64"]] = Field(
        default=None,
        description="Updated encoding: 'utf-8' or canonical 'base64'"
    )
    vars_schema: Optional[Dict[str, Any]] = Field(
        default=None,
        description="JSON Schema for skills__render_template vars (L2 manifest)."
    )

class AgentSkillAssetResponse(BrutorModel):
    """Single asset in API responses"""
    id: str
    skill_id: str
    filename: str
    description: Optional[str] = None
    asset_type: str
    content_hash: str
    mime_type: Optional[str] = None
    size_bytes: Optional[int] = None
    encoding: str = "utf-8"
    vars_schema: Optional[Dict[str, Any]] = None
    content: Optional[str] = None
    created_at: Optional[str] = None
    updated_at: Optional[str] = None

class AgentSkillAssetListResponse(BrutorModel):
    """List of assets for a skill"""
    assets: list
    total: int
