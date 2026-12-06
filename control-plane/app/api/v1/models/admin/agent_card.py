# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Pydantic request/response models for the A2A Agent Card admin API.

Schema design notes:

  * `card_json` is the card the agent publishes: the server-side
    validator `app.services.a2a.card_signing.validate_card_json` holds its
    A2A v1.0 form to exactly the specification's AgentCard, closed at every
    level. The gateway's own settings of the card are never in it: they
    are `skill_settings` (keyed by skill id) and `region`.

  * Responses split into a list shape (no verbatim card JSON — the
    field can be kilobytes and a paginated list rarely needs it) and
    a detail shape (full JSON + signature for audit / re-export).
"""

from typing import Annotated, Any, Dict, List, Optional

from pydantic import Field, ConfigDict, StrictBool, StrictInt, field_validator, model_validator
from app.core.model_base import BrutorModel
from pydantic_core import core_schema

from app.api.v1.models.admin.governance_documents import A2AGovernance
from app.api.v1.models.admin.residency import validate_region
from app.core.validation_errors import OneOf
from app.database.models.agent_card_capability import (
    RISK_CLASSES,
    VALID_HANDLER_TYPES,
)
from app.services.a2a import outcome_signing_keys
from app.services.pricing import object_or_none, task_pricing


TASK_PRICING_DESCRIPTION = (
    "Declared price of one A2A task created at this agent, per card skill or by default, in "
    "`currency` (an ISO 4217 code: USD, or any other currency the tenant has an exchange rate "
    "for): {\"currency\": \"USD\", \"default_per_task\": 0.5, \"skills\": {\"<card skill id>\": "
    "{\"per_task\": 1.2, \"charge_on\": \"success\"}}, \"source\": \"...\"}. A task is charged "
    "once, on the request that creates it; the skill is the one the request names, or the card's "
    "only skill. A skill entry without per_task is unpriced against the default. `charge_on` "
    "\"success\" charges only a task that does not fail (the default, \"dispatch\", charges every "
    "task sent). At least 0 with at most four more decimals than the currency's minor unit (USD "
    "six) and at most 1000 US dollars once converted at the tenant's rate. Stored in US dollars "
    "with the declared currency, amounts and rate beside them; a table that "
    "prices nothing is stored as null; null on PATCH removes it. Not part of the card the agent "
    "publishes nor of its signature. Refused with 422 task_pricing_invalid and the offending "
    "field and problem."
)


OUTCOME_SIGNING_JWKS_DESCRIPTION = (
    "The public keys this agent signs the outcome basis it reports with, as a JWK Set: "
    "{\"keys\": [{\"kty\": \"OKP\", \"crv\": \"Ed25519\", \"kid\": \"...\", \"x\": \"...\"}, "
    "{\"kty\": \"EC\", \"crv\": \"P-256\", \"kid\": \"...\", \"x\": \"...\", \"y\": \"...\"}]}. "
    "1 to 8 public keys (Ed25519 for EdDSA, P-256 for ES256), each with a unique kid of 1 to 64 "
    "characters of A-Z a-z 0-9 . _ -, optionally alg and use \"sig\". Private key material and "
    "any other member are refused with 422 outcome_signing_jwks_invalid and the offending field "
    "and problem. The signature's kid selects the key. To rotate, add the new key, then remove the "
    "old one later. null on PATCH removes them (the agent then signs nothing). Not part of the card "
    "the agent publishes nor of its signature."
)


SKILL_SETTINGS_DESCRIPTION = (
    "The gateway's settings of the card's skills, keyed by the id of a skill in the card's `skills` "
    "(the card the agent publishes carries none of them): {\"<skill id>\": {\"handler_type\": "
    "\"skill\" | \"multi_turn_demo\", \"handler_ref\": \"<Agent Skill name or id>\", "
    "\"timeout_secs\": 1-3600, \"rate_limit_per_hour\": 1-1000000, \"data_classification\": [\"<tag>\"], "
    "\"risk_classes\": [destructive | idempotent | open_world | read_only], \"enabled\": true}}. "
    "A skill without a handler is published but an inbound call to it is refused; a handler is "
    "set with its handler_ref, and a skill handler's names an Agent Skill of the tenant. Not part of the published card nor of its signature, so a "
    "change leaves a signature standing. On PATCH the whole map is replaced, null removes every entry, "
    "and a body that drops a skill drops its entry. An entry for a skill the card does not publish is "
    "refused with 422 `skill_settings_invalid` (problem `unknown_skill`), without the id sent; that is "
    "checked first. An entry that does not validate is refused with 422 `skill_settings_invalid` "
    "(problem `invalid_entry`), each of its `problems` located by the entry's position in the map sent "
    "(`[\"body\", \"skill_settings\", 0, \"timeout_secs\"]`) and a member the schema does not have by "
    "`[redacted]`: no skill id, member name or value sent is repeated."
)

REGION_DESCRIPTION = (
    "Where the agent is hosted (us-east-1, eu-west-1, ..., or 'global' for no commitment): the "
    "gateway's setting, read by the data-residency check of an outbound call to the agent and "
    "intersected with the tenant's data_residency profile. Null: unspecified (the tenant's "
    "block_global decides). Lowercase letters, digits, '-' and '_'. Not part of the published card."
)


#: The most calls per hour a skill's rate admits (about 278 a second). The
#: rate is stored in a 32-bit column of the capability row and read by the
#: gateway as a 32-bit integer; a skill that needs more has no rate.
MAX_RATE_LIMIT_PER_HOUR = 1_000_000


class AgentCardSkillSettings(BrutorModel):
    """The gateway's settings of one card skill."""

    model_config = ConfigDict(extra="forbid")

    handler_type: Optional[Annotated[str, OneOf(VALID_HANDLER_TYPES, "handler_type")]] = Field(
        None, description="The handler an inbound call to the skill runs; null: none (an inbound call is refused)",
    )
    handler_ref: Optional[str] = Field(
        None, min_length=1, max_length=255,
        description="What the handler runs: the Agent Skill (name or id) of a `skill` handler, the dialog of a `multi_turn_demo` one",
    )
    timeout_secs: Optional[StrictInt] = Field(None, ge=1, le=3600, description="Timeout of one call, in seconds")
    rate_limit_per_hour: Optional[StrictInt] = Field(
        None, ge=1, le=MAX_RATE_LIMIT_PER_HOUR,
        description=f"Calls of the skill per hour, 1 to {MAX_RATE_LIMIT_PER_HOUR:,}",
    )
    data_classification: Optional[List[Annotated[str, Field(min_length=1, max_length=64)]]] = Field(
        None, max_length=32, description="Data classification tags the skill handles",
    )
    risk_classes: Optional[List[Annotated[str, OneOf(RISK_CLASSES, "risk_classes")]]] = Field(
        None, description="Declared risk classes ([] = no risk); null: not declared (the risk is unknown)",
    )
    enabled: StrictBool = Field(True, description="false: the skill is published and never called")

    @field_validator("risk_classes")
    @classmethod
    def _distinct_sorted(cls, value: Optional[List[str]]) -> Optional[List[str]]:
        return None if value is None else sorted(set(value))

    @model_validator(mode="after")
    def _binding(self) -> "AgentCardSkillSettings":
        if self.handler_type is None and self.handler_ref is not None:
            raise ValueError("handler_ref is set without a handler_type")
        if self.handler_type is not None and self.handler_ref is None:
            # The gateway binds a skill to a handler and its reference; a
            # `skill` handler's reference is the Agent Skill it runs.
            raise ValueError("a handler is bound with its handler_ref (a skill handler: the Agent Skill it runs)")
        return self


#: The most entries `skill_settings` holds (one per skill of the card).
SKILL_SETTINGS_MAX_ENTRIES = 256


def _skill_settings_deferred(value: Any) -> Optional[Dict[str, Any]]:
    """`skill_settings` as sent, its entries unchecked: null or an object of
    at most `SKILL_SETTINGS_MAX_ENTRIES` members. The route checks the rest
    (`skill_settings.checked`): an id the card does not publish first, then
    each entry against `AgentCardSkillSettings`, locating a problem by the
    entry's position in the map and never by its skill id, which is the
    request's text. The framework's validation would name the id in `loc`."""
    if value is None:
        return None
    if not isinstance(value, dict):
        raise ValueError("skill_settings is a JSON object keyed by skill id")
    if len(value) > SKILL_SETTINGS_MAX_ENTRIES:
        raise ValueError(f"skill_settings holds at most {SKILL_SETTINGS_MAX_ENTRIES} entries")
    return value


class _EntriesCheckedByTheRoute:
    """Validates `skill_settings` as `_skill_settings_deferred` does and
    publishes, as its schema, the map the route accepts: at most
    `SKILL_SETTINGS_MAX_ENTRIES` `AgentCardSkillSettings` keyed by skill id."""

    @classmethod
    def __get_pydantic_core_schema__(cls, _source: Any, handler: Any) -> Any:
        published = handler.generate_schema(
            Annotated[Dict[str, AgentCardSkillSettings], Field(max_length=SKILL_SETTINGS_MAX_ENTRIES)]
        )
        return core_schema.no_info_plain_validator_function(
            _skill_settings_deferred, json_schema_input_schema=published,
        )


#: `skill_settings` of a request: an object whose entries the route checks.
SkillSettingsAsSent = Annotated[Dict[str, Any], _EntriesCheckedByTheRoute]


def _region(value: Optional[str]) -> Optional[str]:
    return validate_region(value)


def _normalised_task_pricing(value: Any) -> Optional[Dict[str, Any]]:
    """Null or an object; the route validates and converts the rest."""
    return object_or_none(value, task_pricing.REFUSAL_CODE, "task_pricing")


# =============================================================================
# Request models
# =============================================================================


class AgentCardCreateRequest(BrutorModel):
    """Create a new agent card entry.

    `card_json` is the verbatim A2A descriptor — admin UIs paste in
    JSON produced by the agent framework (ADK, LangChain, vendor-
    specific). The gateway does not mutate it; we only read required
    fields for indexing.
    """

    model_config = ConfigDict(extra="forbid")

    name: str = Field(
        ...,
        description="Admin-friendly name; unique per tenant",
        min_length=1,
        max_length=255,
    )
    version: str = Field(
        default="1.0.0",
        description="Operator-supplied semver of the card",
        max_length=64,
    )
    description: Optional[str] = Field(
        None,
        description="Optional human description for the UI",
    )
    source_url: Optional[str] = Field(
        None,
        description="For imported cards, the .well-known URL the card was fetched from",
        max_length=1024,
    )
    icon_url: Optional[str] = Field(
        None,
        description=(
            "Avatar URL surfaced on list/detail rows. If omitted, the gateway "
            "falls back to card_json.iconUrl when present."
        ),
        max_length=2048,
    )
    card_json: Dict[str, Any] = Field(
        ...,
        description="Verbatim A2A v0.3 Agent Card JSON body",
    )
    extended_card_json: Optional[Dict[str, Any]] = Field(
        None,
        description=(
            "Optional richer AgentCard JSON served by the authenticated "
            "GetExtendedAgentCard endpoint of the A2A specification. Must be a valid "
            "AgentCard. Omit/null for cards with no extended variant."
        ),
    )
    skill_settings: Optional[SkillSettingsAsSent] = Field(None, description=SKILL_SETTINGS_DESCRIPTION)
    region: Optional[str] = Field(None, max_length=32, description=REGION_DESCRIPTION)

    @field_validator("region")
    @classmethod
    def _check_region(cls, value: Optional[str]) -> Optional[str]:
        return _region(value)

    enabled: bool = Field(
        default=True,
        description=(
            "Whether the card is enabled: considered by the gateway and the policy engine. "
            "`false` creates it switched off. Omitted: enabled."
        ),
    )
    trusted_fact_source: bool = Field(
        default=False,
        description=(
            "Whether run policies may rely on this agent's task results as facts. Setting it needs "
            "a2a:card:update and run_policy:manage."
        ),
    )
    require_signed_cards: Optional[bool] = Field(
        default=None,
        description=(
            "The card's own rule for an unsigned card: `true`, the gateway neither publishes nor routes "
            "to the card unless it carries a verified signature; `false`, it does; null, the tenant's "
            "rule applies (`require_signed_cards` of the tenant's A2A settings)."
        ),
    )

    task_pricing: Optional[Dict[str, Any]] = Field(None, description=TASK_PRICING_DESCRIPTION)

    @field_validator("task_pricing", mode="before")
    @classmethod
    def _task_pricing_normalised(cls, value: Any) -> Optional[Dict[str, Any]]:
        return _normalised_task_pricing(value)

    outcome_signing_jwks: Annotated[Optional[Dict[str, Any]], outcome_signing_keys.API_SCHEMA] = Field(
        None, description=OUTCOME_SIGNING_JWKS_DESCRIPTION)

    @field_validator("outcome_signing_jwks", mode="before")
    @classmethod
    def _outcome_signing_jwks_normalised(cls, value: Any) -> Optional[Dict[str, Any]]:
        return outcome_signing_keys.normalised_or_refused(value)

    serving_agent_id: Optional[str] = Field(
        None,
        description=(
            "The agent identity that serves this card's agent: a delegation to the card is bound "
            "to that identity's principal, so the gateway can hold the delegate to the "
            "delegation depth it was called at. A card that names none is refused as a "
            "delegation target where a depth limit applies. An identity of this tenant that "
            "is neither deleted nor revoked; anything else is refused 422 `serving_agent_invalid`."
        ),
        max_length=255,
    )


class AgentCardUpdateRequest(BrutorModel):
    """Partial update — every field is optional and applied only when set.

    Updating `card_json` triggers capability denormalisation and, if
    the card was previously signed, invalidates the signature (the
    update bumps `trust_tier` back to `unsigned` since the signed
    bytes are no longer the persisted bytes). The admin must re-sign
    after body edits.
    """

    model_config = ConfigDict(extra="forbid")

    name: Optional[str] = Field(None, min_length=1, max_length=255)
    version: Optional[str] = Field(None, max_length=64)
    description: Optional[str] = None
    icon_url: Optional[str] = Field(None, max_length=2048)
    card_json: Optional[Dict[str, Any]] = None
    extended_card_json: Optional[Dict[str, Any]] = Field(
        None,
        description=(
            "Replace the extended AgentCard JSON (A2A GetExtendedAgentCard). Applied only "
            "when provided; must be a valid AgentCard."
        ),
    )
    enabled: Optional[bool] = None
    trusted_fact_source: Optional[bool] = Field(
        None,
        description=(
            "Whether run policies may rely on this agent's task results as facts; changing it needs "
            "a2a:card:update and run_policy:manage"
        ),
    )
    serving_agent_id: Optional[str] = Field(
        None,
        description=(
            "The agent identity that serves this card's agent: a delegation to the card is bound "
            "to that identity's principal, so the gateway can hold the delegate to the "
            "delegation depth it was called at. A card that names none is refused as a "
            "delegation target where a depth limit applies. An identity of this tenant (null unbinds; omitted: unchanged) that "
            "is neither deleted nor revoked; anything else is refused 422 `serving_agent_invalid`."
        ),
        max_length=255,
    )
    require_signed_cards: Optional[bool] = Field(
        default=None,
        description="The card's own rule for an unsigned card (see the create request). Applied only when "
                    "`clear_require_signed_cards` is false and a value is given.",
    )
    skill_settings: Optional[SkillSettingsAsSent] = Field(None, description=SKILL_SETTINGS_DESCRIPTION)
    region: Optional[str] = Field(
        None, max_length=32, description=REGION_DESCRIPTION + " Omitted: unchanged; null removes it.",
    )

    @field_validator("region")
    @classmethod
    def _check_region(cls, value: Optional[str]) -> Optional[str]:
        return _region(value)

    clear_require_signed_cards: bool = Field(
        default=False,
        description="True: the card follows the tenant's rule again (its own rule is removed).",
    )
    tenant_limits: Optional[Dict[str, Any]] = Field(
        None,
        description=(
            "Limits of the card for the whole tenant, whichever group calls it: "
            "`invocations.{daily_limit, monthly_limit}` (a count per day and per month), "
            "`frequency.{max_calls_per_minute, max_calls_per_hour, max_calls_per_day, "
            "burst_limit, cooldown_seconds}` and `chain.max_delegation_depth`. They apply in "
            "both directions: to calls this gateway sends to the agent and to calls it "
            "receives for it, `invocations` included. Applied beside the calling group's own "
            "limits: the stricter one refuses. A document the gateway cannot read is refused."
        ),
    )
    tenant_governance: Optional[A2AGovernance] = Field(
        None,
        description=(
            "A2A policy of the card for the whole tenant, in the shape of a group's "
            "`a2a_global_governance`: `capability.default_access` (`enabled`, "
            "`approval_required`, `disabled`), `capability.approval_timeout_seconds`, "
            "`data.deny_classifications`, `remote.allowed_globs` (outbound calls only). It is "
            "judged beside the policy of the calling group and of each of its ancestors, and "
            "the strictest verdict is the call's. The gateway refuses every call of a card "
            "whose policy it cannot read, so such a document is refused here."
        ),
    )
    task_pricing: Optional[Dict[str, Any]] = Field(None, description=TASK_PRICING_DESCRIPTION)

    @field_validator("task_pricing", mode="before")
    @classmethod
    def _task_pricing_normalised(cls, value: Any) -> Optional[Dict[str, Any]]:
        return _normalised_task_pricing(value)

    outcome_signing_jwks: Annotated[Optional[Dict[str, Any]], outcome_signing_keys.API_SCHEMA] = Field(
        None, description=OUTCOME_SIGNING_JWKS_DESCRIPTION)

    @field_validator("outcome_signing_jwks", mode="before")
    @classmethod
    def _outcome_signing_jwks_normalised(cls, value: Any) -> Optional[Dict[str, Any]]:
        return outcome_signing_keys.normalised_or_refused(value)


class AgentCardGroupsRequest(BrutorModel):
    """The whole set of resource groups an agent card is bound to."""

    model_config = ConfigDict(extra="forbid")

    group_ids: List[str] = Field(..., description="Every resource group the card is bound to after the request")


class AgentCardImportRequest(BrutorModel):
    """Import an A2A card from an external `.well-known/agent-card` URL.

    The gateway fetches the URL server-side (so admins don't need to
    paste the JSON), stores it with `trust_tier="unsigned"` regardless
    of any signature the remote carries, and marks `source_url`.
    Every imported card is untrusted until an operator signs it.
    """

    model_config = ConfigDict(extra="forbid")

    source_url: str = Field(
        ...,
        description="Full URL to the external agent card JSON",
        max_length=1024,
    )
    name_override: Optional[str] = Field(
        None,
        description="Override the card's own name field with an admin-friendly label",
        max_length=255,
    )
    description_override: Optional[str] = Field(
        None,
        description=(
            "Override the card's own description with an admin-friendly summary. "
            "When omitted, the imported card's `description` is used as-is."
        ),
    )
    timeout_secs: float = Field(
        default=10.0,
        description="Network timeout for the fetch",
        ge=1.0,
        le=60.0,
    )
    enabled: bool = Field(
        default=True,
        description=(
            "Whether the imported card is enabled: considered by the gateway and the policy "
            "engine. `false` imports it switched off, to be enabled once it has been reviewed."
        ),
    )
    partner_jwks_url: Optional[str] = Field(
        default=None,
        max_length=2048,
        description=(
            "The partner's HTTPS JWK Set the card's signatures are verified with. Omitted: a signature "
            "verifies only with the key set it names (`jku`) on the card's own HTTPS origin."
        ),
    )
    require_signed_cards: Optional[bool] = Field(
        default=None,
        description=(
            "The card's own rule for an unsigned card: `true`, the gateway neither publishes nor routes "
            "to the card unless it carries a verified signature; `false`, it does; null, the tenant's "
            "rule applies (`require_signed_cards` of the tenant's A2A settings)."
        ),
    )


class AgentCardDiscoverRequest(BrutorModel):
    """Fetch + parse a remote agent card WITHOUT persisting it.

    Used by the admin UI's "Add Agent Card" wizard: the operator pastes
    a URL, hits **Connect**, the gateway fetches the well-known card,
    parses skills + metadata, and returns them as a preview. The
    operator can then click **Create** to persist via the existing
    `/import` endpoint. Mirrors the MCP "Add Server" flow, where
    `test-connection` is the discovery step before final create.

    No DB writes happen here. The operator sees a preview only — that
    keeps "create" the single concept that produces an `AgentCard`
    row, and means a failed/cancelled discovery leaves no orphan state.
    """

    model_config = ConfigDict(extra="forbid")

    source_url: str = Field(..., max_length=2048)
    timeout_secs: float = Field(default=10.0, ge=1.0, le=60.0)
    partner_jwks_url: Optional[str] = Field(
        default=None,
        max_length=2048,
        description="The partner's HTTPS JWK Set to verify the card's signatures with (see the import request)",
    )


class DiscoverySkip(BrutorModel):
    """An entry of the fetched card the preview could not show, and why."""

    index: int = Field(..., description="The entry's position in the card's skills (or legacy capabilities)")
    reason: str


class CardSignatureCheck(BrutorModel):
    """What the gateway found of a fetched card's signatures."""

    status: str = Field(..., description="`verified`, `unverified` (signed, not verified) or `unsigned`")
    kid: Optional[str] = Field(None, description="The key id the signature verified with")
    algorithm: Optional[str] = None
    jwks_url: Optional[str] = Field(None, description="The key set the signature was verified with")
    reason: Optional[str] = Field(None, description="Why the signatures were not verified")


class DiscoveredCapability(BrutorModel):
    """One capability/skill from a discovered card.

    Surfaces `id` (when the card carries one — A2A v1.0 skills do) and
    `name` separately because the admin UI shows the human name in the
    preview but the `id` is what the proxy uses at dispatch time.
    """

    id: Optional[str] = None
    name: str
    description: Optional[str] = None
    tags: List[str] = Field(default_factory=list)


class AgentCardDiscoverResponse(BrutorModel):
    """Preview of a remote agent card.

    `resolved_url` is the well-known URL that actually answered (which
    may differ from `source_url` because of the v0.3 → v0.2 fallback).
    Surfacing it lets the UI show "we found it at /agent.json" so the
    operator notices when they're talking to a legacy 0.2.x agent.
    """

    source_url: str
    resolved_url: str
    name: Optional[str] = None
    description: Optional[str] = None
    version: Optional[str] = None
    icon_url: Optional[str] = None
    protocol_version: Optional[str] = None
    provider_name: Optional[str] = None
    capabilities: List[DiscoveredCapability] = Field(default_factory=list)
    capability_count: int = 0
    skipped: List[DiscoverySkip] = Field(
        default_factory=list,
        description="The entries of the card the preview leaves out, each with its reason",
    )
    signature: CardSignatureCheck = Field(..., description="The card's signatures, as the gateway verified them")
    # Verbatim card so the UI can render the "Advanced" view if asked,
    # and so we have everything needed for a follow-up create call.
    card_json: Dict[str, Any]
    # True iff a card with this `name` already exists in the caller's
    # tenant. Drives the UI's "this name is already taken" hint so the
    # operator can pick a name_override before clicking Create.
    name_conflict: bool = False


class AgentCardBulkImportItem(BrutorModel):
    """One row in a bulk-import payload."""

    source_url: str = Field(..., max_length=2048)
    name_override: Optional[str] = Field(None, max_length=255)
    partner_jwks_url: Optional[str] = Field(
        default=None,
        max_length=2048,
        description=(
            "The partner's HTTPS JWK Set the card's signatures are verified with. Omitted: a signature "
            "verifies only with the key set it names (`jku`) on the card's own HTTPS origin."
        ),
    )
    enabled: bool = Field(
        default=True,
        description=(
            "Whether the imported card is enabled: considered by the gateway and the policy "
            "engine. `false` imports it switched off, to be enabled once it has been reviewed."
        ),
    )


class AgentCardBulkImportRequest(BrutorModel):
    """Bulk-import N cards from external well-known URLs.

    The `import` endpoint takes one URL at a time; this is the
    "tick checkboxes in the catalog modal and submit" shape. We do not
    fail the whole batch if one URL is broken — see `BulkImportResult`.
    """

    model_config = ConfigDict(extra="forbid")

    imports: List["AgentCardBulkImportItem"] = Field(..., min_length=1, max_length=50)
    timeout_secs: float = Field(default=10.0, ge=1.0, le=60.0)


class BulkImportResult(BrutorModel):
    """Per-row outcome of a bulk import. `success=False` rows carry `error`."""

    source_url: str
    success: bool
    card_id: Optional[str] = None
    name: Optional[str] = None
    error: Optional[str] = None


class AgentCardBulkImportResponse(BrutorModel):
    results: List["BulkImportResult"]
    total: int
    succeeded: int
    failed: int


# =============================================================================
# Public registry catalog (a2aregistry.org)
# =============================================================================


class CatalogAgentSkill(BrutorModel):
    """One skill from a catalog entry — surfaced so the UI can show
    a chip-list without fetching each card individually."""

    id: Optional[str] = None
    name: Optional[str] = None
    description: Optional[str] = None


class CatalogAgent(BrutorModel):
    """Normalised catalog row for the Import modal.

    Fields are union of what a2aregistry.org returns + what the admin UI
    needs. Anything missing from the registry response is left null —
    we do not fabricate data.
    """

    # Stable identifier in the catalog (registry-assigned).
    id: Optional[str] = None
    name: Optional[str] = None
    description: Optional[str] = None
    # Base URL of the agent — what the admin will paste/import.
    base_url: Optional[str] = None
    # Direct URL to the agent-card JSON (the registry sometimes
    # publishes both base + well-known together).
    well_known_url: Optional[str] = None
    icon_url: Optional[str] = None
    protocol_version: Optional[str] = None
    provider_name: Optional[str] = None
    provider_url: Optional[str] = None
    skills: List[CatalogAgentSkill] = Field(default_factory=list)
    skill_count: int = 0
    healthy: Optional[bool] = None
    uptime_pct: Optional[float] = None


class CatalogResponse(BrutorModel):
    agents: List[CatalogAgent]
    total: int
    source: str = Field(
        default="a2aregistry.org",
        description="Registry that provided this catalog snapshot",
    )
    fetched_at: str
    cached: bool = Field(
        default=False,
        description="True when the response was served from the in-memory cache",
    )


class AgentCardSignRequest(BrutorModel):
    """Sign an existing card with the tenant's card keys."""

    model_config = ConfigDict(extra="forbid")

    # No fields needed — the signer is derived from the authenticated
    # admin, and the card ID is in the URL. Keeping the model here so
    # the endpoint presents a documented request body in OpenAPI and
    # so future options (e.g. alternate signing algorithms) have a
    # natural place to land.


class AgentCardRevokeRequest(BrutorModel):
    """Revoke a card permanently."""

    model_config = ConfigDict(extra="forbid")

    reason: str = Field(
        ...,
        description="Human-readable explanation of why the card is being revoked; persisted on the row",
        min_length=1,
        max_length=1024,
    )


# =============================================================================
# Response models
# =============================================================================


class AgentCardCapabilityResponse(BrutorModel):
    id: str
    capability_name: str
    skill_id: Optional[str] = Field(None, description="The id of the card skill the capability is")
    description: Optional[str] = None
    timeout_secs: Optional[int] = None
    rate_limit_per_hour: Optional[int] = None
    data_classification: Optional[List[str]] = None
    # Inbound handler binding. Null: the capability is declared on the
    # card and not bound; the gateway refuses an inbound call to it.
    handler_type: Optional[str] = None
    handler_ref: Optional[str] = None
    risk_classes: Optional[List[str]] = Field(
        default=None,
        description="Declared risk classes; null: not declared (the gateway treats the risk as unknown)",
    )
    enabled: bool = True


class AgentCardListItem(BrutorModel):
    """Lightweight shape used by the list endpoint.

    Deliberately omits `card_json` and `signature` — the list view
    doesn't render them, and they can be multi-kilobyte.
    """

    id: str
    tenant_id: str
    name: str
    version: str
    description: Optional[str] = None
    source_url: Optional[str] = None
    icon_url: Optional[str] = None
    trust_tier: str
    is_trusted: bool
    signature_kid: Optional[str] = None
    require_signed_cards: Optional[bool] = Field(
        None, description="The card's own rule for an unsigned card; null: the tenant's"
    )
    partner_jwks_url: Optional[str] = None
    published_as_received: bool = Field(
        False,
        description="A partner card that carries signatures: the gateway publishes it exactly as it was "
                    "received (byte for byte), never translated, so the partner's signatures cover what a "
                    "verifier is served. False: the gateway publishes the card in its A2A v1.0 form.",
    )
    skill_settings: Optional[Dict[str, Dict[str, Any]]] = Field(
        None, description="The gateway's settings of the card's skills, keyed by skill id; null: none",
    )
    region: Optional[str] = Field(None, description="Where the agent is hosted; null: unspecified")
    signed_by: Optional[str] = None
    signed_at: Optional[str] = None
    revoked_at: Optional[str] = None
    revoked_reason: Optional[str] = None
    enabled: bool
    trusted_fact_source: bool = False
    serving_agent_id: Optional[str] = Field(
        None, description="The agent identity that serves this card's agent; null when none is bound."
    )
    tenant_limits: Optional[Dict[str, Any]] = None
    tenant_governance: Optional[A2AGovernance] = None
    task_pricing: Optional[Dict[str, Any]] = Field(
        None,
        description="Declared price per A2A task created at this agent, as declared (its currency); null = unpriced.",
    )
    task_pricing_normalised: Optional[Dict[str, Any]] = Field(
        None,
        description=(
            "The same table as stored and charged: US dollars, with a `declared` member (currency, "
            "rate, amounts) for a table declared in another currency."
        ),
    )
    outcome_signing_jwks: Optional[Dict[str, Any]] = Field(
        None, description="The public keys (a JWK Set) this agent signs its outcome basis with; null = it signs none."
    )
    task_pricing_unknown_skills: List[str] = Field(
        default_factory=list,
        description="Card skill ids the task price table names that the card does not publish (sorted, at most 50).",
    )
    health_status: str = "unknown"
    last_health_check_at: Optional[str] = None
    health_check_error: Optional[str] = None
    created_by: Optional[str] = None
    updated_by: Optional[str] = None
    created_at: Optional[str] = None
    updated_at: Optional[str] = None
    capability_count: int = 0
    # Resource-group bindings — same {id, name, display_name} shape the
    # other admin list endpoints (LLM models, MCP server configs) use,
    # so the admin UI can render groups via the shared
    # GroupTreeDisplay component.
    group_ids: List[str] = Field(default_factory=list)
    groups: List[Dict[str, Any]] = Field(default_factory=list)


class AgentCardListResponse(BrutorModel):
    cards: List[AgentCardListItem]
    total: int


class AgentCardHealthResult(BrutorModel):
    """Outcome of a single health probe."""

    card_id: str
    name: str
    status: str
    error: Optional[str] = None
    checked_at: Optional[str] = None
    target_url: Optional[str] = None


class AgentCardBulkHealthResponse(BrutorModel):
    total: int
    healthy: int
    unhealthy: int
    unknown: int
    results: List[AgentCardHealthResult]


class AgentCardDetailResponse(AgentCardListItem):
    """Full card body + signature + capability list."""
    card_json: Dict[str, Any]
    extended_card_json: Optional[Dict[str, Any]] = Field(
        default=None,
        description="Extended AgentCard JSON served by GetExtendedAgentCard "
                    "(A2A specification). Null when no extended card is configured.",
    )
    signed_card_json: Optional[Dict[str, Any]] = Field(
        default=None,
        description="The card exactly as it was signed and is published, its JWS signatures included. "
                    "Null: unsigned, or a partner card (published as received; its signatures are in "
                    "card_json).",
    )
    capabilities: List[AgentCardCapabilityResponse] = Field(default_factory=list)
    signature_valid: Optional[bool] = Field(
        default=None,
        description="Tenant-signed cards: true iff the published document verifies with a key of the "
                    "tenant's JWK Set now. Null for every other card.",
    )


# =============================================================================
# Tenant card keys and settings
# =============================================================================


class CardSigningKeyResponse(BrutorModel):
    """One of the tenant's Agent Card signing keys: never its private half."""

    kid: str
    algorithm: str
    status: str = Field(..., description="The key's state now: staged | active | retiring | retired")
    recorded_status: str = Field(..., description="The state written down (the background loop catches up)")
    published: bool = Field(..., description="Whether the tenant's JWK Set lists the key now")
    public_jwk: Dict[str, Any]
    created_at: Optional[str] = None
    created_by: Optional[str] = None
    activate_at: Optional[str] = None
    retire_after: Optional[str] = None
    retired_at: Optional[str] = None


class TenantCardKeysResponse(BrutorModel):
    tenant_id: str
    jwks_path: str = Field(..., description="Where the Core Gateway serves the tenant's JWK Set")
    jwks: Dict[str, Any] = Field(..., description="The JWK Set as the gateway serves it now")
    keys: List[CardSigningKeyResponse]
    default_overlap_secs: int
    max_overlap_secs: int
    activation_delay_min_secs: int
    activation_delay_max_secs: int


class CardKeyRotateRequest(BrutorModel):
    """Stage the tenant's next card key."""

    model_config = ConfigDict(extra="forbid")

    activation_delay_secs: int = Field(
        default=120, ge=120, le=7 * 24 * 3600,
        description="Seconds until the new key signs: every partner reads it from the JWK Set first",
    )
    overlap_secs: Optional[int] = Field(
        default=None, ge=0, le=90 * 24 * 3600,
        description="Seconds the current key stays published after the new one signs. Omitted: seven days",
    )


class CardKeyRotateResponse(BrutorModel):
    staged_kid: str
    activate_at: str
    previous_kid: Optional[str] = None
    previous_retire_after: Optional[str] = None
    resigned_cards: int
    resigned_catalog_entries: int


class CardKeyRetireResponse(BrutorModel):
    kid: str
    status: str
    resigned_cards: int
    resigned_catalog_entries: int


class TenantA2ASettingsResponse(BrutorModel):
    tenant_id: str
    require_signed_cards: bool = Field(
        ..., description="The gateway publishes and routes to no card without a verified signature, "
                         "except a card whose own rule says otherwise"
    )
    updated_at: Optional[str] = None
    updated_by: Optional[str] = None


class TenantA2ASettingsUpdateRequest(BrutorModel):
    model_config = ConfigDict(extra="forbid")

    require_signed_cards: bool
