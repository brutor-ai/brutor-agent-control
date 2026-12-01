# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Identity policy: the request and response models.

`IdentityPolicyModel` and `IdentityPolicyDefaultModel` accept exactly what
`app/services/identity_policy.py` validates (every member required, no
other, strict types and ranges); `tests/test_identity_policy_resolver.py`
holds both to the cases the core keeps. A refused body is Pydantic's
standard 422.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Literal, Optional

from pydantic import (
    ConfigDict,
    Field,
    StrictBool,
    StrictInt,
    StrictStr,
    field_validator,
    model_validator,
)
from app.core.model_base import BrutorModel

Level = Literal["key", "bound_key", "workload", "workload_pop"]
Mode = Literal["audit", "enforce"]
NetworkClass = Literal["loopback", "private", "cgnat", "link_local", "cloud", "other"]


class IdentityPolicyModel(BrutorModel):
    """A group's identity policy: all eight members, no other."""

    model_config = ConfigDict(extra="forbid")

    mode: Mode = Field(..., description="audit: record calls below the policy; enforce: refuse them")
    min_assurance: Level = Field(..., description="The lowest credential level a call may present")
    allow_user_keys: StrictBool = Field(..., description="Whether personal API keys are accepted")
    allowed_issuers: Optional[List[StrictStr]] = Field(
        ...,
        min_length=1,
        max_length=50,
        description="OIDC IdP ids whose workload tokens are accepted; null = any issuer",
    )
    max_token_lifetime_s: StrictInt = Field(..., ge=60, le=3600, description="Longest accepted workload token lifetime")
    max_key_ttl_days: Optional[StrictInt] = Field(
        ..., ge=1, le=3650, description="Longest API key lifetime in days; null = no ceiling"
    )
    network_findings_include_workload: StrictBool = Field(
        ...,
        description=(
            "Also raise the network findings (first seen network, concurrent networks, first seen "
            "client) for workload credentials. They always run for API keys."
        ),
    )
    key_refused_network_classes: List[NetworkClass] = Field(
        ...,
        max_length=6,
        description=(
            "Network classes an API key of the group may not be used from (loopback, private, cgnat, "
            "link_local, cloud, other); [] refuses nothing. A key used from one follows the policy mode: "
            "in audit mode the call is recorded as would refuse, in enforce mode it is refused. A rule naming cloud or other refuses keys from public addresses while the cloud IP "
            "ranges are missing or older than 30 days. Stored sorted."
        ),
    )

    @field_validator("key_refused_network_classes")
    @classmethod
    def _distinct_classes(cls, value: List[str]) -> List[str]:
        if len(set(value)) != len(value):
            raise ValueError("entries must be distinct")
        return sorted(value)

    @field_validator("allowed_issuers")
    @classmethod
    def _distinct_issuers(cls, value: Optional[List[str]]) -> Optional[List[str]]:
        if value is None:
            return None
        if any(not v for v in value):
            raise ValueError("entries are IdP ids")
        if len(set(value)) != len(value):
            raise ValueError("entries must be distinct")
        return sorted(value)


class IdentityPolicyDefaultModel(IdentityPolicyModel):
    """The tenant's identity default: a policy plus the personal-key ceiling."""

    max_user_key_ttl_days: StrictInt = Field(
        ..., ge=1, le=3650, description="Longest personal API key lifetime in days"
    )


class IdentityPolicyPut(BrutorModel):
    """`PUT …/identity-policy`: the wrapper lets null (clear) be said."""

    model_config = ConfigDict(extra="forbid")

    policy: Optional[IdentityPolicyModel] = Field(..., description="The explicit policy, or null to clear it")


class IdentityPolicyResponse(BrutorModel):
    group_id: str
    group_name: str
    is_ai_system: bool
    lifecycle_stage: Optional[str] = None
    eu_ai_act_risk_tier: Optional[str] = None
    compliance_frameworks: Dict[str, Dict[str, Any]] = Field(
        default_factory=dict,
        description=(
            "The group's compliance profile framework blocks (empty without a profile). "
            "Read with the EU AI Act tier for the high-risk decision: Korea's "
            "`classification: high_impact` counts as high risk."
        ),
    )
    attributed_to_ai_system: bool
    policy: Optional[Dict[str, Any]] = None
    effective: Dict[str, Any]
    inherited_floor: Dict[str, Any]
    sources: Dict[str, Dict[str, Any]]
    max_user_key_ttl_days: int


class IdentityCallsByLevel(BrutorModel):
    key: int = 0
    bound_key: int = 0
    workload: int = 0
    workload_pop: int = 0
    outside_ladder: int = 0


class IdentityOutcomes(BrutorModel):
    met: int = 0
    below_policy: int = 0
    refused: int = 0
    exempt: int = 0


class IdentityRunsByMinLevel(BrutorModel):
    key: int = 0
    bound_key: int = 0
    workload: int = 0
    workload_pop: int = 0
    none: int = 0


class IdentitySummaryResponse(BrutorModel):
    ai_system_id: str
    window_days: int
    effective: Dict[str, Any]
    #: What lowered the production floor to `bound_key`: `gate_exception`,
    #: `tenant_setting`, both, or neither.
    lowered_by: List[Literal["gate_exception", "tenant_setting"]]
    #: Calls at `bound_key` over the calls on the ladder (0 to 1); null when
    #: there are none. Those calls are attributed by network and key.
    network_attributed_share: Optional[float] = None
    calls_by_level: IdentityCallsByLevel
    outcomes: IdentityOutcomes
    runs_by_min_level: IdentityRunsByMinLevel
    credentials: int
    #: Distinct networks the system's API keys were used from in the window,
    #: and their count per network class.
    networks: "IdentityNetworkCounts"
    #: Open network findings of the system, per finding.
    open_findings: "IdentityOpenFindings"
    #: True when the system's production floor is lowered to bound_key: its
    #: network findings then cannot be switched off (they never can).
    network_findings_guarded: bool


class IdentityCredentialItem(BrutorModel):
    credential_ref: Optional[str] = None
    credential_kind: Optional[str] = None
    credential_assurance: Optional[str] = None
    calls: int
    below_policy_calls: int
    refused_calls: int
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None
    api_key_id: Optional[str] = None
    api_key_name: Optional[str] = None
    agent_id: Optional[str] = None
    #: Brutor tokens: how many were exchanged from this credential and used
    #: in the window (null for every other kind).
    token_count: Optional[int] = None
    #: Distinct client networks (/24 or /48) of its calls in the window.
    networks: int = 0
    #: The network class of its latest call (null when that call had no
    #: client address).
    last_network_class: Optional[str] = None
    #: X.509-SVIDs: listed once per SPIFFE ID (`x509:<spiffe_id>`), with how
    #: many certificates were seen in the window (null for every other kind).
    certificate_count: Optional[int] = None
    #: The live certificate denials of the agent the item names (null when
    #: it names none).
    certificate_denial_count: Optional[int] = None


class IdentityCredentialsResponse(BrutorModel):
    items: List[IdentityCredentialItem]
    total: int


class IdentityNetworkCounts(BrutorModel):
    distinct: int
    by_class: Dict[str, int]


class IdentityOpenFindings(BrutorModel):
    below_policy: int
    key_in_production: int
    first_seen_network: int
    concurrent_networks: int
    first_seen_client: int
    #: Open findings partners posted about the system.
    external: int


class IdentityNetworkSighting(BrutorModel):
    source_network: str
    network_class: str
    network_label: Optional[str] = None
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None
    calls: int
    #: An administrator marked this network expected for the key.
    expected: bool


class IdentityClientSighting(BrutorModel):
    client_label: str
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None
    calls: int


class IdentityNetworkItem(BrutorModel):
    credential_ref: str
    credential_class: Literal["key", "workload"]
    api_key_id: Optional[str] = None
    api_key_name: Optional[str] = None
    #: An API key bound to networks (`allowed_cidrs`); null for a workload
    #: credential.
    bound: Optional[bool] = None
    #: The agent identity a workload credential authenticates as.
    agent_identity_id: Optional[str] = None
    #: The 20 newest networks and client labels: a preview of the totals.
    networks: List[IdentityNetworkSighting]
    networks_total: int = Field(..., description="Every network the credential was used from in the window")
    client_labels: List[IdentityClientSighting]
    client_labels_total: int = Field(..., description="Every client label the credential was used with in the window")


class IdentityNetworksResponse(BrutorModel):
    items: List[IdentityNetworkItem]
    total: int


class NetworkClassificationProvider(BrutorModel):
    provider: Literal["aws", "gcp", "azure"]
    fetched_at: Optional[str] = None
    sha256: Optional[str] = None
    #: Distinct prefixes read (0 when not loaded).
    prefixes: int = 0
    loaded: bool
    #: Why it was not loaded: file_name_invalid, missing, too_large,
    #: sha256_mismatch, unparsable.
    error: Optional[str] = None
    #: Fetched longer ago than 30 days, or more than a day ahead of the clock.
    stale: bool = False
    #: The file's age as the core judges it: `fresh`; `warning` past 14 days
    #: (the range-age alert at medium); `critical` past 25 (the alert at
    #: critical); `stale` past 30 or ahead of the clock. Null when no file
    #: is loaded.
    level: Optional[Literal["fresh", "warning", "critical", "stale"]]

    @model_validator(mode="after")
    def _one_judgement(self) -> "NetworkClassificationProvider":
        # The core judges the level once; `stale` is that judgement, and a
        # file that did not load has none. A status that says otherwise
        # contradicts itself and is not a status.
        if self.stale != (self.level == "stale"):
            raise ValueError("stale is level == 'stale'")
        if not self.loaded and self.level is not None:
            raise ValueError("a file that did not load has no level")
        return self


class NetworkClassificationRanges(BrutorModel):
    #: `BRUTOR_CLOUD_IP_RANGES_DIR` is set on the core.
    configured: bool
    providers: List[NetworkClassificationProvider] = Field(default_factory=list)
    #: A loaded provider's file is older than 30 days.
    stale: bool = False
    #: Why nothing could be read: provenance_missing, too_large,
    #: provenance_unparsable, provenance_invalid.
    error: Optional[str] = None

    @model_validator(mode="after")
    def _stale_is_any_providers(self) -> "NetworkClassificationRanges":
        if self.stale != any(p.stale for p in self.providers):
            raise ValueError("stale is any provider's")
        return self


class NetworkClassificationDatabase(BrutorModel):
    database_type: Optional[str] = None
    build_epoch: Optional[int] = None
    loaded: bool
    error: Optional[str] = None


class NetworkClassificationMmdb(BrutorModel):
    #: `BRUTOR_IP_INTEL_MMDB_PATH` is set on the core.
    configured: bool
    files: List[NetworkClassificationDatabase] = Field(default_factory=list)


class NetworkClassificationKeyRule(BrutorModel):
    #: The ranges let the core tell `cloud` from `other`: configured,
    #: readable, and every listed provider loaded and fresh. While false, an
    #: identity policy whose `key_refused_network_classes` names `cloud` or
    #: `other` refuses API keys from public addresses (it fails closed).
    ranges_usable: bool
    stale_after_days: int


class NetworkClassificationResponse(BrutorModel):
    cloud_ranges: NetworkClassificationRanges
    mmdb: NetworkClassificationMmdb
    #: When the core last loaded what it has.
    loaded_at: Optional[str] = None
    key_rule: NetworkClassificationKeyRule


CredentialLevel = Literal["key", "bound_key", "workload", "workload_pop"]


class CredentialFormOffer(BrutorModel):
    """A form of the registry, with whether this installation offers it to
    the tenant now and, when not, why (a code)."""

    form: str
    level: CredentialLevel
    credential_kind: str
    label: str
    offered: bool
    not_offered_reason: Optional[str] = Field(
        None,
        description=(
            "token_exchange_not_signing, dpop_unavailable, no_certificate_listener, forwarded_self_test, "
            "core_unreachable or offer_check_failed; null when offered"
        ),
    )


class PopCapabilitiesView(BrutorModel):
    """What the gateway answered of proof of possession for the tenant."""

    replica_id: Optional[str] = None
    dpop: bool
    mtls_listener: bool
    mtls_public_url: Optional[str] = None
    proxy_listener: bool
    forwarded_client_cert: str
    forwarded_self_test: str
    certificate_forms_available: bool


class AgentFormVerdictView(BrutorModel):
    form: str
    presentable: bool
    #: The registry's codes (`app.services.credential_forms.AGENT_REASONS`),
    #: empty when presentable.
    reasons: List[str]


class AgentCredentialFormsView(BrutorModel):
    agent_id: str
    name: str
    idp_server_id: Optional[str] = None
    credential_binding: Literal["any", "token", "mtls", "pop"]
    forms: List[AgentFormVerdictView]


class CredentialFormsResponse(BrutorModel):
    """The credential forms of an AI System: the level its floor requires at
    the stage they are judged for, every registered form with whether this
    installation offers it, the gateway's proof-of-possession capabilities
    (null: it could not be asked, so no certificate form is offered), and for
    each agent of the system which forms it can present and why not."""

    required: Optional[CredentialLevel] = None
    stage: Optional[str] = None
    forms: List[CredentialFormOffer]
    capabilities: Optional[PopCapabilitiesView] = None
    agents: List[AgentCredentialFormsView]
    total: int = Field(description="Every agent of the system, not only this page's.")
    limit: int
    offset: int


IdentitySummaryResponse.model_rebuild()
