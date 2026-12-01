# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Identity Provider (IdP) Models
Pydantic models for IdP configuration and management endpoints
"""

from typing import Optional, List, Dict, Any, Literal
from pydantic import Field, HttpUrl, field_validator, model_validator, ConfigDict
from app.core.model_base import BrutorModel

from app.composition.identity import AWS_IAM, IDENTITY_PROTOCOLS
from app.constants.oauth import GrantType


# Accepted `aud` values for workload-identity (agent) tokens.
_MAX_WORKLOAD_AUDIENCES = 20
_WORKLOAD_AUDIENCES_DESCRIPTION = (
    "Accepted `aud` values for workload-identity (agent) tokens from this "
    "IdP. A workload token is accepted only when its `aud` matches one of "
    "these. Empty or null: this IdP authenticates no workloads."
)


WorkloadKind = Literal["spiffe", "kubernetes", "github_actions", "gcp", "entra", "aws_iam", "generic_oidc"]
_WORKLOAD_KIND_DESCRIPTION = (
    "The workload issuer preset: spiffe, kubernetes, github_actions, gcp, "
    "entra (token exchange only), aws_iam (token exchange only) or "
    "generic_oidc. null: not a workload issuer, so the gateway authenticates "
    "no agent with this provider, whatever its workload_audiences."
)
_TRUST_DOMAIN_DESCRIPTION = (
    "The SPIFFE trust domain this issuer vouches for ([a-z0-9._-], at most "
    "255 characters); set exactly when workload_kind is spiffe."
)
_LIFETIME_DESCRIPTION = (
    "This issuer's ceiling on a token's exp - iat, in seconds: 60 to 3600 "
    "(entra: to 86400). null: the global 3600. Not accepted for aws_iam."
)
_AWS_SERVER_ID_DESCRIPTION = (
    "The X-Brutor-Server-Id value AWS callers sign into their "
    "sts:GetCallerIdentity request; set exactly when workload_kind is "
    "aws_iam. The row's issuer is then urn:brutor:aws-iam:<aws_server_id>."
)


_GRACE_DESCRIPTION = (
    "SPIFFE issuers: seconds an endpoint source's last good bundle stays usable after its first "
    "failed refresh, 0 to 86400 (0: fail closed at the first failed refresh). Applies to bundle "
    "endpoints only; stored and shown for an issuer whose sources are PEM. Default 14400."
)
_QUORUM_DESCRIPTION = (
    "SPIFFE issuers: how many serving trust bundle sources must publish an authority before it is "
    "trusted, 1 to the number of sources (at most 8). Default 1 (the union of the sources)."
)
_REVOCATION_DESCRIPTION = (
    "SPIFFE issuers: if_published (default: a certificate that names an OCSP responder or a CRL "
    "distribution point needs a fresh good status, others are judged by their lifetime) or require "
    "(every certificate of the chain must have one; a certificate that names none is refused). "
    "There is no soft-fail mode."
)

#: The distrust state of a trust domain: written only by the distrust and
#: re-trust routes, read-only everywhere else.
DISTRUST_FIELDS = (
    "trust_bundle_distrusted_at",
    "trust_bundle_distrusted_by",
    "trust_bundle_distrust_reason",
    "trust_bundle_retrusted_at",
)


def _refuse_distrust_fields(data: Any) -> Any:
    """A create or update that names a distrust field is refused, 422
    `trust_bundle_invalid` (`distrust_read_only`): the distrust state
    changes only through the distrust and re-trust routes."""
    if isinstance(data, dict):
        named = [field for field in DISTRUST_FIELDS if field in data]
        if named:
            from app.core.refusal import Refusal

            raise Refusal(
                422,
                "trust_bundle_invalid",
                f"{named[0]} is read-only: a trust domain is distrusted and re-trusted only through "
                "POST /v1/admin/idps/{idp_id}/trust-bundle/distrust and /retrust",
                field=named[0],
                problem="distrust_read_only",
            )
    return data


def _aws_iam_names_its_protocol(data: Any) -> Any:
    """A request for an AWS IAM issuer may leave the protocol out: the kind
    says it."""
    if isinstance(data, dict) and data.get("workload_kind") == AWS_IAM:
        return {"protocol": AWS_IAM, **data}
    return data


def _normalise_workload_audiences(v: Optional[List[str]]) -> Optional[List[str]]:
    """Trim, reject empty entries, dedupe (order kept), cap the count."""
    if v is None:
        return None
    out: List[str] = []
    for raw in v:
        if not isinstance(raw, str):
            raise ValueError("workload_audiences entries must be strings")
        value = raw.strip()
        if not value:
            raise ValueError("workload_audiences entries must not be empty")
        if len(value) > 500:
            raise ValueError("workload_audiences entries must be at most 500 characters")
        if value not in out:
            out.append(value)
    if len(out) > _MAX_WORKLOAD_AUDIENCES:
        raise ValueError(
            f"workload_audiences allows at most {_MAX_WORKLOAD_AUDIENCES} entries"
        )
    return out


class IdPConfigRequest(BrutorModel):
    """Request model for creating an identity provider.

    The protocol is `oidc` (OIDC and plain OAuth 2.0) or `aws_iam` (an AWS
    IAM workload issuer); the identity protocol registry
    (`app/composition/identity.py`) refuses any other, and a field the model
    does not declare is refused."""

    model_config = ConfigDict(extra="forbid")
    name: str = Field(..., description="Display name for the IdP", min_length=1, max_length=100)
    issuer: Optional[str] = Field(
        None, description="IdP issuer URL; required for oidc, set by Brutor for aws_iam"
    )
    type: Optional[str] = Field(
        None,
        description="IdP type: oidc_discoverable, manual, github, google, okta, etc.; required for oidc, manual for aws_iam",
    )
    protocol: str = Field(
        "oidc",
        description=(
            "Wire protocol: 'oidc' (OIDC and plain OAuth 2.0) or 'aws_iam' (an AWS IAM workload "
            "issuer; the default when workload_kind is aws_iam)"
        ),
    )
    # Discovery
    well_known_url: Optional[str] = Field(None, description="OIDC discovery endpoint URL")
    # Manual endpoints (for non-OIDC compliant IdPs)
    authorization_endpoint: Optional[str] = Field(None, description="OAuth authorization endpoint")
    token_endpoint: Optional[str] = Field(None, description="OAuth token endpoint")
    revocation_endpoint: Optional[str] = Field(None, description="Token revocation endpoint")
    introspection_endpoint: Optional[str] = Field(None, description="Token introspection endpoint")
    jwks_uri: Optional[str] = Field(None, description="JWKS endpoint for token verification")
    userinfo_endpoint: Optional[str] = Field(None, description="UserInfo endpoint")
    registration_endpoint: Optional[str] = Field(None, description="RFC 7591 Dynamic Client Registration endpoint")
    # Capabilities
    supports_pkce: bool = Field(True, description="Whether IdP supports PKCE")
    supports_refresh_tokens: bool = Field(True, description="Whether IdP supports refresh tokens")
    supports_client_credentials: bool = Field(False, description="Whether IdP supports client credentials flow")
    token_endpoint_auth_methods: List[str] = Field(
        default=["client_secret_post"],
        description="Supported token endpoint authentication methods"
    )
    # Metadata
    scopes_supported: List[str] = Field(default=[], description="Available OAuth scopes")
    response_types_supported: List[str] = Field(
        default=["code"],
        description="Supported OAuth response types"
    )
    grant_types_supported: List[str] = Field(
        default=[GrantType.AUTHORIZATION_CODE.value, GrantType.REFRESH_TOKEN.value],
        description="Supported OAuth grant types"
    )
    # Cache settings
    discovery_cache_ttl: int = Field(3600, description="Discovery cache TTL in seconds", ge=60)
    # Status
    enabled: bool = Field(..., description="Whether the IdP is enabled")
    verified: bool = Field(False, description="Whether the IdP has been manually verified by admin")
    # Additional info
    description: Optional[str] = Field(None, description="Optional description", max_length=500)
    logo_url: Optional[str] = Field(None, description="Optional logo URL")

    workload_audiences: Optional[List[str]] = Field(
        None, description=_WORKLOAD_AUDIENCES_DESCRIPTION
    )
    workload_kind: Optional[WorkloadKind] = Field(None, description=_WORKLOAD_KIND_DESCRIPTION)
    spiffe_trust_domain: Optional[str] = Field(None, description=_TRUST_DOMAIN_DESCRIPTION)
    max_token_lifetime_s: Optional[int] = Field(None, description=_LIFETIME_DESCRIPTION)
    aws_server_id: Optional[str] = Field(None, description=_AWS_SERVER_ID_DESCRIPTION)
    trust_bundle_grace_s: Optional[int] = Field(None, description=_GRACE_DESCRIPTION)
    trust_bundle_quorum: Optional[int] = Field(
        None, description=_QUORUM_DESCRIPTION + " A new issuer has no sources yet: sources are added after it."
    )
    certificate_revocation_mode: Optional[str] = Field(None, description=_REVOCATION_DESCRIPTION)

    @model_validator(mode="before")
    @classmethod
    def _aws_iam_protocol(cls, data: Any) -> Any:
        return _aws_iam_names_its_protocol(_refuse_distrust_fields(data))

    @field_validator("workload_audiences")
    @classmethod
    def _validate_workload_audiences(cls, v: Optional[List[str]]) -> Optional[List[str]]:
        return _normalise_workload_audiences(v)

    @field_validator("protocol")
    @classmethod
    def _validate_protocol(cls, v: str) -> str:
        # A protocol that is not registered is refused, never defaulted.
        IDENTITY_PROTOCOLS.check_protocol(v)
        return v

    @model_validator(mode="after")
    def _validate_against_the_protocols(self) -> "IdPConfigRequest":
        """Reject payloads where protocol and protocol-specific fields
        disagree. The bug class we're guarding against: the legacy form
        let operators pick one protocol AND fill in a field of another —
        the API silently dropped one set. Loud failure beats silent drop.

        What belongs to which protocol, and what a protocol normalises on
        the way in, is the registered protocols' to say
        (`composition/identity.py`); a field of a protocol that is not
        registered is refused."""
        IDENTITY_PROTOCOLS.validate_request(self, _request_defaults())
        # An OAuth provider names its issuer and its type (an AWS IAM
        # issuer's are Brutor's to set).
        if IDENTITY_PROTOCOLS.is_oauth(self.protocol):
            for field in ("issuer", "type"):
                if not getattr(self, field):
                    raise ValueError(f"protocol={self.protocol} requires {field}")
        return self


class IdPConfigUpdateRequest(BrutorModel):
    """Request model for partial IdP updates"""

    model_config = ConfigDict(extra="forbid")
    name: Optional[str] = Field(None, min_length=1, max_length=100)
    issuer: Optional[str] = None
    type: Optional[str] = None
    well_known_url: Optional[str] = None
    authorization_endpoint: Optional[str] = None
    token_endpoint: Optional[str] = None
    revocation_endpoint: Optional[str] = None
    introspection_endpoint: Optional[str] = None
    jwks_uri: Optional[str] = None
    userinfo_endpoint: Optional[str] = None
    registration_endpoint: Optional[str] = None
    supports_pkce: Optional[bool] = None
    supports_refresh_tokens: Optional[bool] = None
    supports_client_credentials: Optional[bool] = None
    token_endpoint_auth_methods: Optional[List[str]] = None
    scopes_supported: Optional[List[str]] = None
    response_types_supported: Optional[List[str]] = None
    grant_types_supported: Optional[List[str]] = None
    discovery_cache_ttl: Optional[int] = Field(None, ge=60)
    enabled: Optional[bool] = None
    verified: Optional[bool] = None
    description: Optional[str] = Field(None, max_length=500)
    logo_url: Optional[str] = None

    protocol: Optional[str] = None
    workload_audiences: Optional[List[str]] = Field(
        None, description=_WORKLOAD_AUDIENCES_DESCRIPTION
    )
    workload_kind: Optional[WorkloadKind] = Field(
        None, description=_WORKLOAD_KIND_DESCRIPTION + " An explicit null clears it."
    )
    spiffe_trust_domain: Optional[str] = Field(None, description=_TRUST_DOMAIN_DESCRIPTION)
    max_token_lifetime_s: Optional[int] = Field(None, description=_LIFETIME_DESCRIPTION)
    aws_server_id: Optional[str] = Field(None, description=_AWS_SERVER_ID_DESCRIPTION)
    trust_bundle_grace_s: Optional[int] = Field(None, description=_GRACE_DESCRIPTION)
    trust_bundle_quorum: Optional[int] = Field(None, description=_QUORUM_DESCRIPTION)
    certificate_revocation_mode: Optional[str] = Field(None, description=_REVOCATION_DESCRIPTION)

    @model_validator(mode="before")
    @classmethod
    def _aws_iam_protocol(cls, data: Any) -> Any:
        return _aws_iam_names_its_protocol(_refuse_distrust_fields(data))

    @field_validator("workload_audiences")
    @classmethod
    def _validate_workload_audiences(cls, v: Optional[List[str]]) -> Optional[List[str]]:
        return _normalise_workload_audiences(v)

    @field_validator("protocol")
    @classmethod
    def _validate_protocol(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return v
        IDENTITY_PROTOCOLS.check_protocol(v)
        return v

    @model_validator(mode="after")
    def _validate_against_the_protocols(self) -> "IdPConfigUpdateRequest":
        """As on create, for what was sent: a field of a protocol that is
        not registered is refused, and the registered protocols normalise
        what they own."""
        IDENTITY_PROTOCOLS.validate_request(self, _request_defaults(), partial=True)
        return self


def _request_defaults() -> Dict[str, Any]:
    """What each field of a create request holds when the caller left it out."""
    return {
        name: field.default
        for name, field in IdPConfigRequest.model_fields.items()
        if not field.is_required()
    }


class IdPDiscoveryResponse(BrutorModel):
    """Response model for IdP discovery results"""
    idp_id: str
    idp_name: str
    discovery_successful: bool
    # Discovered endpoints
    authorization_endpoint: Optional[str] = None
    token_endpoint: Optional[str] = None
    jwks_uri: Optional[str] = None
    userinfo_endpoint: Optional[str] = None
    revocation_endpoint: Optional[str] = None
    introspection_endpoint: Optional[str] = None
    registration_endpoint: Optional[str] = None
    # Discovered capabilities
    scopes_supported: List[str] = []
    response_types_supported: List[str] = []
    grant_types_supported: List[str] = []
    code_challenge_methods_supported: List[str] = []
    token_endpoint_auth_methods_supported: List[str] = []
    # Analysis
    supports_pkce: bool
    supports_refresh_tokens: bool
    supports_client_credentials: bool
    # Cache info
    discovered_at: str
    cache_ttl_seconds: int
    # Error if discovery failed
    error: Optional[str] = None


class IdPTestResponse(BrutorModel):
    """Response model for IdP connectivity test"""
    idp_id: Optional[str] = None
    idp_name: Optional[str] = None
    connected: bool
    endpoints_available: Dict[str, bool] = {}
    discovery_works: bool = False
    response_time_ms: Optional[int] = None
    error: Optional[str] = None
    tested_at: str
    tested_by: Optional[Dict[str, str]] = None


class IdPMatchResult(BrutorModel):
    """Result of matching IdP with MCP server requirements"""
    idp_id: str
    idp_name: str
    issuer: str
    suitability_score: int
    reasons: List[str]
    requires_client_registration: bool = True
    supports_pkce: bool
    supports_refresh: bool
    supports_client_credentials: bool
    # Matching details
    scope_coverage: Optional[float] = None
    missing_scopes: List[str] = []


class IdPListResponse(BrutorModel):
    """Response model for listing IdPs"""
    idps: Dict[str, Dict[str, Any]]
    total: int
    enabled_count: int
    accessed_by: Optional[Dict[str, str]] = None


class IdPDetailResponse(BrutorModel):
    """Response model for IdP details"""
    idp: Dict[str, Any]
    # Runtime status
    is_reachable: Optional[bool] = None
    last_test_at: Optional[str] = None
    accessed_by: Optional[Dict[str, str]] = None


class OAuthSetupGuideResponse(BrutorModel):
    """Response model for OAuth setup guide"""
    mcp_server_id: str
    mcp_server_name: str
    oauth_required: bool
    oauth_metadata: Optional[Dict[str, Any]] = None
    compatible_idps: List[IdPMatchResult] = []
    recommended_idp: Optional[str] = None
    setup_steps: List[Dict[str, Any]] = []
    message: Optional[str] = None

class IdPUser(BrutorModel):
    """A row that depends on an Identity Provider."""

    id: str
    name: str


class IdPInUse(BrutorModel):
    """Why an Identity Provider is not deleted, and what uses it."""

    code: Literal["in_use"] = Field("in_use", description="The refusal's code: in_use.")
    message: str = Field(..., description="The refusal as a sentence, naming what uses the provider.")
    used_by: Dict[Literal["oauth_app_clients", "mcp_servers", "agent_identities"], List[IdPUser]] = Field(
        ...,
        description=(
            "The tenant's rows that depend on the provider, by kind; a kind nothing of which "
            "uses it is left out."
        ),
    )


class IdPInUseRefusal(BrutorModel):
    """The body of the 409 that refuses to delete an Identity Provider in use."""

    detail: IdPInUse


# ---------------------------------------------------------------------------
# Verify a token: the request, and the core's answer it returns unchanged
# ---------------------------------------------------------------------------

#: The longest token accepted, in characters.
MAX_VERIFY_TOKEN_LENGTH = 16 * 1024


class IdPVerifyTokenRequest(BrutorModel):
    """A token to verify as a credential of the identity provider. Never
    stored, never logged."""

    model_config = ConfigDict(extra="forbid")
    # The length is checked by the route, so that a refusal never echoes
    # the token back.
    token: str = Field(
        ...,
        description=(
            f"The token (at most {MAX_VERIFY_TOKEN_LENGTH} characters). For an aws_iam "
            "provider: the signed-request subject token of the token exchange."
        ),
    )
    resource_group_id: Optional[str] = Field(
        None, description="The acting group to judge the call for; null resolves it as the gateway would"
    )


#: The checks the gateway reports today, in its order. The gateway is the
#: authority on its report: a check named otherwise is passed on as it is,
#: never turned into a refusal of the whole answer.
VERIFY_CHECKS = (
    "format", "idp", "issuer", "key", "algorithm", "signature", "audience", "expiry",
    "not_before", "issued_at", "lifetime", "subject", "spiffe_id", "trust_domain",
    "aws_request", "aws_sts", "aws_principal", "agent", "required_claims",
    "acting_group", "policy",
)


class IdPVerifyCheck(BrutorModel):
    check: str = Field(..., description="The check's name; today one of: " + ", ".join(VERIFY_CHECKS))
    status: Literal["pass", "fail", "skipped"]
    detail: Optional[str] = None


class IdPVerifyClaims(BrutorModel):
    """The registered claims only; no other claim value is ever shown."""

    iss: Optional[str] = None
    sub: Optional[str] = None
    aud: Optional[List[str]] = None
    iat: Optional[int] = None
    exp: Optional[int] = None
    nbf: Optional[int] = None
    kid: Optional[str] = None
    alg: Optional[str] = None


class IdPVerifyAgent(BrutorModel):
    id: str
    name: str
    stands: bool


class IdPVerifyActingGroup(BrutorModel):
    id: str
    name: Optional[str] = None


class IdPVerifyVerdict(BrutorModel):
    outcome: str
    reason: Optional[str] = None
    required: Optional[str] = None
    ai_system_id: Optional[str] = None


class IdPVerifyTokenResponse(BrutorModel):
    """The core's verdict: the checks in a fixed order, each pass, fail or
    skipped (after a failure it depends on), and what the token would act
    as."""

    verified: bool
    usable_on: Optional[Literal["governed_routes", "token_exchange_only"]] = None
    checks: List[IdPVerifyCheck]
    claims: Optional[IdPVerifyClaims] = None
    agent: Optional[IdPVerifyAgent] = None
    acting_group: Optional[IdPVerifyActingGroup] = None
    level: Optional[str] = None
    verdict: Optional[IdPVerifyVerdict] = None


# ---------------------------------------------------------------------------
# Trust bundles of a SPIFFE issuer: sources, distrust and re-trust, status,
# certificate verification
# ---------------------------------------------------------------------------

TrustBundleSourceKind = Literal["https_web", "https_spiffe", "pem"]

_SOURCE_URL = (
    "The SPIFFE bundle endpoint (https_web, https_spiffe): an https URL of at most 2048 characters, "
    "with no query, fragment or user part; unique among the issuer's sources."
)
_SOURCE_ENDPOINT_ID = (
    "https_spiffe: the SPIFFE ID the endpoint's X.509-SVID must name exactly (a SPIFFE ID with a "
    "path). In the issuer's own trust domain the endpoint is verified with the source's latest bundle "
    "(and bootstrap_pem until the first); in another, with that trust domain's issuer of this tenant."
)
_SOURCE_BOOTSTRAP = (
    "https_spiffe in the issuer's own trust domain only (required there, refused otherwise): the "
    "authorities that verify the endpoint until its first bundle, as PEM."
)
_SOURCE_PEM = "pem: the trust domain's X.509 authorities as PEM (1 to 50 CA certificates)."


class TrustBundleSourceCreateRequest(BrutorModel):
    """A new trust bundle source of a SPIFFE issuer. Each kind takes its own
    fields and refuses the others (`field_not_for_kind`)."""

    model_config = ConfigDict(extra="forbid")
    kind: TrustBundleSourceKind = Field(..., description="https_web, https_spiffe or pem; it cannot change later")
    label: str = Field(..., min_length=1, max_length=100, description="What an administrator calls this source")
    url: Optional[str] = Field(None, description=_SOURCE_URL)
    endpoint_spiffe_id: Optional[str] = Field(None, description=_SOURCE_ENDPOINT_ID)
    bootstrap_pem: Optional[str] = Field(None, description=_SOURCE_BOOTSTRAP)
    pem: Optional[str] = Field(None, description=_SOURCE_PEM)


class TrustBundleSourceUpdateRequest(BrutorModel):
    """A change of a source: any field but its kind (a `kind` sent is
    refused, `kind_immutable`). `bootstrap_pem: null` clears it where the
    kind allows."""

    model_config = ConfigDict(extra="forbid")
    kind: Optional[str] = Field(None, description="Refused: the kind of a source cannot change (kind_immutable)")
    label: Optional[str] = Field(None, min_length=1, max_length=100)
    url: Optional[str] = Field(None, description=_SOURCE_URL)
    endpoint_spiffe_id: Optional[str] = Field(None, description=_SOURCE_ENDPOINT_ID)
    bootstrap_pem: Optional[str] = Field(None, description=_SOURCE_BOOTSTRAP)
    pem: Optional[str] = Field(None, description=_SOURCE_PEM)


class TrustBundleAuthority(BrutorModel):
    subject: str
    sha256: str = Field(..., description="Lower-case hex SHA-256 of the certificate's DER")
    not_after: str


class TrustBundlePemSummary(BrutorModel):
    """What an answer shows of a PEM document: its authorities, never the PEM."""

    authorities: List[TrustBundleAuthority]


class TrustBundleSourceResponse(BrutorModel):
    id: str
    kind: TrustBundleSourceKind
    label: str
    url: Optional[str] = None
    endpoint_spiffe_id: Optional[str] = None
    bootstrap_summary: Optional[TrustBundlePemSummary] = None
    pem_summary: Optional[TrustBundlePemSummary] = None
    created_at: Optional[str] = None
    updated_at: Optional[str] = None


class TrustBundleSourceListResponse(BrutorModel):
    """The issuer's sources, oldest first (`created_at`, then `id`): the same
    objects, by the same serializer, as the issuer's `trust_bundle_sources`."""

    items: List[TrustBundleSourceResponse]
    total: int


class TrustBundleDistrustRequest(BrutorModel):
    model_config = ConfigDict(extra="forbid")
    reason: str = Field(..., min_length=1, max_length=500, description="Why the trust domain is distrusted (recorded)")


class TrustBundleDistrust(BrutorModel):
    distrusted_at: str
    effective_within_s: int = Field(
        30,
        description="Every gateway replica refuses the trust domain on the change notification, and within this "
                    "many seconds one that missed it",
    )


class TrustBundleDistrustResponse(BrutorModel):
    idp: Dict[str, Any]
    distrust: TrustBundleDistrust


class TrustBundleRetrustSource(BrutorModel):
    """The new material of one source: `pem` for a pem source, `bootstrap_pem`
    for an https_spiffe source of the issuer's own trust domain."""

    model_config = ConfigDict(extra="forbid")
    id: str
    pem: Optional[str] = None
    bootstrap_pem: Optional[str] = None


class TrustBundleRetrustRequest(BrutorModel):
    """Re-trust a distrusted trust domain: its name typed, and the new
    material of every source that has material (every pem source, every
    https_spiffe source of the own trust domain), and no other source."""

    model_config = ConfigDict(extra="forbid")
    confirm_trust_domain: str = Field(..., description="The issuer's trust domain, typed")
    sources: List[TrustBundleRetrustSource] = Field(default_factory=list)


class TrustBundleRetrustResponse(BrutorModel):
    idp: Dict[str, Any]
    state_hint: Literal["awaiting_fetch"] = Field(
        "awaiting_fetch",
        description="Each replica refuses the trust domain until it has loaded a bundle after the re-trust; the "
                    "status route shows when one has",
    )


TrustBundleState = Literal["ok", "degraded", "grace", "stale", "error", "not_loaded", "distrusted", "awaiting_fetch"]
TrustBundleSourceState = Literal["ok", "grace", "stale", "error", "not_loaded", "awaiting_fetch"]


class TrustBundleMergedAuthority(BrutorModel):
    subject: str
    sha256: str
    not_after: Optional[str] = None
    sources: Optional[int] = Field(None, description="How many serving sources publish it")


class TrustBundleJwtAuthority(BrutorModel):
    kid: str
    kty: Optional[str] = None
    alg: Optional[str] = None
    thumbprint: Optional[str] = None
    sources: Optional[int] = None


class TrustBundleSourceStatus(BrutorModel):
    id: str
    kind: TrustBundleSourceKind
    label: Optional[str] = None
    state: TrustBundleSourceState
    verified_with: Optional[Literal["bootstrap", "latest", "snapshot", "webpki", "pem", "other_trust_domain"]] = None
    authorities: List[TrustBundleMergedAuthority] = Field(default_factory=list)
    jwt_authorities: List[TrustBundleJwtAuthority] = Field(default_factory=list)
    sequence: Optional[int] = None
    refresh_hint_s: Optional[int] = None
    last_success_at: Optional[str] = None
    last_attempt_at: Optional[str] = None
    first_failure_at: Optional[str] = None
    stale_after: Optional[str] = None
    last_error: Optional[str] = Field(None, description="A code, never a body")
    dropped_expired: List[TrustBundleMergedAuthority] = Field(default_factory=list)
    snapshot_at: Optional[str] = None


class TrustBundleCrlStatus(BrutorModel):
    url: str
    this_update: Optional[str] = None
    next_update: Optional[str] = None
    entries: Optional[int] = None
    last_fetch_at: Optional[str] = None
    last_error: Optional[str] = None


class TrustBundleOcspStatus(BrutorModel):
    responders: Optional[int] = None
    cached_responses: Optional[int] = None
    last_error: Optional[str] = None


class TrustBundleRevocationStatus(BrutorModel):
    mode: Optional[Literal["if_published", "require"]] = None
    crls: List[TrustBundleCrlStatus] = Field(default_factory=list)
    ocsp: Optional[TrustBundleOcspStatus] = None


class TrustBundleStatusResponse(BrutorModel):
    """The trust bundle state of a SPIFFE issuer as one gateway instance serves
    it (`instance_id`); the gateway's metrics give the fleet's view."""

    state: TrustBundleState
    instance_id: Optional[str] = Field(None, description="The gateway instance that answered")
    quorum: Optional[int] = None
    grace_s: Optional[int] = None
    authorities: List[TrustBundleMergedAuthority] = Field(default_factory=list)
    jwt_authorities: List[TrustBundleJwtAuthority] = Field(default_factory=list)
    jwt_kid_conflicts: List[str] = Field(default_factory=list)
    sources: List[TrustBundleSourceStatus] = Field(default_factory=list)
    distrusted_at: Optional[str] = None
    distrusted_by: Optional[str] = None
    distrust_reason: Optional[str] = None
    retrusted_at: Optional[str] = None
    revocation: Optional[TrustBundleRevocationStatus] = None
    denials: Optional[int] = Field(None, description="How many certificate denials the tenant holds")
    detail: Optional[Literal["no_trust_bundle_source"]] = Field(
        None,
        description=(
            "Why the issuer serves nothing without the gateway having been asked: no_trust_bundle_source (a SPIFFE "
            "issuer with no trust bundle source yet; it authenticates nothing until one is added); null otherwise"
        ),
    )


#: The longest certificate chain accepted by the verification, in bytes.
MAX_VERIFY_CERTIFICATE_BYTES = 64 * 1024


class IdPVerifyCertificateRequest(BrutorModel):
    """A certificate chain (PEM, leaf first) to verify as a credential of the
    identity provider. Never stored, never logged."""

    model_config = ConfigDict(extra="forbid")
    # The length is checked by the route, so that a refusal never echoes it.
    certificate_pem: str = Field(
        ..., description=f"The chain as PEM, leaf first (at most {MAX_VERIFY_CERTIFICATE_BYTES} bytes)"
    )
    resource_group_id: Optional[str] = Field(
        None, description="The acting group to judge the call for; null resolves it as the gateway would"
    )


#: The checks the gateway reports for a certificate, in its order.
VERIFY_CERTIFICATE_CHECKS = (
    "format", "chain_size", "leaf_profile", "spiffe_id", "lifetime", "trust_domain", "distrust",
    "bundle", "chain", "validity", "denied", "revocation_published", "revocation", "agent",
    "credential_binding", "acting_group", "policy",
)


class IdPVerifyCertificateCheck(BrutorModel):
    check: str = Field(..., description="The check's name; today one of: " + ", ".join(VERIFY_CERTIFICATE_CHECKS))
    status: Literal["pass", "fail", "skipped"]
    detail: Optional[str] = None


class IdPVerifyCertificateFacts(BrutorModel):
    spiffe_id: Optional[str] = None
    sha256_prefix: Optional[str] = None
    x5t_s256: Optional[str] = None
    not_before: Optional[str] = None
    not_after: Optional[str] = None
    lifetime_s: Optional[int] = None


class IdPVerifyCertificateResponse(BrutorModel):
    """The gateway's verdict on a certificate: the checks in a fixed order,
    what the certificate is, the agent it maps to, the level, and the
    leaf's full `x5t#S256` (what a denial of it names)."""

    verified: bool
    checks: List[IdPVerifyCertificateCheck]
    certificate: Optional[IdPVerifyCertificateFacts] = None
    x5t_s256: Optional[str] = Field(None, description="RFC 8705 x5t#S256 of the leaf (what Deny this certificate names)")
    agent: Optional[IdPVerifyAgent] = None
    credential_binding: Optional[Literal["any", "token", "mtls", "pop"]] = None
    acting_group: Optional[IdPVerifyActingGroup] = None
    level: Optional[str] = None
    verdict: Optional[IdPVerifyVerdict] = None
    note: Optional[str] = None
