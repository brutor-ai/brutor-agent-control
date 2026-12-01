# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Identity Provider (IdP) Server Configuration Model
Stores OAuth/OIDC identity provider configurations
"""

from datetime import datetime, timezone
from typing import Dict, Any

from sqlalchemy import (
    CheckConstraint, Column, String, Boolean, Integer, SmallInteger, Text, JSON, DateTime, Index, ForeignKey,
    UniqueConstraint,
)
from sqlalchemy.orm import validates
from sqlalchemy.sql import func, text

from app.database import Base

#: How a SPIFFE trust domain's certificates are checked for revocation.
#: `if_published`: a certificate that names a revocation source (a CRL
#: distribution point, an OCSP responder) needs a fresh good status;
#: `require`: every certificate of the chain must have one.
CERTIFICATE_REVOCATION_MODES = ("if_published", "require")


def _iso(value):
    """A stored instant as ISO-8601 with its offset (UTC when the database
    returned it naive)."""
    if value is None:
        return None
    return (value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)).isoformat()


class IdPServer(Base):
    """
    Identity Provider server configuration for OAuth/OIDC authentication

    Supports both OIDC-discoverable (/.well-known/openid-configuration) providers (Keycloak, Auth0 - Okta, Google)
    and manual configurations of endpoints (GitHub OAuth, custom providers).
    """
    __tablename__ = "idp_servers"

    # Primary identification
    id = Column(String(255), primary_key=True)
    # Multi-tenancy
    tenant_id = Column(
        String(255),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
        comment="Tenant this record belongs to"
    )

    name = Column(String(255), nullable=False)
    issuer = Column(String(500), nullable=False)
    type = Column(String(50), nullable=False)  # oidc_discoverable, manual, github, google

    # Discovery
    well_known_url = Column(String(500), nullable=True)  # For OIDC discovery

    # Manual endpoints (for non-OIDC or override)
    authorization_endpoint = Column(String(500), nullable=True)
    token_endpoint = Column(String(500), nullable=True)
    revocation_endpoint = Column(String(500), nullable=True)
    introspection_endpoint = Column(String(500), nullable=True)
    jwks_uri = Column(String(500), nullable=True)
    userinfo_endpoint = Column(String(500), nullable=True)
    registration_endpoint = Column(String(500), nullable=True, comment="RFC 7591 Dynamic Client Registration endpoint")

    # Capabilities
    supports_pkce = Column(Boolean, nullable=False, default=True)
    supports_refresh_tokens = Column(Boolean, nullable=False, default=True)
    supports_client_credentials = Column(Boolean, nullable=False, default=False)
    token_endpoint_auth_methods = Column(JSON, nullable=False, default=lambda: [])  # ["client_secret_post", ...]

    # Metadata
    scopes_supported = Column(JSON, nullable=False, default=lambda: [])
    response_types_supported = Column(JSON, nullable=False, default=lambda: [])
    grant_types_supported = Column(JSON, nullable=False, default=lambda: [])

    # Cache
    cached_config = Column(JSON, nullable=True)  # Full OIDC discovery response
    last_discovered = Column(DateTime(timezone=True), nullable=True)
    discovery_cache_ttl = Column(Integer, nullable=False, default=3600)  # Seconds

    # Status
    enabled = Column(Boolean, nullable=False, default=True)
    verified = Column(Boolean, nullable=False, default=False)  # Manually verified by admin

    # Who may register a client against this provider through dynamic client
    # registration (`app/database/models/dcr.py`): nobody until an
    # administrator says otherwise.
    dcr_mode = Column(
        String(32), nullable=False, default="disabled", server_default="disabled",
        comment="Dynamic client registration: disabled | initial_access_token | open",
    )

    # Additional metadata
    description = Column(Text, nullable=True)
    logo_url = Column(String(500), nullable=True)

    # ==========================================================================
    # The protocol, and the SAML columns. Only 'oidc' is offered in this
    # release (`app/composition/identity.py`): nothing writes the `saml_*`
    # columns, `trust_saml_email_unverified`, `target_user_type` or
    # `saml_group_to_end_user_group_mapping`, and no response shows them.
    # They stay in the schema until the migrations are squashed.
    # ==========================================================================
    protocol = Column(
        String(20), nullable=True, default="oidc",
        comment="Identity protocol: 'oidc' (default) or 'saml'",
    )
    saml_metadata_url = Column(Text, nullable=True)
    saml_metadata_xml = Column(Text, nullable=True)
    saml_idp_entity_id = Column(Text, nullable=True)
    saml_idp_sso_url = Column(Text, nullable=True)
    saml_idp_certificate = Column(Text, nullable=True)
    saml_sp_entity_id = Column(Text, nullable=True)
    saml_attribute_mapping = Column(JSON, nullable=True)
    saml_group_attribute = Column(String(255), nullable=True)
    saml_group_to_role_mapping = Column(JSON, nullable=True)
    saml_force_authn = Column(Boolean, nullable=True, default=False)
    saml_want_assertions_signed = Column(Boolean, nullable=True, default=True)
    trust_saml_email_unverified = Column(
        Boolean,
        nullable=False,
        server_default="false",
        default=False,
        comment=(
            "When TRUE, the KB OIDC-derivation hook trusts the email "
            "claim from this IdP as verified, even though SAML doesn't "
            "carry an explicit email_verified flag. Set by tenant admin "
            "during IdP registration."
        ),
    )
    saml_last_metadata_refresh = Column(DateTime(timezone=True), nullable=True)

    # The core verifies workload-identity (agent) tokens
    # from this IdP against its JWKS and requires `aud` to be one of these.
    workload_audiences = Column(
        JSON,
        nullable=True,
        comment=(
            "Accepted `aud` values for workload-identity tokens from this IdP "
            "Empty or null: this IdP authenticates no "
            "workloads (fail closed)."
        ),
    )

    # Workload issuer presets. `workload_kind` NULL: the row authenticates no
    # agent, whatever its `workload_audiences` say.
    workload_kind = Column(
        String(32),
        nullable=True,
        comment="Workload issuer preset; NULL = not a workload issuer (authenticates no agent)",
    )
    spiffe_trust_domain = Column(
        String(255),
        nullable=True,
        comment="The SPIFFE trust domain this issuer vouches for; set exactly for workload_kind spiffe",
    )
    max_token_lifetime_s = Column(
        Integer,
        nullable=True,
        comment="This issuer's ceiling on a token's exp - iat, in seconds; NULL = the global 3600",
    )
    aws_server_id = Column(
        String(255),
        nullable=True,
        comment="The X-Brutor-Server-Id an AWS IAM caller signs; set exactly for workload_kind aws_iam",
    )

    # A SPIFFE issuer's trust domain: how its bundle sources
    # (`idp_trust_bundle_sources`) are combined and kept, how its
    # certificates are checked for revocation, and its distrust state.
    # Distrust applies to the whole trust domain, every source; the control
    # plane's distrust and re-trust routes write it, the core reads it.
    trust_bundle_grace_s = Column(
        Integer, nullable=False, default=14400, server_default=text("14400"),
        comment="Seconds an endpoint source's last good bundle stays usable after its first failed refresh; "
                "0 fails closed at once",
    )
    trust_bundle_quorum = Column(
        SmallInteger, nullable=False, default=1, server_default=text("1"),
        comment="How many serving sources must publish an authority before it is trusted",
    )
    certificate_revocation_mode = Column(
        String(16), nullable=False, default="if_published", server_default="if_published",
        comment="if_published: a certificate that names a revocation source needs a fresh good status; "
                "require: every certificate of the chain must have one",
    )
    trust_bundle_distrusted_at = Column(
        DateTime(timezone=True), nullable=True,
        comment="When an administrator distrusted this trust domain; set = every credential of it is refused",
    )
    trust_bundle_distrusted_by = Column(
        String(255), nullable=True,
        comment="The administrator who distrusted it (admin audit actor reference)",
    )
    trust_bundle_distrust_reason = Column(
        String(500), nullable=True, comment="The reason the administrator gave",
    )
    trust_bundle_retrusted_at = Column(
        DateTime(timezone=True), nullable=True,
        comment="The last re-trust; only bundles loaded at or after it are used",
    )

    target_user_type = Column(
        String(20),
        nullable=True,
        default='end_user',
        comment=(
            "'end_user' (default) or 'tenant_admin'. Discriminates "
            "which user table SAML JIT writes to. One IdP entry = "
            "one audience; create two IdP entries for dual-audience "
            "tenants."
        ),
    )

    saml_group_to_end_user_group_mapping = Column(
        JSON,
        nullable=True,
        comment=(
            "IdP-group → EndUserGroup-name mapping for resource "
            "access. Only used when target_user_type='end_user'. "
            "Example: {\"okta-engineers\": \"engineering-team\"}."
        ),
    )

    # Timestamps
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False)

    __table_args__ = (
        # Primary queries - "Get all enabled IdPs for tenant"
        Index('ix_idp_servers_tenant_enabled', 'tenant_id', 'enabled'),

        # IdP lookup by name within tenant
        Index('ix_idp_servers_tenant_name', 'tenant_id', 'name'),

        # Type-based filtering - "Get all OIDC discoverable IdPs"
        Index('ix_idp_servers_tenant_type', 'tenant_id', 'type'),
        Index('ix_idp_servers_tenant_type_enabled', 'tenant_id', 'type', 'enabled'),

        # Verified IdPs - "Get verified IdPs only"
        Index('ix_idp_servers_tenant_verified', 'tenant_id', 'verified'),

        # Discovery cache management - "Find IdPs needing refresh"
        Index('ix_idp_servers_tenant_discovery', 'tenant_id', 'last_discovered', 'type'),

        # Audit queries
        Index('ix_idp_servers_created_at', 'tenant_id', 'created_at'),

        # One OIDC IdP per issuer and tenant (enabled or not): a workload
        # token's issuer names exactly one IdP, which an identity policy's
        # allowed issuers list by id.
        Index(
            'uq_idp_servers_tenant_oidc_issuer',
            'tenant_id',
            'issuer',
            unique=True,
            postgresql_where=text("protocol = 'oidc'"),
        ),

        CheckConstraint(
            "dcr_mode IN ('disabled', 'initial_access_token', 'open')",
            name='ck_idp_servers_dcr_mode',
        ),
        CheckConstraint(
            "workload_kind IS NULL OR workload_kind IN "
            "('spiffe', 'kubernetes', 'github_actions', 'gcp', 'entra', 'aws_iam', 'generic_oidc')",
            name='ck_idp_servers_workload_kind',
        ),
        CheckConstraint(
            "COALESCE(workload_kind = 'spiffe', false) = (spiffe_trust_domain IS NOT NULL) "
            "AND (spiffe_trust_domain IS NULL OR spiffe_trust_domain ~ '^[a-z0-9._-]{1,255}$')",
            name='ck_idp_servers_spiffe_trust_domain',
        ).ddl_if(dialect='postgresql'),
        CheckConstraint(
            "COALESCE(workload_kind = 'aws_iam', false) = (aws_server_id IS NOT NULL) "
            "AND COALESCE(workload_kind = 'aws_iam', false) = COALESCE(protocol = 'aws_iam', false) "
            "AND (aws_server_id IS NULL OR aws_server_id ~ '^[A-Za-z0-9][A-Za-z0-9._:/-]{2,254}$')",
            name='ck_idp_servers_aws_server_id',
        ).ddl_if(dialect='postgresql'),
        CheckConstraint(
            "max_token_lifetime_s IS NULL OR (workload_kind IS DISTINCT FROM 'aws_iam' "
            "AND (max_token_lifetime_s BETWEEN 60 AND 3600 "
            "OR (workload_kind = 'entra' AND max_token_lifetime_s BETWEEN 60 AND 86400)))",
            name='ck_idp_servers_max_token_lifetime',
        ).ddl_if(dialect='postgresql'),

        CheckConstraint(
            "trust_bundle_grace_s BETWEEN 0 AND 86400",
            name='ck_idp_servers_trust_bundle_grace',
        ),
        CheckConstraint(
            "trust_bundle_quorum BETWEEN 1 AND 8",
            name='ck_idp_servers_trust_bundle_quorum',
        ),
        CheckConstraint(
            "certificate_revocation_mode IN ('if_published', 'require')",
            name='ck_idp_servers_certificate_revocation_mode',
        ),
        # A distrust is all three of when, who and why, or none of them. The
        # reason is tested for NULL on its own: char_length(NULL) is NULL, and
        # a CHECK that evaluates to NULL admits the row.
        CheckConstraint(
            "(trust_bundle_distrusted_at IS NULL AND trust_bundle_distrusted_by IS NULL"
            " AND trust_bundle_distrust_reason IS NULL)"
            " OR (trust_bundle_distrusted_at IS NOT NULL AND trust_bundle_distrusted_by IS NOT NULL"
            " AND trust_bundle_distrust_reason IS NOT NULL"
            " AND char_length(trust_bundle_distrust_reason) BETWEEN 1 AND 500)",
            name='ck_idp_servers_trust_bundle_distrust',
        ).ddl_if(dialect='postgresql'),

        # The key a row of another table names this IdP by together with its
        # tenant (a trust bundle source): a child of another tenant's IdP
        # cannot exist.
        UniqueConstraint('tenant_id', 'id', name='uq_idp_servers_tenant_id'),

        # One AWS IAM issuer per server id, and one SPIFFE issuer per trust
        # domain, within a tenant: a signed request and a SPIFFE ID each name
        # exactly one issuer.
        Index(
            'uq_idp_servers_tenant_aws_server_id',
            'tenant_id',
            'aws_server_id',
            unique=True,
            postgresql_where=text("aws_server_id IS NOT NULL"),
        ),
        Index(
            'uq_idp_servers_tenant_trust_domain',
            'tenant_id',
            'spiffe_trust_domain',
            unique=True,
            postgresql_where=text("spiffe_trust_domain IS NOT NULL"),
        ),

        {
            'comment': 'OAuth/OIDC Identity Provider configurations'
        }
    )

    @validates("certificate_revocation_mode")
    def _v_certificate_revocation_mode(self, _k, v):
        if v not in CERTIFICATE_REVOCATION_MODES:
            raise ValueError(
                f"Invalid certificate_revocation_mode {v!r}; expected {list(CERTIFICATE_REVOCATION_MODES)}"
            )
        return v

    def __repr__(self) -> str:
        return f"<IdPServer(id='{self.id}', name='{self.name}', type='{self.type}')>"

    def is_cache_valid(self) -> bool:
        """Check if cached discovery config is still valid"""
        if not self.cached_config or not self.last_discovered:
            return False

        age_seconds = (datetime.now(timezone.utc) - self.last_discovered).total_seconds()
        return age_seconds < self.discovery_cache_ttl

    def needs_discovery(self) -> bool:
        """Check if OIDC discovery should be performed"""
        if self.type not in ['oidc_discoverable', 'google']:
            return False

        return not self.is_cache_valid()

    def update_from_discovery(self, discovery_data: Dict[str, Any]) -> None:
        """Update endpoints and metadata from OIDC discovery response"""
        self.cached_config = discovery_data
        self.last_discovered = datetime.now(timezone.utc)

        # Update individual endpoints
        self.authorization_endpoint = discovery_data.get('authorization_endpoint')
        self.token_endpoint = discovery_data.get('token_endpoint')
        self.revocation_endpoint = discovery_data.get('revocation_endpoint')
        self.introspection_endpoint = discovery_data.get('introspection_endpoint')
        self.jwks_uri = discovery_data.get('jwks_uri')
        self.userinfo_endpoint = discovery_data.get('userinfo_endpoint')
        self.registration_endpoint = discovery_data.get('registration_endpoint')

        # Update supported features
        if 'scopes_supported' in discovery_data:
            self.scopes_supported = discovery_data['scopes_supported']

        if 'response_types_supported' in discovery_data:
            self.response_types_supported = discovery_data['response_types_supported']

        if 'grant_types_supported' in discovery_data:
            self.grant_types_supported = discovery_data['grant_types_supported']

        if 'token_endpoint_auth_methods_supported' in discovery_data:
            self.token_endpoint_auth_methods = discovery_data['token_endpoint_auth_methods_supported']

        # Check PKCE support
        if 'code_challenge_methods_supported' in discovery_data:
            self.supports_pkce = len(discovery_data['code_challenge_methods_supported']) > 0

    def to_dict(self, include_cached: bool = False) -> Dict[str, Any]:
        """Convert to dictionary for API responses"""
        data = {
            "id": self.id,
            "name": self.name,
            "issuer": self.issuer,
            "type": self.type,
            "protocol": self.protocol or "oidc",
            "well_known_url": self.well_known_url,
            "authorization_endpoint": self.authorization_endpoint,
            "token_endpoint": self.token_endpoint,
            "revocation_endpoint": self.revocation_endpoint,
            "introspection_endpoint": self.introspection_endpoint,
            "jwks_uri": self.jwks_uri,
            "userinfo_endpoint": self.userinfo_endpoint,
            "registration_endpoint": self.registration_endpoint,
            "supports_pkce": self.supports_pkce,
            "supports_refresh_tokens": self.supports_refresh_tokens,
            "supports_client_credentials": self.supports_client_credentials,
            "token_endpoint_auth_methods": self.token_endpoint_auth_methods or [],
            "scopes_supported": self.scopes_supported or [],
            "response_types_supported": self.response_types_supported or [],
            "grant_types_supported": self.grant_types_supported or [],
            "last_discovered": self.last_discovered.isoformat() if self.last_discovered else None,
            "discovery_cache_ttl": self.discovery_cache_ttl,
            "enabled": self.enabled,
            "verified": self.verified,
            "description": self.description,
            "logo_url": self.logo_url,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
            # Accepted workload-token audiences ([] = none accepted).
            "workload_audiences": self.workload_audiences or [],
            # The workload issuer preset.
            "workload_kind": self.workload_kind,
            "spiffe_trust_domain": self.spiffe_trust_domain,
            "max_token_lifetime_s": self.max_token_lifetime_s,
            "aws_server_id": self.aws_server_id,
            # A SPIFFE issuer's trust settings and its distrust state (written
            # only by the distrust and re-trust routes).
            "trust_bundle_grace_s": self.trust_bundle_grace_s,
            "trust_bundle_quorum": self.trust_bundle_quorum,
            "certificate_revocation_mode": self.certificate_revocation_mode,
            "trust_bundle_distrusted_at": _iso(self.trust_bundle_distrusted_at),
            "trust_bundle_distrusted_by": self.trust_bundle_distrusted_by,
            "trust_bundle_distrust_reason": self.trust_bundle_distrust_reason,
            "trust_bundle_retrusted_at": _iso(self.trust_bundle_retrusted_at),
        }

        if include_cached:
            data["cached_config"] = self.cached_config

        return data

    def get_oauth_config(self) -> Dict[str, str]:
        """Get essential OAuth configuration for client use"""
        return {
            "authorization_endpoint": self.authorization_endpoint,
            "token_endpoint": self.token_endpoint,
            "jwks_uri": self.jwks_uri,
            "userinfo_endpoint": self.userinfo_endpoint,
            "registration_endpoint": self.registration_endpoint,
            "issuer": self.issuer
        }