# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Integration credentials: how a partner authenticates to post findings.

Each belongs to one integration source and carries one scope. Three methods,
the first two preferred:

* `oidc`: the partner's workload-identity token, from a pinned issuer (an
  identity provider registered as workload issuers are), for a pinned subject
  and audience; reviewed at least every 365 days.
* `mtls`: the partner's X.509-SVID on the core's mTLS listener, with a
  pinned SPIFFE ID under a SPIFFE trust domain; reviewed at least every 365
  days.
* `secret`: a shared secret, stored as its SHA-256; valid at most 90 days
  from its creation or last rotation. A rotation keeps the replaced secret
  valid for an overlap of at most 7 days.

One CHECK keeps the method's fields set and every other method's fields
empty. A credential can be revoked, or suspended (by the abuse controls or an
administrator) with a reason.
"""

from __future__ import annotations

from typing import Any, Dict

from sqlalchemy import (
    CheckConstraint,
    Column,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    String,
    UniqueConstraint,
    func,
)

from app.constants.integrations import (
    BINDING_MAX_DAYS,
    INTEGRATION_AUTH_METHODS,
    SECRET_MAX_DAYS,
    SOURCE_NAME_PATTERN,
    SUSPENSION_REASONS,
    sql_list,
)
from app.database import Base

_KEY = ("key_hash", "key_prefix")
_PREVIOUS = ("previous_key_hash", "previous_key_expires_at")
_OIDC = ("oidc_idp_server_id", "oidc_subject", "oidc_audience")
_MTLS = ("mtls_idp_server_id", "mtls_spiffe_id")


def _all(columns, op: str) -> str:
    return " AND ".join(f"{c} IS {op}" for c in columns)


#: The method decides which fields are set: its own, and none of the others'.
METHOD_FIELDS_CHECK = (
    f"(auth_method = 'secret' AND {_all(_KEY, 'NOT NULL')} AND {_all(_OIDC + _MTLS, 'NULL')}) "
    f"OR (auth_method = 'oidc' AND {_all(_OIDC, 'NOT NULL')} AND {_all(_KEY + _PREVIOUS + _MTLS, 'NULL')}) "
    f"OR (auth_method = 'mtls' AND {_all(_MTLS, 'NOT NULL')} AND {_all(_KEY + _PREVIOUS + _OIDC, 'NULL')})"
)

#: A credential expires after it was created, and no later than its method's
#: ceiling after its creation or last rotation.
WINDOW_CHECK = (
    "expires_at > created_at AND expires_at <= COALESCE(rotated_at, created_at) + "
    f"CASE auth_method WHEN 'secret' THEN interval '{SECRET_MAX_DAYS} days' "
    f"ELSE interval '{BINDING_MAX_DAYS} days' END"
)


class IntegrationCredential(Base):
    __tablename__ = "integration_credentials"

    id = Column(String(64), primary_key=True, comment="int-<ULID>")
    tenant_id = Column(
        String(255),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
        comment="Tenant this record belongs to",
    )
    name = Column(String(255), nullable=False, comment="Administrator's label")
    source_name = Column(
        String(32), nullable=False, comment="The partner's name, as in external:<source_name>"
    )
    auth_method = Column(String(16), nullable=False, comment="oidc, mtls or secret")
    key_hash = Column(String(64), nullable=True, comment="secret only: SHA-256 hex of the current secret")
    key_prefix = Column(
        String(24), nullable=True, comment="secret only: the first 16 characters of the secret, for display"
    )
    previous_key_hash = Column(
        String(64), nullable=True,
        comment="secret only: the secret the last rotation replaced, valid until previous_key_expires_at",
    )
    previous_key_expires_at = Column(
        DateTime(timezone=True), nullable=True,
        comment="End of the rotation overlap (at most 7 days after the rotation)",
    )
    oidc_idp_server_id = Column(
        String(255),
        ForeignKey("idp_servers.id", ondelete="RESTRICT"),
        nullable=True,
        comment="oidc only: the identity provider that issues the partner's tokens",
    )
    oidc_subject = Column(String(512), nullable=True, comment="oidc only: the sub the partner's token must carry")
    oidc_audience = Column(String(255), nullable=True, comment="oidc only: the aud the partner's token must carry")
    mtls_idp_server_id = Column(
        String(255),
        ForeignKey("idp_servers.id", ondelete="RESTRICT"),
        nullable=True,
        comment="mtls only: the SPIFFE trust domain (identity provider) of the partner's certificate",
    )
    mtls_spiffe_id = Column(
        String(2048), nullable=True,
        comment="mtls only: the exact SPIFFE ID the partner's X.509-SVID must carry",
    )
    scope = Column(String(32), nullable=False, comment="What the credential may do: findings:write")
    created_by = Column(String(255), nullable=False, comment="Administrator who created it")
    created_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())
    rotated_at = Column(
        DateTime(timezone=True), nullable=True,
        comment="Last secret rotation or OIDC / mTLS renewal; the expiry ceiling counts from it",
    )
    expires_at = Column(
        DateTime(timezone=True), nullable=False,
        comment="secret: at most 90 days after creation or rotation; oidc and mtls: at most 365",
    )
    revoked_at = Column(DateTime(timezone=True), nullable=True)
    revoked_by = Column(String(255), nullable=True)
    suspended_at = Column(
        DateTime(timezone=True), nullable=True,
        comment="Set by the abuse controls or an administrator",
    )
    suspended_reason = Column(
        String(64), nullable=True, comment="rate_abuse, rejected_abuse or administrator"
    )
    last_used_at = Column(
        DateTime(timezone=True), nullable=True, comment="Updated at most once a minute"
    )

    __table_args__ = (
        UniqueConstraint("key_hash", name="uq_integration_credentials_key_hash"),
        UniqueConstraint("previous_key_hash", name="uq_integration_credentials_previous_key_hash"),
        UniqueConstraint("tenant_id", "name", name="uq_integration_credentials_name"),
        UniqueConstraint(
            "tenant_id", "oidc_idp_server_id", "oidc_subject", "oidc_audience",
            name="uq_integration_credentials_oidc",
        ),
        UniqueConstraint("tenant_id", "mtls_spiffe_id", name="uq_integration_credentials_mtls"),
        ForeignKeyConstraint(
            ["tenant_id", "source_name"],
            ["integration_sources.tenant_id", "integration_sources.source_name"],
            name="fk_integration_credentials_source",
        ),
        CheckConstraint(
            f"source_name ~ '{SOURCE_NAME_PATTERN}'", name="ck_integration_credentials_source_name"
        ).ddl_if(dialect="postgresql"),
        CheckConstraint(
            f"auth_method IN {sql_list(INTEGRATION_AUTH_METHODS)}", name="ck_integration_credentials_method"
        ),
        CheckConstraint(METHOD_FIELDS_CHECK, name="ck_integration_credentials_method_fields"),
        CheckConstraint(WINDOW_CHECK, name="ck_integration_credentials_window").ddl_if(dialect="postgresql"),
        CheckConstraint(
            "(previous_key_hash IS NULL) = (previous_key_expires_at IS NULL)",
            name="ck_integration_credentials_overlap",
        ),
        CheckConstraint(
            f"(suspended_reason IS NULL OR suspended_reason IN {sql_list(SUSPENSION_REASONS)}) "
            "AND ((suspended_at IS NULL) = (suspended_reason IS NULL))",
            name="ck_integration_credentials_suspension",
        ),
        CheckConstraint(
            "(revoked_at IS NULL) = (revoked_by IS NULL)",
            name="ck_integration_credentials_revocation",
        ),
        Index("ix_integration_credentials_expiry", "tenant_id", "expires_at"),
        {"comment": "Credentials partners post external findings with"},
    )

    def to_dict(self) -> Dict[str, Any]:
        """Every field but the hashes (a secret's hash never leaves the database)."""

        def iso(v):
            return v.isoformat() if v else None

        return {
            "id": self.id,
            "tenant_id": self.tenant_id,
            "name": self.name,
            "source_name": self.source_name,
            "auth_method": self.auth_method,
            "key_prefix": self.key_prefix,
            "oidc_idp_server_id": self.oidc_idp_server_id,
            "oidc_subject": self.oidc_subject,
            "oidc_audience": self.oidc_audience,
            "mtls_idp_server_id": self.mtls_idp_server_id,
            "mtls_spiffe_id": self.mtls_spiffe_id,
            "scope": self.scope,
            "created_by": self.created_by,
            "created_at": iso(self.created_at),
            "rotated_at": iso(self.rotated_at),
            "expires_at": iso(self.expires_at),
            "previous_key_expires_at": iso(self.previous_key_expires_at),
            "revoked_at": iso(self.revoked_at),
            "revoked_by": self.revoked_by,
            "suspended_at": iso(self.suspended_at),
            "suspended_reason": self.suspended_reason,
            "last_used_at": iso(self.last_used_at),
        }


__all__ = ["IntegrationCredential", "METHOD_FIELDS_CHECK", "WINDOW_CHECK"]
