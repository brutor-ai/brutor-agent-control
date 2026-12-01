# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Trust bundle sources: where a SPIFFE identity provider's trust domain gets
its X.509 authorities from.

A `spiffe` identity provider (`idp_servers.workload_kind = 'spiffe'`) has
one or more sources, each in the shape of its kind:

* `https_web`: a SPIFFE bundle endpoint served under Web PKI (`url`).
* `https_spiffe`: a SPIFFE bundle endpoint that authenticates with an
  X.509-SVID (`url`, the `endpoint_spiffe_id` it must present, and the
  `bootstrap_pem` that verifies it until its first bundle when the endpoint
  is in the identity provider's own trust domain).
* `pem`: the authorities as a static PEM (`pem`).

The identity provider's `trust_bundle_quorum` says how many serving sources
must publish an authority before it is trusted. "Only a `spiffe` identity
provider has sources" and the quorum's upper bound are rules across tables:
the control plane enforces them, and the core reads sources only through a
join on `workload_kind = 'spiffe'`. The last good bundle of an endpoint
source is its snapshot (`idp_trust_bundle_snapshot.py`).
"""

from sqlalchemy import (
    CheckConstraint, Column, DateTime, ForeignKey, ForeignKeyConstraint, Index, String, Text, UniqueConstraint, text,
)
from sqlalchemy.orm import validates
from sqlalchemy.sql import func

from app.database import Base

SOURCE_KIND_HTTPS_WEB = "https_web"
SOURCE_KIND_HTTPS_SPIFFE = "https_spiffe"
SOURCE_KIND_PEM = "pem"
SOURCE_KINDS = (SOURCE_KIND_HTTPS_WEB, SOURCE_KIND_HTTPS_SPIFFE, SOURCE_KIND_PEM)

# The CHECKs' patterns, as the revision writes them.
_SPIFFE_ID = "'^spiffe://[a-z0-9._-]{1,255}/[^\\s?#]+$'"


def _pem_rule(column: str) -> str:
    return (
        f"{column} IS NULL OR (char_length({column}) BETWEEN 1 AND 262144"
        f" AND position('-----BEGIN CERTIFICATE-----' in {column}) > 0"
        f" AND position('PRIVATE KEY' in {column}) = 0)"
    )


class IdPTrustBundleSource(Base):
    """One source of a SPIFFE trust domain's X.509 authorities."""

    __tablename__ = "idp_trust_bundle_sources"

    id = Column(String(64), primary_key=True, comment="Source id")  # tbsrc-<ULID>
    tenant_id = Column(
        String(255),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
        comment="Tenant this record belongs to",
    )
    # Refers to its identity provider with the tenant
    # (`fk_idp_trust_bundle_sources_idp` below).
    idp_server_id = Column(
        String(255),
        nullable=False,
        comment="The spiffe identity provider whose trust domain this source publishes",
    )
    kind = Column(String(16), nullable=False, comment="https_web | https_spiffe | pem")
    label = Column(String(100), nullable=False, comment="What an administrator calls this source")
    url = Column(Text, nullable=True, comment="The SPIFFE bundle endpoint (https_web, https_spiffe)")
    endpoint_spiffe_id = Column(
        String(2048), nullable=True, comment="The SPIFFE ID the endpoint must present (https_spiffe)",
    )
    bootstrap_pem = Column(
        Text,
        nullable=True,
        comment="The authorities that verify the endpoint until its first bundle "
                "(https_spiffe in the IdP's own trust domain)",
    )
    pem = Column(Text, nullable=True, comment="The trust domain's X.509 authorities as PEM (pem)")
    created_at = Column(
        DateTime(timezone=True), server_default=func.now(), nullable=False, comment="When the source was added",
    )
    updated_at = Column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
        comment="When the source last changed",
    )

    __table_args__ = (
        # A source and its identity provider are in one tenant.
        ForeignKeyConstraint(
            ["tenant_id", "idp_server_id"], ["idp_servers.tenant_id", "idp_servers.id"],
            name="fk_idp_trust_bundle_sources_idp", ondelete="CASCADE",
        ),
        # The key a snapshot names its source by, with the tenant.
        UniqueConstraint("tenant_id", "id", name="uq_idp_trust_bundle_sources_tenant_id"),
        CheckConstraint("kind IN ('https_web', 'https_spiffe', 'pem')", name="ck_idp_trust_bundle_sources_kind"),
        CheckConstraint(
            "(kind = 'https_web' AND url IS NOT NULL AND endpoint_spiffe_id IS NULL"
            " AND bootstrap_pem IS NULL AND pem IS NULL)"
            " OR (kind = 'https_spiffe' AND url IS NOT NULL AND endpoint_spiffe_id IS NOT NULL AND pem IS NULL)"
            " OR (kind = 'pem' AND pem IS NOT NULL AND url IS NULL AND endpoint_spiffe_id IS NULL"
            " AND bootstrap_pem IS NULL)",
            name="ck_idp_trust_bundle_sources_shape",
        ),
        CheckConstraint(
            "char_length(label) BETWEEN 1 AND 100", name="ck_idp_trust_bundle_sources_label",
        ).ddl_if(dialect="postgresql"),
        CheckConstraint(
            "url IS NULL OR (char_length(url) <= 2048 AND url ~ '^https://[^\\s?#@]+$')",
            name="ck_idp_trust_bundle_sources_url",
        ).ddl_if(dialect="postgresql"),
        CheckConstraint(
            f"endpoint_spiffe_id IS NULL OR endpoint_spiffe_id ~ {_SPIFFE_ID}",
            name="ck_idp_trust_bundle_sources_endpoint_id",
        ).ddl_if(dialect="postgresql"),
        CheckConstraint(_pem_rule("pem"), name="ck_idp_trust_bundle_sources_pem").ddl_if(dialect="postgresql"),
        CheckConstraint(
            _pem_rule("bootstrap_pem"), name="ck_idp_trust_bundle_sources_bootstrap_pem",
        ).ddl_if(dialect="postgresql"),
        # One source per endpoint URL and identity provider.
        Index(
            "uq_idp_trust_bundle_sources_url",
            "idp_server_id",
            "url",
            unique=True,
            postgresql_where=text("url IS NOT NULL"),
            sqlite_where=text("url IS NOT NULL"),
        ),
        Index("ix_idp_trust_bundle_sources_idp", "idp_server_id"),
        {"comment": "Where a SPIFFE trust domain's X.509 authorities come from: bundle endpoints and static PEM"},
    )

    @validates("kind")
    def _v_kind(self, _k, v):
        if v not in SOURCE_KINDS:
            raise ValueError(f"Invalid kind {v!r}; expected {list(SOURCE_KINDS)}")
        return v

    def __repr__(self) -> str:
        return f"<IdPTrustBundleSource(id={self.id!r}, idp_server_id={self.idp_server_id!r}, kind={self.kind!r})>"


__all__ = [
    "IdPTrustBundleSource",
    "SOURCE_KINDS",
    "SOURCE_KIND_HTTPS_SPIFFE",
    "SOURCE_KIND_HTTPS_WEB",
    "SOURCE_KIND_PEM",
]
