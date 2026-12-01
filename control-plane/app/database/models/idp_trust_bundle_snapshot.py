# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Trust bundle snapshots: the last good bundle of each endpoint source
(`idp_trust_bundle_source.py`, kinds `https_web` and `https_spiffe`).

Runtime state the core writes after it fetched and validated a bundle, so a
replica that starts while an endpoint is down still has the bundle within
the identity provider's grace. Not configuration: the control plane only
deletes a snapshot, in the transaction of a distrust, a re-trust, or a
change of its source's `url`, `endpoint_spiffe_id` or `bootstrap_pem` (a
snapshot never outlives the configuration it was fetched under). A `pem`
source has no snapshot.
"""

from sqlalchemy import BigInteger, CheckConstraint, Column, DateTime, ForeignKey, ForeignKeyConstraint, String, Text

from app.database import Base


class IdPTrustBundleSnapshot(Base):
    """The last good bundle of one endpoint trust bundle source."""

    __tablename__ = "idp_trust_bundle_snapshots"

    # Refers to its source with the tenant (`fk_idp_trust_bundle_snapshots_source` below).
    source_id = Column(
        String(64),
        primary_key=True,
        comment="The endpoint source this is the last good bundle of",
    )
    tenant_id = Column(
        String(255),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
        comment="Tenant this record belongs to",
    )
    bundle_document = Column(
        Text,
        nullable=False,
        comment="The bundle document as fetched and validated (a SPIFFE bundle, a JWK Set)",
    )
    sequence = Column(BigInteger, nullable=True, comment="Its spiffe_sequence")
    fetched_at = Column(DateTime(timezone=True), nullable=False, comment="When a gateway instance fetched and validated it")
    instance_id = Column(String(255), nullable=False, comment="The gateway instance that wrote it")

    __table_args__ = (
        # A snapshot and its source are in one tenant.
        ForeignKeyConstraint(
            ["tenant_id", "source_id"], ["idp_trust_bundle_sources.tenant_id", "idp_trust_bundle_sources.id"],
            name="fk_idp_trust_bundle_snapshots_source", ondelete="CASCADE",
        ),
        CheckConstraint(
            "char_length(bundle_document) BETWEEN 2 AND 1048576", name="ck_idp_trust_bundle_snapshots_document",
        ).ddl_if(dialect="postgresql"),
        CheckConstraint("sequence IS NULL OR sequence >= 0", name="ck_idp_trust_bundle_snapshots_sequence"),
        {"comment": "The last good bundle of each endpoint trust bundle source, written by the core"},
    )

    def __repr__(self) -> str:
        # The bundle document is never part of a representation.
        return f"<IdPTrustBundleSnapshot(source_id={self.source_id!r}, sequence={self.sequence!r})>"


__all__ = ["IdPTrustBundleSnapshot"]
