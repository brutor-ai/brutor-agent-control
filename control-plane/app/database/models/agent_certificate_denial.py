# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Agent certificate denials: X.509 certificates an administrator denied
before they expire (a lost host, a leaked key), by the RFC 8705 `x5t#S256`
thumbprint of the leaf: base64url, without padding, of the SHA-256 of its
DER.

A certificate whose thumbprint is denied in its tenant authenticates
nothing, directly or forwarded, and binds no token. The SPIFFE ID and
`notAfter` are recorded when the denial was made from the certificate
itself; a denial past its certificate's `notAfter` changes nothing and may
be pruned.
"""

from sqlalchemy import CHAR, CheckConstraint, Column, DateTime, ForeignKey, ForeignKeyConstraint, Index, String, UniqueConstraint
from sqlalchemy.sql import func

from app.database import Base

_SPIFFE_ID = "'^spiffe://[a-z0-9._-]{1,255}/[^\\s?#]+$'"


class AgentCertificateDenial(Base):
    """One certificate an administrator denied."""

    __tablename__ = "agent_certificate_denials"

    id = Column(String(64), primary_key=True, comment="Denial id")  # certdeny-<ULID>
    tenant_id = Column(
        String(255),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
        comment="Tenant this record belongs to",
    )
    # Refers to its agent identity with the tenant (`fk_agent_certificate_denials_agent` below).
    agent_id = Column(
        String(255),
        nullable=False,
        comment="The agent identity the certificate was issued to",
    )
    x5t_s256 = Column(
        CHAR(43),
        nullable=False,
        comment="base64url (no padding) SHA-256 of the leaf certificate's DER (RFC 8705 x5t#S256)",
    )
    spiffe_id = Column(
        String(2048),
        nullable=True,
        comment="The certificate's SPIFFE ID, when the denial was made from the certificate",
    )
    not_after = Column(
        DateTime(timezone=True),
        nullable=True,
        comment="The certificate's notAfter, when the denial was made from the certificate",
    )
    reason = Column(String(500), nullable=False, comment="Why the administrator denied it")
    created_by = Column(String(255), nullable=False, comment="The administrator (admin audit actor reference)")
    created_at = Column(
        DateTime(timezone=True), server_default=func.now(), nullable=False, comment="When the certificate was denied",
    )

    __table_args__ = (
        # A denial and its agent identity are in one tenant.
        ForeignKeyConstraint(
            ["tenant_id", "agent_id"], ["agent_identities.tenant_id", "agent_identities.id"],
            name="fk_agent_certificate_denials_agent", ondelete="CASCADE",
        ),
        CheckConstraint(
            "x5t_s256 ~ '^[A-Za-z0-9_-]{43}$'", name="ck_agent_certificate_denials_x5t",
        ).ddl_if(dialect="postgresql"),
        CheckConstraint(
            "char_length(reason) BETWEEN 1 AND 500", name="ck_agent_certificate_denials_reason",
        ).ddl_if(dialect="postgresql"),
        CheckConstraint(
            f"spiffe_id IS NULL OR spiffe_id ~ {_SPIFFE_ID}", name="ck_agent_certificate_denials_spiffe_id",
        ).ddl_if(dialect="postgresql"),
        UniqueConstraint("tenant_id", "x5t_s256", name="uq_agent_certificate_denials_x5t"),
        Index("ix_agent_certificate_denials_agent", "agent_id"),
        {"comment": "Agent certificates an administrator denied, by the thumbprint of the leaf"},
    )

    def __repr__(self) -> str:
        return f"<AgentCertificateDenial(id={self.id!r}, agent_id={self.agent_id!r})>"


__all__ = ["AgentCertificateDenial"]
