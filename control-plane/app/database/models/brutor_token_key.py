# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Brutor token signing keys: one active key per tenant signs the tokens the
token exchange issues; the core verifies them.

The private key is a PKCS#8 PEM, sealed with the installation keyring for its row
(never the JWT secret). `kid` is the JWK thumbprint (SHA-256,
base64url) of `public_jwk`. A rotation makes the active key `retiring` with a
`retire_after` and inserts a new active key in one transaction; a retiring key
still verifies until `retire_after`, a retired key never does.
"""

from sqlalchemy import CheckConstraint, Column, DateTime, ForeignKey, Index, String, Text, UniqueConstraint, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.sql import func

from app.database import Base

KEY_STATUS_ACTIVE = "active"
KEY_STATUS_RETIRING = "retiring"
KEY_STATUS_RETIRED = "retired"
KEY_STATUSES = (KEY_STATUS_ACTIVE, KEY_STATUS_RETIRING, KEY_STATUS_RETIRED)
KEY_ALGORITHMS = ("ES256", "EdDSA")


class BrutorTokenKey(Base):
    """One per-tenant signing key for Brutor tokens."""

    __tablename__ = "brutor_token_keys"

    id = Column(String(64), primary_key=True, comment="Key row id")
    tenant_id = Column(
        String(255),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
        comment="Tenant this record belongs to",
    )
    kid = Column(
        String(64),
        nullable=False,
        comment="The JWK thumbprint (SHA-256, base64url) of public_jwk",
    )
    algorithm = Column(String(8), nullable=False, comment="Signature algorithm")
    public_jwk = Column(JSONB, nullable=False, comment="The public key as a JWK")
    private_key_encrypted = Column(
        Text,
        nullable=False,
        comment="PKCS#8 PEM private key, sealed with the keyring for its row (purpose token-signing-key)",
    )
    status = Column(String(16), nullable=False, comment="active | retiring | retired")
    created_at = Column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
        comment="When the key was generated",
    )
    retire_after = Column(
        DateTime(timezone=True),
        nullable=True,
        comment="Set when the key becomes retiring: it verifies no token after this",
    )
    retired_at = Column(DateTime(timezone=True), nullable=True, comment="When the key was retired")

    __table_args__ = (
        CheckConstraint("algorithm IN ('ES256', 'EdDSA')", name="ck_brutor_token_keys_algorithm"),
        CheckConstraint(
            "status IN ('active', 'retiring', 'retired') AND (status <> 'retiring' OR retire_after IS NOT NULL)",
            name="ck_brutor_token_keys_status",
        ),
        UniqueConstraint("tenant_id", "kid", name="uq_brutor_token_keys_kid"),
        Index(
            "uq_brutor_token_keys_active",
            "tenant_id",
            unique=True,
            postgresql_where=text("status = 'active'"),
            sqlite_where=text("status = 'active'"),
        ),
        {"comment": "Per-tenant keys that sign the tokens the token exchange issues"},
    )

    def __repr__(self) -> str:
        # The encrypted private key is never part of a representation.
        return f"<BrutorTokenKey(tenant_id={self.tenant_id!r}, kid={self.kid!r}, status={self.status!r})>"


__all__ = [
    "BrutorTokenKey",
    "KEY_ALGORITHMS",
    "KEY_STATUSES",
    "KEY_STATUS_ACTIVE",
    "KEY_STATUS_RETIRED",
    "KEY_STATUS_RETIRING",
]
