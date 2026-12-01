# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The keys a tenant signs its Agent Cards (and its MCP catalog entries) with,
and the tenant's card trust settings.

`a2a_card_signing_keys`: one ES256 key pair per tenant and key id, rotated
with an overlap (`app/services/keyring/staged_keys.py`):

    staged ──(activate_at)──> active ──(successor active)──> retiring ──(retire_after)──> retired

The tenant's JWK Set (`/.well-known/a2a-jwks/<tenant>`, served by the Core
Gateway from this table) publishes every key that is staged, active or
retiring and before its `retire_after`, so a partner holds a key before
anything is signed with it and keeps verifying a card signed with a
replaced key until the end of its overlap. A `retired` key is never
published again and its private half is erased.

The private key is a PKCS#8 PEM sealed with the installation keyring for
the purpose `card-signing-key` and bound to its row (the tenant and the key
id): copied into another tenant's row, or under another key id, it does not
open. `kid` is the JWK thumbprint of `public_jwk`.

`tenant_a2a_settings`: the tenant's rule for unsigned cards. With
`require_signed_cards` on, the gateway neither publishes nor routes to a
card that does not carry a verified signature (a card may override it
either way: `agent_cards.require_signed_cards`).
"""

from sqlalchemy import Boolean, CheckConstraint, Column, DateTime, ForeignKey, Index, String, Text, UniqueConstraint, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.sql import func

from app.database import Base

CARD_KEY_ALGORITHM = "ES256"

#: The states a key row may be in, and what each one holds.
CARD_KEY_STATUS_CHECK = (
    "(status = 'staged' AND activate_at IS NOT NULL AND retire_after IS NULL AND retired_at IS NULL"
    " AND private_key_encrypted IS NOT NULL)"
    " OR (status = 'active' AND retired_at IS NULL AND private_key_encrypted IS NOT NULL)"
    " OR (status = 'retiring' AND retire_after IS NOT NULL AND retired_at IS NULL"
    " AND private_key_encrypted IS NOT NULL)"
    " OR (status = 'retired' AND retired_at IS NOT NULL AND private_key_encrypted IS NULL)"
)


class A2ACardSigningKey(Base):
    """One Agent Card signing key of one tenant."""

    __tablename__ = "a2a_card_signing_keys"

    id = Column(String(64), primary_key=True, comment="Key row id")
    tenant_id = Column(String(255), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False,
                       comment="The tenant whose cards the key signs")
    kid = Column(String(64), nullable=False,
                 comment="The JWK thumbprint (SHA-256 of its required members, base64url) of public_jwk")
    algorithm = Column(String(8), nullable=False, comment="Signature algorithm (ES256)")
    public_jwk = Column(JSONB, nullable=False, comment="The public key as a JWK, as the tenant's JWK Set publishes it")
    private_key_encrypted = Column(
        Text,
        nullable=True,
        comment="PKCS#8 PEM private key, sealed with the keyring for its row (purpose card-signing-key); "
                "NULL once retired (erased)",
    )
    status = Column(String(16), nullable=False, comment="staged | active | retiring | retired")
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False,
                        comment="When the key was generated")
    created_by = Column(String(255), nullable=False,
                        comment="Who generated it: an administrator, or the tenant's provisioning")
    activate_at = Column(DateTime(timezone=True), nullable=True,
                         comment="A staged key's activation: it signs from this time on")
    retire_after = Column(DateTime(timezone=True), nullable=True,
                          comment="The end of the key's overlap, set when its successor is staged: it is not "
                                  "published from this time on")
    retired_at = Column(DateTime(timezone=True), nullable=True, comment="When the key was retired")

    __table_args__ = (
        CheckConstraint("algorithm = 'ES256'", name="ck_a2a_card_signing_keys_algorithm"),
        CheckConstraint(CARD_KEY_STATUS_CHECK, name="ck_a2a_card_signing_keys_status"),
        UniqueConstraint("tenant_id", "kid", name="uq_a2a_card_signing_keys_kid"),
        Index(
            "uq_a2a_card_signing_keys_active",
            "tenant_id",
            unique=True,
            postgresql_where=text("status = 'active'"),
            sqlite_where=text("status = 'active'"),
        ),
        Index(
            "uq_a2a_card_signing_keys_staged",
            "tenant_id",
            unique=True,
            postgresql_where=text("status = 'staged'"),
            sqlite_where=text("status = 'staged'"),
        ),
        {"comment": "The keys each tenant signs its Agent Cards and MCP catalog entries with"},
    )

    def __repr__(self) -> str:
        # The sealed private key is never part of a representation.
        return f"<A2ACardSigningKey(tenant_id={self.tenant_id!r}, kid={self.kid!r}, status={self.status!r})>"


class TenantA2ASettings(Base):
    """A tenant's Agent Card trust settings (one row per tenant, or none: the defaults)."""

    __tablename__ = "tenant_a2a_settings"

    tenant_id = Column(String(255), ForeignKey("tenants.id", ondelete="CASCADE"), primary_key=True)
    require_signed_cards = Column(
        Boolean, nullable=False, default=False, server_default=text("false"),
        comment="The gateway publishes and routes to no card without a verified signature "
                "(a card may override it: agent_cards.require_signed_cards)",
    )
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    updated_by = Column(String(255), nullable=True, comment="The administrator who last changed the settings")


__all__ = [
    "A2ACardSigningKey",
    "CARD_KEY_ALGORITHM",
    "CARD_KEY_STATUS_CHECK",
    "TenantA2ASettings",
]
