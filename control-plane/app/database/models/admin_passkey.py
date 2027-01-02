# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Passkeys (WebAuthn credentials) of administrators.

* `AdminPasskey`: one passkey. We hold its public key; the secret half never
  leaves the person's device. A passkey belongs to the address it was made at
  (`rp_id`, the host of the Admin Console) for good: a browser offers it
  nowhere else, and it is looked up with that host, so where tenants have an
  address each, a passkey of one is unknown at every other.
* `UsedPasskeyChallenge`: the hashes of the challenges that were answered,
  until they would have ended by themselves. A challenge is good once.

`principal` is the principal of the administrator (`tenant`, `system`), as in
`admin_mfa.py`: the rows of both live in one table.
"""

from __future__ import annotations

from typing import Any, Dict

from sqlalchemy import BigInteger, Boolean, Column, DateTime, ForeignKey, Index, JSON, LargeBinary, String
from sqlalchemy.sql import func

from app.database import Base

MAX_NAME_LEN = 60


class AdminPasskey(Base):
    """One passkey of one administrator."""

    __tablename__ = "admin_passkeys"

    id = Column(String(36), primary_key=True)
    principal = Column(String(32), nullable=False, comment="tenant | system: whose administrator")
    admin_id = Column(String(50), nullable=False, comment="The administrator it signs in")
    tenant_id = Column(
        String(255), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=True,
        comment="The administrator's tenant (null for a system administrator)",
    )
    rp_id = Column(String(255), nullable=False, comment="The host it was made at; it works there and nowhere else")
    credential_id = Column(LargeBinary, nullable=False, comment="The device's name for it")
    public_key = Column(LargeBinary, nullable=False, comment="COSE public key; the secret half stays on the device")
    sign_count = Column(BigInteger, nullable=False, default=0, server_default="0",
                        comment="The device's count of uses; 0 where it does not count")
    backup_eligible = Column(Boolean, nullable=False, comment="May be synchronised between devices; never changes")
    backed_up = Column(Boolean, nullable=False, comment="Was synchronised at its last use")
    transports = Column(JSON, nullable=False, comment="How a browser reaches it (internal, hybrid, usb, ...)")
    name = Column(String(MAX_NAME_LEN), nullable=False, comment="The person's own name for it")
    created_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())
    last_used_at = Column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        Index("uix_admin_passkeys_credential", "rp_id", "credential_id", unique=True),
        Index("ix_admin_passkeys_admin", "principal", "admin_id"),
        Index("ix_admin_passkeys_tenant", "tenant_id"),
        {"comment": "Administrators' passkeys: public keys, one row each"},
    )

    def to_dict(self) -> Dict[str, Any]:
        """For the person's own list and the audit trail: nothing a device needs."""
        return {
            "id": self.id,
            "tenant_id": self.tenant_id,
            "name": self.name,
            "address": self.rp_id,
            "synced": bool(self.backed_up),
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "last_used_at": self.last_used_at.isoformat() if self.last_used_at else None,
        }


class UsedPasskeyChallenge(Base):
    """A challenge that was answered."""

    __tablename__ = "admin_passkey_challenges"

    sha256 = Column(String(64), primary_key=True, comment="SHA-256 (hex) of the challenge; the challenge is never stored")
    ends_at = Column(DateTime(timezone=True), nullable=False, comment="When it would have ended; the row goes after that")

    __table_args__ = (
        Index("ix_admin_passkey_challenges_ends", "ends_at"),
        {"comment": "Passkey challenges that were answered, so that none is taken twice"},
    )
