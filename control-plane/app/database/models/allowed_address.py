# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The private addresses the administrator of the installation allows while it
runs (`app/services/allowed_addresses.py`).

One list for the installation, and so no tenant: an entry opens an address to
everybody whose settings may name one. The Control Plane writes it; the Core
Gateway, KB Connector Sync and the MCP Registry read it.
"""

from __future__ import annotations

from sqlalchemy import CheckConstraint, Column, DateTime, String

from app.database import Base


class AllowedAddress(Base):
    """One entry: a host name, `*.domain`, an IP address or a network."""

    __tablename__ = "outbound_allowed_addresses"

    id = Column(String(36), primary_key=True)
    address = Column(String(255), nullable=False, unique=True, comment="Host name, *.domain, IP address or CIDR range")
    reason = Column(String(500), nullable=False, comment="What it is for, as the administrator wrote it")
    added_by = Column(String(255), nullable=False, comment="The administrator who added it, by name")
    added_at = Column(DateTime(timezone=True), nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=True, comment="From when it holds no more. NULL: it does not end")

    __table_args__ = (
        CheckConstraint("length(address) > 0 AND length(reason) > 0", name="ck_outbound_allowed_addresses_said"),
        {"comment": "Private destinations allowed for the whole installation, besides BRUTOR_OUTBOUND_ALLOW_HOSTS"},
    )


__all__ = ["AllowedAddress"]
