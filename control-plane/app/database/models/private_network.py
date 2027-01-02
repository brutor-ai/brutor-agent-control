# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A tenant's private networks: the networks, the addresses in them, the programs
that connect them (bridges), and the one-time tokens that let a bridge in.

Written by the Enterprise Edition's private networks only; the schema is one
for both editions. What the services that call out read of it is one column,
`tenants.bridge_rules`, written in the transaction that changes an address.

**No secret is here.** Of a token there is the public half of a key pair; of a
bridge its public key. Whoever has a copy of these tables can neither let a
bridge in nor be one.

Every row but a change of root has its tenant in its key and in each link, so
it belongs to rows of its own tenant only. The ids are made by the product, 32 hexadecimal digits,
and are one in the whole installation where somebody asks by the id alone (a
bridge that shows its token does not say whose it is).
"""

from __future__ import annotations

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    Column,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    String,
    Text,
    text,
)
from sqlalchemy.dialects.postgresql import ARRAY, JSONB

from app.database import Base


def _tenant() -> Column:
    return Column(String(255), ForeignKey("tenants.id", ondelete="CASCADE"), primary_key=True)


def _in_its_network(table: str, **what: str) -> ForeignKeyConstraint:
    return ForeignKeyConstraint(
        ["tenant_id", "network_id"], ["private_networks.tenant_id", "private_networks.id"],
        name=f"fk_{table}_network", **what)


class PrivateNetwork(Base):
    __tablename__ = "private_networks"

    tenant_id = _tenant()
    id = Column(String(32), primary_key=True)
    name = Column(String(100), nullable=False)
    way = Column(String(20), nullable=False, server_default=text("'bridge'"), comment="bridge or private_link")
    state = Column(String(20), nullable=False, server_default=text("'active'"), comment="active or deleting")
    ca_certificates = Column(
        Text, nullable=True, comment="PEM: certificate authorities believed for this network's addresses only")
    second_person = Column(
        Boolean, nullable=False, server_default=text("false"),
        comment="A new bridge carries calls after another administrator confirmed it")
    renew_within_days = Column(
        Integer, nullable=False, server_default=text("30"), comment="How long a bridge that was off can still renew")
    created_at = Column(DateTime(timezone=True), nullable=False)
    created_by = Column(String(255), nullable=False, comment="The administrator's id")

    __table_args__ = (
        CheckConstraint("length(name) > 0", name="ck_private_networks_name"),
        CheckConstraint("way IN ('bridge', 'private_link')", name="ck_private_networks_way"),
        CheckConstraint("state IN ('active', 'deleting')", name="ck_private_networks_state"),
        CheckConstraint("renew_within_days BETWEEN 1 AND 90", name="ck_private_networks_renew"),
        Index("uq_private_networks_name", "tenant_id", "name", unique=True),
        {"comment": "Tenants' private networks"},
    )


class PrivateNetworkAddress(Base):
    """An address that is called through a network, or, `closed`, not at all."""

    __tablename__ = "private_network_addresses"

    tenant_id = _tenant()
    id = Column(String(32), primary_key=True)
    network_id = Column(String(32), nullable=True, comment="NULL: the network of a closed address was deleted")
    address = Column(String(255), nullable=False, comment="In normal form: a host, *.domain, an IP address or a range")
    ports = Column(ARRAY(Integer), nullable=False, comment="1 to 16 ports, rising")
    state = Column(String(20), nullable=False, server_default=text("'open'"), comment="open or closed")
    note = Column(String(500), nullable=True)
    changed_at = Column(DateTime(timezone=True), nullable=False)
    changed_by = Column(String(255), nullable=False, comment="The administrator's id")

    __table_args__ = (
        # No ON DELETE: a network with addresses cannot go. They are closed first.
        _in_its_network("private_network_addresses"),
        CheckConstraint("state IN ('open', 'closed')", name="ck_private_network_addresses_state"),
        CheckConstraint("network_id IS NOT NULL OR state = 'closed'", name="ck_private_network_addresses_network"),
        Index("uq_private_network_addresses_address", "tenant_id", "address", unique=True),
        Index("ix_private_network_addresses_network", "tenant_id", "network_id"),
        {"comment": "The addresses of private networks. A closed one is refused everywhere until it is freed"},
    )


class NetworkBridge(Base):
    """One running copy of the program in a tenant's network."""

    __tablename__ = "network_bridges"

    tenant_id = _tenant()
    id = Column(String(32), primary_key=True)
    network_id = Column(String(32), nullable=False)
    name = Column(String(63), nullable=False)
    public_key = Column(Text, nullable=False, comment="Base64url of the SubjectPublicKeyInfo: it judges a renewal with a new key")
    key_fingerprint = Column(String(64), nullable=False, comment="SHA-256 of the public key")
    serial_newest = Column(String(40), nullable=False, comment="Of the certificate issued last")
    serial_newest_used = Column(Boolean, nullable=False, server_default=text("false"))
    serial_before = Column(String(40), nullable=True)
    serials_replaced = Column(
        JSONB(none_as_null=True), nullable=True,
        comment="{serial: {at, told, cut}}: certificates whose place another took, since when, whether the customer was told, and whether a connection was cut")
    certificate_until = Column(DateTime(timezone=True), nullable=False)
    spiffe_id = Column(String(2048), nullable=True)
    state = Column(String(20), nullable=False, comment="waiting, active or revoked")
    token_by = Column(String(255), nullable=False, comment="The administrator who made its token: somebody else confirms it")
    confirmed_by = Column(String(255), nullable=True)
    revoked_at = Column(DateTime(timezone=True), nullable=True)
    revoked_by = Column(String(255), nullable=True)
    version = Column(String(50), nullable=True)
    last_address = Column(String(45), nullable=True, comment="From where it connected last")
    last_seen_at = Column(DateTime(timezone=True), nullable=True)
    seen_by = Column(
        JSONB(none_as_null=True), nullable=True, comment="{relay: {at, streams}}: which relays hold it, and its open streams there")
    too_old_at = Column(DateTime(timezone=True), nullable=True, comment="When a relay refused it last because of its version")
    figures = Column(
        JSONB(none_as_null=True), nullable=True,
        comment="{open_streams, refused_by_list, allow_entries}: what it said of itself last. Numbers only, no history")
    enrolled_at = Column(DateTime(timezone=True), nullable=False)

    __table_args__ = (
        _in_its_network("network_bridges", ondelete="CASCADE"),
        CheckConstraint("state IN ('waiting', 'active', 'revoked')", name="ck_network_bridges_state"),
        CheckConstraint("(state = 'revoked') = (revoked_at IS NOT NULL)", name="ck_network_bridges_revoked"),
        Index("uq_network_bridges_id", "id", unique=True),
        # A key is one bridge for good, also a revoked one.
        Index("uq_network_bridges_key", "tenant_id", "key_fingerprint", unique=True),
        # The name of a revoked one is free: a machine that is set up again keeps its name.
        Index("uq_network_bridges_name", "tenant_id", "network_id", "name", unique=True,
              postgresql_where=text("state <> 'revoked'"), sqlite_where=text("state <> 'revoked'")),
        {"comment": "The programs that connect private networks. No key that could be used is here"},
    )


class NetworkBridgeEnrolment(Base):
    """A token that lets a bridge in: its public half."""

    __tablename__ = "network_bridge_enrolments"

    tenant_id = _tenant()
    id = Column(String(32), primary_key=True)
    network_id = Column(String(32), nullable=False)
    public_key = Column(String(43), nullable=True, comment="Ed25519, base64url: the public half of the token's seed, which is never stored")
    spiffe_id = Column(String(2048), nullable=True, comment="In place of public_key")
    uses_left = Column(Integer, nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    created_at = Column(DateTime(timezone=True), nullable=False)
    created_by = Column(String(255), nullable=False, comment="The administrator's id")

    __table_args__ = (
        _in_its_network("network_bridge_enrolments", ondelete="CASCADE"),
        CheckConstraint("uses_left BETWEEN 0 AND 5", name="ck_network_bridge_enrolments_uses"),
        CheckConstraint("(public_key IS NULL) <> (spiffe_id IS NULL)", name="ck_network_bridge_enrolments_proof"),
        Index("uq_network_bridge_enrolments_id", "id", unique=True),
        Index("ix_network_bridge_enrolments_network", "tenant_id", "network_id"),
        {"comment": "One-time tokens of network bridges: the public half only"},
    )


class NetworkBridgeRootChange(Base):
    """A statement by which an old root announces the new one.
    Of the installation, not of a tenant. The issuer checks its signature each
    time it hands one out, so a row that somebody writes here says nothing."""

    __tablename__ = "network_bridge_root_changes"

    new_root = Column(String(43), primary_key=True, comment="Fingerprint of the new root's key, base64url")
    until = Column(DateTime(timezone=True), primary_key=True, comment="Until when the old root counts")
    old_root = Column(String(43), nullable=False, comment="Fingerprint of the old root's key, which signed")
    statement = Column(String(1024), nullable=False, comment="As it is handed out, base64url")
    stored_at = Column(DateTime(timezone=True), nullable=False)

    __table_args__ = (
        {"comment": "Statements by which an old root of the network bridges announces the new one. No key is here"},
    )
