# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Private networks: four new tables, and two columns.

`private_networks`, `private_network_addresses`, `network_bridges` and
`network_bridge_enrolments`: see `app/database/models/private_network.py`.
`tenants.bridge_rules` is what the services that call out read of them, and
`tenant_admin_sessions.second_factor_at` when somebody showed a second factor
again in a session. Everything begins empty, and the release before runs on
the changed schema.

Revision ID: pvn1_private_networks
Revises: adl1_allowed_addresses
Create Date: 2026-12-27
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import ARRAY, JSONB

revision: str = "pvn1_private_networks"
down_revision: Union[str, None] = "adl1_allowed_addresses"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

TABLES = ("network_bridge_enrolments", "network_bridges", "private_network_addresses", "private_networks")


def _tenant() -> sa.Column:
    return sa.Column("tenant_id", sa.String(255), sa.ForeignKey("tenants.id", ondelete="CASCADE"), primary_key=True)


def _in_its_network(table: str, **what: str) -> sa.ForeignKeyConstraint:
    return sa.ForeignKeyConstraint(
        ["tenant_id", "network_id"], ["private_networks.tenant_id", "private_networks.id"],
        name=f"fk_{table}_network", **what)


def upgrade() -> None:
    op.create_table(
        "private_networks",
        _tenant(),
        sa.Column("id", sa.String(32), primary_key=True),
        sa.Column("name", sa.String(100), nullable=False),
        sa.Column("way", sa.String(20), nullable=False, server_default=sa.text("'bridge'"), comment="bridge or private_link"),
        sa.Column("state", sa.String(20), nullable=False, server_default=sa.text("'active'"), comment="active or deleting"),
        sa.Column("ca_certificates", sa.Text, nullable=True,
                  comment="PEM: certificate authorities believed for this network's addresses only"),
        sa.Column("second_person", sa.Boolean, nullable=False, server_default=sa.text("false"),
                  comment="A new bridge carries calls after another administrator confirmed it"),
        sa.Column("renew_within_days", sa.Integer, nullable=False, server_default=sa.text("30"),
                  comment="How long a bridge that was off can still renew"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_by", sa.String(255), nullable=False, comment="The administrator's id"),
        sa.CheckConstraint("length(name) > 0", name="ck_private_networks_name"),
        sa.CheckConstraint("way IN ('bridge', 'private_link')", name="ck_private_networks_way"),
        sa.CheckConstraint("state IN ('active', 'deleting')", name="ck_private_networks_state"),
        sa.CheckConstraint("renew_within_days BETWEEN 1 AND 90", name="ck_private_networks_renew"),
        comment="Tenants' private networks",
    )
    op.create_index("uq_private_networks_name", "private_networks", ["tenant_id", "name"], unique=True)

    op.create_table(
        "private_network_addresses",
        _tenant(),
        sa.Column("id", sa.String(32), primary_key=True),
        sa.Column("network_id", sa.String(32), nullable=True, comment="NULL: the network of a closed address was deleted"),
        sa.Column("address", sa.String(255), nullable=False,
                  comment="In normal form: a host, *.domain, an IP address or a range"),
        sa.Column("ports", ARRAY(sa.Integer), nullable=False, comment="1 to 16 ports, rising"),
        sa.Column("state", sa.String(20), nullable=False, server_default=sa.text("'open'"), comment="open or closed"),
        sa.Column("note", sa.String(500), nullable=True),
        sa.Column("changed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("changed_by", sa.String(255), nullable=False, comment="The administrator's id"),
        _in_its_network("private_network_addresses"),
        sa.CheckConstraint("state IN ('open', 'closed')", name="ck_private_network_addresses_state"),
        sa.CheckConstraint("network_id IS NOT NULL OR state = 'closed'", name="ck_private_network_addresses_network"),
        comment="The addresses of private networks. A closed one is refused everywhere until it is freed",
    )
    op.create_index("uq_private_network_addresses_address", "private_network_addresses", ["tenant_id", "address"], unique=True)
    op.create_index("ix_private_network_addresses_network", "private_network_addresses", ["tenant_id", "network_id"])

    op.create_table(
        "network_bridges",
        _tenant(),
        sa.Column("id", sa.String(32), primary_key=True),
        sa.Column("network_id", sa.String(32), nullable=False),
        sa.Column("name", sa.String(63), nullable=False),
        sa.Column("public_key", sa.Text, nullable=False,
                  comment="Base64url of the SubjectPublicKeyInfo: it judges a renewal with a new key"),
        sa.Column("key_fingerprint", sa.String(64), nullable=False, comment="SHA-256 of the public key"),
        sa.Column("serial_newest", sa.String(40), nullable=False, comment="Of the certificate issued last"),
        sa.Column("serial_newest_used", sa.Boolean, nullable=False, server_default=sa.text("false")),
        sa.Column("serial_before", sa.String(40), nullable=True),
        sa.Column("certificate_until", sa.DateTime(timezone=True), nullable=False),
        sa.Column("spiffe_id", sa.String(2048), nullable=True),
        sa.Column("state", sa.String(20), nullable=False, comment="waiting, active or revoked"),
        sa.Column("token_by", sa.String(255), nullable=False,
                  comment="The administrator who made its token: somebody else confirms it"),
        sa.Column("confirmed_by", sa.String(255), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_by", sa.String(255), nullable=True),
        sa.Column("version", sa.String(50), nullable=True),
        sa.Column("last_address", sa.String(45), nullable=True, comment="From where it connected last"),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("seen_by", JSONB, nullable=True,
                  comment="{relay: {at, streams}}: which relays hold it, and its open streams there"),
        sa.Column("enrolled_at", sa.DateTime(timezone=True), nullable=False),
        _in_its_network("network_bridges", ondelete="CASCADE"),
        sa.CheckConstraint("state IN ('waiting', 'active', 'revoked')", name="ck_network_bridges_state"),
        sa.CheckConstraint("(state = 'revoked') = (revoked_at IS NOT NULL)", name="ck_network_bridges_revoked"),
        comment="The programs that connect private networks. No key that could be used is here",
    )
    op.create_index("uq_network_bridges_id", "network_bridges", ["id"], unique=True)
    op.create_index("uq_network_bridges_key", "network_bridges", ["tenant_id", "key_fingerprint"], unique=True)
    op.create_index("uq_network_bridges_name", "network_bridges", ["tenant_id", "network_id", "name"], unique=True,
                    postgresql_where=sa.text("state <> 'revoked'"))

    op.create_table(
        "network_bridge_enrolments",
        _tenant(),
        sa.Column("id", sa.String(32), primary_key=True),
        sa.Column("network_id", sa.String(32), nullable=False),
        sa.Column("public_key", sa.String(43), nullable=True,
                  comment="Ed25519, base64url: the public half of the token's seed, which is never stored"),
        sa.Column("spiffe_id", sa.String(2048), nullable=True, comment="In place of public_key"),
        sa.Column("uses_left", sa.Integer, nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_by", sa.String(255), nullable=False, comment="The administrator's id"),
        _in_its_network("network_bridge_enrolments", ondelete="CASCADE"),
        sa.CheckConstraint("uses_left BETWEEN 0 AND 5", name="ck_network_bridge_enrolments_uses"),
        sa.CheckConstraint("(public_key IS NULL) <> (spiffe_id IS NULL)", name="ck_network_bridge_enrolments_proof"),
        comment="One-time tokens of network bridges: the public half only",
    )
    op.create_index("uq_network_bridge_enrolments_id", "network_bridge_enrolments", ["id"], unique=True)
    op.create_index("ix_network_bridge_enrolments_network", "network_bridge_enrolments", ["tenant_id", "network_id"])

    op.add_column("tenants", sa.Column(
        "bridge_rules", JSONB, nullable=True,
        comment="{version, rules}: which addresses are called through which private network, or not at all. NULL: none"))
    op.add_column("tenant_admin_sessions", sa.Column(
        "second_factor_at", sa.DateTime(timezone=True), nullable=True,
        comment="When the person last showed a second factor again in this session, for what needs one of now"))


def downgrade() -> None:
    op.drop_column("tenant_admin_sessions", "second_factor_at")
    op.drop_column("tenants", "bridge_rules")
    for table in TABLES:
        op.drop_table(table)
