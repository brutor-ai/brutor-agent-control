# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Network sightings of credentials, and the cursor of the detector that reads them.

The core's background writer records, for every audit row that landed with a
credential and a client address, the network the call came from (its /24 or
/48) and the client it named (a `<product>/<major>` label from the user
agent). The control plane's identity detector reads what is new and raises
the network findings: a credential seen on a network it was not seen on
before, the same credential used from two networks within ten minutes, and a
credential used by a client it was not used by before.

* `credential_network_sightings`: one row per tenant, credential and network,
  with the first and last time it was seen there, the calls, the database
  time the pair was first recorded (or recorded again after a 30-day
  silence), and whether an administrator marked the network expected;
* `credential_client_sightings`: the same per client label;
* `identity_detection_cursors`: per tenant, how far the detector has read;
* `sighting_gaps`: the windows whose sightings the core could not record
  (its hand-off was full, or its pending set was), and each writer's
  in-flight marker. The detector rescans the audit log for each window
  before it decides, so no finding is lost to load or to a crash.

Only prefixes and labels are stored, never a full address. No data is
migrated.

Revision ID: a008_network_findings
Revises: a007_admin_auth_hardening
Create Date: 2026-11-21
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "a008_network_findings"
down_revision: Union[str, None] = "a007_admin_auth_hardening"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

NETWORK_CLASSES = "('loopback','private','cgnat','link_local','cloud','other')"


def _common(first: str) -> list:
    """The columns both sighting tables share, after the identifying ones."""
    return [
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False,
                  comment=f"Earliest audit row time the credential was seen with this {first}"),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False,
                  comment=f"Latest audit row time the credential was seen with this {first}"),
        sa.Column("calls", sa.BigInteger(), nullable=False, comment="Audit rows counted"),
        sa.Column("noticed_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()"),
                  comment="Database time the pair was first recorded, or recorded again after a 30-day silence"),
    ]


def upgrade() -> None:
    op.create_table(
        "credential_network_sightings",
        sa.Column("tenant_id", sa.String(length=255), sa.ForeignKey("tenants.id", ondelete="CASCADE"),
                  nullable=False, comment="Tenant this record belongs to"),
        sa.Column("credential_ref", sa.String(length=512), nullable=False,
                  comment="The credential, as its sighting key"),
        sa.Column("source_network", sa.String(length=64), nullable=False,
                  comment="The client address's /24 (IPv4) or /48 (IPv6)"),
        sa.Column("network_class", sa.String(length=16), nullable=False,
                  comment="Class of the last address seen in this network"),
        sa.Column("network_label", sa.String(length=64), nullable=True,
                  comment="Label of the last address seen in this network"),
        *_common("network"),
        sa.Column("returned_at", sa.DateTime(timezone=True), nullable=True,
                  comment="Audit row time of the first use after 30 days or more of silence"),
        sa.Column("expected_at", sa.DateTime(timezone=True), nullable=True,
                  comment="When an administrator resolved a finding naming this network as expected"),
        sa.Column("expected_by", sa.String(length=255), nullable=True, comment="That administrator's user name"),
        sa.PrimaryKeyConstraint("tenant_id", "credential_ref", "source_network", name="pk_credential_network_sightings"),
        sa.CheckConstraint(f"network_class IN {NETWORK_CLASSES}", name="ck_cns_class"),
        sa.CheckConstraint("calls >= 1 AND last_seen >= first_seen", name="ck_cns_counts"),
    )
    op.create_index("ix_cns_last_seen", "credential_network_sightings", ["tenant_id", "last_seen"])
    op.create_index("ix_cns_noticed", "credential_network_sightings", ["tenant_id", "noticed_at"])

    op.create_table(
        "credential_client_sightings",
        sa.Column("tenant_id", sa.String(length=255), sa.ForeignKey("tenants.id", ondelete="CASCADE"),
                  nullable=False, comment="Tenant this record belongs to"),
        sa.Column("credential_ref", sa.String(length=512), nullable=False,
                  comment="The credential, as its sighting key"),
        sa.Column("client_label", sa.String(length=64), nullable=False,
                  comment="The client named by the user agent, as product/major"),
        *_common("client label"),
        sa.Column("expected_at", sa.DateTime(timezone=True), nullable=True,
                  comment="When an administrator resolved a finding naming this client as expected"),
        sa.Column("expected_by", sa.String(length=255), nullable=True, comment="That administrator's user name"),
        sa.PrimaryKeyConstraint("tenant_id", "credential_ref", "client_label", name="pk_credential_client_sightings"),
        sa.CheckConstraint("calls >= 1 AND last_seen >= first_seen", name="ck_ccs_counts"),
    )
    op.create_index("ix_ccs_last_seen", "credential_client_sightings", ["tenant_id", "last_seen"])
    op.create_index("ix_ccs_noticed", "credential_client_sightings", ["tenant_id", "noticed_at"])

    op.create_table(
        "identity_detection_cursors",
        sa.Column("tenant_id", sa.String(length=255), sa.ForeignKey("tenants.id", ondelete="CASCADE"),
                  primary_key=True, comment="Tenant this record belongs to"),
        sa.Column("sightings_cursor", sa.DateTime(timezone=True), nullable=False,
                  comment="How far the detector has read the sightings, as noticed_at"),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()"),
                  comment="When the detector last advanced the cursor"),
    )

    op.create_table(
        "sighting_gaps",
        sa.Column("id", sa.String(length=64), primary_key=True, comment="Gap id, set by the writer"),
        sa.Column("tenant_id", sa.String(length=255), sa.ForeignKey("tenants.id", ondelete="CASCADE"),
                  nullable=True, comment="The tenant whose sightings were lost; NULL for a writer's marker"),
        sa.Column("reason", sa.String(length=16), nullable=False,
                  comment="channel_full, pending_full, writer (a writer's in-flight marker) or writer_exit"),
        sa.Column("window_from", sa.DateTime(timezone=True), nullable=False,
                  comment="Earliest audit row time whose sightings may be missing"),
        sa.Column("window_to", sa.DateTime(timezone=True), nullable=False,
                  comment="Latest audit row time whose sightings may be missing"),
        sa.Column("dropped", sa.BigInteger(), nullable=False, server_default=sa.text("0"),
                  comment="Sightings lost in the window, as far as the writer counted"),
        sa.Column("recorded_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()"),
                  comment="Database time the gap was first recorded"),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()"),
                  comment="Database time the gap was last widened, or the marker last renewed"),
        sa.Column("rescanned_at", sa.DateTime(timezone=True), nullable=True,
                  comment="Database time the detector last rescanned the window; pending while NULL or older than updated_at"),
        sa.CheckConstraint("reason IN ('channel_full','pending_full','writer','writer_exit')", name="ck_sighting_gaps_reason"),
        sa.CheckConstraint("(tenant_id IS NULL) = (reason = 'writer')", name="ck_sighting_gaps_tenant"),
        sa.CheckConstraint("window_to >= window_from AND dropped >= 0", name="ck_sighting_gaps_window"),
    )
    op.create_index("ix_sighting_gaps_tenant", "sighting_gaps", ["tenant_id", "updated_at"])


def downgrade() -> None:
    op.drop_index("ix_sighting_gaps_tenant", table_name="sighting_gaps")
    op.drop_table("sighting_gaps")
    op.drop_table("identity_detection_cursors")
    op.drop_index("ix_ccs_noticed", table_name="credential_client_sightings")
    op.drop_index("ix_ccs_last_seen", table_name="credential_client_sightings")
    op.drop_table("credential_client_sightings")
    op.drop_index("ix_cns_noticed", table_name="credential_network_sightings")
    op.drop_index("ix_cns_last_seen", table_name="credential_network_sightings")
    op.drop_table("credential_network_sightings")
