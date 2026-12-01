# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Where credentials are used from: network and client sightings.

The core's background writer records them for every audit row that landed
with a credential and a client address, aggregated per tenant, credential and
network (or client label). Only prefixes and labels are stored: a network is
the client address's /24 (IPv4) or /48 (IPv6), and a client label is the
`<product>/<major>` the user agent names. The full address stays on the audit
row under its own retention and erasure.

`noticed_at` is database time: when the pair was first recorded, or recorded
again after 30 days or more of silence. The identity detector reads what was
noticed since its cursor (`IdentityDetectionCursor`) and raises the network
findings (`app/services/identity_detection/`).

A sighting key is the credential's reference, except that a Brutor token is
sighted under the credential it was exchanged from.
"""

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    Column,
    DateTime,
    ForeignKey,
    Index,
    PrimaryKeyConstraint,
    String,
    func,
    text,
)

from app.database import Base

#: Classes of a client address's network.
NETWORK_CLASSES = ("loopback", "private", "cgnat", "link_local", "cloud", "other")


def _tenant():
    return Column(
        String(255),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
        comment="Tenant this record belongs to",
    )


def _credential_ref():
    return Column(String(512), nullable=False, comment="The credential, as its sighting key")


def _times(what: str):
    return (
        Column(
            DateTime(timezone=True),
            nullable=False,
            comment=f"Earliest audit row time the credential was seen with this {what}",
        ),
        Column(
            DateTime(timezone=True),
            nullable=False,
            comment=f"Latest audit row time the credential was seen with this {what}",
        ),
        Column(BigInteger, nullable=False, comment="Audit rows counted"),
        Column(
            DateTime(timezone=True),
            nullable=False,
            server_default=func.now(),
            comment="Database time the pair was first recorded, or recorded again after a 30-day silence",
        ),
    )


class CredentialNetworkSighting(Base):
    """One credential seen on one network."""

    __tablename__ = "credential_network_sightings"

    tenant_id = _tenant()
    credential_ref = _credential_ref()
    source_network = Column(
        String(64), nullable=False, comment="The client address's /24 (IPv4) or /48 (IPv6)"
    )
    network_class = Column(
        String(16), nullable=False, comment="Class of the last address seen in this network"
    )
    network_label = Column(
        String(64), nullable=True, comment="Label of the last address seen in this network"
    )
    first_seen, last_seen, calls, noticed_at = _times("network")
    returned_at = Column(
        DateTime(timezone=True),
        nullable=True,
        comment="Audit row time of the first use after 30 days or more of silence",
    )
    expected_at = Column(
        DateTime(timezone=True),
        nullable=True,
        comment="When an administrator resolved a finding naming this network as expected",
    )
    expected_by = Column(String(255), nullable=True, comment="That administrator's user name")

    __table_args__ = (
        PrimaryKeyConstraint(
            "tenant_id", "credential_ref", "source_network", name="pk_credential_network_sightings"
        ),
        CheckConstraint(
            "network_class IN ('loopback','private','cgnat','link_local','cloud','other')",
            name="ck_cns_class",
        ),
        CheckConstraint("calls >= 1 AND last_seen >= first_seen", name="ck_cns_counts"),
        Index("ix_cns_last_seen", "tenant_id", "last_seen"),
        Index("ix_cns_noticed", "tenant_id", "noticed_at"),
    )


class CredentialClientSighting(Base):
    """One credential seen used by one client (a `<product>/<major>` label)."""

    __tablename__ = "credential_client_sightings"

    tenant_id = _tenant()
    credential_ref = _credential_ref()
    client_label = Column(
        String(64), nullable=False, comment="The client named by the user agent, as product/major"
    )
    first_seen, last_seen, calls, noticed_at = _times("client label")
    expected_at = Column(
        DateTime(timezone=True),
        nullable=True,
        comment="When an administrator resolved a finding naming this client as expected",
    )
    expected_by = Column(String(255), nullable=True, comment="That administrator's user name")

    __table_args__ = (
        PrimaryKeyConstraint(
            "tenant_id", "credential_ref", "client_label", name="pk_credential_client_sightings"
        ),
        CheckConstraint("calls >= 1 AND last_seen >= first_seen", name="ck_ccs_counts"),
        Index("ix_ccs_last_seen", "tenant_id", "last_seen"),
        Index("ix_ccs_noticed", "tenant_id", "noticed_at"),
    )


class IdentityDetectionCursor(Base):
    """How far the identity detector has read a tenant's sightings."""

    __tablename__ = "identity_detection_cursors"

    tenant_id = Column(
        String(255),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        primary_key=True,
        comment="Tenant this record belongs to",
    )
    sightings_cursor = Column(
        DateTime(timezone=True),
        nullable=False,
        comment="How far the detector has read the sightings, as noticed_at",
    )
    logs_cursor = Column(
        DateTime(timezone=True),
        nullable=False,
        comment="How far the detector has read the audit log, as proxy_logs.timestamp",
    )
    rescanned_at = Column(
        DateTime(timezone=True),
        nullable=True,
        comment="When the detector last re-scanned the last 48 hours of the audit log",
    )
    updated_at = Column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        comment="When the detector last advanced the cursor",
    )


#: Why sightings may be missing for a window.
GAP_REASONS = ("channel_full", "pending_full", "writer", "writer_exit")


class SightingGap(Base):
    """A window of audit rows whose sightings the core may not have recorded.

    The core writes one when its hand-off to the sightings writer is full
    (`channel_full`) or the writer's pending set is (`pending_full`), right
    after the rows landed. Each running writer also keeps a marker (`writer`,
    no tenant) over what it holds unwritten, renewed every few seconds and
    deleted at a clean stop: a marker that stops being renewed is a writer
    that died, and the detector turns it into a gap per tenant
    (`writer_exit`). The detector rescans the audit log for every pending gap
    before it decides, so sightings lost to load or to a crash still raise
    their findings.
    """

    __tablename__ = "sighting_gaps"

    id = Column(String(64), primary_key=True, comment="Gap id, set by the writer")
    tenant_id = Column(
        String(255),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=True,
        comment="The tenant whose sightings were lost; NULL for a writer's marker",
    )
    reason = Column(
        String(16),
        nullable=False,
        comment="channel_full, pending_full, writer (a writer's in-flight marker) or writer_exit",
    )
    window_from = Column(
        DateTime(timezone=True), nullable=False, comment="Earliest audit row time whose sightings may be missing"
    )
    window_to = Column(
        DateTime(timezone=True), nullable=False, comment="Latest audit row time whose sightings may be missing"
    )
    dropped = Column(
        BigInteger,
        nullable=False,
        default=0,
        server_default=text("0"),
        comment="Sightings lost in the window, as far as the writer counted",
    )
    recorded_at = Column(
        DateTime(timezone=True), nullable=False, server_default=func.now(),
        comment="Database time the gap was first recorded",
    )
    updated_at = Column(
        DateTime(timezone=True), nullable=False, server_default=func.now(),
        comment="Database time the gap was last widened, or the marker last renewed",
    )
    rescanned_at = Column(
        DateTime(timezone=True), nullable=True,
        comment="Database time the detector last rescanned the window; pending while NULL or older than updated_at",
    )

    __table_args__ = (
        CheckConstraint(
            "reason IN ('channel_full','pending_full','writer','writer_exit')", name="ck_sighting_gaps_reason"
        ),
        CheckConstraint("(tenant_id IS NULL) = (reason = 'writer')", name="ck_sighting_gaps_tenant"),
        CheckConstraint("window_to >= window_from AND dropped >= 0", name="ck_sighting_gaps_window"),
        Index("ix_sighting_gaps_tenant", "tenant_id", "updated_at"),
    )
