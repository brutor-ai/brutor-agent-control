# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Traffic Data Import tables.

  * ``usage_import_connectors``: one import of one vendor API into one
    tenant's provider: the adapter (``import_api``), its sealed credential,
    its scope, its identity-mapping policy and its schedule. A provider
    carries at most one connector per adapter, so a vendor with two usage
    APIs (an Anthropic organisation's Admin API usage and its Enterprise
    analytics) imports both side by side.
  * ``usage_import_checkpoints``: the incremental cursor of each connector,
    so a re-sync reads only what is new.
  * ``usage_import_supersessions``: the trail of the vendor's revisions of
    usage already imported (before, after, the two runs).
  * ``usage_import_run_logs``: per-run history (window, counts, cost,
    errors), on the System, Background Tasks page and the Traffic Data
    Import run history.
"""

from __future__ import annotations

from typing import Any, Dict

from sqlalchemy import (
    JSON,
    Boolean,
    Column,
    Date,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.sql import func

from app.database import Base

# Run trigger + status vocabularies (kept here so the API/UI agree).
IMPORT_TRIGGER_SCHEDULED = "scheduled"
IMPORT_TRIGGER_MANUAL = "manual"
IMPORT_TRIGGER_BACKFILL = "backfill"
IMPORT_TRIGGERS = (
    IMPORT_TRIGGER_SCHEDULED,
    IMPORT_TRIGGER_MANUAL,
    IMPORT_TRIGGER_BACKFILL,
)

IMPORT_STATUS_RUNNING = "running"
IMPORT_STATUS_SUCCESS = "success"
IMPORT_STATUS_FAILED = "failed"
IMPORT_STATUS_PARTIAL = "partial"
IMPORT_STATUSES = (
    IMPORT_STATUS_RUNNING,
    IMPORT_STATUS_SUCCESS,
    IMPORT_STATUS_FAILED,
    IMPORT_STATUS_PARTIAL,
)


class UsageImportConnector(Base):
    """One vendor usage API imported into one tenant's provider."""

    __tablename__ = "usage_import_connectors"

    id = Column(String(64), primary_key=True)  # "impcon-<ULID>"
    tenant_id = Column(
        String(255),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    provider_id = Column(
        String(64),
        ForeignKey("llm_providers.id", ondelete="CASCADE"),
        nullable=False,
        comment="The tenant's provider the imported usage is attributed to",
    )
    import_api = Column(
        String(64), nullable=False,
        comment="The adapter (registry import_api), e.g. anthropic_admin_usage",
    )
    enabled = Column(
        Boolean, nullable=False, server_default="false", default=False,
        comment="Whether the scheduled import runs",
    )
    credentials_encrypted = Column(
        Text, nullable=True,
        comment="The vendor admin/analytics credential, sealed with the installation keyring (write-only)",
    )
    endpoint_override = Column(
        String(512), nullable=True,
        comment="Base URL in place of the adapter's default (an operator's own API gateway)",
    )
    scope = Column(
        JSON, nullable=True,
        comment="The adapter's declared scope keys only; checked before it is stored",
    )
    mapping_policy = Column(
        JSON, nullable=True,
        comment="Identity reconciliation policy (auto_create|quarantine, maps)",
    )
    schedule_cron = Column(
        String(128), nullable=True,
        comment="Cron expression for the scheduled import (NULL = daily)",
    )
    next_run_at = Column(
        DateTime(timezone=True), nullable=True,
        comment="Next due time; the scheduler claims rows where this <= now()",
    )
    backfill_through = Column(
        Date, nullable=True,
        comment="Oldest date the first run and a backfill read from",
    )
    created_at = Column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    updated_at = Column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )

    __table_args__ = (
        UniqueConstraint("provider_id", "import_api", name="uq_usage_import_connectors_provider_api"),
        Index("ix_usage_import_connectors_tenant", "tenant_id"),
        # The scheduler's due poll: only enabled connectors.
        Index(
            "ix_usage_import_connectors_due",
            "next_run_at",
            postgresql_where=text("enabled"),
        ),
    )


class UsageImportCheckpoint(Base):
    """One incremental cursor per connector."""

    __tablename__ = "usage_import_checkpoints"

    connector_id = Column(
        String(64),
        ForeignKey("usage_import_connectors.id", ondelete="CASCADE"),
        primary_key=True,
        comment="The connector this cursor belongs to",
    )
    tenant_id = Column(
        String(255),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    last_imported_through = Column(
        DateTime(timezone=True),
        nullable=True,
        comment="End of the last window the vendor's data was complete for (the resume point)",
    )
    updated_at = Column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    )

    __table_args__ = (
        Index("ix_usage_import_checkpoints_tenant", "tenant_id"),
    )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "connector_id": self.connector_id,
            "tenant_id": self.tenant_id,
            "last_imported_through": (
                self.last_imported_through.isoformat()
                if self.last_imported_through
                else None
            ),
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
        }


class UsageImportRunLog(Base):
    """Per-run history of a connector."""

    __tablename__ = "usage_import_run_logs"

    id = Column(String(64), primary_key=True)  # "impru-<ULID>"
    tenant_id = Column(
        String(255),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    provider_id = Column(
        String(64),
        ForeignKey("llm_providers.id", ondelete="CASCADE"),
        nullable=False,
    )
    # The history outlives a deleted connector: the rows it ingested stay in
    # the ledger, and so does the record of the runs that wrote them.
    connector_id = Column(
        String(64),
        ForeignKey("usage_import_connectors.id", ondelete="SET NULL"),
        nullable=True,
    )
    import_api = Column(String(64), nullable=True)
    trigger = Column(String(16), nullable=False, default=IMPORT_TRIGGER_SCHEDULED)
    status = Column(String(16), nullable=False, default=IMPORT_STATUS_RUNNING)

    window_start = Column(DateTime(timezone=True), nullable=True)
    window_end = Column(DateTime(timezone=True), nullable=True)

    rows_ingested = Column(Integer, nullable=False, default=0, server_default="0")
    # Rows already imported whose usage or cost the vendor revised: each has
    # its `usage_import_supersessions` row.
    rows_superseded = Column(Integer, nullable=False, default=0, server_default="0")
    users_created = Column(Integer, nullable=False, default=0, server_default="0")
    groups_created = Column(Integer, nullable=False, default=0, server_default="0")
    models_created = Column(Integer, nullable=False, default=0, server_default="0")
    memberships_created = Column(
        Integer, nullable=False, default=0, server_default="0"
    )
    model_links_created = Column(
        Integer, nullable=False, default=0, server_default="0"
    )
    cost_imported = Column(Float, nullable=False, default=0.0, server_default="0")
    currency = Column(String(10), nullable=False, default="USD", server_default="USD")

    error_message = Column(Text, nullable=True)

    started_at = Column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    finished_at = Column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        Index(
            "ix_usage_import_runs_provider",
            "tenant_id",
            "provider_id",
            "started_at",
        ),
        Index(
            "ix_usage_import_runs_connector",
            "connector_id",
            "started_at",
        ),
    )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "tenant_id": self.tenant_id,
            "provider_id": self.provider_id,
            "connector_id": self.connector_id,
            "import_api": self.import_api,
            "trigger": self.trigger,
            "status": self.status,
            "window_start": (
                self.window_start.isoformat() if self.window_start else None
            ),
            "window_end": (
                self.window_end.isoformat() if self.window_end else None
            ),
            "rows_ingested": self.rows_ingested,
            "rows_superseded": self.rows_superseded or 0,
            "users_created": self.users_created,
            "groups_created": self.groups_created,
            "models_created": self.models_created,
            "memberships_created": self.memberships_created,
            "model_links_created": self.model_links_created,
            "cost_imported": self.cost_imported,
            "currency": self.currency,
            "error_message": self.error_message,
            "started_at": self.started_at.isoformat() if self.started_at else None,
            "finished_at": (
                self.finished_at.isoformat() if self.finished_at else None
            ),
        }


class UsageImportSupersession(Base):
    """A vendor's revision of usage already imported: what the ledger row held
    before a run read its period again, what it holds after, and the runs on
    both sides. The ledger row itself is updated in place (one row per
    period and identity); this is the trail of every change to it."""

    __tablename__ = "usage_import_supersessions"

    id = Column(String(64), primary_key=True)  # "impsup-<ULID>"
    tenant_id = Column(String(255), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    # Kept when the connector is deleted, like its run history.
    connector_id = Column(
        String(64), ForeignKey("usage_import_connectors.id", ondelete="SET NULL"), nullable=True
    )
    run_id = Column(String(64), nullable=False, comment="The run that read the revised figures.")
    superseded_run_id = Column(
        String(64), nullable=True, comment="The run that had written the figures replaced."
    )
    request_id = Column(String(255), nullable=False, comment="The ledger row's request_id (period and identity).")
    period_start = Column(DateTime(timezone=True), nullable=False)
    period_end = Column(DateTime(timezone=True), nullable=True)
    before = Column(JSON, nullable=False, comment="input_tokens, output_tokens, total_tokens, cost_usd, currency before.")
    after = Column(JSON, nullable=False, comment="The same after.")
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)

    __table_args__ = (
        Index("ix_usage_import_supersessions_connector", "tenant_id", "connector_id", "created_at"),
        Index("ix_usage_import_supersessions_request", "request_id"),
    )

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "connector_id": self.connector_id,
            "run_id": self.run_id,
            "superseded_run_id": self.superseded_run_id,
            "request_id": self.request_id,
            "period_start": self.period_start.isoformat() if self.period_start else None,
            "period_end": self.period_end.isoformat() if self.period_end else None,
            "before": self.before,
            "after": self.after,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }
