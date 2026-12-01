# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
External findings: what a partner posted.

The partner's payload is kept here, validated; the Inbox item raised for it
holds only a pointer (an Inbox item never copies content). A finding is unique
per tenant, source and the partner's own id: a repost counts again on the
same row. `severity` is the reported one capped by the source's policy.
"""

from __future__ import annotations

from typing import Any, Dict

from sqlalchemy import (
    CheckConstraint,
    Column,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    Numeric,
    String,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB

from app.constants.integrations import FINDING_SEVERITIES, ITEM_SOURCE_PATTERN, sql_list
from app.database import Base


class ExternalFinding(Base):
    __tablename__ = "external_findings"

    id = Column(String(64), primary_key=True, comment="xf-<ULID>")
    tenant_id = Column(
        String(255),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
        comment="Tenant this record belongs to",
    )
    credential_id = Column(
        String(64),
        ForeignKey("integration_credentials.id", ondelete="SET NULL"),
        nullable=True,
        comment="The integration credential that posted it; NULL once the credential is deleted",
    )
    source = Column(String(64), nullable=False, comment="external:<source_name>")
    external_id = Column(String(128), nullable=False, comment="The partner's id of the finding")
    ai_system_id = Column(
        String(255),
        ForeignKey("resource_groups.id", ondelete="SET NULL"),
        nullable=True,
        comment="The AI System the finding names",
    )
    credential_ref = Column(String(512), nullable=True, comment="The credential the finding names, as posted")
    api_key_id = Column(String(255), nullable=True, comment="The API key the finding names, as posted")
    kind = Column(String(32), nullable=False, comment="What the partner says it found")
    severity_reported = Column(String(16), nullable=False, comment="Severity as the partner reported it")
    severity = Column(String(16), nullable=False, comment="Severity after the source's cap")
    confidence = Column(Numeric(4, 3), nullable=True, comment="The partner's confidence, 0 to 1")
    title = Column(String(200), nullable=False, comment="Validated plain text")
    evidence = Column(JSONB, nullable=False, comment="Validated, at most 16 KiB serialised")
    observed_at = Column(DateTime(timezone=True), nullable=True, comment="When the partner observed it")
    received_count = Column(
        Integer, nullable=False, server_default="1", comment="1, and one more per repost"
    )
    first_received_at = Column(DateTime(timezone=True), nullable=False)
    last_received_at = Column(DateTime(timezone=True), nullable=False)
    inbox_item_id = Column(
        String(64),
        ForeignKey("assurance_inbox_items.id", ondelete="SET NULL"),
        nullable=True,
        comment="The Inbox item raised for it",
    )

    __table_args__ = (
        UniqueConstraint("tenant_id", "source", "external_id", name="uq_external_findings_id"),
        Index("ix_external_findings_recent", "tenant_id", "credential_id", "first_received_at"),
        Index(
            "ix_external_findings_system_recent",
            "tenant_id", "source", "ai_system_id", "first_received_at",
        ),
        CheckConstraint(
            f"source ~ '{ITEM_SOURCE_PATTERN}'", name="ck_external_findings_source"
        ).ddl_if(dialect="postgresql"),
        CheckConstraint(
            f"severity_reported IN {sql_list(FINDING_SEVERITIES)} "
            f"AND severity IN {sql_list(FINDING_SEVERITIES)}",
            name="ck_external_findings_severity",
        ),
        CheckConstraint(
            "confidence IS NULL OR confidence BETWEEN 0 AND 1", name="ck_external_findings_confidence"
        ),
        CheckConstraint(
            "received_count >= 1 AND last_received_at >= first_received_at",
            name="ck_external_findings_received",
        ),
        {"comment": "Findings partners posted; the Inbox item holds a pointer"},
    )

    def to_dict(self) -> Dict[str, Any]:
        def iso(v):
            return v.isoformat() if v else None

        return {
            "id": self.id,
            "tenant_id": self.tenant_id,
            "credential_id": self.credential_id,
            "source": self.source,
            "external_id": self.external_id,
            "ai_system_id": self.ai_system_id,
            "credential_ref": self.credential_ref,
            "api_key_id": self.api_key_id,
            "kind": self.kind,
            "severity_reported": self.severity_reported,
            "severity": self.severity,
            "confidence": float(self.confidence) if self.confidence is not None else None,
            "title": self.title,
            "evidence": self.evidence or {},
            "observed_at": iso(self.observed_at),
            "received_count": self.received_count,
            "first_received_at": iso(self.first_received_at),
            "last_received_at": iso(self.last_received_at),
            "inbox_item_id": self.inbox_item_id,
        }


__all__ = ["ExternalFinding"]
