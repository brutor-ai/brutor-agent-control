# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
An integration source: one partner, and its trust policy.

A partner posts findings under its `source_name`; the Inbox item it raises
says `external:<source_name>`. The source's policy decides what those findings
may do: the highest severity they carry (higher ones are capped), whether they
count toward health and review debt, which kinds the partner may post, and the
rate limits and open-item quota that keep a partner, or a stolen credential,
from flooding the Inbox. A source is created with the defaults when an
administrator creates the first credential that names it, and only an
administrator edits it.
"""

from __future__ import annotations

from typing import Any, Dict

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    Column,
    DateTime,
    ForeignKey,
    Integer,
    PrimaryKeyConstraint,
    String,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB

from app.constants.integrations import (
    DEFAULT_MAX_SEVERITY,
    FINDING_KINDS,
    FINDING_SEVERITIES,
    SOURCE_NAME_PATTERN,
    sql_list,
)
from app.database import Base

#: The JSON array every new source allows: every finding kind, sorted.
DEFAULT_ALLOWED_KINDS_SQL = "'[" + ",".join(f'"{k}"' for k in FINDING_KINDS) + "]'"


class IntegrationSource(Base):
    __tablename__ = "integration_sources"

    tenant_id = Column(
        String(255),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
        comment="Tenant this record belongs to",
    )
    source_name = Column(
        String(32), nullable=False, comment="The partner's name, as in external:<source_name>"
    )
    display_name = Column(String(255), nullable=True, comment="The partner's display name")
    max_severity = Column(
        String(16),
        nullable=False,
        server_default=DEFAULT_MAX_SEVERITY,
        comment="Highest Inbox severity a finding of this source may carry; higher ones are capped",
    )
    affects_health = Column(
        Boolean,
        nullable=False,
        server_default=text("false"),
        comment="FALSE = its items are health_exempt: shown and notified, never in health or review debt",
    )
    allowed_kinds = Column(
        JSONB,
        nullable=False,
        server_default=text(DEFAULT_ALLOWED_KINDS_SQL),
        comment="Sorted array of the finding kinds this source may post",
    )
    max_findings_per_hour_per_credential = Column(
        Integer, nullable=False, server_default="300",
        comment="New findings per rolling hour per credential",
    )
    max_findings_per_hour_per_system = Column(
        Integer, nullable=False, server_default="100",
        comment="New findings per rolling hour naming one AI System, across the source's credentials",
    )
    burst_per_minute = Column(
        Integer, nullable=False, server_default="60",
        comment="Requests per minute per credential",
    )
    max_open_items = Column(
        Integer, nullable=False, server_default="500", comment="Open Inbox items of the source"
    )
    suspend_on_abuse = Column(
        Boolean, nullable=False, server_default=text("true"),
        comment="Suspend a credential automatically on rate or rejection abuse",
    )
    updated_by = Column(String(255), nullable=False, comment="Administrator who last changed the policy")
    updated_at = Column(
        DateTime(timezone=True), nullable=False, server_default=func.now(),
        comment="When the policy last changed",
    )

    __table_args__ = (
        PrimaryKeyConstraint("tenant_id", "source_name", name="pk_integration_sources"),
        CheckConstraint(
            f"source_name ~ '{SOURCE_NAME_PATTERN}'", name="ck_integration_sources_source_name"
        ).ddl_if(dialect="postgresql"),
        CheckConstraint(
            f"max_severity IN {sql_list(FINDING_SEVERITIES)}", name="ck_integration_sources_severity"
        ),
        CheckConstraint(
            "jsonb_typeof(allowed_kinds) = 'array' AND jsonb_array_length(allowed_kinds) >= 1",
            name="ck_integration_sources_kinds",
        ).ddl_if(dialect="postgresql"),
        CheckConstraint(
            "max_findings_per_hour_per_credential BETWEEN 1 AND 10000 "
            "AND max_findings_per_hour_per_system BETWEEN 1 AND 10000 "
            "AND burst_per_minute BETWEEN 1 AND 600 "
            "AND max_open_items BETWEEN 1 AND 5000",
            name="ck_integration_sources_limits",
        ),
        {"comment": "Integration sources (partners) and the trust policy of their findings"},
    )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "tenant_id": self.tenant_id,
            "source_name": self.source_name,
            "display_name": self.display_name,
            "max_severity": self.max_severity,
            "affects_health": self.affects_health,
            "allowed_kinds": list(self.allowed_kinds or []),
            "max_findings_per_hour_per_credential": self.max_findings_per_hour_per_credential,
            "max_findings_per_hour_per_system": self.max_findings_per_hour_per_system,
            "burst_per_minute": self.burst_per_minute,
            "max_open_items": self.max_open_items,
            "suspend_on_abuse": self.suspend_on_abuse,
            "updated_by": self.updated_by,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
        }


__all__ = ["IntegrationSource", "DEFAULT_ALLOWED_KINDS_SQL"]
