# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A fact extractor: the named values the core reads out of one action's result.

One extractor per `(action, phase)` of an AI System. The action is canonical
and exact (no glob), and only of a family that can be a fact source: an MCP
tool, a skill or an A2A agent. A fact is extracted only when that source is a
trusted fact source at the time of the call; the agent can never add one.
"""

from __future__ import annotations

from typing import Any, Dict

from sqlalchemy import (
    CheckConstraint,
    Column,
    DateTime,
    ForeignKey,
    Integer,
    String,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB

from app.constants.run_policies import (
    FACT_EXTRACTOR_ACTION_PATTERN,
    FACT_EXTRACTOR_NAME_PATTERN,
    FACT_EXTRACTOR_PHASES,
    sql_list,
)
from app.database import Base
from app.database.models.resource_mixins import ResourceAuthorshipMixin


class RunFactExtractor(ResourceAuthorshipMixin, Base):
    __tablename__ = "run_fact_extractors"

    id = Column(String(64), primary_key=True, comment="rfx_<ULID>")
    tenant_id = Column(
        String(255), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False,
        comment="Tenant this extractor belongs to",
    )
    group_id = Column(
        String(255), ForeignKey("resource_groups.id", ondelete="CASCADE"), nullable=False,
        comment="The AI System whose runs record the facts",
    )
    name = Column(
        String(64), nullable=False,
        comment="The extractor's name: unique per AI System (configuration as code names it)",
    )
    action = Column(String(512), nullable=False, comment="The canonical action whose result is read (exact)")
    phase = Column(String(16), nullable=False, comment="The outcome read: response or error")
    facts = Column(JSONB, nullable=False, comment="The facts read: [{name, path, type, sensitive?}]")
    version = Column(
        Integer, nullable=False, default=1, server_default="1", comment="Moves by one on every change",
    )
    created_at = Column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), comment="When the extractor was created",
    )
    updated_at = Column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), comment="When the extractor last changed",
    )

    __table_args__ = (
        UniqueConstraint("tenant_id", "group_id", "action", "phase", name="uq_run_fact_extractors_action"),
        UniqueConstraint("tenant_id", "group_id", "name", name="uq_run_fact_extractors_name"),
        CheckConstraint(
            f"name ~ '{FACT_EXTRACTOR_NAME_PATTERN}'", name="ck_run_fact_extractors_name",
        ).ddl_if(dialect="postgresql"),
        CheckConstraint(f"phase IN {sql_list(FACT_EXTRACTOR_PHASES)}", name="ck_run_fact_extractors_phase"),
        CheckConstraint(
            "jsonb_typeof(facts) = 'array' AND jsonb_array_length(facts) BETWEEN 1 AND 16",
            name="ck_run_fact_extractors_facts",
        ).ddl_if(dialect="postgresql"),
        CheckConstraint(
            f"action ~ '{FACT_EXTRACTOR_ACTION_PATTERN}'", name="ck_run_fact_extractors_action",
        ).ddl_if(dialect="postgresql"),
        CheckConstraint("version >= 1", name="ck_run_fact_extractors_version"),
        {"comment": "Fact extractors: the values read from a trusted source's result for run policies"},
    )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "ai_system_id": self.group_id,
            "name": self.name,
            "action": self.action,
            "phase": self.phase,
            "facts": list(self.facts or []),
            "version": self.version,
            **self.authorship_dict(),
        }


__all__ = ["RunFactExtractor"]
