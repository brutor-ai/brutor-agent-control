# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
An AI System's runtime hook settings (migration `a015_runtime_hooks`).

An agent that runs inside a host (an IDE agent, a desktop assistant, an
agent framework) acts in process: it calls its own tools and its model
without passing through the gateway. With runtime hooks the host asks the
platform before each such action. This row says, for one AI System, whether
it asks (`mode`), which host tools the system declares, and what it
requires of the coverage its agents report.

An Enterprise-only table: the runtime hooks feature writes it, and no
Community module does. A Community start refuses a database where it holds a
row (`app/services/edition/guard.py`). One row per AI System.
"""

from datetime import datetime, timezone
from typing import Any, Dict

from sqlalchemy import Boolean, CheckConstraint, Column, DateTime, ForeignKey, Integer, String, UniqueConstraint, func, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import validates

from app.database import Base
from app.database.models.resource_mixins import ResourceAuthorshipMixin

MODE_OFF = "off"
MODE_OBSERVE = "observe"
MODE_ENFORCE = "enforce"
MODE_REQUIRED = "required"
#: In order of strictness: `off` asks nothing, `observe` records the
#: decisions without enforcing them, `enforce` enforces the decisions of the
#: hosts that ask, `required` also refuses an agent whose host does not ask.
RUNTIME_HOOK_MODES = (MODE_OFF, MODE_OBSERVE, MODE_ENFORCE, MODE_REQUIRED)

#: The bounds of an AI System's own evaluation rate (per principal and minute).
EVALUATIONS_PER_MINUTE_BOUNDS = (1, 1_000_000)


class AISystemRuntimeHooks(Base, ResourceAuthorshipMixin):
    """One AI System's runtime hook settings."""

    __tablename__ = "ai_system_runtime_hooks"

    id = Column(String(64), primary_key=True, comment="Runtime hook settings id")
    tenant_id = Column(
        String(255), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, comment="Owning tenant"
    )
    group_id = Column(
        String(255),
        ForeignKey("resource_groups.id", ondelete="CASCADE"),
        nullable=False,
        comment="The AI System (resource group) these settings are for",
    )
    mode = Column(
        String(16),
        nullable=False,
        default=MODE_OFF,
        server_default=MODE_OFF,
        comment="Runtime hook mode: off, observe, enforce, required",
    )
    declared_host_tools = Column(
        JSONB,
        nullable=True,
        comment="The host tools the AI System declares: [{name, read_only?, destructive?, open_world?}]",
    )
    coverage_policy = Column(
        JSONB,
        nullable=True,
        comment="What the AI System requires of the hook coverage its agents report",
    )
    evaluations_per_minute = Column(
        Integer,
        nullable=True,
        comment="The Decision API's evaluations per principal and minute for this AI System; NULL: the gateway's default",
    )
    hold_principal_on_critical = Column(
        Boolean,
        nullable=False,
        default=True,
        server_default=text("true"),
        comment="A critical host misbehaviour (a tool run after a deny, other arguments than allowed) holds the principal",
    )
    created_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
    )
    updated_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
    )

    __table_args__ = (
        UniqueConstraint("tenant_id", "group_id", name="uq_ai_system_runtime_hooks_group"),
        CheckConstraint("mode IN ('off','observe','enforce','required')", name="ck_ai_system_runtime_hooks_mode"),
        CheckConstraint(
            "declared_host_tools IS NULL OR jsonb_typeof(declared_host_tools) = 'array'",
            name="ck_ai_system_runtime_hooks_tools",
        ).ddl_if(dialect="postgresql"),
        CheckConstraint(
            "coverage_policy IS NULL OR jsonb_typeof(coverage_policy) = 'object'",
            name="ck_ai_system_runtime_hooks_coverage",
        ).ddl_if(dialect="postgresql"),
        CheckConstraint(
            "evaluations_per_minute IS NULL OR evaluations_per_minute BETWEEN 1 AND 1000000",
            name="ck_ai_system_runtime_hooks_rate",
        ),
        {"comment": "An AI System's runtime hook settings: its mode, declared host tools and coverage policy"},
    )

    @validates("mode")
    def _v_mode(self, _key, value):
        if value not in RUNTIME_HOOK_MODES:
            raise ValueError(f"Invalid mode {value!r}; expected one of {list(RUNTIME_HOOK_MODES)}")
        return value

    @validates("declared_host_tools")
    def _v_tools(self, _key, value):
        if value is not None and not isinstance(value, list):
            raise ValueError("declared_host_tools must be a list or None")
        return value

    @validates("evaluations_per_minute")
    def _v_rate(self, _key, value):
        low, high = EVALUATIONS_PER_MINUTE_BOUNDS
        if value is not None and (isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high):
            raise ValueError(f"evaluations_per_minute must be a whole number from {low} to {high}, or None")
        return value

    @validates("coverage_policy")
    def _v_coverage(self, _key, value):
        if value is not None and not isinstance(value, dict):
            raise ValueError("coverage_policy must be an object or None")
        return value

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "tenant_id": self.tenant_id,
            "group_id": self.group_id,
            "mode": self.mode,
            "declared_host_tools": self.declared_host_tools,
            "coverage_policy": self.coverage_policy,
            "evaluations_per_minute": self.evaluations_per_minute,
            "hold_principal_on_critical": bool(self.hold_principal_on_critical)
            if self.hold_principal_on_critical is not None
            else True,
            **self.authorship_dict(),
        }
