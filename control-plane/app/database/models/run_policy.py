# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A run policy: a rule over what happened earlier in the same run.

The rule is stored without its `id`, `kind`, `effect` and `mode`, which are
columns; the core compiles the enabled policies of an AI System into one set,
cached and dropped by a `run_policy` invalidation message. The id is an
operator-chosen slug, immutable and unique per AI System, so a refusal and a
decision record name a policy a developer can search for. `version` moves on
every change of what the rule decides: its definition, effect, mode or
whether it is enabled.
"""

from __future__ import annotations

from typing import Any, Dict

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    Column,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    PrimaryKeyConstraint,
    String,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB

from app.constants.run_policies import (
    RUN_POLICY_EFFECTS,
    RUN_POLICY_ID_PATTERN,
    RUN_POLICY_KINDS,
    RUN_POLICY_MODES,
    sql_list,
)
from app.database import Base
from app.database.models.resource_mixins import ResourceAuthorshipMixin


class RunPolicy(ResourceAuthorshipMixin, Base):
    __tablename__ = "run_policies"

    tenant_id = Column(
        String(255), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False,
        comment="Tenant this policy belongs to",
    )
    group_id = Column(
        String(255), ForeignKey("resource_groups.id", ondelete="CASCADE"), nullable=False,
        comment="The AI System whose runs the policy judges",
    )
    id = Column(String(64), nullable=False, comment="Operator-chosen slug, unique per AI System, immutable")
    kind = Column(String(24), nullable=False, comment="What the rule checks: requires, forbids_after, at_most, ...")
    definition = Column(
        JSONB, nullable=False,
        comment="The rule without its id, kind, effect and mode: applies_to, event, correlate, within, ...",
    )
    effect = Column(String(24), nullable=False, comment="What a failed rule does: deny, approval_required or warn")
    mode = Column(
        String(8), nullable=False, default="audit", server_default="audit",
        comment="audit records the verdict only; enforce acts on it",
    )
    version = Column(
        Integer, nullable=False, default=1, server_default="1",
        comment="Moves by one on every change of definition, effect, mode or enabled",
    )
    enabled = Column(
        Boolean, nullable=False, default=True, server_default=text("true"),
        comment="A disabled policy is kept but never judged",
    )
    created_at = Column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), comment="When the policy was created",
    )
    updated_at = Column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), comment="When the policy last changed",
    )

    __table_args__ = (
        PrimaryKeyConstraint("tenant_id", "group_id", "id", name="pk_run_policies"),
        CheckConstraint(f"id ~ '{RUN_POLICY_ID_PATTERN}'", name="ck_run_policies_id").ddl_if(dialect="postgresql"),
        CheckConstraint(f"kind IN {sql_list(RUN_POLICY_KINDS)}", name="ck_run_policies_kind"),
        CheckConstraint(f"effect IN {sql_list(RUN_POLICY_EFFECTS)}", name="ck_run_policies_effect"),
        CheckConstraint(f"mode IN {sql_list(RUN_POLICY_MODES)}", name="ck_run_policies_mode"),
        CheckConstraint("version >= 1", name="ck_run_policies_version"),
        CheckConstraint(
            "jsonb_typeof(definition) = 'object'", name="ck_run_policies_definition",
        ).ddl_if(dialect="postgresql"),
        Index("ix_run_policies_group", "tenant_id", "group_id", postgresql_where=text("enabled")),
        {"comment": "Run policies: rules over what happened earlier in the same run of an AI System"},
    )

    def to_dict(self) -> Dict[str, Any]:
        data = {
            "id": self.id,
            "ai_system_id": self.group_id,
            "kind": self.kind,
            **(self.definition or {}),
            "effect": self.effect,
            "mode": self.mode,
            "version": self.version,
            "enabled": bool(self.enabled),
            **self.authorship_dict(),
        }
        # Advice from the write that produced this object (never stored).
        warnings = getattr(self, "warnings", None)
        if warnings is not None:
            data["warnings"] = [dict(w) for w in warnings]
        # The save-time checks of the write or the read (never stored).
        checks = getattr(self, "checks", None)
        if checks is not None:
            data["checks"] = [dict(c) for c in checks]
        # What each condition reads, by condition path (never stored).
        references = getattr(self, "references", None)
        if references is not None:
            data["references"] = {k: (dict(v) if v is not None else None) for k, v in references.items()}
        return data


__all__ = ["RunPolicy"]
