# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Hook coverage of a run, one row per run segment (migration `pde_02_hook_coverage`).

When a run with runtime hooks has ended, the gateway's coverage task checks
whether every step the gateway saw was also reported by the agent's host,
and whether every step the host reported was complete (a `pre_tool_call`
with its `post_tool_call`, no skipped sequence numbers, the arguments that
were judged). The result is one row here per run segment: the run's own AI
System, and each AI System that joined the run as a hooked delegate.

The row is written once, by the gateway: a replica claims the segment with
`status = 'checking'` and finishes it as `checked`. The assurance report
reads the rows for any period, so it can say how many runs were checked and
how many never were: an unchecked run never reads as clean.

An Enterprise-only table: the runtime hooks feature writes it, and no
Community module reads or writes it. A Community start refuses a database
where it holds a row (`app/services/edition/guard.py`).
"""

from datetime import datetime, timezone
from typing import Any, Dict

from sqlalchemy import (
    CheckConstraint,
    Column,
    DateTime,
    ForeignKey,
    Index,
    String,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import validates

from app.database import Base
from app.database.models.ai_system_runtime_hooks import RUNTIME_HOOK_MODES

#: The kinds of gap the coverage task measures: one closed list, the same
#: names in the gateway (`runtime_hooks::coverage::GAP_KINDS`) and the
#: schema (`ck_hook_run_coverage_gaps`).
COVERAGE_GAP_KINDS = (
    "sequence_gap",
    "pre_without_post",
    "post_without_pre",
    "args_mismatch",
    "executed_after_deny",
    "unhooked_run",
    "no_shutdown",
    "unhooked_tool_call",
    "routed_claim_unmatched",
    "undeclared_host_tool",
    "local_verdict_disagreement",
    "delegate_not_hooked",
)

#: A segment is claimed while it is checked, then holds its result.
COVERAGE_STATUS_CHECKING = "checking"
COVERAGE_STATUS_CHECKED = "checked"
COVERAGE_STATUSES = (COVERAGE_STATUS_CHECKING, COVERAGE_STATUS_CHECKED)

_KINDS_SQL = ",".join(f"'{k}'" for k in COVERAGE_GAP_KINDS)
_MODES_SQL = ",".join(f"'{m}'" for m in RUNTIME_HOOK_MODES)
_STATUSES_SQL = ",".join(f"'{s}'" for s in COVERAGE_STATUSES)

#: The CHECK texts, shared with the revision (its test compares them).
CK_STATUS = f"status IN ({_STATUSES_SQL})"
CK_MODE = f"mode IN ({_MODES_SQL})"
CK_RESULT = (
    "(status = 'checking' AND checked_at IS NULL AND facts IS NULL AND gaps IS NULL AND inputs_hash IS NULL) "
    "OR (status = 'checked' AND checked_at IS NOT NULL AND facts IS NOT NULL AND gaps IS NOT NULL "
    "AND inputs_hash IS NOT NULL)"
)
CK_GAPS = f"gaps IS NULL OR (jsonb_typeof(gaps) = 'object' AND gaps - ARRAY[{_KINDS_SQL}] = '{{}}'::jsonb)"
CK_FACTS = "facts IS NULL OR jsonb_typeof(facts) = 'object'"
CK_HASH = "inputs_hash IS NULL OR inputs_hash ~ '^[0-9a-f]{64}$'"
CK_ALGORITHM = "algorithm ~ '^coverage/[1-9][0-9]*$'"


class HookRunCoverage(Base):
    """The hook coverage of one run segment."""

    __tablename__ = "hook_run_coverage"

    id = Column(String(64), primary_key=True, comment="Coverage record id (ULID)")
    tenant_id = Column(
        String(255), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, comment="Owning tenant"
    )
    ai_system_id = Column(
        String(255), nullable=False, comment="The AI System of the segment (the run's own, or a hooked delegate's)"
    )
    root_task_id = Column(String(255), nullable=False, comment="The run")
    mode = Column(String(16), nullable=False, comment="The AI System's runtime hook mode when the run was checked")
    status = Column(String(16), nullable=False, comment="checking (claimed by a replica) or checked")
    run_ended_at = Column(DateTime(timezone=True), nullable=False, comment="When the run ended (the report's period)")
    checked_at = Column(DateTime(timezone=True), nullable=True, comment="When the check finished")
    facts = Column(JSONB, nullable=True, comment="The run facts: steps the gateway saw, steps the host reported")
    gaps = Column(
        JSONB,
        nullable=True,
        comment="{kind: count} for each gap kind found; 'not_measured' for a kind that could not be measured",
    )
    inputs_hash = Column(
        String(64),
        nullable=True,
        comment="SHA-256 (hex) of the canonical list of the decision, log and event ids the check read",
    )
    algorithm = Column(String(32), nullable=False, comment="The version of the coverage algorithm")
    created_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
    )

    __table_args__ = (
        UniqueConstraint("tenant_id", "root_task_id", "ai_system_id", name="uq_hook_run_coverage_segment"),
        CheckConstraint(CK_STATUS, name="ck_hook_run_coverage_status"),
        CheckConstraint(CK_MODE, name="ck_hook_run_coverage_mode"),
        CheckConstraint(CK_RESULT, name="ck_hook_run_coverage_result"),
        CheckConstraint(CK_GAPS, name="ck_hook_run_coverage_gaps").ddl_if(dialect="postgresql"),
        CheckConstraint(CK_FACTS, name="ck_hook_run_coverage_facts").ddl_if(dialect="postgresql"),
        CheckConstraint(CK_HASH, name="ck_hook_run_coverage_hash").ddl_if(dialect="postgresql"),
        CheckConstraint(CK_ALGORITHM, name="ck_hook_run_coverage_algorithm").ddl_if(dialect="postgresql"),
        Index("ix_hook_run_coverage_system", "tenant_id", "ai_system_id", "run_ended_at"),
        {"comment": "Hook coverage of a run, one row per run segment"},
    )

    @validates("mode")
    def _v_mode(self, _key, value):
        if value not in RUNTIME_HOOK_MODES:
            raise ValueError(f"Invalid mode {value!r}; expected one of {list(RUNTIME_HOOK_MODES)}")
        return value

    @validates("status")
    def _v_status(self, _key, value):
        if value not in COVERAGE_STATUSES:
            raise ValueError(f"Invalid status {value!r}; expected one of {list(COVERAGE_STATUSES)}")
        return value

    @validates("gaps")
    def _v_gaps(self, _key, value):
        if value is None:
            return value
        if not isinstance(value, dict) or any(k not in COVERAGE_GAP_KINDS for k in value):
            raise ValueError(f"gaps must be an object keyed by {list(COVERAGE_GAP_KINDS)}")
        for kind, n in value.items():
            measured = isinstance(n, int) and not isinstance(n, bool) and n > 0
            if not measured and n != "not_measured":
                raise ValueError(f"gaps[{kind!r}] must be a positive count or 'not_measured'")
        return value

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "tenant_id": self.tenant_id,
            "ai_system_id": self.ai_system_id,
            "root_task_id": self.root_task_id,
            "mode": self.mode,
            "status": self.status,
            "run_ended_at": self.run_ended_at.isoformat() if self.run_ended_at else None,
            "checked_at": self.checked_at.isoformat() if self.checked_at else None,
            "facts": self.facts,
            "gaps": self.gaps,
            "inputs_hash": self.inputs_hash,
            "algorithm": self.algorithm,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }
