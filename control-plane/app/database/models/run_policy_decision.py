# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A run-policy decision: one policy's verdict on one judged step of a run.

Written by the core in the same batch as the step's `proxy_logs` row, whose
sealed `run_policy_decisions` column holds the same decisions; each row here
equals one element of it. `relied_on_seqs` names the events of the run the
verdict rested on.
"""

from __future__ import annotations

from typing import Any, Dict

from sqlalchemy import (
    CheckConstraint,
    Column,
    DateTime,
    Index,
    Integer,
    JSON,
    PrimaryKeyConstraint,
    String,
)
from sqlalchemy.dialects.postgresql import ARRAY

from app.constants.run_policies import (
    RELIED_ON_SEQS_MAX,
    RUN_HISTORY_MAX_EVENTS,
    RUN_POLICY_ID_PATTERN,
    RUN_POLICY_KINDS,
    RUN_POLICY_MODES,
    RUN_POLICY_VERDICTS,
    sql_list,
)
from app.database import Base



class RunPolicyDecision(Base):
    __tablename__ = "run_policy_decisions"

    tenant_id = Column(String(255), nullable=False, comment="Tenant of the run")
    root_task_id = Column(String(255), nullable=False, comment="The run")
    seq = Column(Integer, nullable=False, comment="The judged step's event")
    proxy_log_id = Column(String(255), nullable=False, comment="The step's sealed audit row")
    ai_system_id = Column(String(255), nullable=False, comment="The AI System whose policy decided")
    policy_id = Column(String(64), nullable=False, comment="The policy")
    policy_version = Column(Integer, nullable=False, comment="The policy's version when it decided")
    kind = Column(String(24), nullable=False, comment="The policy's kind")
    verdict = Column(String(24), nullable=False, comment="pass, deny, approval_required or warn")
    mode = Column(String(8), nullable=False, comment="audit or enforce")
    reason = Column(String(32), nullable=True, comment="Why the rule failed; NULL for a pass")
    relied_on_seqs = Column(
        # An integer array in Postgres; JSON in the SQLite test harnesses.
        ARRAY(Integer).with_variant(JSON(), "sqlite"), nullable=False, comment="The events the verdict rested on, ascending, at most 64",
    )
    correlation_ref = Column(String(512), nullable=True, comment="The correlation the verdict was judged under")
    decided_at = Column(DateTime(timezone=True), nullable=False, comment="Gateway clock at the decision")

    __table_args__ = (
        PrimaryKeyConstraint("tenant_id", "root_task_id", "seq", "policy_id", name="pk_run_policy_decisions"),
        CheckConstraint(f"verdict IN {sql_list(RUN_POLICY_VERDICTS)}", name="ck_run_policy_decisions_verdict"),
        CheckConstraint(f"mode IN {sql_list(RUN_POLICY_MODES)}", name="ck_run_policy_decisions_mode"),
        CheckConstraint(f"kind IN {sql_list(RUN_POLICY_KINDS)}", name="ck_run_policy_decisions_kind"),
        CheckConstraint(
            f"cardinality(relied_on_seqs) <= {RELIED_ON_SEQS_MAX} AND 1 <= ALL (relied_on_seqs) "
            f"AND {RUN_HISTORY_MAX_EVENTS} >= ALL (relied_on_seqs)",
            name="ck_run_policy_decisions_relied",
        ).ddl_if(dialect="postgresql"),
        CheckConstraint(f"seq BETWEEN 1 AND {RUN_HISTORY_MAX_EVENTS}", name="ck_run_policy_decisions_seq"),
        CheckConstraint("policy_version >= 1", name="ck_run_policy_decisions_policy_version"),
        CheckConstraint(
            f"policy_id ~ '{RUN_POLICY_ID_PATTERN}'", name="ck_run_policy_decisions_policy_id",
        ).ddl_if(dialect="postgresql"),
        CheckConstraint(
            "reason IS NULL OR reason ~ '^[a-z_]{1,32}$'", name="ck_run_policy_decisions_reason",
        ).ddl_if(dialect="postgresql"),
        Index("ix_run_policy_decisions_policy", "tenant_id", "ai_system_id", "policy_id", "decided_at"),
        Index("ix_run_policy_decisions_log", "tenant_id", "proxy_log_id"),
        {"comment": "Run-policy decisions: each policy's verdict on each judged step, with what it relied on"},
    )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "seq": self.seq,
            "proxy_log_id": self.proxy_log_id,
            "ai_system_id": self.ai_system_id,
            "policy_id": self.policy_id,
            "policy_version": self.policy_version,
            "kind": self.kind,
            "verdict": self.verdict,
            "mode": self.mode,
            "reason": self.reason,
            "relied_on_seqs": list(self.relied_on_seqs or []),
            "correlation_ref": self.correlation_ref,
            "decided_at": self.decided_at.isoformat() if self.decided_at else None,
        }


__all__ = ["RunPolicyDecision"]
