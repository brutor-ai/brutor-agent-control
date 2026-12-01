# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The Assurance Report's `run_policies` section: what the AI System's run
policies decided over the period, and its runs against the history limits.

Present only for a system that has run policies, or whose policies decided
in the period (a policy deleted since is still shown, marked `deleted`). Per
policy: its kind, mode and effect as they are now, and its verdicts in the
period: enforce `deny` (denials), `approval_required` (holds) and `warn`
(warns), and audit-mode verdicts other than `pass` (audit hits). Per system:
the runs of the period that reached the published history limit, reached
80 % of it, and whose history lost rows. Read from the decision records and
the run ledger; nothing is recomputed.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, Optional

from sqlalchemy import case, func
from sqlalchemy.orm import Session

from app.constants.run_policies import RUN_HISTORY_MAX_EVENTS
from app.database.models.ai_system_run import AISystemRun
from app.database.models.run_policy import RunPolicy
from app.database.models.run_policy_decision import RunPolicyDecision


def run_policies_section(db: Session, system: Any, *, since: datetime, period_hours: int) -> Optional[Dict[str, Any]]:
    tenant_id, system_id = system.tenant_id, system.id
    current = {
        p.id: p
        for p in db.query(RunPolicy).filter(RunPolicy.tenant_id == tenant_id, RunPolicy.group_id == system_id)
    }
    audit = RunPolicyDecision.mode == "audit"
    counted = {
        row[0]: row
        for row in db.query(
            RunPolicyDecision.policy_id,
            func.max(RunPolicyDecision.kind),
            func.count(case((~audit & (RunPolicyDecision.verdict == "deny"), 1))),
            func.count(case((~audit & (RunPolicyDecision.verdict == "approval_required"), 1))),
            func.count(case((~audit & (RunPolicyDecision.verdict == "warn"), 1))),
            func.count(case((audit & (RunPolicyDecision.verdict != "pass"), 1))),
        )
        .filter(
            RunPolicyDecision.tenant_id == tenant_id,
            RunPolicyDecision.ai_system_id == system_id,
            RunPolicyDecision.decided_at >= since,
        )
        .group_by(RunPolicyDecision.policy_id)
    }
    if not current and not counted:
        return None
    policies = []
    for policy_id in sorted(set(current) | set(counted), key=lambda p: p.encode("utf-8")):
        row = current.get(policy_id)
        _, kind, denials, holds, warns, audit_hits = counted.get(policy_id, (policy_id, None, 0, 0, 0, 0))
        policies.append({
            "policy_id": policy_id,
            "kind": row.kind if row is not None else kind,
            "mode": row.mode if row is not None else None,
            "effect": row.effect if row is not None else None,
            "enabled": bool(row.enabled) if row is not None else False,
            "deleted": row is None,
            "denials": int(denials),
            "holds": int(holds),
            "warns": int(warns),
            "audit_hits": int(audit_hits),
        })
    runs = db.query(
        func.count(case((AISystemRun.run_history_level == 100, 1))),
        func.count(case((AISystemRun.run_history_level == 80, 1))),
        func.count(case((AISystemRun.run_history_incomplete.is_(True), 1))),
    ).filter(
        AISystemRun.tenant_id == tenant_id,
        AISystemRun.ai_system_id == system_id,
        AISystemRun.started_at >= since,
    ).one()
    return {
        "period_hours": period_hours,
        "policies": policies,
        "runs_at_history_limit": int(runs[0] or 0),
        "runs_at_history_warning": int(runs[1] or 0),
        "runs_history_incomplete": int(runs[2] or 0),
        "history_limit_events": RUN_HISTORY_MAX_EVENTS,
    }


__all__ = ["run_policies_section"]
