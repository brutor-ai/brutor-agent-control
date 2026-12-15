# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The report's `tool_spend` counts a system's spend in the runs it ROOTS, not
only its segments of other systems' runs.

A segment is a system's share of a run it did NOT root, so a plain agent
that calls a priced model through the gateway has runs and no segment at
all. The section read segments only and answered "Model spend $0.00" for a
system whose runs cost $0.027. A root system's own share is the run minus
the segments of the systems it delegated to (the ledger's conservation:
root-own + Σ segments = run).
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from app.database.models.ai_system_run import AISystemRun
from app.database.models.ai_system_run_segment import AISystemRunSegment
from tests.run_outcome_defaults import work_outcome
from tests.test_ai_system_envelope_and_standards import _add_system, _report, h  # noqa: F401


def _run(sid, i, *, cost, tool=0.0, unpriced=None, at=None):
    at = at or datetime.now(timezone.utc) - timedelta(hours=2, minutes=i)
    unpriced = unpriced or {}
    return AISystemRun(
        id=f"run-{sid}-{i}", tenant_id="t1", root_task_id=f"root-{sid}-{i}", ai_system_id=sid,
        started_at=at, ended_at=at + timedelta(seconds=3), terminal_state="completed",
        **work_outcome("completed"), finalized_by="explicit",
        total_cost_usd=cost, tool_cost_usd=tool,
        unpriced_tool_call_count=sum(unpriced.values()), unpriced_by_kind=dict(unpriced),
        llm_call_count=2,
    )


def test_a_root_only_system_reports_the_model_spend_of_its_runs(h):  # noqa: F811
    """The Hello World case: priced model calls, no delegation, no segment."""
    sid = _add_system(h, "sys-hello", owner="team", intended_use="x")
    h.seed(lambda s: s.add_all([
        _run(sid, 0, cost=0.0235),
        _run(sid, 1, cost=0.0021),
        _run(sid, 2, cost=0.0014),
    ]))

    spend = _report(h, sid)["tool_spend"]
    assert spend["model_cost_usd"] == pytest.approx(0.027)
    assert spend["tool_cost_usd"] == 0
    assert spend["unpriced_tool_calls"] == 0


def test_runs_before_the_period_are_not_counted(h):  # noqa: F811
    sid = _add_system(h, "sys-old", owner="team", intended_use="x")
    h.seed(lambda s: s.add_all([
        _run(sid, 0, cost=0.5),
        _run(sid, 1, cost=9.0, at=datetime.now(timezone.utc) - timedelta(days=40)),
    ]))
    assert _report(h, sid)["tool_spend"]["model_cost_usd"] == pytest.approx(0.5)


def test_a_root_counts_its_own_share_and_a_delegate_its_segment(h):  # noqa: F811
    """Root A delegates to B inside one run: A's spend is the run minus B's
    segment, B's is its segment; together they are the run, never twice."""
    a = _add_system(h, "sys-root", owner="team", intended_use="x")
    b = _add_system(h, "sys-delegate", owner="team", intended_use="x")
    at = datetime.now(timezone.utc) - timedelta(hours=1)

    def fn(s):
        s.add(_run(a, 0, cost=1.0, tool=0.2, unpriced={"tool": 3}, at=at))
        s.flush()
        s.add(AISystemRunSegment(
            id="seg-b-0", run_id=f"run-{a}-0", tenant_id="t1", root_task_id=f"root-{a}-0",
            root_system_id=a, segment_system_id=b, caller_system_id=a,
            first_action_at=at + timedelta(seconds=1), last_action_at=at + timedelta(seconds=2),
            action_count=1, llm_call_count=1, cost_usd=0.3, tool_cost_usd=0.1,
            unpriced_tool_call_count=1, unpriced_by_kind={"tool": 1}, outcome="answered",
        ))

    h.seed(fn)

    root = _report(h, a)["tool_spend"]
    assert root["model_cost_usd"] == pytest.approx(0.6)      # (1.0 − 0.3) − (0.2 − 0.1)
    assert root["tool_cost_usd"] == pytest.approx(0.1)       # 0.2 − 0.1
    assert root["unpriced_tool_calls"] == 2
    assert root["unpriced_by_kind"] == {"tool": 2}

    delegate = _report(h, b)["tool_spend"]
    assert delegate["model_cost_usd"] == pytest.approx(0.2)  # 0.3 − 0.1
    assert delegate["tool_cost_usd"] == pytest.approx(0.1)
    assert delegate["unpriced_by_kind"] == {"tool": 1}
