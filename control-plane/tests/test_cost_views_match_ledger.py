# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# The cost views agree with the run ledger

Mission Control's governed cost and the FOCUS export are read from the audit
log, so for every AI System they show the spend the run ledger shows:

  * declared tool spend = Σ the system's run segments' `tool_cost_usd`;
  * model spend = Σ the segments' model cost (`cost_usd - tool_cost_usd`);
  * the FOCUS `BilledCost` of the system = both together.

The ledger charges every dispatched priced call whatever the upstream
answered (a 500, a timeout after dispatch), charges nothing for an unpriced
call, a waived call (a price charged only on success, the answer an error)
or a refused one. The period holds calls of every price kind, each of those
cases, and a delegate's calls on its own segment; it is read through a closed
day (the roll-up, with the audit rows gone) and an open day (the audit log).

The segments are written as the ledger writes them: per part (the root and
each delegate system), the sum of the part's dispatched rows' model costs and
of their declared prices.

Postgres only (the roll-up's aggregate, the run ledger's tables); runs with
BRUTOR_PG_TESTS=1. Proven against a plant: an aggregate that drops every row
whose answer was not a 2xx makes it fail.
"""

from __future__ import annotations

import os
import uuid
from collections import defaultdict
from datetime import date, datetime, timedelta, timezone
from decimal import Decimal

import pytest

from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database

pytestmark = pytest.mark.skipif(
    os.environ.get("BRUTOR_PG_TESTS") != "1",
    reason="needs Postgres: the cost roll-up and the run ledger (BRUTOR_PG_TESTS=1)",
)

from app.database.models.ai_system_run import AISystemRun  # noqa: E402
from app.database.models.ai_system_run_segment import AISystemRunSegment  # noqa: E402
from app.database.models.mcp_server import MCPServer  # noqa: E402
from app.database.models.proxy_log import ProxyLog  # noqa: E402
from app.database.models.resource_group import ResourceGroup  # noqa: E402
from app.database.models.tenant import Tenant  # noqa: E402
from app.services import cost_rollup  # noqa: E402
from app.services.cost_metrics_service import CostMetricsService  # noqa: E402

TENANT = "t1"
ROOT, DELEGATE = "sys-screening", "sys-fraud"
# Placeholders; the clock is read when the module's tests run, not when it is
# collected (`_the_present`).
NOW = datetime(2026, 1, 1, 12, tzinfo=timezone.utc)
TODAY = NOW.date()
OLD = TODAY - timedelta(days=4)
D = Decimal


def _twenty_past_midnight() -> datetime:
    """Today at 00:20 UTC: the first hour of a day, in which the hour just
    past began yesterday."""
    today = datetime.now(timezone.utc).date()
    return datetime(today.year, today.month, today.day, 0, 20, tzinfo=timezone.utc)


# Every test of this module runs at the present, and again at 00:20 UTC of
# the same day: the open day is then twenty minutes old.
@pytest.fixture(scope="module", autouse=True, params=["now", "twenty past midnight"])
def _the_present(request):
    import sys

    module = sys.modules[__name__]
    saved = (module.NOW, module.TODAY, module.OLD)
    module.NOW = datetime.now(timezone.utc) if request.param == "now" else _twenty_past_midnight()
    module.TODAY = module.NOW.date()
    module.OLD = module.TODAY - timedelta(days=4)
    yield
    module.NOW, module.TODAY, module.OLD = saved


def _at(day: date, hour: int, minute: int = 0) -> datetime:
    # Today's rows sit in the hour just past, so they are never in the future,
    # and never before the day began: in a day's first hour they are spread
    # over the part of it that has passed (the open day's view reads from the
    # day's start to NOW; a row of yesterday is not today's).
    if day == TODAY:
        span = min(NOW - cost_rollup.day_start(TODAY), timedelta(minutes=60))
        return NOW - span * (60 - minute) / 60
    return datetime(day.year, day.month, day.day, hour, minute, tzinfo=timezone.utc)


def _row(at, root, system, **over):
    v = dict(
        id=f"plog-{uuid.uuid4().hex[:16]}", tenant_id=TENANT, proxy_type="mcp",
        end_user_session_id="s", http_method="POST", endpoint="/v1/proxy/mcp",
        success=True, http_status_code=200, timestamp=at, created_at=at,
        resource_group_id=system, root_task_id=root,
    )
    v.update(over)
    return ProxyLog(**v)


def _priced(at, root, system, kind, target, item, price, **over):
    if kind == "skill":
        over.setdefault("skill_id", target)
    return _row(at, root, system, server_id=target, mcp_capability_name=item, priced_kind=kind,
                tool_cost_usd=D(str(price)),
                **{"tool_list_currency": "USD", "tool_list_price": D(str(price)), "tool_fx_rate": D(1), **over})


def _model(at, root, system, cost, **over):
    return _row(at, root, system, proxy_type="llm", llm_provider="openai", llm_model_used="gpt-5.2",
                llm_estimated_cost_usd=cost, llm_total_tokens=100, **over)


def period(day: date):
    """One run of the root system that delegates to the fraud system."""
    root = f"root-{day.isoformat()}"
    m = 0

    def t():
        nonlocal m
        m += 1
        return _at(day, 10, m)

    return root, [
        _model(t(), root, ROOT, 0.012),
        _model(t(), root, ROOT, 0.004, http_status_code=502, success=False),
        _priced(t(), root, ROOT, "tool", "mcp-bureau", "bureau_get_report", 0.1),
        _priced(t(), root, ROOT, "tool", "mcp-bureau", "bureau_get_report", 0.1,
                http_status_code=500, success=False),                          # a 500: charged
        _priced(t(), root, ROOT, "tool", "mcp-bureau", "bureau_get_report", 0.1,
                http_status_code=None, success=False),                         # timeout after dispatch
        _priced(t(), root, ROOT, "resource", "mcp-bureau", "bureau://reports/7", 0.05),
        _priced(t(), root, ROOT, "prompt", "mcp-bureau", "adverse_media_summary", 0.02),
        _priced(t(), root, ROOT, "skill", "skill-sanctions", "sanctions_lookup", 0.15),
        _priced(t(), root, ROOT, "a2a_task", "card-fraud", "fraud_screen", 1.2),
        _priced(t(), root, ROOT, "tool", "mcp-bureau", "bureau_verify_identity", 0),  # declared free
        _row(t(), root, ROOT, server_id="mcp-bureau", mcp_capability_name="bureau_lookup",
             priced_kind="tool", tool_unpriced=True),                          # unpriced
        _row(t(), root, ROOT, server_id="mcp-bureau", mcp_capability_name="bureau_get_report",
             priced_kind="tool", tool_charge_waived=True, success=False,      # waived
             tool_list_currency="USD", tool_list_price=D("0.1"), tool_fx_rate=D(1)),
        _row(t(), root, ROOT, server_id="mcp-bureau", mcp_capability_name="bureau_get_report",
             http_status_code=429, success=False),                             # refused
        # The delegate's own calls, on its own segment.
        _model(t(), root, DELEGATE, 0.03),
        _priced(t(), root, DELEGATE, "tool", "mcp-bureau", "bureau_get_report", 0.1),
        _priced(t(), root, DELEGATE, "tool", "mcp-bureau", "bureau_get_report", 0.1,
                http_status_code=503, success=False),
    ]


def ledger(rows):
    """The run ledger's parts: per (run, system), the model cost and the
    declared prices of its dispatched rows, every answer included."""
    parts = defaultdict(lambda: {"model": D(0), "tool": D(0), "unpriced": 0})
    for r in rows:
        part = parts[(r.root_task_id, r.resource_group_id)]
        if r.llm_estimated_cost_usd is not None:
            part["model"] += D(str(r.llm_estimated_cost_usd))
        if r.tool_cost_usd is not None:
            part["tool"] += D(str(r.tool_cost_usd))
        if r.tool_unpriced:
            part["unpriced"] += 1
    return parts


def _seed_ledger(s, root, rows, started):
    run_id = f"run-{uuid.uuid4().hex[:12]}"
    parts = ledger(rows)
    total = sum((p["model"] + p["tool"] for p in parts.values()), D(0))
    s.add(AISystemRun(
        id=run_id, tenant_id=TENANT, root_task_id=root, ai_system_id=ROOT, started_at=started,
        terminal_state="completed", finalized_by="terminal", total_cost_usd=total,
        tool_cost_usd=sum((p["tool"] for p in parts.values()), D(0)),
        unpriced_tool_call_count=sum(p["unpriced"] for p in parts.values()),
    ))
    s.flush()
    for (task, system), p in parts.items():
        s.add(AISystemRunSegment(
            id=f"seg-{uuid.uuid4().hex[:12]}", run_id=run_id, tenant_id=TENANT, root_task_id=task,
            root_system_id=ROOT, segment_system_id=system, first_action_at=started,
            last_action_at=started, outcome="answered", cost_usd=p["model"] + p["tool"],
            tool_cost_usd=p["tool"], unpriced_tool_call_count=p["unpriced"],
        ))


@pytest.fixture()
def db():
    for url in throwaway_pg_database("pc_p6k_a_cost_ledger"):
        harness = build_admin_harness([], logger_name="test-cost-ledger", database_url=url)

        def seed(s):
            if s.get(Tenant, TENANT) is None:
                s.add(Tenant(id=TENANT, name=TENANT))
            for gid in (ROOT, DELEGATE):
                s.add(ResourceGroup(id=gid, tenant_id=TENANT, name=gid, group_type="ai_system",
                                    hierarchy_level=0, hierarchy_path=f"/{gid}", is_active=True))
            s.add(MCPServer(id="mcp-bureau", tenant_id=TENANT, name="Bureau", base_url="http://b",
                            mcp_endpoint_path="/mcp", auth_type="none"))
            s.flush()
            for day in (OLD, TODAY):
                root, rows = period(day)
                s.add_all(rows)
                s.flush()
                _seed_ledger(s, root, rows, _at(day, 10))

        harness.seed(seed)
        session = harness.Factory()
        try:
            yield session
        finally:
            session.close()
            harness.close()


def _segments(db, system, day):
    root = f"root-{day.isoformat()}"
    segs = db.query(AISystemRunSegment).filter(
        AISystemRunSegment.segment_system_id == system, AISystemRunSegment.root_task_id == root,
    ).all()
    tool = sum((D(str(s.tool_cost_usd)) for s in segs), D(0))
    model = sum((D(str(s.cost_usd)) - D(str(s.tool_cost_usd)) for s in segs), D(0))
    return model, tool


def _day_window(day):
    start = cost_rollup.day_start(day)
    return start, (NOW if day == TODAY else start + timedelta(days=1))


def _views(db, system, day):
    start, end = _day_window(day)
    svc = CostMetricsService()
    split = svc.breakdown(db, tenant_id=TENANT, period_hours=0, start=start, end=end,
                         group_id=system, plane="governed")["by_resource_type"]
    focus = sum(
        D(str(r["BilledCost"]))
        for r in svc.focus_rows(db, tenant_id=TENANT, period_hours=0, start=start, end=end,
                                group_id=system, plane="governed")
    )
    return D(str(split["model"]["cost"])), D(str(split["tool"]["cost"])), focus


def _assert_agree(db, day):
    for system in (ROOT, DELEGATE):
        ledger_model, ledger_tool = _segments(db, system, day)
        view_model, view_tool, focus = _views(db, system, day)
        q = Decimal("0.00000001")
        assert view_tool.quantize(q) == ledger_tool.quantize(q), (system, day, "tool")
        assert view_model.quantize(q) == ledger_model.quantize(q), (system, day, "model")
        assert focus.quantize(q) == (ledger_model + ledger_tool).quantize(q), (system, day, "focus")


def test_the_open_day_read_from_the_audit_log_equals_the_ledger(db):
    assert not cost_rollup.is_closed(db, TENANT, TODAY)
    _assert_agree(db, TODAY)


def test_the_closed_day_read_from_the_roll_up_equals_the_ledger(db):
    cost_rollup.close_day(db, TENANT, OLD)
    db.commit()
    # The day's audit rows are pruned: only the roll-up can answer now.
    start, end = _day_window(OLD)
    db.query(ProxyLog).filter(ProxyLog.timestamp >= start, ProxyLog.timestamp < end).delete()
    db.commit()
    _assert_agree(db, OLD)


def test_the_closed_and_open_days_together_equal_the_whole_ledger(db):
    cost_rollup.close_day(db, TENANT, OLD)
    db.commit()
    svc = CostMetricsService()
    start = cost_rollup.day_start(OLD)
    split = svc.breakdown(db, tenant_id=TENANT, period_hours=0, start=start, end=NOW,
                          plane="governed")["by_resource_type"]
    runs = db.query(AISystemRun).filter(AISystemRun.tenant_id == TENANT).all()
    q = Decimal("0.00000001")
    assert D(str(split["tool"]["cost"])).quantize(q) == sum(
        (D(str(r.tool_cost_usd)) for r in runs), D(0)).quantize(q)
    assert (D(str(split["tool"]["cost"])) + D(str(split["model"]["cost"]))).quantize(q) == sum(
        (D(str(r.total_cost_usd)) for r in runs), D(0)).quantize(q)
    # Failed calls are counted, and the unpriced one is reported.
    assert split["tool"]["failed"] == 2 * 4 and split["tool"]["unpriced"] == 2
