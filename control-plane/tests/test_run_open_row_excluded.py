# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The opening of a run is not a call: no view that counts calls counts it.

`POST /v1/runs` (or an extension opening a run) writes one sealed
`proxy_logs` row, `proxy_type = 'run'`, `proxy_subtype = 'run_open'`. It is
the run's start in the timeline and the audit log, and no call, cost,
token, latency or step. Each view below is computed over one seeded
database without and then with such a row, and must give the same numbers.

A query added later that counts calls joins this list (`VIEWS`); every query
here keeps to calls through `app/services/governed_calls.py`.
"""

from __future__ import annotations

import asyncio
import os
import uuid
from datetime import datetime, timedelta, timezone

import pytest

from app.database.models.ai_system_run import AISystemRun
from app.database.models.proxy_log import ProxyLog
from app.database.models.resource_group import GroupType, ResourceGroup
from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database

ROOT = "01JRUNOPENROWEXCLUDED00000"
T = "t1"


def _now():
    return datetime.now(timezone.utc)


def _row(s, *, at, kind, **kw):
    s.add(ProxyLog(
        id=str(uuid.uuid4()), tenant_id=T, timestamp=at, proxy_type=kind, http_method="POST",
        endpoint="/x", http_status_code=kw.pop("status", 200), success=kw.pop("success", True),
        end_user_session_id="s", root_task_id=kw.pop("root", ROOT), resource_group_id=kw.pop("group", "sys"),
        actor_agent_id=kw.pop("agent", "a1"), credential_kind=kw.pop("credential_kind", "api_key"),
        credential_ref=kw.pop("credential_ref", "api_key:k1"), credential_assurance=kw.pop("assurance", "key"),
        gateway_user_id=kw.pop("user", "u1"), compliance_tags=kw.pop("tags", ["iso_42001", "sensitive_data_x"]),
        duration_ms=kw.pop("duration", 40.0), request_size_bytes=kw.pop("req", 100),
        response_size_bytes=kw.pop("resp", 200), **kw,
    ))


def _seed(h):
    t0 = _now() - timedelta(hours=1)

    def fn(s):
        s.add(ResourceGroup(id="sys", tenant_id=T, name="sys", hierarchy_level=0, inherit_resources=True,
                            is_active=True, is_system=False, group_type=GroupType.AI_SYSTEM, system_kind="agent",
                            lifecycle_stage="active"))
        s.flush()
        s.add(AISystemRun(id="run-1", tenant_id=T, root_task_id=ROOT, ai_system_id="sys", started_at=t0,
                          terminal_state="completed", finalized_by="explicit"))
        _row(s, at=t0 + timedelta(seconds=1), kind="mcp", mcp_capability_name="get_credit_report",
             server_id="ms-1", trace_continuity="minted", step_id="st-1")
        _row(s, at=t0 + timedelta(seconds=2), kind="llm", llm_model_used="m", llm_prompt_tokens=10,
             llm_completion_tokens=5, llm_total_tokens=15, llm_estimated_cost_usd=0.01,
             trace_continuity="handle", step_id="st-1")
        _row(s, at=t0 + timedelta(seconds=3), kind="mcp", mcp_capability_name="list_branches",
             server_id="ms-1", success=False, status=500, trace_continuity="handle", step_id="st-1")

    h.seed(fn)


def _open(h):
    """The opening of the run, before its first step: by the same caller,
    in the same system, with every column a call would be counted by."""
    def fn(s):
        _row(s, at=_now() - timedelta(hours=1), kind="run", proxy_subtype="run_open", status=201,
             trace_continuity="minted", duration=3.0, req=50, resp=400, source="gateway", step_id="st-1")
        # An opening that was refused (too many open runs).
        _row(s, at=_now() - timedelta(minutes=30), kind="run", proxy_subtype="run_cap_reached", status=429,
             success=False, root=str(uuid.uuid4()).replace("-", "")[:26].upper(), duration=1.0)

    h.seed(fn)


# ── The views ───────────────────────────────────────────────────────────


def _statistics(db):
    from app.core.logging_system import BrutorLogger
    from app.services.proxy_log_service import UnifiedProxyLogService

    out = asyncio.run(UnifiedProxyLogService(BrutorLogger("t")).get_statistics(
        db, T, _now() - timedelta(days=1), _now() + timedelta(minutes=1)))
    return {k: out[k] for k in ("total_requests", "successful_requests", "failed_requests",
                                "avg_duration_ms", "avg_request_size_bytes", "avg_response_size_bytes")
            if k in out} or out


def _user_activity(db):
    from app.core.logging_system import BrutorLogger
    from app.services.proxy_log_service import UnifiedProxyLogService

    out = asyncio.run(UnifiedProxyLogService(BrutorLogger("t")).get_user_activity(db, T, gateway_user_id="u1"))
    return out["total_requests"], out["successful_requests"], out["failed_requests"]


def _credential_mix(db):
    from app.services import identity_policy as ip

    window, params = ip.since_clause(db, "pl.timestamp", 7)
    return ip.credential_call_counts(db, window, {"tenant_id": T, "ai_system_id": "sys", **params})


def _identity_floor(db):
    from app.services import ai_system_lifecycle_gate as gate

    system = db.query(ResourceGroup).filter_by(id="sys").one()
    offending, total = gate._credentials_below(db, system, {"min_assurance": "workload", "allow_user_keys": True})
    return [(o["credential_ref"], o["calls"]) for o in offending], total


def _agent_activity(db):
    from app.services.agent_metrics_service import AgentMetricsService

    out = AgentMetricsService().activity(db, T)
    out.pop("recent_denied", None)
    return out


def _step_errors(db):
    from app.services.run_signals import RunSignalService

    out = RunSignalService().compute(db, T, ai_system_id="sys", period_hours=24).model_dump()
    return {k: v for k, v in out.items() if k not in ("window_start", "window_end", "generated_at")}


def _own_traffic(db):
    from app.services.ai_system_connection_status import own_traffic

    parts, totals = own_traffic(db, T, "sys", _now() - timedelta(days=1))
    return repr(sorted(parts.items(), key=repr)), repr(totals)


def _run_actions(db):
    from app.services.run_actions import project_run_actions

    run = db.query(AISystemRun).filter_by(id="run-1").one()
    return [(a["number"], a["proxy_type"], a["outcome"]) for a in project_run_actions(db, T, run)
            if a["proxy_type"] != "run"]


def _continuity(db):
    from app.services.run_continuity import continuity_counts

    return continuity_counts(db, T, ROOT)


def _traces(db):
    from app.core.logging_system import BrutorLogger
    from app.services.trace_service import TraceService

    svc = TraceService(BrutorLogger("t"))
    summaries, _ = svc.list_traces(db, tenant_id=T)
    [mine] = [s for s in summaries if s["root_task_id"] == ROOT]
    detail = svc.get_trace(db, tenant_id=T, root_task_id=ROOT)
    return mine["span_count"], mine["proxy_types"], detail["total_spans"], detail["proxy_types"]


def _factsheet_usage(db):
    from types import SimpleNamespace

    from app.services.factsheet_service import ASSET_KIND_AI_SYSTEM, FactsheetService

    svc = FactsheetService()
    log_filter, _ = svc._build_log_filter(db, T, SimpleNamespace(asset_kind=ASSET_KIND_AI_SYSTEM, ref_id="sys"))
    return svc._usage_section(db, T, log_filter, _now() - timedelta(days=1), _now() + timedelta(minutes=1))


def _replay_request(db):
    from app.services.ai_system_suite_builder import _recorded_request

    return _recorded_request(db, T, ROOT)


def _turns(db):
    from app.services.trajectory_search import consequences_of_trips, cost_by_step, turns_in_run

    return (repr(turns_in_run(db, tenant_id=T, root_task_id=ROOT)),
            repr(cost_by_step(db, tenant_id=T, root_task_id=ROOT)),
            repr(consequences_of_trips(db, tenant_id=T, root_task_id=ROOT)))


def _compliance_tags(db):
    from app.api.v1.endpoints.admin.compliance import _count_rows_by_tag

    return _count_rows_by_tag(db, T, "iso_42001", _now() - timedelta(days=1), _now() + timedelta(minutes=1))


def _live_runs(h):
    r = h.client.get("/v1/admin/ai-systems/runs/live", headers=h.headers(T))
    return [(x["root_task_id"], x["step_count"]) for x in r.json()["runs"] if x["root_task_id"] == ROOT]


#: Every view, and where it runs (SQL some of them use is Postgres's).
VIEWS = {
    "proxy log statistics": (_statistics, "any"),
    "a user's activity": (_user_activity, "any"),
    "the credential mix and the network-attributed share": (_credential_mix, "any"),
    "the identity floor of the lifecycle gate": (_identity_floor, "any"),
    "agent activity": (_agent_activity, "any"),
    "run signals (step errors, durations)": (_step_errors, "any"),
    "the Composition tab's per-connection traffic": (_own_traffic, "any"),
    "the run's actions and their numbers": (_run_actions, "any"),
    "the run detail's continuity counts": (_continuity, "any"),
    "trace summaries and detail": (_traces, "any"),
    "the factsheet's usage": (_factsheet_usage, "any"),
    "the request a replay suite records": (_replay_request, "any"),
    "trajectory turns, step cost and consequences": (_turns, "postgresql"),
    "compliance activity by tag": (_compliance_tags, "postgresql"),
}


@pytest.fixture(params=["sqlite", "postgres"])
def h(request):
    from app.api.v1.endpoints.admin.run_interventions import create_run_interventions_router
    from app.core.logging_system import BrutorLogger

    routers = [create_run_interventions_router(BrutorLogger("t"))]
    if request.param == "sqlite":
        harness = build_admin_harness(routers)
        harness.dialect = "sqlite"
        yield harness
        harness.close()
        return
    if os.environ.get("BRUTOR_PG_TESTS") != "1":
        pytest.skip("needs Postgres; set BRUTOR_PG_TESTS=1 (and BRUTOR_PG_TEST_URL for a non-default server)")
    database = throwaway_pg_database("p4_p_open_row")
    url = next(database)
    harness = build_admin_harness(routers, database_url=url)
    harness.dialect = "postgresql"
    try:
        yield harness
    finally:
        harness.close()
        next(database, None)


def _numbers(h):
    s = h.Factory()
    try:
        out = {name: fn(s) for name, (fn, where) in VIEWS.items() if where in ("any", h.dialect)}
    finally:
        s.close()
    if h.dialect == "postgresql":
        out["live runs"] = _live_runs(h)
    return out


def test_the_opening_of_a_run_changes_no_count(h):
    _seed(h)
    before = _numbers(h)
    _open(h)
    after = _numbers(h)
    changed = {name: (before[name], after[name]) for name in before if before[name] != after[name]}
    assert not changed, changed


def test_the_timeline_shows_the_opening_first_with_its_opener_and_no_number(h):
    from app.services.run_actions import project_run_actions

    _seed(h)
    _open(h)
    s = h.Factory()
    try:
        run = s.query(AISystemRun).filter_by(id="run-1").one()
        actions = project_run_actions(s, T, run)
    finally:
        s.close()
    first = actions[0]
    assert (first["proxy_type"], first["proxy_subtype"], first["opened_by"], first["number"]) == (
        "run", "run_open", "api", None)
    assert [a["number"] for a in actions[1:]] == ["1", "2", "3"]
    assert all(a.get("opened_by") is None for a in actions[1:])


def test_an_extension_is_named_as_the_opener():
    from app.services.run_actions import opened_by

    assert opened_by("gateway") == "api" and opened_by(None) == "api"
    assert opened_by("hooks") == "hooks"
