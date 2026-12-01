# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
`GET /v1/admin/ai-systems/runs/live`: the runs in flight, for the console's
Live runs view (Mission Control and an AI System's Runs tab), where an
operator finds the run to stop.

A run in flight has no ledger row yet, so each item is read from the run's
steps with the rules the ledger uses when it finalizes: the AI System is the
nearest one at or above the run's first group, and the credential level is
the lowest over the steps (`app.services.run_credentials`, the core's
`CredentialRollup`). Each item carries the run detail's field names, the
credential level and attribution among them.

The credential cases mirror the core's own tests of `CredentialRollup`.
"""

from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone

import pytest

from app.services.run_credentials import credential_rollup

# --------------------------------------------------------------------- #
# The credential rollup (the core's cases)
# --------------------------------------------------------------------- #


def test_a_run_of_key_and_workload_steps_is_mixed_at_its_lowest_level():
    r = credential_rollup([
        ("workload_token", "workload", "token:idp-1:spiffe://a"),
        ("api_key", "key", "api_key:k-1"),
        ("workload_token", "workload", "token:idp-1:spiffe://a"),
    ])
    assert r.assurance_min == "key"
    assert r.mixed is True
    assert r.refs == ["token:idp-1:spiffe://a", "api_key:k-1"]


def test_sessions_and_the_platform_do_not_lower_a_run():
    r = credential_rollup([
        ("workload_token", "workload", "token:i:s"),
        ("human_session", None, "session:admin:1"),
        ("platform_service", None, "gateway_token"),
    ])
    assert r.assurance_min == "workload" and r.mixed is True


def test_one_credential_many_steps_is_not_mixed():
    r = credential_rollup([("api_key", "key", "api_key:k"), ("api_key", "key", "api_key:k")])
    assert r.assurance_min == "key" and r.mixed is False


def test_an_anonymous_step_leaves_the_run_without_a_level():
    r = credential_rollup([("workload_token", "workload", "token:i:s"), ("anonymous", None, None)])
    assert r.assurance_min is None
    assert r.mixed is True, "no reference is one more value"
    assert r.refs == ["token:i:s"]


def test_only_sessions_have_no_level():
    assert credential_rollup([("human_session", None, "session:portal:9")]).assurance_min is None


def test_no_stated_credential_is_unknown():
    r = credential_rollup([(None, None, None)])
    assert (r.assurance_min, r.mixed, r.refs) == (None, None, None)


def test_an_unreadable_ladder_level_counts_as_the_lowest():
    assert credential_rollup([("x509_svid", "garbled", "x509:a"), ("workload_token", "workload_pop", "t")]).assurance_min == "key"


def test_at_most_eight_references():
    r = credential_rollup([("api_key", "key", f"api_key:k{i}") for i in range(12)])
    assert len(r.refs) == 8 and r.refs[0] == "api_key:k0"


# --------------------------------------------------------------------- #
# The route, on Postgres (its SQL is Postgres-only)
# --------------------------------------------------------------------- #

pg = pytest.mark.skipif(
    os.environ.get("BRUTOR_PG_TESTS") != "1",
    reason="the live-run query is Postgres SQL: needs Postgres (BRUTOR_PG_TESTS=1)",
)


@pytest.fixture()
def pg_url():
    from tests.admin_endpoint_harness import throwaway_pg_database

    yield from throwaway_pg_database("live_runs")


@pytest.fixture()
def h(pg_url):
    from app.api.v1.endpoints.admin.run_interventions import create_run_interventions_router
    from app.core.logging_system import BrutorLogger
    from tests.admin_endpoint_harness import build_admin_harness

    harness = build_admin_harness([create_run_interventions_router(BrutorLogger("t"))], database_url=pg_url)
    yield harness
    harness.close()


def _now():
    return datetime.now(timezone.utc)


def _step(s, n, root, group, *, kind="api_key", level="key", ref="api_key:k-1", ago=60, ok=True,
          proxy_type="llm", tokens=10, cost=0.01, **extra):
    from app.database.models.proxy_log import ProxyLog

    s.add(ProxyLog(
        id=f"plog-{root}-{n}", tenant_id="t1", proxy_type=proxy_type, timestamp=_now() - timedelta(seconds=ago),
        root_task_id=root, resource_group_id=group, endpoint="/v1/proxy/llm", success=ok,
        end_user_session_id="sess", http_method="POST", credential_kind=kind, credential_assurance=level,
        credential_ref=ref, llm_total_tokens=tokens, llm_estimated_cost_usd=cost, **extra,
    ))


def _groups(s):
    from app.database.models.resource_group import GroupType, ResourceGroup

    def g(gid, name, gtype, parent=None):
        s.add(ResourceGroup(id=gid, tenant_id="t1", name=name, display_name=name.title(), hierarchy_level=0,
                            inherit_resources=True, is_active=True, is_system=False, group_type=gtype,
                            parent_group_id=parent))
        s.flush()

    g("rg-claims", "claims", GroupType.AI_SYSTEM)
    g("rg-claims-team", "claims-team", GroupType.CUSTOM, "rg-claims")
    g("rg-loans", "loans", GroupType.AI_SYSTEM)
    g("rg-loans-inner", "loans-inner", GroupType.AI_SYSTEM, "rg-loans")


def _seed(h):
    from app.database.models.ai_system_run import AISystemRun
    from app.database.models.run_intervention import RunIntervention

    def fn(s):
        _groups(s)
        # A run in a team below the Claims system, by a workload and a key.
        _step(s, 1, "task-live", "rg-claims-team", kind="workload_token", level="workload",
              ref="token:idp:spiffe://claims", ago=300, subject_id="u-42", subject_kind="end_user",
              client_label="claims-bot", agent_impl_name="claims-agent", agent_impl_version="1.4.0",
              actor_agent_id="agent-claims")
        _step(s, 2, "task-live", "rg-claims-team", kind="api_key", level="bound_key", ref="api_key:k-9",
              ago=120, proxy_type="mcp", ok=False)
        _step(s, 3, "task-live", "rg-claims-team", kind="workload_token", level="workload",
              ref="token:idp:spiffe://claims", ago=30)
        # A run directly in the nested Loans system: its own AI System.
        _step(s, 1, "task-inner", "rg-loans-inner", ago=50)
        # A run that finalized after its last step: not live.
        _step(s, 1, "task-done", "rg-claims", ago=400)
        # A run that went quiet before the window: not live.
        _step(s, 1, "task-old", "rg-claims", ago=4000)
        # A run with an abort in force.
        _step(s, 1, "task-stopping", "rg-claims", ago=10)
        s.flush()
        s.add(AISystemRun(id="run-done", tenant_id="t1", root_task_id="task-done", ai_system_id="rg-claims",
                          started_at=_now() - timedelta(seconds=500), ended_at=_now() - timedelta(seconds=200),
                          terminal_state="completed", finalized_by="terminal"))
        s.add(RunIntervention(id="ri-1", tenant_id="t1", root_task_id="task-stopping", action="abort",
                              reason="looping", status="requested", requested_at=_now()))

    h.seed(fn)


LIVE = "/v1/admin/ai-systems/runs/live"


@pg
def test_live_runs_carry_the_run_detail_fields_and_the_credential_level(h):
    _seed(h)
    r = h.client.get(LIVE, headers=h.headers("t1"))
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["window_seconds"] == 1800
    runs = {x["root_task_id"]: x for x in body["runs"]}
    assert set(runs) == {"task-live", "task-inner", "task-stopping"}
    live = runs["task-live"]
    assert live["ai_system_id"] == "rg-claims" and live["ai_system_name"] == "Claims"
    assert live["resource_group_id"] == "rg-claims-team"
    assert live["step_count"] == 3
    assert live["llm_call_count"] == 2 and live["tool_call_count"] == 1
    assert live["error_count"] == 1
    assert live["total_tokens"] == 30
    assert live["total_cost_usd"] == pytest.approx(0.03)
    assert live["subject_id"] == "u-42" and live["subject_kind"] == "end_user"
    assert live["client_label"] == "claims-bot"
    assert (live["agent_impl_name"], live["agent_impl_version"]) == ("claims-agent", "1.4.0")
    assert live["agent_id"] == "agent-claims"
    assert live["started_at"] < live["last_step_at"]
    # The weakest credential of the run, as its finalized row will say.
    assert live["credential_assurance_min"] == "bound_key"
    assert live["credential_attribution"] == "network"
    assert live["credential_mixed"] is True
    assert live["credential_refs"] == ["token:idp:spiffe://claims", "api_key:k-9"]
    assert live["intervention"] is None
    assert runs["task-inner"]["ai_system_id"] == "rg-loans-inner"
    assert runs["task-stopping"]["intervention"]["status"] == "requested"
    assert runs["task-stopping"]["intervention"]["reason"] == "looping"
    # Newest step first.
    assert [x["root_task_id"] for x in body["runs"]] == ["task-stopping", "task-live", "task-inner"]


@pg
def test_live_runs_of_one_ai_system(h):
    _seed(h)
    r = h.client.get(f"{LIVE}?ai_system_id=rg-claims", headers=h.headers("t1"))
    assert r.status_code == 200, r.text
    assert sorted(x["root_task_id"] for x in r.json()["runs"]) == ["task-live", "task-stopping"]
    r = h.client.get(f"{LIVE}?ai_system_id=rg-loans", headers=h.headers("t1"))
    assert r.json()["runs"] == [], "a nested AI System's runs are its own"


@pg
def test_the_window_widens_to_quiet_runs(h):
    _seed(h)
    r = h.client.get(f"{LIVE}?window_seconds=7200", headers=h.headers("t1"))
    assert "task-old" in {x["root_task_id"] for x in r.json()["runs"]}


@pg
def test_another_tenants_runs_are_not_listed(h):
    _seed(h)
    r = h.client.get(LIVE, headers=h.headers("t2"))
    assert r.status_code == 200 and r.json()["runs"] == []


@pg
def test_reading_live_runs_needs_the_run_read_permission(h):
    from app.core.admin_user.permissions import Permission

    _seed(h)
    allowed = h.limited_headers("t1", [Permission.RESOURCE_GROUP_READ])
    assert h.client.get(LIVE, headers=allowed).status_code == 200
    refused = h.limited_headers("t1", [Permission.AI_MODEL_READ])
    assert h.client.get(LIVE, headers=refused).status_code == 403


def test_the_route_declares_its_response_model():
    from app.api.v1.endpoints.admin.run_interventions import LiveRunsResponse, create_run_interventions_router
    from app.core.logging_system import BrutorLogger

    route = next(r for r in create_run_interventions_router(BrutorLogger("t")).routes if r.path.endswith("/runs/live"))
    assert route.response_model is LiveRunsResponse
    fields = set(LiveRunsResponse.model_fields["runs"].annotation.__args__[0].model_fields)
    assert {"credential_assurance_min", "credential_mixed", "credential_refs", "ai_system_name"} <= fields


@pg
def test_every_live_run_is_reachable_page_by_page(h):
    _seed(h)

    def more(s):
        # Two more runs whose last steps share one instant: the order's last
        # column (the run id) breaks the tie, so no page repeats or skips one.
        from app.database.models.proxy_log import ProxyLog

        for root in ("task-tie-b", "task-tie-a"):
            _step(s, 1, root, "rg-claims", ago=200)
        s.flush()
        at = _now() - timedelta(seconds=200)
        for row in s.query(ProxyLog).filter(ProxyLog.root_task_id.in_(["task-tie-a", "task-tie-b"])):
            row.timestamp = at

    h.seed(more)
    seen, offset = [], 0
    while True:
        r = h.client.get(f"{LIVE}?limit=2&offset={offset}", headers=h.headers("t1"))
        assert r.status_code == 200, r.text
        body = r.json()
        assert (body["total"], body["limit"], body["offset"]) == (5, 2, offset)
        seen.extend(x["root_task_id"] for x in body["runs"])
        offset += 2
        if offset >= body["total"]:
            break
    assert seen == ["task-stopping", "task-live", "task-inner", "task-tie-a", "task-tie-b"]

    past = h.client.get(f"{LIVE}?limit=2&offset=10", headers=h.headers("t1")).json()
    assert past["runs"] == [] and past["total"] == 5, "a page past the end still says how many there are"
    one = h.client.get(f"{LIVE}?ai_system_id=rg-claims&limit=1", headers=h.headers("t1")).json()
    assert one["total"] == 4 and len(one["runs"]) == 1, "the total counts the filtered runs"


def test_the_live_run_page_bounds():
    from app.api.v1.endpoints.admin.run_interventions import LiveRunsResponse, create_run_interventions_router
    from app.core.logging_system import BrutorLogger

    assert {"runs", "total", "limit", "offset", "window_seconds"} <= set(LiveRunsResponse.model_fields)
    route = next(r for r in create_run_interventions_router(BrutorLogger("t")).routes if r.path.endswith("/runs/live"))
    names = {p.name for p in route.dependant.query_params}
    assert {"limit", "offset"} <= names
