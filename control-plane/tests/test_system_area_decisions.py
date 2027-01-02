# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Whose each answer of the System area is, decided route by route.

An installation serves its tenants and runs databases, schedulers and gateway
replicas that none of them owns. `DECIDED` says of every route under
`/v1/admin/system` what a tenant's administrator gets where somebody else
operates the installation (`is_installation_operator`):

* `INSTALLATION`: nothing, 403.
* `MIXED`: the tenant's own part. What is of the installation is left out,
  and what stays names no replica, no setting and no service of it.
* `TENANT`: the whole answer, which is the tenant's.

**A new route fails here until somebody has decided it.** In an installation
without a system administrator the tenant's administrator is the operator and
gets everything, as before.
"""

from __future__ import annotations

from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient

from app.api.v1.endpoints.admin import system_logs_ws, system_ops
from app.core.admin_user.dependencies import require_installation_operator
from app.core.logging_system import BrutorLogger
from app.database.models.llm_model import LLModel
from app.database.models.llm_provider import LlmProvider
from app.database.models.system_operation_log import SystemOperationLog
from app.database.models.usage_log_dead_letter import UsageLogDeadLetter
from app.services.system_ops import caches, overview, replica_ack
from app.services.system_ops.notify import SystemAckPayload
from tests import app_factory
from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database
from tests.app_factory import create_app
from tests.principal_matrix import community_principals

SYSTEM = "/v1/admin/system"
INSTALLATION, MIXED, TENANT = "installation", "mixed", "tenant"

DECIDED = {
    "GET /overview": (MIXED, "its models, servers, cards and maintenance; not our database, Redis, vector store and skill runner"),
    "GET /counters": (TENANT, "its groups' and users' counters"),
    "POST /counters/reset": (MIXED, "its counter; which replicas carried it out only by number"),
    "POST /counters/release-cooldown": (MIXED, "as the reset"),
    "GET /caches": (MIXED, "its semantic cache and its flushes; the other layers are counted for every tenant together"),
    "POST /caches/flush": (TENANT, "its own entries"),
    "GET /audit": (MIXED, "what was done for it; not what was done to the installation"),
    "GET /audit/facets": (MIXED, "as the list"),
    "GET /audit/export": (MIXED, "as the list"),
    "GET /connections": (INSTALLATION, "the pools of the Control Plane"),
    "POST /connections/recycle": (INSTALLATION, "the pools of the Control Plane and the gateways"),
    "GET /tasks": (INSTALLATION, "the schedulers, which run once for every tenant"),
    "POST /tasks/trigger": (INSTALLATION, "as the list"),
    "POST /tasks/pause": (INSTALLATION, "as the list"),
    "POST /tasks/resume": (INSTALLATION, "as the list"),
    "GET /sessions": (MIXED, "its sessions and keys; not the platform's own key"),
    "POST /sessions/revoke": (MIXED, "as the list"),
    "GET /logs/levels": (INSTALLATION, "the loggers of the process"),
    "POST /logs/levels": (INSTALLATION, "the loggers of the process"),
    "POST /logs/tail/ticket": (INSTALLATION, "the log of the process has every tenant's lines"),
    "WEBSOCKET /logs/tail": (INSTALLATION, "asks for the operator itself: `test_a_ticket_opens_no_log_for_a_tenant_administrator`"),
    "GET /maintenance": (TENANT, "its own maintenance mode"),
    "PATCH /maintenance": (TENANT, "its own maintenance mode"),
    "POST /maintenance/restart-rolling": (INSTALLATION, "a restart of the installation"),
    "POST /maintenance/db-vacuum": (INSTALLATION, "a table that holds every tenant's rows"),
    "GET /usage-dead-letters": (MIXED, "its records; not those of no known tenant"),
    "GET /usage-dead-letters/{dead_letter_id}": (MIXED, "as the list"),
    "POST /usage-dead-letters/{dead_letter_id}/reinsert": (MIXED, "as the list"),
}

enterprise_only = pytest.mark.skipif(
    app_factory.edition_under_test() != app_factory.ENTERPRISE, reason="an installation without a system administrator")


def _served(routes, prefix=""):
    """(what it is asked by, its path, the route) for every route of an application: also the WebSockets, which
    `admin_route_walk.every_route` leaves out."""
    for route in routes:
        included = getattr(route, "original_router", None)
        if included is not None:
            yield from _served(included.routes, prefix + route.include_context.prefix)
        elif hasattr(route, "dependant"):
            for method in (getattr(route, "methods", None) or {"WEBSOCKET"}) - {"HEAD", "OPTIONS"}:
                yield method, prefix + route.path, route


def _asks_the_operator(dependant) -> bool:
    return any(d.call is require_installation_operator or _asks_the_operator(d) for d in dependant.dependencies)


@pytest.fixture(scope="module")
def routes():
    found = {}
    for method, path, route in _served(create_app().routes):
        if path == SYSTEM or path.startswith(f"{SYSTEM}/"):
            found[f"{method} {path[len(SYSTEM):]}"] = route
    assert len(found) > 20
    return found


def test_every_route_of_the_system_area_is_decided(routes):
    assert sorted(routes) == sorted(DECIDED)


def test_the_routes_of_the_installation_ask_for_its_operator_and_no_other_does(routes):
    asking = {name for name, route in routes.items() if _asks_the_operator(route.dependant)}
    decided = {name for name, (whose, _why) in DECIDED.items() if whose == INSTALLATION and not name.startswith("WEBSOCKET")}
    # They ask with a sentence of their own (`test_scheduler_actions_http.py`), or by the dependency: either way it is this one.
    assert asking == decided


# --- what a tenant's administrator is told --------------------------------------------------------

REPLICA = "gateway-7f9c-prod-eu"
OURS = ("postgres", "redis", "qdrant", "skill runner", "skill_runner", "brutor_", REPLICA, "every-tenant-hits")


@pytest.fixture()
def h(monkeypatch):
    now = datetime.now(timezone.utc)

    async def probe(db=None):
        return overview.dependency_card(kind="database", card_id="database", label="Postgres", status="down",
                                        detail="BRUTOR_X is not set", latency_ms=1, target_route=None)

    async def runner():
        return overview.dependency_card(kind="skill_runner", card_id="skill_runner", label="Skill runner", status="down",
                                        detail="BRUTOR_X is not set", latency_ms=None, target_route=None)

    async def no_card():
        return None

    async def collected():
        ASKED.append("caches")
        return caches_answer()

    def sent(channel, payload):
        return replica_ack.AckResult(
            correlation_id="c1", expected=[REPLICA, "gateway-2"],
            answers={REPLICA: SystemAckPayload(correlation_id="c1", action="counters_reset", instance_id=REPLICA, applied=False,
                                               shared={"outcome": "unreachable", "error": f"{REPLICA}:6379"},
                                               error=f"redis://{REPLICA}:6379 refused")})

    ASKED.clear()
    monkeypatch.setattr(overview, "_probe_database", probe)
    monkeypatch.setattr(overview, "_probe_redis", no_card)
    monkeypatch.setattr(overview, "_probe_skill_runner", runner)
    monkeypatch.setattr("app.services.system_ops.cache_stats_collector.collect_cache_stats", collected)
    monkeypatch.setattr(replica_ack, "collect_sync", sent)

    def seed(s):
        s.add(LlmProvider(id="prov-t1", tenant_id="t1", key="openai", display_name="OpenAI"))
        s.flush()
        s.add(LLModel(id="m-t1", tenant_id="t1", name="Model of t1", model_name="gpt", provider_id="prov-t1", enabled=True))
        for n, (action, payload) in enumerate((
            ("counter_reset", {"acknowledgement": sent(None, None).summary()}), ("pool_reconnect", {"kind": "postgres"}),
            ("db_vacuum", {"table": "usage_logs"}), ("log_level_change", {}), ("restart_rolling", {}), ("scheduler_pause", {}),
        )):
            s.add(SystemOperationLog(id=f"sol-{n}", tenant_id="t1", actor_admin_id="x", actor_type="system_admin", action=action,
                                     scope_kind="tenant", scope_id="t1", payload=payload, created_at=now))
        for name, tenant in (("of-t1", "t1"), ("of-nobody", None)):
            s.add(UsageLogDeadLetter(id=name, tenant_id=tenant, request_id=name, usage_row={}, error="e", attempts=1,
                                     first_failed_at=now, recorded_at=now))

    log = BrutorLogger("system-area-decisions")
    for url in throwaway_pg_database("system_area_decisions"):
        harness = build_admin_harness(
            [system_ops.create_system_ops_router(log), system_logs_ws.create_system_logs_ws_router(log)], database_url=url)
        harness.client = TestClient(harness.app, client=("127.0.0.1", 50000))
        harness.seed(seed)
        yield harness
        harness.close()


ASKED: list = []


def caches_answer():
    from app.services.system_ops.cache_stats_collector import CacheStatsAggregate, LayerAggregate

    layer = LayerAggregate()
    layer.hits, layer.misses, layer.entries = 4711, 1, 9
    return CacheStatsAggregate(layers={"policy": layer}, responding_replicas=1, replica_ids=[REPLICA], timed_out=False)


def tenants(h, method, path, **more):
    return h.client.request(method, SYSTEM + path, headers=h.headers("t1"), **more)


def operators(h, method, path, **more):
    """Asked by who operates the installation under test."""
    if app_factory.edition_under_test() == app_factory.ENTERPRISE:
        return h.client.request(method, SYSTEM + path, headers=h.sys_headers(), params={**more.pop("params", {}), "tenant_id": "t1"}, **more)
    return tenants(h, method, path, **more)


def names_nothing_of_ours(answer):
    said = answer.text.lower()
    assert [word for word in OURS if word in said] == [], answer.text


@enterprise_only
def test_the_overview_has_the_tenants_own_part_and_counts_only_that(h):
    answer = tenants(h, "GET", "/overview")
    assert answer.status_code == 200, answer.text
    body = answer.json()
    assert [card["kind"] for card in body["cards"]] == ["llm_upstream"]
    assert body["counters"] == {"healthy": 1, "degraded": 0, "down": 0, "unknown": 0, "disabled": 0}
    assert body["maintenance"]["mode"] == "off"
    names_nothing_of_ours(answer)


def test_the_operator_sees_the_whole_overview(h):
    body = operators(h, "GET", "/overview").json()
    assert [card["kind"] for card in body["cards"]] == ["database", "skill_runner", "llm_upstream"]
    assert (body["counters"]["down"], body["counters"]["healthy"]) == (2, 1)


@enterprise_only
def test_the_counts_of_every_tenant_together_are_not_shown_to_one(h):
    answer = tenants(h, "GET", "/caches")
    layers = {layer["layer"]: layer for layer in answer.json()["layers"]}
    assert set(layers) == {"semantic", "policy", "group", "tool", "response"}
    assert (layers["policy"]["hit_count"], layers["policy"]["item_count_approx"]) == (0, None)
    assert "whole installation" in layers["policy"]["detail"] and layers["semantic"]["detail"] is None
    # The gateways are not even asked.
    assert ASKED == []
    names_nothing_of_ours(answer)


def test_the_operator_sees_the_counts_of_every_layer(h):
    layers = {layer["layer"]: layer for layer in operators(h, "GET", "/caches").json()["layers"]}
    assert layers["policy"]["hit_count"] == 4711 and REPLICA in layers["policy"]["detail"]


ACTIONS = [("/counters/reset", {"scope": "tenant", "id": "t1"}),
           ("/counters/release-cooldown", {"scope": "tenant", "id": "t1"})]


@enterprise_only
@pytest.mark.parametrize("path,body", ACTIONS)
def test_an_action_says_how_many_replicas_did_it_and_not_which(h, path, body):
    answer = tenants(h, "POST", path, json=body)
    assert answer.status_code == 200, answer.text
    ack = answer.json()["acknowledgement"]
    assert (ack["outcome"], ack["replicas"], ack["acknowledged"], ack["applied"]) == ("not_applied", 2, 1, 0)
    assert (ack["missing"], ack["failed"]) == (["instance-1"], ["instance-2"])
    assert [one["error"] for one in ack["replica_answers"]] == [None, "not carried out"]
    names_nothing_of_ours(answer)


@pytest.mark.parametrize("path,body", ACTIONS)
def test_the_operator_is_told_which(h, path, body):
    ack = operators(h, "POST", path, json=body).json()["acknowledgement"]
    assert (ack["missing"], ack["failed"]) == (["gateway-2"], [REPLICA])


@enterprise_only
def test_the_audit_of_a_tenant_has_nothing_that_was_done_to_the_installation(h):
    listed = tenants(h, "GET", "/audit")
    assert ([row["action"] for row in listed.json()["items"]], listed.json()["total"]) == (["counter_reset"], 1)
    assert listed.json()["items"][0]["payload"]["acknowledgement"]["replicas"] == 2
    facets = tenants(h, "GET", "/audit/facets")
    assert [one["value"] for one in facets.json()["facets"]["action"]] == ["counter_reset"]
    exported = tenants(h, "GET", "/audit/export")
    assert "counter_reset" in exported.text and "vacuum" not in exported.text
    for answer in (listed, facets, exported):
        names_nothing_of_ours(answer)


def found(ask, h, q):
    """How many rows each way into the audit has for a search: the list, its facets and its export."""
    listed = ask(h, "GET", "/audit", params={"q": q}).json()["total"]
    actions = ask(h, "GET", "/audit/facets", params={"q": q}).json()["facets"]["action"]
    exported = [line for line in ask(h, "GET", "/audit/export", params={"q": q}).text.splitlines() if line.startswith("sol-")]
    return listed, sum(one["count"] for one in actions), len(exported)


@enterprise_only
@pytest.mark.parametrize("guess", [REPLICA, "gateway-2", "6379 refused"])
def test_a_search_does_not_confirm_what_the_answer_leaves_out(h, guess):
    assert found(operators, h, guess) == (1, 1, 1)
    assert found(tenants, h, guess) == (0, 0, 0)


@enterprise_only
@pytest.mark.parametrize("said", ["not_applied", "acknowledged", "t1"])
def test_a_search_finds_what_the_answer_says(h, said):
    assert found(tenants, h, said) == (1, 1, 1)


@enterprise_only
@pytest.mark.parametrize("payload", [None, [], 7, {"acknowledgement": ["needle"]}, {"acknowledgement": "needle"}, {"x": "needle"}])
def test_a_search_reads_a_payload_of_any_shape(h, payload):
    h.seed(lambda s: s.add(SystemOperationLog(id="sol-odd", tenant_id="t1", actor_admin_id="x", actor_type="tenant_admin", action="cache_flush",
                                              scope_kind="tenant", scope_id="t1", payload=payload, created_at=datetime.now(timezone.utc))))
    assert found(tenants, h, "needle") == found(operators, h, "needle") == ((1,) * 3 if "needle" in str(payload) else (0,) * 3)


def test_the_operator_reads_the_whole_audit(h):
    listed = operators(h, "GET", "/audit")
    assert listed.json()["total"] == 6 and REPLICA in listed.text
    assert len(operators(h, "GET", "/audit/facets").json()["facets"]["action"]) == 6
    assert "db_vacuum" in operators(h, "GET", "/audit/export").text


@enterprise_only
def test_records_of_no_tenant_are_the_operators(h):
    assert tenants(h, "GET", "/usage-dead-letters?unattributed=true").status_code == 403
    assert tenants(h, "GET", "/usage-dead-letters/of-nobody").status_code == 404
    assert tenants(h, "GET", "/usage-dead-letters/of-t1").status_code == 200
    assert operators(h, "GET", "/usage-dead-letters/of-nobody").status_code == 200


def test_where_nobody_else_operates_the_installation_the_tenant_gets_everything(h):
    """The question is whether a system administrator exists, not which edition runs."""
    with community_principals():
        for path in ("/connections", "/tasks"):
            assert tenants(h, "GET", path).status_code == 200, path
        assert "Postgres" in tenants(h, "GET", "/overview").text
        assert REPLICA in tenants(h, "GET", "/caches").text
        assert tenants(h, "GET", "/audit").json()["total"] == 6
