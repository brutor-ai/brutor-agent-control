# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Mission Control's three rankings (AI models, MCP servers, agent cards) answer
the top TOP_RANKED rows of each, and beside each the number of rows it ranked
(`top_llm_models_total`, `top_mcp_servers_total`, `top_a2a_agents_total`).
Without the total a reader of eight rows cannot tell whether there were eight
or eighty, and the console's "Top 8 of N" caption could never show.

Read through `GET /v1/admin/metrics/performance` on real rows, so the shape
asserted is the one the console receives.
"""

import uuid
from datetime import datetime, timedelta, timezone

import pytest

from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database

from app.api.v1.endpoints.admin.metrics import create_proxy_metrics_admin_router
from app.core.logging_system import BrutorLogger
from app.database.models.proxy_log import ProxyLog
from app.database.models.proxy_metric import ProxyMetricEntry
from app.services import proxy_metrics_service
from app.services.proxy_metrics_service import UnifiedProxyMetricsService

RANKINGS = ("top_llm_models", "top_mcp_servers", "top_a2a_agents")

#: The console shows eight rows of each ranking (`TOP_ROWS_SHOWN` in TopEightNote.tsx).
TOP_RANKED = 8


@pytest.fixture()
def h():
    """SQLite, or a throwaway Postgres database with BRUTOR_PG_TESTS=1."""
    for url in throwaway_pg_database("top_totals"):
        log = BrutorLogger("test-top-totals")
        harness = build_admin_harness(
            [create_proxy_metrics_admin_router(UnifiedProxyMetricsService(log), log)],
            logger_name="test-top-totals",
            database_url=url,
        )
        yield harness
        harness.close()


def _seed(h, tenant, models, servers, cards):
    """`models` AI models, `servers` MCP servers and `cards` agent cards,
    the i-th of each called i + 1 times, so the ranking order is known."""
    now = datetime.now(timezone.utc) - timedelta(minutes=5)

    def metric(kind, sid, k):
        return ProxyMetricEntry(
            id=f"pm-{uuid.uuid4().hex[:12]}", tenant_id=tenant, timestamp=now, proxy_type=kind,
            server_id=sid, request_id=f"req-{sid}-{k}", end_user_type="api_key", http_method="POST",
            total_duration_ms=10.0, success=True, request_hour=now.hour, request_day_of_week=now.weekday(),
        )

    def fn(s):
        for i in range(models):
            for k in range(i + 1):
                s.add(metric("llm", f"{tenant}-model-{i}", k))
        for i in range(servers):
            for k in range(i + 1):
                s.add(metric("mcp", f"{tenant}-srv-{i}", k))
        for i in range(cards):
            for k in range(i + 1):
                s.add(ProxyLog(
                    id=f"plog-{uuid.uuid4().hex[:12]}", tenant_id=tenant, proxy_type="a2a",
                    server_id=f"{tenant}-card-{i}", end_user_session_id="sess", http_method="POST",
                    endpoint="/v1/proxy/a2a", success=True, duration_ms=10.0, timestamp=now, created_at=now,
                ))

    h.seed(fn)


def _metrics(h, tenant):
    r = h.client.get("/v1/admin/metrics/performance?period_hours=0", headers=h.headers(tenant))
    assert r.status_code == 200, r.text[:300]
    return r.json()["performance_metrics"]


def test_the_ranking_is_the_top_eight():
    assert getattr(proxy_metrics_service, "TOP_RANKED", None) == TOP_RANKED


def test_each_ranking_says_how_many_rows_it_ranked(h):
    _seed(h, "t1", models=11, servers=13, cards=9)
    pm = _metrics(h, "t1")
    assert [len(pm[k]) for k in RANKINGS] == [TOP_RANKED] * 3
    assert pm["top_llm_models_total"] == 11
    assert pm["top_mcp_servers_total"] == 13
    assert pm["top_a2a_agents_total"] == 9
    # The rows shown are the most-called ones, most called first.
    assert pm["top_llm_models"][0]["model_id"] == "t1-model-10"
    assert pm["top_mcp_servers"][0]["server_id"] == "t1-srv-12"
    assert pm["top_a2a_agents"][0]["card_id"] == "t1-card-8"
    assert pm["top_a2a_agents"][-1]["card_id"] == "t1-card-1"


def test_a_ranking_of_eight_or_fewer_is_whole_and_says_so(h):
    _seed(h, "t1", models=8, servers=3, cards=1)
    pm = _metrics(h, "t1")
    assert (len(pm["top_llm_models"]), pm["top_llm_models_total"]) == (8, 8)
    assert (len(pm["top_mcp_servers"]), pm["top_mcp_servers_total"]) == (3, 3)
    assert (len(pm["top_a2a_agents"]), pm["top_a2a_agents_total"]) == (1, 1)


def test_an_empty_tenant_ranks_nothing_and_counts_zero(h):
    _seed(h, "t1", models=10, servers=10, cards=10)
    pm = _metrics(h, "t2")
    for k in RANKINGS:
        assert pm[k] == [] and pm[f"{k}_total"] == 0, k


def test_the_totals_count_only_the_tenant_asked_about(h):
    _seed(h, "t1", models=2, servers=2, cards=2)
    _seed(h, "t2", models=12, servers=12, cards=12)
    pm = _metrics(h, "t1")
    assert [pm[f"{k}_total"] for k in RANKINGS] == [2, 2, 2]


def test_the_observed_plane_counts_no_agent_cards(h):
    _seed(h, "t1", models=1, servers=1, cards=9)
    r = h.client.get("/v1/admin/metrics/performance?period_hours=0&plane=observed", headers=h.headers("t1"))
    pm = r.json()["performance_metrics"]
    assert pm["top_a2a_agents"] == [] and pm["top_a2a_agents_total"] == 0
