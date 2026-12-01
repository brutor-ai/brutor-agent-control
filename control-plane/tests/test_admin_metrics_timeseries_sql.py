# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The metrics time series run static SQL: every value the caller chooses (the
bucket width, the server, the plane) is a bound parameter, never text in
the statement (CodeQL py/sql-injection, public alerts 34 to 36: the bucket
width was formatted into `interval '... minutes'`; it was a bounded
integer, so this was never exploitable, and now no value can be).

The bucketing, the server filter and the plane filter run on Postgres
(`date_bin`, `make_interval`) with BRUTOR_PG_TESTS=1.
"""

from __future__ import annotations

import ast
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database
from tests.edition_compositions import pg_enabled

METRICS = Path(__file__).resolve().parent.parent / "app/api/v1/endpoints/admin/metrics.py"


def test_no_sql_text_is_formatted():
    """`text()` in the metrics routes takes constant SQL only: no f-string,
    no `%` or `.format()` on the statement."""
    tree = ast.parse(METRICS.read_text())
    formatted = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and getattr(node.func, "id", None) == "text" and node.args:
            arg = node.args[0]
            if isinstance(arg, ast.JoinedStr) or (
                isinstance(arg, ast.BinOp) and isinstance(arg.op, ast.Mod)
            ) or (isinstance(arg, ast.Call) and getattr(arg.func, "attr", None) == "format"):
                formatted.append(node.lineno)
    assert not formatted, f"metrics.py formats SQL text at lines {formatted}"


_PG_ONLY = pytest.mark.skipif(
    not pg_enabled(), reason="raw PostgreSQL SQL (date_bin): runs on Postgres with BRUTOR_PG_TESTS=1"
)

ORIGIN = datetime(2026, 11, 2, 10, 0, tzinfo=timezone.utc)
#: (minutes after ORIGIN, server, source, success, duration)
ROWS = [
    (0, "s1", "gateway", True, 100.0),
    (20, "s1", "observed", False, 200.0),
    (40, "s2", "gateway", True, 300.0),
    (70, "s1", "gateway", False, 400.0),
]


@pytest.fixture()
def h():
    from app.api.v1.endpoints.admin.metrics import create_proxy_metrics_admin_router
    from app.core.logging_system import BrutorLogger
    from app.database.models.proxy_metric import ProxyMetricEntry
    from app.services.proxy_metrics_service import UnifiedProxyMetricsService

    for url in throwaway_pg_database("final_s5_metrics"):
        log = BrutorLogger("test-metrics-sql")
        harness = build_admin_harness(
            [create_proxy_metrics_admin_router(UnifiedProxyMetricsService(log), log)],
            logger_name="test-metrics-sql",
            database_url=url,
        )

        def seed(s):
            for minutes, server, source, success, duration in ROWS:
                at = ORIGIN + timedelta(minutes=minutes)
                s.add(ProxyMetricEntry(
                    id=f"pm-{uuid.uuid4().hex[:12]}", tenant_id="t1",
                    timestamp=at, request_hour=at.hour, request_day_of_week=at.weekday(),
                    proxy_type="mcp", source=source,
                    request_id=uuid.uuid4().hex, end_user_type="api_key", http_method="POST",
                    server_id=server, total_duration_ms=duration, success=success,
                ))

        harness.seed(seed)
        yield harness
        harness.close()


def _get(h, path, **params):
    query = {"start": ORIGIN.isoformat(), "end": (ORIGIN + timedelta(hours=2)).isoformat(), **params}
    r = h.client.get(f"/v1/admin/metrics/timeseries/{path}", params=query, headers=h.headers("t1"))
    assert r.status_code == 200, r.text
    return r.json()["data"]


@_PG_ONLY
@pytest.mark.parametrize("minutes, totals", [(30, [2, 1, 1]), (60, [3, 1]), (5, [1, 1, 1, 1])])
def test_the_bucket_width_is_bound(h, minutes, totals):
    data = _get(h, "requests", interval_minutes=minutes)
    assert [point["totalRequests"] for point in data] == totals


@_PG_ONLY
def test_the_plane_filter_is_bound(h):
    data = _get(h, "requests", interval_minutes=60, plane="governed")
    assert [point["totalRequests"] for point in data] == [2, 1]
    errors = _get(h, "error-rate", interval_minutes=60, plane="observed")
    assert len(errors) == 1


@_PG_ONLY
def test_latency_and_error_rate_bucket_alike(h):
    latency = _get(h, "latency", interval_minutes=60)
    assert len(latency) == 2
    errors = _get(h, "error-rate", interval_minutes=60)
    assert len(errors) == 2


@_PG_ONLY
def test_the_server_filter_is_bound(h):
    from app.api.v1.endpoints.admin import metrics

    s = h.Factory()
    try:
        rows = metrics.timeseries_rows(
            s, metrics.REQUESTS_SELECT, tenant_id="t1", start_time=ORIGIN,
            end_time=ORIGIN + timedelta(hours=2), interval_minutes=60, server_id="s1", source=None,
        )
        assert [row.total_requests for row in rows] == [2, 1]
        rows = metrics.timeseries_rows(
            s, metrics.REQUESTS_SELECT, tenant_id="t1", start_time=ORIGIN,
            end_time=ORIGIN + timedelta(hours=2), interval_minutes=60, server_id="s1' OR '1'='1", source=None,
        )
        assert rows == []
    finally:
        s.close()
