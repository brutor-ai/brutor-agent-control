# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
`GET /v1/admin/metrics/export` holds every metric of the window, in both
formats. It used to read the newest 10,000 and say nothing of the rest, and
its CSV read attributes the model does not have (every CSV export of a
window with a metric was a 500). It now streams every row, newest first, and
the JSON says the `count` it wrote. Another tenant's metrics are in neither.
SQLite, and Postgres with `BRUTOR_PG_TESTS=1`.
"""

from __future__ import annotations

import csv
import io
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import insert

ROWS = 10_001


@pytest.fixture(scope="module")
def h():
    from app.api.v1.endpoints.admin.metrics import create_proxy_metrics_admin_router
    from app.core.logging_system import BrutorLogger
    from app.database.models.proxy_metric import ProxyMetricEntry
    from app.services.proxy_metrics_service import UnifiedProxyMetricsService
    from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database

    now = datetime.now(timezone.utc)

    def row(i, tenant):
        return dict(
            id=f"m-{tenant}-{i:05d}", tenant_id=tenant, timestamp=now - timedelta(seconds=i), proxy_type="mcp",
            source="gateway", request_id=f"req-{i}", end_user_type="api_key", http_method="POST",
            total_duration_ms=10.0, success=True, http_status_code=200, server_id="srv-1",
            mcp_data={"method": "tools/call"}, request_hour=12, request_day_of_week=3,
        )

    for url in throwaway_pg_database("srvpage3_metrics_export"):
        log = BrutorLogger("metrics-export")
        harness = build_admin_harness(
            [create_proxy_metrics_admin_router(UnifiedProxyMetricsService(log), log)], database_url=url
        )
        with harness.engine.begin() as c:
            c.execute(insert(ProxyMetricEntry), [row(i, "t1") for i in range(ROWS)] + [row(0, "t2")])
        yield harness
        harness.close()


def test_the_json_export_holds_every_metric_of_the_window(h):
    r = h.client.get("/v1/admin/metrics/export?format=json&period_hours=24", headers=h.headers("t1"))
    assert r.status_code == 200, r.text[:300]
    body = r.json()
    assert body["count"] == ROWS and len(body["metrics"]) == ROWS
    ids = [m["id"] for m in body["metrics"]]
    assert ids[0] == "m-t1-00000" and ids[-1] == f"m-t1-{ROWS - 1:05d}", "newest first"
    assert not any(i.startswith("m-t2") for i in ids)
    assert body["tenant_id"] == "t1" and set(body["period"]) == {"start", "end"}


def test_the_csv_export_holds_every_metric_of_the_window(h):
    r = h.client.get("/v1/admin/metrics/export?format=csv&period_hours=24", headers=h.headers("t1"))
    assert r.status_code == 200, r.text[:300]
    assert r.headers["content-type"].startswith("text/csv")
    rows = list(csv.DictReader(io.StringIO(r.text)))
    assert len(rows) == ROWS
    assert rows[0]["mcp_method"] == "tools/call" and rows[0]["http_status_code"] == "200"
    assert rows[0]["end_user_type"] == "api_key"
