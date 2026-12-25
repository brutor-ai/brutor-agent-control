# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""`GET /v1/admin/system-alerts` is a paged list: `limit` and `offset` in,
the page with the `total` of every matching alert and a summary over every
match out (the summary used to count the page; its order was re-sorted in
Python within the page, so page two could hold an alert that ranked above
page one's). The order is the database's: active, then acknowledged, then
resolved; critical first; the latest seen first; then the id. SQLite, and
Postgres with `BRUTOR_PG_TESTS=1`.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

URL = "/v1/admin/system-alerts"
SEVERITIES = ("critical", "high", "medium", "low")
STATUSES = ("active", "acknowledged", "resolved")


@pytest.fixture()
def h():
    from app.api.v1.endpoints.admin.system_alerts import create_system_alerts_router
    from app.core.logging_system import BrutorLogger
    from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database
    from tests.principal_matrix import community_principals

    for url in throwaway_pg_database("system_alert_pages"):
        harness = build_admin_harness([create_system_alerts_router(BrutorLogger("t"))], database_url=url)
        # Without a system administrator the tenant's administrator lists the
        # installation's alerts too (beside one: test_system_area_tenant_isolation.py).
        with community_principals():
            yield harness
        harness.close()


def _seed(h):
    from app.database.models.system_alert import SystemAlert

    at = datetime(2026, 11, 20, tzinfo=timezone.utc)

    def fn(s):
        # Twelve alerts of t1 over every status and severity, several seen
        # in one instant; one platform-wide alert; one of t2.
        for i in range(12):
            s.add(SystemAlert(
                id=f"sysalert-{i:02d}", tenant_id="t1", severity=SEVERITIES[i % 4],
                category="resource_health" if i % 2 else "downstream_provider", source="test",
                title=f"a{i}", message="m", status=STATUSES[i % 3], dedup_key=f"k{i}",
                last_seen_at=at - timedelta(minutes=i // 5),
            ))
        s.add(SystemAlert(id="sysalert-platform", tenant_id=None, severity="low", category="downstream_provider",
                          source="test", title="p", message="m", status="active", dedup_key="kp", last_seen_at=at))
        s.add(SystemAlert(id="sysalert-other", tenant_id="t2", severity="critical", category="downstream_provider",
                          source="test", title="o", message="m", status="active", dedup_key="ko", last_seen_at=at))

    h.seed(fn)


def _rank(a):
    return (STATUSES.index(a["status"]), SEVERITIES.index(a["severity"]))


def test_every_alert_is_reachable_in_one_order_across_pages(h):
    from tests.page_walk import walk

    _seed(h)
    rows = []
    keys, total = walk(h.client, URL, h.headers("t1"), items="alerts", limit=4,
                       key=lambda a: (rows.append(a), a["id"])[1])
    assert total == 13 and "sysalert-other" not in keys and "sysalert-platform" in keys
    ranks = [_rank(a) for a in rows]
    assert ranks == sorted(ranks), "status, then severity, across every page"


def test_the_summary_counts_every_match_not_the_page(h):
    _seed(h)
    body = h.client.get(f"{URL}?limit=1", headers=h.headers("t1")).json()
    s = body["summary"]
    assert body["total"] == s["total"] == 13
    assert (s["active"], s["acknowledged"]) == (5, 4)
    assert (s["critical"], s["high"], s["medium"], s["low"]) == (3, 3, 3, 4)
    assert s["by_category"] == {"downstream_provider": 7, "resource_health": 6}
    only = h.client.get(f"{URL}?status=acknowledged&limit=1", headers=h.headers("t1")).json()
    assert only["total"] == 4 and only["summary"]["acknowledged"] == 4


def test_the_system_alert_page_bounds(h):
    from tests.page_walk import refuses_out_of_range

    body = h.client.get(URL, headers=h.headers("t1")).json()
    assert (body["limit"], body["offset"]) == (100, 0)
    refuses_out_of_range(h.client, URL, h.headers("t1"), max_limit=500)
