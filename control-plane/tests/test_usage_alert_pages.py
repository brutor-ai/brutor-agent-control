# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The usage-alert lists page: `limit` and `offset` in, the page with the
`total` of every matching alert out, and counts (active, hard stops, groups
affected) over every match, not the page (they used to be the page's own
length and tallies). Hard stops first, then utilization, then newest, then
id: pages neither repeat nor skip an alert. SQLite, and Postgres with
`BRUTOR_PG_TESTS=1`.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

BASE = "/v1/admin/resource-groups"


@pytest.fixture()
def h():
    from app.api.v1.endpoints.admin.resource_groups import create_resource_groups_router
    from app.core.logging_system import BrutorLogger
    from app.services.usage_limit_enforcer import UsageLimitEnforcer
    from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database

    log = BrutorLogger("usage-alert-pages")
    for url in throwaway_pg_database("usage_alert_pages"):
        harness = build_admin_harness(
            [create_resource_groups_router(UsageLimitEnforcer(logger=log), log)], database_url=url
        )
        yield harness
        harness.close()


def _seed(h):
    from app.database.models.resource_group import ResourceGroup
    from app.database.models.usage_alert import UsageAlert

    now = datetime(2026, 11, 20, tzinfo=timezone.utc)

    def fn(s):
        s.add(ResourceGroup(id="grp-b", tenant_id="t1", name="grp-b"))
        # Eleven alerts of t1 over two groups: four hard stops (two of them
        # acknowledged), seven warnings, several tied on every sort column
        # but the id; and one alert of t2.
        for i in range(11):
            s.add(UsageAlert(
                id=f"ua-{i:02d}", tenant_id="t1", resource_type="llm",
                group_id="group-default-t1" if i % 2 else "grp-b", group_name="g",
                alert_type="hard_stop" if i < 4 else "warning", metric="requests", threshold_pct=50 + i,
                current_value=90, limit_value=100, utilization_pct=90.0 if i % 3 else 95.0,
                period="daily", period_start=now, created_at=now - timedelta(minutes=i // 4),
                status="acknowledged" if i in (1, 2) else "active",
            ))
        s.add(UsageAlert(
            id="ua-other", tenant_id="t2", resource_type="llm", group_id="group-default-t2", group_name="g",
            alert_type="hard_stop", metric="requests", threshold_pct=80, current_value=90, limit_value=100,
            utilization_pct=90.0, period="daily", period_start=now, status="active",
        ))

    h.seed(fn)


def test_every_tenant_alert_is_reachable_and_counted_over_every_match(h):
    from tests.page_walk import walk

    _seed(h)
    keys, total = walk(h.client, f"{BASE}/usage-alerts", h.headers("t1"), items="alerts", limit=3)
    assert total == 11 and "ua-other" not in keys
    page = h.client.get(f"{BASE}/usage-alerts?limit=2", headers=h.headers("t1")).json()
    assert (page["active_count"], page["hard_stop_count"], page["groups_affected"]) == (9, 2, 2)
    # Hard stops come first, whatever page they are on.
    assert set(keys[:4]) == {"ua-00", "ua-01", "ua-02", "ua-03"}

    active, atotal = walk(h.client, f"{BASE}/usage-alerts?status=active", h.headers("t1"), items="alerts", limit=4)
    assert atotal == 9 and not {"ua-01", "ua-02"} & set(active)


def test_every_group_alert_is_reachable_and_counted_over_every_match(h):
    from tests.page_walk import walk

    _seed(h)
    keys, total = walk(h.client, f"{BASE}/group-default-t1/usage-alerts", h.headers("t1"), items="alerts", limit=2)
    assert total == 5 and set(keys) == {f"ua-{i:02d}" for i in range(1, 11, 2)}
    page = h.client.get(f"{BASE}/group-default-t1/usage-alerts?limit=1", headers=h.headers("t1")).json()
    assert (page["active_count"], page["hard_stop_count"]) == (4, 1)


def test_the_usage_alert_page_bounds(h):
    from tests.page_walk import refuses_out_of_range

    body = h.client.get(f"{BASE}/usage-alerts", headers=h.headers("t1")).json()
    assert (body["limit"], body["offset"]) == (100, 0)
    refuses_out_of_range(h.client, f"{BASE}/usage-alerts", h.headers("t1"), max_limit=500)
    group = h.client.get(f"{BASE}/group-default-t1/usage-alerts", headers=h.headers("t1")).json()
    assert (group["limit"], group["offset"]) == (50, 0)
    refuses_out_of_range(h.client, f"{BASE}/group-default-t1/usage-alerts", h.headers("t1"), max_limit=200)
