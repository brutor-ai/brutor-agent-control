# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
`GET /v1/admin/mfa-resets` is a paged list: `limit` and `offset` in, the page
with the `total` of every reset matching out. It used to read the newest 200
and then filter by status in memory, so a status filter could answer fewer
than exist (an older pending reset past the 200th was not listed at all).
The status filter is the database's, on the effective status: a pending
request past its expiry is `expired`. An unknown status is a 422. Another
tenant's resets are counted nowhere. SQLite, and Postgres with
`BRUTOR_PG_TESTS=1`.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from tests.page_walk import refuses_out_of_range, walk

URL = "/v1/admin/mfa-resets"


@pytest.fixture()
def h():
    from app.api.v1.endpoints.admin.mfa_resets import create_mfa_reset_router
    from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database

    for url in throwaway_pg_database("srvpage3_mfa_resets"):
        harness = build_admin_harness([create_mfa_reset_router()], database_url=url)
        yield harness
        harness.close()


def _seed(h):
    from app.database.models.admin_mfa import AdminMfaReset

    now = datetime.now(timezone.utc)

    def fn(s):
        # t1: 7 completed, 3 cancelled, 2 pending (one past its expiry), all
        # at distinct times, the pending ones the oldest; t2: 1 pending.
        def row(i, tenant, status, requested, expires):
            s.add(AdminMfaReset(
                id=f"r-{tenant}-{i}", principal="tenant", target_admin_id=f"a-{i}", target_username=f"admin-{i}",
                tenant_id=tenant, reason="lost the phone, identity checked", via="api", status=status,
                requested_by_name="admin_t1", requested_at=requested, expires_at=expires,
                completed_at=requested if status == "completed" else None,
                cancelled_at=requested if status == "cancelled" else None,
            ))

        for i in range(7):
            row(i, "t1", "completed", now - timedelta(hours=i), now + timedelta(days=1))
        for i in range(7, 10):
            row(i, "t1", "cancelled", now - timedelta(hours=i), now + timedelta(days=1))
        row(10, "t1", "pending", now - timedelta(days=3), now + timedelta(days=1))
        row(11, "t1", "pending", now - timedelta(days=4), now - timedelta(days=1))
        row(0, "t2", "pending", now, now + timedelta(days=1))

    h.seed(fn)


def test_every_reset_is_reachable_page_by_page(h):
    _seed(h)
    keys, total = walk(h.client, URL, h.headers("t1"), items="resets", limit=3)
    assert total == 12 and "r-t2-0" not in keys


def test_the_status_filter_is_the_effective_status_over_every_reset(h):
    _seed(h)
    pending, ptotal = walk(h.client, f"{URL}?status=pending", h.headers("t1"), items="resets", limit=1)
    assert (pending, ptotal) == (["r-t1-10"], 1)
    expired, etotal = walk(h.client, f"{URL}?status=expired", h.headers("t1"), items="resets", limit=1)
    assert (expired, etotal) == (["r-t1-11"], 1)
    done, dtotal = walk(h.client, f"{URL}?status=completed", h.headers("t1"), items="resets", limit=2)
    assert dtotal == 7 and len(done) == 7


def test_the_reset_list_bounds(h):
    _seed(h)
    body = h.client.get(URL, headers=h.headers("t1")).json()
    assert (body["limit"], body["offset"], body["total"]) == (100, 0, 12)
    refuses_out_of_range(h.client, URL, h.headers("t1"), max_limit=500, extra=("status=unknown",))
