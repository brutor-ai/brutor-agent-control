# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""`GET /v1/admin/users/audit-logs` is a paged list: `limit` and `offset` in,
the page with the `total` of every matching entry out (it used to answer the
page's own length as `count`). Newest first, then id: pages neither repeat
nor skip an entry. Another tenant's entries are counted nowhere. SQLite, and
Postgres with `BRUTOR_PG_TESTS=1`.
"""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

URL = "/v1/admin/users/audit-logs"


@pytest.fixture()
def h():
    from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database

    for url in throwaway_pg_database("tenant_audit_pages"):
        harness = build_admin_harness([], database_url=url)
        yield harness
        harness.close()


def _seed(h):
    from app.database.models.admin import TenantAdminAuditLog

    at = datetime(2026, 11, 1, 12, tzinfo=timezone.utc)

    def fn(s):
        # Nine entries of t1, four sharing one instant (the id decides), two
        # failures; one entry of t2.
        for i in range(9):
            s.add(TenantAdminAuditLog(
                id=f"log-{i}", tenant_id="t1", action="update_user" if i % 3 else "delete_user",
                success=i not in (2, 5), timestamp=at if i < 4 else at.replace(hour=i),
            ))
        s.add(TenantAdminAuditLog(id="log-other", tenant_id="t2", action="update_user", success=True, timestamp=at))

    h.seed(fn)


def test_every_entry_is_reachable_page_by_page(h):
    from tests.page_walk import walk

    _seed(h)
    # The harness's own sign-in is an entry too: the seeded nine are among them.
    keys, total = walk(h.client, URL, h.headers("t1"), items="logs", limit=2)
    assert {f"log-{i}" for i in range(9)} <= set(keys) and "log-other" not in keys
    failed, ftotal = walk(h.client, f"{URL}?success_only=false", h.headers("t1"), items="logs", limit=1)
    assert ftotal == 2 and set(failed) == {"log-2", "log-5"}
    deletes, dtotal = walk(h.client, f"{URL}?action_filter=delete", h.headers("t1"), items="logs", limit=2)
    assert dtotal == 3


def test_the_audit_log_page_bounds(h):
    from tests.page_walk import refuses_out_of_range

    body = h.client.get(URL, headers=h.headers("t1")).json()
    assert (body["limit"], body["offset"]) == (100, 0)
    refuses_out_of_range(h.client, URL, h.headers("t1"), max_limit=1000)
