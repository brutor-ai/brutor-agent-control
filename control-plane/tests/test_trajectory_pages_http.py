# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The run trajectory and consequence routes page their lists: `limit` (1 to
500) and `offset` in, the page with the `total` of every turn or pair out.
They used to stop at 2000 rows and say nothing. A size or offset out of range
is a 422 before any query runs (so this holds on SQLite too; the queries
themselves are Postgres's, `tests/test_trajectory_search.py`).
"""

from __future__ import annotations

import pytest

from tests.page_walk import refuses_out_of_range


@pytest.fixture()
def h():
    from app.api.v1.endpoints.admin.ai_system_runs import create_ai_system_runs_router
    from app.core.logging_system import BrutorLogger
    from tests.admin_endpoint_harness import build_admin_harness

    harness = build_admin_harness([create_ai_system_runs_router(BrutorLogger("trajectory-pages"))])
    yield harness
    harness.close()


@pytest.mark.parametrize("route", ["trajectory", "consequences"])
def test_the_trajectory_page_bounds(h, route):
    refuses_out_of_range(h.client, f"/v1/admin/runs/r-1/{route}", h.headers("t1"), max_limit=500)
