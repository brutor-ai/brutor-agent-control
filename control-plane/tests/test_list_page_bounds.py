# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The paged list routes refuse a page out of range; none clamps it.

`limit=0`, a limit above the route's maximum and a negative offset are a 422
before the handler runs (SQLite is enough: no query is made). Each route's
own test walks its pages to the end on its data (`tests/page_walk.py`); the
guard (`tests/test_list_routes_page.py`) holds every list route that takes a
size to declare the bounds this test exercises.
"""

from __future__ import annotations

from typing import Callable, List

import pytest

from app.core.logging_system import BrutorLogger
from tests.admin_endpoint_harness import build_admin_harness
from tests.page_walk import refuses_out_of_range

_LOG = BrutorLogger("list-page-bounds")


def _runs():
    from app.api.v1.endpoints.admin.ai_system_runs import create_ai_system_runs_router

    return [create_ai_system_runs_router(_LOG)]


def _router():
    from app.api.v1.endpoints.admin.llm_routing_groups import create_llm_router_admin_router
    from app.services.llm.router.llm_router_service import LLMRouterService

    return [create_llm_router_admin_router(LLMRouterService(logger=_LOG), _LOG)]


#: (routers, url, the route's maximum limit)
ROUTES: List[tuple] = [
    (_runs, "/v1/admin/actions", 2000),
    (_router, "/v1/admin/llm-router/test-history", 50),
]


@pytest.mark.parametrize("routers,url,max_limit", ROUTES, ids=[r[1] for r in ROUTES])
def test_a_page_out_of_range_is_refused(routers: Callable, url: str, max_limit: int):
    h = build_admin_harness(routers())
    try:
        refuses_out_of_range(h.client, url, h.headers("t1"), max_limit=max_limit)
    finally:
        h.close()
