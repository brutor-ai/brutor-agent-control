# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The partner integration lists are paged: `GET /v1/admin/integration-credentials`
and `GET /v1/admin/integration-sources` take `limit` and `offset` and answer the
page with the `total` of every row of the tenant. They used to read the first
1000 rows and say nothing of the rest. Out-of-range values are a 422. Another
tenant's rows are counted nowhere. SQLite, and Postgres with `BRUTOR_PG_TESTS=1`.
"""

from __future__ import annotations

import pytest

from tests.admin_endpoint_harness import throwaway_pg_database
from tests.integration_partner_world import TENANT, partner_harness
from tests.page_walk import refuses_out_of_range, walk

CREDENTIALS = "/v1/admin/integration-credentials"
SOURCES = "/v1/admin/integration-sources"


@pytest.fixture(scope="module")
def harness():
    for url in throwaway_pg_database("srvpage3_partner_pages"):
        with partner_harness(url) as h:
            yield h


def _seed(h, sources: int, per_source: int) -> set:
    h.reset("2026-11-23T12:00:00Z")
    ids = set()
    for s in range(sources):
        for i in range(per_source):
            r = h.client.post(
                CREDENTIALS,
                json={"name": f"cred-{s}-{i}", "source_name": f"partner-{s}", "auth_method": "secret"},
                headers=h.h.headers(TENANT),
            )
            assert r.status_code == 201, r.text
            ids.add(r.json()["id"])
    return ids


def test_every_credential_is_reachable_page_by_page(harness):
    h = harness
    ids = _seed(h, sources=3, per_source=3)
    keys, total = walk(h.client, CREDENTIALS, h.h.headers(TENANT), items="credentials", limit=2)
    assert total == 9 and set(keys) == ids


def test_every_source_is_reachable_page_by_page(harness):
    h = harness
    _seed(h, sources=5, per_source=1)
    keys, total = walk(
        h.client, SOURCES, h.h.headers(TENANT), items="sources", limit=2, key=lambda s: s["source_name"]
    )
    assert total == 5 and sorted(keys) == [f"partner-{i}" for i in range(5)]
    # The counts are each source's own, on whichever page it falls.
    page = h.client.get(f"{SOURCES}?limit=1&offset=4", headers=h.h.headers(TENANT)).json()
    assert page["sources"][0]["source_name"] == "partner-4" and page["sources"][0]["credentials"] == 1


def test_the_partner_list_bounds(harness):
    h = harness
    _seed(h, sources=1, per_source=1)
    for url in (CREDENTIALS, SOURCES):
        body = h.client.get(url, headers=h.h.headers(TENANT)).json()
        assert (body["limit"], body["offset"], body["total"]) == (100, 0, 1), body
        refuses_out_of_range(h.client, url, h.h.headers(TENANT), max_limit=500)
