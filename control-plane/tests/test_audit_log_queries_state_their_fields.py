# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The audit log's list, facets and suggestions take a filter that lists its
fields: a filter key the trail does not know is answered 422 naming it,
instead of being dropped (a misspelt filter that is dropped answers with
every row, which reads as "the filter matched everything"). The page size
is bounded.
"""

from __future__ import annotations

import pytest

from tests.admin_endpoint_harness import build_admin_harness

BASE = "/v1/admin/users/audit-logs"


@pytest.fixture(scope="module")
def h():
    harness = build_admin_harness([])
    yield harness
    harness.close()


@pytest.mark.parametrize("route,extra", [
    ("search", {}), ("facets", {"fields": ["action"]}), ("suggest", {"field": "action", "prefix": "a"}),
])
def test_a_filter_key_the_trail_does_not_know_is_refused(h, route, extra):
    r = h.client.post(f"{BASE}/{route}", json={**extra, "action": ["login"]}, headers=h.headers("t1"))
    assert r.status_code == 422, r.text
    assert "action" in r.text


def test_the_known_filters_still_filter(h):
    r = h.client.post(f"{BASE}/search", json={"actions": ["nothing_like_this"], "hours_ago": 24, "limit": 50},
                      headers=h.headers("t1"))
    assert r.status_code == 200, r.text
    assert r.json()["total"] == 0 and r.json()["limit"] == 50
    r = h.client.post(f"{BASE}/search", json={"start_time": "2026-01-01T00:00:00Z", "success": True},
                      headers=h.headers("t1"))
    assert r.status_code == 200, r.text


@pytest.mark.parametrize("body", [{"limit": 0}, {"limit": 1001}, {"offset": -1}])
def test_the_page_is_bounded(h, body):
    assert h.client.post(f"{BASE}/search", json=body, headers=h.headers("t1")).status_code == 422


def test_a_suggestion_names_a_column_that_can_be_faceted(h):
    r = h.client.post(f"{BASE}/suggest", json={"field": "details", "prefix": "a"}, headers=h.headers("t1"))
    assert r.status_code == 422
