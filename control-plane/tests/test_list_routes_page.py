# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Every Community list route that takes a size pages: offset, bounds, a true total.

The rule and its exceptions are in `tests/list_page_contract.py`; the
Enterprise half, `enterprise/tests/test_list_routes_page.py`, holds the full
composition to it. A failure names the operation and what it lacks: give it
`offset` (``Query(0, ge=0)``), bound the size, and answer
``{..., total, limit, offset}`` with the count of every row matching.
"""

from __future__ import annotations

import copy

import pytest

from tests.app_factory import create_community_app
from tests.list_page_contract import EXCEPTIONS, stale_exceptions, violations


@pytest.fixture(scope="module")
def spec() -> dict:
    return create_community_app().openapi()


def test_every_community_list_route_that_takes_a_limit_pages(spec):
    found = violations(spec)
    assert not found, "list routes that cut silently:\n" + "\n".join(found)


def test_no_exception_is_stale(spec):
    # An exception the Community document does not have is either an
    # Enterprise route (held by the Enterprise half) or gone.
    from tests.list_page_contract import ENTERPRISE_ONLY_EXCEPTIONS

    assert [k for k in stale_exceptions(spec) if k not in ENTERPRISE_ONLY_EXCEPTIONS] == []


def test_every_exception_names_a_route_and_a_reason():
    assert all(reason.strip() for reason in EXCEPTIONS.values())


def test_the_guard_names_a_planted_limit_only_route(spec):
    # The plant: a list route that takes a limit, no offset, and answers no
    # total. The guard must name it and everything it lacks.
    planted = copy.deepcopy(spec)
    planted["paths"]["/v1/admin/planted-list"] = {
        "get": {
            "parameters": [
                {"name": "limit", "in": "query", "schema": {"type": "integer", "minimum": 1, "maximum": 500}}
            ],
            "responses": {
                "200": {
                    "content": {
                        "application/json": {
                            "schema": {"type": "object", "properties": {"items": {"type": "array"}}}
                        }
                    }
                }
            },
        }
    }
    assert violations(planted) == [
        "GET /v1/admin/planted-list: no offset, answer has no integer total"
    ]


def test_the_guard_names_an_unbounded_size_and_offset(spec):
    planted = copy.deepcopy(spec)
    planted["paths"]["/v1/admin/planted-list"] = {
        "get": {
            "parameters": [
                {"name": "page_size", "in": "query", "schema": {"type": "integer"}},
                {"name": "offset", "in": "query", "schema": {"type": "integer"}},
            ],
            "responses": {
                "200": {
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {
                                    "total": {"type": "integer"},
                                    "limit": {"type": "integer"},
                                    "offset": {"type": "integer"},
                                },
                            }
                        }
                    }
                }
            },
        }
    }
    assert violations(planted) == [
        "GET /v1/admin/planted-list: offset not bounded at 0, page_size without a minimum and a maximum"
    ]
