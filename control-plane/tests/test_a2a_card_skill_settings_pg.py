# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The numbers of a card's `skill_settings`, end to end on Postgres.

Every integer of a skill's settings is stored in a 32-bit column of the
capability row the Core Gateway enforces from (`agent_card_capabilities`),
and read by the gateway as a 32-bit integer. So each has an upper bound of
the product, well inside that range, and a value above it is refused with
422 before anything is written: never a database error (500) on the insert.

    timeout_secs          1 .. 3600       (one hour)
    rate_limit_per_hour   1 .. 1000000    (about 278 calls a second)

Skipped unless `BRUTOR_PG_TESTS=1`; the database is created on
`BRUTOR_PG_TEST_URL`'s server for this module and dropped afterwards.
"""

from __future__ import annotations

import os

import pytest
from fastapi.testclient import TestClient

from tests.test_a2a_card_internal_settings import CARD

pytestmark = pytest.mark.skipif(
    os.environ.get("BRUTOR_PG_TESTS") != "1",
    reason="needs Postgres; set BRUTOR_PG_TESTS=1 (and BRUTOR_PG_TEST_URL for a non-default server)",
)

INT32_MAX = 2**31 - 1

#: The product's bounds, as documented.
BOUNDS = {"timeout_secs": 3600, "rate_limit_per_hour": 1_000_000}


@pytest.fixture(scope="module")
def harness():
    from app.api.v1.endpoints.admin.agent_cards import create_agent_cards_router
    from app.core import validation_errors
    from app.core.logging_system import BrutorLogger
    from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database

    gen = throwaway_pg_database("a2a_card_skill_settings")
    url = next(gen)
    h = build_admin_harness([create_agent_cards_router(BrutorLogger("test-a2a-pg"))], database_url=url)
    validation_errors.install(h.app)
    # A database error would be a 500, not an exception out of the client.
    h.client = TestClient(h.app, raise_server_exceptions=False)
    try:
        assert h.engine.dialect.name == "postgresql"
        yield h
    finally:
        h.engine.dispose()
        for _ in gen:
            pass


def _create(h, name, entry):
    return h.client.post("/v1/admin/agent-cards", headers=h.headers("t1"),
                         json={"name": name, "card_json": CARD, "skill_settings": {"invoice.lookup": entry}})


@pytest.mark.parametrize("member", sorted(BOUNDS))
def test_the_bound_itself_is_stored(harness, member):
    r = _create(harness, f"at-bound-{member}", {member: BOUNDS[member]})
    assert r.status_code == 201, r.text
    caps = {c["skill_id"]: c for c in r.json()["capabilities"]}
    assert caps["invoice.lookup"][member] == BOUNDS[member]


@pytest.mark.parametrize("member", sorted(BOUNDS))
@pytest.mark.parametrize("over", ["bound_plus_one", "int32_max", "int32_overflow", "int64_overflow"])
def test_a_number_above_the_bound_is_a_422_not_a_500(harness, member, over):
    value = {"bound_plus_one": BOUNDS[member] + 1, "int32_max": INT32_MAX,
             "int32_overflow": INT32_MAX + 1, "int64_overflow": 2**63}[over]
    r = _create(harness, f"over-{member}-{over}", {member: value})
    assert r.status_code == 422, r.text
    detail = r.json()["detail"]
    assert detail["code"] == "skill_settings_invalid" and detail["problem"] == "invalid_entry"
    assert [p["loc"] for p in detail["problems"]] == [["body", "skill_settings", 0, member]]
    assert str(value) not in r.text and "invoice.lookup" not in r.text
