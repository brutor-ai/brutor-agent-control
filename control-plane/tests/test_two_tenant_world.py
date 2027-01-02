# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The two tenants of the isolation sweeps (`tests/two_tenant_world.py`): both
have an object in every table that belongs to a tenant, the two do not share a
value, and the gateway's copy is the one this file writes.

    BRUTOR_WRITE_GATEWAY_WORLD=1 pytest tests/test_two_tenant_world.py
"""

from __future__ import annotations

import os

from app.database import Base
from tests import siblings
from tests import two_tenant_world as world
from tests.two_tenant_world import A, B, NOBODY


def test_every_table_of_a_tenant_has_an_object_of_both():
    for table in world.tenant_tables():
        if table.name in world._OF_THE_INSTALLATION:
            continue
        a, b = world.row_of(table, A), world.row_of(table, B)
        assert repr(sorted(a.items(), key=str)) != repr(sorted(b.items(), key=str)), table.name
        assert not world.marks_in(repr(a), B) and not world.marks_in(repr(b), A), table.name


def test_a_value_of_b_is_found_and_says_whose_column_it_is():
    row = world.row_of(Base.metadata.tables["mcp_servers"], B)
    assert "mcp_servers.description" in world.marks_in(f"... {row['description'].upper()} ...", B)
    assert world.marks_in(f"{B.key} {A.key} {NOBODY.key}", B) == []


def test_the_gateways_copy_is_this_world():
    sql = world.as_sql()
    if os.environ.get("BRUTOR_WRITE_GATEWAY_WORLD") == "1":
        (siblings.place("core-gateway") / world.GATEWAY_COPY).write_text(sql)
    assert siblings.sibling_file("core-gateway", world.GATEWAY_COPY).read_text() == sql, (
        "the schema or the factory changed: write the copy again with "
        "BRUTOR_WRITE_GATEWAY_WORLD=1 pytest tests/test_two_tenant_world.py"
    )
