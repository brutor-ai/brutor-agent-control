# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A row of A that names an object of B by an id without a foreign key shows A
nothing of B.

The database refuses a link across two tenants (`app/database/tenant_links.py`)
where it knows of the link. The columns of `tests/named_without_a_key.py` hold
an id as text: what a caller sent, what a call was logged with. Whoever puts
another tenant's id into one must not get the name behind it back, so the
product asks for the named row with the tenant.

Here every such column of A's objects holds B's id, all at once and table by
table, and A reads everything it can read: each GET route of the application,
in the world and with the requests of the isolation sweep
(`tests/test_route_tenant_isolation_sweep.py`). No marked value of B may be in
an answer. A new column, route or join is in it the day it is added.
"""

from __future__ import annotations

import logging
from contextlib import nullcontext
from typing import Dict, List

import pytest
import sqlalchemy as sa

from app.api.v1.endpoints.admin import mission_control_cards
from app.services.compliance import evaluation
from tests.named_without_a_key import RECORD, SETTING
from tests.route_isolation import Sweep, join_the_enterprise_entries, leaks, request_to, routes_of
from tests.test_admin_route_authorization_sweep import REAL_APP
from tests.two_tenant_world import A, B, mark

_ENTERPRISE = join_the_enterprise_entries()
if _ENTERPRISE is not None:
    _ENTERPRISE.mount_what_cloud_mode_adds(REAL_APP)
READS = [route for route in routes_of(REAL_APP) if route.method == "GET"]


def _alone(table: sa.Table, column: str) -> bool:
    """Whether the value may be there once: B's row has it already."""
    return any(column in c.columns.keys() for c in table.constraints
               if isinstance(c, (sa.UniqueConstraint, sa.PrimaryKeyConstraint))) or any(
        i.unique and column in {getattr(e, "name", None) for e in i.expressions} for i in table.indexes)


def crossed_columns(tables: Dict[str, sa.Table]) -> Dict[str, List[str]]:
    out: Dict[str, List[str]] = {}
    for reason in (SETTING, RECORD):
        for name, columns in reason.items():
            table = tables[name]
            out.setdefault(name, []).extend(
                c for c in columns.split() if table.c[c].computed is None and not _alone(table, c))
    return {name: columns for name, columns in out.items() if columns}


def cross(world: Sweep, only: str = "") -> int:
    """Puts B's id where A's rows name an object of A's; how many columns."""
    crossed = 0
    with world.engine.begin() as c:
        # In the sweep's world an object's name is its id. Here B's names say whose they are.
        for name, table in world._tables.items():
            for column in ("name", "username", "model_name"):
                if "tenant_id" in table.c and column in table.c and isinstance(table.c[column].type, sa.String):
                    c.execute(table.update().where(table.c.tenant_id == B.tenant, table.c[column] == B.key)
                              .values({column: mark(B, name, column)}))
        for name, columns in crossed_columns(world._tables).items():
            if only and name != only:
                continue
            table = world._tables[name]
            whose = table.c.id if name == "tenants" else table.c.tenant_id
            for column in columns:
                for own, theirs in ((A.key, B.key), (A.number, B.number), (str(A.number), str(B.number))):
                    if isinstance(own, int) != isinstance(table.c[column].type, sa.Integer):
                        continue
                    if isinstance(table.c[column].type, (sa.JSON, sa.ARRAY)):
                        continue
                    crossed += c.execute(table.update().where(whose == A.tenant, table.c[column] == own)
                                         .values({column: theirs})).rowcount
    return crossed


@pytest.fixture(scope="module")
def world():
    logging.disable(logging.CRITICAL)
    try:
        with _ENTERPRISE.what_cloud_mode_says() if _ENTERPRISE is not None else nullcontext():
            sweep = Sweep(REAL_APP)
            yield sweep
            sweep.close()
    finally:
        logging.disable(logging.NOTSET)


def _forget_answers() -> None:
    """The process keeps some answers by tenant: none of before the crossing
    is asked for, and none is left for the tests after."""
    evaluation.clear_cache()
    mission_control_cards._cache.clear()


def shown(world: Sweep, only: str = "") -> List[str]:
    """What A sees of B with its rows crossed; the world is put back."""
    crossed = cross(world, only)
    assert crossed, f"no row of {only or 'the world'} names an object by an id without a key"
    kept, world._copy = world._copy, None
    rows, world.rows = world.rows, None
    world._freeze()
    _forget_answers()
    try:
        out = []
        for route in READS:
            world._route = None
            answer = world.ask(request_to(route), "administrator")
            if leaks(answer):
                out.append(f"{route} shows {leaks(answer)}")
        return out
    finally:
        _forget_answers()
        world._copy.close()
        world._copy, world.rows = kept, rows
        world._restore({"everything"})


@pytest.mark.refusal_keeps_write(reason="the sweep restores the database after each request")
def test_a_reads_nothing_of_b_through_the_names_in_its_own_rows(world):
    assert len(READS) > 300
    found = shown(world)
    assert not found, "\n".join(found)
