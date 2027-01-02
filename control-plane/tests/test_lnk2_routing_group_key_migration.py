# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The revision that makes a routing group's id one within its tenant, on a
database with rows in every table: every row is kept, a second tenant can use
an id afterwards, and the way back is refused while two do.
"""

from __future__ import annotations

import os

import pytest
import sqlalchemy as sa

from tests.admin_endpoint_harness import throwaway_pg_database
from tests.test_lnk1_one_tenant_links_migration import Database
from tests.test_tenant_links import make_tenants
from tests.two_tenant_world import A, B, fill

REVISION, PREVIOUS = "lnk2_routing_group_key", "lnk1_one_tenant_links"

pytestmark = pytest.mark.skipif(os.environ.get("BRUTOR_PG_TESTS") != "1", reason="needs BRUTOR_PG_TESTS=1")


def test_the_rows_stay_and_an_id_is_free_at_another_tenant():
    from sqlalchemy.orm import Session

    for url in throwaway_pg_database("routing_group_key"):
        database = Database(url)
        try:
            database.to("upgrade", PREVIOUS)
            with Session(database.engine) as session:
                make_tenants(session)
                fill(session)
                session.commit()
            rows, keys = database.rows(), database.keys()
            database.to("upgrade", REVISION)
            assert database.rows() == rows
            database.to("downgrade", PREVIOUS)
            assert (database.rows(), database.keys()) == (rows, keys)

            database.to("upgrade", REVISION)
            with database.engine.begin() as c:
                c.execute(sa.text("INSERT INTO llm_routing_group (id, tenant_id, name, mode) VALUES (:id, :t, 'x', 'chat')"),
                          {"id": A.key, "t": B.tenant})
            refused = database.alembic("downgrade", PREVIOUS)
            assert refused.returncode != 0
            assert "1 ids of llm_routing_group are used by more than one tenant" in refused.stderr
        finally:
            database.engine.dispose()
