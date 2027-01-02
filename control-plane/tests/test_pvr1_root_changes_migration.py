# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The change of root of the private networks is one new table and touches
nothing else. The Postgres-gated test applies the revision to a database with
rows and takes it back.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.exc import IntegrityError

from tests.admin_endpoint_harness import throwaway_pg_database
from tests.test_cld1_plan_features_migration import _TENANT, VERSIONS
from tests.test_pvn1_private_networks_migration import _NETWORK
from tests.test_pvn1_private_networks_migration import REVISION as PREVIOUS

REVISION = "pvr1_root_changes"
_CHANGE = ("INSERT INTO network_bridge_root_changes (new_root, until, old_root, statement, stored_at) "
           "VALUES (:new, '2027-06-01 12:00:00+00', 'old', 'said', now())")


def test_it_follows_the_last_revision_and_changes_no_row():
    (path,) = VERSIONS.glob("*_pvr1_*.py")
    source = path.read_text(encoding="utf-8")
    assert f'revision: str = "{REVISION}"' in source and f'down_revision: Union[str, None] = "{PREVIOUS}"' in source
    assert source.count("op.create_table(") == 1 and "op.add_column(" not in source and "op.execute" not in source


@pytest.mark.skipif(os.environ.get("BRUTOR_PG_TESTS") != "1", reason="needs BRUTOR_PG_TESTS=1")
def test_a_filled_database_keeps_every_row_as_it_was():
    root = Path(__file__).resolve().parents[1]
    for url in throwaway_pg_database("root_changes"):
        def alembic(*args):
            proc = subprocess.run([sys.executable, "-m", "alembic", *args], cwd=root,
                                  env={**os.environ, "DATABASE_URL": url}, capture_output=True, text=True, timeout=600)
            assert proc.returncode == 0, proc.stderr[-4000:]

        engine = create_engine(url, future=True)

        def ask(sql, **params):
            with engine.begin() as c:
                result = c.execute(text(sql), params)
                return [dict(r._mapping) for r in result] if result.returns_rows else None

        try:
            alembic("upgrade", PREVIOUS)
            ask(_TENANT, id="t-1")
            ask(_NETWORK, t="t-1", id="n", name="Factory")
            before = [ask(f"SELECT * FROM {table}") for table in ("tenants", "private_networks")]
            alembic("upgrade", REVISION)
            assert [ask(f"SELECT * FROM {table}") for table in ("tenants", "private_networks")] == before
            ask(_CHANGE, new="a")
            ask(_CHANGE, new="b")
            with pytest.raises(IntegrityError):
                ask(_CHANGE, new="a")
            alembic("downgrade", PREVIOUS)
            assert ask("SELECT to_regclass('network_bridge_root_changes') AS t") == [{"t": None}]
            assert [ask(f"SELECT * FROM {table}") for table in ("tenants", "private_networks")] == before
        finally:
            engine.dispose()
