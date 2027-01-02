# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Three columns of a network bridge that begin empty. The Postgres-gated test
applies the revision to a database with a bridge and takes it back.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest
from sqlalchemy import create_engine, text

from tests.admin_endpoint_harness import throwaway_pg_database
from tests.test_cld1_plan_features_migration import _TENANT, VERSIONS
from tests.test_pvn1_private_networks_migration import _BRIDGE, _NETWORK
from tests.test_pvr1_root_changes_migration import REVISION as PREVIOUS

REVISION = "pvc1_bridge_connections"
NEW = {"serials_replaced": None, "too_old_at": None, "figures": None}


def test_it_follows_the_last_revision_and_changes_no_row():
    (path,) = VERSIONS.glob("*_pvc1_*.py")
    source = path.read_text(encoding="utf-8")
    assert f'revision: str = "{REVISION}"' in source and f'down_revision: Union[str, None] = "{PREVIOUS}"' in source
    assert source.count("op.add_column(") == len(NEW) and "op.create_table(" not in source and "op.execute" not in source


@pytest.mark.skipif(os.environ.get("BRUTOR_PG_TESTS") != "1", reason="needs BRUTOR_PG_TESTS=1")
def test_a_filled_database_keeps_every_row_as_it_was():
    root = Path(__file__).resolve().parents[1]
    for url in throwaway_pg_database("bridge_connections"):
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
            ask(_BRIDGE, t="t-1", id="b", network="n", name="one", key="k1", state="active")
            (before,) = ask("SELECT * FROM network_bridges")
            alembic("upgrade", REVISION)
            assert ask("SELECT * FROM network_bridges") == [{**before, **NEW}]
            # The release before writes to it.
            ask(_BRIDGE, t="t-1", id="c", network="n", name="two", key="k2", state="active")
            alembic("downgrade", PREVIOUS)
            assert ask("SELECT * FROM network_bridges WHERE id = 'b'") == [before]
        finally:
            engine.dispose()
