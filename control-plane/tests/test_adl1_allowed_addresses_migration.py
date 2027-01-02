# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The list of allowed addresses is one new table that begins empty, and touches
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
from tests.test_cld1_plan_features_migration import _MARKER, _TENANT, VERSIONS

REVISION, PREVIOUS = "adl1_allowed_addresses", "lnk2_routing_group_key"
_ENTRY = ("INSERT INTO outbound_allowed_addresses (id, address, reason, added_by, added_at) "
          "VALUES (:id, :address, :reason, 'admin', now())")


def test_it_follows_the_last_revision_and_only_makes_its_table():
    (path,) = VERSIONS.glob(f"*_{REVISION}.py")
    source = path.read_text(encoding="utf-8")
    assert f'down_revision: Union[str, None] = "{PREVIOUS}"' in source
    assert source.count("op.create_table(") == 1 and "op.add_column" not in source and "op.execute" not in source


@pytest.mark.skipif(os.environ.get("BRUTOR_PG_TESTS") != "1", reason="needs BRUTOR_PG_TESTS=1")
def test_a_filled_database_keeps_every_row_as_it_was():
    root = Path(__file__).resolve().parents[1]
    for url in throwaway_pg_database("allowed_addresses"):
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
            for i in range(3):
                ask(_TENANT, id=f"t-{i:02d}")
            ask(_MARKER)
            before = ask("SELECT * FROM tenants ORDER BY id")
            alembic("upgrade", REVISION)
            assert ask("SELECT * FROM tenants ORDER BY id") == before
            assert ask("SELECT * FROM outbound_allowed_addresses") == [], "nothing is allowed that was not"
            ask(_ENTRY, id="1", address="mcp.corp.example", reason="the new server")
            for wrong in (dict(id="2", address="mcp.corp.example", reason="again"), dict(id="3", address="10.0.0.7", reason="")):
                with pytest.raises(IntegrityError):
                    ask(_ENTRY, **wrong)
            alembic("downgrade", PREVIOUS)
            assert ask("SELECT to_regclass('outbound_allowed_addresses') AS t") == [{"t": None}]
            assert ask("SELECT * FROM tenants ORDER BY id") == before
        finally:
            engine.dispose()
