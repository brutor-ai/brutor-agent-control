# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The support grants are one new table and touch nothing else. The Postgres-gated
test applies the revision to a database with rows, writes to it as the release
before does, and takes it back.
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

REVISION, PREVIOUS = "sup1_support_grants", "lim2_ai_system_swap"
_GRANT = ("INSERT INTO support_grants (id, tenant_id, mode, area, given_by, given_by_name, starts_at, ends_at, ended_at, ended_by, notices) "
          "VALUES (:id, :tenant, :mode, :area, 'a-1', 'Ada', now(), now() + make_interval(hours => :hours), :ended, :by, '[]')")


def test_it_follows_the_last_revision_and_only_makes_its_table():
    (path,) = VERSIONS.glob(f"*_{REVISION}.py")
    source = path.read_text(encoding="utf-8")
    assert f'down_revision: Union[str, None] = "{PREVIOUS}"' in source
    assert source.count("op.create_table(") == 1 and "op.add_column" not in source and "op.execute" not in source


@pytest.mark.skipif(os.environ.get("BRUTOR_PG_TESTS") != "1", reason="needs BRUTOR_PG_TESTS=1")
def test_a_filled_database_keeps_every_row_as_it_was():
    root = Path(__file__).resolve().parents[1]
    for url in throwaway_pg_database("support_grants"):
        def alembic(*args):
            proc = subprocess.run([sys.executable, "-m", "alembic", *args], cwd=root,
                                  env={**os.environ, "DATABASE_URL": url}, capture_output=True, text=True, timeout=600)
            assert proc.returncode == 0, proc.stderr[-4000:]

        engine = create_engine(url, future=True)

        def ask(sql, **params):
            with engine.begin() as c:
                result = c.execute(text(sql), params)
                return [dict(r._mapping) for r in result] if result.returns_rows else None

        def give(id_, tenant="t-01", mode="read", area="all", hours=1, ended=None, by=None):
            ask(_GRANT, id=id_, tenant=tenant, mode=mode, area=area, hours=hours, ended=ended, by=by)

        try:
            alembic("upgrade", PREVIOUS)
            for i in range(5):
                ask(_TENANT, id=f"t-{i:02d}")
            ask(_MARKER)
            before = ask("SELECT * FROM tenants ORDER BY id")
            alembic("upgrade", REVISION)
            assert ask("SELECT * FROM tenants ORDER BY id") == before
            # The release before, still running, writes and deletes.
            ask(_TENANT, id="t-late")
            ask("DELETE FROM tenants WHERE id = 't-00'")
            # Any number for a tenant; a word nobody knows is refused.
            give("sgr-1")
            give("sgr-2", mode="read_and_change", area="logs", ended="2026-12-25", by="customer")
            for wrong in ({"mode": "write"}, {"area": "people"}, {"hours": 0}, {"ended": "2026-12-25"}, {"by": "time"},
                          {"ended": "2026-12-25", "by": "nobody"}, {"tenant": "t-none"}):
                with pytest.raises(IntegrityError):
                    give("sgr-3", **wrong)
            give("sgr-4", tenant="t-02")
            # It goes with its tenant.
            ask("DELETE FROM tenants WHERE id = 't-01'")
            assert ask("SELECT id FROM support_grants") == [{"id": "sgr-4"}]
            alembic("downgrade", PREVIOUS)
            assert ask("SELECT to_regclass('support_grants') AS t") == [{"t": None}]
            assert ask("SELECT * FROM tenants WHERE id = 't-02'") == [before[2]]
        finally:
            engine.dispose()
