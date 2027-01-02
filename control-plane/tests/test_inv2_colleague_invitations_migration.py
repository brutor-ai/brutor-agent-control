# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A third kind of invitation. The Postgres-gated test applies the revision to a
database with an open and an ended invitation, writes to it as the release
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
from tests.test_cld1_plan_features_migration import _TENANT, VERSIONS
from tests.test_inv1_admin_invitations_migration import _INVITE
from tests.test_pvc1_bridge_connections_migration import REVISION as PREVIOUS

REVISION = "inv2_colleague_invitations"
NEW = {"full_name": None, "role_id": None, "invited_by": None, "invited_by_name": None}
_COLLEAGUE = ("INSERT INTO admin_invitations (id, customer_id, tenant_id, kind, email, created_at, notices, ended_at, end_reason, "
              "full_name, role_id, invited_by, invited_by_name) VALUES (:id, 'cust-1', :tenant, 'colleague', :email, now(), '[]', "
              ":ended, :why, 'Bob', :role, 'admin-1', 'ada')")


def test_it_follows_the_last_revision_and_changes_no_row():
    (path,) = VERSIONS.glob("*_inv2_*.py")
    source = path.read_text(encoding="utf-8")
    assert f'revision: str = "{REVISION}"' in source and f'down_revision: Union[str, None] = "{PREVIOUS}"' in source
    assert "op.create_table(" not in source and "op.execute" not in source.partition("def downgrade")[0]


@pytest.mark.skipif(os.environ.get("BRUTOR_PG_TESTS") != "1", reason="needs BRUTOR_PG_TESTS=1")
def test_a_filled_database_keeps_every_row_as_it_was():
    root = Path(__file__).resolve().parents[1]
    for url in throwaway_pg_database("colleague_invitations"):
        def alembic(*args):
            proc = subprocess.run([sys.executable, "-m", "alembic", *args], cwd=root,
                                  env={**os.environ, "DATABASE_URL": url}, capture_output=True, text=True, timeout=600)
            assert proc.returncode == 0, proc.stderr[-4000:]

        engine = create_engine(url, future=True)

        def ask(sql, **params):
            with engine.begin() as c:
                result = c.execute(text(sql), params)
                return [dict(r._mapping) for r in result] if result.returns_rows else None

        def before(id_, tenant="t-1", kind="first", job=None, ended=None, why=None):
            ask(_INVITE, id=id_, tenant=tenant, kind=kind, job=job, ended=ended, why=why)

        def colleague(id_, email="bob@b.example", tenant="t-1", role="role-1", ended=None, why=None):
            ask(_COLLEAGUE, id=id_, tenant=tenant, email=email, role=role, ended=ended, why=why)

        try:
            alembic("upgrade", PREVIOUS)
            ask(_TENANT, id="t-1")
            ask(_TENANT, id="t-2")
            before("inv-1")
            before("inv-2", ended="2026-12-25", why="replaced")
            rows = ask("SELECT * FROM admin_invitations ORDER BY id")
            alembic("upgrade", REVISION)
            assert ask("SELECT * FROM admin_invitations ORDER BY id") == [{**row, **NEW} for row in rows]
            # The release before writes to it, and still has one open one for a tenant.
            before("inv-3", tenant="t-2", kind="recovery", job="cjob-1")
            for wrong in ({"id_": "inv-4"}, {"id_": "inv-4", "tenant": "t-2"}, {"id_": "inv-4", "kind": "colleague"}):
                with pytest.raises(IntegrityError):
                    before(**wrong)
            # Beside it any number of colleagues, one for an address in any case.
            colleague("inv-5")
            colleague("inv-6", "eve@b.example")
            colleague("inv-7", tenant="t-2")
            colleague("inv-8", ended="2026-12-28", why="withdrawn")
            for wrong in ({"id_": "inv-9", "email": "BOB@b.example"}, {"id_": "inv-9", "email": "new@b.example", "role": None}):
                with pytest.raises(IntegrityError):
                    colleague(**wrong)
            alembic("downgrade", PREVIOUS)
            assert ask("SELECT * FROM admin_invitations WHERE id IN ('inv-1', 'inv-2') ORDER BY id") == rows
            assert ask("SELECT count(*) AS n FROM admin_invitations") == [{"n": 3}]
            with pytest.raises(IntegrityError):
                before("inv-10")
        finally:
            engine.dispose()
