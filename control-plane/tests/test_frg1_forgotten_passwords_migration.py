# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A link that somebody asked for at the sign-in, a fifth kind of invitation. The
Postgres-gated test applies the revision to a database with the kinds before,
writes to it as the release before does, and takes it back.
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
from tests.test_pwl1_password_links_migration import _PASSWORD
from tests.test_pwl1_password_links_migration import REVISION as PREVIOUS

REVISION = "frg1_forgotten_passwords"
_FORGOTTEN = ("INSERT INTO admin_invitations (id, customer_id, tenant_id, kind, email, sealed_name, created_at, notices, ended_at, "
              "end_reason, account_id, invited_by, invited_by_name) VALUES (:id, 'cust-1', 't-1', :kind, :email, :typed, now(), '[]', "
              ":ended, :why, :account, :by, :by)")


def test_it_follows_the_last_revision_and_changes_no_row():
    (path,) = VERSIONS.glob("*_frg1_*.py")
    source = path.read_text(encoding="utf-8")
    assert f'revision: str = "{REVISION}"' in source and f'down_revision: Union[str, None] = "{PREVIOUS}"' in source
    assert "op.create_table(" not in source and "op.execute" not in source.partition("def downgrade")[0]


@pytest.mark.skipif(os.environ.get("BRUTOR_PG_TESTS") != "1", reason="needs BRUTOR_PG_TESTS=1")
def test_a_filled_database_keeps_every_row_as_it_was():
    root = Path(__file__).resolve().parents[1]
    for url in throwaway_pg_database("forgotten"):
        def alembic(*args):
            proc = subprocess.run([sys.executable, "-m", "alembic", *args], cwd=root,
                                  env={**os.environ, "DATABASE_URL": url}, capture_output=True, text=True, timeout=600)
            assert proc.returncode == 0, proc.stderr[-4000:]

        engine = create_engine(url, future=True)

        def ask(sql, **params):
            with engine.begin() as c:
                result = c.execute(text(sql), params)
                return [dict(r._mapping) for r in result] if result.returns_rows else None

        def password(id_, account="admin-2", by="admin-1"):
            ask(_PASSWORD, id=id_, tenant="t-1", kind="password", account=account, by=by, ended=None, why=None)

        def forgotten(id_, account=None, email=None, typed="sealed", kind="forgotten", by=None, ended=None, why=None):
            ask(_FORGOTTEN, id=id_, kind=kind, email=email, typed=typed, account=account, by=by, ended=ended, why=why)

        found = {"account": "admin-2", "email": "bob@b.example", "typed": None}
        try:
            alembic("upgrade", PREVIOUS)
            ask(_TENANT, id="t-1")
            ask(_INVITE, id="inv-1", tenant="t-1", kind="first", job=None, ended=None, why=None)
            password("inv-2")
            rows = ask("SELECT * FROM admin_invitations ORDER BY id")
            alembic("upgrade", REVISION)
            assert ask("SELECT * FROM admin_invitations ORDER BY id") == [{**row, "sealed_name": None} for row in rows]
            # The release before writes to it, under the rules it had.
            password("inv-3", account="admin-3")
            for wrong in ({}, {"account": None}, {"account": "admin-4", "by": None}):
                with pytest.raises(IntegrityError):
                    password("inv-9", **wrong)
            # What was typed, or an account; several for one, beside the colleague's.
            forgotten("inv-4")
            forgotten("inv-5", **found)
            forgotten("inv-6", **found)
            forgotten("inv-7", **found, ended="2026-12-29", why="no_factor")
            for wrong in ({**found, "typed": "sealed"}, {**found, "email": None}, {**found, "account": None}, {"typed": None},
                          {**found, "by": "admin-1"}, {"kind": "password", "by": "admin-1"}, {"kind": "first"}):
                with pytest.raises(IntegrityError):
                    forgotten("inv-9", **wrong)
            alembic("downgrade", PREVIOUS)
            assert ask("SELECT * FROM admin_invitations WHERE id IN ('inv-1', 'inv-2') ORDER BY id") == rows
            assert ask("SELECT count(*) AS n FROM admin_invitations") == [{"n": 3}]
        finally:
            engine.dispose()
