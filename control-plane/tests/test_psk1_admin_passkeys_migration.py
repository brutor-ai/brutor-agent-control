# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Passkeys of administrators: two new tables and four new columns, and an
installation that is there keeps every setting. The Postgres-gated test
applies the revision to a database with rows, writes to it as the release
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

REVISION, PREVIOUS = "psk1_admin_passkeys", "cnt1_call_counts"
_PASSKEY = (
    "INSERT INTO admin_passkeys (id, principal, admin_id, tenant_id, rp_id, credential_id, public_key, "
    "backup_eligible, backed_up, transports, name) VALUES (:id, 'tenant', 'a', :tenant, :rp, 'x', 'k', false, false, '[]', 'Mac')"
)


def test_it_follows_the_last_revision_and_only_adds():
    (path,) = VERSIONS.glob(f"*_{REVISION}.py")
    source = path.read_text(encoding="utf-8")
    assert f'down_revision: Union[str, None] = "{PREVIOUS}"' in source
    upgrade = source.split("def upgrade()", 1)[1].split("def downgrade()", 1)[0]
    assert "drop" not in upgrade and "alter" not in upgrade and "op.execute" not in upgrade


@pytest.mark.skipif(os.environ.get("BRUTOR_PG_TESTS") != "1", reason="needs BRUTOR_PG_TESTS=1")
def test_a_filled_database_keeps_every_row_and_setting_as_it_was():
    root = Path(__file__).resolve().parents[1]
    for url in throwaway_pg_database("passkeys"):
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
            ask("UPDATE tenants SET mfa_policy = 'required_all' WHERE id = 't-02'")
            ask("INSERT INTO platform_settings (id) VALUES ('platform')")
            before = ask("SELECT * FROM tenants ORDER BY id")
            alembic("upgrade", REVISION)
            after = ask("SELECT * FROM tenants ORDER BY id")
            assert [row.pop("passkeys_only_app_until") for row in after] == [None] * 3 and after == before
            assert [row["mfa_policy"] for row in after] == ["optional", "optional", "required_all"]
            assert ask("SELECT system_admin_second_factor_required AS r FROM platform_settings") == [{"r": None}]
            # The release before, still running, writes and deletes.
            ask(_TENANT, id="t-late")
            # A credential is one person's at one address, and may be at two.
            ask(_PASSKEY, id="1", tenant="t-01", rp="a.example")
            ask(_PASSKEY, id="2", tenant="t-02", rp="b.example")
            with pytest.raises(IntegrityError):
                ask(_PASSKEY, id="3", tenant="t-02", rp="a.example")
            # They go with their tenant.
            ask("DELETE FROM tenants WHERE id = 't-01'")
            assert ask("SELECT id FROM admin_passkeys") == [{"id": "2"}]
            alembic("downgrade", PREVIOUS)
            assert ask("SELECT to_regclass('admin_passkeys') AS t, to_regclass('admin_passkey_challenges') AS c") == [{"t": None, "c": None}]
            assert ask("SELECT * FROM tenants WHERE id = 't-02'") == [before[2]]
        finally:
            engine.dispose()
