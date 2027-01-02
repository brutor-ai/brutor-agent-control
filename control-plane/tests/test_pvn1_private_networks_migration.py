# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Private networks are four new tables and two columns, and touch nothing else.
The Postgres-gated test applies the revision to a database with rows, writes to
it as the release before does, and takes it back.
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

REVISION, PREVIOUS = "pvn1_private_networks", "adl1_allowed_addresses"
TABLES = ("private_networks", "private_network_addresses", "network_bridges", "network_bridge_enrolments")
_NETWORK = "INSERT INTO private_networks (tenant_id, id, name, created_at, created_by) VALUES (:t, :id, :name, now(), 'a')"
_ADDRESS = ("INSERT INTO private_network_addresses (tenant_id, id, network_id, address, ports, state, changed_at, changed_by) "
            "VALUES (:t, :id, :network, :address, '{443}', :state, now(), 'a')")
_BRIDGE = ("INSERT INTO network_bridges (tenant_id, id, network_id, name, public_key, key_fingerprint, serial_newest, "
           "certificate_until, state, token_by, enrolled_at, revoked_at) "
           "VALUES (:t, :id, :network, :name, 'k', :key, '1', now(), :state, 'a', now(), CASE WHEN :state = 'revoked' THEN now() END)")
_TOKEN = ("INSERT INTO network_bridge_enrolments (tenant_id, id, network_id, public_key, uses_left, expires_at, created_at, created_by) "
          "VALUES (:t, :id, :network, :key, :uses, now(), now(), 'a')")


def test_it_follows_the_last_revision_and_changes_no_row():
    (path,) = VERSIONS.glob(f"*_{REVISION}.py")
    source = path.read_text(encoding="utf-8")
    assert f'down_revision: Union[str, None] = "{PREVIOUS}"' in source
    assert source.count("op.create_table(") == 4 and source.count("op.add_column(") == 2 and "op.execute" not in source


@pytest.mark.skipif(os.environ.get("BRUTOR_PG_TESTS") != "1", reason="needs BRUTOR_PG_TESTS=1")
def test_a_filled_database_keeps_every_row_as_it_was():
    root = Path(__file__).resolve().parents[1]
    for url in throwaway_pg_database("private_networks"):
        def alembic(*args):
            proc = subprocess.run([sys.executable, "-m", "alembic", *args], cwd=root,
                                  env={**os.environ, "DATABASE_URL": url}, capture_output=True, text=True, timeout=600)
            assert proc.returncode == 0, proc.stderr[-4000:]

        engine = create_engine(url, future=True)

        def ask(sql, **params):
            with engine.begin() as c:
                result = c.execute(text(sql), params)
                return [dict(r._mapping) for r in result] if result.returns_rows else None

        def refused(sql, **params):
            with pytest.raises(IntegrityError):
                ask(sql, **params)

        try:
            alembic("upgrade", PREVIOUS)
            for i in range(3):
                ask(_TENANT, id=f"t-{i}")
            ask(_MARKER)
            before = ask("SELECT * FROM tenants ORDER BY id")
            alembic("upgrade", REVISION)
            assert ask("SELECT * FROM tenants ORDER BY id") == [{**row, "bridge_rules": None} for row in before]
            # The release before, still running, writes and deletes.
            ask(_TENANT, id="t-late")
            ask("DELETE FROM tenants WHERE id = 't-0'")

            for tenant in ("t-1", "t-2"):
                ask(_NETWORK, t=tenant, id="n" + tenant, name="Factory")
            refused(_NETWORK, t="t-1", id="n2", name="Factory")
            refused(_NETWORK, t="t-nobody", id="n3", name="x")
            # A row belongs to a network of its own tenant only.
            for sql, more in ((_ADDRESS, {"address": "a.example", "state": "open"}), (_BRIDGE, {"name": "b", "key": "k", "state": "active"}),
                              (_TOKEN, {"key": "k", "uses": 1})):
                refused(sql, t="t-1", id="x", network="nt-2", **more)
                ask(sql, t="t-1", id="x", network="nt-1", **more)
                ask(sql, t="t-2", id="x" if sql is _ADDRESS else "y", network="nt-2", **more)
            refused(_ADDRESS, t="t-1", id="z", network="nt-1", address="a.example", state="open")
            refused(_ADDRESS, t="t-1", id="z", network=None, address="b.example", state="open")
            ask(_ADDRESS, t="t-1", id="z", network=None, address="b.example", state="closed")
            # An id that is asked for alone is one for everybody; a key is one bridge, a name one that works.
            refused(_BRIDGE, t="t-2", id="x", network="nt-2", name="c", key="k2", state="active")
            refused(_TOKEN, t="t-2", id="x", network="nt-2", key="k", uses=1)
            refused(_TOKEN, t="t-1", id="w", network="nt-1", key="k", uses=-1)
            refused(_BRIDGE, t="t-1", id="w", network="nt-1", name="c", key="k", state="active")
            refused(_BRIDGE, t="t-1", id="w", network="nt-1", name="b", key="k3", state="active")
            ask(_BRIDGE, t="t-1", id="w", network="nt-1", name="b", key="k3", state="revoked")
            refused("UPDATE network_bridges SET state = 'revoked' WHERE id = 'x'")
            # A network with addresses does not go; with its tenant everything does.
            refused("DELETE FROM private_networks WHERE id = 'nt-1'")
            ask("DELETE FROM tenants WHERE id = 't-1'")
            for table in TABLES:
                assert {row["tenant_id"] for row in ask(f"SELECT tenant_id FROM {table}")} == {"t-2"}, table
            alembic("downgrade", PREVIOUS)
            for table in TABLES:
                assert ask(f"SELECT to_regclass('{table}') AS t") == [{"t": None}]
            assert ask("SELECT * FROM tenants WHERE id = 't-2'") == [before[2]]
        finally:
            engine.dispose()
