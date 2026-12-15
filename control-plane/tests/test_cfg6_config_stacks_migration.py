# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The revision of the stored `Stack` kind: `config_stacks`.

* It follows `cfg5_group_bindings`, and its id fits the version table's
  VARCHAR(32).
* The model states what it creates: the columns, the tenant's cascade, one
  stack of a name per tenant, the name and description bounds.
* The schema refuses a second stack of one name in a tenant (the same name
  in another tenant is another stack); on Postgres, a name that is not a DNS
  label too, and it downgrades and upgrades again.
"""

from __future__ import annotations

import importlib.util
import os
from pathlib import Path

import pytest

VERSIONS = Path(__file__).resolve().parents[1] / "alembic" / "versions"
REVISION = "cfg6_config_stacks"
PREVIOUS = "cfg5_group_bindings"


def _revision():
    (path,) = VERSIONS.glob(f"*_{REVISION}.py")
    spec = importlib.util.spec_from_file_location(REVISION, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_it_follows_the_group_bindings_revision():
    from alembic.config import Config
    from alembic.script import ScriptDirectory

    module = _revision()
    assert (module.revision, module.down_revision) == (REVISION, PREVIOUS)
    assert len(REVISION) <= 32 and not REVISION.startswith("rt")
    root = Path(__file__).resolve().parents[1]
    config = Config(str(root / "alembic.ini"))
    config.set_main_option("script_location", str(root / "alembic"))
    # A later revision follows it; the head is that one's test's.
    assert ScriptDirectory.from_config(config).get_revision(REVISION).down_revision == PREVIOUS


def test_the_model_says_what_the_revision_creates():
    from app.database.models.config_stack import ConfigStack

    table = ConfigStack.__table__
    assert set(table.c.keys()) == {"id", "tenant_id", "name", "description", "labels", "prune", "generated_by",
                                   "created_at", "updated_at"}
    (fk,) = table.c.tenant_id.foreign_keys
    assert (fk.target_fullname, fk.ondelete) == ("tenants.id", "CASCADE")
    assert not table.c.prune.nullable and table.c.generated_by.type.length == 128 and table.c.name.type.length == 63
    names = {c.name for c in table.constraints}
    assert {"uq_config_stacks_tenant_name", "ck_config_stacks_name_length", "ck_config_stacks_description_length",
            "ck_config_stacks_name"} <= names


@pytest.fixture()
def h():
    from tests.admin_endpoint_harness import build_admin_harness

    harness = build_admin_harness([])
    yield harness
    harness.close()


def test_a_stacks_name_is_unique_in_its_tenant(h):
    from sqlalchemy.exc import IntegrityError

    from app.database.models.config_stack import ConfigStack

    with h.Factory() as s:
        s.add(ConfigStack(id="cfgstk-1", tenant_id="t1", name="lending"))
        s.add(ConfigStack(id="cfgstk-2", tenant_id="t2", name="lending"))
        s.commit()
        assert s.get(ConfigStack, "cfgstk-1").prune is False
        s.add(ConfigStack(id="cfgstk-3", tenant_id="t1", name="lending"))
        with pytest.raises(IntegrityError):
            s.commit()


@pytest.fixture(scope="module")
def engine():
    import subprocess
    import sys

    from sqlalchemy import create_engine

    from tests.admin_endpoint_harness import throwaway_pg_database

    for url in throwaway_pg_database("cfg6_config_stacks_mig"):
        env = {**os.environ, "DATABASE_URL": url}
        root = Path(__file__).resolve().parents[1]

        def alembic(verb, target):
            proc = subprocess.run([sys.executable, "-m", "alembic", verb, target], cwd=root, env=env,
                                  capture_output=True, text=True, timeout=900)
            assert proc.returncode == 0, proc.stderr[-4000:]

        alembic("upgrade", REVISION)
        engine = create_engine(url, future=True)
        yield engine, alembic
        engine.dispose()


pg = pytest.mark.skipif(os.environ.get("BRUTOR_PG_TESTS") != "1",
                        reason="needs Postgres; set BRUTOR_PG_TESTS=1")


@pg
class TestOnPostgres:
    def test_the_schema_refuses_what_the_models_refuse(self, engine):
        from sqlalchemy import text
        from sqlalchemy.exc import DataError, IntegrityError

        e, _ = engine
        with e.begin() as conn:
            conn.execute(text("INSERT INTO tenants (id, name, display_name, primary_contact_email, is_active, is_default, "
                              "is_trial, suspended, features, settings) VALUES ('cfg6', 'cfg6', 'CFG6', 'cfg6@example.com', true, false, "
                              "false, false, '{}', '{}')"))
            conn.execute(text("INSERT INTO config_stacks (id, tenant_id, name) VALUES ('cfg6-1', 'cfg6', 'lending')"))
        # A duplicate or a name off the DNS-label rule breaks a constraint; a
        # value longer than its column is refused by the column type itself.
        for name in ("lending", "Lending", "-x", "a" * 64):
            with pytest.raises((IntegrityError, DataError)), e.begin() as conn:
                conn.execute(text("INSERT INTO config_stacks (id, tenant_id, name) VALUES ('cfg6-2', 'cfg6', :n)"),
                             {"n": name})
        with pytest.raises((IntegrityError, DataError)), e.begin() as conn:
            conn.execute(text("INSERT INTO config_stacks (id, tenant_id, name, description) "
                              "VALUES ('cfg6-3', 'cfg6', 'other', :d)"), {"d": "x" * 1025})

    def test_it_downgrades_and_upgrades_again(self, engine):
        from sqlalchemy import inspect

        e, alembic = engine
        alembic("downgrade", PREVIOUS)
        assert "config_stacks" not in inspect(e).get_table_names()
        alembic("upgrade", REVISION)
        assert "config_stacks" in inspect(e).get_table_names()
