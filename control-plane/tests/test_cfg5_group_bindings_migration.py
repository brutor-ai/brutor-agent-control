# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The revision of the group bindings: derived routing-group member rows and
unique virtual-server names.

* It follows `pc1_prompt_cache_binding_keys`, and its id
  fits the version table's VARCHAR(32).
* The models state what it creates: `bound_via_routing_group_id` (cascading
  with the routing group), `ck_rg_llm_models_derived`, the index, and
  `uq_virtual_servers_tenant_name` in place of the plain lookup index.
* The schema refuses a derived row that is visible in the picker or is also
  a feature's row, and a second virtual server of one name in a tenant (the
  same name in another tenant is another server).
* On Postgres: it upgrades, refuses the same, and downgrades and upgrades
  again.
"""

from __future__ import annotations

import importlib.util
import os
from pathlib import Path

import pytest

VERSIONS = Path(__file__).resolve().parents[1] / "alembic" / "versions"
REVISION = "cfg5_group_bindings"
PREVIOUS = "pc1_prompt_cache_binding_keys"


def _revision():
    (path,) = VERSIONS.glob(f"*_{REVISION}.py")
    spec = importlib.util.spec_from_file_location(REVISION, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_it_follows_the_prompt_cache_revision():
    from alembic.config import Config
    from alembic.script import ScriptDirectory

    module = _revision()
    assert (module.revision, module.down_revision) == (REVISION, PREVIOUS)
    assert len(REVISION) <= 32
    root = Path(__file__).resolve().parents[1]
    config = Config(str(root / "alembic.ini"))
    config.set_main_option("script_location", str(root / "alembic"))
    # A later revision follows it; the head is that one's test's.
    assert ScriptDirectory.from_config(config).get_revision(REVISION).down_revision == PREVIOUS


def test_the_models_say_what_the_revision_creates():
    from app.database.models.resource_group import resource_group_llm_models as table
    from app.database.models.virtual_server import VirtualServer

    column = table.c.bound_via_routing_group_id
    assert column.nullable
    (fk,) = column.foreign_keys
    assert (fk.target_fullname, fk.ondelete, fk.name) == ("llm_routing_group.id", "CASCADE",
                                                         "fk_rg_llm_models_bound_via")
    assert "ck_rg_llm_models_derived" in {c.name for c in table.constraints}
    assert "ix_rg_llm_models_bound_via" in {i.name for i in table.indexes}
    indexes = {i.name: i for i in VirtualServer.__table__.indexes}
    assert "ix_virtual_servers_tenant_name" not in indexes
    unique = indexes["uq_virtual_servers_tenant_name"]
    assert unique.unique and [c.name for c in unique.columns] == ["tenant_id", "name"]


@pytest.fixture()
def h():
    from tests.admin_endpoint_harness import build_admin_harness

    harness = build_admin_harness([])
    yield harness
    harness.close()


def _derived_row(**over):
    return {"id": "row-1", "resource_group_id": "group-default-t1", "llm_model_id": "m1",
            "bound_via_routing_group_id": "pool", "portal_visible": False, "auto_bound": False, **over}


@pytest.mark.parametrize("over", [{"portal_visible": True}, {"auto_bound": True}])
def test_a_derived_row_is_hidden_and_never_a_features(h, over):
    from sqlalchemy.exc import IntegrityError

    from app.database.models.llm_model import LLModel
    from app.database.models.llm_provider import LlmProvider
    from app.database.models.llm_routing_group import LLMRoutingGroup
    from app.database.models.resource_group import resource_group_llm_models

    with h.Factory() as s:
        s.add(LlmProvider(id="p1", tenant_id="t1", key="openai", display_name="OpenAI", is_system=True))
        s.add(LLMRoutingGroup(id="pool", tenant_id="t1", name="Pool", mode="chat"))
        s.add(LLModel(id="m1", tenant_id="t1", name="m1", provider_id="p1", model_name="gpt", mode="chat",
                      routing_group_id="pool"))
        s.commit()
        s.execute(resource_group_llm_models.insert().values(**_derived_row()))
        s.rollback()
        with pytest.raises(IntegrityError):
            s.execute(resource_group_llm_models.insert().values(**_derived_row(**over)))
        s.rollback()


def test_a_virtual_server_name_is_unique_in_its_tenant(h):
    from sqlalchemy.exc import IntegrityError

    from app.database.models.virtual_server import VirtualServer

    with h.Factory() as s:
        s.add(VirtualServer(id="vs-1", tenant_id="t1", name="desk", owner="a", capabilities={}))
        s.add(VirtualServer(id="vs-2", tenant_id="t2", name="desk", owner="a", capabilities={}))
        s.commit()
        s.add(VirtualServer(id="vs-3", tenant_id="t1", name="desk", owner="a", capabilities={}))
        with pytest.raises(IntegrityError):
            s.commit()


@pytest.fixture(scope="module")
def engine():
    import subprocess
    import sys

    from sqlalchemy import create_engine

    from tests.admin_endpoint_harness import throwaway_pg_database

    for url in throwaway_pg_database("cfg5_group_bindings_mig"):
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
        from sqlalchemy.exc import IntegrityError

        e, _ = engine
        with e.begin() as conn:
            conn.execute(text("INSERT INTO tenants (id, name, display_name, primary_contact_email, is_active, is_default, "
                              "is_trial, suspended, features, settings) VALUES ('cfg5', 'cfg5', 'CFG5', 'cfg5@example.com', true, false, "
                              "false, false, '{}', '{}')"))
            conn.execute(text("INSERT INTO virtual_servers (id, tenant_id, name, capabilities, owner, enabled) "
                              "VALUES ('cfg5-vs', 'cfg5', 'desk', '{}', 'a', true)"))
        with pytest.raises(IntegrityError), e.begin() as conn:
            conn.execute(text("INSERT INTO virtual_servers (id, tenant_id, name, capabilities, owner, enabled) "
                              "VALUES ('cfg5-vs2', 'cfg5', 'desk', '{}', 'a', true)"))

    def test_it_downgrades_and_upgrades_again(self, engine):
        from sqlalchemy import inspect

        e, alembic = engine
        alembic("downgrade", PREVIOUS)
        assert "bound_via_routing_group_id" not in {c["name"] for c in inspect(e).get_columns(
            "resource_group_llm_models")}
        alembic("upgrade", REVISION)
        assert "bound_via_routing_group_id" in {c["name"] for c in inspect(e).get_columns(
            "resource_group_llm_models")}
