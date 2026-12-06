# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The revision that keys prompt-cache bindings by a surrogate id.

* It follows `aid1_approved_builds` and is the one head.
* The models state what it creates: an `id` key, one default per group,
  one override per group and model.
* On Postgres: a policy is a group's default and the override of two of
  its models at once; a second default of a group, or a second override of
  a group's model, is refused; it downgrades and upgrades again.
"""

from __future__ import annotations

import importlib.util
import os
from pathlib import Path

import pytest

VERSIONS = Path(__file__).resolve().parents[1] / "alembic" / "versions"
REVISION = "pc1_prompt_cache_binding_keys"
PREVIOUS = "aid1_approved_builds"
TABLE = "resource_group_prompt_cache_policies"


def _revision():
    (path,) = VERSIONS.glob(f"*_{REVISION}.py")
    spec = importlib.util.spec_from_file_location(REVISION, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_it_follows_the_approved_builds_revision_and_is_the_head():
    from alembic.config import Config
    from alembic.script import ScriptDirectory

    module = _revision()
    assert (module.revision, module.down_revision) == (REVISION, PREVIOUS)
    root = Path(__file__).resolve().parents[1]
    config = Config(str(root / "alembic.ini"))
    config.set_main_option("script_location", str(root / "alembic"))
    script = ScriptDirectory.from_config(config)
    (head,) = script.get_heads()
    assert REVISION in {r.revision for r in script.walk_revisions("base", head)}


def test_the_models_say_what_the_revision_creates():
    from app.database.models.prompt_cache_policy import resource_group_prompt_cache_policies as table

    assert [c.name for c in table.primary_key.columns] == ["id"]
    indexes = {i.name: i for i in table.indexes}
    assert [c.name for c in indexes["uq_rgpcp_group_default"].columns] == ["resource_group_id"]
    assert [c.name for c in indexes["uq_rgpcp_group_model"].columns] == ["resource_group_id", "model_id"]
    assert indexes["uq_rgpcp_group_default"].unique and indexes["uq_rgpcp_group_model"].unique


@pytest.fixture(scope="module")
def engine():
    import subprocess
    import sys

    from sqlalchemy import create_engine

    from tests.admin_endpoint_harness import throwaway_pg_database

    for url in throwaway_pg_database("pc1_binding_keys_mig"):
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


def _seed(conn):
    from sqlalchemy import text

    conn.execute(text("INSERT INTO tenants (id, name, display_name, primary_contact_email, is_active, is_default, "
                      "is_trial, suspended, features, settings) VALUES ('pc1', 'pc1', 'PC1', 'pc1@example.com', true, "
                      "false, false, false, '{}', '{}')"))
    conn.execute(text("INSERT INTO resource_groups (id, tenant_id, name, hierarchy_level, inherit_from_parent, "
                      "is_active, is_system, group_type) VALUES ('pc1-g', 'pc1', 'g', 0, true, true, false, "
                      "'CUSTOM')"))
    conn.execute(text("INSERT INTO prompt_cache_policies (id, tenant_id, name) VALUES ('pc1-a', 'pc1', 'a'), "
                      "('pc1-b', 'pc1', 'b')"))
    conn.execute(text("INSERT INTO llm_providers (id, tenant_id, key, display_name) "
                      "VALUES ('pc1-p', 'pc1', 'pc1-provider', 'PC1 provider')"))
    conn.execute(text("INSERT INTO llm_model (id, tenant_id, name, provider_id, model_name, mode, "
                      "api_url_auto_discovered) VALUES ('pc1-m1', 'pc1', 'm1', 'pc1-p', 'm1', 'chat', false), "
                      "('pc1-m2', 'pc1', 'm2', 'pc1-p', 'm2', 'chat', false)"))


@pg
class TestOnPostgres:
    def test_one_default_per_group_and_one_override_per_group_and_model(self, engine):
        from sqlalchemy import text
        from sqlalchemy.exc import IntegrityError

        e, _ = engine
        with e.begin() as conn:
            _seed(conn)
        models = ["pc1-m1", "pc1-m2"]
        with e.begin() as conn:
            conn.execute(text(f"INSERT INTO {TABLE} (resource_group_id, prompt_cache_policy_id, model_id) VALUES "
                              "('pc1-g', 'pc1-a', NULL), ('pc1-g', 'pc1-a', :m1), ('pc1-g', 'pc1-a', :m2)"),
                         {"m1": models[0], "m2": models[1]})
        with pytest.raises(IntegrityError), e.begin() as conn:
            conn.execute(text(f"INSERT INTO {TABLE} (resource_group_id, prompt_cache_policy_id, model_id) VALUES "
                              "('pc1-g', 'pc1-b', NULL)"))
        with pytest.raises(IntegrityError), e.begin() as conn:
            conn.execute(text(f"INSERT INTO {TABLE} (resource_group_id, prompt_cache_policy_id, model_id) VALUES "
                              "('pc1-g', 'pc1-b', :m1)"), {"m1": models[0]})

    def test_it_downgrades_and_upgrades_again(self, engine):
        from sqlalchemy import inspect

        e, alembic = engine
        alembic("downgrade", PREVIOUS)
        assert inspect(e).get_pk_constraint(TABLE)["constrained_columns"] == ["resource_group_id",
                                                                              "prompt_cache_policy_id"]
        alembic("upgrade", REVISION)
        assert inspect(e).get_pk_constraint(TABLE)["constrained_columns"] == ["id"]
