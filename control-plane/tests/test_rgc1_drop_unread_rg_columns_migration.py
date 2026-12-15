# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The revision that drops the routing-group columns nothing reads.

* It follows `r31_saml_scim_leftovers` (the other revision of this
  release), and its id fits the version table's VARCHAR(32). The one head is
  `test_alembic_single_head.py`'s to hold.
* The model no longer states the dropped columns, and keeps
  `required_capabilities`, which the gateway reads.
* On Postgres, the columns are gone after the upgrade and back after a
  downgrade, and it upgrades again.
"""

from __future__ import annotations

import importlib.util
import os
from pathlib import Path

import pytest

VERSIONS = Path(__file__).resolve().parents[1] / "alembic" / "versions"
REVISION = "rgc1_drop_unread_rg_columns"
PREVIOUS = "r31_saml_scim_leftovers"
DROPPED = {
    "content_policy_fallbacks",
    "retry_policy",
    "allowed_fails_policy",
    "routing_max_retries",
    "routing_retry_delay",
    "ttl_for_blocked_models",
    "router_settings",
    "alerting_enabled",
    "alerting_threshold",
    "alerting_webhook_url",
    "alerting_config",
}


def _revision():
    (path,) = VERSIONS.glob(f"*_{REVISION}.py")
    spec = importlib.util.spec_from_file_location(REVISION, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_it_follows_the_saml_scim_leftovers_revision():
    module = _revision()
    assert (module.revision, module.down_revision) == (REVISION, PREVIOUS)
    assert len(REVISION) <= 32


def test_the_model_says_what_the_revision_leaves():
    from app.database.models.llm_routing_group import LLMRoutingGroup

    columns = set(LLMRoutingGroup.__table__.c.keys())
    assert not (columns & DROPPED)
    assert "required_capabilities" in columns


@pytest.fixture(scope="module")
def engine():
    import subprocess
    import sys

    from sqlalchemy import create_engine

    from tests.admin_endpoint_harness import throwaway_pg_database

    for url in throwaway_pg_database("rgc1_drop_unread_rg_mig"):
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


def _columns(engine) -> set[str]:
    from sqlalchemy import inspect

    return {c["name"] for c in inspect(engine).get_columns("llm_routing_group")}


pg = pytest.mark.skipif(os.environ.get("BRUTOR_PG_TESTS") != "1",
                        reason="needs Postgres; set BRUTOR_PG_TESTS=1")


@pg
def test_postgres_drops_the_columns_and_downgrades_and_upgrades_again(engine):
    eng, alembic = engine
    assert not (_columns(eng) & DROPPED)
    assert "required_capabilities" in _columns(eng)
    alembic("downgrade", PREVIOUS)
    eng.dispose()
    assert DROPPED <= _columns(eng)
    alembic("upgrade", REVISION)
    eng.dispose()
    assert not (_columns(eng) & DROPPED)
