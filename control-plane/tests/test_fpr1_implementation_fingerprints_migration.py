# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The revision that makes the implementation fingerprint independent of a run's shape.

* It follows `skl6_mcp_distribution`.
* `ai_system_runs.implementation_fingerprint` (one hash per run over its first
  User-Agent, MCP clientInfo and instructions together) is gone;
  `ai_system_runs.implementation_fingerprints` (JSONB, per component) is there.
* Its downgrade brings the old column back, and the upgrade runs again.
"""

from __future__ import annotations

import importlib.util
import os
from pathlib import Path

import pytest

VERSIONS = Path(__file__).resolve().parents[1] / "alembic" / "versions"
REVISION = "fpr1_implementation_fingerprints"
PREVIOUS = "skl6_mcp_distribution"


def _revision():
    (path,) = VERSIONS.glob(f"*_{REVISION}.py")
    spec = importlib.util.spec_from_file_location(REVISION, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_it_follows_the_mcp_distribution_revision():
    module = _revision()
    assert (module.revision, module.down_revision) == (REVISION, PREVIOUS)


def test_the_model_carries_the_per_component_column_only():
    from app.database.models.ai_system_run import AISystemRun

    cols = AISystemRun.__table__.c
    assert "implementation_fingerprints" in cols and "implementation_fingerprint" not in cols


@pytest.fixture(scope="module")
def engine():
    import subprocess
    import sys

    from sqlalchemy import create_engine

    from tests.admin_endpoint_harness import throwaway_pg_database

    for url in throwaway_pg_database("fpr1_mig"):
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


def _columns(c):
    from sqlalchemy import text

    return dict(c.execute(text(
        "SELECT column_name, data_type FROM information_schema.columns "
        "WHERE table_name = 'ai_system_runs' AND column_name LIKE 'implementation_fingerprint%'")).all())


@pg
class TestOnPostgres:
    def test_the_column_is_per_component_jsonb(self, engine):
        e, _ = engine
        with e.connect() as c:
            assert _columns(c) == {"implementation_fingerprints": "jsonb"}

    def test_it_downgrades_and_upgrades_again(self, engine):
        e, alembic = engine
        alembic("downgrade", PREVIOUS)
        with e.connect() as c:
            assert _columns(c) == {"implementation_fingerprint": "character varying"}
        alembic("upgrade", REVISION)
        with e.connect() as c:
            assert _columns(c) == {"implementation_fingerprints": "jsonb"}
