# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The schema of keyed PII placeholders, tool metadata reviews and the
registration scan without a switch.

* `proxy_logs.pii_placeholder_kids` is a nullable JSONB array of key ids
  with a GIN (`jsonb_path_ops`) index for the citation count.
* `tool_metadata_reviews` stores an administrator's acceptance, one row per
  (tenant, server, metadata hash), deleted with its tenant.
* `guardrail_configs.mcp_registration_enabled` is gone.

`tests/test_alembic_head_is_the_models_schema.py` proves the revisions and
the models build the same schema; the Postgres-gated class applies the
revision, its downgrade and the revision again on a fresh database.
"""

from __future__ import annotations

import importlib.util
import os
from pathlib import Path

import pytest

from app.database.models.guardrail_config import GuardrailConfig
from app.database.models.proxy_log import ProxyLog
from app.database.models.tool_metadata_review import ToolMetadataReview

VERSIONS = Path(__file__).resolve().parents[1] / "alembic" / "versions"
REVISION = "fxb_guard_placeholder_key"


def _revision():
    (path,) = VERSIONS.glob(f"*_{REVISION}.py")
    spec = importlib.util.spec_from_file_location(REVISION, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TestRevision:
    def test_it_follows_the_replay_contract(self):
        assert _revision().down_revision == "fxb_sc94_issuer_keys"


class TestModels:
    def test_the_kids_column_is_a_nullable_jsonb_array_with_a_gin_index(self):
        column = ProxyLog.__table__.c.pii_placeholder_kids
        assert column.nullable is True
        (index,) = [i for i in ProxyLog.__table__.indexes if i.name == "ix_proxy_logs_pii_placeholder_kids"]
        assert index.dialect_options["postgresql"]["using"] == "gin"

    def test_a_review_is_unique_per_server_and_metadata(self):
        table = ToolMetadataReview.__table__
        (unique,) = [c for c in table.constraints if c.name == "uq_tool_metadata_reviews_metadata"]
        assert [c.name for c in unique.columns] == ["tenant_id", "resource_type", "resource_id", "metadata_hash"]
        for name in ("reason", "metadata_hash", "findings", "reviewed_by"):
            assert table.c[name].nullable is False, name

    def test_the_registration_switch_is_gone(self):
        assert "mcp_registration_enabled" not in GuardrailConfig.__table__.c


@pytest.fixture(scope="module")
def engine():
    import subprocess
    import sys

    from sqlalchemy import create_engine

    from tests.admin_endpoint_harness import throwaway_pg_database

    for url in throwaway_pg_database("fxb_guard_placeholder_key"):
        env = {**os.environ, "DATABASE_URL": url}
        root = Path(__file__).resolve().parents[1]

        def alembic(verb, target):
            proc = subprocess.run(
                [sys.executable, "-m", "alembic", verb, target],
                cwd=root, env=env, capture_output=True, text=True, timeout=600,
            )
            assert proc.returncode == 0, proc.stderr[-4000:]

        alembic("upgrade", "head")
        alembic("downgrade", "fxb_sc94_issuer_keys")
        alembic("upgrade", "head")
        e = create_engine(url, future=True)
        yield e
        e.dispose()


@pytest.mark.skipif(
    os.environ.get("BRUTOR_PG_TESTS") != "1",
    reason="needs Postgres; set BRUTOR_PG_TESTS=1 (and BRUTOR_PG_TEST_URL for a non-default server)",
)
class TestOnPostgres:
    def test_the_revision_builds_the_columns_the_table_and_drops_the_switch(self, engine):
        from sqlalchemy import inspect

        insp = inspect(engine)
        assert "pii_placeholder_kids" in {c["name"] for c in insp.get_columns("proxy_logs")}
        assert "mcp_registration_enabled" not in {c["name"] for c in insp.get_columns("guardrail_configs")}
        assert "ix_proxy_logs_pii_placeholder_kids" in {i["name"] for i in insp.get_indexes("proxy_logs")}
        assert "tool_metadata_reviews" in insp.get_table_names()
