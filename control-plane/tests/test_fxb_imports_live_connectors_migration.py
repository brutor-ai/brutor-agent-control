# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Traffic Data Import connectors, in the schema.

* `usage_import_connectors` holds one import of one vendor API into one
  provider; a provider carries at most one connector per import.
* The import settings are gone from `llm_providers`, and the copied adapter
  descriptor from `llm_provider_catalog` (`supports_usage_import` stays).
* The checkpoint belongs to a connector (deleted with it); a run names its
  connector, and its history stays when the connector is deleted.

`tests/test_alembic_head_is_the_models_schema.py` proves the revision and the
models build the same schema; the Postgres-gated class applies the revision,
its downgrade and the revision again on a fresh database and probes each
rule with rows it must refuse or keep.
"""

from __future__ import annotations

import importlib.util
import os
import subprocess
import sys
from pathlib import Path

import pytest

VERSIONS = Path(__file__).resolve().parents[1] / "alembic" / "versions"
REVISION = "fxb_imports_live_connectors"


def _revision_path() -> Path:
    (path,) = VERSIONS.glob(f"*_{REVISION}.py")
    return path


def _revision():
    spec = importlib.util.spec_from_file_location(REVISION, _revision_path())
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TestRevision:
    def test_it_follows_the_replay_contract(self):
        module = _revision()
        assert (module.revision, module.down_revision) == (REVISION, "fxb_skills_risk_classes")

    def test_the_chain_stays_linear_after_it(self):
        after = [
            p for p in VERSIONS.glob("*.py")
            if f'down_revision: Union[str, None] = "{REVISION}"' in p.read_text()
        ]
        # One chain: at most one revision follows it (tests/test_alembic_single_head.py
        # holds the one head).
        assert len(after) <= 1, after

    def test_its_downgrade_puts_the_provider_columns_back(self):
        up, down = _revision_path().read_text().split("def downgrade", 1)
        assert 'op.create_table(\n        "usage_import_connectors"' in up
        assert 'op.drop_table("usage_import_connectors")' in down
        for column in ("import_enabled", "import_credentials_encrypted", "import_scope", "import_api"):
            assert f'"{column}"' in down, column


@pytest.fixture(scope="module")
def engine():
    from sqlalchemy import create_engine, text

    from tests.admin_endpoint_harness import throwaway_pg_database

    for url in throwaway_pg_database("imports_live_connectors"):
        env = {**os.environ, "DATABASE_URL": url}
        root = Path(__file__).resolve().parents[1]

        def alembic(verb, target):
            proc = subprocess.run(
                [sys.executable, "-m", "alembic", verb, target],
                cwd=root, env=env, capture_output=True, text=True, timeout=600,
            )
            assert proc.returncode == 0, proc.stderr[-4000:]

        alembic("upgrade", "head")
        alembic("downgrade", "fxb_skills_risk_classes")
        alembic("upgrade", "head")
        engine = create_engine(url, future=True)
        with engine.begin() as c:
            c.execute(text(
                "INSERT INTO tenants (id, name, display_name, primary_contact_email, is_active, "
                "is_default, is_trial, suspended, features, settings) VALUES ('t1','t1','T1',"
                "'a@t1.example',true,false,false,false,'{}','{}')"
            ))
            c.execute(text(
                "INSERT INTO llm_providers (id, tenant_id, key, display_name, enabled, is_system) "
                "VALUES ('prov-1','t1','anthropic','Anthropic',true,false)"
            ))
            c.execute(text(
                "INSERT INTO usage_import_connectors (id, tenant_id, provider_id, import_api) "
                "VALUES ('impcon-a','t1','prov-1','anthropic_admin_usage'),"
                "       ('impcon-e','t1','prov-1','anthropic_enterprise_analytics')"
            ))
        yield engine
        engine.dispose()


@pytest.mark.skipif(
    os.environ.get("BRUTOR_PG_TESTS") != "1",
    reason="needs Postgres; set BRUTOR_PG_TESTS=1 (and BRUTOR_PG_TEST_URL for a non-default server)",
)
class TestOnPostgres:
    def _refused(self, engine, sql: str) -> bool:
        from sqlalchemy import text
        from sqlalchemy.exc import IntegrityError

        with engine.connect() as c:
            tx = c.begin()
            try:
                c.execute(text(sql))
            except IntegrityError:
                tx.rollback()
                return True
            tx.rollback()
            return False

    def test_two_imports_side_by_side_and_one_of_each(self, engine):
        assert self._refused(
            engine,
            "INSERT INTO usage_import_connectors (id, tenant_id, provider_id, import_api) "
            "VALUES ('impcon-dup','t1','prov-1','anthropic_admin_usage')",
        )

    def test_the_provider_and_catalog_no_longer_hold_import_settings(self, engine):
        from sqlalchemy import inspect

        insp = inspect(engine)
        provider = {c["name"] for c in insp.get_columns("llm_providers")}
        assert not {c for c in provider if c.startswith("import_")}
        catalog = {c["name"] for c in insp.get_columns("llm_provider_catalog")}
        assert "supports_usage_import" in catalog
        assert not {"import_api", "import_endpoint_tmpl", "import_capabilities"} & catalog

    def test_a_run_keeps_its_history_when_the_connector_goes(self, engine):
        from sqlalchemy import text

        with engine.begin() as c:
            c.execute(text(
                "INSERT INTO usage_import_checkpoints (connector_id, tenant_id) VALUES ('impcon-e','t1')"
            ))
            c.execute(text(
                "INSERT INTO usage_import_run_logs (id, tenant_id, provider_id, connector_id, trigger, status) "
                "VALUES ('impru-1','t1','prov-1','impcon-e','manual','success')"
            ))
            c.execute(text("DELETE FROM usage_import_connectors WHERE id = 'impcon-e'"))
            assert c.execute(text("SELECT connector_id FROM usage_import_run_logs WHERE id = 'impru-1'")).scalar() is None
            assert c.execute(text("SELECT count(*) FROM usage_import_checkpoints")).scalar() == 0
