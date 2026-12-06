# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A host tool can be a fact source: the extractor CHECK holds its action.

`ck_run_fact_extractors_action` holds `host:<tool>` beside the Community fact
sources (an MCP tool, a skill, an A2A agent). `host:` is shared vocabulary:
the one schema holds it, the Community validators refuse it, and only the
Enterprise runtime hooks register the host fact source. The other families stay refused.

`tests/test_alembic_head_is_the_models_schema.py` proves the revision and the
models build the same CHECK; the Postgres-gated class applies the revision to
a fresh database, downgrades it to the previous revision (where `host:` is
refused again), applies it again, and probes the CHECK.
"""

from __future__ import annotations

import importlib.util
import os
from pathlib import Path

import pytest

from app.constants.run_policies import FACT_EXTRACTOR_ACTION_PATTERN

VERSIONS = Path(__file__).resolve().parents[1] / "alembic" / "versions"
REVISION = "a023_host_fact_sources"
PREVIOUS = "a022_totp_last_step"


def _revision_path() -> Path:
    (path,) = VERSIONS.glob(f"*_{REVISION}.py")
    return path


def _revision():
    spec = importlib.util.spec_from_file_location(REVISION, _revision_path())
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TestRevision:
    def test_it_follows_the_totp_step(self):
        module = _revision()
        assert (module.revision, module.down_revision) == (REVISION, PREVIOUS)
        assert len(module.revision) <= 32

    def test_the_chain_stays_single_headed_through_it(self):
        from alembic.config import Config
        from alembic.script import ScriptDirectory

        config = Config(str(VERSIONS.parents[1] / "alembic.ini"))
        config.set_main_option("script_location", str(VERSIONS.parent))
        script = ScriptDirectory.from_config(config)
        (head,) = script.get_heads()
        assert REVISION in {r.revision for r in script.iterate_revisions(head, "base")}

    def test_it_migrates_no_data(self):
        text = _revision_path().read_text()
        for verb in ("op.bulk_insert", "INSERT INTO", "UPDATE ", "DELETE FROM"):
            assert verb not in text, verb

    def test_the_model_holds_the_revision_pattern(self):
        module = _revision()
        assert module.PATTERN == FACT_EXTRACTOR_ACTION_PATTERN
        assert module.PREVIOUS_PATTERN == "^(mcp:[^/]+/.+|skill:.+|a2a:.+)$"


_FACTS = "CAST('[{\"name\": \"verified\", \"path\": \"/verified\", \"type\": \"boolean\"}]' AS JSONB)"
#: At head an extractor has its name (cfg3_group_extractor_names, after this revision).
_EXTRACTOR = (
    "INSERT INTO run_fact_extractors (id, tenant_id, group_id, name, action, phase, facts) "
    f"VALUES ('rfx_1','t1','sys-1','extractor-1',:action,'response',{_FACTS})"
)
#: At the previous revision the table has no name yet.
_EXTRACTOR_AT_PREVIOUS = (
    "INSERT INTO run_fact_extractors (id, tenant_id, group_id, action, phase, facts) "
    f"VALUES ('rfx_1','t1','sys-1',:action,'response',{_FACTS})"
)

# (action, refused at head, refused at the previous revision)
CASES = [
    ("mcp:brutor-demo-credit-bureau/bureau_verify_identity", False, False),
    ("skill:credit-score", False, False),
    ("a2a:kyc-agent", False, False),
    ("host:verify_identity", False, True),
    ("host:shell", False, True),
    ("host:", True, True),
    ("system:lookup", True, True),
    ("llm:gpt-4o", True, True),
    ("model:lookup", True, True),
    ("hosted:x", True, True),
    ("lookup", True, True),
]


@pytest.fixture(scope="module")
def database():
    import subprocess
    import sys

    from sqlalchemy import create_engine, text

    from tests.admin_endpoint_harness import throwaway_pg_database

    for url in throwaway_pg_database("host_fact_sources"):
        if url is None:
            pytest.skip("needs BRUTOR_PG_TESTS=1")
        env = {**os.environ, "DATABASE_URL": url}
        root = Path(__file__).resolve().parents[1]

        def alembic(*args):
            proc = subprocess.run([sys.executable, "-m", "alembic", *args], cwd=root, env=env,
                                  capture_output=True, text=True, timeout=600)
            assert proc.returncode == 0, proc.stderr[-4000:]

        alembic("upgrade", "head")
        engine = create_engine(url, future=True)
        with engine.begin() as c:
            c.execute(text(
                "INSERT INTO tenants (id, name, display_name, primary_contact_email, is_active, "
                "is_default, is_trial, suspended, features, settings) VALUES ('t1','t1','T1',"
                "'a@t1.example',true,false,false,false,'{}','{}')"
            ))
            c.execute(text(
                "INSERT INTO resource_groups (id, tenant_id, name, hierarchy_level, "
                "inherit_from_parent, is_active, is_system, group_type, lifecycle_stage) "
                "VALUES ('sys-1','t1','sys',0,true,true,false,'AI_SYSTEM','proposed')"
            ))
        yield engine, alembic
        engine.dispose()


def _refused(engine, action: str, insert: str = _EXTRACTOR) -> bool:
    from sqlalchemy import text
    from sqlalchemy.exc import IntegrityError

    with engine.connect() as c:
        tx = c.begin()
        try:
            c.execute(text(insert), {"action": action})
        except IntegrityError:
            tx.rollback()
            return True
        tx.rollback()
        return False


@pytest.mark.skipif(os.environ.get("BRUTOR_PG_TESTS") != "1", reason="needs BRUTOR_PG_TESTS=1")
class TestOnPostgres:
    def test_the_check_at_head_previous_and_head_again(self, database):
        engine, alembic = database
        assert [(a, _refused(engine, a)) for a, _, _ in CASES] == [(a, at_head) for a, at_head, _ in CASES]
        alembic("downgrade", PREVIOUS)
        assert [(a, _refused(engine, a, _EXTRACTOR_AT_PREVIOUS)) for a, _, _ in CASES] == [
            (a, before) for a, _, before in CASES
        ]
        alembic("upgrade", "head")
        assert [(a, _refused(engine, a)) for a, _, _ in CASES] == [(a, at_head) for a, at_head, _ in CASES]

    def test_a_downgrade_is_refused_while_a_host_extractor_exists(self, database):
        from sqlalchemy import text

        engine, alembic = database
        with engine.begin() as c:
            c.execute(text(_EXTRACTOR), {"action": "host:verify_identity"})
        try:
            import subprocess
            import sys

            proc = subprocess.run(
                [sys.executable, "-m", "alembic", "downgrade", PREVIOUS],
                cwd=Path(__file__).resolve().parents[1],
                env={**os.environ, "DATABASE_URL": engine.url.render_as_string(hide_password=False)},
                capture_output=True, text=True, timeout=600,
            )
            # The previous CHECK cannot hold the row: the downgrade fails and
            # changes nothing (no extractor is deleted to make it pass).
            assert proc.returncode != 0
            assert "ck_run_fact_extractors_action" in proc.stderr
            with engine.connect() as c:
                left = c.execute(text("SELECT count(*) FROM run_fact_extractors WHERE action LIKE 'host:%'")).scalar()
            assert left == 1
        finally:
            with engine.begin() as c:
                c.execute(text("DELETE FROM run_fact_extractors WHERE action LIKE 'host:%'"))
