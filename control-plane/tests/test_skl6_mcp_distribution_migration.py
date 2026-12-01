# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The revision of standard distribution and the MCP Skills extension flag.

* It follows `skl5_activation`.
* `agent_skills.allow_local_export` is renamed `distribution_enabled` (a
  schema rename: the column keeps its values); no `allow_local_export` stays.
* `tenants.skills_mcp_extension` is false for every tenant.
* The clearance table and its triggers exist: new scan evidence forgets the
  version's clearance, a new policy version the tenant's.
* Its downgrade brings `allow_local_export` back, and the upgrade runs again.
"""

from __future__ import annotations

import importlib.util
import os
from pathlib import Path

import pytest

VERSIONS = Path(__file__).resolve().parents[1] / "alembic" / "versions"
REVISION = "skl6_mcp_distribution"
HASH = "ab" * 32


def _revision():
    (path,) = VERSIONS.glob(f"*_{REVISION}.py")
    spec = importlib.util.spec_from_file_location(REVISION, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_it_follows_the_scan_queue_revision():
    module = _revision()
    assert (module.revision, module.down_revision) == (REVISION, "skl5_activation")


@pytest.fixture(scope="module")
def engine():
    import subprocess
    import sys

    from sqlalchemy import create_engine, text

    from tests.admin_endpoint_harness import throwaway_pg_database

    for url in throwaway_pg_database("skills_mcp_mig"):
        env = {**os.environ, "DATABASE_URL": url}
        root = Path(__file__).resolve().parents[1]

        def alembic(verb, target):
            proc = subprocess.run([sys.executable, "-m", "alembic", verb, target], cwd=root, env=env,
                                  capture_output=True, text=True, timeout=900)
            assert proc.returncode == 0, proc.stderr[-4000:]

        alembic("upgrade", "skl5_activation")
        engine = create_engine(url, future=True)
        with engine.begin() as c:
            c.execute(text(
                "INSERT INTO tenants (id, name, display_name, primary_contact_email, is_active, is_default, "
                "is_trial, suspended, features, settings) VALUES ('t1','t1','T1','a@t1.example',true,false,"
                "false,false,'{}','{}')"))
            for sid, export in (("sk-on", True), ("sk-off", False)):
                c.execute(text(
                    "INSERT INTO agent_skills (id, tenant_id, name, description, skill_md_content, skill_md, "
                    "skill_md_hash, version, status, enabled, allow_local_export, disclosure_mode, "
                    "execution_count) VALUES (:id, 't1', :id, 'd', '# md', :md, 'h', '1.0.0', 'DRAFT', true, "
                    ":ex, 'PROGRESSIVE', 0)"),
                    {"id": sid, "ex": export, "md": f'---\nname: "{sid}"\ndescription: "d"\n---\n# md'})
        alembic("upgrade", REVISION)
        yield engine, alembic
        engine.dispose()


pg = pytest.mark.skipif(os.environ.get("BRUTOR_PG_TESTS") != "1",
                        reason="needs Postgres; set BRUTOR_PG_TESTS=1")


@pg
class TestOnPostgres:
    def test_the_switch_is_renamed_and_keeps_its_values(self, engine):
        from sqlalchemy import text

        e, _ = engine
        with e.connect() as c:
            cols = set(c.execute(text("SELECT column_name FROM information_schema.columns "
                                      "WHERE table_name = 'agent_skills'")).scalars())
            assert "distribution_enabled" in cols and "allow_local_export" not in cols
            got = dict(c.execute(text("SELECT id, distribution_enabled FROM agent_skills")).all())
        assert got == {"sk-on": True, "sk-off": False}

    def test_the_extension_is_off_for_every_tenant(self, engine):
        from sqlalchemy import text

        e, _ = engine
        with e.connect() as c:
            assert c.execute(text("SELECT skills_mcp_extension FROM tenants WHERE id = 't1'")).scalar() is False

    def test_a_new_policy_forgets_clearances_and_the_triggers_are_installed(self, engine):
        from sqlalchemy import text

        e, _ = engine

        def clear(c, sid):
            c.execute(text(
                "INSERT INTO agent_skill_distribution_clearances (skill_id, tenant_id, content_hash, admitted, "
                "policy_version, scanner_versions) VALUES (:s, 't1', :h, true, 0, '{}')"), {"s": sid, "h": HASH})

        with e.begin() as c:
            clear(c, "sk-on")
            clear(c, "sk-off")
            # New evidence forgets the version's clearance (exercised end to end,
            # through the scan queue, in test_skill_distribution.py); here: the
            # triggers are installed by the revision.
            triggers = set(c.execute(text(
                "SELECT tgname FROM pg_trigger WHERE tgname LIKE 'trg_skill_clearance_%'")).scalars())
            assert triggers == {"trg_skill_clearance_new_evidence", "trg_skill_clearance_exception",
                                "trg_skill_clearance_policy"}
            c.execute(text(
                "INSERT INTO agent_skill_admission_policies (id, tenant_id, version, policy) "
                "VALUES ('skap-1', 't1', 1, '{}')"))
            assert c.execute(text("SELECT count(*) FROM agent_skill_distribution_clearances")).scalar() == 0

    def test_it_downgrades_and_upgrades_again(self, engine):
        from sqlalchemy import text

        e, alembic = engine
        alembic("downgrade", "skl5_activation")
        with e.connect() as c:
            assert c.execute(text("SELECT allow_local_export FROM agent_skills WHERE id = 'sk-on'")).scalar() is True
            assert c.execute(text("SELECT to_regclass('agent_skill_distribution_clearances')")).scalar() is None
        alembic("upgrade", REVISION)
        with e.connect() as c:
            assert c.execute(text("SELECT distribution_enabled FROM agent_skills WHERE id = 'sk-on'")).scalar()
