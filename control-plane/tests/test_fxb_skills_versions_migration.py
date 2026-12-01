# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The revision that fixes a skill version's content once it leaves draft.

* It follows the replay-run revision and adds `agent_skills.egress_allowlist`
  (default `[]`), `content_manifest`, `content_hash` and
  `agent_skill_executions.skill_content_hash`, and installs the version lock
  of `app/database/skill_version_lock.py` (and its downgrade removes them).
* Applied to a database that already holds skills, it fixes the content of
  every version past draft (manifest and hash) and leaves drafts open.

`tests/test_alembic_head_is_the_models_schema.py` proves the revision and
the models build the same schema, triggers and functions included.
"""

from __future__ import annotations

import hashlib
import importlib.util
import os
from pathlib import Path

import pytest

from app.database import skill_version_lock
from app.database.models.agent_skill import AgentSkill
from app.database.models.agent_skill_execution import AgentSkillExecution

VERSIONS = Path(__file__).resolve().parents[1] / "alembic" / "versions"
REVISION = "fxb_skills_versions"


def _revision():
    (path,) = VERSIONS.glob(f"*_{REVISION}.py")
    spec = importlib.util.spec_from_file_location(REVISION, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TestRevision:
    def test_it_follows_the_replay_run_revision(self):
        module = _revision()
        assert (module.revision, module.down_revision) == (REVISION, "fxb_evidence_audit_seals")


class TestModel:
    def test_the_columns(self):
        table = AgentSkill.__table__
        assert table.c.egress_allowlist.nullable is False
        assert table.c.content_hash.type.length == 64
        assert table.c.content_manifest.nullable is True
        assert AgentSkillExecution.__table__.c.skill_content_hash.type.length == 64

    def test_every_lock_statement_is_undone_by_the_downgrade(self):
        names = ("brutor_skill_manifest", "brutor_agent_skill_version_lock", "brutor_agent_skill_file_lock",
                 "brutor_agent_skill_execution_hash", skill_version_lock.CHECK_HASH_WHEN_LOCKED,
                 skill_version_lock.CHECK_HASH_OF_MANIFEST, "trg_agent_skills_version_lock",
                 "trg_agent_skill_scripts_file_lock", "trg_agent_skill_resources_file_lock",
                 "trg_agent_skill_assets_file_lock", "trg_agent_skill_executions_content_hash")
        install, uninstall = " ".join(skill_version_lock.INSTALL), " ".join(skill_version_lock.UNINSTALL)
        for name in names:
            assert name in install and name in uninstall, name


@pytest.fixture(scope="module")
def engine():
    import subprocess
    import sys

    from sqlalchemy import create_engine, text

    from tests.admin_endpoint_harness import throwaway_pg_database

    for url in throwaway_pg_database("skills_versions"):
        env = {**os.environ, "DATABASE_URL": url}
        root = Path(__file__).resolve().parents[1]

        def alembic(verb, target):
            proc = subprocess.run(
                [sys.executable, "-m", "alembic", verb, target],
                cwd=root, env=env, capture_output=True, text=True, timeout=600,
            )
            assert proc.returncode == 0, proc.stderr[-4000:]

        alembic("upgrade", "fxb_evidence_audit_seals")
        engine = create_engine(url, future=True)
        with engine.begin() as c:
            c.execute(text(
                "INSERT INTO tenants (id, name, display_name, primary_contact_email, is_active, "
                "is_default, is_trial, suspended, features, settings) VALUES ('t1','t1','T1',"
                "'a@t1.example',true,false,false,false,'{}','{}')"
            ))
            for sid, status in (("sk-pub", "PUBLISHED"), ("sk-draft", "DRAFT")):
                c.execute(text(
                    "INSERT INTO agent_skills (id, tenant_id, name, description, skill_md_content, "
                    "skill_md_hash, version, status, enabled, allow_local_export, disclosure_mode, "
                    "execution_count) VALUES (:id, 't1', :id, 'd', '# md', 'h', '1.0.0', "
                    "CAST(:st AS skillstatus), true, false, 'PROGRESSIVE', 0)"
                ), {"id": sid, "st": status})
                c.execute(text(
                    "INSERT INTO agent_skill_scripts (id, tenant_id, skill_id, filename, script_content, "
                    "script_hash, language, execution_mode) VALUES (:sc, 't1', :id, 'run.py', 'print(1)', "
                    "'h', 'PYTHON', 'SANDBOX')"
                ), {"sc": f"scr-{sid}", "id": sid})
        alembic("upgrade", "head")
        alembic("downgrade", "fxb_evidence_audit_seals")
        alembic("upgrade", "head")
        yield engine
        engine.dispose()


@pytest.mark.skipif(
    os.environ.get("BRUTOR_PG_TESTS") != "1",
    reason="needs Postgres; set BRUTOR_PG_TESTS=1 (and BRUTOR_PG_TEST_URL for a non-default server)",
)
class TestOnPostgres:
    def test_a_version_past_draft_got_its_manifest_and_a_draft_did_not(self, engine):
        from sqlalchemy import text

        def sha(v: str) -> str:
            return hashlib.sha256(v.encode()).hexdigest()

        with engine.connect() as c:
            rows = dict(c.execute(text(
                "SELECT id, content_manifest FROM agent_skills ORDER BY id")).all())
            hashes = dict(c.execute(text("SELECT id, content_hash FROM agent_skills")).all())
            allow = c.execute(text("SELECT egress_allowlist::text FROM agent_skills WHERE id='sk-pub'")).scalar()
        assert rows["sk-draft"] is None and hashes["sk-draft"] is None
        # At head the manifest is format 2 (`skl2_manifest_v2` computed it again).
        from app.services import agent_skill_identity as identity

        m = identity.parse_manifest(rows["sk-pub"])
        assert m.fields["skill_md_content"] == identity.FileDigest(sha("# md"), 4)
        assert m.fields["description"] == identity.FileDigest(sha("d"), 1)
        assert [(f.kind, f.path, f.digest.sha256, f.language) for f in m.files] == [
            ("script", "run.py", sha("print(1)"), "PYTHON")]
        assert hashes["sk-pub"] == sha(rows["sk-pub"])
        assert allow == "[]"

    def test_the_lock_is_installed(self, engine):
        from sqlalchemy import text
        from sqlalchemy.exc import DBAPIError

        with engine.connect() as c:
            tx = c.begin()
            with pytest.raises(DBAPIError) as refused:
                c.execute(text("UPDATE agent_skill_scripts SET script_content = 'x' WHERE skill_id = 'sk-pub'"))
            assert "skill_version_locked" in str(refused.value)
            tx.rollback()
        with engine.connect() as c:
            tx = c.begin()
            c.execute(text("UPDATE agent_skill_scripts SET script_content = 'x' WHERE skill_id = 'sk-draft'"))
            tx.rollback()
