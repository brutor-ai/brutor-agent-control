# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The revision of the block list for skills.

* It follows `sks1_skill_security`.
* The versions that are there get the key of the repository they were
  synchronised from, published ones too: a block holds for them.
* The triggers are installed, and the downgrade takes everything away.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.exc import DBAPIError

from tests.admin_endpoint_harness import throwaway_pg_database

pytestmark = pytest.mark.skipif(os.environ.get("BRUTOR_PG_TESTS") != "1",
                                reason="needs Postgres; set BRUTOR_PG_TESTS=1")
BEFORE, REVISION = "sks1_skill_security", "sbl1_skill_block_list"
ROWS = [("sk-git", "PUBLISHED", f"git:{'ab' * 20}:x/SKILL.md", "https://github.com/Acme/Skills.git"),
        ("sk-draft", "DRAFT", f"git:{'ab' * 20}:y/SKILL.md", "https://github.com/acme/other"),
        ("sk-lost", "DRAFT", f"git:{'ab' * 20}:z/SKILL.md", None),
        ("sk-zip", "DRAFT", f"sha256:{'ab' * 32}", "zip:a.zip")]


def _alembic(url, verb, target):
    proc = subprocess.run([sys.executable, "-m", "alembic", verb, target], cwd=Path(__file__).resolve().parents[1],
                          env={**os.environ, "DATABASE_URL": url}, capture_output=True, text=True, timeout=900)
    assert proc.returncode == 0, proc.stderr[-4000:]


def test_the_versions_that_are_there_can_be_blocked_by_their_repository():
    for url in throwaway_pg_database("skills_block_mig"):
        _alembic(url, "upgrade", BEFORE)
        engine = create_engine(url, future=True)
        with engine.begin() as c:
            c.execute(text(
                "INSERT INTO tenants (id, name, display_name, primary_contact_email, is_active, is_default, "
                "is_trial, suspended, features, settings) VALUES ('t1','t1','T1','a@t1.example',true,false,"
                "false,false,'{}','{}')"))
            for sid, status, digest, locator in ROWS:
                c.execute(text(
                    "INSERT INTO agent_skills (id, tenant_id, name, description, skill_md_content, skill_md, "
                    "skill_sidecar, skill_md_hash, version, status, enabled, disclosure_mode, execution_count, "
                    "source_digest, source_locator) VALUES (:id, 't1', :id, 'd', '# md', '# md', 'x', 'h', '1.0.0', "
                    "CAST(:st AS skillstatus), true, 'PROGRESSIVE', 0, :d, :l)"),
                    {"id": sid, "st": status, "d": digest, "l": locator})
        for _round in range(2):
            _alembic(url, "upgrade", REVISION)
            with engine.connect() as c:
                assert dict(c.execute(text("SELECT id, source_repository FROM agent_skills")).all()) == {
                    "sk-git": "github.com/acme/skills", "sk-draft": "github.com/acme/other", "sk-lost": "unknown",
                    "sk-zip": None}
            with engine.begin() as c:
                c.execute(text("UPDATE agent_skills SET enabled = false WHERE id = 'sk-git'"))
                c.execute(text("INSERT INTO agent_skill_blocks (id, tenant_id, kind, value, reason, created_by) "
                               "VALUES ('b', 't1', 'repository', 'github.com/acme', 'bad', 'x')"))
            with pytest.raises(DBAPIError, match="skill_blocked"), engine.begin() as c:
                c.execute(text("UPDATE agent_skills SET enabled = true WHERE id = 'sk-git'"))
            _alembic(url, "downgrade", BEFORE)
            with engine.connect() as c:
                assert c.execute(text("SELECT to_regclass('agent_skill_blocks')")).scalar() is None
        engine.dispose()
