# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A tenant is deleted whole on the real schema, with its published skills.

A published skill's files are locked by a trigger (`skill_version_lock.py`),
and every tenant is made with one. The purge deletes children first, so it
met the lock before the skill was gone and the deletion of any tenant ended
in a 500. Skipped unless `BRUTOR_PG_TESTS=1`.
"""

from __future__ import annotations

import os

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import Session

from app.database.models.tenant import Tenant
from app.services.tenant.tenant_purge import purge_tenant_data

pytestmark = pytest.mark.skipif(
    os.environ.get("BRUTOR_PG_TESTS") != "1",
    reason="needs Postgres; set BRUTOR_PG_TESTS=1 (and BRUTOR_PG_TEST_URL for a non-default server)",
)


@pytest.fixture(scope="module")
def engine():
    from tests.admin_endpoint_harness import throwaway_installed_pg_database

    gen = throwaway_installed_pg_database("tenant_purge")
    eng = create_engine(next(gen), future=True)
    try:
        yield eng
    finally:
        eng.dispose()
        gen.close()


def _count(connection, table: str, tenant: str) -> int:
    return connection.execute(text(f"SELECT count(*) FROM {table} WHERE tenant_id = :t"), {"t": tenant}).scalar()


def test_a_tenant_with_a_published_skill_is_deleted(engine):
    """The installed tenant's own published skill, given to a second tenant."""
    with Session(bind=engine) as db:
        db.add(Tenant(id="gone", name="gone", display_name="Gone", primary_contact_email="a@gone.example"))
        db.commit()
    with engine.begin() as c:
        skill = c.execute(text(
            "SELECT s.id FROM agent_skills s JOIN agent_skill_scripts f ON f.skill_id = s.id "
            "WHERE s.status = 'PUBLISHED' LIMIT 1")).scalar()
        assert skill, "the install publishes a skill with a script"
        for table, own in (("agent_skills", {"id": "gone-skill", "status": "DRAFT"}),
                           ("agent_skill_scripts", {"id": "gone-script", "skill_id": "gone-skill"})):
            columns = [r[0] for r in c.execute(text(
                "SELECT column_name FROM information_schema.columns WHERE table_name = :t AND table_schema = 'public' "
                "AND is_generated = 'NEVER'"), {"t": table})]
            values = {**own, "tenant_id": "gone"}
            chosen = ", ".join(f"'{values[n]}'" if n in values else n for n in columns)
            key = "id" if table == "agent_skills" else "skill_id"
            c.execute(text(f"INSERT INTO {table} ({', '.join(columns)}) SELECT {chosen} FROM {table} "
                           f"WHERE {key} = :skill LIMIT 1"), {"skill": skill})
        c.execute(text("UPDATE agent_skills SET status = 'VALIDATED' WHERE id = 'gone-skill'"))
        c.execute(text("UPDATE agent_skills SET status = 'PUBLISHED' WHERE id = 'gone-skill'"))
        kept = _count(c, "agent_skill_scripts", "default")
    with Session(bind=engine) as db:
        purge_tenant_data(db, "gone")
        db.execute(text("DELETE FROM tenants WHERE id = 'gone'"))
        db.commit()
    with engine.connect() as c:
        assert (_count(c, "agent_skills", "gone"), _count(c, "agent_skill_scripts", "gone")) == (0, 0)
        assert _count(c, "agent_skill_scripts", "default") == kept > 0
