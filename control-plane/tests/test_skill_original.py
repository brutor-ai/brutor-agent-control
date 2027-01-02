# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The files a skill version was imported from, as they came.

An import writes the frontmatter anew, so a computer that has the skill from
its repository has files with another digest than the version. An entry of the
block list passed that copy by: `brutor skills check` called a blocked skill
"unknown". Held here, on Postgres:

* a zip and a skill source keep the digest of the original, the one a computer
  computes of the unpacked files; an edit of the files ends it, another version
  number or a copy does not;
* an entry for the content hash holds for the original, also when the version
  is gone, and refuses what has it, in the service and in the database;
* a version imported before has none: a sync fills it, and its entries'
  (`tests/test_skill_upstream.py`);
* neither changes afterwards; another tenant's entry says nothing;
* the revision `sod1_skill_original_digest` leaves what is there as it is.
"""

from __future__ import annotations

import io
import os
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.exc import DBAPIError

from app.database.models.agent_skill import AgentSkill
from app.services import agent_skill_block_list as block_list
from app.services.agent_skill_original import copy_digest
from tests.admin_endpoint_harness import throwaway_pg_database
from tests.test_skill_block_list import BASE, _block, _get, _import, _name, _publish, h, module_h  # noqa: F401

pytestmark = pytest.mark.skipif(os.environ.get("BRUTOR_PG_TESTS") != "1",
                                reason="needs Postgres; set BRUTOR_PG_TESTS=1")

DS_STORE = b"\x00\x00\x00\x01Bud1\x00"


def _files(name: str, comment: str = "Maintained by the docs team") -> dict:
    return {"SKILL.md": f"---\n# {comment}\nname: {name}\ndescription: >-\n  Fills forms.\n---\n# Forms\n".encode(),
            "scripts/run.py": b"print('hi')\n", "assets/logo.bin": b"\x00\xff\x01"}


def _zip(name: str, files: dict, version: str = "1.0.0") -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for path, data in files.items():
            z.writestr(f"{name}/{path}", data)
        z.writestr(f"{name}/brutor.skill.yaml", f"format: brutor.skill/1\nversion: {version}\n")
        z.writestr(f"{name}/scripts/.DS_Store", DS_STORE)
        z.writestr(f"__MACOSX/{name}/._SKILL.md", b"x")
    return buf.getvalue()


def _unpacked(data: bytes, name: str, tmp_path: Path) -> str:
    """The digest a computer computes of the zip's skill, unpacked."""
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        z.extractall(tmp_path)
    root = tmp_path / name
    return copy_digest([(p.relative_to(root).as_posix(), p.read_bytes()) for p in root.rglob("*") if p.is_file()])


def _published(h, name, files, version="1.0.0") -> dict:  # noqa: F811
    sid = _import(h, _zip(name, files, version))["skill_id"]
    with h.engine.begin() as c:
        c.execute(text("UPDATE agent_skills SET enabled = true WHERE id = :i"), {"i": sid})
        c.execute(text("UPDATE agent_skills SET status = 'PUBLISHED' WHERE id = :i"), {"i": sid})
    return _get(h, sid)


def test_a_zip_imported_and_blocked_is_recognised_in_the_files_it_came_as(h, tmp_path):  # noqa: F811
    name = _name("orig")
    data = _zip(name, _files(name))
    here = _unpacked(data, name, tmp_path)
    skill = _published(h, name, _files(name))
    assert skill["original_digest"] == here != skill["bundle_digest"]
    r = _block(h, content_hash=skill["content_hash"])
    assert r.status_code == 201, r.text
    entry = r.json()["entry"]
    assert (entry["original_digest"], entry["bundle_digest"]) == (here, skill["bundle_digest"])
    with h.Factory() as s:
        found = block_list.find(s, "t1", files=block_list.Files(here))
        assert found is not None and found.entry.id == entry["id"]
        assert block_list.find(s, "t2", files=block_list.Files(here)) is None


def test_the_same_skill_with_another_comment_is_refused_by_either_digest(h):  # noqa: F811
    name = _name("orig")
    skill = _published(h, name, _files(name))
    assert _block(h, content_hash=skill["content_hash"]).status_code == 201
    for files in (_files(name), _files(name, "Somebody else's comment")):
        r = _import(h, _zip(name, files, "2.0.0"))
        assert (r["status"], r["reason"]) == ("refused", "skill_blocked"), r


def test_an_edit_ends_the_original_and_a_number_or_a_copy_keeps_it(h):  # noqa: F811
    name = _name("orig")
    skill = _published(h, name, _files(name))
    r = h.client.post(f"{BASE}/{skill['id']}/versions", json={}, headers=h.headers())
    assert r.status_code == 201, r.text
    copy = r.json()["skill"]["id"]
    assert _get(h, copy)["original_digest"] is None  # a draft has no digest to hold it against
    assert h.client.post(f"{BASE}/{copy}/validate", headers=h.headers()).status_code == 200
    assert _get(h, copy)["original_digest"] == skill["original_digest"]
    r = h.client.patch(f"{BASE}/{copy}", json={"skill_md_content": "# Other forms\n"}, headers=h.headers())
    assert r.status_code == 200, r.text
    assert h.client.post(f"{BASE}/{copy}/validate", headers=h.headers()).status_code == 200
    assert _get(h, copy)["original_digest"] is None
    # So an entry for the original's version does not hold for the edited one.
    assert _block(h, content_hash=skill["content_hash"]).status_code == 201
    with h.Factory() as s:
        assert block_list.block_of(s, s.get(AgentSkill, copy)) is None


def test_the_database_refuses_the_original_of_a_blocked_version_and_keeps_it(h):  # noqa: F811
    name = _name("orig")
    blocked = _published(h, name, _files(name))
    entry = _block(h, content_hash=blocked["content_hash"]).json()["entry"]
    other = _name("orig")
    draft = _import(h, _zip(other, _files(other)))["skill_id"]
    # As if our form had been another one when it was blocked.
    with h.engine.begin() as c:
        c.execute(text("UPDATE agent_skills SET status = 'VALIDATED' WHERE id = :i"), {"i": draft})
        c.execute(text("UPDATE agent_skills SET original_digest = :d WHERE id = :i"),
                  {"d": entry["original_digest"], "i": draft})
    with pytest.raises(DBAPIError, match="skill_blocked"), h.engine.begin() as c:
        c.execute(text("UPDATE agent_skills SET status = 'PUBLISHED' WHERE id = :i"), {"i": draft})
    assert _publish(h, draft).status_code == 409
    for table, what, i in (("agent_skills", "imported from cannot change", blocked["id"]),
                           ("agent_skill_blocks", "does not change", entry["id"])):
        for value in (f"'sha256:{'1' * 64}'", "NULL"):
            both = f", original_bundle_digest = {'NULL' if value == 'NULL' else 'bundle_digest'}" if table == "agent_skills" else ""
            with pytest.raises(DBAPIError, match=what), h.engine.begin() as c:
                c.execute(text(f"UPDATE {table} SET original_digest = {value}{both} WHERE id = :i"), {"i": i})


BEFORE, REVISION = "sbl1_skill_block_list", "sod1_skill_original_digest"


def _alembic(url, verb, target):
    proc = subprocess.run([sys.executable, "-m", "alembic", verb, target], cwd=Path(__file__).resolve().parents[1],
                          env={**os.environ, "DATABASE_URL": url}, capture_output=True, text=True, timeout=900)
    assert proc.returncode == 0, proc.stderr[-4000:]


def test_the_revision_leaves_what_is_there_and_the_downgrade_takes_it_away():
    for url in throwaway_pg_database("skill_original_mig"):
        _alembic(url, "upgrade", BEFORE)
        engine = create_engine(url, future=True)
        with engine.begin() as c:
            c.execute(text(
                "INSERT INTO tenants (id, name, display_name, primary_contact_email, is_active, is_default, "
                "is_trial, suspended, features, settings) VALUES ('t1','t1','T1','a@t1.example',true,false,"
                "false,false,'{}','{}')"))
            c.execute(text(
                "INSERT INTO agent_skills (id, tenant_id, name, description, skill_md_content, skill_md, "
                "skill_sidecar, skill_md_hash, version, status, enabled, disclosure_mode, execution_count) VALUES "
                "('sk', 't1', 'sk', 'd', '# md', '# md', 'x', 'h', '1.0.0', 'PUBLISHED', false, 'PROGRESSIVE', 0)"))
            c.execute(text("INSERT INTO agent_skill_blocks (id, tenant_id, kind, value, bundle_digest, reason, "
                           "created_by) SELECT 'b', 't1', 'content_hash', content_hash, bundle_digest, 'bad', 'x' "
                           "FROM agent_skills"))
        for _round in range(2):
            _alembic(url, "upgrade", REVISION)
            with engine.begin() as c:
                assert c.execute(text("SELECT s.original_digest, b.original_digest FROM agent_skills s, "
                                      "agent_skill_blocks b")).one() == (None, None)
            with pytest.raises(DBAPIError, match="skill_blocked"), engine.begin() as c:
                c.execute(text("UPDATE agent_skills SET enabled = true"))
            _alembic(url, "downgrade", BEFORE)
            with pytest.raises(DBAPIError, match="skill_blocked"), engine.begin() as c:
                c.execute(text("UPDATE agent_skills SET enabled = true"))
        engine.dispose()
