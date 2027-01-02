# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A published skill whose repository holds other files now.

The sync used to move a published version's commit whatever had changed, so
nobody was told of a change, and the commit of another folder looked like one.
Held here, over HTTP, with a stand-in for GitHub and on Postgres:

* the skill's own files are compared, not the commit: another folder's commit
  says nothing; a changed, added or removed file, changed settings and a
  skill that is gone say "changed"; a change that is taken back ends it;
* a download that failed says nothing;
* a version imported before the original's digest was kept gets it, with its
  entries of the block list, when the repository still holds its files;
* only the newest version of a skill is marked, and none while a draft of the
  next is open;
* a new version is made from what the repository holds at that moment, with a
  free number, the version's groups and the person as an author; the draft
  then follows the repository and keeps its number;
* a source that publishes automatically carries no groups over;
* another tenant neither reads the state nor makes the version.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import os

import httpx
import pytest
from sqlalchemy import text

from app.api.v1.endpoints.admin.agent_skills import create_agent_skills_admin_router
from app.api.v1.endpoints.admin.skill_sources import create_skill_sources_admin_router
from app.constants.agent_skill import SkillStatus
from app.core.logging_system import BrutorLogger
from app.database.models.agent_skill import AgentSkill, resource_group_agent_skills
from app.database.models.agent_skill_block import AgentSkillBlock
from app.database.models.resource_group import GroupType, ResourceGroup
from app.database.models.skill_source import SkillSource
from app.services.skill_source_sync import scheduler
from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database

pytestmark = pytest.mark.skipif(
    os.environ.get("BRUTOR_PG_TESTS") != "1",
    reason="needs Postgres; set BRUTOR_PG_TESTS=1 (and BRUTOR_PG_TEST_URL for a non-default server)",
)

SKILLS = "/v1/admin/agent-skills"
SOURCES = "/v1/admin/skill-sources"
_n = {"i": 0}


def _md(name: str, body: str = "Do it.") -> str:
    return f"---\nname: {name}\ndescription: Does a thing\n---\n# Thing\n\n{body}\n"


class Repository:
    """One public repository: its files, and a commit for each state of them."""

    def __init__(self):
        self.files: dict = {}
        self.broken: set = set()
        self.touched = 0

    def commit(self) -> str:
        return hashlib.sha1(repr((sorted(self.files.items()), self.touched)).encode()).hexdigest()

    def handler(self, request: httpx.Request) -> httpx.Response:
        parts = request.url.path.split("/")
        if len(parts) == 4:
            return httpx.Response(200, json={"full_name": f"{parts[2]}/{parts[3]}", "private": False, "permissions": {}})
        if parts[5] == "trees":
            return httpx.Response(200, json={"sha": self.commit(), "truncated": False, "tree": [
                {"path": p, "type": "blob", "sha": hashlib.sha1(p.encode()).hexdigest(), "size": len(c)}
                for p, c in self.files.items()]})
        path = next(p for p in self.files if hashlib.sha1(p.encode()).hexdigest() == parts[6])
        if path in self.broken:
            return httpx.Response(500)
        return httpx.Response(200, json={"content": base64.b64encode(self.files[path].encode()).decode(),
                                         "encoding": "base64"})


@pytest.fixture(scope="module")
def module_h():
    for url in throwaway_pg_database("skill_upstream"):
        log = BrutorLogger("test-skill-upstream")
        harness = build_admin_harness(
            [create_agent_skills_admin_router(logger=log), create_skill_sources_admin_router(log)], database_url=url)
        yield harness
        harness.close()


@pytest.fixture()
def repo(monkeypatch, module_h):
    fake = Repository()
    monkeypatch.setattr(scheduler, "SessionLocal", module_h.Factory)
    monkeypatch.setattr(scheduler, "outbound_async_client",
                        lambda **kw: httpx.AsyncClient(transport=httpx.MockTransport(fake.handler), **kw))
    return fake


class World:
    """A source of tenant t1, and one skill of it, published."""

    def __init__(self, h, repo, auto_publish=False):
        _n["i"] += 1
        self.h, self.repo, self.name = h, repo, f"watched-{_n['i']}"
        self.dir = f"skills/{self.name}"
        self.source = f"sks-up-{_n['i']}"
        repo.files = {f"{self.dir}/SKILL.md": _md(self.name), f"{self.dir}/scripts/run.py": "print(1)\n"}
        with h.Factory() as s:
            s.add(SkillSource(id=self.source, tenant_id="t1", name="team skills",
                              repo_url=f"https://github.com/acme/skills-{_n['i']}", git_ref="main", enabled=True))
            s.commit()
        self.sync()
        self.first = self.rows()[0].id
        self.publish(self.first)
        self.sync()
        if auto_publish:
            with h.Factory() as s:
                s.get(SkillSource, self.source).auto_publish = True
                s.commit()

    def sync(self):
        async def run():
            async with httpx.AsyncClient(transport=httpx.MockTransport(self.repo.handler)) as client:
                await scheduler._sync_one_source(client, self.source)

        asyncio.run(run())
        with self.h.Factory() as s:
            return s.get(SkillSource, self.source).sync_error

    def rows(self):
        with self.h.Factory() as s:
            rows = s.query(AgentSkill).filter_by(source_repo_id=self.source).order_by(AgentSkill.created_at).all()
            s.expunge_all()
            return rows

    def publish(self, skill_id):
        with self.h.Factory() as s:
            s.get(AgentSkill, skill_id).status = SkillStatus.PUBLISHED
            s.commit()

    def get(self, skill_id=None, tenant="t1"):
        return self.h.client.get(f"{SKILLS}/{skill_id or self.first}", headers=self.h.headers(tenant))

    def state(self, skill_id=None):
        mark = self.get(skill_id).json()["skill"]["repository"]
        return mark and mark["state"]

    def new_version(self, skill_id=None, tenant="t1"):
        return self.h.client.post(f"{SOURCES}/{self.source}/versions", json={"skill_id": skill_id or self.first},
                                  headers=self.h.headers(tenant))


@pytest.fixture()
def w(module_h, repo):
    return World(module_h, repo)


def _code(r) -> str:
    return r.json()["detail"]["code"]


# -- what is said ------------------------------------------------------------------


def test_a_commit_that_changes_another_folder_says_nothing(w):
    assert w.state() == "same"
    before = w.rows()[0].source_commit_sha
    w.repo.files["docs/readme.md"] = "Other things"
    w.sync()
    assert w.state() == "same"
    assert w.rows()[0].source_commit_sha == w.repo.commit() != before


@pytest.mark.parametrize("change", ["body", "script", "added", "removed", "gone", "settings"])
def test_a_change_of_the_skills_own_files_is_said_and_ends_when_it_is_taken_back(w, change):
    held = dict(w.repo.files)
    if change == "body":
        w.repo.files[f"{w.dir}/SKILL.md"] = _md(w.name, "Do it another way.")
    elif change == "script":
        w.repo.files[f"{w.dir}/scripts/run.py"] = "print(2)\n"
    elif change == "added":
        w.repo.files[f"{w.dir}/references/more.md"] = "More\n"
    elif change == "removed":
        del w.repo.files[f"{w.dir}/scripts/run.py"]
    elif change == "settings":
        w.repo.files[f"{w.dir}/brutor.skill.yaml"] = (
            'format: brutor.skill/1\nversion: "1.0.0"\ndisclosure_mode: progressive\nrisk_classes:\n  - read_only\n')
    else:
        w.repo.files = {"skills/other/SKILL.md": _md("other")}
    w.sync()
    mark = w.get().json()["skill"]["repository"]
    assert mark["state"] == "changed"
    assert (mark["source_id"], mark["source_name"], mark["commit_sha"]) == (w.source, "team skills", w.repo.commit())
    assert mark["checked_at"]
    # The version itself is as it was.
    assert "\nDo it.\n" in w.rows()[0].skill_md_content
    listed = w.h.client.get(SKILLS, headers=w.h.headers("t1")).json()["skills"]
    assert listed[w.first]["repository"]["state"] == "changed"
    w.repo.files = held
    w.repo.touched += 1
    w.sync()
    assert w.state() == "same"


def test_the_same_files_written_another_way_are_the_same(w):
    # The frontmatter's own spelling is not the skill's content.
    w.repo.files[f"{w.dir}/SKILL.md"] = _md(w.name).replace("description: Does a thing", 'description: "Does a thing"')
    # A number alone changes nothing that runs.
    w.repo.files[f"{w.dir}/brutor.skill.yaml"] = (
        'format: brutor.skill/1\nversion: "3.0.0"\ndisclosure_mode: progressive\n')
    w.sync()
    assert w.state() == "same"


def test_a_download_that_failed_says_nothing(w):
    w.repo.files["docs/readme.md"] = "Other things"
    w.repo.broken = {f"{w.dir}/scripts/run.py"}
    w.sync()
    assert w.state() == "same"
    # Nor does it take back what is known.
    w.repo.broken = set()
    w.repo.files[f"{w.dir}/scripts/run.py"] = "print(2)\n"
    w.sync()
    w.repo.broken = {f"{w.dir}/scripts/run.py"}
    w.repo.touched += 1
    w.sync()
    assert w.state() == "changed"


# -- what it was imported from -------------------------------------------------------


def test_a_sync_fills_what_an_earlier_import_did_not_keep(w):
    known = w.rows()[0]
    assert known.original_digest and known.original_bundle_digest == known.bundle_digest

    def forget():
        with w.h.engine.begin() as c:
            c.execute(text("ALTER TABLE agent_skills DISABLE TRIGGER trg_agent_skills_original_lock"))
            c.execute(text("UPDATE agent_skills SET original_digest = NULL, original_bundle_digest = NULL "
                           "WHERE id = :i"), {"i": w.first})
            c.execute(text("ALTER TABLE agent_skills ENABLE TRIGGER trg_agent_skills_original_lock"))

    forget()
    with w.h.Factory() as s:
        entry = AgentSkillBlock(id=f"skb-{w.name}", tenant_id="t1", kind="content_hash", value=known.content_hash,
                                bundle_digest=known.bundle_digest, reason="bad", created_by="x")
        s.add(entry)
        s.commit()
    # Other files: nothing is learned of the version's.
    held = dict(w.repo.files)
    w.repo.files[f"{w.dir}/scripts/run.py"] = "print(2)\n"
    w.sync()
    assert w.rows()[0].original_digest is None
    w.repo.files = held
    w.repo.touched += 1
    w.sync()
    assert w.rows()[0].original_digest == known.original_digest
    with w.h.Factory() as s:
        assert s.get(AgentSkillBlock, f"skb-{w.name}").original_digest == known.original_digest


def test_the_comment_of_a_frontmatter_is_no_change_of_the_skill(w):
    before = w.rows()[0].original_digest
    path = f"{w.dir}/SKILL.md"
    w.repo.files[path] = w.repo.files[path].replace("---\nname", "---\n# hello\nname", 1)
    w.sync()
    assert w.state() == "same"
    assert w.rows()[0].original_digest == before


# -- a new version ------------------------------------------------------------------


def test_a_new_version_is_what_the_repository_holds_with_the_groups_of_the_old_one(w):
    with w.h.Factory() as s:
        s.add(ResourceGroup(id=f"rg-{w.name}", tenant_id="t1", name=f"rg-{w.name}", group_type=GroupType.TEAM,
                            hierarchy_path=f"rg-{w.name}", hierarchy_level=0))
        s.flush()
        s.execute(resource_group_agent_skills.insert().values(
            id=f"a-{w.name}", resource_group_id=f"rg-{w.name}", agent_skill_id=w.first))
        s.execute(text("UPDATE agent_skills SET enabled = true WHERE id = :i"), {"i": w.first})
        s.commit()
    w.repo.files[f"{w.dir}/scripts/run.py"] = "print(2)\n"
    # Asked before any sync saw it: the repository is read now.
    r = w.new_version()
    assert r.status_code == 201, r.text
    made = r.json()
    assert (made["name"], made["version"], made["groups_carried"]) == (w.name, "1.0.1", True)
    assert made["commit_sha"] == w.repo.commit()
    draft = w.get(made["skill_id"]).json()["skill"]
    assert (draft["status"], draft["origin_type"], draft["parent_version_id"]) == ("draft", "git", w.first)
    assert (draft["enabled"], draft["group_ids"]) == (True, [f"rg-{w.name}"])
    assert w.repo.commit() in draft["source_digest"]
    assert sorted(draft["content_authors"]) == ["admin_t1", "skill_source_sync"]
    old = w.get().json()["skill"]
    assert (old["status"], old["version"], old["repository"]) == ("published", "1.0.0", None)
    # A second one is not made while this one is open.
    r = w.new_version()
    assert (r.status_code, _code(r)) == (409, "skill_version_open")

    # The draft follows the repository and keeps its number.
    w.repo.files[f"{w.dir}/scripts/run.py"] = "print(3)\n"
    assert w.sync() is None
    first, second = w.rows()
    assert (first.version, second.version) == ("1.0.0", "1.0.1")
    with w.h.Factory() as s:
        assert [x.script_content for x in s.get(AgentSkill, second.id).scripts] == ["print(3)\n"]
        assert [x.script_content for x in s.get(AgentSkill, first.id).scripts] == ["print(1)\n"]
    # Published, it is the one that is watched.
    w.publish(second.id)
    assert (w.state(second.id), w.state()) == ("same", None)
    w.repo.files[f"{w.dir}/scripts/run.py"] = "print(4)\n"
    w.sync()
    assert (w.state(second.id), w.state()) == ("changed", None)
    assert len(w.rows()) == 2


def test_published_before_the_next_sync_it_is_not_said_to_have_changed(w):
    w.repo.files[f"{w.dir}/scripts/run.py"] = "print(2)\n"
    made = w.new_version().json()["skill_id"]
    w.publish(made)
    assert w.state(made) == "same"
    w.sync()
    assert w.state(made) == "same"


@pytest.mark.parametrize("stated, number", [("2.0.0", "2.0.0"), ("1.0.0", "1.0.1"), ("0.9.0", "1.0.1")])
def test_the_repositorys_own_number_is_taken_when_it_is_higher(w, stated, number):
    w.repo.files[f"{w.dir}/scripts/run.py"] = "print(2)\n"
    w.repo.files[f"{w.dir}/brutor.skill.yaml"] = (
        f'format: brutor.skill/1\nversion: "{stated}"\ndisclosure_mode: progressive\n')
    r = w.new_version()
    assert r.status_code == 201 and r.json()["version"] == number, r.text
    assert w.sync() is None
    assert [x.version for x in w.rows()] == ["1.0.0", number]


def test_nothing_is_made_from_the_same_files_or_from_none(w):
    w.repo.files["docs/readme.md"] = "Other things"
    r = w.new_version()
    assert (r.status_code, _code(r)) == (409, "skill_unchanged")
    w.repo.files = {"docs/readme.md": "Nothing here"}
    r = w.new_version()
    assert (r.status_code, _code(r)) == (409, "skill_not_in_repository")
    w.repo.files = {f"{w.dir}/SKILL.md": "no frontmatter"}
    r = w.new_version()
    assert (r.status_code, _code(r)) == (422, "skill_not_conforming")
    w.repo.files = {f"{w.dir}/SKILL.md": _md(w.name, "x")}
    w.repo.broken = set(w.repo.files)
    r = w.new_version()
    assert (r.status_code, _code(r)) == (502, "skill_source_unreadable")
    assert len(w.rows()) == 1


def test_a_source_that_publishes_by_itself_carries_no_groups(module_h, repo):
    w = World(module_h, repo, auto_publish=True)
    with w.h.Factory() as s:
        s.execute(text("UPDATE agent_skills SET enabled = true WHERE id = :i"), {"i": w.first})
        s.commit()
    w.repo.files[f"{w.dir}/scripts/run.py"] = "print(2)\n"
    r = w.new_version()
    assert r.status_code == 201 and r.json()["groups_carried"] is False, r.text
    draft = w.get(r.json()["skill_id"]).json()["skill"]
    assert (draft["enabled"], draft["group_ids"]) == (False, [])


def test_a_skill_that_moved_takes_all_its_versions_along(w):
    w.repo.files[f"{w.dir}/scripts/run.py"] = "print(2)\n"
    made = w.new_version().json()["skill_id"]
    w.publish(made)
    w.repo.files = {p.replace("skills/", "tools/"): c for p, c in w.repo.files.items()}
    assert w.sync() is None
    assert {r.source_path for r in w.rows()} == {f"tools/{w.name}/SKILL.md"}
    assert w.state(made) == "same"


def test_another_tenant_sees_and_makes_nothing(w):
    w.repo.files[f"{w.dir}/scripts/run.py"] = "print(2)\n"
    w.sync()
    assert w.get(tenant="t2").status_code == 404
    assert w.new_version(tenant="t2").status_code == 404
    # A source of its own with a skill of the other tenant's.
    with w.h.Factory() as s:
        s.add(SkillSource(id=f"{w.source}-t2", tenant_id="t2", name="theirs", repo_url="https://github.com/o/r",
                          git_ref="main", enabled=True))
        s.commit()
    r = w.h.client.post(f"{SOURCES}/{w.source}-t2/versions", json={"skill_id": w.first}, headers=w.h.headers("t2"))
    assert r.status_code == 404
    assert len(w.rows()) == 1
