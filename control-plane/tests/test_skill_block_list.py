# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The block list for skills (`app/services/agent_skill_block_list.py`,
`app/database/skill_block_list_ddl.py`).

* An entry names a content hash or a repository, says why, is audited, is
  found again when it is added twice, and is lifted, never deleted.
* While it is live nothing it matches is published, switched on, distributed,
  exported, imported or synchronised, and no exception changes that.
* Adding it revokes the version with a blocked content hash; those of a
  repository only when the administrator says so, and the answer names the
  ones left running.
* A publication or a synchronisation at the same moment has no window.
* One tenant's entries hold for that tenant.

On Postgres (the content hash, the triggers and the locks are the
database's).
"""

from __future__ import annotations

import asyncio
import io
import json
import threading
import zipfile
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from app.api.v1.endpoints.admin import skill_sources as sources_module
from app.api.v1.endpoints.admin.agent_skills import create_agent_skills_admin_router
from app.api.v1.endpoints.admin.agent_skills_admission import create_agent_skills_admission_router
from app.api.v1.endpoints.admin.agent_skills_block_list import create_agent_skills_block_list_router
from app.api.v1.endpoints.admin.agent_skills_distribution import create_agent_skills_distribution_router
from app.api.v1.endpoints.admin.agent_skills_export import create_agent_skills_export_router
from app.api.v1.endpoints.admin.agent_skills_lifecycle import create_agent_skills_lifecycle_router
from app.api.v1.endpoints.admin.skill_sources import create_skill_sources_admin_router
from app.api.v1.models.admin.skill_source import DiscoveredSkill, SkillSourceIngestRequest
from app.core.admin_user.permissions import Permission
from app.core.logging_system import BrutorLogger
from app.core.refusal import Refusal
from app.database import seed_agent_skills
from app.database.models.agent_skill import AgentSkill
from app.database.models.skill_source import SkillSource
from app.middleware.authorship import AuthorshipContextMiddleware
from app.services import agent_skill_block_list as block_list
from app.services.agent_skill_format.skill_md import SkillFields, render_skill_md
from app.services.skill_source_sync import credentials, scheduler
from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database
from tests.test_skill_distribution import BASE, MANAGER, PUBLISHER, UPDATER, pytestmark  # noqa: F401

LIST = "/v1/admin/skill-admission/block-list"
SOURCES = "/v1/admin/skill-sources"
READER = [Permission.AGENT_SKILL_READ]
BLOCKER = MANAGER + [Permission.AGENT_SKILL_UPDATE]
SHA = "01" * 20
_n = {"i": 0}


@pytest.fixture(scope="module")
def module_h():
    for url in throwaway_pg_database("skills_blocks"):
        log = BrutorLogger("test-skill-blocks")
        harness = build_admin_harness(
            [create_agent_skills_admin_router(logger=log), create_agent_skills_admission_router(logger=log),
             create_agent_skills_block_list_router(logger=log), create_agent_skills_distribution_router(logger=log),
             create_agent_skills_export_router(logger=log), create_agent_skills_lifecycle_router(logger=log),
             create_skill_sources_admin_router(log)], database_url=url)
        harness.app.add_middleware(AuthorshipContextMiddleware)
        yield harness
        harness.close()


@pytest.fixture()
def h(module_h, monkeypatch):
    """The harness with no live entry of an earlier test. GitHub answers that a
    repository is public and has the name it was asked by."""
    with module_h.engine.begin() as c:
        c.execute(text("UPDATE agent_skill_blocks SET lifted_at = now(), lifted_by = 'x', lift_reason = 'x' "
                       "WHERE lifted_at IS NULL"))
    module_h.renamed = {}
    monkeypatch.setattr(credentials, "check_repo_access", lambda owner, repo, token: credentials.RepoAccess(
        False, ["pull"], None, None, full_name=module_h.renamed.get(f"{owner}/{repo}", f"{owner}/{repo}")))
    return module_h


def _name(prefix="block") -> str:
    _n["i"] += 1
    return f"{prefix}-{_n['i']}"


def _draft(h, tenant="t1", name=None, **more) -> str:
    r = h.client.post(BASE, json={"name": name or _name(), "description": "does a thing", "enabled": True,
                                  "skill_md_content": "# Thing\n\nDo it.", **more}, headers=h.headers(tenant))
    assert r.status_code == 201, r.text
    return r.json()["skill"]["id"]


def _publish(h, sid, tenant="t1"):
    return h.client.post(f"{BASE}/{sid}/publish", headers=h.headers(tenant))


def _published(h, tenant="t1", name=None) -> dict:
    r = _publish(h, _draft(h, tenant, name), tenant)
    assert r.status_code == 200, r.text
    return r.json()["skill"]


def _get(h, sid, tenant="t1") -> dict:
    return h.client.get(f"{BASE}/{sid}", headers=h.headers(tenant)).json()["skill"]


def _block(h, tenant="t1", headers=None, **body):
    body.setdefault("reason", "steals keys")
    body.setdefault("kind", "content_hash" if "content_hash" in body else "repository")
    return h.client.post(LIST, json=body, headers=headers or h.headers(tenant))


def _lift(h, entry_id, tenant="t1", reason="a false alarm"):
    return h.client.post(f"{LIST}/{entry_id}/lift", json={"reason": reason}, headers=h.headers(tenant))


def _from_git(h, repository="https://github.com/acme/skills", *, tenant="t1", publish=True, name=None) -> str:
    """A version synchronised from a repository, published past admission."""
    name = name or _name("synced")
    with h.Factory() as s:
        source = s.query(SkillSource).filter_by(tenant_id=tenant, repo_url=repository).first()
        if source is None:
            source = SkillSource(id=f"sks-{_name()}", tenant_id=tenant, name="src", repo_url=repository,
                                 git_ref="main", enabled=True)
            s.add(source)
            s.flush()
        _ingest(s, source, _found(name))
        row = s.query(AgentSkill).filter_by(tenant_id=tenant, name=name).one()
        if publish:
            row.enabled = True
            row.status = "PUBLISHED"
        s.commit()
        return row.id


def _found(name, body="# body") -> DiscoveredSkill:
    return DiscoveredSkill(skill_path=f"skills/{name}/SKILL.md",
                           skill_md=render_skill_md(SkillFields(name=name, description="d"), body))


def _ingest(s, source, *found):
    return sources_module._ingest_discovered_skills(
        db=s, source=source, logger=BrutorLogger("t"),
        payload=SkillSourceIngestRequest(commit_sha=SHA, discovered=list(found)))


def _audit(h, action, resource_id):
    with h.engine.begin() as c:
        rows = c.execute(text("SELECT tenant_id, details FROM tenant_admin_audit_logs WHERE action = :a AND resource_id = :r "
                              "ORDER BY timestamp"), {"a": action, "r": resource_id}).all()
    return [(t, d if isinstance(d, dict) else json.loads(d)) for t, d in rows]


def _zip(name, body="# Imported\n", version=None) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr(f"{name}/SKILL.md", f"---\nname: {name}\ndescription: imported thing\n---\n{body}")
        z.writestr(f"{name}/scripts/run.py", "print('hi')\n")
        if version:
            z.writestr(f"{name}/brutor.skill.yaml", f"format: brutor.skill/1\nversion: {version}\n")
    return buf.getvalue()


def _import(h, data, tenant="t1") -> dict:
    r = h.client.post(f"{BASE}/import", files=[("files", ("skills.zip", data, "application/zip"))],
                      headers=h.headers(tenant))
    assert r.status_code == 200, r.text
    (result,) = r.json()["results"]
    return result


def _blocked(r, entry=None):
    assert r.status_code == 409, r.text
    d = r.json()["detail"]
    assert d["code"] == "skill_blocked" and "steals keys" in d["message"], d
    if entry:
        assert d["block"]["id"] == entry
    return d


# --------------------------------------------------------------------------- the entry


def test_an_entry_says_why_who_and_when_and_is_audited(h):
    r = _block(h, repository="git@GitHub.com:Acme/Skills.git", reason="  steals keys ")
    assert r.status_code == 201, r.text
    body = r.json()
    entry = body["entry"]
    assert body["created"] is True and body["revoked"] == [] == body["left_running"]
    assert (entry["kind"], entry["value"], entry["reason"], entry["created_by"], entry["live"], entry["whole_owner"]) == (
        "repository", "github.com/acme/skills", "steals keys", "admin_t1", True, False)
    assert datetime.now(timezone.utc) - datetime.fromisoformat(entry["created_at"]) < timedelta(minutes=5)
    ((tenant, details),) = _audit(h, "agent_skill_block_add", entry["id"])
    assert tenant == "t1" and "github.com/acme/skills" in json.dumps(details) and "steals keys" in json.dumps(details)


def test_a_refusal_reads_as_sentences_however_the_reason_ends(h):
    skill = _published(h)
    for reason, said in (("steals keys", "steals keys. Only"), ("It steals keys!", "steals keys! Only")):
        entry = _block(h, content_hash=skill["content_hash"], reason=reason).json()["entry"]
        d = _blocked(h.client.post(f"{BASE}/{skill['id']}/export", headers=h.headers("t1")), entry["id"])
        assert said in d["message"], d["message"]
        assert _lift(h, entry["id"]).status_code == 200


def test_an_entry_for_a_hash_names_the_version_that_has_it(h):
    name = _name()
    mine, theirs = _published(h, "t1", name), _published(h, "t2", name)
    named = [{"skill_id": mine["id"], "name": name, "version": "1.0.0"}]
    entry = _block(h, content_hash=mine["content_hash"]).json()["entry"]
    assert entry["versions"] == named
    unknown = _block(h, content_hash="0" * 64).json()["entry"]
    repository = _block(h, repository="https://github.com/acme/unnamed").json()["entry"]
    assert unknown["versions"] == [] == repository["versions"]
    listed = {e["id"]: e["versions"] for e in h.client.get(LIST, headers=h.headers("t1")).json()["entries"]}
    assert listed == {entry["id"]: named, unknown["id"]: [], repository["id"]: []}
    assert h.client.get(f"{LIST}/{entry['id']}", headers=h.headers("t1")).json()["entry"]["versions"] == named
    p = h.client.post(f"{LIST}/preview", json={"kind": "content_hash", "content_hash": mine["content_hash"]},
                      headers=h.headers("t1")).json()
    assert p["existing"]["versions"] == named
    assert _lift(h, entry["id"]).json()["entry"]["versions"] == named
    assert theirs["id"] not in json.dumps(listed)


def test_the_list_names_its_versions_with_one_query(h):
    from sqlalchemy import event

    for _i in range(3):
        _block(h, content_hash=_published(h)["content_hash"])
    asked = []
    note = lambda c, cur, statement, *a: asked.append(statement) if "FROM agent_skills" in statement else None  # noqa: E731
    event.listen(h.engine, "before_cursor_execute", note)
    try:
        assert len(h.client.get(LIST, headers=h.headers("t1")).json()["entries"]) == 3
    finally:
        event.remove(h.engine, "before_cursor_execute", note)
    assert len(asked) == 1


def test_adding_twice_finds_the_first(h):
    first = _block(h, repository="https://github.com/acme/twice").json()["entry"]
    again = _block(h, repository="ssh://git@github.com:22/ACME/twice.git/", reason="another reason")
    assert again.status_code == 200, again.text
    assert again.json()["created"] is False and again.json()["entry"] == first
    assert len(_audit(h, "agent_skill_block_add", first["id"])) == 1


@pytest.mark.parametrize("body", [
    {"repository": "https://github.com/acme/x", "reason": " "},
    {"repository": "https://github.com/acme/x", "reason": ""},
    {"kind": "repository", "content_hash": "0" * 64},
    {"kind": "content_hash", "repository": "https://github.com/a/b"},
    {"content_hash": "0" * 63},
    {"content_hash": "0" * 64, "revoke_versions": False},
    {"content_hash": "0" * 64, "whole_owner": True},
    {"repository": "https://github.com/acme/x", "surprise": 1},
])
def test_an_entry_that_is_not_one_is_refused(h, body):
    assert _block(h, **body).status_code == 422


def test_an_owner_is_blocked_only_when_that_is_said(h):
    r = _block(h, repository="https://github.com/acme")
    assert r.status_code == 422 and r.json()["detail"]["code"] == "repository_is_owner"
    assert r.json()["detail"]["message"].startswith("github.com/acme names an owner")  # a host is no first word
    r = _block(h, repository="https://github.com")
    assert r.json()["detail"]["message"] == "The address names a host and no repository."
    r = _block(h, repository="acme/skills")
    assert r.status_code == 422 and r.json()["detail"]["code"] == "repository_invalid"
    r = _block(h, repository="https://github.com/acme", whole_owner=True)
    assert r.status_code == 201 and r.json()["entry"]["whole_owner"] is True


def test_lifting_keeps_the_entry_with_who_when_and_why(h):
    entry = _block(h, repository="https://github.com/acme/lifted").json()["entry"]
    r = _lift(h, entry["id"])
    assert r.status_code == 200, r.text
    lifted = r.json()["entry"]
    assert (lifted["live"], lifted["lifted_by"], lifted["lift_reason"], lifted["reason"]) == (
        False, "admin_t1", "a false alarm", "steals keys")
    assert len(_audit(h, "agent_skill_block_lift", entry["id"])) == 1
    again = _lift(h, entry["id"])
    assert again.status_code == 409 and again.json()["detail"]["code"] == "skill_block_lifted"
    live = {e["id"] for e in h.client.get(LIST, headers=h.headers("t1")).json()["entries"]}
    gone = {e["id"] for e in h.client.get(f"{LIST}?state=lifted&limit=200", headers=h.headers("t1")).json()["entries"]}
    assert entry["id"] not in live and entry["id"] in gone
    # The same repository can be blocked again: a new entry.
    assert _block(h, repository="https://github.com/acme/lifted").json()["entry"]["id"] != entry["id"]


def test_who_may_do_what(h):
    body = {"repository": "https://github.com/acme/perm"}
    for perms in (READER, UPDATER, MANAGER, PUBLISHER):
        assert _block(h, headers=h.limited_headers("t1", perms), **body).status_code == 403, perms
    entry = _block(h, headers=h.limited_headers("t1", BLOCKER), **body).json()["entry"]
    lift = f"{LIST}/{entry['id']}/lift"
    assert h.client.post(lift, json={"reason": "x"}, headers=h.limited_headers("t1", UPDATER)).status_code == 403
    assert h.client.get(LIST, headers=h.limited_headers("t1", READER)).status_code == 200
    assert h.client.post(lift, json={"reason": "x"}, headers=h.limited_headers("t1", MANAGER)).status_code == 200


def test_the_database_keeps_an_entry_as_it_was_written(h):
    entry = _block(h, repository="https://github.com/acme/kept").json()["entry"]["id"]
    for statement in ("UPDATE agent_skill_blocks SET reason = 'other' WHERE id = :id",
                      "UPDATE agent_skill_blocks SET value = 'github.com/b/c', lifted_at = now(), lifted_by = 'x', "
                      "lift_reason = 'x' WHERE id = :id",
                      "DELETE FROM agent_skill_blocks WHERE id = :id"):
        with pytest.raises(DBAPIError), h.engine.begin() as c:
            c.execute(text(statement), {"id": entry})
    _lift(h, entry)
    with pytest.raises(DBAPIError), h.engine.begin() as c:
        c.execute(text("UPDATE agent_skill_blocks SET lifted_at = NULL, lifted_by = NULL, lift_reason = NULL "
                       "WHERE id = :id"), {"id": entry})


# --------------------------------------------------------------------------- a content hash


def test_a_blocked_hash_revokes_the_version_that_has_it(h):
    skill, other = _published(h), _published(h)
    r = _block(h, content_hash="sha256:" + skill["content_hash"].upper())
    assert r.status_code == 201, r.text
    assert [v["skill_id"] for v in r.json()["revoked"]] == [skill["id"]] and r.json()["left_running"] == []
    now = _get(h, skill["id"])
    assert now["status"] == "revoked" and "steals keys" in now["revocation_reason"]
    assert now["blocked"]["id"] == r.json()["entry"]["id"]
    assert _get(h, other["id"])["status"] == "published" and _get(h, other["id"])["blocked"] is None
    ((_t, details),) = _audit(h, "agent_skill_revoke", skill["id"])
    assert r.json()["entry"]["id"] in json.dumps(details)


def test_a_deprecated_version_is_revoked_too(h):
    skill = _published(h)
    r = h.client.post(f"{BASE}/{skill['id']}/deprecate", json={"skill_id": skill["id"], "reason": "old"}, headers=h.headers("t1"))
    assert r.status_code == 200, r.text
    _block(h, content_hash=skill["content_hash"])
    assert _get(h, skill["id"])["status"] == "revoked"


def test_lifting_brings_no_version_back(h):
    skill = _published(h)
    entry = _block(h, content_hash=skill["content_hash"]).json()["entry"]
    assert _lift(h, entry["id"]).status_code == 200
    now = _get(h, skill["id"])
    assert now["status"] == "revoked" and now["blocked"] is None


def test_a_validated_version_with_a_blocked_hash_is_not_published(h):
    sid = _draft(h)
    assert h.client.post(f"{BASE}/{sid}/validate", headers=h.headers("t1")).json()["valid"]
    entry = _block(h, content_hash=_get(h, sid)["content_hash"]).json()["entry"]
    d = _blocked(_publish(h, sid), entry["id"])
    assert [r["requirement"] for r in d["admission"]["requirements"] if r["state"] == "blocked"] == ["block_list"]
    status = h.client.get(f"{BASE}/{sid}/admission", headers=h.headers("t1")).json()["admission"]
    assert status["admitted"] is False and status["block"]["id"] == entry["id"]
    assert _lift(h, entry["id"]).status_code == 200
    assert _publish(h, sid).status_code == 200


def test_a_draft_is_judged_by_the_hash_it_gets_when_it_is_published(h):
    name = _name()
    first = _published(h, "t2", name)  # the same content in another tenant has the same hash
    sid = _draft(h, "t1", name)
    entry = _block(h, content_hash=first["content_hash"]).json()["entry"]
    _blocked(_publish(h, sid), entry["id"])
    assert _get(h, sid)["status"] == "draft"


def test_no_exception_waives_the_list(h):
    sid = _draft(h)
    h.client.post(f"{BASE}/{sid}/validate", headers=h.headers("t1"))
    _block(h, content_hash=_get(h, sid)["content_hash"])
    until = (datetime.now(timezone.utc) + timedelta(days=5)).isoformat()
    for scanner, kind in (("brutor-content-check", "commands_on_load"), ("cisco-skill-scanner", "findings"),
                          ("brutor-content-check", "block_list")):
        h.client.post(f"{BASE}/{sid}/admission/exceptions", headers=h.limited_headers("t1", MANAGER), json={
            "scanner_id": scanner, "kind": kind, "reason": "please", "expires_at": until})
    _blocked(_publish(h, sid))


def test_importing_blocked_content_is_refused_and_leaves_nothing(h):
    name = _name("zip")
    first = _import(h, _zip(name), "t2")
    h.client.post(f"{BASE}/{first['skill_id']}/validate", headers=h.headers("t2"))
    entry = _block(h, content_hash=_get(h, first["skill_id"], "t2")["content_hash"]).json()["entry"]
    result = _import(h, _zip(name))
    assert result["status"] == "refused" and result["reason"] == "skill_blocked" and "steals keys" in result["error"]
    with h.engine.begin() as c:
        assert c.execute(text("SELECT count(*) FROM agent_skills WHERE tenant_id = 't1' AND name = :n"),
                         {"n": name}).scalar() == 0
    assert _import(h, _zip(name, "# Other\n"))["status"] == "imported"  # another content is another hash
    _lift(h, entry["id"])


# --------------------------------------------------------------------------- the same files


def _copy(h, sid, tenant="t1", version=None) -> str:
    r = h.client.post(f"{BASE}/{sid}/versions", json={"version": version} if version else {}, headers=h.headers(tenant))
    assert r.status_code == 201, r.text
    return r.json()["skill"]["id"]


def _files_blocked(r, entry=None):
    d = _blocked(r, entry)
    assert d["block"]["matched_by"] == "files" and "A version with the same files is on the block list" in d["message"], d
    return d


def test_a_new_version_has_the_same_files_and_another_content_hash(h):
    """What the match rests on: the version number is a setting, never a file,
    whatever SKILL.md's own metadata says."""
    skill = _published(h, name=None)
    with_metadata = _draft(h, metadata={"version": "1.0.0", "author": "acme"})
    assert _publish(h, with_metadata).status_code == 200
    for sid in (skill["id"], with_metadata):
        copy = _copy(h, sid)
        assert _publish(h, copy).status_code == 200
        first, second = _get(h, sid), _get(h, copy)
        assert first["version"] != second["version"] and first["content_hash"] != second["content_hash"]
        assert first["bundle_digest"] == second["bundle_digest"]


def test_the_same_files_under_another_version_are_refused_until_one_byte_changes(h):
    skill = _published(h)
    copy = _copy(h, skill["id"])
    r = _block(h, content_hash=skill["content_hash"])
    entry = r.json()["entry"]
    assert entry["bundle_digest"] == skill["bundle_digest"]
    # The draft's digest is computed: it has none yet.
    assert _get(h, copy)["bundle_digest"] is None
    _files_blocked(_publish(h, copy), entry["id"])
    _files_blocked(h.client.post(f"{BASE}/{copy}/export", headers=h.headers("t1")), entry["id"])
    assert h.client.post(f"{BASE}/{copy}/validate", headers=h.headers("t1")).json()["valid"]
    assert _get(h, copy)["blocked"]["matched_by"] == "files"
    d = _files_blocked(_publish(h, copy), entry["id"])
    assert "same files" in next(x["detail"] for x in d["admission"]["requirements"] if x["state"] == "blocked")
    r = h.client.patch(f"{BASE}/{copy}", json={"skill_md_content": "# Thing\n\nDo it!"}, headers=h.headers("t1"))
    assert r.status_code == 200, r.text
    assert _publish(h, copy).status_code == 200


def test_a_served_version_with_the_same_files_is_named_and_never_revoked(h):
    skill = _published(h)
    copy = _copy(h, skill["id"])
    assert _publish(h, copy).status_code == 200
    assert h.client.put(f"{BASE}/{copy}/distribution", json={"enabled": True}, headers=h.headers("t1")).json()["distributable"]
    p = h.client.post(f"{LIST}/preview", json={"kind": "content_hash", "content_hash": skill["content_hash"]},
                      headers=h.headers("t1")).json()
    assert [v["skill_id"] for v in p["versions"]] == [skill["id"]] and p["served_total"] == 1
    assert [v["skill_id"] for v in p["same_files"]] == [copy]
    assert (p["same_files_total"], p["same_files_served_total"], p["files_known"]) == (1, 1, True)
    body = _block(h, content_hash=skill["content_hash"], revoke_versions=True).json()
    assert [v["skill_id"] for v in body["revoked"]] == [skill["id"]] and body["left_running"] == []
    assert [v["skill_id"] for v in body["same_files_running"]] == [copy]
    assert [v["skill_id"] for v in body["distribution_ended"]] == [copy]
    now = _get(h, copy)
    assert now["status"] == "published" and now["blocked"]["matched_by"] == "files"
    state = h.client.get(f"{BASE}/{copy}/distribution", headers=h.headers("t1")).json()
    assert state["distributable"] is False and "same files" in json.dumps(state["clearance"]["refused"])
    assert h.client.patch(f"{BASE}/{copy}", json={"enabled": False}, headers=h.headers("t1")).status_code == 200
    _files_blocked(h.client.patch(f"{BASE}/{copy}", json={"enabled": True}, headers=h.headers("t1")))
    # Its own entry says the exact match, though both hold.
    exact = _block(h, content_hash=now["content_hash"]).json()
    assert [v["skill_id"] for v in exact["revoked"]] == [copy]
    mark = _get(h, copy)["blocked"]
    assert (mark["id"], mark["matched_by"]) == (exact["entry"]["id"], "content_hash")


def test_lifting_gives_the_same_files_their_distribution_back(h):
    skill = _published(h)
    copy = _copy(h, skill["id"])
    _publish(h, copy)
    h.client.put(f"{BASE}/{copy}/distribution", json={"enabled": True}, headers=h.headers("t1"))
    entry = _block(h, content_hash=skill["content_hash"]).json()["entry"]
    r = _lift(h, entry["id"]).json()
    assert [v["skill_id"] for v in r["distribution_decided"]] == [copy]
    assert h.client.get(f"{BASE}/{copy}/distribution", headers=h.headers("t1")).json()["distributable"] is True


def test_a_hash_no_version_here_has_blocks_only_itself_and_says_so(h):
    name = _name("zip")
    theirs = _import(h, _zip(name), "t2")["skill_id"]
    h.client.post(f"{BASE}/{theirs}/validate", headers=h.headers("t2"))
    content = _get(h, theirs, "t2")["content_hash"]
    p = h.client.post(f"{LIST}/preview", json={"kind": "content_hash", "content_hash": content}, headers=h.headers("t1")).json()
    assert p["files_known"] is False and p["same_files"] == []
    entry = _block(h, content_hash=content).json()["entry"]
    assert entry["bundle_digest"] is None  # another tenant's version tells this one nothing
    assert _import(h, _zip(name))["reason"] == "skill_blocked"
    assert _import(h, _zip(name, version="1.0.1"))["status"] == "imported"


def test_importing_and_synchronising_the_same_files_is_refused(h):
    name = _name("zip")
    first = _import(h, _zip(name))["skill_id"]
    h.client.post(f"{BASE}/{first}/validate", headers=h.headers("t1"))
    _block(h, content_hash=_get(h, first)["content_hash"])
    result = _import(h, _zip(name, version="1.0.1"))
    assert result["reason"] == "skill_blocked" and "same files" in result["error"], result
    synced = _from_git(h, "https://github.com/acme/samefiles")
    row = _get(h, synced)
    _block(h, content_hash=row["content_hash"])
    with h.Factory() as s:
        source = SkillSource(id=f"sks-{_name()}", tenant_id="t1", name="src", repo_url="https://github.com/acme/elsewhere",
                             git_ref="main", enabled=True)
        s.add(source)
        s.flush()
        again = _found(row["name"])
        again.settings = "format: brutor.skill/1\nversion: 1.0.1\n"
        summary = _ingest(s, source, again)
        s.commit()
        assert summary.created == 0 and "same files" in summary.errors[0], summary.errors


def test_the_same_text_under_another_name_is_not_the_same_files(h):
    skill, other = _published(h), _draft(h)  # one body; the name is in SKILL.md
    _block(h, content_hash=skill["content_hash"])
    assert _publish(h, other).status_code == 200


@pytest.mark.parametrize("before", ["DRAFT", "VALIDATED"])
def test_the_database_refuses_the_same_files_whoever_writes(h, before):
    """From a draft too: the version lock gives the row its digest first."""
    skill = _published(h)
    copy = _copy(h, skill["id"])
    if before == "VALIDATED":
        h.client.post(f"{BASE}/{copy}/validate", headers=h.headers("t1"))
    entry = _block(h, content_hash=skill["content_hash"]).json()["entry"]["id"]
    with pytest.raises(DBAPIError, match="skill_blocked.*a version with the same files is.*steals keys"), h.engine.begin() as c:
        _publish_sql(c, copy)
    _lift(h, entry)
    with h.engine.begin() as c:
        _publish_sql(c, copy)


def test_the_same_files_in_another_tenant_are_that_tenants(h):
    name = _name()
    mine, theirs = _published(h, "t1", name), _published(h, "t2", name)
    copy = _copy(h, theirs["id"], "t2")
    body = _block(h, content_hash=mine["content_hash"]).json()
    assert body["same_files_running"] == []
    assert _publish(h, copy, "t2").status_code == 200


def test_the_files_of_an_entry_do_not_change(h):
    entry = _block(h, content_hash=_published(h)["content_hash"]).json()["entry"]["id"]
    with pytest.raises(DBAPIError), h.engine.begin() as c:
        c.execute(text("UPDATE agent_skill_blocks SET bundle_digest = NULL, lifted_at = now(), lifted_by = 'x', "
                       "lift_reason = 'x' WHERE id = :id"), {"id": entry})


# --------------------------------------------------------------------------- an export is recorded


def test_a_successful_export_is_in_the_audit_trail_and_a_refused_one_is_not(h):
    skill = _published(h)
    url = f"{BASE}/{skill['id']}/export"
    first, again = h.client.post(url, headers=h.headers("t1")), h.client.post(url, headers=h.headers("t1"))
    assert first.status_code == again.status_code == 200 and first.content == again.content
    records = _audit(h, "agent_skill_export", skill["id"])
    assert len(records) == 2  # each is a copy that left
    tenant, details = records[0]
    assert tenant == "t1" and {k: details[k] for k in ("skill_name", "version", "content_hash", "bundle_digest")} == {
        "skill_name": skill["name"], "version": "1.0.0", "content_hash": skill["content_hash"],
        "bundle_digest": first.headers["X-Brutor-Bundle-Digest"]}
    _block(h, content_hash=skill["content_hash"])
    _blocked(h.client.post(url, headers=h.headers("t1")))
    assert h.client.post(url, headers=h.headers("t2")).status_code == 404
    assert len(_audit(h, "agent_skill_export", skill["id"])) == 2


# --------------------------------------------------------------------------- a repository


def test_the_versions_of_a_repository_go_on_unless_the_administrator_says_otherwise(h):
    served, draft = _from_git(h), _from_git(h, publish=False)
    neighbour = _from_git(h, "https://github.com/acme/skills2")
    r = _block(h, repository="github.com/ACME/skills")
    body = r.json()
    assert r.status_code == 201 and body["revoked"] == []
    assert served in [v["skill_id"] for v in body["left_running"]]
    assert not {draft, neighbour} & {v["skill_id"] for v in body["left_running"]}
    assert _get(h, served)["status"] == "published" and _get(h, served)["blocked"]["kind"] == "repository"
    # The same again, and now they go.
    r = _block(h, repository="github.com/acme/skills", revoke_versions=True)
    assert r.status_code == 200 and served in [v["skill_id"] for v in r.json()["revoked"]]
    assert _get(h, served)["status"] == "revoked"
    assert _get(h, draft)["status"] == "draft" and _get(h, neighbour)["status"] == "published"
    assert _get(h, neighbour)["blocked"] is None


def test_a_version_of_a_blocked_repository_is_not_published_switched_on_distributed_or_exported(h):
    repository = "https://github.com/acme/closed"
    running, draft = _from_git(h, repository), _from_git(h, repository, publish=False)
    assert h.client.post(f"{BASE}/{running}/export", headers=h.headers("t1")).status_code == 200
    r = h.client.patch(f"{BASE}/{running}", json={"enabled": False}, headers=h.headers("t1"))
    assert r.status_code == 200, r.text
    entry = _block(h, repository=repository).json()["entry"]["id"]
    _blocked(_publish(h, draft), entry)
    _blocked(h.client.patch(f"{BASE}/{running}", json={"enabled": True}, headers=h.headers("t1")), entry)
    _blocked(h.client.put(f"{BASE}/{running}/distribution", json={"enabled": True}, headers=h.headers("t1")), entry)
    _blocked(h.client.post(f"{BASE}/{running}/export", headers=h.headers("t1")), entry)
    # What takes access away is not refused.
    assert h.client.put(f"{BASE}/{running}/distribution", json={"enabled": False}, headers=h.headers("t1")).status_code == 200
    _lift(h, entry)
    assert h.client.patch(f"{BASE}/{running}", json={"enabled": True}, headers=h.headers("t1")).status_code == 200


def test_a_copy_of_a_blocked_repositorys_version_is_still_of_that_repository(h):
    repository = "https://github.com/acme/copied"
    running = _from_git(h, repository)
    r = h.client.post(f"{BASE}/{running}/versions", json={}, headers=h.headers("t1"))
    assert r.status_code == 201, r.text
    copy = r.json()["skill"]["id"]
    entry = _block(h, repository=repository).json()["entry"]["id"]
    _blocked(_publish(h, copy), entry)


def test_an_owner_holds_for_all_its_repositories(h):
    one, two = _from_git(h, "https://github.com/evil/one"), _from_git(h, "https://github.com/Evil/two.git")
    neighbour = _from_git(h, "https://github.com/evil-twin/one")
    body = _block(h, repository="https://github.com/evil", whole_owner=True, revoke_versions=True).json()
    assert {v["skill_id"] for v in body["revoked"]} == {one, two}
    assert _get(h, neighbour)["status"] == "published"


def test_distribution_ends_with_the_entry_and_comes_back_when_it_is_lifted(h):
    skill = _published(h)
    sid = skill["id"]
    with h.engine.begin() as c:  # a published version of a repository that admission clears
        c.execute(text("ALTER TABLE agent_skills DISABLE TRIGGER USER"))
        c.execute(text("UPDATE agent_skills SET source_digest = :d, source_repository = 'github.com/acme/dist' "
                       "WHERE id = :i"), {"d": f"git:{SHA}:x/SKILL.md", "i": sid})
        c.execute(text("ALTER TABLE agent_skills ENABLE TRIGGER USER"))
    state = h.client.put(f"{BASE}/{sid}/distribution", json={"enabled": True}, headers=h.headers("t1")).json()
    assert state["distributable"] is True, state

    def cleared():
        with h.engine.begin() as c:
            return c.execute(text("SELECT admitted FROM agent_skill_distribution_clearances WHERE skill_id = :s"),
                             {"s": sid}).scalar()

    body = _block(h, repository="github.com/acme/dist").json()
    assert [v["skill_id"] for v in body["distribution_ended"]] == [sid] and cleared() is False
    r = _lift(h, body["entry"]["id"])
    assert [v["skill_id"] for v in r.json()["distribution_decided"]] == [sid] and cleared() is True


# --------------------------------------------------------------------------- sources


def _source(h, url, tenant="t1", **more):
    return h.client.post(SOURCES, json={"name": "s", "repo_url": url, **more}, headers=h.headers(tenant))


def _source_blocked(r):
    assert r.status_code == 409 and r.json()["detail"]["code"] == "skill_source_blocked", r.text
    assert "steals keys" in r.json()["detail"]["message"]


def test_a_source_of_a_blocked_repository_is_not_created_and_one_that_is_there_stops(h):
    url = "https://github.com/acme/source"
    there = _source(h, url).json()
    off = _source(h, url, git_ref="dev", enabled=False).json()
    assert there["blocked"] is None
    entry = _block(h, repository="git@github.com:Acme/source.git").json()["entry"]["id"]
    _source_blocked(_source(h, "https://github.com/ACME/Source.git", git_ref="other"))
    _source_blocked(h.client.patch(f"{SOURCES}/{off['id']}", json={"enabled": True}, headers=h.headers("t1")))
    _source_blocked(h.client.post(f"{SOURCES}/{there['id']}/refresh", headers=h.headers("t1")))
    assert h.client.patch(f"{SOURCES}/{there['id']}", json={"name": "n"}, headers=h.headers("t1")).status_code == 200
    listed = {s["id"]: s for s in h.client.get(SOURCES, headers=h.headers("t1")).json()["sources"]}
    assert listed[there["id"]]["blocked"]["id"] == entry and listed[there["id"]]["blocked"]["reason"] == "steals keys"
    _lift(h, entry)
    assert h.client.get(f"{SOURCES}/{there['id']}", headers=h.headers("t1")).json()["blocked"] is None


def test_a_repository_that_was_renamed_is_found_under_its_new_name(h):
    h.renamed["old/skills"] = "wicked/skills"
    _block(h, repository="https://github.com/wicked/skills")
    _source_blocked(_source(h, "https://github.com/old/skills"))


def test_the_scheduler_leaves_a_blocked_source_alone(h, monkeypatch):
    monkeypatch.setattr(scheduler, "SessionLocal", h.Factory)
    sid = _source(h, "https://github.com/acme/scheduled").json()["id"]
    assert sid in [i for i, _t in scheduler._fetch_due_sources()]
    entry = _block(h, repository="github.com/acme/scheduled").json()["entry"]["id"]
    assert sid not in [i for i, _t in scheduler._fetch_due_sources()]
    assert scheduler._claim_source(sid) is None
    row = h.client.get(f"{SOURCES}/{sid}", headers=h.headers("t1")).json()
    assert row["status"] == "failed" and "steals keys" in row["sync_error"]
    _lift(h, entry)
    with h.engine.begin() as c:
        c.execute(text("UPDATE skill_sources SET last_attempted_at = NULL WHERE id = :i"), {"i": sid})
    assert sid in [i for i, _t in scheduler._fetch_due_sources()]


def _sync(h, monkeypatch, sid, name, *, meanwhile=lambda: None, full_name=None):
    """One sync of a source whose repository has one skill; `meanwhile` runs
    after the repository was read."""
    async def access(client, owner, repo, token):
        return credentials.RepoAccess(False, ["pull"], None, None, full_name=full_name or f"{owner}/{repo}")

    async def tree(*a):
        return SHA, []

    async def build(*a):
        await asyncio.to_thread(meanwhile)
        return _found(name)

    monkeypatch.setattr(scheduler, "SessionLocal", h.Factory)
    monkeypatch.setattr(credentials, "fetch_repo_access", access)
    monkeypatch.setattr(scheduler, "fetch_tree", tree)
    monkeypatch.setattr(scheduler, "find_skill_md_paths",
                        lambda e, s: [type("E", (), {"path": f"skills/{name}/SKILL.md"})()])
    monkeypatch.setattr(scheduler, "_build_discovered_skill", build)
    asyncio.run(scheduler._sync_one_source(None, sid))
    return h.client.get(f"{SOURCES}/{sid}", headers=h.headers("t1")).json()


def _written(h, name):
    with h.engine.begin() as c:
        return c.execute(text("SELECT count(*) FROM agent_skills WHERE name = :n"), {"n": name}).scalar()


def test_a_repository_blocked_while_it_is_read_writes_nothing(h, monkeypatch):
    sid, name = _source(h, "https://github.com/acme/inflight").json()["id"], _name("inflight")
    row = _sync(h, monkeypatch, sid, name,
                meanwhile=lambda: _block(h, repository="github.com/acme/inflight"))
    assert row["status"] == "failed" and "steals keys" in row["sync_error"] and _written(h, name) == 0


def test_a_sync_finds_the_new_name_of_a_renamed_repository(h, monkeypatch):
    sid, name = _source(h, "https://github.com/acme/moved").json()["id"], _name("moved")
    _block(h, repository="github.com/wicked/moved")
    row = _sync(h, monkeypatch, sid, name, full_name="wicked/moved")
    assert row["status"] == "failed" and "steals keys" in row["sync_error"] and _written(h, name) == 0


def test_a_sync_refuses_only_the_skill_whose_content_is_blocked(h):
    bad, good = _name("bad"), _name("good")
    url = "https://github.com/acme/mixed"
    elsewhere = _from_git(h, url, tenant="t2", name=bad)
    _block(h, content_hash=_get(h, elsewhere, "t2")["content_hash"])
    with h.Factory() as s:
        source = SkillSource(id=f"sks-{_name()}", tenant_id="t1", name="src", repo_url=url, git_ref="main", enabled=True)
        s.add(source)
        s.flush()
        summary = _ingest(s, source, _found(bad), _found(good))
        s.commit()
        assert summary.created == 1 and summary.skipped == 1
        assert summary.errors[0].startswith(f"skills/{bad}/SKILL.md: refused: skill_blocked: ")
        assert [r.name for r in s.query(AgentSkill).filter(AgentSkill.tenant_id == "t1",
                                                           AgentSkill.name.in_([bad, good]))] == [good]


# --------------------------------------------------------------------------- the preview


def test_the_preview_shows_what_would_go_and_writes_nothing(h):
    url = "https://github.com/acme/preview"
    served, draft = _from_git(h, url), _from_git(h, url, publish=False)
    _from_git(h, url, tenant="t2")
    with h.engine.begin() as c:
        group = c.execute(text("SELECT id FROM resource_groups WHERE tenant_id = 't1' ORDER BY id LIMIT 1")).scalar()
    r = h.client.post(f"{BASE}/{served}/groups", json={"group_ids": [group]}, headers=h.headers("t1"))
    assert r.status_code == 200, r.text
    with h.engine.begin() as c:
        c.execute(text("INSERT INTO agent_skill_executions (id, tenant_id, skill_id, request_id, execution_status, "
                       "approval_status, started_at) VALUES (:i, 't1', :s, 'r', 'COMPLETED', 'NOT_REQUIRED', now())"),
                  {"i": _name("exec"), "s": served})
    before = _count(h)
    r = h.client.post(f"{LIST}/preview", json={"kind": "repository", "repository": "git@github.com:acme/preview"},
                      headers=h.limited_headers("t1", READER))
    assert r.status_code == 200, r.text
    p = r.json()
    assert (p["value"], p["existing"], p["versions_total"], p["served_total"]) == ("github.com/acme/preview", None, 2, 1)
    first, second = p["versions"]
    assert first["skill_id"] == served and first["served"] is True and first["status"] == "published"
    assert [s["id"] for s in first["systems"]] == [group] and first["recent_use"]["script_runs"] == 1
    assert second["skill_id"] == draft and second["served"] is False and second["recent_use"] is None
    assert [s["repo_url"] for s in p["sources"]] == [url]
    assert _count(h) == before and _get(h, served)["status"] == "published"
    entry = _block(h, repository=url).json()["entry"]
    p = h.client.post(f"{LIST}/preview", json={"kind": "repository", "repository": url}, headers=h.headers("t1")).json()
    assert p["existing"]["id"] == entry["id"]
    d = h.client.get(f"{LIST}/{entry['id']}", headers=h.headers("t1")).json()
    assert d["entry"] == entry and d["versions_total"] == 2


def _count(h):
    with h.engine.begin() as c:
        return c.execute(text("SELECT count(*) FROM agent_skill_blocks")).scalar()


# --------------------------------------------------------------------------- two tenants


def test_an_entry_holds_for_its_tenant_alone(h):
    name, url = _name(), "https://github.com/acme/tenants"
    mine, theirs = _published(h, "t1", name), _published(h, "t2", name)
    assert mine["content_hash"] == theirs["content_hash"]
    their_sync = _from_git(h, url, tenant="t2")
    hashed = _block(h, content_hash=mine["content_hash"]).json()
    entry = _block(h, repository=url, revoke_versions=True).json()
    assert [v["skill_id"] for v in hashed["revoked"]] == [mine["id"]] and entry["revoked"] == []
    for sid in (theirs["id"], their_sync):
        assert _get(h, sid, "t2")["status"] == "published" and _get(h, sid, "t2")["blocked"] is None
    assert h.client.post(f"{BASE}/{their_sync}/export", headers=h.headers("t2")).status_code == 200
    assert _source(h, url, "t2", git_ref="x").status_code == 201
    later = _from_git(h, url, tenant="t2")  # synchronised, published and switched on after the entry
    assert _get(h, later, "t2")["status"] == "published"
    eid = entry["entry"]["id"]
    assert h.client.get(f"{LIST}/{eid}", headers=h.headers("t2")).status_code == 404
    assert _lift(h, eid, "t2").status_code == 404
    assert h.client.get(LIST, headers=h.headers("t2")).json()["total"] == 0
    p = h.client.post(f"{LIST}/preview", json={"kind": "repository", "repository": url}, headers=h.headers("t1")).json()
    assert their_sync not in [v["skill_id"] for v in p["versions"]]


# --------------------------------------------------------------------------- the database, and no window


@pytest.mark.parametrize("change", ["status = 'PUBLISHED'", "enabled = true", "distribution_enabled = true"])
def test_the_database_refuses_whoever_writes(h, change):
    url = "https://github.com/acme/direct"
    sid = _from_git(h, url, publish=False)
    with h.engine.begin() as c:
        c.execute(text("UPDATE agent_skills SET status = 'VALIDATED', enabled = false WHERE id = :i"), {"i": sid})
    entry = _block(h, repository=url).json()["entry"]["id"]
    with pytest.raises(DBAPIError, match="skill_blocked.*steals keys"), h.engine.begin() as c:
        c.execute(text(f"UPDATE agent_skills SET {change} WHERE id = :i"), {"i": sid})
    with h.engine.begin() as c:  # a counter is not an act of publishing
        c.execute(text("UPDATE agent_skills SET execution_count = execution_count + 1 WHERE id = :i"), {"i": sid})
    _lift(h, entry)
    with h.engine.begin() as c:
        c.execute(text(f"UPDATE agent_skills SET {change} WHERE id = :i"), {"i": sid})


def test_a_synchronised_version_always_names_its_repository(h):
    sid = _from_git(h, "https://github.com/acme/named")
    draft = _from_git(h, "https://github.com/acme/named", publish=False)
    for i, value in ((sid, "'github.com/x/y'"), (draft, "NULL"), (draft, "'GitHub.com/X/y'")):
        with pytest.raises(DBAPIError), h.engine.begin() as c:
            c.execute(text(f"UPDATE agent_skills SET source_repository = {value} WHERE id = :i"), {"i": i})


class _Other(threading.Thread):
    """Something another connection does, whose end can be waited for."""

    def __init__(self, do):
        super().__init__(daemon=True)
        self._do, self.result = do, None
        self.start()

    def run(self):
        try:
            self.result = self._do()
        except Exception as e:  # noqa: BLE001 - the test looks at it
            self.result = e

    def waits(self) -> bool:
        self.join(1.0)
        return self.is_alive()

    def answer(self):
        self.join(20)
        assert not self.is_alive()
        return self.result


def _publish_sql(c, sid):
    c.execute(text("UPDATE agent_skills SET status = 'PUBLISHED', published_at = now() WHERE id = :i"), {"i": sid})


def test_a_publication_that_is_not_committed_yet_is_waited_for_and_revoked(h):
    sid = _draft(h)
    h.client.post(f"{BASE}/{sid}/validate", headers=h.headers("t1"))
    content = _get(h, sid)["content_hash"]
    with h.engine.connect() as publisher:
        _publish_sql(publisher, sid)
        blocking = _Other(lambda: _block(h, content_hash=content))
        assert blocking.waits(), "the entry did not wait for the publication"
        publisher.commit()
        body = blocking.answer().json()
    assert [v["skill_id"] for v in body["revoked"]] == [sid] and _get(h, sid)["status"] == "revoked"


@pytest.mark.parametrize("through", ["the API", "the database"])
def test_a_publication_waits_for_an_entry_that_is_not_committed_yet(h, through):
    sid = _draft(h)
    h.client.post(f"{BASE}/{sid}/validate", headers=h.headers("t1"))
    target = block_list.Target(block_list.BlockKind.CONTENT_HASH, _get(h, sid)["content_hash"])

    def sql():
        with h.engine.begin() as c:
            _publish_sql(c, sid)

    with h.Factory() as s:
        added = block_list.add(s, "t1", target, reason="steals keys", actor="x", revoke_versions=True,
                               revoke=lambda *a: pytest.fail("nothing is served yet"))
        assert added.revoked == []
        publishing = _Other((lambda: _publish(h, sid)) if through == "the API" else sql)
        assert publishing.waits(), "the publication did not wait for the entry"
        s.commit()
        answer = publishing.answer()
    if through == "the API":
        _blocked(answer)
    else:
        assert isinstance(answer, DBAPIError) and "skill_blocked" in str(answer)
    assert _get(h, sid)["status"] == "validated"


def test_a_synchronisation_and_an_entry_wait_for_each_other(h):
    url, first, second = "https://github.com/acme/race", _name("race"), _name("race")
    target = block_list.Target(block_list.BlockKind.REPOSITORY, "github.com/acme/race")
    _from_git(h, url, publish=False)

    def ingest(name, hold=None):
        with h.Factory() as s:
            source = s.query(SkillSource).filter_by(tenant_id="t1", repo_url=url).one()
            if hold is not None:  # stopped after it wrote, before it commits
                commit, s.commit = s.commit, lambda: (hold[0].set(), hold[1].wait(20), commit())
            return _ingest(s, source, _found(name))

    wrote, go = threading.Event(), threading.Event()
    syncing = _Other(lambda: ingest(first, (wrote, go)))
    assert wrote.wait(20)
    blocking = _Other(lambda: _block(h, repository=url))
    assert blocking.waits(), "the entry did not wait for the synchronisation"
    go.set()
    assert syncing.answer().created == 1
    entry = blocking.answer().json()["entry"]["id"]
    _lift(h, entry)
    with h.Factory() as s:
        block_list.add(s, "t1", target, reason="steals keys", actor="x", revoke_versions=False, revoke=lambda *a: None)
        syncing = _Other(lambda: ingest(second))
        assert syncing.waits(), "the synchronisation did not wait for the entry"
        s.commit()
        assert isinstance(syncing.answer(), Refusal)
    assert _written(h, second) == 0


@pytest.mark.parametrize("act", ["publish", "distribute"])
def test_whoever_makes_a_version_available_takes_the_lists_lock_before_the_version(h, act):
    """Crosswise, an entry and a publication would wait for each other."""
    sid = _draft(h)
    h.client.post(f"{BASE}/{sid}/validate", headers=h.headers("t1"))

    def do():
        if act == "publish":
            return _publish(h, sid)
        return h.client.put(f"{BASE}/{sid}/distribution", json={"enabled": True}, headers=h.headers("t1"))

    with h.Factory() as s:
        block_list.lock(s, "t1", alone=True)
        acting = _Other(do)
        assert acting.waits()
        s.execute(text("SET LOCAL lock_timeout = '500ms'"))
        s.execute(text("SELECT id FROM agent_skills WHERE id = :i FOR UPDATE"), {"i": sid})
        s.commit()
        assert acting.answer().status_code == 200


def test_a_start_leaves_a_blocked_seeded_skill_a_draft(h):
    """The skills an installation ships are published when it starts: one the
    tenant blocked stays a draft, and the start goes on."""
    name = _name("seeded")
    content = _published(h, "t2", name)["content_hash"]
    sid = _draft(h, "t1", name)
    entry = _block(h, content_hash=content).json()["entry"]["id"]
    for expected in ("draft", "published"):
        with h.Factory() as s:
            seed_agent_skills._publish_seeded_skill(s, s.get(AgentSkill, sid))
            s.commit()
        assert _get(h, sid)["status"] == expected
        if expected == "draft":
            _lift(h, entry)


def test_publishing_and_blocking_at_once_never_deadlock_and_never_leave_it_served(h):
    for _round in range(8):
        sid = _draft(h)
        h.client.post(f"{BASE}/{sid}/validate", headers=h.headers("t1"))
        content = _get(h, sid)["content_hash"]
        both = [_Other(lambda: _publish(h, sid)), _Other(lambda: _block(h, content_hash=content))]
        published, blocked = (t.answer() for t in both)
        assert blocked.status_code == 201, blocked.text
        assert published.status_code in (200, 409), published.text
        assert _get(h, sid)["status"] in ("revoked", "validated")
