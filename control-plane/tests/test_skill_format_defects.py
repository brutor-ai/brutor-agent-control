# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The defects of the Agent Skills gap analysis (FMT-01/02/03, D-SEC-3/5/6),
each pinned over HTTP before it was fixed.

* D-SEC-5: duplicate YAML keys and duplicate zip entries were last-wins.
* D-SEC-6: a zip had no limit on its entries.
* FMT-01: three name rules (`--` accepted, digit-leading and one-character
  names refused); a missing description invented and a long one truncated;
  `compatibility` a list; `allowed-tools` split on commas; nested
  `metadata` dropped; unknown top-level fields accepted.
* FMT-03: symlinks stored as files; a path that fails normalisation skipped
  rather than refused; a zip-imported row stored the whole SKILL.md as its
  body (the export then had two frontmatters).
* D-SEC-3: the export carried the tenant id, the row id, an export time and
  product keys in SKILL.md, so it was neither portable nor deterministic.
"""

from __future__ import annotations

import io
import stat
import zipfile

import pytest

from app.core.logging_system import BrutorLogger
from app.database.models.agent_skill import AgentSkill
from app.database.models.agent_skill_resource import AgentSkillResource
from tests.admin_endpoint_harness import build_admin_harness

BASE = "/v1/admin/agent-skills"


@pytest.fixture()
def h():
    from app.api.v1.endpoints.admin.agent_skills import create_agent_skills_admin_router
    from app.api.v1.endpoints.admin.agent_skills_export import create_agent_skills_export_router

    logger = BrutorLogger("test-skill-format-defects")
    harness = build_admin_harness([create_agent_skills_admin_router(logger=logger),
                                   create_agent_skills_export_router(logger)])
    harness.db = harness.Factory()
    yield harness
    harness.db.close()
    harness.close()


def _md(name: str, extra: str = "", description: str = "A test skill.") -> str:
    return f"---\nname: {name}\ndescription: {description}\n{extra}---\n# {name}\n\nDo the thing.\n"


def _zip(entries, filename="bundle.zip"):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for entry in entries:
            if isinstance(entry, zipfile.ZipInfo):
                zf.writestr(entry, b"target")
            else:
                name, content = entry
                zf.writestr(name, content)
    return (filename, buffer.getvalue(), "application/zip")


def _import(h, *uploads):
    r = h.client.post(f"{BASE}/import", files=[("files", u) for u in uploads], headers=h.headers())
    assert r.status_code == 200, r.text
    return r.json()


def _only(body):
    (result,) = body["results"]
    return result


def _skill(h, name):
    h.db.expire_all()
    return h.db.query(AgentSkill).filter_by(name=name).one_or_none()


# --- D-SEC-5 ------------------------------------------------------------------------------------


def test_duplicate_yaml_keys_are_refused_not_last_wins(h):
    result = _only(_import(h, _zip([("dup/SKILL.md", "---\nname: dup\ndescription: shown\n"
                                                    "description: stored\n---\nbody\n")])))
    assert result["status"] == "refused", result
    assert result["reason"] == "yaml_duplicate_key"
    assert _skill(h, "dup") is None


def test_duplicate_zip_entries_are_refused_not_last_wins(h):
    with pytest.warns(UserWarning):  # zipfile warns on a duplicate name
        upload = _zip([("twice/SKILL.md", _md("twice")), ("twice/references/a.md", "first"),
                       ("twice/references/a.md", "second")])
    body = _import(h, upload)
    assert _only(body)["status"] == "refused"
    assert body["archives"][0]["error"] and "more than once" in body["archives"][0]["error"]
    assert _skill(h, "twice") is None


# --- D-SEC-6 ------------------------------------------------------------------------------------


def test_a_skill_of_more_than_512_files_is_refused(h):
    entries = [("many/SKILL.md", _md("many"))] + [(f"many/references/{i}.md", "") for i in range(512)]
    result = _only(_import(h, _zip(entries)))
    assert result["status"] == "refused" and result["reason"] == "archive_too_many_files", result
    assert _skill(h, "many") is None


def test_a_zip_of_more_entries_than_its_limit_is_refused_from_its_directory(h, monkeypatch):
    from app.constants import agent_skill as limits

    monkeypatch.setattr(limits, "ARCHIVE_MAX_ENTRIES", 20)
    entries = [("bomb/SKILL.md", _md("bomb"))] + [(f"bomb/e/{i}", "") for i in range(20)]
    body = _import(h, _zip(entries))
    assert _only(body)["reason"] == "archive_too_many_entries"


# --- FMT-03 -------------------------------------------------------------------------------------


def test_a_symlink_entry_is_refused(h):
    link = zipfile.ZipInfo("ln/references/passwd")
    link.create_system = 3
    link.external_attr = (stat.S_IFLNK | 0o777) << 16
    body = _import(h, _zip([("ln/SKILL.md", _md("ln")), link]))
    assert _only(body)["status"] == "refused" and _only(body)["reason"] == "archive_entry_type"
    assert _skill(h, "ln") is None


def test_a_path_that_fails_normalisation_refuses_the_skill(h):
    result = _only(_import(h, _zip([("bad/SKILL.md", _md("bad")), ("bad/references/a:b.md", "x"),
                                    ("bad/references/ok.md", "y")])))
    assert result["status"] == "refused" and result["reason"] == "archive_path", result
    assert _skill(h, "bad") is None


def test_a_zip_imported_row_stores_the_body_only(h):
    result = _only(_import(h, _zip([("body/SKILL.md", _md("body"))])))
    assert result["status"] == "imported", result
    skill = _skill(h, "body")
    assert skill.skill_md_content == "# body\n\nDo the thing.\n"
    assert skill.skill_md.count("\n---\n") == 1 and skill.skill_md.startswith("---\n")


# --- FMT-01 -------------------------------------------------------------------------------------


@pytest.mark.parametrize("name", ["a--b", "-a", "a-", "Ab", "a_b", "é"])
def test_invalid_names_are_refused_on_import(h, name):
    result = _only(_import(h, _zip([(f"{name}/SKILL.md", _md(name))])))
    assert result["status"] == "refused" and result["reason"].startswith("name_"), result


@pytest.mark.parametrize("name", ["a", "7", "3d-render", "x" * 64])
def test_boundary_names_are_accepted_on_import_and_on_create(h, name):
    result = _only(_import(h, _zip([(f"{name}/SKILL.md", _md(name))])))
    assert result["status"] == "imported", result
    created = h.client.post(BASE, json={"name": name, "version": "2.0.0", "description": "d",
                                        "skill_md_content": "# body\n"}, headers=h.headers())
    assert created.status_code in (200, 201), created.text


def test_the_api_refuses_consecutive_hyphens(h):
    r = h.client.post(BASE, json={"name": "a--b", "description": "d", "skill_md_content": "# b\n"},
                      headers=h.headers())
    assert r.status_code == 422, r.text


def test_the_name_must_equal_the_directory(h):
    result = _only(_import(h, _zip([("folder/SKILL.md", _md("other"))])))
    assert result["status"] == "refused" and result["reason"] == "name_directory_mismatch", result


def test_a_missing_description_is_refused_never_invented(h):
    result = _only(_import(h, _zip([("nodesc/SKILL.md", "---\nname: nodesc\n---\n# Heading\n\nFirst para.\n")])))
    assert result["status"] == "refused" and result["reason"] == "description_missing", result


def test_a_long_description_is_refused_never_truncated(h):
    result = _only(_import(h, _zip([("long/SKILL.md", _md("long", description="d" * 1025))])))
    assert result["status"] == "refused" and result["reason"] == "description_length", result


def test_unknown_top_level_fields_are_refused(h):
    result = _only(_import(h, _zip([("vers/SKILL.md", _md("vers", extra="version: 1.2.0\n"))])))
    assert result["status"] == "refused" and result["reason"] == "frontmatter_unknown_field", result


def test_compatibility_and_allowed_tools_round_trip_as_strings(h):
    extra = ('compatibility: Requires git, docker, jq, and access to the internet\n'
             'allowed-tools: "Bash(git:*, jq:*) Read"\n'
             'metadata:\n  author: example-org\n  version: "1.0"\n')
    result = _only(_import(h, _zip([("tools/SKILL.md", _md("tools", extra=extra))])))
    assert result["status"] == "imported", result
    skill = _skill(h, "tools")
    assert skill.compatibility == "Requires git, docker, jq, and access to the internet"
    assert skill.allowed_tools == "Bash(git:*, jq:*) Read"
    assert skill.skill_metadata == {"author": "example-org", "version": "1.0"}
    got = h.client.get(f"{BASE}/{skill.id}", headers=h.headers()).json()
    data = got.get("skill", got)
    assert data["compatibility"] == skill.compatibility and data["allowed_tools"] == skill.allowed_tools


# --- D-SEC-3 ------------------------------------------------------------------------------------


def _export(h, skill_id):
    r = h.client.post(f"{BASE}/{skill_id}/export", headers=h.headers())
    assert r.status_code == 200, r.text
    return r.content


def test_the_export_is_portable_and_byte_identical_across_calls(h):
    _import(h, _zip([("port/SKILL.md", _md("port")), ("port/references/r.md", "ref")]))
    skill = _skill(h, "port")
    first, second = _export(h, skill.id), _export(h, skill.id)
    assert first == second
    with zipfile.ZipFile(io.BytesIO(first)) as zf:
        skill_md = zf.read("port/SKILL.md").decode()
        assert zf.read("port/references/r.md") == b"ref"
    assert "brutor" not in skill_md and "t1" not in skill_md and skill.id not in skill_md
    assert skill_md == skill.skill_md
    assert h.db.query(AgentSkillResource).filter_by(skill_id=skill.id).count() == 1
