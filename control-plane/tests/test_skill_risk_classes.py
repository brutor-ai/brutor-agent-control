# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A skill version declares its tool-risk classes (`risk_classes`).

* null (the default) is "not declared": the Core Gateway treats the risk as
  unknown. A list draws only from destructive, idempotent, open_world and
  read_only; it is stored sorted without duplicates, and [] is "declared:
  none". An unknown class is a structured 422.
* The declaration is content: the content manifest has a `risk_classes`
  line (`undeclared`, `none` or the classes), so it is in the content hash,
  and it is fixed once the version leaves draft. A new version copies it.
* An import reads it from the skill's `brutor.skill.yaml` (`risk_classes`),
  never from SKILL.md (a `risk` or `risk_classes` frontmatter field is an
  unknown field and is refused); without one the declaration stays null. An
  export writes it there.
* On Postgres a CHECK holds the shape whatever writes the row.
"""

from __future__ import annotations

import hashlib
import importlib.util
import io
import os
import zipfile
from pathlib import Path

import pytest
from sqlalchemy import text

from app.api.v1.endpoints.admin.agent_skills import create_agent_skills_admin_router
from app.core.logging_system import BrutorLogger
from app.services import agent_skill_risk
from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database

BASE = "/v1/admin/agent-skills"
ON_PG = os.environ.get("BRUTOR_PG_TESTS") == "1"
pg_only = pytest.mark.skipif(not ON_PG, reason="the database checks need Postgres (BRUTOR_PG_TESTS=1)")
_n = {"i": 0}


class TestTheDeclaration:
    def test_known_classes_are_stored_sorted_without_duplicates(self):
        assert agent_skill_risk.canonical(None) is None
        assert agent_skill_risk.canonical([]) == []
        assert agent_skill_risk.canonical(["read_only", "idempotent", "read_only"]) == ["idempotent", "read_only"]
        assert agent_skill_risk.canonical(["destructive", "open_world"]) == ["destructive", "open_world"]

    @pytest.mark.parametrize("bad", [["READ_ONLY"], ["safe"], [1], "read_only", {"read_only": True}, [None]])
    def test_anything_else_is_refused(self, bad):
        with pytest.raises(agent_skill_risk.RiskClassesRefused):
            agent_skill_risk.canonical(bad)

    def test_the_settings_file_declares_it(self):
        from app.services.agent_skill_format.sidecar import check_sidecar

        def f(extra):
            settings, problems = check_sidecar(f'format: brutor.skill/1\nversion: "1.0.0"\n{extra}')
            return problems or settings.risk_classes

        assert f("") is None
        assert f("risk_classes: [read_only, idempotent]\n") == ["idempotent", "read_only"]
        assert f("risk_classes: []\n") == []
        assert [d.rule for d in f("risk_classes: [dangerous]\n")] == ["sidecar.risk_classes"]
        assert [d.rule for d in f("risk_classes: none\n")] == ["sidecar.type"]


@pytest.fixture(scope="module")
def h():
    for url in throwaway_pg_database("skill_risk"):
        harness = build_admin_harness(
            [create_agent_skills_admin_router(logger=BrutorLogger("test-skill-risk"))], database_url=url
        )
        yield harness
        harness.close()


def _create(h, **over):
    _n["i"] += 1
    body = {
        "name": f"risk-skill-{_n['i']}",
        "description": "does a thing",
        "skill_md_content": "# Thing",
        **over,
    }
    return h.client.post(BASE, json=body, headers=h.headers("t1"))


class TestTheApi:
    def test_create_read_and_update(self, h):
        r = _create(h)
        assert r.status_code == 201, r.text
        skill = r.json()["skill"]
        assert skill["risk_classes"] is None

        r = _create(h, risk_classes=["read_only", "idempotent", "idempotent"])
        assert r.status_code == 201, r.text
        sid = r.json()["skill"]["id"]
        got = h.client.get(f"{BASE}/{sid}", headers=h.headers("t1")).json()["skill"]
        assert got["risk_classes"] == ["idempotent", "read_only"]

        r = h.client.patch(f"{BASE}/{sid}", json={"risk_classes": []}, headers=h.headers("t1"))
        assert r.status_code == 200, r.text
        assert h.client.get(f"{BASE}/{sid}", headers=h.headers("t1")).json()["skill"]["risk_classes"] == []
        # Left out of an update: unchanged. Sent as null: not declared.
        h.client.patch(f"{BASE}/{sid}", json={"description": "other"}, headers=h.headers("t1"))
        assert h.client.get(f"{BASE}/{sid}", headers=h.headers("t1")).json()["skill"]["risk_classes"] == []
        h.client.patch(f"{BASE}/{sid}", json={"risk_classes": None}, headers=h.headers("t1"))
        assert h.client.get(f"{BASE}/{sid}", headers=h.headers("t1")).json()["skill"]["risk_classes"] is None

    def test_an_unknown_class_is_a_structured_422(self, h):
        r = _create(h, risk_classes=["read_only", "harmless"])
        assert r.status_code == 422, r.text
        detail = r.json()["detail"]
        assert isinstance(detail, list) and detail[0]["loc"][-1] == "risk_classes", detail
        assert "harmless" in detail[0]["msg"]
        sid = _create(h).json()["skill"]["id"]
        r = h.client.patch(f"{BASE}/{sid}", json={"risk_classes": ["Destructive"]}, headers=h.headers("t1"))
        assert r.status_code == 422, r.text

    @pg_only
    def test_it_is_content_in_the_manifest_and_fixed_once_published(self, h):
        sid = _create(h, risk_classes=["destructive", "open_world"]).json()["skill"]["id"]
        r = h.client.post(f"{BASE}/{sid}/publish", headers=h.headers("t1"))
        assert r.status_code == 200, r.text
        full = h.client.get(f"{BASE}/{sid}", headers=h.headers("t1")).json()["skill"]
        manifest = full["content_manifest"]
        assert manifest.splitlines()[11] == "risk_classes destructive,open_world"
        assert full["content_hash"] == hashlib.sha256(manifest.encode()).hexdigest()
        r = h.client.patch(f"{BASE}/{sid}", json={"risk_classes": []}, headers=h.headers("t1"))
        assert r.status_code == 409, r.text
        # A new version copies the declaration.
        r = h.client.post(f"{BASE}/{sid}/versions", json={"version": "2.0.0"}, headers=h.headers("t1"))
        assert r.status_code in (200, 201), r.text
        assert r.json()["skill"]["risk_classes"] == ["destructive", "open_world"]

    @pg_only
    def test_undeclared_and_none_hash_differently(self, h):
        lines = {}
        for label, value in (("undeclared", None), ("none", [])):
            sid = _create(h, risk_classes=value).json()["skill"]["id"]
            h.client.post(f"{BASE}/{sid}/publish", headers=h.headers("t1"))
            full = h.client.get(f"{BASE}/{sid}", headers=h.headers("t1")).json()["skill"]
            lines[label] = full["content_manifest"].splitlines()[11]
        assert lines == {"undeclared": "risk_classes undeclared", "none": "risk_classes none"}

    @pg_only
    def test_the_database_refuses_any_other_shape(self, h):
        from sqlalchemy.exc import DBAPIError

        sid = _create(h).json()["skill"]["id"]
        for bad in ('"read_only"', '["read_only","idempotent"]', '["x"]', '["read_only","read_only"]',
                    '[1]', '{"a":1}', 'null'):
            with h.Factory() as s:
                with pytest.raises(DBAPIError) as refused:
                    s.execute(text("UPDATE agent_skills SET risk_classes = CAST(:v AS jsonb) WHERE id = :i"),
                              {"i": sid, "v": bad})
                    s.flush()
                assert "ck_agent_skills_risk_classes" in str(refused.value), bad
                s.rollback()
        for good in ("NULL", "'[]'::jsonb", "'[\"idempotent\",\"read_only\"]'::jsonb"):
            with h.Factory() as s:
                s.execute(text(f"UPDATE agent_skills SET risk_classes = {good} WHERE id = :i"), {"i": sid})
                s.rollback()


def _zip(skill_md: str, settings: str | None = None) -> bytes:
    name = skill_md.split("name: ", 1)[1].split("\n", 1)[0]
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr(f"{name}/SKILL.md", skill_md)
        if settings is not None:
            z.writestr(f"{name}/brutor.skill.yaml", 'format: brutor.skill/1\nversion: "1.0.0"\n' + settings)
    return buf.getvalue()


class TestTheImport:
    def _import(self, h, skill_md: str, settings: str | None = None) -> dict:
        r = h.client.post(
            f"{BASE}/import",
            files={"files": ("risky.zip", _zip(skill_md, settings), "application/zip")},
            headers=h.headers("t1"),
        )
        assert r.status_code in (200, 207), r.text
        return r.json()

    def test_the_settings_declare_it_or_it_stays_undeclared(self, h):
        _n["i"] += 1
        n = _n["i"]
        out = self._import(h, f"---\nname: imp-risk-{n}\ndescription: d\n---\n# Body\n",
                           "risk_classes: [read_only, idempotent]\n")
        result = out["results"][0]
        assert result["status"] == "imported", out
        got = h.client.get(f"{BASE}/{result['skill_id']}", headers=h.headers("t1")).json()["skill"]
        assert got["risk_classes"] == ["idempotent", "read_only"]

        out = self._import(h, f"---\nname: imp-norisk-{n}\ndescription: d\n---\n# Body\n")
        result = out["results"][0]
        got = h.client.get(f"{BASE}/{result['skill_id']}", headers=h.headers("t1")).json()["skill"]
        assert got["risk_classes"] is None

        out = self._import(h, f"---\nname: imp-bad-{n}\ndescription: d\n---\n# B\n", "risk_classes: [harmless]\n")
        result = out["results"][0]
        assert (result["status"], result["reason"]) == ("refused", "sidecar_risk_classes"), out

        out = self._import(h, f"---\nname: imp-front-{n}\ndescription: d\nrisk: [read_only]\n---\n# B\n")
        result = out["results"][0]
        assert (result["status"], result["reason"]) == ("refused", "frontmatter_unknown_field"), out


def test_the_revision_follows_the_lock_it_extends():
    path, = (Path(__file__).resolve().parents[1] / "alembic" / "versions").glob("*_fxb_skills_risk_classes.py")
    spec = importlib.util.spec_from_file_location("risk_rev", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert (module.revision, module.down_revision) == ("fxb_skills_risk_classes", "fxb_skills_versions")


def test_an_export_carries_the_declaration_so_its_import_declares_the_same():
    from app.database.models.agent_skill import AgentSkill
    from app.services.agent_skill_format.sidecar import check_sidecar, render_sidecar

    def round_trip(risk):
        skill = AgentSkill(id="s1", tenant_id="t1", name="exp", description="d", version="1.0.0",
                           skill_md_content="# Body\n", risk_classes=risk)
        text = render_sidecar(skill.settings())
        settings, problems = check_sidecar(text)
        assert problems == []
        return text, settings.risk_classes

    assert round_trip(["idempotent", "read_only"])[1] == ["idempotent", "read_only"]
    assert round_trip([]) == (round_trip([])[0], []) and "risk_classes: []" in round_trip([])[0]
    text, risk = round_trip(None)
    assert risk is None and "risk_classes" not in text
