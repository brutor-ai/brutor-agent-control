# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A draft or validated version's content may change; a published,
deprecated or archived version is fixed.

* Validating records the content hash. Editing a validated version (its
  content or a file) returns it to draft: its validation lapses and its
  hash is cleared. What is published is exactly what was validated: the
  database refuses to publish a validated row whose content no longer has
  its hash, and publishing a draft validates it in the same step.
* The file endpoints (scripts, resources, assets) refuse a write to a
  published, deprecated or archived version with `409`
  `skill_version_locked`, and so does a content `PATCH` of the skill.
  Governance (`enabled`, `tenant_limits`, group
  assignments) stays editable.
* A change is a new version: `POST /{id}/versions` copies the version, its
  files, its egress allow-list and its group assignments (with their
  per-group settings) into a new draft.
* On Postgres the database is the guarantee: leaving draft records the
  content manifest and its SHA-256, a direct write to a fixed version's
  files or content is refused (SQLSTATE 55000), a direct write to a
  validated version returns it to draft, deleting a whole skill or tenant
  still works, and an execution record carries the hash of the version that
  ran.
"""

from __future__ import annotations

import hashlib
import os

import pytest
from sqlalchemy import text

from app.api.v1.endpoints.admin.agent_skills import create_agent_skills_admin_router
from app.core.logging_system import BrutorLogger
from app.database.models.agent_skill import resource_group_agent_skills
from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database

BASE = "/v1/admin/agent-skills"
ON_PG = os.environ.get("BRUTOR_PG_TESTS") == "1"
pg_only = pytest.mark.skipif(not ON_PG, reason="the database lock needs Postgres (BRUTOR_PG_TESTS=1)")
#: Publication passes admission, whose first requirement is the version's
#: content identity: the hash only the database computes, on Postgres.
publishes = pytest.mark.skipif(not ON_PG, reason="publication needs the content hash Postgres computes "
                                                 "(admission; BRUTOR_PG_TESTS=1)")
_n = {"i": 0}

FILES = {
    "scripts": ({"filename": "scripts/run.py", "script_content": "print('hi')"}, {"script_content": "print('x')"}, "script"),
    "resources": ({"filename": "references/policy.md", "content": "alpha"}, {"content": "beta"}, "resource"),
    "assets": ({"filename": "assets/logo.txt", "content": "alpha"}, {"content": "beta"}, "asset"),
}


@pytest.fixture(scope="module")
def h():
    for url in throwaway_pg_database("skill_lock"):
        harness = build_admin_harness(
            [create_agent_skills_admin_router(logger=BrutorLogger("test-skill-lock"))], database_url=url
        )
        yield harness
        harness.close()


def _skill(h, tenant: str = "t1", **over) -> dict:
    _n["i"] += 1
    body = {
        "name": f"lock-skill-{_n['i']}",
        "description": "does a thing",
        "skill_md_content": "# Thing\n\nRun [the script](scripts/run.py).",
        **over,
    }
    r = h.client.post(BASE, json=body, headers=h.headers(tenant))
    assert r.status_code == 201, r.text
    return r.json()["skill"]


def _add_files(h, skill_id: str, tenant: str = "t1") -> dict:
    ids = {}
    for kind, (create, _update, key) in FILES.items():
        r = h.client.post(f"{BASE}/{skill_id}/{kind}", json=create, headers=h.headers(tenant))
        assert r.status_code == 201, r.text
        ids[kind] = r.json()[key]["id"]
    return ids


def _to(h, skill_id: str, status: str, tenant: str = "t1") -> dict:
    """Move a draft to `status` through the lifecycle routes."""
    hd = h.headers(tenant)
    steps = {
        "validated": ["validate"],
        "published": ["publish"],
        "deprecated": ["publish", "deprecate"],
        "archived": ["archive"],
    }[status]
    body = None
    for step in steps:
        if step == "deprecate":
            body = {"skill_id": skill_id, "reason": "superseded"}
        r = h.client.post(f"{BASE}/{skill_id}/{step}", json=body, headers=hd)
        assert r.status_code == 200, r.text
    got = h.client.get(f"{BASE}/{skill_id}", headers=hd)
    assert got.json()["skill"]["status"] == status, got.text
    return got.json()["skill"]


def _locked(r) -> None:
    assert r.status_code == 409, r.text
    detail = r.json()["detail"]
    assert detail["code"] == "skill_version_locked", detail
    assert "new version" in detail["message"]


LOCKED_STATUSES = ["published", "deprecated", "archived"]


@publishes
@pytest.mark.parametrize("status", LOCKED_STATUSES)
class TestTheFileEndpointsRefuseAFixedVersion:
    def test_create_patch_and_delete_are_refused(self, h, status):
        skill = _skill(h)
        ids = _add_files(h, skill["id"])
        _to(h, skill["id"], status)
        hd = h.headers("t1")
        for kind, (create, update, key) in FILES.items():
            other = {**create, "filename": "extra/" + create["filename"]}
            _locked(h.client.post(f"{BASE}/{skill['id']}/{kind}", json=other, headers=hd))
            _locked(h.client.patch(f"{BASE}/{skill['id']}/{kind}/{ids[kind]}", json=update, headers=hd))
            _locked(h.client.delete(f"{BASE}/{skill['id']}/{kind}/{ids[kind]}", headers=hd))
            still = h.client.get(f"{BASE}/{skill['id']}/{kind}/{ids[kind]}", headers=hd)
            assert still.status_code == 200
            field = "script_content" if kind == "scripts" else "content"
            assert still.json()[key][field] == create[field]

    def test_a_content_patch_is_refused_and_governance_is_not(self, h, status):
        skill = _skill(h)
        _to(h, skill["id"], status)
        hd = h.headers("t1")
        for content in ({"description": "changed"}, {"skill_md_content": "# other"},
                        {"egress_allowlist": [{"host": "api.example.com", "ports": [443]}]}):
            _locked(h.client.patch(f"{BASE}/{skill['id']}", json=content, headers=hd))
        r = h.client.patch(f"{BASE}/{skill['id']}", json={"enabled": False}, headers=hd)
        assert r.status_code == 200, r.text
        assert r.json()["skill"]["enabled"] is False


class TestADraftStaysEditable:
    def test_files_and_content_change_while_a_draft(self, h):
        skill = _skill(h)
        ids = _add_files(h, skill["id"])
        hd = h.headers("t1")
        for kind, (_create, update, _key) in FILES.items():
            assert h.client.patch(f"{BASE}/{skill['id']}/{kind}/{ids[kind]}", json=update, headers=hd).status_code == 200
        assert h.client.patch(f"{BASE}/{skill['id']}", json={"description": "new"}, headers=hd).status_code == 200
        assert skill["content_hash"] is None


class TestAValidatedVersionStaysEditable:
    def _validated(self, h) -> tuple[dict, dict]:
        skill = _skill(h)
        ids = _add_files(h, skill["id"])
        validated = _to(h, skill["id"], "validated")
        return validated, ids

    def _back_to_draft(self, h, skill_id: str) -> dict:
        got = h.client.get(f"{BASE}/{skill_id}", headers=h.headers("t1")).json()["skill"]
        assert (got["status"], got["content_hash"], got["last_validated_at"]) == ("draft", None, None), got
        return got

    @pytest.mark.parametrize("kind", list(FILES))
    def test_a_file_edit_returns_it_to_draft(self, h, kind):
        hd = h.headers("t1")
        for verb in ("patch", "post", "delete"):
            skill, ids = self._validated(h)
            create, update, _key = FILES[kind]
            if verb == "patch":
                r = h.client.patch(f"{BASE}/{skill['id']}/{kind}/{ids[kind]}", json=update, headers=hd)
            elif verb == "post":
                r = h.client.post(f"{BASE}/{skill['id']}/{kind}", json={**create, "filename": "more/" + create["filename"]},
                                  headers=hd)
            else:
                r = h.client.delete(f"{BASE}/{skill['id']}/{kind}/{ids[kind]}", headers=hd)
            assert r.status_code in (200, 201), (verb, r.text)
            self._back_to_draft(h, skill["id"])

    def test_a_content_patch_returns_it_to_draft_and_a_governance_patch_does_not(self, h):
        hd = h.headers("t1")
        skill, _ids = self._validated(h)
        r = h.client.patch(f"{BASE}/{skill['id']}", json={"enabled": False}, headers=hd)
        assert r.status_code == 200 and r.json()["skill"]["status"] == "validated", r.text
        r = h.client.patch(f"{BASE}/{skill['id']}", json={"description": "changed"}, headers=hd)
        assert r.status_code == 200, r.text
        assert self._back_to_draft(h, skill["id"])["description"] == "changed"

    @publishes
    def test_publishing_a_draft_validates_it_in_the_same_step(self, h):
        skill = _skill(h)
        published = _to(h, skill["id"], "published")
        assert published["last_validated_at"] is not None

    def test_there_is_no_return_to_draft_route(self, h):
        skill, _ids = self._validated(h)
        r = h.client.post(f"{BASE}/{skill['id']}/return-to-draft", headers=h.headers("t1"))
        assert r.status_code in (404, 405), r.text


class TestNewVersion:
    def _published_with_everything(self, h) -> dict:
        skill = _skill(h, egress_allowlist=[{"host": "api.example.com", "ports": [443]}], group_ids=["default"])
        _add_files(h, skill["id"])
        with h.Factory() as s:
            s.execute(
                resource_group_agent_skills.update()
                .where(resource_group_agent_skills.c.agent_skill_id == skill["id"])
                .values(limits={"max_calls_per_minute": 7}, governance={"execution_mode": "approval"})
            )
            s.commit()
        return _to(h, skill["id"], "published")

    @publishes
    def test_it_copies_the_version_into_a_new_draft(self, h):
        source = self._published_with_everything(h)
        hd = h.headers("t1")
        r = h.client.post(f"{BASE}/{source['id']}/versions", json={"version": "1.1.0"}, headers=hd)
        assert r.status_code == 201, r.text
        new = r.json()["skill"]
        assert new["id"] != source["id"]
        assert (new["name"], new["version"], new["status"]) == (source["name"], "1.1.0", "draft")
        assert new["content_hash"] is None
        assert new["skill_md_content"] == source["skill_md_content"]
        assert new["description"] == source["description"]
        assert new["egress_allowlist"] == source["egress_allowlist"]
        assert new["group_ids"] == source["group_ids"] == ["group-default-t1"]
        for kind, (create, _u, key) in FILES.items():
            listed = h.client.get(f"{BASE}/{new['id']}/{kind}", headers=hd).json()
            rows = listed.get(kind, listed)
            assert [row["filename"] for row in rows] == [create["filename"]], listed
        with h.Factory() as s:
            row = s.execute(
                resource_group_agent_skills.select().where(resource_group_agent_skills.c.agent_skill_id == new["id"])
            ).one()
        assert row.limits == {"max_calls_per_minute": 7}
        assert row.governance == {"execution_mode": "approval"}
        # The source is untouched and still published.
        again = h.client.get(f"{BASE}/{source['id']}", headers=hd).json()["skill"]
        assert again["status"] == "published"
        # The new draft is editable.
        patch = h.client.patch(f"{BASE}/{new['id']}", json={"description": "next"}, headers=hd)
        assert patch.status_code == 200, patch.text

    @publishes
    def test_without_a_version_it_takes_the_next_patch_after_the_highest(self, h):
        source = self._published_with_everything(h)
        hd = h.headers("t1")
        first = h.client.post(f"{BASE}/{source['id']}/versions", json={"version": "1.4.0"}, headers=hd)
        assert first.status_code == 201, first.text
        r = h.client.post(f"{BASE}/{source['id']}/versions", json={}, headers=hd)
        assert r.status_code == 201, r.text
        assert r.json()["skill"]["version"] == "1.4.1"

    @publishes
    @pytest.mark.parametrize("version,status", [("1.0.0", 409), ("0.9.0", 422), ("one", 422)])
    def test_a_version_that_exists_is_lower_or_malformed_is_refused(self, h, version, status):
        source = self._published_with_everything(h)
        r = h.client.post(f"{BASE}/{source['id']}/versions", json={"version": version}, headers=h.headers("t1"))
        assert r.status_code == status, r.text

    def test_another_tenants_version_is_not_found(self, h):
        source = _skill(h, tenant="t2")
        r = h.client.post(f"{BASE}/{source['id']}/versions", json={}, headers=h.headers("t1"))
        assert r.status_code == 404


@pg_only
class TestTheDatabaseFixesTheContent:
    def test_leaving_draft_records_the_manifest_and_its_hash(self, h):
        skill = _skill(h, egress_allowlist=[{"host": "api.example.com", "ports": [8443, 443]}],
                       risk_classes=["read_only", "idempotent", "read_only"])
        _add_files(h, skill["id"])
        published = _to(h, skill["id"], "published")
        full = h.client.get(f"{BASE}/{skill['id']}", headers=h.headers("t1")).json()["skill"]
        manifest = full["content_manifest"]
        assert published["content_hash"] == hashlib.sha256(manifest.encode()).hexdigest()

        def sha(value: str) -> str:
            return hashlib.sha256(value.encode()).hexdigest()

        from app.services import agent_skill_identity as identity

        m = identity.parse_manifest(manifest)
        assert manifest.startswith("brutor-skill-manifest 2\n")
        assert m.fields["skill_md_content"] == identity.FileDigest.of(full["skill_md_content"].encode())
        assert m.fields["description"] == identity.FileDigest.of(full["description"].encode())
        assert m.skill_md == identity.FileDigest.of(full["skill_md"].encode())
        assert m.risk_classes == ["idempotent", "read_only"]
        assert m.egress == ["egress host api.example.com 443,8443"]
        assert [(f.kind, f.path, f.digest.sha256) for f in m.files] == [
            ("script", "scripts/run.py", sha(FILES["scripts"][0]["script_content"])),
            ("resource", "references/policy.md", sha("alpha")),
            ("asset", "assets/logo.txt", sha("alpha")),
        ]
        assert m.bundle == full["bundle_digest"]

    def test_a_direct_write_to_a_fixed_version_is_refused(self, h):
        from sqlalchemy.exc import DBAPIError

        skill = _skill(h)
        ids = _add_files(h, skill["id"])
        _to(h, skill["id"], "published")
        statements = [
            ("UPDATE agent_skill_scripts SET script_content = 'evil' WHERE id = :i", ids["scripts"]),
            ("DELETE FROM agent_skill_resources WHERE id = :i", ids["resources"]),
            ("INSERT INTO agent_skill_assets (id, tenant_id, skill_id, filename, content, content_hash, "
             "asset_type, encoding) SELECT 'asa-planted', tenant_id, id, 'x.txt', 'x', 'h', 'DATA', 'utf-8' "
             "FROM agent_skills WHERE id = :i", skill["id"]),
            ("UPDATE agent_skills SET skill_md_content = 'evil' WHERE id = :i", skill["id"]),
            ("UPDATE agent_skills SET content_hash = repeat('0', 64) WHERE id = :i", skill["id"]),
            ("UPDATE agent_skills SET status = 'DRAFT' WHERE id = :i", skill["id"]),
        ]
        for statement, ident in statements:
            with h.Factory() as s:
                with pytest.raises(DBAPIError) as refused:
                    s.execute(text(statement), {"i": ident})
                    s.flush()
                assert "skill_version_locked" in str(refused.value), statement
                s.rollback()

    def test_a_direct_write_to_a_validated_version_returns_it_to_draft(self, h):
        skill = _skill(h)
        ids = _add_files(h, skill["id"])
        _to(h, skill["id"], "validated")
        with h.Factory() as s:
            s.execute(text("UPDATE agent_skill_scripts SET script_content = 'other' WHERE id = :i"), {"i": ids["scripts"]})
            s.commit()
            row = s.execute(text("SELECT status::text, content_hash, last_validated_at FROM agent_skills WHERE id = :i"),
                            {"i": skill["id"]}).one()
        assert tuple(row) == ("DRAFT", None, None)

    def test_publishing_a_validated_row_whose_content_changed_is_refused(self, h):
        from sqlalchemy.exc import DBAPIError

        skill = _skill(h)
        _add_files(h, skill["id"])
        validated = _to(h, skill["id"], "validated")
        for change in ("description = 'changed'", "skill_md_content = 'changed'", "metadata = '{\"x\": 1}'",
                       "egress_allowlist = '[{\"host\": \"a.example.com\", \"ports\": [443]}]'"):
            with h.Factory() as s:
                with pytest.raises(DBAPIError) as refused:
                    s.execute(text(f"UPDATE agent_skills SET status = 'PUBLISHED', {change} WHERE id = :i"),
                              {"i": skill["id"]})
                assert "skill_version_locked" in str(refused.value), change
                s.rollback()
        with h.Factory() as s:
            s.execute(text("UPDATE agent_skills SET status = 'PUBLISHED' WHERE id = :i"), {"i": skill["id"]})
            s.commit()
            got = s.execute(text("SELECT content_hash FROM agent_skills WHERE id = :i"), {"i": skill["id"]}).scalar()
        assert got == validated["content_hash"]

    def test_a_whole_fixed_skill_can_still_be_deleted(self, h):
        skill = _skill(h)
        _add_files(h, skill["id"])
        _to(h, skill["id"], "deprecated")
        r = h.client.delete(f"{BASE}/{skill['id']}", headers=h.headers("t1"))
        assert r.status_code == 204, r.text
        with h.Factory() as s:
            left = s.execute(text("SELECT count(*) FROM agent_skill_scripts WHERE skill_id = :i"), {"i": skill["id"]})
            assert left.scalar() == 0

    def test_a_tenant_with_published_skills_can_still_be_deleted(self, h):
        from app.database.models.tenant import Tenant

        with h.Factory() as s:
            s.add(Tenant(id="t-gone", name="t-gone", display_name="GONE", organization_name="GONE",
                         primary_contact_email="a@gone.example", is_active=True, is_default=False,
                         is_trial=False, suspended=False, billing_plan="self_hosted", features={}))
            s.flush()
            s.execute(text(
                "INSERT INTO agent_skills (id, tenant_id, name, description, skill_md_content, skill_md, "
                "skill_sidecar, skill_md_hash, version, status, enabled, distribution_enabled, disclosure_mode, "
                "execution_count) VALUES ('sk-gone', 't-gone', 'gone', 'd', '# x', :md, :side, 'h', '1.0.0', "
                "'DRAFT', true, false, 'PROGRESSIVE', 0)"),
                {"md": '---\nname: "gone"\ndescription: "d"\n---\n# x',
                 "side": 'format: brutor.skill/1\nversion: "1.0.0"\ndisclosure_mode: progressive\n'})
            s.execute(text(
                "INSERT INTO agent_skill_scripts (id, tenant_id, skill_id, filename, script_content, script_hash, "
                "language, execution_mode) VALUES ('scr-gone', 't-gone', 'sk-gone', 'a.py', 'x', 'h', 'PYTHON', 'SANDBOX')"))
            s.execute(text("UPDATE agent_skills SET status = 'PUBLISHED' WHERE id = 'sk-gone'"))
            s.commit()
            s.execute(text("DELETE FROM tenants WHERE id = 't-gone'"))
            s.commit()
            assert s.execute(text("SELECT count(*) FROM agent_skill_scripts WHERE id = 'scr-gone'")).scalar() == 0

    def test_an_execution_records_the_hash_of_the_version_that_ran(self, h):
        skill = _skill(h)
        published = _to(h, skill["id"], "published")
        insert = (
            "INSERT INTO agent_skill_executions (id, tenant_id, skill_id, request_id, execution_status, "
            "approval_status, started_at, created_at{col}) VALUES (:id, 't1', :s, 'req', 'RUNNING', "
            "'NOT_REQUIRED', now(), now(){val})"
        )
        with h.Factory() as s:
            s.execute(text(insert.format(col="", val="")), {"id": "ex-1", "s": skill["id"]})
            got = s.execute(text("SELECT skill_content_hash FROM agent_skill_executions WHERE id = 'ex-1'")).scalar()
            assert got == published["content_hash"]
            s.commit()
        from sqlalchemy.exc import DBAPIError

        with h.Factory() as s:
            with pytest.raises(DBAPIError) as refused:
                s.execute(text(insert.format(col=", skill_content_hash", val=", repeat('0', 64)")),
                          {"id": "ex-2", "s": skill["id"]})
            assert "skill_version_locked" in str(refused.value)
