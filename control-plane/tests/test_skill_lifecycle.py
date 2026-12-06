# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Agent Skill lifecycle: revocation, version pins, the active version, and
imported content that reaches no caller before an operator decides.

* `POST /agent-skills/{id}/revoke` (a reason is required) withdraws a
  published, deprecated or archived version: final, kept, distinct from
  deprecate and archive. In the same transaction its running and waiting
  executions are cancelled (`skill_revoked`) and its held approvals are
  void (pending and approved-unredeemed become expired, token withdrawn).
* `PUT /skill-versions/{name}/active` selects the tenant's active version
  (a rollback); `PUT /skill-versions/{name}/pins/{group}` pins a group's
  assignment. Both name published versions only; a pinned or active version
  is not deprecated or archived (`skill_version_in_use`), but revocation is
  never refused.
* Selecting the active version and pinning (setting or clearing either)
  decide which published version callers get: they need
  `agent_skill:publish`, not `agent_skill:update`. Revocation stays on
  `agent_skill:update`, so an emergency withdrawal is never harder to reach.
* A zip import is a disabled draft assigned to no group; so is a skill a
  git source discovers.
* Every status, pin and selection change tells the gateways
  (`invalidate_proxy_cache`).
* On Postgres the database is the guarantee (`skill_lifecycle_ddl`).
"""

from __future__ import annotations

import io
import json
import os
import uuid
import zipfile
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import text

from app.api.v1.endpoints.admin import agent_skills as agent_skills_endpoints
from app.api.v1.endpoints.admin import agent_skills_lifecycle as lifecycle_endpoints
from app.api.v1.endpoints.admin.agent_skills import create_agent_skills_admin_router
from app.api.v1.endpoints.admin.agent_skills_lifecycle import create_agent_skills_lifecycle_router

from app.core.admin_user.permissions import Permission
from app.services import agent_skill_admin as skill_admin
from app.core.logging_system import BrutorLogger
from app.database.models.agent_skill import AgentSkill, resource_group_agent_skills
from app.database.models.resource_group import GroupType, ResourceGroup
from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database

BASE = "/v1/admin/agent-skills"
VERSIONS = "/v1/admin/skill-versions"
ON_PG = os.environ.get("BRUTOR_PG_TESTS") == "1"
pg_only = pytest.mark.skipif(not ON_PG, reason="the database guarantee needs Postgres (BRUTOR_PG_TESTS=1)")
#: Publication passes admission, whose first requirement is the version's
#: content identity: the hash only the database computes, on Postgres.
publishes = pytest.mark.skipif(not ON_PG, reason="publication needs the content hash Postgres computes "
                                                 "(admission; BRUTOR_PG_TESTS=1)")
GROUP = "group-default-t1"
OTHER_GROUP = "group-finance-t1"


@pytest.fixture(scope="module")
def h():
    for url in throwaway_pg_database("skill_lifecycle"):
        logger = BrutorLogger("test-skill-lifecycle")
        harness = build_admin_harness(
            [create_agent_skills_admin_router(logger=logger), create_agent_skills_lifecycle_router(logger=logger)],
            database_url=url,
        )
        with harness.Factory() as s:
            s.add(ResourceGroup(id=OTHER_GROUP, tenant_id="t1", name="Finance", description="Finance",
                                hierarchy_level=0, inherit_resources=True, is_active=True, is_system=False,
                                group_type=GroupType.CUSTOM))
            s.commit()
        yield harness
        harness.close()


@pytest.fixture()
def published(monkeypatch):
    """Records every invalidation the endpoints publish."""
    calls: list = []

    async def record(request, resource_type, tenant_id, resource_id, action="update"):
        calls.append((resource_type, tenant_id, resource_id, action))
        return True

    monkeypatch.setattr(agent_skills_endpoints, "invalidate_proxy_cache", record)
    monkeypatch.setattr(lifecycle_endpoints, "invalidate_proxy_cache", record)
    monkeypatch.setattr(skill_admin, "invalidate_proxy_cache", record)
    return calls


def _name() -> str:
    return f"life-{uuid.uuid4().hex[:8]}"


def _skill(h, name: str, version: str = "1.0.0", groups=None) -> dict:
    body = {"name": name, "description": "does a thing", "skill_md_content": "# Thing\n\nDo it.",
            "version": version, "group_ids": groups if groups is not None else [GROUP]}
    r = h.client.post(BASE, json=body, headers=h.headers("t1"))
    assert r.status_code == 201, r.text
    return r.json()["skill"]


def _post(h, path: str, body=None):
    return h.client.post(path, json=body, headers=h.headers("t1"))


def _publish(h, skill_id: str) -> dict:
    r = _post(h, f"{BASE}/{skill_id}/publish")
    assert r.status_code == 200, r.text
    return r.json()["skill"]


def _published_skill(h, name: str, version: str = "1.0.0", groups=None) -> dict:
    return _publish(h, _skill(h, name, version, groups)["id"])


def _get(h, skill_id: str) -> dict:
    return h.client.get(f"{BASE}/{skill_id}", headers=h.headers("t1")).json()["skill"]


def _revoke(h, skill_id: str, reason: str = "CVE-2026-0001: exfiltrates the input"):
    return _post(h, f"{BASE}/{skill_id}/revoke", {"reason": reason})


def _code(r) -> str:
    return r.json()["detail"]["code"]


# --------------------------------------------------------------------------- revocation


class TestRevocation:
    @publishes
    def test_a_published_version_is_revoked_with_its_reason_who_and_when(self, h, published):
        skill = _published_skill(h, _name())
        r = _revoke(h, skill["id"])
        assert r.status_code == 200, r.text
        got = r.json()["skill"]
        assert got["status"] == "revoked"
        assert got["revocation_reason"] == "CVE-2026-0001: exfiltrates the input"
        assert got["revoked_by"] and got["revoked_at"]
        assert got["content_hash"] == skill["content_hash"], "the revoked version keeps its identity"
        assert ("skill", "t1", skill["id"], "revoke") in published

    @publishes
    @pytest.mark.parametrize("reason", ["", "   "])
    def test_a_revocation_states_its_reason(self, h, reason):
        skill = _published_skill(h, _name())
        r = _revoke(h, skill["id"], reason)
        assert r.status_code in (409, 422), r.text
        assert _get(h, skill["id"])["status"] == "published"

    def test_a_version_never_served_is_not_revoked(self, h):
        draft = _skill(h, _name())
        r = _revoke(h, draft["id"])
        assert r.status_code == 409 and _code(r) == "skill_revoke_refused", r.text
        assert _post(h, f"{BASE}/{draft['id']}/validate").status_code == 200
        r = _revoke(h, draft["id"])
        assert r.status_code == 409 and _code(r) == "skill_revoke_refused", r.text

    @publishes
    @pytest.mark.parametrize("before", ["deprecated", "archived"])
    def test_a_deprecated_or_archived_version_is_revoked(self, h, before):
        skill = _published_skill(h, _name())
        if before == "deprecated":
            assert _post(h, f"{BASE}/{skill['id']}/deprecate",
                         {"skill_id": skill["id"], "reason": "superseded"}).status_code == 200
        else:
            assert _post(h, f"{BASE}/{skill['id']}/archive").status_code == 200
        r = _revoke(h, skill["id"])
        assert r.status_code == 200, r.text
        assert r.json()["skill"]["status"] == "revoked"

    @publishes
    def test_revocation_is_final_and_distinct_from_deprecate_and_archive(self, h):
        skill = _published_skill(h, _name())
        assert _revoke(h, skill["id"]).status_code == 200
        again = _revoke(h, skill["id"], "again")
        assert again.status_code == 409 and _code(again) == "skill_revoke_refused", again.text
        assert _post(h, f"{BASE}/{skill['id']}/deprecate", {"skill_id": skill["id"], "reason": "x"}).status_code == 409
        assert _post(h, f"{BASE}/{skill['id']}/archive").status_code == 409
        assert _post(h, f"{BASE}/{skill['id']}/publish").status_code == 409
        got = _get(h, skill["id"])
        assert (got["status"], got["revocation_reason"]) == ("revoked", "CVE-2026-0001: exfiltrates the input")

    @publishes
    def test_a_revoked_version_is_kept(self, h):
        skill = _published_skill(h, _name())
        assert _revoke(h, skill["id"]).status_code == 200
        r = h.client.delete(f"{BASE}/{skill['id']}", headers=h.headers("t1"))
        assert r.status_code == 409 and _code(r) == "skill_revoked_retained", r.text
        r = _post(h, f"{BASE}/bulk-delete", {"skill_ids": [skill["id"]]})
        assert r.status_code == 200, r.text
        assert r.json()["deleted"] == [] and r.json()["skipped"][0]["skill_id"] == skill["id"]
        assert _get(h, skill["id"])["status"] == "revoked"

    @publishes
    def test_a_revoked_versions_content_is_fixed(self, h):
        skill = _published_skill(h, _name())
        assert _revoke(h, skill["id"]).status_code == 200
        r = h.client.patch(f"{BASE}/{skill['id']}", json={"description": "changed"}, headers=h.headers("t1"))
        assert r.status_code == 409 and _code(r) == "skill_version_locked", r.text

    @publishes
    def test_running_and_waiting_executions_are_cancelled_and_held_approvals_void(self, h):
        skill = _published_skill(h, _name())
        other = _published_skill(h, _name())
        now = datetime.now(timezone.utc)
        with h.Factory() as s:
            for eid, sid, status in [("ex-run", skill["id"], "RUNNING"), ("ex-wait", skill["id"], "PENDING"),
                                     ("ex-done", skill["id"], "COMPLETED"), ("ex-other", other["id"], "RUNNING")]:
                s.execute(text(
                    "INSERT INTO agent_skill_executions (id, tenant_id, skill_id, request_id, execution_status, "
                    "approval_status, started_at) VALUES (:id, 't1', :sid, :id, :st, 'NOT_REQUIRED', :now)"),
                    {"id": f"{eid}-{skill['id'][-6:]}", "sid": sid, "st": status, "now": now})
            for aid, sid, status, token in [("ap-pending", skill["id"], "pending", None),
                                            ("ap-approved", skill["id"], "approved", "tok-approved"),
                                            ("ap-consumed", skill["id"], "consumed", None),
                                            ("ap-rejected", skill["id"], "rejected", None),
                                            ("ap-other", other["id"], "pending", None)]:
                s.execute(text(
                    "INSERT INTO tool_approval_requests (id, tenant_id, server_name, capability_type, "
                    "capability_name, requester_type, requester_group_id, status, approval_token, token_used, "
                    "timeout_seconds, expires_at, created_at, originating_delegation_depth) VALUES "
                    "(:id, 't1', :sid, 'skill_exec', :sid, 'user', :g, :st, :tok, 'N', 600, :exp, :now, 0)"),
                    {"id": f"{aid}-{skill['id'][-6:]}", "sid": sid, "g": GROUP, "st": status, "tok": token,
                     "exp": now + timedelta(minutes=10), "now": now})
            s.commit()
        r = _revoke(h, skill["id"])
        assert r.status_code == 200, r.text
        sfx = skill["id"][-6:]
        rev = r.json()["revocation"]
        assert rev["cancelled_execution_ids"] == sorted([f"ex-run-{sfx}", f"ex-wait-{sfx}"])
        assert rev["voided_approval_ids"] == sorted([f"ap-approved-{sfx}", f"ap-pending-{sfx}"])
        with h.Factory() as s:
            ex = {row[0]: f"{row[1]}:{row[2] or ''}" for row in s.execute(text(
                "SELECT id, CAST(execution_status AS VARCHAR), error_type FROM agent_skill_executions "
                "WHERE id LIKE :p"), {"p": f"%-{sfx}"}).all()}
            assert ex == {f"ex-run-{sfx}": "CANCELLED:skill_revoked", f"ex-wait-{sfx}": "CANCELLED:skill_revoked",
                          f"ex-done-{sfx}": "COMPLETED:", f"ex-other-{sfx}": "RUNNING:"}
            ap = {row[0]: row[1:] for row in s.execute(text(
                "SELECT id, status, approval_token, resolution_note FROM tool_approval_requests WHERE id LIKE :p"),
                {"p": f"%-{sfx}"}).all()}
        assert ap[f"ap-pending-{sfx}"][0] == "expired" and ap[f"ap-pending-{sfx}"][2].startswith("void: skill version revoked")
        assert ap[f"ap-approved-{sfx}"][:2] == ("expired", None), "the approval token is withdrawn"
        assert ap[f"ap-consumed-{sfx}"][0] == "consumed"
        assert ap[f"ap-rejected-{sfx}"][0] == "rejected"
        assert ap[f"ap-other-{sfx}"][0] == "pending"


# --------------------------------------------------------------------------- versions, selection, pins


class TestTheActiveVersion:
    @publishes
    def test_selecting_an_older_published_version_is_a_rollback(self, h, published):
        name = _name()
        v1 = _published_skill(h, name, "1.0.0")
        _published_skill(h, name, "1.1.0")
        r = h.client.put(f"{VERSIONS}/{name}/active", json={"skill_id": v1["id"], "reason": "rollback: 1.1.0 breaks"},
                         headers=h.headers("t1"))
        assert r.status_code == 200, r.text
        assert r.json()["active"]["skill_id"] == v1["id"] and r.json()["active"]["version"] == "1.0.0"
        view = h.client.get(f"{VERSIONS}/{name}", headers=h.headers("t1")).json()
        assert [v["version"] for v in view["versions"]] == ["1.1.0", "1.0.0"], "highest first"
        assert view["active"]["reason"] == "rollback: 1.1.0 breaks" and view["active"]["servable"] is True
        assert ("skill_version", "t1", name, "select") in published
        r = h.client.delete(f"{VERSIONS}/{name}/active", headers=h.headers("t1"))
        assert r.status_code == 200 and r.json()["previous_skill_id"] == v1["id"], r.text
        assert h.client.get(f"{VERSIONS}/{name}", headers=h.headers("t1")).json()["active"] is None
        assert ("skill_version", "t1", name, "clear") in published

    @publishes
    def test_only_a_published_version_of_that_name_is_selected(self, h):
        name = _name()
        draft = _skill(h, name, "1.0.0")
        r = h.client.put(f"{VERSIONS}/{name}/active", json={"skill_id": draft["id"]}, headers=h.headers("t1"))
        assert r.status_code == 409 and _code(r) == "skill_version_not_published", r.text
        dep = _published_skill(h, name, "1.1.0")
        assert _post(h, f"{BASE}/{dep['id']}/deprecate", {"skill_id": dep["id"], "reason": "x"}).status_code == 200
        r = h.client.put(f"{VERSIONS}/{name}/active", json={"skill_id": dep["id"]}, headers=h.headers("t1"))
        assert r.status_code == 409 and _code(r) == "skill_version_not_published", r.text
        foreign = _published_skill(h, _name())
        r = h.client.put(f"{VERSIONS}/{name}/active", json={"skill_id": foreign["id"]}, headers=h.headers("t1"))
        assert r.status_code == 404, r.text
        assert h.client.get(f"{VERSIONS}/nosuch-name", headers=h.headers("t1")).status_code == 404

    @publishes
    def test_another_tenant_cannot_select(self, h):
        name = _name()
        v1 = _published_skill(h, name)
        r = h.client.put(f"{VERSIONS}/{name}/active", json={"skill_id": v1["id"]}, headers=h.headers("t2"))
        assert r.status_code == 404, r.text


class TestPins:
    @publishes
    def test_a_group_pins_one_version_and_the_pin_moves(self, h, published):
        name = _name()
        v1 = _published_skill(h, name, "1.0.0")
        v2 = _published_skill(h, name, "2.0.0")
        r = h.client.put(f"{VERSIONS}/{name}/pins/{GROUP}", json={"skill_id": v1["id"]}, headers=h.headers("t1"))
        assert r.status_code == 200 and r.json()["previous_skill_id"] is None, r.text
        r = h.client.put(f"{VERSIONS}/{name}/pins/{GROUP}", json={"skill_id": v2["id"]}, headers=h.headers("t1"))
        assert r.status_code == 200 and r.json()["previous_skill_id"] == v1["id"], r.text
        view = h.client.get(f"{VERSIONS}/{name}", headers=h.headers("t1")).json()
        assert view["pins"] == [{"group_id": GROUP, "skill_id": v2["id"], "version": "2.0.0",
                                 "status": "published", "servable": True}]
        r = h.client.delete(f"{VERSIONS}/{name}/pins/{GROUP}", headers=h.headers("t1"))
        assert r.status_code == 200 and r.json()["previous_skill_id"] == v2["id"], r.text
        assert h.client.get(f"{VERSIONS}/{name}", headers=h.headers("t1")).json()["pins"] == []
        assert [p[3] for p in published if p[0] == "skill_version"] == ["pin", "pin", "unpin"]

    @publishes
    def test_a_pin_needs_the_version_assigned_to_the_group_and_published(self, h):
        name = _name()
        v1 = _published_skill(h, name, "1.0.0", groups=[GROUP])
        r = h.client.put(f"{VERSIONS}/{name}/pins/{OTHER_GROUP}", json={"skill_id": v1["id"]},
                         headers=h.headers("t1"))
        assert r.status_code == 409 and _code(r) == "skill_version_not_assigned", r.text
        draft = _skill(h, name, "1.1.0", groups=[GROUP])
        r = h.client.put(f"{VERSIONS}/{name}/pins/{GROUP}", json={"skill_id": draft["id"]}, headers=h.headers("t1"))
        assert r.status_code == 409 and _code(r) == "skill_version_not_published", r.text
        r = h.client.put(f"{VERSIONS}/{name}/pins/group-nosuch", json={"skill_id": v1["id"]}, headers=h.headers("t1"))
        assert r.status_code == 404, r.text

    @publishes
    @pytest.mark.parametrize("action", ["deprecate", "archive"])
    @pytest.mark.parametrize("by", ["pin", "active"])
    def test_a_version_in_use_is_not_deprecated_or_archived(self, h, action, by):
        name = _name()
        v1 = _published_skill(h, name)
        if by == "pin":
            path = f"{VERSIONS}/{name}/pins/{GROUP}"
        else:
            path = f"{VERSIONS}/{name}/active"
        assert h.client.put(path, json={"skill_id": v1["id"]}, headers=h.headers("t1")).status_code == 200
        body = {"skill_id": v1["id"], "reason": "x"} if action == "deprecate" else None
        r = _post(h, f"{BASE}/{v1['id']}/{action}", body)
        assert r.status_code == 409 and _code(r) == "skill_version_in_use", r.text
        assert _get(h, v1["id"])["status"] == "published"

    @publishes
    def test_revocation_is_never_refused_and_the_pin_fails_closed(self, h):
        name = _name()
        v1 = _published_skill(h, name)
        assert h.client.put(f"{VERSIONS}/{name}/pins/{GROUP}", json={"skill_id": v1["id"]},
                            headers=h.headers("t1")).status_code == 200
        assert h.client.put(f"{VERSIONS}/{name}/active", json={"skill_id": v1["id"]},
                            headers=h.headers("t1")).status_code == 200
        r = _revoke(h, v1["id"])
        assert r.status_code == 200, r.text
        assert r.json()["revocation"]["pinned_group_ids"] == [GROUP] and r.json()["revocation"]["was_active"]
        view = h.client.get(f"{VERSIONS}/{name}", headers=h.headers("t1")).json()
        assert view["pins"][0]["servable"] is False and view["active"]["servable"] is False

    @publishes
    def test_a_new_version_copies_the_assignment_not_the_pin(self, h):
        name = _name()
        v1 = _published_skill(h, name)
        assert h.client.put(f"{VERSIONS}/{name}/pins/{GROUP}", json={"skill_id": v1["id"]},
                            headers=h.headers("t1")).status_code == 200
        r = _post(h, f"{BASE}/{v1['id']}/versions", {"version": "1.1.0"})
        assert r.status_code in (200, 201), r.text
        new_id = r.json()["skill"]["id"]
        with h.Factory() as s:
            rows = s.execute(resource_group_agent_skills.select().where(
                resource_group_agent_skills.c.agent_skill_id == new_id)).all()
        assert [(row.resource_group_id, row.version_pinned) for row in rows] == [(GROUP, False)]


# --------------------------------------------------------------------------- the admin audit records


def _records(h, action: str, name: str) -> list:
    """The details of every admin audit record of `action` about the skill name `name`, oldest first."""
    with h.engine.begin() as c:
        rows = c.execute(text("SELECT details FROM tenant_admin_audit_logs WHERE action = :a ORDER BY timestamp, id"),
                         {"a": action}).scalars().all()
    rows = [r if isinstance(r, dict) else json.loads(r) for r in rows]
    return [r for r in rows if r.get("skill_name") == name]


class TestEveryChangeRecordsTheStateBeforeAndAfter:
    @publishes
    def test_the_active_version(self, h):
        name = _name()
        v1 = _published_skill(h, name, "1.0.0")
        v2 = _published_skill(h, name, "1.1.0")
        for v in (v1, v2):
            r = h.client.put(f"{VERSIONS}/{name}/active", json={"skill_id": v["id"], "reason": "r"},
                             headers=h.headers("t1"))
            assert r.status_code == 200, r.text
        assert h.client.delete(f"{VERSIONS}/{name}/active", headers=h.headers("t1")).status_code == 200
        first, second = _records(h, "agent_skill_active_version_select", name)
        assert first["before"] is None and first["after"]["skill_id"] == v1["id"]
        assert first["after"]["version"] == "1.0.0" and first["after"]["reason"] == "r"
        assert second["before"]["skill_id"] == v1["id"] and second["after"]["skill_id"] == v2["id"]
        assert second["changes"]["skill_id"] == {"before": v1["id"], "after": v2["id"]}
        (cleared,) = _records(h, "agent_skill_active_version_clear", name)
        assert cleared["before"]["skill_id"] == v2["id"] and cleared["after"] is None

    @publishes
    def test_the_pins(self, h):
        name = _name()
        v1 = _published_skill(h, name, "1.0.0")
        v2 = _published_skill(h, name, "2.0.0")
        for v in (v1, v2):
            r = h.client.put(f"{VERSIONS}/{name}/pins/{GROUP}", json={"skill_id": v["id"]}, headers=h.headers("t1"))
            assert r.status_code == 200, r.text
        assert h.client.delete(f"{VERSIONS}/{name}/pins/{GROUP}", headers=h.headers("t1")).status_code == 200
        first, moved = _records(h, "agent_skill_version_pin", name)
        assert first["before"] is None
        assert first["after"] == {"skill_name": name, "group_id": GROUP, "skill_id": v1["id"], "version": "1.0.0"}
        assert moved["before"]["skill_id"] == v1["id"] and moved["after"]["skill_id"] == v2["id"]
        (unpinned,) = _records(h, "agent_skill_version_unpin", name)
        assert unpinned["before"]["skill_id"] == v2["id"] and unpinned["after"] is None

    @publishes
    def test_a_revocation(self, h):
        name = _name()
        v1 = _published_skill(h, name)
        assert _revoke(h, v1["id"]).status_code == 200
        (rec,) = _records(h, "agent_skill_revoke", name)
        assert rec["before"]["id"] == v1["id"] and rec["before"]["status"] == "published"
        assert rec["after"]["status"] == "revoked" and rec["after"]["revocation_reason"].startswith("CVE-2026-0001")
        assert rec["changes"]["status"] == {"before": "published", "after": "revoked"}


# --------------------------------------------------------------------------- invalidation


class TestEveryStatusChangeTellsTheGateways:
    @publishes
    def test_publish_deprecate_and_archive_invalidate(self, h, published):
        a = _skill(h, _name())
        _publish(h, a["id"])
        assert _post(h, f"{BASE}/{a['id']}/deprecate", {"skill_id": a["id"], "reason": "x"}).status_code == 200
        assert _post(h, f"{BASE}/{a['id']}/archive").status_code == 200
        actions = [c[3] for c in published if c[0] == "skill" and c[2] == a["id"]]
        assert actions[-3:] == ["publish", "deprecate", "archive"], published


# --------------------------------------------------------------------------- imported content


def _zip(entries: dict) -> tuple:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, content in entries.items():
            zf.writestr(name, content)
    return ("bundle.zip", buffer.getvalue(), "application/zip")


class TestImportedContentReachesNoCaller:
    def test_a_skill_created_without_groups_is_assigned_to_none_and_the_api_says_so(self, h):
        """No group named, no group assigned: and the API's own description
        says that, never the Default group it once promised."""
        skill = _skill(h, _name(), groups=[])
        with h.Factory() as s:
            assigned = s.execute(resource_group_agent_skills.select().where(
                resource_group_agent_skills.c.agent_skill_id == skill["id"])).all()
        assert assigned == []
        from app.api.v1.models.admin.agent_skill import AgentSkillCreate

        said = AgentSkillCreate.model_fields["group_ids"].description
        assert "Default group" not in said and "no group" in said, said
        create = h.app.openapi()["paths"][BASE.rstrip("/")]["post"]
        assert "Default group" not in create["description"], create["description"]

    def test_a_zip_import_is_a_disabled_draft_assigned_to_no_group(self, h):
        name = _name()
        r = h.client.post(f"{BASE}/import", headers=h.headers("t1"), files=[("files", _zip({
            f"{name}/SKILL.md": f"---\nname: {name}\ndescription: The {name} skill\n---\n# {name}\n"}))])
        assert r.status_code == 200 and r.json()["success_count"] == 1, r.text
        with h.Factory() as s:
            skill = s.query(AgentSkill).filter_by(tenant_id="t1", name=name).one()
            assigned = s.execute(resource_group_agent_skills.select().where(
                resource_group_agent_skills.c.agent_skill_id == skill.id)).all()
            assert (skill.status.value, skill.enabled, assigned) == ("draft", False, [])


# --------------------------------------------------------------------------- the database guarantee


def _refused(h, statement: str, params: dict, code: str) -> None:
    with h.Factory() as s:
        with pytest.raises(Exception) as err:
            s.execute(text(statement), params)
            s.flush()
        s.rollback()
    assert code in str(err.value), err.value


@pg_only
class TestTheDatabaseHoldsTheLifecycle:
    def test_a_revoked_row_never_leaves_revoked_nor_changes_its_revocation(self, h):
        skill = _published_skill(h, _name())
        assert _revoke(h, skill["id"]).status_code == 200
        sid = {"sid": skill["id"]}
        _refused(h, "UPDATE agent_skills SET status = 'PUBLISHED' WHERE id = :sid", sid, "skill_revoked_final")
        _refused(h, "UPDATE agent_skills SET revocation_reason = 'other' WHERE id = :sid", sid, "skill_revoked_final")
        _refused(h, "DELETE FROM agent_skills WHERE id = :sid", sid, "skill_revoked_retained")

    def test_revocation_needs_a_served_version_and_a_stated_reason(self, h):
        draft = _skill(h, _name())
        _refused(h, "UPDATE agent_skills SET status = 'REVOKED', revoked_at = now(), revoked_by = 'x', "
                    "revocation_reason = 'y' WHERE id = :sid", {"sid": draft["id"]}, "skill_revoke_refused")
        skill = _published_skill(h, _name())
        _refused(h, "UPDATE agent_skills SET status = 'REVOKED' WHERE id = :sid", {"sid": skill["id"]},
                 "ck_agent_skills_revoked_when")
        _refused(h, "UPDATE agent_skills SET status = 'REVOKED', revoked_at = now(), revoked_by = 'x', "
                    "revocation_reason = ' ' WHERE id = :sid", {"sid": skill["id"]},
                 "ck_agent_skills_revocation_stated")

    def test_one_pin_per_group_and_name_and_only_on_a_published_version(self, h):
        name = _name()
        v1 = _published_skill(h, name, "1.0.0")
        v2 = _published_skill(h, name, "2.0.0")
        assert h.client.put(f"{VERSIONS}/{name}/pins/{GROUP}", json={"skill_id": v1["id"]},
                            headers=h.headers("t1")).status_code == 200
        _refused(h, "UPDATE resource_group_agent_skills SET version_pinned = true, pinned_skill_name = 'x' "
                    "WHERE agent_skill_id = :sid AND resource_group_id = :g", {"sid": v2["id"], "g": GROUP},
                 "uix_rgas_one_pin_per_name")
        draft = _skill(h, name, "3.0.0")
        _refused(h, "UPDATE resource_group_agent_skills SET version_pinned = true, pinned_skill_name = 'x' "
                    "WHERE agent_skill_id = :sid", {"sid": draft["id"]}, "skill_pin_refused")

    def test_a_pinned_or_active_version_is_not_deprecated_behind_the_api(self, h):
        name = _name()
        v1 = _published_skill(h, name)
        assert h.client.put(f"{VERSIONS}/{name}/active", json={"skill_id": v1["id"]},
                            headers=h.headers("t1")).status_code == 200
        _refused(h, "UPDATE agent_skills SET status = 'DEPRECATED' WHERE id = :sid", {"sid": v1["id"]},
                 "skill_version_in_use")
        _refused(h, "INSERT INTO agent_skill_active_versions (tenant_id, skill_name, agent_skill_id, selected_by, "
                    "selected_at) VALUES ('t2', :n, :sid, 'x', now())", {"n": name, "sid": v1["id"]},
                 "skill_active_version_refused")

    def test_deleting_the_tenant_still_removes_a_revoked_version(self, h):
        from app.database.models.tenant import Tenant

        with h.Factory() as s:
            s.add(Tenant(id="t-gone", name="t-gone", display_name="GONE", organization_name="GONE",
                         primary_contact_email="a@gone.example", is_active=True, is_default=False, is_trial=False,
                         suspended=False, billing_plan="self_hosted", features={}))
            s.commit()
            s.execute(text(
                "INSERT INTO agent_skills (id, tenant_id, name, description, skill_md_content, skill_md_hash, version, "
                "status, disclosure_mode, enabled, distribution_enabled, execution_count, created_at, updated_at, "
                "gateway_config) VALUES ('sk-gone', 't-gone', 'gone', 'd', 'b', 'h', '1.0.0', 'DRAFT', "
                "'PROGRESSIVE', true, false, 0, now(), now(), '{}')"))
            s.execute(text("UPDATE agent_skills SET status = 'ARCHIVED' WHERE id = 'sk-gone'"))
            s.execute(text("UPDATE agent_skills SET status = 'REVOKED', revoked_at = now(), revoked_by = 'x', "
                           "revocation_reason = 'y' WHERE id = 'sk-gone'"))
            s.commit()
            s.execute(text("DELETE FROM tenants WHERE id = 't-gone'"))
            s.commit()
            assert s.execute(text("SELECT count(*) FROM agent_skills WHERE id = 'sk-gone'")).scalar() == 0


# --------------------------------------------------------------------------- who may select, pin and revoke

UPDATER = [Permission.AGENT_SKILL_READ, Permission.AGENT_SKILL_UPDATE]
PUBLISHER = [Permission.AGENT_SKILL_READ, Permission.AGENT_SKILL_PUBLISH]


class TestPermissions:
    def _calls(self, h, name, v1, headers):
        return {
            "select": h.client.put(f"{VERSIONS}/{name}/active", json={"skill_id": v1["id"], "reason": "r"},
                                   headers=headers),
            "pin": h.client.put(f"{VERSIONS}/{name}/pins/{GROUP}", json={"skill_id": v1["id"]}, headers=headers),
            "unpin": h.client.delete(f"{VERSIONS}/{name}/pins/{GROUP}", headers=headers),
            "clear": h.client.delete(f"{VERSIONS}/{name}/active", headers=headers),
        }

    @publishes
    def test_selecting_and_pinning_need_the_publish_permission(self, h, published):
        name = _name()
        v1 = _published_skill(h, name, "1.0.0")
        for what, r in self._calls(h, name, v1, h.limited_headers("t1", UPDATER)).items():
            assert r.status_code == 403, (what, r.text)
            assert "agent_skill:publish" in r.text, (what, r.text)
        view = h.client.get(f"{VERSIONS}/{name}", headers=h.headers("t1")).json()
        assert view["active"] is None and view["pins"] == [], "nothing changed"
        for what, r in self._calls(h, name, v1, h.limited_headers("t1", PUBLISHER)).items():
            assert r.status_code == 200, (what, r.text)

    @publishes
    def test_revocation_stays_on_the_update_permission(self, h, published):
        v1 = _published_skill(h, _name())
        r = h.client.post(f"{BASE}/{v1['id']}/revoke", json={"reason": "CVE-2026-0002: leaks"},
                          headers=h.limited_headers("t1", UPDATER))
        assert r.status_code == 200, r.text
        assert _get(h, v1["id"])["status"] == "revoked"
