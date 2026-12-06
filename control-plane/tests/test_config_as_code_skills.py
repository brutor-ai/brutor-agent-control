# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The configuration kind `Skill` over the Declarative Configuration API
(`/v1/admin/config`), and a group's skills (assignment and pins).

* Transport: a plan or an apply with bundles is `multipart/form-data` (the
  `request` part and `bundle` parts named `<name>.zip`); a plan carries each
  bundle's `sha256`, never its bytes, and a bundle whose bytes differ
  between a saved plan and its apply makes the plan stale.
* Versions, as the product holds them: the version is the bundle's, a
  version is never replaced (409 `version_content_mismatch`), a document
  delivers the newest version, a retired one is not delivered again.
* Admission gates publication: a version admission has not cleared is
  imported and validated, its scans queued (`skill_scan`), and its
  publication, its selection as active version and any pin to it wait
  (`deferred`, `skill_publication` pending, action `pending`). Admission is
  replaced by a stub here to show both sides (it needs the content hash only
  Postgres computes).
* Round trips (the second apply and the plan of the export are empty),
  prune, permissions per change, refusal parity (a plan refuses what the
  apply refuses, with the same answer), the ownership the Admin Console reads.

With `BRUTOR_PG_TESTS=1` the module runs on an empty Postgres database.
"""

from __future__ import annotations

import io
import json
import zipfile
from typing import Dict, List, Optional

import pytest

from app.api.v1.endpoints.admin.config import create_config_router
from app.core.admin_user.permissions import Permission
from app.core.logging_system import BrutorLogger
from app.database.models.agent_skill import AgentSkill, resource_group_agent_skills
from app.database.models.agent_skill_active_version import AgentSkillActiveVersion
from app.database.models.resource_group import ResourceGroup
from app.services.agent_skill_admission import decision as admission_decision
from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database

BASE = "/v1/admin/config"
_n = {"i": 0}


@pytest.fixture(scope="module")
def h():
    log = BrutorLogger("test-config-f12")
    for url in throwaway_pg_database("config_as_code_f12"):
        harness = build_admin_harness([create_config_router(log)], database_url=url)
        yield harness
        harness.close()


@pytest.fixture()
def admits(monkeypatch):
    """Admission admits every version (its own rules are tested with it)."""
    def evaluate(db, skill, in_force, **kw):
        return admission_decision.Decision(
            admitted=True, skill_id=skill.id, content_hash=skill.content_hash, origin="zip",
            policy_version=in_force.version,
            requirements=[admission_decision.Requirement("content_identity", True, "fixed")])

    monkeypatch.setattr(admission_decision, "evaluate", evaluate)


@pytest.fixture()
def refuses(monkeypatch):
    """Admission refuses every version: a required scanner found something."""
    def evaluate(db, skill, in_force, **kw):
        return admission_decision.Decision(
            admitted=False, skill_id=skill.id, content_hash=skill.content_hash, origin="zip",
            policy_version=in_force.version,
            requirements=[admission_decision.Requirement("scanner:cisco", False, "findings", "high findings")])

    monkeypatch.setattr(admission_decision, "evaluate", evaluate)


# ── Documents and bundles ───────────────────────────────────────────────────


def _stack() -> str:
    _n["i"] += 1
    return f"f12-{_n['i']}"


def _bundle(name: str, version: str = "1.0.0", body: str = "Check the refund.", extra: Optional[Dict[str, bytes]] = None,
            when=(1980, 1, 1, 0, 0, 0)) -> bytes:
    """A skill directory packed as the CLI packs it (sorted, one timestamp)."""
    files = {
        f"{name}/SKILL.md": f"---\nname: {name}\ndescription: The {name} skill\n---\n# {name}\n\n{body}\n".encode(),
        f"{name}/brutor.skill.yaml": f'format: brutor.skill/1\nversion: "{version}"\n'.encode(),
        **{f"{name}/{p}": d for p, d in (extra or {}).items()},
    }
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for path in sorted(files):
            info = zipfile.ZipInfo(path, date_time=when)
            info.external_attr = 0o100644 << 16
            zf.writestr(info, files[path])
    return buf.getvalue()


def _skill(name: str, **spec) -> dict:
    return {"apiVersion": "ai.brutor/config/v1", "kind": "Skill", "metadata": {"name": name},
            "spec": {"source": f"./skills/{name}", **spec}}


def _group(name: str, **spec) -> dict:
    return {"apiVersion": "ai.brutor/config/v1", "kind": "ResourceGroup", "metadata": {"name": name},
            "spec": {"groupType": "team", **spec}}


def _send(h, what: str, docs: List[dict], stack: str, bundles: Dict[str, bytes], headers=None, **extra):
    body = {"documents": docs, "stack": stack, **extra}
    files = [("request", (None, json.dumps(body), "application/json"))]
    files += [("bundle", (f"{n}.zip", data, "application/zip")) for n, data in bundles.items()]
    return h.client.post(f"{BASE}/{what}", files=files, headers=headers or h.headers("t1"))


def _plan(h, docs, stack, bundles, **kw):
    return _send(h, "plan", docs, stack, bundles, **kw)


def _apply(h, docs, stack, bundles, **kw):
    return _send(h, "apply", docs, stack, bundles, **kw)


def _ok(r) -> dict:
    assert r.status_code == 200, r.text
    return r.json()


def _code(r) -> str:
    detail = r.json()["detail"]
    return detail["code"] if isinstance(detail, dict) else str(detail)


def _problems(r) -> list:
    return [(p["document"], p["path"], p["code"]) for p in r.json()["detail"]["problems"]]


def _resource(plan: dict, kind: str, name: str) -> dict:
    return next(r for r in plan["resources"] if r["kind"] == kind and r["name"] == name)


def _versions(h, name: str) -> Dict[str, AgentSkill]:
    with h.Factory() as s:
        rows = s.query(AgentSkill).filter_by(tenant_id="t1", name=name).all()
        for r in rows:
            s.expunge(r)
        return {r.version: r for r in rows}


def _active(h, name: str) -> Optional[str]:
    with h.Factory() as s:
        row = s.query(AgentSkillActiveVersion).filter_by(tenant_id="t1", skill_name=name).first()
        return None if row is None else s.get(AgentSkill, row.agent_skill_id).version


def _parity(h, docs, stack, bundles, status: int, code: str):
    """The plan and the apply refuse alike, and the apply writes nothing."""
    plan = _plan(h, docs, stack, bundles)
    apply = _apply(h, docs, stack, bundles)
    assert plan.status_code == apply.status_code == status, (plan.text, apply.text)
    assert _code(plan) == _code(apply) == code
    if isinstance(plan.json()["detail"], dict) and "problems" in plan.json()["detail"]:
        assert _problems(plan) == _problems(apply)
    return plan


# ── Transport ───────────────────────────────────────────────────────────────


class TestTransport:
    def test_a_plan_carries_the_bundles_digest_not_its_bytes(self, h):
        stack, name = _stack(), f"refund-{_stack()}"
        data = _bundle(name)
        plan = _ok(_plan(h, [_skill(name, publish=False)], stack, {name: data}))
        r = _resource(plan, "Skill", name)
        import hashlib

        assert r["action"] == "create"
        assert r["skill"]["bundle"] == {"filename": f"{name}.zip", "sha256": "sha256:" + hashlib.sha256(data).hexdigest(),
                                        "bytes": len(data)}
        assert r["skill"]["version"] == "1.0.0" and r["skill"]["new_version"] is True
        assert len(json.dumps(plan)) < len(data) + 8000
        assert data[:64].hex() not in json.dumps(plan)

    def test_a_document_without_its_bundle_and_a_bundle_without_its_document_are_refused(self, h):
        stack, name = _stack(), f"lonely-{_stack()}"
        r = _plan(h, [_skill(name)], stack, {})
        assert (f"Skill/{name}", "spec.source", "bundle_missing") in _problems(r)
        r = _plan(h, [_skill(name)], stack, {name: _bundle(name), "stray": _bundle("stray")})
        assert ("", "bundles", "bundle_unused") in _problems(r)

    def test_a_multipart_body_has_a_request_and_bundles_only(self, h):
        stack, name = _stack(), f"parts-{_stack()}"
        body = json.dumps({"documents": [_skill(name)], "stack": stack})
        r = h.client.post(f"{BASE}/plan", data={"request": body, "other": "x"},
                          files=[("bundle", (f"{name}.zip", _bundle(name), "application/zip"))], headers=h.headers("t1"))
        assert r.status_code == 422 and _code(r) == "bundle_invalid"
        r = h.client.post(f"{BASE}/plan", data={"request": body},
                          files=[("bundle", ("../evil.zip", _bundle(name), "application/zip"))], headers=h.headers("t1"))
        assert r.status_code == 422 and _code(r) == "bundle_invalid"
        r = h.client.post(f"{BASE}/plan", data={"request": body},
                          files=[("bundle", (f"{name}.zip", _bundle(name), "application/zip")),
                                 ("bundle", (f"{name}.zip", _bundle(name), "application/zip"))], headers=h.headers("t1"))
        assert r.status_code == 422 and _code(r) == "bundle_invalid"
        r = h.client.post(f"{BASE}/plan", data={"request": "{not json"}, headers=h.headers("t1"))
        assert r.status_code == 422

    def test_a_json_plan_still_works_for_documents_without_bundles(self, h):
        stack = _stack()
        r = h.client.post(f"{BASE}/plan", json={"documents": [_group(f"plain-{stack}")], "stack": stack},
                          headers=h.headers("t1"))
        assert r.status_code == 200, r.text

    def test_a_bundle_that_does_not_conform_or_names_another_skill_is_refused(self, h):
        stack, name = _stack(), f"shape-{_stack()}"
        r = _plan(h, [_skill(name)], stack, {name: b"not a zip"})
        assert any(code == "bundle_nonconforming" for _, _, code in _problems(r))
        r = _plan(h, [_skill(name)], stack, {name: _bundle("another-skill")})
        assert r.status_code == 422


# ── Versions and content ────────────────────────────────────────────────────


class TestVersions:
    def test_create_import_round_trip_and_idempotency(self, h):
        stack, name = _stack(), f"draft-{_stack()}"
        docs, bundles = [_skill(name, publish=False)], {name: _bundle(name)}
        result = _ok(_apply(h, docs, stack, bundles))
        assert result["committed"] is True
        row = _versions(h, name)["1.0.0"]
        assert row.status.value == "draft" and row.enabled is True and row.origin_type == "zip"
        again = _ok(_plan(h, docs, stack, bundles))
        assert _resource(again, "Skill", name)["action"] == "noop"
        second = _ok(_apply(h, docs, stack, bundles))
        assert second["committed"] is False
        exported = _ok(h.client.get(f"{BASE}/export", params={"kind": "Skill", "stack": stack},
                                    headers=h.headers("t1")))["documents"]
        assert exported == [{"apiVersion": "ai.brutor/config/v1", "kind": "Skill",
                             "metadata": {"name": name, "stack": stack},
                             "spec": {"source": name, "publish": False}}]
        exported[0]["metadata"].pop("stack")
        replan = _ok(_plan(h, exported, stack, bundles))
        assert _resource(replan, "Skill", name)["action"] == "noop"

    def test_the_same_version_with_other_content_is_a_conflict_and_bundle_bytes_alone_are_not(self, h):
        stack, name = _stack(), f"drift-{_stack()}"
        _ok(_apply(h, [_skill(name, publish=False)], stack, {name: _bundle(name)}))
        # Other bytes, same content (another zip timestamp): nothing to do.
        same = _ok(_plan(h, [_skill(name, publish=False)], stack, {name: _bundle(name, when=(2024, 5, 1, 12, 0, 0))}))
        assert _resource(same, "Skill", name)["action"] == "noop"
        # Same version, other content: never replaced.
        _parity(h, [_skill(name, publish=False)], stack, {name: _bundle(name, body="Something else.")}, 409,
                "version_content_mismatch")
        _parity(h, [_skill(name, publish=False)], stack,
                {name: _bundle(name, extra={"references/notes.md": b"more"})}, 409, "version_content_mismatch")
        assert set(_versions(h, name)) == {"1.0.0"}

    def test_a_saved_plan_whose_bundle_bytes_changed_is_stale(self, h):
        stack, name = _stack(), f"saved-{_stack()}"
        docs = [_skill(name, publish=False)]
        saved = _ok(_plan(h, docs, stack, {name: _bundle(name)}))
        r = _apply(h, docs, stack, {name: _bundle(name, when=(2025, 1, 1, 0, 0, 0))}, plan=saved)
        assert r.status_code == 409 and _code(r) == "stale_plan"
        assert _versions(h, name) == {}
        _ok(_apply(h, docs, stack, {name: _bundle(name)}, plan=saved))
        assert set(_versions(h, name)) == {"1.0.0"}

    def test_a_new_version_is_imported_beside_the_old_one_and_an_older_one_is_refused(self, h):
        stack, name = _stack(), f"versions-{_stack()}"
        _ok(_apply(h, [_skill(name, publish=False)], stack, {name: _bundle(name)}))
        plan = _ok(_plan(h, [_skill(name, publish=False)], stack, {name: _bundle(name, "1.1.0", body="v2")}))
        r = _resource(plan, "Skill", name)
        assert r["action"] == "update" and r["skill"]["new_version"] is True
        assert {c["path"] for c in r["changes"]} >= {"spec.version", "spec.bundleDigest", "spec.settingsDigest"}
        _ok(_apply(h, [_skill(name, publish=False)], stack, {name: _bundle(name, "1.1.0", body="v2")}))
        assert set(_versions(h, name)) == {"1.0.0", "1.1.0"}
        _parity(h, [_skill(name, publish=False)], stack, {name: _bundle(name, "1.0.0")}, 422, "config_invalid")
        r = _plan(h, [_skill(name, publish=False)], stack, {name: _bundle(name, "1.0.0")})
        assert (f"Skill/{name}", "spec.source", "skill_version_behind") in _problems(r)

    def test_a_retired_version_is_not_delivered_again_and_a_published_one_does_not_return_to_draft(self, h, admits):
        from app.constants.agent_skill import SkillStatus

        stack, name = _stack(), f"retired-{_stack()}"
        _ok(_apply(h, [_skill(name)], stack, {name: _bundle(name)}))
        assert _versions(h, name)["1.0.0"].status.value == "published"
        r = _plan(h, [_skill(name, publish=False)], stack, {name: _bundle(name)})
        assert (f"Skill/{name}", "spec.publish", "skill_version_published") in _problems(r)

        def deprecate(s):
            row = s.query(AgentSkill).filter_by(tenant_id="t1", name=name).first()
            row.status = SkillStatus.DEPRECATED

        h.seed(deprecate)
        _parity(h, [_skill(name)], stack, {name: _bundle(name)}, 422, "config_invalid")
        r = _plan(h, [_skill(name)], stack, {name: _bundle(name)})
        assert (f"Skill/{name}", "spec.source", "skill_version_retired") in _problems(r)

    def test_a_description_is_the_skill_mds(self, h):
        stack, name = _stack(), f"described-{_stack()}"
        doc = _skill(name)
        doc["metadata"]["description"] = "mine"
        r = _plan(h, [doc], stack, {name: _bundle(name)})
        assert (f"Skill/{name}", "metadata.description", "invalid") in _problems(r)


# ── Admission ───────────────────────────────────────────────────────────────


class TestAdmission:
    def test_a_version_admission_has_not_cleared_is_imported_validated_and_waits(self, h, refuses):
        stack, name = _stack(), f"gated-{_stack()}"
        docs = [_skill(name, activeVersion="1.0.0")]
        plan = _ok(_plan(h, docs, stack, {name: _bundle(name)}))
        r = _resource(plan, "Skill", name)
        assert r["action"] == "create"
        assert r["skill"]["admission"]["state"] == "refused"
        assert r["skill"]["admission"]["requirements"][0]["requirement"] == "scanner:cisco"
        assert set(r["deferred"]) == {"spec.publish: pending_admission", "spec.activeVersion: pending_admission"}
        assert {f["kind"]: f["state"] for f in plan["followups"] if f["resource"]["kind"] == "Skill"}[
            "skill_publication"] == "pending"
        result = _ok(_apply(h, docs, stack, {name: _bundle(name)}))
        row = _versions(h, name)["1.0.0"]
        assert row.status.value == "validated"
        assert _active(h, name) is None
        assert {f["kind"]: f["state"] for f in result["followups"]}["skill_publication"] == "pending"
        # Nothing else to write: the resource waits, the apply writes nothing.
        again = _ok(_plan(h, docs, stack, {name: _bundle(name)}))
        assert _resource(again, "Skill", name)["action"] == "pending"
        assert again["summary"]["pending"] == 1
        second = _ok(_apply(h, docs, stack, {name: _bundle(name)}))
        assert second["committed"] is False
        assert _versions(h, name)["1.0.0"].status.value == "validated"

    def test_once_admission_admits_the_next_apply_publishes_and_selects(self, h, refuses, monkeypatch):
        stack, name = _stack(), f"cleared-{_stack()}"
        docs = [_skill(name, activeVersion="1.0.0", distribution=True)]
        _ok(_apply(h, docs, stack, {name: _bundle(name)}))
        assert _versions(h, name)["1.0.0"].status.value == "validated"

        def evaluate(db, skill, in_force, **kw):
            return admission_decision.Decision(admitted=True, skill_id=skill.id, content_hash=skill.content_hash,
                                               origin="zip", policy_version=in_force.version)

        monkeypatch.setattr(admission_decision, "evaluate", evaluate)
        plan = _ok(_plan(h, docs, stack, {name: _bundle(name)}))
        r = _resource(plan, "Skill", name)
        assert r["action"] == "update" and r["deferred"] == [] and r["skill"]["admission"]["state"] == "admitted"
        assert Permission.AGENT_SKILL_PUBLISH.value in plan["required_permissions"]
        _ok(_apply(h, docs, stack, {name: _bundle(name)}))
        row = _versions(h, name)["1.0.0"]
        assert row.status.value == "published" and row.distribution_enabled is True
        assert _active(h, name) == "1.0.0"
        assert _resource(_ok(_plan(h, docs, stack, {name: _bundle(name)})), "Skill", name)["action"] == "noop"

    def test_publishing_selecting_and_distributing_need_agent_skill_publish(self, h, admits):
        stack, name = _stack(), f"perm-{_stack()}"
        creator = h.limited_headers("t1", [Permission.AGENT_SKILL_READ, Permission.AGENT_SKILL_CREATE,
                                           Permission.AGENT_SKILL_UPDATE])
        r = _apply(h, [_skill(name)], stack, {name: _bundle(name)}, headers=creator)
        assert r.status_code == 403 and Permission.AGENT_SKILL_PUBLISH.value in r.json()["detail"]["permissions"]
        assert _versions(h, name) == {}
        _ok(_apply(h, [_skill(name, publish=False)], stack, {name: _bundle(name)}, headers=creator))

    def test_a_rollback_selects_an_older_published_version(self, h, admits):
        stack, name = _stack(), f"rollback-{_stack()}"
        _ok(_apply(h, [_skill(name)], stack, {name: _bundle(name)}))
        _ok(_apply(h, [_skill(name, activeVersion="1.1.0")], stack, {name: _bundle(name, "1.1.0", body="v2")}))
        assert _active(h, name) == "1.1.0"
        _ok(_apply(h, [_skill(name, activeVersion="1.0.0")], stack, {name: _bundle(name, "1.1.0", body="v2")}))
        assert _active(h, name) == "1.0.0"
        r = _plan(h, [_skill(name, activeVersion="7.0.0")], stack, {name: _bundle(name, "1.1.0", body="v2")})
        assert (f"Skill/{name}", "spec.activeVersion", "skill_version_not_found") in _problems(r)
        _ok(_apply(h, [_skill(name)], stack, {name: _bundle(name, "1.1.0", body="v2")}))
        assert _active(h, name) is None


# ── Groups: assignment and pins ─────────────────────────────────────────────


class TestGroups:
    def test_a_group_assigns_every_version_and_a_new_version_joins_it(self, h, admits):
        stack, name, group = _stack(), f"assigned-{_stack()}", f"payments-{_stack()}"
        docs = [_skill(name), _group(group, skills=[{"skillRef": {"name": name}}])]
        _ok(_apply(h, docs, stack, {name: _bundle(name)}))
        gid = _group_id(h, group)
        assert _assigned(h, gid) == {"1.0.0"}
        plan = _ok(_plan(h, docs, stack, {name: _bundle(name, "1.1.0", body="v2")}))
        g = _resource(plan, "ResourceGroup", group)
        assert g["action"] == "update"
        assert [c["path"] for c in g["changes"]] == ["spec.skills[0].versions"]
        _ok(_apply(h, docs, stack, {name: _bundle(name, "1.1.0", body="v2")}))
        assert _assigned(h, gid) == {"1.0.0", "1.1.0"}
        exported = _ok(h.client.get(f"{BASE}/export", params={"kind": "ResourceGroup", "stack": stack},
                                    headers=h.headers("t1")))["documents"]
        assert exported[0]["spec"]["skills"] == [{"skillRef": {"name": name}}]

    def test_a_group_pins_a_published_version_and_waits_for_one_admission_has_not_cleared(self, h, admits,
                                                                                          monkeypatch):
        stack, name, group = _stack(), f"pinned-{_stack()}", f"canary-{_stack()}"
        docs = [_skill(name), _group(group, skills=[{"skillRef": {"name": name}, "pin": "1.0.0"}])]
        _ok(_apply(h, docs, stack, {name: _bundle(name)}))
        gid = _group_id(h, group)
        assert _pinned(h, gid) == "1.0.0"

        def refuse(db, skill, in_force, **kw):
            return admission_decision.Decision(
                admitted=False, skill_id=skill.id, content_hash=skill.content_hash, origin="zip",
                policy_version=in_force.version,
                requirements=[admission_decision.Requirement("scanner:cisco", False, "not_scanned")])

        monkeypatch.setattr(admission_decision, "evaluate", refuse)
        moved = [_skill(name), _group(group, skills=[{"skillRef": {"name": name}, "pin": "1.1.0"}])]
        plan = _ok(_plan(h, moved, stack, {name: _bundle(name, "1.1.0", body="v2")}))
        g = _resource(plan, "ResourceGroup", group)
        assert "spec.skills[0].pin: pending_admission" in g["deferred"]
        assert _resource(plan, "Skill", name)["skill"]["admission"]["state"] == "pending"
        assert "skill_scan" in {f["kind"] for f in plan["followups"]}
        _ok(_apply(h, moved, stack, {name: _bundle(name, "1.1.0", body="v2")}))
        assert _assigned(h, gid) == {"1.0.0", "1.1.0"}
        assert _pinned(h, gid) is None  # the old pin moved off; the new one waits for admission
        r = _plan(h, [_skill(name), _group(group, skills=[{"skillRef": {"name": name}, "pin": "1.0.0",
                                                           "versions": ["1.1.0"]}])],
                  stack, {name: _bundle(name, "1.1.0", body="v2")})
        assert (f"ResourceGroup/{group}", "spec.skills[0].pin", "skill_version_not_assigned") in _problems(r)

    def test_assigning_needs_the_skills_update_and_pinning_its_publish(self, h, admits):
        stack, name, group = _stack(), f"gperm-{_stack()}", f"gp-{_stack()}"
        _ok(_apply(h, [_skill(name)], stack, {name: _bundle(name)}))
        plan = _ok(_plan(h, [_skill(name), _group(group, skills=[{"skillRef": {"name": name}, "pin": "1.0.0"}])],
                         stack, {name: _bundle(name)}))
        assert {Permission.AGENT_SKILL_UPDATE.value, Permission.AGENT_SKILL_PUBLISH.value} <= set(
            plan["required_permissions"])


def _group_id(h, name: str) -> str:
    with h.Factory() as s:
        return s.query(ResourceGroup).filter_by(tenant_id="t1", name=name).first().id


def _assigned(h, gid: str) -> set:
    with h.Factory() as s:
        rows = s.execute(resource_group_agent_skills.select().where(
            resource_group_agent_skills.c.resource_group_id == gid)).all()
        return {s.get(AgentSkill, r.agent_skill_id).version for r in rows}


def _pinned(h, gid: str) -> Optional[str]:
    with h.Factory() as s:
        rows = s.execute(resource_group_agent_skills.select().where(
            resource_group_agent_skills.c.resource_group_id == gid)).all()
        return next((s.get(AgentSkill, r.agent_skill_id).version for r in rows if r.version_pinned), None)


# ── Prune and ownership ─────────────────────────────────────────────────────


class TestPruneAndOwnership:
    def test_prune_deletes_a_draft_skill_and_refuses_a_published_one(self, h, admits):
        stack, draft, published = _stack(), f"gone-{_stack()}", f"kept-{_stack()}"
        _ok(_apply(h, [_skill(draft, publish=False), _skill(published)], stack,
                   {draft: _bundle(draft), published: _bundle(published)}))
        _ok(_apply(h, [_skill(published)], stack, {published: _bundle(published)}, prune=True))
        assert _versions(h, draft) == {}
        r = _apply(h, [], stack, {}, prune=True)
        assert r.status_code == 409 and _code(r) == "config_apply_refused"
        assert set(_versions(h, published)) == {"1.0.0"}

    def test_the_ownership_the_console_reads(self, h):
        stack, name = _stack(), f"owned-{_stack()}"
        _ok(_apply(h, [_skill(name, publish=False)], stack, {name: _bundle(name)}))
        owned = _ok(h.client.get(f"{BASE}/ownership", params={"kind": "Skill"}, headers=h.headers("t1")))
        mine = [r for r in owned["resources"] if r["name"] == name]
        assert mine == [{"kind": "Skill", "name": name, "resource_id": name, "stack": stack, "managed_by": None,
                         "applied_at": mine[0]["applied_at"], "applied_by": mine[0]["applied_by"],
                         "generated_by": None}]
        everything = _ok(h.client.get(f"{BASE}/ownership", headers=h.headers("t1")))
        assert any(r["name"] == name for r in everything["resources"])
        reader = h.limited_headers("t1", [Permission.GUARDRAIL_READ])
        assert h.client.get(f"{BASE}/ownership", params={"kind": "Skill"}, headers=reader).status_code == 403
        others = _ok(h.client.get(f"{BASE}/ownership", headers=reader))
        assert all(r["kind"] == "Guardrail" for r in others["resources"])
        assert h.client.get(f"{BASE}/ownership", params={"kind": "Nope"}, headers=h.headers("t1")).status_code == 404


def test_the_published_skill_schema_states_the_name_rule():
    """The Skill kind's published schema (and the reference generated from
    it) states the rule a client and the plan hold a skill's name to."""
    from app.services.config_as_code.kinds.skill import SkillSpec

    source = SkillSpec.model_json_schema(by_alias=True)["properties"]["source"]["description"]
    for words in ("`metadata.name`", "`name` in the front matter of the directory's `SKILL.md`",
                  "the directory's name", "compared exactly", "takes the name from the directory",
                  "`bundle_name_mismatch`"):
        assert words in source, words


# ── The price ───────────────────────────────────────────────────────────────


class TestPrice:
    PRICE = {"currency": "USD", "perInvocation": 0.15, "chargeOn": "success", "source": "Sanctions API"}

    def test_the_price_is_applied_compared_and_exported_as_declared_without_republishing(self, h, admits):
        from app.services.pricing import skill_pricing

        stack, name = _stack(), f"priced-{_stack()}"
        bundles = {name: _bundle(name)}
        _ok(_apply(h, [_skill(name, pricing=self.PRICE)], stack, bundles))
        row = _versions(h, name)["1.0.0"]
        assert row.status.value == "published"
        assert skill_pricing.declared_view(row.pricing) == {"currency": "USD", "per_invocation": 0.15,
                                                            "charge_on": "success", "source": "Sanctions API"}
        again = _ok(_plan(h, [_skill(name, pricing=self.PRICE)], stack, bundles))
        assert _resource(again, "Skill", name)["action"] == "noop"
        exported = _ok(h.client.get(f"{BASE}/export", params={"kind": "Skill", "stack": stack},
                                    headers=h.headers("t1")))["documents"]
        assert exported[0]["spec"]["pricing"] == self.PRICE
        # A price change is the version's update: the published version stays published, unchanged.
        changed = {**self.PRICE, "perInvocation": 0.2}
        plan = _ok(_plan(h, [_skill(name, pricing=changed)], stack, bundles))
        resource = _resource(plan, "Skill", name)
        assert resource["action"] == "update"
        assert [c["path"] for c in resource["changes"]] == ["spec.pricing.perInvocation"]
        _ok(_apply(h, [_skill(name, pricing=changed)], stack, bundles))
        after = _versions(h, name)["1.0.0"]
        assert (after.id, after.status.value, after.content_hash) == (row.id, "published", row.content_hash)
        assert skill_pricing.declared_view(after.pricing)["per_invocation"] == 0.2
        # Left out: the version is unpriced.
        _ok(_apply(h, [_skill(name)], stack, bundles))
        assert _versions(h, name)["1.0.0"].pricing is None

    def test_a_readers_refusal_is_at_the_files_path(self, h):
        stack, name = _stack(), f"badprice-{_stack()}"
        bundles = {name: _bundle(name)}
        r = _plan(h, [_skill(name, publish=False, pricing={"currency": "USD", "perInvocation": 0.0000001})],
                  stack, bundles)
        assert r.status_code == 422, r.text
        problem = r.json()["detail"]["problems"][0]
        assert (problem["path"], problem["code"]) == ("spec.pricing.perInvocation", "skill_pricing_invalid")
        assert "per_invocation" not in problem["message"]
        r = _plan(h, [_skill(name, publish=False, pricing={"currency": "EUR", "perInvocation": 1})], stack, bundles)
        assert r.status_code == 422 and r.json()["detail"]["problems"][0]["path"].startswith("spec.pricing")
        r = _plan(h, [_skill(name, publish=False, pricing={"currency": "USD", "per_invocation": 1})], stack, bundles)
        assert r.status_code == 422
        assert r.json()["detail"]["problems"][0]["path"] == "spec.pricing.per_invocation"

    def test_a_price_change_needs_the_skills_update(self, h, admits):
        stack, name = _stack(), f"pricedperm-{_stack()}"
        bundles = {name: _bundle(name)}
        _ok(_apply(h, [_skill(name, publish=False)], stack, bundles))
        publisher = h.limited_headers("t1", [Permission.AGENT_SKILL_READ, Permission.AGENT_SKILL_CREATE])
        r = _apply(h, [_skill(name, publish=False, pricing=self.PRICE)], stack, bundles, headers=publisher)
        assert r.status_code == 403 and Permission.AGENT_SKILL_UPDATE.value in r.json()["detail"]["permissions"]
