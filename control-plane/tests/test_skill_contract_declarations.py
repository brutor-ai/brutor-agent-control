# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
An AI System contract declares the exact skill content it approves.

The closure pins each bound skill's row id, and since the contract spec 1.1
(closure schema 5) also its `version` and `content_hash`: the digest of the
version's content manifest, the identity the Core Gateway checks the skill
it resolved against before it serves or runs it. An approver reads a version
change as a widening; `enforce_declared_skills` (an AI System setting, part
of the closure when on) makes the gateway refuse an undeclared version
instead of flagging it.
"""

from __future__ import annotations

import jsonschema
import pytest

from app import standards
from app.database.models.agent_skill import AgentSkill, resource_group_agent_skills
from app.services import ai_system_contract_service as contracts
from app.services.ai_system_closure import CLOSURE_SCHEMA_VERSION, resolve_closure
from tests.test_ai_system_contract_services import make_system, open_db

HASH_1 = "1" * 64
HASH_2 = "2" * 64


@pytest.fixture()
def db():
    yield from open_db(extra_tables=("virtual_servers", "oauth_app_clients", "skill_sources"))


def _skill(db, sid="skill-1", version="1.0.0", content_hash=HASH_1, bind_to="sys", name="sanctions"):
    db.add(AgentSkill(id=sid, tenant_id="t1", name=name, description="d", version=version,
                      skill_md_content="# s", skill_md_hash="h", content_hash=content_hash))
    db.flush()
    if bind_to:
        db.execute(resource_group_agent_skills.insert().values(
            resource_group_id=bind_to, agent_skill_id=sid))
        db.flush()


def _skills(db, system):
    db.expire_all()
    return resolve_closure(db, system)["composition"]["skills"]


class TestTheClosureDeclaresVersionAndDigest:
    def test_each_bound_skill_states_its_version_and_content_hash(self, db):
        sys = make_system(db)
        _skill(db)
        [entry] = _skills(db, sys)
        assert entry["id"] == "skill-1"
        assert entry["name"] == "sanctions"
        assert entry["version"] == "1.0.0"
        assert entry["content_hash"] == HASH_1

    def test_a_skill_without_a_content_hash_declares_none(self, db):
        # A draft has no content identity yet: the contract says so (null),
        # and the gateway reads such a declaration as undeclared content.
        sys = make_system(db)
        _skill(db, content_hash=None)
        [entry] = _skills(db, sys)
        assert "content_hash" in entry and entry["content_hash"] is None

    def test_the_closure_schema_version_says_skills_are_declared(self):
        assert CLOSURE_SCHEMA_VERSION == 5

    def test_another_version_bound_moves_the_contract_hash(self, db):
        from app.database.models.ai_system_contract import hash_closure

        sys = make_system(db)
        _skill(db)
        before = hash_closure(resolve_closure(db, sys))
        db.execute(resource_group_agent_skills.delete())
        _skill(db, sid="skill-2", version="1.1.0", content_hash=HASH_2)
        db.expire_all()
        assert hash_closure(resolve_closure(db, sys)) != before


class TestTheDiffShowsAVersionChange:
    @staticmethod
    def _closure(version, content_hash, sid="skill-1", **ai_system):
        return {
            "ai_system": {"id": "sys", **ai_system},
            "composition": {"skills": [
                {"id": sid, "name": "sanctions", "version": version, "content_hash": content_hash},
            ]},
        }

    def test_an_upgrade_through_a_new_row_is_one_reviewable_widening(self, db):
        before = self._closure("1.0.0", HASH_1, sid="skill-1")
        after = self._closure("1.1.0", HASH_2, sid="skill-2")
        diff = contracts.diff_closures(before, after)
        [change] = [w for w in diff["widened"] if w["kind"] == "skill_version_changed"]
        assert change["name"] == "sanctions"
        assert change["from"] == {"id": "skill-1", "version": "1.0.0", "content_hash": HASH_1}
        assert change["to"] == {"id": "skill-2", "version": "1.1.0", "content_hash": HASH_2}
        assert "1.0.0" in change["detail"] and "1.1.0" in change["detail"]
        assert diff["has_widened_permissions"] is True

    def test_content_that_changed_under_the_same_id_is_a_widening(self, db):
        diff = contracts.diff_closures(self._closure("1.0.0", HASH_1), self._closure("1.0.0", HASH_2))
        [change] = [w for w in diff["widened"] if w["kind"] == "skill_version_changed"]
        assert change["from"]["content_hash"] == HASH_1
        assert change["to"]["content_hash"] == HASH_2

    def test_an_unchanged_skill_is_no_change(self, db):
        diff = contracts.diff_closures(self._closure("1.0.0", HASH_1), self._closure("1.0.0", HASH_1))
        assert not [w for w in diff["widened"] if w["kind"] == "skill_version_changed"]

    def test_turning_enforcement_on_narrows_and_off_widens(self, db):
        off = self._closure("1.0.0", HASH_1)
        on = self._closure("1.0.0", HASH_1, enforce_declared_skills=True)
        d_on = contracts.diff_closures(off, on)
        assert [n["kind"] for n in d_on["narrowed"]] == ["skill_version_enforcement"]
        assert not d_on["widened"]
        d_off = contracts.diff_closures(on, off)
        assert [w["kind"] for w in d_off["widened"]] == ["skill_version_enforcement"]


class TestEnforcementIsInTheClosureOnlyWhenOn:
    def test_off_keeps_the_canonical_json(self, db):
        sys = make_system(db)
        assert "enforce_declared_skills" not in resolve_closure(db, sys)["ai_system"]

    def test_on_is_signed_with_the_contract(self, db):
        sys = make_system(db, enforce_declared_skills=True)
        assert resolve_closure(db, sys)["ai_system"]["enforce_declared_skills"] is True


class TestTheContractDocumentValidates:
    def _doc(self, db, sys):
        contract, _ = contracts.mint(db, sys, created_by="u")
        return standards.contract_document(contract, sys)

    def test_the_spec_version_is_1_1(self):
        assert standards.CONTRACT_SPEC_VERSION == "1.1"

    def test_a_contract_with_a_skill_validates(self, db):
        sys = make_system(db)
        _skill(db)
        doc = self._doc(db, sys)
        jsonschema.validate(doc, standards.load_schema(standards.CONTRACT_SPEC))

    def test_a_1_0_document_without_the_declarations_still_validates(self, db):
        # 1.x is additive (app/standards): the new keys are optional in the
        # schema. The gateway reads a missing declaration as undeclared.
        sys = make_system(db)
        _skill(db)
        doc = self._doc(db, sys)
        for k in ("version", "content_hash"):
            del doc["closure"]["composition"]["skills"][0][k]
        jsonschema.validate(doc, standards.load_schema(standards.CONTRACT_SPEC))

    def test_a_version_that_is_not_a_string_is_invalid(self, db):
        sys = make_system(db)
        _skill(db)
        doc = self._doc(db, sys)
        doc["closure"]["composition"]["skills"][0]["version"] = 1
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.validate(doc, standards.load_schema(standards.CONTRACT_SPEC))

    def test_a_content_hash_that_is_not_a_sha256_is_invalid(self, db):
        sys = make_system(db)
        _skill(db)
        doc = self._doc(db, sys)
        doc["closure"]["composition"]["skills"][0]["content_hash"] = "not-a-digest"
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.validate(doc, standards.load_schema(standards.CONTRACT_SPEC))


# -- the setting -------------------------------------------------------------


@pytest.fixture(scope="module")
def h():
    from app.api.v1.endpoints.admin.resource_groups import create_resource_groups_router
    from app.core.logging_system import BrutorLogger
    from app.services.usage_limit_enforcer import UsageLimitEnforcer
    from tests.admin_endpoint_harness import build_admin_harness

    log = BrutorLogger("skill-contract-declarations")
    harness = build_admin_harness(
        [create_resource_groups_router(UsageLimitEnforcer(logger=log), log)],
        logger_name="skill-contract-declarations",
    )
    yield harness
    harness.close()


def _group(h, gid, group_type):
    from app.database.models.resource_group import GroupType, ResourceGroup

    h.seed(lambda s: s.add(ResourceGroup(
        id=gid, tenant_id="t1", name=gid, display_name=gid, description=gid, hierarchy_level=0,
        inherit_resources=True, is_active=True, is_system=False, group_type=group_type,
        system_kind="agent" if group_type == GroupType.AI_SYSTEM else None,
    )))
    return gid


class TestTheSetting:
    def test_an_ai_system_turns_it_on_audited(self, h):
        from app.database.models.admin import TenantAdminAuditLog
        from app.database.models.resource_group import GroupType

        gid = _group(h, "eds-on", GroupType.AI_SYSTEM)
        r = h.client.patch(f"/v1/admin/resource-groups/{gid}", json={"enforce_declared_skills": True},
                           headers=h.headers())
        assert r.status_code == 200, r.text
        assert r.json()["enforce_declared_skills"] is True
        s = h.Factory()
        try:
            rows = [a for a in s.query(TenantAdminAuditLog).filter_by(resource_id=gid).all()
                    if (a.details or {}).get("changes", {}).get("enforce_declared_skills")]
        finally:
            s.close()
        assert rows and rows[-1].details["changes"]["enforce_declared_skills"] == {"old": False, "new": True}

    def test_it_is_off_by_default(self, h):
        from app.database.models.resource_group import GroupType

        gid = _group(h, "eds-default", GroupType.AI_SYSTEM)
        r = h.client.get(f"/v1/admin/resource-groups/{gid}", headers=h.headers())
        assert r.status_code == 200, r.text
        assert r.json()["enforce_declared_skills"] is False

    def test_a_group_that_is_not_an_ai_system_is_refused(self, h):
        from app.database.models.resource_group import GroupType

        gid = _group(h, "eds-team", GroupType.TEAM)
        r = h.client.patch(f"/v1/admin/resource-groups/{gid}", json={"enforce_declared_skills": True},
                           headers=h.headers())
        assert r.status_code == 422, r.text

    def test_null_is_refused(self, h):
        from app.database.models.resource_group import GroupType

        gid = _group(h, "eds-null", GroupType.AI_SYSTEM)
        r = h.client.patch(f"/v1/admin/resource-groups/{gid}", json={"enforce_declared_skills": None},
                           headers=h.headers())
        assert r.status_code == 422, r.text
