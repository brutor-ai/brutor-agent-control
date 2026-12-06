# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The AI System's write services, which the admin API and configuration as
code share.

* A fact extractor has a name, unique per AI System: a request without one
  gets a slug of its action and phase, a replace without one keeps it, a
  name another extractor has is `409 fact_extractor_name_exists`, a name
  outside the slug grammar is a problem of `/name`.
* `run_policies.check_rule` runs the save-time checks of a create without
  writing: against stored extractors, against extractors given in their
  place (what a plan applies first), and for a system not created yet.
* The skill-activation and run-continuity checks are the endpoints'.
"""

from __future__ import annotations

import pytest

from app.api.v1.endpoints.admin.ai_system_run_policies import create_ai_system_run_policies_router
from app.core.logging_system import BrutorLogger
from app.core.refusal import Refusal
from app.database.models.resource_group import GroupType, ResourceGroup
from app.database.models.run_fact_extractor import RunFactExtractor
from app.services import run_fact_extractors as extractors
from app.services import run_policies
from app.services.run_policies import RunPolicyRefusal
from tests.admin_endpoint_harness import build_admin_harness

VERIFY = "mcp:brutor-demo-credit-bureau/bureau_verify_identity"
REPORT = "mcp:brutor-demo-credit-bureau/bureau_get_report"
EXTRACTOR = {
    "action": VERIFY,
    "phase": "response",
    "facts": [{"name": "verified", "path": "/structuredContent/verified", "type": "boolean"}],
}
RULE = {
    "id": "credit-report-after-kyc",
    "kind": "requires",
    "applies_to": {"action": REPORT},
    "event": {"action": VERIFY, "phase": "response", "where": {"fact": "verified", "eq": True}},
    "within": "PT30M",
    "effect": "deny",
}


@pytest.fixture(scope="module")
def h():
    log = BrutorLogger("test-ai-system-write-services")
    harness = build_admin_harness([create_ai_system_run_policies_router(log)],
                                  logger_name="test-ai-system-write-services")
    harness.counter = 0
    yield harness
    harness.close()


def _system(h) -> str:
    h.counter += 1
    sid = f"sys-{h.counter}"
    h.seed(lambda s: s.add(ResourceGroup(
        id=sid, tenant_id="t1", name=sid, description=sid, hierarchy_level=0, inherit_resources=True,
        is_active=True, is_system=False, group_type=GroupType.AI_SYSTEM,
    )))
    return sid


def _url(sid, *rest):
    return "/".join([f"/v1/admin/ai-systems/{sid}", *rest])


class TestExtractorNames:
    def test_the_default_name_is_a_slug_of_the_action_and_phase(self):
        assert extractors.default_name("mcp:crm/get_order", "response") == "mcp-crm-get-order-response"
        long = extractors.default_name("skill:" + "x" * 100, "error")
        assert len(long) == 64 and long.endswith("-error")

    def test_a_name_outside_the_grammar_is_a_problem(self):
        with pytest.raises(RunPolicyRefusal) as refused:
            extractors.validate_extractor({**EXTRACTOR, "name": "Not A Slug"}, [])
        assert {"path": "/name", "problem": extractors.PROBLEMS["extractor_name"]} in refused.value.problems
        assert extractors.validate_extractor({**EXTRACTOR, "name": "kyc"}, [])["name"] == "kyc"
        assert "name" not in extractors.validate_extractor(EXTRACTOR, [])

    def test_create_names_replace_keeps_and_a_taken_name_conflicts(self, h):
        sid = _system(h)
        r = h.client.post(_url(sid, "fact-extractors"), json=EXTRACTOR, headers=h.headers())
        assert r.status_code == 201, r.text
        created = r.json()
        assert created["name"] == "mcp-brutor-demo-credit-bureau-bureau-verify-identity-response"
        put = h.client.put(_url(sid, "fact-extractors", created["id"]),
                           json={**EXTRACTOR, "facts": EXTRACTOR["facts"] * 1}, headers=h.headers())
        assert put.status_code == 200 and put.json()["name"] == created["name"]
        renamed = h.client.put(_url(sid, "fact-extractors", created["id"]), json={**EXTRACTOR, "name": "kyc"},
                               headers=h.headers())
        assert renamed.status_code == 200 and renamed.json()["name"] == "kyc"
        other = {**EXTRACTOR, "action": REPORT, "name": "kyc"}
        r = h.client.post(_url(sid, "fact-extractors"), json=other, headers=h.headers())
        assert r.status_code == 409 and r.json()["detail"]["code"] == "fact_extractor_name_exists", r.text
        r = h.client.post(_url(sid, "fact-extractors"), json={**other, "name": "report"}, headers=h.headers())
        assert r.status_code == 201 and r.json()["name"] == "report"

    def test_the_same_name_on_another_system_is_fine(self, h):
        a, b = _system(h), _system(h)
        for sid in (a, b):
            r = h.client.post(_url(sid, "fact-extractors"), json={**EXTRACTOR, "name": "kyc"}, headers=h.headers())
            assert r.status_code == 201, r.text


class TestCheckRule:
    def _db(self, h):
        return h.Factory()

    def test_against_the_stored_extractors(self, h):
        sid = _system(h)
        db = self._db(h)
        try:
            with pytest.raises(RunPolicyRefusal) as refused:
                run_policies.check_rule(db, "t1", sid, RULE, enabled=True)
            assert refused.value.code == run_policies.CODE_INVALID
            assert any(p["path"] == "/event/where/fact" for p in refused.value.problems)
        finally:
            db.close()
        assert h.client.post(_url(sid, "fact-extractors"), json=EXTRACTOR, headers=h.headers()).status_code == 201
        db = self._db(h)
        try:
            checked = run_policies.check_rule(db, "t1", sid, RULE, enabled=True)
            assert checked["rule"]["id"] == RULE["id"] and checked["rule"]["mode"] == "audit"
            assert db.query(RunFactExtractor).filter_by(group_id=sid).count() == 1
        finally:
            db.close()

    def test_against_extractors_a_plan_applies_first(self, h):
        sid = _system(h)
        db = self._db(h)
        try:
            checked = run_policies.check_rule(db, "t1", sid, RULE, enabled=True, extractors=[EXTRACTOR])
            assert checked["rule"]["kind"] == "requires"
            with pytest.raises(RunPolicyRefusal):
                run_policies.check_rule(db, "t1", sid, RULE, enabled=True, extractors=[])
        finally:
            db.close()

    def test_for_a_system_not_created_yet(self, h):
        db = self._db(h)
        try:
            checked = run_policies.check_rule(db, "t1", None, RULE, enabled=True, extractors=[EXTRACTOR])
            assert checked["checks"] == [] and checked["rule"]["id"] == RULE["id"]
            with pytest.raises(RunPolicyRefusal):
                run_policies.check_rule(db, "t1", None, RULE, enabled=True)
        finally:
            db.close()

    def test_the_admin_api_refusal(self):
        refusal = run_policies.refusal_of(RunPolicyRefusal(422, "run_policy_invalid", "no", [("/x", "bad")]))
        assert isinstance(refusal, Refusal) and refusal.status_code == 422
        assert refusal.detail["code"] == "run_policy_invalid"
        assert refusal.detail["problems"] == [{"path": "/x", "problem": "bad"}]


class TestContinuityChecks:
    def test_skill_activation_required_needs_run_continuity_required(self):
        from app.services import run_continuity

        with pytest.raises(Refusal) as refused:
            run_continuity.check_skill_activation("required", "optional")
        assert refused.value.detail["code"] == "skill_activation_needs_run_continuity"
        run_continuity.check_skill_activation("required", "required")

    def test_run_continuity_is_a_level_and_follows_skill_activation(self):
        from app.services import run_continuity

        with pytest.raises(Refusal) as refused:
            run_continuity.check_run_continuity("sometimes", None)
        assert refused.value.detail["code"] == "run_continuity_invalid"
        with pytest.raises(Refusal) as refused:
            run_continuity.check_run_continuity("optional", "required")
        assert refused.value.detail["code"] == "run_continuity_needed_by_skill_activation"
        run_continuity.check_run_continuity("required", "required")
