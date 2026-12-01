# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Conditions and save-time checks on the run-policy admin API, over HTTP.

* A rule with a `condition` (on the rule or a matcher) is compiled by the
  core: a compile error is `422 run_policy_invalid` with the code on the
  problem, a compile warning a check; while the core cannot be reached such
  a rule is `503 condition_evaluator_unavailable` and a rule without one
  still saves.
* Every create, update, list and detail carries each rule's `checks`; a
  check is read again on every read (an extractor deleted after the save
  shows at once).
* A blocking check refuses an enabled `enforce` rule (`422
  run_policy_check_failed` with the checks); the same rule saves in `audit`,
  and disabling it is never refused.
* `POST .../run-policies/check` gives the same verdict and saves nothing;
  `GET .../run-policies/condition-schema` is the core's profile with the
  system's bound actions, their facts and schemas.
* The limits across rules: at most the published number of rules with an
  event condition.
* Reading an `active` system's rules raises the Inbox item of a blocked
  enforce rule.

Every test runs on SQLite and, with `BRUTOR_PG_TESTS=1`, on Postgres.
"""

from __future__ import annotations

from typing import Any, Dict, List

import pytest

from app.core.admin_user.permissions import Permission
from app.database.models.assurance_inbox import AssuranceInboxItem
from app.database.models.run_fact_extractor import RunFactExtractor
from app.database.models.run_policy import RunPolicy
from app.services import run_policy_conditions as conditions
from app.services.assurance_checks import core_client
from tests.test_lifecycle_gate_run_policies import REPORT, VERIFY, agent, bind_bureau, system
from tests.test_run_policy_routes import _url, h, published  # noqa: F401

EXTRACTOR = {"action": VERIFY, "phase": "response", "facts": [
    {"name": "verified", "path": "/structuredContent/verified", "type": "boolean"},
    {"name": "score", "path": "/structuredContent/score", "type": "number"}]}
RULE = {
    "id": "report-after-kyc", "kind": "requires", "applies_to": {"action": REPORT},
    "event": {"action": VERIFY, "phase": "response"}, "effect": "deny", "mode": "enforce",
    "message": "Verify the applicant first.",
}
SCHEMA = {
    "profile_version": 1, "functions": ["has", "size"], "charge_time_variables": ["event"],
    "profiles": [{"name": "run_policy_rule", "profile_version": 1, "variables": []},
                 {"name": "run_policy_event", "profile_version": 1, "variables": []}],
    "limits": {"max_event_condition_rules": 8, "max_rule_condition_cost_per_system": 6144,
               "max_expression_bytes": 4096},
}


def _ok(refs: Dict[str, List[str]] = None, warnings=(), errors=(), cost=5) -> Dict[str, Any]:
    refs = {"variables": [], "arg_paths": [], "event_input_paths": [], "event_facts": [], **(refs or {})}
    return {"ok": not errors, "errors": list(errors), "warnings": list(warnings), "references": refs,
            "profile": "run_policy_rule", "profile_version": 1, "cost": cost, "source_sha256": "0" * 64}


@pytest.fixture()
def core(monkeypatch):
    """The core's compile and schema routes, as the test sets them."""
    state = {"answer": lambda body: _ok(), "down": False, "calls": []}
    conditions.clear_cache()

    def compile_condition(tenant_id, body):
        state["calls"].append(body)
        if state["down"]:
            raise core_client.CoreUnavailable("down")
        return state["answer"](body)

    def condition_schema(tenant_id):
        if state["down"]:
            raise core_client.CoreUnavailable("down")
        return SCHEMA

    monkeypatch.setattr(core_client, "compile_condition", compile_condition)
    monkeypatch.setattr(core_client, "condition_schema", condition_schema)
    yield state
    conditions.clear_cache()


def _ready(h, *, stage="approved", grants=("*",)) -> str:
    sid = bind_bureau(h, system(h, stage=stage))
    agent(h, sid, *grants)
    r = h.client.post(_url(sid, "fact-extractors"), json=EXTRACTOR, headers=h.headers())
    assert r.status_code == 201, r.text
    return sid


def _post(h, sid, rule):
    return h.client.post(_url(sid, "run-policies"), json=rule, headers=h.headers())


def _codes(checks):
    return {(c["code"], c["reason"]) for c in checks}


class TestConditions:
    def test_a_condition_is_compiled_stored_and_shown(self, h, core, published):
        sid = _ready(h)
        rule = {**RULE, "condition": "has(action.args.applicant_id)",
                "event": {**RULE["event"], "condition": "event.facts.score > 600"}}
        core["answer"] = lambda body: _ok({"variables": ["event"], "event_facts": ["score"]}) \
            if body["matcher"] else _ok({"variables": ["action"], "arg_paths": ["/applicant_id"]})
        r = _post(h, sid, rule)
        assert r.status_code == 201, r.text
        body = r.json()
        assert body["condition"] == rule["condition"] and body["event"]["condition"] == "event.facts.score > 600"
        assert body["checks"] == [] or all(c["severity"] == "warning" for c in body["checks"])
        sent = {(c["profile"], (c["matcher"] or {}).get("role")) for c in core["calls"]}
        assert sent == {("run_policy_rule", None), ("run_policy_event", "requires")}
        event_call = next(c for c in core["calls"] if c["matcher"])
        assert {f["name"] for f in event_call["facts"]} == {"verified", "score"}
        rule_call = next(c for c in core["calls"] if not c["matcher"])
        assert rule_call["arg_schema"]["properties"] == {"applicant_id": {"type": "string"}}

    def test_a_compile_error_is_a_problem_with_its_code(self, h, core):
        sid = _ready(h)
        core["answer"] = lambda body: _ok(errors=[{"code": "condition_unknown_variable", "message": "no 'x'"}])
        r = _post(h, sid, {**RULE, "event": {**RULE["event"], "condition": "x > 1"}})
        assert r.status_code == 422, r.text
        detail = r.json()["detail"]
        assert detail["code"] == "run_policy_invalid"
        assert detail["problems"] == [{"path": "/event/condition", "problem": "no 'x'",
                                       "code": "condition_unknown_variable", "field": "event.condition"}]

    def test_a_compile_warning_is_a_check(self, h, core):
        sid = _ready(h)
        core["answer"] = lambda body: _ok({"variables": ["action"], "arg_paths": ["/amount"]}, warnings=[
            {"code": "condition_errors_when_absent", "message": "guard it with has()"}])
        r = _post(h, sid, {**RULE, "condition": "action.args.amount > 1"})
        assert r.status_code == 201, r.text
        [check] = [c for c in r.json()["checks"] if c["code"] == "condition_errors_when_absent"]
        assert check["severity"] == "warning" and check["field"] == "/condition"

    def test_a_grammar_error_never_reaches_the_core(self, h, core):
        sid = _ready(h)
        r = _post(h, sid, {**RULE, "condition": "  "})
        assert r.status_code == 422
        assert {"path": "/condition", "problem": "must be a condition of 1 to 4096 bytes"} in \
            r.json()["detail"]["problems"]
        assert core["calls"] == []

    def test_an_unreachable_core_refuses_a_condition_and_saves_a_rule_without_one(self, h, core):
        sid = _ready(h)
        core["down"] = True
        r = _post(h, sid, {**RULE, "condition": "has(action.args.applicant_id)"})
        assert r.status_code == 503, r.text
        assert r.json()["detail"]["code"] == "condition_evaluator_unavailable"
        s = h.Factory()
        try:
            assert s.query(RunPolicy).filter_by(group_id=sid).count() == 0
        finally:
            s.close()
        r = _post(h, sid, RULE)
        assert r.status_code == 201, r.text

    def test_disabling_a_conditioned_rule_needs_no_core(self, h, core):
        sid = _ready(h)
        rule = {**RULE, "condition": "has(action.args.applicant_id)"}
        assert _post(h, sid, rule).status_code == 201
        core["down"] = True
        conditions.clear_cache()  # no compile of it is kept
        url = _url(sid, "run-policies", rule["id"])
        assert h.client.put(url, json={**rule, "enabled": False}, headers=h.headers()).status_code == 200
        r = h.client.put(url, json={**rule, "enabled": True}, headers=h.headers())
        assert r.status_code == 503
        r = h.client.put(url, json={**rule, "condition": "true", "enabled": False}, headers=h.headers())
        assert r.status_code == 503  # a changed condition is compiled first

    def test_at_most_the_published_rules_carry_an_event_condition(self, h, core):
        sid = _ready(h)
        for i in range(8):
            r = _post(h, sid, {**RULE, "id": f"rule-{i}", "mode": "audit",
                               "event": {**RULE["event"], "condition": f"event.seq > {i}"}})
            assert r.status_code == 201, r.text
        r = _post(h, sid, {**RULE, "id": "rule-9", "event": {**RULE["event"], "condition": "event.seq > 9"}})
        assert r.status_code == 422
        assert [p["code"] for p in r.json()["detail"]["problems"]] == ["condition_rule_limit"]


class TestChecks:
    def test_an_enforce_rule_that_can_never_pass_is_refused_with_its_checks(self, h, core):
        sid = _ready(h)
        rule = {**RULE, "event": {"action": "mcp:ghost/lookup", "phase": "response"}}
        r = _post(h, sid, rule)
        assert r.status_code == 422, r.text
        detail = r.json()["detail"]
        assert detail["code"] == "run_policy_check_failed"
        assert ("unreachable_prerequisite", "action_not_bound") in _codes(detail["checks"])
        blocking = [c for c in detail["checks"] if c["severity"] == "blocking_in_enforce"]
        assert blocking and blocking[0]["docs_url"].endswith("#unreachable_prerequisite")
        r = _post(h, sid, {**rule, "mode": "audit"})
        assert r.status_code == 201
        assert ("unreachable_prerequisite", "action_not_bound") in _codes(r.json()["checks"])
        url = _url(sid, "run-policies", rule["id"])
        assert h.client.put(url, json={**rule, "enabled": False}, headers=h.headers()).status_code == 200
        assert h.client.put(url, json={**rule, "enabled": True}, headers=h.headers()).status_code == 422

    def test_list_and_detail_read_the_checks_again(self, h, core):
        sid = _ready(h)
        rule = {**RULE, "mode": "audit", "event": {**RULE["event"], "where": {"fact": "verified", "eq": True}}}
        r = _post(h, sid, rule)
        assert r.status_code == 201, r.text
        assert "unreachable_prerequisite" not in {c["code"] for c in r.json()["checks"]}
        h.seed(lambda s: s.query(RunFactExtractor).filter_by(group_id=sid).delete())
        listed = h.client.get(_url(sid, "run-policies"), headers=h.headers()).json()["policies"]
        assert ("unreachable_prerequisite", "facts_not_recorded") in _codes(listed[0]["checks"])
        one = h.client.get(_url(sid, "run-policies", rule["id"]), headers=h.headers()).json()
        assert ("unreachable_prerequisite", "facts_not_recorded") in _codes(one["checks"])

    def test_a_contradiction_names_the_other_rule(self, h, core):
        sid = _ready(h)
        assert _post(h, sid, RULE).status_code == 201
        forbid = {"id": "no-report-after-verify", "kind": "forbids_after", "applies_to": {"action": REPORT},
                  "event": {"action": VERIFY, "phase": "request"}, "effect": "deny", "mode": "enforce"}
        r = _post(h, sid, forbid)
        assert r.status_code == 422
        [c] = [c for c in r.json()["detail"]["checks"] if c["code"] == "contradiction"]
        assert c["related_policy_ids"] == ["report-after-kyc"] and c["reason"] == "forbids_requires"
        r = _post(h, sid, {**forbid, "mode": "audit"})
        assert r.status_code == 201
        assert ("possible_contradiction", "forbids_requires") in _codes(r.json()["checks"])

    def test_the_dry_run_gives_the_verdict_and_saves_nothing(self, h, core):
        sid = _ready(h)
        url = _url(sid, "run-policies", "check")
        bad = {**RULE, "event": {"action": "mcp:ghost/lookup", "phase": "response"}}
        r = h.client.post(url, json={"definition": bad}, headers=h.headers())
        assert r.status_code == 200, r.text
        assert r.json()["save"] == "run_policy_check_failed"
        assert ("unreachable_prerequisite", "action_not_bound") in _codes(r.json()["checks"])
        r = h.client.post(url, json={"definition": {**RULE, "effect": "allow"}}, headers=h.headers())
        assert r.json()["save"] == "run_policy_invalid" and r.json()["problems"]
        assert h.client.post(url, json={"definition": RULE}, headers=h.headers()).json()["save"] == "saved"
        assert h.client.get(_url(sid, "run-policies"), headers=h.headers()).json()["policies"] == []

    def test_the_dry_run_of_an_edit_is_not_compared_with_itself(self, h, core):
        sid = _ready(h)
        assert _post(h, sid, RULE).status_code == 201
        r = h.client.post(_url(sid, "run-policies", "check"), json={"definition": RULE}, headers=h.headers())
        assert "duplicate_rule" not in {c["code"] for c in r.json()["checks"]}
        assert r.json()["save"] == "saved"

    def test_references_are_what_the_cores_compile_answers(self, h, core, published):
        sid = _ready(h)
        rule = {**RULE, "condition": "has(action.args.applicant_id)",
                "event": {**RULE["event"], "condition": "event.facts.score > 600"}}
        core["answer"] = lambda body: _ok({"variables": ["event"], "event_facts": ["score"]}) \
            if body["matcher"] else _ok({"variables": ["action"], "arg_paths": ["/applicant_id"]})
        want = {
            "/condition": {"variables": ["action"], "arg_paths": ["/applicant_id"],
                           "event_input_paths": [], "event_facts": []},
            "/event/condition": {"variables": ["event"], "arg_paths": [],
                                 "event_input_paths": [], "event_facts": ["score"]},
        }
        r = h.client.post(_url(sid, "run-policies", "check"), json={"definition": rule}, headers=h.headers())
        assert r.status_code == 200, r.text
        assert r.json()["references"] == want
        created = _post(h, sid, rule)
        assert created.json()["references"] == want
        listed = h.client.get(_url(sid, "run-policies"), headers=h.headers()).json()["policies"]
        assert listed[0]["references"] == want
        one = h.client.get(_url(sid, "run-policies", rule["id"]), headers=h.headers()).json()
        assert one["references"] == want

    def test_a_rule_without_a_condition_reads_nothing(self, h, core):
        sid = _ready(h)
        r = h.client.post(_url(sid, "run-policies", "check"), json={"definition": RULE}, headers=h.headers())
        assert r.json()["references"] == {}
        assert _post(h, sid, RULE).json()["references"] == {}

    def test_references_ride_a_refused_dry_run_too(self, h, core):
        sid = _ready(h)
        rule = {**RULE, "condition": "action.args.x > 1"}
        core["answer"] = lambda body: {**_ok({"variables": ["action"], "arg_paths": ["/x"]}),
                                       "ok": False, "errors": [{"code": "condition_parse_error", "message": "m"}]}
        r = h.client.post(_url(sid, "run-policies", "check"), json={"definition": rule}, headers=h.headers())
        assert r.json()["save"] == "run_policy_invalid"
        assert r.json()["references"]["/condition"]["arg_paths"] == ["/x"]

    def test_a_condition_the_core_cannot_compile_on_a_read_has_null_references(self, h, core):
        sid = _ready(h)
        rule = {**RULE, "mode": "audit", "condition": "has(action.args.a)"}
        assert _post(h, sid, rule).status_code == 201
        conditions.clear_cache()
        core["down"] = True
        listed = h.client.get(_url(sid, "run-policies"), headers=h.headers()).json()["policies"]
        assert listed[0]["references"] == {"/condition": None}

    def test_the_condition_schema_is_the_cores_with_the_bound_actions(self, h, core):
        sid = _ready(h)
        r = h.client.get(_url(sid, "run-policies", "condition-schema"), headers=h.headers())
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["functions"] == SCHEMA["functions"] and body["limits"] == SCHEMA["limits"]
        verify = next(a for a in body["bound_actions"] if a["action"] == VERIFY)
        assert {f["name"] for f in verify["facts"]["response"]} == {"verified", "score"}
        assert verify["arg_schema"]["properties"] == {"applicant_id": {"type": "string"}}
        core["down"] = True
        conditions.clear_cache()
        r = h.client.get(_url(sid, "run-policies", "condition-schema"), headers=h.headers())
        assert r.status_code == 503 and r.json()["detail"]["code"] == "condition_evaluator_unavailable"

    def test_the_new_routes_need_run_policy_read(self, h, core):
        sid = _ready(h)
        none = h.limited_headers("t1", [Permission.RESOURCE_GROUP_READ], username="no-run-policy")
        reader = h.limited_headers("t1", [Permission.RUN_POLICY_READ], username="run-policy-reader")
        for method, path, body in (("post", "check", {"definition": RULE}), ("get", "condition-schema", None)):
            call = getattr(h.client, method)
            kwargs = {"json": body} if body is not None else {}
            assert call(_url(sid, "run-policies", path), headers=none, **kwargs).status_code == 403
            assert call(_url(sid, "run-policies", path), headers=reader, **kwargs).status_code == 200

    def test_reading_an_active_systems_rules_raises_the_inbox_item(self, h, core):
        sid = _ready(h, stage="active")
        rule = {**RULE, "mode": "audit", "event": {"action": "mcp:ghost/lookup", "phase": "response"}}
        assert _post(h, sid, rule).status_code == 201
        # Stored in enforce as if the prerequisite's server was removed after the save.
        h.seed(lambda s: s.query(RunPolicy).filter_by(group_id=sid).update({"mode": "enforce"}))
        h.client.get(_url(sid, "run-policies"), headers=h.headers())
        s = h.Factory()
        try:
            items = s.query(AssuranceInboxItem).filter_by(ai_system_id=sid, category="run_policy").all()
            assert [(i.severity, i.state != "resolved") for i in items] == [("critical", True)]
        finally:
            s.close()


def test_community_registers_no_session_path(h):
    """A Community gateway serves no end-user session surface: no provider
    is registered, so no session path exists."""
    from app.composition.hooks import HOOKS, RUN_POLICY_SESSION_PATHS
    from app.database.models.resource_group import ResourceGroup
    from app.services import run_policy_checks as checks

    if any(s.point == RUN_POLICY_SESSION_PATHS for s in HOOKS.specs()):
        pytest.skip("the Enterprise composition registers the Portal's provider")
    sid = system(h)
    s = h.Factory()
    try:
        assert checks.session_path_answers(s, s.get(ResourceGroup, sid)) == []
    finally:
        s.close()
