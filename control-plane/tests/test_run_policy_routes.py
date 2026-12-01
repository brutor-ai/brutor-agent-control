# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The run policy, fact extractor and run history admin API, over HTTP.

* A run policy is created in `audit` unless the request says otherwise,
  answers `applies_within_seconds: 30`, is refused with every problem and its
  path (`422 run_policy_invalid`), alone for a kind not judged yet
  (`run_policy_invalid`), `409 run_policy_exists` for a second policy
  of the same id, and its id never changes (`PUT` with another id is 422).
  `version` moves only when what the policy decides changed.
* Every write keeps the actions the policies name, the patterns' times kept
  while they stay named, and tells the core (`run_policy` invalidation).
* A rule may read only facts an extractor of the system declares; an
  extractor only of an MCP tool, a skill or an A2A agent.
* The list carries each policy's non-pass verdicts of the last seven days.
* The test route reads a pasted result or a recorded call as the core does,
  never showing a sensitive value, and refuses a recorded call whose response
  was not kept whole.
* A run's events read in pages by `seq` (an open run by its root), masked;
  its decisions in `(seq, policy_id)` order.
* Reads need `run_policy:read`, writes `run_policy:manage`; another tenant's
  system, or a group that is not an AI System, is 404.

Every test runs on SQLite and, with `BRUTOR_PG_TESTS=1`, on Postgres.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest

from app.api.v1.endpoints.admin.ai_system_run_policies import create_ai_system_run_policies_router
from app.api.v1.endpoints.admin.ai_system_runs import create_ai_system_runs_router
from app.core.admin_user.permissions import Permission
from app.core.logging_system import BrutorLogger
from app.database.models.admin import TenantAdminAuditLog
from app.database.models.ai_system_run import AISystemRun
from app.database.models.proxy_log import ProxyLog
from app.database.models.resource_group import GroupType, ResourceGroup
from app.database.models.run_event_fact import RunEventFact
from app.database.models.run_policy_decision import RunPolicyDecision
from app.database.models.run_policy_named_action import RunPolicyNamedAction
from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database

VERIFY = "mcp:brutor-demo-credit-bureau/bureau_verify_identity"
REPORT = "mcp:brutor-demo-credit-bureau/bureau_get_report"
EXTRACTOR = {
    "action": VERIFY,
    "phase": "response",
    "facts": [
        {"name": "verified", "path": "/structuredContent/verified", "type": "boolean"},
        {"name": "applicant_id", "path": "/structuredContent/applicant_id", "type": "string", "sensitive": True},
        {"name": "checked_at", "path": "/structuredContent/checked_at", "type": "timestamp"},
    ],
}
RULE = {
    "id": "credit-report-after-kyc",
    "kind": "requires",
    "applies_to": {"action": REPORT},
    "event": {"action": VERIFY, "phase": "response", "provenance": ["gateway_observed"],
              "where": {"fact": "verified", "eq": True}},
    "correlate": {"event_fact": "applicant_id", "action_arg": "/applicant_id"},
    "within": "PT30M",
    "invalidated_by": {"action": VERIFY, "phase": "response", "where": {"fact": "verified", "eq": False},
                       "correlate": {"event_fact": "applicant_id", "action_arg": "/applicant_id"}},
    "effect": "deny",
    "message": "Verify the applicant's identity in this run before requesting a credit report.",
}
FORBID = {
    "id": "no-export-after-report",
    "kind": "forbids_after",
    "applies_to": {"action": "mcp:crm/export_*"},
    "event": {"action": REPORT, "phase": "response"},
    "within": "PT24H",
    "effect": "deny",
    "mode": "enforce",
}
HEX = "ab" * 32


@pytest.fixture(scope="module", params=["sqlite", "postgres"])
def h(request):
    if request.param == "postgres":
        gen = throwaway_pg_database("run_policy_routes")
        url = next(gen)
        if url is None:
            pytest.skip("needs Postgres; set BRUTOR_PG_TESTS=1")
    else:
        gen, url = None, None
    log = BrutorLogger("test-run-policy-routes")
    harness = build_admin_harness(
        [create_ai_system_run_policies_router(log), create_ai_system_runs_router(log)],
        logger_name="test-run-policy-routes", database_url=url,
    )
    harness.counter = 0
    yield harness
    harness.close()
    if gen is not None:
        for _ in gen:
            pass


@pytest.fixture()
def published(monkeypatch):
    sent = []

    async def record(_redis, resource_type, tenant_id, resource_id, action="update"):
        sent.append((resource_type, tenant_id, resource_id, action))
        return True

    monkeypatch.setattr("app.services.cache_invalidation.publish_invalidation", record)
    return sent


def _system(h, tenant="t1", group_type=GroupType.AI_SYSTEM) -> str:
    h.counter += 1
    sid = f"sys-{h.counter}-{tenant}"
    h.seed(lambda s: s.add(ResourceGroup(
        id=sid, tenant_id=tenant, name=sid, description=sid, hierarchy_level=0, inherit_resources=True,
        is_active=True, is_system=False, group_type=group_type,
    )))
    return sid


def _url(sid, *rest):
    return "/".join([f"/v1/admin/ai-systems/{sid}", *rest])


def _with_extractor(h, sid):
    r = h.client.post(_url(sid, "fact-extractors"), json=EXTRACTOR, headers=h.headers())
    assert r.status_code == 201, r.text
    return r.json()


def _named(h, sid):
    s = h.Factory()
    try:
        return {r.pattern: r.named_at for r in s.query(RunPolicyNamedAction).filter_by(group_id=sid).all()}
    finally:
        s.close()


def _trail(h, action):
    s = h.Factory()
    try:
        return [r for r in s.query(TenantAdminAuditLog).all() if r.action == action]
    finally:
        s.close()


class TestRunPolicies:
    def test_create_defaults_to_audit_and_names_its_actions(self, h, published):
        sid = _system(h)
        _with_extractor(h, sid)
        r = h.client.post(_url(sid, "run-policies"), json=RULE, headers=h.headers())
        assert r.status_code == 201, r.text
        body = r.json()
        assert (body["id"], body["kind"], body["mode"], body["effect"], body["version"], body["enabled"]) == (
            "credit-report-after-kyc", "requires", "audit", "deny", 1, True)
        assert body["applies_within_seconds"] == 30
        assert body["correlate"] == RULE["correlate"] and body["within"] == "PT30M"
        assert body["hits_7d"] == {"deny": 0, "approval_required": 0, "warn": 0, "audit": 0}
        assert set(_named(h, sid)) == {REPORT, VERIFY}
        assert ("run_policy", "t1", sid, "create") in published
        assert any(row.resource_id == f"{sid}/credit-report-after-kyc" for row in _trail(h, "run_policy_create"))

    def test_every_problem_is_reported_with_its_path(self, h):
        sid = _system(h)
        bad = {**RULE, "id": "X", "effect": "allow", "event": {**RULE["event"], "colour": "red"}, "within": "PT25H"}
        r = h.client.post(_url(sid, "run-policies"), json=bad, headers=h.headers())
        assert r.status_code == 422, r.text
        detail = r.json()["detail"]
        assert detail["code"] == "run_policy_invalid"
        paths = [p["path"] for p in detail["problems"]]
        assert paths == sorted(paths)
        assert {"/id", "/effect", "/event/colour", "/within", "/event/where/fact"} <= set(paths)
        assert _named(h, sid) == {}
        # A top-level member the rule does not have is refused by the request model.
        assert h.client.post(_url(sid, "run-policies"), json={**FORBID, "colour": "red"},
                             headers=h.headers()).status_code == 422

    def test_every_kind_is_judged_so_none_is_refused_as_unavailable(self, h):
        sid = _system(h)
        r = h.client.post(_url(sid, "run-policies"), json={**FORBID, "kind": "consumes"}, headers=h.headers())
        assert r.status_code == 422
        detail = r.json()["detail"]
        assert detail["code"] == "run_policy_invalid"
        assert {"path": "/kind", "problem": "this kind is not available yet"} not in detail["problems"]
        assert {"path": "/outcome", "problem": "required"} in detail["problems"]

    def test_an_id_is_unique_per_system(self, h):
        sid = _system(h)
        assert h.client.post(_url(sid, "run-policies"), json=FORBID, headers=h.headers()).status_code == 201
        r = h.client.post(_url(sid, "run-policies"), json=FORBID, headers=h.headers())
        assert r.status_code == 409 and r.json()["detail"]["code"] == "run_policy_exists"
        other = _system(h)
        assert h.client.post(_url(other, "run-policies"), json=FORBID, headers=h.headers()).status_code == 201

    def test_put_replaces_and_moves_the_version_only_on_a_change(self, h, published):
        sid = _system(h)
        h.client.post(_url(sid, "run-policies"), json=FORBID, headers=h.headers())
        same = h.client.put(_url(sid, "run-policies", FORBID["id"]), json=FORBID, headers=h.headers())
        assert same.status_code == 200 and same.json()["version"] == 1
        relaxed = h.client.put(_url(sid, "run-policies", FORBID["id"]), json={**FORBID, "mode": "audit"},
                               headers=h.headers())
        assert relaxed.json()["version"] == 2 and relaxed.json()["mode"] == "audit"
        disabled = h.client.put(_url(sid, "run-policies", FORBID["id"]),
                                json={**FORBID, "mode": "audit", "enabled": False}, headers=h.headers())
        assert disabled.json()["version"] == 3 and disabled.json()["enabled"] is False
        assert ("run_policy", "t1", sid, "update") in published
        # A disabled policy still names its actions.
        assert set(_named(h, sid)) == {"mcp:crm/export_*", REPORT}

    def test_the_id_never_changes(self, h):
        sid = _system(h)
        h.client.post(_url(sid, "run-policies"), json=FORBID, headers=h.headers())
        r = h.client.put(_url(sid, "run-policies", FORBID["id"]), json={**FORBID, "id": "another-id"},
                         headers=h.headers())
        assert r.status_code == 422
        assert {"path": "/id", "problem": "must equal the policy id in the path"} in r.json()["detail"]["problems"]
        missing = h.client.put(_url(sid, "run-policies", "nobody-here"), json={**FORBID, "id": "nobody-here"},
                               headers=h.headers())
        assert missing.status_code == 404

    def test_named_actions_follow_the_policies_and_keep_their_time(self, h):
        sid = _system(h)
        h.client.post(_url(sid, "run-policies"), json=FORBID, headers=h.headers())
        first = _named(h, sid)
        h.client.post(_url(sid, "run-policies"),
                      json={**FORBID, "id": "no-import-after-report", "applies_to": {"action": "mcp:crm/import_*"}},
                      headers=h.headers())
        second = _named(h, sid)
        assert second[REPORT] == first[REPORT] and second["mcp:crm/export_*"] == first["mcp:crm/export_*"]
        assert "mcp:crm/import_*" in second
        assert h.client.delete(_url(sid, "run-policies", FORBID["id"]), headers=h.headers()).status_code == 204
        third = _named(h, sid)
        assert "mcp:crm/export_*" not in third and third[REPORT] == first[REPORT]
        h.client.delete(_url(sid, "run-policies", "no-import-after-report"), headers=h.headers())
        assert _named(h, sid) == {}

    def test_the_list_counts_seven_days_of_verdicts(self, h):
        sid = _system(h)
        h.client.post(_url(sid, "run-policies"), json=FORBID, headers=h.headers())
        now = datetime.now(timezone.utc)

        def decide(s):
            rows = [("deny", "enforce", 1), ("deny", "enforce", 2), ("warn", "enforce", 3),
                    ("approval_required", "enforce", 4), ("deny", "audit", 5), ("pass", "audit", 6),
                    ("pass", "enforce", 7)]
            for verdict, mode, seq in rows:
                s.add(RunPolicyDecision(tenant_id="t1", root_task_id="run-a", seq=seq, proxy_log_id=f"l{seq}",
                                        ai_system_id=sid, policy_id=FORBID["id"], policy_version=1,
                                        kind="forbids_after", verdict=verdict, mode=mode, relied_on_seqs=[],
                                        decided_at=now - timedelta(hours=seq)))
            s.add(RunPolicyDecision(tenant_id="t1", root_task_id="run-old", seq=1, proxy_log_id="old",
                                    ai_system_id=sid, policy_id=FORBID["id"], policy_version=1,
                                    kind="forbids_after", verdict="deny", mode="enforce", relied_on_seqs=[],
                                    decided_at=now - timedelta(days=8)))

        h.seed(decide)
        listing = h.client.get(_url(sid, "run-policies"), headers=h.headers()).json()
        (policy,) = listing["policies"]
        assert policy["hits_7d"] == {"deny": 2, "approval_required": 1, "warn": 1, "audit": 1}
        assert [n["pattern"] for n in listing["named_actions"]] == [REPORT, "mcp:crm/export_*"]
        assert listing["max_policies"] == 50

    def test_the_fifty_first_policy_is_refused(self, h):
        sid = _system(h)
        for i in range(50):
            body = {**FORBID, "id": f"policy-{i:03d}"}
            assert h.client.post(_url(sid, "run-policies"), json=body, headers=h.headers()).status_code == 201
        r = h.client.post(_url(sid, "run-policies"), json={**FORBID, "id": "policy-050"}, headers=h.headers())
        assert r.status_code == 422
        assert {"path": "", "problem": "an AI System has at most 50 run policies"} in r.json()["detail"]["problems"]
        # Replacing one of the fifty is not a fifty-first.
        r = h.client.put(_url(sid, "run-policies", "policy-000"), json={**FORBID, "id": "policy-000", "mode": "audit"},
                         headers=h.headers())
        assert r.status_code == 200, r.text

    def test_another_tenants_system_or_a_plain_group_is_not_found(self, h):
        theirs = _system(h, tenant="t2")
        plain = _system(h, group_type=GroupType.CUSTOM)
        for sid in (theirs, plain):
            assert h.client.get(_url(sid, "run-policies"), headers=h.headers()).status_code == 404
            assert h.client.post(_url(sid, "run-policies"), json=FORBID, headers=h.headers()).status_code == 404

    def test_reading_needs_read_and_writing_needs_manage(self, h):
        sid = _system(h)
        reader = h.limited_headers("t1", [Permission.RUN_POLICY_READ])
        assert h.client.get(_url(sid, "run-policies"), headers=reader).status_code == 200
        assert h.client.get(_url(sid, "fact-extractors"), headers=reader).status_code == 200
        assert h.client.post(_url(sid, "run-policies"), json=FORBID, headers=reader).status_code == 403
        assert h.client.post(_url(sid, "fact-extractors"), json=EXTRACTOR, headers=reader).status_code == 403
        nobody = h.limited_headers("t1", [Permission.RESOURCE_GROUP_READ])
        assert h.client.get(_url(sid, "run-policies"), headers=nobody).status_code == 403
        manager = h.limited_headers("t1", [Permission.RUN_POLICY_READ, Permission.RUN_POLICY_MANAGE])
        assert h.client.post(_url(sid, "run-policies"), json=FORBID, headers=manager).status_code == 201


class TestFactExtractors:
    def test_lifecycle(self, h, published):
        sid = _system(h)
        created = _with_extractor(h, sid)
        assert created["id"].startswith("rfx_") and created["version"] == 1
        assert created["applies_within_seconds"] == 30
        again = h.client.post(_url(sid, "fact-extractors"), json=EXTRACTOR, headers=h.headers())
        assert again.status_code == 409 and again.json()["detail"]["code"] == "fact_extractor_exists"
        changed = {**EXTRACTOR, "facts": EXTRACTOR["facts"][:1]}
        put = h.client.put(_url(sid, "fact-extractors", created["id"]), json=changed, headers=h.headers())
        assert put.status_code == 200 and put.json()["version"] == 2
        assert h.client.get(_url(sid, "fact-extractors", created["id"]), headers=h.headers()).json()["facts"] == [
            {"name": "verified", "path": "/structuredContent/verified", "type": "boolean", "sensitive": False}]
        assert h.client.delete(_url(sid, "fact-extractors", created["id"]), headers=h.headers()).status_code == 204
        assert h.client.get(_url(sid, "fact-extractors", created["id"]), headers=h.headers()).status_code == 404
        assert [p[3] for p in published if p[2] == sid] == ["create", "update", "delete"]
        assert _trail(h, "fact_extractor_delete")

    def test_a_host_tool_is_a_fact_source_only_where_its_family_is_registered(self, h, monkeypatch):
        """`host:` is shared vocabulary: the Community Edition refuses it as not
        an action; where the runtime hooks register `host_reported` with its
        prefix, a host tool's extractor is accepted."""
        import app.composition.hooks as hooks

        sid = _system(h)
        host = {**EXTRACTOR, "action": "host:verify_identity",
                "facts": [{"name": "verified", "path": "/verified", "type": "boolean"}]}
        monkeypatch.setattr(hooks, "run_policy_action_prefixes", lambda: {})
        r = h.client.post(_url(sid, "fact-extractors"), json=host, headers=h.headers())
        assert r.status_code == 422 and r.json()["detail"]["code"] == "fact_extractor_invalid", r.text
        monkeypatch.setattr(hooks, "run_policy_action_prefixes", lambda: {"host_reported": "host:"})
        r = h.client.post(_url(sid, "fact-extractors"), json=host, headers=h.headers())
        assert r.status_code == 201, r.text
        r = h.client.post(_url(sid, "fact-extractors"), json={**host, "action": "system:lookup"},
                          headers=h.headers())
        assert r.status_code == 422 and r.json()["detail"]["code"] == "fact_source_unsupported"

    def test_only_a_fact_source_family(self, h):
        sid = _system(h)
        r = h.client.post(_url(sid, "fact-extractors"), json={**EXTRACTOR, "action": "system:lookup"},
                          headers=h.headers())
        assert r.status_code == 422 and r.json()["detail"]["code"] == "fact_source_unsupported"
        bad_fact = {**EXTRACTOR["facts"][0], "colour": 1}
        r = h.client.post(_url(sid, "fact-extractors"), json={**EXTRACTOR, "phase": "request", "facts": [bad_fact]},
                          headers=h.headers())
        assert r.status_code == 422 and r.json()["detail"]["code"] == "fact_extractor_invalid"
        assert {p["path"] for p in r.json()["detail"]["problems"]} == {"/phase", "/facts/0/colour"}

    def test_a_rule_reads_only_declared_facts(self, h):
        sid = _system(h)
        r = h.client.post(_url(sid, "run-policies"), json=RULE, headers=h.headers())
        assert r.status_code == 422
        assert {"path": "/event/where/fact",
                "problem": "no fact extractor of this AI System declares this fact for this action and phase"} in (
            r.json()["detail"]["problems"])
        _with_extractor(h, sid)
        assert h.client.post(_url(sid, "run-policies"), json=RULE, headers=h.headers()).status_code == 201

    def test_a_pasted_result_reads_as_the_core_reads_it(self, h):
        sid = _system(h)
        result = {"jsonrpc": "2.0", "id": 1, "result": {"structuredContent": {
            "verified": True, "applicant_id": "APP-A-1001", "checked_at": "2026-12-01T11:50:00Z"}}}
        r = h.client.post(_url(sid, "fact-extractors", "test"),
                          json={"extractor": EXTRACTOR, "result": result, "trusted": True}, headers=h.headers())
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["facts"] == {"verified": True, "applicant_id": "(sensitive)", "checked_at": {"t": 1796125800000}}
        assert body["facts_state"] == "extracted" and body["absent"] == [] and body["source_trusted"] is True
        assert "APP-A-1001" not in r.text

    def test_an_untrusted_source_reads_nothing(self, h):
        sid = _system(h)
        result = {"jsonrpc": "2.0", "id": 1, "result": {"structuredContent": {"verified": True}}}
        r = h.client.post(_url(sid, "fact-extractors", "test"), json={"extractor": EXTRACTOR, "result": result},
                          headers=h.headers())
        assert r.json()["facts_state"] == "untrusted" and r.json()["source_trusted"] is False

    def test_absent_facts_say_why(self, h):
        sid = _system(h)
        result = {"jsonrpc": "2.0", "id": 1, "result": {"structuredContent": {"verified": "yes"}}}
        r = h.client.post(_url(sid, "fact-extractors", "test"),
                          json={"extractor": EXTRACTOR, "result": result, "trusted": True}, headers=h.headers())
        assert r.json()["facts"] is None
        assert r.json()["absent"] == [{"name": "verified", "why": "mistyped"}, {"name": "applicant_id", "why": "missing"},
                                      {"name": "checked_at", "why": "missing"}]
        text = h.client.post(_url(sid, "fact-extractors", "test"),
                             json={"extractor": EXTRACTOR, "result": "not json", "trusted": True}, headers=h.headers())
        assert text.json()["facts_state"] == "unparseable"

    def test_a_recorded_call_of_the_system(self, h):
        sid = _system(h)
        other = _system(h)
        whole = json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"structuredContent": {"verified": True}}})

        def calls(s):
            s.add(ProxyLog(id="pl-whole", tenant_id="t1", proxy_type="mcp", end_user_session_id="", http_method="POST", endpoint="/mcp",
                           success=True, resource_group_id=sid, response_body_preview=whole))
            s.add(ProxyLog(id="pl-cut", tenant_id="t1", proxy_type="mcp", end_user_session_id="", http_method="POST", endpoint="/mcp",
                           success=True, resource_group_id=sid, response_body_preview=whole[:20]))
            s.add(ProxyLog(id="pl-other", tenant_id="t1", proxy_type="mcp", end_user_session_id="", http_method="POST", endpoint="/mcp",
                           success=True, resource_group_id=other, response_body_preview=whole))

        h.seed(calls)
        ok = h.client.post(_url(sid, "fact-extractors", "test"),
                           json={"extractor": EXTRACTOR, "proxy_log_id": "pl-whole", "trusted": True},
                           headers=h.headers())
        assert ok.status_code == 200, ok.text and ok.json()["facts"] == {"verified": True}
        cut = h.client.post(_url(sid, "fact-extractors", "test"),
                            json={"extractor": EXTRACTOR, "proxy_log_id": "pl-cut"}, headers=h.headers())
        assert cut.status_code == 422 and cut.json()["detail"]["code"] == "recorded_result_incomplete"
        theirs = h.client.post(_url(sid, "fact-extractors", "test"),
                               json={"extractor": EXTRACTOR, "proxy_log_id": "pl-other"}, headers=h.headers())
        assert theirs.status_code == 404
        both = h.client.post(_url(sid, "fact-extractors", "test"),
                             json={"extractor": EXTRACTOR, "proxy_log_id": "pl-whole", "result": {}},
                             headers=h.headers())
        assert both.status_code == 422

    def test_testing_needs_only_read(self, h):
        sid = _system(h)
        reader = h.limited_headers("t1", [Permission.RUN_POLICY_READ])
        r = h.client.post(_url(sid, "fact-extractors", "test"), json={"extractor": EXTRACTOR, "result": {}},
                          headers=reader)
        assert r.status_code == 200, r.text


class TestRunHistory:
    def _events(self, h, sid, root, n, duration_ms=12):
        now = datetime.now(timezone.utc)

        def rows(s):
            for seq in range(1, n + 1):
                facts = {"verified": True, "applicant_id": {"h": HEX}} if seq % 2 else None
                s.add(RunEventFact(
                    tenant_id="t1", root_task_id=root, seq=seq, proxy_log_id=f"{root}-l{seq}",
                    decided_at=now, durability="sync" if seq == 1 else "async", ai_system_id=sid,
                    action=VERIFY if seq % 2 else REPORT, decision="allowed" if seq != 4 else "refused",
                    phase="error" if seq == 5 else "response" if seq % 2 else "request",
                    provenance="gateway_observed", occurred_at=now,
                    inputs={"/applicant_id": {"h": HEX}} if seq % 2 == 0 else None, facts=facts,
                    facts_state="extracted" if facts else "none",
                    inputs_hmac_kid="kr-0123456789ab" if seq % 2 == 0 else None,
                    facts_hmac_kid="kr-0123456789ab" if facts else None,
                    final_reason="a2a_pending_timeout" if seq == 5 else None,
                ))
            s.add(ProxyLog(id=f"{root}-l1", tenant_id="t1", proxy_type="mcp", end_user_session_id="", http_method="POST", endpoint="/mcp",
                           success=True, http_status_code=200, duration_ms=duration_ms, resource_group_id=sid))
            s.add(RunPolicyDecision(tenant_id="t1", root_task_id=root, seq=4, proxy_log_id=f"{root}-l4",
                                    ai_system_id=sid, policy_id="credit-report-after-kyc", policy_version=2,
                                    kind="requires", verdict="deny", mode="enforce", reason="invalidated",
                                    relied_on_seqs=[1, 3], decided_at=now))
            s.add(RunPolicyDecision(tenant_id="t1", root_task_id=root, seq=4, proxy_log_id=f"{root}-l4",
                                    ai_system_id=sid, policy_id="a-first", policy_version=1, kind="at_most",
                                    verdict="pass", mode="audit", relied_on_seqs=[], decided_at=now))

        h.seed(rows)

    def test_an_open_run_reads_by_its_root_page_by_page(self, h):
        sid = _system(h)
        root = f"root-open-{sid}"
        self._events(h, sid, root, 7)
        first = h.client.get(f"/v1/admin/runs/{root}/events?limit=3", headers=h.headers())
        assert first.status_code == 200, first.text
        body = first.json()
        assert body["run_id"] is None and body["root_task_id"] == root
        assert [e["seq"] for e in body["events"]] == [1, 2, 3] and body["next_after_seq"] == 3
        assert body["history"]["events"] == 7 and body["history"]["max_events"] == 100_000
        assert body["history"]["total_bytes"] > 0 and body["history"]["level"] == 0
        one = body["events"][0]
        assert one["facts"] == {"verified": True, "applicant_id": "(sensitive)"} and HEX not in first.text
        assert (one["durability"], one["status_code"], one["duration_ms"], one["source_trusted"]) == ("sync", 200, 12, True)
        assert body["events"][1]["inputs"] == {"/applicant_id": "(sensitive)"}
        assert body["events"][1]["source_trusted"] is None
        assert [e["final_reason"] for e in body["events"]] == [None, None, None]
        # pending is explicit and authoritative: an allowed event still at its request phase (the delegate
        # placeholder before its `complete`); a response, a refusal and a timed-out error are not pending
        assert [e["pending"] for e in body["events"]] == [False, True, False]
        rest = h.client.get(f"/v1/admin/runs/{root}/events?after_seq=3&limit=4", headers=h.headers()).json()
        assert [(e["seq"], e["decision"], e["phase"], e["pending"]) for e in rest["events"]] == [
            (4, "refused", "request", False), (5, "allowed", "error", False),
            (6, "allowed", "request", True), (7, "allowed", "response", False)]
        last = h.client.get(f"/v1/admin/runs/{root}/events?after_seq=6&limit=3", headers=h.headers()).json()
        assert [e["seq"] for e in last["events"]] == [7] and last["next_after_seq"] is None
        assert last["history"]["total_bytes"] is None
        timed_out = h.client.get(f"/v1/admin/runs/{root}/events?after_seq=4&limit=1", headers=h.headers()).json()
        assert (timed_out["events"][0]["phase"], timed_out["events"][0]["final_reason"]) == ("error", "a2a_pending_timeout")

    def test_a_step_s_fractional_duration_reads_as_the_gateway_recorded_it(self, h):
        """The audit row's duration is a float of milliseconds (the gateway writes 7.889...);
        the event carries it as it is, never a 500 for a number with a fraction."""
        sid = _system(h)
        root = f"root-frac-{sid}"
        self._events(h, sid, root, 1, duration_ms=7.889291999999999)
        r = h.client.get(f"/v1/admin/runs/{root}/events", headers=h.headers())
        assert r.status_code == 200, r.text
        assert r.json()["events"][0]["duration_ms"] == 7.889291999999999

    def test_a_model_event_at_request_phase_is_never_pending(self, h):
        from app.services import run_history as rh
        assert rh.event_pending("allowed", "request", "mcp:tools/call:x") is True
        assert rh.event_pending("allowed", "request", "model:openai:gpt") is False
        assert rh.event_pending("held", "request", "a2a:send") is False
        assert rh.event_pending("allowed", "response", "a2a:send") is False

    def test_a_finalized_run_carries_its_ledger_state(self, h):
        sid = _system(h)
        root = f"root-done-{sid}"
        self._events(h, sid, root, 2)
        h.seed(lambda s: s.add(AISystemRun(
            id=f"run-{sid}", tenant_id="t1", root_task_id=root, ai_system_id=sid, started_at=datetime.now(timezone.utc),
            terminal_state="completed", finalized_by="sweeper", run_history_events=80_000, run_history_level=80,
            run_history_incomplete=True, run_policy_denial_count=1,
        )))
        body = h.client.get(f"/v1/admin/runs/run-{sid}/events", headers=h.headers()).json()
        assert body["run_id"] == f"run-{sid}"
        assert body["history"] | {"total_bytes": None} == {
            "events": 80_000, "total_bytes": None, "level": 80, "incomplete": True, "max_events": 100_000}

    def test_policy_decisions_in_seq_then_policy_order(self, h):
        sid = _system(h)
        root = f"root-dec-{sid}"
        self._events(h, sid, root, 4)
        body = h.client.get(f"/v1/admin/runs/{root}/policy-decisions", headers=h.headers()).json()
        assert [d["policy_id"] for d in body["decisions"]] == ["a-first", "credit-report-after-kyc"]
        deny = body["decisions"][1]
        assert (deny["verdict"], deny["reason"], deny["relied_on_seqs"], deny["policy_version"]) == (
            "deny", "invalidated", [1, 3], 2)

    def test_an_unknown_or_foreign_run_is_not_found(self, h):
        sid = _system(h)
        root = f"root-t1-{sid}"
        self._events(h, sid, root, 1)
        assert h.client.get("/v1/admin/runs/no-such-run/events", headers=h.headers()).status_code == 404
        assert h.client.get(f"/v1/admin/runs/{root}/events", headers=h.headers("t2")).status_code == 404
        assert h.client.get(f"/v1/admin/runs/{root}/policy-decisions", headers=h.headers("t2")).status_code == 404

    def test_reading_a_run_needs_group_read(self, h):
        sid = _system(h)
        root = f"root-perm-{sid}"
        self._events(h, sid, root, 1)
        reader = h.limited_headers("t1", [Permission.RESOURCE_GROUP_READ])
        assert h.client.get(f"/v1/admin/runs/{root}/events", headers=reader).status_code == 200
        nobody = h.limited_headers("t1", [Permission.RUN_POLICY_READ])
        assert h.client.get(f"/v1/admin/runs/{root}/events", headers=nobody).status_code == 403

    def test_the_page_size_is_bounded(self, h):
        sid = _system(h)
        assert h.client.get(f"/v1/admin/runs/x-{sid}/events?limit=501", headers=h.headers()).status_code == 422
