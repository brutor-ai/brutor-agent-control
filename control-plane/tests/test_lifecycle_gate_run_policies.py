# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The lifecycle gate's `run_policies_enforceable` requirement, and the Inbox
items of an `active` system's enforce run policies that can never pass.

* Every way into `active` requires that no enabled `enforce` run policy has
  a check that blocks it at `active`; a tenant gate policy that omits the
  requirement does not remove it.
* An `enforce` rule whose prerequisite the system cannot call refuses
  approved -> active and names the rule; in `audit`, or disabled, it passes.
* A prerequisite only API keys reach is a warning while the identity policy
  admits keys (in development) and refuses the move into `active`, where
  the production floor closes the key path; a gate exception that lowers the
  floor to bound keys keeps the path, and the move passes.
* A certain contradiction (a `requires` and a `forbids_after` that make an
  action impossible) refuses it.
* An `active` system: the hourly sweep raises one critical Inbox item per
  rule and check after a grant is deleted, and resolves it once the grant
  is back.

Every test runs on SQLite and, with `BRUTOR_PG_TESTS=1`, on Postgres.
"""

from __future__ import annotations

import os
from itertools import count

import pytest

from app.api.v1.endpoints.admin.ai_system_contracts import create_ai_system_contracts_router
from app.core.logging_system import BrutorLogger
from app.database.models.agent_identity import AgentGrant, AgentIdentity, ResourceGroupAgentMember
from app.database.models.assurance_inbox import AssuranceInboxItem
from app.database.models.llm_model import LLModel  # noqa: F401 — mapper registration
from app.database.models.mcp_server import MCPServer
from app.database.models.resource_group import GroupType, ResourceGroup, resource_group_server_configs
from app.database.models.run_policy import RunPolicy
from app.database.models.server_config import ServerConfig
from app.services import ai_system_lifecycle_gate as gate
from app.services import run_policy_check_findings as findings
from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database

T1 = "t1"
BUREAU = "brutor-demo-credit-bureau"
VERIFY = f"mcp:{BUREAU}/bureau_verify_identity"
REPORT = f"mcp:{BUREAU}/bureau_get_report"
_n = count(1)


def _id(prefix: str) -> str:
    return f"{prefix}-{next(_n)}"


@pytest.fixture(params=["sqlite", "postgres"])
def h(request):
    log = BrutorLogger("test-gate-run-policies")
    if request.param == "sqlite":
        harness = build_admin_harness([create_ai_system_contracts_router(log)], logger_name="test-gate-run-policies")
        yield harness
        harness.close()
        return
    if os.environ.get("BRUTOR_PG_TESTS") != "1":
        pytest.skip("needs Postgres; set BRUTOR_PG_TESTS=1")
    database = throwaway_pg_database("pde_p12c_gate")
    url = next(database)
    harness = build_admin_harness([create_ai_system_contracts_router(log)], logger_name="test-gate-run-policies",
                                  database_url=url)
    try:
        yield harness
    finally:
        harness.close()
        next(database, None)


# -- seeding (shared with the route tests) ---------------------------------------


def system(h, *, stage="approved") -> str:
    sid = _id("sys")
    h.seed(lambda s: s.add(ResourceGroup(
        id=sid, tenant_id=T1, name=sid, hierarchy_level=0, inherit_resources=True, is_active=True,
        is_system=False, group_type=GroupType.AI_SYSTEM, system_kind="agent", lifecycle_stage=stage)))
    return sid


def bind_bureau(h, sid, *tools: str) -> str:
    """The credit bureau's MCP server bound to the system, with these tools
    discovered (the server is created once per tenant)."""
    tools = tools or ("bureau_verify_identity", "bureau_get_report")

    def fn(s):
        server = s.query(MCPServer).filter_by(tenant_id=T1, name=BUREAU).first()
        if server is None:
            server = MCPServer(id=_id("srv"), tenant_id=T1, name=BUREAU, base_url="http://bureau.test", enabled=True,
                               trusted_fact_source=True,
                               capabilities={"tools": [{"name": t, "inputSchema": {
                                   "type": "object", "properties": {"applicant_id": {"type": "string"}}}}
                                   for t in tools]})
            s.add(server)
            s.flush()
        cfg = _id("cfg")
        s.add(ServerConfig(id=cfg, tenant_id=T1, mcp_server_id=server.id, name=cfg, enabled=True))
        s.flush()
        s.execute(resource_group_server_configs.insert().values(id=_id("b"), resource_group_id=sid,
                                                                server_config_id=cfg))
    h.seed(fn)
    return sid


def _on_bureau(s, tool: str) -> str:
    """The grant target of the bureau's `tool` (`*`: every tool of every
    server): an `mcp_tool` grant names its server."""
    if tool == "*":
        return "*/*"
    server = s.query(MCPServer).filter_by(tenant_id=T1, name=BUREAU).one()
    return f"{server.id}/{tool}"


def agent(h, sid, *targets: str, default_deny: bool = True) -> str:
    """An agent member of the system granted these MCP tools of the bureau."""
    aid = _id("agent")

    def fn(s):
        s.add(AgentIdentity(id=aid, tenant_id=T1, name=aid, enabled=True, status="active",
                            default_deny=default_deny, enforcement_mode="enforce"))
        s.add(ResourceGroupAgentMember(tenant_id=T1, agent_id=aid, group_id=sid, role="component"))
        s.flush()
        for t in targets:
            s.add(AgentGrant(id=_id("grant"), tenant_id=T1, agent_id=aid, action_type="mcp_tool",
                             target=_on_bureau(s, t), effect="allow", enabled=True))
    h.seed(fn)
    return aid


def stored_rule(h, sid, rid, kind, definition, *, mode="enforce", effect="deny", enabled=True) -> None:
    """A rule stored as if saved (the gate judges what is stored)."""
    h.seed(lambda s: s.add(RunPolicy(tenant_id=T1, group_id=sid, id=rid, kind=kind, definition=definition,
                                     effect=effect, mode=mode, version=1, enabled=enabled)))


REQUIRES_KYC = {"applies_to": {"action": REPORT}, "event": {"action": VERIFY, "phase": "response"},
                "message": "Verify the applicant first."}


def _evaluate(h, sid, to_stage="active", tenant_policy=None):
    s = h.Factory()
    try:
        row = s.query(ResourceGroup).filter(ResourceGroup.id == sid).one()
        decision = gate.evaluate(s, row, to_stage, tenant_policy=tenant_policy)
        s.commit()
        return decision
    finally:
        s.close()


def _requirement(decision):
    found = [r for r in decision.requirements if r.key == gate.REQ_RUN_POLICIES_ENFORCEABLE]
    assert len(found) == 1, [r.key for r in decision.requirements]
    return found[0]


def _set(h, sid, **values):
    def fn(s):
        row = s.get(ResourceGroup, sid)
        for k, v in values.items():
            setattr(row, k, v)
    h.seed(fn)


# -- placement ---------------------------------------------------------------------


class TestPlacement:
    def test_the_requirement_is_a_floor_on_every_way_into_active(self, h):
        assert gate.REQ_RUN_POLICIES_ENFORCEABLE == "run_policies_enforceable"
        assert gate.REQUIREMENT_LABELS[gate.REQ_RUN_POLICIES_ENFORCEABLE].startswith(
            "No enforce run policy is blocked by a check")
        for transition in gate.IDENTITY_FLOOR_TRANSITIONS:
            assert gate.REQ_RUN_POLICIES_ENFORCEABLE in gate.DEFAULT_REQUIREMENTS[transition]
        assert gate.validate_tenant_policy({"approved->active": [gate.REQ_RUN_POLICIES_ENFORCEABLE]}) == []

    def test_a_tenant_policy_that_omits_it_does_not_remove_it(self, h):
        sid = bind_bureau(h, system(h))
        agent(h, sid, "*")
        stored_rule(h, sid, "unbound", "requires",
                    {"applies_to": {"action": REPORT}, "event": {"action": "mcp:ghost/lookup", "phase": "response"}})
        decision = _evaluate(h, sid, tenant_policy={"approved->active": []})
        assert not _requirement(decision).satisfied and not decision.allowed

    def test_other_transitions_do_not_carry_it(self, h):
        sid = system(h, stage="proposed")
        decision = _evaluate(h, sid, to_stage="approved")
        assert gate.REQ_RUN_POLICIES_ENFORCEABLE not in [r.key for r in decision.requirements]


# -- the requirement -----------------------------------------------------------------


class TestRequirement:
    def test_an_enforce_rule_with_an_unbound_prerequisite_refuses_and_is_named(self, h):
        sid = bind_bureau(h, system(h))
        agent(h, sid, "*")
        stored_rule(h, sid, "unbound", "requires",
                    {"applies_to": {"action": REPORT}, "event": {"action": "mcp:ghost/lookup", "phase": "response"}})
        req = _requirement(_evaluate(h, sid))
        assert not req.satisfied
        assert req.offending_policies == [{"policy_id": "unbound", "code": "unreachable_prerequisite",
                                           "reason": "action_not_bound", "message": req.offending_policies[0]["message"]}]
        assert req.offending_total == 1 and "unbound" in req.detail
        data = req.to_dict()
        assert data["offending_policies"][0]["policy_id"] == "unbound"

    @pytest.mark.parametrize("change", [{"mode": "audit"}, {"enabled": False}])
    def test_the_same_rule_in_audit_or_disabled_passes(self, h, change):
        sid = bind_bureau(h, system(h))
        agent(h, sid, "*")
        stored_rule(h, sid, "unbound", "requires",
                    {"applies_to": {"action": REPORT}, "event": {"action": "mcp:ghost/lookup", "phase": "response"}},
                    **change)
        assert _requirement(_evaluate(h, sid)).satisfied

    def test_a_key_only_prerequisite_is_a_warning_in_development_and_refuses_active(self, h):
        from app.services import run_policy_checks as checks

        sid = bind_bureau(h, system(h))
        agent(h, sid, "bureau_get_report")  # never granted the verification
        stored_rule(h, sid, "report-after-kyc", "requires", REQUIRES_KYC)
        s = h.Factory()
        try:
            row = s.get(ResourceGroup, sid)
            found = checks.checks_by_policy(s, row, s.query(RunPolicy).filter_by(group_id=sid).all(),
                                            stage="proposed")["report-after-kyc"]
        finally:
            s.close()
        assert ("prerequisite_not_granted", "no_agent_grant", "warning") in {
            (c["code"], c["reason"], c["severity"]) for c in found}
        req = _requirement(_evaluate(h, sid))
        assert not req.satisfied
        assert [(o["code"], o["reason"]) for o in req.offending_policies] == [
            ("unreachable_prerequisite", "no_common_caller")]

    def test_one_agent_granted_both_passes(self, h):
        sid = bind_bureau(h, system(h))
        agent(h, sid, "bureau_get_report", "bureau_verify_identity")
        stored_rule(h, sid, "report-after-kyc", "requires", REQUIRES_KYC)
        assert _requirement(_evaluate(h, sid)).satisfied

    def test_a_gate_exception_keeps_the_key_path(self, h):
        from datetime import datetime, timedelta, timezone

        from app.database.models.ai_system_gate_exception import AISystemGateException

        sid = bind_bureau(h, system(h))
        agent(h, sid, "bureau_get_report")
        stored_rule(h, sid, "report-after-kyc", "requires", REQUIRES_KYC)
        now = datetime.now(timezone.utc)
        h.seed(lambda s: s.add(AISystemGateException(
            id=f"gex-{sid}", tenant_id=T1, ai_system_id=sid, requirement="workload_identity_enforced",
            granted_level="bound_key", justification="A partner network without workload identity yet",
            granted_by="admin", granted_at=now, expires_at=now + timedelta(days=30))))
        assert _requirement(_evaluate(h, sid)).satisfied

    def test_a_certain_contradiction_refuses_and_names_both_rules(self, h):
        sid = bind_bureau(h, system(h))
        agent(h, sid, "*")
        stored_rule(h, sid, "report-after-kyc", "requires", REQUIRES_KYC)
        stored_rule(h, sid, "no-report-after-verify", "forbids_after",
                    {"applies_to": {"action": REPORT}, "event": {"action": VERIFY, "phase": "request"}})
        req = _requirement(_evaluate(h, sid))
        assert not req.satisfied
        assert sorted((o["policy_id"], o["code"]) for o in req.offending_policies) == [
            ("no-report-after-verify", "contradiction"), ("report-after-kyc", "contradiction")]

    def test_a_possible_contradiction_does_not_block(self, h):
        sid = bind_bureau(h, system(h))
        agent(h, sid, "*")
        stored_rule(h, sid, "report-after-kyc", "requires", REQUIRES_KYC)
        stored_rule(h, sid, "no-report-after-verify", "forbids_after",
                    {"applies_to": {"action": REPORT}, "event": {"action": VERIFY, "phase": "request"},
                     "correlate": {"event_input": "/applicant_id", "action_arg": "/applicant_id"}})
        assert _requirement(_evaluate(h, sid)).satisfied

    def test_no_enforce_rule_is_satisfied_without_reading_anything(self, h):
        sid = system(h)
        assert _requirement(_evaluate(h, sid)).satisfied


# -- the Inbox item and the hourly sweep ----------------------------------------------


def _items(h, sid):
    s = h.Factory()
    try:
        return [(i.fingerprint, i.state, i.severity, i.title)
                for i in s.query(AssuranceInboxItem).filter_by(ai_system_id=sid, category="run_policy")]
    finally:
        s.close()


def _sweep(h):
    s = h.Factory()
    try:
        return findings.sweep(s)
    finally:
        s.close()


class TestInbox:
    def test_a_grant_deleted_raises_the_item_and_its_return_resolves_it(self, h):
        sid = bind_bureau(h, system(h, stage="active"))
        aid = agent(h, sid, "bureau_get_report", "bureau_verify_identity")
        stored_rule(h, sid, "report-after-kyc", "requires", REQUIRES_KYC)
        _sweep(h)
        assert _items(h, sid) == []

        h.seed(lambda s: s.query(AgentGrant).filter_by(
            agent_id=aid, target=_on_bureau(s, "bureau_verify_identity")).delete())
        _sweep(h)
        [(fp, state, severity, title)] = _items(h, sid)
        assert fp == findings.fingerprint(sid, "report-after-kyc", "unreachable_prerequisite")
        assert state != "resolved" and severity == "critical"
        assert title.startswith("Run policy 'report-after-kyc' is in enforce but can never pass: ")
        _sweep(h)
        assert len(_items(h, sid)) == 1  # deduplicated

        h.seed(lambda s: s.add(AgentGrant(id=_id("grant"), tenant_id=T1, agent_id=aid, action_type="mcp_tool",
                                          target=_on_bureau(s, "bureau_verify_identity"), effect="allow",
                                          enabled=True)))
        _sweep(h)
        [(_, state, _, _)] = _items(h, sid)
        assert state == "resolved"

    def test_a_system_that_leaves_active_has_its_items_resolved(self, h):
        sid = bind_bureau(h, system(h, stage="active"))
        agent(h, sid, "*")
        stored_rule(h, sid, "unbound", "requires",
                    {"applies_to": {"action": REPORT}, "event": {"action": "mcp:ghost/lookup", "phase": "response"}})
        _sweep(h)
        [(_, state, _, _)] = _items(h, sid)
        assert state != "resolved"
        _set(h, sid, lifecycle_stage="deprecated")
        _sweep(h)
        assert [state for _, state, _, _ in _items(h, sid)] == ["resolved"]

    def test_the_gate_on_an_active_system_raises_the_item(self, h):
        sid = bind_bureau(h, system(h, stage="active"))
        agent(h, sid, "*")
        stored_rule(h, sid, "unbound", "requires",
                    {"applies_to": {"action": REPORT}, "event": {"action": "mcp:ghost/lookup", "phase": "response"}})
        assert not _requirement(_evaluate(h, sid, to_stage="active")).satisfied
        assert len(_items(h, sid)) == 1

    def test_the_sweep_runs_once_an_hour(self, h, monkeypatch):
        calls = []
        monkeypatch.setattr(findings, "sweep", lambda db: calls.append(1) or {"raised": 0, "resolved": 0})
        monkeypatch.setattr(findings, "_last_sweep", None)
        monkeypatch.setattr("app.database.SessionLocal", h.Factory)
        findings.run_once()
        findings.run_once()
        findings.run_once(force=True)
        assert len(calls) == 2
