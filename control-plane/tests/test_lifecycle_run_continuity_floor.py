# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The lifecycle gate's run-continuity floor: `run_continuity_enforced`.

A system that protects something (its data scope enforces a rule) goes into
`active` only when its protected actions run with gateway run identity: its
run continuity at `active` is not optional (the production default sees to
that unless something is wrong), and no protected action of its subtree ran
in the last 7 days without a run handle or a verified delegation chain.

  * It is a floor: no tenant policy removes it, on every way into `active`.
  * A system without an enforced rule is not shown the requirement at all.
  * Only protected actions count, by the names the gateway judges them by:
    the MCP tool, `skill:<skill name>`, `a2a:<card name>`; refused and held
    steps did not run and do not count, nor do steps outside the window or
    the subtree, nor steps that carried a handle or a chain.
  * The refusal names the actions, most calls first, with the weaker proof
    each ran with.
"""

from __future__ import annotations

import os
import re
import uuid
from datetime import datetime, timedelta, timezone

import pytest

from app.database.models.agent_card import AgentCard
from app.database.models.agent_skill import AgentSkill
from app.database.models.ai_system_data_scope import AISystemDataScope
from app.database.models.proxy_log import ProxyLog
from app.database.models.resource_group import GroupType, ResourceGroup
from app.services import ai_system_lifecycle_gate as gate
from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database
from tests.core_repo import core_revision, core_source

PROMOTIONS = ("approved->active", "active->active", "deprecated->active")
#: The MCP server the protected tool is on; a rule names it.
SERVER = "mcp-loans"
RULES = [f"{SERVER}/get_credit_report", "skill:score", "a2a:fraud-screener", "model:lookup"]


@pytest.fixture(params=["sqlite", "postgres"])
def h(request):
    if request.param == "sqlite":
        harness = build_admin_harness([])
        yield harness
        harness.close()
        return
    if os.environ.get("BRUTOR_PG_TESTS") != "1":
        pytest.skip("needs Postgres; set BRUTOR_PG_TESTS=1 (and BRUTOR_PG_TEST_URL for a non-default server)")
    database = throwaway_pg_database("p4_p_gate")
    url = next(database)
    harness = build_admin_harness([], database_url=url)
    try:
        yield harness
    finally:
        harness.close()
        next(database, None)


def _seed(h, *, stage="approved", mode="enforce", rules=RULES, continuity="optional"):
    def fn(s):
        s.add(ResourceGroup(id="sys", tenant_id="t1", name="sys", hierarchy_level=0, inherit_resources=True,
                            is_active=True, is_system=False, group_type=GroupType.AI_SYSTEM, system_kind="agent",
                            lifecycle_stage=stage, run_continuity=continuity))
        s.add(ResourceGroup(id="team", tenant_id="t1", name="team", parent_group_id="sys", hierarchy_level=1,
                            inherit_resources=True, is_active=True, is_system=False, group_type=GroupType.TEAM))
        s.add(ResourceGroup(id="other", tenant_id="t1", name="other", hierarchy_level=0, inherit_resources=True,
                            is_active=True, is_system=False, group_type=GroupType.AI_SYSTEM, system_kind="agent"))
        s.add(AgentSkill(id="skill-1", tenant_id="t1", name="score", description="d", skill_md_content="# x",
                         skill_md_hash="h"))
        s.add(AgentCard(id="card-1", tenant_id="t1", name="fraud-screener", card_json={"name": "fraud-screener"}))
        s.flush()
        if rules is not None:
            s.add(AISystemDataScope(id="ds", tenant_id="t1", ai_system_id="sys", mode=mode,
                                    keys=[{"key": "customer", "source": "declared"}],
                                    rules=[{"tool": t, "argument": "id", "key": "customer"} for t in rules]))

    h.seed(fn)


def _step(h, *, kind="mcp", name="get_credit_report", continuity="minted", group="team", ago=timedelta(hours=1),
          subtype=None, server=SERVER):
    def fn(s):
        s.add(ProxyLog(
            id=str(uuid.uuid4()), tenant_id="t1", timestamp=datetime.now(timezone.utc) - ago, proxy_type=kind,
            proxy_subtype=subtype, http_method="POST", endpoint="/x", http_status_code=200, success=True,
            end_user_session_id="s", resource_group_id=group, trace_continuity=continuity,
            mcp_capability_name=name if kind in ("mcp", "virtual-mcp") else "hello",
            skill_id="skill-1" if kind == "skill" else None,
            server_id="card-1" if kind == "a2a" else (server if kind in ("mcp", "virtual-mcp") else None),
        ))

    h.seed(fn)


def _check(h, to_stage="active"):
    s = h.Factory()
    try:
        system = s.query(ResourceGroup).filter_by(id="sys").one()
        return gate._check_run_continuity(s, system, to_stage).requirement(gate.REQ_RUN_CONTINUITY)
    finally:
        s.close()


def _keys(h, transition, **kw):
    s = h.Factory()
    try:
        system = s.query(ResourceGroup).filter_by(id="sys").one()
        system.lifecycle_stage = transition.split("->")[0]
        from app.services import run_continuity

        enforce = run_continuity.has_enforce_rule(run_continuity.system_config(s, system))
        return gate.required_keys(system, transition.split("->")[1], frameworks={}, has_enforce_rule=enforce, **kw)
    finally:
        s.close()


class TestWhenItApplies:
    @pytest.mark.parametrize("transition", PROMOTIONS)
    def test_it_holds_every_way_into_active_whatever_the_tenant_says(self, h, transition):
        _seed(h)
        assert gate.REQ_RUN_CONTINUITY in _keys(h, transition)
        assert gate.REQ_RUN_CONTINUITY in _keys(h, transition, tenant_policy={transition: []})

    @pytest.mark.parametrize("mode, rules", [("audit", RULES), ("off", RULES), ("enforce", []), ("enforce", None)])
    def test_a_system_that_protects_nothing_is_not_shown_it(self, h, mode, rules):
        _seed(h, mode=mode, rules=rules)
        assert gate.REQ_RUN_CONTINUITY not in _keys(h, "approved->active")

    def test_not_out_of_production(self, h):
        _seed(h)
        assert gate.REQ_RUN_CONTINUITY not in _keys(h, "proposed->approved")
        assert gate.REQ_RUN_CONTINUITY not in _keys(h, "active->deprecated")

    def test_the_label_is_the_operators_sentence(self):
        assert gate.REQUIREMENT_LABELS[gate.REQ_RUN_CONTINUITY] == (
            "Protected actions run with gateway run identity: run continuity is enforced, "
            "and no protected action in the last 7 days ran without a run handle or a verified chain")
        assert gate.RUN_CONTINUITY_LOOKBACK_DAYS == 7


class TestWhatItFinds:
    def test_met_when_every_protected_action_carried_proof(self, h):
        _seed(h)
        _step(h, continuity="handle")
        _step(h, kind="skill", continuity="verified")
        _step(h, name="list_branches")  # not protected
        _step(h, name="model:lookup")  # a model rule protects nothing
        assert _check(h).satisfied is True

    def test_the_same_tool_on_another_server_is_not_a_protected_action(self, h):
        """A rule on one server's tool protects that server's tool only."""
        _seed(h)
        _step(h, server="mcp-other")
        _step(h, server="mcp-other", kind="virtual-mcp", continuity="client_asserted")
        assert _check(h).satisfied is True

    def test_a_step_naming_no_server_counts_as_protected(self, h):
        """Fail closed: an MCP row without its server cannot be matched to a
        server's rule, so it counts (the gateway refuses to judge such a name
        by the tool alone)."""
        _seed(h)
        _step(h, server=None)
        r = _check(h)
        assert r.satisfied is False
        assert [a["action"] for a in r.offending_actions] == ["get_credit_report"]

    def test_each_surface_is_named_as_the_gateway_names_it(self, h):
        _seed(h)
        for _ in range(3):
            _step(h)
        _step(h, kind="skill", continuity="client_asserted")
        _step(h, kind="a2a", continuity="sig_failed")
        _step(h, kind="virtual-mcp", continuity="client_asserted")
        r = _check(h)
        assert r.satisfied is False and r.unmet_reasons == [gate.UNMET_PROTECTED_WITHOUT_CONTINUITY]
        got = [(a["action"], a["calls"], a["continuity"]) for a in r.offending_actions]
        assert got == [(f"{SERVER}/get_credit_report", 4, "minted"), ("a2a:fraud-screener", 1, "minted"),
                       ("skill:score", 1, "asserted")]
        assert re.match(r"3 protected action\(s\) ran without a run handle or a verified chain in the last 7 days: "
                        r"mcp-loans/get_credit_report \(4 calls, last ", r.detail)

    def test_refused_held_old_and_foreign_steps_do_not_count(self, h):
        _seed(h)
        for subtype in gate.NOT_RUN_SUBTYPES:
            _step(h, subtype=subtype)
        _step(h, ago=timedelta(days=8))
        _step(h, group="other")
        _step(h, kind="run", name=None, subtype="run_open")
        assert _check(h).satisfied is True

    def test_optional_at_the_stage_moved_to_is_unmet(self, h):
        _seed(h)
        r = _check(h, to_stage="approved")
        assert r.satisfied is False and r.unmet_reasons == [gate.UNMET_CONTINUITY_OPTIONAL]

    def test_evaluate_lists_it_with_the_others(self, h):
        _seed(h)
        _step(h)
        s = h.Factory()
        try:
            system = s.query(ResourceGroup).filter_by(id="sys").one()
            decision = gate.evaluate(s, system, "active")
        finally:
            s.close()
        [req] = [r for r in decision.requirements if r.key == gate.REQ_RUN_CONTINUITY]
        assert req.satisfied is False and decision.allowed is False
        assert req.to_dict()["offending_actions"][0]["action"] == f"{SERVER}/get_credit_report"


def test_the_subtypes_of_a_step_that_did_not_run_are_the_gateways():
    source = core_source("services", "run_segments.rs").read_text(encoding="utf-8")
    block = re.search(r"pub const GATEWAY_REFUSAL_SUBTYPES: \[&str; \d+\] = \[(.*?)\];", source, re.S)
    assert block, f"GATEWAY_REFUSAL_SUBTYPES is gone from the gateway ({core_revision()})"
    names = re.findall(r"proxy_subtype::([A-Z_]+)", block.group(1))
    constants = core_source("constants.rs").read_text(encoding="utf-8")
    module = constants[constants.index("pub mod proxy_subtype {"):]
    values = dict(re.findall(r'pub const ([A-Z_]+): &str = "([^"]+)";', module[: module.index("\n}\n")]))
    assert tuple(values[n] for n in names) == gate.GATEWAY_REFUSAL_SUBTYPES
    assert {"approval_required", "engine_failure"} <= set(values.values())
