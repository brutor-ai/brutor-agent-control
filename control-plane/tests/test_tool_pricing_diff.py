# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Price changes in the contract diff.

A lowered or removed price lets more calls fit under the same cost ceiling,
and an item now charged only on success no longer counts its failed calls:
both are widenings an approver must read. A raised or newly declared price,
or an item charged on dispatch again, is a narrowing; a new `source` alone is
context. Every case both planes share (`diff_cases`) runs through the diff
of two stored MCP tables; skills, agent cards (through a dependency and an
`a2a_call` grant) and virtual servers run through `diff_closures`.
"""

from __future__ import annotations

import copy

import pytest

from app.services import ai_system_contract_service as contracts
from app.services.pricing import mcp_pricing, skill_pricing, task_pricing
from tests.tool_pricing_fixture import section


def _strip(entries):
    return [{k: e[k] for k in ("bucket", "kind", "field", "from", "to")} for e in entries]


@pytest.mark.parametrize("case", section("diff_cases"), ids=[c["name"] for c in section("diff_cases")])
def test_diff_case(case):
    assert _strip(contracts.diff_mcp_price_tables(case["before"], case["after"])) == case["expect"]


def test_detail_sentences_name_the_server_item_and_unit():
    before = {"currency": "USD", "tools": {"screen_entity": {"per_call": 0.4}}}
    cases = {
        "lowered": ({"currency": "USD", "tools": {"screen_entity": {"per_call": 0.3}}},
                    "Tool price lowered on Bureau: screen_entity $0.4 → $0.3 per call"),
        "raised": ({"currency": "USD", "tools": {"screen_entity": {"per_call": 0.5}}},
                   "Tool price raised on Bureau: screen_entity $0.4 → $0.5 per call"),
        "removed": (None, "Tool price removed on Bureau: screen_entity (was $0.4 per call)"),
        "on success": ({"currency": "USD", "tools": {"screen_entity": {"per_call": 0.4, "charge_on": "success"}}},
                       "screen_entity on Bureau is now charged only on success"),
    }
    for name, (after, detail) in cases.items():
        [entry] = contracts.diff_mcp_price_tables(before, after, "Bureau")
        assert entry["detail"] == detail, name
    [added] = contracts.diff_mcp_price_tables(None, before, "Bureau")
    assert added["detail"] == "Tool price declared on Bureau: screen_entity $0.4 per call"
    [source] = contracts.diff_mcp_price_tables({**before, "source": "A"}, {**before, "source": "B"}, "Bureau")
    assert source["detail"] == "Price source changed on Bureau"
    [read] = contracts.diff_mcp_price_tables(
        {"currency": "USD", "resources": {"default_per_read": 0.01}},
        {"currency": "USD", "resources": {"default_per_read": 0.02}}, "Bureau")
    assert read["detail"] == "Tool price raised on Bureau: any other resource $0.01 → $0.02 per read"


# -- through diff_closures -------------------------------------------------

def _closure(**composition_and_top):
    closure = {"schema_version": 4, "composition": {}}
    for key, value in composition_and_top.items():
        if key in ("mcp_servers", "skills"):
            closure["composition"][key] = value
        else:
            closure[key] = value
    return closure


def _diff(before, after):
    return contracts.diff_closures(before, after)


def _server(table, cfg="cfg-1"):
    entry = {"id": cfg, "name": "Bureau", "mcp_server_id": "srv-1"}
    form = mcp_pricing.closure_form(table)
    if form is not None:
        entry["tool_pricing"] = form
    return entry


def test_a_lowered_server_price_is_a_widening_that_needs_approval():
    before = _closure(mcp_servers=[_server({"currency": "USD", "default_per_call": 0.1})])
    after = _closure(mcp_servers=[_server({"currency": "USD", "default_per_call": 0.05})])
    diff = _diff(before, after)
    assert diff["has_widened_permissions"]
    [entry] = diff["widened"]
    assert entry["kind"] == "tool_price_lowered"
    assert entry["section"] == "mcp_servers"
    assert entry["path"] == "mcp_servers.cfg-1.tool_pricing"
    assert entry["field"] == "tool_pricing.tools.default"
    assert (entry["from"], entry["to"]) == ("0.1", "0.05")
    assert entry["detail"] == "Tool price lowered on Bureau: any other tool $0.1 → $0.05 per call"


def test_a_raised_price_narrows_and_needs_no_approval():
    before = _closure(mcp_servers=[_server({"currency": "USD", "default_per_call": 0.1})])
    after = _closure(mcp_servers=[_server({"currency": "USD", "default_per_call": 0.2})])
    diff = _diff(before, after)
    assert not diff["has_widened_permissions"]
    assert [e["kind"] for e in diff["narrowed"]] == ["tool_price_raised"]


def test_binding_a_new_server_is_the_composition_finding_not_a_price_one():
    before = _closure(mcp_servers=[])
    after = _closure(mcp_servers=[_server({"currency": "USD", "default_per_call": 0.1})])
    diff = _diff(before, after)
    assert [e["kind"] for e in diff["widened"]] == ["resource_added"]


def test_a_virtual_servers_backing_price_is_diffed():
    def entry(price):
        return {"id": "cfg-v", "name": "Virtual", "virtual_server_id": "vs-1", "backing_tool_pricing": {
            "srv-1": mcp_pricing.closure_form(
                {"currency": "USD", "tools": {"screen_entity": {"per_call": price}}}, only_tools=["screen_entity"]),
        }}
    diff = _diff(_closure(mcp_servers=[entry(0.4)]), _closure(mcp_servers=[entry(0.2)]))
    [e] = diff["widened"]
    assert e["kind"] == "tool_price_lowered"
    assert e["path"] == "mcp_servers.cfg-v.backing_tool_pricing.srv-1"
    assert e["field"] == "tool_pricing.tools.screen_entity"


def _skill(table):
    entry = {"id": "skill-1", "name": "sanctions"}
    form = skill_pricing.closure_form(table)
    if form is not None:
        entry["pricing"] = form
    return entry


@pytest.mark.parametrize("before, after, bucket, kind, frm, to", [
    (0.15, 0.1, "widened", "tool_price_lowered", "0.15", "0.1"),
    (0.15, 0.2, "narrowed", "tool_price_raised", "0.15", "0.2"),
    (0.15, None, "widened", "tool_price_removed", "0.15", None),
    (None, 0.15, "narrowed", "tool_price_added", None, "0.15"),
])
def test_a_skill_price_change(before, after, bucket, kind, frm, to):
    def table(p):
        return None if p is None else {"currency": "USD", "per_invocation": p}
    diff = _diff(_closure(skills=[_skill(table(before))]), _closure(skills=[_skill(table(after))]))
    [entry] = diff[bucket]
    assert (entry["kind"], entry["field"], entry["from"], entry["to"], entry["section"]) == (
        kind, "pricing.per_invocation", frm, to, "skills")


def test_a_skill_charged_only_on_success_is_a_widening():
    diff = _diff(
        _closure(skills=[_skill({"currency": "USD", "per_invocation": 0.15})]),
        _closure(skills=[_skill({"currency": "USD", "per_invocation": 0.15, "charge_on": "success"})]),
    )
    [entry] = diff["widened"]
    assert (entry["kind"], entry["field"]) == ("tool_charge_on_success", "pricing.per_invocation.charge_on")


CARD = {"currency": "USD", "default_per_task": 0.5, "skills": {"fraud_screen": {"per_task": 1.2}}}


def _dependency(table):
    edge = {"role": "external", "agent_card_id": "card-1", "depends_on_system_id": None}
    form = task_pricing.closure_form(table)
    if form is not None:
        edge["task_pricing"] = form
    return edge


def test_a_card_skill_price_lowered_through_a_dependency():
    after = copy.deepcopy(CARD)
    after["skills"]["fraud_screen"]["per_task"] = 1.0
    diff = _diff(_closure(dependencies=[_dependency(CARD)]), _closure(dependencies=[_dependency(after)]))
    lowered = [e for e in diff["widened"] if e["kind"] == "tool_price_lowered"]
    [entry] = lowered
    assert (entry["field"], entry["from"], entry["to"], entry["section"]) == (
        "task_pricing.skills.fraud_screen", "1.2", "1", "agent_cards")


def test_a_card_default_removed_through_an_a2a_grant():
    def grant(table):
        g = {"id": "g1", "agent_id": "a", "action_type": "a2a_call", "target": "card-1", "effect": "allow"}
        form = task_pricing.closure_form(table)
        if form is not None:
            g["task_pricing"] = form
        return g
    after = {"currency": "USD", "skills": {"fraud_screen": {"per_task": 1.2}}}
    diff = _diff(_closure(agent_grants=[grant(CARD)]), _closure(agent_grants=[grant(after)]))
    price = [e for e in diff["widened"] if e["kind"].startswith("tool_price")]
    [entry] = price
    assert (entry["kind"], entry["field"], entry["from"], entry["to"]) == (
        "tool_price_removed", "task_pricing.default", "0.5", None)


def test_identical_closures_have_no_price_entry():
    closure = _closure(
        mcp_servers=[_server({"currency": "USD", "default_per_call": 0.1})],
        skills=[_skill({"currency": "USD", "per_invocation": 0.15})],
        dependencies=[_dependency(CARD)],
    )
    diff = _diff(closure, copy.deepcopy(closure))
    assert diff["widened"] == diff["narrowed"] == diff["changed"] == []
