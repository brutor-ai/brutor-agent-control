# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Declared prices are contract terms.

Lowering a price lets more calls fit under the same cost ceiling, so a price
change moves the contract hash of every AI System it governs: bound directly,
by inheritance, through a virtual server (whose calls are priced by the
backing server), through a skill, and through an agent card the system
delegates to (an external dependency or an `a2a_call` grant). A system bound
to nothing priced keeps its canonical JSON: the price keys are absent, not
null, so adding prices to a server nobody uses moves no hash.
"""

from __future__ import annotations

import pytest

from app.database.models.agent_card import AgentCard
from app.database.models.agent_skill import AgentSkill, resource_group_agent_skills
from app.database.models.ai_system_contract import hash_closure
from app.database.models.ai_system_dependency import AISystemDependency
from app.database.models.mcp_server import MCPServer
from app.database.models.resource_group import resource_group_server_configs
from app.database.models.server_config import ServerConfig
from app.database.models.virtual_server import VirtualServer
from app.services.ai_system_closure import resolve_closure
from tests.test_ai_system_contract_services import _agent_with_grants, make_system, open_db

TABLE = {"currency": "USD", "default_per_call": 0.1, "tools": {"screen_entity": {"per_call": 0.4}},
         "source": "Order form A"}


@pytest.fixture()
def db():
    yield from open_db(extra_tables=("virtual_servers", "oauth_app_clients", "skill_sources"))


def _server(db, sid="srv-1", table=None):
    db.add(MCPServer(id=sid, tenant_id="t1", name=sid, base_url="http://mcp.invalid", tool_pricing=table))
    db.flush()


def _bind_config(db, group_id, cfg_id, **target):
    db.add(ServerConfig(id=cfg_id, tenant_id="t1", name=cfg_id, **target))
    db.flush()
    db.execute(resource_group_server_configs.insert().values(
        resource_group_id=group_id, server_config_id=cfg_id))
    db.flush()


def _hash(db, system):
    db.expire_all()
    return hash_closure(resolve_closure(db, system))


def _reprice(db, model, row_id, column, value):
    row = db.get(model, row_id)
    setattr(row, column, value)
    db.flush()


def _servers(db, system):
    return resolve_closure(db, system)["composition"]["mcp_servers"]


class TestDirectBinding:
    def test_the_bound_server_carries_its_table_in_micros(self, db):
        sys = make_system(db)
        _server(db, table=TABLE)
        _bind_config(db, "sys", "cfg-1", mcp_server_id="srv-1")
        [entry] = _servers(db, sys)
        assert entry["tool_pricing"] == {
            "default_per_call_micros": 100000,
            "tools": {"screen_entity": 400000},
            "resources": None,
            "prompts": None,
            "source": "Order form A",
        }

    @pytest.mark.parametrize("new", [
        {**TABLE, "tools": {"screen_entity": {"per_call": 0.3}}},          # lowered
        {**TABLE, "default_per_call": 0.2},                               # default raised
        {**TABLE, "source": "Order form B"},                              # source
        {**TABLE, "tools": {"screen_entity": {"per_call": 0.4, "charge_on": "success"}}},
        None,                                                             # removed
    ])
    def test_every_price_change_moves_the_hash(self, db, new):
        sys = make_system(db)
        _server(db, table=TABLE)
        _bind_config(db, "sys", "cfg-1", mcp_server_id="srv-1")
        before = _hash(db, sys)
        _reprice(db, MCPServer, "srv-1", "tool_pricing", new)
        assert _hash(db, sys) != before

    def test_an_inherited_binding_moves_the_child_too(self, db):
        make_system(db, "parent")
        child = make_system(db, "child", parent="parent")
        _server(db, table=TABLE)
        _bind_config(db, "parent", "cfg-1", mcp_server_id="srv-1")
        before = _hash(db, child)
        _reprice(db, MCPServer, "srv-1", "tool_pricing", {**TABLE, "default_per_call": 0.05})
        assert _hash(db, child) != before

    def test_an_unpriced_server_keeps_the_canonical_json(self, db):
        sys = make_system(db)
        _server(db, table=None)
        _bind_config(db, "sys", "cfg-1", mcp_server_id="srv-1")
        [entry] = _servers(db, sys)
        assert "tool_pricing" not in entry and "backing_tool_pricing" not in entry

    def test_pricing_a_server_no_system_uses_moves_nothing(self, db):
        sys = make_system(db)
        _server(db, "srv-bound", table=None)
        _server(db, "srv-other", table=None)
        _bind_config(db, "sys", "cfg-1", mcp_server_id="srv-bound")
        before = _hash(db, sys)
        _reprice(db, MCPServer, "srv-other", "tool_pricing", TABLE)
        assert _hash(db, sys) == before


class TestVirtualServer:
    def _virtual(self, db, tools=("screen_entity",)):
        db.add(VirtualServer(
            id="vs-1", tenant_id="t1", name="vs", owner="admin",
            capabilities={"tools": [{"server_id": "srv-1", "capability_name": t} for t in tools],
                          "resources": [], "prompts": []},
        ))
        db.flush()

    def test_the_backing_servers_prices_follow_the_virtual_binding(self, db):
        sys = make_system(db)
        _server(db, table=TABLE)
        self._virtual(db, tools=("screen_entity", "lookup"))
        _bind_config(db, "sys", "cfg-v", virtual_server_id="vs-1")
        [entry] = _servers(db, sys)
        form = entry["backing_tool_pricing"]["srv-1"]
        # Each mapped tool resolved (an unlisted one by the default); no
        # default bucket left, since the virtual server reaches only these.
        assert form["tools"] == {"lookup": 100000, "screen_entity": 400000}
        assert form["default_per_call_micros"] is None

    def test_a_price_change_behind_a_virtual_server_moves_the_hash(self, db):
        sys = make_system(db)
        _server(db, table=TABLE)
        self._virtual(db)
        _bind_config(db, "sys", "cfg-v", virtual_server_id="vs-1")
        before = _hash(db, sys)
        _reprice(db, MCPServer, "srv-1", "tool_pricing", {**TABLE, "tools": {"screen_entity": {"per_call": 0.1}}})
        assert _hash(db, sys) != before

    def test_charging_a_mapped_tool_only_on_success_moves_the_hash(self, db):
        sys = make_system(db)
        _server(db, table=TABLE)
        self._virtual(db)
        _bind_config(db, "sys", "cfg-v", virtual_server_id="vs-1")
        before = _hash(db, sys)
        _reprice(db, MCPServer, "srv-1", "tool_pricing",
                 {**TABLE, "tools": {"screen_entity": {"per_call": 0.4, "charge_on": "success"}}})
        assert _hash(db, sys) != before
        [entry] = _servers(db, sys)
        assert entry["backing_tool_pricing"]["srv-1"]["charge_on_success"] == {"tools": ["screen_entity"]}

    def test_an_unpriced_backing_server_adds_nothing(self, db):
        sys = make_system(db)
        _server(db, table=None)
        self._virtual(db)
        _bind_config(db, "sys", "cfg-v", virtual_server_id="vs-1")
        [entry] = _servers(db, sys)
        assert "backing_tool_pricing" not in entry


class TestSkill:
    def _skill(self, db, pricing):
        db.add(AgentSkill(id="skill-1", tenant_id="t1", name="sanctions", description="d",
                          version="1.0.0", skill_md_content="# s", skill_md_hash="h", pricing=pricing))
        db.flush()
        db.execute(resource_group_agent_skills.insert().values(
            resource_group_id="sys", agent_skill_id="skill-1"))
        db.flush()

    def test_a_priced_skill_carries_its_price_and_moves_the_hash(self, db):
        sys = make_system(db)
        self._skill(db, {"currency": "USD", "per_invocation": 0.15, "source": "Sanctions API"})
        [entry] = resolve_closure(db, sys)["composition"]["skills"]
        assert entry["pricing"] == {"per_invocation_micros": 150000, "source": "Sanctions API"}
        before = _hash(db, sys)
        _reprice(db, AgentSkill, "skill-1", "pricing", {"currency": "USD", "per_invocation": 0.1})
        assert _hash(db, sys) != before

    def test_an_unpriced_skill_has_no_pricing_key(self, db):
        sys = make_system(db)
        self._skill(db, None)
        [entry] = resolve_closure(db, sys)["composition"]["skills"]
        assert "pricing" not in entry


class TestAgentCard:
    CARD_TABLE = {"currency": "USD", "default_per_task": 0.5, "skills": {"fraud_screen": {"per_task": 1.2}}}

    def _card(self, db, pricing):
        db.add(AgentCard(id="card-1", tenant_id="t1", name="Partner", version="1.0.0",
                         card_json={"name": "p", "skills": [{"id": "fraud_screen"}]}, task_pricing=pricing))
        db.flush()

    def test_an_external_dependency_carries_its_cards_task_price(self, db):
        sys = make_system(db)
        self._card(db, self.CARD_TABLE)
        db.add(AISystemDependency(
            id="dep-1", tenant_id="t1", ai_system_id="sys", role="external", agent_card_id="card-1",
            criticality="degradable", contributes_to_decision=False, assumptions={}, declared_by="admin",
        ))
        db.flush()
        [edge] = resolve_closure(db, sys)["dependencies"]
        assert edge["task_pricing"] == {
            "default_per_task_micros": 500000, "skills": {"fraud_screen": 1200000}, "source": None,
        }
        before = _hash(db, sys)
        _reprice(db, AgentCard, "card-1", "task_pricing", {**self.CARD_TABLE, "default_per_task": 0.4})
        assert _hash(db, sys) != before

    def test_an_a2a_call_grant_carries_its_cards_task_price(self, db):
        sys = make_system(db)
        self._card(db, self.CARD_TABLE)
        _agent_with_grants(db, "sys", grants=[("a2a_call", "card-1", "allow")])
        [grant] = resolve_closure(db, sys)["agent_grants"]
        assert grant["task_pricing"]["skills"] == {"fraud_screen": 1200000}
        before = _hash(db, sys)
        _reprice(db, AgentCard, "card-1", "task_pricing", None)
        assert _hash(db, sys) != before
        [grant] = resolve_closure(db, sys)["agent_grants"]
        assert "task_pricing" not in grant
