# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A rename or a delete that would leave a rule naming nothing is refused.

A rule names an MCP server, a skill, an agent card or a model by its id or
by its name (`app/services/named_rules.py`). An MCP server renamed under a
run policy on `mcp:<its old name>/...`, an envelope term or a fact
extractor; a card renamed under a data-scope rule on `a2a:<its old name>`;
a server, a card, a skill version or a model deleted under a grant, an
argument policy or a data-scope rule naming it: each rule then matched
nothing at the gateway, and its deny, limit or hold stopped applying (fail
open). Each is now a 409 `in_use` naming the rules, from the services every
write path shares (the admin API, the console, configuration as code); a
rule that names something else, or by an id a rename keeps, does not block.

With `BRUTOR_PG_TESTS=1` the module runs on an empty Postgres database.
"""

from __future__ import annotations

from typing import Any, Callable, Optional
from unittest.mock import MagicMock

import pytest

from app.api.v1.endpoints.admin.config import create_config_router
from app.core.logging_system import BrutorLogger
from app.database.models.agent_card import AgentCard
from app.database.models.agent_identity import AgentGrant, AgentIdentity
from app.database.models.agent_skill import AgentSkill
from app.database.models.ai_system_data_scope import AISystemDataScope
from app.database.models.argument_policy import ArgumentPolicy
from app.database.models.llm_model import LLModel
from app.database.models.llm_provider import LlmProvider
from app.database.models.mcp_server import MCPServer
from app.database.models.resource_group import ResourceGroup
from app.database.models.run_fact_extractor import RunFactExtractor
from app.database.models.run_policy import RunPolicy
from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database

T = "t1"
_n = {"i": 0}


@pytest.fixture(scope="module")
def h():
    log = BrutorLogger("test-named-rules")
    for url in throwaway_pg_database("named_rules_guard"):
        harness = build_admin_harness([create_config_router(log)], database_url=url)
        harness.seed(lambda s: s.add(LlmProvider(id="prov-openai-t1", tenant_id=T, key="openai",
                                                 display_name="OpenAI", is_system=True,
                                                 default_api_url="https://api.openai.com/v1")))
        yield harness
        harness.close()


def _uid(prefix: str) -> str:
    _n["i"] += 1
    return f"{prefix}-{_n['i']}"


def _admin():
    admin = MagicMock()
    admin.id = "admin-1"
    admin.username = "admin"
    return admin


def _refused(call: Callable[[], Any]) -> Optional[dict]:
    """The `in_use` refusal's detail, or None when the call went through."""
    try:
        call()
    except Exception as e:  # noqa: BLE001 - the refusal is what is asserted
        detail = getattr(e, "detail", None)
        assert getattr(e, "status_code", None) == 409 and isinstance(detail, dict) \
            and detail.get("code") == "in_use", repr(e)
        return detail
    return None


def _agent(s, grants):
    agent = _uid("agent")
    s.add(AgentIdentity(id=agent, tenant_id=T, name=agent))
    s.flush()
    for action_type, target, effect in grants:
        s.add(AgentGrant(id=_uid("g"), tenant_id=T, agent_id=agent, action_type=action_type, target=target,
                         effect=effect, enabled=True))
    s.flush()
    return agent


def _system(s, **extra):
    sid = _uid("sys")
    s.add(ResourceGroup(id=sid, tenant_id=T, name=sid, group_type="ai_system", **extra))
    s.flush()
    return sid


def _server(s):
    sid, name = _uid("mcp-01JSRV"), _uid("srv")
    s.add(MCPServer(id=sid, tenant_id=T, name=name, base_url="https://srv.example.com"))
    s.flush()
    return s.get(MCPServer, sid)


def _run_policy(s, system, action):
    s.add(RunPolicy(tenant_id=T, group_id=system, id=_uid("rp"), kind="forbids_after",
                    definition={"applies_to": {"action": action}, "event": {"action": "mcp:x/y", "phase": "response"}},
                    effect="deny", mode="enforce", version=1, enabled=True))
    s.flush()


def _rename_server(s, server, name):
    from app.api.v1.models.admin.mcp_server import ServerUpdateRequest
    from app.services import mcp_servers

    return lambda: mcp_servers.update(MagicMock(), s, _admin(), "tenant_admin", T, server,
                                      ServerUpdateRequest(name=name), MagicMock(), MagicMock())


def _delete_server(s, server):
    from app.services import mcp_servers

    return lambda: mcp_servers.delete(MagicMock(), s, _admin(), "tenant_admin", T, server, MagicMock(), MagicMock())


class TestMcpServer:
    @pytest.mark.parametrize("rule", ["run_policy", "fact_extractor", "envelope"])
    def test_a_rule_naming_the_server_by_name_refuses_its_rename_and_delete(self, h, rule):
        with h.Factory() as s:
            server = _server(s)
            action = f"mcp:{server.name}/refund"
            if rule == "run_policy":
                _run_policy(s, _system(s), action)
            elif rule == "fact_extractor":
                s.add(RunFactExtractor(id=_uid("rfx"), tenant_id=T, group_id=_system(s), name=_uid("x"),
                                       action=action, phase="response",
                                       facts=[{"name": "status", "path": "/status", "type": "string"}]))
            else:
                _system(s, operating_envelope={"max_calls_per_action_per_run": {action: 2}})
            s.flush()
            refusal = _refused(_rename_server(s, server, "renamed"))
            assert refusal is not None and action in refusal["message"], refusal
            assert _refused(_delete_server(s, server)) is not None
            s.rollback()

    @pytest.mark.parametrize("rule", ["grant", "argument_policy", "data_scope"])
    def test_a_rule_naming_the_server_by_id_refuses_its_delete_not_its_rename(self, h, rule):
        with h.Factory() as s:
            server = _server(s)
            target = f"{server.id}/refund"
            if rule == "grant":
                _agent(s, [("mcp_tool", target, "deny")])
            elif rule == "argument_policy":
                s.add(ArgumentPolicy(id=_uid("ap"), tenant_id=T, name=_uid("ap"), surface="mcp_input", target=target,
                                     argument_key="*", analyzer="json", rules=[], enabled=True, severity="deny"))
            else:
                s.add(AISystemDataScope(id=_uid("dsc"), tenant_id=T, ai_system_id=_system(s), mode="enforce",
                                        on_unbound="deny", keys=[{"key": "c", "source": "declared"}],
                                        rules=[{"tool": target, "argument": "c", "key": "c"}], unscoped_tools=[],
                                        version=1))
            s.flush()
            assert _refused(_delete_server(s, server)) is not None
            assert _refused(_rename_server(s, server, _uid("renamed"))) is None
            s.rollback()

    def test_rules_on_other_servers_or_any_server_do_not_block(self, h):
        with h.Factory() as s:
            server = _server(s)
            _agent(s, [("mcp_tool", "*/*", "deny"), ("mcp_tool", "mcp-01JOTHER/refund", "deny")])
            _run_policy(s, _system(s), "mcp:other/refund")
            _run_policy(s, _system(s), f"mcp:{server.name}x/refund")
            assert _refused(_rename_server(s, server, _uid("renamed"))) is None
            assert _refused(_delete_server(s, server)) is None
            s.rollback()


class TestAgentCard:
    def _card(self, s):
        cid, name = _uid("agentcard-01J"), _uid("card")
        s.add(AgentCard(id=cid, tenant_id=T, name=name, card_json={"name": name}))
        s.flush()
        return s.get(AgentCard, cid)

    def _rename(self, s, card, name):
        from app.api.v1.models.admin.agent_card import AgentCardUpdateRequest
        from app.services import agent_cards

        return lambda: agent_cards.update(MagicMock(), s, _admin(), "tenant_admin", T, card,
                                          AgentCardUpdateRequest(name=name))

    def _delete(self, s, card):
        from app.services import agent_cards

        return lambda: agent_cards.delete(MagicMock(), s, _admin(), "tenant_admin", T, card, MagicMock())

    def test_a_grant_on_the_cards_id_refuses_its_delete_not_its_rename(self, h, monkeypatch):
        from app.services import agent_cards

        monkeypatch.setattr(agent_cards, "require_a2a", lambda *a, **k: None)
        with h.Factory() as s:
            card = self._card(s)
            _agent(s, [("a2a_call", card.id, "deny")])
            assert _refused(self._delete(s, card)) is not None
            assert _refused(self._rename(s, card, _uid("renamed"))) is None
            s.rollback()

    @pytest.mark.parametrize("rule", ["data_scope", "run_policy"])
    def test_a_rule_naming_the_card_by_name_refuses_its_rename_and_delete(self, h, monkeypatch, rule):
        from app.services import agent_cards

        monkeypatch.setattr(agent_cards, "require_a2a", lambda *a, **k: None)
        with h.Factory() as s:
            card = self._card(s)
            if rule == "data_scope":
                s.add(AISystemDataScope(id=_uid("dsc"), tenant_id=T, ai_system_id=_system(s), mode="enforce",
                                        on_unbound="deny", keys=[{"key": "c", "source": "declared"}],
                                        rules=[{"tool": f"a2a:{card.name}", "argument": "c", "key": "c"}],
                                        unscoped_tools=[], version=1))
            else:
                _run_policy(s, _system(s), f"a2a:{card.name}")
            s.flush()
            assert _refused(self._rename(s, card, _uid("renamed"))) is not None
            assert _refused(self._delete(s, card)) is not None
            s.rollback()


class TestSkill:
    def _versions(self, s, n=2):
        name = _uid("skill")
        ids = []
        for i in range(n):
            sid = _uid("skill-01J")
            s.add(AgentSkill(id=sid, tenant_id=T, name=name, version=f"{i + 1}.0.0", description="d",
                             skill_md_content="# s", skill_md_hash="h", status="draft"))
            ids.append(sid)
        s.flush()
        return name, ids

    def _delete(self, s, skill_id):
        from app.services import agent_skill_admin

        skill = s.get(AgentSkill, skill_id)
        return lambda: agent_skill_admin.delete(MagicMock(), s, _admin(), "tenant_admin", T, skill, MagicMock(),
                                                MagicMock())

    def test_a_grant_on_one_versions_id_refuses_that_versions_delete_only(self, h):
        with h.Factory() as s:
            _, (v1, v2) = self._versions(s)
            _agent(s, [("skill_exec", v1, "deny")])
            assert _refused(self._delete(s, v1)) is not None
            assert _refused(self._delete(s, v2)) is None
            s.rollback()

    @pytest.mark.parametrize("rule", ["grant", "run_policy", "envelope", "data_scope"])
    def test_a_rule_naming_the_skill_by_name_refuses_the_delete_of_its_last_version(self, h, rule):
        with h.Factory() as s:
            name, (v1, v2) = self._versions(s)
            if rule == "grant":
                _agent(s, [("skill_exec", name, "deny")])
            elif rule == "run_policy":
                _run_policy(s, _system(s), f"skill:{name}")
            elif rule == "envelope":
                _system(s, operating_envelope={"max_calls_per_action_per_run": {f"skill:{name}": 1}})
            else:
                s.add(AISystemDataScope(id=_uid("dsc"), tenant_id=T, ai_system_id=_system(s), mode="enforce",
                                        on_unbound="deny", keys=[{"key": "c", "source": "declared"}],
                                        rules=[{"tool": f"skill:{name}", "argument": "c", "key": "c"}],
                                        unscoped_tools=[], version=1))
            s.flush()
            # Another version remains: the name still names a skill.
            assert _refused(self._delete(s, v1)) is None
            assert _refused(self._delete(s, v2)) is not None
            s.rollback()


class TestModel:
    def _model(self, s):
        mid, name = _uid("llm"), _uid("chat")
        s.add(LLModel(id=mid, tenant_id=T, name=name, provider_id="prov-openai-t1", model_name="gpt-5.2", mode="chat"))
        s.flush()
        return s.get(LLModel, mid)

    def test_an_llm_grant_on_the_models_name_refuses_its_rename_and_delete(self, h):
        from app.api.v1.models.admin.llm_model import LLModelUpdate
        from app.services import llm_models

        with h.Factory() as s:
            model = self._model(s)
            other = self._model(s)
            _agent(s, [("llm_call", model.name, "deny"), ("llm_call", "gpt-5.2", "allow")])
            assert _refused(lambda: llm_models.update(MagicMock(), s, _admin(), "tenant_admin", T, model,
                                                      LLModelUpdate(name=_uid("renamed")), MagicMock(), MagicMock(),
                                                      MagicMock())) is not None
            assert _refused(lambda: llm_models.delete(MagicMock(), s, _admin(), "tenant_admin", T, model, MagicMock(),
                                                      MagicMock())) is not None
            # A grant on the provider's model name names no Model by its name.
            assert _refused(lambda: llm_models.update(MagicMock(), s, _admin(), "tenant_admin", T, other,
                                                      LLModelUpdate(name=_uid("renamed")), MagicMock(), MagicMock(),
                                                      MagicMock())) is None
            s.rollback()


def test_a_config_apply_that_renames_a_server_a_live_rule_names_is_refused(h):
    """A document renaming the server is a new server and a prune of the old
    one: the prune is refused while a live rule names the old one."""
    stack = _uid("stack")
    doc = {"apiVersion": "ai.brutor/config/v1", "kind": "MCPServer", "metadata": {"name": f"crm-{stack}"},
           "spec": {"baseUrl": "https://crm.example.com", "mcpEndpointPath": "/mcp"}}
    r = h.client.post("/v1/admin/config/apply", json={"documents": [doc], "stack": stack}, headers=h.headers(T))
    assert r.status_code == 200, r.text
    with h.Factory() as s:
        _run_policy(s, _system(s), f"mcp:crm-{stack}/refund")
        s.commit()
    renamed = {**doc, "metadata": {"name": f"crm2-{stack}"},
               "spec": {"baseUrl": "https://crm2.example.com", "mcpEndpointPath": "/mcp"}}
    r = h.client.post("/v1/admin/config/apply", json={"documents": [renamed], "stack": stack, "prune": True},
                      headers=h.headers(T))
    assert r.status_code == 409 and "in_use" in r.text, r.text
    with h.Factory() as s:
        assert s.query(MCPServer).filter_by(tenant_id=T, name=f"crm-{stack}").one() is not None
