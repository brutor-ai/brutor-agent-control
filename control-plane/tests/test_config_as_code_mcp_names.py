# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Configuration as code names an MCP server's tool by the server's NAME.

The product stores, and the gateway matches, an MCP tool as
`<server id>/<tool>`. A document stored its `<server>/<tool>` as written, so
`crm/issue_refund` governed a server whose id is `crm`, which no server has:
a deny grant, an `mcp_input` argument policy, a data-scope rule and an
unscoped entry written by name matched nothing at the gateway (fail open),
and an id written instead tied the file to one installation.

Now the server part is a reference to the `MCPServer` of that name (a
document of the same apply or a live server): an unknown name is a plan
problem and nothing is written, a pattern in the server part is refused
(`*` is any server where the kind allows it), the apply writes the server's
id, an export writes the name back, and a stored target whose server the
installation does not have is exported as stored, with a warning, and
refused by the plan of it.

With `BRUTOR_PG_TESTS=1` the module runs on an empty Postgres database.
"""

from __future__ import annotations

from unittest.mock import MagicMock

import pytest

from app.api.v1.endpoints.admin.agent_identities import create_agent_identities_router
from app.api.v1.endpoints.admin.ai_system_data_scope import create_ai_system_data_scope_router
from app.api.v1.endpoints.admin.argument_policies import create_argument_policies_router
from app.api.v1.endpoints.admin.config import create_config_router
from app.api.v1.endpoints.admin.resource_groups import create_resource_groups_router
from app.core.logging_system import BrutorLogger
from app.database.models.agent_identity import AgentGrant, AgentIdentity
from app.database.models.ai_system_data_scope import AISystemDataScope
from app.database.models.argument_policy import ArgumentPolicy
from app.database.models.mcp_server import MCPServer
from app.database.models.resource_group import ResourceGroup
from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database

BASE = "/v1/admin/config"
#: A live server whose name is no id, and one whose name holds a space.
CRM, CRM_ID = "crm", "mcp-01JCRM00000000000000000000"
PROD, PROD_ID = "CRM Prod", "mcp-01JPROD0000000000000000000"
_n = {"i": 0}


@pytest.fixture(scope="module")
def h():
    log = BrutorLogger("test-config-mcp-names")
    for url in throwaway_pg_database("config_as_code_mcp_names"):
        harness = build_admin_harness([
            create_config_router(log),
            create_resource_groups_router(MagicMock(), log),
            create_agent_identities_router(log),
            create_argument_policies_router(log),
            create_ai_system_data_scope_router(log),
        ], database_url=url)

        def seed(s):
            s.add(MCPServer(id=CRM_ID, tenant_id="t1", name=CRM, base_url="https://crm.example.com"))
            s.add(MCPServer(id=PROD_ID, tenant_id="t1", name=PROD, base_url="https://prod.example.com"))
            # Another tenant's server of the same name never resolves for t1.
            s.add(MCPServer(id="mcp-01JOTHER000000000000000000", tenant_id="t2", name="other",
                            base_url="https://other.example.com"))

        harness.seed(seed)
        yield harness
        harness.close()


def _stack() -> str:
    _n["i"] += 1
    return f"mcpn-{_n['i']}"


def _doc(kind: str, name: str, spec: dict) -> dict:
    return {"apiVersion": "ai.brutor/config/v1", "kind": kind, "metadata": {"name": name}, "spec": spec}


def _post(h, what, docs, stack, **extra):
    return h.client.post(f"{BASE}/{what}", json={"documents": docs, "stack": stack, **extra}, headers=h.headers("t1"))


def _ok(r):
    assert r.status_code == 200, r.text
    return r.json()


def _problems(r) -> list:
    assert r.status_code == 422, r.text
    return [(p["document"], p["path"], p["code"]) for p in r.json()["detail"]["problems"]]


def _export(h, kind, stack):
    return _ok(h.client.get(f"{BASE}/export", params=[("kind", kind), ("stack", stack)], headers=h.headers("t1")))


def _actions(plan) -> set:
    return {r["action"] for r in plan["resources"]}


def _agent(name, grants):
    return _doc("AgentIdentity", name, {"grants": grants})


def _grant(target, effect="deny"):
    return {"actionType": "mcp_tool", "target": target, "effect": effect}


def _stored_grants(h, name):
    with h.Factory() as s:
        agent = s.query(AgentIdentity).filter_by(tenant_id="t1", name=name, deleted_at=None).one()
        return sorted((g.target, g.effect) for g in s.query(AgentGrant).filter_by(agent_id=agent.id))


def _policy(name, target, surface="mcp_input"):
    return _doc("ArgumentPolicy", name, {"surface": surface, "target": target, "argumentKey": "sql",
                                         "analyzer": "sql", "rules": [{"denyIf": "writes"}]})


def _stored_policy_target(h, name):
    with h.Factory() as s:
        return s.query(ArgumentPolicy).filter_by(tenant_id="t1", name=name).one().target


def _system(name, rules=(), unscoped=()):
    return _doc("AISystem", name, {"systemKind": "agent", "dataScope": {
        "mode": "enforce", "keys": [{"key": "customer"}],
        "rules": [{"tool": t, "argument": "customer_id", "key": "customer"} for t in rules],
        "unscopedTools": list(unscoped)}})


def _stored_scope(h, system):
    with h.Factory() as s:
        group = s.query(ResourceGroup).filter_by(tenant_id="t1", name=system).one()
        row = s.query(AISystemDataScope).filter_by(tenant_id="t1", ai_system_id=group.id).one()
        return [r["tool"] for r in row.rules], list(row.unscoped_tools)


# ── AgentIdentity: an mcp_tool grant ────────────────────────────────────────


class TestGrants:
    def test_a_grant_by_name_is_stored_by_the_servers_id_and_exported_by_its_name(self, h):
        stack = _stack()
        bot = f"bot-{stack}"
        docs = [_agent(bot, [_grant("*/*", "allow"), _grant("crm/issue_refund"),
                             _grant("CRM Prod/read_*", "approval_required")])]
        _ok(_post(h, "apply", docs, stack))
        assert _stored_grants(h, bot) == sorted([("*/*", "allow"), (f"{CRM_ID}/issue_refund", "deny"),
                                                 (f"{PROD_ID}/read_*", "approval_required")])
        exported = _export(h, "AgentIdentity", stack)
        assert exported["warnings"] == []
        (doc,) = exported["documents"]
        assert sorted(g["target"] for g in doc["spec"]["grants"]) == ["*/*", "CRM Prod/read_*", "crm/issue_refund"]
        assert CRM_ID not in str(exported) and PROD_ID not in str(exported)
        # The export plans to nothing, and so does the document itself.
        assert _actions(_ok(_post(h, "plan", exported["documents"], stack))) == {"noop"}
        assert _actions(_ok(_post(h, "plan", docs, stack))) == {"noop"}

    def test_a_grant_naming_a_server_the_installation_does_not_have_is_a_plan_problem(self, h):
        stack = _stack()
        for target in ("nowhere/issue_refund", f"{CRM_ID}/issue_refund", "other/x"):
            r = _post(h, "plan", [_agent(f"bot-{stack}", [_grant(target)])], stack)
            assert _problems(r) == [(f"AgentIdentity/bot-{stack}", "spec.grants[0].target", "reference_unresolved")]
            r = _post(h, "apply", [_agent(f"bot-{stack}", [_grant(target)])], stack)
            assert r.status_code == 422
        with h.Factory() as s:
            assert s.query(AgentIdentity).filter_by(tenant_id="t1", name=f"bot-{stack}").first() is None

    @pytest.mark.parametrize("target", ["cr*/issue_refund", "c?m/x", "issue_refund", "/x", "crm/"])
    def test_a_grants_server_part_is_a_name_or_any(self, h, target):
        stack = _stack()
        r = _post(h, "plan", [_agent(f"bot-{stack}", [_grant(target)])], stack)
        assert (f"AgentIdentity/bot-{stack}", "spec.grants[0].target", "grant_target_invalid") in _problems(r)

    def test_a_server_of_the_same_apply_is_resolved_to_the_id_it_is_created_with(self, h):
        stack = _stack()
        server, bot = f"fresh-{stack}", f"bot-{stack}"
        docs = [_doc("MCPServer", server, {"baseUrl": f"https://{server}.example.com", "mcpEndpointPath": "/mcp"}),
                _agent(bot, [_grant(f"{server}/delete_*")])]
        _ok(_post(h, "apply", docs, stack))
        with h.Factory() as s:
            server_id = s.query(MCPServer).filter_by(tenant_id="t1", name=server).one().id
        assert _stored_grants(h, bot) == [(f"{server_id}/delete_*", "deny")]
        assert _actions(_ok(_post(h, "plan", docs, stack))) == {"noop"}
        # The server cannot be pruned from under the grant that names it.
        r = _post(h, "plan", [docs[1]], stack, prune=True)
        assert r.status_code == 422 and "reference_deleted" in r.text

    def test_a_stored_grant_naming_no_server_of_the_installation_is_exported_as_stored_with_a_warning(self, h):
        stack = _stack()
        bot = f"bot-{stack}"
        _ok(_post(h, "apply", [_agent(bot, [_grant("crm/issue_refund")])], stack))
        with h.Factory() as s:
            grant = s.query(AgentGrant).join(AgentIdentity, AgentIdentity.id == AgentGrant.agent_id).filter(
                AgentIdentity.name == bot).one()
            grant.target = "mcp-01JGONE00000000000000000000/issue_refund"
            s.commit()
        exported = _export(h, "AgentIdentity", stack)
        (doc,) = exported["documents"]
        assert doc["spec"]["grants"][0]["target"] == "mcp-01JGONE00000000000000000000/issue_refund"
        assert any("names no MCP server of this installation" in w for w in exported["warnings"])
        r = _post(h, "plan", exported["documents"], stack)
        assert _problems(r) == [(f"AgentIdentity/{bot}", "spec.grants[0].target", "reference_unresolved")]


# ── ArgumentPolicy: an mcp_input target ─────────────────────────────────────


class TestArgumentPolicies:
    def test_an_mcp_input_target_by_name_is_stored_by_the_servers_id_and_exported_by_its_name(self, h):
        stack = _stack()
        docs = [_policy(f"p1-{stack}", "crm/run_sql"), _policy(f"p2-{stack}", "CRM Prod/*"),
                _policy(f"p3-{stack}", "*/run_sql")]
        _ok(_post(h, "apply", docs, stack))
        assert [_stored_policy_target(h, f"p{i}-{stack}") for i in (1, 2, 3)] == [
            f"{CRM_ID}/run_sql", f"{PROD_ID}/*", "*/run_sql"]
        exported = _export(h, "ArgumentPolicy", stack)
        assert exported["warnings"] == []
        assert sorted(d["spec"]["target"] for d in exported["documents"]) == ["*/run_sql", "CRM Prod/*", "crm/run_sql"]
        assert _actions(_ok(_post(h, "plan", exported["documents"], stack))) == {"noop"}
        # Changed in place: the policy follows the server the document names.
        _ok(_post(h, "apply", [_policy(f"p1-{stack}", "CRM Prod/run_sql")] + docs[1:], stack))
        assert _stored_policy_target(h, f"p1-{stack}") == f"{PROD_ID}/run_sql"

    def test_an_mcp_input_target_naming_an_unknown_server_or_a_pattern_is_a_plan_problem(self, h):
        stack = _stack()
        name = f"p-{stack}"
        assert _problems(_post(h, "plan", [_policy(name, "nowhere/run_sql")], stack)) == [
            (f"ArgumentPolicy/{name}", "spec.target", "reference_unresolved")]
        for target in ("cr*/run_sql", "run_sql", "server:crm/run_sql"):
            problems = _problems(_post(h, "plan", [_policy(name, target)], stack))
            assert problems and all(p[1] == "spec.target" for p in problems), (target, problems)

    def test_another_surfaces_target_is_not_a_server(self, h):
        stack = _stack()
        _ok(_post(h, "apply", [_policy(f"p-{stack}", "run_sql", surface="llm_output_tool_calls")], stack))
        assert _stored_policy_target(h, f"p-{stack}") == "run_sql"


# ── AISystem.dataScope: rules and unscoped entries ──────────────────────────


class TestDataScope:
    def test_rules_and_unscoped_entries_by_name_are_stored_by_the_servers_id_and_exported_by_name(self, h):
        stack = _stack()
        system = f"sys-{stack}"
        docs = [_system(system, rules=["crm/get_customer", "skill:lookup"],
                        unscoped=["CRM Prod/list_customers", "a2a:directory"])]
        _ok(_post(h, "apply", docs, stack))
        assert _stored_scope(h, system) == ([f"{CRM_ID}/get_customer", "skill:lookup"],
                                            [f"{PROD_ID}/list_customers", "a2a:directory"])
        exported = _export(h, "AISystem", stack)
        (doc,) = exported["documents"]
        scope = doc["spec"]["dataScope"]
        assert [r["tool"] for r in scope["rules"]] == ["crm/get_customer", "skill:lookup"]
        assert scope["unscopedTools"] == ["CRM Prod/list_customers", "a2a:directory"]
        assert _actions(_ok(_post(h, "plan", exported["documents"], stack))) == {"noop"}
        assert _actions(_ok(_post(h, "plan", docs, stack))) == {"noop"}

    def test_a_rule_naming_an_unknown_server_is_a_plan_problem_and_nothing_is_written(self, h):
        stack = _stack()
        system = f"sys-{stack}"
        r = _post(h, "apply", [_system(system, rules=["nowhere/get_customer"], unscoped=["gone/list"])], stack)
        assert sorted(_problems(r)) == [
            (f"AISystem/{system}", "spec.dataScope.rules[0].tool", "reference_unresolved"),
            (f"AISystem/{system}", "spec.dataScope.unscopedTools[0]", "reference_unresolved")]
        with h.Factory() as s:
            assert s.query(ResourceGroup).filter_by(tenant_id="t1", name=system).first() is None

    @pytest.mark.parametrize("tool", ["*/get_customer", "cr*/get_customer", "crm/get_*", "crm/a b", "get_customer"])
    def test_a_rules_tool_names_one_server_and_one_tool(self, h, tool):
        stack = _stack()
        r = _post(h, "plan", [_system(f"sys-{stack}", rules=[tool])], stack)
        assert r.status_code == 422, r.text
        assert _problems(r) == [(f"AISystem/sys-{stack}", "spec.dataScope.rules[0].tool", "invalid")]

    def test_the_products_checks_still_run_on_the_named_form(self, h):
        """A tool both ruled and unscoped is refused by the product's check,
        which sees the server's stand-in id on both."""
        stack = _stack()
        r = _post(h, "plan", [_system(f"sys-{stack}", rules=["crm/get_customer"],
                                      unscoped=["crm/get_customer"])], stack)
        assert r.status_code == 422 and "cannot both name a record and be unscoped" in r.text
