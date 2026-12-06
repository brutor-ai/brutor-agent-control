# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
An `mcp_tool` grant and an `mcp_input` argument policy govern one server's
tool, never a tool of the same name on another server.

They once named the tool alone, at every write path, so an allow written for
server A's `delete_record` allowed server B's too. A target now names its
server (`<server id>/<tool>`, `app/services/mcp_targets.py`): every write
path refuses one that does not (422, with a sentence that names no value),
the schema refuses it besides, and the checks that read grants and policies
(the human-approval view, the run-policy checks) place them on their own
server only. The sentences are the gateway's, word for word.
"""

from __future__ import annotations

import os

os.environ.setdefault("DATABASE_URL", "postgresql://test:test@127.0.0.1:1/test")
os.environ.setdefault("ENCRYPTION_KEY", "a" * 44 + "=")

import pytest

from app.services import mcp_targets as mt
from tests.core_repo import core_repo_path, core_revision
from tests.test_agent_identity_endpoint import client  # noqa: F401  (the route fixture)

A = "mcp-01AAAAAAAAAAAAAAAAAAAAAAAA"
B = "mcp-01BBBBBBBBBBBBBBBBBBBBBBBB"
SECRETISH = "zz-value-that-must-not-be-echoed"


# ── The rule ──────────────────────────────────────────────────────────────


@pytest.mark.parametrize("target", ["delete_record", "*", "", "/x", f"{A}/", "/"])
def test_a_grant_target_that_names_no_server_is_refused(target):
    assert mt.grant_target_problem("mcp_tool", target) == mt.MCP_TARGET_UNQUALIFIED


@pytest.mark.parametrize("target", [f"{A}/delete_record", f"{A}/*", f"{A}/read_*", "*/*",
                                    "*/search__web", "mcp-*/x", f"{A}/file:///etc/hosts"])
def test_a_grant_target_that_names_its_server_is_saved(target):
    assert mt.grant_target_problem("mcp_tool", target) is None


@pytest.mark.parametrize("action_type", ["llm_call", "a2a_call", "skill_exec"])
def test_other_action_types_keep_their_own_targets(action_type):
    assert mt.grant_target_problem(action_type, "*") is None


@pytest.mark.parametrize("target", ["transfer_funds", "*", f"{A}/", f"{A}/read_*", "mcp-*/x", "/x"])
def test_a_policy_target_that_names_no_server_or_globs_a_part_is_refused(target):
    assert mt.policy_target_problem("mcp_input", target) == mt.MCP_POLICY_TARGET_UNQUALIFIED


@pytest.mark.parametrize("target", [f"{A}/transfer_funds", f"{A}/*", "*/transfer_funds", "*/*"])
def test_a_policy_target_that_names_its_server_is_saved(target):
    assert mt.policy_target_problem("mcp_input", target) is None


@pytest.mark.parametrize("surface", ["llm_output_tool_calls", "skill_input"])
def test_other_surfaces_keep_their_own_targets(surface):
    assert mt.policy_target_problem(surface, "transfer_funds") is None


def test_each_part_of_a_grant_is_a_glob_of_its_own_part():
    assert mt.grant_covers(f"{A}/delete_record", A, "delete_record")
    assert not mt.grant_covers(f"{A}/delete_record", B, "delete_record")
    assert mt.grant_covers(f"{A}/read_*", A, "read_file")
    assert not mt.grant_covers(f"{A}/read_*", B, "read_file")
    assert mt.grant_covers("*/delete_record", B, "delete_record")
    assert mt.grant_covers("mcp-*/x", A, "x")
    assert not mt.grant_covers("mcp-*/x", "system-search-server-t", "x")
    # A star in the server part never spills into the tool's, nor back.
    assert not mt.grant_covers("mcp*/x", A, "y/x")
    assert not mt.grant_covers(f"{A}/*", A + "X", "y")
    # A pattern that names no server covers nothing.
    assert not mt.grant_covers("delete_record", A, "delete_record")


def test_a_stored_grant_that_names_no_server_is_read_as_the_gateway_reads_it():
    assert mt.unreadable_reading("delete_record") == "*/delete_record"
    assert mt.unreadable_reading("*") == "*/*"
    assert mt.unreadable_reading("") == "*/*"
    assert mt.unreadable_reading(f"{A}/") == f"{A}/*"
    assert mt.unreadable_reading("/x") == "*/x"


def test_a_policy_judges_its_servers_tool_only():
    assert mt.policy_covers(f"{A}/transfer_funds", A, "transfer_funds")
    assert not mt.policy_covers(f"{A}/transfer_funds", B, "transfer_funds")
    assert mt.policy_covers("*/transfer_funds", B, "transfer_funds")
    assert mt.policy_covers(f"{A}/*", A, "anything")
    assert not mt.policy_covers(f"{A}/*", B, "anything")


def test_the_schema_checks_are_the_rule():
    import re

    regex = re.compile(r"^[^/]+/.+$")
    for target in [f"{A}/x", "*/*", f"{A}/a/b"]:
        assert regex.match(target) and mt.mcp_parts(target)
    for target in ["x", "/x", f"{A}/", ""]:
        assert not regex.match(target) and mt.mcp_parts(target) is None
    assert "'^[^/]+/.+$'" in mt.GRANT_TARGET_CHECK and "'^[^/]+/.+$'" in mt.POLICY_TARGET_CHECK


def test_the_sentences_are_the_gateways():
    def rust_const(path, name):
        src = (core_repo_path() / path).read_text()
        start = src.index(f"pub const {name}: &str = ")
        body = src[start:src.index(";", start)]
        # A Rust string continued with `\` at the line end drops the newline
        # and the next line's leading whitespace.
        literal = body[body.index('"') + 1:body.rindex('"')]
        return re.sub(r"\\\n\s*", "", literal)

    import re

    assert rust_const("src/services/agent_authz.rs", "MCP_TARGET_UNQUALIFIED") == mt.MCP_TARGET_UNQUALIFIED, core_revision()
    assert rust_const(
        "src/services/argument_policy/policy.rs", "MCP_POLICY_TARGET_UNQUALIFIED"
    ) == mt.MCP_POLICY_TARGET_UNQUALIFIED, core_revision()


# ── Every write path refuses a target that names no server ────────────────


class TestGrantApi:
    def _agent(self, client):  # noqa: F811
        return client.post("/v1/admin/agent-identities", json={"name": "bot"}).json()["id"]

    @pytest.mark.parametrize("target", ["delete_record", "*", SECRETISH])
    def test_an_unqualified_mcp_tool_grant_is_refused_and_nothing_stored(self, client, target):  # noqa: F811
        aid = self._agent(client)
        r = client.post(
            f"/v1/admin/agent-identities/{aid}/grants",
            json={"action_type": "mcp_tool", "target": target, "effect": "allow"},
        )
        assert r.status_code == 422, r.text
        detail = r.json()["detail"]
        assert detail["code"] == mt.GRANT_TARGET_CODE
        assert mt.MCP_TARGET_UNQUALIFIED in detail["message"]
        assert SECRETISH not in r.text, "the refusal echoes the value"
        assert client.get(f"/v1/admin/agent-identities/{aid}/grants").json()["total"] == 0

    def test_the_default_target_is_refused_for_an_mcp_tool_grant(self, client):  # noqa: F811
        aid = self._agent(client)
        r = client.post(
            f"/v1/admin/agent-identities/{aid}/grants",
            json={"action_type": "mcp_tool", "effect": "allow"},
        )
        assert r.status_code == 422, r.text
        assert r.json()["detail"]["code"] == mt.GRANT_TARGET_CODE

    @pytest.mark.parametrize("target", [f"{A}/delete_record", f"{A}/*", "*/*"])
    def test_a_qualified_grant_is_stored_as_written(self, client, target):  # noqa: F811
        aid = self._agent(client)
        r = client.post(
            f"/v1/admin/agent-identities/{aid}/grants",
            json={"action_type": "mcp_tool", "target": target, "effect": "allow"},
        )
        assert r.status_code == 201, r.text
        assert r.json()["target"] == target

    def test_the_list_answers_each_server_with_its_tools(self, client):  # noqa: F811
        from app.database.models.mcp_server import MCPServer
        from tests.test_agent_identity_endpoint import TENANT

        session = client._session  # type: ignore[attr-defined]
        for sid, name in ((A, "CRM"), (B, "Billing")):
            session.add(MCPServer(
                id=sid, tenant_id=TENANT, name=name, base_url="http://upstream", mcp_endpoint_path="",
                capabilities={"tools": [{"name": "delete_record", "description": "d"}, {"name": "read"}]},
            ))
        session.add(MCPServer(
            id=f"system-search-server-{TENANT}", tenant_id=TENANT, name="Web Search",
            base_url="http://system/search", mcp_endpoint_path="", capabilities=None,
        ))
        session.flush()
        aid = self._agent(client)
        answer = client.get(f"/v1/admin/agent-identities/{aid}/grants").json()
        servers = answer["mcp_tool_servers"]
        assert [s["server_name"] for s in servers] == ["Billing", "CRM", "Web Search"]
        crm = next(s for s in servers if s["server_id"] == A)
        assert crm["system"] is False
        assert [t["name"] for t in crm["tools"]] == ["delete_record", "read"]
        search = next(s for s in servers if s["server_name"] == "Web Search")
        assert search["system"] is True and search["tools"] == []
        assert "system_tool_targets" not in answer


class TestPolicyModels:
    def _create(self, **over):
        from app.api.v1.models.admin.argument_policy import ArgumentPolicyCreateRequest

        body = dict(name="p", surface="mcp_input", target=f"{A}/transfer_funds", argument_key="*",
                    analyzer="json", rules=[])
        body.update(over)
        return ArgumentPolicyCreateRequest(**body)

    def test_a_qualified_mcp_input_policy_is_accepted(self):
        assert self._create().target == f"{A}/transfer_funds"

    @pytest.mark.parametrize("target", ["transfer_funds", "*", f"{A}/read_*"])
    def test_an_unqualified_mcp_input_policy_is_refused(self, target):
        with pytest.raises(ValueError, match="names its server"):
            self._create(target=target)

    def test_another_surface_keeps_a_bare_tool_name(self):
        assert self._create(surface="llm_output_tool_calls", target="transfer_funds",
                            rules=[]).target == "transfer_funds"

    def test_configuration_as_code_refuses_it_through_the_same_model(self):
        # The YAML import is gone: an ArgumentPolicy document (and a policy
        # bundle, whose documents are configuration documents) is built as an
        # `ArgumentPolicyCreateRequest`, so it is refused the same way.
        import inspect

        from app.services.config_as_code.kinds import argument_policy

        assert "ArgumentPolicyCreateRequest(" in inspect.getsource(argument_policy)


class TestConfigurationAsCode:
    """Policy-as-Code bundles are sets of configuration documents: a bundle's
    grant is an AgentIdentity document's, its policy an ArgumentPolicy
    document's, refused where those are."""

    def test_a_documents_grant_that_names_no_server_is_refused(self):
        import inspect

        from app.core.refusal import Refusal
        from app.services import agent_identities
        from app.services.config_as_code.kinds import agent_identity

        with pytest.raises(Refusal) as e:
            agent_identities.check_grant("mcp_tool", "delete_record", "allow", None)
        assert "names its server" in str(e.value.detail if hasattr(e.value, "detail") else e.value)
        agent_identities.check_grant("mcp_tool", f"{A}/x", "allow", None)
        agent_identities.check_grant("llm_call", "*", "allow", None)
        assert "service.check_grant(" in inspect.getsource(agent_identity)

    def test_a_documents_policy_that_names_no_server_is_refused(self):
        from app.api.v1.models.admin.argument_policy import ArgumentPolicyCreateRequest

        base = dict(name="p", surface="mcp_input", argument_key="*", analyzer="json", rules=[])
        with pytest.raises(ValueError, match="names its server"):
            ArgumentPolicyCreateRequest(target="transfer_funds", **base)
        assert ArgumentPolicyCreateRequest(target=f"{A}/transfer_funds", **base)


class TestChangeOps:
    def test_a_change_preview_grant_that_names_no_server_is_refused(self):
        import inspect

        from app.services import ai_system_change_ops

        src = inspect.getsource(ai_system_change_ops.apply_ops) if hasattr(ai_system_change_ops, "apply_ops") \
            else inspect.getsource(ai_system_change_ops)
        add = src[src.index('elif name == "add_agent_grant":'):]
        add = add[:add.index("elif name ==", 10)]
        assert "mcp_targets.refuse_grant_target(op.action_type, op.target)" in add
        assert add.index("refuse_grant_target") < add.index("AgentGrant(")


# ── The readers place a grant or a policy on its own server ───────────────


def test_the_human_approval_view_places_a_gate_on_its_server_only(monkeypatch):
    from app.services import ai_system_human_approval as hav

    tools = {"sc-a": ["delete_record", "read"], "sc-b": ["delete_record", "read"]}
    monkeypatch.setattr(hav, "_server_tools", lambda db, tenant, mcp: tools)
    resources = {"mcp_servers": [{"id": "sc-a", "mcp_server_id": A}, {"id": "sc-b", "mcp_server_id": B}]}
    closure = {"agent_grants": [
        {"action_type": "mcp_tool", "target": f"{A}/delete_record", "effect": "approval_required",
         "agent_id": "ag"},
        {"action_type": "mcp_tool", "target": "*/read", "effect": "approval_required", "agent_id": "ag"},
        {"action_type": "mcp_tool", "target": f"{B}/*", "effect": "approval_required", "agent_id": "ag"},
        # Stored without its server: the gateway denies with it, so it holds nothing.
        {"action_type": "mcp_tool", "target": "delete_record", "effect": "approval_required",
         "agent_id": "ag"},
    ]}
    out = hav.declared_human_approval(None, "t", closure, resources, [])
    placed = {g["target"]: g["resource_ids"] for g in out["gates"]}
    assert placed == {f"{A}/delete_record": ["sc-a"], "*/read": ["sc-a", "sc-b"], f"{B}/*": ["sc-b"]}


def test_the_run_policy_checks_read_a_grant_on_its_server_only():
    from app.services.run_policy_checks import World

    def world(grants):
        return World(closure={
            "mcp_servers": [{"name": "crm", "id": A, "snapshot": None}, {"name": "billing", "id": B, "snapshot": None}],
            "system_tool_servers": {"search__web": "system-search-server-t"},
            "agents": [{"id": "ag", "default_deny": True, "grants": grants}],
        })

    w = world([{"action_type": "mcp_tool", "target": f"{A}/delete_record", "effect": "allow"}])
    assert w.granted("mcp:crm/delete_record") == {"ag"}
    assert w.granted("mcp:billing/delete_record") == set()
    w = world([{"action_type": "mcp_tool", "target": "*/*", "effect": "allow"},
               {"action_type": "mcp_tool", "target": f"{A}/delete_record", "effect": "deny"}])
    assert w.granted("mcp:crm/delete_record") == set()
    assert w.granted("mcp:billing/delete_record") == {"ag"}
    w = world([{"action_type": "mcp_tool", "target": "system-search-server-t/search__web", "effect": "allow"}])
    assert w.granted("system:search__web") == {"ag"}
    # Stored without its server: it denies the tool on every server.
    w = world([{"action_type": "mcp_tool", "target": "*/*", "effect": "allow"},
               {"action_type": "mcp_tool", "target": "delete_record", "effect": "allow"}])
    assert w.granted("mcp:billing/delete_record") == set()
    assert w.granted("mcp:billing/read") == {"ag"}
