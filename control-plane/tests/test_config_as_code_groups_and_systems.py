# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The configuration kinds `ResourceGroup`, `AISystem`, `FactExtractor` and
`RunPolicy` over the Declarative Configuration API (`/v1/admin/config`).

Per kind: plan, apply, the second apply empty (idempotency), export then
plan empty, prune. Across kinds: the apply order (a group before the AI
System under it, a parent before its child, an AI System before its fact
extractors, the extractors before the run policies reading their facts),
references by name (models, MCP servers, policies, skills; a run policy's
`systemRef`), refusals at plan time (an unknown reference, a cycle, a name
another kind holds, a run policy the admin API's checks refuse or that
reads a fact nobody declares), ownership (another stack's, an unowned
group), permissions per change (a policy's binding needs the policy's
update permission), the natural keys (a group's name unique in the tenant,
a fact extractor's within its AI System) and the `contract_mint`
follow-up (a draft for each AI System whose resolved configuration
changed, through the contract service).

With `BRUTOR_PG_TESTS=1` the module runs on an empty Postgres database.
"""

from __future__ import annotations

from unittest.mock import MagicMock

import pytest

from app.api.v1.endpoints.admin.ai_system_contracts import create_ai_system_contracts_router
from app.api.v1.endpoints.admin.ai_system_data_scope import create_ai_system_data_scope_router
from app.api.v1.endpoints.admin.ai_system_run_policies import create_ai_system_run_policies_router
from app.api.v1.endpoints.admin.config import create_config_router
from app.api.v1.endpoints.admin.guardrails import create_guardrails_router
from app.api.v1.endpoints.admin.identity_policy import create_identity_policy_router
from app.api.v1.endpoints.admin.resource_groups import create_resource_groups_router
from app.core.admin_user.permissions import Permission
from app.core.logging_system import BrutorLogger
from app.database.models.ai_system_contract import AISystemContract
from app.database.models.config_ownership import ConfigOwnership
from app.database.models.llm_model import LLModel
from app.database.models.llm_provider import LlmProvider
from app.database.models.mcp_server import MCPServer
from app.database.models.resource_group import GroupType, ResourceGroup, resource_group_server_configs
from app.database.models.run_fact_extractor import RunFactExtractor
from app.database.models.run_policy import RunPolicy
from app.database.models.server_config import ServerConfig
from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database

BASE = "/v1/admin/config"
VERIFY = "mcp:bureau/verify_identity"
REPORT = "mcp:bureau/get_report"
_n = {"i": 0}


@pytest.fixture(scope="module")
def h():
    log = BrutorLogger("test-config-f11")
    for url in throwaway_pg_database("config_as_code_f11"):
        harness = build_admin_harness([
            create_config_router(log),
            create_resource_groups_router(MagicMock(), log),
            create_ai_system_contracts_router(log),
            create_ai_system_run_policies_router(log),
            create_ai_system_data_scope_router(log),
            create_identity_policy_router(log),
            create_guardrails_router(log),
        ], database_url=url)

        def seed(s):
            for tenant in ("t1", "t2"):
                s.add(LlmProvider(id=f"prov-openai-{tenant}", tenant_id=tenant, key="openai", display_name="OpenAI",
                                  is_system=True, default_api_url="https://api.openai.com/v1"))
                s.add(LLModel(id=f"llm-main-{tenant}", tenant_id=tenant, name="gpt-main", provider_id=f"prov-openai-{tenant}",
                              model_name="gpt-5.2", mode="chat"))
                s.add(LLModel(id=f"llm-small-{tenant}", tenant_id=tenant, name="gpt-small",
                              provider_id=f"prov-openai-{tenant}", model_name="gpt-5.2-mini", mode="chat"))
                s.add(MCPServer(id=f"mcp-crm-{tenant}", tenant_id=tenant, name="crm", base_url="https://crm.example.com",
                                mcp_endpoint_path="/mcp"))
                s.add(ServerConfig(id=f"srvconf-crm-{tenant}", tenant_id=tenant, mcp_server_id=f"mcp-crm-{tenant}",
                                   name="crm-default", is_default=True, enabled=True))
                s.add(MCPServer(id=f"mcp-bare-{tenant}", tenant_id=tenant, name="bare", base_url="https://bare.example.com",
                                mcp_endpoint_path="/mcp"))

        harness.seed(seed)
        yield harness
        harness.close()


def _stack() -> str:
    _n["i"] += 1
    return f"f11-{_n['i']}"


def _doc(kind: str, name: str, spec: dict, **meta) -> dict:
    return {"apiVersion": "ai.brutor/config/v1", "kind": kind, "metadata": {"name": name, **meta}, "spec": spec}


def _group(name: str, **spec) -> dict:
    return _doc("ResourceGroup", name, {"groupType": "team", **spec})


def _system(name: str, **spec) -> dict:
    return _doc("AISystem", name, {"systemKind": "agent", **spec})


def _extractor(name: str, system: str, **spec) -> dict:
    return _doc("FactExtractor", name, {"systemRef": {"name": system}, "action": VERIFY, "phase": "response",
                                        "facts": [{"name": "verified", "path": "/verified", "type": "boolean"},
                                                  {"name": "applicant_id", "path": "/applicant_id", "type": "string",
                                                   "sensitive": True}], **spec})


def _rule(**over) -> dict:
    return {"kind": "requires", "applies_to": {"action": REPORT},
            "event": {"action": VERIFY, "phase": "response", "where": {"fact": "verified", "eq": True}},
            "correlate": {"event_fact": "applicant_id", "action_arg": "/applicant_id"},
            "within": "PT30M", "effect": "deny", **over}


def _policy(name: str, system: str, **rule) -> dict:
    from app.services.config_as_code.kinds import doc_case

    return _doc("RunPolicy", name, {"systemRef": {"name": system}, "rule": doc_case.to_file(_rule(**rule))})


def _plan(h, docs, stack, headers=None, **extra):
    return h.client.post(f"{BASE}/plan", json={"documents": docs, "stack": stack, **extra},
                         headers=headers or h.headers("t1"))


def _apply(h, docs, stack, headers=None, **extra):
    return h.client.post(f"{BASE}/apply", json={"documents": docs, "stack": stack, **extra},
                         headers=headers or h.headers("t1"))


def _ok(r) -> dict:
    assert r.status_code == 200, r.text
    return r.json()


def _actions(plan: dict) -> dict:
    return {f"{r['kind']}/{r['name']}": r["action"] for r in plan["resources"]}


def _code(r) -> str:
    detail = r.json()["detail"]
    return detail["code"] if isinstance(detail, dict) else str(detail)


def _problems(r) -> list:
    return [(p["document"], p["path"], p["code"]) for p in r.json()["detail"]["problems"]]


def _group_row(h, name: str):
    with h.Factory() as s:
        row = s.query(ResourceGroup).filter_by(tenant_id="t1", name=name).first()
        if row is not None:
            s.expunge(row)
        return row


def _export(h, *kinds, stack=None):
    params = [("kind", k) for k in kinds] + ([("stack", stack)] if stack else [])
    return _ok(h.client.get(f"{BASE}/export", params=params, headers=h.headers("t1")))


def _round_trip(h, docs, stack, *kinds):
    """The second apply and the plan of the export are empty."""
    again = _ok(_plan(h, docs, stack))
    assert set(_actions(again).values()) == {"noop"}, _actions(again)
    exported = [d for d in _export(h, *kinds, stack=stack)["documents"]]
    assert {d["metadata"]["name"] for d in exported} == {d["metadata"]["name"] for d in docs}
    for d in exported:
        d["metadata"].pop("stack", None)
    replan = _ok(_plan(h, exported, stack))
    assert set(_actions(replan).values()) == {"noop"}, [r for r in replan["resources"] if r["action"] != "noop"]
    return exported


# ── ResourceGroup ───────────────────────────────────────────────────────────


class TestResourceGroup:
    def test_hierarchy_bindings_limits_round_trip_and_prune(self, h):
        stack = _stack()
        parent, child = f"org-{stack}", f"team-{stack}"
        docs = [
            # The child first in the files: the apply puts its parent first.
            _group(child, parentRef={"name": parent}, owner="lending@example.com",
                   models=[{"modelRef": {"name": "gpt-main"}, "limits": {"budget": {"monthlyLimitUsd": 50}}}],
                   mcpServers=[{"serverRef": {"name": "crm"},
                                "capabilities": [{"type": "tool", "name": "delete_customer", "access": "disabled"}]}],
                   limits={"llm": {"budget": {"monthlyLimitUsd": 400, "hardStop": True}},
                           "mcp": {"perTool": {"export_all": {"maxCallsPerDay": 5}}}},
                   governance={"mcp": {"defaultToolAccess": "approval_required"}}),
            _group(parent, groupType="organization"),
        ]
        plan = _ok(_plan(h, docs, stack))
        assert [r["name"] for r in plan["resources"]] == [parent, child]
        assert set(_actions(plan).values()) == {"create"}
        _ok(_apply(h, docs, stack))
        row = _group_row(h, child)
        assert row.parent_group_id == _group_row(h, parent).id
        assert row.llm_global_limits == {"budget": {"monthly_limit_usd": 400, "hard_stop": True}}
        # A tool's name is an identifier: never renamed.
        assert row.mcp_global_limits == {"per_tool": {"export_all": {"max_calls_per_day": 5}}}
        assert row.mcp_global_governance == {"default_tool_access": "approval_required"}
        with h.Factory() as s:
            from app.database.models.resource_group import resource_group_llm_models, resource_group_mcp_capabilities

            binding = s.execute(resource_group_llm_models.select().where(
                resource_group_llm_models.c.resource_group_id == row.id)).first()
            assert binding.llm_model_id == "llm-main-t1" and binding.limits == {"budget": {"monthly_limit_usd": 50}}
            caps = s.execute(resource_group_mcp_capabilities.select().where(
                resource_group_mcp_capabilities.c.resource_group_id == row.id)).all()
            assert [(c.capability_name, c.access) for c in caps] == [("delete_customer", "disabled")]
        exported = _round_trip(h, docs, stack, "ResourceGroup")
        spec = next(d for d in exported if d["metadata"]["name"] == child)["spec"]
        assert spec["limits"]["llm"] == {"budget": {"monthlyLimitUsd": 400, "hardStop": True}}
        assert "inheritResources" not in spec  # a default: left out of an export

        # A change of one binding writes only that binding.
        docs[0]["spec"]["models"] = [{"modelRef": {"name": "gpt-small"}}]
        plan = _ok(_plan(h, docs, stack))
        assert _actions(plan)[f"ResourceGroup/{child}"] == "update"
        _ok(_apply(h, docs, stack))
        with h.Factory() as s:
            from app.database.models.resource_group import resource_group_llm_models

            ids = [b.llm_model_id for b in s.execute(resource_group_llm_models.select().where(
                resource_group_llm_models.c.resource_group_id == row.id))]
            assert ids == ["llm-small-t1"]

        # Prune: the child goes before its parent.
        plan = _ok(_plan(h, [], stack, prune=True))
        assert [r["name"] for r in plan["resources"] if r["action"] == "delete"] in ([child, parent], [parent, child])
        result = _ok(_apply(h, [], stack, prune=True))
        assert [r["name"] for r in result["resources"] if r["action"] == "delete"] == [child, parent]
        assert _group_row(h, child) is None and _group_row(h, parent) is None

    def test_cycle_unknown_reference_and_name_of_another_kind_are_refused(self, h):
        stack = _stack()
        a, b = f"a-{stack}", f"b-{stack}"
        r = _plan(h, [_group(a, parentRef={"name": b}), _group(b, parentRef={"name": a})], stack)
        assert r.status_code == 422 and "reference_cycle" in {p[2] for p in _problems(r)}
        r = _plan(h, [_group(a, models=[{"modelRef": {"name": "no-such-model"}}])], stack)
        assert (f"ResourceGroup/{a}", "spec.models[0].modelRef", "reference_unresolved") in _problems(r)
        system = f"sys-{stack}"
        _ok(_apply(h, [_system(system)], stack))
        r = _plan(h, [_group(system)], _stack())
        assert (f"ResourceGroup/{system}", "metadata.name", "name_taken_by_other_kind") in _problems(r)

    def test_a_group_name_is_unique_in_the_tenant(self, h):
        stack = _stack()
        top, other = f"top-{stack}", f"other-{stack}"
        _ok(_apply(h, [_group(top), _group(other)], stack))
        # The admin API refuses a second group of a name, under any parent.
        r = h.client.post("/v1/admin/resource-groups", json={"name": top, "parent_group_id": _group_row(h, other).id},
                          headers=h.headers("t1"))
        assert r.status_code == 409, r.text
        # Another tenant may have it.
        r = h.client.post("/v1/admin/resource-groups", json={"name": top}, headers=h.headers("t2"))
        assert r.status_code == 201, r.text

    def test_an_unowned_group_is_adopted_only_when_asked_and_another_stacks_is_refused(self, h):
        name = f"console-{_stack()}"
        assert h.client.post("/v1/admin/resource-groups", json={"name": name}, headers=h.headers("t1")).status_code == 201
        stack = _stack()
        plan = _ok(_plan(h, [_group(name, groupType="custom")], stack))
        assert _actions(plan) == {f"ResourceGroup/{name}": "adopt"}
        assert _code(_apply(h, [_group(name, groupType="custom")], stack)) == "unowned_exists"
        _ok(_apply(h, [_group(name, groupType="custom")], stack, adopt=True))
        r = _apply(h, [_group(name, groupType="custom")], _stack(), adopt=True)
        assert r.status_code == 409 and _code(r) == "owned_by_other_stack"

    def test_a_policy_binding_needs_the_policys_update_permission(self, h):
        stack = _stack()
        guard = f"guard-{stack}"
        guardrail = _doc("Guardrail", guard, {"surfaces": ["chat_input"]})
        group = _group(f"g-{stack}", guardrailRefs=[{"name": guard}])
        plan = _ok(_plan(h, [guardrail, group], stack))
        assert Permission.GUARDRAIL_UPDATE.value in plan["required_permissions"]
        assert Permission.RESOURCE_GROUP_CREATE.value in plan["required_permissions"]
        groups_only = h.limited_headers("t1", [Permission.RESOURCE_GROUP_READ, Permission.RESOURCE_GROUP_CREATE,
                                               Permission.RESOURCE_GROUP_UPDATE, Permission.GUARDRAIL_READ])
        r = _apply(h, [group], stack, headers=groups_only)
        assert r.status_code in (403, 422), r.text
        _ok(_apply(h, [guardrail, group], stack))
        with h.Factory() as s:
            from app.database.models.guardrail_config import GuardrailConfig

            config = s.query(GuardrailConfig).filter_by(tenant_id="t1", name=guard).first()
            assert [g.name for g in config.groups] == [f"g-{stack}"]
        plan = _ok(_plan(h, [guardrail, group], stack, headers=groups_only))
        assert plan["missing_permissions"] == []  # nothing to write: nothing missing

    def test_an_mcp_server_without_a_server_configuration_is_refused_with_the_way_out(self, h):
        stack = _stack()
        r = _plan(h, [_group(f"g-{stack}", mcpServers=[{"serverRef": {"name": "bare"}}])], stack)
        assert (f"ResourceGroup/g-{stack}", "spec.mcpServers[0].serverRef", "mcp_server_config_missing") in _problems(r)

    def test_a_server_configuration_its_document_states_binds_in_the_same_apply(self, h):
        """The binding check reads the server's configurations as the apply
        leaves them: those its MCPServer document of this plan states."""
        stack = _stack()
        name = f"fresh-{stack}"

        def server(*configs):
            return _doc("MCPServer", name, {"baseUrl": f"https://{name}.example.com", "mcpEndpointPath": "/mcp",
                                            "serverConfigs": [dict(c) for c in configs]})

        main, ops = {"name": "main", "isDefault": True}, {"name": "ops"}
        named = _group(f"g-{stack}", mcpServers=[{"serverRef": {"name": name}, "config": "ops"}])
        default = _group(f"d-{stack}", mcpServers=[{"serverRef": {"name": name}}])
        docs = [server(main, ops), named, default]
        plan = _ok(_plan(h, docs, stack))
        assert _actions(plan) == {f"MCPServer/{name}": "create", f"ResourceGroup/g-{stack}": "create",
                                  f"ResourceGroup/d-{stack}": "create"}
        _ok(_apply(h, docs, stack))
        with h.Factory() as s:
            bound = {g: sorted(c for (c,) in s.query(ServerConfig.name).join(
                resource_group_server_configs, resource_group_server_configs.c.server_config_id == ServerConfig.id).join(
                ResourceGroup, ResourceGroup.id == resource_group_server_configs.c.resource_group_id).filter(
                ResourceGroup.tenant_id == "t1", ResourceGroup.name == f"{g}-{stack}"))
                for g in ("g", "d")}
        assert bound == {"g": ["ops"], "d": ["main"]}
        # The apply left what the plan planned: nothing more to write.
        assert set(_actions(_ok(_plan(h, docs, stack))).values()) == {"noop"}
        # A configuration the document no longer states is gone for the
        # binding too, although it is still live.
        r = _plan(h, [server(main), named, default], stack)
        assert r.status_code == 422, r.text
        assert (f"ResourceGroup/g-{stack}", "spec.mcpServers[0].config", "mcp_server_config_missing") in _problems(r)
        # And a server whose document states none has no default to bind.
        r = _plan(h, [_doc("MCPServer", f"empty-{stack}", {"baseUrl": f"https://empty-{stack}.example.com",
                                                          "mcpEndpointPath": "/mcp"}),
                      _group(f"e-{stack}", mcpServers=[{"serverRef": {"name": f"empty-{stack}"}}])], stack)
        assert (f"ResourceGroup/e-{stack}", "spec.mcpServers[0].serverRef", "mcp_server_config_missing") in _problems(r)


# ── AISystem, FactExtractor, RunPolicy ──────────────────────────────────────


class TestInheritanceAtPlan:
    """A plan refuses what the apply would refuse: a new group's limits and
    governance are checked against its place as the apply leaves it (its
    planned parent, what the documents written before it state), not only
    by the write."""

    @staticmethod
    def _parity(h, docs, stack):
        plan = _plan(h, docs, stack)
        apply = _apply(h, docs, stack)
        assert plan.status_code == apply.status_code == 422, (plan.text, apply.text)
        assert _code(plan) == _code(apply) == "config_invalid"
        assert _problems(plan) == _problems(apply)
        return _problems(plan)

    def test_a_new_child_looser_than_its_new_parent_is_refused_at_plan(self, h):
        stack = _stack()
        parent, child = f"org-{stack}", f"team-{stack}"
        docs = [_group(parent, limits={"llm": {"budget": {"monthlyLimitUsd": 100, "hardStop": True}}}),
                _group(child, parentRef={"name": parent}, limits={"llm": {"budget": {"monthlyLimitUsd": 500}}})]
        problems = self._parity(h, docs, stack)
        assert any(d == f"ResourceGroup/{child}" and p == "spec.limits.llm" for d, p, _ in problems), problems
        assert _group_row(h, parent) is None and _group_row(h, child) is None

    def test_a_new_child_of_a_live_parent_is_refused_at_plan(self, h):
        stack = _stack()
        parent, child = f"live-{stack}", f"kid-{stack}"
        _ok(_apply(h, [_group(parent, limits={"llm": {"budget": {"monthlyLimitUsd": 100, "hardStop": True}}})], stack))
        docs = [_group(parent, limits={"llm": {"budget": {"monthlyLimitUsd": 100, "hardStop": True}}}),
                _group(child, parentRef={"name": parent}, limits={"llm": {"budget": {"monthlyLimitUsd": 900}}})]
        problems = self._parity(h, docs, stack)
        assert any(d == f"ResourceGroup/{child}" for d, _, _ in problems), problems

    def test_a_parent_tightened_in_the_same_plan_is_what_its_child_is_checked_against(self, h):
        stack = _stack()
        parent, child = f"tight-{stack}", f"under-{stack}"
        _ok(_apply(h, [_group(parent, limits={"llm": {"budget": {"monthlyLimitUsd": 1000}}}),
                       _group(child, parentRef={"name": parent}, limits={"llm": {"budget": {"monthlyLimitUsd": 500}}})],
                   stack))
        # The parent drops to 100 and the child stays at 500: the child's write
        # comes after the parent's, so the apply refuses it, and so does the plan.
        docs = [_group(parent, limits={"llm": {"budget": {"monthlyLimitUsd": 100}}}),
                _group(child, parentRef={"name": parent}, limits={"llm": {"budget": {"monthlyLimitUsd": 500}}})]
        problems = self._parity(h, docs, stack)
        assert any(d == f"ResourceGroup/{child}" for d, _, _ in problems), problems

    def test_new_siblings_that_together_exceed_their_new_parent_are_refused_at_plan(self, h):
        stack = _stack()
        parent = f"pool-{stack}"
        docs = [_group(parent, limits={"llm": {"budget": {"monthlyLimitUsd": 100}}}),
                _group(f"a-{stack}", parentRef={"name": parent}, limits={"llm": {"budget": {"monthlyLimitUsd": 60}}}),
                _group(f"b-{stack}", parentRef={"name": parent}, limits={"llm": {"budget": {"monthlyLimitUsd": 60}}})]
        problems = self._parity(h, docs, stack)
        assert [d for d, _, _ in problems] == [f"ResourceGroup/b-{stack}"], problems

    def test_a_new_child_within_its_new_parent_plans_and_applies(self, h):
        stack = _stack()
        parent, child = f"ok-{stack}", f"okkid-{stack}"
        docs = [_group(parent, limits={"llm": {"budget": {"monthlyLimitUsd": 100}}}),
                _group(child, parentRef={"name": parent}, limits={"llm": {"budget": {"monthlyLimitUsd": 40}}},
                       models=[{"modelRef": {"name": "gpt-main"}, "limits": {"budget": {"monthlyLimitUsd": 30}}}])]
        assert set(_actions(_ok(_plan(h, docs, stack))).values()) == {"create"}
        _ok(_apply(h, docs, stack))
        _round_trip(h, docs, stack, "ResourceGroup")

    def test_a_new_childs_binding_above_what_its_chain_allows_is_refused_at_plan(self, h):
        stack = _stack()
        parent, child = f"cap-{stack}", f"capkid-{stack}"
        docs = [_group(parent, limits={"llm": {"budget": {"monthlyLimitUsd": 100}}}),
                _group(child, parentRef={"name": parent},
                       models=[{"modelRef": {"name": "gpt-main"}, "limits": {"budget": {"monthlyLimitUsd": 300}}}])]
        problems = self._parity(h, docs, stack)
        assert any(d == f"ResourceGroup/{child}" and p.startswith("spec.models[0].limits") for d, p, _ in problems), \
            problems


class TestAISystem:
    def _docs(self, stack):
        group, system = f"pay-{stack}", f"refunds-{stack}"
        return group, system, [
            _policy("report-after-kyc", system),
            _extractor("kyc", system),
            _system(system, parentRef={"name": group}, owner="payments@example.com",
                    models=[{"modelRef": {"name": "gpt-main"}}], mcpServers=[{"serverRef": {"name": "crm"}}],
                    limits={"llm": {"budget": {"monthlyLimitUsd": 400, "hardStop": True}}},
                    envelope={"max_cost_per_run_usd": 2.5},
                    outcomes=[{"id": "refunded", "label": "Refunded", "countsTowardBaseline": True}],
                    runContinuity="required_for_protected"),
            _group(group, groupType="business_unit"),
        ]

    def test_a_system_its_extractors_and_policies_in_one_apply_round_trip(self, h):
        stack = _stack()
        group, system, docs = self._docs(stack)
        plan = _ok(_plan(h, docs, stack))
        assert [f"{r['kind']}/{r['name']}" for r in plan["resources"]] == [
            f"ResourceGroup/{group}", f"AISystem/{system}", f"FactExtractor/{system}/kyc",
            f"RunPolicy/{system}/report-after-kyc"]
        assert Permission.RUN_POLICY_MANAGE.value in plan["required_permissions"]
        _ok(_apply(h, docs, stack))
        row = _group_row(h, system)
        assert row.group_type == GroupType.AI_SYSTEM and row.lifecycle_stage == "proposed"
        assert row.run_continuity == "required_for_protected"
        assert row.operating_envelope == {"max_cost_per_run_usd": 2.5}
        assert [o["id"] for o in row.declared_outcomes] == ["refunded"]
        with h.Factory() as s:
            extractor = s.query(RunFactExtractor).filter_by(tenant_id="t1", group_id=row.id).one()
            assert extractor.name == "kyc" and extractor.action == VERIFY
            policy = s.query(RunPolicy).filter_by(tenant_id="t1", group_id=row.id).one()
            assert policy.id == "report-after-kyc" and policy.mode == "audit" and policy.effect == "deny"
        exported = _round_trip(h, docs, stack, "ResourceGroup", "AISystem", "FactExtractor", "RunPolicy")
        rp = next(d for d in exported if d["kind"] == "RunPolicy")
        assert rp["metadata"]["name"] == "report-after-kyc" and rp["spec"]["systemRef"] == {"name": system}
        fx = next(d for d in exported if d["kind"] == "FactExtractor")
        assert fx["metadata"]["name"] == "kyc"

        # Prune: the policy, then the extractor, then the system, then its group.
        result = _ok(_apply(h, [], stack, prune=True))
        assert [r["kind"] for r in result["resources"] if r["action"] == "delete"] == [
            "RunPolicy", "FactExtractor", "AISystem", "ResourceGroup"]

    def test_a_policy_reading_a_fact_nobody_declares_is_refused_at_plan_time(self, h):
        stack = _stack()
        system = f"s-{stack}"
        docs = [_system(system), _policy("p-undeclared", system)]
        r = _plan(h, docs, stack)
        assert r.status_code == 422
        problems = _problems(r)
        assert any(p[0] == f"RunPolicy/{system}/p-undeclared" and p[1].startswith("spec.rule") for p in problems)
        # A rule outside the grammar's closed schema is refused as the
        # document is read (before it is placed in its AI System), with its
        # path and the run policy's code.
        r = _plan(h, [_system(system), _extractor("kyc", system), _policy("p-bad", system, effect="explode")], stack)
        assert ("RunPolicy/p-bad", "spec.rule.effect", "run_policy_invalid") in _problems(r)
        assert not h.client.get(f"{BASE}/stacks/{stack}", headers=h.headers("t1")).status_code == 200

    def test_unknown_system_and_two_extractors_of_one_action_are_refused(self, h):
        stack = _stack()
        r = _plan(h, [_policy("p-x", "no-such-system")], stack)
        assert ("RunPolicy/no-such-system/p-x", "spec.systemRef", "reference_unresolved") in _problems(r)
        system = f"s-{stack}"
        r = _plan(h, [_system(system), _extractor("one", system), _extractor("two", system)], stack)
        assert "fact_extractor_exists" in {p[2] for p in _problems(r)}

    def test_accepted_callers_may_name_each_other(self, h):
        stack = _stack()
        a, b = f"front-{stack}", f"back-{stack}"
        docs = [_system(a, intendedClientSystems=[{"name": b}]), _system(b, intendedClientSystems=[{"name": a}])]
        _ok(_apply(h, docs, stack))
        assert _group_row(h, a).intended_client_systems == [_group_row(h, b).id]
        assert _group_row(h, b).intended_client_systems == [_group_row(h, a).id]
        assert set(_actions(_ok(_plan(h, docs, stack))).values()) == {"noop"}

    def test_mint_contracts_mints_a_draft_for_each_system_whose_configuration_changed(self, h):
        stack = _stack()
        system = f"minted-{stack}"
        docs = [_system(system, envelope={"max_cost_per_run_usd": 1.0})]
        plan = _ok(_plan(h, docs, stack, mint_contracts=True))
        assert [f["kind"] for f in plan["followups"] if f["kind"] == "contract_mint"] == ["contract_mint"]
        result = _ok(_apply(h, docs, stack, mint_contracts=True))
        mint = next(f for f in result["followups"] if f["kind"] == "contract_mint")
        assert mint["state"] == "done", mint
        with h.Factory() as s:
            contracts = s.query(AISystemContract).filter_by(tenant_id="t1", ai_system_id=_group_row(h, system).id).all()
            assert [(c.version, c.status) for c in contracts] == [(1, "draft")]
        # Unchanged: nothing to apply, nothing minted.
        result = _ok(_apply(h, docs, stack, mint_contracts=True))
        assert result["followups"] == [] and result["committed"] is False
        # A run policy changes the system's resolved configuration: a second draft.
        docs += [_extractor("kyc", system), _policy("p-one", system)]
        result = _ok(_apply(h, docs, stack, mint_contracts=True))
        mint = next(f for f in result["followups"] if f["kind"] == "contract_mint")
        assert mint["state"] == "done" and "version 2" in mint["detail"]
        # Without the option, no follow-up and no contract.
        docs[0]["spec"]["envelope"] = {"max_cost_per_run_usd": 3.0}
        result = _ok(_apply(h, docs, stack))
        assert not [f for f in result["followups"] if f["kind"] == "contract_mint"]

    def test_a_saved_plan_keeps_its_mint_option(self, h):
        stack = _stack()
        docs = [_system(f"saved-{stack}")]
        saved = _ok(_plan(h, docs, stack, mint_contracts=True))
        r = _apply(h, docs, stack, plan=saved)
        assert r.status_code == 422 and _code(r) == "plan_options_mismatch"
        _ok(_apply(h, docs, stack, plan=saved, mint_contracts=True))

    def test_the_kinds_schemas_are_camel_case(self, h):
        schema = _ok(h.client.get(f"{BASE}/schema", headers=h.headers("t1")))
        kinds = schema["kinds"] if "kinds" in schema else schema
        system = kinds["AISystem"]["properties"]["spec"]
        text = str(system)
        for key in ("parentRef", "mcpServers", "runContinuity", "dataScope", "intendedClientSystems",
                    "guardrailRefs"):
            assert key in text, key
        assert "systemRef" in str(kinds["RunPolicy"]) and "systemRef" in str(kinds["FactExtractor"])
        assert "per_tool" not in str(kinds["ResourceGroup"]) or "perTool" in str(kinds["ResourceGroup"])

    def test_the_ownership_of_a_run_policy_is_by_its_system(self, h):
        stack = _stack()
        a, b = f"sa-{stack}", f"sb-{stack}"
        docs = [_system(a), _system(b), _extractor("kyc", a), _extractor("kyc", b),
                _policy("same-id", a), _policy("same-id", b)]
        _ok(_apply(h, docs, stack))
        with h.Factory() as s:
            names = sorted(o.name for o in s.query(ConfigOwnership).filter_by(tenant_id="t1", stack=stack,
                                                                               kind="RunPolicy"))
        assert names == [f"{a}/same-id", f"{b}/same-id"]


STRICT_POLICY = {"mode": "enforce", "minAssurance": "workload", "allowUserKeys": False, "allowedIssuers": None,
                 "maxTokenLifetimeS": 1800, "maxKeyTtlDays": 30, "networkFindingsIncludeWorkload": False,
                 "keyRefusedNetworkClasses": []}


class TestDeclaredParts:
    def test_identity_policy_data_scope_liveness_and_skill_activation(self, h):
        stack = _stack()
        system = f"parts-{stack}"
        docs = [_system(system, identityPolicy=STRICT_POLICY, runContinuity="required",
                        skillActivation={"mode": "required", "ttlSecs": 600},
                        dataScope={"mode": "audit", "onUnbound": "allow"},
                        liveness={"mode": "scheduled", "expectedMinRuns": 2, "windowSeconds": 7200})]
        plan = _ok(_plan(h, docs, stack))
        assert Permission.IDENTITY_POLICY_MANAGE.value in plan["required_permissions"]
        _ok(_apply(h, docs, stack))
        row = _group_row(h, system)
        assert row.identity_policy["min_assurance"] == "workload" and row.identity_policy["max_key_ttl_days"] == 30
        assert (row.run_continuity, row.skill_activation, row.skill_activation_ttl_secs) == ("required", "required", 600)
        with h.Factory() as s:
            from app.database.models.ai_system_data_scope import AISystemDataScope
            from app.database.models.ai_system_liveness import AISystemLivenessExpectation

            scope = s.query(AISystemDataScope).filter_by(tenant_id="t1", ai_system_id=row.id).one()
            assert (scope.mode, scope.on_unbound) == ("audit", "allow")
            live = s.query(AISystemLivenessExpectation).filter_by(tenant_id="t1", ai_system_id=row.id).one()
            assert (live.mode, live.expected_min_runs, live.window_seconds) == ("scheduled", 2, 7200)
        _round_trip(h, docs, stack, "AISystem")
        # Loosening both: skill activation goes first, then run continuity.
        docs[0]["spec"].update(runContinuity="optional", skillActivation={"mode": "optional"})
        _ok(_apply(h, docs, stack))
        row = _group_row(h, system)
        assert (row.run_continuity, row.skill_activation) == ("optional", "optional")
        # Activation required with continuity below it: refused at plan time.
        docs[0]["spec"].update(skillActivation={"mode": "required"})
        r = _plan(h, docs, stack)
        assert r.status_code == 422 and "skill_activation_needs_run_continuity" in {p[2] for p in _problems(r)}

    def test_a_skill_entry_is_the_assignment_with_its_settings(self, h):
        from app.database.models.agent_skill import AgentSkill, resource_group_agent_skills

        stack = _stack()
        system = f"skilled-{stack}"
        skill = f"refund-check-{stack}"
        h.seed(lambda s: s.add(AgentSkill(id=f"skill-{stack}", tenant_id="t1", name=skill, description="d",
                                          skill_md_content="# r", skill_md_hash="h", version="1.0.0")))
        settings = [{"skillRef": {"name": skill}, "governance": {"executionMode": "approval_required"}}]
        r = _plan(h, [_system(system, skills=[{"skillRef": {"name": "no-such-skill"}}])], stack)
        assert (f"AISystem/{system}", "spec.skills[0].skillRef", "reference_unresolved") in _problems(r)
        r = _plan(h, [_system(system, skills=[{"skillRef": {"name": skill}, "versions": ["9.9.9"]}])], stack)
        assert (f"AISystem/{system}", "spec.skills[0].versions", "skill_version_not_found") in _problems(r)
        # A pin names a published version (this one is a draft).
        r = _plan(h, [_system(system, skills=[{"skillRef": {"name": skill}, "pin": "1.0.0"}])], stack)
        assert (f"AISystem/{system}", "spec.skills[0].pin", "skill_version_not_published") in _problems(r)
        _ok(_apply(h, [_system(system, skills=settings)], stack))
        gid = _group_row(h, system).id
        with h.Factory() as s:
            binding = s.execute(resource_group_agent_skills.select().where(
                resource_group_agent_skills.c.resource_group_id == gid)).first()
            assert binding.agent_skill_id == f"skill-{stack}"
            assert binding.governance == {"execution_mode": "approval_required"}
        _round_trip(h, [_system(system, skills=settings)], stack, "AISystem")
        # Leaving the entry out unassigns the skill.
        _ok(_apply(h, [_system(system)], stack))
        with h.Factory() as s:
            assert s.execute(resource_group_agent_skills.select().where(
                resource_group_agent_skills.c.resource_group_id == gid)).first() is None

    def test_run_policy_writes_need_run_policy_manage(self, h):
        stack = _stack()
        system = f"perm-{stack}"
        _ok(_apply(h, [_system(system), _extractor("kyc", system)], stack))
        reader = h.limited_headers("t1", [Permission.RESOURCE_GROUP_READ, Permission.RESOURCE_GROUP_UPDATE,
                                          Permission.RUN_POLICY_READ])
        docs = [_system(system), _extractor("kyc", system), _policy("p-one", system)]
        plan = _ok(_plan(h, docs, stack, headers=reader))
        assert plan["missing_permissions"] == [Permission.RUN_POLICY_MANAGE.value]
        r = _apply(h, docs, stack, headers=reader)
        assert r.status_code == 403 and r.json()["detail"]["permissions"] == [Permission.RUN_POLICY_MANAGE.value]
        r = _plan(h, docs, stack, headers=h.limited_headers("t1", [Permission.RESOURCE_GROUP_READ]))
        assert r.status_code == 403 and Permission.RUN_POLICY_READ.value in r.json()["detail"]["permissions"]

    def test_a_console_made_system_exports_and_plans_empty_once_adopted(self, h):
        name = f"console-sys-{_stack()}"
        r = h.client.post("/v1/admin/resource-groups", json={"name": name, "group_type": "ai_system"},
                          headers=h.headers("t1"))
        assert r.status_code == 201, r.text
        exported = [d for d in _export(h, "AISystem")["documents"] if d["metadata"]["name"] == name]
        assert len(exported) == 1 and "stack" not in exported[0]["metadata"]
        stack = _stack()
        _ok(_apply(h, exported, stack, adopt=True))
        assert set(_actions(_ok(_plan(h, exported, stack))).values()) == {"noop"}


# ── A new ancestor's identity floor and capability filters, at plan ─────────

#: A policy below every floor the strict policy and a high-risk group set.
LOOSE_POLICY = {"mode": "audit", "minAssurance": "key", "allowUserKeys": True, "allowedIssuers": None,
                "maxTokenLifetimeS": 3600, "maxKeyTtlDays": None, "networkFindingsIncludeWorkload": False,
                "keyRefusedNetworkClasses": []}


def _crm(*caps) -> list:
    return [{"serverRef": {"name": "crm"},
             "capabilities": [{"type": "tool", "name": n, "access": a} for n, a in caps]}]


class TestNewAncestorAtPlan:
    """What a group's ancestors impose on it (the identity policy floor, the
    capability filters of a server configuration, the skill governance) is
    checked by the plan against the chain as the apply leaves it: ancestors
    the same documents create or change included. A plan refuses what the
    apply would refuse, with the same document, path and code; the apply
    keeps its own check at each write."""

    _parity = staticmethod(TestInheritanceAtPlan._parity)

    @staticmethod
    def _plans_and_applies(h, docs, stack, **extra):
        assert _ok(_plan(h, docs, stack, **extra))["resources"]
        _ok(_apply(h, docs, stack, **extra))

    # -- the identity policy floor ------------------------------------------

    def test_a_new_childs_policy_below_its_new_parents_is_refused_at_plan(self, h):
        stack = _stack()
        parent, child = f"idp-{stack}", f"idk-{stack}"
        docs = [_group(child, parentRef={"name": parent}, identityPolicy=LOOSE_POLICY),
                _group(parent, identityPolicy=STRICT_POLICY)]
        problems = self._parity(h, docs, stack)
        assert problems == [(f"ResourceGroup/{child}", "spec.identityPolicy", "identity_policy_below_floor")]
        assert _group_row(h, parent) is None and _group_row(h, child) is None

    def test_the_floor_of_a_new_high_risk_ancestor_holds_a_live_chain_below_it(self, h):
        # live root -> new high-risk middle -> new child: the risk floor comes
        # from a group that does not exist yet, two levels from the child.
        stack = _stack()
        root, middle, child = f"root-{stack}", f"mid-{stack}", f"leaf-{stack}"
        _ok(_apply(h, [_group(root)], stack))
        docs = [_group(root),
                _group(middle, parentRef={"name": root}, euAiActRiskTier="high"),
                _group(child, parentRef={"name": middle}, identityPolicy=LOOSE_POLICY)]
        problems = self._parity(h, docs, stack)
        assert problems == [(f"ResourceGroup/{child}", "spec.identityPolicy", "identity_policy_below_floor")]

    def test_three_new_levels_hold_the_grandchild_to_the_roots_policy(self, h):
        stack = _stack()
        a, b, c = f"ga-{stack}", f"gb-{stack}", f"gc-{stack}"
        docs = [_group(c, parentRef={"name": b}, identityPolicy=LOOSE_POLICY),
                _group(b, parentRef={"name": a}),
                _group(a, identityPolicy=STRICT_POLICY)]
        problems = self._parity(h, docs, stack)
        assert problems == [(f"ResourceGroup/{c}", "spec.identityPolicy", "identity_policy_below_floor")]

    def test_an_ai_system_under_a_new_group_is_held_to_its_floor(self, h):
        stack = _stack()
        parent, system = f"sysp-{stack}", f"sys-{stack}"
        docs = [_system(system, parentRef={"name": parent}, identityPolicy=LOOSE_POLICY),
                _group(parent, identityPolicy=STRICT_POLICY)]
        problems = self._parity(h, docs, stack)
        assert problems == [(f"AISystem/{system}", "spec.identityPolicy", "identity_policy_below_floor")]

    def test_a_live_parent_relaxed_in_the_same_plan_lets_its_child_relax(self, h):
        # The parent's write comes first: the child is held to the parent as
        # the apply leaves it, not as it is now.
        stack = _stack()
        parent, child = f"rel-{stack}", f"relk-{stack}"
        _ok(_apply(h, [_group(parent, identityPolicy=STRICT_POLICY)], stack))
        docs = [_group(parent), _group(child, parentRef={"name": parent}, identityPolicy=LOOSE_POLICY)]
        self._plans_and_applies(h, docs, stack)
        assert _group_row(h, child).identity_policy["min_assurance"] == "key"

    def test_a_child_moved_under_a_new_strict_parent_is_refused_at_plan(self, h):
        stack = _stack()
        parent, child = f"mvp-{stack}", f"mvk-{stack}"
        _ok(_apply(h, [_group(child, identityPolicy=LOOSE_POLICY)], stack))
        docs = [_group(child, parentRef={"name": parent}, identityPolicy=LOOSE_POLICY),
                _group(parent, identityPolicy=STRICT_POLICY)]
        problems = self._parity(h, docs, stack)
        assert problems == [(f"ResourceGroup/{child}", "spec.identityPolicy", "identity_policy_below_floor")]
        assert _group_row(h, child).parent_group_id is None

    def test_a_child_at_its_new_parents_floor_plans_and_applies(self, h):
        stack = _stack()
        parent, child = f"okp-{stack}", f"okk-{stack}"
        docs = [_group(parent, identityPolicy=STRICT_POLICY),
                _group(child, parentRef={"name": parent}, identityPolicy={**STRICT_POLICY, "maxKeyTtlDays": 7})]
        self._plans_and_applies(h, docs, stack)
        _round_trip(h, docs, stack, "ResourceGroup")

    # -- the capability filters of a server configuration -------------------

    def test_a_new_child_enabling_what_its_new_parent_disables_is_refused_at_plan(self, h):
        stack = _stack()
        parent, child = f"capp-{stack}", f"capk-{stack}"
        docs = [_group(child, parentRef={"name": parent}, mcpServers=_crm(("delete_customer", "enabled"))),
                _group(parent, mcpServers=_crm(("delete_customer", "disabled")))]
        problems = self._parity(h, docs, stack)
        assert problems == [(f"ResourceGroup/{child}", "spec.mcpServers[0].capabilities", "invalid")]

    def test_the_strictest_filter_of_new_ancestors_two_levels_up_holds(self, h):
        stack = _stack()
        a, b, c = f"fa-{stack}", f"fb-{stack}", f"fc-{stack}"
        docs = [_group(a, mcpServers=_crm(("export_all", "approval_required"))),
                _group(b, parentRef={"name": a}, mcpServers=_crm(("export_all", "approval_required"))),
                _group(c, parentRef={"name": b}, mcpServers=_crm(("export_all", "enabled")))]
        problems = self._parity(h, docs, stack)
        assert problems == [(f"ResourceGroup/{c}", "spec.mcpServers[0].capabilities", "invalid")]

    def test_a_siblings_filter_does_not_hold_another_branch(self, h):
        # Capability filters follow a group's own chain; another branch's
        # stricter filter grants or refuses nothing here (allow-wins across
        # groups is the gateway's, at the call).
        stack = _stack()
        root, left, right, leaf = f"sr-{stack}", f"sl-{stack}", f"sg-{stack}", f"sk-{stack}"
        docs = [_group(root),
                _group(left, parentRef={"name": root}, mcpServers=_crm(("delete_customer", "disabled"))),
                _group(right, parentRef={"name": root}, mcpServers=_crm(("delete_customer", "approval_required"))),
                _group(leaf, parentRef={"name": right}, mcpServers=_crm(("delete_customer", "approval_required")))]
        self._plans_and_applies(h, docs, stack)
        # The same leaf under the disabling sibling is refused.
        docs[3] = _group(leaf, parentRef={"name": left}, mcpServers=_crm(("delete_customer", "approval_required")))
        problems = self._parity(h, docs, stack)
        assert problems == [(f"ResourceGroup/{leaf}", "spec.mcpServers[0].capabilities", "invalid")]

    def test_a_live_parents_filter_relaxed_in_the_same_plan_lets_its_child_relax(self, h):
        stack = _stack()
        parent, child = f"lfp-{stack}", f"lfk-{stack}"
        _ok(_apply(h, [_group(parent, mcpServers=_crm(("delete_customer", "disabled")))], stack))
        docs = [_group(parent, mcpServers=[{"serverRef": {"name": "crm"}}]),
                _group(child, parentRef={"name": parent}, mcpServers=_crm(("delete_customer", "enabled")))]
        self._plans_and_applies(h, docs, stack)

    def test_a_configuration_the_plan_creates_is_checked_down_the_new_chain(self, h):
        stack = _stack()
        server, parent, child = f"srv-{stack}", f"cfp-{stack}", f"cfk-{stack}"
        configs = [{"name": f"{server}-main", "isDefault": True}]
        binding = lambda access: [{"serverRef": {"name": server},  # noqa: E731
                                   "capabilities": [{"type": "tool", "name": "wire", "access": access}]}]
        docs = [_doc("MCPServer", server, {"baseUrl": f"https://{server}.example.com", "mcpEndpointPath": "/mcp",
                                           "serverConfigs": configs}),
                _group(parent, mcpServers=binding("disabled")),
                _group(child, parentRef={"name": parent}, mcpServers=binding("enabled"))]
        problems = self._parity(h, docs, stack)
        assert problems == [(f"ResourceGroup/{child}", "spec.mcpServers[0].capabilities", "invalid")]
        docs[2] = _group(child, parentRef={"name": parent}, mcpServers=binding("disabled"))
        self._plans_and_applies(h, docs, stack)

    def test_an_ai_system_under_a_new_group_is_held_to_its_filters(self, h):
        stack = _stack()
        parent, system = f"sfp-{stack}", f"sfs-{stack}"
        docs = [_group(parent, mcpServers=_crm(("delete_customer", "approval_required"))),
                _system(system, parentRef={"name": parent}, mcpServers=_crm(("delete_customer", "enabled")))]
        problems = self._parity(h, docs, stack)
        assert problems == [(f"AISystem/{system}", "spec.mcpServers[0].capabilities", "invalid")]

    # -- skills below a new ancestor ----------------------------------------

    def test_a_skill_binding_looser_than_a_new_ancestors_skill_governance_is_refused(self, h):
        from app.database.models.agent_skill import AgentSkill

        stack = _stack()
        parent, system, skill = f"skp-{stack}", f"sks-{stack}", f"sk-{stack}"
        h.seed(lambda s: s.add(AgentSkill(id=f"skill-{stack}", tenant_id="t1", name=skill, description="d",
                                          skill_md_content="# r", skill_md_hash="h", version="1.0.0")))
        docs = [_group(parent, governance={"skill": {"executionMode": "approval_required"}}),
                _system(system, parentRef={"name": parent},
                        skills=[{"skillRef": {"name": skill}, "governance": {"executionMode": "unrestricted"}}])]
        problems = self._parity(h, docs, stack)
        assert [(d, p) for d, p, _ in problems] == [(f"AISystem/{system}", "spec.skills[0].governance")]

    # -- prune_only plans ---------------------------------------------------

    def test_a_prune_only_plan_still_checks_the_documents_new_chain(self, h):
        stack = _stack()
        gone, parent, child = f"pg-{stack}", f"pp-{stack}", f"pk-{stack}"
        _ok(_apply(h, [_group(gone)], stack))
        only = [{"kind": "ResourceGroup", "name": gone}]
        docs = [_group(parent, identityPolicy=STRICT_POLICY),
                _group(child, parentRef={"name": parent}, identityPolicy=LOOSE_POLICY,
                       mcpServers=_crm(("delete_customer", "enabled")))]
        docs[0]["spec"]["mcpServers"] = _crm(("delete_customer", "disabled"))
        plan, apply = _plan(h, docs, stack, prune_only=only), _apply(h, docs, stack, prune_only=only)
        assert plan.status_code == apply.status_code == 422, (plan.text, apply.text)
        assert _problems(plan) == _problems(apply) == [
            (f"ResourceGroup/{child}", "spec.mcpServers[0].capabilities", "invalid"),
            (f"ResourceGroup/{child}", "spec.identityPolicy", "identity_policy_below_floor"),
        ]
        assert _group_row(h, gone) is not None
        # Within the floor and the filter, the prune goes ahead with the writes.
        docs[1] = _group(child, parentRef={"name": parent}, identityPolicy=STRICT_POLICY,
                         mcpServers=_crm(("delete_customer", "disabled")))
        plan = _ok(_plan(h, docs, stack, prune_only=only))
        assert _actions(plan) == {f"ResourceGroup/{gone}": "delete", f"ResourceGroup/{parent}": "create",
                                  f"ResourceGroup/{child}": "create"}
        _ok(_apply(h, docs, stack, prune_only=only))
        assert _group_row(h, gone) is None and _group_row(h, child) is not None

    # -- the apply keeps its own checks -------------------------------------

    def test_the_write_still_refuses_what_the_plan_would(self, h, monkeypatch):
        """Defence in depth: with the plan's checks of the chain switched
        off, the writes refuse the same documents and the apply rolls back."""
        from app.services.config_as_code.kinds import groups

        stack = _stack()
        parent, child = f"dp-{stack}", f"dk-{stack}"
        monkeypatch.setattr(groups.GroupKind, "_check_identity_policy", lambda *a, **k: None)
        monkeypatch.setattr(groups.GroupKind, "_check_bindings", lambda *a, **k: None)
        for docs in ([_group(parent, identityPolicy=STRICT_POLICY),
                      _group(child, parentRef={"name": parent}, identityPolicy=LOOSE_POLICY)],
                     [_group(parent, mcpServers=_crm(("delete_customer", "disabled"))),
                      _group(child, parentRef={"name": parent}, mcpServers=_crm(("delete_customer", "enabled")))]):
            assert _plan(h, docs, stack).status_code == 200
            r = _apply(h, docs, stack)
            assert r.status_code in (400, 422), r.text
            assert _group_row(h, parent) is None and _group_row(h, child) is None


# ── Units: the case mapping and the order within a kind ─────────────────────


class TestUnits:
    def test_the_case_mapping_is_exact_both_ways(self):
        from app.services.config_as_code.kinds import doc_case

        for key in ("daily_limit_usd", "max_calls_per_minute", "p95_ms", "a2a", "hard_stop", "tokens"):
            assert doc_case.snake(doc_case.camel(key)) == key
        assert doc_case.camel("a_1") == "a_1"  # would not come back as itself
        doc = {"per_tool": {"export_all": {"max_calls_per_day": 5}}, "frequency": {"burst_limit": 2}}
        filed = doc_case.to_file(doc, frozenset({"per_tool"}))
        assert filed == {"perTool": {"export_all": {"maxCallsPerDay": 5}}, "frequency": {"burstLimit": 2}}
        assert doc_case.to_product(filed, frozenset({"per_tool"})) == doc
        media = {"audio_speech": {"daily_requests": 3}}
        assert doc_case.to_file(media, top_verbatim=True) == {"audio_speech": {"dailyRequests": 3}}
        problems = []
        doc_case.to_product({"dailyLimit": 1, "daily_limit": 2}, document="d", path="spec", problems=problems)
        assert [p.code for p in problems] == ["duplicate_member"]

    def test_the_order_within_a_kind_and_its_cycles(self):
        from app.services.config_as_code import engine
        from app.services.config_as_code.kinds.resource_group import ResourceGroupKind, ResourceGroupSpec

        handler = ResourceGroupKind()

        def entry(name, parent=None):
            spec = ResourceGroupSpec.model_validate({"parentRef": {"name": parent}} if parent else {})
            return engine.Entry("ResourceGroup", name, handler, 7, spec, None, None, None)

        live = {}
        handler.live_references = lambda ctx: live  # the tenant's live groups, by name: their parents
        order = engine._write_order([entry("c", "b"), entry("b", "a"), entry("a"), entry("z")])
        assert [e.name for e in order] == ["a", "b", "c", "z"]
        assert engine._cycles(None, [entry("a"), entry("b", "a")]) == []
        cycle = engine._cycles(None, [entry("a", "b"), entry("b", "a")])
        assert [(p.document, p.path, p.code) for p in cycle] == [("ResourceGroup/a", "spec.parentRef", "reference_cycle")]
        # A cycle through a live group the documents do not name.
        live.update({"x": ["a"]})
        cycle = engine._cycles(None, [entry("a", "x")])
        assert [(p.document, p.code) for p in cycle] == [("ResourceGroup/a", "reference_cycle")]
        assert "a -> x -> a" in cycle[0].message


def test_the_revision_makes_group_and_extractor_names_natural_keys():
    import importlib.util
    from pathlib import Path

    from app.constants.run_policies import FACT_EXTRACTOR_NAME_PATTERN

    (path,) = (Path(__file__).resolve().parents[1] / "alembic" / "versions").glob("*_cfg3_group_extractor_names.py")
    spec = importlib.util.spec_from_file_location("cfg3", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert (module.revision, module.down_revision) == ("cfg3_group_extractor_names", "lcs1_ai_system_lifecycle_stage")
    groups = {c.name: [col.name for col in c.columns] for c in ResourceGroup.__table__.constraints
              if c.__class__.__name__ == "UniqueConstraint"}
    assert groups.get("uq_resource_groups_tenant_name") == ["tenant_id", "name"]
    assert "uix_end_user_groups_tenant_parent_name" not in groups
    extractors = {c.name: [col.name for col in c.columns] for c in RunFactExtractor.__table__.constraints
                  if c.__class__.__name__ == "UniqueConstraint"}
    assert extractors["uq_run_fact_extractors_name"] == ["tenant_id", "group_id", "name"]
    assert RunFactExtractor.__table__.c.name.nullable is False
    import re

    assert re.fullmatch(FACT_EXTRACTOR_NAME_PATTERN, "order-status")
    assert not re.fullmatch(FACT_EXTRACTOR_NAME_PATTERN, "Order_Status")
