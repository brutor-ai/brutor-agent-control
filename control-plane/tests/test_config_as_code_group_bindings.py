# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Group bindings over the Declarative Configuration API (`/v1/admin/config`):
`routingGroups`, `mcpServers[].virtualServerRef` and `agentCards` on a
`ResourceGroup` and an `AISystem`, and the `AgentCard` kind.

* `routingGroups`: the binding of a routing group's virtual model, its
  members bound as derived rows (`bound_via_routing_group_id`, hidden from
  the picker) rewritten in the transaction of every membership change,
  whichever way it arrives (a `Model` document, the admin API); a member
  bound directly too keeps its direct row; removing the entry removes
  exactly what it derived; derived rows are not part of the document, the
  export writes the entry; the admin API refuses to unbind or tune a derived
  row on its own and makes it direct when it binds the member;
* `virtualServerRef`: a virtual server bound through its server
  configuration, with limits and capability filters, exported by name (the
  old exclusion is gone); exactly one of `serverRef` and `virtualServerRef`;
* `agentCards`: the group's card bindings, the one writer of
  `resource_group_agent_cards`; a hand edit through the card's route is
  reported as changed outside;
* the `AgentCard` kind: plan, apply, the second apply empty, export then
  plan empty; signing (tenant, re-signed after a body change, unsigned
  again), a partner signature only from an import, a revoked card refused,
  the serving identity written after the identities, the trusted-fact-source
  permission, the A2A feature gate, a card body the admin API refuses; one
  write path (the admin API's audit actions); the `AIAsset` of a card;
* refusals for every list: dangling, another tenant's, named twice, deletes
  refused while a group the apply keeps binds the target (409 `in_use`).

With `BRUTOR_PG_TESTS=1` the module runs on an empty Postgres database.
"""

from __future__ import annotations

from unittest.mock import MagicMock

import pytest
from sqlalchemy import select

from app.api.v1.endpoints.admin.agent_cards import create_agent_cards_router
from app.api.v1.endpoints.admin.config import create_config_router
from app.api.v1.endpoints.admin.llm_models import create_llm_models_router
from app.api.v1.endpoints.admin.llm_providers import create_llm_providers_router
from app.api.v1.endpoints.admin.llm_routing_groups import create_llm_router_admin_router
from app.api.v1.endpoints.admin.resource_groups import create_resource_groups_router
from app.core.admin_user.permissions import Permission
from app.core.logging_system import BrutorLogger
from app.database.models.admin import TenantAdminAuditLog
from app.database.models.agent_card import AgentCard
from app.database.models.llm_model import LLModel
from app.database.models.llm_provider import LlmProvider
from app.database.models.mcp_server import MCPServer
from app.database.models.resource_group import (
    ResourceGroup,
    resource_group_agent_cards,
    resource_group_llm_models,
    resource_group_mcp_capabilities,
    resource_group_server_configs,
)
from app.database.models.server_config import ServerConfig
from app.database.models.tenant import Tenant
from app.database.models.virtual_server import VirtualServer
from app.services.llm.model.llm_models_manager import LLModelsManager
from app.services.llm.router.llm_router_service import LLMRouterService
from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database

BASE = "/v1/admin/config"
API_KEY = "sk-f28-SENTINEL-0123456789"
_n = {"i": 0}

CARD = {
    "name": "Refund agent",
    "description": "Issues refunds within policy",
    "url": "https://agents.example.com/refund",
    "version": "1.0.0",
    "capabilities": {"streaming": True},
    "defaultInputModes": ["text/plain"],
    "defaultOutputModes": ["text/plain"],
    "skills": [{"id": "refund", "name": "Refund", "description": "Refund an order", "tags": ["payments"]}],
}


def _encryption():
    from app.services.config_manager import ConfigManager
    from app.services.oauth.encryption_service import EncryptionService

    return EncryptionService(config_manager=ConfigManager(logger=BrutorLogger("t"), validate=False))


@pytest.fixture(scope="module")
def h():
    log = BrutorLogger("test-config-group-bindings")
    enc = _encryption()
    for url in throwaway_pg_database("config_as_code_f28"):
        harness = build_admin_harness([
            create_config_router(log, encryption_service=enc),
            create_llm_providers_router(log),
            create_llm_models_router(LLModelsManager(logger=log, encryption_service=enc), log, encryption_service=enc),
            create_llm_router_admin_router(LLMRouterService(logger=log), log),
            create_resource_groups_router(MagicMock(), log),
            create_agent_cards_router(log),
        ], database_url=url)

        def seed(s):
            for tenant in ("t1", "t2"):
                s.query(Tenant).filter_by(id=tenant).one().features = {"a2a": True}
                s.add(LlmProvider(id=f"prov-openai-{tenant}", tenant_id=tenant, key="openai", display_name="OpenAI",
                                  is_system=True, default_api_url="https://api.openai.com/v1"))
                s.add(MCPServer(id=f"mcp-up-{tenant}", tenant_id=tenant, name="upstream",
                                base_url="https://up.example.com", mcp_endpoint_path="/mcp"))
                s.add(VirtualServer(id=f"vs-desk-{tenant}", tenant_id=tenant, name="desk", owner="admin",
                                    capabilities={}))
                s.add(ServerConfig(id=f"srvconf-desk-{tenant}", tenant_id=tenant, virtual_server_id=f"vs-desk-{tenant}",
                                   name="desk-default", is_default=True, enabled=True))
                s.add(VirtualServer(id=f"vs-bare-{tenant}", tenant_id=tenant, name="bare-vs", owner="admin",
                                    capabilities={}))
            s.add(AgentCard(id="agentcard-t2", tenant_id="t2", name="t2-card", card_json=CARD))

        harness.seed(seed)
        yield harness
        harness.close()


def _stack() -> str:
    _n["i"] += 1
    return f"f28-{_n['i']}"


def _doc(kind: str, name: str, spec: dict, **meta) -> dict:
    return {"apiVersion": "ai.brutor/config/v1", "kind": kind, "metadata": {"name": name, **meta}, "spec": spec}


def _rgroup(name: str, **spec) -> dict:
    return _doc("RoutingGroup", name, {"mode": "chat", **spec})


def _model(name: str, group: str | None = None, **spec) -> dict:
    return _doc("Model", name, {"providerRef": {"name": "openai"}, "modelName": f"gpt-{name}", "mode": "chat",
                                "apiKey": {"secretRef": {"env": "KEY"}},
                                **({"routingGroup": {"name": group}} if group else {}), **spec})


def _group(name: str, **spec) -> dict:
    return _doc("ResourceGroup", name, {"groupType": "team", **spec})


def _system(name: str, **spec) -> dict:
    return _doc("AISystem", name, {"systemKind": "agent", **spec})


def _card(name: str, **spec) -> dict:
    return _doc("AgentCard", name, {"card": CARD, **spec}, description="Issues refunds")


def _rg(name: str, **extra) -> dict:
    return {"routingGroupRef": {"name": name}, **extra}


def _post(h, what, docs, stack, headers=None, **extra):
    secrets = {"env:KEY": API_KEY}
    for d in docs:
        ref = d.get("spec", {}).get("apiKey", {}).get("secretRef", {}).get("env")
        if ref:
            secrets[f"env:{ref}"] = API_KEY
    return h.client.post(f"{BASE}/{what}", json={"documents": docs, "stack": stack, "secrets": secrets, **extra},
                         headers=headers or h.headers("t1"))


def _plan(h, docs, stack, **kw):
    return _post(h, "plan", docs, stack, **kw)


def _apply(h, docs, stack, **kw):
    return _post(h, "apply", docs, stack, **kw)


def _ok(r) -> dict:
    assert r.status_code == 200, r.text
    return r.json()


def _actions(plan: dict) -> dict:
    return {f"{r['kind']}/{r['name']}": r["action"] for r in plan["resources"]}


def _problems(r) -> set:
    return {(p["path"], p["code"]) for p in r.json()["detail"]["problems"]}


def _code(r) -> str:
    detail = r.json()["detail"]
    return detail["code"] if isinstance(detail, dict) else str(detail)


def _export(h, *kinds, stack=None):
    params = [("kind", k) for k in kinds] + ([("stack", stack)] if stack else [])
    return _ok(h.client.get(f"{BASE}/export", params=params, headers=h.headers("t1")))


def _round_trip(h, docs, stack, *kinds):
    """The second apply is empty, and so is the plan of the export."""
    again = _ok(_plan(h, docs, stack))
    assert set(_actions(again).values()) == {"noop"}, [r for r in again["resources"] if r["action"] != "noop"]
    exported = _export(h, *kinds, stack=stack)["documents"]
    for d in exported:
        d["metadata"].pop("stack", None)
    replan = _ok(_plan(h, exported, stack))
    assert set(_actions(replan).values()) == {"noop"}, [r for r in replan["resources"] if r["action"] != "noop"]
    return {(d["kind"], d["metadata"]["name"]): d for d in exported}


def _group_id(h, name: str, tenant: str = "t1") -> str:
    with h.Factory() as s:
        return s.query(ResourceGroup.id).filter_by(tenant_id=tenant, name=name).scalar()


def _model_id(h, name: str) -> str:
    with h.Factory() as s:
        return s.query(LLModel.id).filter_by(tenant_id="t1", name=name).scalar()


def _rows(h, group: str) -> dict:
    """The group's model rows: model name -> (via, portal_visible, auto_bound)."""
    gid = _group_id(h, group)
    with h.Factory() as s:
        out = {}
        for r in s.execute(select(resource_group_llm_models).where(
                resource_group_llm_models.c.resource_group_id == gid)):
            model = s.get(LLModel, r.llm_model_id)
            out[model.name] = (r.bound_via_routing_group_id, bool(r.portal_visible), bool(r.auto_bound))
        return out


def _pool(stack: str):
    """A routing group with two members."""
    pool = f"pool-{stack}"
    return pool, [_rgroup(pool), _model(f"a-{stack}", pool), _model(f"b-{stack}", pool)]


# ── routingGroups ───────────────────────────────────────────────────────────


def _virtual(h, pool):
    """The id of a routing group's virtual model."""
    from app.services.routing_groups import virtual_model_id

    with h.Factory() as s:
        return virtual_model_id(s, "t1", pool)


class TestRoutingGroups:
    def test_a_bound_routing_group_brings_its_members_as_derived_rows_and_round_trips(self, h):
        stack = _stack()
        pool, docs = _pool(stack)
        team = f"team-{stack}"
        docs.append(_group(team, routingGroups=[_rg(pool, limits={"budget": {"monthlyLimitUsd": 40}})]))
        plan = _ok(_plan(h, docs, stack))
        assert _actions(plan)[f"ResourceGroup/{team}"] == "create"
        _ok(_apply(h, docs, stack))
        rows = _rows(h, team)
        # The virtual model is the binding; the members are derived from it.
        assert rows[f"[Routing Group] {pool}"] == (None, True, False)
        assert rows[f"a-{stack}"] == (pool, False, False) and rows[f"b-{stack}"] == (pool, False, False)
        exported = _round_trip(h, docs, stack, "ResourceGroup", "RoutingGroup", "Model")
        spec = exported[("ResourceGroup", team)]["spec"]
        assert spec["routingGroups"] == [{"routingGroupRef": {"name": pool},
                                          "limits": {"budget": {"monthlyLimitUsd": 40}}}]
        # Derived rows are not part of the document.
        assert "models" not in spec

    def test_an_ai_system_binds_a_routing_group_too(self, h):
        stack = _stack()
        pool, docs = _pool(stack)
        system = f"sys-{stack}"
        docs.append(_system(system, routingGroups=[_rg(pool, portalVisible=False)]))
        _ok(_apply(h, docs, stack))
        rows = _rows(h, system)
        assert rows[f"[Routing Group] {pool}"] == (None, False, False)
        assert rows[f"a-{stack}"][0] == pool
        exported = _round_trip(h, docs, stack, "AISystem", "RoutingGroup", "Model")
        assert exported[("AISystem", system)]["spec"]["routingGroups"] == [
            {"routingGroupRef": {"name": pool}, "portalVisible": False}]
        # The contract's closure says why a member is callable: via the routing group.
        from app.services.ai_system_closure import resolve_closure

        with h.Factory() as s:
            closure = resolve_closure(s, s.query(ResourceGroup).filter_by(tenant_id="t1", name=system).one())
        text = repr(closure)
        assert "'via_routing_group': '" + pool + "'" in text

    def test_membership_changes_rewrite_the_derived_rows_whichever_way_they_arrive(self, h):
        stack = _stack()
        pool, docs = _pool(stack)
        team = f"team-{stack}"
        docs.append(_group(team, routingGroups=[_rg(pool)]))
        _ok(_apply(h, docs, stack))
        # A third member joins through its document: bound in the same apply.
        docs.append(_model(f"c-{stack}", pool))
        _ok(_apply(h, docs, stack))
        assert _rows(h, team)[f"c-{stack}"][0] == pool
        # A member leaves through its document: its derived row goes.
        docs[1] = _model(f"a-{stack}")
        _ok(_apply(h, docs, stack))
        assert f"a-{stack}" not in _rows(h, team)
        # And through the admin API (the console's model form).
        r = h.client.patch(f"/v1/admin/llms/{_model_id(h, f'a-{stack}')}", json={"routing_group_id": pool},
                         headers=h.headers("t1"))
        assert r.status_code == 200, r.text
        assert _rows(h, team)[f"a-{stack}"][0] == pool
        r = h.client.patch(f"/v1/admin/llms/{_model_id(h, f'c-{stack}')}", json={"routing_group_id": None},
                         headers=h.headers("t1"))
        assert r.status_code == 200, r.text
        assert f"c-{stack}" not in _rows(h, team)

    def test_a_member_bound_directly_keeps_its_row_and_removing_the_entry_removes_only_what_it_derived(self, h):
        stack = _stack()
        pool, docs = _pool(stack)
        team = f"team-{stack}"
        docs.append(_group(team, models=[{"modelRef": {"name": f"a-{stack}"}, "limits": {"budget": {
            "monthlyLimitUsd": 5}}}], routingGroups=[_rg(pool)]))
        _ok(_apply(h, docs, stack))
        rows = _rows(h, team)
        assert rows[f"a-{stack}"] == (None, True, False)        # direct, as it was bound
        assert rows[f"b-{stack}"] == (pool, False, False)       # derived
        _round_trip(h, docs, stack, "ResourceGroup", "RoutingGroup", "Model")
        docs[-1] = _group(team, models=[{"modelRef": {"name": f"a-{stack}"}, "limits": {"budget": {
            "monthlyLimitUsd": 5}}}])
        _ok(_apply(h, docs, stack))
        rows = _rows(h, team)
        assert set(rows) == {f"a-{stack}"} and rows[f"a-{stack}"] == (None, True, False)

    def test_the_admin_api_keeps_derived_rows_the_routing_groups(self, h):
        stack = _stack()
        pool, docs = _pool(stack)
        team = f"team-{stack}"
        docs.append(_group(team, routingGroups=[_rg(pool)]))
        _ok(_apply(h, docs, stack))
        gid, member = _group_id(h, team), _model_id(h, f"a-{stack}")
        base = f"/v1/admin/resource-groups/{gid}/llm-models"
        # The group's model list says which routing group a member is bound through.
        r = h.client.get(f"/v1/admin/resource-groups/{gid}/effective-llm-models", headers=h.headers("t1"))
        assert r.status_code == 200, r.text
        via = {m["name"]: m["bound_via_routing_group"] for m in r.json()["effective_models"]}
        assert via[f"a-{stack}"] == pool and via[f"[Routing Group] {pool}"] is None
        # Unbinding or tuning a derived row on its own is refused.
        r = h.client.delete(f"{base}/{member}", headers=h.headers("t1"))
        assert r.status_code == 409 and _code(r) == "derived_binding", r.text
        r = h.client.patch(f"{base}/{member}/limits", json={"limits": {"budget": {"monthly_limit_usd": 1}}},
                         headers=h.headers("t1"))
        assert r.status_code == 409 and _code(r) == "derived_binding", r.text
        # Binding the member makes the row direct: it stays when the routing group goes.
        r = h.client.post(base, json={"llm_model_id": member}, headers=h.headers("t1"))
        assert r.status_code in (200, 201), r.text
        assert _rows(h, team)[f"a-{stack}"][0] is None
        r = h.client.delete(f"{base}/{_virtual(h, pool)}", headers=h.headers("t1"))
        assert r.status_code in (200, 204), r.text
        rows = _rows(h, team)
        assert set(rows) == {f"a-{stack}"}
        # The document is now changed outside: the plan puts the binding back.
        plan = _ok(_plan(h, docs, stack))
        assert _actions(plan)[f"ResourceGroup/{team}"] == "update"

    def test_a_routing_group_bound_in_the_console_is_adopted_unchanged(self, h):
        stack = _stack()
        pool, docs = _pool(stack)
        _ok(_apply(h, docs, stack))
        team = f"team-{stack}"
        own = [_group(team)]
        _ok(_apply(h, own, f"{stack}-g"))
        r = h.client.post(f"/v1/admin/resource-groups/{_group_id(h, team)}/llm-models",
                          json={"llm_model_id": _virtual(h, pool)}, headers=h.headers("t1"))
        assert r.status_code in (200, 201), r.text
        assert _rows(h, team)[f"b-{stack}"][0] == pool
        exported = _export(h, "ResourceGroup", stack=f"{stack}-g")["documents"]
        assert exported[0]["spec"]["routingGroups"] == [{"routingGroupRef": {"name": pool}}]

    def test_the_virtual_model_named_as_a_model_is_refused(self, h):
        stack = _stack()
        pool, docs = _pool(stack)
        _ok(_apply(h, docs, stack))
        r = _plan(h, [_group(f"team-{stack}", models=[{"modelRef": {"name": f"[Routing Group] {pool}"}}])],
                  f"{stack}-g")
        assert r.status_code == 422 and ("spec.models[0].modelRef", "routing_group_model") in _problems(r)

    def test_dangling_another_tenants_and_twice_are_refused(self, h):
        stack = _stack()
        r = _plan(h, [_group(f"team-{stack}", routingGroups=[_rg("no-such-pool")])], stack)
        assert ("spec.routingGroups[0].routingGroupRef", "reference_unresolved") in _problems(r)
        with h.Factory() as s:
            from app.database.models.llm_routing_group import LLMRoutingGroup

            s.add(LLMRoutingGroup(id=f"t2-pool-{stack}", tenant_id="t2", name="Tenant two", mode="chat"))
            s.commit()
        r = _plan(h, [_group(f"team-{stack}", routingGroups=[_rg(f"t2-pool-{stack}")])], stack)
        assert ("spec.routingGroups[0].routingGroupRef", "reference_unresolved") in _problems(r)
        pool, docs = _pool(stack)
        r = _plan(h, docs + [_group(f"team-{stack}", routingGroups=[_rg(pool), _rg(pool)])], stack)
        assert ("spec.routingGroups[1]", "duplicate_binding") in _problems(r)

    def test_a_routing_group_a_kept_group_binds_is_not_deleted(self, h):
        stack = _stack()
        pool, docs = _pool(stack)
        _ok(_apply(h, docs, stack))
        _ok(_apply(h, [_group(f"team-{stack}", routingGroups=[_rg(pool)])], f"{stack}-g"))
        # The pool's stack prunes it (members with it) while another stack's group binds it.
        r = _apply(h, [], stack, prune=True)
        assert r.status_code == 409 and r.json()["detail"]["cause"]["code"] == "in_use", r.text
        # In one stack, a document still naming it refuses the plan.
        r = _plan(h, [_group(f"team-{stack}", routingGroups=[_rg(pool)])], stack, prune=True)
        assert r.status_code == 422

    def test_deleting_the_routing_group_in_the_console_removes_its_bindings_and_derived_rows(self, h):
        stack = _stack()
        pool, docs = _pool(stack)
        team = f"team-{stack}"
        _ok(_apply(h, docs + [_group(team, routingGroups=[_rg(pool)])], stack))
        r = h.client.delete(f"/v1/admin/llm-router/routing-groups/{pool}", headers=h.headers("t1"))
        assert r.status_code in (200, 204), r.text
        assert _rows(h, team) == {}

    def test_derived_rows_follow_system_feature_rows(self, h):
        """A pair a system feature needs and a routing group derives keeps
        one row, handed between the two provenances."""
        from app.services import routing_group_bindings, system_model_bindings

        stack = _stack()
        pool, docs = _pool(stack)
        team = f"team-{stack}"
        _ok(_apply(h, docs + [_group(team, routingGroups=[_rg(pool)])], stack))
        gid, member = _group_id(h, team), _model_id(h, f"a-{stack}")
        with h.Factory() as s:
            original = system_model_bindings.compute_required_bindings
            try:
                system_model_bindings.compute_required_bindings = lambda db, t: {(gid, member)}
                s.execute(LLModel.__table__.update().where(LLModel.id == member).values(routing_group_id=None))
                routing_group_bindings.sync(s, "t1")
                row = s.execute(select(resource_group_llm_models).where(
                    resource_group_llm_models.c.resource_group_id == gid,
                    resource_group_llm_models.c.llm_model_id == member)).one()
                assert row.auto_bound and row.bound_via_routing_group_id is None
                s.execute(LLModel.__table__.update().where(LLModel.id == member).values(routing_group_id=pool))
                system_model_bindings.compute_required_bindings = lambda db, t: set()
                system_model_bindings.sync_tenant(s, "t1")
                row = s.execute(select(resource_group_llm_models).where(
                    resource_group_llm_models.c.resource_group_id == gid,
                    resource_group_llm_models.c.llm_model_id == member)).one()
                assert not row.auto_bound and row.bound_via_routing_group_id == pool and not row.portal_visible
            finally:
                system_model_bindings.compute_required_bindings = original
                s.rollback()


# ── virtualServerRef ────────────────────────────────────────────────────────


class TestVirtualServers:
    def test_a_virtual_server_binds_through_its_configuration_and_round_trips(self, h):
        stack = _stack()
        team = f"team-{stack}"
        docs = [_group(team, mcpServers=[{
            "virtualServerRef": {"name": "desk"}, "limits": {"frequency": {"maxCallsPerHour": 60}},
            "capabilities": [{"type": "tool", "name": "close_ticket", "access": "approval_required"}]}])]
        _ok(_apply(h, docs, stack))
        gid = _group_id(h, team)
        with h.Factory() as s:
            bound = s.execute(select(resource_group_server_configs.c.server_config_id).where(
                resource_group_server_configs.c.resource_group_id == gid)).scalars().all()
            caps = s.execute(select(resource_group_mcp_capabilities).where(
                resource_group_mcp_capabilities.c.resource_group_id == gid)).all()
        assert bound == ["srvconf-desk-t1"] and [(c.capability_name, c.access) for c in caps] == [
            ("close_ticket", "approval_required")]
        exported = _round_trip(h, docs, stack, "ResourceGroup")
        entry = exported[("ResourceGroup", team)]["spec"]["mcpServers"][0]
        assert entry["virtualServerRef"] == {"name": "desk"} and "serverRef" not in entry

    def test_one_of_server_ref_and_virtual_server_ref(self, h):
        stack = _stack()
        for entry in ({}, {"serverRef": {"name": "upstream"}, "virtualServerRef": {"name": "desk"}}):
            r = _plan(h, [_group(f"team-{stack}", mcpServers=[entry])], stack)
            assert r.status_code == 422, r.text

    def test_dangling_another_tenants_a_virtual_server_without_a_configuration_and_twice(self, h):
        stack = _stack()
        r = _plan(h, [_group(f"team-{stack}", mcpServers=[{"virtualServerRef": {"name": "nope"}}])], stack)
        assert ("spec.mcpServers[0].virtualServerRef", "reference_unresolved") in _problems(r)
        with h.Factory() as s:
            s.add(VirtualServer(id=f"vs-only-t2-{stack}", tenant_id="t2", name=f"only-t2-{stack}", owner="a",
                                capabilities={}))
            s.commit()
        r = _plan(h, [_group(f"team-{stack}", mcpServers=[{"virtualServerRef": {"name": f"only-t2-{stack}"}}])],
                  stack)
        assert ("spec.mcpServers[0].virtualServerRef", "reference_unresolved") in _problems(r)
        r = _plan(h, [_group(f"team-{stack}", mcpServers=[{"virtualServerRef": {"name": "bare-vs"}}])], stack)
        assert ("spec.mcpServers[0].virtualServerRef", "mcp_server_config_missing") in _problems(r)
        r = _plan(h, [_group(f"team-{stack}", mcpServers=[{"virtualServerRef": {"name": "desk"}},
                                                         {"virtualServerRef": {"name": "desk"}}])], stack)
        assert ("spec.mcpServers[1]", "duplicate_binding") in _problems(r)

    def test_a_server_and_a_virtual_server_of_one_name_are_two_bindings(self, h):
        stack = _stack()
        with h.Factory() as s:
            s.add(VirtualServer(id=f"vs-up-{stack}", tenant_id="t1", name="upstream", owner="a", capabilities={}))
            s.add(ServerConfig(id=f"srvconf-up-{stack}", tenant_id="t1", virtual_server_id=f"vs-up-{stack}",
                               name="up-v", is_default=True, enabled=True))
            s.add(ServerConfig(id=f"srvconf-upm-{stack}", tenant_id="t1", mcp_server_id="mcp-up-t1",
                               name="up-m", is_default=True, enabled=True))
            s.commit()
        try:
            docs = [_group(f"team-{stack}", mcpServers=[{"serverRef": {"name": "upstream"}},
                                                         {"virtualServerRef": {"name": "upstream"}}])]
            _ok(_apply(h, docs, stack))
            _round_trip(h, docs, stack, "ResourceGroup")
        finally:
            _ok(_apply(h, [], stack, prune=True))
            with h.Factory() as s:
                s.query(ServerConfig).filter(ServerConfig.id.in_([f"srvconf-up-{stack}", f"srvconf-upm-{stack}"])
                                             ).delete(synchronize_session=False)
                s.query(VirtualServer).filter_by(id=f"vs-up-{stack}").delete()
                s.commit()


# ── agentCards and the AgentCard kind ───────────────────────────────────────


class TestAgentCards:
    def test_a_card_and_the_groups_that_bind_it_round_trip(self, h):
        stack = _stack()
        card, team, system = f"refund-{stack}", f"team-{stack}", f"sys-{stack}"
        docs = [_group(team, agentCards=[{"agentCardRef": {"name": card}}]),
                _system(system, agentCards=[{"agentCardRef": {"name": card}}]),
                _card(card, version="2.0.0", requireSignedCards=False,
                      tenantLimits={"invocations": {"dailyLimit": 500}},
                      tenantGovernance={"capability": {"defaultAccess": "approval_required"}})]
        plan = _ok(_plan(h, docs, stack))
        # The card before the groups that bind it.
        assert [r["kind"] for r in plan["resources"]][0] == "AgentCard"
        _ok(_apply(h, docs, stack))
        with h.Factory() as s:
            row = s.query(AgentCard).filter_by(tenant_id="t1", name=card).one()
            assert row.version == "2.0.0" and row.card_json["version"] == "2.0.0"
            assert row.tenant_limits == {"invocations": {"daily_limit": 500}}
            assert row.require_signed_cards is False and row.description == "Issues refunds"
            groups = {g.name for g in row.resource_groups}
            # One write path: the admin API's audit action.
            assert s.query(TenantAdminAuditLog).filter_by(action="a2a.card.create", resource_id=row.id).count() == 1
        assert groups == {team, system}
        exported = _round_trip(h, docs, stack, "AgentCard", "ResourceGroup", "AISystem")
        assert exported[("ResourceGroup", team)]["spec"]["agentCards"] == [{"agentCardRef": {"name": card}}]
        assert exported[("AgentCard", card)]["spec"]["tenantLimits"] == {"invocations": {"dailyLimit": 500}}
        # Unbinding: the group's list is the whole set.
        docs[0] = _group(team)
        _ok(_apply(h, docs, stack))
        with h.Factory() as s:
            assert {g.name for g in s.query(AgentCard).filter_by(tenant_id="t1", name=card).one().resource_groups} \
                == {system}

    def test_a_binding_made_on_the_cards_route_is_changed_outside(self, h):
        stack = _stack()
        card, team = f"card-{stack}", f"team-{stack}"
        docs = [_card(card), _group(team)]
        _ok(_apply(h, docs, stack))
        with h.Factory() as s:
            card_id = s.query(AgentCard.id).filter_by(tenant_id="t1", name=card).scalar()
        r = h.client.put(f"/v1/admin/agent-cards/{card_id}/resource-groups",
                         json={"group_ids": [_group_id(h, team)]}, headers=h.headers("t1"))
        assert r.status_code == 200, r.text
        plan = _ok(_plan(h, docs, stack))
        group = next(x for x in plan["resources"] if x["name"] == team)
        assert group["action"] == "update" and group["changed_outside"]

    def test_dangling_another_tenants_and_twice_are_refused(self, h):
        stack = _stack()
        for name in ("no-such-card", "t2-card"):
            r = _plan(h, [_group(f"team-{stack}", agentCards=[{"agentCardRef": {"name": name}}])], stack)
            assert ("spec.agentCards[0].agentCardRef", "reference_unresolved") in _problems(r)
        r = _plan(h, [_card(f"c-{stack}"), _group(f"team-{stack}", agentCards=[
            {"agentCardRef": {"name": f"c-{stack}"}}, {"agentCardRef": {"name": f"c-{stack}"}}])], stack)
        assert ("spec.agentCards[1]", "duplicate_binding") in _problems(r)

    def test_a_card_a_kept_group_binds_is_not_deleted(self, h):
        stack = _stack()
        card = f"card-{stack}"
        _ok(_apply(h, [_card(card)], stack))
        _ok(_apply(h, [_group(f"team-{stack}", agentCards=[{"agentCardRef": {"name": card}}])], f"{stack}-g"))
        r = _apply(h, [], stack, prune=True)
        assert r.status_code == 409 and r.json()["detail"]["cause"]["code"] == "in_use", r.text
        assert r.json()["detail"]["cause"]["used_by"]["resource_groups"][0]["name"] == f"team-{stack}"

    def test_signing_follows_the_document(self, h):
        stack = _stack()
        card = f"signed-{stack}"
        docs = [_card(card, signing="tenant")]
        _ok(_apply(h, docs, stack))
        with h.Factory() as s:
            row = s.query(AgentCard).filter_by(tenant_id="t1", name=card).one()
            assert row.trust_tier == "tenant_signed" and row.signed_card_json is not None
        _round_trip(h, docs, stack, "AgentCard")
        # A body change is signed again in the same apply.
        docs = [_card(card, signing="tenant", card={**CARD, "description": "Refunds, faster"})]
        _ok(_apply(h, docs, stack))
        with h.Factory() as s:
            row = s.query(AgentCard).filter_by(tenant_id="t1", name=card).one()
            assert row.trust_tier == "tenant_signed" and row.signed_card_json["description"] == "Refunds, faster"
        # Unsigned again.
        _ok(_apply(h, [_card(card, card={**CARD, "description": "Refunds, faster"})], stack))
        with h.Factory() as s:
            assert s.query(AgentCard).filter_by(tenant_id="t1", name=card).one().trust_tier == "unsigned"

    def test_signing_needs_the_sign_permission(self, h):
        stack = _stack()
        limited = h.limited_headers("t1", [Permission.A2A_CARD_READ, Permission.A2A_CARD_CREATE,
                                           Permission.A2A_CARD_UPDATE])
        r = _plan(h, [_card(f"s-{stack}", signing="tenant")], stack, headers=limited)
        assert r.status_code == 200, r.text
        assert Permission.A2A_CARD_SIGN.value in r.json()["resources"][0]["additional_permissions"]
        r = _apply(h, [_card(f"s-{stack}", signing="tenant")], stack, headers=limited)
        assert r.status_code == 403, r.text
        # Removing a signature is the sign permission's decision too.
        _ok(_apply(h, [_card(f"s-{stack}", signing="tenant")], stack))
        r = _plan(h, [_card(f"s-{stack}")], stack, headers=limited)
        assert Permission.A2A_CARD_SIGN.value in _ok(r)["resources"][0]["additional_permissions"]

    def test_a_partner_signature_comes_only_from_an_import_and_a_revoked_card_is_no_document(self, h):
        stack = _stack()
        r = _plan(h, [_card(f"p-{stack}", signing="partner")], stack)
        assert ("spec.signing", "partner_signature_unavailable") in _problems(r)
        with h.Factory() as s:
            s.add(AgentCard(id=f"agentcard-rev-{stack}", tenant_id="t1", name=f"rev-{stack}", card_json=CARD,
                            trust_tier="revoked", enabled=False))
            s.commit()
        r = _plan(h, [_card(f"rev-{stack}")], stack)
        assert ("metadata.name", "card_revoked") in _problems(r)

    def test_the_serving_identity_is_written_after_the_identities(self, h):
        stack = _stack()
        card, agent = f"served-{stack}", f"bot-{stack}"
        docs = [_card(card, servingAgentRef={"name": agent}), _doc("AgentIdentity", agent, {})]
        _ok(_apply(h, docs, stack))
        with h.Factory() as s:
            from app.database.models.agent_identity import AgentIdentity

            agent_id = s.query(AgentIdentity.id).filter_by(tenant_id="t1", name=agent).scalar()
            assert s.query(AgentCard).filter_by(tenant_id="t1", name=card).one().serving_agent_id == agent_id
        _round_trip(h, docs, stack, "AgentCard", "AgentIdentity")

    def test_a_trusted_fact_source_needs_run_policy_manage(self, h):
        stack = _stack()
        r = _plan(h, [_card(f"t-{stack}", trustedFactSource=True)], stack)
        assert Permission.RUN_POLICY_MANAGE.value in _ok(r)["resources"][0]["additional_permissions"]
        limited = h.limited_headers("t1", [Permission.A2A_CARD_READ, Permission.A2A_CARD_CREATE,
                                           Permission.A2A_CARD_UPDATE])
        assert _apply(h, [_card(f"t-{stack}", trustedFactSource=True)], stack, headers=limited).status_code == 403

    def test_the_admin_apis_checks_refuse_at_plan(self, h):
        stack = _stack()
        r = _plan(h, [_card(f"bad-{stack}", card={"name": "x"})], stack)
        assert r.status_code == 422 and any(p == "spec.card" for p, _ in _problems(r)), r.text
        r = _plan(h, [_card(f"bad-{stack}", tenantLimits={"invocations": {"dailyLimit": -3}})], stack)
        assert r.status_code == 422 and any(p == "spec.tenantLimits.invocations.dailyLimit" for p, _ in _problems(r)), \
            r.text

    def test_a_cards_task_prices_are_camel_case_and_round_trip(self, h):
        stack = _stack()
        card = f"priced-{stack}"
        table = {"currency": "USD", "defaultPerTask": 0.5,
                 "skills": {"fraud_screen": {"perTask": 1.2, "chargeOn": "success"}}, "source": "Rate card"}
        docs = [_card(card, taskPricing=table)]
        _ok(_apply(h, docs, stack))
        with h.Factory() as s:
            row = s.query(AgentCard).filter_by(tenant_id="t1", name=card).one()
            assert row.task_pricing["default_per_task"] == 0.5
            assert row.task_pricing["skills"] == {"fraud_screen": {"per_task": 1.2, "charge_on": "success"}}
        exported = _round_trip(h, docs, stack, "AgentCard")
        assert exported[("AgentCard", card)]["spec"]["taskPricing"] == table

    def test_a_task_price_in_the_products_names_or_refused_by_the_reader_names_the_files_member(self, h):
        stack = _stack()
        r = _plan(h, [_card(f"p-{stack}", taskPricing={"currency": "USD", "default_per_task": 1})], stack)
        assert r.status_code == 422
        (problem,) = r.json()["detail"]["problems"]
        assert problem["path"] == "spec.taskPricing.default_per_task"
        assert "write it as 'defaultPerTask'" in problem["message"]
        r = _plan(h, [_card(f"p-{stack}", taskPricing={"currency": "USD", "defaultPerTask": 0.0000001})], stack)
        (problem,) = r.json()["detail"]["problems"]
        assert problem["path"] == "spec.taskPricing.defaultPerTask" and problem["code"] == "task_pricing_invalid"
        assert problem["message"].startswith("defaultPerTask has more than six decimal places")

    @pytest.mark.parametrize("member, value, path", [
        ("tenantLimits", {"invocations": {"daily_limit": 5}}, "spec.tenantLimits.invocations.daily_limit"),
        ("tenantLimits", {"invocations": {"dailyLimitt": 5}}, "spec.tenantLimits.invocations.dailyLimitt"),
        ("tenantLimits", {"chain": {"maxDelegationDepth": 40}}, "spec.tenantLimits.chain.maxDelegationDepth"),
        ("tenantLimits", {"invocations": {"hardStop": False}}, "spec.tenantLimits.invocations.hardStop"),
        ("tenantGovernance", {"data": {"denyClassificationz": ["pii"]}}, "spec.tenantGovernance.data.denyClassificationz"),
        ("tenantGovernance", {"remote": {"allowed_globs": ["*"]}}, "spec.tenantGovernance.remote.allowed_globs"),
    ])
    def test_a_cards_tenant_documents_are_closed(self, h, member, value, path):
        stack = _stack()
        r = _plan(h, [_card(f"c-{stack}", **{member: value})], stack)
        assert r.status_code == 422 and path in {p for p, _ in _problems(r)}, r.text

    def test_the_a2a_feature_gates_the_kind(self, h):
        stack = _stack()
        with h.Factory() as s:
            s.query(Tenant).filter_by(id="t1").one().features = {"a2a": False}
            s.commit()
        try:
            r = _plan(h, [_card(f"g-{stack}")], stack)
            assert r.status_code == 422 and ("kind", "feature_not_enabled") in _problems(r)
        finally:
            with h.Factory() as s:
                s.query(Tenant).filter_by(id="t1").one().features = {"a2a": True}
                s.commit()

    def test_an_ai_asset_names_a_card(self, h):
        stack = _stack()
        card = f"asset-{stack}"
        docs = [_card(card), _doc("AIAsset", card, {"subjectKind": "AgentCard", "owner": "payments"})]
        r = _plan(h, docs, stack)
        assert r.status_code == 200, r.text
        assert _actions(r.json())[f"AIAsset/AgentCard/{card}"] in ("create", "adopt", "update")

    def test_a_serving_identity_of_another_tenant_or_none_is_unresolved_and_a_name_is_per_tenant(self, h):
        stack = _stack()
        with h.Factory() as s:
            from app.database.models.agent_identity import AgentIdentity

            s.add(AgentIdentity(id=f"ag-t2-{stack}", tenant_id="t2", name=f"t2-bot-{stack}"))
            s.commit()
        for name in (f"t2-bot-{stack}", "no-such-bot"):
            r = _plan(h, [_card(f"c-{stack}", servingAgentRef={"name": name})], stack)
            assert ("spec.servingAgentRef", "reference_unresolved") in _problems(r)
        # Tenant two's card of a name is not tenant one's: a card of the same name is a create here.
        plan = _ok(_plan(h, [_card("t2-card")], stack))
        assert _actions(plan) == {"AgentCard/t2-card": "create"}
