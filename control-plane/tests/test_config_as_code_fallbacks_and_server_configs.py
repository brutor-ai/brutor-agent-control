# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
What the `Model` and `MCPServer` kinds manage beyond their settings, over
the Declarative Configuration API (`/v1/admin/config`), so that an apply
leaves nothing of a resource silently as it is:

* a model's fallback chain (`fallbackModels`, other models by name): the
  round trip (plan, apply, the second apply empty, export then plan empty),
  the write order (a model after the ones its chain names), a cycle refused
  at plan time and at save time on the admin API, the save-time
  forwardability check, a model in another's chain not deleted;
* an MCP server's configurations (`serverConfigs`, `/server-configs`): the
  round trip, update and delete of a configuration through the admin API's
  service (its audit records), the checks of a save (OAuth client, the
  identity provider, one default, a name once), the OAuth client fixed at
  creation, permissions per change (the server configuration permissions,
  not the server's), a configuration's name unique per server.

With `BRUTOR_PG_TESTS=1` the module runs on an empty Postgres database.
"""

from __future__ import annotations

import json

import pytest
from sqlalchemy.exc import IntegrityError

from app.api.v1.endpoints.admin.config import create_config_router
from app.api.v1.endpoints.admin.llm_models import create_llm_models_router
from app.api.v1.endpoints.admin.llm_providers import create_llm_providers_router
from app.api.v1.endpoints.admin.mcp_servers import create_mcp_server_router
from app.api.v1.endpoints.admin.server_configs import create_admin_server_configs_router
from app.core.admin_user.permissions import Permission
from app.core.logging_system import BrutorLogger
from app.database.models.admin import TenantAdminAuditLog
from app.database.models.config_ownership import ConfigOwnership
from app.database.models.idp_server import IdPServer
from app.database.models.llm_model import LLModel
from app.database.models.llm_provider import LlmProvider
from app.database.models.llm_routing_group import LLMRoutingGroup
from app.database.models.mcp_server import MCPServer
from app.database.models.oauth_app_client import OAuthAppClient
from app.database.models.server_config import ServerConfig
from app.services.llm.model.llm_models_manager import LLModelsManager
from app.services.portal.server_config_manager import ServerConfigManager
from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database

BASE = "/v1/admin/config"
API_KEY = "sk-f10b-SENTINEL-0123456789"
TOKEN = "mcp-f10b-token-SENTINEL"
_n = {"i": 0}


def _encryption():
    from app.services.config_manager import ConfigManager
    from app.services.oauth.encryption_service import EncryptionService

    return EncryptionService(config_manager=ConfigManager(logger=BrutorLogger("t"), validate=False))


class _NoDiscovery:
    async def discover_capabilities(self, **_kw):
        return False


@pytest.fixture(scope="module")
def h():
    log = BrutorLogger("test-config-f10b")
    enc = _encryption()
    manager = _NoDiscovery()
    for url in throwaway_pg_database("config_as_code_f10b"):
        harness = build_admin_harness([
            create_config_router(log, encryption_service=enc, mcp_server_manager=manager),
            create_llm_providers_router(log),
            create_llm_models_router(LLModelsManager(logger=log, encryption_service=enc), log, encryption_service=enc),
            create_mcp_server_router(manager, log, encryption_service=enc),
            create_admin_server_configs_router(ServerConfigManager(logger=log), log),
        ], database_url=url)

        def seed(s):
            for tenant in ("t1", "t2"):
                s.add(LlmProvider(id=f"prov-openai-{tenant}", tenant_id=tenant, key="openai", display_name="OpenAI",
                                  is_system=True, default_api_url="https://api.openai.com/v1"))
                s.add(LlmProvider(id=f"prov-bedrock-{tenant}", tenant_id=tenant, key="bedrock",
                                  display_name="Amazon Bedrock", is_system=True))
                for idp in ("a", "b"):
                    s.add(IdPServer(id=f"idp-{tenant}-{idp}", tenant_id=tenant, name=f"idp-{idp}",
                                    type="oidc_discoverable", issuer=f"https://{idp}.{tenant}.example", enabled=True))
                    s.add(OAuthAppClient(
                        id=f"oauth-{tenant}-{idp}", tenant_id=tenant, name=f"portal-{idp}", idp_id=f"idp-{tenant}-{idp}",
                        client_id=f"client-{idp}", client_type="public", supports_pkce=True, app_type="webapp",
                        redirect_uri="https://portal.example/callback",
                    ))
            s.add(LLMRoutingGroup(id="rg-chat", tenant_id="t1", name="Chat pool", mode="chat"))

        harness.seed(seed)
        yield harness
        harness.close()


def _stack() -> str:
    _n["i"] += 1
    return f"f10b-{_n['i']}"


def _doc(kind: str, name: str, spec: dict) -> dict:
    return {"apiVersion": "ai.brutor/config/v1", "kind": kind, "metadata": {"name": name}, "spec": spec}


def _model(name: str, *fallbacks: str, **spec) -> dict:
    return _doc("Model", name, {"providerRef": {"name": "openai"}, "modelName": f"gpt-{name}", "mode": "chat",
                                "apiKey": {"secretRef": {"env": "KEY"}},
                                **({"fallbackModels": [{"name": f} for f in fallbacks]} if fallbacks else {}), **spec})


def _server(name: str, *configs: dict, **spec) -> dict:
    return _doc("MCPServer", name, {"baseUrl": f"https://{name}.example.com", "mcpEndpointPath": "/mcp",
                                    "authType": "bearer", "authToken": {"secretRef": {"env": "TOKEN"}},
                                    **({"serverConfigs": list(configs)} if configs else {}), **spec})


SECRETS = {"env:KEY": API_KEY, "env:TOKEN": TOKEN}


def _placeholders(docs) -> dict:
    """The values of an export's secret placeholders (the test's secrets)."""
    out = {}

    def walk(v):
        if isinstance(v, dict):
            env = v.get("secretRef", {}).get("env") if isinstance(v.get("secretRef"), dict) else None
            if env and f"env:{env}" not in SECRETS:
                out[f"env:{env}"] = TOKEN if env.endswith("_TOKEN") else API_KEY
            for x in v.values():
                walk(x)
        elif isinstance(v, list):
            for x in v:
                walk(x)

    walk(docs)
    return out


def _post(h, what, docs, stack, headers=None, **extra):
    secrets = {**SECRETS, **_placeholders(docs)}
    return h.client.post(f"{BASE}/{what}", json={"documents": docs, "stack": stack, "secrets": secrets, **extra},
                         headers=headers or h.headers("t1"))


def _plan(h, docs, stack, **kw):
    return _post(h, "plan", docs, stack, **kw)


def _apply(h, docs, stack, **kw):
    return _post(h, "apply", docs, stack, **kw)


def _actions(plan: dict) -> dict:
    return {f"{r['kind']}/{r['name']}": r["action"] for r in plan["resources"]}


def _problems(r) -> list:
    return [(p["document"], p["path"], p["code"]) for p in r.json()["detail"]["problems"]]


def _export(h, *kinds, stack=None):
    params = [("kind", k) for k in kinds] + ([("stack", stack)] if stack else [])
    r = h.client.get(f"{BASE}/export", params=params, headers=h.headers("t1"))
    assert r.status_code == 200, r.text
    return r.json()


def _model_row(h, name):
    with h.Factory() as s:
        row = s.query(LLModel).filter_by(tenant_id="t1", name=name).first()
        if row is not None:
            s.expunge(row)
        return row


def _configs(h, server):
    with h.Factory() as s:
        sid = s.query(MCPServer.id).filter_by(tenant_id="t1", name=server).scalar()
        return {c.name: (c.oauth_client_id, c.is_default, c.priority, c.display_name)
                for c in s.query(ServerConfig).filter_by(tenant_id="t1", mcp_server_id=sid).all()}


def _audits(h, action):
    with h.Factory() as s:
        return [json.dumps(r.details, default=str) for r in s.query(TenantAdminAuditLog)
                .filter_by(tenant_id="t1", action=action).all()]


# ── A model's fallback chain ────────────────────────────────────────────────


class TestFallbackChain:
    def test_round_trip_write_order_idempotent_and_export(self, h):
        stack = _stack()
        a, b, c = (f"{x}-{stack}" for x in ("a", "b", "c"))
        # `a` names `b` and `c`, `b` names `c`: written c, b, a whatever the names.
        docs = [_model(a, b, c), _model(b, c), _model(c)]
        plan = _plan(h, docs, stack)
        assert plan.status_code == 200, plan.text
        assert [r["name"] for r in plan.json()["resources"]] == [c, b, a]
        r = _apply(h, docs, stack)
        assert r.status_code == 200, r.text
        ids = {n: _model_row(h, n).id for n in (a, b, c)}
        # Stored as the gateway reads it: the models' ids, in order.
        assert _model_row(h, a).fallback_models == [ids[b], ids[c]]
        assert _apply(h, docs, stack).json()["committed"] is False
        exported = _export(h, "Model", stack=stack)["documents"]
        by_name = {d["metadata"]["name"]: d for d in exported}
        assert by_name[a]["spec"]["fallbackModels"] == [{"name": b}, {"name": c}]
        assert "fallbackModels" not in by_name[c]["spec"]
        assert ids[b] not in json.dumps(exported)
        assert set(_actions(_plan(h, exported, stack).json()).values()) == {"noop"}
        # The order is the document's; an emptied chain is cleared.
        plan = _plan(h, [_model(a, c, b), _model(b), _model(c)], stack).json()
        assert _actions(plan) == {f"Model/{a}": "update", f"Model/{b}": "update", f"Model/{c}": "noop"}
        assert _apply(h, [_model(a, c, b), _model(b), _model(c)], stack).status_code == 200
        assert _model_row(h, a).fallback_models == [ids[c], ids[b]]
        assert not _model_row(h, b).fallback_models

    def test_a_chain_naming_a_live_model_and_one_of_another_stack(self, h):
        stack, other = _stack(), _stack()
        live = f"live-{stack}"
        assert _apply(h, [_model(live)], other).status_code == 200
        r = _apply(h, [_model(f"m-{stack}", live)], stack)
        assert r.status_code == 200, r.text
        assert _model_row(h, f"m-{stack}").fallback_models == [_model_row(h, live).id]

    def test_a_missing_fallback_is_refused(self, h):
        stack = _stack()
        r = _plan(h, [_model(f"m-{stack}", "nowhere")], stack)
        assert r.status_code == 422
        assert (f"Model/m-{stack}", "spec.fallbackModels[0]", "reference_unresolved") in _problems(r)

    def test_a_cycle_is_refused_at_plan_time(self, h):
        stack = _stack()
        a, b, c = (f"{x}-{stack}" for x in ("a", "b", "c"))
        r = _plan(h, [_model(a, b), _model(b, c), _model(c, a)], stack)
        assert r.status_code == 422
        problems = [p for p in r.json()["detail"]["problems"] if p["code"] == "reference_cycle"]
        assert len(problems) == 1 and problems[0]["document"] == f"Model/{a}"
        assert f"{a} -> {b} -> {c} -> {a}" in problems[0]["message"]
        # A model naming itself.
        r = _plan(h, [_model(a, a)], stack)
        assert r.status_code == 422 and (f"Model/{a}", "spec.fallbackModels[0]", "reference_cycle") in _problems(r)

    def test_a_cycle_through_a_live_model_is_refused(self, h):
        stack, other = _stack(), _stack()
        a, b = f"a-{stack}", f"b-{stack}"
        assert _apply(h, [_model(a)], stack).status_code == 200
        assert _apply(h, [_model(b, a)], other).status_code == 200
        # `a` naming `b`, whose live chain names `a`.
        r = _plan(h, [_model(a, b)], stack)
        assert r.status_code == 422 and (f"Model/{a}", "spec.fallbackModels[0]", "reference_cycle") in _problems(r)

    def test_the_admin_api_refuses_a_cycle_at_save_time(self, h):
        stack = _stack()
        a, b = f"a-{stack}", f"b-{stack}"
        assert _apply(h, [_model(b), _model(a, b)], stack).status_code == 200
        ida, idb = _model_row(h, a).id, _model_row(h, b).id
        r = h.client.put(f"/v1/admin/llms/{idb}", json={"fallback_models": [ida]}, headers=h.headers("t1"))
        if r.status_code == 405:
            r = h.client.patch(f"/v1/admin/llms/{idb}", json={"fallback_models": [ida]}, headers=h.headers("t1"))
        assert r.status_code == 422 and "leads back to this model" in r.text, r.text
        r = h.client.put(f"/v1/admin/llms/{ida}", json={"fallback_models": [ida]}, headers=h.headers("t1"))
        if r.status_code == 405:
            r = h.client.patch(f"/v1/admin/llms/{ida}", json={"fallback_models": [ida]}, headers=h.headers("t1"))
        assert r.status_code == 422, r.text

    def test_a_fallback_the_gateway_would_drop_is_refused_at_plan(self, h):
        stack = _stack()
        claude = _doc("Model", f"claude-{stack}", {
            "providerRef": {"name": "bedrock"}, "modelName": "anthropic.claude-sonnet-5-5-v1:0", "mode": "chat",
            "authType": "aws_iam", "enabled": False})
        r = _plan(h, [claude, _model(f"m-{stack}", f"claude-{stack}")], stack)
        assert r.status_code == 422, r.text
        assert (f"Model/m-{stack}", "spec.fallbackModels[0]", "fallback_not_forwardable") in _problems(r)

    def test_a_model_in_another_chain_is_not_deleted(self, h):
        stack, other = _stack(), _stack()
        b = f"b-{stack}"
        assert _apply(h, [_model(b)], stack).status_code == 200
        assert _apply(h, [_model(f"a-{stack}", b)], other).status_code == 200
        plan = _plan(h, [], stack, prune=True).json()
        (deleted,) = [r for r in plan["resources"] if r["action"] == "delete"]
        assert {"kind": "Model", "name": f"a-{stack}", "resource_id": None} in deleted["dependents"]
        r = _apply(h, [], stack, prune=True)
        assert r.status_code == 409, r.text
        assert _model_row(h, b) is not None
        # The admin API answers the same, saying what uses it.
        r = h.client.delete(f"/v1/admin/llms/{_model_row(h, b).id}", headers=h.headers("t1"))
        assert r.status_code == 409 and r.json()["detail"]["used_by"]["models"][0]["name"] == f"a-{stack}"

    def test_prune_deletes_a_referrer_before_what_it_names(self, h):
        stack = _stack()
        a, b = f"a-{stack}", f"b-{stack}"
        # Named so the alphabetical order would delete `b` first.
        assert _apply(h, [_model(b), _model(a, b)], stack).status_code == 200
        r = _apply(h, [], stack, prune=True)
        assert r.status_code == 200, r.text
        assert [x["name"] for x in r.json()["resources"] if x["action"] == "delete"] == [a, b]
        assert _model_row(h, a) is None and _model_row(h, b) is None

    def test_a_stored_entry_that_names_no_model_is_shown_and_removed(self, h):
        stack = _stack()
        a = f"a-{stack}"
        assert _apply(h, [_model(a)], stack).status_code == 200
        with h.Factory() as s:
            s.query(LLModel).filter_by(tenant_id="t1", name=a).update({"fallback_models": ["llm-gone"]})
            s.commit()
        plan = _plan(h, [_model(a)], stack).json()
        assert _actions(plan) == {f"Model/{a}": "update"}
        assert any("llm-gone" in w and "names no model" in w for w in plan["warnings"])
        assert _apply(h, [_model(a)], stack).status_code == 200
        assert not _model_row(h, a).fallback_models


# ── An MCP server's configurations ──────────────────────────────────────────


def _config(name: str, **over) -> dict:
    return {"name": name, **over}


class TestServerConfigs:
    def test_round_trip_idempotent_export_and_writes_through_the_service(self, h):
        stack = _stack()
        name = f"crm-{stack}"
        doc = _server(name, _config("default", isDefault=True, displayName="CRM"),
                      _config("engineering", oauthClientRef={"name": "portal-a"}, priority=10))
        r = _apply(h, [doc], stack)
        assert r.status_code == 200, r.text
        assert _configs(h, name) == {"default": (None, True, 100, "CRM"),
                                     "engineering": ("oauth-t1-a", False, 10, None)}
        assert len([a for a in _audits(h, "server_config_create") if "oauth-t1-a" in a]) >= 1
        assert _apply(h, [doc], stack).json()["committed"] is False
        exported = _export(h, "MCPServer", stack=stack)["documents"][0]
        assert exported["spec"]["serverConfigs"] == [
            {"name": "default", "isDefault": True, "displayName": "CRM"},
            {"name": "engineering", "oauthClientRef": {"name": "portal-a"}, "priority": 10},
        ]
        replan = _plan(h, [exported], stack).json()
        assert set(_actions(replan).values()) == {"noop"}, replan["resources"][0]["changes"]
        # A changed configuration is updated, one no longer stated deleted;
        # the server itself is not written.
        before = len(_audits(h, "mcp_server_update"))
        doc = _server(name, _config("engineering", oauthClientRef={"name": "portal-a"}, priority=5, isDefault=True))
        plan = _plan(h, [doc], stack).json()
        assert {c["path"].split(".")[1].split("[")[0] for c in plan["resources"][0]["changes"]} == {"serverConfigs"}
        r = _apply(h, [doc], stack)
        assert r.status_code == 200, r.text
        assert _configs(h, name) == {"engineering": ("oauth-t1-a", True, 5, None)}
        assert len(_audits(h, "mcp_server_update")) == before
        assert _audits(h, "server_config_delete") and _audits(h, "server_config_update")
        # No configuration stated: none left.
        assert _apply(h, [_server(name)], stack).status_code == 200
        assert _configs(h, name) == {}

    def test_the_checks_of_a_save(self, h):
        stack = _stack()
        name = f"crm-{stack}"
        r = _plan(h, [_server(name, _config("x"), _config("x"))], stack)
        assert r.status_code == 422 and (f"MCPServer/{name}", "spec.serverConfigs[1].name", "duplicate") in _problems(r)
        r = _plan(h, [_server(name, _config("x", isDefault=True), _config("y", isDefault=True))], stack)
        assert r.status_code == 422 and (f"MCPServer/{name}", "spec.serverConfigs", "duplicate_default") in _problems(r)
        r = _plan(h, [_server(name, _config("x", oauthClientRef={"name": "nobody"}))], stack)
        assert r.status_code == 422
        assert (f"MCPServer/{name}", "spec.serverConfigs[0].oauthClientRef", "reference_unresolved") in _problems(r)
        oauth = _doc("MCPServer", name, {"baseUrl": f"https://{name}.example.com", "authType": "oauth",
                                         "identityProviderRef": {"name": "idp-a"},
                                         "serverConfigs": [_config("x"), _config("y", oauthClientRef={"name": "portal-b"})]})
        r = _plan(h, [oauth], stack)
        assert r.status_code == 422
        assert (f"MCPServer/{name}", "spec.serverConfigs[0].oauthClientRef", "oauth_client_required") in _problems(r)
        assert (f"MCPServer/{name}", "spec.serverConfigs[1].oauthClientRef",
                "identity_provider_mismatch") in _problems(r)
        r = _plan(h, [_server(name, {"name": "x", "groupIds": ["g"]})], stack)
        assert r.status_code == 422

    def test_the_oauth_client_is_fixed_at_creation(self, h):
        stack = _stack()
        name = f"crm-{stack}"
        assert _apply(h, [_server(name, _config("x", oauthClientRef={"name": "portal-a"}))], stack).status_code == 200
        r = _plan(h, [_server(name, _config("x", oauthClientRef={"name": "portal-b"}))], stack)
        assert r.status_code == 422
        assert (f"MCPServer/{name}", "spec.serverConfigs[0].oauthClientRef", "immutable") in _problems(r)
        # Another name is another configuration.
        r = _apply(h, [_server(name, _config("y", oauthClientRef={"name": "portal-b"}))], stack)
        assert r.status_code == 200, r.text
        assert _configs(h, name) == {"y": ("oauth-t1-b", False, 100, None)}

    def test_permissions_per_change(self, h):
        stack = _stack()
        name = f"crm-{stack}"
        r = _plan(h, [_server(name, _config("x"))], stack,
                  headers=h.limited_headers("t1", [Permission.MCP_SERVER_READ]))
        assert r.status_code == 403 and r.json()["detail"]["permissions"] == [Permission.SERVER_CONFIG_READ.value]
        plan = _plan(h, [_server(name, _config("x"))], stack).json()
        (res,) = plan["resources"]
        assert res["required_permission"] == Permission.MCP_SERVER_CREATE.value
        assert res["additional_permissions"] == [Permission.SERVER_CONFIG_CREATE.value]
        assert _apply(h, [_server(name, _config("x"))], stack).status_code == 200
        # A change to the configurations only: the server configuration
        # permissions, not the server's.
        configs_only = h.limited_headers("t1", [Permission.MCP_SERVER_READ, Permission.SERVER_CONFIG_READ,
                                                Permission.SERVER_CONFIG_CREATE, Permission.SERVER_CONFIG_UPDATE])
        r = _apply(h, [_server(name, _config("x", priority=7), _config("y"))], stack, headers=configs_only)
        assert r.status_code == 200, r.text
        r = _apply(h, [_server(name, _config("y"))], stack, headers=configs_only)
        assert r.status_code == 403 and r.json()["detail"]["permissions"] == [Permission.SERVER_CONFIG_DELETE.value]
        r = _apply(h, [_server(name, _config("x", priority=7), _config("y"), region="eu")], stack,
                   headers=configs_only)
        assert r.status_code == 403 and r.json()["detail"]["permissions"] == [Permission.MCP_SERVER_UPDATE.value]

    def test_an_adopted_server_keeps_a_catalog_configuration_it_states(self, h):
        stack = _stack()
        name = f"crm-{stack}"
        sid = f"mcp-adopt-{stack}"
        h.seed(lambda s: s.add(MCPServer(id=sid, tenant_id="t1", name=name, base_url=f"https://{name}.example.com",
                                         mcp_endpoint_path="/mcp", auth_type="none", enabled=True)))
        r = h.client.post("/v1/admin/server-configs", json={"mcp_server_id": sid, "name": "Portal",
                                                             "is_default": True}, headers=h.headers("t1"))
        assert r.status_code == 201, r.text
        exported = [d for d in _export(h, "MCPServer")["documents"] if d["metadata"]["name"] == name]
        assert exported[0]["spec"]["serverConfigs"] == [{"name": "Portal", "isDefault": True}]
        r = _apply(h, exported, stack, adopt=True)
        assert r.status_code == 200, r.text
        assert _configs(h, name) == {"Portal": (None, True, 100, None)}

    def test_a_configuration_name_names_one_per_server(self, h):
        stack = _stack()
        name = f"crm-{stack}"
        assert _apply(h, [_server(name, _config("x", oauthClientRef={"name": "portal-a"}))], stack).status_code == 200
        with h.Factory() as s:
            sid = s.query(MCPServer.id).filter_by(tenant_id="t1", name=name).scalar()
        # The admin API refuses a second of the name, with another client too.
        r = h.client.post("/v1/admin/server-configs", json={"mcp_server_id": sid, "name": "x",
                                                             "oauth_client_id": "oauth-t1-a"}, headers=h.headers("t1"))
        assert r.status_code == 400, r.text
        with h.Factory() as s:
            s.add(ServerConfig(id=f"sc-dup-{stack}", tenant_id="t1", mcp_server_id=sid, oauth_client_id="oauth-t1-b",
                               name="x", is_default=False, enabled=True))
            with pytest.raises(IntegrityError):
                s.commit()


# ── The revision ────────────────────────────────────────────────────────────


def test_the_revision_makes_configuration_names_unique_after_the_group_names():
    import importlib.util
    from pathlib import Path

    (path,) = (Path(__file__).resolve().parents[1] / "alembic" / "versions").glob("*_cfg4_server_config_names.py")
    spec = importlib.util.spec_from_file_location("cfg4", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert (module.revision, module.down_revision) == ("cfg4_server_config_names", "cfg3_group_extractor_names")
    unique = sorted(tuple(c.name for c in i.columns) for i in ServerConfig.__table__.indexes if i.unique)
    assert unique == [("tenant_id", "mcp_server_id", "name"), ("tenant_id", "virtual_server_id", "name")]
    assert not [c for c in ServerConfig.__table__.constraints
                if c.name == "uq_server_config_tenant_server_client_name"]


def test_the_cycle_check_catches_a_planted_cycle():
    """The plant: the engine's cycle finder sees a ring, and not a chain."""
    from types import SimpleNamespace

    from app.services.config_as_code import engine
    from app.services.config_as_code.kinds.base import Reference

    class Handler:
        references_to = ("Model",)

        def __init__(self, edges):
            self.edges = edges

        def references(self, spec):
            return [Reference("Model", n, f"spec.fallbackModels[{i}]") for i, n in enumerate(spec)]

        ordering_references = references  # a fallback must exist before the model naming it

        def live_references(self, ctx):
            return {}

    def entries(edges):
        handler = Handler(edges)
        return [engine.Entry("Model", n, handler, 2, targets, None, None, None) for n, targets in edges.items()]

    ctx = SimpleNamespace()
    assert [p.code for p in engine._cycles(ctx, entries({"a": ["b"], "b": ["a"]}))] == ["reference_cycle"]
    assert engine._cycles(ctx, entries({"a": ["b"], "b": ["c"], "c": []})) == []
    assert engine._ordered(["a", "b", "c"], {"a": ["b"], "b": ["c"]}) == ["a", "b", "c"]
    assert engine._ordered(["a", "b", "c"], {"c": ["b"], "b": ["a"]}) == ["c", "b", "a"]
