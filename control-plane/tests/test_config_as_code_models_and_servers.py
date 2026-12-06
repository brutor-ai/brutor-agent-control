# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The configuration kinds `Provider`, `Model` and `MCPServer` over the
Declarative Configuration API (`/v1/admin/config`).

Per kind: plan, apply, the second apply empty (idempotency), export then
plan empty, prune; secrets by `secretRef` only (a literal refused, an
unresolved one refused) and never echoed (plans, apply results, exports,
audit records, logs, the stored row); fingerprints saying a secret changed;
the natural keys unique (the admin API and the database refuse a second of
a name); cross-kind references and the apply order (a Provider before the
Model on it, an MCPServer before the Guardrail scoped to it); permissions
per change; the catalogue apart from configured instances; MCP capability
discovery as a follow-up after the commit.

With `BRUTOR_PG_TESTS=1` the module runs on an empty Postgres database.
"""

from __future__ import annotations

import json
import logging

import pytest
from sqlalchemy.exc import IntegrityError

from app.api.v1.endpoints.admin.config import create_config_router
from app.api.v1.endpoints.admin.guardrails import create_guardrails_router
from app.api.v1.endpoints.admin.llm_models import create_llm_models_router
from app.api.v1.endpoints.admin.llm_providers import create_llm_providers_router
from app.api.v1.endpoints.admin.mcp_servers import create_mcp_server_router
from app.core.admin_user.permissions import Permission
from app.core.logging_system import BrutorLogger
from app.database.models.admin import TenantAdminAuditLog
from app.database.models.config_ownership import ConfigOwnership
from app.database.models.llm_model import LLModel
from app.database.models.llm_provider import LlmProvider
from app.database.models.mcp_server import MCPServer
from app.services.llm.model.llm_models_manager import LLModelsManager
from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database

BASE = "/v1/admin/config"
API_KEY = "sk-model-secret-SENTINEL-0123456789"
API_KEY_2 = "sk-model-rotated-SENTINEL-9876543210"
AWS_ID = "AKIA-SENTINEL-KEYID"
AWS_SECRET = "aws-secret-access-key-SENTINEL"
TOKEN = "mcp-bearer-token-SENTINEL-abcdef"
SECRETS = (API_KEY, API_KEY_2, AWS_ID, AWS_SECRET, TOKEN)
_n = {"i": 0}


def _encryption():
    from app.services.config_manager import ConfigManager
    from app.services.oauth.encryption_service import EncryptionService

    return EncryptionService(config_manager=ConfigManager(logger=BrutorLogger("t"), validate=False))


class FakeServerManager:
    """Stands for the MCP server manager: discovery records the call and
    finds one tool, or fails as told."""

    def __init__(self):
        self.calls = []
        self.fail = None

    async def discover_capabilities(self, *, server, db, out_poison_findings=None, metadata_review=None,
                                    reviewer=None, out_review=None, out_diff_summary=None):
        self.calls.append(server.id)
        if self.fail is not None:
            raise self.fail
        server.capabilities = {"tools": [{"name": "lookup"}]}
        return True


@pytest.fixture(scope="module")
def h():
    log = BrutorLogger("test-config-f10")
    enc = _encryption()
    manager = FakeServerManager()
    for url in throwaway_pg_database("config_as_code_f10"):
        harness = build_admin_harness([
            create_config_router(log, encryption_service=enc, mcp_server_manager=manager),
            create_llm_providers_router(log),
            create_llm_models_router(LLModelsManager(logger=log, encryption_service=enc), log, encryption_service=enc),
            create_mcp_server_router(manager, log, encryption_service=enc),
            create_guardrails_router(log, encryption_service=enc),
        ], database_url=url)

        def seed(s):
            # A provider of the catalogue, as tenant provisioning seeds it.
            for tenant in ("t1", "t2"):
                s.add(LlmProvider(id=f"prov-openai-{tenant}", tenant_id=tenant, key="openai", display_name="OpenAI",
                                  is_system=True, default_api_url="https://api.openai.com/v1"))
                s.add(LlmProvider(id=f"prov-bedrock-{tenant}", tenant_id=tenant, key="bedrock",
                                  display_name="Amazon Bedrock", is_system=True))

        harness.seed(seed)
        harness.manager = manager
        harness.enc = enc
        yield harness
        harness.close()


def _stack() -> str:
    _n["i"] += 1
    return f"f10-{_n['i']}"


def _doc(kind: str, name: str, spec: dict, **meta) -> dict:
    return {"apiVersion": "ai.brutor/config/v1", "kind": kind, "metadata": {"name": name, **meta}, "spec": spec}


def _provider(name: str, **spec) -> dict:
    return _doc("Provider", name, {"displayName": name.title(), "category": "self_hosted",
                                   "defaultApiUrl": "https://vllm.example.com/v1", **spec})


def _model(name: str, provider: str = "openai", **spec) -> dict:
    return _doc("Model", name, {"providerRef": {"name": provider}, "modelName": "gpt-5.2", "mode": "chat",
                                "apiKey": {"secretRef": {"env": "OPENAI_API_KEY"}}, **spec})


def _server(name: str, **spec) -> dict:
    return _doc("MCPServer", name, {"baseUrl": f"https://{name}.example.com", "mcpEndpointPath": "/mcp",
                                    "authType": "bearer", "authToken": {"secretRef": {"env": "CRM_TOKEN"}}, **spec})


def _secrets(**over) -> dict:
    return {"env:OPENAI_API_KEY": API_KEY, "env:CRM_TOKEN": TOKEN, **over}


def _plan(h, docs, stack, headers=None, secrets=None, **extra):
    return h.client.post(f"{BASE}/plan", json={"documents": docs, "stack": stack,
                                               "secrets": _secrets() if secrets is None else secrets, **extra},
                         headers=headers or h.headers("t1"))


def _apply(h, docs, stack, headers=None, secrets=None, **extra):
    return h.client.post(f"{BASE}/apply", json={"documents": docs, "stack": stack,
                                                "secrets": _secrets() if secrets is None else secrets, **extra},
                         headers=headers or h.headers("t1"))


def _actions(plan: dict) -> dict:
    return {f"{r['kind']}/{r['name']}": r["action"] for r in plan["resources"]}


def _code(r) -> str:
    detail = r.json()["detail"]
    return detail["code"] if isinstance(detail, dict) else str(detail)


def _problems(r) -> list:
    return [(p["document"], p["path"], p["code"]) for p in r.json()["detail"]["problems"]]


def _row(h, model, **filters):
    with h.Factory() as s:
        row = s.query(model).filter_by(**filters).first()
        if row is not None:
            s.expunge(row)
        return row


def _audits(h, action: str):
    with h.Factory() as s:
        return [json.dumps(r.details, default=str) for r in s.query(TenantAdminAuditLog)
                .filter_by(tenant_id="t1", action=action).all()]


def _no_secret_in(text: str) -> None:
    for secret in SECRETS:
        assert secret not in text, f"a secret value is in {text[:200]}..."


def _export(h, *kinds, stack=None, headers=None):
    params = [("kind", k) for k in kinds] + ([("stack", stack)] if stack else [])
    r = h.client.get(f"{BASE}/export", params=params, headers=headers or h.headers("t1"))
    assert r.status_code == 200, r.text
    return r.json()


# ── Provider ────────────────────────────────────────────────────────────────


class TestProvider:
    def test_plan_apply_idempotent_export_round_trip_and_prune(self, h):
        stack = _stack()
        name = f"vllm-{stack}"
        plan = _plan(h, [_provider(name, region="eu-west-1")], stack).json()
        assert _actions(plan) == {f"Provider/{name}": "create"}
        assert plan["required_permissions"] == sorted([Permission.AI_MODEL_READ.value, Permission.AI_MODEL_CREATE.value])
        r = _apply(h, [_provider(name, region="eu-west-1")], stack)
        assert r.status_code == 200, r.text
        row = _row(h, LlmProvider, tenant_id="t1", key=name)
        assert row is not None and row.region == "eu-west-1" and row.is_system is False
        assert len([a for a in _audits(h, "llm_provider_create") if name in a]) == 1
        # The second apply writes nothing.
        again = _apply(h, [_provider(name, region="eu-west-1")], stack).json()
        assert again["committed"] is False and _actions(_plan(h, [_provider(name, region="eu-west-1")], stack).json()) == {
            f"Provider/{name}": "noop"}
        # Export, then plan the export: nothing to do; the export writes names.
        exported = [d for d in _export(h, "Provider", stack=stack)["documents"]]
        assert [d["metadata"]["name"] for d in exported] == [name]
        assert row.id not in json.dumps(exported)
        assert set(_actions(_plan(h, exported, stack).json()).values()) == {"noop"}
        # A field the document no longer states is the server's default.
        plan = _plan(h, [_provider(name)], stack).json()
        assert _actions(plan) == {f"Provider/{name}": "update"}
        assert [c["path"] for c in plan["resources"][0]["changes"]] == ["spec.region"]
        # Prune deletes what the stack owns and the documents no longer name.
        r = _apply(h, [], stack, prune=True)
        assert r.status_code == 200, r.text
        assert _row(h, LlmProvider, tenant_id="t1", key=name) is None

    def test_a_provider_of_the_catalogue_is_not_a_document_and_not_exported(self, h):
        r = _plan(h, [_provider("openai")], _stack())
        assert r.status_code == 422 and ("Provider/openai", "metadata.name", "catalogue_provider") in _problems(r)
        assert "openai" not in [d["metadata"]["name"] for d in _export(h, "Provider")["documents"]]

    def test_a_name_that_is_not_a_key_is_refused(self, h):
        r = _plan(h, [_provider("Not A Key")], _stack())
        assert r.status_code == 422 and ("Provider/Not A Key", "metadata.name", "invalid") in _problems(r)

    def test_a_provider_models_use_is_not_pruned(self, h):
        stack = _stack()
        name = f"vllm-{stack}"
        r = _apply(h, [_provider(name), _model(f"m-{stack}", provider=name, apiUrl="https://vllm.example.com/v1")], stack)
        assert r.status_code == 200, r.text
        # The model is now another stack's: the provider cannot go.
        with h.Factory() as s:
            s.query(ConfigOwnership).filter_by(tenant_id="t1", kind="Model", name=f"m-{stack}").update({"stack": "other"})
            s.commit()
        plan = _plan(h, [], stack, prune=True).json()
        deleted = [r for r in plan["resources"] if r["action"] == "delete"]
        assert [d["dependents"] for d in deleted] == [[{"kind": "Model", "name": f"m-{stack}", "resource_id": None}]]
        r = _apply(h, [], stack, prune=True)
        assert r.status_code == 409 and _code(r) == "config_apply_refused"
        assert _row(h, LlmProvider, tenant_id="t1", key=name) is not None


# ── Model ───────────────────────────────────────────────────────────────────


class TestModel:
    def test_plan_apply_idempotent_and_no_secret_echoed(self, h, caplog):
        caplog.set_level(logging.DEBUG)
        stack = _stack()
        name = f"gpt-{stack}"
        r = _plan(h, [_model(name, defaultTemperature=0.2)], stack)
        assert r.status_code == 200, r.text
        plan = r.json()
        key_change = [c for c in plan["resources"][0]["changes"] if c["path"] == "spec.apiKey"][0]
        assert key_change["secret"] is True and key_change["after"]["fingerprint"].startswith("hmac-sha256:")
        applied = _apply(h, [_model(name, defaultTemperature=0.2)], stack)
        assert applied.status_code == 200, applied.text
        row = _row(h, LLModel, tenant_id="t1", name=name)
        assert row.default_temperature == 0.2 and row.provider_id == "prov-openai-t1"
        assert row.api_key and row.api_key != API_KEY
        assert h.enc.open_row(__import__("app.services.keyring.context", fromlist=["Row"]).Row(
            "llm_model", "api_key", row.id, "t1"), row.api_key) == API_KEY
        audits = [a for a in _audits(h, "llm_create") if row.id in a or name in a]
        assert len(audits) == 1
        exported = _export(h, "Model", stack=stack)
        for text in (r.text, applied.text, json.dumps(exported), "\n".join(_audits(h, "llm_create")),
                     "\n".join(_audits(h, "config_apply")), caplog.text):
            _no_secret_in(text)
        assert _apply(h, [_model(name, defaultTemperature=0.2)], stack).json()["committed"] is False

    def test_export_writes_a_placeholder_and_its_plan_is_empty(self, h):
        stack = _stack()
        name = f"gpt-{stack}"
        assert _apply(h, [_model(name)], stack).status_code == 200
        doc = _export(h, "Model", stack=stack)["documents"][0]
        placeholder = f"MODEL_GPT_F10_{stack.split('-')[1]}_API_KEY"
        assert doc["spec"]["apiKey"] == {"secretRef": {"env": placeholder}}
        assert doc["spec"]["providerRef"] == {"name": "openai"}
        assert "modelName" in doc["spec"] and "defaultTemperature" not in doc["spec"]
        plan = _plan(h, [doc], stack, secrets={f"env:{placeholder}": API_KEY}).json()
        assert set(_actions(plan).values()) == {"noop"}

    def test_a_changed_secret_is_an_update_said_by_fingerprints(self, h):
        stack = _stack()
        name = f"gpt-{stack}"
        assert _apply(h, [_model(name)], stack).status_code == 200
        r = _plan(h, [_model(name)], stack, secrets=_secrets(**{"env:OPENAI_API_KEY": API_KEY_2}))
        plan = r.json()
        assert _actions(plan) == {f"Model/{name}": "update"}
        change = plan["resources"][0]["changes"]
        assert [(c["path"], c["secret"]) for c in change] == [("spec.apiKey", True)]
        assert change[0]["before"] != change[0]["after"]
        _no_secret_in(r.text)
        assert _apply(h, [_model(name)], stack, secrets=_secrets(**{"env:OPENAI_API_KEY": API_KEY_2})).status_code == 200
        row = _row(h, LLModel, tenant_id="t1", name=name)
        from app.services.keyring.context import Row

        assert h.enc.open_row(Row("llm_model", "api_key", row.id, "t1"), row.api_key) == API_KEY_2
        # A key the document no longer states is removed.
        doc = _model(name)
        del doc["spec"]["apiKey"]
        assert _apply(h, [doc], stack).status_code == 200
        assert _row(h, LLModel, tenant_id="t1", name=name).api_key is None

    def test_a_literal_secret_is_refused_and_not_echoed(self, h):
        r = _plan(h, [_model(f"gpt-{_stack()}", apiKey=API_KEY)], _stack())
        assert r.status_code == 422 and _code(r) == "config_invalid"
        _no_secret_in(r.text)
        r = _plan(h, [_model(f"gpt-{_stack()}", apiKey={"secretRef": {"command": "cat key"}})], _stack())
        assert r.status_code == 422

    def test_an_unresolved_secret_is_refused(self, h):
        stack = _stack()
        r = _plan(h, [_model(f"gpt-{stack}")], stack, secrets={})
        assert r.status_code == 422
        assert (f"Model/gpt-{stack}", "spec.apiKey", "secret_unresolved") in _problems(r)

    def test_cloud_credentials_by_reference_round_trip(self, h):
        stack = _stack()
        name = f"claude-{stack}"
        doc = _doc("Model", name, {
            "providerRef": {"name": "bedrock"}, "modelName": "anthropic.claude-sonnet-5-5-v1:0", "mode": "chat",
            "authType": "aws_iam", "providerConfig": {"awsRegion": "eu-west-1"},
            "providerSecrets": {"awsAccessKeyId": {"secretRef": {"env": "AWS_ID"}},
                                "awsSecretAccessKey": {"secretRef": {"file": "/run/secrets/aws"}}},
        })
        secrets = {"env:AWS_ID": AWS_ID, "file:/run/secrets/aws": AWS_SECRET}
        r = _apply(h, [doc], stack, secrets=secrets)
        assert r.status_code == 200, r.text
        _no_secret_in(r.text)
        assert set(_actions(_plan(h, [doc], stack, secrets=secrets).json()).values()) == {"noop"}
        exported = _export(h, "Model", stack=stack)
        _no_secret_in(json.dumps(exported))
        spec = exported["documents"][0]["spec"]
        assert spec["providerConfig"] == {"awsRegion": "eu-west-1"}
        assert set(spec["providerSecrets"]) == {"awsAccessKeyId", "awsSecretAccessKey"}
        # The save-time checks of the admin API: one key without the other.
        half = json.loads(json.dumps(doc))
        del half["spec"]["providerSecrets"]["awsSecretAccessKey"]
        r = _plan(h, [half], stack, secrets=secrets)
        assert r.status_code == 422 and "awsSecretAccessKey" in r.text and "aws_secret_access_key" not in r.text

    def test_the_provider_is_created_before_the_model_on_it(self, h):
        stack = _stack()
        provider = f"vllm-{stack}"
        docs = [_model(f"m-{stack}", provider=provider, apiUrl="https://vllm.example.com/v1"), _provider(provider)]
        plan = _plan(h, docs, stack).json()
        assert [r["kind"] for r in plan["resources"]] == ["Provider", "Model"]
        r = _apply(h, docs, stack)
        assert r.status_code == 200, r.text
        prov = _row(h, LlmProvider, tenant_id="t1", key=provider)
        assert _row(h, LLModel, tenant_id="t1", name=f"m-{stack}").provider_id == prov.id
        # Pruned the other way round: the model first.
        assert _apply(h, [], stack, prune=True).status_code == 200
        assert _row(h, LlmProvider, tenant_id="t1", key=provider) is None

    def test_a_model_on_a_missing_provider_is_refused(self, h):
        stack = _stack()
        r = _plan(h, [_model(f"m-{stack}", provider="nowhere")], stack)
        assert r.status_code == 422 and (f"Model/m-{stack}", "spec.providerRef", "reference_unresolved") in _problems(r)

    def test_a_model_name_names_one_model(self, h):
        stack = _stack()
        name = f"gpt-{stack}"
        assert _apply(h, [_model(name)], stack).status_code == 200
        # The admin API refuses a second of the name...
        r = h.client.post("/v1/admin/llms", json={"name": name, "provider_id": "prov-openai-t1", "model_name": "x",
                                                  "mode": "chat"}, headers=h.headers("t1"))
        assert r.status_code == 400
        # ... and the database does, whoever writes.
        with h.Factory() as s:
            s.add(LLModel(id=f"llm-dup-{stack}", tenant_id="t1", name=name, provider_id="prov-openai-t1",
                          model_name="x", mode="chat"))
            with pytest.raises(IntegrityError):
                s.commit()
        # Another tenant may have it.
        assert _apply(h, [_model(name)], stack, headers=h.headers("t2")).status_code == 200

    def test_permissions_per_change(self, h):
        stack = _stack()
        name = f"gpt-{stack}"
        reader = h.limited_headers("t1", [Permission.AI_MODEL_READ])
        plan = _plan(h, [_model(name)], stack, headers=reader).json()
        assert plan["missing_permissions"] == [Permission.AI_MODEL_CREATE.value]
        # Without any write permission of a kind, the apply route itself refuses.
        assert _apply(h, [_model(name)], stack, headers=reader).status_code == 403
        assert _row(h, LLModel, tenant_id="t1", name=name) is None
        nobody = h.limited_headers("t1", [Permission.MCP_SERVER_READ])
        r = _plan(h, [_model(name)], stack, headers=nobody)
        assert r.status_code == 403 and r.json()["detail"]["permissions"] == [Permission.AI_MODEL_READ.value]
        assert _apply(h, [_model(name)], stack).status_code == 200
        creator = h.limited_headers("t1", [Permission.AI_MODEL_READ, Permission.AI_MODEL_CREATE])
        r = _apply(h, [_model(name, defaultTemperature=1.0)], stack, headers=creator)
        assert r.status_code == 403 and r.json()["detail"]["permissions"] == [Permission.AI_MODEL_UPDATE.value]
        r = _apply(h, [], stack, headers=creator, prune=True)
        assert r.status_code == 403 and r.json()["detail"]["permissions"] == [Permission.AI_MODEL_DELETE.value]

    def test_an_unowned_model_of_the_name_is_adopted_only_when_asked(self, h):
        stack = _stack()
        name = f"gpt-{stack}"
        r = h.client.post("/v1/admin/llms", json={"name": name, "provider_id": "prov-openai-t1", "model_name": "gpt-5.2",
                                                  "mode": "chat", "api_key": API_KEY}, headers=h.headers("t1"))
        assert r.status_code == 201, r.text
        assert _actions(_plan(h, [_model(name)], stack).json()) == {f"Model/{name}": "adopt"}
        assert _code(_apply(h, [_model(name)], stack)) == "unowned_exists"
        assert _apply(h, [_model(name)], stack, adopt=True).status_code == 200
        assert _actions(_plan(h, [_model(name)], stack).json()) == {f"Model/{name}": "noop"}

    def test_the_schema_is_camel_case_and_refuses_literals(self, h):
        schema = h.client.get(f"{BASE}/schema", params={"kind": "Model"}, headers=h.headers("t1")).json()
        spec = schema["kinds"]["Model"]["properties"]["spec"]
        assert {"providerRef", "modelName", "apiKey", "providerSecrets", "defaultTemperature"} <= set(spec["properties"])
        assert "group_ids" not in json.dumps(spec) and "routingGroupId" not in spec["properties"]
        assert {"providerRef", "modelName", "mode"} <= set(spec["required"])
        # A secret field takes a reference only: env or file, never a value or a command.
        ref = schema["kinds"]["Model"]["$defs"]["SecretRef"]
        assert ref["additionalProperties"] is False and set(ref["properties"]) == {"secretRef"}
        sources = json.dumps(schema["kinds"]["Model"]["$defs"])
        assert '"env"' in sources and '"file"' in sources and '"command"' not in sources


# ── MCPServer ───────────────────────────────────────────────────────────────


class TestMCPServer:
    def test_plan_apply_discovery_after_commit_idempotent_and_no_secret_echoed(self, h, caplog):
        caplog.set_level(logging.DEBUG)
        stack = _stack()
        name = f"crm-{stack}"
        h.manager.calls.clear()
        plan = _plan(h, [_server(name, region="eu-west-1")], stack).json()
        assert {f["kind"] for f in plan["followups"]} == {"proxy_cache_invalidation", "mcp_capability_discovery"}
        r = _apply(h, [_server(name, region="eu-west-1")], stack)
        assert r.status_code == 200, r.text
        row = _row(h, MCPServer, tenant_id="t1", name=name)
        assert row.auth_token and row.auth_token != TOKEN and row.region == "eu-west-1"
        assert h.manager.calls == [row.id]
        discovery = [f for f in r.json()["followups"] if f["kind"] == "mcp_capability_discovery"]
        assert [(f["state"], f["resource"]["resource_id"]) for f in discovery] == [("done", row.id)]
        assert [t["name"] for t in row.capabilities["tools"]] == ["lookup"]
        exported = _export(h, "MCPServer", stack=stack)
        for text in (r.text, json.dumps(plan), json.dumps(exported), "\n".join(_audits(h, "mcp_server_create")),
                     caplog.text):
            _no_secret_in(text)
        assert _apply(h, [_server(name, region="eu-west-1")], stack).json()["committed"] is False
        # Only a change of where it is reached discovers again.
        h.manager.calls.clear()
        r = _apply(h, [_server(name, region="eu-west-1")], stack, secrets=_secrets())
        assert h.manager.calls == []
        doc = _server(name, region="eu-west-1")
        doc["metadata"]["description"] = "The CRM"
        r = _apply(h, [doc], stack)
        assert r.status_code == 200 and h.manager.calls == []
        doc["spec"]["mcpEndpointPath"] = "/mcp/v2"
        r = _apply(h, [doc], stack)
        assert r.status_code == 200 and h.manager.calls == [row.id]

    def test_export_writes_a_placeholder_and_its_plan_is_empty(self, h):
        stack = _stack()
        name = f"crm-{stack}"
        assert _apply(h, [_server(name)], stack).status_code == 200
        doc = _export(h, "MCPServer", stack=stack)["documents"][0]
        placeholder = doc["spec"]["authToken"]["secretRef"]["env"]
        assert placeholder.startswith("MCPSERVER_CRM_F10_") and placeholder.endswith("_TOKEN")
        plan = _plan(h, [doc], stack, secrets={f"env:{placeholder}": TOKEN}).json()
        assert set(_actions(plan).values()) == {"noop"}

    def test_a_failed_discovery_is_reported_and_the_apply_stands(self, h):
        stack = _stack()
        name = f"crm-{stack}"
        h.manager.fail = RuntimeError("connection refused")
        try:
            r = _apply(h, [_server(name)], stack)
        finally:
            h.manager.fail = None
        assert r.status_code == 200 and r.json()["committed"] is True
        discovery = [f for f in r.json()["followups"] if f["kind"] == "mcp_capability_discovery"]
        assert discovery[0]["state"] == "failed" and discovery[0]["code"] == "discovery_failed"
        assert _row(h, MCPServer, tenant_id="t1", name=name) is not None

    def test_a_disabled_server_is_not_discovered(self, h):
        stack = _stack()
        h.manager.calls.clear()
        r = _apply(h, [_server(f"crm-{stack}", enabled=False)], stack)
        discovery = [f for f in r.json()["followups"] if f["kind"] == "mcp_capability_discovery"]
        assert discovery[0]["state"] == "skipped" and h.manager.calls == []

    def test_a_token_of_a_server_that_is_not_a_bearer_server_is_refused(self, h):
        stack = _stack()
        r = _plan(h, [_server(f"crm-{stack}", authType="none")], stack)
        assert r.status_code == 422 and (f"MCPServer/crm-{stack}", "spec.authToken", "invalid") in _problems(r)
        _no_secret_in(r.text)

    def test_a_missing_service_client_is_refused(self, h):
        stack = _stack()
        doc = _server(f"crm-{stack}", authType="oauth_client_credentials", serviceClientRef={"name": "nope"})
        del doc["spec"]["authToken"]
        r = _plan(h, [doc], stack)
        assert r.status_code == 422
        assert (f"MCPServer/crm-{stack}", "spec.serviceClientRef", "reference_unresolved") in _problems(r)

    def test_a_server_name_names_one_server(self, h):
        stack = _stack()
        name = f"crm-{stack}"
        assert _apply(h, [_server(name)], stack).status_code == 200
        r = h.client.post("/v1/admin/mcp-servers", params={"discover_capabilities": False},
                          json={"name": name, "base_url": "https://other.example.com"}, headers=h.headers("t1"))
        assert r.status_code == 409
        with h.Factory() as s:
            s.add(MCPServer(id=f"mcp-dup-{stack}", tenant_id="t1", name=name, base_url="https://x.example.com"))
            with pytest.raises(IntegrityError):
                s.commit()

    def test_an_address_another_server_has_is_refused_at_plan(self, h):
        stack = _stack()
        assert _apply(h, [_server(f"crm-{stack}")], stack).status_code == 200
        twin = _server(f"twin-{stack}", baseUrl=f"https://crm-{stack}.example.com")
        r = _plan(h, [twin], _stack())
        assert r.status_code == 422 and "mcp_server_address_taken" in r.text

    def test_the_guardrail_scoped_to_a_server_comes_after_it(self, h):
        stack = _stack()
        server = f"crm-{stack}"
        guardrail = _doc("Guardrail", f"g-{stack}", {"surfaces": ["mcp_input"],
                                                     "scope": {"mcpServerRef": {"name": server}}})
        plan = _plan(h, [guardrail, _server(server)], stack).json()
        assert [r["kind"] for r in plan["resources"]] == ["MCPServer", "Guardrail"]
        assert _apply(h, [guardrail, _server(server)], stack).status_code == 200
        from app.database.models.guardrail_config import GuardrailConfig

        row = _row(h, GuardrailConfig, tenant_id="t1", name=f"g-{stack}")
        assert row.scope_mcp_server_id == _row(h, MCPServer, tenant_id="t1", name=server).id
        exported = _export(h, "Guardrail", stack=stack)["documents"][0]
        assert exported["spec"]["scope"]["mcpServerRef"] == {"name": server}
        # A plan that deletes the server the guardrail is scoped to is refused.
        r = _plan(h, [guardrail], stack, prune=True)
        assert r.status_code == 422 and "reference_deleted" in r.text

    def test_permissions_per_change(self, h):
        stack = _stack()
        updater = h.limited_headers("t1", [Permission.MCP_SERVER_READ, Permission.SERVER_CONFIG_READ,
                                            Permission.MCP_SERVER_UPDATE])
        r = _apply(h, [_server(f"crm-{stack}")], stack, headers=updater)
        assert r.status_code == 403 and r.json()["detail"]["permissions"] == [Permission.MCP_SERVER_CREATE.value]


# ── Kinds ───────────────────────────────────────────────────────────────────


def test_the_three_kinds_come_first_in_the_apply_order(h):
    kinds = [k for k in h.client.get(f"{BASE}/kinds", headers=h.headers("t1")).json()["kinds"] if k["feature"] is None]
    # After the stack's own document (order 0), the first kinds whose resources a stack owns.
    assert (kinds[0]["kind"], kinds[0]["order"]) == ("Stack", 0)
    kinds = kinds[1:]
    assert [(k["kind"], k["order"]) for k in kinds][:4] == [("Provider", 1), ("RoutingGroup", 1), ("Model", 2),
                                                            ("MCPServer", 3)]
    by_kind = {k["kind"]: k for k in kinds}
    assert by_kind["Model"]["references"] == ["Provider", "RoutingGroup", "Model"]
    assert by_kind["MCPServer"]["permissions"]["delete"] == Permission.MCP_SERVER_DELETE.value
    assert all(k["feature"] is None for k in kinds[:4])


# ── The guards hold (plants) ────────────────────────────────────────────────


def test_the_no_echo_check_catches_a_planted_secret():
    with pytest.raises(AssertionError):
        _no_secret_in(json.dumps({"spec": {"apiKey": API_KEY}}))
    _no_secret_in(json.dumps({"spec": {"apiKey": {"fingerprint": "hmac-sha256:00"}}}))


def test_the_revision_makes_the_names_unique_after_the_cli_sessions():
    import importlib.util
    from pathlib import Path

    (path,) = (Path(__file__).resolve().parents[1] / "alembic" / "versions").glob("*_cfg2_model_server_names.py")
    spec = importlib.util.spec_from_file_location("cfg2", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert (module.revision, module.down_revision) == ("cfg2_model_server_names", "cli1_cli_sessions_device_sod")
    for table in (LLModel.__table__, MCPServer.__table__):
        unique = [i for i in table.indexes if i.unique and [c.name for c in i.columns] == ["tenant_id", "name"]]
        assert len(unique) == 1, table.name
        assert not [i for i in table.indexes if not i.unique and [c.name for c in i.columns] == ["tenant_id", "name"]]


# ── a server's price table: camelCase in files, the product's names on the API ──


class TestMCPServerToolPricing:
    TABLE = {"currency": "USD", "defaultPerCall": 0.002,
             "tools": {"screen_entity": {"perCall": 0.4, "chargeOn": "success"}, "health_probe": {}},
             "resources": {"defaultPerRead": 0.001,
                           "uris": [{"pattern": "bureau://reports/{report_id}", "perRead": 0.05}]},
             "prompts": {"defaultPerGet": 0, "names": {"adverse_media": {"perGet": 0.02}}},
             "source": "Vendor order form"}

    def test_the_documented_table_plans_applies_and_exports_as_written(self, h):
        stack = _stack()
        name = f"crm-{stack}"
        doc = _server(name, toolPricing=self.TABLE)
        plan = _plan(h, [doc], stack)
        assert plan.status_code == 200, plan.text
        assert _actions(plan.json()) == {f"MCPServer/{name}": "create"}
        assert _apply(h, [doc], stack).status_code == 200
        row = _row(h, MCPServer, tenant_id="t1", name=name)
        # The product's own names are stored, as the gateway reads them.
        assert row.tool_pricing["default_per_call"] == 0.002
        assert row.tool_pricing["tools"]["screen_entity"] == {"per_call": 0.4, "charge_on": "success"}
        assert row.tool_pricing["resources"]["uris"][0]["per_read"] == 0.05
        exported = _export(h, "MCPServer", stack=stack)["documents"][0]["spec"]["toolPricing"]
        assert exported["defaultPerCall"] == 0.002
        assert exported["tools"]["screen_entity"] == {"perCall": 0.4, "chargeOn": "success"}
        assert exported["prompts"]["names"] == {"adverse_media": {"perGet": 0.02}}
        assert _apply(h, [doc], stack).json()["committed"] is False

    def test_a_member_in_the_products_names_is_refused_with_the_form_to_write(self, h):
        stack = _stack()
        r = _plan(h, [_server(f"crm-{stack}", toolPricing={"currency": "USD", "default_per_call": 0.002})], stack)
        assert r.status_code == 422, r.text
        problems = r.json()["detail"]["problems"]
        assert [p["path"] for p in problems] == ["spec.toolPricing.default_per_call"]
        assert "write it as 'defaultPerCall'" in problems[0]["message"]

    def test_a_value_the_product_refuses_names_the_member_as_the_file_writes_it(self, h):
        stack = _stack()
        r = _plan(h, [_server(f"crm-{stack}", toolPricing={"currency": "USD", "tools": {
            "screen_entity": {"perCall": 0.0000001}}})], stack)
        assert r.status_code == 422, r.text
        (problem,) = r.json()["detail"]["problems"]
        assert problem["path"] == "spec.toolPricing.tools.screen_entity.perCall"
        assert problem["message"].startswith("tools.screen_entity.perCall has more than six decimal places")
        assert "per_call" not in problem["message"]

    def test_a_change_is_a_diff_at_the_files_path(self, h):
        stack = _stack()
        name = f"crm-{stack}"
        assert _apply(h, [_server(name, toolPricing={"currency": "USD", "defaultPerCall": 0.002})], stack
                      ).status_code == 200
        plan = _plan(h, [_server(name, toolPricing={"currency": "USD", "defaultPerCall": 0.003})], stack).json()
        (resource,) = plan["resources"]
        assert [c["path"] for c in resource["changes"]] == ["spec.toolPricing.defaultPerCall"]
