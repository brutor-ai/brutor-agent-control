# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
An id in a request body names an object of the caller's own tenant.

The path's object is loaded by tenant everywhere; an id beside it in the body
was, in the fields listed here, stored as sent. Each test asks as tenant
`t1`'s administrator with the id of an object of tenant `t2`: refused, with
the words an id nobody has gets, and nothing stored. The same request with an
object of its own is accepted. The Enterprise fields are in
`enterprise/tests/test_ids_in_bodies_are_the_tenants.py`.
"""

from __future__ import annotations

import pytest

from app.api.v1.endpoints.admin.agent_identities import create_agent_identities_router
from app.api.v1.endpoints.admin.guardrails import create_guardrails_router
from app.api.v1.endpoints.admin.llm_models import create_llm_models_router
from app.api.v1.endpoints.admin.semantic_policies import create_semantic_policies_router
from app.api.v1.endpoints.admin.tenant_settings import create_tenant_settings_router
from app.core.logging_system import BrutorLogger
from app.database.models.agent_identity import AgentIdentity
from app.database.models.end_user import EndUser
from app.database.models.guardrail_config import GuardrailConfig
from app.database.models.llm_model import LLModel
from app.database.models.llm_provider import LlmProvider
from app.database.models.llm_routing_group import LLMRoutingGroup
from app.database.models.mcp_server import MCPServer
from app.database.models.resource_group import resource_group_llm_models
from app.database.models.semantic_policy import SemanticPolicy
from app.database.models.tenant import Tenant
from app.services.llm.model.llm_models_manager import LLModelsManager
from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database
from tests.guardrail_payloads import surfaces
from tests.two_tenant_world import keys_off

NOBODYS = "of-nobody"
OWNERS = {"t1": 101, "t2": 102}


@pytest.fixture()
def h():
    log = BrutorLogger("ids-in-bodies")

    def seed(s):
        for t in ("t1", "t2"):
            s.add(LlmProvider(id=f"prov-{t}", tenant_id=t, key="openai", display_name="OpenAI"))
            s.add(MCPServer(id=f"srv-{t}", tenant_id=t, name=f"srv-{t}", base_url="https://mcp.example"))
            s.add(EndUser(id=OWNERS[t], tenant_id=t, username=f"user-{t}", email=f"u@{t}.example", password_hash="x"))
            s.add(LLMRoutingGroup(id=f"route-{t}", tenant_id=t, name=f"route-{t}"))
            s.flush()
            s.add(LLModel(id=f"model-{t}", tenant_id=t, name=f"model-{t}", model_name="m", provider_id=f"prov-{t}"))

    for url in throwaway_pg_database("ids_in_bodies"):
        harness = build_admin_harness([
            create_semantic_policies_router(log),
            create_tenant_settings_router(log),
            create_guardrails_router(log),
            create_agent_identities_router(log),
            create_llm_models_router(LLModelsManager(logger=log, encryption_service=None), log, encryption_service=None),
        ], database_url=url)
        harness.seed(seed)
        yield harness
        harness.close()


def _count(h, model) -> int:
    with h.Factory() as s:
        return s.query(model).filter(model.tenant_id == "t1").count()


def _refused_alike(h, send) -> None:
    """`send(id)` is refused for t2's object as for one nobody has."""
    foreign, unknown = send("t2"), send(NOBODYS)
    assert foreign.status_code == 400, foreign.text
    assert unknown.status_code == 400, unknown.text
    assert "not found" in str(foreign.json()["detail"])


# --- a judge model ----------------------------------------------------------------


def _model(which: str) -> str:
    return which if which == NOBODYS else f"model-{which}"


def test_a_policy_stored_with_another_tenants_model_binds_nothing(h):
    """What an earlier release stored: the binding that follows a policy
    keeps to the tenant, and so does what governs a system."""
    from app.services import system_model_bindings
    from app.services.ai_system_closure import _llm_models
    from app.database.models.resource_group import ResourceGroup

    assert _policy(h, "t1").status_code == 201
    with h.Factory() as s:
        keys_off(s)
        s.query(SemanticPolicy).update({"judge_model_id": "model-t2"})
        assert system_model_bindings.sync_tenant(s, "t1")["added"] == 0
        assert s.query(resource_group_llm_models).count() == 0
        s.execute(resource_group_llm_models.insert().values(
            id="crossed", resource_group_id="group-default-t1", llm_model_id="model-t2"))
        assert _llm_models(s, [s.get(ResourceGroup, "group-default-t1")]) == []
        s.rollback()


def _bindings(h) -> set:
    with h.Factory() as s:
        return {r.llm_model_id for r in s.query(resource_group_llm_models).filter(
            resource_group_llm_models.c.resource_group_id == "group-default-t1")}


def _policy(h, which, name="p"):
    return h.client.post("/v1/admin/semantic-policies", headers=h.headers("t1"), json={
        "name": name, "constraint_text": "x", "judge_model_id": _model(which), "resource_group_ids": ["group-default-t1"]})


def test_a_semantic_policy_is_judged_by_a_model_of_the_tenant(h):
    _refused_alike(h, lambda which: _policy(h, which))
    assert _count(h, SemanticPolicy) == 0 and _bindings(h) == set()
    created = _policy(h, "t1")
    assert created.status_code == 201, created.text
    assert _bindings(h) == {"model-t1"}
    url = f"/v1/admin/semantic-policies/{created.json()['id']}"
    _refused_alike(h, lambda which: h.client.patch(url, json={"judge_model_id": _model(which)}, headers=h.headers("t1")))
    assert _bindings(h) == {"model-t1"}
    assert h.client.patch(url, json={"judge_model_id": None}, headers=h.headers("t1")).status_code == 200


# --- the tenant's default models ------------------------------------------------------


@pytest.mark.parametrize("field", ["default_embedding_model_id", "default_judge_model_id"])
def test_a_tenants_default_model_is_its_own(h, field):
    def send(which):
        return h.client.patch("/v1/admin/tenants/current", json={field: _model(which)}, headers=h.headers("t1"))

    _refused_alike(h, send)
    with h.Factory() as s:
        assert getattr(s.get(Tenant, "t1"), field) is None
    assert send("t1").status_code == 200
    assert h.client.patch("/v1/admin/tenants/current", json={field: None}, headers=h.headers("t1")).status_code == 200


# --- the server a guardrail is scoped to ------------------------------------------------


def _server(which: str) -> str:
    return which if which == NOBODYS else f"srv-{which}"


def _guardrail(h, which, name="g"):
    return h.client.post("/v1/admin/guardrails/configs", headers=h.headers("t1"), json={
        "name": name, "enabled": True, "surfaces": surfaces(mcp_input=True), "scope_mcp_server_id": _server(which)})


def test_a_guardrail_is_scoped_to_a_server_of_the_tenant(h):
    before = _count(h, GuardrailConfig)
    _refused_alike(h, lambda which: _guardrail(h, which))
    assert _count(h, GuardrailConfig) == before
    created = _guardrail(h, "t1")
    assert created.status_code in (200, 201), created.text
    config = created.json().get("config", created.json())
    url = f"/v1/admin/guardrails/configs/{config['id']}"

    def patch(which):
        return h.client.patch(url, headers=h.headers("t1"),
                              json={"revision": config["revision"], "scope_mcp_server_id": _server(which)})

    _refused_alike(h, patch)
    with h.Factory() as s:
        assert s.get(GuardrailConfig, config["id"]).scope_mcp_server_id == "srv-t1"


def test_the_default_guardrail_is_scoped_to_a_server_of_the_tenant(h):
    """`PATCH /guardrails/config` writes the tenant's default configuration."""
    current = h.client.get("/v1/admin/guardrails/config", headers=h.headers("t1")).json()
    current = current.get("config", current)

    def patch(which):
        return h.client.patch("/v1/admin/guardrails/config", headers=h.headers("t1"),
                              json={"revision": current["revision"], "surfaces": surfaces(mcp_input=True),
                                    "scope_mcp_server_id": _server(which)})

    _refused_alike(h, patch)
    assert patch("t1").status_code == 200


# --- the owner of an agent identity ---------------------------------------------------------


def _agent(h, which, name="a"):
    return h.client.post("/v1/admin/agent-identities", headers=h.headers("t1"),
                         json={"name": name, "owner_user_id": OWNERS.get(which, 999)})


def test_an_agent_identity_is_owned_by_a_person_of_the_tenant(h):
    _refused_alike(h, lambda which: _agent(h, which))
    assert _count(h, AgentIdentity) == 0
    created = _agent(h, "t1")
    assert created.status_code in (200, 201), created.text
    url = f"/v1/admin/agent-identities/{created.json()['id']}"
    _refused_alike(h, lambda which: h.client.patch(url, json={"owner_user_id": OWNERS.get(which, 999)},
                                                   headers=h.headers("t1")))
    assert h.client.patch(url, json={"owner_user_id": None}, headers=h.headers("t1")).status_code == 200


# --- the routing group of a model --------------------------------------------------------------


@pytest.mark.parametrize("mode", ["chat", "routing"])
def test_a_model_joins_a_routing_group_of_the_tenant(h, mode):
    """`mode: routing` skipped the check of the group's tenant with that of its mode."""
    def send(which):
        return h.client.post("/v1/admin/llms", headers=h.headers("t1"), json={
            "name": f"joins-{which}", "model_name": "m", "provider_id": "prov-t1", "mode": mode,
            "routing_group_id": which if which == NOBODYS else f"route-{which}"})

    before = _count(h, LLModel)
    for which in ("t2", NOBODYS):
        r = send(which)
        assert r.status_code in (400, 404, 422) and "not found" in r.text, r.text
    assert _count(h, LLModel) == before
