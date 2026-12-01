# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Admin list answers carry everything their handler builds.

A response model strips every member it does not declare, silently, and a
nested model that requires members the handler does not build turns the
whole answer into a 500. Each test calls the real route (SQLite, and
Postgres when BRUTOR_PG_TESTS=1) and compares the served answer with the
dict the code builds for it (`to_dict()` / `to_response()`).
"""

from __future__ import annotations

import pytest

from app.api.v1.endpoints.admin.agent_skills import create_agent_skills_admin_router
from app.api.v1.endpoints.admin.mcp_servers import create_mcp_server_router
from app.api.v1.endpoints.admin.resource_groups import create_resource_groups_router
from app.core.logging_system import BrutorLogger
from app.database.models.agent_skill import AgentSkill
from app.database.models.llm_model import LLModel
from app.database.models.llm_provider import LlmProvider
from app.database.models.mcp_server import MCPServer
from app.database.models.resource_group import resource_group_server_configs
from app.database.models.server_config import ServerConfig
from app.services.mcp.server.mcp_server_manager import MCPServerManager
from app.services.usage_limit_enforcer import UsageLimitEnforcer
from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database

GROUPS = "/v1/admin/resource-groups"
SKILLS = "/v1/admin/agent-skills"
MCPS = "/v1/admin/mcp-servers"


@pytest.fixture(scope="module")
def database_url():
    yield from throwaway_pg_database("answers_kept")


@pytest.fixture(scope="module")
def h(database_url):
    log = BrutorLogger("answers-kept")
    harness = build_admin_harness(
        [
            create_resource_groups_router(UsageLimitEnforcer(logger=log), log),
            create_agent_skills_admin_router(logger=log),
            create_mcp_server_router(MCPServerManager(log), log),
        ],
        logger_name="answers-kept",
        database_url=database_url,
    )
    yield harness
    harness.close()


def _missing(built: dict, served: dict) -> list:
    return sorted(k for k in built if k not in served)


# ---------------------------------------------------------------------------
# GET /v1/admin/resource-groups?include_resources=true
# ---------------------------------------------------------------------------


def test_the_group_list_with_its_resources_names_each_and_where_it_comes_from(h):
    def group(name, **over):
        r = h.client.post(GROUPS, json={"name": name, "description": name, **over}, headers=h.headers())
        assert r.status_code in (200, 201), r.text
        return r.json()["id"]

    parent = group("res-parent")
    child = group("res-child", parent_group_id=parent)

    def fill(s):
        s.add(LlmProvider(id="prov-res", tenant_id="t1", key="openai", display_name="OpenAI"))
        s.flush()
        s.add(LLModel(id="llm-res", tenant_id="t1", name="gpt-res", provider_id="prov-res",
                      model_name="gpt-4o-mini", enabled=True))
        s.add(MCPServer(id="srv-res", tenant_id="t1", name="srv-res", base_url="http://srv-res.test", enabled=True))
        s.flush()
        s.add(ServerConfig(id="cfg-res", tenant_id="t1", mcp_server_id="srv-res", name="cfg-res",
                           display_name="Config Res", enabled=True))
        s.flush()
        s.execute(resource_group_server_configs.insert().values(
            id="bind-res", resource_group_id=parent, server_config_id="cfg-res"))

    h.seed(fill)
    r = h.client.post(f"{GROUPS}/{child}/llm-models", json={"llm_model_id": "llm-res"}, headers=h.headers())
    assert r.status_code in (200, 201), r.text

    r = h.client.get(GROUPS, params={"include_resources": "true"}, headers=h.headers())
    assert r.status_code == 200, r.text
    by_id = {g["id"]: g for g in r.json()["groups"]}
    assert by_id[parent]["server_configs"] == [
        {"id": "cfg-res", "name": "cfg-res", "display_name": "Config Res", "is_inherited": False}]
    assert by_id[child]["server_configs"] == [
        {"id": "cfg-res", "name": "cfg-res", "display_name": "Config Res", "is_inherited": True}]
    assert by_id[child]["llm_models"] == [{"id": "llm-res", "name": "gpt-res", "is_inherited": False}]
    assert by_id[parent]["llm_models"] == []


# ---------------------------------------------------------------------------
# GET /v1/admin/agent-skills
# ---------------------------------------------------------------------------


def test_the_skill_list_serves_every_member_of_the_skill(h):
    r = h.client.post(SKILLS, headers=h.headers(), json={
        "name": "kept-skill", "description": "A skill", "skill_md_content": "# Kept\n\nSteps.\n"})
    assert r.status_code == 201, r.text
    sid = r.json()["skill"]["id"]
    r = h.client.post(f"{SKILLS}/{sid}/resources", headers=h.headers(),
                      json={"filename": "references/note.md", "content": "note"})
    assert r.status_code == 201, r.text
    h.seed(lambda s: setattr(s.get(AgentSkill, sid), "workflow_definition", {"status": "draft", "nodes": []}))

    s = h.Factory()
    try:
        built = s.get(AgentSkill, sid).to_dict(include_content=True)
    finally:
        s.close()

    listed = h.client.get(f"{SKILLS}?include_content=true", headers=h.headers())
    assert listed.status_code == 200, listed.text
    skill = listed.json()["skills"][sid]
    assert _missing(built, skill) == []
    assert skill["resource_filenames"] == ["references/note.md"]
    assert skill["script_filenames"] == [] and skill["asset_filenames"] == []
    assert skill["has_workflow"] is True and skill["workflow_status"] == "draft"

    detail = h.client.get(f"{SKILLS}/{sid}", headers=h.headers())
    assert detail.status_code == 200, detail.text
    assert _missing(built, detail.json()["skill"]) == []


# ---------------------------------------------------------------------------
# GET /v1/admin/mcp-servers
# ---------------------------------------------------------------------------


def test_the_server_list_and_detail_serve_the_mcp_apps_flag_as_stored(h):
    ids = {}
    for name, apps in (("apps-on", True), ("apps-off", False)):
        r = h.client.post(f"{MCPS}?discover_capabilities=false", headers=h.headers(), json={
            "name": name, "description": "A toolbox", "base_url": f"http://{name}.internal:3000",
            "mcp_endpoint_path": "/mcp", "auth_type": "none", "timeout": 30, "mcp_apps_enabled": apps})
        assert r.status_code in (200, 201), r.text
        body = r.json()
        ids[name] = body.get("server", body)["id"]

    s = h.Factory()
    try:
        assert s.get(MCPServer, ids["apps-off"]).mcp_apps_enabled is False
    finally:
        s.close()

    servers = h.client.get(MCPS, headers=h.headers()).json()["servers"]
    assert servers[ids["apps-on"]]["mcp_apps_enabled"] is True
    assert servers[ids["apps-off"]]["mcp_apps_enabled"] is False
    detail = h.client.get(f"{MCPS}/{ids['apps-off']}", headers=h.headers())
    assert detail.status_code == 200, detail.text
    assert detail.json()["server"]["mcp_apps_enabled"] is False
