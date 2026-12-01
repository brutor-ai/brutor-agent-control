# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Trusted fact sources: MCP servers (with per-tool overrides), skills and A2A
agent cards.

* Every source is untrusted until an operator says otherwise.
* Setting or clearing trust needs the source's update permission **and**
  `run_policy:manage`; the refusal (403) names the one missing. A request
  that leaves trust as it is needs neither.
* Every change is one audit record `fact_source_trust_changed` naming the
  source kind, the source, the tool when there is one, and the values before
  and after; the core is told (`run_policy`) after the commit.
* An MCP server's overrides are replaced whole (`PUT .../tool-fact-trust`),
  at most 256, each exact tool once; each changed tool is audited.
* A skill's trust is one flag across its versions: changed on one, it is
  changed on all, and a new version keeps it.
* Every response that describes the source carries its trust.
"""

from __future__ import annotations

import pytest

from app.api.v1.endpoints.admin.agent_cards import create_agent_cards_router
from app.api.v1.endpoints.admin.agent_skills import create_agent_skills_admin_router
from app.api.v1.endpoints.admin.mcp_servers import create_mcp_server_router
from app.core.admin_user.permissions import Permission
from app.core.logging_system import BrutorLogger
from app.database.models.admin import TenantAdminAuditLog
from app.database.models.agent_skill import AgentSkill
from app.database.models.mcp_server import MCPServer
from app.database.models.mcp_server_tool_fact_trust import MCPServerToolFactTrust
from app.database.models.tenant import Tenant
from app.services.mcp.server.mcp_server_manager import MCPServerManager
from tests.admin_endpoint_harness import build_admin_harness

SERVERS = "/v1/admin/mcp-servers"
CARD = {"name": "fraud-screener", "description": "Screens applications", "version": "1.0.0",
        "supportedInterfaces": [{"url": "https://fraud.example/a2a", "protocolBinding": "JSONRPC",
                                 "protocolVersion": "1.0"}],
        "capabilities": {}, "defaultInputModes": ["text/plain"], "defaultOutputModes": ["text/plain"],
        "skills": [{"id": "screen", "name": "screen", "description": "Screen an application", "tags": ["fraud"]}]}


@pytest.fixture()
def h():
    log = BrutorLogger("test-trusted-fact-source")
    harness = build_admin_harness(
        [create_mcp_server_router(MCPServerManager(log), log), create_agent_skills_admin_router(logger=log),
         create_agent_cards_router(log)],
        logger_name="test-trusted-fact-source",
    )

    def a2a_on(s):
        for tid in ("t1", "t2"):
            tenant = s.get(Tenant, tid)
            tenant.features = {**(tenant.features or {}), "a2a": True}

    harness.seed(a2a_on)
    yield harness
    harness.close()


@pytest.fixture()
def published(monkeypatch):
    sent = []

    async def record(_redis, resource_type, tenant_id, resource_id, action="update"):
        sent.append((resource_type, tenant_id, resource_id, action))
        return True

    monkeypatch.setattr("app.services.cache_invalidation.publish_invalidation", record)
    return sent


def _trust_records(h):
    s = h.Factory()
    try:
        return [r for r in s.query(TenantAdminAuditLog).all() if r.action == "fact_source_trust_changed"]
    finally:
        s.close()


def _details(record):
    import json

    details = record.details
    return json.loads(details) if isinstance(details, str) else details


def _values(record):
    d = _details(record)
    return (d["before"] or {}).get("trusted"), (d["after"] or {}).get("trusted")


def _server(h, headers=None, **over):
    body = {"name": "brutor-demo-credit-bureau", "base_url": "http://bureau.internal:3000",
            "mcp_endpoint_path": "/mcp", "auth_type": "none", **over}
    r = h.client.post(f"{SERVERS}?discover_capabilities=false", json=body, headers=headers or h.headers())
    return r


def _server_id(response):
    data = response.json()
    return (data.get("server") or data)["id"]


SERVER_WRITE = [Permission.MCP_SERVER_READ, Permission.MCP_SERVER_CREATE, Permission.MCP_SERVER_UPDATE]


class TestMCPServer:
    def test_a_new_server_is_untrusted(self, h):
        r = _server(h)
        assert r.status_code in (200, 201), r.text
        sid = _server_id(r)
        got = h.client.get(f"{SERVERS}/{sid}", headers=h.headers()).json()["server"]
        assert got["trusted_fact_source"] is False and got["tool_fact_trust"] == []

    def test_trusting_at_create_needs_run_policy_manage(self, h, published):
        without = h.limited_headers("t1", SERVER_WRITE)
        r = _server(h, headers=without, trusted_fact_source=True)
        assert r.status_code == 403 and r.json()["detail"]["permission"] == "run_policy:manage"
        s = h.Factory()
        assert s.query(MCPServer).count() == 0
        s.close()
        with_both = h.limited_headers("t1", SERVER_WRITE + [Permission.RUN_POLICY_MANAGE])
        r = _server(h, headers=with_both, trusted_fact_source=True)
        assert r.status_code in (200, 201), r.text
        (record,) = _trust_records(h)
        assert _details(record)["source_kind"] == "mcp" and _values(record) == (False, True)
        assert ("run_policy", "t1", "*", "update") in published

    def test_changing_trust_needs_both_permissions_and_is_audited(self, h, published):
        sid = _server_id(_server(h))
        update_only = h.limited_headers("t1", SERVER_WRITE)
        r = h.client.patch(f"{SERVERS}/{sid}", json={"trusted_fact_source": True}, headers=update_only)
        assert r.status_code == 403 and r.json()["detail"]["permission"] == "run_policy:manage"
        manage_only = h.limited_headers("t1", [Permission.MCP_SERVER_READ, Permission.RUN_POLICY_MANAGE])
        assert h.client.patch(f"{SERVERS}/{sid}", json={"trusted_fact_source": True},
                              headers=manage_only).status_code == 403
        assert _trust_records(h) == []
        ok = h.client.patch(f"{SERVERS}/{sid}", json={"trusted_fact_source": True}, headers=h.headers())
        assert ok.status_code == 200, ok.text and ok.json()["server"]["trusted_fact_source"] is True
        (record,) = _trust_records(h)
        assert (_details(record)["source_id"], *_values(record)) == (sid, False, True)
        assert ("run_policy", "t1", "*", "update") in published
        # The same value again is no change: no permission asked, nothing recorded.
        same = h.client.patch(f"{SERVERS}/{sid}", json={"trusted_fact_source": True, "description": "x"},
                              headers=update_only)
        assert same.status_code == 200, same.text
        assert len(_trust_records(h)) == 1

    def test_tool_overrides_replace_whole(self, h, published):
        sid = _server_id(_server(h, trusted_fact_source=True))
        put = h.client.put(f"{SERVERS}/{sid}/tool-fact-trust", headers=h.headers(), json={"overrides": [
            {"tool_name": "bureau_get_report", "trusted": False},
            {"tool_name": "bureau_verify_identity", "trusted": True},
        ]})
        assert put.status_code == 200, put.text
        assert put.json()["applies_within_seconds"] == 30
        got = h.client.get(f"{SERVERS}/{sid}/tool-fact-trust", headers=h.headers()).json()
        assert got == {"mcp_server_id": sid, "trusted_fact_source": True, "applies_within_seconds": None,
                       "overrides": [{"tool_name": "bureau_get_report", "trusted": False},
                                     {"tool_name": "bureau_verify_identity", "trusted": True}]}
        detail = h.client.get(f"{SERVERS}/{sid}", headers=h.headers()).json()["server"]
        assert detail["tool_fact_trust"] == got["overrides"]
        tools = sorted((_details(r)["tool"], _values(r)[1]) for r in _trust_records(h)
                       if _details(r)["source_kind"] == "mcp_tool")
        assert tools == [("bureau_get_report", False), ("bureau_verify_identity", True)]
        # Replacing with one override removes the other and records only the change.
        h.client.put(f"{SERVERS}/{sid}/tool-fact-trust", headers=h.headers(),
                     json={"overrides": [{"tool_name": "bureau_get_report", "trusted": False}]})
        last = [r for r in _trust_records(h) if _details(r).get("tool") == "bureau_verify_identity"][-1]
        assert _values(last) == (True, None)
        s = h.Factory()
        assert [r.tool_name for r in s.query(MCPServerToolFactTrust).all()] == ["bureau_get_report"]
        s.close()

    def test_overrides_are_bounded_and_exact(self, h):
        sid = _server_id(_server(h))
        many = [{"tool_name": f"tool_{i}", "trusted": True} for i in range(257)]
        r = h.client.put(f"{SERVERS}/{sid}/tool-fact-trust", headers=h.headers(), json={"overrides": many})
        assert r.status_code == 422 and r.json()["detail"]["code"] == "tool_fact_trust_limit"
        assert h.client.put(f"{SERVERS}/{sid}/tool-fact-trust", headers=h.headers(),
                            json={"overrides": many[:256]}).status_code == 200
        dup = [{"tool_name": "a", "trusted": True}, {"tool_name": "a", "trusted": False}]
        r = h.client.put(f"{SERVERS}/{sid}/tool-fact-trust", headers=h.headers(), json={"overrides": dup})
        assert r.status_code == 422 and r.json()["detail"]["code"] == "tool_fact_trust_invalid"
        glob = [{"tool_name": "bureau_*", "trusted": True}]
        assert h.client.put(f"{SERVERS}/{sid}/tool-fact-trust", headers=h.headers(),
                            json={"overrides": glob}).status_code == 422

    def test_overrides_need_both_permissions_and_read_needs_server_read(self, h):
        sid = _server_id(_server(h))
        body = {"overrides": [{"tool_name": "x", "trusted": True}]}
        update_only = h.limited_headers("t1", SERVER_WRITE)
        r = h.client.put(f"{SERVERS}/{sid}/tool-fact-trust", headers=update_only, json=body)
        assert r.status_code == 403 and r.json()["detail"]["permission"] == "run_policy:manage"
        reader = h.limited_headers("t1", [Permission.MCP_SERVER_READ])
        assert h.client.get(f"{SERVERS}/{sid}/tool-fact-trust", headers=reader).status_code == 200
        assert h.client.get(f"{SERVERS}/{sid}/tool-fact-trust", headers=h.headers("t2")).status_code == 404

    def test_overrides_go_with_their_server(self, h):
        sid = _server_id(_server(h))
        h.client.put(f"{SERVERS}/{sid}/tool-fact-trust", headers=h.headers(),
                     json={"overrides": [{"tool_name": "x", "trusted": True}]})
        assert h.client.delete(f"{SERVERS}/{sid}", headers=h.headers()).status_code in (200, 204)
        s = h.Factory()
        assert s.query(MCPServerToolFactTrust).count() == 0
        s.close()


SKILL_WRITE = [Permission.AGENT_SKILL_READ, Permission.AGENT_SKILL_CREATE, Permission.AGENT_SKILL_UPDATE]


def _skill(h, version="1.0.0", headers=None, **over):
    body = {"name": "credit-score", "description": "Scores an applicant", "version": version,
            "skill_md_content": "# Credit score\n\nScore the applicant.", **over}
    r = h.client.post("/v1/admin/agent-skills", json=body, headers=headers or h.headers())
    return r


def _skill_body(r):
    data = r.json()
    return data.get("skill", data)


class TestSkill:
    def test_a_new_skill_is_untrusted(self, h):
        r = _skill(h)
        assert r.status_code in (200, 201), r.text
        assert _skill_body(r)["trusted_fact_source"] is False

    def test_trust_is_one_flag_across_versions(self, h, published):
        first = _skill_body(_skill(h))
        second = _skill_body(_skill(h, version="2.0.0"))
        r = h.client.patch(f"/v1/admin/agent-skills/{first['id']}", json={"trusted_fact_source": True},
                           headers=h.headers())
        assert r.status_code == 200, r.text and _skill_body(r)["trusted_fact_source"] is True
        s = h.Factory()
        assert {row.version: row.trusted_fact_source for row in s.query(AgentSkill).all()} == {
            "1.0.0": True, "2.0.0": True}
        s.close()
        third = _skill_body(_skill(h, version="3.0.0"))
        assert third["trusted_fact_source"] is True
        (record,) = _trust_records(h)
        assert (_details(record)["source_kind"], _details(record)["source_id"]) == ("skill", "credit-score")
        assert ("run_policy", "t1", "*", "update") in published
        got = h.client.get(f"/v1/admin/agent-skills/{second['id']}", headers=h.headers()).json()
        assert _skill_body_dict(got)["trusted_fact_source"] is True

    def test_trust_needs_both_permissions(self, h):
        update_only = h.limited_headers("t1", SKILL_WRITE)
        r = _skill(h, headers=update_only, trusted_fact_source=True)
        assert r.status_code == 403 and r.json()["detail"]["permission"] == "run_policy:manage"
        sid = _skill_body(_skill(h))["id"]
        r = h.client.patch(f"/v1/admin/agent-skills/{sid}", json={"trusted_fact_source": True}, headers=update_only)
        assert r.status_code == 403
        assert _trust_records(h) == []

    def test_a_published_skill_can_change_trust(self, h):
        sid = _skill_body(_skill(h))["id"]
        h.seed(lambda s: setattr(s.get(AgentSkill, sid), "status", "published"))
        r = h.client.patch(f"/v1/admin/agent-skills/{sid}", json={"trusted_fact_source": True}, headers=h.headers())
        assert r.status_code == 200, r.text


def _skill_body_dict(data):
    return data.get("skill", data)


CARD_WRITE = [Permission.A2A_CARD_READ, Permission.A2A_CARD_CREATE, Permission.A2A_CARD_UPDATE]


class TestAgentCard:
    def test_a_new_card_is_untrusted_and_trust_is_shown(self, h):
        r = h.client.post("/v1/admin/agent-cards", json={"name": "fraud-screener", "card_json": CARD},
                          headers=h.headers())
        assert r.status_code == 201, r.text
        assert r.json()["trusted_fact_source"] is False
        listing = h.client.get("/v1/admin/agent-cards", headers=h.headers()).json()
        assert listing["cards"][0]["trusted_fact_source"] is False

    def test_trust_needs_both_permissions_and_is_audited(self, h, published):
        update_only = h.limited_headers("t1", CARD_WRITE)
        r = h.client.post("/v1/admin/agent-cards", headers=update_only,
                          json={"name": "fraud-screener", "card_json": CARD, "trusted_fact_source": True})
        assert r.status_code == 403 and r.json()["detail"]["permission"] == "run_policy:manage"
        cid = h.client.post("/v1/admin/agent-cards", json={"name": "fraud-screener", "card_json": CARD},
                            headers=h.headers()).json()["id"]
        r = h.client.patch(f"/v1/admin/agent-cards/{cid}", json={"trusted_fact_source": True}, headers=update_only)
        assert r.status_code == 403
        ok = h.client.patch(f"/v1/admin/agent-cards/{cid}", json={"trusted_fact_source": True}, headers=h.headers())
        assert ok.status_code == 200, ok.text and ok.json()["trusted_fact_source"] is True
        (record,) = _trust_records(h)
        assert (_details(record)["source_kind"], _details(record)["source_id"]) == ("a2a", cid)
        assert ("run_policy", "t1", "*", "update") in published
        off = h.client.patch(f"/v1/admin/agent-cards/{cid}", json={"trusted_fact_source": False}, headers=h.headers())
        assert off.json()["trusted_fact_source"] is False and len(_trust_records(h)) == 2
