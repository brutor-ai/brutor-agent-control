# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Typed answers and offset pagination of the approvals, resource-group and
service-account lists, and of the API-key actions of a group.

Each operation is called through the real route with rows that fill every
optional member. `assert_every_answer_kept` proves the response model drops
nothing the handler returned; `assert_answer_declared` proves every served
member is in the operation's schema. Each list proves the pagination
contract: `limit`/`offset` honoured, `total` over every match, pages of a set
with ties in the sort key concatenating to the whole set, `limit` above the
maximum and a negative `offset` refused, and the declared
`x-brutor-pagination`.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import BaseModel

from app.api.v1.endpoints.admin import tool_approvals
from app.api.v1.endpoints.admin.resource_groups import create_resource_groups_router
from app.api.v1.endpoints.admin.service_accounts import create_service_account_router
from app.core.logging_system import BrutorLogger
from app.database.models.llm_model import LLModel
from app.database.models.llm_provider import LlmProvider
from app.database.models.mcp_server import MCPServer
from app.database.models.resource_group import resource_group_server_configs
from app.database.models.server_config import ServerConfig
from app.database.models.tool_approval_request import ToolApprovalRequest
from app.services.usage_limit_enforcer import UsageLimitEnforcer
from tests.admin_endpoint_harness import build_admin_harness
from tests.response_fidelity import (
    assert_answer_declared,
    assert_every_answer_kept,
    assert_no_member_lost,
    served_answers,
)

APPROVALS = "/v1/admin/approvals"
GROUPS = "/v1/admin/resource-groups"
ACCOUNTS = "/v1/admin/service-accounts"


@pytest.fixture()
def h():
    log = BrutorLogger("typed-answers-d1")
    harness = build_admin_harness(
        [
            tool_approvals.create_tool_approvals_admin_router(log),
            create_resource_groups_router(UsageLimitEnforcer(logger=log), log),
            create_service_account_router(),
        ],
        logger_name="typed-answers-d1",
    )
    yield harness
    harness.close()


def _declared(h, path, method="get"):
    return h.app.openapi()["paths"][path][method]["x-brutor-pagination"]


def _query_param(h, path, name):
    parameters = h.app.openapi()["paths"][path]["get"]["parameters"]
    return next(p for p in parameters if p["name"] == name)


def _walk(h, path, items, limit, headers=None, **params):
    """Every page of a list, concatenated; asserts the page envelope."""
    seen, offset, total = [], 0, None
    while True:
        r = h.client.get(path, params={"limit": limit, "offset": offset, **params}, headers=headers or h.headers())
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["limit"] == limit and body["offset"] == offset
        total = body["total"] if total is None else total
        assert body["total"] == total
        assert len(body[items]) <= limit
        seen.extend(body[items])
        offset += limit
        if offset >= body["total"]:
            return seen, total


def _refuses_bad_paging(h, path, limit_max):
    assert h.client.get(path, params={"limit": limit_max + 1}, headers=h.headers()).status_code == 422
    assert h.client.get(path, params={"limit": 0}, headers=h.headers()).status_code == 422
    assert h.client.get(path, params={"offset": -1}, headers=h.headers()).status_code == 422
    assert h.client.get(path, params={"limit": limit_max}, headers=h.headers()).status_code == 200


# --------------------------------------------------------------------------
# GET /v1/admin/approvals
# --------------------------------------------------------------------------


def _hold(hold_id, tenant="t1", created_at=None, **over):
    now = datetime.now(timezone.utc)
    row = dict(
        id=hold_id,
        tenant_id=tenant,
        server_name="apps",
        capability_type="tool",
        capability_name="send_payment",
        requester_type="agent",
        requester_display="payments agent",
        requester_group_id="g1",
        status="pending",
        token_used="N",
        timeout_seconds=300,
        expires_at=now + timedelta(minutes=5),
        created_at=created_at or now,
        originating_trace_root_id="root-1",
        originating_trace_root_kind="agent_run",
        originating_parent_task_id="task-1",
        originating_delegation_depth=0,
    )
    row.update(over)
    return ToolApprovalRequest(**row)


def test_approvals_answer_keeps_and_declares_every_member(h):
    h.seed(lambda s: s.add(_hold("hold-1")))
    headers = h.headers()
    with served_answers() as rec:
        r = h.client.get(APPROVALS, headers=headers)
    assert r.status_code == 200, r.text
    assert_every_answer_kept(rec)
    assert_answer_declared(h.app, "GET", APPROVALS, r.json())
    item = r.json()["items"][0]
    assert item["originating_trace_root_id"] == "root-1" and item["requester_display"] == "payments agent"
    assert r.json()["status_filter"] == "pending"
    assert "page" not in r.json() and "page_size" not in r.json()


def test_approvals_pages_with_ties_in_the_sort_key_cover_the_set_once(h):
    tie = datetime.now(timezone.utc)
    h.seed(lambda s: [s.add(_hold(f"hold-{i:02d}", created_at=tie)) for i in range(11)])
    h.seed(lambda s: s.add(_hold("hold-other", tenant="t2")))
    seen, total = _walk(h, APPROVALS, "items", 4)
    ids = [i["id"] for i in seen]
    assert total == 11 and len(ids) == 11 and len(set(ids)) == 11
    assert "hold-other" not in ids


def test_approvals_total_counts_the_filtered_set_not_the_page(h):
    h.seed(lambda s: [s.add(_hold(f"p{i}")) for i in range(3)])
    h.seed(lambda s: [s.add(_hold(f"r{i}", status="rejected")) for i in range(2)])
    body = h.client.get(APPROVALS, params={"limit": 1, "status_filter": "rejected"}, headers=h.headers()).json()
    assert (body["total"], body["limit"], body["offset"], len(body["items"])) == (2, 1, 0, 1)


def test_approvals_declares_its_pagination_and_refuses_bad_paging(h):
    assert _declared(h, APPROVALS) == {"style": "offset", "limit_max": 200, "items": "items"}
    assert _query_param(h, APPROVALS, "limit")["schema"]["maximum"] == 200
    assert {p["name"] for p in h.app.openapi()["paths"][APPROVALS]["get"]["parameters"]}.isdisjoint(
        {"page", "page_size"}
    )
    _refuses_bad_paging(h, APPROVALS, 200)


# --------------------------------------------------------------------------
# GET /v1/admin/resource-groups
# --------------------------------------------------------------------------


def _create(h, name, tenant="t1", **over):
    r = h.client.post(GROUPS, json={"name": name, "description": f"{name} group", **over}, headers=h.headers(tenant))
    assert r.status_code in (200, 201), r.text
    return r.json()


def _seed_group_resources(h, gid):
    def fn(s):
        s.add(LlmProvider(id="prov-t1", tenant_id="t1", key="openai", display_name="OpenAI"))
        s.flush()
        s.add(LLModel(id="llm-t1-a", tenant_id="t1", name="gpt-test", provider_id="prov-t1",
                      model_name="gpt-4o-mini", enabled=True))
        s.add(MCPServer(id="srv-a", tenant_id="t1", name="srv-a", base_url="http://srv-a.test", enabled=True,
                        capabilities={"tools": [{"name": "t"}]}))
        s.flush()
        s.add(ServerConfig(id="cfg-a", tenant_id="t1", mcp_server_id="srv-a", name="cfg-a",
                           display_name="Config A", enabled=True))
        s.flush()
        s.execute(resource_group_server_configs.insert().values(
            id="bind-a", resource_group_id=gid, server_config_id="cfg-a"))
    h.seed(fn)
    r = h.client.post(f"{GROUPS}/{gid}/llm-models", json={"llm_model_id": "llm-t1-a"}, headers=h.headers())
    assert r.status_code in (200, 201), r.text


def test_resource_groups_answer_with_every_include_flag_keeps_and_declares_every_member(h):
    parent = _create(h, "parent")
    child = _create(h, "child", parent_group_id=parent["id"])
    _seed_group_resources(h, child["id"])
    flags = {"include_stats": True, "include_resources": True, "include_hierarchy": True, "include_limits": True}
    headers = h.headers()
    with served_answers() as rec:
        r = h.client.get(GROUPS, params=flags, headers=headers)
    assert r.status_code == 200, r.text
    assert_every_answer_kept(rec)
    assert_answer_declared(h.app, "GET", GROUPS, r.json())
    by_name = {g["name"]: g for g in r.json()["groups"]}
    c = by_name["child"]
    assert c["stats"]["server_config_count"] == 1 and c["stats"]["llm_model_count"] == 1
    assert c["server_configs"][0]["id"] == "cfg-a" and c["llm_models"][0]["id"] == "llm-t1-a"
    assert c["parent_group_name"] == "parent" and c["ancestors"][0]["id"] == parent["id"]
    assert by_name["parent"]["children"][0]["id"] == child["id"]
    assert "llm_global_limits" in c


def test_resource_groups_pages_cover_the_set_once_with_ties_in_the_sort_key(h):
    for i in range(7):  # one hierarchy level: ties in the first sort key
        _create(h, f"group-{i}")
    _create(h, "other-tenant", tenant="t2")
    seen, total = _walk(h, GROUPS, "groups", 3)
    ids = [g["id"] for g in seen]
    assert len(ids) == len(set(ids)) == total
    assert "other-tenant" not in {g["name"] for g in seen}
    whole = h.client.get(GROUPS, params={"limit": 100}, headers=h.headers()).json()["groups"]
    assert ids == [g["id"] for g in whole]


def test_resource_groups_total_counts_every_match(h):
    for i in range(5):
        _create(h, f"team-{i}")
    body = h.client.get(GROUPS, params={"q": "team-", "limit": 2, "offset": 4}, headers=h.headers()).json()
    assert (body["total"], body["limit"], body["offset"], len(body["groups"])) == (5, 2, 4, 1)


def test_resource_groups_declare_their_pagination_and_refuse_bad_paging(h):
    assert _declared(h, GROUPS) == {"style": "offset", "limit_max": 100, "items": "groups"}
    names = {p["name"] for p in h.app.openapi()["paths"][GROUPS]["get"]["parameters"]}
    assert {"limit", "offset"} <= names and names.isdisjoint({"page", "page_size"})
    _refuses_bad_paging(h, GROUPS, 100)


# --------------------------------------------------------------------------
# GET /v1/admin/resource-groups/{group_id}/api-keys and the key actions
# --------------------------------------------------------------------------


def _key(h, gid, name, **over):
    r = h.client.post(f"{GROUPS}/{gid}/api-keys", json={"name": name, **over}, headers=h.headers())
    assert r.status_code in (200, 201), r.text
    return r.json()


def test_group_api_keys_answer_keeps_and_declares_every_member(h):
    gid = _create(h, "keys")["id"]
    created = _key(h, gid, "ci key", description="for CI", allowed_cidrs=["10.0.0.0/8"])
    path = f"{GROUPS}/{gid}/api-keys"
    headers = h.headers()
    with served_answers() as rec:
        r = h.client.get(path, headers=headers)
    assert r.status_code == 200, r.text
    assert_every_answer_kept(rec)
    assert_answer_declared(h.app, "GET", f"{GROUPS}/{{group_id}}/api-keys", r.json())
    body = r.json()
    assert body["total"] == 1 and body["keys"][0]["id"] == created["id"] and body["keys"][0]["allowed_cidrs"]


def test_group_api_keys_pages_cover_the_set_once(h):
    gid = _create(h, "keys")["id"]
    for i in range(7):
        _key(h, gid, f"key-{i}")
    path = f"{GROUPS}/{gid}/api-keys"
    seen, total = _walk(h, path, "keys", 3)
    ids = [k["id"] for k in seen]
    assert total == 7 and len(ids) == len(set(ids)) == 7


def test_group_api_keys_total_excludes_revoked_and_other_tenants(h):
    gid = _create(h, "keys")["id"]
    keys = [_key(h, gid, f"key-{i}") for i in range(3)]
    assert h.client.post(f"{GROUPS}/api-keys/{keys[0]['id']}/revoke", headers=h.headers()).status_code == 200
    body = h.client.get(f"{GROUPS}/{gid}/api-keys", params={"limit": 1}, headers=h.headers()).json()
    assert body["total"] == 2 and len(body["keys"]) == 1
    assert h.client.get(f"{GROUPS}/{gid}/api-keys", headers=h.headers("t2")).status_code == 404


def test_group_api_keys_declare_their_pagination_and_refuse_bad_paging(h):
    gid = _create(h, "keys")["id"]
    assert _declared(h, f"{GROUPS}/{{group_id}}/api-keys") == {"style": "offset", "limit_max": 500, "items": "keys"}
    _refuses_bad_paging(h, f"{GROUPS}/{gid}/api-keys", 500)


@pytest.mark.parametrize("action,message", [
    ("disable", "API key disabled successfully"),
    ("enable", "API key enabled successfully"),
    ("revoke", "API key revoked successfully"),
])
def test_key_actions_answer_a_declared_message(h, action, message):
    gid = _create(h, "keys")["id"]
    kid = _key(h, gid, "ci key")["id"]
    if action == "enable":
        assert h.client.post(f"{GROUPS}/api-keys/{kid}/disable", headers=h.headers()).status_code == 200
    path = f"{GROUPS}/api-keys/{{key_id}}/{action}"
    headers = h.headers()
    with served_answers() as rec:
        r = h.client.post(f"{GROUPS}/api-keys/{kid}/{action}", headers=headers)
    assert r.status_code == 200, r.text
    assert r.json() == {"message": message, "key_id": kid}
    assert_every_answer_kept(rec)
    assert_answer_declared(h.app, "POST", path, r.json())
    schema = h.app.openapi()["paths"][path]["post"]["responses"]["200"]["content"]["application/json"]["schema"]
    assert schema == {"$ref": "#/components/schemas/APIKeyActionResponse"}


def test_key_actions_keep_their_errors(h):
    gid = _create(h, "keys")["id"]
    kid = _key(h, gid, "ci key")["id"]
    assert h.client.post(f"{GROUPS}/api-keys/{kid}/disable", headers=h.headers("t2")).status_code == 404
    assert h.client.post(f"{GROUPS}/api-keys/{kid}/revoke", headers=h.headers()).status_code == 200
    assert h.client.post(f"{GROUPS}/api-keys/{kid}/revoke", headers=h.headers()).status_code == 400
    assert h.client.post(f"{GROUPS}/api-keys/{kid}/enable", headers=h.headers()).status_code == 400


# --------------------------------------------------------------------------
# GET /v1/admin/service-accounts
# --------------------------------------------------------------------------


def _account(h, name, tenant="t1"):
    r = h.client.post(ACCOUNTS, headers=h.headers(tenant),
                      json={"name": name, "description": "automation", "permissions": ["admin:user:read"]})
    assert r.status_code == 201, r.text
    return r.json()


def test_service_accounts_answer_keeps_and_declares_every_member(h):
    account = _account(h, "ci-bot")
    issued = h.client.post(f"{ACCOUNTS}/{account['id']}/tokens", json={"name": "deploy"}, headers=h.headers())
    assert issued.status_code == 201, issued.text
    headers = h.headers()
    with served_answers() as rec:
        r = h.client.get(ACCOUNTS, headers=headers)
    assert r.status_code == 200, r.text
    assert_every_answer_kept(rec)
    assert_answer_declared(h.app, "GET", ACCOUNTS, r.json())
    body = r.json()
    assert body["not_grantable"] and body["total"] == 1 and body["service_accounts"][0]["description"] == "automation"


def test_service_accounts_pages_cover_the_set_once_and_stay_in_the_tenant(h):
    for i in range(7):
        _account(h, f"bot-{i}")
    _account(h, "foreign", tenant="t2")
    seen, total = _walk(h, ACCOUNTS, "service_accounts", 3)
    names = [a["name"] for a in seen]
    assert total == 7 and names == sorted(names) and len(set(names)) == 7 and "foreign" not in names


def test_service_accounts_declare_their_pagination_and_refuse_bad_paging(h):
    assert _declared(h, ACCOUNTS) == {"style": "offset", "limit_max": 500, "items": "service_accounts"}
    _refuses_bad_paging(h, ACCOUNTS, 500)
    body = h.client.get(ACCOUNTS, params={"limit": 1}, headers=h.headers()).json()
    assert body["not_grantable"]


# --------------------------------------------------------------------------
# The plant: the fidelity check fails on an incomplete model
# --------------------------------------------------------------------------


def test_the_fidelity_check_fails_on_a_model_that_drops_a_member():
    class Incomplete(BaseModel):
        kept: str

    app = FastAPI()

    @app.get("/plant", response_model=Incomplete)
    def plant():
        return {"kept": "a", "dropped": "b"}

    with served_answers() as rec:
        assert TestClient(app).get("/plant").json() == {"kept": "a"}
    with pytest.raises(AssertionError, match="dropped"):
        assert_every_answer_kept(rec)
    with pytest.raises(AssertionError, match="dropped"):
        assert_no_member_lost({"kept": "a", "dropped": "b"}, {"kept": "a"})
    with pytest.raises(AssertionError, match="dropped"):
        assert_answer_declared(app, "GET", "/plant", {"kept": "a", "dropped": "b"})
