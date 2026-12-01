# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Deleting an agent identity (`app/api/v1/endpoints/admin/agent_identity_deletion.py`).

The identity becomes a tombstone that keeps every reference verifiable:

* its row stays, `deleted`, disabled and revoked, with who deleted it and
  when; the gateways are told at once (`agent_identity` `delete`);
* its observed releases, approval history and runs still name it, by id;
* its grants and memberships are removed, and the audit entry keeps them;
* its keys are revoked, not deleted;
* its name and workload subject are free for a new identity;
* a run in flight or a pending hold of it refuses the delete
  (`409 agent_identity_in_use`), naming them;
* a tombstone cannot be changed (`409 agent_identity_deleted`) and is listed
  only when asked;
* the route needs `agent_identity:delete`, which `agent_identity:write`
  does not give.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from app.api.v1.endpoints.admin import agent_identities as agent_routes
from app.api.v1.endpoints.admin.agent_identities import create_agent_identities_router
from app.core.admin_user.permissions import Permission
from app.core.logging_system import BrutorLogger
from app.database.models.admin import TenantAdminAuditLog
from app.database.models.agent_identity import AgentGrant, AgentIdentity, ResourceGroupAgentMember
from app.database.models.agent_identity_approval_history import AgentIdentityApprovalHistory
from app.database.models.agent_implementation_release import AgentImplementationRelease
from app.database.models.ai_system_run import AISystemRun
from app.database.models.api_key import APIKey
from app.database.models.idp_server import IdPServer
from app.database.models.proxy_log import ProxyLog
from app.database.models.resource_group import GroupType, ResourceGroup
from app.database.models.tool_approval_request import ToolApprovalRequest
from tests.admin_endpoint_harness import build_admin_harness

BASE = "/v1/admin/agent-identities"


_CLOCK: dict = {}


@pytest.fixture(autouse=True)
def _clock():
    """The test's own clock reading, taken when it starts (never at import)."""
    _CLOCK["now"] = datetime.now(timezone.utc)
    yield
    _CLOCK.clear()


def now() -> datetime:
    return _CLOCK["now"]


@pytest.fixture()
def published(monkeypatch):
    sent = []

    async def _record(_request, kind, tenant_id, resource_id, action="update"):
        sent.append((kind, tenant_id, resource_id, action))

    monkeypatch.setattr(agent_routes, "invalidate_proxy_cache", _record)
    from app.api.v1.endpoints.admin import agent_identity_deletion

    monkeypatch.setattr(agent_identity_deletion, "invalidate_proxy_cache", _record)
    return sent


@pytest.fixture()
def h():
    harness = build_admin_harness(
        [create_agent_identities_router(BrutorLogger("agent-deletion"))],
        logger_name="agent-deletion",
    )

    def fn(s):
        s.add(ResourceGroup(id="rg-loans", tenant_id="t1", name="loans", group_type=GroupType.AI_SYSTEM))
        s.add(IdPServer(id="idp-spire", tenant_id="t1", name="SPIRE", issuer="https://spire.test", protocol="oidc", type="manual"))
        s.flush()
        s.add(AgentIdentity(id="agent-a", tenant_id="t1", name="billing-bot", idp_server_id="idp-spire",
                            idp_subject="spiffe://example.org/billing"))
        s.flush()
        s.add(AgentGrant(id="grant-a", tenant_id="t1", agent_id="agent-a", action_type="llm_call", target="*",
                         effect="allow"))
        s.add(ResourceGroupAgentMember(tenant_id="t1", agent_id="agent-a", group_id="rg-loans"))
        s.add(APIKey(id="key-a", tenant_id="t1", key_hash="hash-a", key_prefix="brk_test", name="key-a",
                     scope="global", agent_id="agent-a", group_id="rg-loans"))
        s.add(AgentImplementationRelease(id="rel-a", tenant_id="t1", agent_id="agent-a", name="billing",
                                         version="1.0.0", trust="declared", first_seen_at=now(), last_seen_at=now()))
        s.add(AgentIdentityApprovalHistory(id="aah-a", tenant_id="t1", agent_id="agent-a", approved_versions=["1.*"],
                                           valid_from=now() - timedelta(days=3), changed_by="admin", source="declaration"))

    harness.seed(fn)
    yield harness
    harness.close()


def _row(h, model, **filters):
    s = h.Factory()
    try:
        return s.query(model).filter_by(**filters).one_or_none()
    finally:
        s.close()


def _count(h, model, **filters):
    s = h.Factory()
    try:
        return s.query(model).filter_by(**filters).count()
    finally:
        s.close()


def test_delete_leaves_a_tombstone_that_keeps_every_reference(h, published):
    r = h.client.delete(f"{BASE}/agent-a", headers=h.headers())
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["agent"]["status"] == "deleted"
    assert body["agent"]["enabled"] is False
    assert body["agent"]["deleted_by"] == "admin_t1"
    assert body["agent"]["deleted_at"] and body["agent"]["revoked_at"]
    assert (body["grants_removed"], body["memberships_removed"], body["api_keys_revoked"]) == (1, 1, ["key-a"])

    tomb = _row(h, AgentIdentity, id="agent-a")
    assert tomb is not None and tomb.status == "deleted" and not tomb.is_active
    # The evidence that references it is untouched.
    assert _count(h, AgentImplementationRelease, agent_id="agent-a") == 1
    assert _count(h, AgentIdentityApprovalHistory, agent_id="agent-a") == 1
    # Configuration goes; the key is revoked, not deleted.
    assert _count(h, AgentGrant, agent_id="agent-a") == 0
    assert _count(h, ResourceGroupAgentMember, agent_id="agent-a") == 0
    key = _row(h, APIKey, id="key-a")
    assert key is not None and key.revoked and not key.enabled and key.agent_id == "agent-a"
    # The gateways are told, and so are the groups whose keys and members changed.
    assert ("agent_identity", "t1", "agent-a", "delete") in published
    assert ("resource_group", "t1", "rg-loans", "update") in published


def test_the_audit_entry_keeps_what_was_removed(h, published):
    assert h.client.delete(f"{BASE}/agent-a", headers=h.headers()).status_code == 200
    s = h.Factory()
    try:
        (entry,) = s.query(TenantAdminAuditLog).filter_by(action="agent_identity_delete").all()
        assert entry.resource_id == "agent-a" and entry.success
        assert [g["id"] for g in entry.details["grants_removed"]] == ["grant-a"]
        assert [m["group_id"] for m in entry.details["memberships_removed"]] == ["rg-loans"]
        assert entry.details["revoked_key_ids"] == ["key-a"]
        assert entry.details["before"]["name"] == entry.details["after"]["name"] == "billing-bot"
        assert entry.details["before"]["status"] != "deleted" and entry.details["after"]["status"] == "deleted"
    finally:
        s.close()


def test_a_tombstone_is_answered_by_id_listed_only_when_asked_and_never_changed(h, published):
    assert h.client.delete(f"{BASE}/agent-a", headers=h.headers()).status_code == 200
    got = h.client.get(f"{BASE}/agent-a", headers=h.headers())
    assert got.status_code == 200 and got.json()["status"] == "deleted"
    assert h.client.get(BASE, headers=h.headers()).json()["agents"] == []
    listed = h.client.get(BASE, params={"include_deleted": "true"}, headers=h.headers()).json()["agents"]
    assert [a["id"] for a in listed] == ["agent-a"]

    for method, path, body in (
        ("patch", f"{BASE}/agent-a", {"description": "again"}),
        ("post", f"{BASE}/agent-a/revoke", None),
        ("post", f"{BASE}/agent-a/grants", {"action_type": "llm_call", "target": "*", "effect": "allow"}),
        ("post", f"{BASE}/agent-a/memberships", {"group_id": "rg-loans"}),
        ("delete", f"{BASE}/agent-a", None),
    ):
        r = getattr(h.client, method)(path, headers=h.headers(), **({"json": body} if body is not None else {}))
        assert r.status_code == 409, (method, path, r.text)
        assert r.json()["detail"]["code"] == "agent_identity_deleted", r.text


def test_the_name_and_the_subject_are_free_again(h, published):
    assert h.client.delete(f"{BASE}/agent-a", headers=h.headers()).status_code == 200
    r = h.client.post(
        BASE,
        json={"name": "billing-bot", "idp_server_id": "idp-spire", "idp_subject": "spiffe://example.org/billing"},
        headers=h.headers(),
    )
    assert r.status_code == 201, r.text
    assert r.json()["id"] != "agent-a"
    # And a live identity still holds its name.
    again = h.client.post(BASE, json={"name": "billing-bot"}, headers=h.headers())
    assert again.status_code == 409


def test_a_run_in_flight_refuses_the_delete_and_is_named(h, published):
    def fn(s):
        s.add(ProxyLog(id="plog-1", tenant_id="t1", proxy_type="llm", timestamp=now() - timedelta(minutes=2),
                       root_task_id="task-live", actor_agent_id="agent-a", endpoint="/v1/proxy/llm", success=True, end_user_session_id="sess", http_method="POST"))
        s.add(ProxyLog(id="plog-2", tenant_id="t1", proxy_type="llm", timestamp=now() - timedelta(minutes=5),
                       root_task_id="task-done", actor_agent_id="agent-a", endpoint="/v1/proxy/llm", success=True, end_user_session_id="sess", http_method="POST"))
        s.add(ProxyLog(id="plog-3", tenant_id="t1", proxy_type="llm", timestamp=now() - timedelta(hours=3),
                       root_task_id="task-old", actor_agent_id="agent-a", endpoint="/v1/proxy/llm", success=True, end_user_session_id="sess", http_method="POST"))

    h.seed(fn)
    h.seed(lambda s: s.add(AISystemRun(id="run-done", tenant_id="t1", root_task_id="task-done", ai_system_id="rg-loans",
                                       started_at=now() - timedelta(minutes=10), ended_at=now() - timedelta(minutes=1),
                                       terminal_state="completed", finalized_by="terminal")))
    r = h.client.delete(f"{BASE}/agent-a", headers=h.headers())
    assert r.status_code == 409, r.text
    detail = r.json()["detail"]
    assert detail["code"] == "agent_identity_in_use"
    assert detail["open_runs"] == ["task-live"]
    assert detail["pending_approvals"] == []
    assert "Revoke it first" in detail["message"]
    # Nothing changed.
    assert _row(h, AgentIdentity, id="agent-a").status == "active"
    assert _count(h, AgentGrant, agent_id="agent-a") == 1


def test_a_pending_hold_of_the_identity_or_of_its_key_refuses_the_delete(h, published):
    def hold(hold_id, **who):
        return ToolApprovalRequest(
            originating_delegation_depth=0,
            id=hold_id, tenant_id="t1", capability_type="tool", capability_name="send_payment",
            requester_group_id="rg-loans", status="pending", timeout_seconds=3600, expires_at=now() + timedelta(hours=1), **who,
        )

    h.seed(lambda s: s.add_all([
        hold("hold-agent", requester_type="agent", requester_display="agent-a"),
        hold("hold-key", requester_type="api_key", requester_api_key_id="key-a"),
        hold("hold-other", requester_type="agent", requester_display="agent-zzz"),
    ]))
    r = h.client.delete(f"{BASE}/agent-a", headers=h.headers())
    assert r.status_code == 409, r.text
    assert r.json()["detail"]["pending_approvals"] == ["hold-agent", "hold-key"]


def test_a_lapsed_hold_does_not_refuse_it(h, published):
    h.seed(lambda s: s.add(ToolApprovalRequest(
        originating_delegation_depth=0,
        id="hold-lapsed", tenant_id="t1", capability_type="tool", capability_name="x", requester_group_id="rg-loans",
        status="pending", timeout_seconds=60, expires_at=now() - timedelta(minutes=1), requester_type="agent", requester_display="agent-a",
    )))
    assert h.client.delete(f"{BASE}/agent-a", headers=h.headers()).status_code == 200


def test_it_needs_the_delete_permission_which_write_does_not_give(h, published):
    writer = h.limited_headers("t1", [Permission.AGENT_IDENTITY_READ, Permission.AGENT_IDENTITY_WRITE])
    assert h.client.delete(f"{BASE}/agent-a", headers=writer).status_code == 403
    deleter = h.limited_headers("t1", [Permission.AGENT_IDENTITY_DELETE])
    assert h.client.delete(f"{BASE}/agent-a", headers=deleter).status_code == 200


def test_another_tenant_cannot_see_or_delete_it(h, published):
    r = h.client.delete(f"{BASE}/agent-a", headers=h.headers("t2"))
    assert r.status_code == 404
    assert r.json()["detail"]["code"] == "agent_identity_not_found"
    assert _row(h, AgentIdentity, id="agent-a").status == "active"


def test_a_deleted_identity_does_not_count_against_the_quota(h, published):
    from app.database.models.tenant import Tenant

    h.seed(lambda s: s.query(Tenant).filter_by(id="t1").update({"max_agent_identities": 1}))
    assert h.client.post(BASE, json={"name": "second"}, headers=h.headers()).status_code == 429
    assert h.client.delete(f"{BASE}/agent-a", headers=h.headers()).status_code == 200
    assert h.client.post(BASE, json={"name": "second"}, headers=h.headers()).status_code == 201


def test_a_tombstone_does_not_hold_its_issuer_in_use(h, published):
    from app.api.v1.endpoints.admin.idp_servers import _what_uses

    s = h.Factory()
    try:
        assert _what_uses(s, "t1", "idp-spire") == {"agent_identities": [{"id": "agent-a", "name": "billing-bot"}]}
    finally:
        s.close()
    assert h.client.delete(f"{BASE}/agent-a", headers=h.headers()).status_code == 200
    s = h.Factory()
    try:
        assert _what_uses(s, "t1", "idp-spire") == {}
    finally:
        s.close()
