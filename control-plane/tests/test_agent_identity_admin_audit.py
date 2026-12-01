# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Every change to an agent identity, a grant or a membership is in the
administrator's audit trail.

One row per change, in the trail of the administrator who made it: the
action, the tenant, the target, the request it came in on, the outcome, and
the target's state before and after the change with the fields that changed.
A change that is refused or rolled back leaves no record that it succeeded.
"""

from __future__ import annotations

import pytest

from app.api.v1.endpoints.admin.agent_identities import create_agent_identities_router
from app.core.logging_system import BrutorLogger
from app.database.models.admin import TenantAdmin, TenantAdminAuditLog
from tests.admin_endpoint_harness import build_admin_harness

BASE = "/v1/admin/agent-identities"


@pytest.fixture()
def h():
    harness = build_admin_harness([create_agent_identities_router(BrutorLogger("t"))])
    yield harness
    harness.close()


def _trail(h, action=None):
    s = h.Factory()
    try:
        q = s.query(TenantAdminAuditLog).filter(TenantAdminAuditLog.resource_type.isnot(None))
        if action:
            q = q.filter(TenantAdminAuditLog.action == action)
        return [
            {c.name: getattr(r, c.name) for c in TenantAdminAuditLog.__table__.columns}
            for r in q.order_by(TenantAdminAuditLog.timestamp).all()
        ]
    finally:
        s.close()


def _admin_id(h, tid="t1"):
    s = h.Factory()
    try:
        return s.query(TenantAdmin).filter(TenantAdmin.username == f"admin_{tid}").one().id
    finally:
        s.close()


def _one(h, action):
    rows = _trail(h, action)
    assert len(rows) == 1, (action, rows)
    return rows[0]


def _agent(h, name="billing-bot", **extra):
    r = h.client.post(BASE, json={"name": name, **extra}, headers=h.headers("t1"))
    assert r.status_code == 201, r.text
    return r.json()


def test_creating_an_identity_is_recorded_with_its_state(h):
    r = h.client.post(
        BASE, json={"name": "billing-bot", "default_deny": True},
        headers={**h.headers("t1"), "X-Request-ID": "req-create-1"},
    )
    assert r.status_code == 201, r.text
    row = _one(h, "agent_identity_create")
    assert row["tenant_id"] == "t1"
    assert row["admin_id"] == _admin_id(h)
    assert row["resource_type"] == "agent_identity"
    assert row["resource_id"] == r.json()["id"]
    assert row["success"] is True
    assert row["request_method"] == "POST"
    assert row["request_path"] == BASE
    d = row["details"]
    assert d["request_id"] == "req-create-1"
    assert d["outcome"] == "succeeded"
    assert d["before"] is None
    assert d["after"]["name"] == "billing-bot"
    assert d["after"]["default_deny"] is True
    assert d["changes"]["name"] == {"before": None, "after": "billing-bot"}


def test_updating_an_identity_records_what_changed(h):
    aid = _agent(h)["id"]
    r = h.client.patch(f"{BASE}/{aid}", json={"description": "pays invoices", "enforcement_mode": "dry_run"},
                       headers=h.headers("t1"))
    assert r.status_code == 200, r.text
    d = _one(h, "agent_identity_update")["details"]
    assert d["before"]["description"] is None
    assert d["after"]["description"] == "pays invoices"
    assert d["changes"]["description"] == {"before": None, "after": "pays invoices"}
    assert d["changes"]["enforcement_mode"]["after"] == "dry_run"
    # Only what changed is listed as a change.
    assert "name" not in d["changes"]
    # A request without an id of its own is given one.
    assert d["request_id"]


def test_revoking_an_identity_is_recorded(h):
    aid = _agent(h)["id"]
    assert h.client.post(f"{BASE}/{aid}/revoke", headers=h.headers("t1")).status_code == 200
    row = _one(h, "agent_identity_revoke")
    assert row["resource_id"] == aid
    assert row["details"]["changes"]["status"] == {"before": "active", "after": "suspended"}
    assert row["details"]["changes"]["enabled"] == {"before": True, "after": False}


def test_adding_and_deleting_a_grant_is_recorded(h):
    aid = _agent(h)["id"]
    r = h.client.post(f"{BASE}/{aid}/grants", json={"action_type": "mcp_tool", "target": "srv/shell.*", "effect": "deny"},
                      headers=h.headers("t1"))
    assert r.status_code == 201, r.text
    gid = r.json()["id"]
    created = _one(h, "agent_grant_create")
    assert created["resource_type"] == "agent_grant" and created["resource_id"] == gid
    assert created["details"]["after"]["target"] == "srv/shell.*"
    assert created["details"]["after"]["agent_id"] == aid

    assert h.client.delete(f"{BASE}/{aid}/grants/{gid}", headers=h.headers("t1")).status_code == 204
    deleted = _one(h, "agent_grant_delete")
    assert deleted["resource_id"] == gid
    assert deleted["details"]["before"]["effect"] == "deny"
    assert deleted["details"]["after"] is None


def test_adding_and_removing_a_membership_is_recorded(h):
    aid = _agent(h)["id"]
    r = h.client.post(f"{BASE}/{aid}/memberships", json={"group_id": "group-default-t1"}, headers=h.headers("t1"))
    assert r.status_code == 201, r.text
    mid = r.json()["id"]
    created = _one(h, "agent_membership_create")
    assert created["resource_type"] == "agent_membership" and created["resource_id"] == str(mid)
    assert created["details"]["after"]["group_id"] == "group-default-t1"

    # Adding it again changes nothing, and nothing is recorded.
    again = h.client.post(f"{BASE}/{aid}/memberships", json={"group_id": "group-default-t1"}, headers=h.headers("t1"))
    assert again.status_code == 201
    assert len(_trail(h, "agent_membership_create")) == 1

    assert h.client.delete(f"{BASE}/{aid}/memberships/{mid}", headers=h.headers("t1")).status_code == 204
    removed = _one(h, "agent_membership_delete")
    assert removed["details"]["before"]["group_id"] == "group-default-t1"


def test_a_refused_change_leaves_no_record_that_it_succeeded(h):
    _agent(h)
    # The same name again: 409, nothing written.
    assert h.client.post(BASE, json={"name": "billing-bot"}, headers=h.headers("t1")).status_code == 409
    assert len(_trail(h, "agent_identity_create")) == 1
    # An unknown identity: 404, nothing written.
    assert h.client.patch(f"{BASE}/agent-nope", json={"description": "x"}, headers=h.headers("t1")).status_code == 404
    assert _trail(h, "agent_identity_update") == []


def test_the_change_is_in_the_acting_tenants_trail_only(h):
    _agent(h)
    rows = _trail(h, "agent_identity_create")
    assert [r["tenant_id"] for r in rows] == ["t1"]
