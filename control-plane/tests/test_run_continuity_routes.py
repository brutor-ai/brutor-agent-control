# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
`GET`/`PUT /v1/admin/ai-systems/{ai_system_id}/run-continuity`.

What an operator reads is what the gateway enforces: the declared value,
the effective one with where it comes from (a declared `optional` never
relaxes the production default), the actions it protects and what one
principal is bounded by. A write is a full replace, audited, refused with
the values accepted, and makes the active contract drift (the closure
carries the value). An id that is not an AI System of the caller's tenant is
not found, a plain group's included.
"""

from __future__ import annotations

import pytest

from app.api.v1.endpoints.admin.ai_system_contracts import create_ai_system_contracts_router
from app.core.admin_user.permissions import Permission
from app.core.logging_system import BrutorLogger
from app.database.models.admin import TenantAdminAuditLog
from app.database.models.ai_system_data_scope import AISystemDataScope
from app.database.models.resource_group import GroupType, ResourceGroup
from tests.admin_endpoint_harness import build_admin_harness

BASE = "/v1/admin/ai-systems"


def _group(sid, *, kind=GroupType.AI_SYSTEM, stage="active", parent=None, tenant="t1", **kw):
    return ResourceGroup(
        id=sid, tenant_id=tenant, name=sid, description=sid, hierarchy_level=0 if parent is None else 1,
        parent_group_id=parent, inherit_resources=True, is_active=True, is_system=False, group_type=kind,
        system_kind="agent" if kind == GroupType.AI_SYSTEM else None, owner="team", intended_use="x",
        lifecycle_stage=stage if kind == GroupType.AI_SYSTEM else None, **kw,
    )


@pytest.fixture()
def h():
    harness = build_admin_harness([create_ai_system_contracts_router(BrutorLogger("t"))])

    def seed(s):
        s.add(_group("sys-a"))
        s.add(_group("sys-dev", stage="proposed"))
        s.add(_group("rg-plain", kind=GroupType.CUSTOM))
        s.add(_group("sys-t2", tenant="t2"))
        s.flush()
        s.add(AISystemDataScope(
            id="ds-a", tenant_id="t1", ai_system_id="sys-a", mode="enforce",
            keys=[{"key": "customer", "source": "declared"}],
            rules=[{"tool": "mcp-loans/get_credit_report", "argument": "customer_id", "key": "customer"},
                   {"tool": "model:lookup", "argument": "id", "key": "customer"}],
        ))

    harness.seed(seed)
    yield harness
    harness.close()


def _audit(h, action):
    s = h.Factory()
    try:
        return [r.details for r in s.query(TenantAdminAuditLog).filter(TenantAdminAuditLog.action == action).all()]
    finally:
        s.close()


def test_the_production_default_applies_over_a_declared_optional(h):
    r = h.client.get(f"{BASE}/sys-a/run-continuity", headers=h.headers("t1"))
    assert r.status_code == 200, r.text
    body = r.json()
    assert body == {
        "ai_system_id": "sys-a",
        "run_continuity": "optional",
        "effective": "required_for_protected",
        "effective_source": {"kind": "production_default", "group_id": "sys-a"},
        "protected_actions": [{"action": "mcp-loans/get_credit_report", "source": "data_scope"}],
        "principal_ceilings": {
            "max_new_runs_per_window": {"value": 200, "source": "default"},
            "new_runs_window_seconds": {"value": 3600, "source": "default"},
            "max_open_runs_per_principal": {"value": 50, "source": "default"},
        },
        "config_drifted": body["config_drifted"],
    }


def test_a_system_in_development_asks_for_no_continuity_and_is_still_bounded(h):
    body = h.client.get(f"{BASE}/sys-dev/run-continuity", headers=h.headers("t1")).json()
    assert (body["effective"], body["effective_source"]) == ("optional", None)
    # The principal ceilings are always on, whatever the run continuity.
    assert body["principal_ceilings"] == {
        "max_new_runs_per_window": {"value": 200, "source": "default"},
        "new_runs_window_seconds": {"value": 3600, "source": "default"},
        "max_open_runs_per_principal": {"value": 50, "source": "default"},
    }


def test_a_declared_value_is_stored_audited_and_answered(h):
    r = h.client.put(f"{BASE}/sys-dev/run-continuity", json={"run_continuity": "required"}, headers=h.headers("t1"))
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["run_continuity"] == "required" and body["effective"] == "required"
    assert body["effective_source"] == {"kind": "setting", "group_id": "sys-dev"}
    assert body["config_drifted"] is False  # no contract minted yet: nothing to drift from
    [details] = _audit(h, "ai_system_run_continuity_update")
    assert details["before"] == {"run_continuity": "optional"} and details["after"] == {"run_continuity": "required"}
    again = h.client.get(f"{BASE}/sys-dev/run-continuity", headers=h.headers("t1")).json()
    assert again["run_continuity"] == "required"


@pytest.mark.parametrize("value", ["strict", "", "Required", "required "])
def test_another_value_is_refused_with_the_values_accepted(h, value):
    r = h.client.put(f"{BASE}/sys-a/run-continuity", json={"run_continuity": value}, headers=h.headers("t1"))
    assert r.status_code == 422, r.text
    detail = r.json()["detail"]
    assert detail["code"] == "run_continuity_invalid" and detail["message"]
    assert detail["allowed"] == ["optional", "required_for_protected", "required"]
    assert _audit(h, "ai_system_run_continuity_update") == []


@pytest.mark.parametrize("body", [{}, {"run_continuity": None}, {"run_continuity": "required", "extra": 1}])
def test_a_body_that_does_not_validate_is_refused(h, body):
    assert h.client.put(f"{BASE}/sys-a/run-continuity", json=body, headers=h.headers("t1")).status_code == 422


@pytest.mark.parametrize("sid", ["rg-plain", "sys-t2", "nope"])
def test_an_id_that_is_not_an_ai_system_of_the_tenant_is_not_found(h, sid):
    for call in (
        lambda: h.client.get(f"{BASE}/{sid}/run-continuity", headers=h.headers("t1")),
        lambda: h.client.put(f"{BASE}/{sid}/run-continuity", json={"run_continuity": "required"}, headers=h.headers("t1")),
    ):
        r = call()
        assert r.status_code == 404, r.text
        assert r.json()["detail"]["code"] == "ai_system_not_found"
    s = h.Factory()
    try:
        assert all(g.run_continuity == "optional" for g in s.query(ResourceGroup).all())
    finally:
        s.close()


def test_reading_and_writing_take_the_envelopes_permissions(h):
    reader = h.limited_headers("t1", [Permission.RESOURCE_GROUP_READ])
    assert h.client.get(f"{BASE}/sys-a/run-continuity", headers=reader).status_code == 200
    assert h.client.put(f"{BASE}/sys-a/run-continuity", json={"run_continuity": "required"},
                        headers=reader).status_code == 403
    nobody = h.limited_headers("t1", [Permission.ADMIN_AUDIT_READ])
    assert h.client.get(f"{BASE}/sys-a/run-continuity", headers=nobody).status_code == 403


def test_a_declared_envelope_term_wins_over_the_default(h):
    r = h.client.put(f"{BASE}/sys-a/envelope", json={"operating_envelope": {"max_open_runs_per_principal": 500}},
                     headers=h.headers("t1"))
    assert r.status_code == 200, r.text
    assert r.json()["known_terms"]["max_open_runs_per_principal"]["maximum"] == 100000
    ceilings = h.client.get(f"{BASE}/sys-a/run-continuity", headers=h.headers("t1")).json()["principal_ceilings"]
    assert ceilings["max_open_runs_per_principal"] == {"value": 500, "source": "envelope"}
    assert ceilings["max_new_runs_per_window"] == {"value": 200, "source": "default"}
    too_many = h.client.put(f"{BASE}/sys-a/envelope",
                            json={"operating_envelope": {"max_open_runs_per_principal": 100001}}, headers=h.headers("t1"))
    assert too_many.status_code == 422 and "at most 100000" in too_many.text


class _Redis:
    """Records what the control plane publishes to the gateways."""

    def __init__(self):
        self.published = []

    async def publish(self, channel, message):
        import json

        self.published.append((channel, json.loads(message)))
        return 1


def test_a_change_tells_every_gateway_at_once_and_a_refused_one_tells_none(h):
    from app.services.cache_invalidation import INVALIDATION_CHANNEL

    h.app.state.redis = redis = _Redis()
    refused = h.client.put(f"{BASE}/sys-a/run-continuity", json={"run_continuity": "strict"}, headers=h.headers("t1"))
    assert refused.status_code == 422 and redis.published == []
    r = h.client.put(f"{BASE}/sys-a/run-continuity", json={"run_continuity": "required"}, headers=h.headers("t1"))
    assert r.status_code == 200
    # The gateway caches every group's chain: a resource_group message drops
    # the tenant's groups, the descendants that inherit the value included.
    assert redis.published == [(INVALIDATION_CHANNEL, {"type": "resource_group", "action": "update",
                                                      "tenant_id": "t1", "id": "sys-a"})]
    s = h.Factory()
    try:
        assert s.query(ResourceGroup).filter_by(id="sys-a").one().run_continuity == "required"
    finally:
        s.close()


def test_an_envelope_change_tells_every_gateway_too(h):
    h.app.state.redis = redis = _Redis()
    bad = h.client.put(f"{BASE}/sys-a/envelope", json={"operating_envelope": {"max_open_runs_per_principal": 0}},
                       headers=h.headers("t1"))
    assert bad.status_code == 422 and redis.published == []
    ok = h.client.put(f"{BASE}/sys-a/envelope", json={"operating_envelope": {"max_open_runs_per_principal": 5}},
                      headers=h.headers("t1"))
    assert ok.status_code == 200
    assert [m["type"] for _c, m in redis.published] == ["resource_group"]
