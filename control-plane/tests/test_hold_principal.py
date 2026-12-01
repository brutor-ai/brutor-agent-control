# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
An abort that holds its run's principal, and a person restoring it.

* The principal held is the run's first caller's (its opening, else its
  first step), named as the gateway names it; a caller without one (a
  platform service) cannot be held, and the abort is then refused whole.
* Every replica hears of a hold and of a restoration three ways: the hold
  channel's notification (after the abort's own), the tenant's hold epoch
  in Redis (moved after the commit), the sweeper. The epoch failing to move
  never undoes the change; the response says so.
* A restoration is a person's act, recorded with who and when, refused when
  there is nothing to restore, audited.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

import pytest

from app.api.v1.endpoints.admin.run_interventions import ABORT_CHANNEL, create_run_interventions_router
from app.core.admin_user.permissions import Permission
from app.core.logging_system import BrutorLogger
from app.database.models.admin import TenantAdminAuditLog
from app.database.models.proxy_log import ProxyLog
from app.database.models.resource_group import GroupType, ResourceGroup
from app.database.models.run_intervention import RunIntervention
from app.services import principal_hold
from tests.admin_endpoint_harness import build_admin_harness


class FakeRedis:
    def __init__(self, fail=False):
        self.values, self.fail = {}, fail

    async def incr(self, key):
        if self.fail:
            raise ConnectionError("redis is down")
        self.values[key] = self.values.get(key, 0) + 1
        return self.values[key]


@pytest.fixture()
def h():
    harness = build_admin_harness([create_run_interventions_router(BrutorLogger("t"))])
    harness.notified = []
    with harness.engine.connect() as c:
        c.connection.driver_connection.create_function(
            "pg_notify", 2, lambda chan, payload: harness.notified.append((chan, payload)))
    harness.redis = FakeRedis()
    harness.app.state.redis = harness.redis
    t0 = datetime.now(timezone.utc) - timedelta(minutes=5)

    def seed(s):
        s.add(ResourceGroup(id="sys-a", tenant_id="t1", name="sys-a", hierarchy_level=0, inherit_resources=True,
                            is_active=True, is_system=False, group_type=GroupType.AI_SYSTEM, system_kind="agent",
                            lifecycle_stage="active"))
        s.flush()

        def row(root, at, **kw):
            s.add(ProxyLog(id=str(uuid.uuid4()), tenant_id="t1", timestamp=at, root_task_id=root,
                           proxy_type=kw.pop("proxy_type", "mcp"), http_method="POST", endpoint="/x",
                           http_status_code=200, success=True, end_user_session_id="s",
                           resource_group_id="sys-a", **kw))

        # Opened with POST /v1/runs by agent a1; a delegate a2 acts later.
        row("R-open", t0, proxy_type="run", proxy_subtype="run_open", actor_agent_id="a1",
            credential_kind="workload_token", credential_ref="token:idp:spiffe://a1")
        row("R-open", t0 + timedelta(seconds=3), actor_agent_id="a2", credential_kind="workload_token",
            credential_ref="token:idp:spiffe://a2")
        row("R-key", t0, credential_kind="api_key", credential_ref="api_key:k1")
        row("R-platform", t0, actor_agent_id="a9", credential_kind="platform_service", credential_ref="api_key:kp")

    harness.seed(seed)
    yield harness
    harness.close()


def _abort(h, root, **body):
    return h.client.post(f"/v1/admin/ai-systems/runs/{root}/abort", json={"reason": "runaway", **body},
                         headers=h.headers("t1"))


def _restore(h, root, headers=None):
    return h.client.post(f"/v1/admin/ai-systems/runs/{root}/restore-principal", headers=headers or h.headers("t1"))


def _audit(h, action):
    s = h.Factory()
    try:
        return [r.details for r in s.query(TenantAdminAuditLog).filter(TenantAdminAuditLog.action == action).all()]
    finally:
        s.close()


EPOCH = principal_hold.epoch_key("t1")


class TestHolding:
    def test_the_hold_names_the_runs_first_principal(self, h):
        r = _abort(h, "R-open", hold_principal=True)
        assert r.status_code == 201, r.text
        i = r.json()["intervention"]
        assert i["hold_principal"] is True and i["held_principal_ref"] == "agent:a1"
        assert i["principal_restored_at"] is None and i["principal_restored_by"] is None
        chans = [c for c, _ in h.notified]
        assert chans == [ABORT_CHANNEL, principal_hold.HOLD_CHANNEL]
        assert h.notified[1][1] == "t1\tagent:a1"
        assert h.redis.values == {EPOCH: 1}
        [details] = _audit(h, "run_abort_requested")
        assert details["hold_principal"] is True and details["principal_ref"] == "agent:a1"
        got = h.client.get("/v1/admin/ai-systems/runs/R-open/intervention", headers=h.headers("t1")).json()
        assert got["intervention"]["held_principal_ref"] == "agent:a1"

    def test_an_abort_without_the_hold_holds_nobody(self, h):
        i = _abort(h, "R-key").json()["intervention"]
        assert i["hold_principal"] is False and i["held_principal_ref"] is None
        assert [c for c, _ in h.notified] == [ABORT_CHANNEL] and h.redis.values == {}

    def test_a_caller_without_a_principal_cannot_be_held_and_nothing_is_stopped(self, h):
        r = _abort(h, "R-platform", hold_principal=True)
        assert r.status_code == 422
        assert r.json()["detail"] == {"code": "hold_principal_unavailable",
                                      "message": "This run's caller has no principal that can be held"}
        s = h.Factory()
        try:
            assert s.query(RunIntervention).count() == 0
        finally:
            s.close()
        assert h.notified == []

    def test_a_second_abort_adds_the_hold(self, h):
        _abort(h, "R-key")
        r = _abort(h, "R-key", hold_principal=True)
        assert r.json()["already_requested"] is True
        assert r.json()["intervention"]["held_principal_ref"] == "api_key:k1"
        assert len(_audit(h, "run_principal_held")) == 1 and h.redis.values == {EPOCH: 1}
        again = _abort(h, "R-key", hold_principal=True)
        assert again.json()["already_requested"] is True and len(_audit(h, "run_principal_held")) == 1

    def test_the_epoch_not_moving_is_reported_and_the_hold_stands(self, h):
        h.app.state.redis = FakeRedis(fail=True)
        r = _abort(h, "R-open", hold_principal=True)
        assert r.status_code == 201 and r.json()["intervention"]["hold_principal"] is True
        s = h.Factory()
        try:
            assert principal_hold.is_held(s, "t1", "agent:a1")
        finally:
            s.close()


class TestRestoring:
    def test_a_person_restores_it_once(self, h):
        _abort(h, "R-open", hold_principal=True)
        h.notified.clear()
        r = _restore(h, "R-open")
        assert r.status_code == 200, r.text
        i = r.json()["intervention"]
        assert i["principal_restored_at"] and i["principal_restored_by"] == "admin_t1"
        assert h.notified == [(principal_hold.HOLD_CHANNEL, "t1\tagent:a1")]
        assert h.redis.values == {EPOCH: 2}
        [details] = _audit(h, "run_principal_restored")
        assert details["principal_ref"] == "agent:a1"
        s = h.Factory()
        try:
            assert not principal_hold.is_held(s, "t1", "agent:a1")
        finally:
            s.close()
        twice = _restore(h, "R-open")
        assert twice.status_code == 409 and twice.json()["detail"]["code"] == "principal_already_restored"

    def test_nothing_held_is_nothing_to_restore(self, h):
        _abort(h, "R-key")
        r = _restore(h, "R-key")
        assert r.status_code == 409 and r.json()["detail"]["code"] == "principal_not_held"
        assert _restore(h, "R-nothing").status_code == 404

    def test_restoring_takes_the_abort_permission(self, h):
        _abort(h, "R-open", hold_principal=True)
        reader = h.limited_headers("t1", [Permission.RESOURCE_GROUP_READ])
        assert _restore(h, "R-open", headers=reader).status_code == 403
        assert _restore(h, "R-open", headers=h.headers("t2")).status_code == 404


def test_the_hold_vocabulary_is_the_one_the_gateway_reads():
    assert principal_hold.HOLD_CHANNEL == "brutor_principal_hold"
    assert principal_hold.epoch_key("t-1") == "brutor:principal_hold:epoch:t-1"
    assert principal_hold.notify_payload("t-1", "agent:a1") == "t-1\tagent:a1"
