# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Semantic policy and system alert changes are in the administrator's audit
trail: one record per change, with the target's state before and after it
(`app.services.admin_audit`). Incident windows, which need Postgres, are in
`test_incident_window_changes_audited_pg.py`.
"""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from app.api.v1.endpoints.admin.semantic_policies import create_semantic_policies_router
from app.api.v1.endpoints.admin.system_alerts import create_system_alerts_router
from app.core.logging_system import BrutorLogger
from app.database.models.admin import TenantAdminAuditLog
from app.database.models.system_alert import SystemAlert
from tests.admin_endpoint_harness import build_admin_harness

POLICIES = "/v1/admin/semantic-policies"
ALERTS = "/v1/admin/system-alerts"


@pytest.fixture()
def h():
    log = BrutorLogger("t")
    harness = build_admin_harness([create_semantic_policies_router(log), create_system_alerts_router(log)])
    yield harness
    harness.close()


def _trail(h, action):
    s = h.Factory()
    try:
        return [
            {"resource_id": r.resource_id, "resource_type": r.resource_type, "tenant_id": r.tenant_id,
             "success": r.success, "details": r.details}
            for r in s.query(TenantAdminAuditLog).filter(TenantAdminAuditLog.action == action)
            .order_by(TenantAdminAuditLog.timestamp).all()
        ]
    finally:
        s.close()


def _one(h, action):
    rows = _trail(h, action)
    assert len(rows) == 1, (action, rows)
    return rows[0]


def test_a_semantic_policy_is_audited_through_create_update_and_delete(h):
    r = h.client.post(POLICIES, json={"name": "no-pii", "constraint_text": "never reveal PII"},
                      headers=h.headers("t1"))
    assert r.status_code == 201, r.text
    pid = r.json()["id"]
    created = _one(h, "semantic_policy_create")
    assert (created["resource_type"], created["resource_id"], created["tenant_id"]) == ("semantic_policy", pid, "t1")
    assert created["details"]["before"] is None
    assert created["details"]["after"]["constraint_text"] == "never reveal PII"
    assert created["details"]["outcome"] == "succeeded" and created["details"]["request_id"]

    assert h.client.patch(f"{POLICIES}/{pid}", json={"mode": "enforce"}, headers=h.headers("t1")).status_code == 200
    updated = _one(h, "semantic_policy_update")
    assert updated["details"]["changes"]["mode"] == {"before": "shadow", "after": "enforce"}

    assert h.client.delete(f"{POLICIES}/{pid}", headers=h.headers("t1")).status_code == 204
    deleted = _one(h, "semantic_policy_delete")
    assert deleted["details"]["before"]["name"] == "no-pii" and deleted["details"]["after"] is None


def test_a_refused_semantic_policy_change_is_not_recorded_as_done(h):
    body = {"name": "dup", "constraint_text": "x"}
    assert h.client.post(POLICIES, json=body, headers=h.headers("t1")).status_code == 201
    assert h.client.post(POLICIES, json=body, headers=h.headers("t1")).status_code == 409
    assert len(_trail(h, "semantic_policy_create")) == 1


def _alert(h, alert_id="sysalert-1", tenant="t1"):
    now = datetime.now(timezone.utc)
    h.seed(lambda s: s.add(SystemAlert(
        id=alert_id, tenant_id=tenant, severity="high", category="downstream_provider", source="core",
        title="Provider down", message="upstream 503", status="active", first_seen_at=now,
        last_seen_at=now, occurrence_count=1, dedup_key=f"k-{alert_id}",
    )))
    return alert_id


def test_acknowledging_and_resolving_an_alert_is_audited(h):
    aid = _alert(h)
    assert h.client.post(f"{ALERTS}/{aid}/acknowledge", headers=h.headers("t1")).status_code == 200
    ack = _one(h, "system_alert_acknowledge")
    assert (ack["resource_type"], ack["resource_id"]) == ("system_alert", aid)
    assert ack["details"]["changes"]["status"] == {"before": "active", "after": "acknowledged"}

    # Acknowledged already: nothing changes, nothing is recorded.
    assert h.client.post(f"{ALERTS}/{aid}/acknowledge", headers=h.headers("t1")).status_code == 200
    assert len(_trail(h, "system_alert_acknowledge")) == 1

    r = h.client.post(f"{ALERTS}/{aid}/resolve", json={"resolution_note": "provider back"}, headers=h.headers("t1"))
    assert r.status_code == 200, r.text
    resolved = _one(h, "system_alert_resolve")
    assert resolved["details"]["changes"]["status"] == {"before": "acknowledged", "after": "resolved"}
    assert resolved["details"]["after"]["resolution_note"] == "provider back"


def test_another_tenants_alert_is_not_touched_or_recorded(h):
    aid = _alert(h, "sysalert-t2", tenant="t2")
    assert h.client.post(f"{ALERTS}/{aid}/acknowledge", headers=h.headers("t1")).status_code == 404
    assert _trail(h, "system_alert_acknowledge") == []


def test_a_create_or_a_resolve_with_a_field_it_does_not_know_is_refused(h):
    r = h.client.post(POLICIES, json={"name": "p", "constraint_text": "x", "fail_open": True}, headers=h.headers("t1"))
    assert r.status_code == 422 and "fail_open" in r.text
    aid = _alert(h, "sysalert-extra")
    r = h.client.post(f"{ALERTS}/{aid}/resolve", json={"note": "typo of resolution_note"}, headers=h.headers("t1"))
    assert r.status_code == 422 and "note" in r.text
    assert _trail(h, "semantic_policy_create") == [] and _trail(h, "system_alert_resolve") == []
