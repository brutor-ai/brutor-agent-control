# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Changes to an AI System's governance are in the administrator's audit trail.

One record per change (`app.services.admin_audit`): the action, the target,
its state before and after, the fields that changed. A refused change leaves
no record that it succeeded. One route per module here; that every changing
route files a record is held by `test_admin_route_guards.py`.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from app.api.v1.endpoints.admin.ai_system_composition import create_ai_system_composition_router
from app.api.v1.endpoints.admin.ai_system_contracts import create_ai_system_contracts_router
from app.api.v1.endpoints.admin.ai_system_data_scope import create_ai_system_data_scope_router
from app.api.v1.endpoints.admin.ai_system_drift import create_ai_system_drift_router
from app.api.v1.endpoints.admin.ai_system_evidence import create_ai_system_evidence_router
from app.api.v1.endpoints.admin.ai_system_liveness import create_ai_system_liveness_router
from app.api.v1.endpoints.admin.ai_system_response import create_ai_system_response_router
from app.api.v1.endpoints.admin.ai_system_runs import create_ai_system_runs_router
from app.api.v1.endpoints.admin.assurance_check_reviews import create_assurance_check_reviews_router
from app.core.logging_system import BrutorLogger
from app.database.models.admin import TenantAdminAuditLog
from app.database.models.ai_system_drift import AISystemDriftEvent
from app.database.models.resource_group import GroupType, ResourceGroup
from tests.admin_endpoint_harness import build_admin_harness


@pytest.fixture()
def h():
    log = BrutorLogger("t")
    harness = build_admin_harness([
        create_ai_system_contracts_router(log),
        create_ai_system_composition_router(log),
        create_ai_system_data_scope_router(log),
        create_ai_system_drift_router(log),
        create_ai_system_evidence_router(log),
        create_ai_system_liveness_router(log),
        create_ai_system_response_router(log),
        create_ai_system_runs_router(log),
        create_assurance_check_reviews_router(log),
    ])
    for sid in ("sys-a", "sys-b"):
        harness.seed(lambda s, sid=sid: s.add(ResourceGroup(
            id=sid, tenant_id="t1", name=sid, description=sid, hierarchy_level=0, inherit_resources=True,
            is_active=True, is_system=False, group_type=GroupType.AI_SYSTEM, system_kind="agent",
            owner="team", intended_use="x", lifecycle_stage="active", autonomy_level="autonomous",
        )))
    yield harness
    harness.close()


def _trail(h, action):
    s = h.Factory()
    try:
        return [
            {"resource_type": r.resource_type, "resource_id": r.resource_id, "tenant_id": r.tenant_id,
             "success": r.success, "details": r.details}
            for r in s.query(TenantAdminAuditLog).filter(TenantAdminAuditLog.action == action)
            .order_by(TenantAdminAuditLog.timestamp).all()
        ]
    finally:
        s.close()


def _one(h, action):
    rows = _trail(h, action)
    assert len(rows) == 1, (action, rows)
    row = rows[0]
    assert row["success"] is True and row["tenant_id"] == "t1"
    assert row["details"]["outcome"] == "succeeded" and row["details"]["request_id"]
    return row


def test_the_operating_envelope_change_is_audited_and_a_refused_one_is_not(h):
    r = h.client.put("/v1/admin/ai-systems/sys-a/envelope", json={"operating_envelope": {"max_cost_per_run_usd": 0.15}},
                     headers=h.headers("t1"))
    assert r.status_code == 200, r.text
    row = _one(h, "ai_system_envelope_update")
    assert (row["resource_type"], row["resource_id"]) == ("ai_system", "sys-a")
    assert row["details"]["before"] == {"operating_envelope": None}
    assert row["details"]["after"]["operating_envelope"]["max_cost_per_run_usd"] == 0.15

    bad = h.client.put("/v1/admin/ai-systems/sys-a/envelope", json={"operating_envelope": {"max_error_rate": 1.5}},
                       headers=h.headers("t1"))
    assert bad.status_code == 422
    assert len(_trail(h, "ai_system_envelope_update")) == 1


def test_declaring_a_dependency_is_audited(h):
    r = h.client.post("/v1/admin/ai-systems/sys-a/dependencies",
                      json={"role": "shared_service", "depends_on_system_id": "sys-b"}, headers=h.headers("t1"))
    assert r.status_code == 201, r.text
    row = _one(h, "ai_system_dependency_create")
    assert (row["resource_type"], row["resource_id"]) == ("ai_system_dependency", r.json()["id"])
    assert row["details"]["after"]["depends_on_system_id"] == "sys-b"


def test_setting_the_data_scope_is_audited(h):
    config = {
        "mode": "audit",
        "keys": [{"key": "customer"}],
        "rules": [{"tool": "ms-crm/crm_get_customer", "argument": "customer_id", "key": "customer"}],
    }
    r = h.client.put("/v1/admin/ai-systems/sys-a/data-scope", json=config, headers=h.headers("t1"))
    assert r.status_code == 200, r.text
    row = _one(h, "ai_system_data_scope_update")
    assert row["resource_type"] == "ai_system_data_scope"
    assert row["details"]["before"] is None and row["details"]["after"]["mode"] == "audit"


def test_acknowledging_a_drift_finding_is_audited(h):
    h.seed(lambda s: s.add(AISystemDriftEvent(
        id="drift-1", tenant_id="t1", ai_system_id="sys-a", drift_class="behavioural", metric_key="step_count",
        detected_at=datetime.now(timezone.utc) - timedelta(hours=1), baseline_value=5.0, observed_value=14.0,
        effect_size=8.4, direction="up", severity="high", attributed_cause="model_change",
        cause_confidence=0.85, status="active",
    )))
    r = h.client.post("/v1/admin/drift/drift-1/ack", json={"note": "looking"}, headers=h.headers("t1"))
    assert r.status_code == 200, r.text
    row = _one(h, "drift_event_acknowledge")
    assert (row["resource_type"], row["resource_id"]) == ("drift_event", "drift-1")
    assert row["details"]["changes"]["status"] == {"before": "active", "after": "acknowledged"}


def test_evidence_is_audited_when_attached_and_detached(h):
    r = h.client.post("/v1/admin/ai-systems/sys-a/evidence", json={"kind": "impact_assessment", "title": "FRIA"},
                      headers=h.headers("t1"))
    assert r.status_code == 201, r.text
    eid = r.json()["id"]
    assert _one(h, "ai_system_evidence_create")["details"]["after"]["title"] == "FRIA"
    assert h.client.delete(f"/v1/admin/ai-systems/sys-a/evidence/{eid}", headers=h.headers("t1")).status_code == 200
    gone = _one(h, "ai_system_evidence_delete")
    assert gone["resource_id"] == eid and gone["details"]["after"] is None


def test_the_liveness_expectation_change_is_audited(h):
    r = h.client.put("/v1/admin/ai-systems/sys-a/liveness", json={"expected_min_runs": 2, "window_seconds": 3600},
                     headers=h.headers("t1"))
    assert r.status_code == 200, r.text
    row = _one(h, "ai_system_liveness_update")
    assert row["details"]["after"]["window_seconds"] == 3600


def test_a_response_policy_is_audited_from_arming_to_disarming(h):
    r = h.client.post("/v1/admin/ai-systems/sys-a/response-policies",
                      json={"name": "p", "actions": [{"kind": "set_autonomy", "level": "restricted"}]},
                      headers=h.headers("t1"))
    assert r.status_code == 200, r.text
    pid = r.json()["id"]
    assert _one(h, "ai_system_response_policy_create")["resource_id"] == pid
    assert h.client.patch(f"/v1/admin/response-policies/{pid}", json={"enabled": False},
                          headers=h.headers("t1")).status_code == 200
    assert _one(h, "ai_system_response_policy_update")["details"]["changes"]["enabled"] == {
        "before": True, "after": False}
    assert h.client.delete(f"/v1/admin/response-policies/{pid}", headers=h.headers("t1")).status_code == 200
    assert _one(h, "ai_system_response_policy_delete")["details"]["before"]["name"] == "p"


def test_a_session_budget_reset_is_audited(h):
    r = h.client.post("/v1/admin/sessions/conv-1/budget/reset?reason=runaway", headers=h.headers("t1"))
    assert r.status_code == 200, r.text
    row = _one(h, "session_budget_reset")
    assert (row["resource_type"], row["resource_id"]) == ("session_budget", "conv-1")
    assert row["details"]["after"]["reason"] == "runaway"


def test_a_sample_of_an_unknown_check_is_refused_and_not_recorded(h):
    r = h.client.post("/v1/admin/assurance-checks/chk-nope/reviews/sample", headers=h.headers("t1"))
    assert r.status_code == 404
    assert _trail(h, "assurance_review_sample_draw") == []
