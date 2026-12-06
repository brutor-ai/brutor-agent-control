# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The release gate (`POST /v1/admin/ai-systems/{id}/assurance/gate`).

The gate is a reading of the Assurance Report, never a second verdict: the
decision tests run over reports, and the route tests prove the route
decides over the report the real builder makes (or the snapshot it froze).
Each reason a gate fails is proved on its own, and every failure is listed:
the gate never stops at the first.
"""

from __future__ import annotations

import copy
from typing import Any, Dict

import pytest

from app.core.admin_user.permissions import Permission
from app.database.models.admin import TenantAdminAuditLog
from app.database.models.ai_system_health import (
    AISystemAssuranceReport,
    REPORT_TRIGGER_RELEASE_GATE,
    REPORT_TRIGGERS,
)
from app.database.models.resource_group import GroupType, ResourceGroup
from app.services import ai_system_assurance as assurance
from app.services import ai_system_assurance_gate as gate
from app.services.ai_system_assurance_gate import GateRequirements, LifecycleStanding

ACTIVE = LifecycleStanding(stage="active", ready=True)


def report(status: str = "assured", *, unexplained: int = 0, contract: bool = True, drifted: bool = False) -> Dict[str, Any]:
    """The members of an Assurance Report the gate reads."""
    return {
        "generated_at": "2026-11-26T00:00:00+00:00",
        "assurance_summary": {"status": {"code": status, "label": "x", "basis_note": "x"}},
        "non_drifting": {"open_count": unexplained, "unexplained_open": unexplained, "events": []},
        "bounded": {
            "active_contract": {"version": 3, "hash": "h"} if contract else None,
            "config_drifted": drifted,
            "contract_history": [],
        },
        "identity": {"lifecycle_stage": "active"},
    }


def req(require: str = "assured", **kw) -> GateRequirements:
    return GateRequirements(require=require, period_hours=168, **kw)


# --- the status and its order ---------------------------------------------


class TestStatusOrder:
    def test_the_order_is_the_assurance_services(self):
        # Every status the report can conclude is either on the order or a
        # status that never passes; nothing else exists.
        codes = set(assurance._STATUS_LABELS)
        assert set(assurance.ASSURED_STATUS_ORDER) | {"violations", "insufficient_evidence"} == codes

    @pytest.mark.parametrize(
        "status,required,ok",
        [
            ("assured", "assured", True),
            ("assured", "assured_with_exceptions", True),
            ("assured", "conditionally_assured", True),
            ("assured_with_exceptions", "assured", False),
            ("assured_with_exceptions", "assured_with_exceptions", True),
            ("assured_with_exceptions", "conditionally_assured", True),
            ("conditionally_assured", "assured", False),
            ("conditionally_assured", "assured_with_exceptions", False),
            ("conditionally_assured", "conditionally_assured", True),
            ("violations", "conditionally_assured", False),
            ("insufficient_evidence", "conditionally_assured", False),
        ],
    )
    def test_meets(self, status, required, ok):
        d = gate.decide(report(status), ACTIVE, req(required))
        [c] = [c for c in d.conditions if c.condition == gate.COND_STATUS]
        assert c.passed is ok and d.passed is ok
        assert c.observed == status and c.required == required
        assert c.evidence_ref == "/assurance_summary/status/code"

    def test_a_requirement_off_the_order_is_refused(self):
        with pytest.raises(ValueError):
            req("violations")
        with pytest.raises(ValueError):
            assurance.status_meets("assured", "insufficient_evidence")


# --- each reason a gate fails ------------------------------------------------


class TestReasons:
    def test_a_clean_report_passes_with_every_condition_listed(self):
        d = gate.decide(report(), ACTIVE, req(max_open_drift=0, require_current_contract=True))
        assert d.passed and d.failures == []
        assert [c.condition for c in d.conditions] == list(gate.CONDITIONS)

    def test_conditions_not_asked_for_are_not_evaluated(self):
        d = gate.decide(report(unexplained=9, contract=False), ACTIVE, req())
        assert d.passed
        assert [c.condition for c in d.conditions] == [gate.COND_STATUS, gate.COND_LIFECYCLE]

    def test_open_unexplained_drift_over_the_limit_fails(self):
        d = gate.decide(report(unexplained=3), ACTIVE, req(max_open_drift=2))
        [f] = d.failures
        assert (f.condition, f.observed, f.required) == ("open_unexplained_drift", 3, 2)
        assert f.evidence_ref == "/non_drifting/unexplained_open"
        assert gate.decide(report(unexplained=2), ACTIVE, req(max_open_drift=2)).passed

    def test_no_contract_in_force_fails(self):
        d = gate.decide(report(contract=False), ACTIVE, req(require_current_contract=True))
        [f] = d.failures
        assert (f.condition, f.observed, f.required) == ("current_contract", "none", "current")
        assert f.evidence_ref == "/bounded/active_contract"

    def test_a_contract_the_configuration_has_left_fails(self):
        d = gate.decide(report(drifted=True), ACTIVE, req(require_current_contract=True))
        [f] = d.failures
        assert (f.condition, f.observed) == ("current_contract", "config_drifted")
        assert f.evidence_ref == "/bounded/config_drifted"

    def test_a_system_that_cannot_become_active_fails_with_what_is_missing(self):
        standing = LifecycleStanding(stage="approved", ready=False, unmet=["owner_set", "replay_passed"])
        d = gate.decide(report(), standing, req())
        [f] = d.failures
        assert (f.condition, f.observed, f.required) == ("lifecycle", "approved", "active")
        assert f.unmet_requirements == ["owner_set", "replay_passed"]
        assert "owner_set" in f.detail

    def test_a_system_ready_to_become_active_passes(self):
        d = gate.decide(report(), LifecycleStanding(stage="approved", ready=True), req())
        assert d.passed

    def test_an_unset_stage_is_not_a_standing(self):
        # An AI System always has a stage (born proposed): the gate has no
        # "unset" answer to give, and refuses to be asked for one.
        for stage in (None, "", "launched"):
            with pytest.raises(ValueError, match="stage must be one of"):
                LifecycleStanding(stage=stage, ready=False)

    @pytest.mark.parametrize("stage,path", [
        ("proposed", "proposed -> approved -> active"),
        ("retired", "retired -> deprecated -> active"),
    ])
    def test_a_stage_with_no_step_to_active_fails_with_the_path(self, stage, path):
        d = gate.decide(report(), LifecycleStanding(stage=stage, ready=False, unmet=["valid_transition"]), req())
        [f] = d.failures
        assert (f.condition, f.observed, f.required) == ("lifecycle", stage, "active")
        assert path in f.detail and f.unmet_requirements == ["valid_transition"]

    def test_every_failure_is_listed_never_only_the_first(self):
        d = gate.decide(
            report("violations", unexplained=5, contract=False),
            LifecycleStanding(stage="retired", ready=False, unmet=["valid_transition"]),
            req(max_open_drift=0, require_current_contract=True),
        )
        assert not d.passed
        assert [f.condition for f in d.failures] == list(gate.CONDITIONS)

    @pytest.mark.parametrize("ref", ["/assurance_summary/status/code", "/non_drifting/unexplained_open", "/bounded"])
    def test_a_report_without_the_evidence_is_never_a_pass(self, ref):
        r = report()
        parent, _, leaf = ref.rpartition("/")
        del (gate.pointer(r, parent) if parent else r)[leaf]
        with pytest.raises(gate.ReportShapeError):
            gate.decide(r, ACTIVE, req(max_open_drift=0, require_current_contract=True))

    def test_a_drift_count_that_is_not_a_count_is_refused(self):
        r = report()
        r["non_drifting"]["unexplained_open"] = True
        with pytest.raises(gate.ReportShapeError):
            gate.decide(r, ACTIVE, req(max_open_drift=0))

    def test_the_decision_does_not_change_the_report(self):
        r = report("assured_with_exceptions", unexplained=1)
        before = copy.deepcopy(r)
        gate.decide(r, ACTIVE, req(max_open_drift=0, require_current_contract=True))
        assert r == before


def test_the_release_gate_trigger_is_in_the_vocabulary():
    assert REPORT_TRIGGER_RELEASE_GATE in REPORT_TRIGGERS


# --- the route ---------------------------------------------------------------

SYS = "sys-gate"
OTHER = "sys-gate-t2"


@pytest.fixture(scope="module")
def harness():
    from app.api.v1.endpoints.admin.ai_system_response import create_ai_system_response_router
    from app.core.logging_system import BrutorLogger
    from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database

    for url in throwaway_pg_database("release_gate"):
        h = build_admin_harness([create_ai_system_response_router(BrutorLogger("t"))], database_url=url)
        try:
            yield h
        finally:
            h.close()


@pytest.fixture()
def h(harness):
    def reset(s):
        s.query(AISystemAssuranceReport).delete(synchronize_session=False)
        s.query(TenantAdminAuditLog).delete(synchronize_session=False)
        s.query(ResourceGroup).filter(ResourceGroup.id.in_([SYS, OTHER])).delete(synchronize_session=False)
        for sid, tenant in ((SYS, "t1"), (OTHER, "t2")):
            s.add(ResourceGroup(
                id=sid, tenant_id=tenant, name=sid, description=sid, hierarchy_level=0,
                inherit_resources=False, is_active=True, is_system=False, group_type=GroupType.AI_SYSTEM,
                system_kind="agent", owner="team", intended_use="x", lifecycle_stage="active",
            ))

    harness.seed(reset)
    return harness


def gate_call(h, body, *, system=SYS, headers=None):
    return h.client.post(f"/v1/admin/ai-systems/{system}/assurance/gate", json=body,
                         headers=headers or h.headers("t1"))


def audit_rows(h, action):
    s = h.Factory()
    try:
        return s.query(TenantAdminAuditLog).filter(TenantAdminAuditLog.action == action).all()
    finally:
        s.close()


def snapshots(h):
    s = h.Factory()
    try:
        return s.query(AISystemAssuranceReport).all()
    finally:
        s.close()


def test_a_silent_system_fails_on_its_evidence_and_says_why(h):
    r = gate_call(h, {"require": "conditionally_assured", "period_hours": 168})
    assert r.status_code == 200, r.text
    body = r.json()
    # No runs in the period: the report says insufficient_evidence, and so does the gate.
    assert body["passed"] is False and body["status"] == "insufficient_evidence"
    assert [f["condition"] for f in body["failures"]] == ["assurance_status"]
    assert [c["condition"] for c in body["conditions"]] == ["assurance_status", "lifecycle"]
    assert body["snapshot_id"] is None and body["period_hours"] == 168
    assert snapshots(h) == []


def test_the_status_is_the_reports(h, monkeypatch):
    # The gate reads the status the report builder concludes: whatever it says.
    built = {}

    def fake(db, system, *, period_hours):
        built["period_hours"] = period_hours
        return report("assured_with_exceptions")

    monkeypatch.setattr(gate, "build_report", fake)
    body = gate_call(h, {"require": "assured_with_exceptions", "period_hours": 24}).json()
    assert body["passed"] is True and body["status"] == "assured_with_exceptions"
    assert built == {"period_hours": 24}
    assert gate_call(h, {"require": "assured"}).json()["passed"] is False


def test_contract_and_drift_conditions_read_the_real_report(h):
    body = gate_call(h, {"require": "conditionally_assured", "max_open_drift": 0,
                         "require_current_contract": True}).json()
    by = {c["condition"]: c for c in body["conditions"]}
    assert by["open_unexplained_drift"]["passed"] is True and by["open_unexplained_drift"]["observed"] == 0
    assert by["current_contract"]["passed"] is False and by["current_contract"]["observed"] == "none"


def test_a_system_not_active_is_judged_by_the_lifecycle_gate(h):
    def stage(s):
        s.query(ResourceGroup).filter(ResourceGroup.id == SYS).update({"lifecycle_stage": "proposed"})

    h.seed(stage)
    body = gate_call(h, {"require": "conditionally_assured"}).json()
    [lc] = [c for c in body["conditions"] if c["condition"] == "lifecycle"]
    assert lc["passed"] is False and lc["observed"] == "proposed"
    assert lc["unmet_requirements"], lc


def test_a_system_created_without_a_stage_is_judged_as_proposed(h):
    # The writer names no stage; the system is born proposed, and the gate
    # judges that stage (never "unset").
    def born(s):
        s.query(ResourceGroup).filter(ResourceGroup.id == SYS).delete(synchronize_session=False)
        s.add(ResourceGroup(
            id=SYS, tenant_id="t1", name=SYS, description=SYS, hierarchy_level=0,
            inherit_resources=False, is_active=True, is_system=False, group_type=GroupType.AI_SYSTEM,
            system_kind="agent", owner="team", intended_use="x",
        ))

    h.seed(born)
    body = gate_call(h, {"require": "conditionally_assured", "period_hours": 168}).json()
    [lc] = [c for c in body["conditions"] if c["condition"] == "lifecycle"]
    assert (lc["passed"], lc["observed"]) == (False, "proposed")
    assert "proposed -> approved -> active" in lc["detail"]


def test_snapshot_freezes_the_report_the_gate_decided_over(h):
    r = gate_call(h, {"require": "conditionally_assured", "snapshot": True})
    assert r.status_code == 200, r.text
    body = r.json()
    [row] = snapshots(h)
    assert body["snapshot_id"] == row.id and row.trigger == REPORT_TRIGGER_RELEASE_GATE
    assert row.report_json["generated_at"] == body["generated_at"]
    assert row.report_json["assurance_summary"]["status"]["code"] == body["status"]
    assert [a.resource_id for a in audit_rows(h, "ai_system_assurance_capture")] == [row.id]


def test_every_decision_is_audited(h):
    gate_call(h, {"require": "assured", "max_open_drift": 1})
    [entry] = audit_rows(h, "ai_system_assurance_gate")
    assert entry.resource_id == SYS and entry.success is True
    assert entry.details["passed"] is False and entry.details["failed"] == ["assurance_status"]
    assert entry.details["require"] == "assured" and entry.details["max_open_drift"] == 1


def test_reading_the_verdict_needs_read_only(h):
    headers = h.limited_headers("t1", [Permission.RESOURCE_GROUP_READ])
    assert gate_call(h, {"require": "assured"}, headers=headers).status_code == 200


def test_without_read_it_is_refused(h):
    headers = h.limited_headers("t1", [Permission.EVIDENCE_READ])
    assert gate_call(h, {"require": "assured"}, headers=headers).status_code == 403


def test_snapshot_without_update_is_refused_and_captures_nothing(h):
    headers = h.limited_headers("t1", [Permission.RESOURCE_GROUP_READ])
    r = gate_call(h, {"require": "assured", "snapshot": True}, headers=headers)
    assert r.status_code == 403
    assert r.json()["detail"]["code"] == "assurance_gate_snapshot_forbidden"
    assert snapshots(h) == [] and audit_rows(h, "ai_system_assurance_gate") == []


def test_another_tenants_system_is_not_found(h):
    assert gate_call(h, {"require": "assured"}, system=OTHER).status_code == 404


@pytest.mark.parametrize(
    "body",
    [
        {},
        {"require": "violations"},
        {"require": "assured", "period_hours": 0},
        {"require": "assured", "max_open_drift": -1},
        {"require": "assured", "max_open_drift": "1"},
        {"require": "assured", "snapshot": "yes"},
        {"require": "assured", "unknown": 1},
    ],
)
def test_a_bad_request_is_refused(h, body):
    assert gate_call(h, body).status_code == 422
    assert audit_rows(h, "ai_system_assurance_gate") == []
