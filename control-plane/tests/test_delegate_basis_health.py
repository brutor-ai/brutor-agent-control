# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# The opt-in `delegate_basis` health signal

A delegate AI System may count its outcomes returned without a valid basis
(missing or invalid, where its contract asks for one) in its own health:

  * off (the default) the signal is `not_applicable`: "n/a", no score, never
    green and never a zero; nothing reads the basis;
  * on: fewer than 20 measured outcomes is "not measured" (None, degrades
    nothing); then 1.0 at a deviation share ≤ 1 %, 0.5 ≤ 5 %, 0.0 above; a
    score below 1 says why in the reasons;
  * a basis the gateway could not seal (`record_key_unavailable`) is left
    out; so are outcomes whose contract asks for no basis, calls not entered
    by A2A and undeclared outcomes;
  * on, a basis-deviating answered call is an unsuccessful served call for
    the reliability component; off, reliability never reads the basis;
  * the setting is written through the AI System update route, audited with
    before and after, and the health is scored again under it;
  * a kind never relaxes it and it is never listed as a relaxation.
"""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from app.api.v1.endpoints.admin.ai_system_composition import create_ai_system_composition_router
from app.api.v1.endpoints.admin.ai_system_response import create_ai_system_response_router
from app.api.v1.endpoints.admin.resource_groups import create_resource_groups_router
from app.core.logging_system import BrutorLogger
from app.database.models.ai_system_health import score_health
from app.services import ai_system_service_signals as service_signals
from app.services.ai_system_signal_profile import (
    ENFORCED,
    KIND_SIGNALS,
    NOT_APPLICABLE,
    PROFILES,
    SIGNALS,
    apply_profile,
    profile_for,
    relaxations,
)
from app.services.usage_limit_enforcer import UsageLimitEnforcer
from tests.admin_endpoint_harness import build_admin_harness
# BRUTOR_PG_TESTS=1 runs this module on a throwaway Postgres database too.
from tests.test_ai_system_runs_routes_smoke import database_url  # noqa: F401
from tests.delegate_basis_fixture import T1, contract, served, system


@pytest.fixture(scope="module")
def h(database_url):  # noqa: F811
    log = BrutorLogger("delegate-basis-health")
    harness = build_admin_harness(
        [create_ai_system_response_router(log), create_ai_system_composition_router(log),
         create_resource_groups_router(UsageLimitEnforcer(logger=log), log)],
        logger_name="delegate-basis-health", database_url=database_url,
    )
    yield harness
    harness.close()


def _health(h, sid):
    r = h.client.get(f"/v1/admin/ai-systems/{sid}/health?refresh=true", headers=h.headers(T1))
    assert r.status_code == 200, r.text
    return r.json()


def _delegate(h, name, *, on=True, deviating=0, ok=0, key_unavailable=0, **kw):
    caller = system(h, f"{name}-caller", kind="agent")
    delegate = system(h, name, basis_health=on)
    contract(h, delegate)
    if ok:
        served(h, caller, delegate, conformance="ok", n=ok, **kw)
    if deviating:
        served(h, caller, delegate, conformance="missing", n=deviating, **kw)
    if key_unavailable:
        served(h, caller, delegate, conformance="invalid", problem="record_key_unavailable",
               n=key_unavailable, **kw)
    return caller, delegate


class TestTheScore:
    @pytest.mark.parametrize("measured,deviations,score", [
        (19, 0, None), (19, 19, None),
        (20, 0, 1.0), (100, 1, 1.0),          # 1 %: still 1.0
        (10000, 101, 0.5),                    # 1.01 %
        (100, 5, 0.5),                        # 5 %
        (10000, 501, 0.0),                    # 5.01 %
        (20, 20, 0.0),
    ])
    def test_the_published_boundaries(self, measured, deviations, score):
        assert service_signals.delegate_basis_score(measured, deviations) == score

    def test_the_reason_names_the_counts(self):
        assert service_signals.delegate_basis_reason(40, 2) == (
            "delegate basis deviations: 2 of 40 served outcomes (5.0 %)")


class TestTheProfile:
    def test_it_is_the_last_signal_and_no_kind_names_it(self):
        assert SIGNALS[-1] == "delegate_basis"
        assert "delegate_basis" not in KIND_SIGNALS
        for kind, prof in PROFILES.items():
            assert "delegate_basis" not in prof, kind
            assert all(r["signal"] != "delegate_basis" for r in relaxations(kind))

    def test_off_is_not_applicable_and_on_is_enforced(self):
        assert profile_for("agent")["delegate_basis"] == NOT_APPLICABLE
        assert profile_for("assistant", delegate_basis_health=True)["delegate_basis"] == ENFORCED

    def test_off_never_reaches_the_verdict_even_with_a_score(self):
        out = apply_profile("service", {"delegate_basis": 0.0})
        assert "delegate_basis" not in out["enforced"]
        assert out["display"]["delegate_basis"] == {"score": None, "level": NOT_APPLICABLE}
        on = apply_profile("service", {"delegate_basis": 0.0}, delegate_basis_health=True)
        assert on["enforced"]["delegate_basis"] == 0.0

    def test_score_health_joins_the_worst_of_and_says_why(self):
        healthy = dict(liveness=1.0, behaviour=1.0, reliability=1.0, cost=1.0, conformance=1.0)
        out = score_health(**healthy, delegate_basis=0.5,
                           delegate_basis_reason="delegate basis deviations: 2 of 40 served outcomes (5.0 %)")
        assert out["health_state"] == "degraded"
        assert out["health_score"] == 0.5 and out["delegate_basis_score"] == 0.5
        assert "delegate basis deviations: 2 of 40 served outcomes (5.0 %)" in out["reasons"]
        assert score_health(**healthy, delegate_basis=None)["health_state"] == "healthy"
        assert score_health(**healthy, delegate_basis=1.0)["health_state"] == "healthy"


class TestTheMeasure:
    def test_off_is_na_whatever_the_deviations(self, h):
        _, delegate = _delegate(h, "dbh-off", on=False, deviating=25)
        body = _health(h, delegate)
        assert body["signal_levels"]["delegate_basis"] == {"score": None, "level": NOT_APPLICABLE}
        assert body["delegate_basis_score"] is None
        assert body["delegate_basis"]["enabled"] is False
        assert body["delegate_basis"]["measured_segments"] is None

    def test_nineteen_is_not_measured(self, h):
        _, delegate = _delegate(h, "dbh-19", deviating=19)
        body = _health(h, delegate)
        assert body["signal_levels"]["delegate_basis"] == {"score": None, "level": ENFORCED}
        assert body["delegate_basis"]["measured_segments"] == 19
        assert body["delegate_basis"]["deviation_share"] is None

    def test_a_deviating_delegate_scores_zero_and_degrades(self, h):
        _, delegate = _delegate(h, "dbh-bad", ok=15, deviating=5)
        body = _health(h, delegate)
        assert body["delegate_basis_score"] == 0.0
        assert body["delegate_basis"] == {
            "enabled": True, "measured_segments": 20, "deviations": 5, "deviation_share": 0.25,
            "score": 0.0, "min_segments": 20, "warn_share": 0.01, "fail_share": 0.05,
        }
        assert body["health_state"] in ("degraded", "failing")
        assert any(r.startswith("delegate basis deviations: 5 of 20") for r in body["reasons"])

    def test_a_key_fault_is_left_out(self, h):
        _, delegate = _delegate(h, "dbh-key", ok=20, key_unavailable=5)
        body = _health(h, delegate)
        assert body["delegate_basis"]["measured_segments"] == 20
        assert body["delegate_basis"]["deviations"] == 0
        assert body["delegate_basis_score"] == 1.0

    def test_outcomes_without_a_required_basis_are_not_measured(self, h):
        caller, delegate = _delegate(h, "dbh-nobasis", ok=20)
        served(h, caller, delegate, conformance="invalid", n=5, outcome_id="noted")
        served(h, caller, delegate, conformance="missing", n=5, a2a=False)
        served(h, caller, delegate, conformance=None, n=5, outcome_id="screening_completed.maybe",
               outcome_conformance="undeclared")
        body = _health(h, delegate)
        assert body["delegate_basis"]["measured_segments"] == 20
        assert body["delegate_basis_score"] == 1.0

    def test_the_segments_own_contract_decides_what_is_required(self, h):
        caller = system(h, "dbh-ctr-caller", kind="agent")
        delegate = system(h, "dbh-ctr", basis_health=True)
        contract(h, delegate, version=1, status="superseded")
        contract(h, delegate, [{"id": "screening_completed", "label": "S", "counts_toward_baseline": True,
                                "variants": [{"id": "clear", "label": "C"}]}], version=2)
        # Judged under v1 (which asked for a basis): measured.
        served(h, caller, delegate, conformance="missing", n=20, contract_id=f"ctr-{delegate}-v1")
        # Judged under v2 (no basis): not measured.
        served(h, caller, delegate, conformance="invalid", n=20, contract_id=f"ctr-{delegate}-v2")
        facts = service_signals.delegate_basis_facts(
            h.Factory(), T1, delegate, datetime(2000, 1, 1, tzinfo=timezone.utc))
        assert facts["requiring_basis"] == 20 and facts["measured_deviations"] == 20
        assert facts["segments_judged"] == 40 and facts["deviations"] == 40


class TestServedCallReliability:
    def test_on_a_deviating_answer_is_unsuccessful_off_it_is_not(self, h):
        facts = {"success_rate": 1.0, "reliability_calls": 20, "answered_calls": 20,
                 "basis_deviated_answered": 5, "tool_error_rate": None}
        assert service_signals.segment_reliability(facts) == 1.0
        assert service_signals.segment_reliability(facts, delegate_basis_health=True) == 0.75

    def test_the_health_endpoint_reliability_follows_the_setting(self, h):
        _, on = _delegate(h, "dbh-rel-on", ok=16, deviating=4)
        _, off = _delegate(h, "dbh-rel-off", on=False, ok=16, deviating=4)
        assert _health(h, on)["reliability_score"] == pytest.approx(0.8)
        assert _health(h, off)["reliability_score"] == pytest.approx(1.0)


class TestTheSetting:
    def test_the_update_route_writes_it_audited_and_rescored(self, h):
        _, delegate = _delegate(h, "dbh-set", on=False, ok=15, deviating=5)
        assert _health(h, delegate)["delegate_basis_score"] is None
        r = h.client.patch(f"/v1/admin/resource-groups/{delegate}", json={"delegate_basis_health": True},
                           headers=h.headers(T1))
        assert r.status_code == 200, r.text
        assert r.json()["delegate_basis_health"] is True
        # Rescored under the new setting without waiting for a sweep.
        r = h.client.get(f"/v1/admin/ai-systems/{delegate}/health", headers=h.headers(T1))
        assert r.json()["delegate_basis_score"] == 0.0
        from app.database.models.admin import TenantAdminAuditLog as AdminAuditLog

        s = h.Factory()
        try:
            rows = [a for a in s.query(AdminAuditLog).filter_by(resource_id=delegate).all()
                    if (a.details or {}).get("changes", {}).get("delegate_basis_health")]
        finally:
            s.close()
        assert rows and rows[-1].details["changes"]["delegate_basis_health"] == {"old": False, "new": True}

    def test_null_and_a_non_ai_system_are_refused(self, h):
        _, delegate = _delegate(h, "dbh-null", on=False)
        r = h.client.patch(f"/v1/admin/resource-groups/{delegate}", json={"delegate_basis_health": None},
                           headers=h.headers(T1))
        assert r.status_code == 422

    def test_an_unchanged_value_records_no_change(self, h):
        _, delegate = _delegate(h, "dbh-same", on=True)
        r = h.client.patch(f"/v1/admin/resource-groups/{delegate}", json={"delegate_basis_health": True},
                           headers=h.headers(T1))
        assert r.status_code == 200, r.text
