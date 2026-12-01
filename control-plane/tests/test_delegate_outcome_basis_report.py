# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# A delegate's outcome basis in the Assurance Report (spec 1.14) and the
# composition route

  * `delegate_outcome_basis` (the delegate's report): its judged served
    outcomes by basis conformance, those whose contract asks for a basis,
    the deviations (a gateway key fault counted and disclosed apart), per
    outcome, the opt-in health dimension and the Inbox findings; null with
    no judged served outcome;
  * `composition.edges[].outcome_basis` (the caller's report) and the same
    object on the composition route's shared-service dependency: by
    conformance and the recorded age at receipt (nearest-rank percentiles);
    null on an external edge and with no segment in the window;
  * the report validates against its published schema, and no report member
    carries a record id, clear or hashed.
"""

from __future__ import annotations

import json
from datetime import timedelta

import jsonschema
import pytest

from app import standards
from app.api.v1.endpoints.admin.ai_system_composition import create_ai_system_composition_router
from app.api.v1.endpoints.admin.ai_system_response import create_ai_system_response_router
from app.core.logging_system import BrutorLogger
from app.services.ai_system_composite_compliance import edge_basis_figures, nearest_rank
from tests.admin_endpoint_harness import build_admin_harness
# BRUTOR_PG_TESTS=1 runs this module on a throwaway Postgres database too.
from tests.test_ai_system_runs_routes_smoke import database_url  # noqa: F401
from tests.delegate_basis_fixture import CLEAR_ID, SEALED_ID, T1, contract, now, served, system


@pytest.fixture(scope="module")
def h(database_url):  # noqa: F811
    log = BrutorLogger("delegate-basis-report")
    harness = build_admin_harness(
        [create_ai_system_response_router(log), create_ai_system_composition_router(log)],
        logger_name="delegate-basis-report", database_url=database_url,
    )
    yield harness
    harness.close()


def _report(h, sid):
    r = h.client.get(f"/v1/admin/ai-systems/{sid}/assurance", headers=h.headers(T1))
    assert r.status_code == 200, r.text
    return r.json()


def _edge(h, caller, delegate, role="shared_service"):
    body = {"role": role, "criticality": "critical", "contributes_to_decision": True}
    if role == "shared_service":
        body["depends_on_system_id"] = delegate
    else:
        body.update(agent_card_id=delegate, supplier_legal_entity="Supplier Ltd")
    r = h.client.post(f"/v1/admin/ai-systems/{caller}/dependencies", json=body, headers=h.headers(T1))
    assert r.status_code == 201, r.text


@pytest.fixture(scope="module")
def pair(h):
    caller = system(h, "dob-caller", kind="agent")
    delegate = system(h, "dob-delegate", basis_health=True)
    contract(h, delegate)
    served(h, caller, delegate, conformance="ok", n=6, age=2)
    served(h, caller, delegate, conformance="capped", n=1, age=30)
    served(h, caller, delegate, conformance="missing", n=2)
    served(h, caller, delegate, conformance="invalid", n=1, problem="bad_record")
    served(h, caller, delegate, conformance="invalid", n=1, problem="record_key_unavailable")
    served(h, caller, delegate, conformance="ok", n=2, outcome_id="noted")
    served(h, caller, delegate, conformance="none", n=1, outcome_id="noted")
    _edge(h, caller, delegate)
    return caller, delegate


class TestTheDelegateSection:
    def test_the_section(self, h, pair):
        _, delegate = pair
        section = _report(h, delegate)["delegate_outcome_basis"]
        assert section["title"] == "Delegate outcomes missing a required basis"
        assert section["segments_judged"] == 14
        assert section["requiring_basis"] == 11
        assert section["by_conformance"] == {"none": 1, "ok": 8, "capped": 1, "missing": 2, "invalid": 2}
        assert section["deviations"] == 4
        assert section["key_unavailable"] == 1
        assert section["by_outcome"] == [
            {"outcome_id": "noted", "ok": 2, "capped": 0, "missing": 0, "invalid": 0},
            {"outcome_id": "screening_completed.clear", "ok": 6, "capped": 1, "missing": 2, "invalid": 2},
        ]
        dim = section["health_dimension"]
        # 10 measured (11 requiring − 1 key fault): under the minimum.
        assert dim == {"enabled": True, "measured_segments": 10, "deviation_share": None, "score": None}
        assert section["inbox_findings"] == {"open": 0, "raised_in_period": 0}
        assert "it does not check the system of record" in section["statement"]
        assert "These deviations count in this system's health." in section["statement"]

    def test_off_the_dimension_is_null_and_the_statement_says_nothing_of_health(self, h):
        caller = system(h, "dob-off-caller", kind="agent")
        delegate = system(h, "dob-off")
        contract(h, delegate)
        served(h, caller, delegate, conformance="missing", n=3)
        section = _report(h, delegate)["delegate_outcome_basis"]
        assert section["health_dimension"] == {"enabled": False, "measured_segments": None,
                                               "deviation_share": None, "score": None}
        assert "count in this system's health" not in section["statement"]

    def test_findings_are_counted(self, h):
        from app.services import delegate_basis_findings

        caller = system(h, "dob-f-caller", kind="agent")
        delegate = system(h, "dob-f")
        contract(h, delegate)
        served(h, caller, delegate, conformance="missing", n=2)
        s = h.Factory()
        delegate_basis_findings.emit_delegate_basis_findings(s, T1, now() - timedelta(hours=1))
        s.commit()
        s.close()
        assert _report(h, delegate)["delegate_outcome_basis"]["inbox_findings"] == {
            "open": 1, "raised_in_period": 1}

    def test_null_without_a_judged_served_outcome(self, h):
        sid = system(h, "dob-none", kind="agent")
        assert _report(h, sid)["delegate_outcome_basis"] is None

    def test_the_report_validates_and_names_spec_1_14(self, h, pair):
        caller, delegate = pair
        for sid in (caller, delegate):
            report = _report(h, sid)
            assert report["spec_version"] == "1.17" == standards.REPORT_SPEC_VERSION
            jsonschema.validate(report, standards.load_schema(standards.REPORT_SPEC))

    def test_no_record_id_reaches_a_report(self, h, pair):
        for sid in pair:
            text = json.dumps(_report(h, sid))
            assert SEALED_ID not in text and SEALED_ID.split(":")[-1] not in text
            assert CLEAR_ID not in text and "rid1:" not in text and "rraw1:" not in text


class TestTheEdgeFigures:
    def test_the_callers_report_edge(self, h, pair):
        caller, delegate = pair
        (edge,) = _report(h, caller)["composition"]["edges"]
        basis = edge["outcome_basis"]
        assert basis["window_hours"] == 168
        assert basis["outcomes"] == 14
        assert basis["by_conformance"] == {"none": 1, "ok": 8, "capped": 1, "missing": 2, "invalid": 2}
        # ok ×6 at 2 s, ok ×2 (noted) at 1 s, capped at 30 s.
        assert basis["recorded_age_seconds"] == {"count": 9, "p50": 2, "p95": 30}

    def test_the_composition_route_shows_the_same_object(self, h, pair):
        caller, _ = pair
        r = h.client.get(f"/v1/admin/ai-systems/{caller}/composition", headers=h.headers(T1))
        assert r.status_code == 200, r.text
        (dep,) = [d for d in r.json()["dependencies"] if d["declared"]]
        (edge,) = _report(h, caller)["composition"]["edges"]
        assert dep["outcome_basis"] == edge["outcome_basis"]

    def test_an_external_edge_has_none(self, h):
        from app.database.models.agent_card import AgentCard

        caller = system(h, "dob-ext-caller", kind="agent")
        h.seed(lambda s: s.add(AgentCard(id="card-dob-ext", tenant_id=T1, name="ext", version="1",
                                         card_json={"name": "ext", "capabilities": []})))
        _edge(h, caller, "card-dob-ext", role="external")
        (edge,) = _report(h, caller)["composition"]["edges"]
        assert edge["outcome_basis"] is None

    def test_no_segment_in_the_window_is_none(self, h):
        caller = system(h, "dob-old-caller", kind="agent")
        delegate = system(h, "dob-old")
        contract(h, delegate)
        served(h, caller, delegate, conformance="ok", minutes_ago=60 * 24 * 8)
        _edge(h, caller, delegate)
        (edge,) = _report(h, caller)["composition"]["edges"]
        assert edge["outcome_basis"] is None

    @pytest.mark.parametrize("values,p50,p95", [
        ([], None, None),
        ([7], 7, 7),
        (list(range(1, 21)), 10, 19),
    ])
    def test_nearest_rank_with_zero_one_and_twenty_samples(self, values, p50, p95):
        assert nearest_rank(values, 0.50) == p50
        assert nearest_rank(values, 0.95) == p95

    def test_an_as_of_ahead_of_the_clock_is_a_negative_age(self, h):
        caller = system(h, "dob-neg-caller", kind="agent")
        delegate = system(h, "dob-neg")
        contract(h, delegate)
        served(h, caller, delegate, conformance="ok", age=-60)
        s = h.Factory()
        try:
            got = edge_basis_figures(s, T1, caller, delegate, now() - timedelta(days=7), window_hours=168)
        finally:
            s.close()
        assert got["recorded_age_seconds"] == {"count": 1, "p50": -60, "p95": -60}
