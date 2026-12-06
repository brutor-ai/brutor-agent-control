# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Every claim case both planes share (`claim_cases`), through the Assurance
Report route.

Each case is one cost term graded over a period: the measured spend the term
reads, its bound, the unpriced calls per kind in the runs graded, the
requirement in force (the kinds it covers and when the contract declaring it
took effect) and when the runs started. The case is seeded as an approved
contract and runs, and the report must answer the expected claim status, term
status and verdict:

* runs started after the requirement's contract took effect ran under it (the
  run carries that contract's id); runs that started before ran under no
  contract that required a price;
* `verdict_before` is what the period's other evidence already says: nothing
  more (`assured`), an unevaluable term (`assured_with_exceptions`) or a
  breached term (`violations`).
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import jsonschema
import pytest

from app import standards
from app.database.models.ai_system_run import AISystemRun
from app.services import ai_system_envelope as env
from tests.run_outcome_defaults import work_outcome
from tests.test_ai_system_envelope_and_standards import _add_system, _put_envelope, _report, h  # noqa: F401
from tests.tool_pricing_fixture import section

RUNS = 10  # below the rate evidence floor: a rate term is unevaluable here
CASES = section("claim_cases")


def _mint_and_approve(h, sid):
    r = h.client.post(f"/v1/admin/ai-systems/{sid}/contracts", headers=h.headers())
    assert r.status_code == 200, r.text
    cid = r.json()["contract"]["id"]
    assert h.client.post(f"/v1/admin/contracts/{cid}/approve", headers=h.second_person_headers(), json={}).status_code == 200
    assert h.client.post(f"/v1/admin/contracts/{cid}/promote", headers=h.second_person_headers()).status_code == 200
    return cid


def _iso(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _seed(h, sid, case, contract_id):
    requirement = case["requirement"]
    under = requirement is not None and _iso(case["runs_started"]) >= _iso(requirement["effective_from"])
    # The case's dates are only their order: the runs are placed in the
    # report's period, before the contract's promotion (now), so a run
    # without a contract id ran under no contract that required a price.
    started = datetime.now(timezone.utc) - timedelta(days=2)
    cheap = 0.01
    if case["term"] == env.TERM_MAX_MONTHLY_COST:
        special = case["spend"] - cheap * (RUNS - 1)
    else:
        special = case["spend"]

    def fn(s):
        for i in range(RUNS):
            last = i == RUNS - 1
            at = started + timedelta(minutes=i)
            s.add(AISystemRun(
                id=f"run-{sid}-{i}", tenant_id="t1", root_task_id=f"root-{sid}-{i}", ai_system_id=sid,
                started_at=at, ended_at=at + timedelta(minutes=1), terminal_state="completed",
                **work_outcome("completed"), finalized_by="explicit",
                total_cost_usd=special if last else cheap,
                unpriced_tool_call_count=sum(case["unpriced"].values()) if last else 0,
                unpriced_by_kind=dict(case["unpriced"]) if last else {},
                llm_call_count=5 if (last and case["verdict_before"] == "violations") else 1,
                contract_id=contract_id if under else None,
            ))

    h.seed(fn)


@pytest.mark.parametrize("case", CASES, ids=[c["name"] for c in CASES])
def test_claim_case(h, case):  # noqa: F811
    sid = _add_system(h, f"sys-claim-{CASES.index(case)}", owner="team", intended_use="x")
    envelope = {case["term"]: case["ceiling"]}
    if case["requirement"] is not None:
        for term, kinds in env.REQUIREMENT_KINDS.items():
            if set(kinds) == set(case["requirement"]["kinds"]):
                envelope[term] = True
    if case["verdict_before"] == "assured_with_exceptions":
        envelope[env.TERM_MIN_COMPLETION_RATE] = 0.5      # unevaluable on 10 runs
    elif case["verdict_before"] == "violations":
        envelope[env.TERM_MAX_CALLS_PER_RUN] = 2          # breached by one run of 5 calls
    assert _put_envelope(h, sid, envelope).status_code == 200
    contract_id = _mint_and_approve(h, sid)
    _seed(h, sid, case, contract_id)

    report = _report(h, sid)
    jsonschema.validate(report, standards.load_schema(standards.REPORT_SPEC))
    [term] = [t for t in report["contract_compliance"]["envelope"]["terms"] if t["term"] == case["term"]]
    expect = case["expect"]
    assert (term["claim_status"], term["status"]) == (expect["claim_status"], expect["term_status"])
    assert report["verdict"]["status"] == expect["verdict"]
    if expect["claim_status"] == "withheld":
        assert term["reason"] == env.REASON_UNPRICED_UNDER_REQUIREMENT
    if case["term"] == env.TERM_MAX_COST_PER_RUN:
        assert report["tool_spend"]["ceiling_claim"]["status"] == expect["claim_status"]
