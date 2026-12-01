# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The Assurance Report's `tool_spend` section, the sentences that change when
cost terms rest on unpriced calls, and the figures that now include declared
tool spend.

* `tool_spend` is read from the system's segments of runs in the period
  (attribution follows the agent) and from the audit rows those segments
  hold: model and tool spend, priced calls per kind, unpriced calls per kind
  and per item (most calls first, at most 20), the price requirements of the
  active contract, and the per-run ceiling claim.
* With unpriced calls in the graded runs, the conclusion no longer says the
  system operated within its envelope without saying what the cost terms rest
  on; under a requirement the cost claim is withheld and the exception links
  the audit rows.
* Every reader of `ai_system_runs.total_cost_usd` (the per-run ceiling, the
  30-day spend, the average costs, the report's run facts and an outcome's
  `expect.max_cost_usd`) sees a run's tool spend: one priced call is enough to
  move each.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import jsonschema
import pytest

from app import standards
from app.database.models.ai_system_run import AISystemRun
from app.database.models.ai_system_run_segment import AISystemRunSegment
from app.database.models.mcp_server import MCPServer
from app.database.models.proxy_log import ProxyLog
from app.database.models.resource_group import GroupType, ResourceGroup
from app.services import ai_system_envelope as env
from tests.run_outcome_defaults import work_outcome
from tests.test_ai_system_envelope_and_standards import _add_system, _put_envelope, _report, h  # noqa: F401
from tests.test_tool_spend_claim_cases import _mint_and_approve

MODEL = 0.05
PRICE = 0.40


def _run(h, sid, i, *, model=MODEL, tool=PRICE, unpriced=None, contract_id=None, outcome="task_completed",
         days_ago=1):
    unpriced = unpriced or {}
    started = datetime.now(timezone.utc) - timedelta(days=days_ago, minutes=-i)

    def fn(s):
        s.add(AISystemRun(
            id=f"run-{sid}-{i}", tenant_id="t1", root_task_id=f"root-{sid}-{i}", ai_system_id=sid,
            started_at=started, ended_at=started + timedelta(minutes=1), terminal_state="completed",
            **work_outcome("completed", outcome), finalized_by="explicit",
            total_cost_usd=model + tool, tool_cost_usd=tool,
            unpriced_tool_call_count=sum(unpriced.values()), unpriced_by_kind=unpriced,
            llm_call_count=1, action_count=2, contract_id=contract_id,
        ))
        s.add(AISystemRunSegment(
            id=f"seg-{sid}-{i}", run_id=f"run-{sid}-{i}", tenant_id="t1", root_task_id=f"root-{sid}-{i}",
            root_system_id=sid, caller_system_id=None, segment_system_id=sid, min_depth=0,
            first_action_at=started, last_action_at=started + timedelta(seconds=30),
            action_count=2, llm_call_count=1, tool_call_count=1, cost_usd=model + tool, tool_cost_usd=tool,
            unpriced_tool_call_count=sum(unpriced.values()), unpriced_by_kind=unpriced,
            models_used={"gpt-x": 1}, outcome="answered",
        ))

    h.seed(fn)


def _row(h, sid, i, n, *, kind="tool", cost=None, unpriced=None, server="srv-bureau", item="bureau_get_report"):
    def fn(s):
        s.add(ProxyLog(
            id=f"log-{sid}-{i}-{n}", tenant_id="t1", root_task_id=f"root-{sid}-{i}",
            timestamp=datetime.now(timezone.utc) - timedelta(hours=20), end_user_session_id="s",
            http_method="POST", endpoint="/v1/proxy/mcp", success=True, http_status_code=200,
            resource_group_id=sid, proxy_type="mcp", server_id=server, mcp_capability_name=item,
            priced_kind=kind, tool_cost_usd=cost, tool_unpriced=unpriced,
            **({"tool_list_currency": "USD", "tool_list_price": cost, "tool_fx_rate": 1} if cost is not None else {}),
        ))

    h.seed(fn)


def _server(h):
    h.seed(lambda s: s.add(MCPServer(id="srv-bureau", tenant_id="t1", name="Bureau", base_url="http://x")))


class TestSection:
    def test_the_split_the_priced_calls_and_the_unpriced_items(self, h):
        sid = _add_system(h, "sys-ts", owner="team", intended_use="x")
        _server(h)
        _put_envelope(h, sid, {env.TERM_MAX_COST_PER_RUN: 1.0, env.TERM_REQUIRE_TOOL_PRICES: True})
        _mint_and_approve(h, sid)
        _run(h, sid, 0)
        _run(h, sid, 1, unpriced={"resource": 2})
        _row(h, sid, 0, 0, cost=PRICE)
        _row(h, sid, 1, 0, cost=PRICE)
        _row(h, sid, 1, 1, kind="resource", unpriced=True, item="bureau://reports/7")
        _row(h, sid, 1, 2, kind="resource", unpriced=True, item="bureau://reports/7")
        report = _report(h, sid)
        jsonschema.validate(report, standards.load_schema(standards.REPORT_SPEC))
        assert report["spec_version"] == "1.17"
        ts = report["tool_spend"]
        assert ts["model_cost_usd"] == pytest.approx(2 * MODEL)
        assert ts["tool_cost_usd"] == pytest.approx(2 * PRICE)
        assert (ts["priced_tool_calls"], ts["priced_by_kind"]) == (2, {"tool": 2})
        assert (ts["unpriced_tool_calls"], ts["unpriced_by_kind"]) == (2, {"resource": 2})
        assert ts["unpriced_by_item"] == [{
            "kind": "resource", "target_id": "srv-bureau", "target_name": "Bureau",
            "item": "bureau://reports/7", "calls": 2,
        }]
        assert (ts["require_tool_prices"], ts["require_resource_prices"]) == (True, False)
        claim = ts["ceiling_claim"]
        # Resource reads are not covered by require_tool_prices: partial.
        assert claim["status"] == "within_partial"
        assert (claim["runs"], claim["runs_within"], claim["rests_on_unpriced_calls"]) == (2, 2, 2)
        assert claim["statement"] == (
            "2 of the calls in these runs had no declared price: the $1.00 ceiling is met by the "
            "measured spend only."
        )

    def test_a_clean_period_states_the_whole_claim(self, h):
        sid = _add_system(h, "sys-ts-clean", owner="team", intended_use="x")
        _put_envelope(h, sid, {env.TERM_MAX_COST_PER_RUN: 0.5})
        _mint_and_approve(h, sid)
        for i in range(3):
            _run(h, sid, i)
        claim = _report(h, sid)["tool_spend"]["ceiling_claim"]
        assert claim["status"] == "within"
        assert claim["statement"] == "3 of 3 runs stayed within the $0.50 cost ceiling, including declared tool prices."

    def test_no_ceiling_declared_no_claim(self, h):
        sid = _add_system(h, "sys-ts-none", owner="team", intended_use="x")
        _run(h, sid, 0)
        ts = _report(h, sid)["tool_spend"]
        assert "ceiling_claim" not in ts
        assert ts["require_tool_prices"] is False

    def test_a_delegates_part_is_the_delegates(self, h):
        """A segment is the system's part of someone else's run: its spend
        counts for the system that made it, not for the root."""
        root = _add_system(h, "sys-ts-root", owner="team", intended_use="x")
        svc = _add_system(h, "sys-ts-svc", owner="team", intended_use="x")
        _run(h, root, 0, tool=0.0)
        started = datetime.now(timezone.utc) - timedelta(days=1)
        h.seed(lambda s: s.add(AISystemRunSegment(
            id="seg-svc", run_id=f"run-{root}-0", tenant_id="t1", root_task_id=f"root-{root}-0",
            root_system_id=root, caller_system_id=root, segment_system_id=svc, min_depth=1,
            first_action_at=started, last_action_at=started, action_count=1, cost_usd=0.3,
            tool_cost_usd=0.3, models_used={}, outcome="answered",
        )))
        _row(h, svc, 0, 0, cost=0.3)
        h.seed(lambda s: s.query(ProxyLog).filter(ProxyLog.id == f"log-{svc}-0-0").update(
            {"root_task_id": f"root-{root}-0"}))
        assert _report(h, svc)["tool_spend"]["tool_cost_usd"] == pytest.approx(0.3)
        assert _report(h, svc)["tool_spend"]["priced_by_kind"] == {"tool": 1}
        assert _report(h, root)["tool_spend"]["tool_cost_usd"] == pytest.approx(0.0)
        assert _report(h, root)["tool_spend"]["priced_by_kind"] == {}


class TestConclusion:
    def test_partial_cost_terms_are_named_in_the_conclusion(self, h):
        sid = _add_system(h, "sys-tc-partial", owner="team", intended_use="x")
        _put_envelope(h, sid, {env.TERM_MAX_COST_PER_RUN: 1.0})
        _mint_and_approve(h, sid)
        _run(h, sid, 0, unpriced={"tool": 3})
        report = _report(h, sid)
        assert report["verdict"]["status"] == "assured_with_exceptions"
        assert "cost terms rest on 3 unpriced calls" in report["verdict"]["conclusion"]
        summary = report["assurance_summary"]
        assert (
            "operated within its approved operating envelope, except that its cost terms rest on "
            "3 unpriced calls" in summary["what_we_know"]
        )
        assert "may be relied on" not in summary["recommended_action"]
        assert report["assurance_summary"]["dimensions"]["contract_assurance"]["status"] == "partial"
        [term] = report["contract_compliance"]["envelope"]["terms"]
        assert term["status_label"] == "Within envelope (partial: 3 unpriced)"

    def test_a_withheld_claim_links_the_rows_and_names_the_requirement(self, h):
        sid = _add_system(h, "sys-tc-withheld", owner="team", intended_use="x")
        _put_envelope(h, sid, {env.TERM_MAX_COST_PER_RUN: 1.0, env.TERM_REQUIRE_TOOL_PRICES: True})
        cid = _mint_and_approve(h, sid)
        _run(h, sid, 0, unpriced={"tool": 1}, contract_id=cid)
        _row(h, sid, 0, 0, unpriced=True, item="bureau_verify_identity")
        report = _report(h, sid)
        verdict = report["verdict"]
        assert verdict["status"] == "assured_with_exceptions"
        assert verdict["withheld_unpriced_row_ids"] == [f"log-{sid}-0-0"]
        assert "cost claim withheld: 1 calls ran unpriced under require_tool_prices" in verdict["conclusion"]
        assert (
            "its cost claim is withheld: 1 calls ran unpriced under require_tool_prices"
            in report["assurance_summary"]["what_we_know"]
        )
        claim = report["tool_spend"]["ceiling_claim"]
        assert claim["status"] == "withheld"
        assert claim["unpriced_row_ids"] == [f"log-{sid}-0-0"]
        assert claim["statement"] == (
            "Withheld: 1 calls ran without a declared price while require_tool_prices was in force."
        )


class TestReadersIncludeToolSpend:
    """`total_cost_usd` is model plus tool spend: one priced call moves every
    figure read from it."""

    def _system(self, h, sid, envelope):
        _add_system(h, sid, owner="team", intended_use="x")
        _put_envelope(h, sid, envelope)
        _mint_and_approve(h, sid)
        return sid

    def _term(self, report, term):
        return next(t for t in report["contract_compliance"]["envelope"]["terms"] if t["term"] == term)

    def test_the_per_run_ceiling(self, h):
        sid = self._system(h, "sys-r-run", {env.TERM_MAX_COST_PER_RUN: 0.1})
        _run(h, sid, 0)  # 0.05 model, within 0.1; 0.45 with the tool price
        term = self._term(_report(h, sid), env.TERM_MAX_COST_PER_RUN)
        assert term["observed"] == pytest.approx(MODEL + PRICE)
        assert term["status"] == env.STATUS_BREACHED

    def test_the_30_day_spend(self, h):
        sid = self._system(h, "sys-r-month", {env.TERM_MAX_MONTHLY_COST: 0.1})
        _run(h, sid, 0)
        term = self._term(_report(h, sid), env.TERM_MAX_MONTHLY_COST)
        assert term["observed"] == pytest.approx(MODEL + PRICE)
        assert term["status"] == env.STATUS_BREACHED

    def test_the_average_cost_of_a_completed_task(self, h):
        sid = self._system(h, "sys-r-avg", {env.TERM_MAX_AVG_COST_PER_TASK: 0.1})
        for i in range(env.MIN_EVIDENCE_RUNS):
            _run(h, sid, i)
        term = self._term(_report(h, sid), env.TERM_MAX_AVG_COST_PER_TASK)
        assert term["observed"] == pytest.approx(MODEL + PRICE)

    def test_the_average_cost_of_an_outcome(self, h):
        key = f"{env.TERM_AVG_COST_PER_OUTCOME}:task_completed"
        sid = self._system(h, "sys-r-outcome", {key: 0.1})
        for i in range(env.MIN_EVIDENCE_RUNS):
            _run(h, sid, i)
        term = self._term(_report(h, sid), key)
        assert term["observed"] == pytest.approx(MODEL + PRICE)

    def test_the_reports_run_facts(self, h):
        sid = _add_system(h, "sys-r-facts", owner="team", intended_use="x")
        _run(h, sid, 0)
        from app.services.ai_system_assurance import _period_start, _run_facts

        out = {}
        h.seed(lambda s: out.update(_run_facts(s, "t1", sid, _period_start(720))))
        assert out["total_cost_usd"] == pytest.approx(MODEL + PRICE)

    def test_an_outcomes_expected_cost(self, h):
        from app.services.ai_system_conformance import evidence_mismatches

        sid = _add_system(h, "sys-r-expect", owner="team", intended_use="x")
        _run(h, sid, 0)
        catalogue = [{"id": "task_completed", "counts_toward_baseline": True, "expect": {"max_cost_usd": 0.1}}]
        out = {}
        h.seed(lambda s: out.update(evidence_mismatches(s, "t1", sid, 720, catalogue)))
        assert out["task_completed"]["violations"] == ["cost $0.4500 (expected at most $0.1000)"]

    def test_every_declared_run_of_the_window_is_held_to_its_expectation(self, h, monkeypatch):
        """The evidence used to read the newest 2000 declared runs and count
        violations among them only; it now reads every declared run of the
        window, in batches."""
        from app.services import ai_system_conformance
        from app.services.ai_system_conformance import evidence_mismatches

        monkeypatch.setattr(ai_system_conformance, "EVIDENCE_BATCH_RUNS", 2)
        sid = _add_system(h, "sys-r-expect-all", owner="team", intended_use="x")
        for i in range(5):
            _run(h, sid, i)
        catalogue = [{"id": "task_completed", "counts_toward_baseline": True, "expect": {"max_cost_usd": 0.1}}]
        out = {}
        h.seed(lambda s: out.update(evidence_mismatches(s, "t1", sid, 720, catalogue)))
        assert out["task_completed"]["runs"] == 5
        assert len(out["task_completed"]["run_ids"]) == 3
